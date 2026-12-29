//! Shared SOCKS5 and HTTP forward/CONNECT proxy machinery: client CIDR ACL,
//! constant-time auth, policy parsing, `netguard` enforcement, multi-attempt
//! upstream dial with retry & slot/entry backoff, bidirectional idle-timeout
//! relay, and Prometheus request metrics.

pub mod http;
pub mod socks5;

use crate::netguard::{self, Guard, GuardError};
use crate::policy::Policy;
use crate::pool::metrics::{RequestObservation, RequestResult, TimeoutPhase};
use crate::pool::spec::{BoxedStream, DialedConn, Kind};
use crate::pool::{Lease, Pool, PoolError};
use ipnet::IpNet;
use std::collections::HashSet;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

const RELAY_BUF_BYTES: usize = 32 * 1024;
/// Maximum bytes copied in a single synchronous poll quantum before yielding
/// back to the executor so sibling directions and concurrent tunnels stay fair
/// while amortizing coarse idle-activity timestamps.
const RELAY_POLL_BUDGET_BYTES: usize = 256 * 1024;
/// Maximum idle time allowed for client -> upstream after upstream has already
/// closed its write half (`u2c` hit EOF). Prevents pooled HTTP/HTTPS clients
/// that leave server-closed sockets idle in `CLOSE_WAIT` from pinning server
/// `FIN_WAIT2` FDs, 512 KiB smoltcp buffers, and pool leases for the full
/// `relay_idle_timeout` (5m default), while preserving TLS `close_notify` + FIN
/// handshakes and active client uploads.
const HALF_CLOSE_UPLINK_IDLE: Duration = Duration::from_secs(5);
/// Short drain grace for the opposite direction when one side terminates with
/// an I/O error (e.g. peer RST), letting already-buffered response bytes flush
/// promptly without hanging for the full `relay_idle_timeout`.
const ERROR_DRAIN_IDLE: Duration = Duration::from_secs(2);

/// Shared configuration passed to both SOCKS5 and HTTP listeners.
#[derive(Clone)]
pub struct ProxyDeps {
    pub pool: Pool,
    pub guard: Arc<Guard>,
    pub allowed_clients: Vec<IpNet>,
    pub password: String,
    pub require_auth: bool,
    pub require_policy: bool,
    pub dial_timeout: Duration,
    pub dial_attempts: usize,
    pub idle_timeout: Duration,
}

/// Failure returned by [`ProxyDeps::parse_policy`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParsePolicyError {
    /// Username contained syntactically invalid or conflicting directives.
    Invalid(String),
    /// `require_policy` is enabled and no selection directives were supplied.
    Required,
}

impl std::fmt::Display for ParsePolicyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid(msg) => f.write_str(msg),
            Self::Required => f.write_str(
                "no selection policy supplied: put the directives in the proxy username and give a non-empty password, e.g. \"cc=jp:x\" (or \"any=1:x\")",
            ),
        }
    }
}

impl ProxyDeps {
    pub fn check_client(&self, peer: SocketAddr) -> Result<(), &'static str> {
        if self.allowed_clients.is_empty() {
            return Ok(());
        }
        let ip = netguard::unmap_ip(peer.ip());
        for net in &self.allowed_clients {
            if net.contains(&ip) {
                return Ok(());
            }
        }
        Err("client address is not allowed")
    }

    pub fn password_ok(&self, presented: &str) -> bool {
        if self.password.is_empty() {
            return true;
        }
        bool::from(presented.as_bytes().ct_eq(self.password.as_bytes()))
    }

    pub fn parse_policy(&self, username: &str) -> Result<Policy, ParsePolicyError> {
        let pol = Policy::parse(username).map_err(|e| ParsePolicyError::Invalid(e.to_string()))?;
        if self.require_policy && pol.is_zero() {
            return Err(ParsePolicyError::Required);
        }
        Ok(pol)
    }

    /// Acquires a lease and dials `(host, port)` through the pool with retry on
    /// transient dial failures (blaming entry or exit slots accurately).
    pub async fn connect_upstream(
        &self,
        pol: &Policy,
        host: &str,
        port: u16,
    ) -> Result<(Lease, DialedConn), UpstreamError> {
        let started = Instant::now();
        let req_cc = requested_country(pol);

        if let Err(err) = self
            .guard
            .check_port(port)
            .and_then(|_| self.guard.check_host(host))
        {
            self.pool.observe_request(RequestObservation {
                result: RequestResult::UpstreamFailure,
                requested_country: req_cc,
                selected_country: None,
                entry: None,
                has_lease: false,
                duration: started.elapsed(),
                timeout_phase: TimeoutPhase::Unknown,
            });
            return Err(UpstreamError::Guard(err));
        }

        let attempts = self.dial_attempts.max(1);
        let mut last_err: Option<UpstreamError> = None;
        let mut avoid_entries: HashSet<String> = HashSet::new();

        for attempt in 0..attempts {
            let acq_start = Instant::now();
            let lease = match self
                .pool
                .acquire_avoiding_entries(pol, host, &avoid_entries)
                .await
            {
                Ok(l) => l,
                Err(err) => {
                    let result = result_for_pool_error(&err);
                    tracing::warn!(
                        result = result.as_str(),
                        policy = %pol.log_string(),
                        elapsed_ms = started.elapsed().as_millis() as u64,
                        "proxy acquisition failed"
                    );
                    self.pool.observe_request(RequestObservation {
                        result,
                        requested_country: req_cc,
                        selected_country: None,
                        entry: None,
                        has_lease: false,
                        duration: started.elapsed(),
                        timeout_phase: TimeoutPhase::Acquire,
                    });
                    return Err(UpstreamError::Pool(err));
                }
            };

            let dial_res = lease.dial(host, port, self.dial_timeout).await;
            match dial_res {
                Ok(conn) => {
                    // Verify resolved destination IP when not chained through an upstream proxy/Tor.
                    if !lease.chained
                        && let Err(gerr) = self.guard.check_resolved(conn.peer_addr)
                    {
                        self.pool.observe_request(RequestObservation {
                            result: RequestResult::UpstreamFailure,
                            requested_country: req_cc,
                            selected_country: Some(lease.selected_country.clone()),
                            entry: (!lease.entry_id.is_empty()).then(|| lease.entry_id.clone()),
                            has_lease: true,
                            duration: started.elapsed(),
                            timeout_phase: TimeoutPhase::Unknown,
                        });
                        lease.release();
                        return Err(UpstreamError::Guard(gerr));
                    }

                    self.pool.note_dial_success(&lease);
                    self.pool.observe_request(RequestObservation {
                        result: RequestResult::Success,
                        requested_country: req_cc,
                        selected_country: Some(lease.selected_country.clone()),
                        entry: (!lease.entry_id.is_empty()).then(|| lease.entry_id.clone()),
                        has_lease: true,
                        duration: started.elapsed(),
                        timeout_phase: TimeoutPhase::Unknown,
                    });
                    return Ok((lease, conn));
                }
                Err(io_err) => {
                    let is_timeout = io_err.kind() == io::ErrorKind::TimedOut;
                    let is_entry_error = lease.slot.kind == Kind::RelaySocks
                        && !lease.entry_id.is_empty()
                        && !crate::pool::proved_entry_alive(&io_err);
                    self.pool.note_dial_failure(&lease, &io_err);
                    if is_entry_error {
                        avoid_entries.insert(lease.entry_id.clone());
                    }
                    let slot_id = lease.slot.id.clone();
                    let entry_id = lease.entry_id.clone();
                    let selected_cc = lease.selected_country.clone();
                    let entry_opt = (!entry_id.is_empty()).then(|| entry_id.clone());
                    lease.release();

                    let can_retry = if attempt + 1 >= attempts {
                        false
                    } else if !pol.slot.is_empty() {
                        is_entry_error
                            && self.pool.can_retry_pinned_slot_entry(
                                &slot_id,
                                pol,
                                host,
                                &avoid_entries,
                            )
                    } else {
                        is_entry_error
                            || pol.session.is_empty()
                            || !self
                                .pool
                                .session_still_bound_to(&pol.session, &slot_id, pol, host)
                    };

                    if !can_retry {
                        let final_result = if is_timeout {
                            RequestResult::Timeout
                        } else {
                            RequestResult::DialFailure
                        };
                        tracing::warn!(
                            result = final_result.as_str(),
                            attempt = attempt + 1,
                            policy = %pol.log_string(),
                            slot = %slot_id,
                            entry = %entry_id,
                            elapsed_ms = started.elapsed().as_millis() as u64,
                            error_kind = ?io_err.kind(),
                            "upstream dial failed"
                        );
                        self.pool.observe_request(RequestObservation {
                            result: final_result,
                            requested_country: req_cc,
                            selected_country: Some(selected_cc),
                            entry: entry_opt,
                            has_lease: true,
                            duration: started.elapsed(),
                            timeout_phase: if is_timeout {
                                TimeoutPhase::Upstream
                            } else {
                                TimeoutPhase::Unknown
                            },
                        });
                        return Err(UpstreamError::Dial(io_err));
                    }
                    tracing::debug!(
                        attempt = attempt + 1,
                        policy = %pol.log_string(),
                        slot = %slot_id,
                        entry = %entry_id,
                        elapsed_ms = acq_start.elapsed().as_millis() as u64,
                        error_kind = ?io_err.kind(),
                        "upstream dial attempt failed; retrying"
                    );
                    last_err = Some(UpstreamError::Dial(io_err));
                }
            }
        }

        Err(last_err.unwrap_or_else(|| {
            UpstreamError::Dial(io::Error::other("upstream dial attempts exhausted"))
        }))
    }
}

/// Unified upstream connection setup error mapped into SOCKS5 reply codes and
/// HTTP status codes in one place.
#[derive(Debug)]
pub enum UpstreamError {
    Guard(GuardError),
    Pool(PoolError),
    Dial(io::Error),
}

impl UpstreamError {
    /// RFC 1928 SOCKS5 reply code.
    pub fn socks5_reply_code(&self) -> u8 {
        match self {
            UpstreamError::Guard(_) => 0x02, // connection not allowed by ruleset
            UpstreamError::Pool(PoolError::NoCandidate | PoolError::Policy(_)) => 0x02,
            UpstreamError::Pool(
                PoolError::Busy
                | PoolError::Capacity
                | PoolError::TunnelBudget
                | PoolError::Exhausted
                | PoolError::BatchFull
                | PoolError::SessionFull,
            ) => 0x01, // general SOCKS server failure
            UpstreamError::Pool(_) => 0x01,
            UpstreamError::Dial(e) => match e.kind() {
                io::ErrorKind::PermissionDenied => 0x02,
                io::ErrorKind::ConnectionRefused => 0x05,
                io::ErrorKind::TimedOut => 0x06,
                io::ErrorKind::HostUnreachable | io::ErrorKind::NotFound => 0x04,
                io::ErrorKind::NetworkUnreachable => 0x03,
                _ => 0x01,
            },
        }
    }

    /// HTTP status code and generic safe body (never leaking destination/internal errors).
    pub fn http_status(&self) -> (u16, &'static str) {
        match self {
            UpstreamError::Guard(_) => (403, "destination denied by policy"),
            UpstreamError::Pool(PoolError::Policy(_) | PoolError::InvalidInput(_)) => {
                (400, "invalid egress policy")
            }
            UpstreamError::Pool(PoolError::NoCandidate) => (409, "no matching egress slot"),
            UpstreamError::Pool(PoolError::BatchFull) => {
                (409, "unique-IP batch exhausted all known matching exits")
            }
            UpstreamError::Pool(PoolError::Exhausted) => {
                (502, "all matching egress slots temporarily unavailable")
            }
            UpstreamError::Pool(
                PoolError::Busy
                | PoolError::Capacity
                | PoolError::TunnelBudget
                | PoolError::SessionFull,
            ) => (503, "egress pool temporarily busy"),
            UpstreamError::Pool(_) => (502, "egress pool error"),
            UpstreamError::Dial(e) if e.kind() == io::ErrorKind::TimedOut => {
                (504, "upstream gateway timeout")
            }
            UpstreamError::Dial(_) => (502, "upstream dial failed"),
        }
    }
}

fn result_for_pool_error(err: &PoolError) -> RequestResult {
    match err {
        PoolError::NoCandidate | PoolError::Policy(_) => RequestResult::NoCandidate,
        PoolError::Busy | PoolError::Capacity | PoolError::TunnelBudget => RequestResult::Busy,
        PoolError::Exhausted => RequestResult::Exhausted,
        PoolError::BatchFull => RequestResult::BatchFull,
        PoolError::SessionFull => RequestResult::SessionFull,
        _ => RequestResult::UpstreamFailure,
    }
}

fn requested_country(pol: &Policy) -> String {
    if pol.countries.len() == 1 {
        pol.countries[0].clone()
    } else {
        "any".to_string()
    }
}

/// Resolves once `stream` reports peer close (FIN/EOF) or socket error (RST)
/// while an upstream dial is still in flight.
///
/// Uses non-destructive `MSG_PEEK` so any pipelined client bytes stay untouched
/// in the kernel receive buffer; if pipelined data is already present, parks
/// silently without spinning so pipelined protocols work unchanged.
pub(crate) async fn wait_client_disconnect(stream: &TcpStream) {
    let mut buf = [0u8; 1];
    match stream.peek(&mut buf).await {
        Ok(0) | Err(_) => {}
        Ok(_) => std::future::pending::<()>().await,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CopyEnd {
    Eof,
    IdleTimeout,
    Error,
}

fn effective_idle(
    base: Duration,
    peer_end: Option<CopyEnd>,
    peer_eof_idle: Option<Duration>,
    peer_err_idle: Option<Duration>,
) -> Duration {
    let tightened = match peer_end {
        Some(CopyEnd::Eof) => peer_eof_idle,
        Some(CopyEnd::Error) => peer_err_idle,
        Some(CopyEnd::IdleTimeout) | None => None,
    };
    match tightened {
        Some(t) if !t.is_zero() => {
            if base.is_zero() {
                t
            } else {
                base.min(t)
            }
        }
        _ => base,
    }
}

/// Copies bidirectionally between `client` and `upstream` with an idle read
/// timeout and clean TCP half-close propagation. Returns `(sent_to_upstream,
/// received_from_upstream)`.
pub async fn relay_bidirectional<C, U>(client: C, upstream: U, idle_timeout: Duration) -> (u64, u64)
where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    let (c_read, c_write) = tokio::io::split(client);
    let (u_read, u_write) = tokio::io::split(upstream);
    relay_halves(
        c_read,
        c_write,
        u_read,
        u_write,
        idle_timeout,
        HALF_CLOSE_UPLINK_IDLE,
        ERROR_DRAIN_IDLE,
    )
    .await
}

/// Lock-free bidirectional relay between a client `TcpStream` and a `BoxedStream`
/// (`WgTcpStream`, `TcpStream`, or `DataStream`), avoiding `tokio::io::split`
/// bi-lock contention on both sides.
pub(crate) async fn relay_tcp_to_boxed(
    client: TcpStream,
    upstream: BoxedStream,
    idle_timeout: Duration,
) -> (u64, u64) {
    let (c_read, c_write) = client.into_split();
    let (u_read, u_write) = Pin::into_inner(upstream).split_boxed();
    relay_halves(
        c_read,
        c_write,
        u_read,
        u_write,
        idle_timeout,
        HALF_CLOSE_UPLINK_IDLE,
        ERROR_DRAIN_IDLE,
    )
    .await
}

async fn relay_halves<CR, CW, UR, UW>(
    mut c_read: CR,
    mut c_write: CW,
    mut u_read: UR,
    mut u_write: UW,
    idle_timeout: Duration,
    half_close_uplink_idle: Duration,
    error_drain_idle: Duration,
) -> (u64, u64)
where
    CR: AsyncRead + Unpin,
    CW: AsyncWrite + Unpin,
    UR: AsyncRead + Unpin,
    UW: AsyncWrite + Unpin,
{
    let (u2c_done_tx, mut u2c_done_rx) = tokio::sync::watch::channel(None);
    let (c2u_done_tx, mut c2u_done_rx) = tokio::sync::watch::channel(None);

    let c2u_eof_idle = (!idle_timeout.is_zero()).then(|| idle_timeout.min(half_close_uplink_idle));
    let err_idle = (!idle_timeout.is_zero()).then(|| idle_timeout.min(error_drain_idle));

    let c2u = copy_with_idle_coordinated(
        &mut c_read,
        &mut u_write,
        idle_timeout,
        c2u_eof_idle,
        err_idle,
        &mut u2c_done_rx,
        &c2u_done_tx,
    );
    let u2c = copy_with_idle_coordinated(
        &mut u_read,
        &mut c_write,
        idle_timeout,
        None,
        err_idle,
        &mut c2u_done_rx,
        &u2c_done_tx,
    );
    tokio::join!(c2u, u2c)
}

#[cfg(test)]
async fn copy_with_idle<R, W>(reader: &mut R, writer: &mut W, idle: Duration) -> u64
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let (_peer_tx, mut peer_rx) = tokio::sync::watch::channel(None);
    let (done_tx, _done_rx) = tokio::sync::watch::channel(None);
    copy_with_idle_coordinated(reader, writer, idle, None, None, &mut peer_rx, &done_tx).await
}

std::thread_local! {
    /// Per-worker-thread relay scratch buffer borrowed only during synchronous
    /// `poll_read` -> `poll_write` calls. Idle tunnels hold zero heap buffers
    /// regardless of whether they are `TcpStream`, `WgTcpStream`, or Tor
    /// `DataStream`, and active uncontended streams transfer with zero per-chunk
    /// heap allocation.
    static RELAY_SCRATCH: std::cell::RefCell<Box<[u8]>> =
        std::cell::RefCell::new(vec![0u8; RELAY_BUF_BYTES].into_boxed_slice());
}

fn with_relay_scratch<T>(f: impl FnOnce(&mut [u8]) -> T) -> T {
    RELAY_SCRATCH.with(|cell| match cell.try_borrow_mut() {
        Ok(mut guard) => f(&mut guard),
        Err(_) => {
            let mut fallback = vec![0u8; RELAY_BUF_BYTES];
            f(&mut fallback)
        }
    })
}

struct PendingWrite {
    buf: Vec<u8>,
    pos: usize,
}

enum RelayStep {
    Yield,
    Eof,
    ReaderErr,
    WriterErr,
}

fn compute_idle_deadline(
    last_activity: tokio::time::Instant,
    base_idle: Duration,
    tightened_at: Option<tokio::time::Instant>,
    cur_idle: Duration,
) -> Option<tokio::time::Instant> {
    if cur_idle.is_zero() {
        return None;
    }
    let candidate = match tightened_at {
        Some(t_peer) => last_activity.max(t_peer) + cur_idle,
        None => last_activity + cur_idle,
    };
    if !base_idle.is_zero() {
        Some(candidate.min(last_activity + base_idle))
    } else {
        Some(candidate)
    }
}

struct RelayCopyState {
    pending: Option<PendingWrite>,
    need_flush: bool,
    total: u64,
    last_activity: tokio::time::Instant,
    track_activity: bool,
}

impl RelayCopyState {
    fn poll_step<R, W>(
        &mut self,
        cx: &mut std::task::Context<'_>,
        reader: &mut R,
        writer: &mut W,
    ) -> std::task::Poll<RelayStep>
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        let mut moved_this_poll = 0usize;

        loop {
            // Drain any backpressured bytes before reading further from `reader`.
            while let Some(pw) = self.pending.as_mut() {
                match Pin::new(&mut *writer).poll_write(cx, &pw.buf[pw.pos..]) {
                    std::task::Poll::Ready(Ok(0)) => {
                        return std::task::Poll::Ready(RelayStep::WriterErr);
                    }
                    std::task::Poll::Ready(Ok(w)) => {
                        pw.pos += w;
                        self.total = self.total.saturating_add(w as u64);
                        moved_this_poll = moved_this_poll.saturating_add(w);
                        self.need_flush = true;
                        if pw.pos >= pw.buf.len() {
                            self.pending = None;
                            break;
                        }
                    }
                    std::task::Poll::Ready(Err(_)) => {
                        return std::task::Poll::Ready(RelayStep::WriterErr);
                    }
                    std::task::Poll::Pending => {
                        if self.track_activity && moved_this_poll > 0 {
                            self.last_activity = tokio::time::Instant::now();
                        }
                        return std::task::Poll::Pending;
                    }
                }
            }

            if moved_this_poll >= RELAY_POLL_BUDGET_BYTES {
                if self.track_activity {
                    self.last_activity = tokio::time::Instant::now();
                }
                return std::task::Poll::Ready(RelayStep::Yield);
            }

            enum ReadOutcome {
                Pending,
                Eof,
                ReadErr,
                WriteErr,
                Written(usize),
                Backpressured(usize),
            }

            let outcome = with_relay_scratch(|scratch| {
                let mut read_buf = tokio::io::ReadBuf::new(scratch);
                match Pin::new(&mut *reader).poll_read(cx, &mut read_buf) {
                    std::task::Poll::Pending => ReadOutcome::Pending,
                    std::task::Poll::Ready(Err(_)) => ReadOutcome::ReadErr,
                    std::task::Poll::Ready(Ok(())) => {
                        let n = read_buf.filled().len();
                        if n == 0 {
                            return ReadOutcome::Eof;
                        }
                        let mut written = 0usize;
                        while written < n {
                            match Pin::new(&mut *writer).poll_write(cx, &scratch[written..n]) {
                                std::task::Poll::Ready(Ok(0)) => return ReadOutcome::WriteErr,
                                std::task::Poll::Ready(Ok(w)) => {
                                    written += w;
                                }
                                std::task::Poll::Ready(Err(_)) => return ReadOutcome::WriteErr,
                                std::task::Poll::Pending => {
                                    self.pending = Some(PendingWrite {
                                        buf: scratch[written..n].to_vec(),
                                        pos: 0,
                                    });
                                    return ReadOutcome::Backpressured(written);
                                }
                            }
                        }
                        ReadOutcome::Written(written)
                    }
                }
            });

            match outcome {
                ReadOutcome::Pending => {
                    if self.need_flush {
                        match Pin::new(&mut *writer).poll_flush(cx) {
                            std::task::Poll::Ready(Ok(())) => {
                                self.need_flush = false;
                            }
                            std::task::Poll::Ready(Err(_)) => {
                                return std::task::Poll::Ready(RelayStep::WriterErr);
                            }
                            std::task::Poll::Pending => {}
                        }
                    }
                    if self.track_activity && moved_this_poll > 0 {
                        self.last_activity = tokio::time::Instant::now();
                    }
                    return std::task::Poll::Pending;
                }
                ReadOutcome::Eof => return std::task::Poll::Ready(RelayStep::Eof),
                ReadOutcome::ReadErr => return std::task::Poll::Ready(RelayStep::ReaderErr),
                ReadOutcome::WriteErr => return std::task::Poll::Ready(RelayStep::WriterErr),
                ReadOutcome::Written(w) => {
                    self.total = self.total.saturating_add(w as u64);
                    moved_this_poll = moved_this_poll.saturating_add(w);
                    self.need_flush = true;
                }
                ReadOutcome::Backpressured(w) => {
                    if w > 0 {
                        self.total = self.total.saturating_add(w as u64);
                        self.need_flush = true;
                    }
                    if self.track_activity {
                        self.last_activity = tokio::time::Instant::now();
                    }
                    return std::task::Poll::Pending;
                }
            }
        }
    }
}

async fn copy_with_idle_coordinated<R, W>(
    reader: &mut R,
    writer: &mut W,
    idle: Duration,
    peer_eof_idle: Option<Duration>,
    peer_err_idle: Option<Duration>,
    peer_done: &mut tokio::sync::watch::Receiver<Option<CopyEnd>>,
    done_tx: &tokio::sync::watch::Sender<Option<CopyEnd>>,
) -> u64
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut writer_ok = true;
    let mut peer_end: Option<CopyEnd> = *peer_done.borrow_and_update();
    let mut peer_watch_active =
        peer_end.is_none() && (peer_eof_idle.is_some() || peer_err_idle.is_some());
    let mut cur_idle = effective_idle(idle, peer_end, peer_eof_idle, peer_err_idle);
    let now_init = tokio::time::Instant::now();
    let mut tightened_at =
        (peer_end.is_some() && !cur_idle.is_zero() && (idle.is_zero() || cur_idle < idle))
            .then_some(now_init);

    let initial_deadline = compute_idle_deadline(now_init, idle, tightened_at, cur_idle);
    let mut state = RelayCopyState {
        pending: None,
        need_flush: false,
        total: 0,
        last_activity: now_init,
        track_activity: initial_deadline.is_some(),
    };

    let end_reason = if let Some(initial_deadline) = initial_deadline {
        let sleep = tokio::time::sleep_until(initial_deadline);
        tokio::pin!(sleep);

        loop {
            if peer_watch_active {
                let next_peer = *peer_done.borrow_and_update();
                if next_peer.is_some() {
                    peer_end = next_peer;
                    peer_watch_active = false;
                    cur_idle = effective_idle(idle, peer_end, peer_eof_idle, peer_err_idle);
                    if !cur_idle.is_zero() && (idle.is_zero() || cur_idle < idle) {
                        tightened_at = Some(tokio::time::Instant::now());
                    }
                    if let Some(deadline) =
                        compute_idle_deadline(state.last_activity, idle, tightened_at, cur_idle)
                        && deadline < sleep.deadline()
                    {
                        sleep.as_mut().reset(deadline);
                    }
                }
            }

            let step_fut = std::future::poll_fn(|cx| state.poll_step(cx, reader, writer));

            let step = if peer_watch_active {
                tokio::select! {
                    biased;
                    s = step_fut => Some(s),
                    changed = peer_done.changed() => {
                        if changed.is_ok() {
                            peer_end = *peer_done.borrow_and_update();
                        }
                        peer_watch_active = false;
                        cur_idle = effective_idle(idle, peer_end, peer_eof_idle, peer_err_idle);
                        if peer_end.is_some()
                            && !cur_idle.is_zero()
                            && (idle.is_zero() || cur_idle < idle)
                        {
                            tightened_at = Some(tokio::time::Instant::now());
                        }
                        if let Some(deadline) = compute_idle_deadline(
                            state.last_activity,
                            idle,
                            tightened_at,
                            cur_idle,
                        ) && deadline < sleep.deadline()
                        {
                            sleep.as_mut().reset(deadline);
                        }
                        continue;
                    }
                    () = &mut sleep => None,
                }
            } else {
                tokio::select! {
                    biased;
                    s = step_fut => Some(s),
                    () = &mut sleep => None,
                }
            };

            match step {
                Some(RelayStep::Yield) => {
                    tokio::task::yield_now().await;
                }
                Some(RelayStep::Eof) => break CopyEnd::Eof,
                Some(RelayStep::ReaderErr) => break CopyEnd::Error,
                Some(RelayStep::WriterErr) => {
                    writer_ok = false;
                    break CopyEnd::Error;
                }
                None => {
                    let now = tokio::time::Instant::now();
                    if let Some(deadline) =
                        compute_idle_deadline(state.last_activity, idle, tightened_at, cur_idle)
                        && now < deadline
                    {
                        sleep.as_mut().reset(deadline);
                    } else {
                        if state.pending.is_some() {
                            writer_ok = false;
                        }
                        break CopyEnd::IdleTimeout;
                    }
                }
            }
        }
    } else {
        loop {
            let step = std::future::poll_fn(|cx| state.poll_step(cx, reader, writer)).await;

            match step {
                RelayStep::Yield => {
                    tokio::task::yield_now().await;
                }
                RelayStep::Eof => break CopyEnd::Eof,
                RelayStep::ReaderErr => break CopyEnd::Error,
                RelayStep::WriterErr => {
                    writer_ok = false;
                    break CopyEnd::Error;
                }
            }
        }
    };

    state.pending = None;
    if writer_ok {
        let finish_idle = effective_idle(idle, peer_end, peer_eof_idle, peer_err_idle);
        let finish = async {
            if state.need_flush {
                let _ = writer.flush().await;
            }
            let _ = writer.shutdown().await;
        };
        if !finish_idle.is_zero() {
            let _ = tokio::time::timeout(finish_idle, finish).await;
        } else {
            finish.await;
        }
    }
    let _ = done_tx.send(Some(end_reason));
    state.total
}

/// Logs a redacted operational summary when a proxied session finishes.
/// Never logs client IP, destination host/IP, excluded IPs, or health scope.
pub(crate) fn log_session_finished(
    proto: &'static str,
    lease: &Lease,
    pol: &Policy,
    sent: u64,
    received: u64,
    duration: Duration,
) {
    tracing::debug!(
        proto,
        slot = %lease.slot.id,
        provider = %lease.slot.provider,
        egress_ip_measured = lease.public_ip.is_some(),
        policy = %pol.log_string(),
        sent,
        received,
        duration_ms = duration.as_millis() as u64,
        "session finished"
    );
}

/// Checks whether a header value is free of CR/LF and control characters so
/// hand-serialized HTTP `CONNECT` headers can never cause response splitting.
pub fn valid_header_value(val: &str) -> bool {
    !val.is_empty() && val.bytes().all(|b| b == b'\t' || (0x20..0x7f).contains(&b))
}

/// Formats an optional `SocketAddr` into a safe SOCKS5 bind IP+port pair.
pub(crate) fn bind_addr_or_zero(addr: Option<SocketAddr>) -> (IpAddr, u16) {
    match addr {
        Some(sa) => (netguard::unmap_ip(sa.ip()), sa.port()),
        None => (IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 0),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::pin::Pin;
    use std::task::{Context, Poll};

    struct StalledWriter;

    impl AsyncWrite for StalledWriter {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Pending
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Pending
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }

    #[test]
    fn http_status_maps_pool_errors_correctly() {
        assert_eq!(
            UpstreamError::Pool(PoolError::NoCandidate).http_status().0,
            409
        );
        assert_eq!(
            UpstreamError::Pool(PoolError::BatchFull).http_status().0,
            409
        );
        assert_eq!(
            UpstreamError::Pool(PoolError::Exhausted).http_status().0,
            502
        );
        assert_eq!(UpstreamError::Pool(PoolError::Busy).http_status().0, 503);
        assert_eq!(
            UpstreamError::Pool(PoolError::Capacity).http_status().0,
            503
        );
        assert_eq!(
            UpstreamError::Pool(PoolError::TunnelBudget).http_status().0,
            503
        );
        assert_eq!(
            UpstreamError::Pool(PoolError::SessionFull).http_status().0,
            503
        );
    }

    #[test]
    fn result_for_pool_error_splits_capacity_from_policy_exhaustion() {
        assert_eq!(result_for_pool_error(&PoolError::Busy), RequestResult::Busy);
        assert_eq!(
            result_for_pool_error(&PoolError::Capacity),
            RequestResult::Busy
        );
        assert_eq!(
            result_for_pool_error(&PoolError::TunnelBudget),
            RequestResult::Busy
        );
        assert_eq!(
            result_for_pool_error(&PoolError::Exhausted),
            RequestResult::Exhausted
        );
        assert_eq!(
            result_for_pool_error(&PoolError::BatchFull),
            RequestResult::BatchFull
        );
        assert_eq!(
            result_for_pool_error(&PoolError::SessionFull),
            RequestResult::SessionFull
        );
        assert_eq!(
            result_for_pool_error(&PoolError::NoCandidate),
            RequestResult::NoCandidate
        );
    }

    #[tokio::test]
    async fn copy_with_idle_times_out_on_stalled_writer() {
        let mut reader = io::Cursor::new(vec![b'x'; 1024]);
        let mut writer = StalledWriter;
        let started = Instant::now();
        let copied = copy_with_idle(&mut reader, &mut writer, Duration::from_millis(40)).await;
        assert_eq!(copied, 0);
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[tokio::test]
    async fn relay_reclaims_idle_half_closed_uplink_after_upstream_eof() {
        use tokio::io::AsyncReadExt;

        let (mut client_peer, client_proxy) = tokio::io::duplex(1024);
        let (upstream_proxy, mut upstream_peer) = tokio::io::duplex(1024);

        let (c_read, c_write) = tokio::io::split(client_proxy);
        let (u_read, u_write) = tokio::io::split(upstream_proxy);

        let relay_task = tokio::spawn(async move {
            relay_halves(
                c_read,
                c_write,
                u_read,
                u_write,
                Duration::from_secs(30),
                Duration::from_millis(60),
                Duration::from_millis(40),
            )
            .await
        });

        // Upstream writes a response and closes (simulating origin keep-alive FIN).
        upstream_peer.write_all(b"hello").await.unwrap();
        upstream_peer.shutdown().await.unwrap();

        // Client reads the response + EOF, but leaves its write half open (pooled idle socket).
        let mut got = Vec::new();
        client_peer.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"hello");

        let started = Instant::now();
        let (sent, received) = relay_task.await.unwrap();
        assert_eq!(sent, 0);
        assert_eq!(received, 5);
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "relay should reclaim idle half-closed uplink promptly instead of waiting 30s"
        );
        // Keep client_peer alive until after relay finishes to prove client never closed.
        drop(client_peer);
    }

    #[tokio::test]
    async fn relay_allows_active_client_upload_after_upstream_eof() {
        use tokio::io::AsyncReadExt;

        let (mut client_peer, client_proxy) = tokio::io::duplex(1024);
        let (upstream_proxy, mut upstream_peer) = tokio::io::duplex(1024);

        let (c_read, c_write) = tokio::io::split(client_proxy);
        let (u_read, u_write) = tokio::io::split(upstream_proxy);

        let relay_task = tokio::spawn(async move {
            relay_halves(
                c_read,
                c_write,
                u_read,
                u_write,
                Duration::from_secs(30),
                Duration::from_millis(120),
                Duration::from_millis(40),
            )
            .await
        });

        // Upstream closes its write half early.
        upstream_peer.shutdown().await.unwrap();
        let mut eof_buf = [0u8; 8];
        assert_eq!(client_peer.read(&mut eof_buf).await.unwrap(), 0);

        // Client keeps actively uploading chunks spaced < 120ms apart (total 200ms > 120ms).
        for chunk in [b"aa", b"bb", b"cc", b"dd", b"ee"] {
            tokio::time::sleep(Duration::from_millis(40)).await;
            client_peer.write_all(chunk).await.unwrap();
        }
        client_peer.shutdown().await.unwrap();

        let mut uploaded = Vec::new();
        upstream_peer.read_to_end(&mut uploaded).await.unwrap();
        let (sent, received) = relay_task.await.unwrap();
        assert_eq!(uploaded, b"aabbccddee");
        assert_eq!(sent, 10);
        assert_eq!(received, 0);
    }

    #[tokio::test]
    async fn relay_preserves_full_idle_timeout_after_client_half_close() {
        use tokio::io::AsyncReadExt;

        let (mut client_peer, client_proxy) = tokio::io::duplex(1024);
        let (upstream_proxy, mut upstream_peer) = tokio::io::duplex(1024);

        let (c_read, c_write) = tokio::io::split(client_proxy);
        let (u_read, u_write) = tokio::io::split(upstream_proxy);

        let relay_task = tokio::spawn(async move {
            relay_halves(
                c_read,
                c_write,
                u_read,
                u_write,
                Duration::from_secs(5),
                Duration::from_millis(50),
                Duration::from_millis(40),
            )
            .await
        });

        // Client sends request and half-closes (HTTP/1.0 / nc pattern).
        client_peer.write_all(b"REQ").await.unwrap();
        client_peer.shutdown().await.unwrap();

        let mut req = Vec::new();
        upstream_peer.read_to_end(&mut req).await.unwrap();
        assert_eq!(req, b"REQ");

        // Upstream takes longer than half_close_uplink_idle (180ms > 50ms) to respond.
        tokio::time::sleep(Duration::from_millis(180)).await;
        upstream_peer.write_all(b"RESP").await.unwrap();
        upstream_peer.shutdown().await.unwrap();

        let mut resp = Vec::new();
        client_peer.read_to_end(&mut resp).await.unwrap();
        let (sent, received) = relay_task.await.unwrap();
        assert_eq!(resp, b"RESP");
        assert_eq!(sent, 3);
        assert_eq!(received, 4);
    }

    #[tokio::test]
    async fn relay_zero_idle_timeout_does_not_force_half_close_timeout() {
        use tokio::io::AsyncReadExt;

        let (mut client_peer, client_proxy) = tokio::io::duplex(1024);
        let (upstream_proxy, mut upstream_peer) = tokio::io::duplex(1024);

        let (c_read, c_write) = tokio::io::split(client_proxy);
        let (u_read, u_write) = tokio::io::split(upstream_proxy);

        let relay_task = tokio::spawn(async move {
            relay_halves(
                c_read,
                c_write,
                u_read,
                u_write,
                Duration::ZERO,
                Duration::from_millis(30),
                Duration::from_millis(30),
            )
            .await
        });

        upstream_peer.shutdown().await.unwrap();
        let mut eof_buf = [0u8; 8];
        assert_eq!(client_peer.read(&mut eof_buf).await.unwrap(), 0);

        // Sleep longer than half_close_uplink_idle; relay must still accept client data.
        tokio::time::sleep(Duration::from_millis(100)).await;
        client_peer.write_all(b"late").await.unwrap();
        client_peer.shutdown().await.unwrap();

        let mut uploaded = Vec::new();
        upstream_peer.read_to_end(&mut uploaded).await.unwrap();
        let (sent, received) = relay_task.await.unwrap();
        assert_eq!(uploaded, b"late");
        assert_eq!(sent, 4);
        assert_eq!(received, 0);
    }

    #[tokio::test]
    async fn relay_drains_and_exits_promptly_after_peer_error() {
        use tokio::io::AsyncReadExt;

        struct ErrorOnceReader;
        impl AsyncRead for ErrorOnceReader {
            fn poll_read(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                _buf: &mut tokio::io::ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "peer reset",
                )))
            }
        }

        let (mut client_peer, client_proxy) = tokio::io::duplex(1024);
        let (_c_read_unused, c_write) = tokio::io::split(client_proxy);
        let (upstream_proxy, mut upstream_peer) = tokio::io::duplex(1024);
        let (u_read, u_write) = tokio::io::split(upstream_proxy);

        // Pre-buffer bytes from upstream before client read errors.
        upstream_peer.write_all(b"alert").await.unwrap();

        let started = Instant::now();
        let relay_task = tokio::spawn(async move {
            relay_halves(
                ErrorOnceReader,
                c_write,
                u_read,
                u_write,
                Duration::from_secs(30),
                Duration::from_millis(200),
                Duration::from_millis(60),
            )
            .await
        });

        let mut got = Vec::new();
        client_peer.read_to_end(&mut got).await.unwrap();
        let (sent, received) = relay_task.await.unwrap();
        assert_eq!(got, b"alert");
        assert_eq!(sent, 0);
        assert_eq!(received, 5);
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "relay should exit within error drain grace instead of waiting 30s"
        );
        drop(upstream_peer);
    }

    #[tokio::test]
    async fn relay_handles_partial_write_backpressure_and_releases_pending_buffer() {
        struct ChunkedSlowWriter {
            received: Vec<u8>,
            max_chunk: usize,
            stall_next: bool,
        }

        impl AsyncWrite for ChunkedSlowWriter {
            fn poll_write(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                if self.stall_next {
                    self.stall_next = false;
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                let take = buf.len().min(self.max_chunk);
                self.received.extend_from_slice(&buf[..take]);
                self.stall_next = true;
                Poll::Ready(Ok(take))
            }

            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let payload: Vec<u8> = (0..(96 * 1024 + 137)).map(|i| (i % 251) as u8).collect();
        let mut reader = io::Cursor::new(payload.clone());
        let mut writer = ChunkedSlowWriter {
            received: Vec::new(),
            max_chunk: 777,
            stall_next: true,
        };
        let copied = copy_with_idle(&mut reader, &mut writer, Duration::from_secs(5)).await;
        assert_eq!(copied, payload.len() as u64);
        assert_eq!(writer.received, payload);
    }

    #[tokio::test]
    async fn relay_treats_write_zero_as_writer_error_without_spinning() {
        struct WriteZeroWriter;

        impl AsyncWrite for WriteZeroWriter {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                _buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                Poll::Ready(Ok(0))
            }

            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let mut reader = io::Cursor::new(vec![b'z'; 4096]);
        let mut writer = WriteZeroWriter;
        let (_peer_tx, mut peer_rx) = tokio::sync::watch::channel(None);
        let (done_tx, done_rx) = tokio::sync::watch::channel(None);
        let copied = tokio::time::timeout(
            Duration::from_secs(2),
            copy_with_idle_coordinated(
                &mut reader,
                &mut writer,
                Duration::from_secs(5),
                None,
                None,
                &mut peer_rx,
                &done_tx,
            ),
        )
        .await
        .expect("WriteZero must terminate immediately without spinning");
        assert_eq!(copied, 0);
        assert_eq!(*done_rx.borrow(), Some(CopyEnd::Error));
    }

    #[tokio::test]
    async fn relay_coarse_idle_timer_rearms_across_activity_and_times_out_when_quiet() {
        use tokio::io::AsyncReadExt;

        let (mut client_peer, client_proxy) = tokio::io::duplex(4096);
        let (upstream_proxy, mut upstream_peer) = tokio::io::duplex(4096);

        let relay_task = tokio::spawn(async move {
            relay_bidirectional(client_proxy, upstream_proxy, Duration::from_millis(80)).await
        });

        let drain_task = tokio::spawn(async move {
            let mut got = Vec::new();
            upstream_peer.read_to_end(&mut got).await.unwrap();
            got
        });

        // Stream chunks spaced 30ms apart across 210ms (> 2.5x the 80ms idle timeout).
        // The coarse timer must re-arm on wake rather than closing prematurely.
        for _ in 0..7 {
            tokio::time::sleep(Duration::from_millis(30)).await;
            client_peer.write_all(b"ping").await.unwrap();
        }

        // Now go quiet without closing; relay must time out promptly (~80ms).
        let quiet_started = Instant::now();
        let (sent, received) = tokio::time::timeout(Duration::from_secs(2), relay_task)
            .await
            .expect("coarse idle timer must fire once traffic stops")
            .unwrap();
        let quiet_elapsed = quiet_started.elapsed();
        assert_eq!(sent, 28);
        assert_eq!(received, 0);
        assert!(
            quiet_elapsed >= Duration::from_millis(40) && quiet_elapsed < Duration::from_secs(1),
            "unexpected quiet timeout elapsed: {quiet_elapsed:?}"
        );

        let got = drain_task.await.unwrap();
        assert_eq!(got, b"ping".repeat(7));
        drop(client_peer);
    }

    #[tokio::test]
    async fn relay_tcp_to_boxed_handles_large_bidirectional_stream_fairly() {
        use tokio::io::AsyncReadExt;
        use tokio::net::TcpListener;

        let client_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client_addr = client_listener.local_addr().unwrap();
        let upstream_addr = upstream_listener.local_addr().unwrap();

        let (c_peer_res, c_proxy_res, u_peer_res, u_proxy_res) = tokio::join!(
            TcpStream::connect(client_addr),
            client_listener.accept(),
            TcpStream::connect(upstream_addr),
            upstream_listener.accept(),
        );
        let (mut c_peer_r, mut c_peer_w) = c_peer_res.unwrap().into_split();
        let (c_proxy, _) = c_proxy_res.unwrap();
        let (mut u_peer_r, mut u_peer_w) = u_peer_res.unwrap().into_split();
        let (u_proxy, _) = u_proxy_res.unwrap();

        let relay_task = tokio::spawn(async move {
            relay_tcp_to_boxed(c_proxy, Box::pin(u_proxy), Duration::from_secs(10)).await
        });

        // 1.5 MiB each direction simultaneously (> 5x RELAY_POLL_BUDGET_BYTES).
        let up_payload: Vec<u8> = (0..(1536 * 1024)).map(|i| ((i * 7) % 251) as u8).collect();
        let down_payload: Vec<u8> = (0..(1536 * 1024)).map(|i| ((i * 13) % 241) as u8).collect();
        let up_send = up_payload.clone();
        let down_send = down_payload.clone();

        let t_up_w = tokio::spawn(async move {
            c_peer_w.write_all(&up_send).await.unwrap();
            c_peer_w.shutdown().await.unwrap();
        });
        let t_down_w = tokio::spawn(async move {
            u_peer_w.write_all(&down_send).await.unwrap();
            u_peer_w.shutdown().await.unwrap();
        });
        let t_up_r = tokio::spawn(async move {
            let mut got = Vec::with_capacity(1536 * 1024);
            u_peer_r.read_to_end(&mut got).await.unwrap();
            got
        });
        let t_down_r = tokio::spawn(async move {
            let mut got = Vec::with_capacity(1536 * 1024);
            c_peer_r.read_to_end(&mut got).await.unwrap();
            got
        });

        let (sent, received) = tokio::time::timeout(Duration::from_secs(10), relay_task)
            .await
            .expect("large bidirectional relay timed out")
            .unwrap();
        t_up_w.await.unwrap();
        t_down_w.await.unwrap();
        let got_up = t_up_r.await.unwrap();
        let got_down = t_down_r.await.unwrap();

        assert_eq!(sent, up_payload.len() as u64);
        assert_eq!(received, down_payload.len() as u64);
        assert_eq!(got_up, up_payload);
        assert_eq!(got_down, down_payload);
    }

    mod pinned_slot_retry_tests {
        use super::*;
        use crate::catalog::Slot;
        use crate::config::Socks5ProviderConfig;
        use crate::pool::PoolOptions;
        use crate::pool::inventory::SlotFilter;
        use crate::pool::spec::{
            DialFuture, Dialer, ExitSpec, specs_from_direct_socks, specs_from_exits,
        };
        use crate::socksdial::SocksDialError;
        use std::net::Ipv4Addr;
        use std::sync::Mutex;

        enum DialOutcome {
            Ok,
            EntryBrokenPipe,
            EntryTimeout,
            DestinationRefused,
            ConnectTimeout,
            RelayDnsNotFound,
        }

        struct RecordingDialer {
            label: String,
            log: Arc<Mutex<Vec<String>>>,
            outcome: DialOutcome,
        }

        impl Dialer for RecordingDialer {
            fn dial<'a>(
                &'a self,
                _host: &'a str,
                _port: u16,
                _timeout: Duration,
            ) -> DialFuture<'a> {
                let label = self.label.clone();
                let log = Arc::clone(&self.log);
                let err = match self.outcome {
                    DialOutcome::Ok => None,
                    DialOutcome::EntryBrokenPipe => Some(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "entry tunnel reset",
                    )),
                    DialOutcome::EntryTimeout => {
                        Some(io::Error::new(io::ErrorKind::TimedOut, "entry timed out"))
                    }
                    DialOutcome::DestinationRefused => Some(io::Error::other(
                        SocksDialError::DestinationRefused("connection refused".into()),
                    )),
                    DialOutcome::ConnectTimeout => Some(io::Error::new(
                        io::ErrorKind::TimedOut,
                        SocksDialError::ConnectTimeout,
                    )),
                    DialOutcome::RelayDnsNotFound => Some(io::Error::new(
                        io::ErrorKind::NotFound,
                        crate::wgtunnel::InTunnelDnsNotFound::new("in-tunnel DNS lookup failed"),
                    )),
                };
                Box::pin(async move {
                    log.lock().unwrap().push(label);
                    if let Some(e) = err {
                        return Err(e);
                    }
                    let (a, _b) = tokio::io::duplex(1024);
                    Ok(DialedConn {
                        stream: Box::pin(a),
                        peer_addr: None,
                        local_addr: None,
                    })
                })
            }
        }

        fn dummy_entry(id: &str, cc: &str) -> Slot {
            Slot {
                id: id.into(),
                country: cc.into(),
                city: format!("{cc}-city"),
                private_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
                addresses: vec![IpAddr::V4(Ipv4Addr::new(10, 64, 0, 2))],
                dns: vec![IpAddr::V4(Ipv4Addr::new(10, 64, 0, 1))],
                mtu: 1420,
                peer_public_key: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=".into(),
                peer_preshared_key: None,
                endpoint: "198.51.100.1:51820".into(),
                allowed_ips: vec!["0.0.0.0/0".parse().unwrap()],
                device: String::new(),
                source: "test.conf".into(),
            }
        }

        fn jp_relay_specs() -> Vec<crate::pool::spec::Spec> {
            specs_from_exits(vec![
                ExitSpec {
                    id: "jp-tyo-wg-socks5-201".into(),
                    country: "jp".into(),
                    city: "tyo".into(),
                    provider: "mullvad".into(),
                    socks_addr: "10.124.0.1:1080".into(),
                },
                ExitSpec {
                    id: "jp-tyo-wg-socks5-202".into(),
                    country: "jp".into(),
                    city: "tyo".into(),
                    provider: "mullvad".into(),
                    socks_addr: "10.124.0.2:1080".into(),
                },
            ])
        }

        fn test_deps(pool: Pool, dial_attempts: usize) -> ProxyDeps {
            ProxyDeps {
                pool,
                guard: Arc::new(Guard::new(None, &[]).unwrap()),
                allowed_clients: Vec::new(),
                password: String::new(),
                require_auth: false,
                require_policy: false,
                dial_timeout: Duration::from_secs(2),
                dial_attempts,
                idle_timeout: Duration::from_secs(5),
            }
        }

        #[tokio::test]
        async fn pinned_relay_socks_slot_retries_over_alternate_entry_on_entry_failure() {
            let log = Arc::new(Mutex::new(Vec::new()));
            let log_clone = Arc::clone(&log);

            let opts = PoolOptions {
                rng_seed: Some(1),
                entry_explore_rate: 0.0,
                entry_dialer_factory: Some(Arc::new(move |entry| {
                    let outcome = if entry.id == "jp-tyo-wg-201" {
                        DialOutcome::EntryBrokenPipe
                    } else {
                        DialOutcome::Ok
                    };
                    Ok(Arc::new(RecordingDialer {
                        label: entry.id.clone(),
                        log: Arc::clone(&log_clone),
                        outcome,
                    }))
                })),
                ..PoolOptions::default()
            };

            let pool = Pool::new_with_specs(
                jp_relay_specs(),
                vec![
                    dummy_entry("jp-tyo-wg-201", "jp"),
                    dummy_entry("us-lax-wg-001", "us"),
                    dummy_entry("nl-ams-wg-004", "nl"),
                ],
                opts,
            )
            .unwrap();

            let deps = test_deps(pool.clone(), 3);
            let pol = Policy::parse("slot=jp-tyo-wg-socks5-201").unwrap();
            let (lease, _conn) = deps
                .connect_upstream(&pol, "example.com", 443)
                .await
                .expect("pinned relay-socks slot should succeed over alternate entry");

            assert_eq!(lease.slot.id, "jp-tyo-wg-socks5-201");
            assert_ne!(lease.entry_id, "jp-tyo-wg-201");
            let tried = log.lock().unwrap().clone();
            assert_eq!(tried.len(), 2);
            assert_eq!(tried[0], "jp-tyo-wg-201");
            assert_eq!(tried[1], lease.entry_id);

            // Failed entry blamed, pinned exit slot untouched.
            let jp_entry = pool
                .entries()
                .into_iter()
                .find(|e| e.id == "jp-tyo-wg-201")
                .unwrap();
            assert_eq!(jp_entry.failures, 1);
            let pinned_slot = pool
                .slots(&SlotFilter::default())
                .into_iter()
                .find(|s| s.id == "jp-tyo-wg-socks5-201")
                .unwrap();
            assert_eq!(pinned_slot.failures, 0);
            lease.release();
        }

        #[tokio::test]
        async fn pinned_relay_socks_slot_retries_through_multiple_failed_entries_to_third() {
            let log = Arc::new(Mutex::new(Vec::new()));
            let log_clone = Arc::clone(&log);

            let opts = PoolOptions {
                rng_seed: Some(2),
                entry_explore_rate: 0.0,
                entry_dialer_factory: Some(Arc::new(move |entry| {
                    let outcome = match entry.id.as_str() {
                        "jp-tyo-wg-201" => DialOutcome::EntryTimeout,
                        "us-lax-wg-001" => DialOutcome::EntryBrokenPipe,
                        _ => DialOutcome::Ok,
                    };
                    Ok(Arc::new(RecordingDialer {
                        label: entry.id.clone(),
                        log: Arc::clone(&log_clone),
                        outcome,
                    }))
                })),
                ..PoolOptions::default()
            };

            let pool = Pool::new_with_specs(
                jp_relay_specs(),
                vec![
                    dummy_entry("jp-tyo-wg-201", "jp"),
                    dummy_entry("us-lax-wg-001", "us"),
                    dummy_entry("nl-ams-wg-004", "nl"),
                ],
                opts,
            )
            .unwrap();

            let deps = test_deps(pool, 3);
            let pol = Policy::parse("slot=jp-tyo-wg-socks5-201").unwrap();
            let (lease, _conn) = deps
                .connect_upstream(&pol, "example.com", 443)
                .await
                .expect("should reach third healthy entry");

            assert_eq!(lease.slot.id, "jp-tyo-wg-socks5-201");
            assert_eq!(lease.entry_id, "nl-ams-wg-004");
            let tried = log.lock().unwrap().clone();
            assert_eq!(tried.len(), 3);
            let unique_entries: HashSet<_> = tried.iter().cloned().collect();
            assert_eq!(unique_entries.len(), 3);
            lease.release();
        }

        #[tokio::test]
        async fn pinned_relay_socks_slot_does_not_retry_on_destination_refused() {
            let log = Arc::new(Mutex::new(Vec::new()));
            let log_clone = Arc::clone(&log);

            let opts = PoolOptions {
                rng_seed: Some(3),
                entry_explore_rate: 0.0,
                entry_dialer_factory: Some(Arc::new(move |entry| {
                    let outcome = if entry.id == "jp-tyo-wg-201" {
                        DialOutcome::DestinationRefused
                    } else {
                        DialOutcome::Ok
                    };
                    Ok(Arc::new(RecordingDialer {
                        label: entry.id.clone(),
                        log: Arc::clone(&log_clone),
                        outcome,
                    }))
                })),
                ..PoolOptions::default()
            };

            let pool = Pool::new_with_specs(
                jp_relay_specs(),
                vec![
                    dummy_entry("jp-tyo-wg-201", "jp"),
                    dummy_entry("us-lax-wg-001", "us"),
                    dummy_entry("nl-ams-wg-004", "nl"),
                ],
                opts,
            )
            .unwrap();

            let deps = test_deps(pool.clone(), 3);
            let pol = Policy::parse("slot=jp-tyo-wg-socks5-201").unwrap();
            let err = deps
                .connect_upstream(&pol, "example.com", 443)
                .await
                .err()
                .expect("DestinationRefused must fail immediately without retry");
            assert!(matches!(err, UpstreamError::Dial(_)));

            let tried = log.lock().unwrap().clone();
            assert_eq!(tried, vec!["jp-tyo-wg-201".to_string()]);

            // DestinationRefused blames the exit slot, NOT the entry tunnel.
            let jp_entry = pool
                .entries()
                .into_iter()
                .find(|e| e.id == "jp-tyo-wg-201")
                .unwrap();
            assert_eq!(jp_entry.failures, 0);
            let pinned_slot = pool
                .slots(&SlotFilter::default())
                .into_iter()
                .find(|s| s.id == "jp-tyo-wg-socks5-201")
                .unwrap();
            assert_eq!(pinned_slot.failures, 1);
        }

        #[tokio::test]
        async fn pinned_relay_socks_slot_does_not_retry_without_alternate_healthy_entry() {
            let log = Arc::new(Mutex::new(Vec::new()));
            let log_clone = Arc::clone(&log);

            let opts = PoolOptions {
                rng_seed: Some(4),
                entry_explore_rate: 0.0,
                entry_dialer_factory: Some(Arc::new(move |entry| {
                    Ok(Arc::new(RecordingDialer {
                        label: entry.id.clone(),
                        log: Arc::clone(&log_clone),
                        outcome: DialOutcome::EntryBrokenPipe,
                    }))
                })),
                ..PoolOptions::default()
            };

            let pool = Pool::new_with_specs(
                jp_relay_specs(),
                vec![dummy_entry("jp-tyo-wg-201", "jp")],
                opts,
            )
            .unwrap();

            let deps = test_deps(pool, 3);
            let pol = Policy::parse("slot=jp-tyo-wg-socks5-201").unwrap();
            assert!(
                deps.connect_upstream(&pol, "example.com", 443)
                    .await
                    .is_err()
            );
            assert_eq!(
                *log.lock().unwrap(),
                vec!["jp-tyo-wg-201".to_string()],
                "should not retry the same failed entry when no alternate healthy entry exists"
            );
        }

        #[tokio::test]
        async fn sticky_session_fails_over_immediately_on_dead_relay_dns_without_penalizing_entry()
        {
            use std::sync::atomic::{AtomicUsize, Ordering};

            let log = Arc::new(Mutex::new(Vec::new()));
            let log_clone = Arc::clone(&log);
            let calls = Arc::new(AtomicUsize::new(0));
            let calls_clone = Arc::clone(&calls);

            let opts = PoolOptions {
                rng_seed: Some(7),
                entry_explore_rate: 0.0,
                failure_threshold: 3,
                failure_cooldown: Duration::from_secs(60),
                entry_dialer_factory: Some(Arc::new(move |entry| {
                    let n = calls_clone.fetch_add(1, Ordering::SeqCst);
                    let outcome = if n == 0 {
                        DialOutcome::RelayDnsNotFound
                    } else {
                        DialOutcome::Ok
                    };
                    Ok(Arc::new(RecordingDialer {
                        label: entry.id.clone(),
                        log: Arc::clone(&log_clone),
                        outcome,
                    }))
                })),
                ..PoolOptions::default()
            };

            let pool = Pool::new_with_specs(
                jp_relay_specs(),
                vec![
                    dummy_entry("jp-tyo-wg-201", "jp"),
                    dummy_entry("us-lax-wg-001", "us"),
                    dummy_entry("nl-ams-wg-004", "nl"),
                ],
                opts,
            )
            .unwrap();

            let deps = test_deps(pool.clone(), 3);
            let pol = Policy::parse("cc=jp;sess=sticky-nxdomain;ttl=10m").unwrap();
            let (lease, _conn) = deps
                .connect_upstream(&pol, "example.com", 443)
                .await
                .expect("sticky session should fail over to healthy exit on dead relay NXDOMAIN");

            // Both attempts used the SAME healthy local entry (no spurious entry failover).
            assert_eq!(
                *log.lock().unwrap(),
                vec!["jp-tyo-wg-201".to_string(), "jp-tyo-wg-201".to_string()]
            );
            let jp_entry = pool
                .entries()
                .into_iter()
                .find(|e| e.id == "jp-tyo-wg-201")
                .unwrap();
            assert_eq!(jp_entry.failures, 0);

            // Exactly one relay slot is disabled (the dead one) and the session
            // is now bound to the healthy alternate slot.
            let slots = pool.slots(&SlotFilter::default());
            let disabled: Vec<_> = slots
                .iter()
                .filter(|s| s.disabled_until.is_some())
                .collect();
            assert_eq!(disabled.len(), 1);
            assert_ne!(disabled[0].id, lease.slot.id);
            let sess = pool.session("sticky-nxdomain").unwrap();
            assert_eq!(sess.slot, lease.slot.id);
            lease.release();
        }

        #[tokio::test]
        async fn pinned_relay_socks_slot_fails_fast_on_dead_relay_dns_without_burning_entries() {
            let log = Arc::new(Mutex::new(Vec::new()));
            let log_clone = Arc::clone(&log);

            let opts = PoolOptions {
                rng_seed: Some(8),
                entry_explore_rate: 0.0,
                failure_threshold: 3,
                failure_cooldown: Duration::from_secs(60),
                entry_dialer_factory: Some(Arc::new(move |entry| {
                    Ok(Arc::new(RecordingDialer {
                        label: entry.id.clone(),
                        log: Arc::clone(&log_clone),
                        outcome: DialOutcome::RelayDnsNotFound,
                    }))
                })),
                ..PoolOptions::default()
            };

            let pool = Pool::new_with_specs(
                jp_relay_specs(),
                vec![
                    dummy_entry("jp-tyo-wg-201", "jp"),
                    dummy_entry("us-lax-wg-001", "us"),
                    dummy_entry("nl-ams-wg-004", "nl"),
                ],
                opts,
            )
            .unwrap();

            let deps = test_deps(pool.clone(), 3);
            let pol = Policy::parse("slot=jp-tyo-wg-socks5-201").unwrap();
            let err = deps
                .connect_upstream(&pol, "example.com", 443)
                .await
                .err()
                .expect("pinned dead relay should fail immediately");
            assert!(matches!(err, UpstreamError::Dial(_)));
            assert_eq!(
                *log.lock().unwrap(),
                vec!["jp-tyo-wg-201".to_string()],
                "must fail fast in 1 attempt instead of burning 3 healthy entries"
            );
            assert!(pool.entries().iter().all(|e| e.failures == 0));
            let pinned = pool
                .slots(&SlotFilter::default())
                .into_iter()
                .find(|s| s.id == "jp-tyo-wg-socks5-201")
                .unwrap();
            assert!(pinned.disabled_until.is_some());
        }

        #[tokio::test]
        async fn pinned_non_relay_socks_slot_does_not_retry() {
            let log = Arc::new(Mutex::new(Vec::new()));
            let log_clone = Arc::clone(&log);

            let specs = specs_from_direct_socks(
                "s5-ext",
                &Socks5ProviderConfig {
                    url: url::Url::parse("socks5://127.0.0.1:1080").unwrap(),
                    host_port: "127.0.0.1:1080".into(),
                    username: "u".into(),
                    password: "p".into(),
                    country: "jp".into(),
                    city: String::new(),
                    sessions: 1,
                },
            );
            let opts = PoolOptions {
                rng_seed: Some(5),
                dialer_factory: Some(Arc::new(move |spec| {
                    Ok(Arc::new(RecordingDialer {
                        label: spec.id.clone(),
                        log: Arc::clone(&log_clone),
                        outcome: DialOutcome::EntryBrokenPipe,
                    }))
                })),
                ..PoolOptions::default()
            };

            let pool = Pool::new_with_specs(specs, Vec::new(), opts).unwrap();
            let deps = test_deps(pool, 3);
            let pol = Policy::parse("slot=s5-ext").unwrap();
            assert!(
                deps.connect_upstream(&pol, "example.com", 443)
                    .await
                    .is_err()
            );
            assert_eq!(*log.lock().unwrap(), vec!["s5-ext".to_string()]);
        }

        #[tokio::test]
        async fn sticky_session_does_not_repeat_connect_timeout_on_same_slot_and_maps_504() {
            let log = Arc::new(Mutex::new(Vec::new()));
            let log_clone = Arc::clone(&log);

            let opts = PoolOptions {
                rng_seed: Some(6),
                entry_explore_rate: 0.0,
                failure_threshold: 3,
                entry_dialer_factory: Some(Arc::new(move |entry| {
                    Ok(Arc::new(RecordingDialer {
                        label: entry.id.clone(),
                        log: Arc::clone(&log_clone),
                        outcome: DialOutcome::ConnectTimeout,
                    }))
                })),
                ..PoolOptions::default()
            };

            let pool = Pool::new_with_specs(
                jp_relay_specs(),
                vec![
                    dummy_entry("jp-tyo-wg-201", "jp"),
                    dummy_entry("us-lax-wg-001", "us"),
                ],
                opts,
            )
            .unwrap();

            let deps = test_deps(pool.clone(), 3);
            let pol = Policy::parse("cc=jp;sess=sticky-to").unwrap();
            let err = deps
                .connect_upstream(&pol, "example.com", 443)
                .await
                .err()
                .expect("ConnectTimeout must fail");
            assert_eq!(err.http_status().0, 504);
            assert_eq!(err.socks5_reply_code(), 0x06);

            // Must NOT retry the exact same healthy sticky slot 3 times.
            assert_eq!(log.lock().unwrap().len(), 1);
            // Must NOT blame entry tunnel.
            assert!(pool.entries().into_iter().all(|e| e.failures == 0));
            // Must increment only 1 strike on the sticky slot.
            let bound = pool.session("sticky-to").expect("session bound");
            let slot = pool
                .slots(&SlotFilter::default())
                .into_iter()
                .find(|s| s.id == bound.slot)
                .unwrap();
            assert_eq!(slot.failures, 1);

            // Metrics must classify it as timeout, not dial_failure.
            let prom = crate::pool::metrics::render_prometheus(&pool.metrics_snapshot());
            assert!(prom.contains("result=\"timeout\""));
            assert!(prom.contains("global_egress_request_timeouts_total{phase=\"upstream\""));
        }

        #[tokio::test]
        async fn sticky_session_retries_alternate_entry_on_entry_failure_and_clears_slot_failures()
        {
            let log = Arc::new(Mutex::new(Vec::new()));
            let log_clone = Arc::clone(&log);

            let opts = PoolOptions {
                rng_seed: Some(7),
                entry_explore_rate: 0.0,
                entry_dialer_factory: Some(Arc::new(move |entry| {
                    let outcome = if entry.id == "jp-tyo-wg-201" {
                        DialOutcome::EntryBrokenPipe
                    } else {
                        DialOutcome::Ok
                    };
                    Ok(Arc::new(RecordingDialer {
                        label: entry.id.clone(),
                        log: Arc::clone(&log_clone),
                        outcome,
                    }))
                })),
                ..PoolOptions::default()
            };

            let pool = Pool::new_with_specs(
                jp_relay_specs(),
                vec![
                    dummy_entry("jp-tyo-wg-201", "jp"),
                    dummy_entry("us-lax-wg-001", "us"),
                ],
                opts,
            )
            .unwrap();

            let deps = test_deps(pool.clone(), 3);
            let pol = Policy::parse("cc=jp;sess=sticky-entry-failover").unwrap();
            let (lease, _conn) = deps
                .connect_upstream(&pol, "example.com", 443)
                .await
                .expect("sticky session must fail over to healthy entry");
            assert_eq!(lease.entry_id, "us-lax-wg-001");
            assert_eq!(
                *log.lock().unwrap(),
                vec!["jp-tyo-wg-201".to_string(), "us-lax-wg-001".to_string()]
            );
            lease.release();
        }

        #[test]
        fn socks5_reply_and_http_status_preserve_destination_error_kinds() {
            let cases = [
                (io::ErrorKind::PermissionDenied, 0x02u8, 502u16),
                (io::ErrorKind::NetworkUnreachable, 0x03, 502),
                (io::ErrorKind::HostUnreachable, 0x04, 502),
                (io::ErrorKind::ConnectionRefused, 0x05, 502),
                (io::ErrorKind::TimedOut, 0x06, 504),
                (io::ErrorKind::Other, 0x01, 502),
            ];
            for (kind, expected_rep, expected_http) in cases {
                let err = UpstreamError::Dial(io::Error::new(kind, "test"));
                assert_eq!(err.socks5_reply_code(), expected_rep, "kind={kind:?}");
                assert_eq!(err.http_status().0, expected_http, "kind={kind:?}");
            }
        }

        #[tokio::test]
        async fn wait_client_disconnect_detects_close_and_preserves_pipelined_data() {
            use tokio::io::AsyncReadExt;
            use tokio::net::TcpListener;

            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();

            // 1. Peer stays open -> remains pending; peer closes -> resolves promptly.
            let client = TcpStream::connect(addr).await.unwrap();
            let (server, _) = listener.accept().await.unwrap();
            assert!(
                tokio::time::timeout(Duration::from_millis(40), wait_client_disconnect(&server))
                    .await
                    .is_err(),
                "must stay pending while peer is open and quiet"
            );
            drop(client);
            tokio::time::timeout(Duration::from_secs(1), wait_client_disconnect(&server))
                .await
                .expect("must resolve immediately once peer closes");

            // 2. Peer sends pipelined bytes -> stays pending and leaves bytes unread.
            let mut client = TcpStream::connect(addr).await.unwrap();
            let (mut server, _) = listener.accept().await.unwrap();
            client.write_all(b"pipelined").await.unwrap();
            assert!(
                tokio::time::timeout(Duration::from_millis(40), wait_client_disconnect(&server))
                    .await
                    .is_err(),
                "must not fire disconnect when peer sends pipelined payload"
            );
            let mut got = [0u8; 9];
            server.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"pipelined");
        }
    }
}
