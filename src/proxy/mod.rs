//! Shared SOCKS5 and HTTP forward/CONNECT proxy machinery: client CIDR ACL,
//! constant-time auth, policy parsing, `netguard` enforcement, multi-attempt
//! upstream dial with retry & slot/entry backoff, bidirectional idle-timeout
//! relay, and Prometheus request metrics.

pub mod http;
pub mod socks5;

use crate::netguard::{self, Guard, GuardError};
use crate::policy::Policy;
use crate::pool::metrics::{RequestObservation, RequestResult, TimeoutPhase};
use crate::pool::spec::DialedConn;
use crate::pool::{Lease, Pool, PoolError};
use ipnet::IpNet;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const RELAY_BUF_BYTES: usize = 32 * 1024;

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

    pub fn parse_policy(&self, username: &str) -> Result<Policy, String> {
        let pol = Policy::parse(username).map_err(|e| e.to_string())?;
        if self.require_policy && pol.is_zero() {
            return Err(
                "explicit egress policy required (e.g. cc=us, provider=tor, or any=1)".into(),
            );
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

        for attempt in 0..attempts {
            let acq_start = Instant::now();
            let lease = match self.pool.acquire(pol, host).await {
                Ok(l) => l,
                Err(err) => {
                    let result = result_for_pool_error(&err);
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
                    self.pool.note_dial_failure(&lease, &io_err);
                    tracing::debug!(
                        attempt = attempt + 1,
                        policy = %pol.log_string(),
                        slot = %lease.slot.id,
                        elapsed_ms = acq_start.elapsed().as_millis() as u64,
                        error_kind = ?io_err.kind(),
                        "upstream dial failed"
                    );
                    let selected_cc = lease.selected_country.clone();
                    let entry_opt = (!lease.entry_id.is_empty()).then(|| lease.entry_id.clone());
                    lease.release();

                    let is_last = attempt + 1 >= attempts || !pol.slot.is_empty();
                    if is_last {
                        self.pool.observe_request(RequestObservation {
                            result: if is_timeout {
                                RequestResult::Timeout
                            } else {
                                RequestResult::DialFailure
                            },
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
            UpstreamError::Pool(PoolError::NoCandidate) => (503, "no matching egress slot"),
            UpstreamError::Pool(
                PoolError::Busy
                | PoolError::Capacity
                | PoolError::TunnelBudget
                | PoolError::Exhausted
                | PoolError::BatchFull
                | PoolError::SessionFull,
            ) => (503, "egress pool temporarily busy or exhausted"),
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
        PoolError::Busy
        | PoolError::Capacity
        | PoolError::TunnelBudget
        | PoolError::Exhausted
        | PoolError::BatchFull
        | PoolError::SessionFull => RequestResult::Busy,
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

/// Copies bidirectionally between `client` and `upstream` with an idle read
/// timeout and clean TCP half-close propagation. Returns `(sent_to_upstream,
/// received_from_upstream)`.
pub async fn relay_bidirectional<C, U>(client: C, upstream: U, idle_timeout: Duration) -> (u64, u64)
where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    let (mut c_read, mut c_write) = tokio::io::split(client);
    let (mut u_read, mut u_write) = tokio::io::split(upstream);

    let c2u = copy_with_idle(&mut c_read, &mut u_write, idle_timeout);
    let u2c = copy_with_idle(&mut u_read, &mut c_write, idle_timeout);
    let (sent, received) = tokio::join!(c2u, u2c);
    (sent, received)
}

async fn copy_with_idle<R, W>(reader: &mut R, writer: &mut W, idle: Duration) -> u64
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; RELAY_BUF_BYTES];
    let mut total = 0u64;
    loop {
        let read_res = if !idle.is_zero() {
            match tokio::time::timeout(idle, reader.read(&mut buf)).await {
                Ok(r) => r,
                Err(_) => break,
            }
        } else {
            reader.read(&mut buf).await
        };

        match read_res {
            Ok(0) => break,
            Ok(n) => {
                if writer.write_all(&buf[..n]).await.is_err() || writer.flush().await.is_err() {
                    break;
                }
                total = total.saturating_add(n as u64);
            }
            Err(_) => break,
        }
    }
    let _ = writer.shutdown().await;
    total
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
