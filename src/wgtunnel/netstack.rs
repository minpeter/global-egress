//! Event-driven userspace TCP/IP + DNS netstack (`smoltcp` 0.14) paired directly
//! with a `gotatun` WireGuard `Tunn` over a Tokio `UdpSocket`.
//!
//! No `/dev/net/tun`, no `CAP_NET_ADMIN`, no root, no host routing changes.

use bytes::{Bytes, BytesMut};
use gotatun::noise::index_table::IndexTable;
use gotatun::noise::rate_limiter::RateLimiter;
use gotatun::noise::{Tunn, TunnResult};
use gotatun::packet::{Packet, WgKind};
use gotatun::x25519;
use smoltcp::iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::dns::{self, GetQueryResultError, QueryHandle};
use smoltcp::socket::tcp::{self, CongestionControl};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{
    DnsQueryType, HardwareAddress, IpAddress, IpCidr, IpEndpoint, Ipv4Address, Ipv6Address,
};
use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::UdpSocket;
use tokio::sync::{Notify, mpsc, oneshot, watch};

const TCP_RX_BUFFER_BYTES: usize = 128 * 1024;
const TCP_TX_BUFFER_BYTES: usize = 128 * 1024;
const STREAM_MAX_QUEUED_WRITE: usize = 256 * 1024;
const STREAM_READ_CHANNEL_CAP: usize = 32;
const WG_TIMER_INTERVAL: Duration = Duration::from_millis(250);
const DEFAULT_KEEPALIVE_SECS: u16 = 25;

/// Configuration required to spawn a userspace WireGuard + smoltcp reactor.
pub struct ReactorConfig {
    pub slot_id: String,
    pub local_private: x25519::StaticSecret,
    pub peer_public: x25519::PublicKey,
    pub preshared_key: Option<gotatun::noise::PresharedKey>,
    pub endpoint: SocketAddr,
    pub local_addrs: Vec<IpAddr>,
    pub dns_servers: Vec<IpAddr>,
    pub mtu: u16,
    /// Optional explicit local bind address (used by loopback tests; `None` picks ephemeral).
    pub bind_addr: Option<SocketAddr>,
    /// If true, sends an immediate WireGuard handshake initiation on start.
    pub initiate_handshake: bool,
}

/// Handle to a running userspace WireGuard tunnel reactor.
pub struct NetstackHandle {
    cmd_tx: mpsc::Sender<Cmd>,
    wake: Arc<Notify>,
    handshake_rx: watch::Receiver<Option<Instant>>,
    local_udp_addr: SocketAddr,
}

enum Cmd {
    DialTcp {
        remote: SocketAddr,
        reply: oneshot::Sender<io::Result<WgTcpStream>>,
    },
    #[cfg(test)]
    ListenTcp {
        port: u16,
        reply: oneshot::Sender<io::Result<WgTcpStream>>,
    },
    ResolveDns {
        name: String,
        reply: oneshot::Sender<io::Result<Vec<IpAddr>>>,
    },
    WriteData {
        id: u64,
        data: Bytes,
        ack: oneshot::Sender<io::Result<usize>>,
    },
    CloseWrite {
        id: u64,
    },
    DropStream {
        id: u64,
    },
    Shutdown,
}

struct VirtualIpDevice {
    mtu: usize,
    rx_queue: VecDeque<Vec<u8>>,
    tx_queue: VecDeque<Vec<u8>>,
}

impl VirtualIpDevice {
    fn new(mtu: usize) -> Self {
        Self {
            mtu,
            rx_queue: VecDeque::with_capacity(64),
            tx_queue: VecDeque::with_capacity(64),
        }
    }
}

struct VirtualRxToken(Vec<u8>);
impl RxToken for VirtualRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

struct VirtualTxToken<'a>(&'a mut VecDeque<Vec<u8>>);
impl<'a> TxToken for VirtualTxToken<'a> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let res = f(&mut buf);
        self.0.push_back(buf);
        res
    }
}

impl Device for VirtualIpDevice {
    type RxToken<'a> = VirtualRxToken;
    type TxToken<'a> = VirtualTxToken<'a>;

    fn receive(
        &mut self,
        _timestamp: SmolInstant,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let pkt = self.rx_queue.pop_front()?;
        Some((VirtualRxToken(pkt), VirtualTxToken(&mut self.tx_queue)))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(VirtualTxToken(&mut self.tx_queue))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

struct StreamEntry {
    handle: SocketHandle,
    local_addr: SocketAddr,
    remote_addr: Option<SocketAddr>,
    pending_connect: Option<oneshot::Sender<io::Result<WgTcpStream>>>,
    read_tx: Option<mpsc::Sender<Bytes>>,
    write_buf: VecDeque<u8>,
    pending_writes: VecDeque<(Bytes, oneshot::Sender<io::Result<usize>>)>,
    write_closed: bool,
    fin_sent: bool,
    is_listener: bool,
    dropped_at: Option<Instant>,
}

struct PendingDns {
    handle: QueryHandle,
    name: String,
    tried_aaaa: bool,
    reply: oneshot::Sender<io::Result<Vec<IpAddr>>>,
}

/// Async TCP stream running inside a userspace `gotatun` + `smoltcp` tunnel.
pub struct WgTcpStream {
    id: u64,
    local_addr: SocketAddr,
    remote_addr: SocketAddr,
    cmd_tx: mpsc::Sender<Cmd>,
    wake: Arc<Notify>,
    read_rx: mpsc::Receiver<Bytes>,
    read_stash: Bytes,
    write_fut: Option<oneshot::Receiver<io::Result<usize>>>,
    shutdown_sent: bool,
}

impl WgTcpStream {
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn peer_addr(&self) -> SocketAddr {
        self.remote_addr
    }
}

impl Drop for WgTcpStream {
    fn drop(&mut self) {
        let _ = self.cmd_tx.try_send(Cmd::DropStream { id: self.id });
        self.wake.notify_one();
    }
}

impl AsyncRead for WgTcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.read_stash.is_empty() {
            let take = buf.remaining().min(self.read_stash.len());
            let chunk = self.read_stash.split_to(take);
            buf.put_slice(&chunk);
            return Poll::Ready(Ok(()));
        }
        match Pin::new(&mut self.read_rx).poll_recv(cx) {
            Poll::Ready(Some(mut data)) => {
                self.wake.notify_one();
                let take = buf.remaining().min(data.len());
                buf.put_slice(&data.split_to(take));
                if !data.is_empty() {
                    self.read_stash = data;
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(None) => Poll::Ready(Ok(())),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for WgTcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if let Some(ref mut rx) = self.write_fut {
            return match Pin::new(rx).poll(cx) {
                Poll::Ready(Ok(res)) => {
                    self.write_fut = None;
                    Poll::Ready(res)
                }
                Poll::Ready(Err(_)) => {
                    self.write_fut = None;
                    Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "wgtunnel closed",
                    )))
                }
                Poll::Pending => Poll::Pending,
            };
        }

        let chunk = Bytes::copy_from_slice(&buf[..buf.len().min(32 * 1024)]);
        let (ack_tx, mut ack_rx) = oneshot::channel();
        match self.cmd_tx.try_send(Cmd::WriteData {
            id: self.id,
            data: chunk,
            ack: ack_tx,
        }) {
            Ok(()) => {
                self.wake.notify_one();
                match Pin::new(&mut ack_rx).poll(cx) {
                    Poll::Ready(Ok(res)) => Poll::Ready(res),
                    Poll::Ready(Err(_)) => Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "wgtunnel closed",
                    ))),
                    Poll::Pending => {
                        self.write_fut = Some(ack_rx);
                        Poll::Pending
                    }
                }
            }
            Err(mpsc::error::TrySendError::Full(_)) => {
                self.wake.notify_one();
                cx.waker().wake_by_ref();
                Poll::Pending
            }
            Err(mpsc::error::TrySendError::Closed(_)) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "wgtunnel closed",
            ))),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(ref mut rx) = self.write_fut {
            return match Pin::new(rx).poll(cx) {
                Poll::Ready(Ok(Ok(_))) => {
                    self.write_fut = None;
                    Poll::Ready(Ok(()))
                }
                Poll::Ready(Ok(Err(e))) => {
                    self.write_fut = None;
                    Poll::Ready(Err(e))
                }
                Poll::Ready(Err(_)) => {
                    self.write_fut = None;
                    Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "wgtunnel closed",
                    )))
                }
                Poll::Pending => Poll::Pending,
            };
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.as_mut().poll_flush(cx)?.is_pending() {
            return Poll::Pending;
        }
        if !self.shutdown_sent {
            self.shutdown_sent = true;
            let _ = self.cmd_tx.try_send(Cmd::CloseWrite { id: self.id });
            self.wake.notify_one();
        }
        Poll::Ready(Ok(()))
    }
}

impl NetstackHandle {
    /// Spawns a new userspace `gotatun` + `smoltcp` tunnel reactor task.
    pub async fn spawn(cfg: ReactorConfig) -> io::Result<Self> {
        let bind_addr = cfg.bind_addr.unwrap_or_else(|| match cfg.endpoint {
            SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
        });
        let udp = UdpSocket::bind(bind_addr).await?;
        let local_udp_addr = udp.local_addr()?;
        udp.connect(cfg.endpoint).await?;

        let local_public = x25519::PublicKey::from(&cfg.local_private);
        let rate_limiter = Arc::new(RateLimiter::new(&local_public, 100));
        let tunn = Tunn::new(
            cfg.local_private,
            cfg.peer_public,
            cfg.preshared_key,
            Some(DEFAULT_KEEPALIVE_SECS),
            IndexTable::from_os_rng(),
            rate_limiter,
        );

        let (cmd_tx, cmd_rx) = mpsc::channel(256);
        let wake = Arc::new(Notify::new());
        let (handshake_tx, handshake_rx) = watch::channel(None);

        let reactor_cmd_tx = cmd_tx.clone();
        let reactor_wake = wake.clone();
        tokio::spawn(async move {
            run_reactor(
                cfg.slot_id,
                udp,
                tunn,
                cfg.local_addrs,
                cfg.dns_servers,
                cfg.mtu,
                cfg.initiate_handshake,
                cmd_rx,
                reactor_cmd_tx,
                reactor_wake,
                handshake_tx,
            )
            .await;
        });

        Ok(Self {
            cmd_tx,
            wake,
            handshake_rx,
            local_udp_addr,
        })
    }

    pub fn local_udp_addr(&self) -> SocketAddr {
        self.local_udp_addr
    }

    pub fn last_handshake(&self) -> Option<Instant> {
        *self.handshake_rx.borrow()
    }

    /// Waits until the WireGuard Noise handshake completes or `timeout` elapses.
    pub async fn wait_handshake(&self, timeout: Duration) -> io::Result<()> {
        let mut rx = self.handshake_rx.clone();
        if rx.borrow().is_some() {
            return Ok(());
        }
        tokio::time::timeout(timeout, async move {
            loop {
                if rx.changed().await.is_err() {
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        "wgtunnel closed before handshake",
                    ));
                }
                if rx.borrow().is_some() {
                    return Ok(());
                }
            }
        })
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "wgtunnel handshake timed out"))?
    }

    /// Resolves `name` via the slot's in-tunnel DNS servers (never touches the host resolver).
    pub async fn resolve_dns(&self, name: &str, timeout: Duration) -> io::Result<Vec<IpAddr>> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(Cmd::ResolveDns {
                name: name.to_string(),
                reply: tx,
            })
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "wgtunnel closed"))?;
        self.wake.notify_one();
        tokio::time::timeout(timeout, rx)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "in-tunnel DNS timed out"))?
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "wgtunnel closed"))?
    }

    /// Opens a TCP connection to `remote` through the WireGuard tunnel.
    pub async fn dial_tcp(&self, remote: SocketAddr, timeout: Duration) -> io::Result<WgTcpStream> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(Cmd::DialTcp { remote, reply: tx })
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "wgtunnel closed"))?;
        self.wake.notify_one();
        tokio::time::timeout(timeout, rx)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "wgtunnel TCP dial timed out"))?
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "wgtunnel closed"))?
    }

    #[cfg(test)]
    pub(crate) async fn listen_tcp_once(
        &self,
        port: u16,
        timeout: Duration,
    ) -> io::Result<WgTcpStream> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(Cmd::ListenTcp { port, reply: tx })
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "wgtunnel closed"))?;
        self.wake.notify_one();
        tokio::time::timeout(timeout, rx)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "wgtunnel TCP accept timed out"))?
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "wgtunnel closed"))?
    }

    /// Gracefully shuts down the reactor task.
    pub async fn close(&self) {
        let _ = self.cmd_tx.send(Cmd::Shutdown).await;
        self.wake.notify_one();
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_reactor(
    slot_id: String,
    udp: UdpSocket,
    mut tunn: Tunn,
    local_addrs: Vec<IpAddr>,
    dns_servers: Vec<IpAddr>,
    mtu: u16,
    initiate_handshake: bool,
    mut cmd_rx: mpsc::Receiver<Cmd>,
    cmd_tx_for_streams: mpsc::Sender<Cmd>,
    wake: Arc<Notify>,
    handshake_tx: watch::Sender<Option<Instant>>,
) {
    let started = Instant::now();
    let smol_now = |start: Instant| -> SmolInstant {
        SmolInstant::from_micros(start.elapsed().as_micros() as i64)
    };

    let mut device = VirtualIpDevice::new(mtu as usize);
    let mut iface_cfg = IfaceConfig::new(HardwareAddress::Ip);
    iface_cfg.random_seed = rand::random();
    let mut iface = Interface::new(iface_cfg, &mut device, smol_now(started));

    let mut local_v4: Option<Ipv4Addr> = None;
    let mut local_v6: Option<Ipv6Addr> = None;
    iface.update_ip_addrs(|addrs| {
        for &ip in &local_addrs {
            match ip {
                IpAddr::V4(v4) => {
                    if local_v4.is_none() {
                        local_v4 = Some(v4);
                    }
                    let _ = addrs.push(IpCidr::new(IpAddress::Ipv4(v4), 32));
                }
                IpAddr::V6(v6) => {
                    if local_v6.is_none() {
                        local_v6 = Some(v6);
                    }
                    let _ = addrs.push(IpCidr::new(IpAddress::Ipv6(v6), 128));
                }
            }
        }
    });
    if local_v4.is_some() {
        let _ = iface
            .routes_mut()
            .add_default_ipv4_route(Ipv4Address::new(0, 0, 0, 1));
    }
    if local_v6.is_some() {
        let _ = iface
            .routes_mut()
            .add_default_ipv6_route(Ipv6Address::new(0xfe80, 0, 0, 0, 0, 0, 0, 1));
    }

    let mut sockets = SocketSet::new(Vec::new());
    let dns_handle: Option<SocketHandle> = if !dns_servers.is_empty() {
        let servers: Vec<IpAddress> = dns_servers.iter().map(|&ip| to_smol_ip(ip)).collect();
        let dns_sock = dns::Socket::new(&servers, (0..64).map(|_| None).collect::<Vec<_>>());
        Some(sockets.add(dns_sock))
    } else {
        None
    };

    if initiate_handshake && let Some(init_pkt) = tunn.format_handshake_initiation(false) {
        let _ = send_wg(&udp, init_pkt.into()).await;
    }

    let mut streams: HashMap<u64, StreamEntry> = HashMap::new();
    let mut dns_queries: Vec<PendingDns> = Vec::new();
    let mut next_stream_id: u64 = 1;
    let mut next_ephemeral_port: u16 = 49152 + (rand::random::<u16>() % 16000);
    let mut udp_buf = vec![0u8; 65536];
    let mut wg_timer = tokio::time::interval(WG_TIMER_INTERVAL);
    wg_timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        // 1. Poll smoltcp and flush any generated IP packets through WireGuard.
        let now = smol_now(started);
        iface.poll(now, &mut device, &mut sockets);
        flush_tx_to_wg(&udp, &mut tunn, &mut device, mtu).await;

        // 2. Pump TCP streams (connects, reads, writes, closes).
        pump_streams(&mut sockets, &mut streams, &cmd_tx_for_streams, &wake);

        // 3. Pump in-tunnel DNS queries.
        if let Some(dh) = dns_handle {
            pump_dns(&mut iface, &mut sockets, dh, &mut dns_queries);
        }

        // 4. Poll again if pumping queued new TCP data/FINs/DNS queries.
        let now = smol_now(started);
        if iface.poll(now, &mut device, &mut sockets) != smoltcp::iface::PollResult::None {
            flush_tx_to_wg(&udp, &mut tunn, &mut device, mtu).await;
        }

        // Track handshake completion via gotatun stats.
        if handshake_tx.borrow().is_none() && tunn.stats().0.is_some() {
            let _ = handshake_tx.send(Some(Instant::now()));
        }

        let poll_delay = iface
            .poll_delay(smol_now(started), &sockets)
            .map(|d| Duration::from_micros(d.total_micros()))
            .unwrap_or(Duration::from_millis(50))
            .min(Duration::from_millis(50));

        tokio::select! {
            recv = udp.recv(&mut udp_buf) => {
                match recv {
                    Ok(n) if n > 0 => {
                        handle_udp_packet(
                            &udp_buf[..n],
                            &slot_id,
                            &udp,
                            &mut tunn,
                            &mut device,
                            mtu,
                            &handshake_tx,
                        )
                        .await;
                        for _ in 0..32 {
                            match udp.try_recv(&mut udp_buf) {
                                Ok(m) if m > 0 => {
                                    handle_udp_packet(
                                        &udp_buf[..m],
                                        &slot_id,
                                        &udp,
                                        &mut tunn,
                                        &mut device,
                                        mtu,
                                        &handshake_tx,
                                    )
                                    .await;
                                }
                                _ => break,
                            }
                        }
                    }
                    Ok(_) => {}
                    Err(e) => {
                        tracing::debug!(slot = %slot_id, error = %e, "wgtunnel udp recv error");
                    }
                }
            }

            maybe_cmd = cmd_rx.recv() => {
                let Some(cmd) = maybe_cmd else { break; };
                if handle_cmd(
                    cmd,
                    &mut iface,
                    &mut sockets,
                    dns_handle,
                    &mut streams,
                    &mut dns_queries,
                    &mut next_stream_id,
                    &mut next_ephemeral_port,
                    local_v4,
                    local_v6,
                ) {
                    break;
                }
                // Drain any immediately queued commands to batch work before polling.
                while let Ok(more) = cmd_rx.try_recv() {
                    if handle_cmd(
                        more,
                        &mut iface,
                        &mut sockets,
                        dns_handle,
                        &mut streams,
                        &mut dns_queries,
                        &mut next_stream_id,
                        &mut next_ephemeral_port,
                        local_v4,
                        local_v6,
                    ) {
                        return;
                    }
                }
            }

            _ = wg_timer.tick() => {
                match tunn.update_timers() {
                    Ok(Some(wg_pkt)) => {
                        let _ = send_wg(&udp, wg_pkt).await;
                    }
                    Ok(None) => {}
                    Err(err) => {
                        tracing::debug!(slot = %slot_id, error = ?err, "wgtunnel timer error");
                    }
                }
            }

            _ = wake.notified() => {}
            _ = tokio::time::sleep(poll_delay) => {}
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_cmd(
    cmd: Cmd,
    iface: &mut Interface,
    sockets: &mut SocketSet<'static>,
    dns_handle: Option<SocketHandle>,
    streams: &mut HashMap<u64, StreamEntry>,
    dns_queries: &mut Vec<PendingDns>,
    next_stream_id: &mut u64,
    next_ephemeral_port: &mut u16,
    local_v4: Option<Ipv4Addr>,
    local_v6: Option<Ipv6Addr>,
) -> bool {
    match cmd {
        Cmd::Shutdown => return true,
        Cmd::DialTcp { remote, reply } => {
            let local_ip = match remote {
                SocketAddr::V4(_) => match local_v4 {
                    Some(v4) => IpAddr::V4(v4),
                    None => {
                        let _ = reply.send(Err(io::Error::new(
                            io::ErrorKind::AddrNotAvailable,
                            "wgtunnel has no IPv4 tunnel address",
                        )));
                        return false;
                    }
                },
                SocketAddr::V6(_) => match local_v6 {
                    Some(v6) => IpAddr::V6(v6),
                    None => {
                        let _ = reply.send(Err(io::Error::new(
                            io::ErrorKind::AddrNotAvailable,
                            "wgtunnel has no IPv6 tunnel address",
                        )));
                        return false;
                    }
                },
            };

            let mut tcp_sock = tcp::Socket::new(
                tcp::SocketBuffer::new(vec![0u8; TCP_RX_BUFFER_BYTES]),
                tcp::SocketBuffer::new(vec![0u8; TCP_TX_BUFFER_BYTES]),
            );
            tcp_sock.set_congestion_control(CongestionControl::Cubic);
            tcp_sock.set_nagle_enabled(false);
            tcp_sock.set_timeout(Some(smoltcp::time::Duration::from_secs(60)));
            tcp_sock.set_keep_alive(Some(smoltcp::time::Duration::from_secs(30)));

            let local_port = alloc_port(next_ephemeral_port);
            let local_ep = IpEndpoint::new(to_smol_ip(local_ip), local_port);
            let remote_ep = IpEndpoint::new(to_smol_ip(remote.ip()), remote.port());
            if let Err(e) = tcp_sock.connect(iface.context(), remote_ep, local_ep) {
                let _ = reply.send(Err(io::Error::other(format!("smoltcp connect: {e:?}"))));
                return false;
            }
            let handle = sockets.add(tcp_sock);
            let id = *next_stream_id;
            *next_stream_id += 1;
            streams.insert(
                id,
                StreamEntry {
                    handle,
                    local_addr: SocketAddr::new(local_ip, local_port),
                    remote_addr: Some(remote),
                    pending_connect: Some(reply),
                    read_tx: None,
                    write_buf: VecDeque::new(),
                    pending_writes: VecDeque::new(),
                    write_closed: false,
                    fin_sent: false,
                    is_listener: false,
                    dropped_at: None,
                },
            );
        }
        #[cfg(test)]
        Cmd::ListenTcp { port, reply } => {
            let local_ip = local_v4
                .map(IpAddr::V4)
                .or_else(|| local_v6.map(IpAddr::V6))
                .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
            let mut tcp_sock = tcp::Socket::new(
                tcp::SocketBuffer::new(vec![0u8; TCP_RX_BUFFER_BYTES]),
                tcp::SocketBuffer::new(vec![0u8; TCP_TX_BUFFER_BYTES]),
            );
            tcp_sock.set_nagle_enabled(false);
            if let Err(e) = tcp_sock.listen(port) {
                let _ = reply.send(Err(io::Error::other(format!("smoltcp listen: {e:?}"))));
                return false;
            }
            let handle = sockets.add(tcp_sock);
            let id = *next_stream_id;
            *next_stream_id += 1;
            streams.insert(
                id,
                StreamEntry {
                    handle,
                    local_addr: SocketAddr::new(local_ip, port),
                    remote_addr: None,
                    pending_connect: Some(reply),
                    read_tx: None,
                    write_buf: VecDeque::new(),
                    pending_writes: VecDeque::new(),
                    write_closed: false,
                    fin_sent: false,
                    is_listener: true,
                    dropped_at: None,
                },
            );
        }
        Cmd::ResolveDns { name, reply } => {
            let Some(dh) = dns_handle else {
                let _ = reply.send(Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "wgtunnel has no DNS servers configured",
                )));
                return false;
            };
            let dns_sock = sockets.get_mut::<dns::Socket>(dh);
            match dns_sock.start_query(iface.context(), &name, DnsQueryType::A) {
                Ok(handle) => {
                    dns_queries.push(PendingDns {
                        handle,
                        name,
                        tried_aaaa: false,
                        reply,
                    });
                }
                Err(e) => {
                    let _ =
                        reply.send(Err(io::Error::other(format!("in-tunnel DNS start: {e:?}"))));
                }
            }
        }
        Cmd::WriteData { id, data, ack } => {
            if let Some(entry) = streams.get_mut(&id) {
                if entry.write_closed {
                    let _ = ack.send(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "stream write closed",
                    )));
                } else {
                    entry.pending_writes.push_back((data, ack));
                }
            } else {
                let _ = ack.send(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "stream gone",
                )));
            }
        }
        Cmd::CloseWrite { id } => {
            if let Some(entry) = streams.get_mut(&id) {
                entry.write_closed = true;
            }
        }
        Cmd::DropStream { id } => {
            if let Some(entry) = streams.get_mut(&id) {
                // Graceful TCP linger: stop pushing into the caller's read channel
                // and trigger FIN once buffered TX data finishes draining, rather
                // than immediately RST-aborting in-flight bytes.
                entry.read_tx = None;
                entry.write_closed = true;
                if entry.dropped_at.is_none() {
                    entry.dropped_at = Some(Instant::now());
                }
            }
        }
    }
    false
}

fn pump_streams(
    sockets: &mut SocketSet<'static>,
    streams: &mut HashMap<u64, StreamEntry>,
    cmd_tx: &mpsc::Sender<Cmd>,
    wake: &Arc<Notify>,
) {
    let mut to_remove = Vec::new();
    for (&id, entry) in streams.iter_mut() {
        let sock = sockets.get_mut::<tcp::Socket>(entry.handle);
        let state = sock.state();

        // 1. Resolve pending connect/accept.
        if entry.pending_connect.is_some() {
            if state == tcp::State::Established || state == tcp::State::CloseWait {
                let remote = entry.remote_addr.or_else(|| {
                    sock.remote_endpoint()
                        .map(|ep| SocketAddr::new(from_smol_ip(ep.addr), ep.port))
                });
                let remote = remote.unwrap_or(entry.local_addr);
                entry.remote_addr = Some(remote);
                let (read_tx, read_rx) = mpsc::channel(STREAM_READ_CHANNEL_CAP);
                entry.read_tx = Some(read_tx);
                let stream = WgTcpStream {
                    id,
                    local_addr: entry.local_addr,
                    remote_addr: remote,
                    cmd_tx: cmd_tx.clone(),
                    wake: wake.clone(),
                    read_rx,
                    read_stash: Bytes::new(),
                    write_fut: None,
                    shutdown_sent: false,
                };
                if let Some(tx) = entry.pending_connect.take()
                    && tx.send(Ok(stream)).is_err()
                {
                    sock.abort();
                    to_remove.push(id);
                    continue;
                }
            } else if state == tcp::State::Closed && !entry.is_listener {
                if let Some(tx) = entry.pending_connect.take() {
                    let _ = tx.send(Err(io::Error::new(
                        io::ErrorKind::ConnectionRefused,
                        "wgtunnel TCP connection refused or reset",
                    )));
                }
                to_remove.push(id);
                continue;
            }
        }

        // 2. Pump writes into smoltcp TX buffer with backpressure.
        while let Some((chunk, _)) = entry.pending_writes.front() {
            if entry.write_buf.len() + chunk.len() > STREAM_MAX_QUEUED_WRITE {
                break;
            }
            let (chunk, ack) = entry.pending_writes.pop_front().unwrap();
            let n = chunk.len();
            entry.write_buf.extend(chunk.iter().copied());
            let _ = ack.send(Ok(n));
        }

        if sock.can_send() && !entry.write_buf.is_empty() {
            let (s1, _) = entry.write_buf.as_slices();
            if !s1.is_empty()
                && let Ok(sent) = sock.send_slice(s1)
                && sent > 0
            {
                entry.write_buf.drain(..sent);
            }
            if sock.can_send() && !entry.write_buf.is_empty() {
                let (s1, _) = entry.write_buf.as_slices();
                if !s1.is_empty()
                    && let Ok(sent) = sock.send_slice(s1)
                    && sent > 0
                {
                    entry.write_buf.drain(..sent);
                }
            }
        }

        // If socket cannot send anymore, fail pending writes.
        if !sock.may_send() && (!entry.pending_writes.is_empty() || !entry.write_buf.is_empty()) {
            entry.write_buf.clear();
            while let Some((_, ack)) = entry.pending_writes.pop_front() {
                let _ = ack.send(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "wgtunnel TCP peer closed",
                )));
            }
        }

        // 3. Send TCP FIN once caller requested shutdown and write buffer drained.
        if entry.write_closed
            && !entry.fin_sent
            && entry.write_buf.is_empty()
            && entry.pending_writes.is_empty()
        {
            sock.close();
            entry.fin_sent = true;
        }

        // 4. Pump reads out of smoltcp RX buffer into bounded channel (native TCP flow control!).
        if let Some(ref read_tx) = entry.read_tx {
            while sock.can_recv() {
                let Ok(permit) = read_tx.try_reserve() else {
                    // Reader channel full: stop pulling so smoltcp shrinks TCP window naturally.
                    break;
                };
                let data = sock
                    .recv(|buf| {
                        let take = buf.len().min(32 * 1024);
                        (take, Bytes::copy_from_slice(&buf[..take]))
                    })
                    .unwrap_or_default();
                if data.is_empty() {
                    break;
                }
                permit.send(data);
            }
            if !sock.may_recv() && !sock.can_recv() {
                // Drop sender to signal clean EOF to WgTcpStream::poll_read.
                entry.read_tx = None;
            }
        } else if entry.dropped_at.is_some() {
            // Caller dropped stream; drain any remaining RX bytes so the peer can
            // finish closing cleanly while our TX queue/FIN drains.
            while sock.can_recv() {
                let n = sock.recv(|buf| (buf.len(), buf.len())).unwrap_or(0);
                if n == 0 {
                    break;
                }
            }
        }

        if let Some(dropped_at) = entry.dropped_at {
            let drained = entry.write_buf.is_empty()
                && entry.pending_writes.is_empty()
                && sock.send_queue() == 0;
            let done_state = matches!(state, tcp::State::Closed | tcp::State::TimeWait);
            if (drained && done_state) || dropped_at.elapsed() >= Duration::from_secs(5) {
                if state != tcp::State::Closed {
                    sock.abort();
                }
                to_remove.push(id);
                continue;
            }
        }

        if state == tcp::State::Closed && entry.pending_connect.is_none() {
            entry.read_tx = None;
            while let Some((_, ack)) = entry.pending_writes.pop_front() {
                let _ = ack.send(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "wgtunnel TCP closed",
                )));
            }
            to_remove.push(id);
        }
    }

    for id in to_remove {
        if let Some(entry) = streams.remove(&id) {
            sockets.remove(entry.handle);
        }
    }
}

fn pump_dns(
    iface: &mut Interface,
    sockets: &mut SocketSet<'static>,
    dns_handle: SocketHandle,
    queries: &mut Vec<PendingDns>,
) {
    let mut i = 0;
    while i < queries.len() {
        let dns_sock = sockets.get_mut::<dns::Socket>(dns_handle);
        match dns_sock.get_query_result(queries[i].handle) {
            Ok(addrs) => {
                let q = queries.swap_remove(i);
                let out: Vec<IpAddr> = addrs.into_iter().map(from_smol_ip).collect();
                if out.is_empty() {
                    let _ = q.reply.send(Err(io::Error::new(
                        io::ErrorKind::NotFound,
                        "in-tunnel DNS returned no addresses",
                    )));
                } else {
                    let _ = q.reply.send(Ok(out));
                }
            }
            Err(GetQueryResultError::Pending) => {
                i += 1;
            }
            Err(GetQueryResultError::Failed) => {
                if !queries[i].tried_aaaa {
                    let name = queries[i].name.clone();
                    if let Ok(new_handle) =
                        dns_sock.start_query(iface.context(), &name, DnsQueryType::Aaaa)
                    {
                        queries[i].handle = new_handle;
                        queries[i].tried_aaaa = true;
                        i += 1;
                        continue;
                    }
                }
                let q = queries.swap_remove(i);
                let _ = q.reply.send(Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "in-tunnel DNS lookup failed",
                )));
            }
        }
    }
}

async fn handle_udp_packet(
    raw: &[u8],
    slot_id: &str,
    udp: &UdpSocket,
    tunn: &mut Tunn,
    device: &mut VirtualIpDevice,
    mtu: u16,
    handshake_tx: &watch::Sender<Option<Instant>>,
) {
    let pkt = Packet::from_bytes(BytesMut::from(raw));
    if let Ok(wg_kind) = pkt.try_into_wg() {
        match tunn.handle_incoming_packet(wg_kind) {
            TunnResult::WriteToNetwork(resp) => {
                let _ = send_wg(udp, resp).await;
                for queued in tunn.get_queued_packets(|| mtu) {
                    let _ = send_wg(udp, queued).await;
                }
                if handshake_tx.borrow().is_none() && tunn.stats().0.is_some() {
                    let _ = handshake_tx.send(Some(Instant::now()));
                }
            }
            TunnResult::WriteToTunnel(ip_pkt) => {
                if handshake_tx.borrow().is_none() && tunn.stats().0.is_some() {
                    let _ = handshake_tx.send(Some(Instant::now()));
                }
                device.rx_queue.push_back(ip_pkt.to_vec());
            }
            TunnResult::Done => {}
            TunnResult::Err(err) => {
                tracing::debug!(slot = %slot_id, error = ?err, "wgtunnel wireguard rx error");
            }
        }
    }
}

async fn flush_tx_to_wg(udp: &UdpSocket, tunn: &mut Tunn, device: &mut VirtualIpDevice, mtu: u16) {
    while let Some(raw_ip) = device.tx_queue.pop_front() {
        let pkt = Packet::from_bytes(BytesMut::from(raw_ip.as_slice()));
        if let Some(wg_pkt) = tunn.handle_outgoing_packet(pkt, || mtu) {
            let _ = send_wg(udp, wg_pkt).await;
        }
    }
}

async fn send_wg(udp: &UdpSocket, pkt: WgKind) -> io::Result<usize> {
    let raw = match pkt {
        WgKind::HandshakeInit(p) => p.into_bytes(),
        WgKind::HandshakeResp(p) => p.into_bytes(),
        WgKind::CookieReply(p) => p.into_bytes(),
        WgKind::Data(p) => p.into_bytes(),
    };
    udp.send(&raw).await
}

fn alloc_port(next: &mut u16) -> u16 {
    let p = *next;
    *next = if *next >= 65534 { 49152 } else { *next + 1 };
    p
}

fn to_smol_ip(ip: IpAddr) -> IpAddress {
    match ip {
        IpAddr::V4(v4) => IpAddress::Ipv4(v4),
        IpAddr::V6(v6) => IpAddress::Ipv6(v6),
    }
}

fn from_smol_ip(ip: IpAddress) -> IpAddr {
    match ip {
        IpAddress::Ipv4(v4) => IpAddr::V4(v4),
        IpAddress::Ipv6(v6) => IpAddr::V6(v6),
    }
}
