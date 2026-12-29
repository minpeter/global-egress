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
use ipnet::IpNet;
use smoltcp::iface::{Config as IfaceConfig, Interface, Route, SocketHandle, SocketSet};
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
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::UdpSocket;
use tokio::sync::futures::OwnedNotified;
use tokio::sync::{Notify, mpsc, oneshot, watch};

// 256 KiB TCP windows support ~26 Mbps @ 80 ms RTT and ~10.5 Mbps @ 200 ms RTT
// per stream while halving per-connection smoltcp ring-buffer RSS (from 1 MiB
// to 512 KiB) and preventing 516 KiB musl mmap VMA bloat under high concurrency.
const TCP_RX_BUFFER_BYTES: usize = 256 * 1024;
const TCP_TX_BUFFER_BYTES: usize = 256 * 1024;
const STREAM_MAX_QUEUED_WRITE: usize = 256 * 1024;
const STREAM_READ_CHANNEL_CAP: usize = 32;
const STREAM_WRITE_CHANNEL_CAP: usize = 16;
const STREAM_WRITE_CHUNK_BYTES: usize = 32 * 1024;
const WG_UDP_SOCKET_BUF_BYTES: usize = 4 * 1024 * 1024;
const UDP_RECV_DRAIN_CAP: usize = 128;
const WG_TIMER_INTERVAL: Duration = Duration::from_millis(250);
const DEFAULT_KEEPALIVE_SECS: u16 = 25;
const EPHEMERAL_PORT_START: u16 = 49152;
const EPHEMERAL_PORT_END: u16 = 65534;
// smoltcp's dns::Socket::RETRANSMIT_TIMEOUT is 10s per DNS server.
// A query that transitions to Failed strictly below this threshold after at
// least one decrypted WireGuard IP packet arrived is guaranteed to be an
// authoritative NXDOMAIN / empty-answer reply from the in-tunnel DNS server
// rather than a blackholed-tunnel timeout or local config failure.
const SMOLTCP_DNS_AUTHORITATIVE_MAX_ELAPSED: Duration = Duration::from_secs(9);

/// Marker error attached to `io::ErrorKind::NotFound` when the in-tunnel DNS
/// resolver actively responded that the queried hostname has no usable records
/// (NXDOMAIN or empty answer), proving the WireGuard tunnel is alive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InTunnelDnsNotFound {
    detail: &'static str,
}

impl InTunnelDnsNotFound {
    pub const fn new(detail: &'static str) -> Self {
        Self { detail }
    }
}

impl std::fmt::Display for InTunnelDnsNotFound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.detail)
    }
}

impl std::error::Error for InTunnelDnsNotFound {}

/// Configuration required to spawn a userspace WireGuard + smoltcp reactor.
pub struct ReactorConfig {
    pub slot_id: String,
    pub local_private: x25519::StaticSecret,
    pub peer_public: x25519::PublicKey,
    pub preshared_key: Option<gotatun::noise::PresharedKey>,
    pub endpoint: SocketAddr,
    pub local_addrs: Vec<IpAddr>,
    pub allowed_ips: Vec<IpNet>,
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
    shutdown: Arc<AtomicBool>,
    shutdown_notify: Arc<Notify>,
    handshake_rx: watch::Receiver<Option<Instant>>,
    local_udp_addr: SocketAddr,
}

impl Drop for NetstackHandle {
    fn drop(&mut self) {
        self.shutdown_now();
    }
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
}

enum WriteMsg {
    Data(Bytes),
    Close,
}

struct VirtualIpDevice {
    mtu: usize,
    rx_queue: VecDeque<Packet>,
    tx_queue: VecDeque<BytesMut>,
    rx_packets: u64,
}

impl VirtualIpDevice {
    fn new(mtu: usize) -> Self {
        Self {
            mtu,
            rx_queue: VecDeque::with_capacity(64),
            tx_queue: VecDeque::with_capacity(64),
            rx_packets: 0,
        }
    }
}

struct VirtualRxToken(Packet);
impl RxToken for VirtualRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(self.0.as_ref())
    }
}

struct VirtualTxToken<'a>(&'a mut VecDeque<BytesMut>);
impl<'a> TxToken for VirtualTxToken<'a> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = BytesMut::zeroed(len);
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
    write_rx: Option<mpsc::Receiver<WriteMsg>>,
    write_space_notify: Arc<Notify>,
    write_chunks: VecDeque<Bytes>,
    write_front_offset: usize,
    write_queued_bytes: usize,
    write_closed: bool,
    fin_sent: bool,
    is_listener: bool,
    dropped_at: Option<Instant>,
}

impl Drop for StreamEntry {
    fn drop(&mut self) {
        self.write_rx = None;
        self.write_space_notify.notify_waiters();
    }
}

struct PendingDns {
    handle: QueryHandle,
    name: String,
    fallback_query: Option<DnsQueryType>,
    query_started: Instant,
    rx_packets_at_start: u64,
    reply: oneshot::Sender<io::Result<Vec<IpAddr>>>,
}

struct StreamDropGuard {
    id: u64,
    drop_tx: mpsc::UnboundedSender<u64>,
    wake: Arc<Notify>,
}

impl Drop for StreamDropGuard {
    fn drop(&mut self) {
        let _ = self.drop_tx.send(self.id);
        self.wake.notify_one();
    }
}

/// Owned read half of a [`WgTcpStream`] obtained via [`WgTcpStream::into_split`].
pub struct WgTcpReadHalf {
    local_addr: SocketAddr,
    remote_addr: SocketAddr,
    wake: Arc<Notify>,
    read_rx: mpsc::Receiver<Bytes>,
    read_stash: Bytes,
    _drop_guard: Arc<StreamDropGuard>,
}

impl WgTcpReadHalf {
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn peer_addr(&self) -> SocketAddr {
        self.remote_addr
    }
}

impl Drop for WgTcpReadHalf {
    fn drop(&mut self) {
        self.wake.notify_one();
    }
}

impl AsyncRead for WgTcpReadHalf {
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

/// Owned write half of a [`WgTcpStream`] obtained via [`WgTcpStream::into_split`].
pub struct WgTcpWriteHalf {
    local_addr: SocketAddr,
    remote_addr: SocketAddr,
    wake: Arc<Notify>,
    write_tx: mpsc::Sender<WriteMsg>,
    write_space_notify: Arc<Notify>,
    write_space_wait: Option<Pin<Box<OwnedNotified>>>,
    shutdown_sent: bool,
    _drop_guard: Arc<StreamDropGuard>,
}

impl WgTcpWriteHalf {
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn peer_addr(&self) -> SocketAddr {
        self.remote_addr
    }

    fn poll_send_msg(
        &mut self,
        cx: &mut Context<'_>,
        make_msg: impl FnOnce() -> WriteMsg,
    ) -> Poll<io::Result<()>> {
        let mut make_msg = Some(make_msg);
        loop {
            match self.write_tx.try_reserve() {
                Ok(permit) => {
                    self.write_space_wait = None;
                    permit.send((make_msg.take().unwrap())());
                    self.wake.notify_one();
                    return Poll::Ready(Ok(()));
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    self.write_space_wait = None;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "wgtunnel closed",
                    )));
                }
                Err(mpsc::error::TrySendError::Full(_)) => {
                    self.wake.notify_one();
                    let waiter = self.write_space_wait.get_or_insert_with(|| {
                        Box::pin(Arc::clone(&self.write_space_notify).notified_owned())
                    });
                    match waiter.as_mut().poll(cx) {
                        Poll::Ready(()) => {
                            self.write_space_wait = None;
                            continue;
                        }
                        Poll::Pending => match self.write_tx.try_reserve() {
                            Ok(permit) => {
                                self.write_space_wait = None;
                                permit.send((make_msg.take().unwrap())());
                                self.wake.notify_one();
                                return Poll::Ready(Ok(()));
                            }
                            Err(mpsc::error::TrySendError::Closed(_)) => {
                                self.write_space_wait = None;
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::BrokenPipe,
                                    "wgtunnel closed",
                                )));
                            }
                            Err(mpsc::error::TrySendError::Full(_)) => {
                                return Poll::Pending;
                            }
                        },
                    }
                }
            }
        }
    }
}

impl Drop for WgTcpWriteHalf {
    fn drop(&mut self) {
        self.wake.notify_one();
    }
}

impl AsyncWrite for WgTcpWriteHalf {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let this = self.get_mut();
        if this.shutdown_sent {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "stream write closed",
            )));
        }
        let take = buf.len().min(STREAM_WRITE_CHUNK_BYTES);
        match this.poll_send_msg(cx, || WriteMsg::Data(Bytes::copy_from_slice(&buf[..take]))) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(take)),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.shutdown_sent {
            match this.poll_send_msg(cx, || WriteMsg::Close) {
                Poll::Ready(Ok(())) => {
                    this.shutdown_sent = true;
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Poll::Ready(Ok(()))
    }
}

/// Async TCP stream running inside a userspace `gotatun` + `smoltcp` tunnel.
pub struct WgTcpStream {
    read: WgTcpReadHalf,
    write: WgTcpWriteHalf,
}

impl WgTcpStream {
    pub fn local_addr(&self) -> SocketAddr {
        self.read.local_addr
    }

    pub fn peer_addr(&self) -> SocketAddr {
        self.read.remote_addr
    }

    /// Splits this stream into lock-free owned read and write halves.
    pub fn into_split(self) -> (WgTcpReadHalf, WgTcpWriteHalf) {
        (self.read, self.write)
    }
}

impl AsyncRead for WgTcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.read).poll_read(cx, buf)
    }
}

impl AsyncWrite for WgTcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.write).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.write).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.write).poll_shutdown(cx)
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
        let sock_ref = socket2::SockRef::from(&udp);
        let _ = sock_ref.set_recv_buffer_size(WG_UDP_SOCKET_BUF_BYTES);
        let _ = sock_ref.set_send_buffer_size(WG_UDP_SOCKET_BUF_BYTES);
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
        let (drop_tx, drop_rx) = mpsc::unbounded_channel();
        let wake = Arc::new(Notify::new());
        let shutdown = Arc::new(AtomicBool::new(false));
        let shutdown_notify = Arc::new(Notify::new());
        let (handshake_tx, handshake_rx) = watch::channel(None);

        let reactor_wake = wake.clone();
        let reactor_shutdown = shutdown.clone();
        let reactor_shutdown_notify = shutdown_notify.clone();
        tokio::spawn(async move {
            run_reactor(
                cfg.slot_id,
                udp,
                tunn,
                cfg.local_addrs,
                cfg.allowed_ips,
                cfg.dns_servers,
                cfg.mtu,
                cfg.initiate_handshake,
                cmd_rx,
                drop_rx,
                drop_tx,
                reactor_wake,
                reactor_shutdown,
                reactor_shutdown_notify,
                handshake_tx,
            )
            .await;
        });

        Ok(Self {
            cmd_tx,
            wake,
            shutdown,
            shutdown_notify,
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

    /// Signals immediate non-blocking reactor shutdown (safe to call from `Drop`
    /// even when the command channel is full).
    pub fn shutdown_now(&self) {
        self.shutdown.store(true, Ordering::Release);
        self.shutdown_notify.notify_one();
        self.wake.notify_one();
    }

    #[cfg(test)]
    pub(crate) fn is_closed(&self) -> bool {
        self.cmd_tx.is_closed()
    }

    #[cfg(test)]
    pub(crate) fn closed_watcher(&self) -> ReactorClosedWatcher {
        ReactorClosedWatcher(self.cmd_tx.clone())
    }
}

#[cfg(test)]
pub(crate) struct ReactorClosedWatcher(mpsc::Sender<Cmd>);

#[cfg(test)]
impl ReactorClosedWatcher {
    pub(crate) async fn closed(&self) {
        self.0.closed().await;
    }
}

impl NetstackHandle {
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
        let deadline = tokio::time::Instant::now() + timeout;
        let (tx, rx) = oneshot::channel();
        tokio::time::timeout_at(
            deadline,
            self.cmd_tx.send(Cmd::ResolveDns {
                name: name.to_string(),
                reply: tx,
            }),
        )
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "in-tunnel DNS timed out"))?
        .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "wgtunnel closed"))?;
        self.wake.notify_one();
        match tokio::time::timeout_at(deadline, rx).await {
            Ok(Ok(res)) => res,
            Ok(Err(_)) => Err(io::Error::new(io::ErrorKind::BrokenPipe, "wgtunnel closed")),
            Err(_) => {
                self.wake.notify_one();
                Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "in-tunnel DNS timed out",
                ))
            }
        }
    }

    /// Opens a TCP connection to `remote` through the WireGuard tunnel.
    pub async fn dial_tcp(&self, remote: SocketAddr, timeout: Duration) -> io::Result<WgTcpStream> {
        let deadline = tokio::time::Instant::now() + timeout;
        let (tx, rx) = oneshot::channel();
        tokio::time::timeout_at(
            deadline,
            self.cmd_tx.send(Cmd::DialTcp { remote, reply: tx }),
        )
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "wgtunnel TCP dial timed out"))?
        .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "wgtunnel closed"))?;
        self.wake.notify_one();
        match tokio::time::timeout_at(deadline, rx).await {
            Ok(Ok(res)) => res,
            Ok(Err(_)) => Err(io::Error::new(io::ErrorKind::BrokenPipe, "wgtunnel closed")),
            Err(_) => {
                self.wake.notify_one();
                Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "wgtunnel TCP dial timed out",
                ))
            }
        }
    }

    #[cfg(test)]
    pub(crate) async fn listen_tcp_once(
        &self,
        port: u16,
        timeout: Duration,
    ) -> io::Result<WgTcpStream> {
        let deadline = tokio::time::Instant::now() + timeout;
        let (tx, rx) = oneshot::channel();
        tokio::time::timeout_at(
            deadline,
            self.cmd_tx.send(Cmd::ListenTcp { port, reply: tx }),
        )
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "wgtunnel TCP accept timed out"))?
        .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "wgtunnel closed"))?;
        self.wake.notify_one();
        match tokio::time::timeout_at(deadline, rx).await {
            Ok(Ok(res)) => res,
            Ok(Err(_)) => Err(io::Error::new(io::ErrorKind::BrokenPipe, "wgtunnel closed")),
            Err(_) => {
                self.wake.notify_one();
                Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "wgtunnel TCP accept timed out",
                ))
            }
        }
    }

    /// Gracefully shuts down the reactor task and waits for it to exit.
    pub async fn close(&self) {
        self.shutdown_now();
        self.cmd_tx.closed().await;
    }
}

fn install_routes(
    iface: &mut Interface,
    local_v4: Option<Ipv4Addr>,
    local_v6: Option<Ipv6Addr>,
    allowed_ips: &[IpNet],
    slot_id: &str,
) {
    let gw_v4 = Ipv4Address::new(0, 0, 0, 1);
    let gw_v6 = Ipv6Address::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);

    if allowed_ips.is_empty() {
        if local_v4.is_some() {
            let _ = iface.routes_mut().add_default_ipv4_route(gw_v4);
        }
        if local_v6.is_some() {
            let _ = iface.routes_mut().add_default_ipv6_route(gw_v6);
        }
        return;
    }

    let default_v4 = allowed_ips
        .iter()
        .any(|net| matches!(net, IpNet::V4(v4) if v4.prefix_len() == 0));
    let default_v6 = allowed_ips
        .iter()
        .any(|net| matches!(net, IpNet::V6(v6) if v6.prefix_len() == 0));

    if default_v4 && local_v4.is_some() {
        let _ = iface.routes_mut().add_default_ipv4_route(gw_v4);
    }
    if default_v6 && local_v6.is_some() {
        let _ = iface.routes_mut().add_default_ipv6_route(gw_v6);
    }

    iface.routes_mut().update(|storage| {
        for net in allowed_ips {
            let route = match net {
                IpNet::V4(v4) if v4.prefix_len() > 0 && !default_v4 && local_v4.is_some() => {
                    Route {
                        cidr: IpCidr::new(IpAddress::Ipv4(v4.network()), v4.prefix_len()),
                        via_router: IpAddress::Ipv4(gw_v4),
                        preferred_until: None,
                        expires_at: None,
                    }
                }
                IpNet::V6(v6) if v6.prefix_len() > 0 && !default_v6 && local_v6.is_some() => {
                    Route {
                        cidr: IpCidr::new(IpAddress::Ipv6(v6.network()), v6.prefix_len()),
                        via_router: IpAddress::Ipv6(gw_v6),
                        preferred_until: None,
                        expires_at: None,
                    }
                }
                _ => continue,
            };
            if storage.iter().any(|existing| existing.cidr == route.cidr) {
                continue;
            }
            if storage.push(route).is_err() {
                tracing::warn!(
                    slot = %slot_id,
                    cidr = %net,
                    "wgtunnel smoltcp route table full; skipping AllowedIPs route"
                );
            }
        }
    });
}

#[allow(clippy::too_many_arguments)]
async fn run_reactor(
    slot_id: String,
    udp: UdpSocket,
    mut tunn: Tunn,
    local_addrs: Vec<IpAddr>,
    allowed_ips: Vec<IpNet>,
    dns_servers: Vec<IpAddr>,
    mtu: u16,
    initiate_handshake: bool,
    mut cmd_rx: mpsc::Receiver<Cmd>,
    mut drop_rx: mpsc::UnboundedReceiver<u64>,
    drop_tx_for_streams: mpsc::UnboundedSender<u64>,
    wake: Arc<Notify>,
    shutdown: Arc<AtomicBool>,
    shutdown_notify: Arc<Notify>,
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
    install_routes(&mut iface, local_v4, local_v6, &allowed_ips, &slot_id);

    let mut sockets = SocketSet::new(Vec::new());
    let dns_handle: Option<SocketHandle> = {
        let servers = filter_dns_servers(&dns_servers, local_v4.is_some(), local_v6.is_some());
        if servers.is_empty() {
            None
        } else {
            let dns_sock = dns::Socket::new(&servers, (0..64).map(|_| None).collect::<Vec<_>>());
            Some(sockets.add(dns_sock))
        }
    };

    if initiate_handshake && let Some(init_pkt) = tunn.format_handshake_initiation(false) {
        let _ = send_wg(&udp, init_pkt.into()).await;
    }

    let mut streams: HashMap<u64, StreamEntry> = HashMap::new();
    let mut dns_queries: Vec<PendingDns> = Vec::new();
    let mut next_stream_id: u64 = 1;
    let mut next_ephemeral_port: u16 = EPHEMERAL_PORT_START + (rand::random::<u16>() % 16000);
    let mut udp_rx_buf = BytesMut::with_capacity(65536 * 2);
    let mut wg_timer = tokio::time::interval(WG_TIMER_INTERVAL);
    wg_timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        if shutdown.load(Ordering::Acquire) {
            break;
        }

        // Drain any pending stream drops before pumping sockets.
        while let Ok(drop_id) = drop_rx.try_recv() {
            handle_drop_stream(drop_id, &mut streams);
        }

        // 1. Poll smoltcp and flush any generated IP packets through WireGuard.
        let now = smol_now(started);
        iface.poll(now, &mut device, &mut sockets);
        flush_tx_to_wg(&udp, &mut tunn, &mut device, mtu).await;

        // 2. Pump TCP streams (connects, reads, writes, closes).
        pump_streams(&mut sockets, &mut streams, &drop_tx_for_streams, &wake);

        // 3. Pump in-tunnel DNS queries.
        if let Some(dh) = dns_handle {
            pump_dns(
                &mut iface,
                &mut sockets,
                dh,
                &mut dns_queries,
                device.rx_packets,
            );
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

        if shutdown.load(Ordering::Acquire) {
            break;
        }

        let max_poll_delay = if streams.is_empty() && dns_queries.is_empty() {
            Duration::from_millis(250)
        } else {
            Duration::from_millis(50)
        };
        let poll_delay = iface
            .poll_delay(smol_now(started), &sockets)
            .map(|d| Duration::from_micros(d.total_micros()))
            .unwrap_or(max_poll_delay)
            .min(max_poll_delay);

        if udp_rx_buf.capacity() < 65536 {
            udp_rx_buf.reserve(65536);
        }

        tokio::select! {
            _ = shutdown_notify.notified() => {
                if shutdown.load(Ordering::Acquire) {
                    break;
                }
            }

            Some(drop_id) = drop_rx.recv() => {
                handle_drop_stream(drop_id, &mut streams);
                while let Ok(more_id) = drop_rx.try_recv() {
                    handle_drop_stream(more_id, &mut streams);
                }
            }

            recv = udp.recv_buf(&mut udp_rx_buf) => {
                match recv {
                    Ok(n) if n > 0 => {
                        let pkt_bytes = udp_rx_buf.split();
                        handle_udp_packet(
                            pkt_bytes,
                            &slot_id,
                            &udp,
                            &mut tunn,
                            &mut device,
                            mtu,
                            &handshake_tx,
                        )
                        .await;
                        for _ in 0..UDP_RECV_DRAIN_CAP {
                            if shutdown.load(Ordering::Acquire) {
                                break;
                            }
                            if udp_rx_buf.capacity() < 65536 {
                                udp_rx_buf.reserve(65536);
                            }
                            match udp.try_recv_buf(&mut udp_rx_buf) {
                                Ok(m) if m > 0 => {
                                    let pkt_bytes = udp_rx_buf.split();
                                    handle_udp_packet(
                                        pkt_bytes,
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
                    Ok(_) => {
                        udp_rx_buf.clear();
                    }
                    Err(e) => {
                        udp_rx_buf.clear();
                        tracing::debug!(slot = %slot_id, error = %e, "wgtunnel udp recv error");
                    }
                }
            }

            maybe_cmd = cmd_rx.recv() => {
                let Some(cmd) = maybe_cmd else { break; };
                handle_cmd(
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
                    device.rx_packets,
                );
                // Drain any immediately queued commands to batch work before polling.
                while let Ok(more) = cmd_rx.try_recv() {
                    handle_cmd(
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
                        device.rx_packets,
                    );
                    if shutdown.load(Ordering::Acquire) {
                        break;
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

            _ = wake.notified() => {
                while let Ok(more) = cmd_rx.try_recv() {
                    handle_cmd(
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
                        device.rx_packets,
                    );
                    if shutdown.load(Ordering::Acquire) {
                        break;
                    }
                }
            }

            _ = tokio::time::sleep(poll_delay) => {}
        }
    }
}

fn handle_drop_stream(id: u64, streams: &mut HashMap<u64, StreamEntry>) {
    if let Some(entry) = streams.get_mut(&id) {
        // Graceful TCP linger: stop pushing into the caller's read channel
        // and let `write_rx` finish draining queued chunks before sending FIN,
        // rather than immediately RST-aborting in-flight bytes.
        entry.read_tx = None;
        if entry.write_rx.is_none() {
            entry.write_closed = true;
        }
        if entry.dropped_at.is_none() {
            entry.dropped_at = Some(Instant::now());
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
    rx_packets: u64,
) {
    match cmd {
        Cmd::DialTcp { remote, reply } => {
            if reply.is_closed() {
                return;
            }
            let local_ip = match remote {
                SocketAddr::V4(_) => match local_v4 {
                    Some(v4) => IpAddr::V4(v4),
                    None => {
                        let _ = reply.send(Err(io::Error::new(
                            io::ErrorKind::AddrNotAvailable,
                            "wgtunnel has no IPv4 tunnel address",
                        )));
                        return;
                    }
                },
                SocketAddr::V6(_) => match local_v6 {
                    Some(v6) => IpAddr::V6(v6),
                    None => {
                        let _ = reply.send(Err(io::Error::new(
                            io::ErrorKind::AddrNotAvailable,
                            "wgtunnel has no IPv6 tunnel address",
                        )));
                        return;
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

            let Some(local_port) = alloc_port(next_ephemeral_port, streams) else {
                let _ = reply.send(Err(io::Error::new(
                    io::ErrorKind::AddrInUse,
                    "wgtunnel ephemeral port space exhausted",
                )));
                return;
            };
            let local_ep = IpEndpoint::new(to_smol_ip(local_ip), local_port);
            let remote_ep = IpEndpoint::new(to_smol_ip(remote.ip()), remote.port());
            if let Err(e) = tcp_sock.connect(iface.context(), remote_ep, local_ep) {
                let _ = reply.send(Err(io::Error::other(format!("smoltcp connect: {e:?}"))));
                return;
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
                    write_rx: None,
                    write_space_notify: Arc::new(Notify::new()),
                    write_chunks: VecDeque::new(),
                    write_front_offset: 0,
                    write_queued_bytes: 0,
                    write_closed: false,
                    fin_sent: false,
                    is_listener: false,
                    dropped_at: None,
                },
            );
        }
        #[cfg(test)]
        Cmd::ListenTcp { port, reply } => {
            if reply.is_closed() {
                return;
            }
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
                return;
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
                    write_rx: None,
                    write_space_notify: Arc::new(Notify::new()),
                    write_chunks: VecDeque::new(),
                    write_front_offset: 0,
                    write_queued_bytes: 0,
                    write_closed: false,
                    fin_sent: false,
                    is_listener: true,
                    dropped_at: None,
                },
            );
        }
        Cmd::ResolveDns { name, reply } => {
            if reply.is_closed() {
                return;
            }
            let Some(dh) = dns_handle else {
                let _ = reply.send(Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "wgtunnel has no DNS servers configured",
                )));
                return;
            };
            let (first_qtype, fallback_query) = if local_v4.is_none() && local_v6.is_some() {
                (DnsQueryType::Aaaa, Some(DnsQueryType::A))
            } else {
                (DnsQueryType::A, Some(DnsQueryType::Aaaa))
            };
            let dns_sock = sockets.get_mut::<dns::Socket>(dh);
            match dns_sock.start_query(iface.context(), &name, first_qtype) {
                Ok(handle) => {
                    dns_queries.push(PendingDns {
                        handle,
                        name,
                        fallback_query,
                        query_started: Instant::now(),
                        rx_packets_at_start: rx_packets,
                        reply,
                    });
                }
                Err(e) => {
                    let _ =
                        reply.send(Err(io::Error::other(format!("in-tunnel DNS start: {e:?}"))));
                }
            }
        }
    }
}

fn pump_streams(
    sockets: &mut SocketSet<'static>,
    streams: &mut HashMap<u64, StreamEntry>,
    drop_tx: &mpsc::UnboundedSender<u64>,
    wake: &Arc<Notify>,
) {
    let mut to_remove = Vec::new();
    for (&id, entry) in streams.iter_mut() {
        let sock = sockets.get_mut::<tcp::Socket>(entry.handle);
        let state = sock.state();

        // 1. Resolve pending connect/accept.
        if entry.pending_connect.is_some() {
            if entry
                .pending_connect
                .as_ref()
                .is_some_and(oneshot::Sender::is_closed)
            {
                entry.pending_connect = None;
                sock.abort();
                to_remove.push(id);
                continue;
            }
            if state == tcp::State::Established || state == tcp::State::CloseWait {
                let remote = entry.remote_addr.or_else(|| {
                    sock.remote_endpoint()
                        .map(|ep| SocketAddr::new(from_smol_ip(ep.addr), ep.port))
                });
                let remote = remote.unwrap_or(entry.local_addr);
                entry.remote_addr = Some(remote);
                let (read_tx, read_rx) = mpsc::channel(STREAM_READ_CHANNEL_CAP);
                let (write_tx, write_rx) = mpsc::channel(STREAM_WRITE_CHANNEL_CAP);
                entry.read_tx = Some(read_tx);
                entry.write_rx = Some(write_rx);
                let drop_guard = Arc::new(StreamDropGuard {
                    id,
                    drop_tx: drop_tx.clone(),
                    wake: wake.clone(),
                });
                let stream = WgTcpStream {
                    read: WgTcpReadHalf {
                        local_addr: entry.local_addr,
                        remote_addr: remote,
                        wake: wake.clone(),
                        read_rx,
                        read_stash: Bytes::new(),
                        _drop_guard: Arc::clone(&drop_guard),
                    },
                    write: WgTcpWriteHalf {
                        local_addr: entry.local_addr,
                        remote_addr: remote,
                        wake: wake.clone(),
                        write_tx,
                        write_space_notify: Arc::clone(&entry.write_space_notify),
                        write_space_wait: None,
                        shutdown_sent: false,
                        _drop_guard: drop_guard,
                    },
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

        // 2. Pump writes into smoltcp TX buffer directly from VecDeque<Bytes> with backpressure.
        let mut drained_write_msgs = false;
        loop {
            while sock.can_send() {
                let Some(front) = entry.write_chunks.front() else {
                    break;
                };
                let slice = &front[entry.write_front_offset..];
                match sock.send_slice(slice) {
                    Ok(0) | Err(_) => break,
                    Ok(sent) => {
                        entry.write_front_offset += sent;
                        entry.write_queued_bytes = entry.write_queued_bytes.saturating_sub(sent);
                        if entry.write_front_offset >= front.len() {
                            entry.write_chunks.pop_front();
                            entry.write_front_offset = 0;
                        }
                    }
                }
            }

            if entry.write_queued_bytes >= STREAM_MAX_QUEUED_WRITE {
                break;
            }
            let Some(rx) = entry.write_rx.as_mut() else {
                break;
            };
            match rx.try_recv() {
                Ok(WriteMsg::Data(chunk)) => {
                    drained_write_msgs = true;
                    if !chunk.is_empty() {
                        entry.write_queued_bytes += chunk.len();
                        entry.write_chunks.push_back(chunk);
                    }
                }
                Ok(WriteMsg::Close) => {
                    drained_write_msgs = true;
                    entry.write_closed = true;
                    entry.write_rx = None;
                    break;
                }
                Err(mpsc::error::TryRecvError::Empty) => break,
                Err(mpsc::error::TryRecvError::Disconnected) => {
                    entry.write_closed = true;
                    entry.write_rx = None;
                    break;
                }
            }
        }
        if drained_write_msgs {
            entry.write_space_notify.notify_waiters();
        }

        // If socket cannot send anymore, drop write receiver so callers see BrokenPipe.
        if !sock.may_send() && (entry.write_rx.is_some() || !entry.write_chunks.is_empty()) {
            entry.write_chunks.clear();
            entry.write_front_offset = 0;
            entry.write_queued_bytes = 0;
            entry.write_rx = None;
            entry.write_space_notify.notify_waiters();
        }

        // 3. Send TCP FIN once caller requested shutdown and all queued chunks drained.
        if entry.write_closed
            && !entry.fin_sent
            && entry.write_chunks.is_empty()
            && entry.write_rx.is_none()
        {
            sock.close();
            entry.fin_sent = true;
        }

        // 4. Pump reads out of smoltcp RX buffer into bounded channel (native TCP flow control!).
        if let Some(ref read_tx) = entry.read_tx {
            let mut rx_closed = false;
            while sock.can_recv() {
                match read_tx.try_reserve() {
                    Ok(permit) => {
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
                    Err(mpsc::error::TrySendError::Full(_)) => {
                        // Reader channel full: stop pulling so smoltcp shrinks TCP window naturally.
                        break;
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => {
                        rx_closed = true;
                        break;
                    }
                }
            }
            if rx_closed || (!sock.may_recv() && !sock.can_recv()) {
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
            let drained =
                entry.write_chunks.is_empty() && entry.write_rx.is_none() && sock.send_queue() == 0;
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
            entry.write_rx = None;
            entry.write_space_notify.notify_waiters();
            to_remove.push(id);
        }
    }

    for id in to_remove {
        if let Some(entry) = streams.remove(&id) {
            sockets.remove(entry.handle);
        }
    }
}

fn filter_dns_servers(dns_servers: &[IpAddr], has_v4: bool, has_v6: bool) -> Vec<IpAddress> {
    dns_servers
        .iter()
        .copied()
        .filter(|ip| {
            !ip.is_unspecified()
                && match ip {
                    IpAddr::V4(_) => has_v4,
                    IpAddr::V6(_) => has_v6,
                }
        })
        .map(to_smol_ip)
        .collect()
}

fn is_authoritative_dns_not_found(
    elapsed: Duration,
    rx_packets_before: u64,
    rx_packets_now: u64,
) -> bool {
    rx_packets_now != rx_packets_before && elapsed < SMOLTCP_DNS_AUTHORITATIVE_MAX_ELAPSED
}

fn pump_dns(
    iface: &mut Interface,
    sockets: &mut SocketSet<'static>,
    dns_handle: SocketHandle,
    queries: &mut Vec<PendingDns>,
    rx_packets: u64,
) {
    let mut i = 0;
    while i < queries.len() {
        let dns_sock = sockets.get_mut::<dns::Socket>(dns_handle);
        if queries[i].reply.is_closed() {
            let q = queries.swap_remove(i);
            dns_sock.cancel_query(q.handle);
            continue;
        }
        match dns_sock.get_query_result(queries[i].handle) {
            Ok(addrs) => {
                let q = queries.swap_remove(i);
                let out: Vec<IpAddr> = addrs.into_iter().map(from_smol_ip).collect();
                if out.is_empty() {
                    let _ = q.reply.send(Err(io::Error::new(
                        io::ErrorKind::NotFound,
                        InTunnelDnsNotFound::new("in-tunnel DNS returned no addresses"),
                    )));
                } else {
                    let _ = q.reply.send(Ok(out));
                }
            }
            Err(GetQueryResultError::Pending) => {
                i += 1;
            }
            Err(GetQueryResultError::Failed) => {
                let elapsed = queries[i].query_started.elapsed();
                let authoritative = is_authoritative_dns_not_found(
                    elapsed,
                    queries[i].rx_packets_at_start,
                    rx_packets,
                );
                if authoritative && let Some(next_qtype) = queries[i].fallback_query.take() {
                    let name = queries[i].name.clone();
                    if let Ok(new_handle) = dns_sock.start_query(iface.context(), &name, next_qtype)
                    {
                        queries[i].handle = new_handle;
                        queries[i].query_started = Instant::now();
                        queries[i].rx_packets_at_start = rx_packets;
                        i += 1;
                        continue;
                    }
                }
                let q = queries.swap_remove(i);
                let err = if authoritative {
                    io::Error::new(
                        io::ErrorKind::NotFound,
                        InTunnelDnsNotFound::new("in-tunnel DNS lookup failed"),
                    )
                } else if elapsed >= SMOLTCP_DNS_AUTHORITATIVE_MAX_ELAPSED {
                    io::Error::new(io::ErrorKind::TimedOut, "in-tunnel DNS timed out")
                } else {
                    io::Error::new(io::ErrorKind::NotFound, "in-tunnel DNS lookup failed")
                };
                let _ = q.reply.send(Err(err));
            }
        }
    }
}

async fn handle_udp_packet(
    raw: BytesMut,
    slot_id: &str,
    udp: &UdpSocket,
    tunn: &mut Tunn,
    device: &mut VirtualIpDevice,
    mtu: u16,
    handshake_tx: &watch::Sender<Option<Instant>>,
) {
    let pkt = Packet::from_bytes(raw);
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
                device.rx_packets = device.rx_packets.wrapping_add(1);
                device.rx_queue.push_back(ip_pkt.into_bytes());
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
        let pkt = Packet::from_bytes(raw_ip);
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

fn alloc_port(next: &mut u16, streams: &HashMap<u64, StreamEntry>) -> Option<u16> {
    let total = usize::from(EPHEMERAL_PORT_END - EPHEMERAL_PORT_START) + 1;
    for _ in 0..total {
        let candidate = *next;
        *next = if *next >= EPHEMERAL_PORT_END {
            EPHEMERAL_PORT_START
        } else {
            *next + 1
        };
        if !streams.values().any(|s| s.local_addr.port() == candidate) {
            return Some(candidate);
        }
    }
    None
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    use std::task::{Wake, Waker};

    struct CountingWaker(AtomicUsize);

    impl Wake for CountingWaker {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }

        fn wake_by_ref(self: &Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn test_iface(
        local_v4: Option<Ipv4Addr>,
        local_v6: Option<Ipv6Addr>,
        allowed_ips: &[IpNet],
    ) -> Interface {
        let mut device = VirtualIpDevice::new(1420);
        let iface_cfg = IfaceConfig::new(HardwareAddress::Ip);
        let mut iface = Interface::new(iface_cfg, &mut device, SmolInstant::from_millis(0));
        iface.update_ip_addrs(|addrs| {
            if let Some(v4) = local_v4 {
                let _ = addrs.push(IpCidr::new(IpAddress::Ipv4(v4), 32));
            }
            if let Some(v6) = local_v6 {
                let _ = addrs.push(IpCidr::new(IpAddress::Ipv6(v6), 128));
            }
        });
        install_routes(&mut iface, local_v4, local_v6, allowed_ips, "test-slot");
        iface
    }

    #[test]
    fn install_routes_respects_allowed_ips() {
        let v4 = Some(Ipv4Addr::new(10, 64, 0, 2));
        let v6 = Some(Ipv6Addr::new(0xfc00, 0xbbbb, 0, 0, 0, 0, 0, 2));

        // Empty AllowedIPs installs defaults for configured families.
        let iface = test_iface(v4, v6, &[]);
        assert!(iface.routes().get_default_ipv4_route().is_some());
        assert!(iface.routes().get_default_ipv6_route().is_some());

        // IPv4-only default AllowedIPs skips default IPv6 route.
        let iface = test_iface(v4, v6, &["0.0.0.0/0".parse().unwrap()]);
        assert!(iface.routes().get_default_ipv4_route().is_some());
        assert!(iface.routes().get_default_ipv6_route().is_none());

        // IPv6-only default AllowedIPs skips default IPv4 route.
        let iface = test_iface(v4, v6, &["::/0".parse().unwrap()]);
        assert!(iface.routes().get_default_ipv4_route().is_none());
        assert!(iface.routes().get_default_ipv6_route().is_some());

        // Specific CIDR AllowedIPs installs explicit prefix route without defaults.
        let mut iface = test_iface(v4, None, &["10.64.0.0/16".parse().unwrap()]);
        assert!(iface.routes().get_default_ipv4_route().is_none());
        let mut installed = Vec::new();
        iface.routes_mut().update(|storage| {
            installed.extend(storage.iter().map(|r| r.cidr));
        });
        assert_eq!(
            installed,
            vec![IpCidr::new(
                IpAddress::Ipv4(Ipv4Addr::new(10, 64, 0, 0)),
                16
            )]
        );
    }

    #[test]
    fn poll_write_and_shutdown_park_without_spinning_and_drop_uses_unbounded_channel() {
        let (write_tx, mut write_rx) = mpsc::channel(1);
        let (drop_tx, mut drop_rx) = mpsc::unbounded_channel();
        let wake = Arc::new(Notify::new());
        let write_space_notify = Arc::new(Notify::new());
        let (_read_tx, read_rx) = mpsc::channel(4);

        // Fill the bounded per-stream write channel to capacity.
        write_tx
            .try_send(WriteMsg::Data(Bytes::from_static(b"prefill")))
            .unwrap();

        let drop_guard = Arc::new(StreamDropGuard {
            id: 42,
            drop_tx,
            wake: Arc::clone(&wake),
        });
        let local_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 64, 0, 2)), 50000);
        let remote_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 64, 0, 1)), 8080);

        let mut stream = WgTcpStream {
            read: WgTcpReadHalf {
                local_addr,
                remote_addr,
                wake: Arc::clone(&wake),
                read_rx,
                read_stash: Bytes::new(),
                _drop_guard: Arc::clone(&drop_guard),
            },
            write: WgTcpWriteHalf {
                local_addr,
                remote_addr,
                wake,
                write_tx: write_tx.clone(),
                write_space_notify: Arc::clone(&write_space_notify),
                write_space_wait: None,
                shutdown_sent: false,
                _drop_guard: drop_guard,
            },
        };

        let counter = Arc::new(CountingWaker(AtomicUsize::new(0)));
        let waker = Waker::from(Arc::clone(&counter));
        let mut cx = Context::from_waker(&waker);

        // 1. poll_write must park cleanly (no self-wake busy-loop) when write_tx is full.
        assert!(matches!(
            Pin::new(&mut stream).poll_write(&mut cx, b"hello"),
            Poll::Pending
        ));
        assert_eq!(
            counter.0.load(Ordering::SeqCst),
            0,
            "poll_write must not busy-loop wake itself when write_tx is full"
        );

        // Reactor drains channel and notifies space waiters.
        let _ = write_rx.try_recv().unwrap();
        write_space_notify.notify_waiters();
        assert_eq!(counter.0.load(Ordering::SeqCst), 1);

        // Retry poll_write: enqueues WriteMsg::Data and returns Ready immediately without oneshot RPC.
        assert!(matches!(
            Pin::new(&mut stream).poll_write(&mut cx, b"hello"),
            Poll::Ready(Ok(5))
        ));
        match write_rx.try_recv().unwrap() {
            WriteMsg::Data(data) => assert_eq!(&data[..], b"hello"),
            WriteMsg::Close => panic!("expected WriteMsg::Data"),
        }

        // 2. Refill write_tx; poll_shutdown must NOT set shutdown_sent or spin.
        write_tx
            .try_send(WriteMsg::Data(Bytes::from_static(b"prefill2")))
            .unwrap();
        counter.0.store(0, Ordering::SeqCst);
        assert!(matches!(
            Pin::new(&mut stream).poll_shutdown(&mut cx),
            Poll::Pending
        ));
        assert!(!stream.write.shutdown_sent);
        assert_eq!(
            counter.0.load(Ordering::SeqCst),
            0,
            "poll_shutdown must not busy-loop wake itself when write_tx is full"
        );

        // Drain channel and notify waiters; retry poll_shutdown succeeds and sends WriteMsg::Close.
        let _ = write_rx.try_recv().unwrap();
        write_space_notify.notify_waiters();
        assert_eq!(counter.0.load(Ordering::SeqCst), 1);
        assert!(matches!(
            Pin::new(&mut stream).poll_shutdown(&mut cx),
            Poll::Ready(Ok(()))
        ));
        assert!(stream.write.shutdown_sent);
        assert!(matches!(write_rx.try_recv().unwrap(), WriteMsg::Close));

        // 3. into_split only delivers drop_id once BOTH halves drop.
        let (read_half, write_half) = stream.into_split();
        drop(write_half);
        assert!(drop_rx.try_recv().is_err());
        drop(read_half);
        assert_eq!(drop_rx.try_recv().unwrap(), 42);
    }

    #[test]
    fn alloc_port_skips_occupied_ports() {
        let mut sockets = SocketSet::new(Vec::new());
        let mut streams = HashMap::new();
        let handle = sockets.add(tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0u8; 64]),
            tcp::SocketBuffer::new(vec![0u8; 64]),
        ));
        streams.insert(
            1,
            StreamEntry {
                handle,
                local_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 64, 0, 2)), 50000),
                remote_addr: None,
                pending_connect: None,
                read_tx: None,
                write_rx: None,
                write_space_notify: Arc::new(Notify::new()),
                write_chunks: VecDeque::new(),
                write_front_offset: 0,
                write_queued_bytes: 0,
                write_closed: false,
                fin_sent: false,
                is_listener: false,
                dropped_at: None,
            },
        );
        let mut next = 50000;
        assert_eq!(alloc_port(&mut next, &streams), Some(50001));
        assert_eq!(next, 50002);
    }

    #[test]
    fn pump_streams_aborts_timed_out_pending_connect_immediately() {
        let mut device = VirtualIpDevice::new(1420);
        let iface_cfg = IfaceConfig::new(HardwareAddress::Ip);
        let mut iface = Interface::new(iface_cfg, &mut device, SmolInstant::from_millis(0));
        let local_v4 = Ipv4Addr::new(10, 64, 0, 2);
        iface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::new(IpAddress::Ipv4(local_v4), 32));
        });
        install_routes(&mut iface, Some(local_v4), None, &[], "test");

        let mut sockets = SocketSet::new(Vec::new());
        let mut streams = HashMap::new();
        let mut dns_queries = Vec::new();
        let mut next_stream_id = 1;
        let mut next_ephemeral_port = 50000;

        let (reply_tx, reply_rx) = oneshot::channel();
        handle_cmd(
            Cmd::DialTcp {
                remote: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)), 443),
                reply: reply_tx,
            },
            &mut iface,
            &mut sockets,
            None,
            &mut streams,
            &mut dns_queries,
            &mut next_stream_id,
            &mut next_ephemeral_port,
            Some(local_v4),
            None,
            0,
        );
        assert_eq!(streams.len(), 1);
        assert_eq!(sockets.iter().count(), 1);

        // Caller times out and drops its oneshot::Receiver before SYN-ACK arrives.
        drop(reply_rx);

        let (drop_tx, _drop_rx) = mpsc::unbounded_channel();
        let wake = Arc::new(Notify::new());
        pump_streams(&mut sockets, &mut streams, &drop_tx, &wake);

        assert!(
            streams.is_empty(),
            "timed-out pending connect should be removed immediately"
        );
        assert_eq!(
            sockets.iter().count(),
            0,
            "smoltcp TCP socket should be aborted and removed immediately"
        );
    }

    #[tokio::test]
    async fn shutdown_succeeds_even_when_cmd_channel_is_full() {
        let local_secret = x25519::StaticSecret::from([88u8; 32]);
        let peer_secret = x25519::StaticSecret::from([99u8; 32]);
        let peer_pub = x25519::PublicKey::from(&peer_secret);
        let dummy_peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let peer_addr = dummy_peer.local_addr().unwrap();

        let handle = NetstackHandle::spawn(ReactorConfig {
            slot_id: "full-cmd-shutdown".into(),
            local_private: local_secret,
            peer_public: peer_pub,
            preshared_key: None,
            endpoint: peer_addr,
            local_addrs: vec![IpAddr::V4(Ipv4Addr::new(10, 64, 0, 2))],
            allowed_ips: vec!["0.0.0.0/0".parse().unwrap()],
            dns_servers: vec![],
            mtu: 1420,
            bind_addr: None,
            initiate_handshake: false,
        })
        .await
        .unwrap();

        let watcher = handle.closed_watcher();
        // Saturate cmd_tx up to its bounded capacity before dropping the handle.
        for _ in 0..256 {
            let (tx, _rx) = oneshot::channel();
            let _ = handle.cmd_tx.try_send(Cmd::ResolveDns {
                name: "noop.invalid".into(),
                reply: tx,
            });
        }

        drop(handle);

        tokio::time::timeout(Duration::from_secs(2), watcher.closed())
            .await
            .expect("reactor should shut down via AtomicBool+Notify even when cmd_tx is full");
    }

    #[test]
    fn authoritative_dns_not_found_distinguishes_reply_from_timeout_and_local_errors() {
        // Fast failure after decrypted WG packet arrived => authoritative NXDOMAIN/empty answer.
        assert!(is_authoritative_dns_not_found(
            Duration::from_millis(120),
            10,
            11
        ));
        // Wrapping counter increment is still detected.
        assert!(is_authoritative_dns_not_found(
            Duration::from_millis(120),
            u64::MAX,
            0
        ));
        // Zero decrypted packets arrived => local failure, NOT authoritative server reply.
        assert!(!is_authoritative_dns_not_found(
            Duration::from_millis(1),
            10,
            10
        ));
        // Elapsed >= 9s => smoltcp RETRANSMIT_TIMEOUT (10s), NOT authoritative reply.
        assert!(!is_authoritative_dns_not_found(
            Duration::from_secs(10),
            10,
            25
        ));
    }

    #[test]
    fn filter_dns_servers_drops_unspecified_and_unmatched_families() {
        let servers = vec![
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            IpAddr::V4(Ipv4Addr::new(10, 64, 0, 1)),
            IpAddr::V6("fc00:bbbb:bbbb:bb01::1".parse().unwrap()),
        ];
        assert_eq!(
            filter_dns_servers(&servers, true, false),
            vec![IpAddress::Ipv4(Ipv4Address::new(10, 64, 0, 1))]
        );
        assert_eq!(
            filter_dns_servers(&servers, false, true),
            vec![to_smol_ip(
                "fc00:bbbb:bbbb:bb01::1".parse::<IpAddr>().unwrap()
            )]
        );
        assert!(filter_dns_servers(&servers, false, false).is_empty());
    }
}
