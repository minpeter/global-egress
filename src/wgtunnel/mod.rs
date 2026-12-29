//! Userspace WireGuard tunnel backed by `gotatun` + `smoltcp`.
//!
//! Each [`Tunnel`] owns a self-contained WireGuard Noise state machine and a
//! virtual `smoltcp` IP/TCP/DNS interface over an ephemeral UDP socket. Hundreds
//! of tunnels can run concurrently inside one unprivileged process even when
//! every slot claims the same local tunnel IP address.

pub mod keys;
pub mod netstack;

use crate::catalog::{DEFAULT_MTU, Slot, split_host_port};
pub use netstack::InTunnelDnsNotFound;
use netstack::{NetstackHandle, ReactorConfig, WgTcpStream};
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use thiserror::Error;
use tokio::net::lookup_host;

/// Default WireGuard persistent keepalive interval.
pub const DEFAULT_KEEPALIVE: Duration = Duration::from_secs(25);

const DNS_CACHE_TTL: Duration = Duration::from_secs(5 * 60);
const DNS_CACHE_MAX_ENTRIES: usize = 2048;

#[derive(Debug, Error)]
#[error("{0}")]
pub struct TunnelError(pub String);

struct DnsCache {
    entries: Mutex<HashMap<String, (Vec<IpAddr>, Instant)>>,
    ttl: Duration,
    max_entries: usize,
}

impl DnsCache {
    fn new() -> Self {
        Self::with_limits(DNS_CACHE_TTL, DNS_CACHE_MAX_ENTRIES)
    }

    fn with_limits(ttl: Duration, max_entries: usize) -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
            ttl,
            max_entries,
        }
    }

    fn normalize(name: &str) -> String {
        name.trim_end_matches('.').to_ascii_lowercase()
    }

    fn get(&self, name: &str) -> Option<Vec<IpAddr>> {
        self.get_at(name, Instant::now())
    }

    fn get_at(&self, name: &str, now: Instant) -> Option<Vec<IpAddr>> {
        let key = Self::normalize(name);
        let mut guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((addrs, expires_at)) = guard.get(&key) {
            if *expires_at > now {
                return Some(addrs.clone());
            }
            guard.remove(&key);
        }
        None
    }

    #[cfg(test)]
    fn insert(&self, name: &str, addrs: Vec<IpAddr>) {
        self.insert_with_ttl_at(name, addrs, self.ttl, Instant::now());
    }

    fn insert_with_ttl(&self, name: &str, addrs: Vec<IpAddr>, ttl: Duration) {
        self.insert_with_ttl_at(name, addrs, ttl, Instant::now());
    }

    #[cfg(test)]
    fn insert_at(&self, name: &str, addrs: Vec<IpAddr>, now: Instant) {
        self.insert_with_ttl_at(name, addrs, self.ttl, now);
    }

    fn insert_with_ttl_at(&self, name: &str, addrs: Vec<IpAddr>, ttl: Duration, now: Instant) {
        if addrs.is_empty() || self.max_entries == 0 || ttl.is_zero() {
            return;
        }
        let key = Self::normalize(name);
        let expires_at = now + ttl;
        let mut guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        if !guard.contains_key(&key) && guard.len() >= self.max_entries {
            guard.retain(|_, (_, exp)| *exp > now);
            if guard.len() >= self.max_entries
                && let Some(oldest_key) = guard
                    .iter()
                    .min_by_key(|(_, (_, exp))| *exp)
                    .map(|(k, _)| k.clone())
            {
                guard.remove(&oldest_key);
            }
        }
        guard.insert(key, (addrs, expires_at));
    }

    fn invalidate(&self, name: &str) {
        let key = Self::normalize(name);
        let mut guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        guard.remove(&key);
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.entries.lock().unwrap_or_else(|e| e.into_inner()).len()
    }
}

/// Live userspace WireGuard tunnel.
pub struct Tunnel {
    slot: Slot,
    handle: NetstackHandle,
    dns_cache: DnsCache,
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        self.handle.shutdown_now();
    }
}

impl Tunnel {
    /// Opens a userspace WireGuard tunnel for `slot` and sends an immediate
    /// Noise handshake initiation.
    pub async fn open(slot: Slot) -> Result<Self, TunnelError> {
        let endpoint = resolve_endpoint(&slot.endpoint)
            .await
            .map_err(|e| TunnelError(format!("wgtunnel {}: {e}", slot.id)))?;
        let local_private = keys::decode_static_secret(&slot.private_key)
            .map_err(|e| TunnelError(format!("wgtunnel {}: {e}", slot.id)))?;
        let peer_public = keys::decode_public_key(&slot.peer_public_key)
            .map_err(|e| TunnelError(format!("wgtunnel {}: {e}", slot.id)))?;
        let preshared_key = match &slot.peer_preshared_key {
            Some(psk) if !psk.is_empty() => Some(
                keys::decode_preshared_key(psk)
                    .map_err(|e| TunnelError(format!("wgtunnel {}: {e}", slot.id)))?,
            ),
            _ => None,
        };
        let mtu = if slot.mtu == 0 { DEFAULT_MTU } else { slot.mtu };

        let handle = NetstackHandle::spawn(ReactorConfig {
            slot_id: slot.id.clone(),
            local_private,
            peer_public,
            preshared_key,
            endpoint,
            local_addrs: slot.addresses.clone(),
            allowed_ips: slot.allowed_ips.clone(),
            dns_servers: slot.dns.clone(),
            mtu,
            bind_addr: None,
            initiate_handshake: true,
        })
        .await
        .map_err(|e| TunnelError(format!("wgtunnel {}: spawn reactor: {e}", slot.id)))?;

        Ok(Self {
            slot,
            handle,
            dns_cache: DnsCache::new(),
        })
    }

    pub fn slot(&self) -> &Slot {
        &self.slot
    }

    /// Waits for the initial WireGuard Noise handshake to complete.
    pub async fn wait_handshake(&self, timeout: Duration) -> Result<(), TunnelError> {
        self.handle
            .wait_handshake(timeout)
            .await
            .map_err(|e| TunnelError(format!("wgtunnel {}: {e}", self.slot.id)))
    }

    /// Returns the instant of the last completed handshake, if any.
    pub fn last_handshake(&self) -> Option<Instant> {
        self.handle.last_handshake()
    }

    /// Opens a TCP connection to `host:port` through the tunnel.
    ///
    /// Hostnames are resolved using the tunnel's configured DNS servers inside
    /// `smoltcp` (with a 5-minute in-tunnel cache) so DNS never leaks to the
    /// host resolver. DNS resolution and TCP connect share a single `timeout`
    /// deadline.
    pub async fn dial_tcp(
        &self,
        host: &str,
        port: u16,
        timeout: Duration,
    ) -> io::Result<WgTcpStream> {
        self.dial_tcp_measured(host, port, timeout, None)
            .await
            .map(|(stream, _)| stream)
    }

    /// Opens a TCP connection to `host:port` through the tunnel and returns
    /// both the connected stream and the pure TCP connect RTT (excluding
    /// in-tunnel DNS resolution latency).
    ///
    /// When `dns_ttl` is `Some`, newly resolved DNS entries are cached for that
    /// duration instead of the default 5-minute TTL. If a cached IP fails TCP
    /// connect, its cache entry is immediately invalidated so subsequent dials
    /// re-resolve fresh addresses.
    pub async fn dial_tcp_measured(
        &self,
        host: &str,
        port: u16,
        timeout: Duration,
        dns_ttl: Option<Duration>,
    ) -> io::Result<(WgTcpStream, Duration)> {
        let deadline = tokio::time::Instant::now() + timeout;
        let clean = host.trim_start_matches('[').trim_end_matches(']');
        let (target_ip, from_cache): (IpAddr, bool) = if let Ok(ip) = clean.parse::<IpAddr>() {
            (ip, false)
        } else {
            let (addrs, cached_hit) = if let Some(cached) = self.dns_cache.get(clean) {
                (cached, true)
            } else {
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                if remaining.is_zero() {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "in-tunnel DNS timed out",
                    ));
                }
                let resolved = self.handle.resolve_dns(clean, remaining).await?;
                if !resolved.is_empty() {
                    let ttl = dns_ttl.unwrap_or(self.dns_cache.ttl);
                    self.dns_cache.insert_with_ttl(clean, resolved.clone(), ttl);
                }
                (resolved, false)
            };
            let ip = select_tunnel_ip(&addrs, &self.slot.addresses).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    InTunnelDnsNotFound::new("in-tunnel DNS returned no usable address"),
                )
            })?;
            (ip, cached_hit)
        };
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "wgtunnel TCP dial timed out",
            ));
        }
        let tcp_started = Instant::now();
        match self
            .handle
            .dial_tcp(SocketAddr::new(target_ip, port), remaining)
            .await
        {
            Ok(stream) => Ok((stream, tcp_started.elapsed())),
            Err(err) => {
                if from_cache {
                    self.dns_cache.invalidate(clean);
                }
                Err(err)
            }
        }
    }

    /// Gracefully shuts down the tunnel reactor.
    pub async fn close(&self) {
        self.handle.close().await;
    }
}

fn select_tunnel_ip(addrs: &[IpAddr], local_addrs: &[IpAddr]) -> Option<IpAddr> {
    let has_v4 = local_addrs.iter().any(IpAddr::is_ipv4);
    if has_v4 {
        addrs
            .iter()
            .copied()
            .find(IpAddr::is_ipv4)
            .or_else(|| addrs.first().copied())
    } else {
        addrs
            .iter()
            .copied()
            .find(IpAddr::is_ipv6)
            .or_else(|| addrs.first().copied())
    }
}

/// Resolves the WireGuard peer UDP endpoint using the host resolver (the only
/// lookup that happens outside the tunnel).
async fn resolve_endpoint(endpoint: &str) -> io::Result<SocketAddr> {
    let (host, port) = split_host_port(endpoint)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, port));
    }
    let addrs: Vec<SocketAddr> = lookup_host((host, port)).await?.collect();
    if addrs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "resolve endpoint: no addresses",
        ));
    }
    Ok(addrs
        .iter()
        .copied()
        .find(SocketAddr::is_ipv4)
        .unwrap_or(addrs[0]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use gotatun::x25519;
    use std::net::Ipv4Addr;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Full in-process loopback test of TWO `gotatun` + `smoltcp` userspace
    /// WireGuard tunnels: completes real Noise_IKpsk2 handshake over localhost
    /// UDP, opens a real TCP connection inside the tunnel, echoes 128 KiB with
    /// half-close, and verifies byte-for-byte integrity!
    #[tokio::test]
    async fn loopback_gotatun_smoltcp_handshake_and_tcp_echo() {
        let client_secret = x25519::StaticSecret::from([11u8; 32]);
        let client_pub = x25519::PublicKey::from(&client_secret);
        let server_secret = x25519::StaticSecret::from([22u8; 32]);
        let server_pub = x25519::PublicKey::from(&server_secret);
        let psk_a = gotatun::noise::PresharedKey::new([33u8; 32]);
        let psk_b = gotatun::noise::PresharedKey::new([33u8; 32]);

        // Reserve two localhost UDP ports so both peers know each other's endpoint.
        let probe_a = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr_a = probe_a.local_addr().unwrap();
        let probe_b = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr_b = probe_b.local_addr().unwrap();
        drop(probe_a);
        drop(probe_b);

        let server = NetstackHandle::spawn(ReactorConfig {
            slot_id: "loopback-server".into(),
            local_private: server_secret,
            peer_public: client_pub,
            preshared_key: Some(psk_b),
            endpoint: addr_a,
            local_addrs: vec![IpAddr::V4(Ipv4Addr::new(10, 64, 0, 1))],
            allowed_ips: vec![],
            dns_servers: vec![],
            mtu: 1420,
            bind_addr: Some(addr_b),
            initiate_handshake: false,
        })
        .await
        .unwrap();

        let client = NetstackHandle::spawn(ReactorConfig {
            slot_id: "loopback-client".into(),
            local_private: client_secret,
            peer_public: server_pub,
            preshared_key: Some(psk_a),
            endpoint: addr_b,
            local_addrs: vec![IpAddr::V4(Ipv4Addr::new(10, 64, 0, 2))],
            allowed_ips: vec![],
            dns_servers: vec![],
            mtu: 1420,
            bind_addr: Some(addr_a),
            initiate_handshake: true,
        })
        .await
        .unwrap();

        // Wait for real WireGuard Noise handshake completion!
        client
            .wait_handshake(Duration::from_secs(5))
            .await
            .expect("client handshake");
        server
            .wait_handshake(Duration::from_secs(5))
            .await
            .expect("server handshake");

        // Spawn server TCP echo listener on 10.64.0.1:8080 inside smoltcp.
        let server = std::sync::Arc::new(server);
        let server_for_task = std::sync::Arc::clone(&server);
        let srv_task = tokio::spawn(async move {
            let mut conn = server_for_task
                .listen_tcp_once(8080, Duration::from_secs(5))
                .await
                .expect("server accept");
            let mut buf = Vec::new();
            conn.read_to_end(&mut buf).await.expect("server read");
            conn.write_all(&buf).await.expect("server write");
            conn.shutdown().await.expect("server shutdown");
            // Intentionally drop `conn` immediately after shutdown to verify
            // graceful TCP linger drains all 128 KiB + FIN without RST truncation.
            drop(conn);
        });

        let mut stream = client
            .dial_tcp(
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 64, 0, 1)), 8080),
                Duration::from_secs(5),
            )
            .await
            .expect("client dial_tcp");

        // Echo 128 KiB across encrypted WireGuard packets + smoltcp TCP segmentation.
        let payload: Vec<u8> = (0..(128 * 1024)).map(|i| (i % 251) as u8).collect();
        stream.write_all(&payload).await.expect("client write");
        stream.shutdown().await.expect("client half-close");

        let mut echoed = Vec::new();
        stream.read_to_end(&mut echoed).await.expect("client read");
        assert_eq!(echoed.len(), payload.len());
        assert_eq!(echoed, payload);

        srv_task.await.unwrap();
        client.close().await;
        server.close().await;
    }

    #[tokio::test]
    async fn tunnel_drop_shuts_down_reactor_and_releases_udp_socket() {
        use base64::{Engine as _, engine::general_purpose::STANDARD};

        let local_secret = x25519::StaticSecret::from([44u8; 32]);
        let peer_secret = x25519::StaticSecret::from([55u8; 32]);
        let peer_pub = x25519::PublicKey::from(&peer_secret);

        let dummy_peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let peer_addr = dummy_peer.local_addr().unwrap();

        let slot = Slot {
            id: "drop-test".into(),
            country: "us".into(),
            city: "us-lax".into(),
            device: String::new(),
            private_key: STANDARD.encode(local_secret.to_bytes()),
            addresses: vec![IpAddr::V4(Ipv4Addr::new(10, 64, 0, 2))],
            dns: vec![],
            mtu: DEFAULT_MTU,
            peer_public_key: STANDARD.encode(peer_pub.as_bytes()),
            peer_preshared_key: None,
            endpoint: peer_addr.to_string(),
            allowed_ips: vec!["0.0.0.0/0".parse().unwrap()],
            source: "test".into(),
        };

        let tunnel = Tunnel::open(slot).await.unwrap();
        let local_udp_addr = tunnel.handle.local_udp_addr();
        let watcher = tunnel.handle.closed_watcher();
        assert!(!tunnel.handle.is_closed());

        // Drop without calling .close() — Drop must shut down the reactor task
        // and release the UDP socket.
        drop(tunnel);

        tokio::time::timeout(Duration::from_secs(2), watcher.closed())
            .await
            .expect("reactor task should exit promptly on Tunnel::drop");

        let rebound = std::net::UdpSocket::bind(local_udp_addr);
        assert!(
            rebound.is_ok(),
            "UDP socket {local_udp_addr} should be released after Tunnel::drop: {rebound:?}"
        );
    }

    #[test]
    fn dns_cache_hits_expires_and_bounds_capacity() {
        let cache = DnsCache::with_limits(Duration::from_secs(300), 2);
        let t0 = Instant::now();
        let ip1 = vec![IpAddr::V4(Ipv4Addr::new(10, 124, 0, 1))];
        let ip2 = vec![IpAddr::V4(Ipv4Addr::new(10, 124, 0, 2))];
        let ip3 = vec![IpAddr::V4(Ipv4Addr::new(10, 124, 0, 3))];

        // Empty lists are not cached.
        cache.insert_at("empty.relays.mullvad.net", vec![], t0);
        assert_eq!(cache.len(), 0);

        // Case-insensitive & trailing-dot normalization + TTL hit before 5 min.
        cache.insert_at("Us-Lax-Wg-001.relays.mullvad.net.", ip1.clone(), t0);
        assert_eq!(
            cache.get_at(
                "us-lax-wg-001.relays.mullvad.net",
                t0 + Duration::from_secs(299)
            ),
            Some(ip1.clone())
        );

        // Second entry at t0 + 10s fills cache to max_entries = 2.
        cache.insert_at(
            "jp-tyo-wg-001.relays.mullvad.net",
            ip2.clone(),
            t0 + Duration::from_secs(10),
        );
        assert_eq!(cache.len(), 2);

        // Third entry at t0 + 20s must evict soonest-expiring entry (us-lax) to stay <= 2.
        cache.insert_at(
            "de-fra-wg-001.relays.mullvad.net",
            ip3.clone(),
            t0 + Duration::from_secs(20),
        );
        assert_eq!(cache.len(), 2);
        assert_eq!(
            cache.get_at(
                "us-lax-wg-001.relays.mullvad.net",
                t0 + Duration::from_secs(20)
            ),
            None
        );
        assert_eq!(
            cache.get_at(
                "jp-tyo-wg-001.relays.mullvad.net",
                t0 + Duration::from_secs(20)
            ),
            Some(ip2)
        );
        assert_eq!(
            cache.get_at(
                "de-fra-wg-001.relays.mullvad.net",
                t0 + Duration::from_secs(20)
            ),
            Some(ip3)
        );

        // TTL expiry at t0 + 320s removes stale entries on lookup.
        assert_eq!(
            cache.get_at(
                "de-fra-wg-001.relays.mullvad.net",
                t0 + Duration::from_secs(320)
            ),
            None
        );
    }

    #[test]
    fn select_tunnel_ip_prefers_ipv6_for_ipv6_only_tunnels() {
        let v4: IpAddr = "198.51.100.10".parse().unwrap();
        let v6: IpAddr = "2001:db8::10".parse().unwrap();

        // Dual-stack or IPv4 tunnel prefers IPv4.
        assert_eq!(
            select_tunnel_ip(&[v6, v4], &["10.64.0.2".parse().unwrap()]),
            Some(v4)
        );
        assert_eq!(
            select_tunnel_ip(&[v6], &["10.64.0.2".parse().unwrap()]),
            Some(v6)
        );

        // IPv6-only tunnel (!has_v4) prefers IPv6 instead of blindly taking addrs.first().
        assert_eq!(
            select_tunnel_ip(&[v4, v6], &["fc00:bbbb::2".parse().unwrap()]),
            Some(v6)
        );
        assert_eq!(
            select_tunnel_ip(&[v4], &["fc00:bbbb::2".parse().unwrap()]),
            Some(v4)
        );
        assert_eq!(
            select_tunnel_ip(&[], &["fc00:bbbb::2".parse().unwrap()]),
            None
        );
    }

    #[tokio::test]
    async fn tunnel_dial_tcp_uses_dns_cache_and_skips_in_tunnel_dns() {
        let client_secret = x25519::StaticSecret::from([66u8; 32]);
        let client_pub = x25519::PublicKey::from(&client_secret);
        let server_secret = x25519::StaticSecret::from([77u8; 32]);
        let server_pub = x25519::PublicKey::from(&server_secret);

        let probe_a = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr_a = probe_a.local_addr().unwrap();
        let probe_b = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr_b = probe_b.local_addr().unwrap();
        drop(probe_a);
        drop(probe_b);

        let server = NetstackHandle::spawn(ReactorConfig {
            slot_id: "cache-server".into(),
            local_private: server_secret,
            peer_public: client_pub,
            preshared_key: None,
            endpoint: addr_a,
            local_addrs: vec![IpAddr::V4(Ipv4Addr::new(10, 64, 0, 1))],
            allowed_ips: vec!["10.64.0.0/16".parse().unwrap()],
            dns_servers: vec![],
            mtu: 1420,
            bind_addr: Some(addr_b),
            initiate_handshake: false,
        })
        .await
        .unwrap();

        let client_handle = NetstackHandle::spawn(ReactorConfig {
            slot_id: "cache-client".into(),
            local_private: client_secret,
            peer_public: server_pub,
            preshared_key: None,
            endpoint: addr_b,
            local_addrs: vec![IpAddr::V4(Ipv4Addr::new(10, 64, 0, 2))],
            allowed_ips: vec!["10.64.0.0/16".parse().unwrap()],
            dns_servers: vec![],
            mtu: 1420,
            bind_addr: Some(addr_a),
            initiate_handshake: true,
        })
        .await
        .unwrap();

        client_handle
            .wait_handshake(Duration::from_secs(5))
            .await
            .unwrap();
        server.wait_handshake(Duration::from_secs(5)).await.unwrap();

        let tunnel = Tunnel {
            slot: Slot {
                id: "cache-client".into(),
                country: "se".into(),
                city: "se-sto".into(),
                device: String::new(),
                private_key: String::new(),
                addresses: vec![IpAddr::V4(Ipv4Addr::new(10, 64, 0, 2))],
                dns: vec![],
                mtu: DEFAULT_MTU,
                peer_public_key: String::new(),
                peer_preshared_key: None,
                endpoint: addr_b.to_string(),
                allowed_ips: vec!["10.64.0.0/16".parse().unwrap()],
                source: "test".into(),
            },
            handle: client_handle,
            dns_cache: DnsCache::new(),
        };

        // Without cache entry, hostname dial fails immediately (no DNS servers configured).
        let miss = tunnel
            .dial_tcp(
                "us-lax-wg-001.relays.mullvad.net",
                8081,
                Duration::from_secs(2),
            )
            .await;
        assert!(miss.is_err());

        // Populate cache and verify dial_tcp connects through the tunnel with zero DNS queries.
        tunnel.dns_cache.insert(
            "us-lax-wg-001.relays.mullvad.net",
            vec![IpAddr::V4(Ipv4Addr::new(10, 64, 0, 1))],
        );

        let server = std::sync::Arc::new(server);
        let server_task = {
            let server = std::sync::Arc::clone(&server);
            tokio::spawn(async move {
                let mut conn = server
                    .listen_tcp_once(8081, Duration::from_secs(5))
                    .await
                    .unwrap();
                conn.write_all(b"pong").await.unwrap();
                conn.shutdown().await.unwrap();
            })
        };

        let (mut stream, connect_rtt) = tunnel
            .dial_tcp_measured(
                "US-LAX-WG-001.relays.mullvad.net.",
                8081,
                Duration::from_secs(5),
                Some(Duration::from_secs(3600)),
            )
            .await
            .expect("cached hostname dial should succeed without DNS");
        assert!(connect_rtt < Duration::from_secs(5));
        let mut resp = Vec::new();
        stream.read_to_end(&mut resp).await.unwrap();
        assert_eq!(resp, b"pong");

        // Dialing a cached hostname whose port refuses connection must invalidate
        // the cached DNS entry so stale relay IPs self-heal on retry.
        assert!(
            tunnel
                .dns_cache
                .get("us-lax-wg-001.relays.mullvad.net")
                .is_some()
        );
        let refused = tunnel
            .dial_tcp_measured(
                "us-lax-wg-001.relays.mullvad.net",
                8082,
                Duration::from_secs(2),
                Some(Duration::from_secs(3600)),
            )
            .await;
        assert!(refused.is_err());
        assert!(
            tunnel
                .dns_cache
                .get("us-lax-wg-001.relays.mullvad.net")
                .is_none(),
            "failed TCP connect on cached IP must invalidate DNS cache entry"
        );

        server_task.await.unwrap();
        drop(tunnel);
        server.close().await;
    }

    #[test]
    fn dns_cache_custom_ttl_and_invalidate() {
        let cache = DnsCache::with_limits(Duration::from_secs(60), 8);
        let base = Instant::now();
        let ip = vec![IpAddr::V4(Ipv4Addr::new(10, 124, 0, 5))];
        cache.insert_with_ttl_at(
            "de-fra-wg-socks5-001.relays.mullvad.net",
            ip.clone(),
            Duration::from_secs(3600),
            base,
        );
        // Still fresh well past the default 60s TTL.
        assert_eq!(
            cache.get_at(
                "DE-FRA-WG-SOCKS5-001.relays.mullvad.net.",
                base + Duration::from_secs(1800)
            ),
            Some(ip)
        );
        // Expired past custom 3600s TTL.
        assert_eq!(
            cache.get_at(
                "de-fra-wg-socks5-001.relays.mullvad.net",
                base + Duration::from_secs(3601)
            ),
            None
        );

        cache.insert_with_ttl_at(
            "no-svg-wg-socks5-001.relays.mullvad.net",
            vec![IpAddr::V4(Ipv4Addr::new(10, 124, 0, 6))],
            Duration::from_secs(3600),
            base,
        );
        cache.invalidate("NO-SVG-WG-SOCKS5-001.relays.mullvad.net.");
        assert_eq!(
            cache.get_at("no-svg-wg-socks5-001.relays.mullvad.net", base),
            None
        );
    }
}
