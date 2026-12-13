//! Userspace WireGuard tunnel backed by `gotatun` + `smoltcp`.
//!
//! Each [`Tunnel`] owns a self-contained WireGuard Noise state machine and a
//! virtual `smoltcp` IP/TCP/DNS interface over an ephemeral UDP socket. Hundreds
//! of tunnels can run concurrently inside one unprivileged process even when
//! every slot claims the same local tunnel IP address.

pub mod keys;
pub mod netstack;

use crate::catalog::{DEFAULT_MTU, Slot, split_host_port};
use netstack::{NetstackHandle, ReactorConfig, WgTcpStream};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};
use thiserror::Error;
use tokio::net::lookup_host;

/// Default WireGuard persistent keepalive interval.
pub const DEFAULT_KEEPALIVE: Duration = Duration::from_secs(25);

#[derive(Debug, Error)]
#[error("{0}")]
pub struct TunnelError(pub String);

/// Live userspace WireGuard tunnel.
pub struct Tunnel {
    slot: Slot,
    handle: NetstackHandle,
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
            dns_servers: slot.dns.clone(),
            mtu,
            bind_addr: None,
            initiate_handshake: true,
        })
        .await
        .map_err(|e| TunnelError(format!("wgtunnel {}: spawn reactor: {e}", slot.id)))?;

        Ok(Self { slot, handle })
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
    /// `smoltcp` so DNS never leaks to the host resolver.
    pub async fn dial_tcp(
        &self,
        host: &str,
        port: u16,
        timeout: Duration,
    ) -> io::Result<WgTcpStream> {
        let clean = host.trim_start_matches('[').trim_end_matches(']');
        let target_ip: IpAddr = if let Ok(ip) = clean.parse::<IpAddr>() {
            ip
        } else {
            let addrs = self.handle.resolve_dns(clean, timeout).await?;
            // Prefer IPv4 when the tunnel carries an IPv4 address.
            let has_v4 = self.slot.addresses.iter().any(IpAddr::is_ipv4);
            if has_v4 {
                addrs
                    .iter()
                    .copied()
                    .find(IpAddr::is_ipv4)
                    .or_else(|| addrs.first().copied())
            } else {
                addrs.first().copied()
            }
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    "in-tunnel DNS returned no usable address",
                )
            })?
        };
        self.handle
            .dial_tcp(SocketAddr::new(target_ip, port), timeout)
            .await
    }

    /// Gracefully shuts down the tunnel reactor.
    pub async fn close(&self) {
        self.handle.close().await;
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
}
