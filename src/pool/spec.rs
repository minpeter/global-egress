//! Provider-neutral slot specifications, capabilities, and dialer abstractions.

use crate::catalog::{Bundle, Slot};
use crate::config::{ProviderCapabilities, Socks5ProviderConfig};
use crate::socksdial::SocksAuth;
use crate::tor::TorBackend;
use crate::wgtunnel::netstack::WgTcpStream;
use std::fmt;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};

/// Type-erased async read half returned by [`AsyncStream::split_boxed`].
pub type BoxedRead = Pin<Box<dyn AsyncRead + Send + Unpin>>;

/// Type-erased async write half returned by [`AsyncStream::split_boxed`].
pub type BoxedWrite = Pin<Box<dyn AsyncWrite + Send + Unpin>>;

/// Unified async stream trait implemented by `TcpStream`, `WgTcpStream`,
/// `arti_client::DataStream`, and in-memory test duplex streams.
pub trait AsyncStream: AsyncRead + AsyncWrite + Send + Unpin {
    /// Splits this stream into independent read and write halves.
    /// Concrete implementations (`TcpStream`, `WgTcpStream`, `DataStream`)
    /// use native lock-free splits instead of `tokio::io::split` bi-locks.
    fn split_boxed(self: Box<Self>) -> (BoxedRead, BoxedWrite);
}

impl AsyncStream for tokio::net::TcpStream {
    fn split_boxed(self: Box<Self>) -> (BoxedRead, BoxedWrite) {
        let (r, w) = (*self).into_split();
        (Box::pin(r), Box::pin(w))
    }
}

impl AsyncStream for WgTcpStream {
    fn split_boxed(self: Box<Self>) -> (BoxedRead, BoxedWrite) {
        let (r, w) = (*self).into_split();
        (Box::pin(r), Box::pin(w))
    }
}

impl AsyncStream for arti_client::DataStream {
    fn split_boxed(self: Box<Self>) -> (BoxedRead, BoxedWrite) {
        let (r, w) = (*self).split();
        (Box::pin(r), Box::pin(w))
    }
}

impl AsyncStream for tokio::io::DuplexStream {
    fn split_boxed(self: Box<Self>) -> (BoxedRead, BoxedWrite) {
        let (r, w) = tokio::io::split(*self);
        (Box::pin(r), Box::pin(w))
    }
}

/// Type-erased async stream returned by every egress dialer.
pub type BoxedStream = Pin<Box<dyn AsyncStream>>;

/// Result of dialling an upstream destination through a leased slot.
pub struct DialedConn {
    pub stream: BoxedStream,
    /// Resolved remote address when known locally (direct WireGuard tunnels).
    pub peer_addr: Option<SocketAddr>,
    /// Local bound socket address if available (for SOCKS5 reply metadata).
    pub local_addr: Option<SocketAddr>,
}

/// Boxed future returned by [`Dialer::dial`].
pub type DialFuture<'a> = Pin<Box<dyn Future<Output = io::Result<DialedConn>> + Send + 'a>>;

/// Anything capable of opening an outbound TCP stream to `(host, port)`.
pub trait Dialer: Send + Sync {
    fn dial<'a>(&'a self, host: &'a str, port: u16, timeout: Duration) -> DialFuture<'a>;
}

/// Distinguishes how an egress slot reaches the internet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    /// Dedicated userspace WireGuard tunnel (`gotatun` + `smoltcp`).
    WireGuard,
    /// Provider SOCKS5 proxy reached through a shared WireGuard entry tunnel.
    RelaySocks,
    /// Direct authenticated external SOCKS5 proxy.
    DirectSocks,
    /// Embedded in-process Tor circuit via `arti-client`.
    Tor,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::WireGuard => "wireguard",
            Kind::RelaySocks => "relay-socks",
            Kind::DirectSocks => "direct-socks",
            Kind::Tor => "tor",
        }
    }

    /// Reports whether traffic leaves through an upstream proxy or anonymity
    /// network whose remote peer address is not the resolved final destination.
    pub fn is_chained(self) -> bool {
        matches!(self, Kind::RelaySocks | Kind::DirectSocks | Kind::Tor)
    }
}

impl fmt::Display for Kind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One selectable egress slot managed by [`crate::pool::Pool`].
#[derive(Clone)]
pub struct Spec {
    pub id: String,
    pub country: String,
    pub city: String,
    pub provider: String,
    /// Upstream rotates public IP per request (not a stable unique-IP identity).
    pub rotating: bool,
    pub kind: Kind,
    pub capabilities: ProviderCapabilities,
    /// WireGuard peer config for [`Kind::WireGuard`].
    pub wg: Option<Slot>,
    /// Upstream proxy `host:port` for [`Kind::RelaySocks`] and [`Kind::DirectSocks`].
    pub socks_addr: String,
    pub socks_auth: Option<SocksAuth>,
    /// Embedded Tor backend + optional sticky session key for [`Kind::Tor`].
    pub tor_backend: Option<Arc<TorBackend>>,
    pub tor_session: Option<String>,
}

impl fmt::Debug for Spec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Spec")
            .field("id", &self.id)
            .field("provider", &self.provider)
            .field("country", &self.country)
            .field("city", &self.city)
            .field("kind", &self.kind)
            .field("rotating", &self.rotating)
            .finish()
    }
}

impl Spec {
    /// Non-secret target string displayed in `/v1/slots` and `probe` output,
    /// avoiding allocation for non-session targets.
    pub(crate) fn target_cow(&self) -> std::borrow::Cow<'_, str> {
        match self.kind {
            Kind::WireGuard => std::borrow::Cow::Borrowed(
                self.wg.as_ref().map(|w| w.endpoint.as_str()).unwrap_or(""),
            ),
            Kind::RelaySocks | Kind::DirectSocks => std::borrow::Cow::Borrowed(&self.socks_addr),
            Kind::Tor => match &self.tor_session {
                Some(s) => std::borrow::Cow::Owned(format!("arti://session/{s}")),
                None => std::borrow::Cow::Borrowed("arti://rotating"),
            },
        }
    }

    /// Non-secret target string displayed in `/v1/slots` and `probe` output.
    pub fn target(&self) -> String {
        self.target_cow().into_owned()
    }
}

/// Provider-neutral exit spec for relay-socks mode (Mullvad).
#[derive(Debug, Clone)]
pub struct ExitSpec {
    pub id: String,
    pub country: String,
    pub city: String,
    pub provider: String,
    pub socks_addr: String,
}

/// Turns a WireGuard bundle into one [`Kind::WireGuard`] slot per `.conf`.
pub fn specs_from_bundle(bundle: &Bundle, provider: &str) -> Vec<Spec> {
    let prov = if provider.is_empty() {
        "mullvad"
    } else {
        provider
    };
    let caps = ProviderCapabilities {
        country_filter: true,
        city_filter: true,
        sticky_session: true,
        strict_unique_ip: true,
        rotating_exit: false,
        zero_credential: false,
    };
    bundle
        .slots
        .iter()
        .cloned()
        .map(|slot| Spec {
            id: slot.id.clone(),
            country: slot.country.clone(),
            city: slot.city.clone(),
            provider: prov.to_string(),
            rotating: false,
            kind: Kind::WireGuard,
            capabilities: caps,
            wg: Some(slot),
            socks_addr: String::new(),
            socks_auth: None,
            tor_backend: None,
            tor_session: None,
        })
        .collect()
}

/// Turns relay SOCKS exits into [`Kind::RelaySocks`] specs.
pub fn specs_from_exits(exits: Vec<ExitSpec>) -> Vec<Spec> {
    let caps = ProviderCapabilities {
        country_filter: true,
        city_filter: true,
        sticky_session: true,
        strict_unique_ip: true,
        rotating_exit: false,
        zero_credential: false,
    };
    exits
        .into_iter()
        .map(|e| {
            let provider = if e.provider.is_empty() {
                "mullvad".to_string()
            } else {
                e.provider
            };
            Spec {
                id: e.id,
                country: e.country,
                city: e.city,
                provider,
                rotating: false,
                kind: Kind::RelaySocks,
                capabilities: caps,
                wg: None,
                socks_addr: e.socks_addr,
                socks_auth: None,
                tor_backend: None,
                tor_session: None,
            }
        })
        .collect()
}

/// Builds one or more [`Kind::DirectSocks`] specs from a configured `socks5` provider.
pub fn specs_from_direct_socks(provider_id: &str, cfg: &Socks5ProviderConfig) -> Vec<Spec> {
    let count = cfg.sessions.max(1);
    let rotating = cfg.sessions == 0;
    let caps = ProviderCapabilities {
        country_filter: !cfg.country.is_empty(),
        city_filter: !cfg.city.is_empty(),
        sticky_session: true,
        strict_unique_ip: !rotating,
        rotating_exit: rotating,
        zero_credential: false,
    };

    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let (id, username) = if count > 1 {
            let sess = format!("ge{:03}", i + 1);
            (
                format!("{provider_id}-session-{:03}", i + 1),
                format!("{}-session-{sess}", cfg.username),
            )
        } else {
            (provider_id.to_string(), cfg.username.clone())
        };
        out.push(Spec {
            id,
            country: cfg.country.clone(),
            city: cfg.city.clone(),
            provider: provider_id.to_string(),
            rotating,
            kind: Kind::DirectSocks,
            capabilities: caps,
            wg: None,
            socks_addr: cfg.host_port.clone(),
            socks_auth: Some(SocksAuth {
                username,
                password: cfg.password.clone(),
            }),
            tor_backend: None,
            tor_session: None,
        });
    }
    out
}

/// Builds one rotating slot (`sessions == 0`) or `sessions` isolated sticky slots
/// backed by an embedded [`TorBackend`].
pub fn specs_from_tor(provider_id: &str, backend: Arc<TorBackend>) -> Vec<Spec> {
    let cfg = backend.config();
    let count = cfg.sessions.max(1);
    let rotating = cfg.sessions == 0;
    let caps = ProviderCapabilities {
        country_filter: true,
        city_filter: false,
        sticky_session: true,
        strict_unique_ip: !rotating,
        rotating_exit: rotating,
        zero_credential: true,
    };

    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let (id, tor_session) = if cfg.sessions > 0 {
            let id = format!("{provider_id}-circuit-{:03}", i + 1);
            (id.clone(), Some(id))
        } else {
            (provider_id.to_string(), None)
        };
        out.push(Spec {
            id,
            country: cfg.country.clone(),
            city: String::new(),
            provider: provider_id.to_string(),
            rotating,
            kind: Kind::Tor,
            capabilities: caps,
            wg: None,
            socks_addr: String::new(),
            socks_auth: None,
            tor_backend: Some(Arc::clone(&backend)),
            tor_session,
        });
    }
    out
}
