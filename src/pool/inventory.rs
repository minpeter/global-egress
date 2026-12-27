//! Public-IP probing over arbitrary dialers (`hyper` + `rustls`), inventory
//! JSON persistence (schema v2), and public snapshot view types for `/v1/stats`,
//! `/v1/slots`, `/v1/providers`, and `probe`.

use crate::config::ProviderCapabilities;
use crate::pool::spec::Dialer;
use chrono::{DateTime, Utc};
use http_body_util::{BodyExt, Empty, LengthLimitError, Limited};
use hyper::Request;
use hyper_util::rt::TokioIo;
use rustls::ClientConfig;
use rustls_pki_types::ServerName;
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::io;
use std::net::IpAddr;
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio_rustls::TlsConnector;
use url::Url;

/// Public view of one slot exposed at `GET /v1/slots`.
#[derive(Debug, Clone, Serialize)]
pub struct SlotInfo {
    pub id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub provider: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub country: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub city: String,
    pub kind: String,
    pub target: String,
    pub rotating: bool,
    pub open: bool,
    pub leases: usize,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub public_ip: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ip_checked_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "is_zero_usize")]
    pub failures: usize,
    #[serde(skip_serializing_if = "is_zero_u64")]
    pub bytes_sent: u64,
    #[serde(skip_serializing_if = "is_zero_u64")]
    pub bytes_received: u64,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub last_error: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disabled_until: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "is_zero_usize")]
    pub cooldowns: usize,
}

/// Borrowed counterpart to [`SlotInfo`] used for 1-pass typed JSON
/// serialization in `GET /v1/slots`. Kept field-for-field identical to
/// [`SlotInfo`].
#[derive(Serialize)]
pub(crate) struct SlotInfoRef<'a> {
    pub id: &'a str,
    #[serde(skip_serializing_if = "str::is_empty")]
    pub provider: &'a str,
    #[serde(skip_serializing_if = "str::is_empty")]
    pub country: &'a str,
    #[serde(skip_serializing_if = "str::is_empty")]
    pub city: &'a str,
    pub kind: &'static str,
    pub target: Cow<'a, str>,
    pub rotating: bool,
    pub open: bool,
    pub leases: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub public_ip: Option<IpAddr>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ip_checked_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "is_zero_usize")]
    pub failures: usize,
    #[serde(skip_serializing_if = "is_zero_u64")]
    pub bytes_sent: u64,
    #[serde(skip_serializing_if = "is_zero_u64")]
    pub bytes_received: u64,
    #[serde(skip_serializing_if = "str::is_empty")]
    pub last_error: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disabled_until: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "is_zero_usize")]
    pub cooldowns: usize,
}

/// Filter parameters for `GET /v1/slots`.
#[derive(Debug, Clone, Default)]
pub struct SlotFilter {
    pub provider: String,
    pub country: String,
    pub city: String,
    pub open_only: bool,
    pub with_ip: bool,
}

/// Summary of one configured provider and its declared capabilities (`GET /v1/providers`).
#[derive(Debug, Clone, Serialize)]
pub struct ProviderInfo {
    pub id: String,
    pub kind: String,
    pub slots: usize,
    pub known_ips: usize,
    pub unique_ips: usize,
    pub capabilities: ProviderCapabilities,
}

/// Pool summary exposed at `GET /v1/stats`.
#[derive(Debug, Clone, Serialize)]
pub struct Stats {
    pub slots: usize,
    pub open_tunnels: usize,
    pub active_leases: usize,
    pub disabled_slots: usize,
    pub slots_with_known_ip: usize,
    pub unique_public_ips: usize,
    pub countries: usize,
    pub cities: usize,
    pub providers: usize,
    pub sticky_sessions: usize,
    pub unique_batches: usize,
    pub max_active: usize,
    pub entries: usize,
    pub entries_open: usize,
    pub max_conns_per_exit: usize,
    pub max_concurrent_conns: usize,
    pub refused_busy: u64,
    pub new_tunnels_used: usize,
    pub new_tunnel_budget: usize,
    pub new_tunnel_window: String,
    pub acquisitions: u64,
    pub rotations: u64,
    pub reports: u64,
    pub failures: u64,
    pub bytes_sent_total: u64,
    pub bytes_received_total: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct CountryAcquisition {
    pub country: String,
    pub acquisitions: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProbeResult {
    pub slot: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub country: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub city: String,
    pub endpoint: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub public_ip: String,
    pub latency_ms: u64,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub error: String,
}

/// On-disk inventory JSON schema (version 2).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct InventoryFile {
    pub version: u32,
    pub saved_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ip_check_url: String,
    #[serde(default)]
    pub slots: BTreeMap<String, InventoryIp>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub health: BTreeMap<String, InventoryHealth>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct InventoryIp {
    pub public_ip: String,
    pub checked_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct InventoryHealth {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub preferred: Vec<InventoryPreferred>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub cooldowns: BTreeMap<String, DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct InventoryPreferred {
    pub slot: String,
    pub public_ip: String,
    pub expires_at: DateTime<Utc>,
}

fn is_zero_usize(v: &usize) -> bool {
    *v == 0
}
fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

/// Shared rustls client config backed by bundled WebPKI root certificates.
pub fn shared_tls_config() -> Arc<ClientConfig> {
    static CFG: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    Arc::clone(CFG.get_or_init(|| {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        #[allow(deprecated)]
        let cfg =
            ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()
                .expect("valid TLS versions")
                .with_root_certificates(roots)
                .with_no_client_auth();
        Arc::new(cfg)
    }))
}

/// Fetches the caller's public IP through `dialer` from an HTTP or HTTPS echo URL.
///
/// Accepts either a plain IP text body (e.g. `https://am.i.mullvad.net/ip`) or
/// JSON containing an `"ip"` string field (e.g. our Cloudflare Worker).
pub async fn fetch_public_ip(
    dialer: &dyn Dialer,
    raw_url: &str,
    timeout: Duration,
) -> io::Result<IpAddr> {
    let parsed = Url::parse(raw_url).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid ip_check_url: {e}"),
        )
    })?;
    let scheme = parsed.scheme();
    if scheme != "http" && scheme != "https" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("unsupported ip_check_url scheme {scheme:?}"),
        ));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "ip_check_url missing host"))?
        .to_string();
    let default_port = if scheme == "https" { 443 } else { 80 };
    let port = parsed.port().unwrap_or(default_port);
    let path_and_query = match parsed.query() {
        Some(q) => format!("{}?{q}", parsed.path()),
        None => parsed.path().to_string(),
    };
    let host_header = if parsed.port().is_some() {
        format!("{host}:{port}")
    } else {
        host.clone()
    };

    tokio::time::timeout(timeout, async move {
        let dialed = dialer.dial(&host, port, timeout).await?;

        let body_bytes = if scheme == "https" {
            let connector = TlsConnector::from(shared_tls_config());
            let server_name = ServerName::try_from(host.clone())
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid TLS SNI host"))?;
            let tls_stream = connector
                .connect(server_name, dialed.stream)
                .await
                .map_err(|e| io::Error::other(format!("ip check TLS handshake: {e}")))?;
            send_http1_get(tls_stream, &host_header, &path_and_query).await?
        } else {
            send_http1_get(dialed.stream, &host_header, &path_and_query).await?
        };

        parse_ip_body(&body_bytes)
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "ip check timed out"))?
}

async fn send_http1_get<S>(
    stream: S,
    host_header: &str,
    path_and_query: &str,
) -> io::Result<Vec<u8>>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin + 'static,
{
    let io = TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
        .await
        .map_err(|e| io::Error::other(format!("http1 handshake: {e}")))?;
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let req = Request::builder()
        .method("GET")
        .uri(path_and_query)
        .header("Host", host_header)
        .header("User-Agent", "global-egress/ip-check")
        .header("Connection", "close")
        .body(Empty::<bytes::Bytes>::new())
        .map_err(|e| io::Error::other(format!("build request: {e}")))?;

    let resp = sender
        .send_request(req)
        .await
        .map_err(|e| io::Error::other(format!("http1 request: {e}")))?;
    if resp.status() != hyper::StatusCode::OK {
        return Err(io::Error::other(format!(
            "ip check: unexpected status {}",
            resp.status()
        )));
    }
    let collected = Limited::new(resp.into_body(), 64 << 10)
        .collect()
        .await
        .map_err(|e| {
            if e.downcast_ref::<LengthLimitError>().is_some() {
                io::Error::other("ip check: body too large")
            } else {
                io::Error::other(format!("read body: {e}"))
            }
        })?;
    Ok(collected.to_bytes().to_vec())
}

/// Parses either plain IP text or `{"ip": "..."}` JSON.
pub fn parse_ip_body(body: &[u8]) -> io::Result<IpAddr> {
    if let Ok(text) = std::str::from_utf8(body) {
        let trimmed = text.trim();
        if let Ok(ip) = trimmed.parse::<IpAddr>() {
            return Ok(ip);
        }
    }
    #[derive(Deserialize)]
    struct JsonIp {
        ip: String,
    }
    if let Ok(parsed) = serde_json::from_slice::<JsonIp>(body)
        && let Ok(ip) = parsed.ip.trim().parse::<IpAddr>()
    {
        return Ok(ip);
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "ip check: cannot parse response",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_plain_and_json_ip_responses() {
        assert_eq!(
            parse_ip_body(b"198.51.100.42\n").unwrap(),
            "198.51.100.42".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            parse_ip_body(br#"{"ip":"203.0.113.9","isTorByCf":true}"#).unwrap(),
            "203.0.113.9".parse::<IpAddr>().unwrap()
        );
        assert!(parse_ip_body(b"not an ip").is_err());
    }

    #[tokio::test]
    async fn send_http1_get_rejects_oversized_body_before_buffering() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (client, mut server) = tokio::io::duplex(8192);
        let server_task = tokio::spawn(async move {
            let mut req_buf = [0u8; 512];
            let _ = server.read(&mut req_buf).await;
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                128 * 1024
            );
            let _ = server.write_all(header.as_bytes()).await;
            let chunk = vec![b'a'; 8192];
            for _ in 0..16 {
                if server.write_all(&chunk).await.is_err() {
                    break;
                }
            }
        });

        let err = send_http1_get(client, "example.test", "/ip")
            .await
            .expect_err("oversized body must be rejected");
        assert!(
            err.to_string().contains("body too large"),
            "unexpected error: {err}"
        );
        let _ = server_task.await;
    }
}
