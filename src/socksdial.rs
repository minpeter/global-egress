//! Minimal async SOCKS5 client supporting no-auth and RFC 1929 username/password
//! authentication over any `AsyncRead + AsyncWrite` transport.

use std::io;
use std::net::IpAddr;
use std::time::Duration;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const VERSION: u8 = 0x05;
const METHOD_NO_AUTH: u8 = 0x00;
const METHOD_USER_PASS: u8 = 0x02;
const AUTH_VERSION: u8 = 0x01;
const AUTH_SUCCESS: u8 = 0x00;
const CMD_CONNECT: u8 = 0x01;
const ATYP_IPV4: u8 = 0x01;
const ATYP_DOMAIN: u8 = 0x03;
const ATYP_IPV6: u8 = 0x04;
const REPLY_SUCCESS: u8 = 0x00;

/// Errors produced while negotiating a SOCKS5 CONNECT handshake.
#[derive(Debug, Error)]
pub enum SocksDialError {
    /// The SOCKS5 proxy answered cleanly, proving the path to the proxy is alive,
    /// but refused the requested target destination.
    #[error("socksdial: destination refused: {0}")]
    DestinationRefused(String),

    /// Timed out waiting for the proxy's CONNECT reply after greeting (and
    /// authentication, if any) already succeeded, proving the path to the proxy
    /// is alive.
    #[error("socksdial: destination connect timed out")]
    ConnectTimeout,

    /// The SOCKS5 proxy responded cleanly to greeting/auth and returned a valid
    /// RFC 1928 non-destination error reply (e.g., `0x01 general failure`,
    /// `0x07 command not supported`, `0x08 address type not supported`), proving
    /// the path to the proxy itself is alive.
    #[error("socksdial: {0}")]
    ProxyReply(String),

    /// Transport, protocol, or authentication error with the proxy itself.
    #[error("socksdial: {0}")]
    Proxy(String),

    /// Timed out before the proxy completed greeting/authentication.
    #[error("socksdial: negotiation timed out")]
    Timeout,
}

impl SocksDialError {
    /// Reports whether the error was a destination refusal rather than an entry/proxy fault.
    pub fn is_destination_refused(&self) -> bool {
        matches!(self, Self::DestinationRefused(_))
    }

    /// Reports whether the SOCKS5 proxy responded cleanly to the initial
    /// handshake before failing to connect to the destination, proving the
    /// path to the proxy itself is alive.
    pub fn proved_proxy_alive(&self) -> bool {
        matches!(
            self,
            Self::DestinationRefused(_) | Self::ConnectTimeout | Self::ProxyReply(_)
        )
    }

    /// Maps the SOCKS5 error to the closest standard [`io::ErrorKind`] so
    /// downstream HTTP/SOCKS5 listeners, metrics, and redacted logs preserve
    /// destination failure semantics instead of collapsing them into `Other`.
    pub fn io_error_kind(&self) -> io::ErrorKind {
        match self {
            Self::Timeout | Self::ConnectTimeout => io::ErrorKind::TimedOut,
            Self::DestinationRefused(msg) => match msg.as_str() {
                "connection not allowed" => io::ErrorKind::PermissionDenied,
                "network unreachable" => io::ErrorKind::NetworkUnreachable,
                "host unreachable" => io::ErrorKind::HostUnreachable,
                "connection refused" => io::ErrorKind::ConnectionRefused,
                "TTL expired" => io::ErrorKind::TimedOut,
                _ => io::ErrorKind::Other,
            },
            Self::ProxyReply(_) | Self::Proxy(_) => io::ErrorKind::Other,
        }
    }
}

/// Optional RFC 1929 credentials for an upstream SOCKS5 proxy.
#[derive(Debug, Clone)]
pub struct SocksAuth {
    pub username: String,
    pub password: String,
}

/// Performs a SOCKS5 CONNECT negotiation over an already-connected stream.
///
/// Hostnames are sent unresolved (`ATYP = 0x03`) so DNS resolution occurs at the
/// exit proxy rather than locally.
pub async fn negotiate<S>(
    stream: &mut S,
    host: &str,
    port: u16,
    auth: Option<&SocksAuth>,
    timeout: Option<Duration>,
) -> Result<(), SocksDialError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let deadline = timeout
        .filter(|dur| !dur.is_zero())
        .map(|dur| tokio::time::Instant::now() + dur);

    if port == 0 {
        return Err(SocksDialError::Proxy("invalid port 0".into()));
    }
    let req = build_connect(host, port)?;

    with_deadline(
        deadline,
        || SocksDialError::Timeout,
        negotiate_greeting_and_auth(stream, auth),
    )
    .await?;

    with_deadline(
        deadline,
        || SocksDialError::ConnectTimeout,
        negotiate_connect(stream, &req),
    )
    .await
}

async fn with_deadline<F, T>(
    deadline: Option<tokio::time::Instant>,
    on_timeout: impl FnOnce() -> SocksDialError,
    fut: F,
) -> Result<T, SocksDialError>
where
    F: std::future::Future<Output = Result<T, SocksDialError>>,
{
    match deadline {
        Some(dl) => tokio::time::timeout_at(dl, fut)
            .await
            .map_err(|_| on_timeout())?,
        None => fut.await,
    }
}

async fn negotiate_greeting_and_auth<S>(
    stream: &mut S,
    auth: Option<&SocksAuth>,
) -> Result<(), SocksDialError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let greeting: [u8; 3] = match auth {
        Some(creds) => {
            if creds.username.is_empty()
                || creds.password.is_empty()
                || creds.username.len() > 255
                || creds.password.len() > 255
            {
                return Err(SocksDialError::Proxy(
                    "username and password must be 1-255 bytes".into(),
                ));
            }
            [VERSION, 1, METHOD_USER_PASS]
        }
        None => [VERSION, 1, METHOD_NO_AUTH],
    };

    stream
        .write_all(&greeting)
        .await
        .map_err(|e| SocksDialError::Proxy(format!("write greeting: {e}")))?;
    stream
        .flush()
        .await
        .map_err(|e| SocksDialError::Proxy(format!("flush greeting: {e}")))?;

    let mut reply = [0u8; 2];
    stream
        .read_exact(&mut reply)
        .await
        .map_err(|e| SocksDialError::Proxy(format!("read greeting reply: {e}")))?;

    if reply[0] != VERSION {
        return Err(SocksDialError::Proxy(format!(
            "proxy answered SOCKS version {}",
            reply[0]
        )));
    }

    match (reply[1], auth) {
        (METHOD_USER_PASS, Some(creds)) => {
            let mut buf = Vec::with_capacity(3 + creds.username.len() + creds.password.len());
            buf.push(AUTH_VERSION);
            buf.push(creds.username.len() as u8);
            buf.extend_from_slice(creds.username.as_bytes());
            buf.push(creds.password.len() as u8);
            buf.extend_from_slice(creds.password.as_bytes());
            stream
                .write_all(&buf)
                .await
                .map_err(|e| SocksDialError::Proxy(format!("write auth: {e}")))?;
            stream
                .flush()
                .await
                .map_err(|e| SocksDialError::Proxy(format!("flush auth: {e}")))?;

            let mut auth_reply = [0u8; 2];
            stream
                .read_exact(&mut auth_reply)
                .await
                .map_err(|e| SocksDialError::Proxy(format!("read auth reply: {e}")))?;
            if auth_reply[0] != AUTH_VERSION || auth_reply[1] != AUTH_SUCCESS {
                return Err(SocksDialError::Proxy(
                    "proxy rejected username/password".into(),
                ));
            }
        }
        (METHOD_NO_AUTH, None) => {}
        (METHOD_NO_AUTH, Some(_)) => {
            return Err(SocksDialError::Proxy(
                "proxy selected unauthenticated access".into(),
            ));
        }
        (method, _) => {
            return Err(SocksDialError::Proxy(format!(
                "proxy selected unsupported authentication method 0x{method:02x}"
            )));
        }
    }

    Ok(())
}

async fn negotiate_connect<S>(stream: &mut S, req: &[u8]) -> Result<(), SocksDialError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    stream
        .write_all(req)
        .await
        .map_err(|e| SocksDialError::Proxy(format!("write connect request: {e}")))?;
    stream
        .flush()
        .await
        .map_err(|e| SocksDialError::Proxy(format!("flush connect request: {e}")))?;

    read_connect_reply(stream).await
}

fn build_connect(host: &str, port: u16) -> Result<Vec<u8>, SocksDialError> {
    let mut req = Vec::with_capacity(7 + host.len());
    req.extend_from_slice(&[VERSION, CMD_CONNECT, 0x00]);
    let clean = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = clean.parse::<IpAddr>() {
        match ip {
            IpAddr::V4(v4) => {
                req.push(ATYP_IPV4);
                req.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                req.push(ATYP_IPV6);
                req.extend_from_slice(&v6.octets());
            }
        }
    } else {
        if clean.is_empty() || clean.len() > 255 {
            return Err(SocksDialError::Proxy(format!(
                "invalid host name length for SOCKS5: {}",
                clean.len()
            )));
        }
        req.push(ATYP_DOMAIN);
        req.push(clean.len() as u8);
        req.extend_from_slice(clean.as_bytes());
    }
    req.extend_from_slice(&port.to_be_bytes());
    Ok(req)
}

async fn read_connect_reply<S>(stream: &mut S) -> Result<(), SocksDialError>
where
    S: AsyncRead + Unpin,
{
    let mut header = [0u8; 4];
    stream
        .read_exact(&mut header)
        .await
        .map_err(|e| SocksDialError::Proxy(format!("read connect reply: {e}")))?;
    if header[0] != VERSION {
        return Err(SocksDialError::Proxy(format!(
            "bad reply version {}",
            header[0]
        )));
    }
    if header[1] != REPLY_SUCCESS {
        return Err(classify_reply_error(header[1]));
    }
    match header[3] {
        ATYP_IPV4 => {
            let mut rest = [0u8; 6];
            stream
                .read_exact(&mut rest)
                .await
                .map_err(|e| SocksDialError::Proxy(format!("read bound IPv4: {e}")))?;
        }
        ATYP_IPV6 => {
            let mut rest = [0u8; 18];
            stream
                .read_exact(&mut rest)
                .await
                .map_err(|e| SocksDialError::Proxy(format!("read bound IPv6: {e}")))?;
        }
        ATYP_DOMAIN => {
            let mut len = [0u8; 1];
            stream
                .read_exact(&mut len)
                .await
                .map_err(|e| SocksDialError::Proxy(format!("read bound domain len: {e}")))?;
            let mut rest = vec![0u8; len[0] as usize + 2];
            stream
                .read_exact(&mut rest)
                .await
                .map_err(|e| SocksDialError::Proxy(format!("read bound domain: {e}")))?;
        }
        other => {
            return Err(SocksDialError::Proxy(format!(
                "unknown address type {other} in reply"
            )));
        }
    }
    Ok(())
}

fn classify_reply_error(code: u8) -> SocksDialError {
    let msg = reply_message(code).to_string();
    match code {
        0x02..=0x06 => SocksDialError::DestinationRefused(msg),
        _ => SocksDialError::ProxyReply(msg),
    }
}

fn reply_message(code: u8) -> &'static str {
    match code {
        0x01 => "general failure",
        0x02 => "connection not allowed",
        0x03 => "network unreachable",
        0x04 => "host unreachable",
        0x05 => "connection refused",
        0x06 => "TTL expired",
        0x07 => "command not supported",
        0x08 => "address type not supported",
        _ => "unknown error",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    #[tokio::test]
    async fn negotiates_userpass_connect() {
        let (mut client, mut server) = duplex(1024);
        let srv = tokio::spawn(async move {
            let mut g = [0u8; 3];
            server.read_exact(&mut g).await.unwrap();
            assert_eq!(g, [5, 1, 2]);
            server.write_all(&[5, 2]).await.unwrap();

            let mut hdr = [0u8; 2];
            server.read_exact(&mut hdr).await.unwrap();
            assert_eq!(hdr[0], 1);
            let mut u = vec![0u8; hdr[1] as usize];
            server.read_exact(&mut u).await.unwrap();
            let mut plen = [0u8; 1];
            server.read_exact(&mut plen).await.unwrap();
            let mut p = vec![0u8; plen[0] as usize];
            server.read_exact(&mut p).await.unwrap();
            assert_eq!(u, b"alice");
            assert_eq!(p, b"secret");
            server.write_all(&[1, 0]).await.unwrap();

            let mut req = [0u8; 4];
            server.read_exact(&mut req).await.unwrap();
            assert_eq!(req, [5, 1, 0, 3]);
            let mut dlen = [0u8; 1];
            server.read_exact(&mut dlen).await.unwrap();
            let mut dom = vec![0u8; dlen[0] as usize];
            server.read_exact(&mut dom).await.unwrap();
            let mut port = [0u8; 2];
            server.read_exact(&mut port).await.unwrap();
            assert_eq!(dom, b"example.com");
            assert_eq!(u16::from_be_bytes(port), 443);
            server
                .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0x01, 0xbb])
                .await
                .unwrap();
        });

        let auth = SocksAuth {
            username: "alice".into(),
            password: "secret".into(),
        };
        negotiate(
            &mut client,
            "example.com",
            443,
            Some(&auth),
            Some(Duration::from_secs(2)),
        )
        .await
        .unwrap();
        srv.await.unwrap();
    }

    async fn negotiate_with_reply_code(rep: u8) -> SocksDialError {
        let (mut client, mut server) = duplex(1024);
        let srv = tokio::spawn(async move {
            let mut g = [0u8; 3];
            server.read_exact(&mut g).await.unwrap();
            assert_eq!(g, [5, 1, 0]);
            server.write_all(&[5, 0]).await.unwrap();

            let mut req = [0u8; 4];
            server.read_exact(&mut req).await.unwrap();
            assert_eq!(req, [5, 1, 0, 3]);
            let mut dlen = [0u8; 1];
            server.read_exact(&mut dlen).await.unwrap();
            let mut rest = vec![0u8; dlen[0] as usize + 2];
            server.read_exact(&mut rest).await.unwrap();

            server
                .write_all(&[5, rep, 0, 1, 0, 0, 0, 0, 0, 0])
                .await
                .unwrap();
        });

        let err = negotiate(
            &mut client,
            "example.com",
            443,
            None,
            Some(Duration::from_secs(2)),
        )
        .await
        .unwrap_err();
        srv.await.unwrap();
        err
    }

    #[tokio::test]
    async fn rep_0x01_maps_to_proxy_reply_and_proves_proxy_alive() {
        let err = negotiate_with_reply_code(0x01).await;
        assert!(matches!(err, SocksDialError::ProxyReply(_)), "got {err:?}");
        assert!(!err.is_destination_refused());
        assert!(err.proved_proxy_alive());
        assert_eq!(err.io_error_kind(), io::ErrorKind::Other);
    }

    #[tokio::test]
    async fn rep_0x05_maps_to_destination_refused() {
        let err = negotiate_with_reply_code(0x05).await;
        assert!(
            matches!(err, SocksDialError::DestinationRefused(_)),
            "got {err:?}"
        );
        assert!(err.is_destination_refused());
        assert!(err.proved_proxy_alive());
        assert_eq!(err.io_error_kind(), io::ErrorKind::ConnectionRefused);
    }

    #[test]
    fn classifies_all_reply_codes() {
        let expected_dest = [
            (0x02, io::ErrorKind::PermissionDenied),
            (0x03, io::ErrorKind::NetworkUnreachable),
            (0x04, io::ErrorKind::HostUnreachable),
            (0x05, io::ErrorKind::ConnectionRefused),
            (0x06, io::ErrorKind::TimedOut),
        ];
        for (code, expected_kind) in expected_dest {
            let err = classify_reply_error(code);
            assert!(
                matches!(err, SocksDialError::DestinationRefused(_)),
                "code 0x{code:02x} should map to DestinationRefused, got {err:?}"
            );
            assert!(err.is_destination_refused());
            assert!(err.proved_proxy_alive());
            assert_eq!(err.io_error_kind(), expected_kind);
        }
        for code in [0x01, 0x07, 0x08, 0x09, 0xff] {
            let err = classify_reply_error(code);
            assert!(
                matches!(err, SocksDialError::ProxyReply(_)),
                "code 0x{code:02x} should map to ProxyReply, got {err:?}"
            );
            assert!(!err.is_destination_refused());
            assert!(err.proved_proxy_alive());
            assert_eq!(err.io_error_kind(), io::ErrorKind::Other);
        }
        let transport_err = SocksDialError::Proxy("read greeting reply: eof".into());
        assert!(!transport_err.is_destination_refused());
        assert!(!transport_err.proved_proxy_alive());
        assert_eq!(transport_err.io_error_kind(), io::ErrorKind::Other);
    }

    #[tokio::test]
    async fn greeting_timeout_returns_timeout_without_proxy_alive_proof() {
        let (mut client, mut server) = duplex(1024);
        let srv = tokio::spawn(async move {
            let mut g = [0u8; 3];
            let _ = server.read_exact(&mut g).await;
            tokio::time::sleep(Duration::from_millis(250)).await;
        });

        let err = negotiate(
            &mut client,
            "example.com",
            443,
            None,
            Some(Duration::from_millis(40)),
        )
        .await
        .unwrap_err();
        assert!(matches!(err, SocksDialError::Timeout), "got {err:?}");
        assert!(!err.proved_proxy_alive());
        assert!(!err.is_destination_refused());
        srv.abort();
    }

    #[tokio::test]
    async fn connect_reply_timeout_returns_connect_timeout_and_proves_proxy_alive() {
        let (mut client, mut server) = duplex(1024);
        let srv = tokio::spawn(async move {
            let mut g = [0u8; 3];
            server.read_exact(&mut g).await.unwrap();
            server.write_all(&[5, 0]).await.unwrap();
            let mut req = [0u8; 4];
            let _ = server.read_exact(&mut req).await;
            tokio::time::sleep(Duration::from_millis(250)).await;
        });

        let err = negotiate(
            &mut client,
            "example.com",
            443,
            None,
            Some(Duration::from_millis(40)),
        )
        .await
        .unwrap_err();
        assert!(matches!(err, SocksDialError::ConnectTimeout), "got {err:?}");
        assert!(err.proved_proxy_alive());
        assert!(!err.is_destination_refused());
        srv.abort();
    }
}
