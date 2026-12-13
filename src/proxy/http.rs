//! Async HTTP/1.1 `CONNECT` tunnel and plain `http://`/`https://` forward proxy.
//!
//! Security invariants preserved from v1:
//! - Only `Proxy-Authorization` is parsed for proxy credentials; `Authorization`
//!   belongs to the origin and is forwarded unchanged.
//! - `X-Egress-*` headers are stripped from client requests AND origin responses
//!   in both directions; they are written ONLY on a successful `CONNECT` reply
//!   after validating every value against CR/LF/CTL characters.
//! - Plain HTTP/HTTPS forward requests open a dedicated non-pooled upstream
//!   connection per request so responses can never cross leases or sessions.

use crate::catalog::split_host_port;
use crate::pool::inventory::shared_tls_config;
use crate::proxy::{ProxyDeps, relay_bidirectional, valid_header_value};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use http_body_util::{BodyExt, Full};
use hyper::Request;
use hyper_util::rt::TokioIo;
use rustls_pki_types::ServerName;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio_rustls::TlsConnector;
use url::Url;

const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_HEADER_LINE_BYTES: usize = 16 * 1024;
const MAX_HEADERS: usize = 128;
const MAX_FORWARD_BODY_BYTES: usize = 64 * 1024 * 1024;

/// Runs the HTTP proxy accept loop on `listener` until `shutdown` signals `true`.
pub async fn serve_listener(
    listener: TcpListener,
    deps: Arc<ProxyDeps>,
    mut shutdown: watch::Receiver<bool>,
) -> io::Result<()> {
    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    return Ok(());
                }
            }
            accepted = listener.accept() => {
                let (stream, peer) = match accepted {
                    Ok(pair) => pair,
                    Err(e) => {
                        tracing::debug!(error = %e, "http proxy accept error");
                        continue;
                    }
                };
                let deps = Arc::clone(&deps);
                tokio::spawn(async move {
                    handle_conn(stream, peer, deps).await;
                });
            }
        }
    }
}

struct ParsedRequestHead {
    method: String,
    target: String,
    version: String,
    headers: Vec<(String, String)>,
}

async fn handle_conn(stream: TcpStream, peer: SocketAddr, deps: Arc<ProxyDeps>) {
    let _ = stream.set_nodelay(true);
    if deps.check_client(peer).is_err() {
        let mut s = stream;
        let _ = write_http_error(
            &mut s,
            403,
            "Forbidden",
            "client address is not allowed",
            false,
        )
        .await;
        return;
    }

    let mut reader = BufReader::new(stream);
    let head = match tokio::time::timeout(HEADER_READ_TIMEOUT, read_request_head(&mut reader)).await
    {
        Ok(Ok(Some(h))) => h,
        Ok(Ok(None)) => return,
        Ok(Err(msg)) => {
            let mut s = reader.into_inner();
            let _ = write_http_error(&mut s, 400, "Bad Request", &msg, false).await;
            return;
        }
        Err(_) => return,
    };

    // Parse Proxy-Authorization ONLY (never Authorization!).
    let auth_header = head
        .headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("proxy-authorization"))
        .map(|(_, v)| v.as_str());

    let (username, password, has_auth) = match auth_header {
        Some(raw) => match parse_basic_auth(raw) {
            Some((u, p)) => (u, p, true),
            None => {
                let mut s = reader.into_inner();
                let _ = write_http_error(
                    &mut s,
                    407,
                    "Proxy Authentication Required",
                    "invalid Proxy-Authorization header",
                    true,
                )
                .await;
                return;
            }
        },
        None => (String::new(), String::new(), false),
    };

    let must_auth = deps.require_auth || !deps.password.is_empty();
    if must_auth && (!has_auth || !deps.password_ok(&password)) {
        let mut s = reader.into_inner();
        let _ = write_http_error(
            &mut s,
            407,
            "Proxy Authentication Required",
            "proxy authentication required",
            true,
        )
        .await;
        return;
    }

    let pol = match deps.parse_policy(&username) {
        Ok(p) => p,
        Err(msg) => {
            let mut s = reader.into_inner();
            let _ = write_http_error(&mut s, 400, "Bad Request", &msg, false).await;
            return;
        }
    };

    if head.method.eq_ignore_ascii_case("CONNECT") {
        handle_connect(reader, &head.target, &pol, &deps).await;
    } else {
        handle_forward(reader, head, &pol, &deps).await;
    }
}

async fn handle_connect(
    reader: BufReader<TcpStream>,
    authority: &str,
    pol: &crate::policy::Policy,
    deps: &ProxyDeps,
) {
    let (host, port) = match split_host_port(authority) {
        Ok((h, p)) if p > 0 => (h.to_string(), p),
        _ => {
            let mut s = reader.into_inner();
            let _ =
                write_http_error(&mut s, 400, "Bad Request", "invalid CONNECT target", false).await;
            return;
        }
    };

    let (lease, mut dialed) = match deps.connect_upstream(pol, &host, port).await {
        Ok(pair) => pair,
        Err(err) => {
            let (code, body) = err.http_status();
            let mut s = reader.into_inner();
            let _ = write_http_error(&mut s, code, reason_phrase(code), body, false).await;
            return;
        }
    };

    // Capture any pipelined client bytes already buffered in BufReader.
    let pipelined = reader.buffer().to_vec();
    let mut client = reader.into_inner();

    // Build CRLF-safe 200 Connection Established reply with X-Egress-* headers.
    let mut reply = String::from("HTTP/1.1 200 Connection Established\r\n");
    append_safe_header(&mut reply, "X-Egress-Slot", &lease.slot.id);
    append_safe_header(&mut reply, "X-Egress-Provider", &lease.slot.provider);
    if !lease.selected_country.is_empty() {
        append_safe_header(&mut reply, "X-Egress-Country", &lease.selected_country);
    }
    if !lease.slot.city.is_empty() {
        append_safe_header(&mut reply, "X-Egress-City", &lease.slot.city);
    }
    if let Some(ip) = lease.public_ip {
        append_safe_header(&mut reply, "X-Egress-IP", &ip.to_string());
    }
    if !lease.session.is_empty() {
        append_safe_header(&mut reply, "X-Egress-Session", &lease.session);
    }
    if !lease.policy.is_empty() {
        append_safe_header(&mut reply, "X-Egress-Policy", &lease.policy);
    }
    reply.push_str("\r\n");

    if client.write_all(reply.as_bytes()).await.is_err() {
        lease.release();
        return;
    }

    let mut pre_sent = 0u64;
    if !pipelined.is_empty() {
        if dialed.stream.write_all(&pipelined).await.is_err()
            || dialed.stream.flush().await.is_err()
        {
            lease.release();
            return;
        }
        pre_sent = pipelined.len() as u64;
    }

    let (sent, received) = relay_bidirectional(client, dialed.stream, deps.idle_timeout).await;
    deps.pool
        .record_traffic(&lease, sent.saturating_add(pre_sent), received);
    lease.release();
}

async fn handle_forward(
    mut reader: BufReader<TcpStream>,
    head: ParsedRequestHead,
    pol: &crate::policy::Policy,
    deps: &ProxyDeps,
) {
    let parsed_url = match Url::parse(&head.target) {
        Ok(u) if matches!(u.scheme(), "http" | "https") => u,
        _ => {
            let mut s = reader.into_inner();
            let _ = write_http_error(
                &mut s,
                400,
                "Bad Request",
                "proxy request requires absolute http:// or https:// URI",
                false,
            )
            .await;
            return;
        }
    };
    let scheme = parsed_url.scheme().to_string();
    let Some(host) = parsed_url.host_str().map(str::to_string) else {
        let mut s = reader.into_inner();
        let _ = write_http_error(&mut s, 400, "Bad Request", "missing host in URI", false).await;
        return;
    };
    let default_port = if scheme == "https" { 443 } else { 80 };
    let port = parsed_url.port().unwrap_or(default_port);

    // Read request body if Content-Length is present.
    let content_length: usize = head
        .headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, v)| v.trim().parse::<usize>().ok())
        .unwrap_or(0);
    if content_length > MAX_FORWARD_BODY_BYTES {
        let mut s = reader.into_inner();
        let _ = write_http_error(
            &mut s,
            413,
            "Payload Too Large",
            "request body too large",
            false,
        )
        .await;
        return;
    }
    let mut req_body = vec![0u8; content_length];
    if content_length > 0 && reader.read_exact(&mut req_body).await.is_err() {
        return;
    }
    let mut client = reader.into_inner();

    let (lease, dialed) = match deps.connect_upstream(pol, &host, port).await {
        Ok(pair) => pair,
        Err(err) => {
            let (code, body) = err.http_status();
            let _ = write_http_error(&mut client, code, reason_phrase(code), body, false).await;
            return;
        }
    };

    let path_and_query = match parsed_url.query() {
        Some(q) => format!("{}?{q}", parsed_url.path()),
        None => parsed_url.path().to_string(),
    };
    let host_header = if parsed_url.port().is_some() {
        format!("{host}:{port}")
    } else {
        host.clone()
    };

    let sent_bytes = req_body.len() as u64;
    let mut req_builder = Request::builder()
        .method(head.method.as_str())
        .uri(path_and_query);

    let mut has_host = false;
    for (k, v) in &head.headers {
        if is_hop_by_hop(k) || is_egress_header(k) {
            continue;
        }
        if k.eq_ignore_ascii_case("host") {
            has_host = true;
        }
        req_builder = req_builder.header(k.as_str(), v.as_str());
    }
    if !has_host {
        req_builder = req_builder.header("Host", host_header);
    }
    req_builder = req_builder.header("Connection", "close");

    let hyper_req = match req_builder.body(Full::new(bytes::Bytes::from(req_body))) {
        Ok(r) => r,
        Err(_) => {
            let _ =
                write_http_error(&mut client, 400, "Bad Request", "malformed request", false).await;
            lease.release();
            return;
        }
    };

    let resp_res = if scheme == "https" {
        let connector = TlsConnector::from(shared_tls_config());
        let server_name = match ServerName::try_from(host.clone()) {
            Ok(s) => s,
            Err(_) => {
                let _ =
                    write_http_error(&mut client, 400, "Bad Request", "invalid TLS host", false)
                        .await;
                lease.release();
                return;
            }
        };
        match connector.connect(server_name, dialed.stream).await {
            Ok(tls) => execute_http1_forward(tls, hyper_req).await,
            Err(e) => Err(io::Error::other(e)),
        }
    } else {
        execute_http1_forward(dialed.stream, hyper_req).await
    };

    match resp_res {
        Ok((status, headers, body)) => {
            let mut out = format!(
                "{} {} {}\r\n",
                if head.version == "HTTP/1.0" {
                    "HTTP/1.0"
                } else {
                    "HTTP/1.1"
                },
                status.as_u16(),
                status.canonical_reason().unwrap_or("OK")
            );
            for (k, v) in &headers {
                // Strip hop-by-hop AND any origin-injected X-Egress-* headers!
                if is_hop_by_hop(k)
                    || is_egress_header(k)
                    || k.eq_ignore_ascii_case("content-length")
                {
                    continue;
                }
                if valid_header_value(v) {
                    out.push_str(k);
                    out.push_str(": ");
                    out.push_str(v);
                    out.push_str("\r\n");
                }
            }
            out.push_str(&format!("Content-Length: {}\r\n", body.len()));
            out.push_str("Connection: close\r\n\r\n");
            let _ = client.write_all(out.as_bytes()).await;
            let _ = client.write_all(&body).await;
            deps.pool
                .record_traffic(&lease, sent_bytes, body.len() as u64);
        }
        Err(e) => {
            deps.pool.note_dial_failure(&lease, &e);
            let _ = write_http_error(
                &mut client,
                502,
                "Bad Gateway",
                "upstream HTTP request failed",
                false,
            )
            .await;
        }
    }
    lease.release();
}

async fn execute_http1_forward<S>(
    stream: S,
    req: Request<Full<bytes::Bytes>>,
) -> io::Result<(hyper::StatusCode, Vec<(String, String)>, Vec<u8>)>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin + 'static,
{
    let io = TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
        .await
        .map_err(|e| io::Error::other(format!("upstream http1 handshake: {e}")))?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let resp = sender
        .send_request(req)
        .await
        .map_err(|e| io::Error::other(format!("upstream http1 send: {e}")))?;
    let status = resp.status();
    let headers: Vec<(String, String)> = resp
        .headers()
        .iter()
        .filter_map(|(k, v)| {
            v.to_str()
                .ok()
                .map(|vs| (k.as_str().to_string(), vs.to_string()))
        })
        .collect();
    let collected = resp
        .into_body()
        .collect()
        .await
        .map_err(|e| io::Error::other(format!("upstream http1 body: {e}")))?;
    Ok((status, headers, collected.to_bytes().to_vec()))
}

async fn read_request_head(
    reader: &mut BufReader<TcpStream>,
) -> Result<Option<ParsedRequestHead>, String> {
    let mut line = String::new();
    let n = reader
        .read_line(&mut line)
        .await
        .map_err(|_| "failed reading request line".to_string())?;
    if n == 0 {
        return Ok(None);
    }
    if line.len() > MAX_HEADER_LINE_BYTES {
        return Err("request line too long".into());
    }
    let (method, target, version) = {
        let trimmed = line.trim_end_matches(['\r', '\n']);
        let mut parts = trimmed.split_whitespace();
        let (Some(m), Some(t), Some(v)) = (parts.next(), parts.next(), parts.next()) else {
            return Err("malformed HTTP request line".into());
        };
        (m.to_string(), t.to_string(), v.to_string())
    };

    let mut headers = Vec::new();
    for _ in 0..MAX_HEADERS {
        line.clear();
        let m = reader
            .read_line(&mut line)
            .await
            .map_err(|_| "failed reading headers".to_string())?;
        if m == 0 {
            return Err("unexpected EOF in headers".into());
        }
        if line.len() > MAX_HEADER_LINE_BYTES {
            return Err("header line too long".into());
        }
        let hline = line.trim_end_matches(['\r', '\n']);
        if hline.is_empty() {
            return Ok(Some(ParsedRequestHead {
                method,
                target,
                version,
                headers,
            }));
        }
        if let Some((k, v)) = hline.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    Err("too many headers".into())
}

fn parse_basic_auth(header: &str) -> Option<(String, String)> {
    let (scheme, encoded) = header.trim().split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let raw = STANDARD.decode(encoded.trim()).ok()?;
    let decoded = String::from_utf8(raw).ok()?;
    let (user, pass) = decoded.split_once(':')?;
    Some((user.to_string(), pass.to_string()))
}

fn is_hop_by_hop(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "proxy-connection"
            | "te"
            | "trailers"
            | "transfer-encoding"
            | "upgrade"
    )
}

fn is_egress_header(name: &str) -> bool {
    name.len() >= 9 && name[..9].eq_ignore_ascii_case("x-egress-")
}

fn append_safe_header(out: &mut String, name: &str, value: &str) {
    if valid_header_value(value) {
        out.push_str(name);
        out.push_str(": ");
        out.push_str(value);
        out.push_str("\r\n");
    }
}

async fn write_http_error(
    stream: &mut TcpStream,
    code: u16,
    reason: &str,
    body: &str,
    proxy_auth_challenge: bool,
) -> io::Result<()> {
    let mut resp = format!("HTTP/1.1 {code} {reason}\r\n");
    if proxy_auth_challenge {
        resp.push_str("Proxy-Authenticate: Basic realm=\"global-egress\"\r\n");
    }
    resp.push_str("Content-Type: text/plain; charset=utf-8\r\n");
    resp.push_str(&format!("Content-Length: {}\r\n", body.len() + 1));
    resp.push_str("Connection: close\r\n\r\n");
    resp.push_str(body);
    resp.push('\n');
    stream.write_all(resp.as_bytes()).await
}

fn reason_phrase(code: u16) -> &'static str {
    match code {
        400 => "Bad Request",
        403 => "Forbidden",
        407 => "Proxy Authentication Required",
        413 => "Payload Too Large",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "Error",
    }
}
