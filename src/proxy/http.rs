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
use crate::proxy::{
    ParsePolicyError, ProxyDeps, log_session_finished, relay_tcp_to_boxed, valid_header_value,
    wait_client_disconnect,
};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use http_body_util::{BodyExt, Full};
use hyper::Request;
use hyper_util::rt::TokioIo;
use rustls_pki_types::ServerName;
use std::collections::HashSet;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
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
    if *shutdown.borrow() {
        return Ok(());
    }
    loop {
        tokio::select! {
            res = shutdown.changed() => {
                if res.is_err() || *shutdown.borrow() {
                    return Ok(());
                }
            }
            accepted = listener.accept() => {
                let (stream, peer) = match accepted {
                    Ok(pair) => pair,
                    Err(e) => {
                        tracing::debug!(error = %e, "http proxy accept error");
                        tokio::time::sleep(Duration::from_millis(50)).await;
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
        Err(ParsePolicyError::Required) => {
            let mut s = reader.into_inner();
            let _ = write_http_error(
                &mut s,
                407,
                "Proxy Authentication Required",
                &ParsePolicyError::Required.to_string(),
                true,
            )
            .await;
            return;
        }
        Err(ParsePolicyError::Invalid(msg)) => {
            let mut s = reader.into_inner();
            let _ = write_http_error(&mut s, 400, "Bad Request", &msg, false).await;
            return;
        }
    };

    let is_connect = head.method.eq_ignore_ascii_case("CONNECT");
    drop(username);
    drop(password);
    if is_connect {
        let ParsedRequestHead {
            target: authority, ..
        } = head;
        handle_connect(reader, authority, &pol, &deps).await;
    } else {
        // Box the forward-proxy branch so `hyper` / `tokio_rustls` / `Url`
        // state does not bloat the task future of every idle `CONNECT` tunnel.
        Box::pin(handle_forward(reader, head, &pol, &deps)).await;
    }
}

async fn handle_connect(
    reader: BufReader<TcpStream>,
    authority: String,
    pol: &crate::policy::Policy,
    deps: &ProxyDeps,
) {
    let (host, port) = match split_host_port(&authority) {
        Ok((h, p)) if p > 0 => (h.to_string(), p),
        _ => {
            let mut s = reader.into_inner();
            let _ =
                write_http_error(&mut s, 400, "Bad Request", "invalid CONNECT target", false).await;
            return;
        }
    };
    drop(authority);

    let (lease, mut dialed) = tokio::select! {
        biased;
        // Box the transient upstream dial future so its retry/acquire state is
        // freed before the long-lived idle relay begins.
        res = Box::pin(deps.connect_upstream(pol, &host, port)) => match res {
            Ok(pair) => pair,
            Err(err) => {
                let (code, body) = err.http_status();
                let mut s = reader.into_inner();
                let _ = write_http_error(&mut s, code, reason_phrase(code), body, false).await;
                return;
            }
        },
        () = wait_client_disconnect(reader.get_ref()) => {
            tracing::debug!(
                proto = "http-connect",
                policy = %pol.log_string(),
                "client disconnected during upstream dial; canceling"
            );
            return;
        }
    };
    drop(host);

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

    if write_all_with_idle(&mut client, reply.as_bytes(), deps.idle_timeout)
        .await
        .is_err()
    {
        lease.release();
        return;
    }
    drop(reply);

    let started = Instant::now();
    let mut pre_sent = 0u64;
    if !pipelined.is_empty() {
        let write_res = if !deps.idle_timeout.is_zero() {
            match tokio::time::timeout(deps.idle_timeout, async {
                dialed.stream.write_all(&pipelined).await?;
                dialed.stream.flush().await
            })
            .await
            {
                Ok(r) => r,
                Err(_) => Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "pipelined write timed out",
                )),
            }
        } else {
            match dialed.stream.write_all(&pipelined).await {
                Ok(()) => dialed.stream.flush().await,
                Err(e) => Err(e),
            }
        };
        if write_res.is_err() {
            lease.release();
            return;
        }
        pre_sent = pipelined.len() as u64;
    }
    drop(pipelined);

    let (sent, received) = relay_tcp_to_boxed(client, dialed.stream, deps.idle_timeout).await;
    let total_sent = sent.saturating_add(pre_sent);
    deps.pool.record_traffic(&lease, total_sent, received);
    log_session_finished(
        "http-connect",
        &lease,
        pol,
        total_sent,
        received,
        started.elapsed(),
    );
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

    // Reject Transfer-Encoding (e.g. chunked) request bodies explicitly rather
    // than silently forwarding an empty body.
    if head
        .headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("transfer-encoding"))
    {
        let mut s = reader.into_inner();
        let _ = write_http_error(
            &mut s,
            501,
            "Not Implemented",
            "Transfer-Encoding on forward proxy request bodies is not supported",
            false,
        )
        .await;
        return;
    }

    // Parse and validate Content-Length if present.
    let mut content_length: Option<usize> = None;
    for (k, v) in &head.headers {
        if k.eq_ignore_ascii_case("content-length") {
            let Ok(parsed) = v.trim().parse::<usize>() else {
                let mut s = reader.into_inner();
                let _ = write_http_error(
                    &mut s,
                    400,
                    "Bad Request",
                    "invalid Content-Length header",
                    false,
                )
                .await;
                return;
            };
            if let Some(prev) = content_length
                && prev != parsed
            {
                let mut s = reader.into_inner();
                let _ = write_http_error(
                    &mut s,
                    400,
                    "Bad Request",
                    "conflicting Content-Length headers",
                    false,
                )
                .await;
                return;
            }
            content_length = Some(parsed);
        }
    }
    let content_length = content_length.unwrap_or(0);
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

    // Read fixed-length request body incrementally with a per-read timeout
    // before acquiring any pool lease.
    let mut req_body = Vec::with_capacity(content_length.min(32 * 1024));
    if content_length > 0 {
        let body_timeout = if !deps.idle_timeout.is_zero() {
            deps.idle_timeout
        } else {
            HEADER_READ_TIMEOUT
        };
        let mut tmp = vec![0u8; content_length.min(16 * 1024)];
        while req_body.len() < content_length {
            let remaining = content_length - req_body.len();
            let to_read = remaining.min(tmp.len());
            match tokio::time::timeout(body_timeout, reader.read(&mut tmp[..to_read])).await {
                Ok(Ok(0)) => {
                    let mut s = reader.into_inner();
                    let _ = write_http_error(
                        &mut s,
                        400,
                        "Bad Request",
                        "unexpected EOF reading request body",
                        false,
                    )
                    .await;
                    return;
                }
                Ok(Ok(n)) => req_body.extend_from_slice(&tmp[..n]),
                Ok(Err(_)) => return,
                Err(_) => {
                    let mut s = reader.into_inner();
                    let _ = write_http_error(
                        &mut s,
                        408,
                        "Request Timeout",
                        "timed out reading request body",
                        false,
                    )
                    .await;
                    return;
                }
            }
        }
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

    let started = Instant::now();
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

    let req_conn_hop = connection_nominated_headers(&head.headers);
    let mut has_host = false;
    for (k, v) in &head.headers {
        if is_hop_by_hop(k) || req_conn_hop.contains(&k.to_ascii_lowercase()) || is_egress_header(k)
        {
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
        let tls_res = if !deps.dial_timeout.is_zero() {
            match tokio::time::timeout(
                deps.dial_timeout,
                connector.connect(server_name, dialed.stream),
            )
            .await
            {
                Ok(r) => r,
                Err(_) => Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "upstream TLS handshake timed out",
                )),
            }
        } else {
            connector.connect(server_name, dialed.stream).await
        };
        match tls_res {
            Ok(tls) => send_http1_forward(tls, hyper_req, deps.idle_timeout).await,
            Err(e) => Err(e),
        }
    } else {
        send_http1_forward(dialed.stream, hyper_req, deps.idle_timeout).await
    };

    match resp_res {
        Ok(resp) => {
            let status = resp.status();
            let status_code = status.as_u16();
            let client_is_http10 = head.version == "HTTP/1.0";
            let resp_version = if client_is_http10 {
                "HTTP/1.0"
            } else {
                "HTTP/1.1"
            };
            let no_body = head.method.eq_ignore_ascii_case("HEAD")
                || (100..200).contains(&status_code)
                || status_code == 204
                || status_code == 304;
            let resp_conn_hop = connection_nominated_from_map(resp.headers());
            let known_content_length = if resp
                .headers()
                .contains_key(hyper::header::TRANSFER_ENCODING)
            {
                None
            } else {
                resp.headers()
                    .get(hyper::header::CONTENT_LENGTH)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.trim().parse::<u64>().ok())
            };
            let use_chunked = !no_body && known_content_length.is_none() && !client_is_http10;

            let mut out = format!(
                "{resp_version} {status_code} {}\r\n",
                status.canonical_reason().unwrap_or("OK")
            );
            for (k, v) in resp.headers() {
                let k_str = k.as_str();
                // Strip hop-by-hop, Connection-nominated, X-Egress-*, and
                // Content-Length (re-emitted explicitly below).
                if is_hop_by_hop(k_str)
                    || resp_conn_hop.contains(&k_str.to_ascii_lowercase())
                    || is_egress_header(k_str)
                    || k == hyper::header::CONTENT_LENGTH
                {
                    continue;
                }
                if let Ok(v_str) = v.to_str()
                    && valid_header_value(v_str)
                {
                    out.push_str(k_str);
                    out.push_str(": ");
                    out.push_str(v_str);
                    out.push_str("\r\n");
                }
            }
            if let Some(len) = known_content_length {
                if !no_body || head.method.eq_ignore_ascii_case("HEAD") || status_code == 304 {
                    out.push_str(&format!("Content-Length: {len}\r\n"));
                }
            } else if use_chunked {
                out.push_str("Transfer-Encoding: chunked\r\n");
            }
            out.push_str("Connection: close\r\n\r\n");

            let mut received_bytes = 0u64;
            if write_all_with_idle(&mut client, out.as_bytes(), deps.idle_timeout)
                .await
                .is_ok()
            {
                let mut stream_ok = true;
                if !no_body {
                    let mut body = resp.into_body();
                    loop {
                        let next_frame = if !deps.idle_timeout.is_zero() {
                            match tokio::time::timeout(deps.idle_timeout, body.frame()).await {
                                Ok(f) => f,
                                Err(_) => {
                                    stream_ok = false;
                                    break;
                                }
                            }
                        } else {
                            body.frame().await
                        };

                        match next_frame {
                            Some(Ok(frame)) => {
                                if let Some(data) = frame.data_ref() {
                                    if data.is_empty() {
                                        continue;
                                    }
                                    let write_res = if use_chunked {
                                        write_chunk_with_idle(&mut client, data, deps.idle_timeout)
                                            .await
                                    } else {
                                        write_all_with_idle(&mut client, data, deps.idle_timeout)
                                            .await
                                    };
                                    if write_res.is_err() {
                                        stream_ok = false;
                                        break;
                                    }
                                    received_bytes =
                                        received_bytes.saturating_add(data.len() as u64);
                                }
                            }
                            Some(Err(_)) => {
                                stream_ok = false;
                                break;
                            }
                            None => break,
                        }
                    }
                    if use_chunked && stream_ok {
                        let _ =
                            write_all_with_idle(&mut client, b"0\r\n\r\n", deps.idle_timeout).await;
                    }
                }
                let _ = flush_with_idle(&mut client, deps.idle_timeout).await;
                let _ = client.shutdown().await;
            }
            deps.pool.record_traffic(&lease, sent_bytes, received_bytes);
            log_session_finished(
                "http-forward",
                &lease,
                pol,
                sent_bytes,
                received_bytes,
                started.elapsed(),
            );
        }
        Err(e) => {
            // Post-dial HTTP/TLS failures happen after the tunnel/exit dial
            // already succeeded; do not blame the shared entry tunnel or slot.
            tracing::debug!(
                slot = %lease.slot.id,
                error_kind = ?e.kind(),
                "upstream HTTP request failed"
            );
            let (code, body) = if e.kind() == io::ErrorKind::TimedOut {
                (504, "upstream gateway timeout")
            } else {
                (502, "upstream HTTP request failed")
            };
            let _ = write_http_error(&mut client, code, reason_phrase(code), body, false).await;
        }
    }
    lease.release();
}

async fn send_http1_forward<S>(
    stream: S,
    req: Request<Full<bytes::Bytes>>,
    idle_timeout: Duration,
) -> io::Result<hyper::Response<hyper::body::Incoming>>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin + 'static,
{
    let fut = async move {
        let io = TokioIo::new(stream);
        let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
            .await
            .map_err(|e| io::Error::other(format!("upstream http1 handshake: {e}")))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        sender
            .send_request(req)
            .await
            .map_err(|e| io::Error::other(format!("upstream http1 send: {e}")))
    };
    if !idle_timeout.is_zero() {
        tokio::time::timeout(idle_timeout, fut).await.map_err(|_| {
            io::Error::new(io::ErrorKind::TimedOut, "upstream http1 response timeout")
        })?
    } else {
        fut.await
    }
}

async fn write_all_with_idle(
    stream: &mut TcpStream,
    data: &[u8],
    idle: Duration,
) -> io::Result<()> {
    if !idle.is_zero() {
        tokio::time::timeout(idle, stream.write_all(data))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "client write timed out"))?
    } else {
        stream.write_all(data).await
    }
}

async fn write_chunk_with_idle(
    stream: &mut TcpStream,
    data: &[u8],
    idle: Duration,
) -> io::Result<()> {
    let header = format!("{:x}\r\n", data.len());
    let fut = async {
        stream.write_all(header.as_bytes()).await?;
        stream.write_all(data).await?;
        stream.write_all(b"\r\n").await
    };
    if !idle.is_zero() {
        tokio::time::timeout(idle, fut)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "client write timed out"))?
    } else {
        fut.await
    }
}

async fn flush_with_idle(stream: &mut TcpStream, idle: Duration) -> io::Result<()> {
    if !idle.is_zero() {
        tokio::time::timeout(idle, stream.flush())
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "client flush timed out"))?
    } else {
        stream.flush().await
    }
}

enum LineReadError {
    Io,
    TooLong,
    InvalidUtf8,
    UnexpectedEof,
}

async fn read_bounded_line<R>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Option<String>, LineReadError>
where
    R: tokio::io::AsyncBufRead + Unpin,
{
    let mut buf = Vec::new();
    let limit = (max_bytes as u64).saturating_add(1);
    let n = (&mut *reader)
        .take(limit)
        .read_until(b'\n', &mut buf)
        .await
        .map_err(|_| LineReadError::Io)?;
    if n == 0 {
        return Ok(None);
    }
    if buf.len() > max_bytes {
        return Err(LineReadError::TooLong);
    }
    if !buf.ends_with(b"\n") {
        return Err(LineReadError::UnexpectedEof);
    }
    String::from_utf8(buf)
        .map(Some)
        .map_err(|_| LineReadError::InvalidUtf8)
}

async fn read_request_head<R>(reader: &mut R) -> Result<Option<ParsedRequestHead>, String>
where
    R: tokio::io::AsyncBufRead + Unpin,
{
    let line = match read_bounded_line(reader, MAX_HEADER_LINE_BYTES).await {
        Ok(Some(l)) => l,
        Ok(None) => return Ok(None),
        Err(LineReadError::TooLong) => return Err("request line too long".into()),
        Err(LineReadError::InvalidUtf8) => return Err("invalid UTF-8 in request line".into()),
        Err(LineReadError::UnexpectedEof) => return Err("unexpected EOF in request line".into()),
        Err(LineReadError::Io) => return Err("failed reading request line".into()),
    };
    let (method, target, version) = {
        let trimmed = line.trim_end_matches(['\r', '\n']);
        let mut parts = trimmed.split_whitespace();
        let (Some(m), Some(t), Some(v), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err("malformed HTTP request line".into());
        };
        (m.to_string(), t.to_string(), v.to_string())
    };

    let mut headers = Vec::new();
    for _ in 0..MAX_HEADERS {
        let line = match read_bounded_line(reader, MAX_HEADER_LINE_BYTES).await {
            Ok(Some(l)) => l,
            Ok(None) | Err(LineReadError::UnexpectedEof) => {
                return Err("unexpected EOF in headers".into());
            }
            Err(LineReadError::TooLong) => return Err("header line too long".into()),
            Err(LineReadError::InvalidUtf8) => return Err("invalid UTF-8 in headers".into()),
            Err(LineReadError::Io) => return Err("failed reading headers".into()),
        };
        let hline = line.trim_end_matches(['\r', '\n']);
        if hline.is_empty() {
            return Ok(Some(ParsedRequestHead {
                method,
                target,
                version,
                headers,
            }));
        }
        let Some((raw_k, raw_v)) = hline.split_once(':') else {
            return Err("malformed HTTP header".into());
        };
        if raw_k.is_empty()
            || !raw_k.is_ascii()
            || hyper::header::HeaderName::from_bytes(raw_k.as_bytes()).is_err()
        {
            return Err("invalid HTTP header name".into());
        }
        headers.push((raw_k.to_string(), raw_v.trim().to_string()));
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

fn connection_nominated_headers(headers: &[(String, String)]) -> HashSet<String> {
    let mut nominated = HashSet::new();
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("connection") {
            for tok in v.split(',') {
                let tok = tok.trim();
                if !tok.is_empty() {
                    nominated.insert(tok.to_ascii_lowercase());
                }
            }
        }
    }
    nominated
}

fn connection_nominated_from_map(headers: &hyper::HeaderMap) -> HashSet<String> {
    let mut nominated = HashSet::new();
    for val in headers.get_all(hyper::header::CONNECTION) {
        if let Ok(s) = val.to_str() {
            for tok in s.split(',') {
                let tok = tok.trim();
                if !tok.is_empty() {
                    nominated.insert(tok.to_ascii_lowercase());
                }
            }
        }
    }
    nominated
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
            | "trailer"
            | "trailers"
            | "transfer-encoding"
            | "upgrade"
    )
}

fn is_egress_header(name: &str) -> bool {
    name.as_bytes()
        .get(..9)
        .is_some_and(|p| p.eq_ignore_ascii_case(b"x-egress-"))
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
        408 => "Request Timeout",
        409 => "Conflict",
        413 => "Payload Too Large",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "Error",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn is_egress_header_handles_multibyte_utf8_without_panicking() {
        // 5 * 2 bytes = 10 bytes; byte offset 9 falls mid-character.
        assert!(!is_egress_header("ééééé"));
        assert!(!is_egress_header("가나다라마"));
        assert!(!is_egress_header("x-egress"));
        assert!(is_egress_header("X-Egress-Slot"));
        assert!(is_egress_header("x-egress-ip"));
    }

    #[test]
    fn parses_connection_nominated_hop_by_hop_tokens() {
        let headers = vec![
            (
                "Connection".into(),
                "keep-alive, X-Custom-Hop,  X-Foo".into(),
            ),
            ("CONNECTION".into(), "X-Bar".into()),
            ("Host".into(), "example.com".into()),
        ];
        let nominated = connection_nominated_headers(&headers);
        assert!(nominated.contains("keep-alive"));
        assert!(nominated.contains("x-custom-hop"));
        assert!(nominated.contains("x-foo"));
        assert!(nominated.contains("x-bar"));
        assert!(!nominated.contains("host"));
    }

    #[tokio::test]
    async fn read_request_head_rejects_oversized_line_and_non_ascii_header_name() {
        let huge = format!(
            "GET http://example.com/{} HTTP/1.1\r\n\r\n",
            "a".repeat(MAX_HEADER_LINE_BYTES + 100)
        );
        let mut cursor = BufReader::new(io::Cursor::new(huge.into_bytes()));
        let err = read_request_head(&mut cursor)
            .await
            .err()
            .expect("oversized line should fail");
        assert!(err.contains("too long"), "unexpected error: {err}");

        let non_ascii = b"GET http://example.com/ HTTP/1.1\r\n\xc3\xa9\xc3\xa9\xc3\xa9\xc3\xa9\xc3\xa9: val\r\n\r\n";
        let mut cursor = BufReader::new(io::Cursor::new(non_ascii.to_vec()));
        let err = read_request_head(&mut cursor)
            .await
            .err()
            .expect("non-ASCII header should fail");
        assert!(err.contains("header name"), "unexpected error: {err}");
    }

    #[tokio::test]
    async fn connect_cancels_inflight_dial_on_client_disconnect() {
        use crate::config::Socks5ProviderConfig;
        use crate::netguard::Guard;
        use crate::pool::spec::{DialFuture, DialedConn, Dialer, specs_from_direct_socks};
        use crate::pool::{Pool, PoolOptions};
        use tokio::sync::Notify;

        struct DropNotifyGuard(Arc<Notify>);
        impl Drop for DropNotifyGuard {
            fn drop(&mut self) {
                self.0.notify_one();
            }
        }

        struct HangingDialer {
            started: Arc<Notify>,
            dropped: Arc<Notify>,
        }
        impl Dialer for HangingDialer {
            fn dial<'a>(
                &'a self,
                _host: &'a str,
                _port: u16,
                _timeout: Duration,
            ) -> DialFuture<'a> {
                let started = Arc::clone(&self.started);
                let dropped = Arc::clone(&self.dropped);
                Box::pin(async move {
                    let _guard = DropNotifyGuard(dropped);
                    started.notify_one();
                    std::future::pending::<io::Result<DialedConn>>().await
                })
            }
        }

        let started = Arc::new(Notify::new());
        let dropped = Arc::new(Notify::new());
        let started_clone = Arc::clone(&started);
        let dropped_clone = Arc::clone(&dropped);

        let pool = Pool::new_with_specs(
            specs_from_direct_socks(
                "nl-ams-001",
                &Socks5ProviderConfig {
                    url: Url::parse("socks5://127.0.0.1:1080").unwrap(),
                    host_port: "127.0.0.1:1080".into(),
                    username: "u".into(),
                    password: "p".into(),
                    country: "nl".into(),
                    city: "nl-ams".into(),
                    sessions: 1,
                },
            ),
            Vec::new(),
            PoolOptions {
                dialer_factory: Some(Arc::new(move |_| {
                    Ok(Arc::new(HangingDialer {
                        started: Arc::clone(&started_clone),
                        dropped: Arc::clone(&dropped_clone),
                    }))
                })),
                ..PoolOptions::default()
            },
        )
        .unwrap();

        let deps = Arc::new(ProxyDeps {
            pool: pool.clone(),
            guard: Arc::new(Guard::new(None, &[]).unwrap()),
            allowed_clients: Vec::new(),
            password: "pw".into(),
            require_auth: true,
            require_policy: true,
            dial_timeout: Duration::from_secs(30),
            dial_attempts: 3,
            idle_timeout: Duration::from_secs(5),
        });

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let srv = tokio::spawn(serve_listener(listener, deps, shutdown_rx));

        let mut client = TcpStream::connect(addr).await.unwrap();
        let cred = STANDARD.encode("cc=nl:pw");
        let req = format!(
            "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nProxy-Authorization: Basic {cred}\r\n\r\n"
        );
        client.write_all(req.as_bytes()).await.unwrap();

        // Wait until the upstream dial has started, then drop the client.
        tokio::time::timeout(Duration::from_secs(2), started.notified())
            .await
            .expect("upstream dial should start");
        assert_eq!(pool.stats().active_leases, 1);

        drop(client);

        tokio::time::timeout(Duration::from_secs(2), dropped.notified())
            .await
            .expect("in-flight upstream dial must cancel promptly on client disconnect");

        // Give the handler task a brief moment to unwind Lease::drop.
        tokio::time::timeout(Duration::from_secs(2), async {
            while pool.stats().active_leases != 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("lease must be released immediately on client disconnect");

        assert_eq!(
            pool.stats().failures,
            0,
            "client abort must not penalize slot"
        );
        assert!(
            pool.metrics_snapshot().request_timeouts.is_empty(),
            "client abort must not inflate upstream timeout metrics"
        );

        let _ = shutdown_tx.send(true);
        let _ = srv.await;
    }

    #[tokio::test]
    async fn connect_preserves_pipelined_payload_bytes() {
        use crate::config::Socks5ProviderConfig;
        use crate::netguard::Guard;
        use crate::pool::spec::{DialFuture, DialedConn, Dialer, specs_from_direct_socks};
        use crate::pool::{Pool, PoolOptions};

        struct DelayedEchoDialer;
        impl Dialer for DelayedEchoDialer {
            fn dial<'a>(
                &'a self,
                _host: &'a str,
                _port: u16,
                _timeout: Duration,
            ) -> DialFuture<'a> {
                Box::pin(async move {
                    tokio::time::sleep(Duration::from_millis(40)).await;
                    let (a, mut b) = tokio::io::duplex(4096);
                    tokio::spawn(async move {
                        let mut buf = [0u8; 64];
                        if let Ok(n) = b.read(&mut buf).await
                            && n > 0
                        {
                            let _ = b.write_all(&buf[..n]).await;
                            let _ = b.shutdown().await;
                        }
                    });
                    Ok(DialedConn {
                        stream: Box::pin(a),
                        peer_addr: None,
                        local_addr: None,
                    })
                })
            }
        }

        let pool = Pool::new_with_specs(
            specs_from_direct_socks(
                "jp-tyo-001",
                &Socks5ProviderConfig {
                    url: Url::parse("socks5://127.0.0.1:1080").unwrap(),
                    host_port: "127.0.0.1:1080".into(),
                    username: "u".into(),
                    password: "p".into(),
                    country: "jp".into(),
                    city: "jp-tyo".into(),
                    sessions: 1,
                },
            ),
            Vec::new(),
            PoolOptions {
                dialer_factory: Some(Arc::new(|_| Ok(Arc::new(DelayedEchoDialer)))),
                ..PoolOptions::default()
            },
        )
        .unwrap();

        let deps = Arc::new(ProxyDeps {
            pool,
            guard: Arc::new(Guard::new(None, &[]).unwrap()),
            allowed_clients: Vec::new(),
            password: "pw".into(),
            require_auth: true,
            require_policy: true,
            dial_timeout: Duration::from_secs(5),
            dial_attempts: 1,
            idle_timeout: Duration::from_secs(5),
        });

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let srv = tokio::spawn(serve_listener(listener, deps, shutdown_rx));

        let mut client = TcpStream::connect(addr).await.unwrap();
        let cred = STANDARD.encode("cc=jp:pw");
        // Send CONNECT headers first, then pipeline payload bytes while upstream dial sleeps.
        let req = format!(
            "CONNECT echo.example:443 HTTP/1.1\r\nHost: echo.example:443\r\nProxy-Authorization: Basic {cred}\r\n\r\n"
        );
        client.write_all(req.as_bytes()).await.unwrap();
        tokio::time::sleep(Duration::from_millis(10)).await;
        client.write_all(b"pipelined-hello").await.unwrap();

        let mut hdr = Vec::new();
        let mut b = [0u8; 1];
        while !hdr.ends_with(b"\r\n\r\n") {
            client.read_exact(&mut b).await.unwrap();
            hdr.push(b[0]);
        }
        assert!(String::from_utf8_lossy(&hdr).starts_with("HTTP/1.1 200 Connection Established"));

        let mut echoed = [0u8; 15];
        client.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"pipelined-hello");

        let _ = shutdown_tx.send(true);
        let _ = srv.await;
    }

    #[test]
    fn http_handle_conn_future_stays_compact() {
        fn size_of_3<A, B, C, F: std::future::Future>(_: fn(A, B, C) -> F) -> usize {
            std::mem::size_of::<F>()
        }
        let sz_conn = size_of_3(handle_conn);
        let sz_relay = size_of_3(relay_tcp_to_boxed);
        // Guard against accidentally holding large buffers (e.g. a 16 KiB body
        // array, unboxed hyper/rustls forward state, or unboxed dial state)
        // inside every idle CONNECT tunnel's task future.
        assert!(
            sz_conn <= 4096,
            "http::handle_conn future grew to {sz_conn} bytes (limit 4096)"
        );
        assert!(
            sz_relay <= 2048,
            "relay_tcp_to_boxed future grew to {sz_relay} bytes (limit 2048)"
        );
    }
}
