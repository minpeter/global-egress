//! HTTP management & telemetry control API (`GET /healthz`, `/v1/info`,
//! `/v1/stats`, `/v1/metrics`, `/v1/providers`, `/v1/slots`, `/v1/entries`,
//! `/v1/ips`, `/v1/country-acquisitions`, `/v1/whoami`, `/v1/sessions/{name}`,
//! `POST /v1/sessions/{name}/rotate`, `DELETE /v1/sessions/{name}`,
//! `POST /v1/report`, `POST /v1/prefer`).

use crate::netguard;
use crate::policy::parse_go_duration;
use crate::pool::inventory::SlotFilter;
use crate::pool::metrics::render_prometheus;
use crate::pool::{Pool, PoolError, PreferInput, ReportInput};
use bytes::Bytes;
use chrono::{DateTime, Utc};
use http_body_util::{BodyExt, Full, LengthLimitError, Limited};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode, header};
use hyper_util::rt::{TokioIo, TokioTimer};
use ipnet::IpNet;
use serde::Deserialize;
use serde_json::json;
use socket2::{SockRef, TcpKeepalive};
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::pin;
use std::sync::Arc;
use std::time::Duration;
use subtle::ConstantTimeEq;
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, watch};

const MAX_BODY_BYTES: usize = 64 * 1024;
const MAX_CONTROL_CONNS: usize = 128;
const MAX_CONTROL_HEADERS: usize = 64;
const MAX_CONTROL_HEADER_BYTES: usize = 16 * 1024;
const CONTROL_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(30);
const CONTROL_BODY_READ_TIMEOUT: Duration = Duration::from_secs(15);
const CONTROL_SHUTDOWN_GRACE: Duration = Duration::from_secs(5);
const CONTROL_TCP_KEEPALIVE_TIME: Duration = Duration::from_secs(30);
const CONTROL_TCP_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(10);

#[derive(Clone, Copy)]
struct ServerLimits {
    max_conns: usize,
    header_read_timeout: Duration,
    body_read_timeout: Duration,
    shutdown_grace: Duration,
}

impl Default for ServerLimits {
    fn default() -> Self {
        Self {
            max_conns: MAX_CONTROL_CONNS,
            header_read_timeout: CONTROL_HEADER_READ_TIMEOUT,
            body_read_timeout: CONTROL_BODY_READ_TIMEOUT,
            shutdown_grace: CONTROL_SHUTDOWN_GRACE,
        }
    }
}

/// Configuration for the HTTP control server.
#[derive(Clone)]
pub struct ControlOptions {
    pub pool: Pool,
    pub allowed_clients: Vec<IpNet>,
    pub token: String,
    pub version: String,
    pub started_at: DateTime<Utc>,
}

/// Runs the control HTTP server on `listener` until `shutdown` signals `true`.
pub async fn serve_listener(
    listener: TcpListener,
    opts: ControlOptions,
    shutdown: watch::Receiver<bool>,
) -> io::Result<()> {
    serve_listener_with_limits(listener, opts, shutdown, ServerLimits::default()).await
}

async fn serve_listener_with_limits(
    listener: TcpListener,
    opts: ControlOptions,
    mut shutdown: watch::Receiver<bool>,
    limits: ServerLimits,
) -> io::Result<()> {
    let opts = Arc::new(opts);
    let conn_sem = Arc::new(Semaphore::new(limits.max_conns.max(1)));
    let keepalive = TcpKeepalive::new()
        .with_time(CONTROL_TCP_KEEPALIVE_TIME)
        .with_interval(CONTROL_TCP_KEEPALIVE_INTERVAL);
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
                        tracing::debug!(error = %e, "control accept error");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                };
                let permit = match Arc::clone(&conn_sem).try_acquire_owned() {
                    Ok(p) => p,
                    Err(_) => {
                        tracing::warn!(
                            max_conns = limits.max_conns,
                            "control API connection limit reached; dropping incoming connection"
                        );
                        drop(stream);
                        continue;
                    }
                };
                let _ = stream.set_nodelay(true);
                let _ = SockRef::from(&stream).set_tcp_keepalive(&keepalive);
                let opts = Arc::clone(&opts);
                let mut conn_shutdown = shutdown.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let io = TokioIo::new(stream);
                    let body_timeout = limits.body_read_timeout;
                    let svc = service_fn(move |req| {
                        let opts = Arc::clone(&opts);
                        async move {
                            Ok::<_, hyper::Error>(
                                handle_request(req, peer, opts, body_timeout).await,
                            )
                        }
                    });
                    let mut builder = http1::Builder::new();
                    builder
                        .timer(TokioTimer::new())
                        .header_read_timeout(limits.header_read_timeout)
                        .max_headers(MAX_CONTROL_HEADERS)
                        .max_header_size(MAX_CONTROL_HEADER_BYTES);
                    let mut conn = pin!(builder.serve_connection(io, svc));
                    let result = tokio::select! {
                        res = conn.as_mut() => res,
                        _ = wait_shutdown(&mut conn_shutdown) => {
                            conn.as_mut().graceful_shutdown();
                            match tokio::time::timeout(limits.shutdown_grace, conn.as_mut()).await {
                                Ok(res) => res,
                                Err(_) => Ok(()),
                            }
                        }
                    };
                    if let Err(e) = result {
                        tracing::debug!(error = %e, "control http1 connection error");
                    }
                });
            }
        }
    }
}

async fn wait_shutdown(rx: &mut watch::Receiver<bool>) {
    if *rx.borrow() {
        return;
    }
    while rx.changed().await.is_ok() {
        if *rx.borrow() {
            return;
        }
    }
}

async fn handle_request(
    req: Request<Incoming>,
    peer: SocketAddr,
    opts: Arc<ControlOptions>,
    body_read_timeout: Duration,
) -> Response<Full<Bytes>> {
    let peer_ip = netguard::unmap_ip(peer.ip());
    if let Err(msg) = check_client(&opts.allowed_clients, peer_ip) {
        return json_error(StatusCode::FORBIDDEN, &msg);
    }

    let path = req.uri().path().to_string();
    let method = req.method().clone();
    let mutation = is_mutation(&method, &path);
    if ((mutation && !peer_ip.is_loopback()) || !opts.token.is_empty())
        && !token_ok(&req, &opts.token)
    {
        return Response::builder()
            .status(StatusCode::UNAUTHORIZED)
            .header(header::WWW_AUTHENTICATE, "Bearer realm=\"global-egress\"")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(
                serde_json::to_vec(&json!({"error": "missing or invalid bearer token"}))
                    .unwrap_or_default(),
            )))
            .unwrap();
    }

    let query = parse_query(req.uri().query().unwrap_or(""));

    match (method, path.as_str()) {
        (Method::GET, "/healthz") => json_ok(json!({"status": "ok"})),
        (Method::GET, "/v1/info") => {
            let uptime_secs = (Utc::now() - opts.started_at).num_seconds().max(0);
            json_ok(json!({
                "version": opts.version,
                "started_at": opts.started_at,
                "uptime": format!("{uptime_secs}s"),
                "slots": opts.pool.len(),
            }))
        }
        (Method::GET, "/v1/stats") => json_ok(opts.pool.stats()),
        (Method::GET, "/v1/metrics") => {
            let body = render_prometheus(&opts.pool.metrics_snapshot());
            Response::builder()
                .status(StatusCode::OK)
                .header(
                    header::CONTENT_TYPE,
                    "text/plain; version=0.0.4; charset=utf-8",
                )
                .body(Full::new(Bytes::from(body)))
                .unwrap()
        }
        (Method::GET, "/v1/providers") => {
            let providers = opts.pool.providers();
            json_ok(json!({
                "count": providers.len(),
                "providers": providers,
            }))
        }
        (Method::GET, "/v1/country-acquisitions") => {
            let countries = opts.pool.country_acquisitions();
            json_ok(json!({
                "count": countries.len(),
                "countries": countries,
            }))
        }
        (Method::GET, "/v1/slots") => handle_slots(&opts.pool, &query),
        (Method::GET, "/v1/entries") => {
            let entries = opts.pool.entries();
            json_ok(json!({
                "count": entries.len(),
                "entries": entries,
            }))
        }
        (Method::GET, "/v1/ips") => {
            let ips = opts.pool.unique_public_ips();
            json_ok(json!({
                "count": ips.len(),
                "ips": ips,
            }))
        }
        (Method::GET, "/v1/whoami") => {
            let Some(name) = query.get("sess").filter(|s| !s.is_empty()) else {
                return json_error(StatusCode::BAD_REQUEST, "query parameter sess is required");
            };
            render_session(&opts.pool, name)
        }
        (Method::POST, "/v1/report") => handle_report(req, &opts.pool, body_read_timeout).await,
        (Method::POST, "/v1/prefer") => handle_prefer(req, &opts.pool, body_read_timeout).await,
        (Method::GET, p) if p.starts_with("/v1/sessions/") => {
            let name = p.strip_prefix("/v1/sessions/").unwrap_or("");
            if name.is_empty() || name.contains('/') {
                return json_error(StatusCode::NOT_FOUND, "not found");
            }
            render_session(&opts.pool, name)
        }
        (Method::POST, p) if p.starts_with("/v1/sessions/") && p.ends_with("/rotate") => {
            let Some(inner) = p
                .strip_prefix("/v1/sessions/")
                .and_then(|s| s.strip_suffix("/rotate"))
            else {
                return json_error(StatusCode::BAD_REQUEST, "session name is required");
            };
            if inner.is_empty() || inner.contains('/') {
                return json_error(StatusCode::BAD_REQUEST, "session name is required");
            }
            handle_rotate(&opts.pool, inner)
        }
        (Method::DELETE, p) if p.starts_with("/v1/sessions/") => {
            let name = p.strip_prefix("/v1/sessions/").unwrap_or("");
            if name.is_empty() || name.contains('/') {
                return json_error(StatusCode::BAD_REQUEST, "session name is required");
            }
            handle_rotate(&opts.pool, name)
        }
        _ => json_error(StatusCode::NOT_FOUND, "not found"),
    }
}

fn handle_slots(pool: &Pool, query: &HashMap<String, String>) -> Response<Full<Bytes>> {
    let filter = SlotFilter {
        provider: query.get("provider").cloned().unwrap_or_default(),
        country: query.get("country").cloned().unwrap_or_default(),
        city: query.get("city").cloned().unwrap_or_default(),
        open_only: matches!(query.get("open").map(String::as_str), Some("1" | "true")),
        with_ip: matches!(query.get("with_ip").map(String::as_str), Some("1" | "true")),
    };
    let mut slots = pool.slots(&filter);
    if let Some(limit_str) = query.get("limit").filter(|s| !s.is_empty()) {
        match limit_str.parse::<usize>() {
            Ok(limit) => {
                if limit < slots.len() {
                    slots.truncate(limit);
                }
            }
            Err(_) => {
                return json_error(
                    StatusCode::BAD_REQUEST,
                    "limit must be a non-negative integer",
                );
            }
        }
    }
    json_ok(json!({
        "count": slots.len(),
        "slots": slots,
    }))
}

fn render_session(pool: &Pool, name: &str) -> Response<Full<Bytes>> {
    match pool.session(name) {
        Some(info) => json_ok(info),
        None => json_error(
            StatusCode::NOT_FOUND,
            &format!("session {name:?} is not bound"),
        ),
    }
}

fn handle_rotate(pool: &Pool, name: &str) -> Response<Full<Bytes>> {
    let rotated = pool.rotate(name);
    tracing::info!(session = %name, was_bound = rotated, "session rotated via API");
    json_ok(json!({
        "session": name,
        "rotated": rotated,
        "note": "the next request for this session selects a new slot",
    }))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReportBody {
    #[serde(default)]
    session: String,
    #[serde(default)]
    slot: String,
    #[serde(default)]
    public_ip: String,
    #[serde(default, alias = "target")]
    scope: String,
    #[serde(default)]
    status: String,
    #[serde(default)]
    reason: String,
    #[serde(default)]
    cooldown: String,
    #[serde(default)]
    rotate_session: Option<bool>,
}

async fn handle_report(
    req: Request<Incoming>,
    pool: &Pool,
    body_read_timeout: Duration,
) -> Response<Full<Bytes>> {
    let bytes = match read_limited_body(req, body_read_timeout).await {
        Ok(b) => b,
        Err((status, msg)) => return json_error(status, &msg),
    };
    let body: ReportBody = match serde_json::from_slice(&bytes) {
        Ok(v) => v,
        Err(e) => return json_error(StatusCode::BAD_REQUEST, &format!("invalid JSON body: {e}")),
    };
    if body.session.is_empty() && body.slot.is_empty() {
        return json_error(
            StatusCode::BAD_REQUEST,
            "either session or slot is required",
        );
    }
    let scope = normalize_health_scope(&body.scope);
    if scope.is_empty() {
        return json_error(
            StatusCode::BAD_REQUEST,
            "scope is required and must be a safe opaque token",
        );
    }
    let public_ip = match body.public_ip.trim().parse::<IpAddr>() {
        Ok(ip) => Some(ip),
        Err(_) => {
            return json_error(StatusCode::BAD_REQUEST, "public_ip must be an IP address");
        }
    };
    let cooldown = if body.cooldown.is_empty() {
        None
    } else {
        match parse_go_duration(&body.cooldown) {
            Ok(d) => Some(d),
            Err(_) => {
                return json_error(
                    StatusCode::BAD_REQUEST,
                    "cooldown must be a duration such as \"30m\"",
                );
            }
        }
    };

    let rotate = body.rotate_session.unwrap_or(!body.session.is_empty());
    match pool.report(ReportInput {
        session: body.session,
        slot: body.slot,
        public_ip,
        target: scope,
        status: body.status,
        reason: body.reason,
        cooldown,
        rotate_session: rotate,
    }) {
        Ok(res) => json_ok(res),
        Err(PoolError::IdentityMismatch) => json_error(
            StatusCode::CONFLICT,
            &PoolError::IdentityMismatch.to_string(),
        ),
        Err(PoolError::InvalidInput(msg)) => json_error(StatusCode::BAD_REQUEST, &msg),
        Err(e) => json_error(StatusCode::NOT_FOUND, &e.to_string()),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PreferBody {
    #[serde(default)]
    slot: String,
    #[serde(default)]
    session: String,
    #[serde(default)]
    public_ip: String,
    #[serde(default, alias = "target")]
    scope: String,
    #[serde(default)]
    ttl: String,
}

async fn handle_prefer(
    req: Request<Incoming>,
    pool: &Pool,
    body_read_timeout: Duration,
) -> Response<Full<Bytes>> {
    let bytes = match read_limited_body(req, body_read_timeout).await {
        Ok(b) => b,
        Err((status, msg)) => return json_error(status, &msg),
    };
    let body: PreferBody = match serde_json::from_slice(&bytes) {
        Ok(v) => v,
        Err(e) => return json_error(StatusCode::BAD_REQUEST, &format!("invalid JSON body: {e}")),
    };
    let scope = normalize_health_scope(&body.scope);
    if (body.slot.is_empty() && body.session.is_empty()) || scope.is_empty() {
        return json_error(StatusCode::BAD_REQUEST, "slot and scope are required");
    }
    let public_ip = match body.public_ip.trim().parse::<IpAddr>() {
        Ok(ip) => Some(ip),
        Err(_) => {
            return json_error(StatusCode::BAD_REQUEST, "public_ip must be an IP address");
        }
    };
    let ttl = if body.ttl.is_empty() {
        None
    } else {
        match parse_go_duration(&body.ttl) {
            Ok(d) => Some(d),
            Err(_) => {
                return json_error(
                    StatusCode::BAD_REQUEST,
                    "ttl must be a duration such as \"30m\"",
                );
            }
        }
    };

    match pool.prefer(PreferInput {
        slot: body.slot,
        session: body.session,
        public_ip,
        target: scope,
        ttl,
    }) {
        Ok(res) => json_ok(res),
        Err(PoolError::IdentityMismatch) => json_error(
            StatusCode::CONFLICT,
            &PoolError::IdentityMismatch.to_string(),
        ),
        Err(PoolError::InvalidInput(msg)) => json_error(StatusCode::BAD_REQUEST, &msg),
        Err(e) => json_error(StatusCode::NOT_FOUND, &e.to_string()),
    }
}

async fn read_limited_body(
    req: Request<Incoming>,
    timeout: Duration,
) -> Result<Bytes, (StatusCode, String)> {
    let limited = Limited::new(req.into_body(), MAX_BODY_BYTES);
    let collected = match tokio::time::timeout(timeout, limited.collect()).await {
        Ok(res) => res.map_err(|e| {
            if e.is::<LengthLimitError>() {
                (
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "request body exceeds 64 KiB limit".into(),
                )
            } else {
                (StatusCode::BAD_REQUEST, format!("read body: {e}"))
            }
        })?,
        Err(_) => {
            return Err((
                StatusCode::REQUEST_TIMEOUT,
                "request body read timed out".into(),
            ));
        }
    };
    let bytes = collected.to_bytes();
    if bytes.len() > MAX_BODY_BYTES {
        return Err((
            StatusCode::PAYLOAD_TOO_LARGE,
            "request body exceeds 64 KiB limit".into(),
        ));
    }
    Ok(bytes)
}

fn is_mutation(method: &Method, path: &str) -> bool {
    if *method != Method::POST && *method != Method::DELETE {
        return false;
    }
    path == "/v1/report"
        || path == "/v1/prefer"
        || path.ends_with("/rotate")
        || (path.starts_with("/v1/sessions/") && *method == Method::DELETE)
}

fn check_client(allowed: &[IpNet], ip: IpAddr) -> Result<(), String> {
    if allowed.is_empty() || ip.is_loopback() {
        return Ok(());
    }
    for net in allowed {
        if net.contains(&ip) {
            return Ok(());
        }
    }
    Err(format!("client {ip} is not allowed"))
}

fn token_ok(req: &Request<Incoming>, expected: &str) -> bool {
    if expected.is_empty() {
        return false;
    }
    let Some(hdr) = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    else {
        return false;
    };
    let Some((scheme, val)) = hdr.split_once(' ') else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("bearer") {
        return false;
    }
    bool::from(val.trim().as_bytes().ct_eq(expected.as_bytes()))
}

fn normalize_health_scope(raw: &str) -> String {
    let s = raw.trim().to_ascii_lowercase();
    if s.is_empty() || s.len() > 128 {
        return String::new();
    }
    if s.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
    {
        s
    } else {
        String::new()
    }
}

fn parse_query(qs: &str) -> HashMap<String, String> {
    url::form_urlencoded::parse(qs.as_bytes())
        .into_owned()
        .collect()
}

fn json_ok<T: serde::Serialize>(val: T) -> Response<Full<Bytes>> {
    let mut body = serde_json::to_vec_pretty(&val).unwrap_or_else(|_| b"{}".to_vec());
    body.push(b'\n');
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(body)))
        .unwrap()
}

fn json_error(status: StatusCode, msg: &str) -> Response<Full<Bytes>> {
    let mut body = serde_json::to_vec_pretty(&json!({"error": msg})).unwrap_or_default();
    body.push(b'\n');
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(body)))
        .unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ProviderCapabilities;
    use crate::pool::PoolOptions;
    use crate::pool::spec::{Kind, Spec};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    async fn spawn_test_server(
        limits: ServerLimits,
    ) -> (
        SocketAddr,
        watch::Sender<bool>,
        tokio::task::JoinHandle<io::Result<()>>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let spec = Spec {
            id: "test-slot-1".into(),
            country: "us".into(),
            city: "us-sjc".into(),
            provider: "test".into(),
            rotating: false,
            kind: Kind::DirectSocks,
            capabilities: ProviderCapabilities {
                country_filter: true,
                city_filter: true,
                sticky_session: true,
                strict_unique_ip: true,
                rotating_exit: false,
                zero_credential: false,
            },
            wg: None,
            socks_addr: "127.0.0.1:1080".into(),
            socks_auth: None,
            tor_backend: None,
            tor_session: None,
        };
        let pool = Pool::new_with_specs(vec![spec], Vec::new(), PoolOptions::default()).unwrap();
        let opts = ControlOptions {
            pool,
            allowed_clients: Vec::new(),
            token: String::new(),
            version: "test".into(),
            started_at: Utc::now(),
        };
        let (tx, rx) = watch::channel(false);
        let handle = tokio::spawn(serve_listener_with_limits(listener, opts, rx, limits));
        (addr, tx, handle)
    }

    async fn read_http_response(stream: &mut TcpStream) -> String {
        let mut buf = Vec::new();
        let mut tmp = [0u8; 1024];
        loop {
            let n = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut tmp))
                .await
                .expect("timed out reading response")
                .expect("read error");
            assert!(n > 0, "unexpected EOF before complete response");
            buf.extend_from_slice(&tmp[..n]);
            if let Some(sep) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                let head = std::str::from_utf8(&buf[..sep]).unwrap();
                let content_len = head
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse::<usize>().ok())
                            .flatten()
                    })
                    .unwrap_or(0);
                if buf.len() >= sep + 4 + content_len {
                    return String::from_utf8(buf).unwrap();
                }
            }
        }
    }

    #[tokio::test]
    async fn keepalive_reuses_while_active_and_closes_when_idle() {
        let (addr, tx, handle) = spawn_test_server(ServerLimits {
            max_conns: 8,
            header_read_timeout: Duration::from_millis(150),
            body_read_timeout: Duration::from_millis(150),
            shutdown_grace: Duration::from_millis(200),
        })
        .await;

        let mut stream = TcpStream::connect(addr).await.unwrap();
        // Two back-to-back requests reuse the same keep-alive socket.
        for _ in 0..2 {
            stream
                .write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .await
                .unwrap();
            let resp = read_http_response(&mut stream).await;
            assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"), "got {resp:?}");
        }

        // Sitting idle past header_read_timeout closes the connection cleanly.
        let mut eof_buf = [0u8; 16];
        let n = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut eof_buf))
            .await
            .expect("idle keep-alive connection was not closed")
            .unwrap();
        assert_eq!(n, 0, "expected EOF after idle timeout");

        let _ = tx.send(true);
        handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn slow_headers_and_stalled_body_time_out() {
        let (addr, tx, handle) = spawn_test_server(ServerLimits {
            max_conns: 8,
            header_read_timeout: Duration::from_millis(150),
            body_read_timeout: Duration::from_millis(150),
            shutdown_grace: Duration::from_millis(200),
        })
        .await;

        // 1) Incomplete request headers must be dropped after header_read_timeout.
        let mut slow_hdr = TcpStream::connect(addr).await.unwrap();
        slow_hdr
            .write_all(b"GET /healthz HTTP/1.1\r\n")
            .await
            .unwrap();
        let mut buf = [0u8; 16];
        let n = tokio::time::timeout(Duration::from_secs(2), slow_hdr.read(&mut buf))
            .await
            .expect("slow header connection did not time out")
            .unwrap();
        assert_eq!(n, 0, "expected server close on slow headers");

        // 2) Stalled POST body must return 408 Request Timeout.
        let mut slow_body = TcpStream::connect(addr).await.unwrap();
        slow_body
            .write_all(
                b"POST /v1/report HTTP/1.1\r\nHost: localhost\r\nContent-Length: 100\r\n\r\n{\"slot\":",
            )
            .await
            .unwrap();
        let resp = read_http_response(&mut slow_body).await;
        assert!(
            resp.starts_with("HTTP/1.1 408 Request Timeout\r\n"),
            "expected 408 Request Timeout, got {resp:?}"
        );

        let _ = tx.send(true);
        handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn enforces_max_conns_and_recovers_after_idle_reclaim() {
        let (addr, tx, handle) = spawn_test_server(ServerLimits {
            max_conns: 1,
            header_read_timeout: Duration::from_millis(150),
            body_read_timeout: Duration::from_millis(150),
            shutdown_grace: Duration::from_millis(200),
        })
        .await;

        // Hold the sole connection slot via keep-alive.
        let mut first = TcpStream::connect(addr).await.unwrap();
        first
            .write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let resp = read_http_response(&mut first).await;
        assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"));

        // Second concurrent connection must be dropped while max_conns=1 is full.
        let mut second = TcpStream::connect(addr).await.unwrap();
        let mut buf = [0u8; 16];
        let res = tokio::time::timeout(Duration::from_secs(2), second.read(&mut buf))
            .await
            .expect("excess connection should close immediately");
        assert!(matches!(res, Ok(0) | Err(_)), "expected drop, got {res:?}");

        // Wait for the first idle keep-alive socket to be reclaimed.
        let n = tokio::time::timeout(Duration::from_secs(2), first.read(&mut buf))
            .await
            .expect("first idle socket should be reclaimed")
            .unwrap();
        assert_eq!(n, 0);

        // Once reclaimed, a new connection succeeds.
        let mut third = TcpStream::connect(addr).await.unwrap();
        third
            .write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let resp3 = read_http_response(&mut third).await;
        assert!(resp3.starts_with("HTTP/1.1 200 OK\r\n"));

        let _ = tx.send(true);
        handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn shutdown_closes_idle_keepalive_connections_promptly() {
        let (addr, tx, handle) = spawn_test_server(ServerLimits {
            max_conns: 8,
            header_read_timeout: Duration::from_secs(30),
            body_read_timeout: Duration::from_secs(15),
            shutdown_grace: Duration::from_millis(500),
        })
        .await;

        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream
            .write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let resp = read_http_response(&mut stream).await;
        assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"));

        // Signal shutdown while the keep-alive connection sits idle; it should close
        // promptly rather than waiting for the 30s header_read_timeout.
        let _ = tx.send(true);
        let mut buf = [0u8; 16];
        let n = tokio::time::timeout(Duration::from_secs(1), stream.read(&mut buf))
            .await
            .expect("shutdown did not close idle keep-alive connection")
            .unwrap();
        assert_eq!(n, 0);
        handle.await.unwrap().unwrap();
    }
}
