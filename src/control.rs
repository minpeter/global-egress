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
use hyper_util::rt::TokioIo;
use ipnet::IpNet;
use serde::Deserialize;
use serde_json::json;
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use subtle::ConstantTimeEq;
use tokio::net::TcpListener;
use tokio::sync::watch;

const MAX_BODY_BYTES: usize = 64 * 1024;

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
    mut shutdown: watch::Receiver<bool>,
) -> io::Result<()> {
    let opts = Arc::new(opts);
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
                let _ = stream.set_nodelay(true);
                let opts = Arc::clone(&opts);
                tokio::spawn(async move {
                    let io = TokioIo::new(stream);
                    let svc = service_fn(move |req| {
                        let opts = Arc::clone(&opts);
                        async move { Ok::<_, hyper::Error>(handle_request(req, peer, opts).await) }
                    });
                    if let Err(e) = http1::Builder::new().serve_connection(io, svc).await {
                        tracing::debug!(error = %e, "control http1 connection error");
                    }
                });
            }
        }
    }
}

async fn handle_request(
    req: Request<Incoming>,
    peer: SocketAddr,
    opts: Arc<ControlOptions>,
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
        (Method::POST, "/v1/report") => handle_report(req, &opts.pool).await,
        (Method::POST, "/v1/prefer") => handle_prefer(req, &opts.pool).await,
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

async fn handle_report(req: Request<Incoming>, pool: &Pool) -> Response<Full<Bytes>> {
    let bytes = match read_limited_body(req).await {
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

async fn handle_prefer(req: Request<Incoming>, pool: &Pool) -> Response<Full<Bytes>> {
    let bytes = match read_limited_body(req).await {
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

async fn read_limited_body(req: Request<Incoming>) -> Result<Bytes, (StatusCode, String)> {
    let limited = Limited::new(req.into_body(), MAX_BODY_BYTES);
    let collected = limited.collect().await.map_err(|e| {
        if e.is::<LengthLimitError>() {
            (
                StatusCode::PAYLOAD_TOO_LARGE,
                "request body exceeds 64 KiB limit".into(),
            )
        } else {
            (StatusCode::BAD_REQUEST, format!("read body: {e}"))
        }
    })?;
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
