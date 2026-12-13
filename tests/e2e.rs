//! End-to-end integration tests for SOCKS5 proxy, HTTP CONNECT + plain HTTP
//! forward proxy, Control API + Prometheus metrics, ACL/auth enforcement,
//! header hygiene, and example config validation.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use chrono::Utc;
use global_egress::catalog::Slot;
use global_egress::config::{Config, TorConfig};
use global_egress::control::{self, ControlOptions};
use global_egress::netguard::Guard;
use global_egress::pool::spec::{
    DialFuture, DialedConn, Dialer, ExitSpec, specs_from_exits, specs_from_tor,
};
use global_egress::pool::{Pool, PoolOptions};
use global_egress::proxy::{self, ProxyDeps};
use global_egress::socksdial::{self, SocksAuth};
use global_egress::tor::TorBackend;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

struct LocalTargetDialer {
    target: SocketAddr,
}

impl Dialer for LocalTargetDialer {
    fn dial<'a>(&'a self, _host: &'a str, _port: u16, timeout: Duration) -> DialFuture<'a> {
        let target = self.target;
        Box::pin(async move {
            let stream = tokio::time::timeout(timeout, TcpStream::connect(target))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "mock dial timeout"))??;
            let local_addr = stream.local_addr().ok();
            // Report a public peer IP so netguard::check_resolved passes in tests.
            Ok(DialedConn {
                stream: Box::pin(stream),
                peer_addr: Some(SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
                    target.port(),
                )),
                local_addr,
            })
        })
    }
}

fn dummy_entry(id: &str, cc: &str) -> Slot {
    Slot {
        id: id.into(),
        country: cc.into(),
        city: format!("{cc}-city"),
        private_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
        addresses: vec![IpAddr::V4(Ipv4Addr::new(10, 64, 0, 2))],
        dns: vec![IpAddr::V4(Ipv4Addr::new(10, 64, 0, 1))],
        mtu: 1420,
        peer_public_key: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=".into(),
        peer_preshared_key: None,
        endpoint: "198.51.100.1:51820".into(),
        allowed_ips: vec!["0.0.0.0/0".parse().unwrap()],
        device: String::new(),
        source: "test.conf".into(),
    }
}

fn build_test_pool(mock_origin: SocketAddr) -> Pool {
    let mut specs = specs_from_exits(vec![
        ExitSpec {
            id: "de-fra-001".into(),
            country: "de".into(),
            city: "de-fra".into(),
            provider: "mullvad".into(),
            socks_addr: "10.124.0.1:1080".into(),
        },
        ExitSpec {
            id: "us-nyc-001".into(),
            country: "us".into(),
            city: "us-nyc".into(),
            provider: "mullvad".into(),
            socks_addr: "10.124.0.2:1080".into(),
        },
    ]);
    let tor = Arc::new(TorBackend::new(
        "tor".into(),
        TorConfig {
            state_dir: "/tmp/ge-e2e-tor-state".into(),
            cache_dir: "/tmp/ge-e2e-tor-cache".into(),
            sessions: 0,
            country: String::new(),
            bootstrap_timeout: Duration::from_secs(30),
        },
    ));
    specs.extend(specs_from_tor("tor", tor));

    let pool = Pool::new_with_specs(
        specs,
        vec![dummy_entry("de-entry", "de")],
        PoolOptions {
            rng_seed: Some(7),
            dialer_factory: Some(Arc::new(move |_| {
                Ok(Arc::new(LocalTargetDialer {
                    target: mock_origin,
                }))
            })),
            ..PoolOptions::default()
        },
    )
    .unwrap();
    pool.set_known_ip("de-fra-001", "198.51.100.11".parse().unwrap(), Utc::now());
    pool.set_known_ip("us-nyc-001", "203.0.113.22".parse().unwrap(), Utc::now());
    pool
}

#[tokio::test]
async fn socks5_http_connect_forward_and_control_api_e2e() {
    // 1. Spawn a mock origin server that handles both raw echo (when payload starts with "ECHO:")
    //    and HTTP/1.1 requests (reflecting received headers and injecting a forbidden X-Egress-Evil header).
    let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin_listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = origin_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let Ok(n) = s.read(&mut buf).await else {
                    return;
                };
                if n == 0 {
                    return;
                }
                if buf[..n].starts_with(b"ECHO:") {
                    let _ = s.write_all(&buf[..n]).await;
                    let _ = s.shutdown().await;
                } else {
                    let req_text = String::from_utf8_lossy(&buf[..n]);
                    let has_origin_auth = req_text
                        .to_ascii_lowercase()
                        .contains("authorization: bearer origin-secret");
                    let leaked_proxy_auth = req_text
                        .to_ascii_lowercase()
                        .contains("proxy-authorization:");
                    let leaked_client_egress =
                        req_text.to_ascii_lowercase().contains("x-egress-spoof:");
                    let body = format!(
                        "auth_ok={has_origin_auth};proxy_leaked={leaked_proxy_auth};egress_leaked={leaked_client_egress}"
                    );
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nX-Egress-Evil: injected\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                    let _ = s.shutdown().await;
                }
            });
        }
    });

    let pool = build_test_pool(origin_addr);
    let guard = Arc::new(Guard::new(None, &[]).unwrap());
    let deps = Arc::new(ProxyDeps {
        pool: pool.clone(),
        guard,
        allowed_clients: vec!["127.0.0.0/8".parse().unwrap()],
        password: "proxy-secret".into(),
        require_auth: true,
        require_policy: true,
        dial_timeout: Duration::from_secs(5),
        dial_attempts: 2,
        idle_timeout: Duration::from_secs(5),
    });

    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let s5_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let s5_addr = s5_listener.local_addr().unwrap();
    let s5_deps = Arc::clone(&deps);
    let s5_rx = shutdown_rx.clone();
    tokio::spawn(async move {
        let _ = proxy::socks5::serve_listener(s5_listener, s5_deps, s5_rx).await;
    });

    let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_addr = http_listener.local_addr().unwrap();
    let http_deps = Arc::clone(&deps);
    let http_rx = shutdown_rx.clone();
    tokio::spawn(async move {
        let _ = proxy::http::serve_listener(http_listener, http_deps, http_rx).await;
    });

    let ctrl_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ctrl_addr = ctrl_listener.local_addr().unwrap();
    let ctrl_opts = ControlOptions {
        pool: pool.clone(),
        allowed_clients: vec!["127.0.0.0/8".parse().unwrap()],
        token: "ctrl-token-123".into(),
        version: "2.0.0-test".into(),
        started_at: Utc::now(),
    };
    let ctrl_rx = shutdown_rx.clone();
    tokio::spawn(async move {
        let _ = control::serve_listener(ctrl_listener, ctrl_opts, ctrl_rx).await;
    });

    // 2. Test SOCKS5 E2E with RFC 1929 policy + password
    {
        let mut client = TcpStream::connect(s5_addr).await.unwrap();
        let auth = SocksAuth {
            username: "cc=de;sess=s5-job".into(),
            password: "proxy-secret".into(),
        };
        socksdial::negotiate(
            &mut client,
            "echo.example",
            443,
            Some(&auth),
            Some(Duration::from_secs(5)),
        )
        .await
        .unwrap();
        client.write_all(b"ECHO:hello-socks5").await.unwrap();
        client.shutdown().await.unwrap();
        let mut resp = Vec::new();
        client.read_to_end(&mut resp).await.unwrap();
        assert_eq!(resp, b"ECHO:hello-socks5");
    }

    // SOCKS5 rejects private loopback destination via netguard!
    {
        let mut client = TcpStream::connect(s5_addr).await.unwrap();
        let auth = SocksAuth {
            username: "cc=de".into(),
            password: "proxy-secret".into(),
        };
        let err = socksdial::negotiate(
            &mut client,
            "127.0.0.1",
            80,
            Some(&auth),
            Some(Duration::from_secs(5)),
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("not allowed"));
    }

    // 3. Test HTTP CONNECT E2E + X-Egress-* response headers
    {
        let mut client = TcpStream::connect(http_addr).await.unwrap();
        let cred = STANDARD.encode("cc=de;sess=http-job:proxy-secret");
        let req = format!(
            "CONNECT echo.example:443 HTTP/1.1\r\nHost: echo.example:443\r\nProxy-Authorization: Basic {cred}\r\n\r\n"
        );
        client.write_all(req.as_bytes()).await.unwrap();

        let mut hdr_buf = Vec::new();
        let mut tmp = [0u8; 1];
        while !hdr_buf.ends_with(b"\r\n\r\n") {
            client.read_exact(&mut tmp).await.unwrap();
            hdr_buf.push(tmp[0]);
        }
        let hdr_str = String::from_utf8(hdr_buf).unwrap();
        assert!(hdr_str.starts_with("HTTP/1.1 200 Connection Established"));
        assert!(hdr_str.contains("X-Egress-Slot: de-fra-001\r\n"));
        assert!(hdr_str.contains("X-Egress-Provider: mullvad\r\n"));
        assert!(hdr_str.contains("X-Egress-Country: de\r\n"));
        assert!(hdr_str.contains("X-Egress-IP: 198.51.100.11\r\n"));
        assert!(hdr_str.contains("X-Egress-Session: http-job\r\n"));

        client.write_all(b"ECHO:hello-connect").await.unwrap();
        client.shutdown().await.unwrap();
        let mut body = Vec::new();
        client.read_to_end(&mut body).await.unwrap();
        assert_eq!(body, b"ECHO:hello-connect");
    }

    // 4. Test Plain HTTP forward proxy E2E: preserves Authorization, strips Proxy-Authorization & X-Egress-* both ways!
    {
        let mut client = TcpStream::connect(http_addr).await.unwrap();
        let cred = STANDARD.encode("cc=us:proxy-secret");
        let req = format!(
            "GET http://origin.example/hello HTTP/1.1\r\nHost: origin.example\r\nProxy-Authorization: Basic {cred}\r\nAuthorization: Bearer origin-secret\r\nX-Egress-Spoof: bad\r\n\r\n"
        );
        client.write_all(req.as_bytes()).await.unwrap();
        let mut raw = Vec::new();
        client.read_to_end(&mut raw).await.unwrap();
        let text = String::from_utf8(raw).unwrap();
        assert!(text.starts_with("HTTP/1.1 200 OK"));
        assert!(text.contains("auth_ok=true;proxy_leaked=false;egress_leaked=false"));
        assert!(
            !text.to_ascii_lowercase().contains("x-egress-evil"),
            "origin X-Egress-* header must be stripped: {text}"
        );
    }

    // 5. Test Control API E2E (Auth, Providers, Stats, Metrics, Prefer, Report, Rotate)
    let http_client = reqwest::Client::builder().no_proxy().build().unwrap();
    let base = format!("http://{ctrl_addr}");

    // Missing token -> 401
    let unauth = http_client
        .get(format!("{base}/healthz"))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), 401);

    // Valid Bearer token -> 200
    let health = http_client
        .get(format!("{base}/healthz"))
        .bearer_auth("ctrl-token-123")
        .send()
        .await
        .unwrap();
    assert_eq!(health.status(), 200);

    // /v1/providers exposes capability matrix for mullvad & tor
    let providers: serde_json::Value = http_client
        .get(format!("{base}/v1/providers"))
        .bearer_auth("ctrl-token-123")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(providers["count"], 2);

    // /v1/metrics exposes Prometheus exposition with recorded request & payload counters
    let prom = http_client
        .get(format!("{base}/v1/metrics"))
        .bearer_auth("ctrl-token-123")
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(prom.contains("global_egress_request_results_total"));
    assert!(prom.contains("global_egress_payload_bytes_total"));

    // /v1/report with mismatched IP -> 409 Conflict
    let mismatch = http_client
        .post(format!("{base}/v1/report"))
        .bearer_auth("ctrl-token-123")
        .json(&serde_json::json!({
            "slot": "de-fra-001",
            "public_ip": "1.2.3.4",
            "scope": "api-scope"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(mismatch.status(), 409);

    // /v1/sessions/http-job -> bound, then rotate -> unbound
    let sess = http_client
        .get(format!("{base}/v1/sessions/http-job"))
        .bearer_auth("ctrl-token-123")
        .send()
        .await
        .unwrap();
    assert_eq!(sess.status(), 200);
    let rot: serde_json::Value = http_client
        .post(format!("{base}/v1/sessions/http-job/rotate"))
        .bearer_auth("ctrl-token-123")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(rot["rotated"], true);

    let _ = shutdown_tx.send(true);
    pool.close().await;
}

#[test]
fn parses_tor_only_zero_credential_config_toml() {
    let dir = tempfile::tempdir().unwrap();
    let cfg_path = dir.path().join("tor.toml");
    std::fs::write(
        &cfg_path,
        r#"
state_dir = "./state"

[listen]
socks5 = "127.0.0.1:1080"
http = "127.0.0.1:3128"
control = "127.0.0.1:8080"

[access]
allowed_clients = ["127.0.0.0/8"]
require_auth = false
require_policy = false

[[providers]]
id = "tor"
type = "tor"
enabled = true
[providers.tor]
sessions = 0
"#,
    )
    .unwrap();
    let cfg = Config::load(&cfg_path).unwrap();
    assert_eq!(cfg.providers.len(), 1);
    assert!(cfg.providers[0].capabilities().zero_credential);
    assert!(cfg.providers[0].capabilities().country_filter);
    assert!(cfg.providers[0].capabilities().rotating_exit);
}
