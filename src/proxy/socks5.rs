//! Async RFC 1928 / RFC 1929 SOCKS5 proxy listener.

use crate::proxy::{
    ParsePolicyError, ProxyDeps, bind_addr_or_zero, log_session_finished, relay_tcp_to_boxed,
    wait_client_disconnect,
};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

const SOCKS_VERSION: u8 = 0x05;
const AUTH_NONE: u8 = 0x00;
const AUTH_USERPASS: u8 = 0x02;
const AUTH_NO_ACCEPTABLE: u8 = 0xff;
const CMD_CONNECT: u8 = 0x01;
const ATYP_IPV4: u8 = 0x01;
const ATYP_DOMAIN: u8 = 0x03;
const ATYP_IPV6: u8 = 0x04;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

/// Runs the SOCKS5 accept loop on an already-bound `TcpListener` until
/// `shutdown` signals `true`.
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
                        tracing::debug!(error = %e, "socks5 accept error");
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

async fn handle_conn(mut stream: TcpStream, peer: SocketAddr, deps: Arc<ProxyDeps>) {
    let _ = stream.set_nodelay(true);
    if deps.check_client(peer).is_err() {
        return;
    }

    let auth_res = tokio::time::timeout(HANDSHAKE_TIMEOUT, handshake(&mut stream, &deps)).await;
    let username = match auth_res {
        Ok(Ok(user)) => user,
        _ => return,
    };

    let req_res = tokio::time::timeout(HANDSHAKE_TIMEOUT, read_connect_request(&mut stream)).await;
    let (host, port) = match req_res {
        Ok(Ok(target)) => target,
        Ok(Err(code)) => {
            let _ = write_reply(&mut stream, code, None).await;
            return;
        }
        Err(_) => return,
    };

    let pol = match deps.parse_policy(&username) {
        Ok(p) => p,
        Err(ParsePolicyError::Required) => {
            tracing::warn!(proto = "socks5", "rejected: no selection policy supplied");
            let _ = write_reply(&mut stream, 0x02, None).await;
            return;
        }
        Err(ParsePolicyError::Invalid(_)) => {
            let _ = write_reply(&mut stream, 0x02, None).await;
            return;
        }
    };
    drop(username);

    let (lease, dialed) = tokio::select! {
        biased;
        // Box the transient upstream dial future so its retry/acquire state is
        // freed before the long-lived idle relay begins.
        res = Box::pin(deps.connect_upstream(&pol, &host, port)) => match res {
            Ok(pair) => pair,
            Err(err) => {
                let _ = write_reply(&mut stream, err.socks5_reply_code(), None).await;
                return;
            }
        },
        () = wait_client_disconnect(&stream) => {
            tracing::debug!(
                proto = "socks5",
                policy = %pol.log_string(),
                "client disconnected during upstream dial; canceling"
            );
            return;
        }
    };
    drop(host);

    if write_reply(&mut stream, 0x00, dialed.local_addr)
        .await
        .is_err()
    {
        lease.release();
        return;
    }

    let started = Instant::now();
    let (sent, received) = relay_tcp_to_boxed(stream, dialed.stream, deps.idle_timeout).await;
    deps.pool.record_traffic(&lease, sent, received);
    log_session_finished("socks5", &lease, &pol, sent, received, started.elapsed());
    lease.release();
}

async fn handshake(stream: &mut TcpStream, deps: &ProxyDeps) -> io::Result<String> {
    let mut header = [0u8; 2];
    stream.read_exact(&mut header).await?;
    if header[0] != SOCKS_VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported SOCKS version",
        ));
    }
    let nmethods = header[1] as usize;
    let mut methods = vec![0u8; nmethods];
    stream.read_exact(&mut methods).await?;

    let has_userpass = methods.contains(&AUTH_USERPASS);
    let has_none = methods.contains(&AUTH_NONE);
    let must_auth = deps.require_auth || !deps.password.is_empty();

    let chosen = if has_userpass {
        AUTH_USERPASS
    } else if has_none && !must_auth {
        AUTH_NONE
    } else {
        stream
            .write_all(&[SOCKS_VERSION, AUTH_NO_ACCEPTABLE])
            .await?;
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "no acceptable SOCKS5 auth method",
        ));
    };

    stream.write_all(&[SOCKS_VERSION, chosen]).await?;
    if chosen == AUTH_NONE {
        return Ok(String::new());
    }

    // RFC 1929 username/password subnegotiation
    let mut ver_ulen = [0u8; 2];
    stream.read_exact(&mut ver_ulen).await?;
    if ver_ulen[0] != 0x01 {
        let _ = stream.write_all(&[0x01, 0x01]).await;
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported RFC 1929 version",
        ));
    }
    let mut ubuf = vec![0u8; ver_ulen[1] as usize];
    stream.read_exact(&mut ubuf).await?;
    let mut plen = [0u8; 1];
    stream.read_exact(&mut plen).await?;
    let mut pbuf = vec![0u8; plen[0] as usize];
    stream.read_exact(&mut pbuf).await?;

    let username = String::from_utf8(ubuf)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF-8 username"))?;
    let password = String::from_utf8(pbuf)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF-8 password"))?;

    if !deps.password_ok(&password) {
        let _ = stream.write_all(&[0x01, 0x01]).await;
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "invalid proxy password",
        ));
    }
    stream.write_all(&[0x01, 0x00]).await?;
    Ok(username)
}

async fn read_connect_request(stream: &mut TcpStream) -> Result<(String, u16), u8> {
    let mut hdr = [0u8; 4];
    stream.read_exact(&mut hdr).await.map_err(|_| 0x01u8)?;
    if hdr[0] != SOCKS_VERSION {
        return Err(0x01);
    }
    if hdr[1] != CMD_CONNECT {
        return Err(0x07); // command not supported
    }

    let host = match hdr[3] {
        ATYP_IPV4 => {
            let mut b = [0u8; 4];
            stream.read_exact(&mut b).await.map_err(|_| 0x01u8)?;
            IpAddr::V4(Ipv4Addr::from(b)).to_string()
        }
        ATYP_IPV6 => {
            let mut b = [0u8; 16];
            stream.read_exact(&mut b).await.map_err(|_| 0x01u8)?;
            IpAddr::V6(Ipv6Addr::from(b)).to_string()
        }
        ATYP_DOMAIN => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await.map_err(|_| 0x01u8)?;
            let mut dbuf = vec![0u8; len[0] as usize];
            stream.read_exact(&mut dbuf).await.map_err(|_| 0x01u8)?;
            String::from_utf8(dbuf).map_err(|_| 0x01u8)?
        }
        _ => return Err(0x08), // address type not supported
    };

    let mut port_b = [0u8; 2];
    stream.read_exact(&mut port_b).await.map_err(|_| 0x01u8)?;
    let port = u16::from_be_bytes(port_b);
    Ok((host, port))
}

async fn write_reply(stream: &mut TcpStream, code: u8, bind: Option<SocketAddr>) -> io::Result<()> {
    let (ip, port) = bind_addr_or_zero(bind);
    let mut buf = Vec::with_capacity(22);
    buf.push(SOCKS_VERSION);
    buf.push(code);
    buf.push(0x00);
    match ip {
        IpAddr::V4(v4) => {
            buf.push(ATYP_IPV4);
            buf.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            buf.push(ATYP_IPV6);
            buf.extend_from_slice(&v6.octets());
        }
    }
    buf.extend_from_slice(&port.to_be_bytes());
    stream.write_all(&buf).await
}

#[cfg(test)]
mod tests {
    use super::*;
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
        fn dial<'a>(&'a self, _host: &'a str, _port: u16, _timeout: Duration) -> DialFuture<'a> {
            let started = Arc::clone(&self.started);
            let dropped = Arc::clone(&self.dropped);
            Box::pin(async move {
                let _guard = DropNotifyGuard(dropped);
                started.notify_one();
                std::future::pending::<io::Result<DialedConn>>().await
            })
        }
    }

    #[tokio::test]
    async fn socks5_cancels_inflight_dial_on_client_disconnect() {
        let started = Arc::new(Notify::new());
        let dropped = Arc::new(Notify::new());
        let started_clone = Arc::clone(&started);
        let dropped_clone = Arc::clone(&dropped);

        let pool = Pool::new_with_specs(
            specs_from_direct_socks(
                "nl-ams-001",
                &Socks5ProviderConfig {
                    url: url::Url::parse("socks5://127.0.0.1:1080").unwrap(),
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
        // Greeting: RFC 1929 user/pass
        client.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
        let mut rep = [0u8; 2];
        client.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep, [0x05, 0x02]);
        // Auth: cc=nl / pw
        let user = b"cc=nl";
        let pass = b"pw";
        let mut auth = vec![0x01, user.len() as u8];
        auth.extend_from_slice(user);
        auth.push(pass.len() as u8);
        auth.extend_from_slice(pass);
        client.write_all(&auth).await.unwrap();
        client.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep, [0x01, 0x00]);
        // CONNECT example.com:443
        let host = b"example.com";
        let mut req = vec![0x05, 0x01, 0x00, 0x03, host.len() as u8];
        req.extend_from_slice(host);
        req.extend_from_slice(&443u16.to_be_bytes());
        client.write_all(&req).await.unwrap();

        tokio::time::timeout(Duration::from_secs(2), started.notified())
            .await
            .expect("upstream dial should start");
        assert_eq!(pool.stats().active_leases, 1);

        drop(client);

        tokio::time::timeout(Duration::from_secs(2), dropped.notified())
            .await
            .expect("in-flight SOCKS5 dial must cancel promptly on client disconnect");

        tokio::time::timeout(Duration::from_secs(2), async {
            while pool.stats().active_leases != 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("lease must be released immediately on SOCKS5 client disconnect");

        assert_eq!(pool.stats().failures, 0);
        let _ = shutdown_tx.send(true);
        let _ = srv.await;
    }
}
