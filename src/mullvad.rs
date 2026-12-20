//! Mullvad WireGuard relay list client and cache.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::sync::OnceLock;
use std::time::Duration;
use thiserror::Error;

/// Mullvad's public WireGuard relay list endpoint.
pub const DEFAULT_URL: &str = "https://api.mullvad.net/www/relays/wireguard/";

/// Default Mullvad in-tunnel SOCKS5 port.
pub const DEFAULT_SOCKS_PORT: u16 = 1080;

const MAX_RESPONSE_BYTES: usize = 8 << 20;

#[derive(Debug, Error)]
#[error("{0}")]
pub struct MullvadError(pub String);

/// One Mullvad relay and its in-tunnel SOCKS5 proxy.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Relay {
    #[serde(default)]
    pub hostname: String,
    #[serde(default, rename = "country_code")]
    pub country: String,
    #[serde(default)]
    pub city_code: String,
    #[serde(default)]
    pub city_name: String,
    #[serde(default)]
    pub socks_name: String,
    #[serde(default)]
    pub socks_port: u16,
    #[serde(default)]
    pub active: bool,
    #[serde(default)]
    pub owned: bool,
    #[serde(default)]
    pub network_port_speed: u32,
    #[serde(default)]
    pub weight: Option<u32>,
    #[serde(default)]
    pub ipv4_addr_in: String,
}

impl Relay {
    /// Returns `<country>-<city>` matching WireGuard catalog labels.
    pub fn city(&self) -> String {
        if self.country.is_empty() || self.city_code.is_empty() {
            return String::new();
        }
        format!("{}-{}", self.country, self.city_code)
    }

    /// Returns `host:port` of the relay's in-tunnel SOCKS5 proxy.
    pub fn socks_addr(&self) -> String {
        let port = if self.socks_port == 0 {
            DEFAULT_SOCKS_PORT
        } else {
            self.socks_port
        };
        let host = match self.socks_name.rsplit_once(':') {
            Some((h, p)) if p.parse::<u16>().is_ok() => h,
            _ => &self.socks_name,
        };
        format!("{host}:{port}")
    }

    /// Returns a stable slot identifier derived from `socks_name`.
    pub fn slot_id(&self) -> String {
        let host = self
            .socks_name
            .split_once('.')
            .map(|(h, _)| h)
            .unwrap_or(&self.socks_name);
        if host.is_empty() {
            format!("{}-socks", self.hostname)
        } else {
            host.to_string()
        }
    }
}

/// Set of Mullvad relays plus fetch timestamp.
#[derive(Debug, Clone)]
pub struct RelayList {
    pub relays: Vec<Relay>,
    pub fetched_at: DateTime<Utc>,
}

impl RelayList {
    /// Returns active relays exposing a SOCKS proxy (excluding zero-weight relays), sorted by slot ID.
    pub fn usable(&self) -> Vec<Relay> {
        let mut out: Vec<Relay> = self
            .relays
            .iter()
            .filter(|r| r.active && !r.socks_name.is_empty() && r.weight != Some(0))
            .cloned()
            .collect();
        out.sort_by_key(Relay::slot_id);
        out
    }

    pub fn countries(&self) -> Vec<String> {
        let set: BTreeSet<String> = self
            .usable()
            .into_iter()
            .filter(|r| !r.country.is_empty())
            .map(|r| r.country)
            .collect();
        set.into_iter().collect()
    }

    pub fn cities(&self) -> Vec<String> {
        let set: BTreeSet<String> = self
            .usable()
            .into_iter()
            .map(|r| r.city())
            .filter(|c| !c.is_empty())
            .collect();
        set.into_iter().collect()
    }

    /// Atomically persists the relay list JSON cache.
    pub fn save(&self, path: impl AsRef<Path>) -> Result<(), MullvadError> {
        let path = path.as_ref();
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)
                .map_err(|e| MullvadError(format!("mullvad: create cache dir: {e}")))?;
        }
        let blob = serde_json::to_vec_pretty(&self.relays)
            .map_err(|e| MullvadError(format!("mullvad: encode cache: {e}")))?;
        let tmp = format!("{}.tmp", path.display());
        fs::write(&tmp, &blob).map_err(|e| MullvadError(format!("mullvad: write cache: {e}")))?;
        fs::rename(&tmp, path).map_err(|e| MullvadError(format!("mullvad: replace cache: {e}")))?;
        Ok(())
    }
}

fn shared_http_client() -> Result<&'static reqwest::Client, MullvadError> {
    static CLIENT: OnceLock<Result<reqwest::Client, String>> = OnceLock::new();
    CLIENT
        .get_or_init(|| {
            reqwest::Client::builder()
                .timeout(Duration::from_secs(30))
                .user_agent("global-egress/relaylist")
                .build()
                .map_err(|_| "mullvad: build HTTP client failed".to_string())
        })
        .as_ref()
        .map_err(|e| MullvadError(e.clone()))
}

/// Downloads Mullvad's relay list. Errors redact network details.
pub async fn fetch(url: &str) -> Result<RelayList, MullvadError> {
    let target = if url.is_empty() { DEFAULT_URL } else { url };
    let client = shared_http_client()?;
    let resp = client
        .get(target)
        .send()
        .await
        .map_err(|_| MullvadError("mullvad: relay fetch failed (reqwest::Error)".into()))?;
    if !resp.status().is_success() {
        return Err(MullvadError(format!(
            "mullvad: relay fetch returned status {}",
            resp.status().as_u16()
        )));
    }
    let blob = read_response_limited(resp, MAX_RESPONSE_BYTES).await?;
    parse_blob(&blob)
}

async fn read_response_limited(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, MullvadError> {
    if let Some(len) = resp.content_length()
        && len > max_bytes as u64
    {
        return Err(MullvadError("mullvad: relay response too large".into()));
    }
    let initial_cap = resp
        .content_length()
        .and_then(|n| usize::try_from(n).ok())
        .map(|n| n.min(64 << 10))
        .unwrap_or(0);
    let mut blob = Vec::with_capacity(initial_cap);
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|_| MullvadError("mullvad: relay response read failed (reqwest::Error)".into()))?
    {
        if blob.len().saturating_add(chunk.len()) > max_bytes {
            return Err(MullvadError("mullvad: relay response too large".into()));
        }
        blob.extend_from_slice(&chunk);
    }
    Ok(blob)
}

pub fn parse_blob(blob: &[u8]) -> Result<RelayList, MullvadError> {
    let relays: Vec<Relay> =
        serde_json::from_slice(blob).map_err(|e| MullvadError(format!("mullvad: parse: {e}")))?;
    if relays.is_empty() {
        return Err(MullvadError("mullvad: list is empty".into()));
    }
    Ok(RelayList {
        relays,
        fetched_at: Utc::now(),
    })
}

/// Loads a cached relay list from disk.
pub fn load_file(path: impl AsRef<Path>) -> Result<RelayList, MullvadError> {
    let path = path.as_ref();
    let blob = fs::read(path)
        .map_err(|e| MullvadError(format!("mullvad: read {}: {e}", path.display())))?;
    let mut list = parse_blob(&blob)?;
    if let Ok(meta) = fs::metadata(path)
        && let Ok(mtime) = meta.modified()
    {
        list.fetched_at = DateTime::<Utc>::from(mtime);
    }
    Ok(list)
}

/// Prefers a fresh cache, falls back to network fetch, and falls back to stale cache on error.
pub async fn load_or_fetch(
    url: &str,
    cache_path: &str,
    max_age: Duration,
) -> Result<(RelayList, bool), MullvadError> {
    if !cache_path.is_empty()
        && !max_age.is_zero()
        && let Ok(list) = load_file(cache_path)
    {
        let age = Utc::now()
            .signed_duration_since(list.fetched_at)
            .to_std()
            .unwrap_or(Duration::ZERO);
        if age < max_age {
            return Ok((list, false));
        }
    }

    match fetch(url).await {
        Ok(list) => {
            if !cache_path.is_empty()
                && let Err(e) = list.save(cache_path)
            {
                tracing::warn!(cache = %cache_path, error = %e, "mullvad: failed to save relay cache");
            }
            Ok((list, true))
        }
        Err(fetch_err) => {
            if !cache_path.is_empty()
                && let Ok(list) = load_file(cache_path)
            {
                tracing::warn!(cache = %cache_path, error = %fetch_err, "mullvad: relay fetch failed; using stale cache");
                return Ok((list, false));
            }
            Err(fetch_err)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filters_active_relays_with_socks() {
        let json = br#"[
            {"hostname":"us-lax-wg-002","country_code":"us","city_code":"lax","socks_name":"us-lax-wg-socks5-002.relays.mullvad.net","socks_port":1080,"active":true,"owned":true,"network_port_speed":10,"weight":100},
            {"hostname":"jp-tyo-wg-101","country_code":"jp","city_code":"tyo","socks_name":"","socks_port":1080,"active":true},
            {"hostname":"de-fra-wg-001","country_code":"de","city_code":"fra","socks_name":"de-fra-wg-socks5-001.relays.mullvad.net","socks_port":0,"active":false},
            {"hostname":"nl-ams-wg-004","country_code":"nl","city_code":"ams","socks_name":"nl-ams-wg-socks5-004.relays.mullvad.net","socks_port":1080,"active":true,"weight":0}
        ]"#;
        let list = parse_blob(json).unwrap();
        let usable = list.usable();
        assert_eq!(usable.len(), 1);
        assert_eq!(usable[0].slot_id(), "us-lax-wg-socks5-002");
        assert_eq!(usable[0].city(), "us-lax");
        assert!(usable[0].owned);
        assert_eq!(usable[0].network_port_speed, 10);
        assert_eq!(usable[0].weight, Some(100));
        assert_eq!(
            usable[0].socks_addr(),
            "us-lax-wg-socks5-002.relays.mullvad.net:1080"
        );
    }

    #[tokio::test]
    async fn rejects_oversized_content_length_and_streaming_body() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        // Case 1: Declared Content-Length exceeds 8 MiB -> rejected before reading body.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            let hdr = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                MAX_RESPONSE_BYTES + 1
            );
            let _ = sock.write_all(hdr.as_bytes()).await;
        });
        let err = fetch(&format!("http://{addr}/relays")).await.unwrap_err();
        assert!(err.to_string().contains("too large"), "unexpected: {err}");
        let _ = srv.await;

        // Case 2: Chunked response with no Content-Length exceeds cap -> rejected while streaming.
        let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr2 = listener2.local_addr().unwrap();
        let srv2 = tokio::spawn(async move {
            let (mut sock, _) = listener2.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            let _ = sock
                .write_all(
                    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n14\r\n01234567890123456789\r\n0\r\n\r\n",
                )
                .await;
        });
        let resp = reqwest::Client::new()
            .get(format!("http://{addr2}/relays"))
            .send()
            .await
            .unwrap();
        let err = read_response_limited(resp, 16).await.unwrap_err();
        assert!(err.to_string().contains("too large"), "unexpected: {err}");
        let _ = srv2.await;
    }

    #[tokio::test]
    async fn load_or_fetch_uses_fresh_cache_and_falls_back_to_stale_cache() {
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join("relays.json");
        let list = parse_blob(
            br#"[{"hostname":"jp-tyo-wg-002","country_code":"jp","city_code":"tyo","socks_name":"jp-tyo-wg-socks5-002.relays.mullvad.net","socks_port":1080,"active":true}]"#,
        )
        .unwrap();
        list.save(&cache).unwrap();
        let cache_str = cache.to_str().unwrap();

        // Fresh cache within TTL does not hit the network.
        let (loaded, fetched) = load_or_fetch(
            "http://127.0.0.1:1/unreachable",
            cache_str,
            Duration::from_secs(3600),
        )
        .await
        .unwrap();
        assert!(!fetched);
        assert_eq!(loaded.usable().len(), 1);

        // Forced refresh (max_age=0) falls back to stale cache when network fetch fails.
        let (stale, fetched) =
            load_or_fetch("http://127.0.0.1:1/unreachable", cache_str, Duration::ZERO)
                .await
                .unwrap();
        assert!(!fetched);
        assert_eq!(stale.usable().len(), 1);
    }
}
