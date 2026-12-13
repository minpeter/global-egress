//! Mullvad WireGuard relay list client and cache.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::time::Duration;
use thiserror::Error;

/// Mullvad's public WireGuard relay list endpoint.
pub const DEFAULT_URL: &str = "https://api.mullvad.net/www/relays/wireguard/";

/// Default Mullvad in-tunnel SOCKS5 port.
pub const DEFAULT_SOCKS_PORT: u16 = 1080;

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
    /// Returns active relays exposing a SOCKS proxy, sorted by slot ID.
    pub fn usable(&self) -> Vec<Relay> {
        let mut out: Vec<Relay> = self
            .relays
            .iter()
            .filter(|r| r.active && !r.socks_name.is_empty())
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
        if let Some(parent) = path.parent() {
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

/// Downloads Mullvad's relay list. Errors redact network details.
pub async fn fetch(url: &str) -> Result<RelayList, MullvadError> {
    let target = if url.is_empty() { DEFAULT_URL } else { url };
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .user_agent("global-egress/relaylist")
        .build()
        .map_err(|_| MullvadError("mullvad: build HTTP client failed".into()))?;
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
    let blob = resp
        .bytes()
        .await
        .map_err(|_| MullvadError("mullvad: relay response read failed (reqwest::Error)".into()))?;
    if blob.len() > (8 << 20) {
        return Err(MullvadError("mullvad: relay response too large".into()));
    }
    parse_blob(&blob)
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
            if !cache_path.is_empty() {
                let _ = list.save(cache_path);
            }
            Ok((list, true))
        }
        Err(fetch_err) => {
            if !cache_path.is_empty()
                && let Ok(list) = load_file(cache_path)
            {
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
            {"hostname":"us-lax-wg-001","country_code":"us","city_code":"lax","socks_name":"us-lax-wg-socks5-001.relays.mullvad.net","socks_port":1080,"active":true},
            {"hostname":"jp-tyo-wg-001","country_code":"jp","city_code":"tyo","socks_name":"","socks_port":1080,"active":true},
            {"hostname":"de-fra-wg-001","country_code":"de","city_code":"fra","socks_name":"de-fra-wg-socks5-001.relays.mullvad.net","socks_port":0,"active":false}
        ]"#;
        let list = parse_blob(json).unwrap();
        let usable = list.usable();
        assert_eq!(usable.len(), 1);
        assert_eq!(usable[0].slot_id(), "us-lax-wg-socks5-001");
        assert_eq!(usable[0].city(), "us-lax");
        assert_eq!(
            usable[0].socks_addr(),
            "us-lax-wg-socks5-001.relays.mullvad.net:1080"
        );
    }
}
