//! NordVPN NordLynx (WireGuard) server list client and catalog generator.

use crate::catalog::{self, Slot};
use chrono::{DateTime, Utc};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashSet};
use std::fs;
use std::net::IpAddr;
use std::path::Path;
use std::sync::OnceLock;
use std::time::Duration;
use thiserror::Error;

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

/// Default NordVPN WireGuard server list API URL.
pub const DEFAULT_URL: &str = "https://api.nordvpn.com/v1/servers?limit=9000&filters[servers_technologies][identifier]=wireguard_udp";

/// Default UDP port for NordLynx peers.
pub const DEFAULT_PORT: u16 = 51820;

const WIRE_GUARD_TECH: &str = "wireguard_udp";
const PUBLIC_KEY_META: &str = "public_key";
const GROUP_DEDICATED_IP: &str = "Dedicated IP";
const GROUP_STANDARD: &str = "Standard VPN servers";
const TUNNEL_ADDRESS: &str = "10.5.0.2";
const MAX_RESPONSE_BYTES: usize = 32 << 20;

#[derive(Debug, Error)]
#[error("{0}")]
pub struct NordVpnError(pub String);

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ServerJson {
    #[serde(default)]
    hostname: String,
    #[serde(default)]
    station: String,
    #[serde(default)]
    status: String,
    #[serde(default)]
    load: i32,
    #[serde(default)]
    locations: Vec<ServerLocationJson>,
    #[serde(default)]
    groups: Vec<ServerGroupJson>,
    #[serde(default)]
    technologies: Vec<ServerTechJson>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct ServerLocationJson {
    #[serde(default)]
    country: ServerCountryJson,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct ServerCountryJson {
    #[serde(default)]
    code: String,
    #[serde(default)]
    city: ServerCityJson,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct ServerCityJson {
    #[serde(default)]
    dns_name: String,
    #[serde(default)]
    name: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct ServerGroupJson {
    #[serde(default)]
    title: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct ServerTechJson {
    #[serde(default)]
    identifier: String,
    #[serde(default)]
    pivot: ServerPivotJson,
    #[serde(default)]
    metadata: Vec<ServerMetaJson>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct ServerPivotJson {
    #[serde(default)]
    status: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct ServerMetaJson {
    #[serde(default)]
    name: String,
    #[serde(default)]
    value: String,
}

/// Flattened NordVPN server record.
#[derive(Debug, Clone)]
pub struct Server {
    pub hostname: String,
    pub station: String,
    pub status: String,
    pub load: i32,
    pub public_key: String,
    pub country: String,
    pub city_name: String,
    pub groups: Vec<String>,
}

impl From<ServerJson> for Server {
    fn from(raw: ServerJson) -> Self {
        let mut public_key = String::new();
        for tech in raw.technologies {
            if tech.identifier != WIRE_GUARD_TECH {
                continue;
            }
            if !tech.pivot.status.is_empty() && tech.pivot.status != "online" {
                continue;
            }
            for meta in tech.metadata {
                if meta.name == PUBLIC_KEY_META {
                    public_key = meta.value;
                }
            }
        }
        let (country, city_name) = if let Some(loc) = raw.locations.first() {
            let cc = loc.country.code.to_ascii_lowercase();
            let city = if !loc.country.city.dns_name.is_empty() {
                loc.country.city.dns_name.clone()
            } else {
                loc.country.city.name.to_ascii_lowercase().replace(' ', "-")
            };
            (cc, city.replace('_', "-"))
        } else {
            (String::new(), String::new())
        };
        let groups = raw.groups.into_iter().map(|g| g.title).collect();
        Self {
            hostname: raw.hostname,
            station: raw.station,
            status: raw.status,
            load: raw.load,
            public_key,
            country,
            city_name,
            groups,
        }
    }
}

impl Server {
    fn to_json(&self) -> ServerJson {
        let mut technologies = Vec::new();
        if !self.public_key.is_empty() {
            technologies.push(ServerTechJson {
                identifier: WIRE_GUARD_TECH.into(),
                pivot: ServerPivotJson {
                    status: "online".into(),
                },
                metadata: vec![ServerMetaJson {
                    name: PUBLIC_KEY_META.into(),
                    value: self.public_key.clone(),
                }],
            });
        }
        ServerJson {
            hostname: self.hostname.clone(),
            station: self.station.clone(),
            status: self.status.clone(),
            load: self.load,
            locations: vec![ServerLocationJson {
                country: ServerCountryJson {
                    code: self.country.clone(),
                    city: ServerCityJson {
                        dns_name: self.city_name.clone(),
                        name: String::new(),
                    },
                },
            }],
            groups: self
                .groups
                .iter()
                .map(|g| ServerGroupJson { title: g.clone() })
                .collect(),
            technologies,
        }
    }

    pub fn has_group(&self, title: &str) -> bool {
        self.groups.iter().any(|g| g == title)
    }

    pub fn city(&self) -> String {
        if self.country.is_empty() || self.city_name.is_empty() {
            return String::new();
        }
        format!("{}-{}", self.country, self.city_name)
    }

    pub fn slot_id(&self) -> String {
        self.hostname
            .split_once('.')
            .map(|(h, _)| h)
            .unwrap_or(&self.hostname)
            .to_string()
    }

    pub fn endpoint(&self) -> String {
        format!("{}:{DEFAULT_PORT}", self.station)
    }
}

/// Set of NordVPN servers plus fetch timestamp.
#[derive(Debug, Clone)]
pub struct ServerList {
    pub servers: Vec<Server>,
    pub fetched_at: DateTime<Utc>,
}

impl ServerList {
    /// Returns online standard servers with a WireGuard key and endpoint, sorted by slot ID.
    pub fn usable(&self) -> Vec<Server> {
        let mut out: Vec<Server> = self
            .servers
            .iter()
            .filter(|s| {
                (s.status.is_empty() || s.status == "online")
                    && !s.public_key.is_empty()
                    && !s.station.is_empty()
                    && !s.has_group(GROUP_DEDICATED_IP)
                    && s.has_group(GROUP_STANDARD)
            })
            .cloned()
            .collect();
        out.sort_by_key(Server::slot_id);
        out
    }

    pub fn countries(&self) -> Vec<String> {
        let set: BTreeSet<String> = self
            .usable()
            .into_iter()
            .filter(|s| !s.country.is_empty())
            .map(|s| s.country)
            .collect();
        set.into_iter().collect()
    }

    pub fn cities(&self) -> Vec<String> {
        let set: BTreeSet<String> = self
            .usable()
            .into_iter()
            .map(|s| s.city())
            .filter(|c| !c.is_empty())
            .collect();
        set.into_iter().collect()
    }

    /// Converts usable servers into catalog WireGuard slots using the account private key.
    pub fn slots(&self, private_key: &str) -> Result<Vec<Slot>, NordVpnError> {
        if private_key.is_empty() {
            return Err(NordVpnError(
                "nordvpn: a NordLynx private key is required".into(),
            ));
        }
        let usable = self.usable();
        if usable.is_empty() {
            return Err(NordVpnError(
                "nordvpn: server list contains no usable servers".into(),
            ));
        }
        let address: IpAddr = TUNNEL_ADDRESS.parse().unwrap();
        let dns: Vec<IpAddr> = vec![
            "103.86.96.100".parse().unwrap(),
            "103.86.99.100".parse().unwrap(),
        ];
        let allowed_ips: Vec<IpNet> = vec!["0.0.0.0/0".parse().unwrap(), "::/0".parse().unwrap()];

        let mut seen = HashSet::with_capacity(usable.len());
        let mut out = Vec::with_capacity(usable.len());
        for s in usable {
            let id = s.slot_id();
            if id.is_empty() {
                return Err(NordVpnError(
                    "nordvpn: usable server has an empty slot ID".into(),
                ));
            }
            if !seen.insert(id.clone()) {
                return Err(NordVpnError(format!(
                    "nordvpn: server list contains duplicate slot ID {id:?}"
                )));
            }
            out.push(Slot {
                id,
                country: s.country.clone(),
                city: s.city(),
                device: String::new(),
                private_key: private_key.to_string(),
                addresses: vec![address],
                dns: dns.clone(),
                mtu: catalog::DEFAULT_MTU,
                peer_public_key: s.public_key.clone(),
                peer_preshared_key: None,
                endpoint: s.endpoint(),
                allowed_ips: allowed_ips.clone(),
                source: s.hostname,
            });
        }
        Ok(out)
    }

    /// Saves cache file with mode `0600`.
    pub fn save(&self, path: impl AsRef<Path>) -> Result<(), NordVpnError> {
        let path = path.as_ref();
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            let existed = parent.exists();
            fs::create_dir_all(parent)
                .map_err(|e| NordVpnError(format!("nordvpn: create cache dir: {e}")))?;
            #[cfg(unix)]
            if !existed {
                let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
            }
        }
        let raw: Vec<ServerJson> = self.servers.iter().map(Server::to_json).collect();
        let blob = serde_json::to_vec_pretty(&raw)
            .map_err(|e| NordVpnError(format!("nordvpn: encode cache: {e}")))?;
        let tmp = format!("{}.tmp", path.display());
        fs::write(&tmp, &blob).map_err(|e| NordVpnError(format!("nordvpn: write cache: {e}")))?;
        #[cfg(unix)]
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
        fs::rename(&tmp, path).map_err(|e| NordVpnError(format!("nordvpn: replace cache: {e}")))?;
        Ok(())
    }
}

/// Options controlling cache freshness and stale fallback.
#[derive(Debug, Clone)]
pub struct LoadOptions {
    pub url: String,
    pub cache_path: String,
    pub max_age: Duration,
    pub allow_stale: bool,
}

fn build_http_client(target: &str) -> Result<reqwest::Client, NordVpnError> {
    let origin =
        url::Url::parse(target).map_err(|_| NordVpnError("nordvpn: invalid server URL".into()))?;
    let origin_scheme = origin.scheme().to_string();
    let origin_host = origin.host_str().unwrap_or("").to_string();

    let policy = reqwest::redirect::Policy::custom(move |attempt| {
        if attempt.previous().len() >= 10 {
            return attempt.error("nordvpn: too many redirects");
        }
        if attempt.url().scheme() != origin_scheme
            || attempt.url().host_str().unwrap_or("") != origin_host
        {
            return attempt.error("nordvpn: cross-host redirect refused");
        }
        attempt.follow()
    });

    reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .user_agent("global-egress/serverlist")
        .redirect(policy)
        .build()
        .map_err(|_| NordVpnError("nordvpn: build HTTP client failed".into()))
}

fn shared_default_http_client() -> Result<&'static reqwest::Client, NordVpnError> {
    static CLIENT: OnceLock<Result<reqwest::Client, String>> = OnceLock::new();
    CLIENT
        .get_or_init(|| build_http_client(DEFAULT_URL).map_err(|e| e.0))
        .as_ref()
        .map_err(|e| NordVpnError(e.clone()))
}

/// Downloads the NordVPN server list, refusing cross-host redirects.
pub async fn fetch(url: &str) -> Result<ServerList, NordVpnError> {
    let target = if url.is_empty() { DEFAULT_URL } else { url };
    let owned_client;
    let client = if target == DEFAULT_URL {
        shared_default_http_client()?
    } else {
        owned_client = build_http_client(target)?;
        &owned_client
    };

    let resp = client
        .get(target)
        .send()
        .await
        .map_err(|_| NordVpnError("nordvpn: server fetch failed (reqwest::Error)".into()))?;
    if !resp.status().is_success() {
        return Err(NordVpnError(format!(
            "nordvpn: server fetch returned status {}",
            resp.status().as_u16()
        )));
    }
    let blob = read_response_limited(resp, MAX_RESPONSE_BYTES).await?;
    parse_blob(&blob)
}

async fn read_response_limited(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, NordVpnError> {
    if let Some(len) = resp.content_length()
        && len > max_bytes as u64
    {
        return Err(NordVpnError("nordvpn: server list too large".into()));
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
        .map_err(|_| NordVpnError("nordvpn: server response read failed (reqwest::Error)".into()))?
    {
        if blob.len().saturating_add(chunk.len()) > max_bytes {
            return Err(NordVpnError("nordvpn: server list too large".into()));
        }
        blob.extend_from_slice(&chunk);
    }
    Ok(blob)
}

pub fn parse_blob(blob: &[u8]) -> Result<ServerList, NordVpnError> {
    let raw: Vec<ServerJson> = serde_json::from_slice(blob).map_err(|_| {
        NordVpnError("nordvpn: parse server list failed (serde_json::Error)".into())
    })?;
    if raw.is_empty() {
        return Err(NordVpnError("nordvpn: server list is empty".into()));
    }
    Ok(ServerList {
        servers: raw.into_iter().map(Server::from).collect(),
        fetched_at: Utc::now(),
    })
}

pub fn load_file(path: impl AsRef<Path>) -> Result<ServerList, NordVpnError> {
    let path = path.as_ref();
    let blob = fs::read(path)
        .map_err(|_| NordVpnError("nordvpn: read cache failed (std::io::Error)".into()))?;
    let mut list = parse_blob(&blob)?;
    if let Ok(meta) = fs::metadata(path)
        && let Ok(mtime) = meta.modified()
    {
        list.fetched_at = DateTime::<Utc>::from(mtime);
    }
    Ok(list)
}

pub async fn load_or_fetch(opts: &LoadOptions) -> Result<(ServerList, bool), NordVpnError> {
    if !opts.cache_path.is_empty()
        && !opts.max_age.is_zero()
        && let Ok(list) = load_file(&opts.cache_path)
    {
        let age = Utc::now()
            .signed_duration_since(list.fetched_at)
            .to_std()
            .unwrap_or(Duration::ZERO);
        if age < opts.max_age {
            return Ok((list, false));
        }
    }

    match fetch(&opts.url).await {
        Ok(list) => {
            if !opts.cache_path.is_empty() {
                let _ = list.save(&opts.cache_path);
            }
            Ok((list, true))
        }
        Err(fetch_err) => {
            if opts.allow_stale
                && !opts.cache_path.is_empty()
                && let Ok(list) = load_file(&opts.cache_path)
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

    fn sample_list() -> ServerList {
        ServerList {
            servers: vec![Server {
                hostname: "us100.nordvpn.com".into(),
                station: "198.51.100.10".into(),
                status: "online".into(),
                load: 10,
                public_key: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=".into(),
                country: "us".into(),
                city_name: "new-york".into(),
                groups: vec![GROUP_STANDARD.into()],
            }],
            fetched_at: Utc::now(),
        }
    }

    #[cfg(unix)]
    #[test]
    fn save_does_not_chmod_preexisting_parent_dir() {
        let dir = tempfile::tempdir().unwrap();
        let existing_parent = dir.path().join("shared");
        fs::create_dir(&existing_parent).unwrap();
        fs::set_permissions(&existing_parent, fs::Permissions::from_mode(0o755)).unwrap();

        let cache = existing_parent.join("nordvpn.json");
        sample_list().save(&cache).unwrap();

        let parent_mode = fs::metadata(&existing_parent).unwrap().permissions().mode() & 0o777;
        assert_eq!(parent_mode, 0o755);
        let file_mode = fs::metadata(&cache).unwrap().permissions().mode() & 0o777;
        assert_eq!(file_mode, 0o600);

        // Newly created parent directory receives 0700.
        let new_parent = dir.path().join("fresh-dir");
        let cache2 = new_parent.join("nordvpn.json");
        sample_list().save(&cache2).unwrap();
        let new_parent_mode = fs::metadata(&new_parent).unwrap().permissions().mode() & 0o777;
        assert_eq!(new_parent_mode, 0o700);
    }

    #[tokio::test]
    async fn rejects_oversized_content_length_and_streaming_body() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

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
        let err = fetch(&format!("http://{addr}/servers")).await.unwrap_err();
        assert!(err.to_string().contains("too large"), "unexpected: {err}");
        let _ = srv.await;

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
            .get(format!("http://{addr2}/servers"))
            .send()
            .await
            .unwrap();
        let err = read_response_limited(resp, 16).await.unwrap_err();
        assert!(err.to_string().contains("too large"), "unexpected: {err}");
        let _ = srv2.await;
    }
}
