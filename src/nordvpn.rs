//! NordVPN NordLynx (WireGuard) server list client and catalog generator.

use crate::catalog::{self, Slot};
use chrono::{DateTime, Utc};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashSet};
use std::fs;
use std::net::IpAddr;
use std::path::Path;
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
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| NordVpnError(format!("nordvpn: create cache dir: {e}")))?;
            #[cfg(unix)]
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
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

/// Downloads the NordVPN server list, refusing cross-host redirects.
pub async fn fetch(url: &str) -> Result<ServerList, NordVpnError> {
    let target = if url.is_empty() { DEFAULT_URL } else { url };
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

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .user_agent("global-egress/serverlist")
        .redirect(policy)
        .build()
        .map_err(|_| NordVpnError("nordvpn: build HTTP client failed".into()))?;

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
    let blob = resp.bytes().await.map_err(|_| {
        NordVpnError("nordvpn: server response read failed (reqwest::Error)".into())
    })?;
    if blob.len() > (32 << 20) {
        return Err(NordVpnError("nordvpn: server list too large".into()));
    }
    parse_blob(&blob)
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
