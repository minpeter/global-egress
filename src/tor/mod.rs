//! Embedded pure-Rust Tor provider powered by `arti-client` 0.49 (`rustls` +
//! `static-sqlite` + bundled `tor-geoip-db`).
//!
//! Runs completely in-process inside the single `global-egress` binary:
//! no external `tor` daemon, no sidecar container, no ControlPort password.

use crate::config::TorConfig;
use arti_client::config::TorClientConfigBuilder;
use arti_client::{CountryCode, DataStream, HasKind, StreamPrefs, TorClient};
use serde::Serialize;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io;
use std::net::IpAddr;
use std::path::Path;
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use thiserror::Error;
use tokio::sync::OnceCell;
use tor_geoip::HasCountryCode;
use tor_linkspec::HasAddrs;
use tor_netdir::Timeliness;
use tor_rtcompat::PreferredRuntime;

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

#[derive(Debug, Error)]
#[error("{0}")]
pub struct TorError(pub String);

/// Summary of the live Tor consensus visible to the embedded Arti client.
#[derive(Debug, Clone, Serialize)]
pub struct TorConsensusSummary {
    pub running_relays: usize,
    pub exit_relays: usize,
    pub exit_port_443: usize,
    pub unique_exit_ipv4s: usize,
    pub countries: Vec<TorCountryCount>,
}

#[derive(Debug, Clone, Serialize)]
pub struct TorCountryCount {
    pub country: String,
    pub unique_exit_ipv4s: usize,
    pub exit_relays: usize,
}

/// Shared embedded Arti Tor backend owned by one configured `type = "tor"` provider.
pub struct TorBackend {
    id: String,
    cfg: TorConfig,
    root: OnceCell<Arc<TorClient<PreferredRuntime>>>,
    /// Persistent isolated Tor clients for sticky logical session slots (`sessions > 0`).
    sessions: Mutex<HashMap<String, Arc<TorClient<PreferredRuntime>>>>,
}

impl std::fmt::Debug for TorBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TorBackend")
            .field("id", &self.id)
            .field("sessions", &self.cfg.sessions)
            .field("bootstrapped", &self.root.initialized())
            .finish()
    }
}

impl TorBackend {
    /// Creates an unbootstrapped [`TorBackend`] handle. Call [`Self::bootstrap`]
    /// to warm it eagerly or let the first dial trigger bootstrap lazily.
    pub fn new(id: String, cfg: TorConfig) -> Self {
        Self {
            id,
            cfg,
            root: OnceCell::new(),
            sessions: Mutex::new(HashMap::new()),
        }
    }

    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn config(&self) -> &TorConfig {
        &self.cfg
    }

    pub fn is_bootstrapped(&self) -> bool {
        self.root.initialized()
    }

    /// Bootstraps (or returns the already-bootstrapped) embedded Arti `TorClient`.
    pub async fn bootstrap(&self) -> Result<Arc<TorClient<PreferredRuntime>>, TorError> {
        let client = self
            .root
            .get_or_try_init(|| async {
                ensure_private_dir(Path::new(&self.cfg.state_dir))?;
                ensure_private_dir(Path::new(&self.cfg.cache_dir))?;

                let arti_cfg = TorClientConfigBuilder::from_directories(
                    &self.cfg.state_dir,
                    &self.cfg.cache_dir,
                )
                .build()
                .map_err(|e| TorError(format!("tor({}): build config: {e}", self.id)))?;

                tracing::info!(
                    provider = %self.id,
                    "bootstrapping embedded arti-client Tor network"
                );
                let client = tokio::time::timeout(
                    self.cfg.bootstrap_timeout,
                    TorClient::create_bootstrapped(arti_cfg),
                )
                .await
                .map_err(|_| {
                    let msg = format!("tor({}): bootstrap timed out", self.id);
                    tracing::warn!(provider = %self.id, "{msg}");
                    TorError(msg)
                })?
                .map_err(|e| {
                    let msg = format!("tor({}): bootstrap failed: {e}", self.id);
                    tracing::warn!(provider = %self.id, error = %e, "embedded arti-client Tor bootstrap failed");
                    TorError(msg)
                })?;

                tracing::info!(
                    provider = %self.id,
                    "embedded arti-client Tor bootstrap complete"
                );
                Ok::<_, TorError>(client)
            })
            .await?;
        Ok(Arc::clone(client))
    }

    /// Opens a TCP stream to `(host, port)` through embedded Tor.
    ///
    /// - When `session_key` is `Some(k)`, reuses a persistent `isolated_client()`
    ///   bound to `k` so requests stay sticky to one Tor circuit/Exit IP.
    /// - When `session_key` is `None`, creates a fresh `isolated_client()` with
    ///   `isolate_every_stream()` so each connection picks a fresh Tor circuit.
    /// - When `country` is `Some(cc)` (or `tor.country` is configured), applies
    ///   Arti's built-in GeoIP `StreamPrefs::exit_country(cc)`.
    pub async fn dial(
        &self,
        session_key: Option<&str>,
        country: Option<&str>,
        host: &str,
        port: u16,
        timeout: Duration,
    ) -> io::Result<DataStream> {
        let root = self
            .bootstrap()
            .await
            .map_err(|e| io::Error::other(e.to_string()))?;

        let mut prefs = StreamPrefs::new();
        let chosen_country = country
            .filter(|c| !c.is_empty())
            .or_else(|| (!self.cfg.country.is_empty()).then_some(self.cfg.country.as_str()));
        if let Some(cc) = chosen_country {
            let parsed = CountryCode::from_str(cc).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("tor: unsupported exit country {cc:?}"),
                )
            })?;
            prefs.exit_country(parsed);
        }

        let client: Arc<TorClient<PreferredRuntime>> = match session_key {
            Some(key) if !key.is_empty() => {
                let mut guard = self.sessions.lock().unwrap();
                Arc::clone(
                    guard
                        .entry(key.to_string())
                        .or_insert_with(|| root.isolated_client()),
                )
            }
            _ => {
                prefs.isolate_every_stream();
                root.isolated_client()
            }
        };

        let fut = client.connect_with_prefs((host, port), &prefs);
        tokio::time::timeout(timeout, fut)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "tor dial timed out"))?
            .map_err(|e| io::Error::other(format!("tor connect failed ({:?})", e.kind())))
    }

    /// Drops the cached isolated Tor client for `session_key` so the next dial
    /// establishes a brand-new circuit and Exit IP.
    pub fn rotate_session(&self, session_key: &str) {
        let mut guard = self.sessions.lock().unwrap();
        guard.remove(session_key);
    }

    /// Inspects the live Tor consensus (`NetDir`) held by the embedded client.
    pub async fn inspect_consensus(&self) -> Result<TorConsensusSummary, TorError> {
        let root = self.bootstrap().await?;
        let dirmgr = root
            .dirmgr()
            .map_err(|e| TorError(format!("tor({}): dirmgr unavailable: {e}", self.id)))?;
        let netdir = dirmgr
            .netdir(Timeliness::Timely)
            .map_err(|e| TorError(format!("tor({}): netdir unavailable: {e}", self.id)))?;

        let mut running_relays = 0usize;
        let mut exit_relays = 0usize;
        let mut exit_port_443 = 0usize;
        let mut exit_ipv4s: HashSet<IpAddr> = HashSet::new();
        let mut by_country_ips: BTreeMap<String, HashSet<IpAddr>> = BTreeMap::new();
        let mut by_country_relays: BTreeMap<String, usize> = BTreeMap::new();

        for relay in netdir.relays() {
            running_relays += 1;
            let details = relay.low_level_details();
            if !details.is_flagged_exit() {
                continue;
            }
            exit_relays += 1;
            if details.supports_exit_port_ipv4(443) {
                exit_port_443 += 1;
            }
            let cc = relay
                .country_code()
                .map(|c| c.to_string().to_ascii_lowercase())
                .unwrap_or_else(|| "unknown".to_string());
            *by_country_relays.entry(cc.clone()).or_default() += 1;
            for addr in relay.addrs() {
                if addr.ip().is_ipv4() {
                    exit_ipv4s.insert(addr.ip());
                    by_country_ips
                        .entry(cc.clone())
                        .or_default()
                        .insert(addr.ip());
                }
            }
        }

        let mut countries: Vec<TorCountryCount> = by_country_relays
            .into_iter()
            .map(|(country, relays)| TorCountryCount {
                unique_exit_ipv4s: by_country_ips.get(&country).map_or(0, HashSet::len),
                exit_relays: relays,
                country,
            })
            .collect();
        countries.sort_by(|a, b| {
            b.unique_exit_ipv4s
                .cmp(&a.unique_exit_ipv4s)
                .then_with(|| a.country.cmp(&b.country))
        });

        Ok(TorConsensusSummary {
            running_relays,
            exit_relays,
            exit_port_443,
            unique_exit_ipv4s: exit_ipv4s.len(),
            countries,
        })
    }
}

fn ensure_private_dir(path: &Path) -> Result<(), TorError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|e| TorError(format!("tor: create parent dir {}: {e}", parent.display())))?;
        #[cfg(unix)]
        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
    }
    fs::create_dir_all(path)
        .map_err(|e| TorError(format!("tor: create dir {}: {e}", path.display())))?;
    #[cfg(unix)]
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backend_initializes_lazily_and_tracks_config() {
        let cfg = TorConfig {
            state_dir: "/tmp/ge-tor-state-test".into(),
            cache_dir: "/tmp/ge-tor-cache-test".into(),
            sessions: 4,
            country: "de".into(),
            bootstrap_timeout: Duration::from_secs(60),
        };
        let backend = TorBackend::new("tor-de".into(), cfg);
        assert_eq!(backend.id(), "tor-de");
        assert!(!backend.is_bootstrapped());
        assert_eq!(backend.config().sessions, 4);
        assert_eq!(backend.config().country, "de");
        // Rotating an uncached session key is a safe no-op.
        backend.rotate_session("nonexistent");
    }
}
