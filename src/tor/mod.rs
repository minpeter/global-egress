//! Embedded Tor provider powered by `arti-client` (`rustls` +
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
use tokio::sync::watch;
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

enum InitState<T> {
    Idle,
    InProgress(watch::Receiver<Option<Result<Arc<T>, String>>>),
    Ready(Arc<T>),
}

#[derive(Debug)]
enum InitWaitError {
    TimedOut,
    Failed(String),
}

/// Single-flight detached initializer: spawns initialization onto a background
/// Tokio task so caller timeouts never cancel an in-progress bootstrap, and
/// resets to `Idle` on failure/panic so subsequent calls can retry.
struct SharedInit<T> {
    state: Arc<Mutex<InitState<T>>>,
}

impl<T: Send + Sync + 'static> SharedInit<T> {
    fn new() -> Self {
        Self {
            state: Arc::new(Mutex::new(InitState::Idle)),
        }
    }

    fn is_ready(&self) -> bool {
        matches!(*self.state.lock().unwrap(), InitState::Ready(_))
    }

    async fn get_or_init_with_deadline<F, Fut>(
        &self,
        deadline: Option<tokio::time::Instant>,
        starter: F,
    ) -> Result<Arc<T>, InitWaitError>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = Result<Arc<T>, String>> + Send + 'static,
    {
        let mut rx = {
            let mut guard = self.state.lock().unwrap();
            match &*guard {
                InitState::Ready(val) => return Ok(Arc::clone(val)),
                InitState::InProgress(rx) => rx.clone(),
                InitState::Idle => {
                    let (tx, rx) = watch::channel(None);
                    *guard = InitState::InProgress(rx.clone());
                    let state = Arc::clone(&self.state);
                    let fut = starter();
                    tokio::spawn(async move {
                        struct ResetGuard<T> {
                            state: Arc<Mutex<InitState<T>>>,
                            finished: bool,
                        }
                        impl<T> Drop for ResetGuard<T> {
                            fn drop(&mut self) {
                                if !self.finished {
                                    let mut guard = self.state.lock().unwrap();
                                    if matches!(*guard, InitState::InProgress(_)) {
                                        *guard = InitState::Idle;
                                    }
                                }
                            }
                        }

                        let mut reset = ResetGuard {
                            state: Arc::clone(&state),
                            finished: false,
                        };
                        let res = fut.await;
                        {
                            let mut guard = state.lock().unwrap();
                            match &res {
                                Ok(val) => *guard = InitState::Ready(Arc::clone(val)),
                                Err(_) => *guard = InitState::Idle,
                            }
                            reset.finished = true;
                        }
                        let _ = tx.send(Some(res));
                    });
                    rx
                }
            }
        };

        let wait_fut = async {
            let val = rx.wait_for(|v| v.is_some()).await.map_err(|_| {
                InitWaitError::Failed("tor: bootstrap task terminated unexpectedly".into())
            })?;
            match val.as_ref().expect("wait_for guarantees Some") {
                Ok(val) => Ok(Arc::clone(val)),
                Err(msg) => Err(InitWaitError::Failed(msg.clone())),
            }
        };

        match deadline {
            Some(dl) => tokio::time::timeout_at(dl, wait_fut)
                .await
                .map_err(|_| InitWaitError::TimedOut)?,
            None => wait_fut.await,
        }
    }
}

/// Shared embedded Arti Tor backend owned by one configured `type = "tor"` provider.
pub struct TorBackend {
    id: String,
    cfg: TorConfig,
    root: SharedInit<TorClient<PreferredRuntime>>,
    /// Persistent isolated Tor clients for sticky logical session slots (`sessions > 0`).
    sessions: Mutex<HashMap<String, Arc<TorClient<PreferredRuntime>>>>,
    #[cfg(test)]
    rotated_sessions: Mutex<Vec<String>>,
}

impl std::fmt::Debug for TorBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TorBackend")
            .field("id", &self.id)
            .field("sessions", &self.cfg.sessions)
            .field("bootstrapped", &self.root.is_ready())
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
            root: SharedInit::new(),
            sessions: Mutex::new(HashMap::new()),
            #[cfg(test)]
            rotated_sessions: Mutex::new(Vec::new()),
        }
    }

    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn config(&self) -> &TorConfig {
        &self.cfg
    }

    pub fn is_bootstrapped(&self) -> bool {
        self.root.is_ready()
    }

    /// Bootstraps (or returns the already-bootstrapped) embedded Arti `TorClient`.
    pub async fn bootstrap(&self) -> Result<Arc<TorClient<PreferredRuntime>>, TorError> {
        self.bootstrap_with_deadline(None)
            .await
            .map_err(|e| match e {
                InitWaitError::TimedOut => {
                    TorError(format!("tor({}): bootstrap timed out", self.id))
                }
                InitWaitError::Failed(msg) => TorError(msg),
            })
    }

    async fn bootstrap_with_deadline(
        &self,
        deadline: Option<tokio::time::Instant>,
    ) -> Result<Arc<TorClient<PreferredRuntime>>, InitWaitError> {
        self.root
            .get_or_init_with_deadline(deadline, || {
                let id = self.id.clone();
                let cfg = self.cfg.clone();
                async move { run_bootstrap(&id, &cfg).await.map_err(|e| e.0) }
            })
            .await
    }

    /// Opens a TCP stream to `(host, port)` through embedded Tor.
    ///
    /// - When `session_key` is `Some(k)`, reuses a persistent `isolated_client()`
    ///   bound to `k` so requests stay sticky to one Tor circuit/Exit IP.
    /// - When `session_key` is `None`, uses the shared root client with
    ///   `isolate_every_stream()` so each connection picks a fresh Tor circuit
    ///   without allocating a throwaway isolated `TorClient`.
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
        let deadline = tokio::time::Instant::now() + timeout;
        let root = self
            .bootstrap_with_deadline(Some(deadline))
            .await
            .map_err(|e| match e {
                InitWaitError::TimedOut => {
                    io::Error::new(io::ErrorKind::TimedOut, "tor dial timed out")
                }
                InitWaitError::Failed(msg) => io::Error::other(msg),
            })?;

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
                Arc::clone(&root)
            }
        };

        if tokio::time::Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "tor dial timed out",
            ));
        }

        let fut = client.connect_with_prefs((host, port), &prefs);
        tokio::time::timeout_at(deadline, fut)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "tor dial timed out"))?
            .map_err(|e| io::Error::other(format!("tor connect failed ({:?})", e.kind())))
    }

    /// Drops the cached isolated Tor client for `session_key` so the next dial
    /// establishes a brand-new circuit and Exit IP.
    pub fn rotate_session(&self, session_key: &str) {
        let mut guard = self.sessions.lock().unwrap();
        guard.remove(session_key);
        #[cfg(test)]
        {
            self.rotated_sessions
                .lock()
                .unwrap()
                .push(session_key.to_string());
        }
    }

    #[cfg(test)]
    pub(crate) fn take_rotated_sessions(&self) -> Vec<String> {
        std::mem::take(&mut *self.rotated_sessions.lock().unwrap())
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

async fn run_bootstrap(
    id: &str,
    cfg: &TorConfig,
) -> Result<Arc<TorClient<PreferredRuntime>>, TorError> {
    ensure_private_dir(Path::new(&cfg.state_dir))?;
    ensure_private_dir(Path::new(&cfg.cache_dir))?;

    let arti_cfg = TorClientConfigBuilder::from_directories(&cfg.state_dir, &cfg.cache_dir)
        .build()
        .map_err(|e| TorError(format!("tor({id}): build config: {e}")))?;

    tracing::info!(
        provider = %id,
        "bootstrapping embedded arti-client Tor network"
    );
    let client = tokio::time::timeout(
        cfg.bootstrap_timeout,
        TorClient::create_bootstrapped(arti_cfg),
    )
    .await
    .map_err(|_| {
        let msg = format!("tor({id}): bootstrap timed out");
        tracing::warn!(provider = %id, "{msg}");
        TorError(msg)
    })?
    .map_err(|e| {
        let msg = format!("tor({id}): bootstrap failed: {e}");
        tracing::warn!(provider = %id, error = %e, "embedded arti-client Tor bootstrap failed");
        TorError(msg)
    })?;

    tracing::info!(
        provider = %id,
        "embedded arti-client Tor bootstrap complete"
    );
    Ok(client)
}

fn ensure_private_dir(path: &Path) -> Result<(), TorError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        #[cfg(unix)]
        let missing_parents: Vec<std::path::PathBuf> = {
            let mut missing = Vec::new();
            let mut cur = Some(parent);
            while let Some(p) = cur {
                if p.as_os_str().is_empty() || p.exists() {
                    break;
                }
                missing.push(p.to_path_buf());
                cur = p.parent();
            }
            missing
        };
        fs::create_dir_all(parent)
            .map_err(|e| TorError(format!("tor: create parent dir {}: {e}", parent.display())))?;
        #[cfg(unix)]
        for created in missing_parents.into_iter().rev() {
            fs::set_permissions(&created, fs::Permissions::from_mode(0o700)).map_err(|e| {
                TorError(format!("tor: chmod parent dir {}: {e}", created.display()))
            })?;
        }
    }
    fs::create_dir_all(path)
        .map_err(|e| TorError(format!("tor: create dir {}: {e}", path.display())))?;
    #[cfg(unix)]
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
        .map_err(|e| TorError(format!("tor: chmod dir {}: {e}", path.display())))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::sync::Notify;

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

    #[cfg(unix)]
    #[test]
    fn ensure_private_dir_preserves_existing_parent_and_secures_created_dirs() {
        let tmp = tempfile::tempdir().unwrap();
        let existing_parent = tmp.path().join("shared");
        fs::create_dir_all(&existing_parent).unwrap();
        fs::set_permissions(&existing_parent, fs::Permissions::from_mode(0o755)).unwrap();

        // Direct child under an existing parent must NOT alter the parent's permissions.
        let leaf = existing_parent.join("state");
        ensure_private_dir(&leaf).unwrap();
        let parent_mode = fs::metadata(&existing_parent).unwrap().permissions().mode() & 0o777;
        let leaf_mode = fs::metadata(&leaf).unwrap().permissions().mode() & 0o777;
        assert_eq!(parent_mode, 0o755);
        assert_eq!(leaf_mode, 0o700);

        // Newly created intermediate parent MUST get 0o700 while existing ancestor stays 0o755.
        let nested = existing_parent.join("new-parent").join("cache");
        ensure_private_dir(&nested).unwrap();
        let ancestor_mode = fs::metadata(&existing_parent).unwrap().permissions().mode() & 0o777;
        let new_parent_mode = fs::metadata(existing_parent.join("new-parent"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        let nested_mode = fs::metadata(&nested).unwrap().permissions().mode() & 0o777;
        assert_eq!(ancestor_mode, 0o755);
        assert_eq!(new_parent_mode, 0o700);
        assert_eq!(nested_mode, 0o700);
    }

    #[tokio::test]
    async fn shared_init_timeout_does_not_cancel_in_progress_bootstrap() {
        let init = Arc::new(SharedInit::<u32>::new());
        let starts = Arc::new(AtomicUsize::new(0));
        let release = Arc::new(Notify::new());

        let starts1 = Arc::clone(&starts);
        let release1 = Arc::clone(&release);
        let res1 = init
            .get_or_init_with_deadline(
                Some(tokio::time::Instant::now() + Duration::from_millis(25)),
                move || async move {
                    starts1.fetch_add(1, Ordering::SeqCst);
                    release1.notified().await;
                    Ok(Arc::new(42))
                },
            )
            .await;
        assert!(matches!(res1, Err(InitWaitError::TimedOut)));
        assert!(!init.is_ready());

        // Second caller joins the same in-progress task; releasing completes it.
        let release_trigger = Arc::clone(&release);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            release_trigger.notify_one();
        });

        let starts2 = Arc::clone(&starts);
        let val = init
            .get_or_init_with_deadline(
                Some(tokio::time::Instant::now() + Duration::from_secs(2)),
                move || async move {
                    starts2.fetch_add(1, Ordering::SeqCst);
                    Ok(Arc::new(99))
                },
            )
            .await
            .unwrap();
        assert_eq!(*val, 42);
        assert!(init.is_ready());
        assert_eq!(starts.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn shared_init_retries_after_failure() {
        let init = SharedInit::<u32>::new();
        let err = init
            .get_or_init_with_deadline(None, || async { Err("boom".into()) })
            .await;
        assert!(matches!(err, Err(InitWaitError::Failed(ref s)) if s == "boom"));
        assert!(!init.is_ready());

        let val = init
            .get_or_init_with_deadline(None, || async { Ok(Arc::new(7)) })
            .await
            .unwrap();
        assert_eq!(*val, 7);
        assert!(init.is_ready());
    }
}
