//! Service configuration loading, validation, and provider capability declarations.

use crate::netguard::Guard;
use crate::policy::{is_ascii_country_code, is_safe_opaque_token, parse_go_duration};
use ipnet::IpNet;
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;
use thiserror::Error;
use url::Url;

/// Error returned when loading or validating configuration.
#[derive(Debug, Error)]
#[error("{0}")]
pub struct ConfigError(pub String);

/// Selects where Mullvad/WireGuard exit addresses come from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum Mode {
    Wireguard,
    #[default]
    RelaySocks,
}

/// Configured provider kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProviderType {
    Mullvad,
    Wireguard,
    Socks5,
    Tor,
}

impl ProviderType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Mullvad => "mullvad",
            Self::Wireguard => "wireguard",
            Self::Socks5 => "socks5",
            Self::Tor => "tor",
        }
    }
}

/// Declares which selection guarantees and routing features a provider supports.
///
/// Exposed via `GET /v1/providers` and respected by the pool when evaluating
/// policies across heterogeneous backends (WireGuard, Mullvad, SOCKS5, Tor).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderCapabilities {
    /// Supports deterministic `cc=` country filtering.
    pub country_filter: bool,
    /// Supports deterministic `city=` filtering.
    pub city_filter: bool,
    /// Supports `sess=` sticky circuit/slot binding.
    pub sticky_session: bool,
    /// Supports strict measured-IP uniqueness (`uniq=` / `not=`).
    pub strict_unique_ip: bool,
    /// Upstream rotates exit IPs dynamically per stream/circuit.
    pub rotating_exit: bool,
    /// Requires no paid subscription credentials or key files.
    pub zero_credential: bool,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CatalogConfig {
    #[serde(default)]
    pub path: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelayConfig {
    #[serde(default = "default_mullvad_url")]
    pub url: String,
    #[serde(default = "default_relay_cache")]
    pub cache: String,
    #[serde(default = "default_24h", deserialize_with = "de_duration")]
    pub refresh: Duration,
}

impl Default for RelayConfig {
    fn default() -> Self {
        Self {
            url: default_mullvad_url(),
            cache: default_relay_cache(),
            refresh: default_24h(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EntryConfig {
    #[serde(default)]
    pub slots: Vec<String>,
    #[serde(default = "default_entry_auto")]
    pub auto: usize,
}

impl Default for EntryConfig {
    fn default() -> Self {
        Self {
            slots: Vec::new(),
            auto: default_entry_auto(),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct MullvadConfig {
    pub catalog: CatalogConfig,
    pub relays: RelayConfig,
    pub entries: EntryConfig,
}

/// Embedded `arti-client` Tor provider settings.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TorConfig {
    /// Optional Arti persistent state directory (defaults to `<state_dir>/tor-<id>/state`).
    #[serde(default)]
    pub state_dir: String,
    /// Optional Arti directory cache (defaults to `<state_dir>/tor-<id>/cache`).
    #[serde(default)]
    pub cache_dir: String,
    /// Number of persistent isolated Tor client slots.
    ///
    /// - `0` (default): one rotating Tor slot that spawns a fresh `isolated_client()`
    ///   per connection for maximum IP spread across Tor's entire exit pool.
    /// - `N > 0`: `N` independently tracked logical Tor slots, each owning a
    ///   persistent `isolated_client()` handle whose exit IP can be probed and
    ///   held sticky across requests.
    #[serde(default)]
    pub sessions: usize,
    /// Maximum time to wait for initial Tor consensus bootstrap.
    #[serde(
        default = "default_tor_bootstrap_timeout",
        deserialize_with = "de_duration"
    )]
    pub bootstrap_timeout: Duration,
    /// Optional country hint label if the operator runs a custom-restricted Tor config.
    #[serde(default)]
    pub country: String,
}

impl Default for TorConfig {
    fn default() -> Self {
        Self {
            state_dir: String::new(),
            cache_dir: String::new(),
            sessions: 0,
            bootstrap_timeout: default_tor_bootstrap_timeout(),
            country: String::new(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawSocks5Config {
    pub url: String,
    #[serde(default)]
    pub country: String,
    #[serde(default)]
    pub city: String,
    #[serde(default)]
    pub sessions: usize,
}

#[derive(Debug, Clone)]
pub struct Socks5ProviderConfig {
    pub url: Url,
    pub host_port: String,
    pub username: String,
    pub password: String,
    pub country: String,
    pub city: String,
    pub sessions: usize,
}

#[derive(Debug, Clone)]
pub struct Provider {
    pub id: String,
    pub provider_type: ProviderType,
    pub enabled: bool,
    pub mullvad: Option<MullvadConfig>,
    pub wireguard: Option<CatalogConfig>,
    pub socks5: Option<Socks5ProviderConfig>,
    pub tor: Option<TorConfig>,
}

impl Provider {
    /// Returns the declared capability profile of this provider.
    pub fn capabilities(&self) -> ProviderCapabilities {
        match self.provider_type {
            ProviderType::Mullvad => ProviderCapabilities {
                country_filter: true,
                city_filter: true,
                sticky_session: true,
                strict_unique_ip: true,
                rotating_exit: false,
                zero_credential: false,
            },
            ProviderType::Wireguard => ProviderCapabilities {
                country_filter: true,
                city_filter: true,
                sticky_session: true,
                strict_unique_ip: true,
                rotating_exit: false,
                zero_credential: false,
            },
            ProviderType::Socks5 => {
                let s = self.socks5.as_ref();
                let rotating = s.is_none_or(|c| c.sessions == 0);
                ProviderCapabilities {
                    country_filter: s.is_some_and(|c| !c.country.is_empty()),
                    city_filter: s.is_some_and(|c| !c.city.is_empty()),
                    sticky_session: true,
                    strict_unique_ip: !rotating,
                    rotating_exit: rotating,
                    zero_credential: false,
                }
            }
            ProviderType::Tor => {
                let t = self.tor.as_ref();
                let rotating = t.is_none_or(|c| c.sessions == 0);
                ProviderCapabilities {
                    // arti-client 0.49 with bundled tor-geoip-db supports per-stream exit_country().
                    country_filter: true,
                    city_filter: false,
                    sticky_session: true,
                    strict_unique_ip: !rotating,
                    rotating_exit: rotating,
                    zero_credential: true,
                }
            }
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListenConfig {
    #[serde(default = "default_socks5_listen")]
    pub socks5: String,
    #[serde(default = "default_http_listen")]
    pub http: String,
    #[serde(default = "default_control_listen")]
    pub control: String,
}

impl Default for ListenConfig {
    fn default() -> Self {
        Self {
            socks5: default_socks5_listen(),
            http: default_http_listen(),
            control: default_control_listen(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccessConfig {
    #[serde(default = "default_allowed_clients")]
    pub allowed_clients: Vec<String>,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub password_file: String,
    #[serde(default)]
    pub require_auth: bool,
    #[serde(default)]
    pub require_policy: bool,
    #[serde(default)]
    pub control_token: String,
    #[serde(default)]
    pub control_token_file: String,
}

impl Default for AccessConfig {
    fn default() -> Self {
        Self {
            allowed_clients: default_allowed_clients(),
            password: String::new(),
            password_file: String::new(),
            require_auth: false,
            require_policy: false,
            control_token: String::new(),
            control_token_file: String::new(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PoolConfig {
    #[serde(default = "default_max_active")]
    pub max_active: usize,
    #[serde(default)]
    pub preopen: usize,
    #[serde(default = "default_max_conns_per_exit")]
    pub max_conns_per_exit: usize,
    #[serde(default = "default_max_concurrent_conns")]
    pub max_concurrent_conns: usize,
    #[serde(default = "default_10m", deserialize_with = "de_duration")]
    pub session_ttl: Duration,
    #[serde(default = "default_24h", deserialize_with = "de_duration")]
    pub max_session_ttl: Duration,
    #[serde(default = "default_10k")]
    pub max_sessions: usize,
    #[serde(default = "default_15m", deserialize_with = "de_duration")]
    pub batch_ttl: Duration,
    #[serde(default = "default_15m", deserialize_with = "de_duration")]
    pub max_batch_ttl: Duration,
    #[serde(default = "default_10k")]
    pub max_unique_batches: usize,
    #[serde(default = "default_15m", deserialize_with = "de_duration")]
    pub cooldown: Duration,
    #[serde(default = "default_30m", deserialize_with = "de_duration")]
    pub preferred_ttl: Duration,
    #[serde(default = "default_preferred_max")]
    pub preferred_max: usize,
    #[serde(default = "default_10m", deserialize_with = "de_duration")]
    pub idle_timeout: Duration,
    #[serde(default = "default_12s", deserialize_with = "de_duration")]
    pub handshake_timeout: Duration,
    #[serde(default = "default_dial_attempts")]
    pub dial_attempts: usize,
    #[serde(default = "default_30s", deserialize_with = "de_duration")]
    pub failure_backoff: Duration,
    #[serde(default = "default_new_tunnels_per_window")]
    pub new_tunnels_per_window: usize,
    #[serde(default = "default_10m", deserialize_with = "de_duration")]
    pub new_tunnel_window: Duration,
    #[serde(default)]
    pub entry_explore_rate: f64,
    #[serde(default)]
    pub stable_entry_routing: bool,
    #[serde(default = "default_30s", deserialize_with = "de_duration")]
    pub dial_timeout: Duration,
    #[serde(default = "default_5m", deserialize_with = "de_duration")]
    pub relay_idle_timeout: Duration,
    #[serde(default = "default_ip_check_url")]
    pub ip_check_url: String,
    #[serde(default = "default_15s", deserialize_with = "de_duration")]
    pub ip_check_timeout: Duration,
    #[serde(default = "default_6h", deserialize_with = "de_duration")]
    pub ip_refresh_interval: Duration,
    #[serde(default = "default_ip_check_concurrency")]
    pub ip_check_concurrency: usize,
}

impl Default for PoolConfig {
    fn default() -> Self {
        Self {
            max_active: default_max_active(),
            preopen: 0,
            max_conns_per_exit: default_max_conns_per_exit(),
            max_concurrent_conns: default_max_concurrent_conns(),
            session_ttl: default_10m(),
            max_session_ttl: default_24h(),
            max_sessions: default_10k(),
            batch_ttl: default_15m(),
            max_batch_ttl: default_15m(),
            max_unique_batches: default_10k(),
            cooldown: default_15m(),
            preferred_ttl: default_30m(),
            preferred_max: default_preferred_max(),
            idle_timeout: default_10m(),
            handshake_timeout: default_12s(),
            dial_attempts: default_dial_attempts(),
            failure_backoff: default_30s(),
            new_tunnels_per_window: default_new_tunnels_per_window(),
            new_tunnel_window: default_10m(),
            entry_explore_rate: 0.0,
            stable_entry_routing: false,
            dial_timeout: default_30s(),
            relay_idle_timeout: default_5m(),
            ip_check_url: default_ip_check_url(),
            ip_check_timeout: default_15s(),
            ip_refresh_interval: default_6h(),
            ip_check_concurrency: default_ip_check_concurrency(),
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DestinationConfig {
    #[serde(default)]
    pub denied_cidrs: Option<Vec<String>>,
    #[serde(default)]
    pub allowed_ports: Vec<u16>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogConfig {
    #[serde(default = "default_log_level")]
    pub level: String,
    #[serde(default = "default_log_format")]
    pub format: String,
}

impl Default for LogConfig {
    fn default() -> Self {
        Self {
            level: default_log_level(),
            format: default_log_format(),
        }
    }
}

/// Complete validated service configuration.
#[derive(Debug, Clone)]
pub struct Config {
    pub mode: Mode,
    pub providers: Vec<Provider>,
    pub listen: ListenConfig,
    pub access: AccessConfig,
    pub pool: PoolConfig,
    pub destinations: DestinationConfig,
    pub state_dir: String,
    pub log: LogConfig,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    #[serde(default)]
    mode: Mode,
    #[serde(default)]
    listen: ListenConfig,
    #[serde(default)]
    access: AccessConfig,
    #[serde(default)]
    pool: PoolConfig,
    #[serde(default)]
    destinations: DestinationConfig,
    #[serde(default = "default_state_dir")]
    state_dir: String,
    #[serde(default)]
    log: LogConfig,
    #[serde(default)]
    providers: Vec<RawProvider>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawProvider {
    #[serde(rename = "type")]
    provider_type: String,
    enabled: Option<bool>,
    id: String,
    catalog: Option<CatalogConfig>,
    relays: Option<RelayConfig>,
    entries: Option<EntryConfig>,
    socks5: Option<RawSocks5Config>,
    tor: Option<TorConfig>,
}

impl Config {
    /// Loads and validates a TOML configuration file.
    pub fn load(path: impl AsRef<Path>) -> Result<Self, ConfigError> {
        let path = path.as_ref();
        let raw = fs::read_to_string(path)
            .map_err(|e| ConfigError(format!("config: read {}: {e}", path.display())))?;
        let base_dir = path.parent().unwrap_or_else(|| Path::new("."));
        Self::parse_str(&raw, base_dir)
    }

    /// Parses and validates TOML configuration text relative to `base_dir`.
    pub fn parse_str(raw: &str, base_dir: &Path) -> Result<Self, ConfigError> {
        let input: RawConfig =
            toml::from_str(raw).map_err(|e| ConfigError(format!("config: parse: {e}")))?;

        let mut cfg = Config {
            mode: input.mode,
            providers: normalize_providers(input.mode, input.providers, base_dir)?,
            listen: input.listen,
            access: input.access,
            pool: input.pool,
            destinations: input.destinations,
            state_dir: resolve_path(base_dir, &input.state_dir),
            log: input.log,
        };

        if !cfg.access.password_file.is_empty() {
            let p = resolve_path(base_dir, &cfg.access.password_file);
            cfg.access.password = read_secret(Path::new(&p))?;
        }
        if !cfg.access.control_token_file.is_empty() {
            let p = resolve_path(base_dir, &cfg.access.control_token_file);
            cfg.access.control_token = read_secret(Path::new(&p))?;
        }

        // Resolve Tor state/cache paths relative to config or state_dir.
        let state_dir = cfg.state_dir.clone();
        for prov in &mut cfg.providers {
            if let Some(ref mut tor) = prov.tor {
                if tor.state_dir.is_empty() {
                    tor.state_dir = PathBuf::from(&state_dir)
                        .join(format!("tor-{}", prov.id))
                        .join("state")
                        .display()
                        .to_string();
                } else {
                    tor.state_dir = resolve_path(base_dir, &tor.state_dir);
                }
                if tor.cache_dir.is_empty() {
                    tor.cache_dir = PathBuf::from(&state_dir)
                        .join(format!("tor-{}", prov.id))
                        .join("cache")
                        .display()
                        .to_string();
                } else {
                    tor.cache_dir = resolve_path(base_dir, &tor.cache_dir);
                }
            }
        }

        cfg.validate()?;
        Ok(cfg)
    }

    /// Validates cross-field invariants.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.providers.is_empty() {
            return Err(ConfigError(
                "config: providers must contain at least one provider".into(),
            ));
        }
        if !self.providers.iter().any(|p| p.enabled) {
            return Err(ConfigError(
                "config: providers needs an enabled provider".into(),
            ));
        }
        if self.mode == Mode::RelaySocks {
            for p in &self.providers {
                if p.enabled
                    && p.provider_type == ProviderType::Mullvad
                    && let Some(ref m) = p.mullvad
                    && m.entries.slots.is_empty()
                    && m.entries.auto == 0
                {
                    return Err(ConfigError(
                        "config: relay-socks mode needs entries.slots or entries.auto".into(),
                    ));
                }
            }
        }
        if self.listen.socks5.is_empty() && self.listen.http.is_empty() {
            return Err(ConfigError(
                "config: at least one of listen.socks5 or listen.http must be set".into(),
            ));
        }
        self.allowed_client_prefixes()?;
        if self.access.require_auth && self.access.password.trim().is_empty() {
            return Err(ConfigError(
                "config: access.require_auth needs a non-empty password".into(),
            ));
        }
        Guard::new(
            self.destinations.denied_cidrs.as_deref(),
            &self.destinations.allowed_ports,
        )
        .map_err(|e| ConfigError(e.to_string()))?;

        if self.pool.max_unique_batches == 0 {
            return Err(ConfigError(
                "config: pool.max_unique_batches must be positive".into(),
            ));
        }
        if self.pool.max_sessions == 0 {
            return Err(ConfigError(
                "config: pool.max_sessions must be positive".into(),
            ));
        }
        if self.pool.session_ttl.is_zero() {
            return Err(ConfigError(
                "config: pool.session_ttl must be positive".into(),
            ));
        }
        if self.pool.max_session_ttl < self.pool.session_ttl {
            return Err(ConfigError(
                "config: pool.max_session_ttl must be at least pool.session_ttl".into(),
            ));
        }
        if self.pool.batch_ttl.is_zero() {
            return Err(ConfigError(
                "config: pool.batch_ttl must be positive".into(),
            ));
        }
        if self.pool.max_batch_ttl < self.pool.batch_ttl {
            return Err(ConfigError(
                "config: pool.max_batch_ttl must be at least pool.batch_ttl".into(),
            ));
        }
        if !(0.0..1.0).contains(&self.pool.entry_explore_rate) {
            return Err(ConfigError(
                "config: pool.entry_explore_rate must be in [0, 1)".into(),
            ));
        }
        if self.pool.max_active > 0 && self.pool.preopen > self.pool.max_active {
            return Err(ConfigError(format!(
                "config: pool.preopen ({}) exceeds pool.max_active ({})",
                self.pool.preopen, self.pool.max_active
            )));
        }
        match self.log.level.to_ascii_lowercase().as_str() {
            "debug" | "info" | "warn" | "error" => {}
            other => {
                return Err(ConfigError(format!(
                    "config: log.level {other:?} is not one of debug, info, warn, error"
                )));
            }
        }
        match self.log.format.to_ascii_lowercase().as_str() {
            "text" | "json" => {}
            other => {
                return Err(ConfigError(format!(
                    "config: log.format {other:?} is not text or json"
                )));
            }
        }
        Ok(())
    }

    /// Parses the client ACL prefixes.
    pub fn allowed_client_prefixes(&self) -> Result<Vec<IpNet>, ConfigError> {
        let mut out = Vec::with_capacity(self.access.allowed_clients.len());
        for raw in &self.access.allowed_clients {
            let net: IpNet = raw.trim().parse().map_err(|e| {
                ConfigError(format!(
                    "config: invalid access.allowed_clients entry {raw:?}: {e}"
                ))
            })?;
            out.push(net.trunc());
        }
        Ok(out)
    }

    /// Resolves the Mullvad relay list cache path.
    pub fn relay_cache_path(&self, relay_cfg: &RelayConfig) -> String {
        if relay_cfg.cache.is_empty() {
            return String::new();
        }
        let p = Path::new(&relay_cfg.cache);
        if p.is_absolute() || self.state_dir.is_empty() {
            return relay_cfg.cache.clone();
        }
        Path::new(&self.state_dir)
            .join(&relay_cfg.cache)
            .display()
            .to_string()
    }

    /// Returns the measured-IP inventory file path.
    pub fn inventory_path(&self) -> String {
        if self.state_dir.is_empty() {
            return String::new();
        }
        Path::new(&self.state_dir)
            .join("inventory.json")
            .display()
            .to_string()
    }
}

fn normalize_providers(
    mode: Mode,
    raw: Vec<RawProvider>,
    base_dir: &Path,
) -> Result<Vec<Provider>, ConfigError> {
    if raw.is_empty() {
        return Err(ConfigError(
            "config: providers must contain at least one provider".into(),
        ));
    }
    let mut out = Vec::with_capacity(raw.len());
    let mut seen = HashSet::with_capacity(raw.len());
    let mut mullvad_count = 0usize;

    for entry in raw {
        let enabled = entry
            .enabled
            .ok_or_else(|| ConfigError("config: provider enabled is required".into()))?;
        if !is_safe_opaque_token(&entry.id) {
            return Err(ConfigError("config: provider id is invalid".into()));
        }
        if !seen.insert(entry.id.clone()) {
            return Err(ConfigError(format!(
                "config: duplicate provider id {:?}",
                entry.id
            )));
        }

        let provider = match entry.provider_type.as_str() {
            "mullvad" => {
                mullvad_count += 1;
                if mullvad_count > 1 {
                    return Err(ConfigError(
                        "config: only one Mullvad provider is supported".into(),
                    ));
                }
                let mut catalog = entry.catalog.ok_or_else(|| {
                    if mode == Mode::Wireguard {
                        ConfigError("config: Mullvad provider needs catalog".into())
                    } else {
                        ConfigError(
                            "config: Mullvad provider needs catalog, relays, and entries".into(),
                        )
                    }
                })?;
                let (relays, entries) = if mode == Mode::Wireguard {
                    (
                        entry.relays.unwrap_or_default(),
                        entry.entries.unwrap_or_default(),
                    )
                } else {
                    let relays = entry.relays.ok_or_else(|| {
                        ConfigError(
                            "config: Mullvad provider needs catalog, relays, and entries".into(),
                        )
                    })?;
                    let entries = entry.entries.ok_or_else(|| {
                        ConfigError(
                            "config: Mullvad provider needs catalog, relays, and entries".into(),
                        )
                    })?;
                    (relays, entries)
                };
                if !catalog.path.is_empty() {
                    catalog.path = resolve_path(base_dir, &catalog.path);
                }
                Provider {
                    id: entry.id,
                    provider_type: ProviderType::Mullvad,
                    enabled,
                    mullvad: Some(MullvadConfig {
                        catalog,
                        relays,
                        entries,
                    }),
                    wireguard: None,
                    socks5: None,
                    tor: None,
                }
            }
            "wireguard" => {
                let mut catalog = entry.catalog.ok_or_else(|| {
                    ConfigError("config: wireguard provider needs catalog".into())
                })?;
                if catalog.path.is_empty() {
                    return Err(ConfigError(
                        "config: wireguard provider catalog.path is required".into(),
                    ));
                }
                catalog.path = resolve_path(base_dir, &catalog.path);
                Provider {
                    id: entry.id,
                    provider_type: ProviderType::Wireguard,
                    enabled,
                    mullvad: None,
                    wireguard: Some(catalog),
                    socks5: None,
                    tor: None,
                }
            }
            "socks5" => {
                let raw_s = entry.socks5.ok_or_else(|| {
                    ConfigError("config: socks5 provider needs socks5 settings".into())
                })?;
                let parsed = parse_socks5_provider(raw_s)?;
                Provider {
                    id: entry.id,
                    provider_type: ProviderType::Socks5,
                    enabled,
                    mullvad: None,
                    wireguard: None,
                    socks5: Some(parsed),
                    tor: None,
                }
            }
            "tor" => {
                let mut tor = entry.tor.unwrap_or_default();
                tor.country = tor.country.trim().to_ascii_lowercase();
                if !tor.country.is_empty() && !is_ascii_country_code(&tor.country) {
                    return Err(ConfigError(
                        "config: tor provider country is invalid".into(),
                    ));
                }
                if tor.sessions > 10_000 {
                    return Err(ConfigError(
                        "config: tor provider sessions must be between 0 and 10000".into(),
                    ));
                }
                Provider {
                    id: entry.id,
                    provider_type: ProviderType::Tor,
                    enabled,
                    mullvad: None,
                    wireguard: None,
                    socks5: None,
                    tor: Some(tor),
                }
            }
            other => {
                return Err(ConfigError(format!(
                    "config: unsupported provider type {other:?}"
                )));
            }
        };
        out.push(provider);
    }

    Ok(out)
}

fn parse_socks5_provider(raw: RawSocks5Config) -> Result<Socks5ProviderConfig, ConfigError> {
    let parsed = Url::parse(&raw.url)
        .map_err(|_| ConfigError("config: socks5 provider url is invalid".into()))?;
    if !matches!(parsed.scheme(), "socks5" | "socks5h")
        || parsed.host_str().is_none()
        || !parsed.path().is_empty()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err(ConfigError("config: socks5 provider url is invalid".into()));
    }
    let username = percent_decode(parsed.username())?;
    let password = match parsed.password() {
        Some(p) => percent_decode(p)?,
        None => String::new(),
    };
    if username.is_empty() || password.is_empty() {
        return Err(ConfigError(
            "config: socks5 provider url needs username and password".into(),
        ));
    }
    let port = parsed
        .port()
        .ok_or_else(|| ConfigError("config: socks5 provider url needs a host and port".into()))?;
    if port == 0 {
        return Err(ConfigError(
            "config: socks5 provider url port must be non-zero".into(),
        ));
    }
    let host = parsed.host_str().unwrap();
    let host_port = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let country = raw.country.trim().to_ascii_lowercase();
    let city = raw.city.trim().to_ascii_lowercase();
    if !country.is_empty() && !is_ascii_country_code(&country) {
        return Err(ConfigError(
            "config: socks5 provider country is invalid".into(),
        ));
    }
    if !city.is_empty() && !is_safe_opaque_token(&city) {
        return Err(ConfigError(
            "config: socks5 provider city is invalid".into(),
        ));
    }
    if raw.sessions > 10_000 {
        return Err(ConfigError(
            "config: socks5 provider sessions must be between 0 and 10000".into(),
        ));
    }
    Ok(Socks5ProviderConfig {
        url: parsed,
        host_port,
        username,
        password,
        country,
        city,
        sessions: raw.sessions,
    })
}

fn percent_decode(input: &str) -> Result<String, ConfigError> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(ConfigError(
                    "config: socks5 provider url has invalid percent-encoding".into(),
                ));
            }
            let hi = hex_nibble(bytes[i + 1]).ok_or_else(|| {
                ConfigError("config: socks5 provider url has invalid percent-encoding".into())
            })?;
            let lo = hex_nibble(bytes[i + 2]).ok_or_else(|| {
                ConfigError("config: socks5 provider url has invalid percent-encoding".into())
            })?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out)
        .map_err(|_| ConfigError("config: socks5 provider credentials must be valid UTF-8".into()))
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn resolve_path(base_dir: &Path, path: &str) -> String {
    if path.is_empty() {
        return String::new();
    }
    let p = Path::new(path);
    if p.is_absolute() {
        return path.to_string();
    }
    base_dir.join(p).display().to_string()
}

fn read_secret(path: &Path) -> Result<String, ConfigError> {
    let raw = fs::read_to_string(path)
        .map_err(|e| ConfigError(format!("config: read secret {}: {e}", path.display())))?;
    Ok(raw.trim().to_string())
}

fn de_duration<'de, D>(deserializer: D) -> Result<Duration, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum DurVal {
        Str(String),
        Int(u64),
    }
    match DurVal::deserialize(deserializer)? {
        DurVal::Str(s) => parse_go_duration(&s).map_err(serde::de::Error::custom),
        DurVal::Int(n) => Ok(Duration::from_nanos(n)),
    }
}

fn default_mullvad_url() -> String {
    "https://api.mullvad.net/www/relays/wireguard/".to_string()
}
fn default_relay_cache() -> String {
    "relays.json".to_string()
}
fn default_entry_auto() -> usize {
    2
}
fn default_socks5_listen() -> String {
    "127.0.0.1:1080".to_string()
}
fn default_http_listen() -> String {
    "127.0.0.1:3128".to_string()
}
fn default_control_listen() -> String {
    "127.0.0.1:8080".to_string()
}
fn default_allowed_clients() -> Vec<String> {
    vec!["127.0.0.1/32".to_string(), "::1/128".to_string()]
}
fn default_state_dir() -> String {
    "/var/lib/global-egress".to_string()
}
fn default_log_level() -> String {
    "info".to_string()
}
fn default_log_format() -> String {
    "text".to_string()
}
fn default_ip_check_url() -> String {
    "https://am.i.mullvad.net/ip".to_string()
}
fn default_max_active() -> usize {
    25
}
fn default_max_conns_per_exit() -> usize {
    8
}
fn default_max_concurrent_conns() -> usize {
    256
}
fn default_10k() -> usize {
    10_000
}
fn default_preferred_max() -> usize {
    8
}
fn default_dial_attempts() -> usize {
    3
}
fn default_new_tunnels_per_window() -> usize {
    120
}
fn default_ip_check_concurrency() -> usize {
    4
}
fn default_12s() -> Duration {
    Duration::from_secs(12)
}
fn default_15s() -> Duration {
    Duration::from_secs(15)
}
fn default_30s() -> Duration {
    Duration::from_secs(30)
}
fn default_5m() -> Duration {
    Duration::from_secs(300)
}
fn default_10m() -> Duration {
    Duration::from_secs(600)
}
fn default_15m() -> Duration {
    Duration::from_secs(900)
}
fn default_30m() -> Duration {
    Duration::from_secs(1800)
}
fn default_6h() -> Duration {
    Duration::from_secs(6 * 3600)
}
fn default_24h() -> Duration {
    Duration::from_secs(24 * 3600)
}
fn default_tor_bootstrap_timeout() -> Duration {
    Duration::from_secs(90)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_tor_and_mullvad_multi_provider_config() {
        let toml = r#"
mode = "relay-socks"
state_dir = "/tmp/ge-state"

[listen]
socks5 = "127.0.0.1:1080"
http = "127.0.0.1:3128"
control = "127.0.0.1:8080"

[[providers]]
id = "tor"
type = "tor"
enabled = true
[providers.tor]
sessions = 4
bootstrap_timeout = "60s"

[[providers]]
id = "mullvad"
type = "mullvad"
enabled = false
[providers.catalog]
path = "/tmp/wg"
[providers.relays]
url = "https://api.mullvad.net/www/relays/wireguard/"
cache = "relays.json"
refresh = "24h"
[providers.entries]
auto = 2
"#;
        let cfg = Config::parse_str(toml, Path::new("/tmp")).unwrap();
        assert_eq!(cfg.providers.len(), 2);
        let tor = &cfg.providers[0];
        assert_eq!(tor.provider_type, ProviderType::Tor);
        let caps = tor.capabilities();
        assert!(caps.zero_credential);
        assert!(caps.sticky_session);
        assert!(caps.strict_unique_ip); // sessions=4 -> persistent isolated handles
        assert!(!caps.rotating_exit);
    }

    #[test]
    fn rejects_unknown_toml_fields() {
        let toml = r#"
unknown_knob = true
[[providers]]
id = "tor"
type = "tor"
enabled = true
"#;
        assert!(Config::parse_str(toml, Path::new("/tmp")).is_err());
    }

    #[test]
    fn percent_decodes_socks5_credentials_and_rejects_port_zero() {
        let toml = r#"
[[providers]]
id = "upstream"
type = "socks5"
enabled = true
[providers.socks5]
url = "socks5h://user+tag%40example.com:p%3As%2Fw%25d%201@proxy.example.com:1080"
country = "us"
sessions = 2
"#;
        let cfg = Config::parse_str(toml, Path::new("/tmp")).unwrap();
        let s5 = cfg.providers[0].socks5.as_ref().unwrap();
        assert_eq!(s5.username, "user+tag@example.com");
        assert_eq!(s5.password, "p:s/w%d 1");
        assert_eq!(s5.host_port, "proxy.example.com:1080");

        let bad_port = r#"
[[providers]]
id = "upstream"
type = "socks5"
enabled = true
[providers.socks5]
url = "socks5://user:pass@proxy.example.com:0"
"#;
        assert!(Config::parse_str(bad_port, Path::new("/tmp")).is_err());

        let bad_escape = r#"
[[providers]]
id = "upstream"
type = "socks5"
enabled = true
[providers.socks5]
url = "socks5://user%ZZ:pass@proxy.example.com:1080"
"#;
        assert!(Config::parse_str(bad_escape, Path::new("/tmp")).is_err());
    }

    #[test]
    fn wireguard_mode_mullvad_allows_omitting_relays_and_entries() {
        let wg_toml = r#"
mode = "wireguard"
[[providers]]
id = "mullvad"
type = "mullvad"
enabled = true
[providers.catalog]
path = "/tmp/wg"
"#;
        let cfg = Config::parse_str(wg_toml, Path::new("/tmp")).unwrap();
        assert_eq!(cfg.mode, Mode::Wireguard);
        assert_eq!(cfg.providers.len(), 1);
        assert_eq!(cfg.providers[0].provider_type, ProviderType::Mullvad);
        let m = cfg.providers[0].mullvad.as_ref().unwrap();
        assert_eq!(m.catalog.path, "/tmp/wg");

        // In relay-socks mode, relays and entries remain required.
        let rs_toml = r#"
mode = "relay-socks"
[[providers]]
id = "mullvad"
type = "mullvad"
enabled = true
[providers.catalog]
path = "/tmp/wg"
"#;
        assert!(Config::parse_str(rs_toml, Path::new("/tmp")).is_err());
    }
}
