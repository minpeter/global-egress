//! Multi-provider egress pool engine: slot selection, capacity/budget control,
//! sticky sessions, unique-IP batches with oldest-burn recycling, per-target
//! health cooldowns + preferred rings, shared WireGuard entry tunnels,
//! embedded Tor dispatch, inventory persistence, and Prometheus metrics.

pub mod entry;
pub mod inventory;
pub mod metrics;
pub mod spec;

use crate::catalog::{Bundle, Slot};
use crate::config::ProviderCapabilities;
use crate::policy::Policy;
use crate::pool::entry::{ENTRY_FAILURE_THRESHOLD, EntryInfo, EntryState};
use crate::pool::inventory::{
    CountryAcquisition, InventoryFile, InventoryHealth, InventoryIp, InventoryPreferred,
    ProbeResult, ProviderInfo, SlotFilter, SlotInfo, SlotInfoRef, Stats, fetch_public_ip,
};
use crate::pool::metrics::{
    CountryFallbackMetric, CountryMetric, EntryFailureMetric, EntryFailureReason, EntryHealth,
    EntryStateMetric, MetricsSnapshot, MetricsState, PayloadMetric, REQUEST_DURATION_BUCKETS,
    RequestDurationMetric, RequestMetric, RequestObservation, RequestResult, RequestTimeoutMetric,
    TUNNEL_DURATION_BUCKETS, TunnelDurationMetric, TunnelMetric, TunnelResult, TunnelRole,
    is_country_code, normalize_metric_label,
};
use crate::pool::spec::{DialFuture, DialedConn, Dialer, Kind, Spec, specs_from_bundle};
use crate::socksdial::{self, SocksAuth, SocksDialError};
use crate::tor::TorBackend;
use crate::wgtunnel::Tunnel;
use chrono::{DateTime, Utc};
use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::io::{self, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use thiserror::Error;
use tokio::net::TcpStream;
use tokio::sync::{Notify, watch};
use tokio::task::JoinSet;

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

/// Structured pool acquisition and control errors.
#[derive(Debug, Error)]
pub enum PoolError {
    #[error("pool: no slot matches policy")]
    NoCandidate,
    #[error("pool: all matching slots are temporarily disabled or cooling down")]
    Exhausted,
    #[error("pool: max_active open tunnels reached and all are in use")]
    Capacity,
    #[error("pool: new tunnel open budget exhausted")]
    TunnelBudget,
    #[error("pool: exit capacity busy")]
    Busy,
    #[error("pool: unique-IP batch exhausted all known matching exits")]
    BatchFull,
    #[error("pool: policy: {0}")]
    Policy(String),
    #[error("pool: sticky session table full")]
    SessionFull,
    #[error("pool: reported slot/ip does not match current known identity")]
    IdentityMismatch,
    #[error("pool: slot or session not found")]
    NotFound,
    #[error("pool: invalid input: {0}")]
    InvalidInput(String),
    #[error("pool: closed")]
    Closed,
    #[error("pool: {0}")]
    Upstream(String),
}

impl PoolError {
    pub fn is_busy_like(&self) -> bool {
        matches!(
            self,
            PoolError::Busy
                | PoolError::Capacity
                | PoolError::TunnelBudget
                | PoolError::SessionFull
        )
    }
}

/// Optional test hook allowing offline unit tests to intercept dialer creation.
pub type DialerFactory = Arc<dyn Fn(&Spec) -> io::Result<Arc<dyn Dialer>> + Send + Sync>;

/// Optional test hook allowing offline unit tests to intercept entry tunnel creation.
pub type EntryDialerFactory = Arc<dyn Fn(&Slot) -> io::Result<Arc<dyn Dialer>> + Send + Sync>;

/// Pool runtime configuration.
#[derive(Clone)]
pub struct PoolOptions {
    pub max_active: usize,
    pub idle_ttl: Duration,
    pub handshake_timeout: Duration,
    pub failure_threshold: usize,
    pub failure_cooldown: Duration,
    pub session_ttl: Duration,
    pub max_session_ttl: Duration,
    pub max_sessions: usize,
    pub batch_ttl: Duration,
    pub max_batch_ttl: Duration,
    pub max_batches: usize,
    pub default_report_cooldown: Duration,
    pub max_report_cooldown: Duration,
    pub preferred_ttl: Duration,
    pub max_preferred_per_target: usize,
    pub ip_check_url: String,
    pub ip_check_timeout: Duration,
    pub ip_refresh_interval: Duration,
    pub ip_check_concurrency: usize,
    pub max_conns_per_exit: usize,
    pub max_concurrent_conns: usize,
    pub new_tunnel_budget: usize,
    pub new_tunnel_window: Duration,
    pub entry_explore_rate: f64,
    pub rng_seed: Option<u64>,
    pub dialer_factory: Option<DialerFactory>,
    pub entry_dialer_factory: Option<EntryDialerFactory>,
}

impl Default for PoolOptions {
    fn default() -> Self {
        Self {
            max_active: 128,
            idle_ttl: Duration::from_secs(10 * 60),
            handshake_timeout: Duration::from_secs(8),
            failure_threshold: 3,
            failure_cooldown: Duration::from_secs(60),
            session_ttl: Duration::from_secs(30 * 60),
            max_session_ttl: Duration::from_secs(24 * 60 * 60),
            max_sessions: 10_000,
            batch_ttl: Duration::from_secs(30 * 60),
            max_batch_ttl: Duration::from_secs(24 * 60 * 60),
            max_batches: 4_096,
            default_report_cooldown: Duration::from_secs(10 * 60),
            max_report_cooldown: Duration::from_secs(24 * 60 * 60),
            preferred_ttl: Duration::from_secs(30 * 60),
            max_preferred_per_target: 16,
            ip_check_url: "https://am.i.mullvad.net/ip".into(),
            ip_check_timeout: Duration::from_secs(8),
            ip_refresh_interval: Duration::ZERO,
            ip_check_concurrency: 4,
            max_conns_per_exit: 0,
            max_concurrent_conns: 0,
            new_tunnel_budget: 0,
            new_tunnel_window: Duration::from_secs(60),
            entry_explore_rate: 0.05,
            rng_seed: None,
            dialer_factory: None,
            entry_dialer_factory: None,
        }
    }
}

/// Summary of one atomic entry tunnel membership reconciliation.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EntryReconcileResult {
    pub added: usize,
    pub removed: usize,
    pub retained: usize,
}

/// Summary of one atomic relay-socks slot membership reconciliation.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RelayReconcileResult {
    pub added: usize,
    pub removed: usize,
    pub retained: usize,
}

/// Summary of one background IP refresh sweep.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct IpRefreshSummary {
    pub candidates: usize,
    pub probed: usize,
    pub succeeded: usize,
    pub failed: usize,
    pub cancelled: bool,
    pub elapsed: Duration,
}

/// Returns the cached-IP age at which a slot becomes due for proactive
/// background refresh (`ip_refresh_interval / 2`), well ahead of the strict
/// `ip_refresh_interval` cutoff enforced for `uniq=` / `not=`.
pub fn ip_refresh_due_age(ip_refresh_interval: Duration) -> Duration {
    ip_refresh_interval / 2
}

/// Returns how frequently the background IP refresh loop scans for stale or
/// missing slot IPs (`clamp(ip_refresh_interval / 4, 1m..30m)`, scaling down
/// gracefully for sub-2m custom/test intervals).
pub fn ip_refresh_check_interval(ip_refresh_interval: Duration) -> Duration {
    let quarter = ip_refresh_interval / 4;
    let min_tick = Duration::from_secs(60);
    let max_tick = Duration::from_secs(30 * 60);
    if ip_refresh_interval < min_tick * 2 {
        quarter.max(Duration::from_millis(10))
    } else {
        quarter.clamp(min_tick, max_tick)
    }
}

const IP_REFRESH_PERSIST_BATCH: usize = 25;
const PICK_EXPIRE_MIN_INTERVAL: Duration = Duration::from_secs(1);
/// Upper bound on internal WireGuard-entry -> relay SOCKS5 TCP connect so a
/// blackholed entry tunnel fails over rapidly instead of stalling for the full
/// destination dial timeout.
const RELAY_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// In-tunnel DNS cache TTL for Mullvad relay SOCKS5 hostnames (`*.relays.mullvad.net`).
/// Relay internal mesh IPs are long-lived, and failed TCP connects immediately
/// invalidate the cached entry in `Tunnel::dial_tcp_measured`.
const RELAY_DNS_CACHE_TTL: Duration = Duration::from_secs(60 * 60);

/// Feedback input for `POST /v1/report`.
#[derive(Debug, Clone, Default)]
pub struct ReportInput {
    pub slot: String,
    pub public_ip: Option<IpAddr>,
    pub session: String,
    pub target: String,
    pub status: String,
    pub cooldown: Option<Duration>,
    pub reason: String,
    pub rotate_session: bool,
}

/// Outcome of `Pool::report`.
#[derive(Debug, Clone, Serialize)]
pub struct ReportResult {
    #[serde(skip_serializing_if = "String::is_empty")]
    pub slot: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub public_ip: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub target: String,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cooldown_until: Option<DateTime<Utc>>,
    pub session_rotated: bool,
    pub affected_slots: usize,
}

/// Feedback input for `POST /v1/prefer`.
#[derive(Debug, Clone, Default)]
pub struct PreferInput {
    pub slot: String,
    pub public_ip: Option<IpAddr>,
    pub session: String,
    pub target: String,
    pub ttl: Option<Duration>,
}

/// Outcome of `Pool::prefer`.
#[derive(Debug, Clone, Serialize)]
pub struct PreferResult {
    pub slot: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub public_ip: String,
    pub target: String,
    pub expires_at: DateTime<Utc>,
    pub preferred_count: usize,
}

/// Snapshot of one sticky session (`GET /v1/sessions/{name}`).
#[derive(Debug, Clone, Serialize)]
pub struct SessionInfo {
    pub name: String,
    pub slot: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub provider: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub country: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub city: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub public_ip: String,
    pub open: bool,
    pub expires_at: DateTime<Utc>,
}

/// Active lease on a chosen egress slot.
///
/// Automatically releases capacity counters on `Drop` if [`Lease::release`] was
/// not called explicitly.
pub struct Lease {
    pool: Pool,
    pub slot: Spec,
    pub entry_id: String,
    pub selected_country: String,
    pub public_ip: Option<IpAddr>,
    pub session: String,
    pub policy: String,
    pub chained: bool,
    dialer: Arc<dyn Dialer>,
    released: AtomicBool,
}

impl Lease {
    /// Opens an outbound TCP stream to `host:port` through the leased egress slot.
    pub async fn dial(&self, host: &str, port: u16, timeout: Duration) -> io::Result<DialedConn> {
        self.dialer.dial(host, port, timeout).await
    }

    /// Explicitly releases the lease (idempotent; also invoked automatically on drop).
    pub fn release(&self) {
        if self.released.swap(true, Ordering::AcqRel) {
            return;
        }
        let mut st = self.pool.inner.state.lock().unwrap();
        if let Some(slot) = st.slot_by_id_mut(&self.slot.id) {
            slot.leases = slot.leases.saturating_sub(1);
            slot.last_used = Instant::now();
        }
        st.active_leases = st.active_leases.saturating_sub(1);
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        self.release();
    }
}

struct SlotState {
    spec: Spec,
    tunnel: Option<Arc<Tunnel>>,
    opening: Option<Arc<Notify>>,
    leases: usize,
    last_used: Instant,
    public_ip: Option<IpAddr>,
    ip_checked_at: Option<DateTime<Utc>>,
    failures: usize,
    last_error: String,
    disabled_until: Option<Instant>,
    disabled_until_wall: Option<DateTime<Utc>>,
    cooldowns: HashMap<String, Instant>,
    cooldowns_wall: HashMap<String, DateTime<Utc>>,
    bytes_sent: u64,
    bytes_received: u64,
}

impl SlotState {
    fn new(spec: Spec) -> Self {
        Self {
            spec,
            tunnel: None,
            opening: None,
            leases: 0,
            last_used: Instant::now(),
            public_ip: None,
            ip_checked_at: None,
            failures: 0,
            last_error: String::new(),
            disabled_until: None,
            disabled_until_wall: None,
            cooldowns: HashMap::new(),
            cooldowns_wall: HashMap::new(),
            bytes_sent: 0,
            bytes_received: 0,
        }
    }

    fn is_open(&self) -> bool {
        self.tunnel.is_some()
    }

    fn ready(&self) -> bool {
        self.spec.kind != Kind::WireGuard || self.is_open()
    }

    fn cooling_down(&self, target: &str, now: Instant) -> bool {
        if target.is_empty() {
            return false;
        }
        self.cooldowns.get(target).is_some_and(|&until| now < until)
    }

    fn prune_cooldowns(&mut self, now: Instant) {
        let expired: Vec<String> = self
            .cooldowns
            .iter()
            .filter(|&(_, &until)| now >= until)
            .map(|(k, _)| k.clone())
            .collect();
        for k in expired {
            self.cooldowns.remove(&k);
            self.cooldowns_wall.remove(&k);
        }
        if self.disabled_until.is_some_and(|u| now >= u) {
            self.disabled_until = None;
            self.disabled_until_wall = None;
        }
    }
}

struct SessionBinding {
    slot_id: String,
    expires_at: Instant,
    expires_at_wall: DateTime<Utc>,
    tor_session_key: Option<String>,
}

struct PreferredExit {
    slot_id: String,
    public_ip: Option<IpAddr>,
    expires_at: Instant,
    expires_at_wall: DateTime<Utc>,
}

#[derive(Default)]
struct PreferredSet {
    items: Vec<PreferredExit>,
}

impl PreferredSet {
    fn remember(
        &mut self,
        slot_id: String,
        public_ip: Option<IpAddr>,
        until: Instant,
        until_wall: DateTime<Utc>,
        max: usize,
    ) {
        self.items.retain(|it| {
            it.slot_id != slot_id && !(public_ip.is_some() && it.public_ip == public_ip)
        });
        self.items.push(PreferredExit {
            slot_id,
            public_ip,
            expires_at: until,
            expires_at_wall: until_wall,
        });
        if max > 0 && self.items.len() > max {
            let drop_n = self.items.len() - max;
            self.items.drain(..drop_n);
        }
    }

    fn remove_ip(&mut self, ip: IpAddr) {
        self.items.retain(|it| it.public_ip != Some(ip));
    }

    fn remove_slot(&mut self, slot_id: &str) {
        self.items.retain(|it| it.slot_id != slot_id);
    }

    fn rotate_to_tail(&mut self, slot_id: &str) {
        if let Some(pos) = self.items.iter().position(|it| it.slot_id == slot_id) {
            let item = self.items.remove(pos);
            self.items.push(item);
        }
    }

    fn prune(&mut self, now: Instant) {
        self.items.retain(|it| now < it.expires_at);
    }
}

struct BatchState {
    generation: u64,
    expires_at: Instant,
    used_ips: HashSet<IpAddr>,
    ip_used_at: HashMap<IpAddr, Instant>,
    used_slots: HashMap<String, Option<IpAddr>>,
}

impl BatchState {
    fn new(generation: u64, expires_at: Instant) -> Self {
        Self {
            generation,
            expires_at,
            used_ips: HashSet::new(),
            ip_used_at: HashMap::new(),
            used_slots: HashMap::new(),
        }
    }

    fn reserve(&mut self, slot_id: &str, ip: Option<IpAddr>, now: Instant) {
        self.used_slots.insert(slot_id.to_string(), ip);
        if let Some(addr) = ip {
            self.used_ips.insert(addr);
            self.ip_used_at.insert(addr, now);
        }
    }

    fn release_slot(&mut self, slot_id: &str) {
        if let Some(ip) = self.used_slots.remove(slot_id)
            && let Some(addr) = ip
        {
            let still_used = self.used_slots.values().any(|v| *v == Some(addr));
            if !still_used {
                self.used_ips.remove(&addr);
                self.ip_used_at.remove(&addr);
            }
        }
    }

    fn has_used(&self, slot_id: &str, ip: Option<IpAddr>) -> bool {
        if self.used_slots.contains_key(slot_id) {
            return true;
        }
        ip.is_some_and(|addr| self.used_ips.contains(&addr))
    }
}

struct BatchReservation {
    name: String,
    generation: u64,
    slot_id: String,
    created_batch: bool,
    previous_ip_used_at: Option<(IpAddr, Instant)>,
}

struct AcquisitionReservation {
    slot_id: String,
    pending_session: Option<String>,
    batch: Option<BatchReservation>,
}

struct PoolState {
    slots: Vec<SlotState>,
    order: Vec<usize>,
    by_id: HashMap<String, usize>,
    entries: Vec<EntryState>,
    sessions: HashMap<String, SessionBinding>,
    pending_sessions: HashMap<String, String>,
    batches: HashMap<String, BatchState>,
    next_batch_gen: u64,
    ip_cooldowns: HashMap<String, HashMap<IpAddr, Instant>>,
    ip_cooldowns_wall: HashMap<String, HashMap<IpAddr, DateTime<Utc>>>,
    preferred: HashMap<String, PreferredSet>,
    active_leases: usize,
    pending_tunnel_opens: usize,
    probe_tunnels: usize,
    tunnel_opens_window: VecDeque<Instant>,
    acquisitions: u64,
    rotations: u64,
    reports: u64,
    failures: u64,
    refused_busy: u64,
    last_expire: Option<Instant>,
    country_acquisitions: BTreeMap<String, u64>,
    metrics: MetricsState,
    rng: StdRng,
    closing: bool,
}

impl PoolState {
    #[inline]
    fn slot_index(&self, id: &str) -> Option<usize> {
        self.by_id.get(id).copied()
    }

    #[inline]
    fn slot_by_id(&self, id: &str) -> Option<&SlotState> {
        self.by_id.get(id).map(|&idx| &self.slots[idx])
    }

    #[inline]
    fn slot_by_id_mut(&mut self, id: &str) -> Option<&mut SlotState> {
        self.by_id.get(id).copied().map(|idx| &mut self.slots[idx])
    }
}

struct PoolInner {
    opts: PoolOptions,
    state: Mutex<PoolState>,
}

/// Thread-safe, cheaply cloneable handle to the rotating egress pool.
#[derive(Clone)]
pub struct Pool {
    inner: Arc<PoolInner>,
}

impl Pool {
    /// Creates a WireGuard-only pool from a parsed bundle.
    pub fn new(bundle: &Bundle, opts: PoolOptions) -> Result<Self, PoolError> {
        let specs = specs_from_bundle(bundle, "mullvad");
        Self::new_with_specs(specs, Vec::new(), opts)
    }

    /// Creates a multi-provider pool from explicit [`Spec`] items and optional
    /// shared WireGuard entry tunnels for `Kind::RelaySocks` slots.
    pub fn new_with_specs(
        specs: Vec<Spec>,
        entries: Vec<Slot>,
        opts: PoolOptions,
    ) -> Result<Self, PoolError> {
        if specs.is_empty() {
            return Err(PoolError::InvalidInput(
                "pool requires at least one slot".into(),
            ));
        }
        let mut slots = Vec::with_capacity(specs.len());
        let mut seen = HashSet::with_capacity(specs.len());
        let mut has_relay = false;
        for spec in specs {
            if spec.id.is_empty() {
                return Err(PoolError::InvalidInput("slot id cannot be empty".into()));
            }
            if !seen.insert(spec.id.clone()) {
                return Err(PoolError::InvalidInput(format!(
                    "duplicate slot id {:?}",
                    spec.id
                )));
            }
            if spec.kind == Kind::RelaySocks {
                has_relay = true;
            }
            slots.push(SlotState::new(spec));
        }
        if has_relay && entries.is_empty() {
            return Err(PoolError::InvalidInput(
                "relay-socks slots require at least one entry tunnel".into(),
            ));
        }
        slots.sort_by(|a, b| a.spec.id.cmp(&b.spec.id));
        let mut by_id = HashMap::with_capacity(slots.len());
        let mut order = Vec::with_capacity(slots.len());
        for (idx, slot) in slots.iter().enumerate() {
            by_id.insert(slot.spec.id.clone(), idx);
            order.push(idx);
        }

        let rng = match opts.rng_seed {
            Some(seed) => StdRng::seed_from_u64(seed),
            None => rand::make_rng(),
        };

        let entry_states = entries.into_iter().map(EntryState::new).collect();
        let inner = Arc::new(PoolInner {
            opts,
            state: Mutex::new(PoolState {
                slots,
                order,
                by_id,
                entries: entry_states,
                sessions: HashMap::new(),
                pending_sessions: HashMap::new(),
                batches: HashMap::new(),
                next_batch_gen: 1,
                ip_cooldowns: HashMap::new(),
                ip_cooldowns_wall: HashMap::new(),
                preferred: HashMap::new(),
                active_leases: 0,
                pending_tunnel_opens: 0,
                probe_tunnels: 0,
                tunnel_opens_window: VecDeque::new(),
                acquisitions: 0,
                rotations: 0,
                reports: 0,
                failures: 0,
                refused_busy: 0,
                last_expire: None,
                country_acquisitions: BTreeMap::new(),
                metrics: MetricsState::default(),
                rng,
                closing: false,
            }),
        });
        Ok(Self { inner })
    }

    pub fn len(&self) -> usize {
        self.inner.state.lock().unwrap().slots.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Acquires a ready egress [`Lease`] matching `pol` for `target`.
    pub async fn acquire(&self, pol: &Policy, target: &str) -> Result<Lease, PoolError> {
        self.acquire_avoiding_entries(pol, target, &HashSet::new())
            .await
    }

    /// Acquires a ready egress [`Lease`] matching `pol` for `target`, steering
    /// `Kind::RelaySocks` entry tunnel selection away from `avoid_entries` when
    /// alternate healthy entry tunnels are available.
    pub(crate) async fn acquire_avoiding_entries(
        &self,
        pol: &Policy,
        target: &str,
        avoid_entries: &HashSet<String>,
    ) -> Result<Lease, PoolError> {
        let health_target = if !pol.health_scope.is_empty() {
            pol.health_scope.trim().to_ascii_lowercase()
        } else {
            target.trim().to_ascii_lowercase()
        };
        let (spec, reservation, public_ip, selected_country, tor_session_key) =
            self.pick(pol, &health_target)?;
        // Roll back the reservation automatically if this future is cancelled
        // (e.g. client disconnect or caller timeout) while awaiting dialer setup.
        let mut res_guard = AcquisitionReservationGuard {
            pool: self.clone(),
            reservation: Some(reservation),
        };

        let dial_res = self
            .ensure_dialer(
                &spec,
                pol,
                &selected_country,
                tor_session_key.as_deref(),
                avoid_entries,
            )
            .await;

        match dial_res {
            Ok((dialer, entry_id)) => {
                let policy_str = pol.to_string();
                let mut st = self.inner.state.lock().unwrap();
                let reservation = res_guard.take();
                self.commit_acquisition_locked(&mut st, &reservation, pol, tor_session_key);
                let chained = spec.kind.is_chained();
                Ok(Lease {
                    pool: self.clone(),
                    slot: spec,
                    entry_id,
                    selected_country,
                    public_ip,
                    session: pol.session.clone(),
                    policy: policy_str,
                    chained,
                    dialer,
                    released: AtomicBool::new(false),
                })
            }
            Err(err) => {
                drop(res_guard);
                Err(err)
            }
        }
    }

    /// Reports whether a pinned `slot=` `Kind::RelaySocks` slot is still healthy
    /// and another healthy entry tunnel outside `avoid_entries` is available to
    /// retry through.
    pub(crate) fn can_retry_pinned_slot_entry(
        &self,
        slot_id: &str,
        pol: &Policy,
        target: &str,
        avoid_entries: &HashSet<String>,
    ) -> bool {
        let health_target = if !pol.health_scope.is_empty() {
            pol.health_scope.trim().to_ascii_lowercase()
        } else {
            target.trim().to_ascii_lowercase()
        };
        let now = Instant::now();
        let st = self.inner.state.lock().unwrap();
        let slot_healthy = st.slot_by_id(slot_id).is_some_and(|slot| {
            slot.spec.kind == Kind::RelaySocks
                && self.slot_healthy_locked(&st, slot, pol, &health_target, now)
        });
        if !slot_healthy {
            return false;
        }
        st.entries.iter().any(|e| {
            e.disabled_until.is_none_or(|u| now >= u) && !avoid_entries.contains(&e.spec.id)
        })
    }

    /// Reports whether `session` is still live and bound to `slot_id` with that
    /// slot still healthy and matching `pol` for `target`.
    ///
    /// Used by proxy dial retry logic to avoid hammering the identical healthy
    /// sticky slot repeatedly on a destination refusal or connect timeout.
    pub(crate) fn session_still_bound_to(
        &self,
        session: &str,
        slot_id: &str,
        pol: &Policy,
        target: &str,
    ) -> bool {
        if session.is_empty() || slot_id.is_empty() {
            return false;
        }
        let health_target = if !pol.health_scope.is_empty() {
            pol.health_scope.trim().to_ascii_lowercase()
        } else {
            target.trim().to_ascii_lowercase()
        };
        let now = Instant::now();
        let wall_now = Utc::now();
        let st = self.inner.state.lock().unwrap();
        let Some(binding) = st.sessions.get(session) else {
            return false;
        };
        if now >= binding.expires_at || binding.slot_id != slot_id {
            return false;
        }
        st.slot_by_id(slot_id).is_some_and(|slot| {
            self.slot_matches_filters(slot, pol, wall_now)
                && self.slot_healthy_locked(&st, slot, pol, &health_target, now)
        })
    }

    #[allow(clippy::type_complexity)]
    fn pick(
        &self,
        pol: &Policy,
        target: &str,
    ) -> Result<
        (
            Spec,
            AcquisitionReservation,
            Option<IpAddr>,
            String,
            Option<String>,
        ),
        PoolError,
    > {
        let now = Instant::now();
        let wall_now = Utc::now();
        let mut st = self.inner.state.lock().unwrap();
        if st.closing {
            return Err(PoolError::Closed);
        }
        if !self.inner.opts.max_session_ttl.is_zero() && pol.ttl > self.inner.opts.max_session_ttl {
            return Err(PoolError::Policy(format!(
                "session ttl {} exceeds maximum {}",
                crate::policy::format_go_duration(pol.ttl),
                crate::policy::format_go_duration(self.inner.opts.max_session_ttl),
            )));
        }
        if !self.inner.opts.max_batch_ttl.is_zero() && pol.batch_ttl > self.inner.opts.max_batch_ttl
        {
            return Err(PoolError::Policy(format!(
                "batch ttl {} exceeds maximum {}",
                crate::policy::format_go_duration(pol.batch_ttl),
                crate::policy::format_go_duration(self.inner.opts.max_batch_ttl),
            )));
        }
        if st
            .last_expire
            .is_none_or(|prev| now.duration_since(prev) >= PICK_EXPIRE_MIN_INTERVAL)
        {
            self.expire_locked(&mut st, now);
        }

        // 1. Existing sticky session?
        if !pol.session.is_empty()
            && let Some(sess) = st.sessions.get(&pol.session)
            && now < sess.expires_at
        {
            let sid_idx = st.slot_index(&sess.slot_id);
            let tor_key = sess.tor_session_key.clone();
            let valid_and_healthy = sid_idx.is_some_and(|idx| {
                let slot = &st.slots[idx];
                self.slot_matches_filters(slot, pol, wall_now)
                    && slot.disabled_until.is_none_or(|u| now >= u)
                    && !slot.cooling_down(target, now)
                    && !slot
                        .public_ip
                        .filter(|_| !slot.spec.rotating)
                        .is_some_and(|ip| ip_cooling_down_locked(&st, target, ip, now))
            });
            if let Some(idx) = sid_idx.filter(|_| valid_and_healthy) {
                // Verify per-exit & global capacity before reserving.
                self.check_capacity_locked(&mut st, idx)?;
                let (spec, public_ip, selected_cc, needs_wg) = {
                    let slot = &st.slots[idx];
                    let cc = effective_country(&slot.spec, pol, None);
                    let ip = (!slot.spec.rotating).then_some(slot.public_ip).flatten();
                    let needs_wg = slot.spec.kind == Kind::WireGuard && !slot.is_open();
                    (slot.spec.clone(), ip, cc, needs_wg)
                };
                if needs_wg {
                    self.ensure_open_slot_capacity_locked(&mut st, now)?;
                }
                let reservation = self.reserve_acquisition_locked(&mut st, idx, pol, None, now)?;
                return Ok((spec, reservation, public_ip, selected_cc, tor_key));
            }
            // Session expired or slot unhealthy/no longer matches policy -> drop and pick fresh.
            if let Some(removed) = st.sessions.remove(&pol.session) {
                evict_dynamic_tor_session(&st.slots, &st.by_id, &removed);
            }
        }

        // 2. Explicit slot override (`slot=...`)
        if !pol.slot.is_empty() {
            let Some(idx) = st.slot_index(&pol.slot) else {
                return Err(PoolError::NoCandidate);
            };
            let slot = &st.slots[idx];
            if !self.slot_matches_filters(slot, pol, wall_now) {
                return Err(PoolError::NoCandidate);
            }
            if !self.slot_available_locked(&st, slot, pol, target, now, true) {
                return Err(PoolError::Exhausted);
            }
            let needs_wg = slot.spec.kind == Kind::WireGuard && !slot.is_open();
            let spec = slot.spec.clone();
            let public_ip = (!slot.spec.rotating).then_some(slot.public_ip).flatten();
            self.check_capacity_locked(&mut st, idx)?;
            if needs_wg {
                self.ensure_open_slot_capacity_locked(&mut st, now)?;
            }
            let selected_cc = effective_country(&spec, pol, None);
            let tor_key = compute_tor_session_key(&spec, pol);
            let reservation = self.reserve_acquisition_locked(&mut st, idx, pol, None, now)?;
            return Ok((spec, reservation, public_ip, selected_cc, tor_key));
        }

        // 3. Target preferred ring (when target/health_scope is non-empty and not `uniq=` or brand-new `sess=`)
        if !target.is_empty()
            && pol.unique_batch.is_empty()
            && pol.session.is_empty()
            && let Some(pref_idx) = self.pick_preferred_locked(&mut st, pol, target, now, wall_now)
            && self.is_under_capacity_locked(&st, pref_idx)
        {
            let needs_wg =
                st.slots[pref_idx].spec.kind == Kind::WireGuard && !st.slots[pref_idx].is_open();
            if !needs_wg || self.ensure_open_slot_capacity_locked(&mut st, now).is_ok() {
                let pick_idx = if pol.countries.len() > 1 {
                    Some(st.rng.random_range(0..pol.countries.len()))
                } else {
                    None
                };
                let slot = &st.slots[pref_idx];
                let spec = slot.spec.clone();
                let public_ip = (!slot.spec.rotating).then_some(slot.public_ip).flatten();
                let selected_cc = effective_country(&spec, pol, pick_idx);
                let tor_key = compute_tor_session_key(&spec, pol);
                let reservation =
                    self.reserve_acquisition_locked(&mut st, pref_idx, pol, None, now)?;
                if let Some(pset) = st.preferred.get_mut(target) {
                    pset.rotate_to_tail(&spec.id);
                }
                return Ok((spec, reservation, public_ip, selected_cc, tor_key));
            }
        }

        // 4. General candidate scan (dense Vec iteration, zero HashMap lookups)
        let mut matched_any = false;
        let mut matched_healthy = false;
        let mut ready_candidates: Vec<usize> = Vec::new();
        let mut cold_candidates: Vec<usize> = Vec::new();
        let mut batch_blocked_any = false;

        let active_batch = (!pol.unique_batch.is_empty())
            .then(|| {
                st.batches
                    .get(&pol.unique_batch)
                    .filter(|b| now < b.expires_at)
            })
            .flatten();

        for &idx in &st.order {
            let slot = &st.slots[idx];
            if !self.slot_matches_filters(slot, pol, wall_now) {
                continue;
            }
            matched_any = true;

            if !self.slot_healthy_locked(&st, slot, pol, target, now) {
                continue;
            }
            matched_healthy = true;

            if let Some(batch) = active_batch
                && batch.has_used(&slot.spec.id, slot.public_ip)
            {
                batch_blocked_any = true;
                continue;
            }

            if self.slot_under_cap(slot) {
                if slot.ready() {
                    ready_candidates.push(idx);
                } else {
                    cold_candidates.push(idx);
                }
            }
        }

        // 5. Unique-IP batch recycling (`brecycle=1`) if batch exhausted all matching exits.
        if ready_candidates.is_empty()
            && cold_candidates.is_empty()
            && batch_blocked_any
            && pol.recycle_batch
            && !pol.unique_batch.is_empty()
            && let Some((recycled_idx, prev_used_at)) =
                self.pick_oldest_batch_recycle_locked(&st, pol, target, now, wall_now)
        {
            if st.slots[recycled_idx].spec.kind == Kind::WireGuard
                && !st.slots[recycled_idx].is_open()
            {
                self.ensure_open_slot_capacity_locked(&mut st, now)?;
            }
            let slot = &st.slots[recycled_idx];
            let spec = slot.spec.clone();
            let public_ip = (!slot.spec.rotating).then_some(slot.public_ip).flatten();
            let selected_cc = effective_country(&spec, pol, None);
            let tor_key = compute_tor_session_key(&spec, pol);
            let reservation =
                self.reserve_acquisition_locked(&mut st, recycled_idx, pol, prev_used_at, now)?;
            return Ok((spec, reservation, public_ip, selected_cc, tor_key));
        }

        if !matched_any {
            return Err(PoolError::NoCandidate);
        }
        if !matched_healthy {
            return Err(PoolError::Exhausted);
        }
        if ready_candidates.is_empty() && cold_candidates.is_empty() {
            if batch_blocked_any {
                return Err(PoolError::BatchFull);
            }
            st.refused_busy += 1;
            return Err(PoolError::Busy);
        }

        // Check global concurrent connection cap once before choosing candidate.
        if self.inner.opts.max_concurrent_conns > 0
            && st.active_leases >= self.inner.opts.max_concurrent_conns
        {
            st.refused_busy += 1;
            return Err(PoolError::Busy);
        }

        // Prefer ready (already-open WG, RelaySocks, DirectSocks, Tor) slots over
        // opening a cold WireGuard tunnel unless no ready candidate exists.
        // Also prefer healthy slots (`failures < failure_threshold`) over
        // previously tripped degraded slots whose `disabled_until` has expired,
        // falling back to degraded slots only when no healthy candidate remains
        // (so recovery still works once a broken relay heals).
        // When binding a brand-new sticky session (`sess=`), prefer candidates
        // with the fewest active sticky sessions (slot and non-rotating public IP)
        // so distinct sticky sessions disperse across distinct slots and IPs.
        let failure_threshold = self.inner.opts.failure_threshold.max(1);
        let has_healthy_ready = ready_candidates
            .iter()
            .any(|&idx| st.slots[idx].failures < failure_threshold);
        let has_healthy_cold = cold_candidates
            .iter()
            .any(|&idx| st.slots[idx].failures < failure_threshold);
        let selected_candidates = if has_healthy_ready {
            filter_non_degraded_candidates(&st, ready_candidates, failure_threshold)
        } else if has_healthy_cold {
            self.ensure_open_slot_capacity_locked(&mut st, now)?;
            filter_non_degraded_candidates(&st, cold_candidates, failure_threshold)
        } else if !ready_candidates.is_empty() {
            ready_candidates
        } else {
            self.ensure_open_slot_capacity_locked(&mut st, now)?;
            cold_candidates
        };
        let mut pool_candidates = if !pol.session.is_empty() {
            filter_least_used_session_candidates(&st, selected_candidates, &pol.session, now)
        } else {
            selected_candidates
        };
        let choice = st.rng.random_range(0..pool_candidates.len());
        let chosen_idx = pool_candidates.swap_remove(choice);

        let pick_idx = if pol.countries.len() > 1 {
            Some(st.rng.random_range(0..pol.countries.len()))
        } else {
            None
        };
        let slot = &st.slots[chosen_idx];
        let spec = slot.spec.clone();
        let public_ip = (!slot.spec.rotating).then_some(slot.public_ip).flatten();
        let selected_cc = effective_country(&spec, pol, pick_idx);
        let tor_key = compute_tor_session_key(&spec, pol);
        let reservation = self.reserve_acquisition_locked(&mut st, chosen_idx, pol, None, now)?;
        Ok((spec, reservation, public_ip, selected_cc, tor_key))
    }

    fn slot_has_fresh_ip(&self, slot: &SlotState, wall_now: DateTime<Utc>) -> bool {
        if slot.spec.rotating || slot.public_ip.is_none() {
            return false;
        }
        let Some(checked_at) = slot.ip_checked_at else {
            return false;
        };
        match (wall_now - checked_at).to_std() {
            Ok(age) => age <= self.inner.opts.ip_refresh_interval,
            // Treat slightly future timestamps (clock skew) as fresh.
            Err(_) => true,
        }
    }

    fn slot_matches_filters(
        &self,
        slot: &SlotState,
        pol: &Policy,
        wall_now: DateTime<Utc>,
    ) -> bool {
        if !pol.provider.is_empty() && !slot.spec.provider.eq_ignore_ascii_case(&pol.provider) {
            return false;
        }
        if !pol.countries.is_empty() {
            let dynamic_tor_country = slot.spec.kind == Kind::Tor
                && slot.spec.country.is_empty()
                && slot.spec.capabilities.country_filter;
            if !dynamic_tor_country
                && !pol
                    .countries
                    .iter()
                    .any(|c| slot.spec.country.eq_ignore_ascii_case(c))
            {
                return false;
            }
        }
        if !pol.cities.is_empty()
            && !pol
                .cities
                .iter()
                .any(|c| slot.spec.city.eq_ignore_ascii_case(c))
        {
            return false;
        }
        if !pol.unique_batch.is_empty() && slot.spec.rotating {
            return false;
        }
        let needs_fresh_ip = !self.inner.opts.ip_refresh_interval.is_zero()
            && (!pol.unique_batch.is_empty() || !pol.exclude_ips.is_empty());
        if needs_fresh_ip && !self.slot_has_fresh_ip(slot, wall_now) {
            return false;
        }
        if !pol.exclude_ips.is_empty()
            && !slot.spec.rotating
            && let Some(ip) = slot.public_ip
            && pol.exclude_ips.contains(&ip)
        {
            return false;
        }
        true
    }

    fn slot_healthy_locked(
        &self,
        st: &PoolState,
        slot: &SlotState,
        _pol: &Policy,
        target: &str,
        now: Instant,
    ) -> bool {
        if slot.disabled_until.is_some_and(|u| now < u) {
            return false;
        }
        if !target.is_empty() {
            if slot.cooling_down(target, now) {
                return false;
            }
            if let Some(ip) = slot.public_ip
                && ip_cooling_down_locked(st, target, ip, now)
            {
                return false;
            }
        }
        true
    }

    fn slot_available_locked(
        &self,
        st: &PoolState,
        slot: &SlotState,
        pol: &Policy,
        target: &str,
        now: Instant,
        check_batch: bool,
    ) -> bool {
        if !self.slot_healthy_locked(st, slot, pol, target, now) {
            return false;
        }
        if check_batch
            && !pol.unique_batch.is_empty()
            && let Some(batch) = st.batches.get(&pol.unique_batch)
            && now < batch.expires_at
            && batch.has_used(&slot.spec.id, slot.public_ip)
        {
            return false;
        }
        true
    }

    #[inline]
    fn slot_under_cap(&self, slot: &SlotState) -> bool {
        self.inner.opts.max_conns_per_exit == 0 || slot.leases < self.inner.opts.max_conns_per_exit
    }

    fn is_under_capacity_locked(&self, st: &PoolState, idx: usize) -> bool {
        if self.inner.opts.max_concurrent_conns > 0
            && st.active_leases >= self.inner.opts.max_concurrent_conns
        {
            return false;
        }
        self.slot_under_cap(&st.slots[idx])
    }

    fn check_capacity_locked(&self, st: &mut PoolState, idx: usize) -> Result<(), PoolError> {
        if !self.is_under_capacity_locked(st, idx) {
            st.refused_busy += 1;
            return Err(PoolError::Busy);
        }
        Ok(())
    }

    fn pick_preferred_locked(
        &self,
        st: &mut PoolState,
        pol: &Policy,
        target: &str,
        now: Instant,
        wall_now: DateTime<Utc>,
    ) -> Option<usize> {
        let pset = st.preferred.get_mut(target)?;
        pset.prune(now);
        let candidate_indices: Vec<usize> = pset
            .items
            .iter()
            .filter_map(|i| st.by_id.get(&i.slot_id).copied())
            .collect();
        for idx in candidate_indices {
            let slot = &st.slots[idx];
            if self.slot_matches_filters(slot, pol, wall_now)
                && self.slot_healthy_locked(st, slot, pol, target, now)
                && self.slot_under_cap(slot)
            {
                return Some(idx);
            }
        }
        None
    }

    fn pick_oldest_batch_recycle_locked(
        &self,
        st: &PoolState,
        pol: &Policy,
        target: &str,
        now: Instant,
        wall_now: DateTime<Utc>,
    ) -> Option<(usize, Option<(IpAddr, Instant)>)> {
        let batch = st.batches.get(&pol.unique_batch)?;
        type RecycleCandidate = (usize, Instant, Option<(IpAddr, Instant)>);
        let mut best: Option<RecycleCandidate> = None;
        for &idx in &st.order {
            let slot = &st.slots[idx];
            if slot.spec.rotating
                || !self.slot_matches_filters(slot, pol, wall_now)
                || !self.slot_healthy_locked(st, slot, pol, target, now)
                || !self.slot_under_cap(slot)
            {
                continue;
            }
            let Some(ip) = slot.public_ip else {
                continue;
            };
            let Some(&used_at) = batch.ip_used_at.get(&ip) else {
                continue;
            };
            match &best {
                None => best = Some((idx, used_at, Some((ip, used_at)))),
                Some((_, best_at, _)) if used_at < *best_at => {
                    best = Some((idx, used_at, Some((ip, used_at))));
                }
                _ => {}
            }
        }
        best.map(|(idx, _, prev)| (idx, prev))
    }

    fn ensure_open_slot_capacity_locked(
        &self,
        st: &mut PoolState,
        now: Instant,
    ) -> Result<(), PoolError> {
        self.prune_tunnel_opens_locked(st, now);
        if self.inner.opts.new_tunnel_budget > 0
            && st.tunnel_opens_window.len() + st.pending_tunnel_opens
                >= self.inner.opts.new_tunnel_budget
        {
            return Err(PoolError::TunnelBudget);
        }

        let open_count = st.slots.iter().filter(|s| s.is_open()).count()
            + st.pending_tunnel_opens
            + st.probe_tunnels;
        if self.inner.opts.max_active > 0 && open_count >= self.inner.opts.max_active {
            // Evict the least-recently-used idle open WireGuard tunnel.
            let victim = st
                .slots
                .iter()
                .enumerate()
                .filter(|(_, s)| s.is_open() && s.leases == 0)
                .min_by_key(|(_, s)| s.last_used)
                .map(|(idx, _)| idx);
            if let Some(vid) = victim {
                close_slot_idx_locked(st, vid);
            } else {
                return Err(PoolError::Capacity);
            }
        }
        Ok(())
    }

    fn reserve_acquisition_locked(
        &self,
        st: &mut PoolState,
        idx: usize,
        pol: &Policy,
        previous_ip_used_at: Option<(IpAddr, Instant)>,
        now: Instant,
    ) -> Result<AcquisitionReservation, PoolError> {
        let sid = st.slots[idx].spec.id.clone();
        let mut pending_session = None;
        if !pol.session.is_empty() && !st.sessions.contains_key(&pol.session) {
            if self.inner.opts.max_sessions > 0
                && st.sessions.len() + st.pending_sessions.len() >= self.inner.opts.max_sessions
                && !st.pending_sessions.contains_key(&pol.session)
            {
                self.expire_locked(st, now);
                if st.sessions.len() + st.pending_sessions.len() >= self.inner.opts.max_sessions {
                    return Err(PoolError::SessionFull);
                }
            }
            if let std::collections::hash_map::Entry::Vacant(entry) =
                st.pending_sessions.entry(pol.session.clone())
            {
                entry.insert(sid.clone());
                pending_session = Some(pol.session.clone());
            }
        }

        let mut batch_res = None;
        if !pol.unique_batch.is_empty() {
            let ttl = self.batch_ttl(pol);
            let exists = st
                .batches
                .get(&pol.unique_batch)
                .is_some_and(|b| now < b.expires_at);
            if !exists {
                if self.inner.opts.max_batches > 0
                    && st.batches.len() >= self.inner.opts.max_batches
                {
                    self.expire_locked(st, now);
                    if st.batches.len() >= self.inner.opts.max_batches {
                        if let Some(ref s) = pending_session {
                            st.pending_sessions.remove(s);
                        }
                        st.refused_busy += 1;
                        return Err(PoolError::Busy);
                    }
                }
                let generation = st.next_batch_gen;
                st.next_batch_gen += 1;
                st.batches.insert(
                    pol.unique_batch.clone(),
                    BatchState::new(generation, now + ttl),
                );
            }
            let ip = st.slots[idx].public_ip;
            let batch = st.batches.get_mut(&pol.unique_batch).unwrap();
            let generation = batch.generation;
            batch.expires_at = now + ttl;
            batch.reserve(&sid, ip, now);
            batch_res = Some(BatchReservation {
                name: pol.unique_batch.clone(),
                generation,
                slot_id: sid.clone(),
                created_batch: !exists,
                previous_ip_used_at,
            });
        }

        st.slots[idx].leases += 1;
        st.slots[idx].last_used = now;
        st.active_leases += 1;

        Ok(AcquisitionReservation {
            slot_id: sid,
            pending_session,
            batch: batch_res,
        })
    }

    fn commit_acquisition_locked(
        &self,
        st: &mut PoolState,
        res: &AcquisitionReservation,
        pol: &Policy,
        tor_session_key: Option<String>,
    ) {
        let now = Instant::now();
        let wall_now = Utc::now();
        if let Some(ref name) = res.pending_session {
            st.pending_sessions.remove(name);
        }
        if !pol.session.is_empty() {
            let ttl = self.session_ttl(pol);
            let wall_exp = wall_now + chrono::Duration::from_std(ttl).unwrap_or_default();
            let prev = st.sessions.insert(
                pol.session.clone(),
                SessionBinding {
                    slot_id: res.slot_id.clone(),
                    expires_at: now + ttl,
                    expires_at_wall: wall_exp,
                    tor_session_key: tor_session_key.clone(),
                },
            );
            if let Some(old) = prev {
                let same_backend = old.slot_id == res.slot_id
                    || st
                        .slot_by_id(&old.slot_id)
                        .and_then(|s| s.spec.tor_backend.as_ref())
                        .zip(
                            st.slot_by_id(&res.slot_id)
                                .and_then(|s| s.spec.tor_backend.as_ref()),
                        )
                        .is_some_and(|(a, b)| Arc::ptr_eq(a, b));
                if old.tor_session_key != tor_session_key || !same_backend {
                    evict_dynamic_tor_session(&st.slots, &st.by_id, &old);
                }
            }
        }
        st.acquisitions += 1;
        if let Some(slot) = st.slot_by_id(&res.slot_id) {
            let cc = effective_country(&slot.spec, pol, None);
            if !cc.is_empty() {
                *st.country_acquisitions.entry(cc).or_default() += 1;
            }
        }
    }

    fn rollback_acquisition(&self, res: &AcquisitionReservation) {
        let Ok(mut st) = self.inner.state.lock() else {
            return;
        };
        if let Some(slot) = st.slot_by_id_mut(&res.slot_id) {
            slot.leases = slot.leases.saturating_sub(1);
        }
        st.active_leases = st.active_leases.saturating_sub(1);
        if let Some(ref name) = res.pending_session {
            st.pending_sessions.remove(name);
        }
        if let Some(ref bres) = res.batch
            && let Some(batch) = st.batches.get_mut(&bres.name)
            && batch.generation == bres.generation
        {
            if let Some((ip, prev_at)) = bres.previous_ip_used_at {
                batch.ip_used_at.insert(ip, prev_at);
            } else {
                batch.release_slot(&bres.slot_id);
                if bres.created_batch && batch.used_slots.is_empty() {
                    st.batches.remove(&bres.name);
                }
            }
        }
    }

    async fn ensure_dialer(
        &self,
        spec: &Spec,
        _pol: &Policy,
        selected_country: &str,
        tor_session_key: Option<&str>,
        avoid_entries: &HashSet<String>,
    ) -> Result<(Arc<dyn Dialer>, String), PoolError> {
        if let Some(ref factory) = self.inner.opts.dialer_factory {
            // Still enforce tunnel open budget for cold WireGuard specs in tests!
            if spec.kind == Kind::WireGuard {
                self.record_test_wg_open(&spec.id)?;
            }
            let dialer = factory(spec).map_err(|e| {
                self.note_slot_failure(&spec.id, &e.to_string());
                PoolError::Upstream(e.to_string())
            })?;
            let entry_id = if spec.kind == Kind::RelaySocks {
                self.pick_best_entry_id(selected_country, &spec.city, avoid_entries)
                    .unwrap_or_default()
            } else {
                String::new()
            };
            return Ok((dialer, entry_id));
        }

        match spec.kind {
            Kind::WireGuard => {
                let tunnel = self.ensure_wg_open(spec).await?;
                Ok((Arc::new(WgDialer { tunnel }), String::new()))
            }
            Kind::RelaySocks => {
                if let Some(ref entry_factory) = self.inner.opts.entry_dialer_factory {
                    let ordered_specs: Vec<Slot> = {
                        let mut st = self.inner.state.lock().unwrap();
                        let ids = self.ordered_entry_ids_locked(
                            &mut st,
                            selected_country,
                            &spec.city,
                            avoid_entries,
                            avoid_entries.is_empty(),
                        );
                        ids.into_iter()
                            .filter_map(|id| {
                                st.entries
                                    .iter()
                                    .find(|e| e.spec.id == id)
                                    .map(|e| e.spec.clone())
                            })
                            .collect()
                    };
                    let mut last_err = String::from("no healthy entry tunnels");
                    for entry_slot in ordered_specs {
                        match entry_factory(&entry_slot) {
                            Ok(dialer) => return Ok((dialer, entry_slot.id)),
                            Err(e) => {
                                let msg = e.to_string();
                                let mut st = self.inner.state.lock().unwrap();
                                *st.metrics
                                    .entry_failures
                                    .entry(EntryFailureReason::Open)
                                    .or_default() += 1;
                                if let Some(entry) =
                                    st.entries.iter_mut().find(|en| en.spec.id == entry_slot.id)
                                {
                                    penalize_entry(entry, &msg, self.inner.opts.failure_cooldown);
                                }
                                last_err = msg;
                            }
                        }
                    }
                    return Err(PoolError::Upstream(last_err));
                }
                let (entry_id, tunnel) = self
                    .ensure_entry_open(selected_country, &spec.city, avoid_entries)
                    .await?;
                let dialer = Arc::new(RelaySocksDialer {
                    pool: self.clone(),
                    entry_id: entry_id.clone(),
                    exit_country: selected_country.to_string(),
                    exit_city: spec.city.clone(),
                    tunnel,
                    socks_addr: spec.socks_addr.clone(),
                });
                Ok((dialer, entry_id))
            }
            Kind::DirectSocks => Ok((
                Arc::new(DirectSocksDialer {
                    socks_addr: spec.socks_addr.clone(),
                    auth: spec.socks_auth.clone(),
                }),
                String::new(),
            )),
            Kind::Tor => {
                let backend = spec.tor_backend.clone().ok_or_else(|| {
                    PoolError::Upstream("tor slot missing embedded backend".into())
                })?;
                let country = if !selected_country.is_empty() {
                    Some(selected_country.to_string())
                } else if !spec.country.is_empty() {
                    Some(spec.country.clone())
                } else {
                    None
                };
                Ok((
                    Arc::new(TorDialer {
                        backend,
                        session_key: tor_session_key.map(str::to_string),
                        country,
                    }),
                    String::new(),
                ))
            }
        }
    }

    fn record_test_wg_open(&self, sid: &str) -> Result<(), PoolError> {
        let now = Instant::now();
        let mut st = self.inner.state.lock().unwrap();
        let is_open = st.slot_by_id(sid).is_some_and(SlotState::is_open);
        if is_open {
            return Ok(());
        }
        self.prune_tunnel_opens_locked(&mut st, now);
        if self.inner.opts.new_tunnel_budget > 0
            && st.tunnel_opens_window.len() + st.pending_tunnel_opens
                >= self.inner.opts.new_tunnel_budget
        {
            return Err(PoolError::TunnelBudget);
        }
        st.tunnel_opens_window.push_back(now);
        Ok(())
    }

    fn ordered_entry_ids_locked(
        &self,
        st: &mut PoolState,
        exit_country: &str,
        exit_city: &str,
        avoid_entries: &HashSet<String>,
        allow_explore: bool,
    ) -> Vec<String> {
        self.ordered_entry_ids_locked_at(
            st,
            exit_country,
            exit_city,
            avoid_entries,
            allow_explore,
            Instant::now(),
        )
    }

    fn ordered_entry_ids_locked_at(
        &self,
        st: &mut PoolState,
        exit_country: &str,
        exit_city: &str,
        avoid_entries: &HashSet<String>,
        allow_explore: bool,
        now: Instant,
    ) -> Vec<String> {
        let mut candidates: Vec<(usize, Duration)> = st
            .entries
            .iter()
            .enumerate()
            .filter(|(_, e)| {
                e.disabled_until.is_none_or(|u| now >= u) && !avoid_entries.contains(&e.spec.id)
            })
            .map(|(idx, e)| (idx, e.score_for(exit_country, exit_city)))
            .collect();
        if candidates.is_empty() && !avoid_entries.is_empty() {
            // Prefer non-avoided entries (even if cooling down) over entries
            // that already failed in this request.
            candidates = st
                .entries
                .iter()
                .enumerate()
                .filter(|(_, e)| !avoid_entries.contains(&e.spec.id))
                .map(|(idx, e)| (idx, e.score_for(exit_country, exit_city)))
                .collect();
        }
        if candidates.is_empty() {
            // Fall back to all entries if all are temporarily cooling down or avoided.
            candidates = st
                .entries
                .iter()
                .enumerate()
                .map(|(idx, e)| (idx, e.score_for(exit_country, exit_city)))
                .collect();
        }
        candidates.sort_by_key(|&(_, score)| score);
        if allow_explore && candidates.len() > 1 && self.inner.opts.entry_explore_rate > 0.0 {
            let (best_idx, best_score) = candidates[0];
            // Establish a real latency baseline on the geographically closest
            // primary before spending requests exploring cross-continent entries.
            if st.entries[best_idx].has_measurement_for(exit_country, exit_city) {
                let best_hops =
                    crate::georoute::cost(&st.entries[best_idx].spec.country, exit_country);
                let min_hops = candidates
                    .iter()
                    .map(|&(idx, _)| {
                        crate::georoute::cost(&st.entries[idx].spec.country, exit_country)
                    })
                    .min()
                    .unwrap_or(best_hops);

                // Dispatch a single bounded stale re-probe when a closest-tier
                // (or anomalously degraded 1-hop neighbor) entry has gone stale
                // so cleared transient spikes do not starve local entries.
                let stale_choice = candidates[1..]
                    .iter()
                    .enumerate()
                    .filter_map(|(offset, &(idx, _))| {
                        let age = st.entries[idx].stale_reprobe_age_at(
                            exit_country,
                            exit_city,
                            best_score,
                            min_hops,
                            best_hops,
                            now,
                        )?;
                        let hops =
                            crate::georoute::cost(&st.entries[idx].spec.country, exit_country);
                        Some((offset + 1, idx, hops, age))
                    })
                    .min_by(|a, b| a.2.cmp(&b.2).then_with(|| b.3.cmp(&a.3)));

                if let Some((swap_pos, stale_idx, _, _)) = stale_choice {
                    st.entries[stale_idx].mark_stale_reprobed_at(exit_country, exit_city, now);
                    candidates.swap(0, swap_pos);
                } else {
                    let weights: Vec<f64> = candidates[1..]
                        .iter()
                        .map(|&(idx, _)| {
                            st.entries[idx].explore_weight(
                                exit_country,
                                exit_city,
                                best_score,
                                min_hops,
                                best_hops,
                            )
                        })
                        .collect();
                    let total_weight: f64 = weights.iter().sum();
                    // Scale exploration probability by `total_weight.min(1.0)` so
                    // dominant local primaries (where every non-primary is 2x-7x
                    // slower or across oceans) cut wasteful detours proportionally
                    // instead of unconditionally forcing `entry_explore_rate` off-primary.
                    let effective_explore_rate = if total_weight > 0.0 && total_weight.is_finite() {
                        self.inner.opts.entry_explore_rate * total_weight.min(1.0)
                    } else {
                        0.0
                    };
                    if effective_explore_rate > 0.0
                        && st.rng.random_range(0.0..1.0) < effective_explore_rate
                    {
                        let mut draw = st.rng.random_range(0.0..total_weight);
                        let mut chosen = candidates.len() - 1;
                        for (offset, &w) in weights.iter().enumerate() {
                            if draw < w {
                                chosen = offset + 1;
                                break;
                            }
                            draw -= w;
                        }
                        candidates.swap(0, chosen);
                    }
                }
            }
        }
        candidates
            .into_iter()
            .map(|(idx, _)| st.entries[idx].spec.id.clone())
            .collect()
    }

    fn pick_best_entry_id(
        &self,
        exit_country: &str,
        exit_city: &str,
        avoid_entries: &HashSet<String>,
    ) -> Option<String> {
        let mut st = self.inner.state.lock().unwrap();
        self.ordered_entry_ids_locked(&mut st, exit_country, exit_city, avoid_entries, false)
            .into_iter()
            .next()
    }

    async fn ensure_wg_open(&self, spec: &Spec) -> Result<Arc<Tunnel>, PoolError> {
        loop {
            let wait_notify: Option<Arc<Notify>> = {
                let mut st = self.inner.state.lock().unwrap();
                if st.closing {
                    return Err(PoolError::Closed);
                }
                let Some(idx) = st.slot_index(&spec.id) else {
                    return Err(PoolError::NotFound);
                };
                if let Some(ref tun) = st.slots[idx].tunnel {
                    return Ok(Arc::clone(tun));
                }
                if let Some(ref n) = st.slots[idx].opening {
                    Some(Arc::clone(n))
                } else {
                    let now = Instant::now();
                    self.prune_tunnel_opens_locked(&mut st, now);
                    if self.inner.opts.new_tunnel_budget > 0
                        && st.tunnel_opens_window.len() + st.pending_tunnel_opens
                            >= self.inner.opts.new_tunnel_budget
                    {
                        return Err(PoolError::TunnelBudget);
                    }
                    let notify = Arc::new(Notify::new());
                    st.slots[idx].opening = Some(notify);
                    st.pending_tunnel_opens += 1;
                    None
                }
            };

            if let Some(notify) = wait_notify {
                notify.notified().await;
                continue;
            }

            let mut open_guard = PendingSlotOpenGuard {
                pool: self.clone(),
                slot_id: spec.id.clone(),
                armed: true,
            };

            let wg_slot = spec.wg.clone().ok_or_else(|| {
                open_guard.disarm();
                self.finish_wg_open_err(&spec.id, "missing WireGuard config");
                PoolError::Upstream("missing WireGuard config".into())
            })?;

            let started = Instant::now();
            let opened = open_and_handshake(wg_slot, self.inner.opts.handshake_timeout).await;
            let elapsed = started.elapsed();

            match opened {
                Ok(tun) => {
                    let tun = Arc::new(tun);
                    let mut st = self.inner.state.lock().unwrap();
                    open_guard.disarm();
                    st.pending_tunnel_opens = st.pending_tunnel_opens.saturating_sub(1);
                    st.tunnel_opens_window.push_back(Instant::now());
                    record_tunnel_metric(
                        &mut st.metrics,
                        TunnelRole::Direct,
                        TunnelResult::Success,
                        elapsed,
                    );
                    if let Some(slot) = st.slot_by_id_mut(&spec.id) {
                        slot.tunnel = Some(Arc::clone(&tun));
                        slot.failures = 0;
                        slot.last_error.clear();
                        slot.disabled_until = None;
                        slot.disabled_until_wall = None;
                        if let Some(n) = slot.opening.take() {
                            n.notify_waiters();
                        }
                    }
                    return Ok(tun);
                }
                Err(err) => {
                    let mut st = self.inner.state.lock().unwrap();
                    open_guard.disarm();
                    st.pending_tunnel_opens = st.pending_tunnel_opens.saturating_sub(1);
                    record_tunnel_metric(
                        &mut st.metrics,
                        TunnelRole::Direct,
                        TunnelResult::Failure,
                        elapsed,
                    );
                    if let Some(slot) = st.slot_by_id_mut(&spec.id)
                        && let Some(n) = slot.opening.take()
                    {
                        n.notify_waiters();
                    }
                    drop(st);
                    self.note_slot_failure(&spec.id, &err);
                    return Err(PoolError::Upstream(err));
                }
            }
        }
    }

    fn finish_wg_open_err(&self, sid: &str, msg: &str) {
        let mut st = self.inner.state.lock().unwrap();
        st.pending_tunnel_opens = st.pending_tunnel_opens.saturating_sub(1);
        if let Some(slot) = st.slot_by_id_mut(sid)
            && let Some(n) = slot.opening.take()
        {
            n.notify_waiters();
        }
        drop(st);
        self.note_slot_failure(sid, msg);
    }

    async fn ensure_entry_open(
        &self,
        exit_country: &str,
        exit_city: &str,
        avoid_entries: &HashSet<String>,
    ) -> Result<(String, Arc<Tunnel>), PoolError> {
        let ordered_ids: Vec<String> = {
            let mut st = self.inner.state.lock().unwrap();
            self.ordered_entry_ids_locked(
                &mut st,
                exit_country,
                exit_city,
                avoid_entries,
                avoid_entries.is_empty(),
            )
        };

        let mut last_err = String::from("no healthy entry tunnels");
        for entry_id in ordered_ids {
            match self.open_entry_by_id(&entry_id).await {
                Ok(tun) => return Ok((entry_id, tun)),
                Err(e) => {
                    last_err = e;
                }
            }
        }
        Err(PoolError::Upstream(last_err))
    }

    async fn open_entry_by_id(&self, entry_id: &str) -> Result<Arc<Tunnel>, String> {
        loop {
            let (wait_notify, slot_spec) = {
                let mut st = self.inner.state.lock().unwrap();
                let Some(entry) = st.entries.iter_mut().find(|e| e.spec.id == entry_id) else {
                    return Err("entry retired".into());
                };
                if let Some(ref tun) = entry.tunnel {
                    return Ok(Arc::clone(tun));
                }
                if let Some(ref n) = entry.opening {
                    (Some(Arc::clone(n)), None)
                } else {
                    let now = Instant::now();
                    self.prune_tunnel_opens_locked(&mut st, now);
                    if self.inner.opts.new_tunnel_budget > 0
                        && st.tunnel_opens_window.len() + st.pending_tunnel_opens
                            >= self.inner.opts.new_tunnel_budget
                    {
                        return Err("entry tunnel open budget exhausted".into());
                    }
                    let notify = Arc::new(Notify::new());
                    let entry = st
                        .entries
                        .iter_mut()
                        .find(|e| e.spec.id == entry_id)
                        .unwrap();
                    entry.opening = Some(notify);
                    let spec = entry.spec.clone();
                    st.pending_tunnel_opens += 1;
                    (None, Some(spec))
                }
            };

            if let Some(notify) = wait_notify {
                notify.notified().await;
                continue;
            }

            let mut open_guard = PendingEntryOpenGuard {
                pool: self.clone(),
                entry_id: entry_id.to_string(),
                armed: true,
            };

            let spec = slot_spec.unwrap();
            let started = Instant::now();
            let opened = open_and_handshake(spec, self.inner.opts.handshake_timeout).await;
            let elapsed = started.elapsed();

            match opened {
                Ok(tun) => {
                    let tun = Arc::new(tun);
                    let mut st = self.inner.state.lock().unwrap();
                    open_guard.disarm();
                    st.pending_tunnel_opens = st.pending_tunnel_opens.saturating_sub(1);
                    st.tunnel_opens_window.push_back(Instant::now());
                    record_tunnel_metric(
                        &mut st.metrics,
                        TunnelRole::Entry,
                        TunnelResult::Success,
                        elapsed,
                    );
                    if let Some(entry) = st.entries.iter_mut().find(|e| e.spec.id == entry_id) {
                        entry.tunnel = Some(Arc::clone(&tun));
                        entry.opened_at = Some(Utc::now());
                        entry.failures = 0;
                        entry.last_error.clear();
                        entry.disabled_until = None;
                        if let Some(n) = entry.opening.take() {
                            n.notify_waiters();
                        }
                    }
                    return Ok(tun);
                }
                Err(err) => {
                    let mut st = self.inner.state.lock().unwrap();
                    open_guard.disarm();
                    st.pending_tunnel_opens = st.pending_tunnel_opens.saturating_sub(1);
                    record_tunnel_metric(
                        &mut st.metrics,
                        TunnelRole::Entry,
                        TunnelResult::Failure,
                        elapsed,
                    );
                    *st.metrics
                        .entry_failures
                        .entry(EntryFailureReason::Open)
                        .or_default() += 1;
                    if let Some(entry) = st.entries.iter_mut().find(|e| e.spec.id == entry_id) {
                        if let Some(n) = entry.opening.take() {
                            n.notify_waiters();
                        }
                        penalize_entry(entry, &err, self.inner.opts.failure_cooldown);
                    }
                    return Err(err);
                }
            }
        }
    }

    fn note_slot_failure(&self, sid: &str, err: &str) {
        self.note_slot_failure_inner(sid, err, false);
    }

    fn trip_slot_immediately(&self, sid: &str, err: &str) {
        self.note_slot_failure_inner(sid, err, true);
    }

    fn note_slot_failure_inner(&self, sid: &str, err: &str, force_trip: bool) {
        let now = Instant::now();
        let mut st = self.inner.state.lock().unwrap();
        st.failures += 1;
        let threshold = self.inner.opts.failure_threshold.max(1);
        let base_cd = self.inner.opts.failure_cooldown;
        let mut tripped = false;
        if let Some(slot) = st.slot_by_id_mut(sid) {
            slot.failures = if force_trip {
                (slot.failures + 1).max(threshold)
            } else {
                slot.failures + 1
            };
            slot.last_error = err.to_string();
            if slot.failures >= threshold {
                tripped = true;
                let shift = (slot.failures - threshold).min(5) as u32;
                let cd = (base_cd * (1u32 << shift)).min(Duration::from_secs(10 * 60));
                slot.disabled_until = Some(now + cd);
                slot.disabled_until_wall =
                    Some(Utc::now() + chrono::Duration::from_std(cd).unwrap_or_default());
                if let Some(tun) = slot.tunnel.take() {
                    tokio::spawn(async move { tun.close().await });
                }
            }
        }
        if tripped {
            // Evict sticky sessions and preferred-ring entries pinned to a
            // newly tripped slot so long-TTL low-frequency sessions do not
            // stay trapped on a broken relay after `disabled_until` expires.
            let evicted_sessions: Vec<String> = st
                .sessions
                .iter()
                .filter(|(_, binding)| binding.slot_id == sid)
                .map(|(name, _)| name.clone())
                .collect();
            for name in evicted_sessions {
                if let Some(binding) = st.sessions.remove(&name) {
                    evict_dynamic_tor_session(&st.slots, &st.by_id, &binding);
                }
            }
            for pset in st.preferred.values_mut() {
                pset.remove_slot(sid);
            }
        }
    }

    /// Clears the consecutive failure streak on a slot after a successful dial.
    pub fn note_dial_success(&self, lease: &Lease) {
        let mut st = self.inner.state.lock().unwrap();
        if let Some(slot) = st.slot_by_id_mut(&lease.slot.id)
            && (slot.failures > 0 || !slot.last_error.is_empty())
        {
            slot.failures = 0;
            slot.last_error.clear();
        }
    }

    /// Attributes an upstream dial failure on a leased slot to either the shared
    /// entry tunnel (when entry-side fault) or the exit slot (when
    /// [`proved_entry_alive`] proves the entry worked).
    ///
    /// An authoritative in-tunnel DNS `NXDOMAIN`/empty-answer on a `relay-socks`
    /// hostname proves the entry tunnel's DNS resolver is alive while the exit
    /// relay hostname itself no longer exists, so the exit slot is immediately
    /// tripped and any bound sticky sessions are evicted for clean failover.
    pub fn note_dial_failure(&self, lease: &Lease, err: &io::Error) {
        let entry_proved_alive = proved_entry_alive(err);

        if !lease.entry_id.is_empty() && !entry_proved_alive {
            let mut st = self.inner.state.lock().unwrap();
            *st.metrics
                .entry_failures
                .entry(EntryFailureReason::Dial)
                .or_default() += 1;
            if let Some(entry) = st.entries.iter_mut().find(|e| e.spec.id == lease.entry_id) {
                penalize_entry(
                    entry,
                    "entry dial failure",
                    self.inner.opts.failure_cooldown,
                );
            }
            return;
        }
        if lease.slot.kind == Kind::RelaySocks && is_relay_exit_not_found(err) {
            self.trip_slot_immediately(&lease.slot.id, "relay hostname not found");
            return;
        }
        self.note_slot_failure(&lease.slot.id, "dial failure");
    }

    /// Records relayed payload byte totals on slot, entry, and Prometheus metrics.
    pub fn record_traffic(&self, lease: &Lease, sent: u64, received: u64) {
        let mut st = self.inner.state.lock().unwrap();
        if let Some(slot) = st.slot_by_id_mut(&lease.slot.id) {
            slot.bytes_sent = slot.bytes_sent.saturating_add(sent);
            slot.bytes_received = slot.bytes_received.saturating_add(received);
        }
        if !lease.entry_id.is_empty()
            && let Some(entry) = st.entries.iter_mut().find(|e| e.spec.id == lease.entry_id)
        {
            entry.bytes_sent = entry.bytes_sent.saturating_add(sent);
            entry.bytes_received = entry.bytes_received.saturating_add(received);
        }
        let country = normalize_metric_label(Some(&lease.selected_country), "unknown");
        let entry_lbl = normalize_metric_label(
            (!lease.entry_id.is_empty()).then_some(lease.entry_id.as_str()),
            "direct",
        );
        let totals = st.metrics.payloads.entry((country, entry_lbl)).or_default();
        totals.sent = totals.sent.saturating_add(sent);
        totals.received = totals.received.saturating_add(received);
    }

    /// Records a completed proxy request attempt into Prometheus counters/histograms.
    pub fn observe_request(&self, obs: RequestObservation) {
        let mut st = self.inner.state.lock().unwrap();
        let requested_cc = if is_country_code(&obs.requested_country) {
            obs.requested_country.clone()
        } else {
            "any".to_string()
        };
        let selected_cc = normalize_metric_label(obs.selected_country.as_deref(), "none");
        let entry = if obs.has_lease {
            normalize_metric_label(obs.entry.as_deref(), "direct")
        } else {
            "none".to_string()
        };

        *st.metrics
            .requests
            .entry((obs.result, selected_cc.clone(), entry.clone()))
            .or_default() += 1;
        st.metrics
            .request_durations
            .entry((obs.result, entry.clone()))
            .or_default()
            .observe(REQUEST_DURATION_BUCKETS, obs.duration.as_secs_f64());
        if obs.result == RequestResult::Timeout {
            *st.metrics
                .request_timeouts
                .entry((obs.timeout_phase, selected_cc.clone(), entry))
                .or_default() += 1;
        }
        *st.metrics
            .requested_countries
            .entry(requested_cc.clone())
            .or_default() += 1;
        if obs.has_lease {
            *st.metrics
                .selected_countries
                .entry(selected_cc.clone())
                .or_default() += 1;
            if requested_cc != "any" && selected_cc != "none" && requested_cc != selected_cc {
                *st.metrics
                    .fallbacks
                    .entry((requested_cc, selected_cc))
                    .or_default() += 1;
            }
        }
    }

    /// Rotates a sticky session (drops its slot binding AND rotates any bound
    /// embedded Tor isolated client so the next request gets a brand-new circuit).
    pub fn rotate(&self, name: &str) -> bool {
        let mut st = self.inner.state.lock().unwrap();
        if let Some(binding) = st.sessions.remove(name) {
            st.rotations += 1;
            if let Some(tor_key) = binding.tor_session_key
                && let Some(slot) = st.slot_by_id(&binding.slot_id)
                && let Some(ref backend) = slot.spec.tor_backend
            {
                backend.rotate_session(&tor_key);
            }
            true
        } else {
            false
        }
    }

    /// Inspects one active sticky session.
    pub fn session(&self, name: &str) -> Option<SessionInfo> {
        let now = Instant::now();
        let st = self.inner.state.lock().unwrap();
        let binding = st.sessions.get(name)?;
        if now >= binding.expires_at {
            return None;
        }
        let slot = st.slot_by_id(&binding.slot_id)?;
        Some(SessionInfo {
            name: name.to_string(),
            slot: slot.spec.id.clone(),
            provider: slot.spec.provider.clone(),
            country: slot.spec.country.clone(),
            city: slot.spec.city.clone(),
            public_ip: (!slot.spec.rotating)
                .then_some(slot.public_ip)
                .flatten()
                .map(|ip| ip.to_string())
                .unwrap_or_default(),
            open: slot.is_open(),
            expires_at: binding.expires_at_wall,
        })
    }

    /// Reports a target-scoped ban/rate-limit/captcha/healthy feedback signal.
    pub fn report(&self, input: ReportInput) -> Result<ReportResult, PoolError> {
        let target = input.target.trim().to_ascii_lowercase();
        let status = if input.status.trim().is_empty() {
            "blocked".to_string()
        } else {
            input.status.trim().to_ascii_lowercase()
        };
        if !matches!(
            status.as_str(),
            "blocked" | "rate_limited" | "captcha" | "error" | "ok" | "healthy"
        ) {
            return Err(PoolError::InvalidInput(format!(
                "unsupported status {status:?}"
            )));
        }

        let now = Instant::now();
        let wall_now = Utc::now();
        let mut st = self.inner.state.lock().unwrap();

        let mut slot_id = input.slot.trim().to_string();
        if slot_id.is_empty()
            && !input.session.is_empty()
            && let Some(sess) = st.sessions.get(&input.session)
            && now < sess.expires_at
        {
            slot_id = sess.slot_id.clone();
        }

        // Validate identity if both slot and public_ip are supplied and slot has known IP.
        if !slot_id.is_empty() {
            let Some(slot) = st.slot_by_id(&slot_id) else {
                return Err(PoolError::NotFound);
            };
            let known_ip = (!slot.spec.rotating).then_some(slot.public_ip).flatten();
            if let (Some(rep_ip), Some(known_ip)) = (input.public_ip, known_ip)
                && rep_ip != known_ip
            {
                return Err(PoolError::IdentityMismatch);
            }
        } else if input.public_ip.is_none() {
            return Err(PoolError::InvalidInput(
                "report requires slot, session, or public_ip".into(),
            ));
        }

        let resolved_ip = input.public_ip.or_else(|| {
            (!slot_id.is_empty())
                .then(|| {
                    st.slot_by_id(&slot_id)
                        .filter(|s| !s.spec.rotating)
                        .and_then(|s| s.public_ip)
                })
                .flatten()
        });

        let mut affected_slots = 0usize;
        let mut cooldown_until = None;
        let is_healthy = matches!(status.as_str(), "ok" | "healthy");

        if is_healthy {
            if !slot_id.is_empty()
                && let Some(slot) = st.slot_by_id_mut(&slot_id)
            {
                if target.is_empty() {
                    slot.disabled_until = None;
                    slot.disabled_until_wall = None;
                    slot.cooldowns.clear();
                    slot.cooldowns_wall.clear();
                } else {
                    slot.cooldowns.remove(&target);
                    slot.cooldowns_wall.remove(&target);
                }
                affected_slots = 1;
            }
            if let Some(ip) = resolved_ip
                && !target.is_empty()
                && let Some(map) = st.ip_cooldowns.get_mut(&target)
            {
                map.remove(&ip);
                if let Some(wmap) = st.ip_cooldowns_wall.get_mut(&target) {
                    wmap.remove(&ip);
                }
            }
        } else {
            let cd = input
                .cooldown
                .unwrap_or(self.inner.opts.default_report_cooldown)
                .min(self.inner.opts.max_report_cooldown);
            let until = now + cd;
            let until_wall = wall_now + chrono::Duration::from_std(cd).unwrap_or_default();
            cooldown_until = Some(until_wall);

            if !slot_id.is_empty()
                && let Some(slot) = st.slot_by_id_mut(&slot_id)
            {
                if target.is_empty() {
                    slot.disabled_until = Some(until);
                    slot.disabled_until_wall = Some(until_wall);
                } else {
                    slot.cooldowns.insert(target.clone(), until);
                    slot.cooldowns_wall.insert(target.clone(), until_wall);
                }
                affected_slots += 1;
            }

            if let Some(ip) = resolved_ip {
                if !target.is_empty() {
                    st.ip_cooldowns
                        .entry(target.clone())
                        .or_default()
                        .insert(ip, until);
                    st.ip_cooldowns_wall
                        .entry(target.clone())
                        .or_default()
                        .insert(ip, until_wall);
                    if let Some(pset) = st.preferred.get_mut(&target) {
                        pset.remove_ip(ip);
                    }
                }
                // Also cool down sibling slots sharing the same public IP.
                for slot in &mut st.slots {
                    if !slot.spec.rotating && slot.public_ip == Some(ip) && slot.spec.id != slot_id
                    {
                        if target.is_empty() {
                            slot.disabled_until = Some(until);
                            slot.disabled_until_wall = Some(until_wall);
                        } else {
                            slot.cooldowns.insert(target.clone(), until);
                            slot.cooldowns_wall.insert(target.clone(), until_wall);
                        }
                        affected_slots += 1;
                    }
                }
            }
            if !target.is_empty()
                && !slot_id.is_empty()
                && let Some(pset) = st.preferred.get_mut(&target)
            {
                pset.remove_slot(&slot_id);
            }
        }

        let mut session_rotated = false;
        if input.rotate_session
            && !input.session.is_empty()
            && let Some(binding) = st.sessions.remove(&input.session)
        {
            evict_dynamic_tor_session(&st.slots, &st.by_id, &binding);
            st.rotations += 1;
            session_rotated = true;
        }
        st.reports += 1;

        Ok(ReportResult {
            slot: slot_id,
            public_ip: resolved_ip.map(|ip| ip.to_string()).unwrap_or_default(),
            target,
            status,
            cooldown_until,
            session_rotated,
            affected_slots,
        })
    }

    /// Remembers a known-good slot/IP in a target's preferred ring (`POST /v1/prefer`).
    pub fn prefer(&self, input: PreferInput) -> Result<PreferResult, PoolError> {
        let target = input.target.trim().to_ascii_lowercase();
        if target.is_empty() {
            return Err(PoolError::InvalidInput("prefer requires target".into()));
        }
        let now = Instant::now();
        let wall_now = Utc::now();
        let mut st = self.inner.state.lock().unwrap();

        let mut slot_id = input.slot.trim().to_string();
        if slot_id.is_empty()
            && !input.session.is_empty()
            && let Some(sess) = st.sessions.get(&input.session)
            && now < sess.expires_at
        {
            slot_id = sess.slot_id.clone();
        }
        if slot_id.is_empty()
            && let Some(ip) = input.public_ip
        {
            slot_id = st
                .order
                .iter()
                .find_map(|&idx| {
                    let s = &st.slots[idx];
                    (!s.spec.rotating && s.public_ip == Some(ip)).then(|| s.spec.id.clone())
                })
                .unwrap_or_default();
        }
        if slot_id.is_empty() {
            return Err(PoolError::NotFound);
        }
        let Some(slot) = st.slot_by_id(&slot_id) else {
            return Err(PoolError::NotFound);
        };
        let known_ip = (!slot.spec.rotating).then_some(slot.public_ip).flatten();
        if let (Some(rep_ip), Some(known_ip)) = (input.public_ip, known_ip)
            && rep_ip != known_ip
        {
            return Err(PoolError::IdentityMismatch);
        }
        let public_ip = input.public_ip.or(known_ip);
        let default_ttl = if !self.inner.opts.preferred_ttl.is_zero() {
            self.inner.opts.preferred_ttl
        } else {
            self.inner.opts.default_report_cooldown
        };
        let ttl = input.ttl.unwrap_or(default_ttl);
        let ttl = if !self.inner.opts.max_report_cooldown.is_zero() {
            ttl.min(self.inner.opts.max_report_cooldown)
        } else {
            ttl
        };
        let until = now + ttl;
        let until_wall = wall_now + chrono::Duration::from_std(ttl).unwrap_or_default();

        let max = self.inner.opts.max_preferred_per_target;
        let pset = st.preferred.entry(target.clone()).or_default();
        pset.prune(now);
        pset.remember(slot_id.clone(), public_ip, until, until_wall, max);
        let count = pset.items.len();

        Ok(PreferResult {
            slot: slot_id,
            public_ip: public_ip.map(|ip| ip.to_string()).unwrap_or_default(),
            target,
            expires_at: until_wall,
            preferred_count: count,
        })
    }

    /// Returns filtered slot snapshots (`GET /v1/slots`).
    pub fn slots(&self, filter: &SlotFilter) -> Vec<SlotInfo> {
        let now = Instant::now();
        let st = self.inner.state.lock().unwrap();
        let mut out = Vec::new();
        for &idx in &st.order {
            let slot = &st.slots[idx];
            if !slot_matches_slot_filter(slot, filter) {
                continue;
            }
            let (public_ip, ip_checked_at) = if slot.spec.rotating {
                (None, None)
            } else {
                (slot.public_ip, slot.ip_checked_at)
            };
            if filter.with_ip && public_ip.is_none() {
                continue;
            }
            let active_cooldowns = slot.cooldowns.values().filter(|&&u| now < u).count();
            out.push(SlotInfo {
                id: slot.spec.id.clone(),
                provider: slot.spec.provider.clone(),
                country: slot.spec.country.clone(),
                city: slot.spec.city.clone(),
                kind: slot.spec.kind.as_str().to_string(),
                target: slot.spec.target(),
                rotating: slot.spec.rotating,
                open: slot.is_open(),
                leases: slot.leases,
                public_ip: public_ip.map(|ip| ip.to_string()).unwrap_or_default(),
                ip_checked_at,
                failures: slot.failures,
                bytes_sent: slot.bytes_sent,
                bytes_received: slot.bytes_received,
                last_error: slot.last_error.clone(),
                disabled_until: slot
                    .disabled_until
                    .filter(|&u| now < u)
                    .and(slot.disabled_until_wall),
                cooldowns: active_cooldowns,
            });
        }
        out
    }

    /// Serializes `GET /v1/slots` in 1 pass directly from borrowed dense slot
    /// state without cloning per-slot strings or building an intermediate
    /// `serde_json::Value` DOM.
    pub(crate) fn slots_json_pretty(&self, filter: &SlotFilter, limit: Option<usize>) -> Vec<u8> {
        #[derive(Serialize)]
        struct SlotsEnvelope<'a> {
            count: usize,
            slots: &'a [SlotInfoRef<'a>],
        }

        if limit == Some(0) {
            let mut body = Vec::with_capacity(32);
            let _ = serde_json::to_writer_pretty(
                &mut body,
                &SlotsEnvelope {
                    count: 0,
                    slots: &[],
                },
            );
            body.push(b'\n');
            return body;
        }

        let now = Instant::now();
        let st = self.inner.state.lock().unwrap();
        let cap = limit.map_or(st.slots.len(), |lim| lim.min(st.slots.len()));
        let mut items: Vec<SlotInfoRef<'_>> = Vec::with_capacity(cap);
        for &idx in &st.order {
            let slot = &st.slots[idx];
            if !slot_matches_slot_filter(slot, filter) {
                continue;
            }
            let (public_ip, ip_checked_at) = if slot.spec.rotating {
                (None, None)
            } else {
                (slot.public_ip, slot.ip_checked_at)
            };
            if filter.with_ip && public_ip.is_none() {
                continue;
            }
            let active_cooldowns = slot.cooldowns.values().filter(|&&u| now < u).count();
            items.push(SlotInfoRef {
                id: &slot.spec.id,
                provider: &slot.spec.provider,
                country: &slot.spec.country,
                city: &slot.spec.city,
                kind: slot.spec.kind.as_str(),
                target: slot.spec.target_cow(),
                rotating: slot.spec.rotating,
                open: slot.is_open(),
                leases: slot.leases,
                public_ip,
                ip_checked_at,
                failures: slot.failures,
                bytes_sent: slot.bytes_sent,
                bytes_received: slot.bytes_received,
                last_error: &slot.last_error,
                disabled_until: slot
                    .disabled_until
                    .filter(|&u| now < u)
                    .and(slot.disabled_until_wall),
                cooldowns: active_cooldowns,
            });
            if let Some(lim) = limit
                && items.len() >= lim
            {
                break;
            }
        }

        let mut body = Vec::with_capacity(64 + items.len().saturating_mul(384));
        if serde_json::to_writer_pretty(
            &mut body,
            &SlotsEnvelope {
                count: items.len(),
                slots: &items,
            },
        )
        .is_err()
        {
            body.clear();
            body.extend_from_slice(b"{}");
        }
        body.push(b'\n');
        body
    }

    /// Returns shared WireGuard entry tunnel snapshots (`GET /v1/entries`).
    pub fn entries(&self) -> Vec<EntryInfo> {
        let st = self.inner.state.lock().unwrap();
        st.entries.iter().map(EntryState::to_info).collect()
    }

    /// Returns per-provider summaries and declared [`ProviderCapabilities`] (`GET /v1/providers`).
    pub fn providers(&self) -> Vec<ProviderInfo> {
        let st = self.inner.state.lock().unwrap();
        let mut by_provider: BTreeMap<
            &str,
            (Kind, ProviderCapabilities, usize, usize, HashSet<IpAddr>),
        > = BTreeMap::new();
        for &idx in &st.order {
            let slot = &st.slots[idx];
            let entry = by_provider
                .entry(slot.spec.provider.as_str())
                .or_insert_with(|| (slot.spec.kind, slot.spec.capabilities, 0, 0, HashSet::new()));
            entry.2 += 1;
            if !slot.spec.rotating
                && let Some(ip) = slot.public_ip
            {
                entry.3 += 1;
                entry.4.insert(ip);
            }
        }
        by_provider
            .into_iter()
            .map(
                |(id, (kind, capabilities, slots, known_ips, uniq))| ProviderInfo {
                    id: id.to_string(),
                    kind: kind.as_str().to_string(),
                    slots,
                    known_ips,
                    unique_ips: uniq.len(),
                    capabilities,
                },
            )
            .collect()
    }

    /// Returns sorted distinct known public egress IPs (`GET /v1/ips`).
    pub fn unique_public_ips(&self) -> Vec<String> {
        self.unique_public_ip_addrs()
            .into_iter()
            .map(|ip| ip.to_string())
            .collect()
    }

    /// Returns sorted distinct known public egress IPs without intermediate
    /// per-IP `String` allocations (used by `GET /v1/ips`).
    pub(crate) fn unique_public_ip_addrs(&self) -> Vec<IpAddr> {
        let st = self.inner.state.lock().unwrap();
        let mut set: BTreeSet<IpAddr> = BTreeSet::new();
        for slot in &st.slots {
            if !slot.spec.rotating
                && let Some(ip) = slot.public_ip
            {
                set.insert(ip);
            }
        }
        set.into_iter().collect()
    }

    /// Returns cumulative acquisitions grouped by country (`GET /v1/country-acquisitions`).
    pub fn country_acquisitions(&self) -> Vec<CountryAcquisition> {
        let st = self.inner.state.lock().unwrap();
        let mut out: Vec<CountryAcquisition> = st
            .country_acquisitions
            .iter()
            .map(|(country, &acquisitions)| CountryAcquisition {
                country: country.clone(),
                acquisitions,
            })
            .collect();
        out.sort_by(|a, b| {
            b.acquisitions
                .cmp(&a.acquisitions)
                .then_with(|| a.country.cmp(&b.country))
        });
        out
    }

    /// Returns overall pool statistics (`GET /v1/stats`).
    pub fn stats(&self) -> Stats {
        let now = Instant::now();
        let mut st = self.inner.state.lock().unwrap();
        self.expire_locked(&mut st, now);
        self.prune_tunnel_opens_locked(&mut st, now);

        let mut open_tunnels = 0usize;
        let mut disabled_slots = 0usize;
        let mut slots_with_known_ip = 0usize;
        let mut unique_ips: HashSet<IpAddr> = HashSet::new();
        let mut countries: HashSet<&str> = HashSet::new();
        let mut cities: HashSet<&str> = HashSet::new();
        let mut providers: HashSet<&str> = HashSet::new();
        let mut bytes_sent_total = 0u64;
        let mut bytes_received_total = 0u64;

        for slot in &st.slots {
            if slot.is_open() {
                open_tunnels += 1;
            }
            if slot.disabled_until.is_some_and(|u| now < u) {
                disabled_slots += 1;
            }
            if !slot.spec.rotating
                && let Some(ip) = slot.public_ip
            {
                slots_with_known_ip += 1;
                unique_ips.insert(ip);
            }
            if !slot.spec.country.is_empty() {
                countries.insert(slot.spec.country.as_str());
            }
            if !slot.spec.city.is_empty() {
                cities.insert(slot.spec.city.as_str());
            }
            if !slot.spec.provider.is_empty() {
                providers.insert(slot.spec.provider.as_str());
            }
            bytes_sent_total = bytes_sent_total.saturating_add(slot.bytes_sent);
            bytes_received_total = bytes_received_total.saturating_add(slot.bytes_received);
        }
        let entries_open = st.entries.iter().filter(|e| e.is_open()).count();

        Stats {
            slots: st.slots.len(),
            open_tunnels,
            active_leases: st.active_leases,
            disabled_slots,
            slots_with_known_ip,
            unique_public_ips: unique_ips.len(),
            countries: countries.len(),
            cities: cities.len(),
            providers: providers.len(),
            sticky_sessions: st.sessions.len(),
            unique_batches: st.batches.len(),
            max_active: self.inner.opts.max_active,
            entries: st.entries.len(),
            entries_open,
            max_conns_per_exit: self.inner.opts.max_conns_per_exit,
            max_concurrent_conns: self.inner.opts.max_concurrent_conns,
            refused_busy: st.refused_busy,
            new_tunnels_used: st.tunnel_opens_window.len(),
            new_tunnel_budget: self.inner.opts.new_tunnel_budget,
            new_tunnel_window: crate::policy::format_go_duration(self.inner.opts.new_tunnel_window),
            acquisitions: st.acquisitions,
            rotations: st.rotations,
            reports: st.reports,
            failures: st.failures,
            bytes_sent_total,
            bytes_received_total,
        }
    }

    /// Produces a deterministic Prometheus snapshot (`GET /v1/metrics`).
    pub fn metrics_snapshot(&self) -> MetricsSnapshot {
        let now = Instant::now();
        let mut st = self.inner.state.lock().unwrap();
        self.expire_locked(&mut st, now);

        let mut open_e = 0u64;
        let mut idle_e = 0u64;
        let mut disabled_e = 0u64;
        for entry in &st.entries {
            match entry.health(now) {
                EntryHealth::Open => open_e += 1,
                EntryHealth::Idle => idle_e += 1,
                EntryHealth::Disabled => disabled_e += 1,
            }
        }
        let entry_states = vec![
            EntryStateMetric {
                state: EntryHealth::Open,
                count: open_e,
            },
            EntryStateMetric {
                state: EntryHealth::Idle,
                count: idle_e,
            },
            EntryStateMetric {
                state: EntryHealth::Disabled,
                count: disabled_e,
            },
        ];

        let mut known_ips: HashSet<IpAddr> = HashSet::new();
        for slot in &st.slots {
            if !slot.spec.rotating
                && let Some(ip) = slot.public_ip
            {
                known_ips.insert(ip);
            }
        }
        let mut largest_burned = 0usize;
        let mut largest_selectable = 0usize;
        for batch in st.batches.values() {
            let burned = batch.used_ips.len();
            if burned >= largest_burned {
                largest_burned = burned;
                largest_selectable = known_ips
                    .iter()
                    .filter(|ip| !batch.used_ips.contains(ip))
                    .count();
            }
        }

        MetricsSnapshot {
            requests: st
                .metrics
                .requests
                .iter()
                .map(|((result, country, entry), &count)| RequestMetric {
                    result: *result,
                    country: country.clone(),
                    entry: entry.clone(),
                    count,
                })
                .collect(),
            request_durations: st
                .metrics
                .request_durations
                .iter()
                .map(|((result, entry), h)| RequestDurationMetric {
                    result: *result,
                    entry: entry.clone(),
                    buckets: h.snapshot(REQUEST_DURATION_BUCKETS),
                    sum: h.sum,
                    count: h.count,
                })
                .collect(),
            request_timeouts: st
                .metrics
                .request_timeouts
                .iter()
                .map(|((phase, country, entry), &count)| RequestTimeoutMetric {
                    phase: *phase,
                    country: country.clone(),
                    entry: entry.clone(),
                    count,
                })
                .collect(),
            requested_countries: st
                .metrics
                .requested_countries
                .iter()
                .map(|(country, &count)| CountryMetric {
                    country: country.clone(),
                    count,
                })
                .collect(),
            selected_countries: st
                .metrics
                .selected_countries
                .iter()
                .map(|(country, &count)| CountryMetric {
                    country: country.clone(),
                    count,
                })
                .collect(),
            country_fallbacks: st
                .metrics
                .fallbacks
                .iter()
                .map(|((requested, selected), &count)| CountryFallbackMetric {
                    requested: requested.clone(),
                    selected: selected.clone(),
                    count,
                })
                .collect(),
            payloads: st
                .metrics
                .payloads
                .iter()
                .map(|((country, entry), t)| PayloadMetric {
                    country: country.clone(),
                    entry: entry.clone(),
                    sent: t.sent,
                    received: t.received,
                })
                .collect(),
            tunnel_opens: st
                .metrics
                .tunnel_opens
                .iter()
                .map(|((role, result), &count)| TunnelMetric {
                    role: *role,
                    result: *result,
                    count,
                })
                .collect(),
            tunnel_durations: st
                .metrics
                .tunnel_durations
                .iter()
                .map(|((role, result), h)| TunnelDurationMetric {
                    role: *role,
                    result: *result,
                    buckets: h.snapshot(TUNNEL_DURATION_BUCKETS),
                    sum: h.sum,
                    count: h.count,
                })
                .collect(),
            entry_states,
            entry_failures: st
                .metrics
                .entry_failures
                .iter()
                .map(|(reason, &count)| EntryFailureMetric {
                    reason: *reason,
                    count,
                })
                .collect(),
            unique_batches: st.batches.len(),
            batch_burned_exits: largest_burned,
            batch_selectable_exits: largest_selectable,
        }
    }

    /// Probes one slot's public IP via `ip_check_url` and records it in pool state.
    pub async fn probe(&self, slot_id: &str) -> ProbeResult {
        let started = Instant::now();
        let spec = {
            let st = self.inner.state.lock().unwrap();
            match st.slot_by_id(slot_id) {
                Some(s) => s.spec.clone(),
                None => {
                    return ProbeResult {
                        slot: slot_id.to_string(),
                        country: String::new(),
                        city: String::new(),
                        endpoint: String::new(),
                        public_ip: String::new(),
                        latency_ms: 0,
                        error: "slot not found".into(),
                    };
                }
            }
        };

        let pol = Policy::default();
        let empty_avoid = HashSet::new();
        let dialer = match self
            .ensure_dialer(
                &spec,
                &pol,
                &spec.country,
                spec.tor_session.as_deref(),
                &empty_avoid,
            )
            .await
        {
            Ok((d, _)) => d,
            Err(e) => {
                return ProbeResult {
                    slot: spec.id.clone(),
                    country: spec.country.clone(),
                    city: spec.city.clone(),
                    endpoint: spec.target(),
                    public_ip: String::new(),
                    latency_ms: started.elapsed().as_millis() as u64,
                    error: e.to_string(),
                };
            }
        };

        match fetch_public_ip(
            dialer.as_ref(),
            &self.inner.opts.ip_check_url,
            self.inner.opts.ip_check_timeout,
        )
        .await
        {
            Ok(ip) => {
                let now = Instant::now();
                let mut st = self.inner.state.lock().unwrap();
                let mut stored_static = false;
                if let Some(slot) = st.slot_by_id_mut(&spec.id) {
                    if !slot.spec.rotating {
                        slot.public_ip = Some(ip);
                        slot.ip_checked_at = Some(Utc::now());
                        stored_static = true;
                    } else {
                        slot.public_ip = None;
                        slot.ip_checked_at = None;
                    }
                    slot.failures = 0;
                    slot.last_error.clear();
                }
                if stored_static {
                    st.batches.retain(|_, b| now < b.expires_at);
                    for batch in st.batches.values_mut() {
                        if batch.used_slots.contains_key(&spec.id) {
                            batch.reserve(&spec.id, Some(ip), now);
                        }
                    }
                }
                ProbeResult {
                    slot: spec.id.clone(),
                    country: spec.country.clone(),
                    city: spec.city.clone(),
                    endpoint: spec.target(),
                    public_ip: ip.to_string(),
                    latency_ms: started.elapsed().as_millis() as u64,
                    error: String::new(),
                }
            }
            Err(e) => {
                if spec.kind == Kind::RelaySocks && is_relay_exit_not_found(&e) {
                    self.trip_slot_immediately(&spec.id, "relay hostname not found");
                }
                ProbeResult {
                    slot: spec.id.clone(),
                    country: spec.country.clone(),
                    city: spec.city.clone(),
                    endpoint: spec.target(),
                    public_ip: String::new(),
                    latency_ms: started.elapsed().as_millis() as u64,
                    error: e.to_string(),
                }
            }
        }
    }

    /// Sets a slot's known public IP (used by inventory loader and tests).
    pub fn set_known_ip(&self, slot_id: &str, ip: IpAddr, checked_at: DateTime<Utc>) {
        let mut st = self.inner.state.lock().unwrap();
        if let Some(slot) = st.slot_by_id_mut(slot_id)
            && !slot.spec.rotating
        {
            slot.public_ip = Some(ip);
            slot.ip_checked_at = Some(checked_at);
        }
    }

    /// Returns eligible slot IDs whose cached exit IP is missing or at least
    /// `max_age` old, ordered oldest-first (missing IPs first).
    ///
    /// Skips providers/slots that do not support static IP probing (rotating
    /// slots, embedded Tor slots, and slots without `strict_unique_ip`),
    /// unopened direct WireGuard tunnels, and currently disabled slots.
    pub fn stale_ip_slots(&self, max_age: Duration) -> Vec<String> {
        self.stale_ip_slots_at(max_age, Utc::now(), Instant::now())
    }

    fn stale_ip_slots_at(
        &self,
        max_age: Duration,
        wall_now: DateTime<Utc>,
        mono_now: Instant,
    ) -> Vec<String> {
        let st = self.inner.state.lock().unwrap();
        let mut due: Vec<(Option<DateTime<Utc>>, String)> = Vec::new();
        for &idx in &st.order {
            let slot = &st.slots[idx];
            if !slot_supports_background_ip_refresh(slot, mono_now) {
                continue;
            }
            let is_due = match (slot.public_ip, slot.ip_checked_at) {
                (None, _) | (_, None) => true,
                (Some(_), Some(checked_at)) => match (wall_now - checked_at).to_std() {
                    Ok(age) => age >= max_age,
                    // Treat slightly future timestamps (clock skew) as fresh.
                    Err(_) => false,
                },
            };
            if is_due {
                due.push((slot.ip_checked_at, slot.spec.id.clone()));
            }
        }
        // Probe missing IPs first (`None`), then oldest timestamps first so slots
        // closest to the freshness cutoff are renewed first.
        due.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        due.into_iter().map(|(_, sid)| sid).collect()
    }

    /// Probes all currently eligible stale/missing slots with bounded concurrency,
    /// persisting `inventory_path` periodically and upon completion/cancellation.
    pub async fn refresh_stale_ips(
        &self,
        max_age: Duration,
        concurrency: usize,
        inventory_path: Option<&Path>,
        shutdown: &mut watch::Receiver<bool>,
    ) -> IpRefreshSummary {
        let started = Instant::now();
        let mut summary = IpRefreshSummary::default();
        if *shutdown.borrow() || self.inner.opts.ip_check_url.trim().is_empty() {
            summary.cancelled = *shutdown.borrow();
            summary.elapsed = started.elapsed();
            return summary;
        }

        let due = self.stale_ip_slots(max_age);
        summary.candidates = due.len();
        if due.is_empty() {
            summary.elapsed = started.elapsed();
            return summary;
        }

        let limit = concurrency.max(1);
        let mut queue = due.into_iter();
        let mut in_flight: JoinSet<ProbeResult> = JoinSet::new();
        let mut unsaved_updates = 0usize;

        while in_flight.len() < limit {
            let Some(sid) = queue.next() else { break };
            let pool = self.clone();
            in_flight.spawn(async move { pool.probe(&sid).await });
        }

        while !in_flight.is_empty() {
            tokio::select! {
                biased;
                res = shutdown.changed() => {
                    if res.is_err() || *shutdown.borrow() {
                        in_flight.abort_all();
                        while in_flight.join_next().await.is_some() {}
                        summary.cancelled = true;
                        break;
                    }
                }
                Some(joined) = in_flight.join_next() => {
                    if let Ok(probe_res) = joined {
                        summary.probed += 1;
                        if probe_res.error.is_empty() {
                            summary.succeeded += 1;
                            unsaved_updates += 1;
                            if unsaved_updates >= IP_REFRESH_PERSIST_BATCH
                                && let Some(path) = inventory_path
                            {
                                match self.save_inventory(path) {
                                    Ok(()) => unsaved_updates = 0,
                                    Err(e) => {
                                        tracing::warn!(
                                            error = %e,
                                            "failed to persist inventory during background IP refresh"
                                        );
                                    }
                                }
                            }
                        } else {
                            summary.failed += 1;
                            tracing::debug!(
                                slot = %probe_res.slot,
                                "background IP probe failed"
                            );
                        }
                    }

                    if !*shutdown.borrow() {
                        while in_flight.len() < limit {
                            let Some(sid) = queue.next() else { break };
                            let pool = self.clone();
                            in_flight.spawn(async move { pool.probe(&sid).await });
                        }
                    }
                }
            }
        }

        if unsaved_updates > 0
            && let Some(path) = inventory_path
            && let Err(e) = self.save_inventory(path)
        {
            tracing::warn!(
                error = %e,
                "failed to persist inventory after background IP refresh"
            );
        }

        summary.elapsed = started.elapsed();
        summary
    }

    /// Runs the proactive background IP refresh loop until `shutdown` signals `true`.
    ///
    /// Performs an initial sweep for slots missing an IP or older than
    /// `ip_refresh_interval / 2`, then re-checks every
    /// `ip_refresh_check_interval(ip_refresh_interval)` so cached IPs stay fresh
    /// well before crossing the `ip_refresh_interval` cutoff.
    pub async fn run_ip_refresh_loop(
        &self,
        inventory_path: Option<PathBuf>,
        mut shutdown: watch::Receiver<bool>,
    ) {
        let interval = self.inner.opts.ip_refresh_interval;
        if interval.is_zero() || self.inner.opts.ip_check_url.trim().is_empty() {
            return;
        }
        if *shutdown.borrow() {
            return;
        }

        let due_age = ip_refresh_due_age(interval);
        let check_every = ip_refresh_check_interval(interval);
        let concurrency = self.inner.opts.ip_check_concurrency.max(1);

        tracing::info!(
            refresh_interval = %crate::policy::format_go_duration(interval),
            due_age = %crate::policy::format_go_duration(due_age),
            check_interval = %crate::policy::format_go_duration(check_every),
            concurrency,
            "background IP refresh loop started"
        );

        let initial = self
            .refresh_stale_ips(
                due_age,
                concurrency,
                inventory_path.as_deref(),
                &mut shutdown,
            )
            .await;
        if initial.cancelled {
            if initial.candidates > 0 {
                tracing::info!(
                    candidates = initial.candidates,
                    probed = initial.probed,
                    succeeded = initial.succeeded,
                    failed = initial.failed,
                    elapsed_ms = initial.elapsed.as_millis() as u64,
                    "background IP refresh sweep cancelled"
                );
            }
            return;
        }
        if initial.candidates > 0 {
            tracing::info!(
                candidates = initial.candidates,
                probed = initial.probed,
                succeeded = initial.succeeded,
                failed = initial.failed,
                elapsed_ms = initial.elapsed.as_millis() as u64,
                "background IP refresh sweep complete"
            );
        } else {
            tracing::info!(
                due_age = %crate::policy::format_go_duration(due_age),
                "background IP refresh initial check: all eligible slots fresh"
            );
        }

        let mut ticker = tokio::time::interval(check_every);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        ticker.tick().await;

        loop {
            tokio::select! {
                res = shutdown.changed() => {
                    if res.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
                _ = ticker.tick() => {
                    let summary = self
                        .refresh_stale_ips(
                            due_age,
                            concurrency,
                            inventory_path.as_deref(),
                            &mut shutdown,
                        )
                        .await;
                    if summary.cancelled {
                        if summary.candidates > 0 {
                            tracing::info!(
                                candidates = summary.candidates,
                                probed = summary.probed,
                                succeeded = summary.succeeded,
                                failed = summary.failed,
                                elapsed_ms = summary.elapsed.as_millis() as u64,
                                "background IP refresh sweep cancelled"
                            );
                        }
                        break;
                    }
                    if summary.candidates > 0 {
                        tracing::info!(
                            candidates = summary.candidates,
                            probed = summary.probed,
                            succeeded = summary.succeeded,
                            failed = summary.failed,
                            elapsed_ms = summary.elapsed.as_millis() as u64,
                            "background IP refresh sweep complete"
                        );
                    }
                }
            }
        }
    }

    /// Pre-opens shared entry tunnels (for relay-socks) and up to `count`
    /// direct WireGuard slots.
    pub async fn warmup_tunnels(&self, count: usize) -> usize {
        let (entry_ids, wg_specs) = {
            let st = self.inner.state.lock().unwrap();
            let entry_ids: Vec<String> = st.entries.iter().map(|e| e.spec.id.clone()).collect();
            let wg_specs: Vec<Spec> = st
                .order
                .iter()
                .filter_map(|&idx| {
                    let s = &st.slots[idx];
                    (s.spec.kind == Kind::WireGuard).then(|| s.spec.clone())
                })
                .take(count)
                .collect();
            (entry_ids, wg_specs)
        };

        let mut opened = 0usize;
        for eid in entry_ids {
            if self.open_entry_by_id(&eid).await.is_ok() {
                opened += 1;
            }
        }
        for spec in wg_specs {
            if self.ensure_wg_open(&spec).await.is_ok() {
                opened += 1;
            }
        }
        opened
    }

    /// Bootstraps any configured embedded Tor backends.
    pub async fn warmup_tor(&self) -> usize {
        let tor_backends = {
            let st = self.inner.state.lock().unwrap();
            let mut seen_tor = HashSet::new();
            let mut tors: Vec<Arc<TorBackend>> = Vec::new();
            for &idx in &st.order {
                let s = &st.slots[idx];
                if let Some(ref b) = s.spec.tor_backend
                    && seen_tor.insert(b.id().to_string())
                {
                    tors.push(Arc::clone(b));
                }
            }
            tors
        };

        let mut opened = 0usize;
        for backend in tor_backends {
            if backend.bootstrap().await.is_ok() {
                opened += 1;
            }
        }
        opened
    }

    /// Pre-opens up to `count` entry tunnels (for relay-socks) or direct WireGuard
    /// slots, plus warms up any configured embedded Tor backends.
    pub async fn warmup(&self, count: usize) -> usize {
        self.warmup_tunnels(count).await + self.warmup_tor().await
    }

    /// Atomically persists known slot IPs, target cooldowns, and preferred rings
    /// in inventory JSON format (schema v2) with `0600` permissions.
    pub fn save_inventory(&self, path: &Path) -> io::Result<()> {
        let now = Instant::now();
        let wall_now = Utc::now();
        let inv = {
            let mut st = self.inner.state.lock().unwrap();
            self.expire_locked(&mut st, now);

            let mut slots = BTreeMap::new();
            for slot in &st.slots {
                if !slot.spec.rotating
                    && let Some(ip) = slot.public_ip
                {
                    slots.insert(
                        slot.spec.id.clone(),
                        InventoryIp {
                            public_ip: ip.to_string(),
                            checked_at: slot.ip_checked_at.unwrap_or(wall_now),
                        },
                    );
                }
            }

            let mut health: BTreeMap<String, InventoryHealth> = BTreeMap::new();
            for (target, pset) in &st.preferred {
                let mut pref = Vec::new();
                for item in &pset.items {
                    if now < item.expires_at {
                        pref.push(InventoryPreferred {
                            slot: item.slot_id.clone(),
                            public_ip: item.public_ip.map(|ip| ip.to_string()).unwrap_or_default(),
                            expires_at: item.expires_at_wall,
                        });
                    }
                }
                if !pref.is_empty() {
                    health.entry(target.clone()).or_default().preferred = pref;
                }
            }
            for (target, ips) in &st.ip_cooldowns_wall {
                let mut cds = BTreeMap::new();
                for (ip, &until_wall) in ips {
                    if until_wall > wall_now {
                        cds.insert(ip.to_string(), until_wall);
                    }
                }
                if !cds.is_empty() {
                    health.entry(target.clone()).or_default().cooldowns = cds;
                }
            }

            InventoryFile {
                version: 2,
                saved_at: wall_now,
                ip_check_url: self.inner.opts.ip_check_url.clone(),
                slots,
                health,
            }
        };

        let parent = match path.parent() {
            Some(p) if !p.as_os_str().is_empty() => {
                std::fs::create_dir_all(p)?;
                p
            }
            _ => Path::new("."),
        };
        let json = serde_json::to_vec_pretty(&inv)
            .map_err(|e| io::Error::other(format!("serialize inventory: {e}")))?;
        let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
        #[cfg(unix)]
        let _ = tmp
            .as_file()
            .set_permissions(std::fs::Permissions::from_mode(0o600));
        tmp.as_file_mut().write_all(&json)?;
        tmp.as_file_mut().flush()?;
        tmp.persist(path).map_err(|e| e.error)?;
        Ok(())
    }

    /// Restores known slot IPs, target cooldowns, and preferred rings from an
    /// inventory JSON file (schema v2; missing file is treated as 0 loaded).
    pub fn load_inventory(&self, path: &Path) -> io::Result<usize> {
        let data = match std::fs::read(path) {
            Ok(d) => d,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(0),
            Err(e) => return Err(e),
        };
        let inv: InventoryFile = serde_json::from_slice(&data).map_err(|e| {
            io::Error::new(io::ErrorKind::InvalidData, format!("parse inventory: {e}"))
        })?;

        let now = Instant::now();
        let wall_now = Utc::now();
        let mut st = self.inner.state.lock().unwrap();
        let mut loaded = 0usize;

        for (id, item) in inv.slots {
            if let Ok(ip) = item.public_ip.parse::<IpAddr>()
                && let Some(slot) = st.slot_by_id_mut(&id)
                && !slot.spec.rotating
            {
                slot.public_ip = Some(ip);
                slot.ip_checked_at = Some(item.checked_at);
                loaded += 1;
            }
        }

        let max_pref = self.inner.opts.max_preferred_per_target;
        for (target, h) in inv.health {
            let target_norm = target.trim().to_ascii_lowercase();
            if target_norm.is_empty() {
                continue;
            }
            for pref in h.preferred {
                if pref.expires_at <= wall_now || !st.by_id.contains_key(&pref.slot) {
                    continue;
                }
                if let Ok(rem) = (pref.expires_at - wall_now).to_std() {
                    let ip = pref.public_ip.parse::<IpAddr>().ok();
                    st.preferred
                        .entry(target_norm.clone())
                        .or_default()
                        .remember(pref.slot, ip, now + rem, pref.expires_at, max_pref);
                }
            }
            for (ip_str, until_wall) in h.cooldowns {
                if until_wall <= wall_now {
                    continue;
                }
                if let (Ok(ip), Ok(rem)) =
                    (ip_str.parse::<IpAddr>(), (until_wall - wall_now).to_std())
                {
                    st.ip_cooldowns
                        .entry(target_norm.clone())
                        .or_default()
                        .insert(ip, now + rem);
                    st.ip_cooldowns_wall
                        .entry(target_norm.clone())
                        .or_default()
                        .insert(ip, until_wall);
                }
            }
        }

        Ok(loaded)
    }

    /// Atomically reconciles `Kind::RelaySocks` slots while preserving all other
    /// provider slots (`WireGuard`, `DirectSocks`, `Tor`).
    pub fn reconcile_relay_slots(
        &self,
        specs: Vec<Spec>,
    ) -> Result<RelayReconcileResult, PoolError> {
        if specs.is_empty() {
            return Err(PoolError::InvalidInput(
                "relay refresh contains no slots".into(),
            ));
        }
        let mut next_specs: HashMap<String, Spec> = HashMap::with_capacity(specs.len());
        for spec in specs {
            if spec.kind != Kind::RelaySocks {
                return Err(PoolError::InvalidInput(
                    "relay refresh contains a non-relay slot".into(),
                ));
            }
            if spec.id.is_empty() {
                return Err(PoolError::InvalidInput(
                    "relay refresh contains an empty slot id".into(),
                ));
            }
            if next_specs.contains_key(&spec.id) {
                return Err(PoolError::InvalidInput(format!(
                    "duplicate relay slot {:?}",
                    spec.id
                )));
            }
            next_specs.insert(spec.id.clone(), spec);
        }

        let mut st = self.inner.state.lock().unwrap();
        if st.closing {
            return Err(PoolError::Closed);
        }

        for id in next_specs.keys() {
            if let Some(existing) = st.slot_by_id(id)
                && existing.spec.kind != Kind::RelaySocks
            {
                return Err(PoolError::InvalidInput(format!(
                    "relay slot collides with non-relay slot {id:?}"
                )));
            }
        }

        let old_relay_count = st
            .slots
            .iter()
            .filter(|s| s.spec.kind == Kind::RelaySocks)
            .count();

        let mut retained = 0usize;
        let mut added = 0usize;
        let mut next_slots: Vec<SlotState> = Vec::with_capacity(st.slots.len());
        let mut removed_slots: HashMap<String, SlotState> = HashMap::new();

        for slot in st.slots.drain(..) {
            if slot.spec.kind != Kind::RelaySocks {
                next_slots.push(slot);
            } else if let Some(updated) = next_specs.remove(&slot.spec.id) {
                let mut kept = slot;
                kept.spec = updated;
                next_slots.push(kept);
                retained += 1;
            } else {
                removed_slots.insert(slot.spec.id.clone(), slot);
            }
        }
        for (_, spec) in next_specs {
            next_slots.push(SlotState::new(spec));
            added += 1;
        }

        let removed = old_relay_count.saturating_sub(retained);
        next_slots.sort_by(|a, b| a.spec.id.cmp(&b.spec.id));
        let mut by_id = HashMap::with_capacity(next_slots.len());
        let mut order = Vec::with_capacity(next_slots.len());
        for (idx, slot) in next_slots.iter().enumerate() {
            by_id.insert(slot.spec.id.clone(), idx);
            order.push(idx);
        }
        st.slots = next_slots;
        st.by_id = by_id;
        st.order = order;
        let dropped_sessions: Vec<String> = st
            .sessions
            .iter()
            .filter(|(_, s)| !st.by_id.contains_key(&s.slot_id))
            .map(|(k, _)| k.clone())
            .collect();
        for key in dropped_sessions {
            if let Some(binding) = st.sessions.remove(&key) {
                evict_dynamic_tor_session_from(
                    &st.slots,
                    &st.by_id,
                    Some(&removed_slots),
                    &binding,
                );
            }
        }

        Ok(RelayReconcileResult {
            added,
            removed,
            retained,
        })
    }

    /// Atomically reconciles shared WireGuard entry tunnels without disturbing
    /// healthy entries whose ID and endpoint are unchanged.
    pub fn reconcile_entries(&self, entries: Vec<Slot>) -> Result<EntryReconcileResult, PoolError> {
        if entries.is_empty() {
            return Err(PoolError::InvalidInput(
                "entry refresh contains no entries".into(),
            ));
        }
        let mut seen = HashSet::new();
        for slot in &entries {
            if slot.id.is_empty() {
                return Err(PoolError::InvalidInput(
                    "entry refresh contains an empty entry id".into(),
                ));
            }
            if !seen.insert(slot.id.clone()) {
                return Err(PoolError::InvalidInput(format!(
                    "duplicate entry {:?}",
                    slot.id
                )));
            }
        }

        let mut st = self.inner.state.lock().unwrap();
        if st.closing {
            return Err(PoolError::Closed);
        }

        let mut existing: HashMap<String, EntryState> = st
            .entries
            .drain(..)
            .map(|e| (e.spec.id.clone(), e))
            .collect();

        let mut next = Vec::with_capacity(entries.len());
        let mut added = 0usize;
        let mut retained = 0usize;

        for slot in entries {
            if let Some(mut cur) = existing.remove(&slot.id)
                && cur.spec.endpoint == slot.endpoint
            {
                cur.spec = slot;
                next.push(cur);
                retained += 1;
                continue;
            }
            next.push(EntryState::new(slot));
            added += 1;
        }

        let removed = existing.len();
        for (_, mut retired) in existing {
            if let Some(tun) = retired.tunnel.take() {
                tokio::spawn(async move { tun.close().await });
            }
        }

        st.entries = next;
        Ok(EntryReconcileResult {
            added,
            removed,
            retained,
        })
    }

    /// Runs one maintenance sweep: expires sessions/batches/cooldowns and closes
    /// idle WireGuard tunnels past `idle_ttl`.
    pub fn maintain(&self) {
        let now = Instant::now();
        let mut st = self.inner.state.lock().unwrap();
        self.expire_locked(&mut st, now);
        self.prune_tunnel_opens_locked(&mut st, now);
        if !self.inner.opts.idle_ttl.is_zero() {
            let idle_ttl = self.inner.opts.idle_ttl;
            for slot in &mut st.slots {
                if slot.is_open()
                    && slot.leases == 0
                    && now.duration_since(slot.last_used) >= idle_ttl
                    && let Some(tun) = slot.tunnel.take()
                {
                    tokio::spawn(async move { tun.close().await });
                }
            }
        }
    }

    /// Gracefully shuts down all open WireGuard slot and entry tunnels.
    pub async fn close(&self) {
        let tunnels: Vec<Arc<Tunnel>> = {
            let mut st = self.inner.state.lock().unwrap();
            st.closing = true;
            let mut out = Vec::new();
            for slot in &mut st.slots {
                if let Some(t) = slot.tunnel.take() {
                    out.push(t);
                }
                if let Some(n) = slot.opening.take() {
                    n.notify_waiters();
                }
            }
            for entry in &mut st.entries {
                if let Some(t) = entry.tunnel.take() {
                    out.push(t);
                }
                if let Some(n) = entry.opening.take() {
                    n.notify_waiters();
                }
            }
            out
        };
        for tun in tunnels {
            tun.close().await;
        }
    }

    fn session_ttl(&self, pol: &Policy) -> Duration {
        if !pol.ttl.is_zero() {
            pol.ttl
        } else {
            self.inner.opts.session_ttl
        }
    }

    fn batch_ttl(&self, pol: &Policy) -> Duration {
        if !pol.batch_ttl.is_zero() {
            pol.batch_ttl
        } else {
            self.inner.opts.batch_ttl
        }
    }

    fn expire_locked(&self, st: &mut PoolState, now: Instant) {
        st.last_expire = Some(now);
        let expired_sessions: Vec<String> = st
            .sessions
            .iter()
            .filter(|(_, s)| now >= s.expires_at)
            .map(|(k, _)| k.clone())
            .collect();
        for key in expired_sessions {
            if let Some(binding) = st.sessions.remove(&key) {
                evict_dynamic_tor_session(&st.slots, &st.by_id, &binding);
            }
        }
        st.batches.retain(|_, b| now < b.expires_at);
        for slot in &mut st.slots {
            slot.prune_cooldowns(now);
        }
        for pset in st.preferred.values_mut() {
            pset.prune(now);
        }
        st.preferred.retain(|_, p| !p.items.is_empty());
        for (target, ips) in st.ip_cooldowns.iter_mut() {
            let expired: Vec<IpAddr> = ips
                .iter()
                .filter_map(|(&ip, &until)| (now >= until).then_some(ip))
                .collect();
            for ip in expired {
                ips.remove(&ip);
                if let Some(wmap) = st.ip_cooldowns_wall.get_mut(target) {
                    wmap.remove(&ip);
                }
            }
        }
        st.ip_cooldowns.retain(|_, m| !m.is_empty());
        st.ip_cooldowns_wall.retain(|_, m| !m.is_empty());
    }

    fn prune_tunnel_opens_locked(&self, st: &mut PoolState, now: Instant) {
        let win = self.inner.opts.new_tunnel_window;
        if win.is_zero() {
            st.tunnel_opens_window.clear();
            return;
        }
        while let Some(&front) = st.tunnel_opens_window.front() {
            if now.duration_since(front) >= win {
                st.tunnel_opens_window.pop_front();
            } else {
                break;
            }
        }
    }

    fn record_entry_latency(
        &self,
        entry_id: &str,
        exit_country: &str,
        exit_city: &str,
        observed: Duration,
    ) {
        let mut st = self.inner.state.lock().unwrap();
        if let Some(entry) = st.entries.iter_mut().find(|e| e.spec.id == entry_id) {
            entry.record_latency_for(exit_country, exit_city, observed);
        }
    }
}

pub(crate) fn is_relay_exit_not_found(err: &io::Error) -> bool {
    err.get_ref()
        .and_then(|inner| inner.downcast_ref::<crate::wgtunnel::InTunnelDnsNotFound>())
        .is_some()
}

pub(crate) fn proved_entry_alive(err: &io::Error) -> bool {
    err.get_ref()
        .and_then(|inner| inner.downcast_ref::<SocksDialError>())
        .is_some_and(SocksDialError::proved_proxy_alive)
        || is_relay_exit_not_found(err)
}

fn socks_dial_error_to_io(err: SocksDialError) -> io::Error {
    io::Error::new(err.io_error_kind(), err)
}

fn slot_matches_slot_filter(slot: &SlotState, filter: &SlotFilter) -> bool {
    if !filter.provider.is_empty() && !slot.spec.provider.eq_ignore_ascii_case(&filter.provider) {
        return false;
    }
    if !filter.country.is_empty() && !slot.spec.country.eq_ignore_ascii_case(&filter.country) {
        return false;
    }
    if !filter.city.is_empty() && !slot.spec.city.eq_ignore_ascii_case(&filter.city) {
        return false;
    }
    if filter.open_only && !slot.is_open() {
        return false;
    }
    true
}

/// Filters `candidates` down to those with `failures < failure_threshold` in
/// place when at least one healthy candidate exists.
fn filter_non_degraded_candidates(
    st: &PoolState,
    mut candidates: Vec<usize>,
    failure_threshold: usize,
) -> Vec<usize> {
    if candidates.len() <= 1 {
        return candidates;
    }
    if candidates
        .iter()
        .any(|&idx| st.slots[idx].failures < failure_threshold)
    {
        candidates.retain(|&idx| st.slots[idx].failures < failure_threshold);
    }
    candidates
}

/// Filters `candidates` down to those with the fewest active live sticky
/// sessions bound to their slot index and non-rotating measured `public_ip`.
/// Candidates with 0 active sessions on both slot and IP rank strictly first.
fn filter_least_used_session_candidates(
    st: &PoolState,
    candidates: Vec<usize>,
    session_name: &str,
    now: Instant,
) -> Vec<usize> {
    if candidates.len() <= 1 {
        return candidates;
    }

    let mut slot_sessions: HashMap<usize, usize> = HashMap::new();
    let mut ip_sessions: HashMap<IpAddr, usize> = HashMap::new();

    for (name, binding) in &st.sessions {
        if now >= binding.expires_at || name == session_name {
            continue;
        }
        if let Some(&idx) = st.by_id.get(&binding.slot_id) {
            *slot_sessions.entry(idx).or_default() += 1;
            let slot = &st.slots[idx];
            if !slot.spec.rotating
                && let Some(ip) = slot.public_ip
            {
                *ip_sessions.entry(ip).or_default() += 1;
            }
        }
    }
    for (name, sid) in &st.pending_sessions {
        if name == session_name || st.sessions.contains_key(name) {
            continue;
        }
        if let Some(&idx) = st.by_id.get(sid) {
            *slot_sessions.entry(idx).or_default() += 1;
            let slot = &st.slots[idx];
            if !slot.spec.rotating
                && let Some(ip) = slot.public_ip
            {
                *ip_sessions.entry(ip).or_default() += 1;
            }
        }
    }

    let mut best_key: Option<(usize, usize)> = None;
    let mut best: Vec<usize> = Vec::new();
    for idx in candidates {
        let slot_cnt = slot_sessions.get(&idx).copied().unwrap_or(0);
        let slot = &st.slots[idx];
        let ip_cnt = (!slot.spec.rotating)
            .then_some(slot.public_ip)
            .flatten()
            .and_then(|ip| ip_sessions.get(&ip).copied())
            .unwrap_or(0);
        let key = (ip_cnt.max(slot_cnt), slot_cnt);
        match best_key {
            None => {
                best_key = Some(key);
                best.push(idx);
            }
            Some(cur) if key < cur => {
                best_key = Some(key);
                best.clear();
                best.push(idx);
            }
            Some(cur) if key == cur => {
                best.push(idx);
            }
            Some(_) => {}
        }
    }
    best
}

fn slot_supports_background_ip_refresh(slot: &SlotState, mono_now: Instant) -> bool {
    if slot.spec.rotating || slot.spec.kind == Kind::Tor || !slot.spec.capabilities.strict_unique_ip
    {
        return false;
    }
    if slot.spec.kind == Kind::WireGuard && !slot.is_open() {
        return false;
    }
    if slot.disabled_until.is_some_and(|u| mono_now < u) {
        return false;
    }
    true
}

struct AcquisitionReservationGuard {
    pool: Pool,
    reservation: Option<AcquisitionReservation>,
}

impl AcquisitionReservationGuard {
    fn take(&mut self) -> AcquisitionReservation {
        self.reservation
            .take()
            .expect("AcquisitionReservationGuard taken twice")
    }
}

impl Drop for AcquisitionReservationGuard {
    fn drop(&mut self) {
        if let Some(ref res) = self.reservation {
            self.pool.rollback_acquisition(res);
        }
    }
}

struct PendingSlotOpenGuard {
    pool: Pool,
    slot_id: String,
    armed: bool,
}

impl PendingSlotOpenGuard {
    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for PendingSlotOpenGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let Ok(mut st) = self.pool.inner.state.lock() else {
            return;
        };
        st.pending_tunnel_opens = st.pending_tunnel_opens.saturating_sub(1);
        if let Some(slot) = st.slot_by_id_mut(&self.slot_id)
            && let Some(n) = slot.opening.take()
        {
            n.notify_waiters();
        }
    }
}

struct PendingEntryOpenGuard {
    pool: Pool,
    entry_id: String,
    armed: bool,
}

impl PendingEntryOpenGuard {
    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for PendingEntryOpenGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let Ok(mut st) = self.pool.inner.state.lock() else {
            return;
        };
        st.pending_tunnel_opens = st.pending_tunnel_opens.saturating_sub(1);
        if let Some(entry) = st.entries.iter_mut().find(|e| e.spec.id == self.entry_id)
            && let Some(n) = entry.opening.take()
        {
            n.notify_waiters();
        }
    }
}

fn ip_cooling_down_locked(st: &PoolState, target: &str, ip: IpAddr, now: Instant) -> bool {
    if target.is_empty() {
        return false;
    }
    st.ip_cooldowns
        .get(target)
        .and_then(|m| m.get(&ip))
        .is_some_and(|&until| now < until)
}

fn close_slot_idx_locked(st: &mut PoolState, idx: usize) {
    if let Some(slot) = st.slots.get_mut(idx)
        && let Some(tun) = slot.tunnel.take()
    {
        tokio::spawn(async move { tun.close().await });
    }
}

fn effective_country(spec: &Spec, pol: &Policy, country_idx: Option<usize>) -> String {
    if !spec.country.is_empty() {
        spec.country.clone()
    } else if !pol.countries.is_empty() {
        let idx = country_idx.unwrap_or(0) % pol.countries.len();
        pol.countries[idx].clone()
    } else {
        String::new()
    }
}

fn compute_tor_session_key(spec: &Spec, pol: &Policy) -> Option<String> {
    if spec.kind != Kind::Tor {
        return None;
    }
    if let Some(ref s) = spec.tor_session {
        return Some(s.clone());
    }
    if !pol.session.is_empty() {
        return Some(format!("sess:{}", pol.session));
    }
    None
}

fn evict_dynamic_tor_session(
    slots: &[SlotState],
    by_id: &HashMap<String, usize>,
    binding: &SessionBinding,
) {
    evict_dynamic_tor_session_from(slots, by_id, None, binding);
}

fn evict_dynamic_tor_session_from(
    slots: &[SlotState],
    by_id: &HashMap<String, usize>,
    removed_slots: Option<&HashMap<String, SlotState>>,
    binding: &SessionBinding,
) {
    let Some(ref tor_key) = binding.tor_session_key else {
        return;
    };
    let slot = by_id
        .get(&binding.slot_id)
        .map(|&idx| &slots[idx])
        .or_else(|| removed_slots.and_then(|m| m.get(&binding.slot_id)));
    let Some(slot) = slot else {
        return;
    };
    if slot.spec.tor_session.as_deref() == Some(tor_key.as_str()) {
        return;
    }
    if let Some(ref backend) = slot.spec.tor_backend {
        backend.rotate_session(tor_key);
    }
}

fn penalize_entry(entry: &mut EntryState, err: &str, base_cooldown: Duration) {
    entry.failures += 1;
    entry.last_error = err.to_string();
    if entry.failures >= ENTRY_FAILURE_THRESHOLD {
        let shift = (entry.failures - ENTRY_FAILURE_THRESHOLD).min(5) as u32;
        let cd = (base_cooldown * (1u32 << shift)).min(Duration::from_secs(10 * 60));
        entry.disabled_until = Some(Instant::now() + cd);
        if let Some(tun) = entry.tunnel.take() {
            tokio::spawn(async move { tun.close().await });
        }
    }
}

fn record_tunnel_metric(
    metrics: &mut MetricsState,
    role: TunnelRole,
    result: TunnelResult,
    elapsed: Duration,
) {
    *metrics.tunnel_opens.entry((role, result)).or_default() += 1;
    metrics
        .tunnel_durations
        .entry((role, result))
        .or_default()
        .observe(TUNNEL_DURATION_BUCKETS, elapsed.as_secs_f64());
}

async fn open_and_handshake(slot: Slot, timeout: Duration) -> Result<Tunnel, String> {
    let tun = Tunnel::open(slot).await.map_err(|e| e.to_string())?;
    if let Err(e) = tun.wait_handshake(timeout).await {
        tun.close().await;
        return Err(e.to_string());
    }
    Ok(tun)
}

// ---------------------------------------------------------------------------
// Built-in Dialers for all 4 egress kinds
// ---------------------------------------------------------------------------

struct WgDialer {
    tunnel: Arc<Tunnel>,
}

impl Dialer for WgDialer {
    fn dial<'a>(&'a self, host: &'a str, port: u16, timeout: Duration) -> DialFuture<'a> {
        Box::pin(async move {
            let stream = self.tunnel.dial_tcp(host, port, timeout).await?;
            let peer_addr = Some(stream.peer_addr());
            let local_addr = Some(stream.local_addr());
            Ok(DialedConn {
                stream: Box::pin(stream),
                peer_addr,
                local_addr,
            })
        })
    }
}

struct RelaySocksDialer {
    pool: Pool,
    entry_id: String,
    exit_country: String,
    exit_city: String,
    tunnel: Arc<Tunnel>,
    socks_addr: String,
}

impl Dialer for RelaySocksDialer {
    fn dial<'a>(&'a self, host: &'a str, port: u16, timeout: Duration) -> DialFuture<'a> {
        Box::pin(async move {
            let deadline = tokio::time::Instant::now() + timeout;
            let (proxy_host, proxy_port) = crate::catalog::split_host_port(&self.socks_addr)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
            let connect_timeout = timeout.min(RELAY_CONNECT_TIMEOUT);
            // Measure only the pure entry->exit TCP connect RTT (excluding
            // in-tunnel DNS lookup latency) so DNS cache misses and slow
            // third-party origins never distort entry routing EWMAs.
            let (mut stream, entry_exit_rtt) = self
                .tunnel
                .dial_tcp_measured(
                    proxy_host,
                    proxy_port,
                    connect_timeout,
                    Some(RELAY_DNS_CACHE_TTL),
                )
                .await?;
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "relay socks5 dial timed out",
                ));
            }
            let negotiate_res =
                socksdial::negotiate(&mut stream, host, port, None, Some(remaining)).await;
            match negotiate_res {
                Ok(()) => {
                    self.pool.record_entry_latency(
                        &self.entry_id,
                        &self.exit_country,
                        &self.exit_city,
                        entry_exit_rtt,
                    );
                }
                Err(err) => {
                    if err.proved_proxy_alive() {
                        self.pool.record_entry_latency(
                            &self.entry_id,
                            &self.exit_country,
                            &self.exit_city,
                            entry_exit_rtt,
                        );
                    }
                    return Err(socks_dial_error_to_io(err));
                }
            }
            let local_addr = Some(stream.local_addr());
            Ok(DialedConn {
                stream: Box::pin(stream),
                peer_addr: None,
                local_addr,
            })
        })
    }
}

struct DirectSocksDialer {
    socks_addr: String,
    auth: Option<SocksAuth>,
}

impl Dialer for DirectSocksDialer {
    fn dial<'a>(&'a self, host: &'a str, port: u16, timeout: Duration) -> DialFuture<'a> {
        Box::pin(async move {
            let deadline = tokio::time::Instant::now() + timeout;
            let mut stream =
                tokio::time::timeout_at(deadline, TcpStream::connect(&self.socks_addr))
                    .await
                    .map_err(|_| {
                        io::Error::new(io::ErrorKind::TimedOut, "direct socks5 connect timed out")
                    })??;
            let _ = stream.set_nodelay(true);
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "direct socks5 dial timed out",
                ));
            }
            socksdial::negotiate(&mut stream, host, port, self.auth.as_ref(), Some(remaining))
                .await
                .map_err(socks_dial_error_to_io)?;
            let local_addr = stream.local_addr().ok();
            Ok(DialedConn {
                stream: Box::pin(stream),
                peer_addr: None,
                local_addr,
            })
        })
    }
}

struct TorDialer {
    backend: Arc<TorBackend>,
    session_key: Option<String>,
    country: Option<String>,
}

impl Dialer for TorDialer {
    fn dial<'a>(&'a self, host: &'a str, port: u16, timeout: Duration) -> DialFuture<'a> {
        Box::pin(async move {
            let stream = self
                .backend
                .dial(
                    self.session_key.as_deref(),
                    self.country.as_deref(),
                    host,
                    port,
                    timeout,
                )
                .await?;
            Ok(DialedConn {
                stream: Box::pin(stream),
                peer_addr: None,
                local_addr: None,
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::TorConfig;
    use crate::pool::metrics::render_prometheus;
    use crate::pool::spec::{ExitSpec, specs_from_exits, specs_from_tor};
    use std::net::{Ipv4Addr, SocketAddr};

    struct DummyDialer;
    impl Dialer for DummyDialer {
        fn dial<'a>(&'a self, _host: &'a str, _port: u16, _timeout: Duration) -> DialFuture<'a> {
            Box::pin(async move {
                let (a, _b) = tokio::io::duplex(1024);
                Ok(DialedConn {
                    stream: Box::pin(a),
                    peer_addr: Some(SocketAddr::new(
                        IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
                        443,
                    )),
                    local_addr: None,
                })
            })
        }
    }

    fn dummy_entry(id: &str, cc: &str) -> Slot {
        Slot {
            id: id.into(),
            country: cc.into(),
            city: "fra".into(),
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

    fn relay_specs() -> Vec<Spec> {
        specs_from_exits(vec![
            ExitSpec {
                id: "de-fra-001".into(),
                country: "de".into(),
                city: "fra".into(),
                provider: "mullvad".into(),
                socks_addr: "10.124.0.1:1080".into(),
            },
            ExitSpec {
                id: "de-fra-002".into(),
                country: "de".into(),
                city: "fra".into(),
                provider: "mullvad".into(),
                socks_addr: "10.124.0.2:1080".into(),
            },
            ExitSpec {
                id: "us-nyc-001".into(),
                country: "us".into(),
                city: "nyc".into(),
                provider: "mullvad".into(),
                socks_addr: "10.124.0.3:1080".into(),
            },
        ])
    }

    fn test_opts() -> PoolOptions {
        PoolOptions {
            rng_seed: Some(42),
            dialer_factory: Some(Arc::new(|_| Ok(Arc::new(DummyDialer)))),
            ..PoolOptions::default()
        }
    }

    #[tokio::test]
    async fn sticky_session_and_rotation() {
        let pool = Pool::new_with_specs(
            relay_specs(),
            vec![dummy_entry("de-entry", "de")],
            test_opts(),
        )
        .unwrap();

        let pol = Policy::parse("cc=de;sess=alice").unwrap();
        let l1 = pool.acquire(&pol, "example.com").await.unwrap();
        let l2 = pool.acquire(&pol, "example.com").await.unwrap();
        assert_eq!(l1.slot.id, l2.slot.id);
        assert!(pool.session("alice").is_some());
        l1.release();
        l2.release();

        assert!(pool.rotate("alice"));
        assert!(pool.session("alice").is_none());
    }

    #[tokio::test]
    async fn unique_batch_exhaustion_and_oldest_burn_recycle() {
        let pool = Pool::new_with_specs(
            relay_specs(),
            vec![dummy_entry("de-entry", "de")],
            test_opts(),
        )
        .unwrap();
        pool.set_known_ip("de-fra-001", "198.51.100.10".parse().unwrap(), Utc::now());
        pool.set_known_ip("de-fra-002", "198.51.100.20".parse().unwrap(), Utc::now());

        let pol = Policy::parse("cc=de;uniq=job1").unwrap();
        let l1 = pool.acquire(&pol, "").await.unwrap();
        let l2 = pool.acquire(&pol, "").await.unwrap();
        assert_ne!(l1.slot.id, l2.slot.id);
        let first_id = l1.slot.id.clone();
        l1.release();
        l2.release();

        // Exhausted without brecycle=1
        assert!(matches!(
            pool.acquire(&pol, "").await,
            Err(PoolError::BatchFull)
        ));

        // With brecycle=1, recycles the oldest burned exit (`first_id`)!
        let pol_rec = Policy::parse("cc=de;uniq=job1;brecycle=1").unwrap();
        let l3 = pool.acquire(&pol_rec, "").await.unwrap();
        assert_eq!(l3.slot.id, first_id);
        l3.release();
    }

    #[tokio::test]
    async fn report_cooldown_prefer_ring_and_inventory_roundtrip() {
        let pool = Pool::new_with_specs(
            relay_specs(),
            vec![dummy_entry("de-entry", "de")],
            test_opts(),
        )
        .unwrap();
        pool.set_known_ip("de-fra-001", "198.51.100.10".parse().unwrap(), Utc::now());
        pool.set_known_ip("de-fra-002", "198.51.100.20".parse().unwrap(), Utc::now());

        // Prefer de-fra-002 for target.example
        let pref = pool
            .prefer(PreferInput {
                slot: "de-fra-002".into(),
                target: "target.example".into(),
                ttl: Some(Duration::from_secs(300)),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(pref.preferred_count, 1);

        let pol = Policy::parse("cc=de").unwrap();
        let l = pool.acquire(&pol, "target.example").await.unwrap();
        assert_eq!(l.slot.id, "de-fra-002");
        l.release();

        // Report de-fra-002 blocked on target.example -> removed from prefer & cooled down
        let rep = pool
            .report(ReportInput {
                slot: "de-fra-002".into(),
                target: "target.example".into(),
                status: "blocked".into(),
                cooldown: Some(Duration::from_secs(300)),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(rep.affected_slots, 1);

        // Next acquisition must pick de-fra-001!
        let l2 = pool.acquire(&pol, "target.example").await.unwrap();
        assert_eq!(l2.slot.id, "de-fra-001");
        l2.release();

        // Save and reload inventory into a fresh pool.
        let dir = tempfile::tempdir().unwrap();
        let inv_path = dir.path().join("inventory.json");
        pool.save_inventory(&inv_path).unwrap();

        let pool2 = Pool::new_with_specs(
            relay_specs(),
            vec![dummy_entry("de-entry", "de")],
            test_opts(),
        )
        .unwrap();
        assert_eq!(pool2.load_inventory(&inv_path).unwrap(), 2);
        // Cooldown persisted -> target.example still avoids de-fra-002!
        let l3 = pool2.acquire(&pol, "target.example").await.unwrap();
        assert_eq!(l3.slot.id, "de-fra-001");
        l3.release();
    }

    #[tokio::test]
    async fn tor_provider_supports_dynamic_country_and_capabilities() {
        let tor_cfg = TorConfig {
            state_dir: "/tmp/ge-test-tor-s".into(),
            cache_dir: "/tmp/ge-test-tor-c".into(),
            sessions: 0,
            country: String::new(),
            bootstrap_timeout: Duration::from_secs(30),
        };
        let backend = Arc::new(TorBackend::new("tor".into(), tor_cfg));
        let mut specs = relay_specs();
        specs.extend(specs_from_tor("tor", backend));

        let pool =
            Pool::new_with_specs(specs, vec![dummy_entry("de-entry", "de")], test_opts()).unwrap();

        let providers = pool.providers();
        assert_eq!(providers.len(), 2);
        let tor_info = providers.iter().find(|p| p.id == "tor").unwrap();
        assert!(tor_info.capabilities.zero_credential);
        assert!(tor_info.capabilities.country_filter);
        assert!(tor_info.capabilities.rotating_exit);
        assert!(!tor_info.capabilities.city_filter);

        // Request jp via Tor (even though tor spec.country == "")!
        let pol = Policy::parse("provider=tor;cc=jp").unwrap();
        let lease = pool.acquire(&pol, "example.com").await.unwrap();
        assert_eq!(lease.slot.provider, "tor");
        assert_eq!(lease.selected_country, "jp");
        lease.release();

        // City filter must NOT match Tor (city_filter == false)
        let pol_city = Policy::parse("provider=tor;city=jp-tyo").unwrap();
        assert!(matches!(
            pool.acquire(&pol_city, "").await,
            Err(PoolError::NoCandidate)
        ));
    }

    #[tokio::test]
    async fn entry_fault_isolation_and_destination_refused_distinction() {
        let pool = Pool::new_with_specs(
            relay_specs(),
            vec![dummy_entry("de-entry", "de")],
            test_opts(),
        )
        .unwrap();
        let pol = Policy::parse("cc=de").unwrap();
        let lease = pool.acquire(&pol, "").await.unwrap();

        // DestinationRefused must blame the exit slot, NOT the entry tunnel!
        let dest_err = io::Error::other(SocksDialError::DestinationRefused(
            "connection refused".into(),
        ));
        pool.note_dial_failure(&lease, &dest_err);
        assert_eq!(pool.entries()[0].failures, 0);

        // Generic entry dial failure blames the entry tunnel; 3 strikes disables it.
        let entry_err = io::Error::new(io::ErrorKind::BrokenPipe, "tunnel reset");
        for _ in 0..3 {
            pool.note_dial_failure(&lease, &entry_err);
        }
        assert_eq!(pool.entries()[0].failures, 3);
        let prom = render_prometheus(&pool.metrics_snapshot());
        assert!(prom.contains("global_egress_entry_failures_total{reason=\"dial\"} 3"));
        assert!(prom.contains("global_egress_entry_state{state=\"disabled\"} 1"));
    }

    #[tokio::test]
    async fn connect_timeout_blames_slot_not_entry_and_preserves_timed_out_kind() {
        let pool = Pool::new_with_specs(
            relay_specs(),
            vec![dummy_entry("de-entry", "de")],
            test_opts(),
        )
        .unwrap();
        let pol = Policy::parse("cc=de").unwrap();
        let lease = pool.acquire(&pol, "").await.unwrap();

        let connect_to_err = socks_dial_error_to_io(SocksDialError::ConnectTimeout);
        assert_eq!(connect_to_err.kind(), io::ErrorKind::TimedOut);
        assert!(proved_entry_alive(&connect_to_err));

        pool.note_dial_failure(&lease, &connect_to_err);
        assert_eq!(
            pool.entries()[0].failures,
            0,
            "ConnectTimeout after successful greeting must not penalize entry tunnel"
        );
        let slot_before = pool
            .slots(&SlotFilter::default())
            .into_iter()
            .find(|s| s.id == lease.slot.id)
            .unwrap();
        assert_eq!(slot_before.failures, 1);

        // A subsequent successful dial must reset the slot's failure streak.
        pool.note_dial_success(&lease);
        let slot_after = pool
            .slots(&SlotFilter::default())
            .into_iter()
            .find(|s| s.id == lease.slot.id)
            .unwrap();
        assert_eq!(slot_after.failures, 0);
        assert!(slot_after.last_error.is_empty());

        // Pre-greeting Timeout still blames the entry tunnel AND preserves TimedOut kind.
        let greeting_to_err = socks_dial_error_to_io(SocksDialError::Timeout);
        assert_eq!(greeting_to_err.kind(), io::ErrorKind::TimedOut);
        assert!(!proved_entry_alive(&greeting_to_err));
        pool.note_dial_failure(&lease, &greeting_to_err);
        assert_eq!(pool.entries()[0].failures, 1);

        // RFC 1928 CONNECT replies (including 0x01 general failure and 0x02..=0x06)
        // prove the entry tunnel reached the SOCKS5 proxy, preserve io::ErrorKind,
        // and blame the exit slot rather than incrementing entry failures.
        let proxy_reply_err =
            socks_dial_error_to_io(SocksDialError::ProxyReply("general failure".into()));
        assert_eq!(proxy_reply_err.kind(), io::ErrorKind::Other);
        assert!(proved_entry_alive(&proxy_reply_err));
        pool.note_dial_failure(&lease, &proxy_reply_err);
        assert_eq!(pool.entries()[0].failures, 1);

        let ttl_err =
            socks_dial_error_to_io(SocksDialError::DestinationRefused("TTL expired".into()));
        assert_eq!(ttl_err.kind(), io::ErrorKind::TimedOut);
        assert!(proved_entry_alive(&ttl_err));

        let refused_err = socks_dial_error_to_io(SocksDialError::DestinationRefused(
            "connection refused".into(),
        ));
        assert_eq!(refused_err.kind(), io::ErrorKind::ConnectionRefused);
        assert!(proved_entry_alive(&refused_err));

        let unreachable_err = socks_dial_error_to_io(SocksDialError::DestinationRefused(
            "host unreachable".into(),
        ));
        assert_eq!(unreachable_err.kind(), io::ErrorKind::HostUnreachable);
        assert!(proved_entry_alive(&unreachable_err));

        lease.release();
    }

    #[tokio::test]
    async fn relay_dns_not_found_trips_exit_slot_immediately_without_blaming_entry() {
        let mut opts = test_opts();
        opts.failure_threshold = 3;
        opts.failure_cooldown = Duration::from_secs(30);
        let pool =
            Pool::new_with_specs(relay_specs(), vec![dummy_entry("de-entry", "de")], opts).unwrap();

        let pol = Policy::parse("cc=de;sess=sticky-dead-relay;ttl=10m").unwrap();
        let lease = pool.acquire(&pol, "").await.unwrap();
        let dead_slot_id = lease.slot.id.clone();

        // Plain NotFound without InTunnelDnsNotFound marker (e.g. missing DNS
        // config) still attributes to the entry tunnel.
        let plain_not_found = io::Error::new(io::ErrorKind::NotFound, "no dns configured");
        assert!(!proved_entry_alive(&plain_not_found));

        // Authoritative in-tunnel DNS NXDOMAIN proves the entry tunnel answered
        // while the exit relay hostname does not exist: must NOT penalize entry,
        // MUST immediately trip/disable the exit slot and evict its sticky session.
        let relay_nxdomain = io::Error::new(
            io::ErrorKind::NotFound,
            crate::wgtunnel::InTunnelDnsNotFound::new("in-tunnel DNS lookup failed"),
        );
        assert!(proved_entry_alive(&relay_nxdomain));
        assert!(is_relay_exit_not_found(&relay_nxdomain));

        pool.note_dial_failure(&lease, &relay_nxdomain);
        lease.release();

        assert_eq!(
            pool.entries()[0].failures,
            0,
            "authoritative relay NXDOMAIN must not penalize the healthy entry tunnel"
        );
        let dead_slot = pool
            .slots(&SlotFilter::default())
            .into_iter()
            .find(|s| s.id == dead_slot_id)
            .unwrap();
        assert_eq!(dead_slot.failures, 3);
        assert!(
            dead_slot.disabled_until.is_some(),
            "decommissioned relay slot must be immediately disabled"
        );
        assert_eq!(dead_slot.last_error, "relay hostname not found");
        assert!(
            pool.session("sticky-dead-relay").is_none(),
            "sticky session bound to tripped dead relay must be evicted"
        );
    }

    #[tokio::test]
    async fn probe_trips_relay_slot_on_in_tunnel_dns_not_found() {
        struct NxDomainDialer;
        impl Dialer for NxDomainDialer {
            fn dial<'a>(
                &'a self,
                _host: &'a str,
                _port: u16,
                _timeout: Duration,
            ) -> DialFuture<'a> {
                Box::pin(async {
                    Err(io::Error::new(
                        io::ErrorKind::NotFound,
                        crate::wgtunnel::InTunnelDnsNotFound::new("in-tunnel DNS lookup failed"),
                    ))
                })
            }
        }

        let mut opts = test_opts();
        opts.dialer_factory = None;
        opts.failure_threshold = 3;
        opts.failure_cooldown = Duration::from_secs(60);
        opts.ip_check_url = "https://example.invalid/ip".into();
        opts.entry_dialer_factory = Some(Arc::new(|_| Ok(Arc::new(NxDomainDialer))));
        let pool =
            Pool::new_with_specs(relay_specs(), vec![dummy_entry("de-entry", "de")], opts).unwrap();

        let target_id = pool.slots(&SlotFilter::default())[0].id.clone();
        let res = pool.probe(&target_id).await;
        assert!(!res.error.is_empty());
        assert_eq!(pool.entries()[0].failures, 0);

        let slot = pool
            .slots(&SlotFilter::default())
            .into_iter()
            .find(|s| s.id == target_id)
            .unwrap();
        assert!(slot.disabled_until.is_some());
        assert!(
            !pool.stale_ip_slots(Duration::ZERO).contains(&target_id),
            "tripped dead slot must be skipped by background IP refresh while disabled"
        );
    }

    #[test]
    fn request_duration_histogram_aggregates_across_countries() {
        use crate::pool::metrics::{RequestObservation, RequestResult, TimeoutPhase};

        let pool = Pool::new_with_specs(
            relay_specs(),
            vec![dummy_entry("de-entry", "de")],
            test_opts(),
        )
        .unwrap();

        for cc in ["us", "jp", "de"] {
            pool.observe_request(RequestObservation {
                result: RequestResult::Success,
                requested_country: cc.into(),
                selected_country: Some(cc.into()),
                entry: Some("de-entry".into()),
                has_lease: true,
                duration: Duration::from_millis(120),
                timeout_phase: TimeoutPhase::Unknown,
            });
        }

        let snap = pool.metrics_snapshot();
        assert_eq!(snap.request_durations.len(), 1);
        assert_eq!(snap.request_durations[0].count, 3);
        assert_eq!(snap.request_durations[0].entry, "de-entry");

        let prom = render_prometheus(&snap);
        assert!(prom.contains(
            "global_egress_request_duration_seconds_count{result=\"success\",entry=\"de-entry\"} 3"
        ));
        assert!(
            !prom.contains(
                "global_egress_request_duration_seconds_bucket{result=\"success\",country="
            ),
            "duration histogram should not explode cardinality with country labels:\n{prom}"
        );
    }

    #[tokio::test]
    async fn reconcile_relay_slots_and_entries_preserves_other_providers() {
        let tor_cfg = TorConfig {
            state_dir: "/tmp/ge-test-tor-r1".into(),
            cache_dir: "/tmp/ge-test-tor-r2".into(),
            sessions: 0,
            country: String::new(),
            bootstrap_timeout: Duration::from_secs(30),
        };
        let mut specs = relay_specs();
        specs.extend(specs_from_tor(
            "tor",
            Arc::new(TorBackend::new("tor".into(), tor_cfg)),
        ));
        let pool = Pool::new_with_specs(
            specs,
            vec![dummy_entry("de-entry", "de"), dummy_entry("us-entry", "us")],
            test_opts(),
        )
        .unwrap();

        let rr = pool
            .reconcile_relay_slots(specs_from_exits(vec![
                ExitSpec {
                    id: "de-fra-001".into(),
                    country: "de".into(),
                    city: "fra".into(),
                    provider: "mullvad".into(),
                    socks_addr: "10.124.0.1:1080".into(),
                },
                ExitSpec {
                    id: "jp-tyo-001".into(),
                    country: "jp".into(),
                    city: "tyo".into(),
                    provider: "mullvad".into(),
                    socks_addr: "10.124.0.9:1080".into(),
                },
            ]))
            .unwrap();
        assert_eq!(
            rr,
            RelayReconcileResult {
                added: 1,
                removed: 2,
                retained: 1
            }
        );
        // Tor slot remained untouched!
        assert_eq!(pool.len(), 3);

        let er = pool
            .reconcile_entries(vec![
                dummy_entry("de-entry", "de"),
                dummy_entry("nl-entry", "nl"),
            ])
            .unwrap();
        assert_eq!(
            er,
            EntryReconcileResult {
                added: 1,
                removed: 1,
                retained: 1
            }
        );
    }

    #[tokio::test]
    async fn enforces_max_session_ttl_max_batch_ttl_and_preferred_ttl_default() {
        let mut opts = test_opts();
        opts.max_session_ttl = Duration::from_secs(600);
        opts.max_batch_ttl = Duration::from_secs(300);
        opts.preferred_ttl = Duration::from_secs(120);
        opts.default_report_cooldown = Duration::from_secs(900);

        let pool =
            Pool::new_with_specs(relay_specs(), vec![dummy_entry("de-entry", "de")], opts).unwrap();

        // Session TTL above max_session_ttl is rejected with PoolError::Policy.
        let bad_sess = Policy::parse("cc=de;sess=s1;ttl=601s").unwrap();
        assert!(matches!(
            pool.acquire(&bad_sess, "").await,
            Err(PoolError::Policy(_))
        ));
        let ok_sess = Policy::parse("cc=de;sess=s1;ttl=600s").unwrap();
        pool.acquire(&ok_sess, "").await.unwrap().release();

        // Batch TTL above max_batch_ttl is rejected with PoolError::Policy.
        let bad_batch = Policy::parse("cc=de;uniq=b1;bttl=301s").unwrap();
        assert!(matches!(
            pool.acquire(&bad_batch, "").await,
            Err(PoolError::Policy(_))
        ));
        let ok_batch = Policy::parse("cc=de;uniq=b1;bttl=300s").unwrap();
        pool.acquire(&ok_batch, "").await.unwrap().release();

        // Pool::prefer defaults to opts.preferred_ttl (120s), not default_report_cooldown (900s).
        let before = Utc::now();
        let pref = pool
            .prefer(PreferInput {
                slot: "de-fra-001".into(),
                target: "api.example".into(),
                ttl: None,
                ..Default::default()
            })
            .unwrap();
        let delta = (pref.expires_at - before).num_seconds();
        assert!(
            (115..=125).contains(&delta),
            "expected ~120s preferred_ttl, got {delta}s"
        );
    }

    #[tokio::test]
    async fn enforces_ip_refresh_interval_on_uniq_and_not() {
        let mut opts = test_opts();
        opts.ip_refresh_interval = Duration::from_secs(300);

        let pool =
            Pool::new_with_specs(relay_specs(), vec![dummy_entry("de-entry", "de")], opts).unwrap();

        // Without any known IPs, uniq= and not= have no eligible slots.
        let pol_uniq = Policy::parse("cc=de;uniq=fresh-job").unwrap();
        assert!(matches!(
            pool.acquire(&pol_uniq, "").await,
            Err(PoolError::NoCandidate)
        ));
        let pol_not = Policy::parse("cc=de;not=198.51.100.99").unwrap();
        assert!(matches!(
            pool.acquire(&pol_not, "").await,
            Err(PoolError::NoCandidate)
        ));

        // Give de-fra-001 a fresh IP and de-fra-002 a stale IP (10m old > 5m interval).
        let fresh_ts = Utc::now() - chrono::Duration::seconds(30);
        let stale_ts = Utc::now() - chrono::Duration::seconds(600);
        pool.set_known_ip("de-fra-001", "198.51.100.10".parse().unwrap(), fresh_ts);
        pool.set_known_ip("de-fra-002", "198.51.100.20".parse().unwrap(), stale_ts);

        // uniq= picks only the fresh slot, then reports BatchFull (stale slot is ineligible).
        let l1 = pool.acquire(&pol_uniq, "").await.unwrap();
        assert_eq!(l1.slot.id, "de-fra-001");
        l1.release();
        assert!(matches!(
            pool.acquire(&pol_uniq, "").await,
            Err(PoolError::BatchFull)
        ));

        // not=198.51.100.10 excludes de-fra-001 and rejects stale de-fra-002.
        let pol_not_fresh = Policy::parse("cc=de;not=198.51.100.10").unwrap();
        assert!(matches!(
            pool.acquire(&pol_not_fresh, "").await,
            Err(PoolError::NoCandidate)
        ));

        // Refreshing de-fra-002 makes it eligible for both uniq= and not=.
        pool.set_known_ip("de-fra-002", "198.51.100.20".parse().unwrap(), Utc::now());
        let l2 = pool.acquire(&pol_uniq, "").await.unwrap();
        assert_eq!(l2.slot.id, "de-fra-002");
        l2.release();
        let l3 = pool.acquire(&pol_not_fresh, "").await.unwrap();
        assert_eq!(l3.slot.id, "de-fra-002");
        l3.release();
    }

    #[tokio::test]
    async fn tor_dynamic_session_keys_are_evicted_on_expiry_drop_overwrite_and_report() {
        let rotating_backend = Arc::new(TorBackend::new(
            "tor-rot".into(),
            TorConfig {
                state_dir: "/tmp/ge-test-tor-exp-s".into(),
                cache_dir: "/tmp/ge-test-tor-exp-c".into(),
                sessions: 0,
                country: String::new(),
                bootstrap_timeout: Duration::from_secs(30),
            },
        ));
        let sticky_backend = Arc::new(TorBackend::new(
            "tor-fixed".into(),
            TorConfig {
                state_dir: "/tmp/ge-test-tor-fix-s".into(),
                cache_dir: "/tmp/ge-test-tor-fix-c".into(),
                sessions: 1,
                country: String::new(),
                bootstrap_timeout: Duration::from_secs(30),
            },
        ));

        let mut specs = relay_specs();
        specs.extend(specs_from_tor("tor-rot", Arc::clone(&rotating_backend)));
        specs.extend(specs_from_tor("tor-fixed", Arc::clone(&sticky_backend)));

        let pool =
            Pool::new_with_specs(specs, vec![dummy_entry("de-entry", "de")], test_opts()).unwrap();

        // 1. Dynamic sess:* key is evicted when expired in expire_locked / maintain().
        let pol_exp = Policy::parse("provider=tor-rot;sess=ephemeral;ttl=10ms").unwrap();
        pool.acquire(&pol_exp, "").await.unwrap().release();
        tokio::time::sleep(Duration::from_millis(25)).await;
        pool.maintain();
        assert_eq!(
            rotating_backend.take_rotated_sessions(),
            vec!["sess:ephemeral".to_string()]
        );

        // 2. Permanent slot spec.tor_session is NOT rotated when a user session expires.
        let pol_fixed = Policy::parse("provider=tor-fixed;sess=fixed-user;ttl=10ms").unwrap();
        pool.acquire(&pol_fixed, "").await.unwrap().release();
        tokio::time::sleep(Duration::from_millis(25)).await;
        pool.maintain();
        assert!(sticky_backend.take_rotated_sessions().is_empty());

        // 3. Stale/mismatched session removed in pick() evicts dynamic sess:* key.
        let pol_tor = Policy::parse("provider=tor-rot;sess=rebind;ttl=60s").unwrap();
        pool.acquire(&pol_tor, "").await.unwrap().release();
        let pol_mullvad = Policy::parse("provider=mullvad;cc=de;sess=rebind;ttl=60s").unwrap();
        pool.acquire(&pol_mullvad, "").await.unwrap().release();
        assert_eq!(
            rotating_backend.take_rotated_sessions(),
            vec!["sess:rebind".to_string()]
        );

        // 4. report(..., rotate_session: true) evicts dynamic sess:* key.
        let pol_rep = Policy::parse("provider=tor-rot;sess=reported;ttl=60s").unwrap();
        pool.acquire(&pol_rep, "example.com")
            .await
            .unwrap()
            .release();
        let rep = pool
            .report(ReportInput {
                session: "reported".into(),
                target: "example.com".into(),
                status: "blocked".into(),
                rotate_session: true,
                ..Default::default()
            })
            .unwrap();
        assert!(rep.session_rotated);
        assert_eq!(
            rotating_backend.take_rotated_sessions(),
            vec!["sess:reported".to_string()]
        );

        // 5. Overwriting an existing binding in commit_acquisition_locked with a different key
        //    evicts the old dynamic sess:* key.
        let pol_ow = Policy::parse("provider=tor-rot;sess=raced;ttl=60s").unwrap();
        pool.acquire(&pol_ow, "").await.unwrap().release();
        {
            let mut st = pool.inner.state.lock().unwrap();
            let res = AcquisitionReservation {
                slot_id: "de-fra-001".into(),
                pending_session: None,
                batch: None,
            };
            pool.commit_acquisition_locked(&mut st, &res, &pol_ow, None);
        }
        assert_eq!(
            rotating_backend.take_rotated_sessions(),
            vec!["sess:raced".to_string()]
        );
    }

    #[tokio::test]
    async fn rotating_slots_never_store_expose_or_persist_cached_public_ips() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        struct FixedIpHttpDialer(&'static str);
        impl Dialer for FixedIpHttpDialer {
            fn dial<'a>(
                &'a self,
                _host: &'a str,
                _port: u16,
                _timeout: Duration,
            ) -> DialFuture<'a> {
                let ip = self.0;
                Box::pin(async move {
                    let (client, mut server) = tokio::io::duplex(4096);
                    tokio::spawn(async move {
                        let mut buf = [0u8; 512];
                        let _ = server.read(&mut buf).await;
                        let body = format!("{ip}\n");
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = server.write_all(resp.as_bytes()).await;
                    });
                    Ok(DialedConn {
                        stream: Box::pin(client),
                        peer_addr: None,
                        local_addr: None,
                    })
                })
            }
        }

        let tor_backend = Arc::new(TorBackend::new(
            "tor".into(),
            TorConfig {
                state_dir: "/tmp/ge-test-tor-rot-s".into(),
                cache_dir: "/tmp/ge-test-tor-rot-c".into(),
                sessions: 0,
                country: String::new(),
                bootstrap_timeout: Duration::from_secs(30),
            },
        ));
        let mut specs = relay_specs();
        specs.extend(specs_from_tor("tor", tor_backend));

        let mut opts = test_opts();
        opts.ip_check_url = "http://ip-check.test/ip".into();
        opts.dialer_factory = Some(Arc::new(|spec| {
            if spec.rotating {
                Ok(Arc::new(FixedIpHttpDialer("198.51.100.77")))
            } else {
                Ok(Arc::new(FixedIpHttpDialer("203.0.113.11")))
            }
        }));

        let pool = Pool::new_with_specs(
            specs.clone(),
            vec![dummy_entry("de-entry", "de")],
            opts.clone(),
        )
        .unwrap();

        // Probing a rotating slot returns the live observed IP in ProbeResult,
        // but must NOT store it on the slot.
        let rot_probe = pool.probe("tor").await;
        assert!(rot_probe.error.is_empty(), "probe err: {}", rot_probe.error);
        assert_eq!(rot_probe.public_ip, "198.51.100.77");

        let fixed_probe = pool.probe("de-fra-001").await;
        assert!(fixed_probe.error.is_empty());
        assert_eq!(fixed_probe.public_ip, "203.0.113.11");

        // Even if internal state were somehow populated on the rotating slot,
        // slots(), unique_public_ips(), and save_inventory() must hide/skip it.
        {
            let mut st = pool.inner.state.lock().unwrap();
            let tor_slot = st.slot_by_id_mut("tor").unwrap();
            assert!(tor_slot.public_ip.is_none());
            assert!(tor_slot.ip_checked_at.is_none());
            tor_slot.public_ip = Some("198.51.100.77".parse().unwrap());
            tor_slot.ip_checked_at = Some(Utc::now());
        }

        let tor_info = pool
            .slots(&SlotFilter {
                provider: "tor".into(),
                ..Default::default()
            })
            .into_iter()
            .next()
            .unwrap();
        assert!(tor_info.public_ip.is_empty());
        assert!(tor_info.ip_checked_at.is_none());
        assert!(
            pool.slots(&SlotFilter {
                provider: "tor".into(),
                with_ip: true,
                ..Default::default()
            })
            .is_empty()
        );
        assert_eq!(pool.unique_public_ips(), vec!["203.0.113.11".to_string()]);

        // save_inventory() must not persist rotating slots.
        let dir = tempfile::tempdir().unwrap();
        let inv_path = dir.path().join("inventory.json");
        pool.save_inventory(&inv_path).unwrap();
        let raw = std::fs::read_to_string(&inv_path).unwrap();
        assert!(!raw.contains("198.51.100.77"));
        assert!(raw.contains("203.0.113.11"));

        // load_inventory() must ignore any rotating slot entry present in JSON on disk.
        let manual_inv = serde_json::json!({
            "version": 2,
            "saved_at": Utc::now(),
            "slots": {
                "tor": { "public_ip": "198.51.100.77", "checked_at": Utc::now() },
                "de-fra-001": { "public_ip": "203.0.113.11", "checked_at": Utc::now() }
            }
        });
        std::fs::write(&inv_path, serde_json::to_vec(&manual_inv).unwrap()).unwrap();

        let pool2 = Pool::new_with_specs(specs, vec![dummy_entry("de-entry", "de")], opts).unwrap();
        assert_eq!(pool2.load_inventory(&inv_path).unwrap(), 1);
        assert_eq!(pool2.unique_public_ips(), vec!["203.0.113.11".to_string()]);
        {
            let st = pool2.inner.state.lock().unwrap();
            let tor = st.slot_by_id("tor").unwrap();
            assert!(tor.public_ip.is_none());
            assert!(tor.ip_checked_at.is_none());
        }
    }

    #[tokio::test]
    async fn stale_ip_slots_respects_half_interval_threshold_provider_kind_and_order() {
        use crate::config::Socks5ProviderConfig;
        use crate::pool::spec::specs_from_direct_socks;

        assert_eq!(
            ip_refresh_due_age(Duration::from_secs(6 * 3600)),
            Duration::from_secs(3 * 3600)
        );
        assert_eq!(
            ip_refresh_check_interval(Duration::from_secs(6 * 3600)),
            Duration::from_secs(30 * 60)
        );
        assert_eq!(
            ip_refresh_check_interval(Duration::from_secs(3600)),
            Duration::from_secs(15 * 60)
        );
        assert_eq!(
            ip_refresh_check_interval(Duration::from_secs(120)),
            Duration::from_secs(60)
        );
        assert_eq!(
            ip_refresh_check_interval(Duration::from_millis(120)),
            Duration::from_millis(30)
        );

        let mut specs = relay_specs();
        // Add both rotating and fixed Tor slots (both must be skipped).
        specs.extend(specs_from_tor(
            "tor-rot",
            Arc::new(TorBackend::new(
                "tor-rot".into(),
                TorConfig {
                    state_dir: "/tmp/ge-test-stale-tor1-s".into(),
                    cache_dir: "/tmp/ge-test-stale-tor1-c".into(),
                    sessions: 0,
                    country: String::new(),
                    bootstrap_timeout: Duration::from_secs(30),
                },
            )),
        ));
        specs.extend(specs_from_tor(
            "tor-fixed",
            Arc::new(TorBackend::new(
                "tor-fixed".into(),
                TorConfig {
                    state_dir: "/tmp/ge-test-stale-tor2-s".into(),
                    cache_dir: "/tmp/ge-test-stale-tor2-c".into(),
                    sessions: 1,
                    country: String::new(),
                    bootstrap_timeout: Duration::from_secs(30),
                },
            )),
        ));
        // Add one rotating and one sticky DirectSocks provider.
        specs.extend(specs_from_direct_socks(
            "s5-rot",
            &Socks5ProviderConfig {
                url: url::Url::parse("socks5://127.0.0.1:1080").unwrap(),
                host_port: "127.0.0.1:1080".into(),
                username: String::new(),
                password: String::new(),
                country: "us".into(),
                city: String::new(),
                sessions: 0,
            },
        ));
        specs.extend(specs_from_direct_socks(
            "s5-sticky",
            &Socks5ProviderConfig {
                url: url::Url::parse("socks5://127.0.0.1:1081").unwrap(),
                host_port: "127.0.0.1:1081".into(),
                username: "u".into(),
                password: "p".into(),
                country: "us".into(),
                city: String::new(),
                sessions: 1,
            },
        ));
        // Add an unopened direct WireGuard slot (must be skipped while closed).
        let wg_bundle = crate::catalog::Bundle {
            slots: vec![dummy_entry("wg-cold-001", "se")],
            devices: Vec::new(),
            distinct_keys: 1,
        };
        specs.extend(specs_from_bundle(&wg_bundle, "nordvpn"));

        let mut opts = test_opts();
        opts.ip_refresh_interval = Duration::from_secs(6 * 3600);
        let pool = Pool::new_with_specs(specs, vec![dummy_entry("de-entry", "de")], opts).unwrap();

        let wall_now = Utc::now();
        let mono_now = Instant::now();
        let due_age = ip_refresh_due_age(Duration::from_secs(6 * 3600)); // 3h

        // de-fra-001: fresh (2h old < 3h due_age) -> must NOT be selected
        pool.set_known_ip(
            "de-fra-001",
            "198.51.100.1".parse().unwrap(),
            wall_now - chrono::Duration::hours(2),
        );
        // de-fra-002: stale (4h old >= 3h due_age) -> selected after missing slots
        pool.set_known_ip(
            "de-fra-002",
            "198.51.100.2".parse().unwrap(),
            wall_now - chrono::Duration::hours(4),
        );
        // us-nyc-001: older stale (5h old >= 3h due_age) -> selected before de-fra-002
        pool.set_known_ip(
            "us-nyc-001",
            "198.51.100.3".parse().unwrap(),
            wall_now - chrono::Duration::hours(5),
        );
        // s5-sticky: missing IP -> selected first!

        let due = pool.stale_ip_slots_at(due_age, wall_now, mono_now);
        assert_eq!(
            due,
            vec![
                "s5-sticky".to_string(),
                "us-nyc-001".to_string(),
                "de-fra-002".to_string(),
            ]
        );

        // Disabled slots are skipped until disabled_until passes.
        {
            let mut st = pool.inner.state.lock().unwrap();
            st.slot_by_id_mut("us-nyc-001").unwrap().disabled_until =
                Some(mono_now + Duration::from_secs(60));
        }
        let due_after_disable = pool.stale_ip_slots_at(due_age, wall_now, mono_now);
        assert_eq!(
            due_after_disable,
            vec!["s5-sticky".to_string(), "de-fra-002".to_string()]
        );
    }

    #[tokio::test]
    async fn background_ip_refresh_updates_stale_slots_restores_uniq_and_persists_inventory() {
        use std::sync::atomic::AtomicUsize;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        struct CountingIpDialer {
            ip: &'static str,
            hits: Arc<AtomicUsize>,
        }
        impl Dialer for CountingIpDialer {
            fn dial<'a>(
                &'a self,
                _host: &'a str,
                _port: u16,
                _timeout: Duration,
            ) -> DialFuture<'a> {
                let ip = self.ip;
                let hits = Arc::clone(&self.hits);
                Box::pin(async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    let (client, mut server) = tokio::io::duplex(4096);
                    tokio::spawn(async move {
                        let mut buf = [0u8; 512];
                        let _ = server.read(&mut buf).await;
                        let body = format!("{ip}\n");
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = server.write_all(resp.as_bytes()).await;
                    });
                    Ok(DialedConn {
                        stream: Box::pin(client),
                        peer_addr: None,
                        local_addr: None,
                    })
                })
            }
        }

        let hits_de1 = Arc::new(AtomicUsize::new(0));
        let hits_de2 = Arc::new(AtomicUsize::new(0));
        let hits_us1 = Arc::new(AtomicUsize::new(0));
        let hits_tor = Arc::new(AtomicUsize::new(0));

        let mut specs = relay_specs();
        specs.extend(specs_from_tor(
            "tor",
            Arc::new(TorBackend::new(
                "tor".into(),
                TorConfig {
                    state_dir: "/tmp/ge-test-bg-tor-s".into(),
                    cache_dir: "/tmp/ge-test-bg-tor-c".into(),
                    sessions: 0,
                    country: String::new(),
                    bootstrap_timeout: Duration::from_secs(30),
                },
            )),
        ));

        let h1 = Arc::clone(&hits_de1);
        let h2 = Arc::clone(&hits_de2);
        let h3 = Arc::clone(&hits_us1);
        let ht = Arc::clone(&hits_tor);

        let mut opts = test_opts();
        opts.ip_check_url = "http://ip-check.test/ip".into();
        opts.ip_refresh_interval = Duration::from_secs(300);
        opts.ip_check_concurrency = 2;
        opts.dialer_factory = Some(Arc::new(move |spec| {
            let (ip, hits) = match spec.id.as_str() {
                "de-fra-001" => ("198.51.100.11", Arc::clone(&h1)),
                "de-fra-002" => ("198.51.100.22", Arc::clone(&h2)),
                "us-nyc-001" => ("198.51.100.33", Arc::clone(&h3)),
                _ => ("198.51.100.99", Arc::clone(&ht)),
            };
            Ok(Arc::new(CountingIpDialer { ip, hits }))
        }));

        let pool = Pool::new_with_specs(specs, vec![dummy_entry("de-entry", "de")], opts).unwrap();

        // de-fra-001 is stale (10m old > 5m interval); de-fra-002 has no IP;
        // us-nyc-001 is fresh (30s old < 2m30s due_age).
        let stale_ts = Utc::now() - chrono::Duration::seconds(600);
        let fresh_ts = Utc::now() - chrono::Duration::seconds(30);
        pool.set_known_ip("de-fra-001", "198.51.100.11".parse().unwrap(), stale_ts);
        pool.set_known_ip("us-nyc-001", "198.51.100.33".parse().unwrap(), fresh_ts);

        // Before refresh, cc=de uniq= fails with NoCandidate (de-fra-001 stale, de-fra-002 missing).
        let pol_de_uniq = Policy::parse("cc=de;uniq=bg-job").unwrap();
        assert!(matches!(
            pool.acquire(&pol_de_uniq, "").await,
            Err(PoolError::NoCandidate)
        ));

        let dir = tempfile::tempdir().unwrap();
        let inv_path = dir.path().join("inventory.json");
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        let summary = pool
            .refresh_stale_ips(
                ip_refresh_due_age(Duration::from_secs(300)),
                2,
                Some(&inv_path),
                &mut shutdown_rx,
            )
            .await;
        assert!(!summary.cancelled);
        assert_eq!(summary.candidates, 2);
        assert_eq!(summary.probed, 2);
        assert_eq!(summary.succeeded, 2);
        assert_eq!(summary.failed, 0);

        // Only stale/missing non-Tor slots were probed; fresh & Tor slots untouched!
        assert_eq!(hits_de1.load(Ordering::SeqCst), 1);
        assert_eq!(hits_de2.load(Ordering::SeqCst), 1);
        assert_eq!(hits_us1.load(Ordering::SeqCst), 0);
        assert_eq!(hits_tor.load(Ordering::SeqCst), 0);

        // uniq= now succeeds for both de slots!
        let l1 = pool.acquire(&pol_de_uniq, "").await.unwrap();
        let l2 = pool.acquire(&pol_de_uniq, "").await.unwrap();
        assert_ne!(l1.slot.id, l2.slot.id);
        l1.release();
        l2.release();

        // Inventory file on disk was persisted with fresh timestamps for both probed slots.
        let raw = std::fs::read_to_string(&inv_path).unwrap();
        let inv: InventoryFile = serde_json::from_str(&raw).unwrap();
        assert!(inv.slots["de-fra-001"].checked_at > stale_ts);
        assert_eq!(inv.slots["de-fra-002"].public_ip, "198.51.100.22");
        assert!(!inv.slots.contains_key("tor"));
        let _ = shutdown_tx.send(true);
    }

    #[tokio::test]
    async fn background_ip_refresh_cancels_promptly_on_shutdown() {
        let started = Arc::new(Notify::new());
        let started_clone = Arc::clone(&started);

        struct HangingDialer(Arc<Notify>);
        impl Dialer for HangingDialer {
            fn dial<'a>(
                &'a self,
                _host: &'a str,
                _port: u16,
                _timeout: Duration,
            ) -> DialFuture<'a> {
                let notify = Arc::clone(&self.0);
                Box::pin(async move {
                    notify.notify_waiters();
                    tokio::time::sleep(Duration::from_secs(60)).await;
                    Err(io::Error::new(io::ErrorKind::TimedOut, "hung"))
                })
            }
        }

        let mut opts = test_opts();
        opts.ip_check_url = "http://ip-check.test/ip".into();
        opts.ip_check_timeout = Duration::from_secs(60);
        opts.ip_refresh_interval = Duration::from_secs(300);
        opts.ip_check_concurrency = 2;
        opts.dialer_factory = Some(Arc::new(move |_| {
            Ok(Arc::new(HangingDialer(Arc::clone(&started_clone))))
        }));

        let pool =
            Pool::new_with_specs(relay_specs(), vec![dummy_entry("de-entry", "de")], opts).unwrap();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let bg_pool = pool.clone();
        let handle = tokio::spawn(async move {
            bg_pool.run_ip_refresh_loop(None, shutdown_rx).await;
        });

        // Wait until at least one probe dial is in flight.
        tokio::time::timeout(Duration::from_secs(2), started.notified())
            .await
            .expect("probe should start promptly");

        let t0 = Instant::now();
        let _ = shutdown_tx.send(true);
        tokio::time::timeout(Duration::from_millis(500), handle)
            .await
            .expect("background IP refresh loop must cancel promptly")
            .unwrap();
        assert!(
            t0.elapsed() < Duration::from_millis(500),
            "shutdown took too long: {:?}",
            t0.elapsed()
        );
    }

    #[tokio::test]
    async fn background_ip_refresh_periodic_tick_refreshes_aged_slot() {
        use std::sync::atomic::AtomicUsize;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        struct FastIpDialer(Arc<AtomicUsize>);
        impl Dialer for FastIpDialer {
            fn dial<'a>(
                &'a self,
                _host: &'a str,
                _port: u16,
                _timeout: Duration,
            ) -> DialFuture<'a> {
                let hits = Arc::clone(&self.0);
                Box::pin(async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    let (client, mut server) = tokio::io::duplex(4096);
                    tokio::spawn(async move {
                        let mut buf = [0u8; 512];
                        let _ = server.read(&mut buf).await;
                        let body = "203.0.113.55\n";
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = server.write_all(resp.as_bytes()).await;
                    });
                    Ok(DialedConn {
                        stream: Box::pin(client),
                        peer_addr: None,
                        local_addr: None,
                    })
                })
            }
        }

        let hits = Arc::new(AtomicUsize::new(0));
        let hits_clone = Arc::clone(&hits);
        let mut opts = test_opts();
        opts.ip_check_url = "http://ip-check.test/ip".into();
        opts.ip_refresh_interval = Duration::from_millis(120); // due_age = 60ms, tick = 30ms
        opts.ip_check_concurrency = 1;
        opts.dialer_factory = Some(Arc::new(move |_| {
            Ok(Arc::new(FastIpDialer(Arc::clone(&hits_clone))))
        }));

        let one_slot = specs_from_exits(vec![ExitSpec {
            id: "de-fra-001".into(),
            country: "de".into(),
            city: "fra".into(),
            provider: "mullvad".into(),
            socks_addr: "10.124.0.1:1080".into(),
        }]);
        let pool =
            Pool::new_with_specs(one_slot, vec![dummy_entry("de-entry", "de")], opts).unwrap();
        let initial_ts = Utc::now();
        pool.set_known_ip("de-fra-001", "203.0.113.55".parse().unwrap(), initial_ts);

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let bg_pool = pool.clone();
        let handle = tokio::spawn(async move {
            bg_pool.run_ip_refresh_loop(None, shutdown_rx).await;
        });

        // Wait until the periodic ticker refreshes the slot after crossing due_age (60ms).
        let deadline = Instant::now() + Duration::from_secs(2);
        while hits.load(Ordering::SeqCst) == 0 && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert!(
            hits.load(Ordering::SeqCst) >= 1,
            "periodic refresh tick should have probed aged slot"
        );
        let updated_ts = pool
            .slots(&SlotFilter::default())
            .into_iter()
            .next()
            .unwrap()
            .ip_checked_at
            .unwrap();
        assert!(updated_ts > initial_ts);

        let _ = shutdown_tx.send(true);
        tokio::time::timeout(Duration::from_millis(500), handle)
            .await
            .unwrap()
            .unwrap();
    }

    fn jp_dispersion_specs() -> Vec<Spec> {
        specs_from_exits(vec![
            ExitSpec {
                id: "jp-tyo-001".into(),
                country: "jp".into(),
                city: "tyo".into(),
                provider: "mullvad".into(),
                socks_addr: "10.124.0.1:1080".into(),
            },
            ExitSpec {
                id: "jp-tyo-002".into(),
                country: "jp".into(),
                city: "tyo".into(),
                provider: "mullvad".into(),
                socks_addr: "10.124.0.2:1080".into(),
            },
            ExitSpec {
                id: "jp-tyo-003".into(),
                country: "jp".into(),
                city: "tyo".into(),
                provider: "mullvad".into(),
                socks_addr: "10.124.0.3:1080".into(),
            },
            ExitSpec {
                id: "jp-tyo-004".into(),
                country: "jp".into(),
                city: "tyo".into(),
                provider: "mullvad".into(),
                socks_addr: "10.124.0.4:1080".into(),
            },
        ])
    }

    #[tokio::test]
    async fn brand_new_sticky_sessions_disperse_across_distinct_slots_and_ips_ignoring_preferred() {
        for seed in 0..8u64 {
            let mut opts = test_opts();
            opts.rng_seed = Some(seed);
            let pool = Pool::new_with_specs(
                jp_dispersion_specs(),
                vec![dummy_entry("jp-entry", "jp")],
                opts,
            )
            .unwrap();

            // jp-tyo-001 and jp-tyo-002 deliberately share one public IP so the test
            // verifies both distinct-slot AND distinct-IP dispersion.
            pool.set_known_ip("jp-tyo-001", "198.51.100.1".parse().unwrap(), Utc::now());
            pool.set_known_ip("jp-tyo-002", "198.51.100.1".parse().unwrap(), Utc::now());
            pool.set_known_ip("jp-tyo-003", "198.51.100.2".parse().unwrap(), Utc::now());
            pool.set_known_ip("jp-tyo-004", "198.51.100.3".parse().unwrap(), Utc::now());

            // Warm the preferred ring for the target host onto jp-tyo-001.
            pool.prefer(PreferInput {
                slot: "jp-tyo-001".into(),
                target: "api.example.com".into(),
                ttl: Some(Duration::from_secs(300)),
                ..Default::default()
            })
            .unwrap();

            // Non-sticky requests must still use the warm preferred slot.
            let plain_pol = Policy::parse("provider=mullvad;cc=jp").unwrap();
            let plain = pool.acquire(&plain_pol, "api.example.com").await.unwrap();
            assert_eq!(plain.slot.id, "jp-tyo-001", "seed {seed}");
            plain.release();

            // 3 distinct brand-new sticky sessions targeting the same host must bind
            // to 3 distinct slots AND all 3 distinct public IPs.
            let mut bound: Vec<(String, String, IpAddr)> = Vec::new();
            let mut seen_slots = HashSet::new();
            let mut seen_ips = HashSet::new();
            for i in 1..=3 {
                let sess = format!("acc-{i}");
                let pol = Policy::parse(&format!("provider=mullvad;cc=jp;sess={sess}")).unwrap();
                let lease = pool.acquire(&pol, "api.example.com").await.unwrap();
                let ip = lease.public_ip.expect("known public ip");
                assert!(
                    seen_slots.insert(lease.slot.id.clone()),
                    "seed {seed}: duplicate slot {} for {sess}",
                    lease.slot.id
                );
                assert!(
                    seen_ips.insert(ip),
                    "seed {seed}: duplicate IP {ip} for {sess}"
                );
                bound.push((sess, lease.slot.id.clone(), ip));
                lease.release();
            }
            assert_eq!(seen_slots.len(), 3);
            assert_eq!(seen_ips.len(), 3);

            // Repeated requests for each sticky session stay strictly pinned to its bound slot.
            for (sess, expected_slot, expected_ip) in &bound {
                let pol = Policy::parse(&format!("provider=mullvad;cc=jp;sess={sess}")).unwrap();
                for _ in 0..2 {
                    let lease = pool.acquire(&pol, "api.example.com").await.unwrap();
                    assert_eq!(lease.slot.id, *expected_slot, "seed {seed} sess {sess}");
                    assert_eq!(
                        lease.public_ip,
                        Some(*expected_ip),
                        "seed {seed} sess {sess}"
                    );
                    lease.release();
                }
            }

            // A 4th brand-new sticky session prefers the remaining unused slot
            // (0 slot bindings) even though all 3 distinct IPs already have 1 session.
            let pol4 = Policy::parse("provider=mullvad;cc=jp;sess=acc-4").unwrap();
            let l4 = pool.acquire(&pol4, "api.example.com").await.unwrap();
            assert!(
                seen_slots.insert(l4.slot.id.clone()),
                "seed {seed}: 4th session should pick unused 4th slot, got {}",
                l4.slot.id
            );
            l4.release();

            // Non-sticky requests targeting the same host still use the preferred slot.
            let plain2 = pool.acquire(&plain_pol, "api.example.com").await.unwrap();
            assert_eq!(plain2.slot.id, "jp-tyo-001", "seed {seed}");
            plain2.release();
        }
    }

    #[tokio::test]
    async fn brand_new_sticky_sessions_disperse_without_known_ips_and_while_pending() {
        let mut opts = test_opts();
        opts.rng_seed = Some(11);
        let pool = Pool::new_with_specs(
            jp_dispersion_specs(),
            vec![dummy_entry("jp-entry", "jp")],
            opts,
        )
        .unwrap();

        // Even before any IP probe populates public_ip, distinct brand-new sessions
        // spread across distinct slots.
        let mut seen = HashSet::new();
        for i in 1..=4 {
            let pol = Policy::parse(&format!("cc=jp;sess=unprobed-{i}")).unwrap();
            let lease = pool.acquire(&pol, "api.example.com").await.unwrap();
            assert!(seen.insert(lease.slot.id.clone()));
            lease.release();
        }
        assert_eq!(seen.len(), 4);

        // Concurrent brand-new sessions still in pending_sessions (picked, not yet
        // committed) also disperse across distinct slots and IPs.
        let pool2 = Pool::new_with_specs(
            jp_dispersion_specs(),
            vec![dummy_entry("jp-entry", "jp")],
            test_opts(),
        )
        .unwrap();
        pool2.set_known_ip("jp-tyo-001", "198.51.100.1".parse().unwrap(), Utc::now());
        pool2.set_known_ip("jp-tyo-002", "198.51.100.1".parse().unwrap(), Utc::now());
        pool2.set_known_ip("jp-tyo-003", "198.51.100.2".parse().unwrap(), Utc::now());
        pool2.set_known_ip("jp-tyo-004", "198.51.100.3".parse().unwrap(), Utc::now());

        let pol_a = Policy::parse("cc=jp;sess=conc-a").unwrap();
        let pol_b = Policy::parse("cc=jp;sess=conc-b").unwrap();
        let pol_c = Policy::parse("cc=jp;sess=conc-c").unwrap();

        let (spec_a, res_a, ip_a, _, _) = pool2.pick(&pol_a, "api.example.com").unwrap();
        let (spec_b, res_b, ip_b, _, _) = pool2.pick(&pol_b, "api.example.com").unwrap();
        let (spec_c, res_c, ip_c, _, _) = pool2.pick(&pol_c, "api.example.com").unwrap();

        let pending_slots: HashSet<_> = [spec_a.id, spec_b.id, spec_c.id].into_iter().collect();
        let pending_ips: HashSet<_> = [ip_a.unwrap(), ip_b.unwrap(), ip_c.unwrap()]
            .into_iter()
            .collect();
        assert_eq!(pending_slots.len(), 3);
        assert_eq!(pending_ips.len(), 3);

        pool2.rollback_acquisition(&res_a);
        pool2.rollback_acquisition(&res_b);
        pool2.rollback_acquisition(&res_c);
        assert!(
            pool2
                .inner
                .state
                .lock()
                .unwrap()
                .pending_sessions
                .is_empty()
        );
    }

    #[tokio::test]
    async fn check_capacity_increments_refused_busy_for_sticky_and_explicit_slots() {
        let mut opts = test_opts();
        opts.max_conns_per_exit = 1;
        let pool = Pool::new_with_specs(
            jp_dispersion_specs(),
            vec![dummy_entry("jp-entry", "jp")],
            opts,
        )
        .unwrap();

        // 1. Explicit slot refusal increments refused_busy.
        let pinned = Policy::parse("slot=jp-tyo-001").unwrap();
        let l1 = pool.acquire(&pinned, "api.example.com").await.unwrap();
        let err = pool
            .acquire(&pinned, "api.example.com")
            .await
            .err()
            .unwrap();
        assert!(matches!(err, PoolError::Busy));
        assert_eq!(pool.stats().refused_busy, 1);

        // 2. Existing sticky session bound to a saturated slot increments refused_busy.
        l1.release();
        let sticky = Policy::parse("slot=jp-tyo-001;sess=busy-sess").unwrap();
        let l2 = pool.acquire(&sticky, "api.example.com").await.unwrap();
        let sticky_reuse = Policy::parse("cc=jp;sess=busy-sess").unwrap();
        let err = pool
            .acquire(&sticky_reuse, "api.example.com")
            .await
            .err()
            .unwrap();
        assert!(matches!(err, PoolError::Busy));
        assert_eq!(pool.stats().refused_busy, 2);

        // 3. Preferred ring slot at capacity falls through to another healthy slot
        // without spuriously incrementing refused_busy.
        pool.set_known_ip("jp-tyo-001", "198.51.100.1".parse().unwrap(), Utc::now());
        pool.prefer(PreferInput {
            slot: "jp-tyo-001".into(),
            public_ip: Some("198.51.100.1".parse().unwrap()),
            session: String::new(),
            target: "api.example.com".into(),
            ttl: Some(Duration::from_secs(60)),
        })
        .unwrap();
        let fallback = pool
            .acquire(&Policy::parse("cc=jp").unwrap(), "api.example.com")
            .await
            .unwrap();
        assert_ne!(fallback.slot.id, "jp-tyo-001");
        assert_eq!(pool.stats().refused_busy, 2);

        fallback.release();
        l2.release();
    }

    #[tokio::test]
    async fn pick_throttles_expire_locked_while_still_pruning_before_capacity_limits() {
        let mut opts = test_opts();
        opts.max_sessions = 1;
        opts.session_ttl = Duration::from_millis(25);
        let pool = Pool::new_with_specs(
            jp_dispersion_specs(),
            vec![dummy_entry("jp-entry", "jp")],
            opts,
        )
        .unwrap();

        let p1 = Policy::parse("cc=jp;sess=s1").unwrap();
        let l1 = pool.acquire(&p1, "api.example.com").await.unwrap();
        let first_expire = pool.inner.state.lock().unwrap().last_expire.unwrap();
        l1.release();

        // Immediate second acquire (< 1s) reuses existing session without re-running expire_locked.
        let l2 = pool.acquire(&p1, "api.example.com").await.unwrap();
        assert_eq!(
            pool.inner.state.lock().unwrap().last_expire.unwrap(),
            first_expire
        );
        l2.release();

        // After short session TTL expires (< 1s), a brand-new session triggers fallback
        // expiry before enforcing max_sessions=1 and succeeds instead of returning SessionFull.
        tokio::time::sleep(Duration::from_millis(40)).await;
        let p2 = Policy::parse("cc=jp;sess=s2").unwrap();
        let l3 = pool
            .acquire(&p2, "api.example.com")
            .await
            .expect("expired session should be pruned before SessionFull");
        l3.release();
    }

    #[tokio::test]
    async fn relay_socks_routes_per_city_without_cross_coast_flap() {
        let mut opts = test_opts();
        opts.entry_explore_rate = 0.0;
        let specs = specs_from_exits(vec![
            ExitSpec {
                id: "us-sjc-001".into(),
                country: "us".into(),
                city: "us-sjc".into(),
                provider: "mullvad".into(),
                socks_addr: "10.64.0.1:1080".into(),
            },
            ExitSpec {
                id: "us-nyc-001".into(),
                country: "us".into(),
                city: "us-nyc".into(),
                provider: "mullvad".into(),
                socks_addr: "10.64.0.2:1080".into(),
            },
        ]);
        let pool = Pool::new_with_specs(
            specs,
            vec![
                dummy_entry("us-sjc-wg-003", "us"),
                dummy_entry("jp-tyo-wg-101", "jp"),
            ],
            opts,
        )
        .unwrap();

        // Simulate east-heavy traffic on us-sjc-wg-003 pushing its country-level "us"
        // EWMA above jp-tyo-wg-101's west-biased country-level "us" EWMA, while
        // us-sjc-wg-003 remains faster for every individual US city.
        pool.record_entry_latency("us-sjc-wg-003", "us", "us-sjc", Duration::from_millis(130));
        for _ in 0..12 {
            pool.record_entry_latency("us-sjc-wg-003", "us", "us-nyc", Duration::from_millis(215));
        }
        pool.record_entry_latency("jp-tyo-wg-101", "us", "us-nyc", Duration::from_millis(250));
        for _ in 0..10 {
            pool.record_entry_latency("jp-tyo-wg-101", "us", "us-sjc", Duration::from_millis(190));
        }
        let entries = pool.entries();
        let sjc_country = entries
            .iter()
            .find(|e| e.id == "us-sjc-wg-003")
            .unwrap()
            .latency_ms["us"];
        let tyo_country = entries
            .iter()
            .find(|e| e.id == "jp-tyo-wg-101")
            .unwrap()
            .latency_ms["us"];
        assert!(
            tyo_country < sjc_country,
            "expected country-level inversion for test setup (tyo={tyo_country}ms < sjc={sjc_country}ms)"
        );

        let sjc_lease = pool
            .acquire(&Policy::parse("city=us-sjc").unwrap(), "api.example.com")
            .await
            .unwrap();
        assert_eq!(sjc_lease.entry_id, "us-sjc-wg-003");
        sjc_lease.release();

        let nyc_lease = pool
            .acquire(&Policy::parse("city=us-nyc").unwrap(), "api.example.com")
            .await
            .unwrap();
        assert_eq!(nyc_lease.entry_id, "us-sjc-wg-003");
        nyc_lease.release();
    }

    #[test]
    fn relay_socks_exploration_focuses_on_competitive_runner_up_and_unmeasured_entries() {
        let mut opts = test_opts();
        opts.entry_explore_rate = 1.0;
        opts.rng_seed = Some(42);
        let specs = specs_from_exits(vec![ExitSpec {
            id: "au-syd-001".into(),
            country: "au".into(),
            city: "au-syd".into(),
            provider: "mullvad".into(),
            socks_addr: "10.64.0.1:1080".into(),
        }]);
        let pool = Pool::new_with_specs(
            specs,
            vec![
                dummy_entry("jp-tyo-wg-101", "jp"),
                dummy_entry("sg-sin-wg-101", "sg"),
                dummy_entry("us-sjc-wg-003", "us"),
                dummy_entry("de-fra-wg-201", "de"),
            ],
            opts,
        )
        .unwrap();

        // Measure all four entries (2 samples each so none are unconfirmed outliers):
        // jp-tyo=201ms (primary), sg-sin=251ms (close runner-up), us-sjc=597ms, de-fra=710ms.
        for _ in 0..2 {
            pool.record_entry_latency("jp-tyo-wg-101", "au", "au-syd", Duration::from_millis(201));
            pool.record_entry_latency("sg-sin-wg-101", "au", "au-syd", Duration::from_millis(251));
            pool.record_entry_latency("us-sjc-wg-003", "au", "au-syd", Duration::from_millis(597));
            pool.record_entry_latency("de-fra-wg-201", "au", "au-syd", Duration::from_millis(710));
        }

        let avoid = HashSet::new();
        let mut counts: HashMap<String, usize> = HashMap::new();
        {
            let mut st = pool.inner.state.lock().unwrap();
            for _ in 0..1000 {
                let ids = pool.ordered_entry_ids_locked(&mut st, "au", "au-syd", &avoid, true);
                *counts.entry(ids[0].clone()).or_default() += 1;
            }
        }
        let sg_cnt = counts.get("sg-sin-wg-101").copied().unwrap_or(0);
        let us_cnt = counts.get("us-sjc-wg-003").copied().unwrap_or(0);
        let de_cnt = counts.get("de-fra-wg-201").copied().unwrap_or(0);
        let explored = sg_cnt + us_cnt + de_cnt;
        assert!(
            (350..=520).contains(&explored),
            "expected effective exploration rate scaled by total_weight (~43%), got {explored} ({counts:?})"
        );
        assert!(
            sg_cnt * 10 > explored * 9,
            "close runner-up sg-sin should capture >90% of exploration draws, got {counts:?}"
        );
        assert!(
            (us_cnt + de_cnt) * 10 < explored,
            "far cross-continent entries should stay <10% of exploration draws, got {counts:?}"
        );

        // Cold city where primary is unmeasured (no-svg) must NOT explore before
        // measuring its closest primary (de-fra), even with entry_explore_rate = 1.0.
        {
            let mut st = pool.inner.state.lock().unwrap();
            for _ in 0..50 {
                let ids = pool.ordered_entry_ids_locked(&mut st, "no", "no-svg", &avoid, true);
                assert_eq!(
                    ids[0], "de-fra-wg-201",
                    "unmeasured cold primary must run first without cross-continent exploration"
                );
            }
        }

        // Dominant local primary (sg-sin=71ms vs jp=145ms, us=293ms, de=540ms;
        // total_weight ~= 0.062) scales exploration down sharply instead of forcing
        // full entry_explore_rate off-primary.
        for _ in 0..2 {
            pool.record_entry_latency("sg-sin-wg-101", "sg", "sg-sin", Duration::from_millis(71));
            pool.record_entry_latency("jp-tyo-wg-101", "sg", "sg-sin", Duration::from_millis(145));
            pool.record_entry_latency("us-sjc-wg-003", "sg", "sg-sin", Duration::from_millis(293));
            pool.record_entry_latency("de-fra-wg-201", "sg", "sg-sin", Duration::from_millis(540));
        }
        let mut sg_dom_counts: HashMap<String, usize> = HashMap::new();
        {
            let mut st = pool.inner.state.lock().unwrap();
            for _ in 0..1000 {
                let ids = pool.ordered_entry_ids_locked(&mut st, "sg", "sg-sin", &avoid, true);
                *sg_dom_counts.entry(ids[0].clone()).or_default() += 1;
            }
        }
        let sg_kept = sg_dom_counts.get("sg-sin-wg-101").copied().unwrap_or(0);
        let sg_detoured = 1000 - sg_kept;
        assert!(
            sg_kept > 900 && sg_detoured < 100,
            "dominant local primary should keep >90% even at rate=1.0 (total_weight ~= 0.062), got {sg_dom_counts:?}"
        );

        // Unmeasured country ("nz") where only jp-tyo is measured: geographically
        // adjacent sg-sin (same hop cost=2) dominates cold discovery while distant
        // entries still retain non-zero discovery probability.
        pool.record_entry_latency("jp-tyo-wg-101", "nz", "nz-akl", Duration::from_millis(238));
        let mut nz_counts: HashMap<String, usize> = HashMap::new();
        {
            let mut st = pool.inner.state.lock().unwrap();
            for _ in 0..1000 {
                let ids = pool.ordered_entry_ids_locked(&mut st, "nz", "nz-akl", &avoid, true);
                *nz_counts.entry(ids[0].clone()).or_default() += 1;
            }
        }
        let nz_sg = nz_counts.get("sg-sin-wg-101").copied().unwrap_or(0);
        let nz_us = nz_counts.get("us-sjc-wg-003").copied().unwrap_or(0);
        let nz_de = nz_counts.get("de-fra-wg-201").copied().unwrap_or(0);
        assert!(
            nz_sg > 800,
            "same-tier unmeasured sg-sin should lead nz cold discovery, got {nz_counts:?}"
        );
        assert!(
            nz_us > nz_de && nz_de > 10,
            "distant unmeasured entries should decay by hop distance yet stay non-zero, got {nz_counts:?}"
        );

        // Regression test for country-fallback starvation on unmeasured cities:
        // jp-tyo has measured au-mel (212ms); sg-sin only measured a single slow
        // au-per sample (401ms) and never probed au-mel yet; us-sjc & de-fra are
        // still unmeasured for au-mel (and au in general on a fresh pool).
        let fresh_pool = Pool::new_with_specs(
            specs_from_exits(vec![ExitSpec {
                id: "au-mel-401".into(),
                country: "au".into(),
                city: "au-mel".into(),
                provider: "mullvad".into(),
                socks_addr: "10.64.0.2:1080".into(),
            }]),
            vec![
                dummy_entry("jp-tyo-wg-101", "jp"),
                dummy_entry("sg-sin-wg-101", "sg"),
                dummy_entry("us-sjc-wg-003", "us"),
                dummy_entry("de-fra-wg-201", "de"),
            ],
            PoolOptions {
                entry_explore_rate: 1.0,
                rng_seed: Some(99),
                ..test_opts()
            },
        )
        .unwrap();
        fresh_pool.record_entry_latency(
            "jp-tyo-wg-101",
            "au",
            "au-mel",
            Duration::from_millis(212),
        );
        fresh_pool.record_entry_latency(
            "sg-sin-wg-101",
            "au",
            "au-per",
            Duration::from_millis(401),
        );
        let mut mel_counts: HashMap<String, usize> = HashMap::new();
        {
            let mut st = fresh_pool.inner.state.lock().unwrap();
            for _ in 0..1000 {
                let ids =
                    fresh_pool.ordered_entry_ids_locked(&mut st, "au", "au-mel", &avoid, true);
                *mel_counts.entry(ids[0].clone()).or_default() += 1;
            }
        }
        let mel_sg = mel_counts.get("sg-sin-wg-101").copied().unwrap_or(0);
        let mel_explored = 1000 - mel_counts.get("jp-tyo-wg-101").copied().unwrap_or(0);
        assert!(
            mel_explored > 550 && mel_sg * 10 > mel_explored * 7,
            "sg-sin should still dominate au-mel discovery despite one slow au-per sample, got {mel_counts:?}"
        );
    }

    #[tokio::test]
    async fn tripped_slot_evicts_sticky_sessions_and_preferred_entries() {
        let mut opts = test_opts();
        opts.failure_threshold = 3;
        opts.failure_cooldown = Duration::from_millis(20);
        let pool = Pool::new_with_specs(
            specs_from_exits(vec![
                ExitSpec {
                    id: "es-mad-001".into(),
                    country: "es".into(),
                    city: "es-mad".into(),
                    provider: "mullvad".into(),
                    socks_addr: "10.124.1.12:1080".into(),
                },
                ExitSpec {
                    id: "es-mad-002".into(),
                    country: "es".into(),
                    city: "es-mad".into(),
                    provider: "mullvad".into(),
                    socks_addr: "10.124.1.13:1080".into(),
                },
            ]),
            vec![dummy_entry("de-fra-wg-201", "de")],
            opts,
        )
        .unwrap();

        let pol = Policy::parse("cc=es;sess=long-ttl;ttl=1h").unwrap();
        let first = pool.acquire(&pol, "example.com").await.unwrap();
        let bad_slot = first.slot.id.clone();
        pool.prefer(PreferInput {
            slot: bad_slot.clone(),
            target: "example.com".into(),
            ..Default::default()
        })
        .unwrap();

        let connect_timeout_err = io::Error::new(
            io::ErrorKind::TimedOut,
            crate::socksdial::SocksDialError::ConnectTimeout,
        );
        // First two strikes keep the sticky binding intact.
        pool.note_dial_failure(&first, &connect_timeout_err);
        pool.note_dial_failure(&first, &connect_timeout_err);
        assert!(
            pool.session("long-ttl").is_some(),
            "sticky session must stay bound below failure_threshold"
        );

        // Third strike trips the slot circuit breaker and must evict the sticky
        // session and preferred-ring entry immediately.
        pool.note_dial_failure(&first, &connect_timeout_err);
        first.release();
        assert!(
            pool.session("long-ttl").is_none(),
            "tripped slot must evict bound sticky sessions"
        );

        // Even after disabled_until expires (simulating a low-frequency session
        // returning minutes later), the next request must land on the healthy
        // sibling slot instead of getting trapped on the broken slot.
        tokio::time::sleep(Duration::from_millis(35)).await;
        let second = pool.acquire(&pol, "example.com").await.unwrap();
        assert_ne!(
            second.slot.id, bad_slot,
            "returning session must not stay stuck on a tripped slot after cooldown expiry"
        );
        second.release();
    }

    #[tokio::test]
    async fn pick_prefers_healthy_slots_over_previously_tripped_degraded_slots() {
        let mut opts = test_opts();
        opts.failure_threshold = 3;
        opts.failure_cooldown = Duration::from_millis(10);
        let pool = Pool::new_with_specs(
            specs_from_exits(vec![
                ExitSpec {
                    id: "ie-dub-101".into(),
                    country: "ie".into(),
                    city: "ie-dub".into(),
                    provider: "mullvad".into(),
                    socks_addr: "10.124.0.70:1080".into(),
                },
                ExitSpec {
                    id: "ie-dub-102".into(),
                    country: "ie".into(),
                    city: "ie-dub".into(),
                    provider: "mullvad".into(),
                    socks_addr: "10.124.0.71:1080".into(),
                },
            ]),
            vec![dummy_entry("de-fra-wg-201", "de")],
            opts,
        )
        .unwrap();

        // Trip ie-dub-101 and wait for disabled_until to expire while failures stays >= threshold.
        pool.note_slot_failure("ie-dub-101", "dial failure");
        pool.note_slot_failure("ie-dub-101", "dial failure");
        pool.note_slot_failure("ie-dub-101", "dial failure");
        tokio::time::sleep(Duration::from_millis(25)).await;

        let pol = Policy::parse("cc=ie").unwrap();
        for _ in 0..30 {
            let lease = pool.acquire(&pol, "example.com").await.unwrap();
            assert_eq!(
                lease.slot.id, "ie-dub-102",
                "healthy slot must be preferred over previously tripped degraded slot"
            );
            lease.release();
        }

        // When no healthy candidate remains (e.g. sibling also tripped or explicit slot=),
        // degraded slot is still selectable as fallback and recovers on note_dial_success.
        let explicit = Policy::parse("slot=ie-dub-101").unwrap();
        let fallback = pool.acquire(&explicit, "example.com").await.unwrap();
        assert_eq!(fallback.slot.id, "ie-dub-101");
        pool.note_dial_success(&fallback);
        fallback.release();

        let slot = pool
            .slots(&SlotFilter::default())
            .into_iter()
            .find(|s| s.id == "ie-dub-101")
            .unwrap();
        assert_eq!(
            slot.failures, 0,
            "successful dial must clear failure streak"
        );
    }

    #[test]
    fn ordered_entry_ids_dispatches_single_bounded_stale_reprobe_without_stampede() {
        let mut opts = test_opts();
        // Tiny non-zero explore rate ensures probabilistic draws do not trigger
        // in 10 samples while stale re-probe logic stays active.
        opts.entry_explore_rate = 1e-9;
        opts.rng_seed = Some(7);
        let pool = Pool::new_with_specs(
            specs_from_exits(vec![ExitSpec {
                id: "sg-sin-001".into(),
                country: "sg".into(),
                city: "sg-sin".into(),
                provider: "mullvad".into(),
                socks_addr: "10.124.1.244:1080".into(),
            }]),
            vec![
                dummy_entry("jp-tyo-wg-101", "jp"),
                dummy_entry("sg-sin-wg-101", "sg"),
                dummy_entry("de-fra-wg-201", "de"),
            ],
            opts,
        )
        .unwrap();

        let empty_avoid = HashSet::new();
        let t0 = Instant::now();
        let t_due = t0 + crate::pool::entry::STALE_REPROBE_CLOSER_INTERVAL + Duration::from_secs(5);

        {
            let mut st = pool.inner.state.lock().unwrap();
            st.entries[0].record_latency_for_at("sg", "sg-sin", Duration::from_millis(149), t_due);
            st.entries[1].record_latency_for_at("sg", "sg-sin", Duration::from_millis(226), t0);
            st.entries[2].record_latency_for_at("sg", "sg-sin", Duration::from_millis(382), t0);

            // First call dispatches exactly one bounded re-probe to stale local sg-sin.
            let first = pool.ordered_entry_ids_locked_at(
                &mut st,
                "sg",
                "sg-sin",
                &empty_avoid,
                true,
                t_due,
            );
            assert_eq!(first[0], "sg-sin-wg-101");

            // Subsequent concurrent calls before the re-probe finishes must stay on
            // primary jp-tyo (zero stampede, and far de-fra never triggers).
            for _ in 0..8 {
                let next = pool.ordered_entry_ids_locked_at(
                    &mut st,
                    "sg",
                    "sg-sin",
                    &empty_avoid,
                    true,
                    t_due,
                );
                assert_eq!(next[0], "jp-tyo-wg-101");
            }
        }
    }

    #[tokio::test]
    async fn acquire_drop_during_pending_open_rolls_back_reservation() {
        // Bind a local UDP socket that never replies to WireGuard handshakes so
        // `ensure_entry_open` stays pending until cancelled.
        let silent_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let silent_addr = silent_udp.local_addr().unwrap();

        let mut opts = test_opts();
        opts.dialer_factory = None;
        opts.entry_dialer_factory = None;
        opts.handshake_timeout = Duration::from_secs(10);
        opts.ip_refresh_interval = Duration::ZERO;
        let mut entry = dummy_entry("jp-tyo-wg-101", "jp");
        entry.private_key = "CwsLCwsLCwsLCwsLCwsLCwsLCwsLCwsLCwsLCwsLCws=".into();
        entry.peer_public_key = "FhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhY=".into();
        entry.endpoint = silent_addr.to_string();

        let pool = Pool::new_with_specs(
            specs_from_exits(vec![ExitSpec {
                id: "jp-tyo-001".into(),
                country: "jp".into(),
                city: "jp-tyo".into(),
                provider: "mullvad".into(),
                socks_addr: "10.124.0.1:1080".into(),
            }]),
            vec![entry],
            opts,
        )
        .unwrap();

        let pol = Policy::parse("cc=jp;sess=cancel-sess;uniq=cancel-batch").unwrap();
        let acq = pool.acquire(&pol, "example.com");
        let timed_out = tokio::time::timeout(Duration::from_millis(80), acq).await;
        assert!(
            timed_out.is_err(),
            "handshake against silent UDP peer should still be pending when cancelled"
        );

        let st = pool.inner.state.lock().unwrap();
        assert_eq!(st.active_leases, 0, "active_leases must roll back on drop");
        assert_eq!(
            st.slot_by_id("jp-tyo-001").unwrap().leases,
            0,
            "slot.leases must roll back on drop"
        );
        assert!(
            !st.pending_sessions.contains_key("cancel-sess"),
            "pending session must roll back on drop"
        );
        assert!(
            !st.batches.contains_key("cancel-batch"),
            "newly created unique batch must roll back on drop"
        );
        assert_eq!(
            st.pending_tunnel_opens, 0,
            "pending_tunnel_opens must roll back on drop"
        );
    }

    #[tokio::test]
    async fn dense_slot_index_stays_consistent_across_reconcile_and_sessions() {
        let assert_dense_invariants = |pool: &Pool| {
            let st = pool.inner.state.lock().unwrap();
            assert_eq!(st.slots.len(), st.order.len());
            assert_eq!(st.slots.len(), st.by_id.len());
            for (idx, slot) in st.slots.iter().enumerate() {
                assert_eq!(st.order[idx], idx);
                assert_eq!(st.by_id.get(&slot.spec.id), Some(&idx));
                if idx > 0 {
                    assert!(
                        st.slots[idx - 1].spec.id < slot.spec.id,
                        "dense slots must remain strictly sorted by spec.id"
                    );
                }
            }
        };

        // Pass unsorted specs to verify initial sort + dense indexing.
        let initial_specs = specs_from_exits(vec![
            ExitSpec {
                id: "us-nyc-001".into(),
                country: "us".into(),
                city: "nyc".into(),
                provider: "mullvad".into(),
                socks_addr: "10.124.0.3:1080".into(),
            },
            ExitSpec {
                id: "de-fra-001".into(),
                country: "de".into(),
                city: "fra".into(),
                provider: "mullvad".into(),
                socks_addr: "10.124.0.1:1080".into(),
            },
            ExitSpec {
                id: "jp-tyo-001".into(),
                country: "jp".into(),
                city: "tyo".into(),
                provider: "mullvad".into(),
                socks_addr: "10.124.0.2:1080".into(),
            },
        ]);
        let pool = Pool::new_with_specs(
            initial_specs,
            vec![dummy_entry("de-entry", "de")],
            test_opts(),
        )
        .unwrap();
        assert_dense_invariants(&pool);

        // Bind a sticky session on `jp-tyo-001`, then reconcile removing `jp-tyo-001`
        // and adding `au-syd-001` (shifting indices for every remaining slot).
        let pol_jp = Policy::parse("slot=jp-tyo-001;sess=s-jp").unwrap();
        let lease_jp = pool.acquire(&pol_jp, "example.com").await.unwrap();
        assert_eq!(lease_jp.slot.id, "jp-tyo-001");
        let pol_us = Policy::parse("slot=us-nyc-001;sess=s-us").unwrap();
        let lease_us = pool.acquire(&pol_us, "example.com").await.unwrap();
        assert_eq!(lease_us.slot.id, "us-nyc-001");

        let reconciled = pool
            .reconcile_relay_slots(specs_from_exits(vec![
                ExitSpec {
                    id: "us-nyc-001".into(),
                    country: "us".into(),
                    city: "nyc".into(),
                    provider: "mullvad".into(),
                    socks_addr: "10.124.0.33:1080".into(),
                },
                ExitSpec {
                    id: "au-syd-001".into(),
                    country: "au".into(),
                    city: "syd".into(),
                    provider: "mullvad".into(),
                    socks_addr: "10.124.0.4:1080".into(),
                },
            ]))
            .unwrap();
        assert_eq!(reconciled.added, 1);
        assert_eq!(reconciled.retained, 1);
        assert_eq!(reconciled.removed, 2);
        assert_dense_invariants(&pool);

        // Session bound to removed slot is dropped; retained slot session still resolves cleanly.
        assert!(pool.session("s-jp").is_none());
        assert_eq!(pool.session("s-us").unwrap().slot, "us-nyc-001");

        // Releasing both leases (one retired, one shifted to a new Vec index) must not panic
        // or underflow active_leases.
        lease_jp.release();
        lease_us.release();
        assert_eq!(pool.stats().active_leases, 0);
        assert_eq!(pool.stats().slots, 2);
    }
}
