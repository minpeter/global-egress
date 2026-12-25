//! Shared WireGuard entry tunnels for `relay-socks` mode: EWMA latency routing,
//! exploration, and 3-strike entry fault isolation.

use crate::catalog::Slot;
use crate::georoute;
use crate::pool::metrics::EntryHealth;
use crate::wgtunnel::Tunnel;
use chrono::{DateTime, Utc};
use serde::Serialize;
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Notify;

pub(crate) const EWMA_ALPHA: f64 = 0.2;
/// Faster EWMA smoothing factor for downward (improving) latency samples:
/// physical TCP SYN-ACK RTT cannot be spuriously shorter than the real path,
/// so faster observations prove real recovery and should restore a cooled-off
/// runner-up within ~2 probes rather than starving behind a slower primary.
pub(crate) const EWMA_ALPHA_DOWN: f64 = 0.4;
pub(crate) const ENTRY_FAILURE_THRESHOLD: usize = 3;
pub(crate) const PRIOR_LATENCY_PER_HOP: Duration = Duration::from_millis(250);
/// Hard cap on any single entry->exit TCP connect sample so a TCP SYN
/// retransmission (typically 1-3s+) cannot poison an entry's first or steady-state
/// latency estimate while preserving legitimate cross-globe paths (~700-800ms).
pub(crate) const MAX_LATENCY_SAMPLE: Duration = Duration::from_secs(2);
/// Maximum relative upward jump allowed per sample relative to the existing EWMA.
const UPWARD_SPIKE_MULTIPLIER: f64 = 2.0;
/// Minimum absolute upward headroom above the existing EWMA so low-latency
/// same-region paths still converge promptly during real degradation.
const MIN_UPWARD_SPIKE_HEADROOM: Duration = Duration::from_millis(100);
/// Inverse-ratio exponent used to weight non-primary entries during exploration:
/// concentrates probes on close runner-ups while sharply suppressing confirmed
/// cross-continent detours.
const EXPLORE_WEIGHT_POWER: i32 = 4;
/// Non-zero floor so even severely dominated entries retain a tiny residual
/// probe probability in case of major long-term backbone reroutes.
const EXPLORE_MIN_WEIGHT: f64 = 0.002;
/// Single-sample measurements (e.g. a one-off SYN retransmit or a single slow
/// relay in a multi-provider city) keep a modest re-verification floor (capped
/// by geographic prior weight) until a second sample confirms real latency.
const EXPLORE_UNCONFIRMED_MIN_WEIGHT: f64 = 0.15;
/// Discovery floor for an unmeasured city when the entry is geographically at
/// least as close to the exit country as the primary (`excess_hops == 0`) and
/// only has a country-level fallback from other cities (e.g. `au-per` vs
/// `au-mel`, or `ca-tor` vs `ca-van`).
const EXPLORE_UNMEASURED_CITY_SAME_TIER_FLOOR: f64 = 0.50;
/// Exploration floor for a non-primary entry that is geographically strictly
/// closer to the exit country than the current primary (`self_hops < best_hops`,
/// e.g. `sg-sin` for `sg` when `jp-tyo` temporarily took over) so distant
/// unmeasured entries never outrank the local entry during recovery.
const EXPLORE_CLOSER_ENTRY_FLOOR: f64 = 0.50;
/// Interval after which a stale degraded measurement on a geographically
/// strictly closer non-primary entry triggers a single bounded re-probe.
pub(crate) const STALE_REPROBE_CLOSER_INTERVAL: Duration = Duration::from_secs(120);
/// Interval after which a stale degraded measurement on a same-tier entry (or
/// an anomalously degraded 1-hop neighbor) triggers a single bounded re-probe.
pub(crate) const STALE_REPROBE_SAME_TIER_INTERVAL: Duration = Duration::from_secs(300);

/// Per-country or per-city EWMA latency observation with freshness metadata.
#[derive(Debug, Clone, Copy)]
pub(crate) struct LatencyStat {
    pub ewma: Duration,
    pub samples: usize,
    pub updated_at: Instant,
    pub reprobed_at: Option<Instant>,
}

/// Mutable state of one long-lived shared WireGuard entry tunnel.
pub(crate) struct EntryState {
    pub spec: Slot,
    pub tunnel: Option<Arc<Tunnel>>,
    pub opening: Option<Arc<Notify>>,
    pub failures: usize,
    pub last_error: String,
    pub disabled_until: Option<Instant>,
    pub opened_at: Option<DateTime<Utc>>,
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub latency: BTreeMap<String, LatencyStat>,
    pub city_latency: BTreeMap<String, LatencyStat>,
}

impl EntryState {
    pub fn new(spec: Slot) -> Self {
        Self {
            spec,
            tunnel: None,
            opening: None,
            failures: 0,
            last_error: String::new(),
            disabled_until: None,
            opened_at: None,
            bytes_sent: 0,
            bytes_received: 0,
            latency: BTreeMap::new(),
            city_latency: BTreeMap::new(),
        }
    }

    pub fn is_open(&self) -> bool {
        self.tunnel.is_some()
    }

    #[cfg(test)]
    pub fn score(&self, exit_country: &str) -> Duration {
        self.score_for(exit_country, "")
    }

    /// Scores this entry for an exit destination.
    ///
    /// Prefers city-level measured EWMA when available so geographically wide
    /// countries (e.g. US West vs East, CA West vs East, AU West vs East) do not
    /// cross-contaminate one country bucket and trigger entry flapping. Falls
    /// back to country-level EWMA and finally the coarse geographic hop prior.
    pub fn score_for(&self, exit_country: &str, exit_city: &str) -> Duration {
        if let Some(city) = normalize_key(exit_city)
            && let Some(stat) = self.city_latency.get(city.as_ref())
        {
            return stat.ewma;
        }
        if let Some(cc) = normalize_key(exit_country)
            && let Some(stat) = self.latency.get(cc.as_ref())
        {
            return stat.ewma;
        }
        let hops = georoute::cost(&self.spec.country, exit_country);
        PRIOR_LATENCY_PER_HOP * (hops + 1)
    }

    /// Reports whether this entry already has a real latency measurement for the
    /// destination (city-level when `exit_city` is non-empty, otherwise
    /// country-level). Returns `true` when both country and city are empty so
    /// unknown destinations keep normal exploration behavior.
    pub fn has_measurement_for(&self, exit_country: &str, exit_city: &str) -> bool {
        if let Some(city) = normalize_key(exit_city) {
            return self.city_latency.contains_key(city.as_ref());
        }
        if let Some(cc) = normalize_key(exit_country) {
            return self.latency.contains_key(cc.as_ref());
        }
        true
    }

    /// Relative exploration weight for selecting this non-primary entry during
    /// an exploration draw against `(best_score, min_hops, best_hops)`, where
    /// `min_hops` is the lowest geographic hop cost among all healthy candidate
    /// entries and `best_hops` is the current primary entry's hop cost.
    ///
    /// Anchoring tier floors and excess-hop decay to `min_hops` rather than
    /// `best_hops` ensures that when a non-local entry legitimately wins
    /// primary (e.g. `jp-tyo` on `us-nyc` or `sg-sin` on `fr-mrs`), other
    /// distant cross-continent entries (`de-fra` on `us`, `us-sjc` on `fr-mrs`)
    /// are never falsely elevated into local/same-tier discovery floors.
    ///
    /// - Unmeasured (prior-only) entries decay by regional hop excess beyond
    ///   `min_hops` (`1 / (1 + excess_hops)^2`), so geographically closest
    ///   candidates are discovered first without hammering cross-continent
    ///   entries on every cold city/country.
    /// - Measured entries decay as `prior_weight * (best_score / score)^4`,
    ///   concentrating the exploration budget on same-tier (`prior_weight == 1`)
    ///   and competitive runner-ups while guaranteeing that a confirmed slower
    ///   cross-continent entry never inflates above its unmeasured geographic
    ///   prior weight (e.g. `sg-sin` on `de-fra` at 270ms vs 233ms staying
    ///   below `0.04` instead of inflating to `0.55`). A single unconfirmed
    ///   sample (`<= 1`) retains a modest re-verification floor (`0.15`, capped
    ///   by geographic prior) until a second sample confirms the latency.
    /// - A non-primary entry in the closest geographic tier (`self_hops ==
    ///   min_hops`) that is strictly closer than the current primary
    ///   (`self_hops < best_hops`, e.g. `sg-sin` for `sg` when `jp-tyo`
    ///   temporarily took over) keeps a `0.50` floor so distant unmeasured
    ///   entries never outrank a transiently degraded local entry.
    /// - When a specific `exit_city` is unmeasured and only country-level EWMA
    ///   from other cities exists, closest-tier entries (`excess_hops == 0`)
    ///   keep a discovery floor (`0.50`) so one slow city (e.g. `au-per`)
    ///   cannot starve another city in the same country (e.g. `au-mel` /
    ///   `au-syd`), while distant regions (`excess_hops > 0`) stay gated by
    ///   their confirmed country-level latency.
    pub fn explore_weight(
        &self,
        exit_country: &str,
        exit_city: &str,
        best_score: Duration,
        min_hops: u32,
        best_hops: u32,
    ) -> f64 {
        let city_key = normalize_key(exit_city);
        let country_key = normalize_key(exit_country);
        let self_hops = georoute::cost(&self.spec.country, exit_country);
        let excess_hops = self_hops.saturating_sub(min_hops);
        let prior_weight = 1.0 / ((1 + excess_hops) as f64).powi(2);
        let closer_floor = if self_hops == min_hops && self_hops < best_hops {
            EXPLORE_CLOSER_ENTRY_FLOOR
        } else {
            0.0
        };

        if let Some(ref city) = city_key
            && let Some(stat) = self.city_latency.get(city.as_ref())
        {
            return measured_explore_weight(stat.ewma, best_score, stat.samples, prior_weight)
                .max(closer_floor);
        }

        if let Some(ref cc) = country_key
            && let Some(stat) = self.latency.get(cc.as_ref())
        {
            let mut weight =
                measured_explore_weight(stat.ewma, best_score, stat.samples, prior_weight)
                    .max(closer_floor);
            if city_key.is_some() && excess_hops == 0 {
                weight = weight.max(EXPLORE_UNMEASURED_CITY_SAME_TIER_FLOOR);
            }
            return weight;
        }

        prior_weight.max(EXPLORE_MIN_WEIGHT)
    }

    /// Returns the age since the last measurement or stale re-probe when this
    /// non-primary entry is due for a single bounded freshness re-probe.
    ///
    /// Anchored to `min_hops` (closest available candidate tier) so a non-local
    /// primary (e.g. `jp-tyo` on `us-nyc` or `sg-sin` on `fr-mrs`) never
    /// triggers periodic re-probes on unrelated cross-continent entries:
    /// - Closest-tier entries strictly closer than the current primary
    ///   (`self_hops == min_hops && self_hops < best_hops`, e.g. a local entry
    ///   that temporarily lost primary during a transient blip) re-probe after
    ///   [`STALE_REPROBE_CLOSER_INTERVAL`].
    /// - Closest-tier peers (`self_hops == min_hops`, e.g. `sg-sin` and
    ///   `jp-tyo` for `au`) re-probe after [`STALE_REPROBE_SAME_TIER_INTERVAL`].
    /// - 1-hop neighbors of the closest tier (`self_hops == min_hops + 1`) only
    ///   re-probe after [`STALE_REPROBE_SAME_TIER_INTERVAL`] if their EWMA is
    ///   anomalously elevated (`> 2x best_score`, e.g. SYN-retransmit poisoning).
    /// - Farther cross-continent entries (`self_hops > min_hops + 1`) never
    ///   trigger stale re-probes.
    pub fn stale_reprobe_age_at(
        &self,
        exit_country: &str,
        exit_city: &str,
        best_score: Duration,
        min_hops: u32,
        best_hops: u32,
        now: Instant,
    ) -> Option<Duration> {
        let stat = self.active_latency_stat(exit_country, exit_city)?;
        let self_hops = georoute::cost(&self.spec.country, exit_country);
        let interval = if self_hops == min_hops && self_hops < best_hops {
            STALE_REPROBE_CLOSER_INTERVAL
        } else if self_hops == min_hops
            || (self_hops == min_hops + 1
                && stat.ewma > best_score.mul_f64(UPWARD_SPIKE_MULTIPLIER))
        {
            STALE_REPROBE_SAME_TIER_INTERVAL
        } else {
            return None;
        };

        let last_touch = stat
            .reprobed_at
            .map_or(stat.updated_at, |reprobed| reprobed.max(stat.updated_at));
        let age = now.saturating_duration_since(last_touch);
        (age >= interval).then_some(age)
    }

    /// Records that a bounded stale re-probe was just dispatched for
    /// `(exit_country, exit_city)` so concurrent requests do not stampede.
    pub fn mark_stale_reprobed_at(&mut self, exit_country: &str, exit_city: &str, now: Instant) {
        if let Some(city) = normalize_key(exit_city)
            && let Some(stat) = self.city_latency.get_mut(city.as_ref())
        {
            stat.reprobed_at = Some(now);
            return;
        }
        if let Some(cc) = normalize_key(exit_country)
            && let Some(stat) = self.latency.get_mut(cc.as_ref())
        {
            stat.reprobed_at = Some(now);
        }
    }

    fn active_latency_stat(&self, exit_country: &str, exit_city: &str) -> Option<&LatencyStat> {
        if let Some(city) = normalize_key(exit_city)
            && let Some(stat) = self.city_latency.get(city.as_ref())
        {
            return Some(stat);
        }
        if let Some(cc) = normalize_key(exit_country)
            && let Some(stat) = self.latency.get(cc.as_ref())
        {
            return Some(stat);
        }
        None
    }

    pub fn health(&self, now: Instant) -> EntryHealth {
        if self.disabled_until.is_some_and(|until| now < until) {
            EntryHealth::Disabled
        } else if self.is_open() {
            EntryHealth::Open
        } else {
            EntryHealth::Idle
        }
    }

    #[cfg(test)]
    pub fn record_latency(&mut self, exit_country: &str, observed: Duration) {
        self.record_latency_for(exit_country, "", observed);
    }

    pub fn record_latency_for(&mut self, exit_country: &str, exit_city: &str, observed: Duration) {
        self.record_latency_for_at(exit_country, exit_city, observed, Instant::now());
    }

    pub(crate) fn record_latency_for_at(
        &mut self,
        exit_country: &str,
        exit_city: &str,
        observed: Duration,
        now: Instant,
    ) {
        self.failures = 0;
        self.last_error.clear();
        if observed.is_zero() {
            return;
        }
        if let Some(cc) = normalize_key(exit_country) {
            update_ewma(&mut self.latency, cc.as_ref(), observed, now);
        }
        if let Some(city) = normalize_key(exit_city) {
            update_ewma(&mut self.city_latency, city.as_ref(), observed, now);
        }
    }

    pub fn to_info(&self) -> EntryInfo {
        let mut latency_ms = BTreeMap::new();
        let mut latency_samples = BTreeMap::new();
        for (cc, stat) in &self.latency {
            latency_ms.insert(cc.clone(), stat.ewma.as_millis() as i64);
            latency_samples.insert(cc.clone(), stat.samples);
        }
        let mut city_latency_ms = BTreeMap::new();
        for (city, stat) in &self.city_latency {
            city_latency_ms.insert(city.clone(), stat.ewma.as_millis() as i64);
        }
        EntryInfo {
            id: self.spec.id.clone(),
            country: self.spec.country.clone(),
            city: self.spec.city.clone(),
            endpoint: self.spec.endpoint.clone(),
            region: georoute::region_of(&self.spec.country).to_string(),
            open: self.is_open(),
            opened_at: self.opened_at,
            failures: self.failures,
            last_error: self.last_error.clone(),
            latency_ms,
            latency_samples,
            city_latency_ms,
            bytes_sent: self.bytes_sent,
            bytes_received: self.bytes_received,
        }
    }
}

fn measured_explore_weight(
    score: Duration,
    best_score: Duration,
    sample_count: usize,
    prior_weight: f64,
) -> f64 {
    let best_secs = best_score.as_secs_f64().max(1e-6);
    let ratio = (score.as_secs_f64() / best_secs).max(1.0);
    let mut weight = prior_weight * (1.0 / ratio).powi(EXPLORE_WEIGHT_POWER);
    if sample_count <= 1 {
        weight = weight.max(EXPLORE_UNCONFIRMED_MIN_WEIGHT.min(prior_weight));
    }
    weight.max(EXPLORE_MIN_WEIGHT)
}

fn normalize_key(raw: &str) -> Option<Cow<'_, str>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.bytes().all(|b| !b.is_ascii_uppercase()) {
        Some(Cow::Borrowed(trimmed))
    } else {
        Some(Cow::Owned(trimmed.to_ascii_lowercase()))
    }
}

fn update_ewma(
    latency: &mut BTreeMap<String, LatencyStat>,
    key: &str,
    observed: Duration,
    now: Instant,
) {
    let capped_observed = observed.min(MAX_LATENCY_SAMPLE);
    if let Some(stat) = latency.get_mut(key) {
        let prev = stat.ewma;
        // Winsorize single-sample upward outliers (e.g., transient UDP
        // loss triggering a 1-3s TCP SYN retransmit) with conservative
        // EWMA_ALPHA=0.2 so one spike cannot flip the primary entry.
        // Conversely, physical TCP SYN-ACK RTT cannot be spuriously faster
        // than the real network path: when `prev` is grossly above a fresh
        // downward observation (e.g. a prior 2s SYN retransmit or cleared
        // burst), clamp the stale baseline down to the same 2x/+100ms envelope
        // before blending with EWMA_ALPHA_DOWN=0.4 so a single clean probe
        // escapes retransmit exile instead of remaining trapped at >1s.
        let (sample, baseline, alpha) = if capped_observed < prev {
            let downward_prev_cap = capped_observed
                .mul_f64(UPWARD_SPIKE_MULTIPLIER)
                .max(capped_observed + MIN_UPWARD_SPIKE_HEADROOM);
            (
                capped_observed,
                prev.min(downward_prev_cap),
                EWMA_ALPHA_DOWN,
            )
        } else {
            let upward_cap = prev
                .mul_f64(UPWARD_SPIKE_MULTIPLIER)
                .max(prev + MIN_UPWARD_SPIKE_HEADROOM)
                .min(MAX_LATENCY_SAMPLE);
            (capped_observed.min(upward_cap), prev, EWMA_ALPHA)
        };
        let blended = alpha * sample.as_secs_f64() + (1.0 - alpha) * baseline.as_secs_f64();
        stat.ewma = Duration::from_secs_f64(blended);
        stat.samples += 1;
        stat.updated_at = now;
        stat.reprobed_at = None;
    } else {
        latency.insert(
            key.to_string(),
            LatencyStat {
                ewma: capped_observed,
                samples: 1,
                updated_at: now,
                reprobed_at: None,
            },
        );
    }
}

/// Public snapshot of one entry tunnel exposed at `GET /v1/entries`.
#[derive(Debug, Clone, Serialize)]
pub struct EntryInfo {
    pub id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub country: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub city: String,
    pub endpoint: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub region: String,
    pub open: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub opened_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "is_zero_usize")]
    pub failures: usize,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub last_error: String,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub latency_ms: BTreeMap<String, i64>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub latency_samples: BTreeMap<String, usize>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub city_latency_ms: BTreeMap<String, i64>,
    pub bytes_sent: u64,
    pub bytes_received: u64,
}

fn is_zero_usize(v: &usize) -> bool {
    *v == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    fn test_slot() -> Slot {
        Slot {
            id: "de-entry".into(),
            country: "de".into(),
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

    #[test]
    fn record_latency_clears_failure_streak_even_without_country_or_duration() {
        let mut entry = EntryState::new(test_slot());
        entry.failures = 2;
        entry.last_error = "transient error".into();

        entry.record_latency("", Duration::from_millis(40));
        assert_eq!(entry.failures, 0);
        assert!(entry.last_error.is_empty());
        assert!(entry.latency.is_empty());

        entry.failures = 1;
        entry.last_error = "another error".into();
        entry.record_latency("de", Duration::ZERO);
        assert_eq!(entry.failures, 0);
        assert!(entry.last_error.is_empty());
        assert!(entry.latency.is_empty());
    }

    #[test]
    fn record_latency_winsorizes_single_upward_spike_but_tracks_sustained_degradation() {
        let mut entry = EntryState::new(test_slot());
        entry.record_latency("us", Duration::from_millis(166));
        assert_eq!(entry.score("us"), Duration::from_millis(166));

        // Single 2.5s SYN-retransmit outlier is clamped to 2x (332ms) and blended
        // with EWMA_ALPHA=0.2 -> ~199ms (stays below a 208ms runner-up).
        entry.record_latency("us", Duration::from_millis(2500));
        let after_one_spike = entry.score("us");
        assert!(
            after_one_spike < Duration::from_millis(205),
            "single spike poisoned EWMA: {after_one_spike:?}"
        );
        assert!(
            after_one_spike > Duration::from_millis(190),
            "expected bounded upward movement: {after_one_spike:?}"
        );

        // Sustained degradation (~350ms) still crosses a 208ms runner-up promptly.
        entry.record_latency("us", Duration::from_millis(350));
        assert!(
            entry.score("us") > Duration::from_millis(220),
            "sustained degradation failed to converge: {:?}",
            entry.score("us")
        );

        // Downward recovery is unclamped and uses EWMA_ALPHA_DOWN so faster paths recover promptly.
        let before_recovery = entry.score("us");
        entry.record_latency("us", Duration::from_millis(120));
        let after_recovery = entry.score("us");
        let expected = Duration::from_secs_f64(
            EWMA_ALPHA_DOWN * 0.12 + (1.0 - EWMA_ALPHA_DOWN) * before_recovery.as_secs_f64(),
        );
        assert!(
            after_recovery.abs_diff(expected) <= Duration::from_millis(1),
            "expected accelerated downward recovery (~{expected:?}), got {after_recovery:?}"
        );
    }

    #[test]
    fn downward_ewma_recovers_runner_up_within_two_samples() {
        let mut sg = EntryState::new(Slot {
            id: "sg-sin-wg-101".into(),
            country: "sg".into(),
            city: "sg-sin".into(),
            ..test_slot()
        });
        // Simulates sg-sin transiently degraded to 251ms for au-syd (behind jp-tyo at 201ms),
        // then recovering to its true 160ms path.
        sg.record_latency_for("au", "au-syd", Duration::from_millis(251));
        sg.record_latency_for("au", "au-syd", Duration::from_millis(160));
        sg.record_latency_for("au", "au-syd", Duration::from_millis(160));
        assert!(
            sg.score_for("au", "au-syd") < Duration::from_millis(201),
            "expected sg-sin to overtake 201ms primary within 2 recovery samples, got {:?}",
            sg.score_for("au", "au-syd")
        );
    }

    #[test]
    fn explore_weight_prioritizes_unmeasured_and_close_runner_ups_over_far_entries() {
        let best = Duration::from_millis(201);
        // Primary is jp-tyo -> au (georoute::cost("jp", "au") == 2).
        let best_hops = georoute::cost("jp", "au");

        let sg_unmeasured = EntryState::new(Slot {
            id: "sg-sin-wg-101".into(),
            country: "sg".into(),
            city: "sg-sin".into(),
            ..test_slot()
        });
        // sg-sin shares the same regional hop cost to au (2) -> excess_hops=0 -> weight 1.0.
        assert_eq!(
            sg_unmeasured.explore_weight("au", "au-syd", best, best_hops, best_hops),
            1.0
        );

        let de_unmeasured = EntryState::new(test_slot()); // de -> au cost=6, excess=4 -> 1/25=0.04
        let w_de_unmeasured =
            de_unmeasured.explore_weight("au", "au-syd", best, best_hops, best_hops);
        assert!(
            (w_de_unmeasured - 0.04).abs() < 1e-9,
            "far unmeasured entry should decay by excess hops, got {w_de_unmeasured}"
        );

        let mut close_runner_up = EntryState::new(Slot {
            id: "sg-sin-wg-101".into(),
            country: "sg".into(),
            city: "sg-sin".into(),
            ..test_slot()
        });
        close_runner_up.record_latency_for("au", "au-syd", Duration::from_millis(251));
        close_runner_up.record_latency_for("au", "au-syd", Duration::from_millis(251));
        let w_close = close_runner_up.explore_weight("au", "au-syd", best, best_hops, best_hops);
        assert!((0.35..0.5).contains(&w_close), "got {w_close}");

        let mut far_entry = EntryState::new(test_slot());
        far_entry.record_latency_for("au", "au-syd", Duration::from_millis(710));
        far_entry.record_latency_for("au", "au-syd", Duration::from_millis(710));
        let w_far = far_entry.explore_weight("au", "au-syd", best, best_hops, best_hops);
        assert!((EXPLORE_MIN_WEIGHT..0.01).contains(&w_far), "got {w_far}");
        assert!(
            w_close > w_far * 40.0,
            "close runner-up should dominate far entry ({w_close} vs {w_far})"
        );

        // Single-sample outlier (even <1s, e.g. 401ms on au-per) keeps an unconfirmed
        // re-verification floor for a same-tier entry until a second sample confirms it.
        let mut sg_one_slow = EntryState::new(Slot {
            id: "sg-sin-wg-101".into(),
            country: "sg".into(),
            city: "sg-sin".into(),
            ..test_slot()
        });
        sg_one_slow.record_latency_for("au", "au-per", Duration::from_millis(401));
        let w_per_once = sg_one_slow.explore_weight(
            "au",
            "au-per",
            Duration::from_millis(193),
            best_hops,
            best_hops,
        );
        assert!(
            (w_per_once - EXPLORE_UNCONFIRMED_MIN_WEIGHT).abs() < 1e-9,
            "single-sample 401ms should keep unconfirmed re-verification weight, got {w_per_once}"
        );
        // Meanwhile, an unmeasured city in the same country (au-mel) is not starved by
        // au-per's country fallback because sg-sin is same-tier (excess_hops == 0).
        let w_mel_unmeasured = sg_one_slow.explore_weight(
            "au",
            "au-mel",
            Duration::from_millis(212),
            best_hops,
            best_hops,
        );
        assert!(
            (w_mel_unmeasured - EXPLORE_UNMEASURED_CITY_SAME_TIER_FLOOR).abs() < 1e-9,
            "same-tier unmeasured city should get discovery floor, got {w_mel_unmeasured}"
        );
        // Once a second slow sample confirms au-per, its weight drops to the natural ratio^4.
        sg_one_slow.record_latency_for("au", "au-per", Duration::from_millis(401));
        let w_per_confirmed = sg_one_slow.explore_weight(
            "au",
            "au-per",
            Duration::from_millis(193),
            best_hops,
            best_hops,
        );
        assert!(
            w_per_confirmed < 0.06,
            "confirmed slow city should decay naturally, got {w_per_confirmed}"
        );

        // A distant entry (de-fra -> us, excess_hops=3) with confirmed country EWMA must NOT
        // get the same-tier discovery floor on unmeasured US cities.
        let mut de_us = EntryState::new(test_slot());
        de_us.record_latency_for("us", "us-qas", Duration::from_millis(373));
        de_us.record_latency_for("us", "us-hou", Duration::from_millis(373));
        let us_min_hops = georoute::cost("us", "us");
        let w_de_us_lax = de_us.explore_weight(
            "us",
            "us-lax",
            Duration::from_millis(144),
            us_min_hops,
            us_min_hops,
        );
        assert!(
            w_de_us_lax < 0.03,
            "distant region should stay suppressed on unmeasured US cities, got {w_de_us_lax}"
        );

        // Regression: when a non-local entry wins primary (e.g. jp-tyo hops=3 on us-nyc,
        // or sg-sin hops=4 on fr-mrs), other distant entries (de-fra hops=3 on us,
        // us-sjc hops=3 on fr-mrs) must NOT get same-tier or closer floors because
        // min_hops is still 0 (local us-sjc / de-fra exists).
        let jp_us_hops = georoute::cost("jp", "us"); // 3
        let w_de_us_atl_under_jp = de_us.explore_weight(
            "us",
            "us-atl",
            Duration::from_millis(226),
            us_min_hops,
            jp_us_hops,
        );
        assert!(
            w_de_us_atl_under_jp < 0.15,
            "de-fra must not get 0.50 same-tier floor on unmeasured US cities when jp-tyo leads, got {w_de_us_atl_under_jp}"
        );
        // Regression: confirmed slower distant entries must stay bounded by their
        // geographic prior weight even on high-latency baselines (e.g. sg-sin -> de-fra
        // at 270ms vs 233ms, or de-fra -> us-nyc at 314ms vs 216ms) instead of inflating
        // above unmeasured prior_weight via pure (best/score)^4 ratio.
        let de_min_hops = georoute::cost("de", "de"); // 0
        let mut sg_de = EntryState::new(Slot {
            id: "sg-sin-wg-101".into(),
            country: "sg".into(),
            city: "sg-sin".into(),
            ..test_slot()
        });
        let sg_de_prior = 1.0 / ((1 + georoute::cost("sg", "de")) as f64).powi(2); // 0.04
        sg_de.record_latency_for("de", "de-fra", Duration::from_millis(270));
        sg_de.record_latency_for("de", "de-fra", Duration::from_millis(270));
        let w_sg_de = sg_de.explore_weight(
            "de",
            "de-fra",
            Duration::from_millis(233),
            de_min_hops,
            de_min_hops,
        );
        assert!(
            w_sg_de < sg_de_prior,
            "confirmed slower sg-sin -> de-fra must not inflate above prior {sg_de_prior}, got {w_sg_de}"
        );
        assert!(
            w_sg_de < 0.03,
            "confirmed slower sg-sin -> de-fra should stay strongly suppressed, got {w_sg_de}"
        );

        let mut de_us_nyc = EntryState::new(test_slot());
        let de_us_prior = 1.0 / ((1 + georoute::cost("de", "us")) as f64).powi(2); // 0.0625
        de_us_nyc.record_latency_for("us", "us-nyc", Duration::from_millis(314));
        de_us_nyc.record_latency_for("us", "us-nyc", Duration::from_millis(314));
        let w_de_us_nyc = de_us_nyc.explore_weight(
            "us",
            "us-nyc",
            Duration::from_millis(216),
            us_min_hops,
            jp_us_hops,
        );
        assert!(
            w_de_us_nyc < de_us_prior * 0.3,
            "confirmed slower de-fra -> us-nyc should decay well below prior {de_us_prior}, got {w_de_us_nyc}"
        );

        let mut us_fr = EntryState::new(Slot {
            id: "us-sjc-wg-003".into(),
            country: "us".into(),
            city: "us-sjc".into(),
            ..test_slot()
        });
        us_fr.record_latency_for("fr", "fr-par", Duration::from_millis(278));
        us_fr.record_latency_for("fr", "fr-par", Duration::from_millis(278));
        let fr_min_hops = georoute::cost("de", "fr"); // 0
        let sg_fr_hops = georoute::cost("sg", "fr"); // 4
        let w_us_fr_mrs = us_fr.explore_weight(
            "fr",
            "fr-mrs",
            Duration::from_millis(227),
            fr_min_hops,
            sg_fr_hops,
        );
        assert!(
            w_us_fr_mrs < 0.05,
            "us-sjc (hops=3) must stay bounded by geographic prior on fr-mrs when sg-sin (hops=4) leads over de-fra (hops=0), got {w_us_fr_mrs}"
        );
    }

    #[test]
    fn record_latency_caps_initial_outlier_and_keeps_low_latency_headroom() {
        let mut entry = EntryState::new(test_slot());
        // First sample outlier (e.g., 2.45s SYN retransmit) is capped at MAX_LATENCY_SAMPLE.
        entry.record_latency("jp", Duration::from_millis(2450));
        assert_eq!(entry.score("jp"), MAX_LATENCY_SAMPLE);

        // Low-latency same-region entry (60ms) gets at least +100ms upward headroom (160ms)
        // so a single outlier moves 60ms -> 80ms rather than stalling indefinitely.
        entry.record_latency("sg", Duration::from_millis(60));
        entry.record_latency("sg", Duration::from_millis(1500));
        assert_eq!(entry.score("sg"), Duration::from_millis(80));
    }

    #[test]
    fn score_for_isolates_cross_continent_cities_and_falls_back_to_country_and_prior() {
        let mut us_sjc = EntryState::new(Slot {
            id: "us-sjc-entry".into(),
            country: "us".into(),
            city: "us-sjc".into(),
            ..test_slot()
        });
        let mut jp_tyo = EntryState::new(Slot {
            id: "jp-tyo-entry".into(),
            country: "jp".into(),
            city: "jp-tyo".into(),
            ..test_slot()
        });

        // us-sjc handles east-coast traffic (215ms) pushing its country EWMA up,
        // while also measuring west-coast us-sjc at 130ms.
        us_sjc.record_latency_for("us", "us-sjc", Duration::from_millis(130));
        for _ in 0..12 {
            us_sjc.record_latency_for("us", "us-nyc", Duration::from_millis(215));
        }
        // jp-tyo explores west-coast us-sjc at 190ms (pulling its country EWMA
        // below us-sjc's east-heavy country average) and measures us-nyc at 250ms.
        jp_tyo.record_latency_for("us", "us-nyc", Duration::from_millis(250));
        for _ in 0..10 {
            jp_tyo.record_latency_for("us", "us-sjc", Duration::from_millis(190));
        }

        // Country-level EWMAs have inverted (jp_tyo < us_sjc) due to traffic mix...
        assert!(jp_tyo.score("us") < us_sjc.score("us"));

        // ...yet per-city scoring keeps us-sjc strictly faster for BOTH coasts!
        assert_eq!(us_sjc.score_for("us", "us-sjc"), Duration::from_millis(130));
        assert!(
            us_sjc.score_for("us", "us-sjc") < jp_tyo.score_for("us", "us-sjc"),
            "us-sjc should beat jp-tyo for us-sjc"
        );
        assert!(
            us_sjc.score_for("us", " US-NYC ") < jp_tyo.score_for("us", "us-nyc"),
            "us-sjc should beat jp-tyo for us-nyc despite country-level inversion"
        );

        // Unmeasured city falls back to country EWMA; unmeasured country falls back to prior.
        assert_eq!(us_sjc.score_for("us", "us-dal"), us_sjc.score("us"));
        assert_eq!(us_sjc.score_for("br", "br-sao"), us_sjc.score("br"));

        let info = us_sjc.to_info();
        assert_eq!(info.city_latency_ms.get("us-sjc"), Some(&130));
        assert_eq!(info.city_latency_ms.get("us-nyc"), Some(&215));
        assert!(info.latency_ms.contains_key("us"));
    }

    #[test]
    fn downward_cap_escapes_syn_retransmit_poisoning_and_reclaims_home_city() {
        // Reproduces live sg-sin -> hk-hkg poisoning: sample 1 hits a 2000ms
        // SYN retransmit, sample 2 proves real 100ms physical RTT.
        let mut sg = EntryState::new(Slot {
            id: "sg-sin-wg-101".into(),
            country: "sg".into(),
            city: "sg-sin".into(),
            ..test_slot()
        });
        sg.record_latency_for("hk", "hk-hkg", Duration::from_millis(2000));
        sg.record_latency_for("hk", "hk-hkg", Duration::from_millis(100));
        let after_second = sg.score_for("hk", "hk-hkg");
        assert!(
            after_second <= Duration::from_millis(165),
            "single clean 100ms sample must snap out of 2000ms retransmit poison, got {after_second:?}"
        );
        // Two more clean 100ms samples overtake jp-tyo's 125ms.
        sg.record_latency_for("hk", "hk-hkg", Duration::from_millis(100));
        sg.record_latency_for("hk", "hk-hkg", Duration::from_millis(100));
        assert!(
            sg.score_for("hk", "hk-hkg") < Duration::from_millis(125),
            "expected sg-sin -> hk-hkg to overtake 125ms, got {:?}",
            sg.score_for("hk", "hk-hkg")
        );

        // Reproduces live sg-sin -> sg-sin spike recovery: stale 226ms snaps
        // below jp-tyo's 149ms on a single clean 69ms probe.
        sg.record_latency_for("sg", "sg-sin", Duration::from_millis(226));
        sg.record_latency_for("sg", "sg-sin", Duration::from_millis(69));
        let recovered = sg.score_for("sg", "sg-sin");
        assert!(
            recovered < Duration::from_millis(149),
            "single clean 69ms probe must reclaim home sg-sin below 149ms, got {recovered:?}"
        );
    }

    #[test]
    fn closer_entry_floor_and_stale_reprobe_tiers_prevent_starvation_without_far_detours() {
        let t0 = Instant::now();
        let mut sg = EntryState::new(Slot {
            id: "sg-sin-wg-101".into(),
            country: "sg".into(),
            city: "sg-sin".into(),
            ..test_slot()
        });
        // sg-sin transiently spiked to 226ms and lost sg-sin to jp-tyo (149ms, best_hops=1).
        sg.record_latency_for_at("sg", "sg-sin", Duration::from_millis(226), t0);
        sg.record_latency_for_at("sg", "sg-sin", Duration::from_millis(226), t0);

        let sg_min_hops = georoute::cost("sg", "sg"); // 0
        let jp_hops_to_sg = georoute::cost("jp", "sg"); // 1, while sg->sg is 0 (strictly closer)
        let w_sg = sg.explore_weight(
            "sg",
            "sg-sin",
            Duration::from_millis(149),
            sg_min_hops,
            jp_hops_to_sg,
        );
        assert!(
            (w_sg - EXPLORE_CLOSER_ENTRY_FLOOR).abs() < 1e-9,
            "strictly closer local entry must keep 0.50 floor over distant unmeasured entries, got {w_sg}"
        );

        // Not stale yet before STALE_REPROBE_CLOSER_INTERVAL (2m).
        assert!(
            sg.stale_reprobe_age_at(
                "sg",
                "sg-sin",
                Duration::from_millis(149),
                sg_min_hops,
                jp_hops_to_sg,
                t0 + Duration::from_secs(60),
            )
            .is_none()
        );
        // Due at 2m; once marked reprobed, suppressed until another 2m elapses.
        let t_due = t0 + STALE_REPROBE_CLOSER_INTERVAL;
        assert_eq!(
            sg.stale_reprobe_age_at(
                "sg",
                "sg-sin",
                Duration::from_millis(149),
                sg_min_hops,
                jp_hops_to_sg,
                t_due
            ),
            Some(STALE_REPROBE_CLOSER_INTERVAL)
        );
        sg.mark_stale_reprobed_at("sg", "sg-sin", t_due);
        assert!(
            sg.stale_reprobe_age_at(
                "sg",
                "sg-sin",
                Duration::from_millis(149),
                sg_min_hops,
                jp_hops_to_sg,
                t_due + Duration::from_secs(60),
            )
            .is_none()
        );

        // Same-tier entry (sg-sin -> au-syd, hops=2 vs jp->au hops=2) becomes stale at 5m.
        let au_hops = georoute::cost("jp", "au");
        sg.record_latency_for_at("au", "au-syd", Duration::from_millis(251), t0);
        assert!(
            sg.stale_reprobe_age_at(
                "au",
                "au-syd",
                Duration::from_millis(190),
                au_hops,
                au_hops,
                t0 + STALE_REPROBE_CLOSER_INTERVAL,
            )
            .is_none()
        );
        assert!(
            sg.stale_reprobe_age_at(
                "au",
                "au-syd",
                Duration::from_millis(190),
                au_hops,
                au_hops,
                t0 + STALE_REPROBE_SAME_TIER_INTERVAL,
            )
            .is_some()
        );

        // 1-hop neighbor (sg-sin -> hk-hkg, hops=1 vs jp->hk hops=0):
        // normal 180ms (< 2x 125ms) does NOT trigger stale re-probe;
        // anomalously degraded 400ms (> 2x 125ms) DOES trigger at 5m.
        let hk_hops = georoute::cost("jp", "hk");
        sg.record_latency_for_at("hk", "hk-hkg", Duration::from_millis(180), t0);
        assert!(
            sg.stale_reprobe_age_at(
                "hk",
                "hk-hkg",
                Duration::from_millis(125),
                hk_hops,
                hk_hops,
                t0 + STALE_REPROBE_SAME_TIER_INTERVAL,
            )
            .is_none()
        );
        let mut sg_poisoned = EntryState::new(Slot {
            id: "sg-sin-wg-101".into(),
            country: "sg".into(),
            city: "sg-sin".into(),
            ..test_slot()
        });
        sg_poisoned.record_latency_for_at("hk", "hk-hkg", Duration::from_millis(400), t0);
        assert!(
            sg_poisoned
                .stale_reprobe_age_at(
                    "hk",
                    "hk-hkg",
                    Duration::from_millis(125),
                    hk_hops,
                    hk_hops,
                    t0 + STALE_REPROBE_SAME_TIER_INTERVAL,
                )
                .is_some()
        );

        // Far cross-continent entry (de-fra -> au-syd, excess_hops=4) NEVER triggers stale re-probe.
        let mut de = EntryState::new(test_slot());
        de.record_latency_for_at("au", "au-syd", Duration::from_millis(700), t0);
        assert!(
            de.stale_reprobe_age_at(
                "au",
                "au-syd",
                Duration::from_millis(190),
                au_hops,
                au_hops,
                t0 + Duration::from_secs(3600),
            )
            .is_none()
        );

        // Regression: when non-local jp-tyo (hops=3) leads on us-det (min_hops=0),
        // neither de-fra (hops=3) nor sg-sin (hops=4, 532ms > 2x 223ms) may trigger
        // periodic stale re-probes; only local us-sjc (hops=0 == min_hops) triggers.
        let us_min_hops = georoute::cost("us", "us");
        let jp_us_hops = georoute::cost("jp", "us");
        de.record_latency_for_at("us", "us-det", Duration::from_millis(330), t0);
        assert!(
            de.stale_reprobe_age_at(
                "us",
                "us-det",
                Duration::from_millis(223),
                us_min_hops,
                jp_us_hops,
                t0 + Duration::from_secs(3600),
            )
            .is_none()
        );
        sg.record_latency_for_at("us", "us-det", Duration::from_millis(532), t0);
        assert!(
            sg.stale_reprobe_age_at(
                "us",
                "us-det",
                Duration::from_millis(223),
                us_min_hops,
                jp_us_hops,
                t0 + Duration::from_secs(3600),
            )
            .is_none()
        );
        let mut us = EntryState::new(Slot {
            id: "us-sjc-wg-003".into(),
            country: "us".into(),
            city: "us-sjc".into(),
            ..test_slot()
        });
        us.record_latency_for_at("us", "us-det", Duration::from_millis(267), t0);
        assert!(
            us.stale_reprobe_age_at(
                "us",
                "us-det",
                Duration::from_millis(223),
                us_min_hops,
                jp_us_hops,
                t0 + STALE_REPROBE_CLOSER_INTERVAL,
            )
            .is_some()
        );

        // Regression: when sg-sin (hops=4) leads on fr-mrs (min_hops=0),
        // us-sjc (hops=3) must NOT trigger closer stale re-probe.
        let fr_min_hops = georoute::cost("de", "fr");
        let sg_fr_hops = georoute::cost("sg", "fr");
        us.record_latency_for_at("fr", "fr-mrs", Duration::from_millis(310), t0);
        assert!(
            us.stale_reprobe_age_at(
                "fr",
                "fr-mrs",
                Duration::from_millis(227),
                fr_min_hops,
                sg_fr_hops,
                t0 + Duration::from_secs(3600),
            )
            .is_none()
        );
    }
}
