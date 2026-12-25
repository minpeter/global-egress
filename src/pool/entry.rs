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
    pub latency: BTreeMap<String, Duration>,
    pub samples: BTreeMap<String, usize>,
    pub city_latency: BTreeMap<String, Duration>,
    pub city_samples: BTreeMap<String, usize>,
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
            samples: BTreeMap::new(),
            city_latency: BTreeMap::new(),
            city_samples: BTreeMap::new(),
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
            && let Some(&measured) = self.city_latency.get(city.as_ref())
        {
            return measured;
        }
        if let Some(cc) = normalize_key(exit_country)
            && let Some(&measured) = self.latency.get(cc.as_ref())
        {
            return measured;
        }
        let hops = georoute::cost(&self.spec.country, exit_country);
        PRIOR_LATENCY_PER_HOP * (hops + 1)
    }

    /// Relative exploration weight for selecting this non-primary entry during
    /// an exploration draw against `(best_score, best_hops)`.
    ///
    /// - Unmeasured (prior-only) entries decay by regional hop excess beyond
    ///   the primary (`1 / (1 + excess_hops)^2`), so geographically adjacent
    ///   candidates are discovered first without hammering cross-continent
    ///   entries on every cold city/country.
    /// - City-measured entries decay as `(best_score / score)^4`, concentrating
    ///   the exploration budget on competitive runner-ups while suppressing
    ///   confirmed slow detours. A single unconfirmed sample (`<= 1`) retains a
    ///   modest re-verification floor (`0.15`, capped by geographic prior) until
    ///   a second sample confirms the latency.
    /// - When a specific `exit_city` is unmeasured and only country-level EWMA
    ///   from other cities exists, geographically equal/closer entries
    ///   (`excess_hops == 0`) keep a discovery floor (`0.50`) so one slow city
    ///   (e.g. `au-per`) cannot starve another city in the same country (e.g.
    ///   `au-mel` / `au-syd`), while distant regions (`excess_hops > 0`) stay
    ///   gated by their confirmed country-level latency.
    pub fn explore_weight(
        &self,
        exit_country: &str,
        exit_city: &str,
        best_score: Duration,
        best_hops: u32,
    ) -> f64 {
        let city_key = normalize_key(exit_city);
        let country_key = normalize_key(exit_country);
        let self_hops = georoute::cost(&self.spec.country, exit_country);
        let excess_hops = self_hops.saturating_sub(best_hops);
        let prior_weight = 1.0 / ((1 + excess_hops) as f64).powi(2);

        if let Some(ref city) = city_key
            && let Some(&score) = self.city_latency.get(city.as_ref())
        {
            let sample_count = self.city_samples.get(city.as_ref()).copied().unwrap_or(0);
            return measured_explore_weight(score, best_score, sample_count, prior_weight);
        }

        if let Some(ref cc) = country_key
            && let Some(&country_score) = self.latency.get(cc.as_ref())
        {
            let sample_count = self.samples.get(cc.as_ref()).copied().unwrap_or(0);
            let mut weight =
                measured_explore_weight(country_score, best_score, sample_count, prior_weight);
            if city_key.is_some() && excess_hops == 0 {
                weight = weight.max(EXPLORE_UNMEASURED_CITY_SAME_TIER_FLOOR);
            }
            return weight;
        }

        prior_weight.max(EXPLORE_MIN_WEIGHT)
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
        self.failures = 0;
        self.last_error.clear();
        if observed.is_zero() {
            return;
        }
        if let Some(cc) = normalize_key(exit_country) {
            update_ewma(&mut self.latency, &mut self.samples, cc.as_ref(), observed);
        }
        if let Some(city) = normalize_key(exit_city) {
            update_ewma(
                &mut self.city_latency,
                &mut self.city_samples,
                city.as_ref(),
                observed,
            );
        }
    }

    pub fn to_info(&self) -> EntryInfo {
        let mut latency_ms = BTreeMap::new();
        let mut latency_samples = BTreeMap::new();
        for (cc, dur) in &self.latency {
            latency_ms.insert(cc.clone(), dur.as_millis() as i64);
            if let Some(&cnt) = self.samples.get(cc) {
                latency_samples.insert(cc.clone(), cnt);
            }
        }
        let mut city_latency_ms = BTreeMap::new();
        for (city, dur) in &self.city_latency {
            city_latency_ms.insert(city.clone(), dur.as_millis() as i64);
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
    let mut weight = (1.0 / ratio).powi(EXPLORE_WEIGHT_POWER);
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
    latency: &mut BTreeMap<String, Duration>,
    samples: &mut BTreeMap<String, usize>,
    key: &str,
    observed: Duration,
) {
    let capped_observed = observed.min(MAX_LATENCY_SAMPLE);
    let next = match latency.get(key) {
        Some(&prev) => {
            // Winsorize single-sample upward outliers (e.g., transient UDP
            // loss triggering a 1-3s TCP SYN retransmit) with conservative
            // EWMA_ALPHA=0.2 so one spike cannot flip the primary entry.
            // Downward improvements cannot be spuriously faster than physical
            // RTT, so apply unclamped EWMA_ALPHA_DOWN=0.4 for rapid recovery.
            let (sample, alpha) = if capped_observed < prev {
                (capped_observed, EWMA_ALPHA_DOWN)
            } else {
                let upward_cap = prev
                    .mul_f64(UPWARD_SPIKE_MULTIPLIER)
                    .max(prev + MIN_UPWARD_SPIKE_HEADROOM)
                    .min(MAX_LATENCY_SAMPLE);
                (capped_observed.min(upward_cap), EWMA_ALPHA)
            };
            let blended = alpha * sample.as_secs_f64() + (1.0 - alpha) * prev.as_secs_f64();
            Duration::from_secs_f64(blended)
        }
        None => capped_observed,
    };
    latency.insert(key.to_string(), next);
    *samples.entry(key.to_string()).or_default() += 1;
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
            sg_unmeasured.explore_weight("au", "au-syd", best, best_hops),
            1.0
        );

        let de_unmeasured = EntryState::new(test_slot()); // de -> au cost=6, excess=4 -> 1/25=0.04
        let w_de_unmeasured = de_unmeasured.explore_weight("au", "au-syd", best, best_hops);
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
        let w_close = close_runner_up.explore_weight("au", "au-syd", best, best_hops);
        assert!((0.35..0.5).contains(&w_close), "got {w_close}");

        let mut far_entry = EntryState::new(test_slot());
        far_entry.record_latency_for("au", "au-syd", Duration::from_millis(710));
        far_entry.record_latency_for("au", "au-syd", Duration::from_millis(710));
        let w_far = far_entry.explore_weight("au", "au-syd", best, best_hops);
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
        let w_per_once =
            sg_one_slow.explore_weight("au", "au-per", Duration::from_millis(193), best_hops);
        assert!(
            (w_per_once - EXPLORE_UNCONFIRMED_MIN_WEIGHT).abs() < 1e-9,
            "single-sample 401ms should keep unconfirmed re-verification weight, got {w_per_once}"
        );
        // Meanwhile, an unmeasured city in the same country (au-mel) is not starved by
        // au-per's country fallback because sg-sin is same-tier (excess_hops == 0).
        let w_mel_unmeasured =
            sg_one_slow.explore_weight("au", "au-mel", Duration::from_millis(212), best_hops);
        assert!(
            (w_mel_unmeasured - EXPLORE_UNMEASURED_CITY_SAME_TIER_FLOOR).abs() < 1e-9,
            "same-tier unmeasured city should get discovery floor, got {w_mel_unmeasured}"
        );
        // Once a second slow sample confirms au-per, its weight drops to the natural ratio^4.
        sg_one_slow.record_latency_for("au", "au-per", Duration::from_millis(401));
        let w_per_confirmed =
            sg_one_slow.explore_weight("au", "au-per", Duration::from_millis(193), best_hops);
        assert!(
            w_per_confirmed < 0.06,
            "confirmed slow city should decay naturally, got {w_per_confirmed}"
        );

        // A distant entry (de-fra -> us, excess_hops=3) with confirmed country EWMA must NOT
        // get the same-tier discovery floor on unmeasured US cities.
        let mut de_us = EntryState::new(test_slot());
        de_us.record_latency_for("us", "us-qas", Duration::from_millis(373));
        de_us.record_latency_for("us", "us-hou", Duration::from_millis(373));
        let w_de_us_lax = de_us.explore_weight(
            "us",
            "us-lax",
            Duration::from_millis(144),
            georoute::cost("us", "us"),
        );
        assert!(
            w_de_us_lax < 0.03,
            "distant region should stay suppressed on unmeasured US cities, got {w_de_us_lax}"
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
}
