//! Shared WireGuard entry tunnels for `relay-socks` mode: EWMA latency routing,
//! exploration, and 3-strike entry fault isolation.

use crate::catalog::Slot;
use crate::georoute;
use crate::pool::metrics::EntryHealth;
use crate::wgtunnel::Tunnel;
use chrono::{DateTime, Utc};
use serde::Serialize;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Notify;

pub(crate) const EWMA_ALPHA: f64 = 0.2;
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
        }
    }

    pub fn is_open(&self) -> bool {
        self.tunnel.is_some()
    }

    pub fn score(&self, exit_country: &str) -> Duration {
        if let Some(&measured) = self.latency.get(exit_country) {
            return measured;
        }
        let hops = georoute::cost(&self.spec.country, exit_country);
        PRIOR_LATENCY_PER_HOP * (hops + 1)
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

    pub fn record_latency(&mut self, exit_country: &str, observed: Duration) {
        self.failures = 0;
        self.last_error.clear();
        if exit_country.is_empty() || observed.is_zero() {
            return;
        }
        let capped_observed = observed.min(MAX_LATENCY_SAMPLE);
        let next = match self.latency.get(exit_country) {
            Some(&prev) => {
                // Winsorize single-sample upward outliers (e.g., transient UDP
                // loss triggering a 1-3s TCP SYN retransmit) so one spike
                // cannot flip the primary entry behind a runner-up and starve
                // its recovery under low exploration rates. Sustained real
                // degradation still escalates within ~2 consecutive samples,
                // and downward improvements apply unclamped.
                let upward_cap = prev
                    .mul_f64(UPWARD_SPIKE_MULTIPLIER)
                    .max(prev + MIN_UPWARD_SPIKE_HEADROOM)
                    .min(MAX_LATENCY_SAMPLE);
                let sample = capped_observed.min(upward_cap);
                let blended =
                    EWMA_ALPHA * sample.as_secs_f64() + (1.0 - EWMA_ALPHA) * prev.as_secs_f64();
                Duration::from_secs_f64(blended)
            }
            None => capped_observed,
        };
        self.latency.insert(exit_country.to_string(), next);
        *self.samples.entry(exit_country.to_string()).or_default() += 1;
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
            bytes_sent: self.bytes_sent,
            bytes_received: self.bytes_received,
        }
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

        // Downward recovery is unclamped so faster paths recover immediately.
        let before_recovery = entry.score("us");
        entry.record_latency("us", Duration::from_millis(120));
        let after_recovery = entry.score("us");
        let expected = Duration::from_secs_f64(
            EWMA_ALPHA * 0.12 + (1.0 - EWMA_ALPHA) * before_recovery.as_secs_f64(),
        );
        assert!(
            after_recovery.abs_diff(expected) <= Duration::from_millis(1),
            "expected unclamped downward recovery (~{expected:?}), got {after_recovery:?}"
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
}
