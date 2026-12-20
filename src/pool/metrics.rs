//! Bounded-label counters, histograms, and deterministic Prometheus snapshots
//! matching the existing `deploy/grafana/global-egress.json` dashboard schema.

use std::collections::BTreeMap;
use std::time::Duration;

pub const REQUEST_DURATION_BUCKETS: &[f64] =
    &[0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0];
pub const TUNNEL_DURATION_BUCKETS: &[f64] =
    &[0.1, 0.25, 0.5, 1.0, 2.0, 3.0, 5.0, 8.0, 12.0, 20.0, 30.0];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RequestResult {
    BatchFull,
    Busy,
    DialFailure,
    Exhausted,
    NoCandidate,
    SessionFull,
    Success,
    Timeout,
    UpstreamFailure,
}

impl RequestResult {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::Busy => "busy",
            Self::Exhausted => "exhausted",
            Self::BatchFull => "batch_full",
            Self::SessionFull => "session_full",
            Self::NoCandidate => "no_candidate",
            Self::DialFailure => "dial_failure",
            Self::UpstreamFailure => "upstream_failure",
            Self::Timeout => "timeout",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TimeoutPhase {
    Acquire,
    Unknown,
    Upstream,
}

impl TimeoutPhase {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Acquire => "acquire",
            Self::Unknown => "unknown",
            Self::Upstream => "upstream",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EntryHealth {
    Open,
    Idle,
    Disabled,
}

impl EntryHealth {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Idle => "idle",
            Self::Disabled => "disabled",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EntryFailureReason {
    Dial,
    Open,
}

impl EntryFailureReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Dial => "dial",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TunnelRole {
    Direct,
    Entry,
}

impl TunnelRole {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Entry => "entry",
            Self::Direct => "direct",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TunnelResult {
    Failure,
    Success,
}

impl TunnelResult {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::Failure => "failure",
        }
    }
}

#[derive(Debug, Clone, Default)]
pub(crate) struct HistogramMetric {
    pub buckets: Vec<u64>,
    pub sum: f64,
    pub count: u64,
}

impl HistogramMetric {
    pub fn observe(&mut self, bounds: &[f64], value: f64) {
        if self.buckets.is_empty() {
            self.buckets = vec![0; bounds.len() + 1];
        }
        for (i, &b) in bounds.iter().enumerate() {
            if value <= b {
                self.buckets[i] += 1;
            }
        }
        self.buckets[bounds.len()] += 1;
        self.sum += value;
        self.count += 1;
    }

    pub fn snapshot(&self, bounds: &[f64]) -> Vec<MetricBucket> {
        self.buckets
            .iter()
            .enumerate()
            .map(|(i, &count)| MetricBucket {
                upper_bound: if i < bounds.len() {
                    format_float(bounds[i])
                } else {
                    "+Inf".to_string()
                },
                count,
            })
            .collect()
    }
}

#[derive(Debug, Clone, Default)]
pub(crate) struct PayloadTotals {
    pub sent: u64,
    pub received: u64,
}

#[derive(Debug, Default)]
pub(crate) struct MetricsState {
    pub requests: BTreeMap<(RequestResult, String, String), u64>,
    pub request_durations: BTreeMap<(RequestResult, String, String), HistogramMetric>,
    pub request_timeouts: BTreeMap<(TimeoutPhase, String, String), u64>,
    pub requested_countries: BTreeMap<String, u64>,
    pub selected_countries: BTreeMap<String, u64>,
    pub fallbacks: BTreeMap<(String, String), u64>,
    pub payloads: BTreeMap<(String, String), PayloadTotals>,
    pub tunnel_opens: BTreeMap<(TunnelRole, TunnelResult), u64>,
    pub tunnel_durations: BTreeMap<(TunnelRole, TunnelResult), HistogramMetric>,
    pub entry_failures: BTreeMap<EntryFailureReason, u64>,
}

/// Observation recorded by proxy handlers for each request setup attempt.
#[derive(Debug, Clone)]
pub struct RequestObservation {
    pub result: RequestResult,
    pub requested_country: String,
    pub selected_country: Option<String>,
    pub entry: Option<String>,
    pub has_lease: bool,
    pub duration: Duration,
    pub timeout_phase: TimeoutPhase,
}

#[derive(Debug, Clone)]
pub struct MetricBucket {
    pub upper_bound: String,
    pub count: u64,
}

#[derive(Debug, Clone)]
pub struct RequestMetric {
    pub result: RequestResult,
    pub country: String,
    pub entry: String,
    pub count: u64,
}

#[derive(Debug, Clone)]
pub struct RequestDurationMetric {
    pub result: RequestResult,
    pub country: String,
    pub entry: String,
    pub buckets: Vec<MetricBucket>,
    pub sum: f64,
    pub count: u64,
}

#[derive(Debug, Clone)]
pub struct RequestTimeoutMetric {
    pub phase: TimeoutPhase,
    pub country: String,
    pub entry: String,
    pub count: u64,
}

#[derive(Debug, Clone)]
pub struct EntryStateMetric {
    pub state: EntryHealth,
    pub count: u64,
}

#[derive(Debug, Clone)]
pub struct EntryFailureMetric {
    pub reason: EntryFailureReason,
    pub count: u64,
}

#[derive(Debug, Clone)]
pub struct CountryMetric {
    pub country: String,
    pub count: u64,
}

#[derive(Debug, Clone)]
pub struct CountryFallbackMetric {
    pub requested: String,
    pub selected: String,
    pub count: u64,
}

#[derive(Debug, Clone)]
pub struct PayloadMetric {
    pub country: String,
    pub entry: String,
    pub sent: u64,
    pub received: u64,
}

#[derive(Debug, Clone)]
pub struct TunnelMetric {
    pub role: TunnelRole,
    pub result: TunnelResult,
    pub count: u64,
}

#[derive(Debug, Clone)]
pub struct TunnelDurationMetric {
    pub role: TunnelRole,
    pub result: TunnelResult,
    pub buckets: Vec<MetricBucket>,
    pub sum: f64,
    pub count: u64,
}

/// Deterministic process-lifetime metrics snapshot exported at `/v1/metrics`.
#[derive(Debug, Clone, Default)]
pub struct MetricsSnapshot {
    pub requests: Vec<RequestMetric>,
    pub request_durations: Vec<RequestDurationMetric>,
    pub request_timeouts: Vec<RequestTimeoutMetric>,
    pub requested_countries: Vec<CountryMetric>,
    pub selected_countries: Vec<CountryMetric>,
    pub country_fallbacks: Vec<CountryFallbackMetric>,
    pub payloads: Vec<PayloadMetric>,
    pub tunnel_opens: Vec<TunnelMetric>,
    pub tunnel_durations: Vec<TunnelDurationMetric>,
    pub entry_states: Vec<EntryStateMetric>,
    pub entry_failures: Vec<EntryFailureMetric>,
    pub unique_batches: usize,
    pub batch_burned_exits: usize,
    pub batch_selectable_exits: usize,
}

pub(crate) fn normalize_metric_label(value: Option<&str>, fallback: &str) -> String {
    match value {
        Some(v) => {
            let trimmed = v.trim().to_ascii_lowercase();
            if trimmed.is_empty() {
                fallback.to_string()
            } else {
                trimmed
            }
        }
        None => fallback.to_string(),
    }
}

pub(crate) fn is_country_code(value: &str) -> bool {
    let b = value.as_bytes();
    b.len() == 2 && b[0].is_ascii_lowercase() && b[1].is_ascii_lowercase()
}

pub fn format_float(v: f64) -> String {
    if v.fract() == 0.0 && v.abs() < 1e12 {
        format!("{}", v as i64)
    } else {
        format!("{v}")
    }
}

/// Renders [`MetricsSnapshot`] in Prometheus text exposition format 0.0.4.
pub fn render_prometheus(snapshot: &MetricsSnapshot) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(4096);

    let header = |out: &mut String, name: &str, mtype: &str, help: &str| {
        let _ = writeln!(out, "# HELP {name} {help}");
        let _ = writeln!(out, "# TYPE {name} {mtype}");
    };

    header(
        &mut out,
        "global_egress_request_results_total",
        "counter",
        "Completed proxy requests by result, selected country, and entry.",
    );
    for m in &snapshot.requests {
        let _ = writeln!(
            out,
            "global_egress_request_results_total{{result={},country={},entry={}}} {}",
            prom_label(m.result.as_str()),
            prom_label(&m.country),
            prom_label(&m.entry),
            m.count
        );
    }

    header(
        &mut out,
        "global_egress_request_duration_seconds",
        "histogram",
        "Request setup duration until upstream readiness.",
    );
    for m in &snapshot.request_durations {
        let labels = format!(
            "result={},country={},entry={}",
            prom_label(m.result.as_str()),
            prom_label(&m.country),
            prom_label(&m.entry)
        );
        for b in &m.buckets {
            let _ = writeln!(
                out,
                "global_egress_request_duration_seconds_bucket{{{labels},le={}}} {}",
                prom_label(&b.upper_bound),
                b.count
            );
        }
        let _ = writeln!(
            out,
            "global_egress_request_duration_seconds_sum{{{labels}}} {}",
            format_float(m.sum)
        );
        let _ = writeln!(
            out,
            "global_egress_request_duration_seconds_count{{{labels}}} {}",
            m.count
        );
    }

    header(
        &mut out,
        "global_egress_request_timeouts_total",
        "counter",
        "Timed-out proxy requests by phase, selected country, and entry.",
    );
    for m in &snapshot.request_timeouts {
        let _ = writeln!(
            out,
            "global_egress_request_timeouts_total{{phase={},country={},entry={}}} {}",
            prom_label(m.phase.as_str()),
            prom_label(&m.country),
            prom_label(&m.entry),
            m.count
        );
    }

    header(
        &mut out,
        "global_egress_entry_state",
        "gauge",
        "Entry tunnels currently in each rotation state.",
    );
    for m in &snapshot.entry_states {
        let _ = writeln!(
            out,
            "global_egress_entry_state{{state={}}} {}",
            prom_label(m.state.as_str()),
            m.count
        );
    }

    header(
        &mut out,
        "global_egress_unique_batches",
        "gauge",
        "Unique-IP batches currently live.",
    );
    let _ = writeln!(
        out,
        "global_egress_unique_batches {}",
        snapshot.unique_batches
    );

    header(
        &mut out,
        "global_egress_batch_burned_exits",
        "gauge",
        "Exit addresses already consumed by the largest live unique-IP batch.",
    );
    let _ = writeln!(
        out,
        "global_egress_batch_burned_exits {}",
        snapshot.batch_burned_exits
    );

    header(
        &mut out,
        "global_egress_batch_selectable_exits",
        "gauge",
        "Measured exit addresses still selectable by that batch before it exhausts.",
    );
    let _ = writeln!(
        out,
        "global_egress_batch_selectable_exits {}",
        snapshot.batch_selectable_exits
    );

    header(
        &mut out,
        "global_egress_entry_failures_total",
        "counter",
        "Entry tunnel failures by reason.",
    );
    for m in &snapshot.entry_failures {
        let _ = writeln!(
            out,
            "global_egress_entry_failures_total{{reason={}}} {}",
            prom_label(m.reason.as_str()),
            m.count
        );
    }

    header(
        &mut out,
        "global_egress_requested_country_total",
        "counter",
        "Proxy requests by requested country policy.",
    );
    for m in &snapshot.requested_countries {
        let _ = writeln!(
            out,
            "global_egress_requested_country_total{{country={}}} {}",
            prom_label(&m.country),
            m.count
        );
    }

    header(
        &mut out,
        "global_egress_selected_country_total",
        "counter",
        "Proxy requests by selected exit country.",
    );
    for m in &snapshot.selected_countries {
        let _ = writeln!(
            out,
            "global_egress_selected_country_total{{country={}}} {}",
            prom_label(&m.country),
            m.count
        );
    }

    header(
        &mut out,
        "global_egress_country_fallback_total",
        "counter",
        "Requests whose selected exit country differed from the requested country.",
    );
    for m in &snapshot.country_fallbacks {
        let _ = writeln!(
            out,
            "global_egress_country_fallback_total{{requested={},selected={}}} {}",
            prom_label(&m.requested),
            prom_label(&m.selected),
            m.count
        );
    }

    header(
        &mut out,
        "global_egress_payload_bytes_total",
        "counter",
        "Relayed payload bytes by direction, selected country, and entry.",
    );
    for m in &snapshot.payloads {
        let labels = format!(
            "country={},entry={}",
            prom_label(&m.country),
            prom_label(&m.entry)
        );
        let _ = writeln!(
            out,
            "global_egress_payload_bytes_total{{direction=\"sent\",{labels}}} {}",
            m.sent
        );
        let _ = writeln!(
            out,
            "global_egress_payload_bytes_total{{direction=\"received\",{labels}}} {}",
            m.received
        );
    }

    header(
        &mut out,
        "global_egress_tunnel_opens_total",
        "counter",
        "WireGuard tunnel open attempts by role and result.",
    );
    for m in &snapshot.tunnel_opens {
        let _ = writeln!(
            out,
            "global_egress_tunnel_opens_total{{role={},result={}}} {}",
            prom_label(m.role.as_str()),
            prom_label(m.result.as_str()),
            m.count
        );
    }

    header(
        &mut out,
        "global_egress_tunnel_open_duration_seconds",
        "histogram",
        "WireGuard tunnel setup and handshake duration.",
    );
    for m in &snapshot.tunnel_durations {
        let labels = format!(
            "role={},result={}",
            prom_label(m.role.as_str()),
            prom_label(m.result.as_str())
        );
        for b in &m.buckets {
            let _ = writeln!(
                out,
                "global_egress_tunnel_open_duration_seconds_bucket{{{labels},le={}}} {}",
                prom_label(&b.upper_bound),
                b.count
            );
        }
        let _ = writeln!(
            out,
            "global_egress_tunnel_open_duration_seconds_sum{{{labels}}} {}",
            format_float(m.sum)
        );
        let _ = writeln!(
            out,
            "global_egress_tunnel_open_duration_seconds_count{{{labels}}} {}",
            m.count
        );
    }

    out
}

fn prom_label(val: &str) -> String {
    let escaped = val
        .replace('\\', "\\\\")
        .replace('\n', "\\n")
        .replace('"', "\\\"");
    format!("\"{escaped}\"")
}
