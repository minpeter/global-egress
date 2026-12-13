//! Parses egress selection directives encoded in the proxy username.
//!
//! Grammar:
//!   `cc=jp|us;sess=job-1;ttl=600`
//!   `provider=tor;uniq=batch-7;bttl=15m;brecycle=1`

use std::fmt;
use std::net::IpAddr;
use std::time::Duration;
use thiserror::Error;

/// Maximum proxy username length accepted by [`Policy::parse`].
pub const MAX_USERNAME_LEN: usize = 512;
const MAX_OPAQUE_TOKEN_LEN: usize = 128;

/// Error returned when a proxy username contains invalid policy directives.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[error("{0}")]
pub struct PolicyError(pub String);

/// Parsed client egress selection request.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Policy {
    /// Explicit opt-in to unconstrained location selection (`any=1`).
    pub any_exit: bool,
    /// Lowercase ISO-3166-1 alpha-2 country codes (`cc=jp|us`).
    pub countries: Vec<String>,
    /// Lowercase `<country>-<city>` labels (`city=us-lax`).
    pub cities: Vec<String>,
    /// Pin selection to one specific slot ID (`slot=id`).
    pub slot: String,
    /// Pin selection to one configured provider ID (`provider=id`).
    pub provider: String,
    /// Sticky session name (`sess=name`).
    pub session: String,
    /// Override sticky session lifetime (`ttl=600` or `ttl=10m`).
    pub ttl: Duration,
    /// Unique-IP batch name (`uniq=batch`).
    pub unique_batch: String,
    /// Override unique-IP batch lifetime (`bttl=15m`).
    pub batch_ttl: Duration,
    /// Allow recycling oldest burned exit when a unique batch exhausts (`brecycle=1`).
    pub recycle_batch: bool,
    /// Destination/model health feedback scope (`health=scope`).
    pub health_scope: String,
    /// Explicit public IPs refused by the caller (`not=1.2.3.4|5.6.7.8`).
    pub exclude_ips: Vec<IpAddr>,
}

impl Policy {
    /// Reports whether the client expressed no directives at all.
    pub fn is_zero(&self) -> bool {
        !self.any_exit
            && self.countries.is_empty()
            && self.cities.is_empty()
            && self.slot.is_empty()
            && self.provider.is_empty()
            && self.session.is_empty()
            && self.ttl.is_zero()
            && self.unique_batch.is_empty()
            && self.batch_ttl.is_zero()
            && !self.recycle_batch
            && self.health_scope.is_empty()
            && self.exclude_ips.is_empty()
    }

    /// Renders a policy for operational logs without exposing excluded IPs or
    /// opaque health scope names.
    pub fn log_string(&self) -> String {
        let excluded = self.exclude_ips.len();
        let has_health = !self.health_scope.is_empty();
        let mut redacted = self.clone();
        redacted.exclude_ips.clear();
        redacted.health_scope.clear();
        let rendered = redacted.to_string();

        let mut suffixes = Vec::new();
        if has_health {
            suffixes.push("health=present".to_string());
        }
        if excluded > 0 {
            suffixes.push(format!("not_count={excluded}"));
        }
        if suffixes.is_empty() {
            return rendered;
        }
        if rendered == "(none)" {
            return suffixes.join(";");
        }
        format!("{rendered};{}", suffixes.join(";"))
    }

    /// Parses a proxy username into a [`Policy`].
    ///
    /// Empty usernames or usernames without `=` (plain account names) yield an
    /// unconstrained policy.
    pub fn parse(username: &str) -> Result<Self, PolicyError> {
        let mut p = Policy::default();
        let username = username.trim();
        if username.is_empty() {
            return Ok(p);
        }
        if username.len() > MAX_USERNAME_LEN {
            return Err(PolicyError(format!(
                "policy: username too long ({} > {MAX_USERNAME_LEN})",
                username.len()
            )));
        }
        if !username.contains('=') {
            return Ok(p);
        }

        for field in username.split([';', ',']) {
            let field = field.trim();
            if field.is_empty() {
                continue;
            }
            let Some((raw_key, raw_val)) = field.split_once('=') else {
                return Err(PolicyError(format!(
                    "policy: directive {field:?} is not key=value"
                )));
            };
            let key = raw_key.trim().to_ascii_lowercase();
            let value = raw_val.trim();
            if value.is_empty() {
                return Err(PolicyError(format!(
                    "policy: directive {key:?} has an empty value"
                )));
            }

            match key.as_str() {
                "any" => p.any_exit = parse_bool(&key, value)?,
                "cc" | "country" => append_lower(&mut p.countries, &key, value)?,
                "city" => append_lower(&mut p.cities, &key, value)?,
                "slot" => p.slot = value.to_string(),
                "provider" => p.provider = value.to_string(),
                "sess" | "session" => p.session = value.to_string(),
                "ttl" => p.ttl = parse_ttl("ttl", value)?,
                "uniq" | "unique" => p.unique_batch = value.to_string(),
                "brecycle" => p.recycle_batch = parse_bool(&key, value)?,
                "bttl" => {
                    let ttl = parse_ttl("bttl", value)?;
                    if ttl.is_zero() {
                        return Err(PolicyError("policy: bttl must be positive".to_string()));
                    }
                    p.batch_ttl = ttl;
                }
                "health" => p.health_scope = value.to_string(),
                "not" | "exclude" => {
                    let mut added = 0usize;
                    for item in value.split('|') {
                        let item = item.trim();
                        if item.is_empty() {
                            return Err(PolicyError(format!(
                                "policy: directive {key:?} contains an empty value"
                            )));
                        }
                        let addr: IpAddr = item.parse().map_err(|_| {
                            PolicyError(format!("policy: not={item:?} is not an IP address"))
                        })?;
                        p.exclude_ips.push(addr);
                        added += 1;
                    }
                    if added == 0 {
                        return Err(PolicyError(format!(
                            "policy: directive {key:?} has an empty value"
                        )));
                    }
                }
                _ => {
                    return Err(PolicyError(format!("policy: unknown directive {key:?}")));
                }
            }
        }

        p.validate()?;
        Ok(p)
    }

    fn validate(&mut self) -> Result<(), PolicyError> {
        for (name, value) in [
            ("session", self.session.as_str()),
            ("slot", self.slot.as_str()),
            ("provider", self.provider.as_str()),
            ("unique batch", self.unique_batch.as_str()),
            ("health scope", self.health_scope.as_str()),
        ] {
            if !value.is_empty() && !is_safe_opaque_token(value) {
                return Err(PolicyError(format!(
                    "policy: {name} contains unsafe characters"
                )));
            }
        }
        for cc in &self.countries {
            if !is_ascii_country_code(cc) {
                return Err(PolicyError(format!(
                    "policy: cc={cc:?} is not a 2-letter country code"
                )));
            }
        }
        for city in &self.cities {
            if !is_safe_opaque_token(city) {
                return Err(PolicyError(
                    "policy: city contains unsafe characters".to_string(),
                ));
            }
            if !city.contains('-') {
                return Err(PolicyError(format!(
                    "policy: city={city:?} should look like \"us-lax\""
                )));
            }
        }
        if !self.batch_ttl.is_zero() && self.unique_batch.is_empty() {
            return Err(PolicyError("policy: bttl requires uniq".to_string()));
        }
        if self.any_exit {
            let mut conflicts = Vec::new();
            if !self.countries.is_empty() {
                conflicts.push("cc");
            }
            if !self.cities.is_empty() {
                conflicts.push("city");
            }
            if !self.slot.is_empty() {
                conflicts.push("slot");
            }
            if !conflicts.is_empty() {
                return Err(PolicyError(format!(
                    "policy: any= means no location constraint, so it cannot be combined with {}",
                    conflicts.join(", ")
                )));
            }
        }
        self.countries.sort();
        self.cities.sort();
        Ok(())
    }
}

impl fmt::Display for Policy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut parts = Vec::new();
        if self.any_exit {
            parts.push("any=1".to_string());
        }
        if !self.countries.is_empty() {
            parts.push(format!("cc={}", self.countries.join("|")));
        }
        if !self.cities.is_empty() {
            parts.push(format!("city={}", self.cities.join("|")));
        }
        if !self.slot.is_empty() {
            parts.push(format!("slot={}", self.slot));
        }
        if !self.provider.is_empty() {
            parts.push(format!("provider={}", self.provider));
        }
        if !self.session.is_empty() {
            parts.push(format!("sess={}", self.session));
        }
        if !self.ttl.is_zero() {
            parts.push(format!("ttl={}", format_go_duration(self.ttl)));
        }
        if !self.unique_batch.is_empty() {
            parts.push(format!("uniq={}", self.unique_batch));
        }
        if !self.batch_ttl.is_zero() {
            parts.push(format!("bttl={}", format_go_duration(self.batch_ttl)));
        }
        if self.recycle_batch {
            parts.push("brecycle=1".to_string());
        }
        if !self.health_scope.is_empty() {
            parts.push(format!("health={}", self.health_scope));
        }
        for ip in &self.exclude_ips {
            parts.push(format!("not={ip}"));
        }
        if parts.is_empty() {
            f.write_str("(none)")
        } else {
            f.write_str(&parts.join(";"))
        }
    }
}

/// Validates that `value` contains only safe opaque token characters (`[a-zA-Z0-9._-]`).
pub fn is_safe_opaque_token(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_OPAQUE_TOKEN_LEN
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// Reports whether `value` is a lowercase 2-letter ASCII country code.
pub fn is_ascii_country_code(value: &str) -> bool {
    let b = value.as_bytes();
    b.len() == 2 && b[0].is_ascii_lowercase() && b[1].is_ascii_lowercase()
}

fn parse_bool(key: &str, value: &str) -> Result<bool, PolicyError> {
    match value.to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "y" => Ok(true),
        "0" | "false" | "no" | "n" => Ok(false),
        _ => Err(PolicyError(format!(
            "policy: {key}={value:?} is not a boolean"
        ))),
    }
}

fn append_lower(dst: &mut Vec<String>, key: &str, value: &str) -> Result<(), PolicyError> {
    let mut added = 0usize;
    for item in value.split('|') {
        let item = item.trim().to_ascii_lowercase();
        if !item.is_empty() {
            dst.push(item);
            added += 1;
        }
    }
    if added == 0 {
        return Err(PolicyError(format!(
            "policy: directive {key:?} has an empty value"
        )));
    }
    Ok(())
}

fn parse_ttl(name: &str, value: &str) -> Result<Duration, PolicyError> {
    if let Ok(secs) = value.parse::<i64>() {
        if secs < 0 {
            return Err(PolicyError(format!(
                "policy: {name}={value:?} must not be negative"
            )));
        }
        return Ok(Duration::from_secs(secs as u64));
    }
    parse_go_duration(value).map_err(|_| {
        PolicyError(format!(
            "policy: {name}={value:?} is neither seconds nor a duration"
        ))
    })
}

/// Parses a Go-style non-negative duration string (`"10m"`, `"1h30m"`, `"500ms"`, `"0"`, `"24h"`).
pub fn parse_go_duration(s: &str) -> Result<Duration, String> {
    let s = s.trim();
    if s.is_empty() {
        return Err("empty duration".into());
    }
    if s == "0" {
        return Ok(Duration::ZERO);
    }
    if s.starts_with('-') {
        return Err("negative duration".into());
    }
    let s = s.strip_prefix('+').unwrap_or(s);
    let bytes = s.as_bytes();
    let mut i = 0usize;
    let mut total_nanos: f64 = 0.0;

    while i < bytes.len() {
        let num_start = i;
        let mut has_digit = false;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            has_digit = true;
            i += 1;
        }
        if i < bytes.len() && bytes[i] == b'.' {
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                has_digit = true;
                i += 1;
            }
        }
        if !has_digit {
            return Err(format!("invalid duration {s:?}"));
        }
        let val: f64 = s[num_start..i]
            .parse()
            .map_err(|_| format!("invalid duration number in {s:?}"))?;

        let unit_start = i;
        while i < bytes.len() && !bytes[i].is_ascii_digit() && bytes[i] != b'.' {
            i += 1;
        }
        let unit = &s[unit_start..i];
        let mult: f64 = match unit {
            "ns" => 1.0,
            "us" | "µs" | "μs" => 1_000.0,
            "ms" => 1_000_000.0,
            "s" => 1_000_000_000.0,
            "m" => 60.0 * 1_000_000_000.0,
            "h" => 3_600.0 * 1_000_000_000.0,
            "d" => 86_400.0 * 1_000_000_000.0,
            _ => return Err(format!("unknown duration unit {unit:?} in {s:?}")),
        };
        total_nanos += val * mult;
    }

    if !total_nanos.is_finite() || total_nanos < 0.0 || total_nanos > (u64::MAX as f64) {
        return Err(format!("duration out of range: {s:?}"));
    }
    Ok(Duration::from_nanos(total_nanos.round() as u64))
}

/// Formats a [`Duration`] in compact Go-like notation (`10m0s`, `1h30m0s`, `500ms`).
pub fn format_go_duration(d: Duration) -> String {
    if d.is_zero() {
        return "0s".to_string();
    }
    let total_nanos = d.as_nanos();
    if total_nanos < 1_000 {
        return format!("{total_nanos}ns");
    }
    if total_nanos < 1_000_000 {
        return format!("{}us", total_nanos / 1_000);
    }
    if total_nanos < 1_000_000_000 {
        return format!("{}ms", total_nanos / 1_000_000);
    }
    let mut secs = d.as_secs();
    let hours = secs / 3600;
    secs %= 3600;
    let mins = secs / 60;
    secs %= 60;
    let sub_ms = d.subsec_millis();
    let mut out = String::new();
    if hours > 0 {
        out.push_str(&format!("{hours}h"));
    }
    if hours > 0 || mins > 0 {
        out.push_str(&format!("{mins}m"));
    }
    if sub_ms > 0 {
        let frac = format!("{sub_ms:03}").trim_end_matches('0').to_string();
        out.push_str(&format!("{secs}.{frac}s"));
    } else {
        out.push_str(&format!("{secs}s"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_plain_and_empty_usernames() {
        assert!(Policy::parse("").unwrap().is_zero());
        assert!(Policy::parse("plainuser").unwrap().is_zero());
    }

    #[test]
    fn round_trips_full_policy_and_redacts_logs() {
        let pol = Policy::parse(
            "cc=us|jp;city=us-lax;provider=tor;sess=job-1;ttl=600;uniq=b1;bttl=15m;brecycle=1;health=openai;not=1.2.3.4|5.6.7.8",
        )
        .unwrap();
        assert_eq!(pol.countries, vec!["jp", "us"]);
        assert_eq!(pol.cities, vec!["us-lax"]);
        assert_eq!(pol.provider, "tor");
        assert_eq!(pol.session, "job-1");
        assert_eq!(pol.ttl, Duration::from_secs(600));
        assert_eq!(pol.unique_batch, "b1");
        assert_eq!(pol.batch_ttl, Duration::from_secs(900));
        assert!(pol.recycle_batch);
        assert_eq!(pol.health_scope, "openai");
        assert_eq!(pol.exclude_ips.len(), 2);

        let rendered = pol.to_string();
        let reparsed = Policy::parse(&rendered).unwrap();
        assert_eq!(pol, reparsed);

        let logged = pol.log_string();
        assert!(!logged.contains("1.2.3.4"));
        assert!(!logged.contains("openai"));
        assert!(logged.contains("health=present"));
        assert!(logged.contains("not_count=2"));
    }

    #[test]
    fn rejects_invalid_combinations() {
        assert!(Policy::parse("any=1;cc=jp").is_err());
        assert!(Policy::parse("bttl=5m").is_err());
        assert!(Policy::parse("unknown=1").is_err());
        assert!(Policy::parse("cc=usa").is_err());
        assert!(Policy::parse("city=tokyo").is_err());
        assert!(Policy::parse("sess=bad/name").is_err());
    }

    #[test]
    fn rejects_separator_only_list_values() {
        assert!(Policy::parse("cc=|").is_err());
        assert!(Policy::parse("cc=||").is_err());
        assert!(Policy::parse("country= | ").is_err());
        assert!(Policy::parse("cc=jp;cc=|").is_err());
        assert!(Policy::parse("city=|").is_err());
        assert!(Policy::parse("city=||").is_err());
        assert!(Policy::parse("city= | | ").is_err());
        assert!(Policy::parse("not=|").is_err());
        assert!(Policy::parse("not=||").is_err());
        assert!(Policy::parse("exclude= | ").is_err());
        assert!(Policy::parse("not=1.2.3.4|").is_err());
    }

    #[test]
    fn parses_go_durations() {
        assert_eq!(
            parse_go_duration("24h").unwrap(),
            Duration::from_secs(86400)
        );
        assert_eq!(
            parse_go_duration("1h30m").unwrap(),
            Duration::from_secs(5400)
        );
        assert_eq!(
            parse_go_duration("750ms").unwrap(),
            Duration::from_millis(750)
        );
        assert!(parse_go_duration("-5s").is_err());
    }
}
