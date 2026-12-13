//! Destination CIDR denylist and port allowlist.
//!
//! Refuses private, loopback, link-local, multicast, and CGNAT destinations by
//! default so the egress proxy cannot be pivoted against internal infrastructure.

use ipnet::IpNet;
use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use thiserror::Error;

/// Default destination ranges refused unless overridden by config.
pub const DEFAULT_DENIED_CIDRS: &[&str] = &[
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.0.0/24",
    "192.168.0.0/16",
    "198.18.0.0/15",
    "224.0.0.0/4",
    "240.0.0.0/4",
    "255.255.255.255/32",
    "::/128",
    "::1/128",
    "fc00::/7",
    "fe80::/10",
    "ff00::/8",
];

/// Error returned when a destination fails netguard checks or configuration is invalid.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[error("{0}")]
pub struct GuardError(pub String);

/// Evaluates destination hosts, resolved IP addresses, and ports.
#[derive(Debug, Clone)]
pub struct Guard {
    denied: Vec<IpNet>,
    allowed_ports: Option<HashSet<u16>>,
}

impl Guard {
    /// Builds a [`Guard`].
    ///
    /// Passing `None` for `denied_cidrs` installs [`DEFAULT_DENIED_CIDRS`];
    /// passing `Some(&[])` disables CIDR filtering. An empty `allowed_ports`
    /// slice allows all ports `1..=65535`.
    pub fn new(denied_cidrs: Option<&[String]>, allowed_ports: &[u16]) -> Result<Self, GuardError> {
        let mut denied = Vec::new();
        match denied_cidrs {
            None => {
                for raw in DEFAULT_DENIED_CIDRS {
                    let net: IpNet = raw
                        .parse()
                        .map_err(|e| GuardError(format!("netguard: invalid CIDR {raw:?}: {e}")))?;
                    denied.push(net.trunc());
                }
            }
            Some(list) => {
                for raw in list {
                    let net: IpNet = raw
                        .trim()
                        .parse()
                        .map_err(|e| GuardError(format!("netguard: invalid CIDR {raw:?}: {e}")))?;
                    denied.push(net.trunc());
                }
            }
        }

        let allowed = if allowed_ports.is_empty() {
            None
        } else {
            let mut set = HashSet::with_capacity(allowed_ports.len());
            for &port in allowed_ports {
                if port == 0 {
                    return Err(GuardError("netguard: invalid port 0".to_string()));
                }
                set.insert(port);
            }
            Some(set)
        };

        Ok(Self {
            denied,
            allowed_ports: allowed,
        })
    }

    /// Reports whether `port` is permitted.
    pub fn check_port(&self, port: u16) -> Result<(), GuardError> {
        if port == 0 {
            return Err(GuardError("netguard: invalid port 0".to_string()));
        }
        if let Some(ref set) = self.allowed_ports
            && !set.contains(&port)
        {
            return Err(GuardError(format!("netguard: port {port} is not allowed")));
        }
        Ok(())
    }

    /// Reports whether an IP address is permitted (unmapping IPv4-mapped IPv6).
    pub fn check_addr(&self, addr: IpAddr) -> Result<(), GuardError> {
        let candidate = unmap_ip(addr);
        for prefix in &self.denied {
            if prefix.contains(&candidate) {
                return Err(GuardError(format!(
                    "netguard: destination {candidate} is in denied range {prefix}"
                )));
            }
        }
        Ok(())
    }

    /// Validates a destination given as a literal IP or hostname.
    pub fn check_host(&self, host: &str) -> Result<(), GuardError> {
        let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
        if trimmed.is_empty() {
            return Err(GuardError("netguard: empty destination host".to_string()));
        }
        if trimmed.contains('%') {
            return Err(GuardError(format!(
                "netguard: destination {trimmed:?} with zone ID is not allowed"
            )));
        }
        if let Ok(ip) = trimmed.parse::<IpAddr>() {
            return self.check_addr(ip);
        }
        if trimmed.contains(':') {
            return Err(GuardError(format!(
                "netguard: destination {trimmed:?} is not a valid IPv6 literal"
            )));
        }
        let normalized = trimmed.trim_end_matches('.').to_ascii_lowercase();
        if normalized.is_empty() {
            return Err(GuardError("netguard: empty destination host".to_string()));
        }
        if normalized == "localhost" || normalized.ends_with(".localhost") {
            return Err(GuardError(format!(
                "netguard: destination {trimmed:?} is not allowed"
            )));
        }
        if is_legacy_numeric_ipv4(&normalized) {
            return Err(GuardError(format!(
                "netguard: non-canonical IPv4 destination {trimmed:?} is not allowed"
            )));
        }
        Ok(())
    }

    /// Validates the resolved peer socket address after a direct tunnel dial.
    pub fn check_resolved(&self, addr: Option<SocketAddr>) -> Result<(), GuardError> {
        if let Some(sa) = addr {
            self.check_addr(sa.ip())?;
        }
        Ok(())
    }
}

/// Converts IPv4-mapped IPv6 addresses (`::ffff:127.0.0.1`) to plain IPv4.
pub fn unmap_ip(addr: IpAddr) -> IpAddr {
    match addr {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    }
}

/// Reports whether a non-canonical host looks like a legacy numeric/octal/hex
/// IPv4 literal (e.g. `2130706433`, `0x7f000001`, `0177.0.0.1`, `127.1`).
fn is_legacy_numeric_ipv4(host: &str) -> bool {
    let mut has_label = false;
    for label in host.split('.') {
        has_label = true;
        if label.is_empty() {
            return false;
        }
        let is_hex = label
            .strip_prefix("0x")
            .is_some_and(|hex| !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit()));
        let is_dec_or_oct = label.bytes().all(|b| b.is_ascii_digit());
        if !is_hex && !is_dec_or_oct {
            return false;
        }
    }
    has_label
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn denies_private_and_loopback_allows_public() {
        let g = Guard::new(None, &[]).unwrap();
        assert!(g.check_host("127.0.0.1").is_err());
        assert!(g.check_host("10.0.0.1").is_err());
        assert!(g.check_host("100.64.0.1").is_err());
        assert!(g.check_host("169.254.169.254").is_err());
        assert!(g.check_host("::ffff:127.0.0.1").is_err());
        assert!(g.check_host("::").is_err());
        assert!(g.check_host("[::]").is_err());
        assert!(g.check_host("localhost").is_err());
        assert!(g.check_host("localhost.").is_err());
        assert!(g.check_host("foo.localhost").is_err());
        assert!(g.check_host("foo.localhost.").is_err());
        assert!(g.check_host("fe80::1%eth0").is_err());
        assert!(g.check_host("[fe80::1%eth0]").is_err());
        assert!(g.check_host("2130706433").is_err());
        assert!(g.check_host("0x7f000001").is_err());
        assert!(g.check_host("0X7F000001").is_err());
        assert!(g.check_host("0177.0.0.1").is_err());
        assert!(g.check_host("0x7f.0.0.1").is_err());
        assert!(g.check_host("127.1").is_err());
        assert!(g.check_host("1.1.1.1").is_ok());
        assert!(g.check_host("2606:4700:4700::1111").is_ok());
        assert!(g.check_host("example.com").is_ok());
        assert!(g.check_host("0x0.st").is_ok());
        assert!(g.check_host("123.example.com").is_ok());
    }

    #[test]
    fn enforces_port_allowlist() {
        let g = Guard::new(Some(&[]), &[80, 443]).unwrap();
        assert!(g.check_host("127.0.0.1").is_ok());
        assert!(g.check_port(443).is_ok());
        assert!(g.check_port(22).is_err());
    }
}
