//! Parses WireGuard `.conf` files and `.zip` bundles into selectable [`Slot`]s.

use ipnet::IpNet;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::io::Read;
use std::net::IpAddr;
use std::path::Path;
use thiserror::Error;

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

/// Default MTU matching Mullvad and `wg-quick` for IPv4+IPv6 tunnels.
pub const DEFAULT_MTU: u16 = 1420;

/// Error returned while reading or parsing a WireGuard catalog.
#[derive(Debug, Error)]
#[error("{0}")]
pub struct CatalogError(pub String);

/// Single selectable WireGuard peer configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Slot {
    /// Bundle-unique identifier derived from filename (e.g. `us-lax-wg-001`).
    pub id: String,
    /// Lowercase ISO-3166-1 alpha-2 country code (e.g. `us`).
    pub country: String,
    /// Lowercase `<country>-<city>` label (e.g. `us-lax`).
    pub city: String,
    /// Provider device label from `# Device: <name>` if present.
    pub device: String,

    /// Base64 local private key.
    pub private_key: String,
    /// Tunnel-side local IP addresses.
    pub addresses: Vec<IpAddr>,
    /// DNS resolvers reachable inside the tunnel.
    pub dns: Vec<IpAddr>,
    /// Tunnel MTU.
    pub mtu: u16,

    /// Base64 peer public key.
    pub peer_public_key: String,
    /// Optional base64 preshared key.
    pub peer_preshared_key: Option<String>,
    /// Remote `host:port` WireGuard UDP endpoint.
    pub endpoint: String,
    /// Prefixes routed into the tunnel.
    pub allowed_ips: Vec<IpNet>,

    /// Source file path or zip member name.
    pub source: String,
}

impl Slot {
    /// Returns the host portion of `endpoint`.
    pub fn endpoint_host(&self) -> &str {
        split_host_port(&self.endpoint)
            .map(|(h, _)| h)
            .unwrap_or(&self.endpoint)
    }
}

/// Parsed collection of WireGuard slots.
#[derive(Debug, Clone, Default)]
pub struct Bundle {
    pub slots: Vec<Slot>,
    pub devices: Vec<String>,
    pub distinct_keys: usize,
}

impl Bundle {
    /// Returns the sorted distinct country codes in the bundle.
    pub fn countries(&self) -> Vec<String> {
        let set: BTreeSet<String> = self
            .slots
            .iter()
            .filter(|s| !s.country.is_empty())
            .map(|s| s.country.clone())
            .collect();
        set.into_iter().collect()
    }

    /// Returns the sorted distinct city labels in the bundle.
    pub fn cities(&self) -> Vec<String> {
        let set: BTreeSet<String> = self
            .slots
            .iter()
            .filter(|s| !s.city.is_empty())
            .map(|s| s.city.clone())
            .collect();
        set.into_iter().collect()
    }
}

/// Loads a bundle from either a directory of `.conf` files or a `.zip` archive.
pub fn load(path: impl AsRef<Path>) -> Result<Bundle, CatalogError> {
    let path = path.as_ref();
    let meta = fs::metadata(path)
        .map_err(|e| CatalogError(format!("catalog: stat {}: {e}", path.display())))?;
    if meta.is_dir() {
        return load_dir(path);
    }
    if path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("zip"))
    {
        return load_zip(path);
    }
    Err(CatalogError(format!(
        "catalog: {} is neither a directory nor a .zip archive",
        path.display()
    )))
}

/// Parses every `*.conf` directly inside `dir`.
pub fn load_dir(dir: impl AsRef<Path>) -> Result<Bundle, CatalogError> {
    let dir = dir.as_ref();
    let entries = fs::read_dir(dir)
        .map_err(|e| CatalogError(format!("catalog: read dir {}: {e}", dir.display())))?;
    let mut slots = Vec::new();
    for entry in entries {
        let entry = entry
            .map_err(|e| CatalogError(format!("catalog: dir entry {}: {e}", dir.display())))?;
        let path = entry.path();
        if path.is_dir() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !is_conf_name(name) {
            continue;
        }
        let raw = fs::read(&path)
            .map_err(|e| CatalogError(format!("catalog: read {}: {e}", path.display())))?;
        let mut slot = parse_conf(name, &raw)
            .map_err(|e| CatalogError(format!("catalog: parse {}: {e}", path.display())))?;
        slot.source = path.display().to_string();
        slots.push(slot);
    }
    new_bundle(slots, &dir.display().to_string())
}

/// Parses every `*.conf` member of a `.zip` archive at any depth.
pub fn load_zip(path: impl AsRef<Path>) -> Result<Bundle, CatalogError> {
    let path = path.as_ref();
    let file = fs::File::open(path)
        .map_err(|e| CatalogError(format!("catalog: open zip {}: {e}", path.display())))?;
    let mut archive = zip::ZipArchive::new(file)
        .map_err(|e| CatalogError(format!("catalog: read zip {}: {e}", path.display())))?;
    let mut slots = Vec::new();
    for i in 0..archive.len() {
        let mut member = archive
            .by_index(i)
            .map_err(|e| CatalogError(format!("catalog: zip member #{i}: {e}")))?;
        if member.is_dir() {
            continue;
        }
        let member_name = member
            .name()
            .map_err(|e| CatalogError(format!("catalog: zip member #{i} name: {e}")))?
            .into_owned();
        if !is_conf_name(&member_name) {
            continue;
        }
        let base = Path::new(&member_name)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(&member_name);
        let mut raw = Vec::new();
        (&mut member)
            .take(1 << 20)
            .read_to_end(&mut raw)
            .map_err(|e| CatalogError(format!("catalog: read {member_name}: {e}")))?;
        let mut slot = parse_conf(base, &raw)
            .map_err(|e| CatalogError(format!("catalog: parse {member_name}: {e}")))?;
        slot.source = member_name;
        slots.push(slot);
    }
    new_bundle(slots, &path.display().to_string())
}

/// Extracts every `*.conf` member from `zip_path` into `dir` with mode `0700`/`0600`.
pub fn extract_zip(
    zip_path: impl AsRef<Path>,
    dir: impl AsRef<Path>,
) -> Result<usize, CatalogError> {
    let zip_path = zip_path.as_ref();
    let dir = dir.as_ref();
    let file = fs::File::open(zip_path)
        .map_err(|e| CatalogError(format!("catalog: open zip {}: {e}", zip_path.display())))?;
    let mut archive = zip::ZipArchive::new(file)
        .map_err(|e| CatalogError(format!("catalog: read zip {}: {e}", zip_path.display())))?;

    fs::create_dir_all(dir)
        .map_err(|e| CatalogError(format!("catalog: create {}: {e}", dir.display())))?;
    #[cfg(unix)]
    let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));

    let mut written = 0usize;
    for i in 0..archive.len() {
        let mut member = archive
            .by_index(i)
            .map_err(|e| CatalogError(format!("catalog: zip member #{i}: {e}")))?;
        if member.is_dir() {
            continue;
        }
        let member_name = member
            .name()
            .map_err(|e| CatalogError(format!("catalog: zip member #{i} name: {e}")))?
            .into_owned();
        if !is_conf_name(&member_name) {
            continue;
        }
        let Some(base) = Path::new(&member_name).file_name().and_then(|n| n.to_str()) else {
            return Err(CatalogError(format!(
                "catalog: refusing suspicious member name {member_name:?}"
            )));
        };
        if base == "." || base == ".." || base.contains('/') || base.contains('\\') {
            return Err(CatalogError(format!(
                "catalog: refusing suspicious member name {member_name:?}"
            )));
        }
        let mut raw = Vec::new();
        (&mut member)
            .take(1 << 20)
            .read_to_end(&mut raw)
            .map_err(|e| CatalogError(format!("catalog: read {member_name}: {e}")))?;
        parse_conf(base, &raw)
            .map_err(|e| CatalogError(format!("catalog: parse {member_name}: {e}")))?;

        let dest = dir.join(base);
        fs::write(&dest, &raw).map_err(|e| CatalogError(format!("catalog: write {base}: {e}")))?;
        #[cfg(unix)]
        let _ = fs::set_permissions(&dest, fs::Permissions::from_mode(0o600));
        written += 1;
    }
    if written == 0 {
        return Err(CatalogError(format!(
            "catalog: {} contains no .conf members",
            zip_path.display()
        )));
    }
    Ok(written)
}

fn new_bundle(mut slots: Vec<Slot>, source: &str) -> Result<Bundle, CatalogError> {
    if slots.is_empty() {
        return Err(CatalogError(format!(
            "catalog: no .conf files found in {source}"
        )));
    }
    slots.sort_by(|a, b| a.id.cmp(&b.id));

    let mut seen: HashMap<&str, &str> = HashMap::with_capacity(slots.len());
    let mut keys: HashSet<&str> = HashSet::new();
    let mut devices: BTreeSet<String> = BTreeSet::new();
    for s in &slots {
        if let Some(prev) = seen.insert(&s.id, &s.source) {
            return Err(CatalogError(format!(
                "catalog: duplicate slot id {:?} ({prev} and {})",
                s.id, s.source
            )));
        }
        keys.insert(&s.private_key);
        if !s.device.is_empty() {
            devices.insert(s.device.clone());
        }
    }

    Ok(Bundle {
        distinct_keys: keys.len(),
        devices: devices.into_iter().collect(),
        slots,
    })
}

fn is_conf_name(name: &str) -> bool {
    Path::new(name)
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("conf"))
}

/// Parses a single `wg-quick`-style configuration file.
pub fn parse_conf(name: &str, raw: &[u8]) -> Result<Slot, CatalogError> {
    let text = std::str::from_utf8(raw)
        .map_err(|e| CatalogError(format!("invalid utf-8 in {name}: {e}")))?;

    let id = name
        .strip_suffix(".conf")
        .or_else(|| name.strip_suffix(".CONF"))
        .unwrap_or(name)
        .to_string();

    let (country, city) = parse_location_from_id(&id);
    let mut slot = Slot {
        id,
        country,
        city,
        device: String::new(),
        private_key: String::new(),
        addresses: Vec::new(),
        dns: Vec::new(),
        mtu: DEFAULT_MTU,
        peer_public_key: String::new(),
        peer_preshared_key: None,
        endpoint: String::new(),
        allowed_ips: Vec::new(),
        source: String::new(),
    };

    let mut section = String::new();
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('#') || line.starts_with(';') {
            if slot.device.is_empty()
                && let Some(dev) = parse_device_comment(line)
            {
                slot.device = dev;
            }
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].trim().to_ascii_lowercase();
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            return Err(CatalogError(format!("malformed line {line:?}")));
        };
        let key = k.trim().to_ascii_lowercase();
        let value = match v.find(['#', ';']) {
            Some(idx) => v[..idx].trim(),
            None => v.trim(),
        };

        match section.as_str() {
            "interface" => set_interface_field(&mut slot, &key, value)?,
            "peer" => set_peer_field(&mut slot, &key, value)?,
            _ => {}
        }
    }

    validate_slot(&slot)?;
    if slot.allowed_ips.is_empty() {
        slot.allowed_ips = vec!["0.0.0.0/0".parse().unwrap(), "::/0".parse().unwrap()];
    }
    Ok(slot)
}

pub(crate) fn parse_location_from_id(id: &str) -> (String, String) {
    let mut parts = id.splitn(3, '-');
    let (Some(cc), Some(city), Some(_rest)) = (parts.next(), parts.next(), parts.next()) else {
        return (String::new(), String::new());
    };
    let cc_ok = cc.len() == 2 && cc.bytes().all(|b| b.is_ascii_lowercase());
    let city_ok = !city.is_empty()
        && city
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
    if cc_ok && city_ok {
        let label = format!("{cc}-{}", city.replace('_', "-"));
        (cc.to_string(), label)
    } else {
        (String::new(), String::new())
    }
}

fn parse_device_comment(line: &str) -> Option<String> {
    let rest = line.trim_start_matches(['#', ';']).trim();
    let (key, val) = rest.split_once(':')?;
    if key.trim().eq_ignore_ascii_case("device") {
        let val = val.trim();
        if !val.is_empty() {
            return Some(val.to_string());
        }
    }
    None
}

fn set_interface_field(slot: &mut Slot, key: &str, value: &str) -> Result<(), CatalogError> {
    match key {
        "privatekey" => slot.private_key = value.to_string(),
        "address" => slot.addresses.extend(parse_addr_list(value)?),
        "dns" => slot.dns.extend(parse_addr_list(value)?),
        "mtu" => {
            let mtu: u16 = value
                .parse()
                .map_err(|_| CatalogError(format!("mtu: invalid MTU {value:?}")))?;
            if mtu < 576 {
                return Err(CatalogError(format!("mtu: MTU {mtu} out of range")));
            }
            slot.mtu = mtu;
        }
        _ => {}
    }
    Ok(())
}

fn set_peer_field(slot: &mut Slot, key: &str, value: &str) -> Result<(), CatalogError> {
    match key {
        "publickey" => slot.peer_public_key = value.to_string(),
        "presharedkey" => {
            if !value.is_empty() {
                slot.peer_preshared_key = Some(value.to_string());
            }
        }
        "endpoint" => {
            split_host_port(value)?;
            slot.endpoint = value.to_string();
        }
        "allowedips" => {
            for field in split_list(value) {
                let net: IpNet = if let Ok(n) = field.parse::<IpNet>() {
                    n.trunc()
                } else if let Ok(addr) = field.parse::<IpAddr>() {
                    IpNet::from(addr)
                } else {
                    return Err(CatalogError(format!(
                        "allowedips: invalid AllowedIPs entry {field:?}"
                    )));
                };
                slot.allowed_ips.push(net);
            }
        }
        _ => {}
    }
    Ok(())
}

fn validate_slot(slot: &Slot) -> Result<(), CatalogError> {
    let mut problems = Vec::new();
    if slot.id.is_empty() {
        problems.push("empty slot id");
    }
    if slot.private_key.is_empty() {
        problems.push("missing [Interface] PrivateKey");
    }
    if slot.addresses.is_empty() {
        problems.push("missing [Interface] Address");
    }
    if slot.peer_public_key.is_empty() {
        problems.push("missing [Peer] PublicKey");
    }
    if slot.endpoint.is_empty() {
        problems.push("missing [Peer] Endpoint");
    }
    if !problems.is_empty() {
        return Err(CatalogError(problems.join("; ")));
    }
    Ok(())
}

fn split_list(value: &str) -> Vec<&str> {
    value
        .split([',', ' ', '\t'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect()
}

fn parse_addr_list(value: &str) -> Result<Vec<IpAddr>, CatalogError> {
    let mut out = Vec::new();
    for field in split_list(value) {
        if let Ok(net) = field.parse::<IpNet>() {
            out.push(net.addr());
        } else if let Ok(addr) = field.parse::<IpAddr>() {
            out.push(addr);
        } else {
            return Err(CatalogError(format!("invalid address {field:?}")));
        }
    }
    if out.is_empty() {
        return Err(CatalogError(format!("no addresses in {value:?}")));
    }
    Ok(out)
}

/// Splits and validates a `"host:port"` or `"[ipv6]:port"` endpoint.
pub fn split_host_port(value: &str) -> Result<(&str, u16), CatalogError> {
    let (host, port_str) = if let Some(rest) = value.strip_prefix('[') {
        let (h, tail) = rest
            .split_once(']')
            .ok_or_else(|| CatalogError(format!("invalid endpoint {value:?}: missing ']'")))?;
        let p = tail
            .strip_prefix(':')
            .ok_or_else(|| CatalogError(format!("invalid endpoint {value:?}: missing port")))?;
        (h, p)
    } else {
        value
            .rsplit_once(':')
            .ok_or_else(|| CatalogError(format!("invalid endpoint {value:?}: missing port")))?
    };
    if host.is_empty() {
        return Err(CatalogError(format!("invalid endpoint {value:?}: no host")));
    }
    let port: u16 = port_str
        .parse()
        .map_err(|_| CatalogError(format!("invalid endpoint port in {value:?}")))?;
    if port == 0 {
        return Err(CatalogError(format!("invalid endpoint port in {value:?}")));
    }
    Ok((host, port))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_standard_mullvad_conf() {
        let raw = br#"
# Device: Test Device
[Interface]
PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
Address = 10.64.0.2/32, fc00:bbbb::2/128
DNS = 10.64.0.1

[Peer]
PublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = 198.51.100.1:51820
"#;
        let slot = parse_conf("us-los_angeles-wg-001.conf", raw).unwrap();
        assert_eq!(slot.id, "us-los_angeles-wg-001");
        assert_eq!(slot.country, "us");
        assert_eq!(slot.city, "us-los-angeles");
        assert_eq!(slot.device, "Test Device");
        assert_eq!(slot.addresses.len(), 2);
        assert_eq!(slot.mtu, DEFAULT_MTU);
        assert_eq!(slot.endpoint_host(), "198.51.100.1");
    }
}
