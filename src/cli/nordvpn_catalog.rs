//! Owned NordVPN WireGuard catalog writer with `.global-egress-nordvpn`
//! manifest verification, private staging (`0700`/`0600`), atomic directory
//! swap, and rollback on commit failure.

use crate::catalog::Slot;
use std::collections::HashSet;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

const MANIFEST_NAME: &str = ".global-egress-nordvpn";
const MANIFEST_HEADER: &str = "global-egress-provider=nordvpn";

/// Renders `slots` into an owned NordVPN catalog directory atomically.
pub fn write_catalog(dir: &Path, slots: &[Slot]) -> io::Result<usize> {
    let mut names = Vec::with_capacity(slots.len());
    let mut rendered = Vec::with_capacity(slots.len());
    for slot in slots {
        names.push(catalog_file_name(slot)?);
        rendered.push(render_conf(slot)?);
    }
    validate_catalog_ownership(dir)?;

    let clean_dir = clean_path(dir);
    let parent = clean_dir
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;

    let base = clean_dir
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("nordvpn");
    let stage = tempfile::Builder::new()
        .prefix(&format!(".{base}.nordvpn-stage-"))
        .tempdir_in(parent)?;
    #[cfg(unix)]
    fs::set_permissions(stage.path(), fs::Permissions::from_mode(0o700))?;

    for (name, conf) in names.iter().zip(&rendered) {
        write_private_file(&stage.path().join(name), conf)?;
    }
    let mut sorted_names = names;
    sorted_names.sort();
    let mut manifest = String::from(MANIFEST_HEADER);
    manifest.push('\n');
    for n in &sorted_names {
        manifest.push_str(n);
        manifest.push('\n');
    }
    write_private_file(&stage.path().join(MANIFEST_NAME), &manifest)?;

    let stage_path = stage.keep();
    if let Err(err) = replace_catalog_snapshot(&clean_dir, &stage_path) {
        let _ = fs::remove_dir_all(&stage_path);
        return Err(err);
    }
    Ok(slots.len())
}

fn validate_catalog_ownership(dir: &Path) -> io::Result<()> {
    let entries = match fs::read_dir(dir) {
        Ok(rd) => rd.collect::<io::Result<Vec<_>>>()?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    if entries.is_empty() {
        return Ok(());
    }

    let manifest_raw = fs::read_to_string(dir.join(MANIFEST_NAME)).map_err(|_| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            "nordvpn: refusing non-empty catalog directory without NordVPN ownership",
        )
    })?;
    let mut lines = manifest_raw.trim().lines();
    if lines.next() != Some(MANIFEST_HEADER) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "nordvpn: refusing catalog directory with an invalid ownership manifest",
        ));
    }
    let owned: HashSet<&str> = lines.collect();
    for entry in entries {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "nordvpn: refusing catalog directory containing unowned entries",
            ));
        };
        if name_str == MANIFEST_NAME {
            continue;
        }
        if entry.file_type()?.is_dir() || !owned.contains(name_str) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "nordvpn: refusing catalog directory containing unowned entries",
            ));
        }
    }
    Ok(())
}

fn replace_catalog_snapshot(dir: &Path, stage: &Path) -> io::Result<()> {
    if !dir.exists() {
        return fs::rename(stage, dir);
    }
    let parent = dir.parent().unwrap_or_else(|| Path::new("."));
    let base = dir
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("nordvpn");
    let backup = parent.join(format!(".{base}.nordvpn-backup-{}", rand::random::<u64>()));
    fs::rename(dir, &backup)?;
    if let Err(err) = fs::rename(stage, dir) {
        let _ = fs::rename(&backup, dir);
        return Err(err);
    }
    if let Err(err) = fs::remove_dir_all(&backup) {
        tracing::warn!(
            backup = %backup.display(),
            error = %err,
            "nordvpn: failed to remove old catalog backup directory"
        );
    }
    Ok(())
}

fn catalog_file_name(slot: &Slot) -> io::Result<String> {
    if slot.id.is_empty()
        || slot.id.contains('/')
        || slot.id.contains('\\')
        || slot.id.contains("..")
        || contains_forbidden_control_chars(&slot.id)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("nordvpn: unsafe slot id {:?}", slot.id),
        ));
    }
    Ok(format!("{}.conf", slot.id))
}

fn contains_forbidden_control_chars(value: &str) -> bool {
    value.bytes().any(|b| matches!(b, b'\r' | b'\n' | b'\0'))
}

fn validate_conf_field(slot_id: &str, field: &str, value: &str) -> io::Result<()> {
    if contains_forbidden_control_chars(value) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("nordvpn: slot {slot_id:?} contains forbidden control characters in {field}"),
        ));
    }
    Ok(())
}

fn render_conf(slot: &Slot) -> io::Result<String> {
    validate_conf_field(&slot.id, "private_key", &slot.private_key)?;
    validate_conf_field(&slot.id, "peer_public_key", &slot.peer_public_key)?;
    if let Some(ref psk) = slot.peer_preshared_key {
        validate_conf_field(&slot.id, "peer_preshared_key", psk)?;
    }
    validate_conf_field(&slot.id, "endpoint", &slot.endpoint)?;

    let addrs: Vec<String> = slot
        .addresses
        .iter()
        .map(|ip| match ip {
            std::net::IpAddr::V4(v4) => format!("{v4}/32"),
            std::net::IpAddr::V6(v6) => format!("{v6}/128"),
        })
        .collect();
    let dns: Vec<String> = slot.dns.iter().map(ToString::to_string).collect();
    let allowed: Vec<String> = slot.allowed_ips.iter().map(ToString::to_string).collect();

    let mut out = String::new();
    out.push_str("[Interface]\n");
    out.push_str(&format!("PrivateKey = {}\n", slot.private_key));
    out.push_str(&format!("Address = {}\n", addrs.join(", ")));
    if !dns.is_empty() {
        out.push_str(&format!("DNS = {}\n", dns.join(", ")));
    }
    if slot.mtu > 0 {
        out.push_str(&format!("MTU = {}\n", slot.mtu));
    }
    out.push_str("\n[Peer]\n");
    out.push_str(&format!("PublicKey = {}\n", slot.peer_public_key));
    if let Some(ref psk) = slot.peer_preshared_key
        && !psk.is_empty()
    {
        out.push_str(&format!("PresharedKey = {psk}\n"));
    }
    out.push_str(&format!("AllowedIPs = {}\n", allowed.join(", ")));
    out.push_str(&format!("Endpoint = {}\n", slot.endpoint));
    Ok(out)
}

fn write_private_file(path: &Path, content: &str) -> io::Result<()> {
    fs::write(path, content)?;
    #[cfg(unix)]
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(())
}

fn clean_path(p: &Path) -> PathBuf {
    if p.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        p.to_path_buf()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog;
    use std::net::{IpAddr, Ipv4Addr};

    fn sample_slot(id: &str) -> Slot {
        Slot {
            id: id.into(),
            country: "us".into(),
            city: "us-nyc".into(),
            private_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
            addresses: vec![IpAddr::V4(Ipv4Addr::new(10, 5, 0, 2))],
            dns: vec![IpAddr::V4(Ipv4Addr::new(103, 86, 96, 100))],
            mtu: 1420,
            peer_public_key: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=".into(),
            peer_preshared_key: None,
            endpoint: "198.51.100.2:51820".into(),
            allowed_ips: vec!["0.0.0.0/0".parse().unwrap()],
            device: String::new(),
            source: String::new(),
        }
    }

    #[test]
    fn writes_owned_catalog_updates_and_rejects_foreign_files() {
        let dir = tempfile::tempdir().unwrap();
        let cat = dir.path().join("nordvpn-wg");

        assert_eq!(
            write_catalog(&cat, &[sample_slot("us-nyc-wg-001")]).unwrap(),
            1
        );
        let bundle = catalog::load(&cat).unwrap();
        assert_eq!(bundle.slots.len(), 1);

        // Updating an owned directory succeeds cleanly.
        assert_eq!(
            write_catalog(
                &cat,
                &[sample_slot("us-nyc-wg-001"), sample_slot("us-nyc-wg-002")]
            )
            .unwrap(),
            2
        );

        // Dropping an unowned file causes ownership validation to refuse overwriting.
        fs::write(cat.join("foreign.txt"), "do not touch").unwrap();
        assert!(write_catalog(&cat, &[sample_slot("us-nyc-wg-001")]).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn preserves_preexisting_parent_permissions_and_locks_catalog_dir() {
        let dir = tempfile::tempdir().unwrap();
        let parent = dir.path().join("shared-parent");
        fs::create_dir(&parent).unwrap();
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o755)).unwrap();

        let cat = parent.join("nordvpn-wg");
        write_catalog(&cat, &[sample_slot("us-nyc-wg-001")]).unwrap();

        let parent_mode = fs::metadata(&parent).unwrap().permissions().mode() & 0o777;
        assert_eq!(parent_mode, 0o755);
        let cat_mode = fs::metadata(&cat).unwrap().permissions().mode() & 0o777;
        assert_eq!(cat_mode, 0o700);
        let conf_mode = fs::metadata(cat.join("us-nyc-wg-001.conf"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(conf_mode, 0o600);
    }

    #[test]
    fn rejects_control_characters_in_interpolated_fields() {
        let dir = tempfile::tempdir().unwrap();
        let cat = dir.path().join("nordvpn-wg");

        for bad in ["val\nInjected = 1", "val\rInjected = 1", "val\0null"] {
            let mut s1 = sample_slot("us-nyc-wg-001");
            s1.private_key = bad.into();
            assert!(write_catalog(&cat, &[s1]).is_err());

            let mut s2 = sample_slot("us-nyc-wg-001");
            s2.peer_public_key = bad.into();
            assert!(write_catalog(&cat, &[s2]).is_err());

            let mut s3 = sample_slot("us-nyc-wg-001");
            s3.peer_preshared_key = Some(bad.into());
            assert!(write_catalog(&cat, &[s3]).is_err());

            let mut s4 = sample_slot("us-nyc-wg-001");
            s4.endpoint = bad.into();
            assert!(write_catalog(&cat, &[s4]).is_err());
        }
        assert!(!cat.exists());
    }
}
