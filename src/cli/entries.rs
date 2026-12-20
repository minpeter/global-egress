//! Entry tunnel selection for `relay-socks` mode: explicit slot resolution with
//! live-relay replacement and deterministic region-spread auto-selection.

use crate::catalog::{Bundle, Slot, parse_location_from_id, split_host_port};
use crate::georoute::{self, Region};
use crate::mullvad::{Relay, RelayList};
use std::cmp::Reverse;
use std::collections::{BTreeMap, HashMap, HashSet};

/// Resolves configured entry tunnel names (or selects `auto` region-spread
/// entries) and replaces any missing, retired, or endpoint-mismatched entry
/// with an active catalog slot from the same city, country, or region.
pub fn resolve_active_entries(
    bundle: &Bundle,
    names: &[String],
    auto: usize,
    list: Option<&RelayList>,
) -> Result<Vec<Slot>, String> {
    let by_id: HashMap<&str, &Slot> = bundle.slots.iter().map(|s| (s.id.as_str(), s)).collect();
    let active = active_mullvad_relays(list);

    if !names.is_empty() {
        let mut requested: Vec<&str> = Vec::with_capacity(names.len());
        let mut seen = HashSet::new();
        for raw in names {
            let name = raw.trim();
            if name.is_empty() {
                continue;
            }
            if seen.insert(name) {
                requested.push(name);
            }
        }
        if requested.is_empty() {
            return Err("entries.slots contained no usable names".into());
        }
        if bundle.slots.is_empty() {
            return Err("entries.slots: catalog is empty".into());
        }

        // Pre-reserve all explicitly configured slots that are present and active
        // so replacements for missing/retired entries never steal them.
        let mut chosen: HashSet<String> = HashSet::new();
        for &name in &requested {
            if let Some(&slot) = by_id.get(name)
                && (active.is_empty() || slot_active_in_relays(slot, &active))
            {
                chosen.insert(slot.id.clone());
            }
        }

        let mut out = Vec::with_capacity(requested.len());
        for &name in &requested {
            if let Some(&slot) = by_id.get(name) {
                if active.is_empty() || slot_active_in_relays(slot, &active) {
                    chosen.insert(slot.id.clone());
                    out.push(slot.clone());
                    continue;
                }
                if let Some(replacement) = pick_entry_replacement(
                    &bundle.slots,
                    &slot.country,
                    &slot.city,
                    &active,
                    &chosen,
                ) {
                    tracing::warn!(
                        configured = %slot.id,
                        replacement = %replacement.id,
                        city = %replacement.city,
                        country = %replacement.country,
                        "retired entry slot replaced with active catalog slot"
                    );
                    chosen.insert(replacement.id.clone());
                    out.push(replacement);
                } else {
                    tracing::warn!(
                        entry = %slot.id,
                        "configured entry slot is not active in relay list and no active replacement was found"
                    );
                    chosen.insert(slot.id.clone());
                    out.push(slot.clone());
                }
            } else {
                let (country, city) = infer_missing_slot_location(name, list);
                let replacement =
                    pick_entry_replacement(&bundle.slots, &country, &city, &active, &chosen)
                        .or_else(|| {
                            if active.is_empty() {
                                None
                            } else {
                                pick_entry_replacement(
                                    &bundle.slots,
                                    &country,
                                    &city,
                                    &HashMap::new(),
                                    &chosen,
                                )
                            }
                        });
                if let Some(replacement) = replacement {
                    tracing::warn!(
                        configured = %name,
                        replacement = %replacement.id,
                        city = %replacement.city,
                        country = %replacement.country,
                        "configured entry slot missing from catalog; substituted active catalog slot"
                    );
                    chosen.insert(replacement.id.clone());
                    out.push(replacement);
                } else {
                    tracing::warn!(
                        configured = %name,
                        "configured entry slot missing from catalog and no replacement slot was found"
                    );
                }
            }
        }
        if out.is_empty() {
            return Err("entries.slots: no usable catalog slots matched".into());
        }
        return Ok(out);
    }

    if auto == 0 {
        return Err("no entries configured".into());
    }
    if !active.is_empty() {
        let filtered: Vec<Slot> = bundle
            .slots
            .iter()
            .filter(|s| slot_active_in_relays(s, &active))
            .cloned()
            .collect();
        if !filtered.is_empty() {
            return Ok(auto_entries_ranked(&filtered, auto, &active));
        }
        tracing::warn!(
            catalog_slots = bundle.slots.len(),
            active_relays = active.len(),
            "no catalog slots matched active Mullvad relays; falling back to all catalog slots"
        );
    }
    Ok(auto_entries(&bundle.slots, auto))
}

fn infer_missing_slot_location(name: &str, list: Option<&RelayList>) -> (String, String) {
    if let Some(list) = list
        && let Some(relay) = list.relays.iter().find(|r| r.hostname == name)
    {
        return (relay.country.clone(), relay.city());
    }
    parse_location_from_id(name)
}

fn active_mullvad_relays(list: Option<&RelayList>) -> HashMap<&str, &Relay> {
    let Some(list) = list else {
        return HashMap::new();
    };
    list.relays
        .iter()
        .filter(|r| r.active && !r.hostname.is_empty() && r.weight != Some(0))
        .map(|r| (r.hostname.as_str(), r))
        .collect()
}

fn relay_rank_key<'a>(
    slot: &'a Slot,
    active: &HashMap<&str, &Relay>,
) -> (bool, Reverse<u32>, &'a str) {
    let (owned, speed) = active
        .get(slot.id.as_str())
        .map(|r| (r.owned, r.network_port_speed))
        .unwrap_or((false, 0));
    (!owned, Reverse(speed), slot.id.as_str())
}

fn slot_active_in_relays(slot: &Slot, active: &HashMap<&str, &Relay>) -> bool {
    if active.is_empty() {
        return true;
    }
    let Some(&relay) = active.get(slot.id.as_str()) else {
        return false;
    };
    if !relay.ipv4_addr_in.is_empty() && !slot.endpoint.is_empty() {
        let host = split_host_port(&slot.endpoint)
            .map(|(h, _)| h)
            .unwrap_or(slot.endpoint.as_str());
        if host != relay.ipv4_addr_in {
            return false;
        }
    }
    true
}

fn pick_entry_replacement(
    slots: &[Slot],
    country: &str,
    city: &str,
    active: &HashMap<&str, &Relay>,
    chosen: &HashSet<String>,
) -> Option<Slot> {
    let retired_region = georoute::region_of(country);
    let mut tiers: [Vec<&Slot>; 4] = Default::default();

    for cand in slots {
        if chosen.contains(&cand.id) || !slot_active_in_relays(cand, active) {
            continue;
        }
        if !city.is_empty() && cand.city == city {
            tiers[0].push(cand);
        } else if !country.is_empty() && cand.country == country {
            tiers[1].push(cand);
        } else if retired_region != Region::Unknown
            && georoute::region_of(&cand.country) == retired_region
        {
            tiers[2].push(cand);
        } else {
            tiers[3].push(cand);
        }
    }

    for tier in &mut tiers {
        if tier.is_empty() {
            continue;
        }
        tier.sort_by(|a, b| relay_rank_key(a, active).cmp(&relay_rank_key(b, active)));
        return Some(tier[0].clone());
    }
    None
}

/// Deterministically selects `count` entries spread across geographic regions
/// (largest regions first, lowest slot ID within each region).
pub fn auto_entries(slots: &[Slot], count: usize) -> Vec<Slot> {
    auto_entries_ranked(slots, count, &HashMap::new())
}

fn auto_entries_ranked(slots: &[Slot], count: usize, active: &HashMap<&str, &Relay>) -> Vec<Slot> {
    let mut by_region: BTreeMap<Region, Vec<Slot>> = BTreeMap::new();
    for slot in slots {
        let region = georoute::region_of(&slot.country);
        by_region.entry(region).or_default().push(slot.clone());
    }
    for list in by_region.values_mut() {
        list.sort_by(|a, b| relay_rank_key(a, active).cmp(&relay_rank_key(b, active)));
    }

    let mut regions: Vec<Region> = by_region.keys().copied().collect();
    regions.sort_by(|a, b| {
        by_region[b]
            .len()
            .cmp(&by_region[a].len())
            .then_with(|| a.as_str().cmp(b.as_str()))
    });

    let mut out = Vec::with_capacity(count);
    let mut round = 0usize;
    while out.len() < count {
        let mut progressed = false;
        for &region in &regions {
            let list = &by_region[&region];
            if round < list.len() {
                out.push(list[round].clone());
                progressed = true;
                if out.len() == count {
                    return out;
                }
            }
        }
        if !progressed {
            break;
        }
        round += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use std::net::{IpAddr, Ipv4Addr};

    fn make_slot(id: &str, country: &str, city: &str, endpoint_ip: &str) -> Slot {
        Slot {
            id: id.into(),
            country: country.into(),
            city: city.into(),
            device: String::new(),
            private_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
            addresses: vec![IpAddr::V4(Ipv4Addr::new(10, 64, 0, 1))],
            dns: vec![IpAddr::V4(Ipv4Addr::new(10, 64, 0, 1))],
            mtu: 1420,
            peer_public_key: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=".into(),
            peer_preshared_key: None,
            endpoint: format!("{endpoint_ip}:51820"),
            allowed_ips: vec!["0.0.0.0/0".parse().unwrap()],
            source: format!("{id}.conf"),
        }
    }

    fn make_relay(hostname: &str, country: &str, city_code: &str, ip: &str, active: bool) -> Relay {
        Relay {
            hostname: hostname.into(),
            country: country.into(),
            city_code: city_code.into(),
            city_name: city_code.into(),
            socks_name: format!("{hostname}-socks5.relays.mullvad.net"),
            socks_port: 1080,
            active,
            owned: true,
            network_port_speed: 0,
            weight: None,
            ipv4_addr_in: ip.into(),
        }
    }

    fn make_relay_meta(
        hostname: &str,
        country: &str,
        city_code: &str,
        ip: &str,
        owned: bool,
        speed: u32,
        weight: Option<u32>,
    ) -> Relay {
        Relay {
            hostname: hostname.into(),
            country: country.into(),
            city_code: city_code.into(),
            city_name: city_code.into(),
            socks_name: format!("{hostname}-socks5.relays.mullvad.net"),
            socks_port: 1080,
            active: true,
            owned,
            network_port_speed: speed,
            weight,
            ipv4_addr_in: ip.into(),
        }
    }

    fn relay_list(relays: Vec<Relay>) -> RelayList {
        RelayList {
            relays,
            fetched_at: Utc::now(),
        }
    }

    fn bundle_of(slots: Vec<Slot>) -> Bundle {
        Bundle {
            slots,
            devices: Vec::new(),
            distinct_keys: 1,
        }
    }

    #[test]
    fn replacement_prefers_city_then_country_then_region_then_any() {
        let retired = make_slot("jp-tyo-wg-001", "jp", "jp-tyo", "198.51.100.1");
        let same_city_hi = make_slot("jp-tyo-wg-003", "jp", "jp-tyo", "198.51.100.3");
        let same_city_lo = make_slot("jp-tyo-wg-002", "jp", "jp-tyo", "198.51.100.2");
        let same_country_hi = make_slot("jp-osa-wg-002", "jp", "jp-osa", "198.51.100.12");
        let same_country_lo = make_slot("jp-osa-wg-001", "jp", "jp-osa", "198.51.100.11");
        let same_region_hi = make_slot("kr-sel-wg-001", "kr", "kr-sel", "198.51.100.21");
        let same_region_lo = make_slot("hk-hkg-wg-001", "hk", "hk-hkg", "198.51.100.20");
        let other_region_hi = make_slot("us-lax-wg-001", "us", "us-lax", "198.51.100.31");
        let other_region_lo = make_slot("de-fra-wg-001", "de", "de-fra", "198.51.100.30");

        let bundle = bundle_of(vec![
            retired,
            same_city_hi,
            same_city_lo,
            same_country_hi,
            same_country_lo,
            same_region_hi,
            same_region_lo,
            other_region_hi,
            other_region_lo,
        ]);

        // Tier 0: same city (picks lowest sorted ID jp-tyo-wg-002).
        let list_city = relay_list(vec![
            make_relay("jp-tyo-wg-003", "jp", "tyo", "198.51.100.3", true),
            make_relay("jp-tyo-wg-002", "jp", "tyo", "198.51.100.2", true),
            make_relay("jp-osa-wg-001", "jp", "osa", "198.51.100.11", true),
            make_relay("hk-hkg-wg-001", "hk", "hkg", "198.51.100.20", true),
            make_relay("de-fra-wg-001", "de", "fra", "198.51.100.30", true),
        ]);
        let picked =
            resolve_active_entries(&bundle, &["jp-tyo-wg-001".into()], 0, Some(&list_city))
                .unwrap();
        assert_eq!(picked.len(), 1);
        assert_eq!(picked[0].id, "jp-tyo-wg-002");

        // Tier 1: same country when no active same-city slot exists.
        let list_country = relay_list(vec![
            make_relay("jp-osa-wg-002", "jp", "osa", "198.51.100.12", true),
            make_relay("jp-osa-wg-001", "jp", "osa", "198.51.100.11", true),
            make_relay("hk-hkg-wg-001", "hk", "hkg", "198.51.100.20", true),
            make_relay("de-fra-wg-001", "de", "fra", "198.51.100.30", true),
        ]);
        let picked =
            resolve_active_entries(&bundle, &["jp-tyo-wg-001".into()], 0, Some(&list_country))
                .unwrap();
        assert_eq!(picked[0].id, "jp-osa-wg-001");

        // Tier 2: same region (EastAsia) when no active same-country slot exists.
        let list_region = relay_list(vec![
            make_relay("kr-sel-wg-001", "kr", "sel", "198.51.100.21", true),
            make_relay("hk-hkg-wg-001", "hk", "hkg", "198.51.100.20", true),
            make_relay("de-fra-wg-001", "de", "fra", "198.51.100.30", true),
        ]);
        let picked =
            resolve_active_entries(&bundle, &["jp-tyo-wg-001".into()], 0, Some(&list_region))
                .unwrap();
        assert_eq!(picked[0].id, "hk-hkg-wg-001");

        // Tier 3: any active slot when no same-region slot exists.
        let list_any = relay_list(vec![
            make_relay("us-lax-wg-001", "us", "lax", "198.51.100.31", true),
            make_relay("de-fra-wg-001", "de", "fra", "198.51.100.30", true),
        ]);
        let picked =
            resolve_active_entries(&bundle, &["jp-tyo-wg-001".into()], 0, Some(&list_any)).unwrap();
        assert_eq!(picked[0].id, "de-fra-wg-001");

        // Already-chosen active slot is not reused to replace a retired peer.
        let picked = resolve_active_entries(
            &bundle,
            &["jp-tyo-wg-001".into(), "jp-tyo-wg-002".into()],
            0,
            Some(&list_city),
        )
        .unwrap();
        let ids: Vec<&str> = picked.iter().map(|s| s.id.as_str()).collect();
        assert_eq!(ids, vec!["jp-tyo-wg-003", "jp-tyo-wg-002"]);
    }

    #[test]
    fn detects_endpoint_mismatch_and_replaces_slot() {
        let bundle = bundle_of(vec![
            make_slot("jp-tyo-wg-001", "jp", "jp-tyo", "198.51.100.1"),
            make_slot("jp-tyo-wg-002", "jp", "jp-tyo", "198.51.100.2"),
        ]);
        // Relay jp-tyo-wg-001 is marked active, but its IP changed away from the catalog endpoint.
        let list = relay_list(vec![
            make_relay("jp-tyo-wg-001", "jp", "tyo", "203.0.113.99", true),
            make_relay("jp-tyo-wg-002", "jp", "tyo", "198.51.100.2", true),
        ]);
        let picked =
            resolve_active_entries(&bundle, &["jp-tyo-wg-001".into()], 0, Some(&list)).unwrap();
        assert_eq!(picked.len(), 1);
        assert_eq!(picked[0].id, "jp-tyo-wg-002");
    }

    #[test]
    fn falls_back_when_no_active_replacement_or_match_exists() {
        let bundle = bundle_of(vec![
            make_slot("jp-tyo-wg-001", "jp", "jp-tyo", "198.51.100.1"),
            make_slot("us-lax-wg-001", "us", "us-lax", "198.51.100.2"),
        ]);
        // Relay list is active, but none of its hostnames exist in the catalog.
        let list = relay_list(vec![make_relay(
            "se-sto-wg-999",
            "se",
            "sto",
            "203.0.113.50",
            true,
        )]);

        // Explicit entry keeps configured slot when no active replacement exists.
        let picked =
            resolve_active_entries(&bundle, &["jp-tyo-wg-001".into()], 0, Some(&list)).unwrap();
        assert_eq!(picked.len(), 1);
        assert_eq!(picked[0].id, "jp-tyo-wg-001");

        // Auto-selection falls back to all catalog slots when zero slots match active relays.
        let auto = resolve_active_entries(&bundle, &[], 2, Some(&list)).unwrap();
        assert_eq!(auto.len(), 2);
        let ids: Vec<&str> = auto.iter().map(|s| s.id.as_str()).collect();
        assert_eq!(ids, vec!["jp-tyo-wg-001", "us-lax-wg-001"]);
    }

    #[test]
    fn auto_entries_round_robins_regions_deterministically() {
        let slots = vec![
            make_slot("us-nyc-wg-001", "us", "us-nyc", "198.51.100.10"),
            make_slot("de-fra-wg-002", "de", "de-fra", "198.51.100.2"),
            make_slot("au-syd-wg-001", "au", "au-syd", "198.51.100.30"),
            make_slot("kr-sel-wg-001", "kr", "kr-sel", "198.51.100.21"),
            make_slot("nl-ams-wg-001", "nl", "nl-ams", "198.51.100.3"),
            make_slot("us-lax-wg-001", "us", "us-lax", "198.51.100.11"),
            make_slot("jp-tyo-wg-001", "jp", "jp-tyo", "198.51.100.20"),
            make_slot("de-fra-wg-001", "de", "de-fra", "198.51.100.1"),
        ];

        // Region sizes: Europe (3), EastAsia (2), NorthAmerica (2), Oceania (1).
        // Tie between EastAsia ("east-asia") and NorthAmerica ("north-america") breaks alphabetically.
        let picked = auto_entries(&slots, 10);
        let ids: Vec<&str> = picked.iter().map(|s| s.id.as_str()).collect();
        assert_eq!(
            ids,
            vec![
                // Round 0: Europe, EastAsia, NorthAmerica, Oceania
                "de-fra-wg-001",
                "jp-tyo-wg-001",
                "us-lax-wg-001",
                "au-syd-wg-001",
                // Round 1: Europe, EastAsia, NorthAmerica
                "de-fra-wg-002",
                "kr-sel-wg-001",
                "us-nyc-wg-001",
                // Round 2: Europe
                "nl-ams-wg-001",
            ]
        );

        // Requesting fewer slots returns exact prefix; reversed input order is identical.
        let mut reversed = slots;
        reversed.reverse();
        let top4: Vec<String> = auto_entries(&reversed, 4)
            .into_iter()
            .map(|s| s.id)
            .collect();
        assert_eq!(
            top4,
            vec![
                "de-fra-wg-001",
                "jp-tyo-wg-001",
                "us-lax-wg-001",
                "au-syd-wg-001"
            ]
        );
    }

    #[test]
    fn missing_configured_slot_falls_back_gracefully_by_city_and_country() {
        // Fresh catalog no longer has jp-tyo-wg-001 or us-lax-wg-001.
        let bundle = bundle_of(vec![
            make_slot("jp-tyo-wg-101", "jp", "jp-tyo", "198.51.100.101"),
            make_slot("us-sjc-wg-003", "us", "us-sjc", "198.51.100.203"),
            make_slot("nl-ams-wg-004", "nl", "nl-ams", "198.51.100.4"),
        ]);
        let list = relay_list(vec![
            make_relay("jp-tyo-wg-101", "jp", "tyo", "198.51.100.101", true),
            make_relay("us-sjc-wg-003", "us", "sjc", "198.51.100.203", true),
            make_relay("nl-ams-wg-004", "nl", "ams", "198.51.100.4", true),
        ]);

        // jp-tyo-wg-001 -> same city (jp-tyo-wg-101);
        // us-lax-wg-001 -> same country (us-sjc-wg-003);
        // nl-ams-wg-004 -> exact active match preserved.
        let picked = resolve_active_entries(
            &bundle,
            &[
                "jp-tyo-wg-001".into(),
                "us-lax-wg-001".into(),
                "nl-ams-wg-004".into(),
            ],
            0,
            Some(&list),
        )
        .unwrap();
        let ids: Vec<&str> = picked.iter().map(|s| s.id.as_str()).collect();
        assert_eq!(ids, vec!["jp-tyo-wg-101", "us-sjc-wg-003", "nl-ams-wg-004"]);

        // Without a relay list (offline startup), missing slots still substitute by city/country.
        let offline = resolve_active_entries(
            &bundle,
            &["jp-tyo-wg-001".into(), "nl-ams-wg-004".into()],
            0,
            None,
        )
        .unwrap();
        let offline_ids: Vec<&str> = offline.iter().map(|s| s.id.as_str()).collect();
        assert_eq!(offline_ids, vec!["jp-tyo-wg-101", "nl-ams-wg-004"]);
    }

    #[test]
    fn replacement_and_auto_prefer_owned_higher_speed_and_skip_zero_weight() {
        let bundle = bundle_of(vec![
            make_slot("jp-tyo-wg-001", "jp", "jp-tyo", "198.51.100.1"),
            make_slot("jp-tyo-wg-101", "jp", "jp-tyo", "198.51.100.101"),
            make_slot("jp-tyo-wg-102", "jp", "jp-tyo", "198.51.100.102"),
            make_slot("jp-tyo-wg-103", "jp", "jp-tyo", "198.51.100.103"),
            make_slot("jp-tyo-wg-104", "jp", "jp-tyo", "198.51.100.104"),
        ]);
        let list = relay_list(vec![
            // Rented 10G (lowest ID among active)
            make_relay_meta(
                "jp-tyo-wg-101",
                "jp",
                "tyo",
                "198.51.100.101",
                false,
                10,
                Some(100),
            ),
            // Owned 1G
            make_relay_meta(
                "jp-tyo-wg-102",
                "jp",
                "tyo",
                "198.51.100.102",
                true,
                1,
                Some(100),
            ),
            // Owned 10G -> should win!
            make_relay_meta(
                "jp-tyo-wg-103",
                "jp",
                "tyo",
                "198.51.100.103",
                true,
                10,
                Some(100),
            ),
            // Owned 40G but weight == Some(0) -> must be excluded!
            make_relay_meta(
                "jp-tyo-wg-104",
                "jp",
                "tyo",
                "198.51.100.104",
                true,
                40,
                Some(0),
            ),
        ]);

        // Replacement picks owned + highest speed (jp-tyo-wg-103), skipping weight=0 and rented.
        let replaced =
            resolve_active_entries(&bundle, &["jp-tyo-wg-001".into()], 0, Some(&list)).unwrap();
        assert_eq!(replaced.len(), 1);
        assert_eq!(replaced[0].id, "jp-tyo-wg-103");

        // Auto-selection orders owned+fast first, then owned+slower, then rented, excluding weight=0.
        let auto = resolve_active_entries(&bundle, &[], 4, Some(&list)).unwrap();
        let ids: Vec<&str> = auto.iter().map(|s| s.id.as_str()).collect();
        assert_eq!(ids, vec!["jp-tyo-wg-103", "jp-tyo-wg-102", "jp-tyo-wg-101"]);
    }
}
