//! Entry tunnel selection for `relay-socks` mode: explicit slot resolution with
//! live-relay replacement and deterministic region-spread auto-selection.

use crate::catalog::{Bundle, Slot, split_host_port};
use crate::georoute::{self, Region};
use crate::mullvad::{Relay, RelayList};
use std::collections::{BTreeMap, HashMap, HashSet};

/// Resolves configured entry tunnel names (or selects `auto` region-spread
/// entries) and replaces any retired or endpoint-mismatched entry with an
/// active catalog slot from the same city, country, or region.
pub fn resolve_active_entries(
    bundle: &Bundle,
    names: &[String],
    auto: usize,
    list: Option<&RelayList>,
) -> Result<Vec<Slot>, String> {
    let by_id: HashMap<&str, &Slot> = bundle.slots.iter().map(|s| (s.id.as_str(), s)).collect();
    let active = active_mullvad_relays(list);

    if !names.is_empty() {
        let mut raw_slots: Vec<Slot> = Vec::with_capacity(names.len());
        let mut seen = HashSet::new();
        for raw in names {
            let name = raw.trim();
            if name.is_empty() {
                continue;
            }
            let Some(&slot) = by_id.get(name) else {
                return Err(format!("entries.slots: {name:?} is not in the catalog"));
            };
            if seen.insert(name.to_string()) {
                raw_slots.push(slot.clone());
            }
        }
        if raw_slots.is_empty() {
            return Err("entries.slots contained no usable names".into());
        }
        if active.is_empty() {
            return Ok(raw_slots);
        }

        let mut chosen: HashSet<String> = HashSet::new();
        for slot in &raw_slots {
            if slot_active_in_relays(slot, &active) {
                chosen.insert(slot.id.clone());
            }
        }

        let mut out = Vec::with_capacity(raw_slots.len());
        for slot in raw_slots {
            if slot_active_in_relays(&slot, &active) {
                out.push(slot);
                continue;
            }
            if let Some(replacement) =
                pick_entry_replacement(&bundle.slots, &slot, &active, &chosen)
            {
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
                out.push(slot);
            }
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
            return Ok(auto_entries(&filtered, auto));
        }
    }
    Ok(auto_entries(&bundle.slots, auto))
}

fn active_mullvad_relays(list: Option<&RelayList>) -> HashMap<&str, &Relay> {
    let Some(list) = list else {
        return HashMap::new();
    };
    list.relays
        .iter()
        .filter(|r| r.active && !r.hostname.is_empty())
        .map(|r| (r.hostname.as_str(), r))
        .collect()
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
    retired: &Slot,
    active: &HashMap<&str, &Relay>,
    chosen: &HashSet<String>,
) -> Option<Slot> {
    let retired_region = georoute::region_of(&retired.country);
    let mut tiers: [Vec<&Slot>; 4] = Default::default();

    for cand in slots {
        if chosen.contains(&cand.id) || !slot_active_in_relays(cand, active) {
            continue;
        }
        if !retired.city.is_empty() && cand.city == retired.city {
            tiers[0].push(cand);
        } else if !retired.country.is_empty() && cand.country == retired.country {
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
        tier.sort_by(|a, b| a.id.cmp(&b.id));
        return Some(tier[0].clone());
    }
    None
}

/// Deterministically selects `count` entries spread across geographic regions
/// (largest regions first, lowest slot ID within each region).
pub fn auto_entries(slots: &[Slot], count: usize) -> Vec<Slot> {
    let mut by_region: BTreeMap<Region, Vec<Slot>> = BTreeMap::new();
    for slot in slots {
        let region = georoute::region_of(&slot.country);
        by_region.entry(region).or_default().push(slot.clone());
    }
    for list in by_region.values_mut() {
        list.sort_by(|a, b| a.id.cmp(&b.id));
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
