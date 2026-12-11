package main

import (
	"fmt"
	"log/slog"
	"net"
	"sort"
	"strings"

	"github.com/minpeter/global-egress/internal/catalog"
	"github.com/minpeter/global-egress/internal/georoute"
	"github.com/minpeter/global-egress/internal/mullvad"
)

// resolveEntries turns the configured entry names into catalog slots.
//
// Entries are the only tunnels relay-socks mode keeps open, so getting them right
// matters more than any other setting: every request pays the trip to its entry.
// Naming them explicitly is preferred, because the best entry depends on where
// this service runs, which the catalog cannot know.
func resolveEntries(bundle *catalog.Bundle, names []string, auto int) ([]catalog.Slot, error) {
	return resolveActiveEntries(bundle, names, auto, nil, nil)
}

// resolveActiveEntries resolves entry slots and, when a Mullvad relay list is
// available, replaces any retired or endpoint-mismatched entry with an active
// slot from the same city, country, or region in the catalog.
func resolveActiveEntries(
	bundle *catalog.Bundle,
	names []string,
	auto int,
	list *mullvad.List,
	logger *slog.Logger,
) ([]catalog.Slot, error) {
	byID := make(map[string]catalog.Slot, len(bundle.Slots))
	for _, slot := range bundle.Slots {
		byID[slot.ID] = slot
	}
	active := activeMullvadRelays(list)

	if len(names) > 0 {
		rawSlots := make([]catalog.Slot, 0, len(names))
		seen := make(map[string]struct{}, len(names))
		for _, raw := range names {
			name := strings.TrimSpace(raw)
			if name == "" {
				continue
			}
			slot, ok := byID[name]
			if !ok {
				return nil, fmt.Errorf("entries.slots: %q is not in the catalog", name)
			}
			if _, dup := seen[name]; dup {
				continue
			}
			seen[name] = struct{}{}
			rawSlots = append(rawSlots, slot)
		}
		if len(rawSlots) == 0 {
			return nil, fmt.Errorf("entries.slots contained no usable names")
		}
		if len(active) == 0 {
			return rawSlots, nil
		}

		// Reserve already-active configured entries first so a replacement never
		// steals another configured entry's slot.
		chosen := make(map[string]struct{}, len(rawSlots))
		for _, slot := range rawSlots {
			if slotActiveInRelays(slot, active) {
				chosen[slot.ID] = struct{}{}
			}
		}

		out := make([]catalog.Slot, 0, len(rawSlots))
		for _, slot := range rawSlots {
			if slotActiveInRelays(slot, active) {
				out = append(out, slot)
				continue
			}
			replacement, ok := pickEntryReplacement(bundle.Slots, slot, active, chosen)
			if !ok {
				if logger != nil {
					logger.Warn("configured entry slot is not active in relay list and no active replacement was found",
						slog.String("entry", slot.ID))
				}
				out = append(out, slot)
				chosen[slot.ID] = struct{}{}
				continue
			}
			if logger != nil {
				logger.Warn("retired entry slot replaced with active catalog slot",
					slog.String("configured", slot.ID),
					slog.String("replacement", replacement.ID),
					slog.String("city", replacement.City),
					slog.String("country", replacement.Country))
			}
			out = append(out, replacement)
			chosen[replacement.ID] = struct{}{}
		}
		return out, nil
	}

	if auto <= 0 {
		return nil, fmt.Errorf("no entries configured")
	}
	if len(active) > 0 {
		filtered := make([]catalog.Slot, 0, len(bundle.Slots))
		for _, slot := range bundle.Slots {
			if slotActiveInRelays(slot, active) {
				filtered = append(filtered, slot)
			}
		}
		if len(filtered) > 0 {
			return autoEntries(&catalog.Bundle{Slots: filtered}, auto), nil
		}
	}
	return autoEntries(bundle, auto), nil
}

func activeMullvadRelays(list *mullvad.List) map[string]mullvad.Relay {
	if list == nil || len(list.Relays) == 0 {
		return nil
	}
	out := make(map[string]mullvad.Relay, len(list.Relays))
	for _, relay := range list.Relays {
		if !relay.Active || relay.Hostname == "" {
			continue
		}
		out[relay.Hostname] = relay
	}
	return out
}

func slotActiveInRelays(slot catalog.Slot, active map[string]mullvad.Relay) bool {
	if len(active) == 0 {
		return true
	}
	relay, ok := active[slot.ID]
	if !ok {
		return false
	}
	if relay.IPv4AddrIn != "" && slot.Endpoint != "" {
		host := slot.Endpoint
		if parsed, _, err := net.SplitHostPort(slot.Endpoint); err == nil {
			host = parsed
		}
		if host != relay.IPv4AddrIn {
			return false
		}
	}
	return true
}

func pickEntryReplacement(
	slots []catalog.Slot,
	retired catalog.Slot,
	active map[string]mullvad.Relay,
	chosen map[string]struct{},
) (catalog.Slot, bool) {
	retiredRegion := georoute.RegionOf(retired.Country)
	var tiers [4][]catalog.Slot
	for _, cand := range slots {
		if _, used := chosen[cand.ID]; used {
			continue
		}
		if !slotActiveInRelays(cand, active) {
			continue
		}
		switch {
		case retired.City != "" && cand.City == retired.City:
			tiers[0] = append(tiers[0], cand)
		case retired.Country != "" && cand.Country == retired.Country:
			tiers[1] = append(tiers[1], cand)
		case retiredRegion != "" && georoute.RegionOf(cand.Country) == retiredRegion:
			tiers[2] = append(tiers[2], cand)
		default:
			tiers[3] = append(tiers[3], cand)
		}
	}
	for i := range tiers {
		if len(tiers[i]) == 0 {
			continue
		}
		sort.Slice(tiers[i], func(a, b int) bool { return tiers[i][a].ID < tiers[i][b].ID })
		return tiers[i][0], true
	}
	return catalog.Slot{}, false
}

// autoEntries picks entries spread across regions, so a single regional outage
// cannot take every entry with it. Within a region the lowest slot ID wins, which
// keeps the choice stable across restarts.
func autoEntries(bundle *catalog.Bundle, count int) []catalog.Slot {
	byRegion := map[georoute.Region][]catalog.Slot{}
	for _, slot := range bundle.Slots {
		region := georoute.RegionOf(slot.Country)
		byRegion[region] = append(byRegion[region], slot)
	}

	regions := make([]georoute.Region, 0, len(byRegion))
	for region, slots := range byRegion {
		sort.Slice(slots, func(i, j int) bool { return slots[i].ID < slots[j].ID })
		byRegion[region] = slots
		regions = append(regions, region)
	}
	// Largest regions first: they are the best served and most likely to be
	// reliable, and ties break by name for determinism.
	sort.Slice(regions, func(i, j int) bool {
		if len(byRegion[regions[i]]) != len(byRegion[regions[j]]) {
			return len(byRegion[regions[i]]) > len(byRegion[regions[j]])
		}
		return regions[i] < regions[j]
	})

	var out []catalog.Slot
	for round := 0; len(out) < count; round++ {
		progressed := false
		for _, region := range regions {
			slots := byRegion[region]
			if round >= len(slots) {
				continue
			}
			out = append(out, slots[round])
			progressed = true
			if len(out) == count {
				return out
			}
		}
		if !progressed {
			break
		}
	}
	return out
}
