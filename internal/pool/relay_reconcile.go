package pool

import (
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/minpeter/global-egress/internal/catalog"
)

// EntryReconcileResult summarizes one atomic entry tunnel membership update.
type EntryReconcileResult struct {
	// Added is the number of newly added (or endpoint-updated) entry tunnels.
	Added int
	// Removed is the number of retired entry tunnels removed from rotation.
	Removed int
	// Retained is the number of existing entry tunnels preserved untouched.
	Retained int
}

// ReconcileEntries updates the pool's relay-socks entry tunnels without
// disturbing healthy entries whose ID and endpoint did not change. Retired
// entry tunnels are detached immediately and closed in the background.
func (p *Pool) ReconcileEntries(entries []catalog.Slot) (EntryReconcileResult, error) {
	if len(entries) == 0 {
		return EntryReconcileResult{}, errors.New("pool: entry refresh contains no entries")
	}
	seen := make(map[string]struct{}, len(entries))
	for _, slot := range entries {
		if slot.ID == "" {
			return EntryReconcileResult{}, errors.New("pool: entry refresh contains an empty entry ID")
		}
		if _, dup := seen[slot.ID]; dup {
			return EntryReconcileResult{}, fmt.Errorf("pool: duplicate entry %q", slot.ID)
		}
		seen[slot.ID] = struct{}{}
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closing {
		return EntryReconcileResult{}, errors.New("pool: closed")
	}

	existingByID := make(map[string]*entryState, len(p.entries))
	for _, entry := range p.entries {
		existingByID[entry.spec.ID] = entry
	}

	result := EntryReconcileResult{}
	next := make([]*entryState, 0, len(entries))
	retainedIDs := make(map[string]struct{}, len(entries))
	for _, slot := range entries {
		if cur, ok := existingByID[slot.ID]; ok && cur.spec.Endpoint == slot.Endpoint {
			cur.spec = slot
			next = append(next, cur)
			retainedIDs[slot.ID] = struct{}{}
			result.Retained++
			continue
		}
		next = append(next, &entryState{spec: slot})
		result.Added++
	}

	for _, old := range p.entries {
		if _, kept := retainedIDs[old.spec.ID]; kept {
			continue
		}
		result.Removed++
		if old.tunnel != nil {
			tunnel := old.tunnel
			old.tunnel = nil
			p.wg.Add(1)
			go func() {
				defer p.wg.Done()
				_ = tunnel.Close()
			}()
		}
	}

	p.entries = next
	return result, nil
}

// RelayReconcileResult summarizes one atomic Mullvad relay membership update.
type RelayReconcileResult struct {
	// Added is the number of newly selectable Mullvad relay slots.
	Added int
	// Removed is the number of Mullvad relay slots detached from new selection.
	Removed int
	// Retained is the number of existing Mullvad relay states preserved by ID.
	Retained int
}

// ReconcileRelaySlots replaces only Mullvad relay-socks slots. Direct external
// SOCKS slots and WireGuard slots remain selectable and keep their state.
func (p *Pool) ReconcileRelaySlots(specs []Spec) (RelayReconcileResult, error) {
	if len(specs) == 0 {
		return RelayReconcileResult{}, errors.New("pool: relay refresh contains no slots")
	}
	nextSpecs := make(map[string]Spec, len(specs))
	for _, spec := range specs {
		if spec.Kind != KindRelaySocks {
			return RelayReconcileResult{}, errors.New("pool: relay refresh contains a non-relay slot")
		}
		if spec.ID == "" {
			return RelayReconcileResult{}, errors.New("pool: relay refresh contains an empty slot ID")
		}
		if _, exists := nextSpecs[spec.ID]; exists {
			return RelayReconcileResult{}, fmt.Errorf("pool: duplicate slot %q", spec.ID)
		}
		nextSpecs[spec.ID] = spec
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closing {
		return RelayReconcileResult{}, errors.New("pool: closed")
	}

	result := RelayReconcileResult{}
	next := make(map[string]*slotState, len(p.slots)+len(nextSpecs))
	for id, state := range p.slots {
		if state.spec.Kind != KindRelaySocks {
			next[id] = state
		}
	}
	for id, spec := range nextSpecs {
		if state, exists := p.slots[id]; exists {
			if state.spec.Kind != KindRelaySocks {
				return RelayReconcileResult{}, fmt.Errorf("pool: relay slot collides with non-relay slot %q", id)
			}
			state.spec = spec
			next[id] = state
			result.Retained++
			continue
		}
		next[id] = &slotState{spec: spec, cooldowns: make(map[string]time.Time)}
		result.Added++
	}
	oldRelayCount := 0
	for _, state := range p.slots {
		if state.spec.Kind == KindRelaySocks {
			oldRelayCount++
		}
	}
	result.Removed = oldRelayCount - result.Retained
	order := make([]string, 0, len(next))
	for id := range next {
		order = append(order, id)
	}
	sort.Strings(order)
	p.slots = next
	p.order = order
	for name, sess := range p.sessions {
		if _, exists := next[sess.slotID]; !exists {
			delete(p.sessions, name)
		}
	}
	return result, nil
}
