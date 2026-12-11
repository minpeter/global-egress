package pool

import (
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/minpeter/global-egress/internal/catalog"
)

func TestReconcileEntriesPreservesHealthyAndReplacesRetired(t *testing.T) {
	p, err := NewWithSpecs(
		SpecsFromExits([]ExitSpec{{
			ID:        "se-sto-wg-socks5-001",
			Country:   "se",
			City:      "se-sto",
			SocksAddr: "se-sto-wg-socks5-001.relays.mullvad.net:1080",
		}}),
		[]catalog.Slot{
			{ID: "jp-tyo-wg-001", Country: "jp", City: "jp-tyo", Endpoint: "138.199.21.239:51820"},
			{ID: "nl-ams-wg-001", Country: "nl", City: "nl-ams", Endpoint: "193.32.249.66:51820"},
		},
		Options{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))},
	)
	if err != nil {
		t.Fatalf("NewWithSpecs: %v", err)
	}
	t.Cleanup(p.Close)

	// Record latency on the retained entry so we verify its state survives reconcile.
	p.recordEntryLatency(p.entries[0], "us", 120*time.Millisecond)

	res, err := p.ReconcileEntries([]catalog.Slot{
		{ID: "jp-tyo-wg-001", Country: "jp", City: "jp-tyo", Endpoint: "138.199.21.239:51820"},
		{ID: "nl-ams-wg-004", Country: "nl", City: "nl-ams", Endpoint: "193.32.249.69:51820"},
	})
	if err != nil {
		t.Fatalf("ReconcileEntries: %v", err)
	}
	if res.Retained != 1 || res.Added != 1 || res.Removed != 1 {
		t.Fatalf("result = %+v, want {Added:1 Removed:1 Retained:1}", res)
	}

	infos := p.Entries()
	if len(infos) != 2 {
		t.Fatalf("len(Entries) = %d, want 2", len(infos))
	}
	if infos[0].ID != "jp-tyo-wg-001" || infos[0].Latency["us"] != 120 {
		t.Fatalf("retained entry lost state: %+v", infos[0])
	}
	if infos[1].ID != "nl-ams-wg-004" || infos[1].Endpoint != "193.32.249.69:51820" {
		t.Fatalf("replacement entry mismatch: %+v", infos[1])
	}

	if _, err := p.ReconcileEntries(nil); err == nil {
		t.Fatal("empty ReconcileEntries should fail")
	}
	if _, err := p.ReconcileEntries([]catalog.Slot{{ID: "dup"}, {ID: "dup"}}); err == nil {
		t.Fatal("duplicate entry IDs should fail")
	}
}
