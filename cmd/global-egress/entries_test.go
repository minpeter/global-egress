package main

import (
	"context"
	"io"
	"log/slog"
	"testing"

	"github.com/minpeter/global-egress/internal/catalog"
	"github.com/minpeter/global-egress/internal/mullvad"
	"github.com/minpeter/global-egress/internal/pool"
)

func TestResolveActiveEntriesReplacesRetiredSlots(t *testing.T) {
	bundle := &catalog.Bundle{
		Slots: []catalog.Slot{
			{ID: "jp-tyo-wg-001", Country: "jp", City: "jp-tyo", Endpoint: "138.199.21.239:51820"},
			{ID: "nl-ams-wg-001", Country: "nl", City: "nl-ams", Endpoint: "193.32.249.66:51820"},
			{ID: "nl-ams-wg-004", Country: "nl", City: "nl-ams", Endpoint: "193.32.249.69:51820"},
			{ID: "de-fra-wg-001", Country: "de", City: "de-fra", Endpoint: "185.213.155.73:51820"},
			{ID: "us-lax-wg-001", Country: "us", City: "us-lax", Endpoint: "23.234.72.2:51820"},
			{ID: "us-lax-wg-002", Country: "us", City: "us-lax", Endpoint: "23.234.72.3:51820"},
		},
	}

	// nl-ams-wg-001 is missing (retired); us-lax-wg-001 moved to a different IPv4.
	list := &mullvad.List{
		Relays: []mullvad.Relay{
			{Hostname: "jp-tyo-wg-001", Country: "jp", CityCode: "tyo", Active: true, IPv4AddrIn: "138.199.21.239"},
			{Hostname: "nl-ams-wg-004", Country: "nl", CityCode: "ams", Active: true, IPv4AddrIn: "193.32.249.69"},
			{Hostname: "de-fra-wg-001", Country: "de", CityCode: "fra", Active: true, IPv4AddrIn: "185.213.155.73"},
			{Hostname: "us-lax-wg-001", Country: "us", CityCode: "lax", Active: true, IPv4AddrIn: "23.234.72.99"},
			{Hostname: "us-lax-wg-002", Country: "us", CityCode: "lax", Active: true, IPv4AddrIn: "23.234.72.3"},
		},
	}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	got, err := resolveActiveEntries(bundle, []string{"jp-tyo-wg-001", "nl-ams-wg-001", "us-lax-wg-001"}, 0, list, logger)
	if err != nil {
		t.Fatalf("resolveActiveEntries: %v", err)
	}
	want := []string{"jp-tyo-wg-001", "nl-ams-wg-004", "us-lax-wg-002"}
	if len(got) != len(want) {
		t.Fatalf("len(got) = %d, want %d (%+v)", len(got), len(want), got)
	}
	for i := range want {
		if got[i].ID != want[i] {
			t.Errorf("got[%d] = %q, want %q", i, got[i].ID, want[i])
		}
	}
}

func TestResolveActiveEntriesFallsBackToSameRegion(t *testing.T) {
	bundle := &catalog.Bundle{
		Slots: []catalog.Slot{
			{ID: "nl-ams-wg-001", Country: "nl", City: "nl-ams", Endpoint: "193.32.249.66:51820"},
			{ID: "de-fra-wg-001", Country: "de", City: "de-fra", Endpoint: "185.213.155.73:51820"},
			{ID: "us-lax-wg-001", Country: "us", City: "us-lax", Endpoint: "23.234.72.2:51820"},
		},
	}
	list := &mullvad.List{
		Relays: []mullvad.Relay{
			{Hostname: "de-fra-wg-001", Country: "de", CityCode: "fra", Active: true, IPv4AddrIn: "185.213.155.73"},
			{Hostname: "us-lax-wg-001", Country: "us", CityCode: "lax", Active: true, IPv4AddrIn: "23.234.72.2"},
		},
	}

	got, err := resolveActiveEntries(bundle, []string{"nl-ams-wg-001"}, 0, list, nil)
	if err != nil {
		t.Fatalf("resolveActiveEntries: %v", err)
	}
	if len(got) != 1 || got[0].ID != "de-fra-wg-001" {
		t.Fatalf("got = %+v, want de-fra-wg-001", got)
	}
}

func TestRefreshRelaySlotsWithEntriesReconcilesRetiredEntry(t *testing.T) {
	bundle := &catalog.Bundle{
		Slots: []catalog.Slot{
			{ID: "jp-tyo-wg-001", Country: "jp", City: "jp-tyo", Endpoint: "138.199.21.239:51820"},
			{ID: "nl-ams-wg-001", Country: "nl", City: "nl-ams", Endpoint: "193.32.249.66:51820"},
			{ID: "nl-ams-wg-004", Country: "nl", City: "nl-ams", Endpoint: "193.32.249.69:51820"},
		},
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	p, err := pool.NewWithSpecs(
		pool.SpecsFromExits([]pool.ExitSpec{{
			ID:        "se-sto-wg-socks5-001",
			Country:   "se",
			City:      "se-sto",
			SocksAddr: "se-sto-wg-socks5-001.relays.mullvad.net:1080",
		}}),
		[]catalog.Slot{bundle.Slots[0], bundle.Slots[1]},
		pool.Options{Logger: logger},
	)
	if err != nil {
		t.Fatalf("NewWithSpecs: %v", err)
	}
	t.Cleanup(p.Close)

	_, err = refreshRelaySlotsWithEntries(
		context.Background(),
		p,
		"https://relay-list.invalid",
		"",
		func(context.Context, string) (*mullvad.List, error) {
			return &mullvad.List{
				Relays: []mullvad.Relay{
					{Hostname: "jp-tyo-wg-001", Country: "jp", CityCode: "tyo", SocksName: "jp-tyo-wg-socks5-001.relays.mullvad.net", Active: true, IPv4AddrIn: "138.199.21.239"},
					{Hostname: "nl-ams-wg-004", Country: "nl", CityCode: "ams", SocksName: "nl-ams-wg-socks5-004.relays.mullvad.net", Active: true, IPv4AddrIn: "193.32.249.69"},
				},
			}, nil
		},
		&entryRefreshConfig{
			bundle: bundle,
			slots:  []string{"jp-tyo-wg-001", "nl-ams-wg-001"},
			logger: logger,
		},
	)
	if err != nil {
		t.Fatalf("refreshRelaySlotsWithEntries: %v", err)
	}

	entries := p.Entries()
	if len(entries) != 2 {
		t.Fatalf("len(entries) = %d, want 2", len(entries))
	}
	if entries[0].ID != "jp-tyo-wg-001" || entries[1].ID != "nl-ams-wg-004" {
		t.Fatalf("entries = [%s, %s], want [jp-tyo-wg-001, nl-ams-wg-004]", entries[0].ID, entries[1].ID)
	}
}
