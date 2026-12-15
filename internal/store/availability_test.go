package store

import (
	"testing"
	"time"
)

func TestNodeAvailabilityWindows(t *testing.T) {
	db := OpenTestDB(t)
	ctx := t.Context()
	at := time.Date(2026, 12, 15, 13, 30, 0, 0, time.UTC)
	edge := &Node{Name: "edge", Enabled: true, Joined: true}
	local := &Node{Name: "panel", Local: true, Enabled: true}
	disabled := &Node{Name: "disabled", Joined: true}
	pending := &Node{Name: "pending", Enabled: true}
	for _, n := range []*Node{edge, local, disabled, pending} {
		if err := db.SaveNode(n); err != nil {
			t.Fatal(err)
		}
	}
	for _, sample := range []struct {
		age time.Duration
		up  bool
	}{
		{30 * 24 * time.Hour, true}, // outside all windows
		{7 * 24 * time.Hour, false}, // 30d only
		{24 * time.Hour, true},      // 7d and 30d
		{2 * time.Minute, true},     // gap at -1 minute
		{0, false},
		{-time.Second, true}, // duplicate minute after restart
	} {
		if err := db.RecordAvailability(ctx, at.Add(-sample.age), map[int64]bool{
			edge.ID: sample.up, local.ID: true, pending.ID: true, disabled.ID: false, 9999: true,
		}); err != nil {
			t.Fatal(err)
		}
	}
	history, err := db.NodeAvailability(ctx, at)
	if err != nil {
		t.Fatal(err)
	}
	if len(history) != 2 || history[local.ID]["30d"].Percent != 100 {
		t.Fatalf("unexpected nodes or local availability: %+v", history)
	}
	for name, want := range (NodeAvailability{
		"24h": {Percent: 50, Samples: 2, Expected: 1440},
		"7d":  {Percent: 200.0 / 3, Samples: 3, Expected: 10080},
		"30d": {Percent: 50, Samples: 4, Expected: 43200},
	}) {
		if got := history[edge.ID][name]; got != want {
			t.Fatalf("%s window: got %+v, want %+v", name, got, want)
		}
	}
	var rows int
	if err := db.Pool.QueryRow(ctx, "SELECT count(*) FROM node_availability").Scan(&rows); err != nil || rows != 8 {
		t.Fatalf("retention: rows=%d err=%v", rows, err)
	}
	later, err := db.NodeAvailability(ctx, at.Add(24*time.Hour))
	if err != nil || later[edge.ID]["24h"].Samples != 0 || later[edge.ID]["7d"].Samples != 3 {
		t.Fatalf("unobserved day: %+v err=%v", later, err)
	}
	if err := db.RecordAvailability(ctx, at.Add(30*24*time.Hour), nil); err != nil {
		t.Fatal(err)
	}
	if err := db.Pool.QueryRow(ctx, "SELECT count(*) FROM node_availability").Scan(&rows); err != nil || rows != 0 {
		t.Fatalf("retention without active nodes: rows=%d err=%v", rows, err)
	}
}
