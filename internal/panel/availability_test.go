package panel

import (
	"maps"
	"testing"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/store"
)

func TestAvailabilitySamples(t *testing.T) {
	p := &Panel{}
	p.nodes = newNodeManager(p)
	nodes := []*store.Node{
		{ID: 1, Enabled: true, Local: true},
		{ID: 2, Enabled: true, Joined: true, Drain: true},
		{ID: 3, Enabled: true, Joined: true},
		{ID: 4, Enabled: true, Joined: true},
		{ID: 5, Enabled: true},
		{ID: 6, Joined: true},
		{ID: 7, Enabled: true, Joined: true},
	}
	for _, id := range []int64{2, 3, 4, 7} {
		r := newRemoteNode(id)
		p.nodes.remote[id] = r
		if id == 4 {
			continue // still connecting
		}
		r.lastSeen, r.seenOnce = time.Now(), true
		r.reachable, r.apiResponsive, r.authOK = true, true, true
		switch id {
		case 2:
			r.syncErr = "sync failed"
		case 3:
			r.lastSeen = time.Now().Add(-time.Hour)
		case 7:
			r.authOK, r.authFailed = false, true
		}
	}
	want := map[int64]bool{1: true, 2: true, 3: false, 7: false}
	if got := p.availabilitySamples(nodes); !maps.Equal(got, want) {
		t.Fatalf("samples=%v, want %v", got, want)
	}
}

func TestAvailabilityRestartAndNodeView(t *testing.T) {
	db := store.OpenTestDB(t)
	n := &store.Node{Name: "edge", Enabled: true, Joined: true}
	if err := db.SaveNode(n); err != nil {
		t.Fatal(err)
	}
	p := &Panel{DB: db}
	p.nodes = newNodeManager(p)
	if err := p.refreshAvailability(t.Context(), true); err != nil {
		t.Fatal(err)
	}
	// The panel should restore the previous observation immediately on
	// startup without treating the reconnect interval as another failure.
	restarted := &Panel{DB: db}
	if err := restarted.refreshAvailability(t.Context(), false); err != nil {
		t.Fatal(err)
	}
	w := &webServer{p: restarted}
	out, err := w.mcpNodes()
	if err != nil || len(out) != 1 {
		t.Fatalf("mcp nodes: %+v err=%v", out, err)
	}
	if got := out[0].Availability["24h"]; got.Samples != 1 || got.Expected != 1440 || got.Percent != 0 {
		t.Fatalf("restored availability: %+v", got)
	}
	restarted.availability.Store(&availabilitySnapshot{at: time.Now().Add(-3 * time.Minute), nodes: restarted.availability.Load().nodes})
	if got := w.nodeView(n, nil, nil, nil).Availability; got != nil {
		t.Fatalf("served stale history: %+v", got)
	}
}
