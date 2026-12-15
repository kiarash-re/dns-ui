package panel

import (
	"testing"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/engine"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

func TestRemoteConfigOnlyChangesAffectedNodes(t *testing.T) {
	p := &Panel{}
	m := newNodeManager(p)
	p.nodes = m
	dns := &store.Node{ID: 2, Enabled: true, Joined: true, DNS: true}
	edge := &store.Node{ID: 3, Enabled: true, Joined: true, L7: true}
	setDNS := func(version int64, up bool) int64 {
		return m.setConfig(dns, engine.Config{Version: version, NodeID: dns.ID,
			DNS: &engine.DNSConfig{Targets: []engine.DNSTarget{{NodeID: edge.ID, Up: up}}}})
	}
	setEdge := func(version int64) int64 {
		return m.setConfig(edge, engine.Config{Version: version, NodeID: edge.ID, L7: true})
	}
	setDNS(10, true)
	setEdge(10)
	r := m.get(edge.ID)
	r.seenOnce, r.reachable, r.apiResponsive, r.authOK = true, true, true, true
	r.lastSeen, r.lastPollOK = time.Now(), time.Now()
	r.configApplied(r.cfg)
	r.hello.Config = 10
	if setDNS(20, false) != 20 || setEdge(20) != 10 || setDNS(30, false) != 20 || r.needsSync() {
		t.Fatal("only the DNS target list should change when the edge becomes unavailable")
	}
	p.cfgVer.Store(30)
	review := DiscoveryReviewResult{Nodes: []PolicyNodeStatus{p.remoteNodeReconcileStatus(edge, 10, "10")}}
	snap := store.ReviewSnapshot{Nodes: []*store.Node{edge}}
	if !p.confirmedReview(snap, &review) || review.Nodes[0].AppliedVersion != "10" {
		t.Fatalf("unchanged generation not acknowledged: %+v", review.Nodes)
	}
	m.setConfig(edge, engine.Config{Version: 40, NodeID: edge.ID, L7: true, Whitelist: true})
	if !r.needsSync() || p.confirmedReview(snap, &review) {
		t.Fatal("accepted obsolete acknowledgement after policy change")
	}
}

func TestRemoteConfigPreservesQueuedDeltasAndRetry(t *testing.T) {
	m := newNodeManager(&Panel{})
	a, b := &store.Node{ID: 2}, &store.Node{ID: 3}
	m.setConfig(a, engine.Config{Version: 10, NodeID: a.ID})
	m.setConfig(b, engine.Config{Version: 10, NodeID: b.ID})
	client := engine.ClientConf{ID: 1, Name: "one"}
	m.queueClientDelta(engine.ClientDelta{Version: 10, Revision: 1, Upsert: map[int64]engine.ClientConf{1: client}})
	r := m.get(a.ID)
	retry := time.Now().Add(time.Minute)
	r.nextSyncRetryAt, r.syncRetryCount = retry, 2
	cfg := engine.Config{Version: 20, NodeID: a.ID, Clients: []engine.ClientConf{client}}
	if m.setConfig(a, cfg) != 10 || r.nextSyncRetryAt != retry || r.syncRetryCount != 2 || r.clientDelta.Revision != 1 {
		t.Fatal("no-op rebuild discarded pending delta or backoff")
	}
	cfg.NodeID, cfg.L7 = b.ID, true
	m.setConfig(b, cfg)
	// Local rebuild reset the client revision. The two remotes now have
	// different versions and client revisions, but need the same deletion.
	m.queueClientDelta(engine.ClientDelta{Version: 20, Revision: 1, Remove: map[int64]bool{1: true}})
	for _, tc := range []struct{ id, version, revision int64 }{{a.ID, 10, 2}, {b.ID, 20, 1}} {
		r := m.get(tc.id)
		d := r.clientDelta
		if d.Version != tc.version || d.BaseRevision != 0 || d.Revision != tc.revision || !d.Remove[1] ||
			len(r.cfg.Clients) != 0 || r.cfg.ClientRevision != tc.revision {
			t.Fatalf("node %d lost client deletion: %+v", tc.id, d)
		}
	}
}
