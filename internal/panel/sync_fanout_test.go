package panel

import (
	"context"
	"io"
	"net/http"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/engine"
	"github.com/Sir-MmD/dns-ui/internal/node"
	"github.com/Sir-MmD/dns-ui/internal/pki"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

func fanoutNodes(t *testing.T, handler func(int, http.ResponseWriter, *http.Request)) (*nodeManager, []*remoteNode) {
	t.Helper()
	ca, err := pki.LoadOrCreateCA(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	m := newNodeManager(&Panel{CA: ca})
	var nodes []*remoteNode
	for i := range 12 {
		r := newRemoteNode(int64(i + 2))
		addr := managementServer(t, ca, r.id, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			_, _ = io.Copy(io.Discard, req.Body)
			want := "/v1/config"
			if i%2 == 1 {
				want = "/v1/clients/delta"
			}
			if req.URL.Path != want {
				t.Errorf("node %d: got %s, want %s", i, req.URL.Path, want)
				w.WriteHeader(400)
				return
			}
			handler(i, w, req)
		}))
		r.client = node.NewClient(r.id, addr.IP.String(), addr.Port, ca, nil)
		t.Cleanup(r.client.Close)
		r.cfg = engine.Config{Version: 10, NodeID: r.id}
		if i%2 == 1 {
			r.pushed = 10
		}
		r.reachable, r.authOK = true, true
		r.lastSeen = time.Now()
		r.nextHealth, r.nextPoll = r.lastSeen.Add(time.Hour), r.lastSeen.Add(time.Hour)
		m.remote[r.id] = r
		nodes = append(nodes, r)
	}
	m.queueClientDelta(engine.ClientDelta{Upsert: map[int64]engine.ClientConf{1: {ID: 1}}})
	return m, nodes
}

func waitFanout(t *testing.T, timeout time.Duration, condition func() bool) {
	t.Helper()
	for end := time.Now().Add(timeout); time.Now().Before(end); {
		if condition() {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("sync did not reach expected state within", timeout)
}

func fanoutIdle(nodes []*remoteNode) bool {
	for _, r := range nodes {
		r.mu.Lock()
		busy := r.syncBusy || len(r.syncGate) != 0
		r.mu.Unlock()
		if busy {
			return false
		}
	}
	return true
}

func TestSyncFanoutSlowNodes(t *testing.T) {
	var active, peak, stalled atomic.Int32
	release := make(chan struct{})
	m, nodes := fanoutNodes(t, func(i int, w http.ResponseWriter, req *http.Request) {
		n := active.Add(1)
		defer active.Add(-1)
		for p := peak.Load(); p < n && !peak.CompareAndSwap(p, n); p = peak.Load() {
		}
		if i < 3 {
			stalled.Add(1)
			defer stalled.Add(-1)
			<-req.Context().Done()
			return
		}
		select {
		case <-release:
			writeJSON(w, map[string]bool{"ok": true})
		case <-req.Context().Done():
		}
	})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	start := time.Now()
	for _, r := range nodes {
		// Leave transport timeouts at 30s to exercise the manager's own budget.
		r.settings.ConfigSyncTimeoutMS = 1000
		m.tick(ctx, r, start)
	}
	waitFanout(t, 500*time.Millisecond, func() bool { return stalled.Load() == 3 && active.Load() >= 8 })
	// Hold the first wave long enough for an unbounded scheduler to oversubscribe.
	time.Sleep(50 * time.Millisecond)
	close(release)
	waitFanout(t, 500*time.Millisecond, func() bool { return fanoutIdle(nodes[3:]) })
	healthy := time.Since(start)
	for _, r := range nodes[3:] {
		r.mu.Lock()
		if r.pushedClients != 1 || r.syncErr != "" {
			t.Errorf("node %d revision %d, error %q", r.id, r.pushedClients, r.syncErr)
		}
		r.mu.Unlock()
	}
	t.Logf("nine healthy nodes in %s, peak %d, still stalled %d", healthy, peak.Load(), stalled.Load())
	if peak.Load() > 8 || stalled.Load() != 3 {
		t.Fatalf("peak %d, still stalled %d", peak.Load(), stalled.Load())
	}
	waitFanout(t, 1500*time.Millisecond, func() bool { return fanoutIdle(nodes) && active.Load() == 0 })
	t.Logf("all syncs drained in %s", time.Since(start))
	for _, r := range nodes[:3] {
		if r.syncErr != "request timed out" || r.syncRetryCount != 1 || r.pushedClients != 0 {
			t.Errorf("node %d timeout state: %q, retries %d, revision %d", r.id, r.syncErr, r.syncRetryCount, r.pushedClients)
		}
	}
}

func TestSyncFanoutCancellation(t *testing.T) {
	var started, active atomic.Int32
	m, nodes := fanoutNodes(t, func(_ int, _ http.ResponseWriter, req *http.Request) {
		active.Add(1)
		defer active.Add(-1)
		started.Add(1)
		<-req.Context().Done()
	})
	const limit = 4
	m.syncSlots = make(chan struct{}, limit)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	for _, r := range nodes {
		m.tick(ctx, r, time.Now())
		m.tick(ctx, r, time.Now())
	}
	waitFanout(t, time.Second, func() bool { return started.Load() >= limit })
	m.syncMu.Lock()
	workers, queued := m.syncWorkers, len(m.syncQueue)
	m.syncMu.Unlock()
	if workers != limit || queued != len(nodes)-limit {
		t.Fatalf("duplicate ticks left %d workers and %d pending jobs", workers, queued)
	}
	start := time.Now()
	cancel()
	done := make(chan struct{})
	go func() {
		m.stopConfigSync()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("workers did not exit after cancellation")
	}
	if m.syncWorkers != 0 || len(m.syncQueue) != 0 || len(m.syncSlots) != 0 {
		t.Fatal("shutdown left workers, queued jobs or occupied sync slots")
	}
	waitFanout(t, time.Second, func() bool { return fanoutIdle(nodes) && active.Load() == 0 })
	t.Logf("cancellation drained in %s", time.Since(start))
	if started.Load() != limit {
		t.Errorf("started %d requests, want %d", started.Load(), limit)
	}
	for _, r := range nodes {
		if r.syncRetryCount != 0 || r.syncErr != "" || !r.needsSync() {
			t.Errorf("node %d cancellation changed pending state: %q, retries %d", r.id, r.syncErr, r.syncRetryCount)
		}
	}
}

// A blocked build must not accumulate one waiting timer callback per window.
func TestClientSyncCoalescesDuringBuild(t *testing.T) {
	p := &Panel{DB: store.OpenTestDB(t), Engine: engine.New(engine.Options{})}
	defer p.Engine.Close()
	defer p.stopPortalClientSync()
	// These two entries are absent from the database. Both batches must remove them.
	p.clientIPIdx.ReplaceAll([]*store.Client{
		{ID: 1, IPs: []string{"192.0.2.1"}},
		{ID: 2, IPs: []string{"192.0.2.2"}},
	})
	pending := func(id int64) bool {
		p.portalSyncMu.Lock()
		defer p.portalSyncMu.Unlock()
		return p.portalSyncIDs[id]
	}
	func() {
		p.buildMu.Lock()
		defer p.buildMu.Unlock()
		p.queuePortalClientSync(1)
		waitFanout(t, time.Second, func() bool { return !pending(1) })
		p.queuePortalClientSync(2)
		time.Sleep(3 * portalSyncCoalesce)
		if !pending(2) {
			t.Error("second flush started while first waited for buildMu")
		}
	}()
	waitFanout(t, time.Second, func() bool {
		a, _ := p.clientIPIdx.LookupConflict(netip.MustParseAddr("192.0.2.1"), 0)
		b, _ := p.clientIPIdx.LookupConflict(netip.MustParseAddr("192.0.2.2"), 0)
		return a == 0 && b == 0
	})
}
