package panel

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/mcp"
	"github.com/Sir-MmD/dns-ui/internal/node"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

func qualityBatch(source, edge int64, values ...int64) []packetwayHealthObservation {
	result := node.EdgeProbeResult{Sent: len(values), SamplesMS: values}
	for _, v := range values {
		if v >= 0 {
			result.Received++
		}
	}
	return edgeLinkSamples(monitorPath{Source: source, Target: edge}, result, 7, time.Now().UTC())
}

func TestEdgeQualityMeasurement(t *testing.T) {
	cfg := defaultEdgeQuality()
	if !cfg.valid() || cfg.Mode != "off" {
		t.Fatal(cfg)
	}
	for _, tc := range []struct {
		values            []int64
		p95, jitter, loss float64
		bad               int
	}{
		{[]int64{95, 727, 100}, 727, 627, 0, 1},
		{[]int64{40, 42, 41}, 42, 1, 0, 0},
		{[]int64{-1, 41, 40}, 41, 1, 100.0 / 3, 1},
		{[]int64{-1, -1, -1}, 0, 0, 100, 1},
		{[]int64{50, 55, 205}, 205, 150, 0, 1},
		{[]int64{400, 400, 400}, 400, 0, 0, 1},
	} {
		got := measureQuality(cfg, edgeQualityMetric{}, qualityBatch(1, 2, tc.values...), 100)
		if got.P95 != tc.p95 || got.Jitter != tc.jitter || math.Abs(got.Error-tc.loss) > 1e-6 || got.Bad != tc.bad || got.State != "watch" {
			t.Fatalf("%v: %+v", tc.values, got)
		}
	}
}

func TestEdgeQualityStreaks(t *testing.T) {
	cfg := defaultEdgeQuality()
	bad := qualityBatch(1, 2, 95, 120, 727)
	good := qualityBatch(1, 2, 76, 80, 74)
	neutral := qualityBatch(1, 2, 350, 350, 350)
	var m edgeQualityMetric
	step := func(batch []packetwayHealthObservation, want string) {
		t.Helper()
		m = measureQuality(cfg, m, batch, 100)
		if m.State != want {
			t.Fatalf("want %s, got %+v", want, m)
		}
	}
	step(bad, "watch")
	step(bad, "watch")
	step(neutral, "watch")
	step(bad, "watch")
	step(good, "watch")
	step(bad, "watch")
	step(bad, "watch")
	step(bad, "degraded")
	step(good, "degraded")
	step(good, "degraded")
	step(neutral, "degraded")
	for range cfg.GoodWindows - 1 {
		step(good, "degraded")
	}
	step(good, "healthy")
	step(bad, "watch")
	step(bad, "watch")
	step(bad[:1], "unknown")
	step(bad, "watch")
	if m.Bad != 1 {
		t.Fatal("sparse batch did not reset streak")
	}
}

func TestEdgeQualitySampleFences(t *testing.T) {
	start := time.Now().Add(-time.Second)
	rows := qualityBatch(1, 2, 95, 120, 727)
	now := time.Now()
	for _, invalidate := range []func(*packetwayHealthObservation){
		func(o *packetwayHealthObservation) { o.ObservedAt = start.Add(-time.Second) },
		func(o *packetwayHealthObservation) { o.ObservedAt = now.Add(time.Minute) },
		func(o *packetwayHealthObservation) { o.ExpiresAt = now },
		func(o *packetwayHealthObservation) { o.PolicyRevision = "8" },
		func(o *packetwayHealthObservation) { o.Outcome = "unknown" },
		func(o *packetwayHealthObservation) { o.VantageID = "other" },
		func(o *packetwayHealthObservation) { o.LatencyMS = math.NaN() },
		func(o *packetwayHealthObservation) { o.Protocol = "https" },
	} {
		bad := rows[0]
		invalidate(&bad)
		rows = append(rows, bad)
	}
	rows = append(rows, rows[0])
	got := qualitySamples(rows, start, now, 7)
	if len(got) != 1 || len(got[monitorKeyPair{1, 2}]) != 3 {
		t.Fatalf("accepted stale, wrong revision or duplicate sample %+v", got)
	}
}

func TestEdgeQualityDecision(t *testing.T) {
	cfg := defaultEdgeQuality()
	r := resolverQuality{Preferred: 1, Edges: []edgeQualityMetric{
		{ID: 1, State: "degraded", Bad: 3, Eligible: true},
		{ID: 2, State: "healthy", P95: 42, Eligible: true},
		{ID: 3, State: "healthy", P95: 10, Eligible: false},
		{ID: 4, State: "healthy", P95: 45, Eligible: true},
		{ID: 5, State: "offline", P95: 5},
	}}
	check := func(now int64, want int64, why string) {
		t.Helper()
		x := r
		x.decide(cfg, now, true)
		if x.Proposed != want || x.Reason != why {
			t.Fatalf("want %s to %d got %+v", why, want, x)
		}
	}
	check(1000, 2, "failover")
	r.Edges[1].Eligible = false
	check(1000, 4, "failover")
	r.Edges[3].State = "unknown"
	check(1000, 0, "no_healthy_alternative")
	r.Preferred, r.Original, r.CooldownUntil = 2, 1, 1600
	r.Edges[0].State = "healthy"
	r.Edges[0].Good = cfg.GoodWindows
	r.Edges[0].goodSince = 1100
	check(1599, 0, "cooldown")
	check(1600, 0, "recovering")
	check(1999, 0, "recovering")
	check(2000, 1, "failback")
	r.Edges[0].Good = 1
	check(2000, 0, "recovering")
	r.Edges[1].State = "offline"
	check(2000, 0, "offline")
}

func TestEdgeQualityAPIAndMCP(t *testing.T) {
	p, _ := openTestPanel(t)
	save := func(body string, want int) {
		t.Helper()
		w := httptest.NewRecorder()
		p.packetwayEdgeQuality(w, httptest.NewRequest("PUT", "/", strings.NewReader(body)))
		if w.Code != want {
			t.Fatalf("expected %d, got %d: %s", want, w.Code, w.Body.String())
		}
	}
	got, err := p.edgeQualityView()
	if err != nil || got.Config.Mode != "off" || got.Revision != "0" {
		t.Fatal(got, err)
	}
	config := got.Config
	config.Mode = "observe"
	body, _ := json.Marshal(map[string]any{"revision": "0", "config": config})
	save("{}", 400)
	save(string(body)+"{}", 400)
	save(strings.Replace(string(body), "observe", "invalid", 1), 400)
	save(strings.Replace(string(body), `"min_samples":2`, `"min_samples":4`, 1), 400)
	save(string(body), 200)
	save(string(body), 409)
	for _, role := range []string{"superadmin", "admin"} {
		srv := mcp.NewServer("dns-ui", "test", nil)
		newWebServer(p).registerMCPTools(srv, &store.Admin{Role: role})
		resp := srv.Handle(t.Context(), &mcp.Request{JSONRPC: "2.0", ID: json.RawMessage("1"), Method: "tools/list"}, true)
		data, _ := json.Marshal(resp.Result)
		if resp.Error != nil || bytes.Contains(data, []byte(`"get_edge_quality"`)) != (role == "superadmin") {
			t.Fatalf("bad edge quality access for %q: %v", role, resp.Error)
		}
	}
}

func TestEdgeQualityAutoAndObserve(t *testing.T) {
	p, _ := openTestPanel(t)
	p.pathVersion.Store(7)
	p.nodes = &nodeManager{p: p, remote: map[int64]*remoteNode{}}
	de := &store.Node{Name: "de-02", Addr: "192.0.2.1", L7: true}
	tr := &store.Node{Name: "gcore-tr-01", Addr: "192.0.2.2", L7: true}
	dns := &store.Node{Name: "dns-miz-01", Addr: "192.0.2.3", DNS: true}
	for _, n := range []*store.Node{de, tr, dns} {
		n.Enabled, n.Joined = true, true
		if n == dns {
			n.PreferredEdgeID = de.ID
		}
		if err := p.DB.SaveNode(n); err != nil {
			t.Fatal(err)
		}
		r := newRemoteNode(n.ID)
		r.authOK, r.reachable, r.lastSeen = true, true, time.Now()
		r.cfg.Version, r.pushed, r.hello.Config = 7, 7, 7
		p.nodes.remote[n.ID] = r
	}
	g := &store.Group{Name: "games", Enabled: true, Layer: "L7", NodeID: de.ID, AllNodes: true}
	if err := p.DB.SaveGroup(g); err != nil {
		t.Fatal(err)
	}
	monitor := monitorSettings{Enabled: true, Revision: 8, Paths: []monitorPath{{Source: dns.ID, Target: de.ID}, {Source: dns.ID, Target: tr.ID}}}
	if err := p.DB.PutJSON(monitorKey, monitor); err != nil {
		t.Fatal(err)
	}
	var notifications atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var msg struct{ Text string }
		if json.NewDecoder(r.Body).Decode(&msg) != nil || !strings.Contains(msg.Text, "de-02 → gcore-tr-01") || !strings.Contains(msg.Text, "p95 727 → 42 ms") || !strings.Contains(msg.Text, "policy reconciliation failed") {
			t.Errorf("wrong message %q", msg.Text)
		}
		notifications.Add(1)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()
	p.telegramAPIBase = srv.URL
	if err := p.DB.PutJSON(config.KeyTelegram, config.Telegram{Enabled: true, Token: "123:test", ChatID: "123"}); err != nil {
		t.Fatal(err)
	}
	var probes, rebuilds int
	p.rebuildFn = func() (PolicyReconcileReport, error) {
		rebuilds++
		return PolicyReconcileReport{Nodes: []PolicyNodeStatus{{NodeID: dns.ID, Status: "failed"}}}, nil
	}
	refresh := func(i int) {
		t.Helper()
		err := p.refreshEdgeQuality(t.Context(), time.Unix(int64(60*(100+i)), 0), func(context.Context) []packetwayHealthObservation {
			probes++
			return append(qualityBatch(dns.ID, de.ID, 95, 120, 727), qualityBatch(dns.ID, tr.ID, 40, 41, 42)...)
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	refresh(0)
	if probes != 0 {
		t.Fatal("default settings initiated probes")
	}
	cfg := defaultEdgeQuality()
	cfg.Mode = "observe"
	if err := p.DB.PutJSON(store.EdgeQualitySetting, cfg); err != nil {
		t.Fatal(err)
	}
	refresh(1)
	refresh(1)
	refresh(2)
	refresh(4)
	refresh(5)
	if probes != 4 || p.edgeQuality.Load().Resolvers[0].Proposed != 0 {
		t.Fatal("duplicate or gap counted")
	}
	refresh(6)
	r := p.edgeQuality.Load().Resolvers[0]
	if r.Proposed != tr.ID || r.Preferred != de.ID || notifications.Load() != 0 || rebuilds != 0 {
		t.Fatalf("observe mode %+v", r)
	}
	cfg.Mode = "auto"
	if err := p.DB.PutJSON(store.EdgeQualitySetting, cfg); err != nil {
		t.Fatal(err)
	}
	var readers sync.WaitGroup
	for range 4 {
		readers.Go(func() {
			for range 10 {
				view, err := p.edgeQualityView()
				if err != nil {
					t.Error(err)
					return
				}
				if _, err := json.Marshal(view); err != nil {
					t.Error(err)
				}
			}
		})
	}
	defer readers.Wait()
	refresh(7)
	refresh(8)
	if rebuilds != 0 {
		t.Fatal("mode transition reused evidence")
	}
	refresh(9)
	readers.Wait()
	r = p.edgeQuality.Load().Resolvers[0]
	if r.Preferred != tr.ID || r.Original != de.ID || r.Reason != "reconcile_failed" || notifications.Load() != 1 || rebuilds != 1 {
		t.Fatalf("switch %+v notifications %d rebuilds %d", r, notifications.Load(), rebuilds)
	}
	n, err := p.DB.Node(dns.ID)
	if err != nil || n.PreferredEdgeID != tr.ID {
		t.Fatal(n, err)
	}
	var audits int
	if err := p.DB.Pool.QueryRow(t.Context(), "SELECT count(*) FROM audit WHERE event='edge_quality_switch'").Scan(&audits); err != nil || audits != 1 {
		t.Fatal(audits, err)
	}
	p.edgeQuality.Store(nil)
	refresh(10)
	r = p.edgeQuality.Load().Resolvers[0]
	if r.Original != de.ID || r.Reason != "cooldown" {
		t.Fatalf("restart lost ownership %+v", r)
	}
	// Simulate a manual edit between selection and commit. Both ownership and
	// audit must roll back with the stale preference write.
	s, err := p.snapshot()
	if err != nil {
		t.Fatal(err)
	}
	states := map[int64]store.EdgeQualityState{}
	rev, err := p.DB.GetVersionedJSON(store.EdgeQualityStateKey, &states)
	if err != nil {
		t.Fatal(err)
	}
	change := store.EdgeQualityChange{Resolver: n, From: tr, To: de, Details: "stale"}
	dns.PreferredEdgeID = 0
	if err := p.DB.SaveNode(dns); err != nil {
		t.Fatal(err)
	}
	err = p.DB.CommitEdgeQuality(t.Context(), p.edgeQuality.Load().Revision, rev, 8, s.groups, map[int64]store.EdgeQualityState{}, []store.EdgeQualityChange{change})
	if !errors.Is(err, store.ErrSettingConflict) {
		t.Fatalf("manual edit lost: %v", err)
	}
	if stateRev, err := p.DB.GetVersionedJSON(store.EdgeQualityStateKey, &states); err != nil || stateRev != rev {
		t.Fatal("state was partially committed", err)
	}
	refresh(11)
	if r := p.edgeQuality.Load().Resolvers[0]; r.Original != 0 || r.Reason != "no_preference" {
		t.Fatalf("manual edit not respected %+v", r)
	}
}

func TestEdgeQualityRollingWindowAndEligibility(t *testing.T) {
	cfg := defaultEdgeQuality()
	bad := qualityBatch(1, 2, -1, 120, 727)
	good := qualityBatch(1, 2, 40, 41, 42)
	m := measureQuality(cfg, edgeQualityMetric{}, bad, 100)
	for range 2 {
		m = measureQuality(cfg, m, good, 160)
	}
	if m.Samples != 9 || m.P95 != 727 || m.Bad != 0 || m.Good != 2 || m.State == "degraded" {
		t.Fatalf("one spike counted repeatedly: %+v", m)
	}
	m = measureQuality(cfg, m, good, 300)
	if m.Samples != 9 || m.P95 != 42 || m.Error != 0 || m.State != "healthy" {
		t.Fatalf("spike did not age out: %+v", m)
	}
	m = measureQuality(cfg, m, nil, 360)
	m = measureQuality(cfg, m, good, 420)
	if m.Samples != 3 || m.Good != 1 {
		t.Fatalf("gap retained old evidence: %+v", m)
	}
	p := &Panel{nodes: &nodeManager{}}
	dns := &store.Node{ID: 1, PreferredEdgeID: 2}
	nodes := map[int64]*store.Node{
		2: {ID: 2, Local: true, Addr: "192.0.2.2", L7: true, Enabled: true},
		3: {ID: 3, Local: true, Addr: "192.0.2.3", L7: true, Enabled: true},
		4: {ID: 4, Local: true, Addr: "192.0.2.4", L7: true, Enabled: true, Drain: true},
		5: {ID: 5, Local: true, Addr: "192.0.2.5", L7: true, Enabled: true},
	}
	all := []int64{2, 3, 4, 5}
	s := &snapshot{groups: []*store.Group{
		{ID: 10, Enabled: true, Layer: "L7", AllNodes: true},
		{ID: 11, Enabled: true, Layer: "L7", NodeIDs: []int64{2, 4, 5}},
		{ID: 12, Enabled: true, Layer: "L4", NodeID: 2},
	}}
	targets := p.qualityTargets(s, dns, 0, nodes, all, time.Now())
	if targets[3] || targets[4] || !targets[5] {
		t.Fatalf("bad group coverage or drain %+v", targets)
	}
	dns.EdgeOverrides = map[int64]int64{11: 2}
	targets = p.qualityTargets(s, dns, 0, nodes, all, time.Now())
	if !targets[3] || targets[4] || !targets[5] || dns.EdgeOverrides[11] != 2 {
		t.Fatalf("group override affected by global move %+v", targets)
	}
	s.groups = append(s.groups, &store.Group{ID: 13, Enabled: true, Layer: "L7", NodeID: 3})
	dns.PreferredEdgeID = 3
	if !p.qualityTargets(s, dns, 2, nodes, all, time.Now())[2] {
		t.Fatal("standby-only group prevented restoring the original preference")
	}
	s.monitoring = monitorSettings{Enabled: true, Revision: 1}
	p.monitor.revision = 1
	p.monitor.paths = map[monitorKeyPair]monitorResult{{1, 2}: {Excluded: true, At: time.Now()}}
	if p.qualityTargets(s, dns, 2, nodes, all, time.Now())[2] {
		t.Fatal("failback ignored a fresh exclusion")
	}
}

func TestEdgeQualityDelivery(t *testing.T) {
	report := PolicyReconcileReport{Partial: true}
	var changes []store.EdgeQualityChange
	for i, status := range []string{"applied", "queued", "offline", "failed", ""} {
		id := int64(i + 1)
		changes = append(changes, store.EdgeQualityChange{Resolver: &store.Node{ID: id}})
		if status != "" {
			report.Nodes = append(report.Nodes, PolicyNodeStatus{NodeID: id, Status: status})
		}
	}
	got := qualityDelivery(report, changes, nil)
	if got[1] != "" || got[2] != "delivery_pending" || got[3] != "reconcile_failed" || got[4] != "reconcile_failed" || got[5] != "delivery_pending" {
		t.Fatal(got)
	}
	if got := qualityDelivery(report, changes, errors.New("rebuild failed")); got[1] != "reconcile_failed" {
		t.Fatal(got)
	}
}
