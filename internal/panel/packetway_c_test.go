package panel

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/engine"
	"github.com/Sir-MmD/dns-ui/internal/node"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

func TestPacketWayStandbyStorageAndCutover(t *testing.T) {
	p, _ := openTestPanel(t)
	now := time.Now().UTC().Truncate(time.Second)
	nodes := map[int64]*store.Node{}
	p.nodes = &nodeManager{p: p, remote: map[int64]*remoteNode{}}
	a := &store.Node{Name: "one", Addr: "192.0.2.1", Enabled: true, L4: true, Joined: true}
	b := &store.Node{Name: "two", Addr: "192.0.2.2", Enabled: true, L4: true, Joined: true}
	for _, n := range []*store.Node{a, b} {
		if err := p.DB.SaveNode(n); err != nil {
			t.Fatal(err)
		}
		nodes[n.ID] = n
		p.nodes.remote[n.ID] = &remoteNode{id: n.ID, authOK: true, lastSeen: now}
	}
	ports := []store.Port{{Proto: "tcp", From: 5223}, {Proto: "udp", From: 3074, To: 3075}}
	g := &store.Group{Name: "games", Enabled: true, Domains: []string{"game.test"}, Layer: "L4", NodeID: a.ID, PoolIP: a.Addr, Ports: ports, StandbyNodeID: b.ID, StandbyPoolIP: b.Addr, StandbyPorts: ports}
	if err := p.validateGroup(g); err == nil || !strings.Contains(err.Error(), "capability") {
		t.Fatalf("old node accepted: %v", err)
	}
	for _, r := range p.nodes.remote {
		r.hello.L4Standby = true
	}
	if err := p.validateGroup(g); err != nil {
		t.Fatal(err)
	}
	if err := p.DB.SaveGroup(g); err != nil {
		t.Fatal(err)
	}
	g, err := p.DB.Group(g.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.DB.DeleteNode(b.ID); err == nil {
		t.Fatal("deleted standby")
	}
	for _, port := range ports {
		check, err := p.check(&store.Group{NodeID: b.ID, PoolAuto: true, Ports: []store.Port{port}})
		if err != nil || check.OK || !strings.Contains(check.Error, "collision") {
			t.Fatalf("exhausted pool %+v %v", check, err)
		}
	}
	snap, err := p.exportSnapshot(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	dst, _ := openTestPanel(t)
	if err := dst.importSnapshot(t.Context(), snap); err != nil {
		t.Fatal(err)
	}
	got, err := dst.DB.Group(g.ID)
	if err != nil || !reflect.DeepEqual(g, got) {
		t.Fatalf("restore %+v %v", got, err)
	}
	rev := standbyRevision(g)
	var rows []HealthObservationV1
	for _, v := range []string{"a", "b"} {
		var h HealthObservationV1
		raw := fmt.Sprintf(`{"schema_version":1,"observed_at":%q,"expires_at":%q,"vantage_id":%q,"resolver_id":3,"group_id":%d,"edge_id":%d,"hostname":"game.test","protocol":"tcp","stage":"l4","outcome":"fail","latency_ms":2,"synthetic":true,"policy_revision":"%d"}`, now.Format(time.RFC3339), now.Add(time.Hour).Format(time.RFC3339), v, g.ID, g.NodeID, rev)
		if err := json.Unmarshal([]byte(raw), &h); err != nil {
			t.Fatal(err)
		}
		rows = append(rows, h)
	}
	RegisterHealthObservationProvider(p, testCHealth{&rows})
	expect := func(panel *Panel, at time.Time, want int64) {
		t.Helper()
		result, err := panel.effectiveL4(g, nodes, at)
		if err != nil || result.NodeID != want || result.PoolIP != nodes[want].Addr {
			t.Fatalf("want %d got %+v err %v", want, result, err)
		}
	}
	for _, target := range []*store.Group{g, standbyGroup(g)} {
		expect(p, now, a.ID)
		r := p.nodes.remote[target.NodeID]
		r.cfg = engine.Config{NodeID: r.id, L4: true, Version: 5, Groups: []engine.GroupConf{{ID: g.ID, Layer: "L4", Pool: target.PoolIP, Ports: target.Ports, Domains: g.Domains}}}
		r.pushed = 5
		r.hello.ConfigStatus = &node.ConfigStatus{Applied: node.ConfigRevision{Version: 5}, Durable: node.ConfigRevision{Version: 5}}
	}
	expect(p, now, b.ID)
	expect(&Panel{DB: p.DB}, now.Add(time.Hour*2), b.ID)
	if err := p.checkStandbyDrain(&store.Group{ID: g.ID}); err == nil {
		t.Fatal("early removal")
	}
	for i := range rows {
		rows[i].Outcome = "pass"
		rows[i].ObservedAt = now.Add(time.Minute).Format(time.RFC3339)
	}
	expect(p, now.Add(time.Minute), b.ID)
	expect(p, now.Add(31*time.Minute), a.ID)
}

func TestPacketWayEncryptedOwnershipAndStatus(t *testing.T) {
	p, _ := openTestPanel(t)
	w := newWebServer(p)
	n := &store.Node{Name: "remote", Enabled: true, DNS: true, L7: true}
	if err := p.DB.SaveNode(n); err != nil {
		t.Fatal(err)
	}
	d := config.DNS{Listeners: []config.Listener{{Proto: "doh", Enabled: true}}, Upstreams: []string{"127.0.0.1:53"}}
	if _, _, err := w.applyDNSSettings(config.DNS{}, d, false); err == nil || !strings.Contains(err.Error(), "remote") {
		t.Fatalf("conflict %v", err)
	}
	d.Listeners[0].Port = 8443
	if err := p.DB.PutJSON(config.KeyDNS, d); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	w.encryptedDNS(rec, httptest.NewRequest("GET", "/api/v1/encrypted-dns", nil))
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "unavailable") || !strings.Contains(rec.Body.String(), "8443") || strings.Contains(rec.Body.String(), "doh_url") {
		t.Fatal(rec.Body.String())
	}
}

type testCHealth struct{ rows *[]HealthObservationV1 }

func (h testCHealth) HealthObservations(context.Context, []string, time.Time) ([]HealthObservationV1, bool, error) {
	return *h.rows, true, nil
}

func TestPacketWayReadyRequiresVerifiedAnswers(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	d := config.DNS{Listeners: []config.Listener{{Proto: "dot", Enabled: true}, {Proto: "doh", Enabled: true}}}
	var rows []HealthObservationV1
	for _, proto := range []string{"doh_get", "doh_post", "dot"} {
		for _, v := range []string{"a", "b"} {
			rows = append(rows, HealthObservationV1{SchemaVersion: 1, ObservedAt: now.Format(time.RFC3339), ExpiresAt: now.Add(time.Minute).Format(time.RFC3339), ResolverID: 5, Hostname: "dns.example.org", VantageID: v, Stage: "tls_answer", Protocol: proto, Outcome: "pass", PolicyRevision: "8", Synthetic: true})
		}
	}
	ready := func(at time.Time) bool { return encryptedReady(5, "dns.example.org", "8", d, rows, at) }
	if !ready(now) || ready(now.Add(time.Minute)) {
		t.Fatal("freshness gate")
	}
	rows[0].PolicyRevision = "7"
	if ready(now) {
		t.Fatal("mixed revision")
	}
	rows[0].PolicyRevision = "8"
	rows[0].Outcome = "fail"
	if ready(now) {
		t.Fatal("failed GET")
	}
}

func TestPacketWayDownloadRankingAndSuppression(t *testing.T) {
	p, _ := openTestPanel(t)
	now := time.Now().UTC().Truncate(time.Minute)
	RegisterDownloadClock(p, func() time.Time { return now })
	report := store.AnalyticsReport{}
	paths := map[string][]string{}
	for i, host := range []string{"small.example.org", "cdn.example.org", "blocked.example.org", "login.example.org", "stale.example.org", "already.example.org"} {
		paths[host] = []string{"/files/app.bin"}
		traffic := int64(30+i*10) << 20
		report.Domains = append(report.Domains, store.AnalyticsDomain{Dest: host, NodeID: 1, GroupID: 9, Bypassed: i == 5, AnalyticsBytes: store.AnalyticsBytes{Down: traffic * 2, Total: traffic * 2}})
		for j := 1; j <= 2; j++ {
			if _, err := p.DB.Pool.Exec(t.Context(), `INSERT INTO roll_domain_traffic(bucket,node_id,group_id,dest,via_xray,up,down,conns) VALUES($1,1,9,$2,true,0,$3,1)`, now.Add(-time.Duration(j)*time.Hour), host, traffic); err != nil {
				t.Fatal(err)
			}
		}
		ev := store.DownloadEvidenceRecord{Domain: host, TargetPath: "/files/app.bin", Status: "verified_direct", DirectOK: true, EdgeOK: true, TLSMatch: true, ContentMatch: true, ObservedAt: now.UnixMilli(), ExpiresAt: now.Add(time.Hour).UnixMilli(), EdgeNodeID: 1}
		if i == 2 {
			ev.Status = "blocked_direct"
		}
		if i == 4 {
			ev.ExpiresAt = now.UnixMilli()
		}
		if err := p.DB.SaveDownloadEvidence(t.Context(), ev); err != nil {
			t.Fatal(err)
		}
	}
	RegisterApprovedDownloadArtifacts(p, paths)
	roi, err := p.buildCostROI(t.Context(), store.AnalyticsFilter{From: now.Add(-3 * time.Hour), To: now}, report, nil)
	if err != nil {
		t.Fatal(err)
	}
	cs := roi.BypassCandidates
	if len(cs) != 5 || cs[0].Dest != "cdn.example.org" || !cs[0].Eligible || !cs[1].Eligible || roi.ForecastSavings != nil || roi.CostProviderStatus != "unavailable" {
		t.Fatalf("ROI %+v", roi)
	}
	for _, c := range cs[2:] {
		if c.Eligible || c.SuppressionReason == "" {
			t.Fatalf("unsafe recommendation %+v", c)
		}
	}
}

func TestPacketWayPanelRetainsDoHOnFailure(t *testing.T) {
	p, _ := openTestPanel(t)
	w := newWebServer(p)
	w.tls = true
	main, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	w.lns = []net.Listener{main}
	w.srvs = []*http.Server{{}}
	defer w.stop()
	gen := config.General{Port: main.Addr().(*net.TCPAddr).Port, ListenIP: "127.0.0.1"}
	d := config.DNS{PanelDNS: true, Listeners: []config.Listener{{Proto: "doh", Enabled: true, Path: "/dns-query", IP: "127.0.0.1"}}}
	commit := func() error { return nil }
	if err := w.configureDoHLocked(gen, d, commit); err != nil {
		t.Fatal(err)
	}
	old := w.sharedDoH.Load()
	occupied, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	d.Listeners[0].Port = occupied.Addr().(*net.TCPAddr).Port
	if err := w.configureDoHLocked(gen, d, func() error { t.Fatal("persisted occupied port"); return nil }); err == nil {
		t.Fatal("bind succeeded")
	}
	if w.sharedDoH.Load() != old || old == nil {
		t.Fatal("lost original DoH handler")
	}
	d.Listeners[0].Port = 0
	d.Listeners[0].Path = "/v2"
	if err := w.configureDoHLocked(gen, d, func() error { return fmt.Errorf("save failed") }); err == nil || w.sharedDoH.Load() != old {
		t.Fatal("failed save changed handler")
	}
	if err := w.configureDoHLocked(gen, d, commit); err != nil || w.sharedDoH.Load() == old {
		t.Fatal("path-only reload failed", err)
	}
}

func TestPacketWayHealthEventReconcilesStandby(t *testing.T) {
	p, _ := openTestPanel(t)
	for _, name := range []string{"a", "b"} {
		if err := p.DB.SaveNode(&store.Node{Name: name, Enabled: true, L4: true}); err != nil {
			t.Fatal(err)
		}
	}
	nodes, err := p.DB.Nodes()
	if err != nil {
		t.Fatal(err)
	}
	if err := p.DB.SaveGroup(&store.Group{Name: "pair", Enabled: true, Layer: "L4", NodeID: nodes[0].ID, StandbyNodeID: nodes[1].ID}); err != nil {
		t.Fatal(err)
	}
	called := make(chan struct{}, 1)
	p.rebuildFn = func() (PolicyReconcileReport, error) { called <- struct{}{}; return PolicyReconcileReport{}, nil }
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); p.runStandby(ctx) }()
	defer func() { cancel(); <-done }()
	p.NotifyStandbyHealth()
	select {
	case <-called:
	case <-time.After(2 * time.Second):
		t.Fatal("health event did not reconcile")
	}
}

func TestPacketWayWebRestartKeepsSocket(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	addr := ln.Addr().String()
	old := &http.Server{Addr: addr}
	blocker, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer blocker.Close()
	if next, err := replacementSocket(blocker.Addr().String(), old, ln); err == nil {
		next.Close()
		t.Fatal("occupied port accepted")
	}
	next, err := replacementSocket(addr, old, ln)
	if err != nil {
		t.Fatal(err)
	}
	defer next.Close()
	ln.Close()
	conn, err := net.DialTimeout("tcp4", addr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
}
