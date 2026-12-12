package panel

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

func TestMonitorFailoverScopedToGroupAndSource(t *testing.T) {
	now := time.Now()
	s := monitorSettings{Enabled: true, Minutes: 10, Revision: 7}
	p := &Panel{
		nodes: &nodeManager{},
		monitor: monitorState{
			revision: s.Revision,
			services: map[monitorKeyPair]monitorResult{{10, 1}: {At: now, Excluded: true}},
			paths:    map[monitorKeyPair]monitorResult{{8, 1}: {At: now, Excluded: true}},
		},
	}
	nodes := map[int64]*store.Node{
		1: {ID: 1, Enabled: true, Joined: true},
		2: {ID: 2, Enabled: true, Local: true},
	}
	ids := []int64{1, 2}
	for _, tc := range []struct {
		source, group int64
		want          []int64
	}{
		{3, 10, []int64{2}},
		{8, 20, []int64{2}},
		{3, 20, ids},
	} {
		if got := p.monitorTargets(s, tc.source, tc.group, ids, nodes); !slices.Equal(got, tc.want) {
			t.Errorf("source %d group %d targets=%v want %v", tc.source, tc.group, got, tc.want)
		}
	}
	nodes[2].Drain = true
	if got := p.monitorTargets(s, 8, 10, ids, nodes); !slices.Equal(got, ids) {
		t.Errorf("last route must be preserved, got %v", got)
	}
	nodes[2].Drain = false
	p.monitor.paths[monitorKeyPair{8, 1}] = monitorResult{At: now.Add(-time.Hour), Excluded: true}
	if got := p.monitorTargets(s, 8, 20, ids, nodes); !slices.Equal(got, ids) {
		t.Errorf("expired path result must recover, got %v", got)
	}
}

func TestMonitorSubscriptionCDNSafety(t *testing.T) {
	g := &store.Group{ID: 5, Domains: []string{"domain:manual.example", "old.example", "cdn.example", "keep.example"}}
	filter := subscriptionFilter([]string{"domain:cdn.example"}, []string{"*.excluded.example"}, nil)
	diff := makeSubscriptionDiff(g, []string{"api.example", "cdn.example", "old.excluded.example", "keep.example"},
		[]string{"old.example", "cdn.example", "keep.example"}, filter)
	if diff.Filtered != 2 || !slices.Equal(diff.Add, []string{"api.example"}) ||
		!slices.Equal(diff.Remove, []string{"old.example", "cdn.example"}) ||
		!slices.Equal(diff.domains, []string{"domain:manual.example", "keep.example", "api.example"}) ||
		!slices.Equal(diff.managed, []string{"keep.example", "api.example"}) {
		t.Fatalf("unexpected subscription diff: %+v", diff)
	}
}

func TestMonitorProbeEnrollment(t *testing.T) {
	p := &Panel{}
	source := &store.Node{ID: 1, DNS: true, Enabled: true, Joined: true, Info: store.NodeInfo{CC: "IR"}}
	target := &store.Node{ID: 2, L7: true, Enabled: true, Joined: true, Info: store.NodeInfo{CC: "DE"},
		Addr: "1.1.1.1", APIPort: 443, CertSerial: "123"}
	got, ok := p.validMonitorPath(source, target)
	if !ok || got.ID != 2 || got.Address != "1.1.1.1:443" || got.Serial != "123" {
		t.Fatalf("unexpected peer %+v", got)
	}
	target.Addr = "127.0.0.1"
	if _, ok := p.validMonitorPath(source, target); ok {
		t.Fatal("configured private destination was enrolled")
	}
	target.Addr, target.Joined = "1.1.1.1", false
	if _, ok := p.validMonitorPath(source, target); ok {
		t.Fatal("unenrolled destination was accepted")
	}
}

func TestMonitorAlertsDeduplicatedAndBounded(t *testing.T) {
	now := time.Now()
	p := &Panel{}
	stopped, cancel := context.WithCancel(context.Background())
	cancel()
	p.monitorAlert(stopped, "cdn/2/cdn.example", "stopped monitor must not reserve an alert")
	if !p.reserveMonitorAlert("cdn/2/cdn.example", now) || p.reserveMonitorAlert("cdn/2/cdn.example", now.Add(time.Minute)) {
		t.Fatal("expected a single CDN alert per key")
	}
	for i := 1; i < 8; i++ {
		if !p.reserveMonitorAlert(fmt.Sprint(i), now) {
			t.Fatalf("alert %d exceeded budget early", i)
		}
	}
	if p.reserveMonitorAlert("overflow", now.Add(time.Minute)) || !p.reserveMonitorAlert("overflow", now.Add(time.Hour)) {
		t.Fatal("expected alerts to obey the hourly budget")
	}
	if p.reserveMonitorAlert("cdn/2/cdn.example", now.Add(time.Hour)) || !p.reserveMonitorAlert("cdn/2/cdn.example", now.Add(2*time.Hour)) {
		t.Fatal("expected a two-hour alert deduplication window")
	}
}

func TestMonitorDriftCDNAndSubscriptionDatabase(t *testing.T) {
	cfg, cleanup := store.TestDBConfig(t, func(c *store.Config) { c.PgBouncer = true })
	defer cleanup()
	p, err := OpenWithConfig(t.TempDir(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer p.DB.Close()
	ctx := context.Background()
	n := &store.Node{Name: "fixture node", Enabled: true}
	if err := p.DB.SaveNode(n); err != nil {
		t.Fatal(err)
	}
	g := &store.Group{Name: "test group", Enabled: true, NodeID: n.ID, Domains: []string{"service.example"}, ExcludeDomains: []string{"excluded.example"}}
	if err := p.DB.SaveGroup(g); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	dns := config.DefaultDNS()
	dns.GlobalBypassDomains = []string{"download.example"}
	if err := p.DB.PutJSON(config.KeyDNS, dns); err != nil {
		t.Fatal(err)
	}
	_, err = p.DB.Pool.Exec(ctx, `
        INSERT INTO dns_logs(id, ts, domain, client, qtype, group_id, layer)
        SELECT i*10+row,
            $1::timestamptz - interval '2 minutes' + i * interval '10 seconds' + delay * interval '1 second',
            domain, format('client-%s', i % 3), 1,
            CASE WHEN delay=0 THEN $2::bigint ELSE 0 END,
            CASE WHEN delay=0 THEN 1 ELSE 0 END
        FROM generate_series(1,6) i, (VALUES
            (1,0,'service.example'),(2,2,'related.example'),(3,3,'download.example'),
            (4,4,'excluded.example'),(5,1,'too-soon.example'),(6,6,'too-late.example')
        ) AS events(row,delay,domain)`, now, g.ID)
	if err != nil {
		t.Fatal(err)
	}
	suggestions, err := p.drift(ctx, now, []*store.Group{g})
	if err != nil || len(suggestions) != 1 || suggestions[0].Domain != "related.example" || suggestions[0].Clients != 3 || suggestions[0].Hits != 6 {
		t.Fatalf("drift %v: %v", suggestions, err)
	}
	nowBucket := now.Truncate(time.Minute)
	_, err = p.DB.Pool.Exec(ctx, `
        INSERT INTO roll_domain_traffic(bucket,node_id,group_id,dest,via_xray,up,down,conns) VALUES
        ($1,1,1,'iran.example',false,4000000000,2000000000,1),
        ($1,2,1,'direct.example',false,4000000000,2000000000,1),
        ($1,2,1,'xray.example',true,4000000000,2000000000,1),
        ($1,1,1,'exact.example',false,4000000000,1000000000,1)`, nowBucket)
	if err != nil {
		t.Fatal(err)
	}
	leaks, err := p.cdnLeaks(ctx, now, []int64{1}, 5)
	if err != nil || len(leaks) != 2 || !slices.ContainsFunc(leaks, func(r monitorLeak) bool { return r.domain == "xray.example" }) ||
		!slices.ContainsFunc(leaks, func(r monitorLeak) bool { return r.domain == "iran.example" }) {
		t.Fatalf("CDN leaks %v: %v", leaks, err)
	}
	_, err = p.DB.Pool.Exec(ctx, `
        INSERT INTO conn_logs(id,ts,client,node_id,result)
        SELECT edge*100+i,$1::timestamptz-interval '4 minutes','fixture',edge,
            CASE WHEN i=1 THEN 'failed' WHEN i=2 AND edge=1 THEN 'refused' ELSE 'closed' END
        FROM generate_series(1,10) i CROSS JOIN generate_series(1,2) edge`, now)
	if err != nil {
		t.Fatal(err)
	}
	errorsByNode, err := p.errorAnomalies(ctx, now, []int64{1, 2})
	if err != nil || len(errorsByNode) != 1 || errorsByNode[1] != .2 {
		t.Fatalf("connection anomalies %v: %v", errorsByNode, err)
	}
	_, err = p.DB.Pool.Exec(ctx, `
        INSERT INTO roll_domain_traffic(bucket,node_id,group_id,dest,via_xray,up,down,conns)
        SELECT $1::timestamptz - i*interval '1 hour' - interval '10 minutes',1,2,'service.example',false,1000,0,1
        FROM generate_series(1,168) i
        UNION ALL SELECT $1,1,2,'service.example',false,200,0,1`, nowBucket)
	if err != nil {
		t.Fatal(err)
	}
	drops, err := p.groupAnomalies(ctx, now)
	if err != nil || len(drops) != 1 || drops[2] != .8 {
		t.Fatalf("traffic anomalies %v: %v", drops, err)
	}
	p.monitor.suggestions = suggestions
	req := httptest.NewRequest(http.MethodPost, "/api/v1/probes/suggestions", strings.NewReader(fmt.Sprintf(`{"group_id":%d,"domain":"related.example","action":"add"}`, g.ID)))
	rec := httptest.NewRecorder()
	(&webServer{p: p}).probesSuggestion(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("add suggestion returned %d: %s", rec.Code, rec.Body.String())
	}
	saved, err := p.DB.Group(g.ID)
	if err != nil || !slices.Equal(saved.Domains, []string{"service.example", "related.example"}) {
		t.Fatalf("could not read back the updated group: %v", err)
	}
	data, err := p.monitoringData()
	if err != nil || data.Dismissed[monitorKeyFor(g.ID, "related.example")] == 0 {
		t.Fatalf("state was not committed with updated group: %v", err)
	}
	if err := p.saveSubscription(ctx, g, dns.GlobalBypassDomains, nil, data); err != errMonitorChanged {
		t.Fatalf("stale subscription write should conflict, got %v", err)
	}
}
