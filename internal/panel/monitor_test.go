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
	"github.com/Sir-MmD/dns-ui/internal/node"
	"github.com/Sir-MmD/dns-ui/internal/probe"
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
        INSERT INTO dns_logs(id, ts, domain, client, qtype, group_id, layer, answer)
        SELECT i*10+row,
            $1::timestamptz - interval '2 minutes' + i * interval '10 seconds' + delay * interval '1 second',
            domain, format('client-%s', i % 3), 1,
            CASE WHEN delay=0 THEN $2::bigint ELSE 0 END,
            CASE WHEN delay=0 THEN 1 ELSE 0 END,
            CASE WHEN row=7 THEN '' ELSE '192.0.2.1' END
        FROM generate_series(1,6) i, (VALUES
            (1,0,'service.example'),(2,2,'related.example'),(3,3,'download.example'),
            (4,4,'excluded.example'),(5,1,'too-soon.example'),(6,6,'too-late.example'),(7,3,'no-answer.example')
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
        INSERT INTO conn_logs(id,ts,client,node_id,group_id,result)
        SELECT edge*100+i,$1::timestamptz-interval '4 minutes','fixture',edge,1,
            CASE WHEN i=1 THEN 'failed' WHEN i=2 AND edge=1 THEN 'refused' ELSE 'closed' END
        FROM generate_series(1,10) i CROSS JOIN generate_series(1,2) edge
        UNION ALL
        SELECT 900+i,$1::timestamptz-interval '3 minutes','scanner',3,0,'refused'
        FROM generate_series(1,15) i
        UNION ALL
        SELECT 950+i,$1::timestamptz-interval '3 minutes','quiet',4,1,'failed'
        FROM generate_series(1,3) i`, now)
	if err != nil {
		t.Fatal(err)
	}
	errorsByNode, err := p.errorAnomalies(ctx, now, []int64{1, 2, 3, 4})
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

func TestMonitorRotationPreservesHistoryAndPrioritizesDegraded(t *testing.T) {
	const totalJobs = 640
	s := monitorSettings{Enabled: true, Minutes: 10, Revision: 1}
	interval := s.interval()
	base := time.Unix(0, 0).UTC()

	jobs := make([]monitorJob, totalJobs)
	for i := range jobs {
		jobs[i] = monitorJob{sourceID: 1, targetID: int64(i + 1), exclude: true}
	}

	t.Run("640 stable jobs across 4 rotations preserve history past freshness TTL", func(t *testing.T) {
		p := &Panel{nodes: &nodeManager{}}
		seen := make(map[int64]int, totalJobs)
		for cycle := 0; cycle < 4; cycle++ {
			now := base.Add(time.Duration(cycle) * interval)
			cov := p.executeProbeCycle(context.Background(), s, time.Second, jobs, now, nil, nil, func(_ context.Context, j monitorJob) (monitorResult, bool) {
				return monitorResult{
					Source: j.sourceID,
					Target: j.targetID,
					Status: probe.Healthy,
					At:     now,
					Path:   &node.EdgeProbeResult{Sent: 3, Received: 3, TCPMS: 10, TLSMS: 20, ReplyMS: 5},
				}, true
			})
			if cov.Partial || cov.Total != totalJobs || cov.Scheduled != maxMonitorJobs || cov.Completed != maxMonitorJobs {
				t.Fatalf("cycle %d unexpected coverage: %+v", cycle, cov)
			}
			p.monitor.mu.RLock()
			for k, r := range p.monitor.paths {
				if r.At.Equal(now) {
					seen[k.second]++
				}
			}
			p.monitor.mu.RUnlock()
		}
		if len(seen) != totalJobs {
			t.Fatalf("expected all %d jobs to be probed across 4 rotations, got %d", totalJobs, len(seen))
		}
		p.monitor.mu.RLock()
		retained := len(p.monitor.paths)
		first := p.monitor.paths[monitorKeyPair{1, 1}]
		p.monitor.mu.RUnlock()
		if retained != totalJobs {
			t.Fatalf("expected all %d results retained across 4 rotations, got %d", totalJobs, retained)
		}
		if !first.Stale {
			t.Fatalf("expected cycle-0 result to be marked stale at cycle 3 (age >= 3*interval), got %+v", first)
		}

		// Cycle 4 refreshes job #1 and clears staleness.
		now4 := base.Add(4 * interval)
		p.executeProbeCycle(context.Background(), s, time.Second, jobs, now4, nil, nil, func(_ context.Context, j monitorJob) (monitorResult, bool) {
			return monitorResult{
				Source: j.sourceID,
				Target: j.targetID,
				Status: probe.Healthy,
				At:     now4,
				Path:   &node.EdgeProbeResult{Sent: 3, Received: 3, TCPMS: 10, TLSMS: 20, ReplyMS: 5},
			}, true
		})
		p.monitor.mu.RLock()
		refreshed := p.monitor.paths[monitorKeyPair{1, 1}]
		p.monitor.mu.RUnlock()
		if refreshed.Stale || !refreshed.At.Equal(now4) {
			t.Fatalf("expected job #1 refreshed on cycle 4, got %+v", refreshed)
		}
	})

	t.Run("degraded failover job gets reserved priority capacity in next cycle", func(t *testing.T) {
		p := &Panel{nodes: &nodeManager{}}
		// Cycle 0: target 1 degrades once (failures=1).
		now0 := base
		p.executeProbeCycle(context.Background(), s, time.Second, jobs, now0, nil, nil, func(_ context.Context, j monitorJob) (monitorResult, bool) {
			status := probe.Healthy
			recv := 3
			if j.targetID == 1 {
				status = "degraded"
				recv = 1
			}
			return monitorResult{
				Source: j.sourceID,
				Target: j.targetID,
				Status: status,
				At:     now0,
				Path:   &node.EdgeProbeResult{Sent: 3, Received: recv, TCPMS: 10, TLSMS: 20, ReplyMS: 5},
			}, true
		})

		p.monitor.mu.RLock()
		r0 := p.monitor.paths[monitorKeyPair{1, 1}]
		p.monitor.mu.RUnlock()
		if r0.failures != 1 || r0.Excluded {
			t.Fatalf("expected 1 failure and not yet excluded after cycle 0, got %+v", r0)
		}

		// Cycle 1: without priority, target 1 would wait until cycle 4.
		// With reserved failover capacity, target 1 is probed immediately in cycle 1.
		now1 := base.Add(interval)
		p.executeProbeCycle(context.Background(), s, time.Second, jobs, now1, nil, nil, func(_ context.Context, j monitorJob) (monitorResult, bool) {
			status := probe.Healthy
			recv := 3
			if j.targetID == 1 {
				status = "degraded"
				recv = 1
			}
			return monitorResult{
				Source: j.sourceID,
				Target: j.targetID,
				Status: status,
				At:     now1,
				Path:   &node.EdgeProbeResult{Sent: 3, Received: recv, TCPMS: 10, TLSMS: 20, ReplyMS: 5},
			}, true
		})

		p.monitor.mu.RLock()
		r1 := p.monitor.paths[monitorKeyPair{1, 1}]
		p.monitor.mu.RUnlock()
		if !r1.At.Equal(now1) || r1.failures != 2 || !r1.Excluded {
			t.Fatalf("expected target 1 prioritized in cycle 1 and excluded on 2nd failure, got %+v", r1)
		}
	})

	t.Run("failure history survives 4-rotation gap before second degraded sample", func(t *testing.T) {
		p := &Panel{nodes: &nodeManager{}}
		// Seed target 1 with 1 degraded sample at cycle 0, then run 4 rotations where
		// target 1 is not re-probed until cycle 4 (e.g., if it rotated with regular jobs).
		p.monitor.revision = s.Revision
		p.monitor.services = make(map[monitorKeyPair]monitorResult)
		p.monitor.paths = map[monitorKeyPair]monitorResult{
			{1, 1}: {
				Source:   1,
				Target:   1,
				Status:   "degraded",
				At:       base,
				Path:     &node.EdgeProbeResult{Sent: 3, Received: 1},
				failures: 1,
			},
		}
		retentionTTL := monitorHistoryTTL(s, totalJobs, maxMonitorJobs, totalJobs, maxMonitorJobs)
		// Apply empty cycle at 3*interval: target 1 becomes stale but failure history is preserved.
		t3 := base.Add(3 * interval)
		p.applyProbeResults(context.Background(), s, nil, nil, monitorCycleCoverage{StartedAt: t3, FinishedAt: t3, Total: totalJobs, Scheduled: maxMonitorJobs, Completed: maxMonitorJobs}, retentionTTL, t3, nil, nil)
		p.monitor.mu.RLock()
		at3, ok := p.monitor.paths[monitorKeyPair{1, 1}]
		p.monitor.mu.RUnlock()
		if !ok || at3.failures != 1 || !at3.Stale {
			t.Fatalf("expected failure history preserved at 3*interval, ok=%v result=%+v", ok, at3)
		}

		// At 4*interval, target 1 gets its 2nd degraded sample and transitions to Excluded.
		t4 := base.Add(4 * interval)
		job1 := monitorJob{sourceID: 1, targetID: 1, exclude: true}
		res1 := monitorResult{
			Source: 1,
			Target: 1,
			Status: "degraded",
			At:     t4,
			Path:   &node.EdgeProbeResult{Sent: 3, Received: 1},
		}
		p.applyProbeResults(context.Background(), s, []monitorJob{job1}, []monitorResult{res1}, monitorCycleCoverage{StartedAt: t4, FinishedAt: t4, Total: totalJobs, Scheduled: maxMonitorJobs, Completed: maxMonitorJobs}, retentionTTL, t4, nil, nil)
		p.monitor.mu.RLock()
		at4 := p.monitor.paths[monitorKeyPair{1, 1}]
		p.monitor.mu.RUnlock()
		if at4.failures != 2 || !at4.Excluded || at4.Stale {
			t.Fatalf("expected 2nd failure at 4*interval to exclude target 1, got %+v", at4)
		}
	})
}

func TestMonitorCycleTimeoutPublishesPartialResults(t *testing.T) {
	s := monitorSettings{Enabled: true, Minutes: 10, Revision: 3}
	p := &Panel{nodes: &nodeManager{}}
	base := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)

	const totalJobs = 20
	const fastJobs = 6
	jobs := make([]monitorJob, totalJobs)
	for i := range jobs {
		jobs[i] = monitorJob{sourceID: 1, targetID: int64(i + 1), exclude: true}
	}

	cov := p.executeProbeCycle(context.Background(), s, 80*time.Millisecond, jobs, base, nil, nil, func(ctx context.Context, j monitorJob) (monitorResult, bool) {
		if j.targetID <= fastJobs {
			return monitorResult{
				Source: j.sourceID,
				Target: j.targetID,
				Status: probe.Healthy,
				At:     base.Add(time.Duration(j.targetID) * time.Millisecond),
				Path:   &node.EdgeProbeResult{Sent: 3, Received: 3, TCPMS: 5, TLSMS: 10, ReplyMS: 2},
			}, true
		}
		<-ctx.Done()
		return monitorResult{}, false
	})

	if !cov.Partial {
		t.Fatalf("expected partial coverage on timeout, got %+v", cov)
	}
	if cov.Total != totalJobs || cov.Scheduled != totalJobs || cov.Completed != fastJobs {
		t.Fatalf("unexpected coverage counts: got %+v, want total=%d scheduled=%d completed=%d", cov, totalJobs, totalJobs, fastJobs)
	}
	if cov.StartedAt.IsZero() || cov.FinishedAt.IsZero() || cov.FinishedAt.Before(cov.StartedAt) {
		t.Fatalf("expected valid coverage timestamps, got %+v", cov)
	}

	p.monitor.mu.RLock()
	storedCov := p.monitor.coverage
	storedCount := len(p.monitor.paths)
	for id := int64(1); id <= fastJobs; id++ {
		r, ok := p.monitor.paths[monitorKeyPair{1, id}]
		if !ok || r.Status != probe.Healthy || r.At.IsZero() {
			p.monitor.mu.RUnlock()
			t.Fatalf("expected completed target %d to be published with timestamp, ok=%v result=%+v", id, ok, r)
		}
	}
	for id := int64(fastJobs + 1); id <= totalJobs; id++ {
		if r, ok := p.monitor.paths[monitorKeyPair{1, id}]; ok {
			p.monitor.mu.RUnlock()
			t.Fatalf("aborted target %d should not be recorded as a result, got %+v", id, r)
		}
	}
	p.monitor.mu.RUnlock()

	if storedCov != cov || storedCount != fastJobs {
		t.Fatalf("stored state mismatch: storedCov=%+v storedCount=%d", storedCov, storedCount)
	}
}

func TestIsKnownNonHTTPServiceDomain(t *testing.T) {
	for _, d := range []string{
		"pesam.stun.service.konami.net",
		"us.np.stun.playstation.net",
		"turn.example.com",
		"0.pool.ntp.org",
	} {
		if !isKnownNonHTTPServiceDomain(d) {
			t.Errorf("expected %q to be treated as non-HTTP service domain", d)
		}
	}
	for _, d := range []string{
		"open.spotify.com",
		"catalog.gamepass.com",
		"developer.android.com",
		"stunning.example.com",
	} {
		if isKnownNonHTTPServiceDomain(d) {
			t.Errorf("expected %q NOT to be treated as non-HTTP service domain", d)
		}
	}
}
