package panel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/engine"
	"github.com/Sir-MmD/dns-ui/internal/logs"
	"github.com/Sir-MmD/dns-ui/internal/probe"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

func TestBoundedProbeCacheCapAndTTL(t *testing.T) {
	base := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	cache := newBoundedProbeCache(3, time.Hour)

	cache.Set("a.example.com", base, ProbeEvidence{Status: "inconclusive", TCPUnreachable: true})
	cache.Set("b.example.com", base.Add(time.Minute), ProbeEvidence{Status: "open"})
	cache.Set("c.example.com", base.Add(2*time.Minute), ProbeEvidence{Status: "open"})
	if cache.Len() != 3 {
		t.Fatalf("len = %d, want 3", cache.Len())
	}

	// Inserting a 4th item must evict the oldest ("a.example.com") and stay capped at 3.
	cache.Set("d.example.com", base.Add(3*time.Minute), ProbeEvidence{Status: "inconclusive", TCPUnreachable: true})
	if cache.Len() != 3 {
		t.Fatalf("len = %d after eviction, want 3", cache.Len())
	}
	if _, ok := cache.Get("a.example.com", base.Add(3*time.Minute)); ok {
		t.Fatal("expected oldest entry a.example.com to be evicted")
	}
	if _, ok := cache.Get("d.example.com", base.Add(3*time.Minute)); !ok {
		t.Fatal("expected d.example.com to be present")
	}

	// Past TTL, entries expire cleanly.
	if _, ok := cache.Get("d.example.com", base.Add(2*time.Hour)); ok {
		t.Fatal("expected d.example.com to expire after TTL")
	}
}

func TestBoundedAsyncProberNonblockingConcurrencyAndCancel(t *testing.T) {
	now := time.Date(2026, 12, 14, 11, 0, 0, 0, time.UTC)
	cache := newBoundedProbeCache(16, time.Hour)

	started := make(chan string, 10)
	release := make(chan struct{})
	var inFlight, maxInFlight, calls atomic.Int32

	bp := newBoundedAsyncProber(context.Background(), asyncProberConfig{
		Cache:    cache,
		QueueCap: 2,
		Workers:  2,
		Timeout:  2 * time.Second,
		NowFn:    func() time.Time { return now },
		ProbeFn: func(ctx context.Context, domain string) probe.DomainProbeResult {
			calls.Add(1)
			cur := inFlight.Add(1)
			for {
				prev := maxInFlight.Load()
				if cur <= prev || maxInFlight.CompareAndSwap(prev, cur) {
					break
				}
			}
			started <- domain
			defer inFlight.Add(-1)
			select {
			case <-release:
				return probe.DomainProbeResult{Domain: domain, DNSIPs: []string{"93.184.216.34"}, TCP443OK: false, TCP80OK: false, ProbedAt: now.UnixMilli()}
			case <-ctx.Done():
				return probe.DomainProbeResult{Domain: domain, Err: ctx.Err().Error()}
			}
		},
	})

	// Enqueue 2 items to occupy both workers.
	if !bp.Enqueue("one.example.com") || !bp.Enqueue("two.example.com") {
		t.Fatal("expected first two domains to enqueue")
	}
	// Duplicate in-flight domain must be deduplicated (not queued again).
	if bp.Enqueue("one.example.com") {
		t.Fatal("expected duplicate in-flight domain to be deduplicated")
	}
	<-started
	<-started

	// Fill the 2-slot queue; subsequent enqueues must return false immediately without blocking.
	if !bp.Enqueue("three.example.com") || !bp.Enqueue("four.example.com") {
		t.Fatal("expected queue slots 1 and 2 to accept")
	}
	done := make(chan bool, 1)
	go func() {
		done <- bp.Enqueue("overflow.example.com")
	}()
	select {
	case accepted := <-done:
		if accepted {
			t.Fatal("expected overflow enqueue to drop non-blockingly when queue full")
		}
	case <-time.After(200 * time.Millisecond):
		t.Fatal("Enqueue blocked when queue was full")
	}

	// Release all probes and verify bounded concurrency + cache population.
	close(release)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if cache.Len() == 4 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if cache.Len() != 4 {
		t.Fatalf("expected 4 cached probe results, got %d", cache.Len())
	}
	if maxInFlight.Load() > 2 {
		t.Fatalf("expected maxInFlight <= 2, got %d", maxInFlight.Load())
	}
	// Cached domain must not be re-enqueued (zero redundant probes).
	if bp.Enqueue("one.example.com") {
		t.Fatal("expected cached domain not to be re-enqueued")
	}
	bp.Close()

	// Cancellation test: in-flight probe cancels promptly and does NOT poison cache.
	cancelCache := newBoundedProbeCache(8, time.Hour)
	cancelStarted := make(chan struct{}, 1)
	cancelBP := newBoundedAsyncProber(context.Background(), asyncProberConfig{
		Cache:    cancelCache,
		QueueCap: 2,
		Workers:  1,
		Timeout:  5 * time.Second,
		NowFn:    func() time.Time { return now },
		ProbeFn: func(ctx context.Context, domain string) probe.DomainProbeResult {
			cancelStarted <- struct{}{}
			<-ctx.Done()
			return probe.DomainProbeResult{Domain: domain, Err: ctx.Err().Error()}
		},
	})
	if !cancelBP.Enqueue("slow.example.com") {
		t.Fatal("expected slow.example.com to enqueue")
	}
	<-cancelStarted
	closeDone := make(chan struct{})
	go func() {
		cancelBP.Close()
		close(closeDone)
	}()
	select {
	case <-closeDone:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("Close() did not cancel in-flight probe promptly")
	}
	if cancelCache.Len() != 0 {
		t.Fatalf("canceled probe must not be stored in cache, got len=%d", cancelCache.Len())
	}
}

func TestMonitorChallengeConservativeHandling(t *testing.T) {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	s := monitorSettings{Enabled: true, Minutes: 10, Revision: 1}
	p := &Panel{nodes: &nodeManager{}}

	jobs := []monitorJob{
		{groupID: 1, targetID: 10, exclude: true}, // Challenge -> must NOT exclude
		{groupID: 2, targetID: 10, exclude: true}, // Forbidden -> confirmed ban, MUST exclude
		{groupID: 3, targetID: 10, exclude: true}, // Blocked (451) -> confirmed ban, MUST exclude
	}
	results := []monitorResult{
		{GroupID: 1, Target: 10, Status: probe.Challenge, At: now, Service: &probe.ServiceResult{Status: probe.Challenge, Code: 403}},
		{GroupID: 2, Target: 10, Status: probe.Forbidden, At: now, Service: &probe.ServiceResult{Status: probe.Forbidden, Code: 403}},
		{GroupID: 3, Target: 10, Status: probe.Blocked, At: now, Service: &probe.ServiceResult{Status: probe.Blocked, Code: 451}},
	}
	p.applyProbeResults(context.Background(), s, jobs, results, monitorCycleCoverage{StartedAt: now, FinishedAt: now, Total: 3, Scheduled: 3, Completed: 3}, time.Hour, now, nil, nil)

	p.monitor.mu.RLock()
	defer p.monitor.mu.RUnlock()
	if r := p.monitor.services[monitorKeyPair{1, 10}]; r.Excluded || r.Status != probe.Challenge {
		t.Fatalf("WAF challenge must not auto-exclude target, got %+v", r)
	}
	if r := p.monitor.services[monitorKeyPair{2, 10}]; !r.Excluded {
		t.Fatalf("confirmed HTTP 403 forbidden must exclude target, got %+v", r)
	}
	if r := p.monitor.services[monitorKeyPair{3, 10}]; !r.Excluded {
		t.Fatalf("confirmed HTTP 451 blocked must exclude target, got %+v", r)
	}
}

func TestMonitorL7EvidenceSQLSuppressionAndNoRedundantProbes(t *testing.T) {
	cfg, cleanup := store.TestDBConfig(t, func(c *store.Config) { c.PgBouncer = true })
	defer cleanup()

	p, err := OpenWithConfig(t.TempDir(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer p.DB.Close()

	ctx := context.Background()
	p.Logs = logs.New(p.DB, 1024, p.Log)

	localNode := &store.Node{Name: "edge-local", Local: true, Enabled: true, L7: true, L4: true, Joined: true}
	if err := p.DB.SaveNode(localNode); err != nil {
		t.Fatal(err)
	}
	remoteNode := &store.Node{Name: "edge-remote", Local: false, Enabled: true, L7: true, Joined: true}
	if err := p.DB.SaveNode(remoteNode); err != nil {
		t.Fatal(err)
	}

	g1 := &store.Group{
		Name:           "L7 Group 1",
		Enabled:        true,
		Position:       1,
		Layer:          "L7",
		NodeID:         localNode.ID,
		Domains:        []string{"shared-multi.example.com", "excluded-grp.example.com", "bypassed.example.com", "ignored-exact.example.com", "ext-1-2-3-4.ignored.example.com", "dismissed.example.com", "longlived.example.com", "failed-l7.example.com", "active-l7.example.com", "fresh-db-nonhttp.example.com", "fresh-db-challenge.example.com", "uncached-blackhole.example.com", "remote-offline.example.com", "unsettled.example.com", "aaaa-only.example.com"},
		ExcludeDomains: []string{"excluded-grp.example.com"},
	}
	g2 := &store.Group{
		Name:     "L7 Group 2",
		Enabled:  true,
		Position: 2,
		Layer:    "L7",
		NodeID:   localNode.ID,
		Domains:  []string{"only-g2.example.com"},
	}
	gL4 := &store.Group{
		Name:     "L4 Group",
		Enabled:  true,
		Position: 0, // Higher priority than L7 groups -> takes over moved-to-l4.example.com
		Layer:    "L4",
		NodeID:   localNode.ID,
		PoolIP:   "10.20.0.1",
		Domains:  []string{"moved-to-l4.example.com"},
	}
	for _, g := range []*store.Group{g1, g2, gL4} {
		if err := p.DB.SaveGroup(g); err != nil {
			t.Fatal(err)
		}
	}

	dnsCfg := config.DefaultDNS()
	dnsCfg.GlobalBypassDomains = []string{"bypassed.example.com"}
	if err := p.DB.PutJSON(config.KeyDNS, dnsCfg); err != nil {
		t.Fatal(err)
	}

	now := time.Date(2026, 12, 14, 16, 0, 0, 0, time.UTC)

	// Dismiss dismissed.example.com in monitor state.
	if err := p.DB.PutJSON(monitorStateKey, monitorData{
		Managed:   map[string][]string{},
		Dismissed: map[string]int64{monitorKeyFor(g1.ID, "dismissed.example.com"): now.Add(-24 * time.Hour).Unix()},
	}); err != nil {
		t.Fatal(err)
	}

	// Seed domain_probes:
	// - ignored-exact.example.com (state=ignored)
	// - *.ignored.example.com (folded wildcard state=ignored)
	// - fresh-db-nonhttp.example.com (legacy status must remain inconclusive without redundant probe)
	// - fresh-db-challenge.example.com (fresh challenge -> must stay conservative inconclusive, no redundant probe!)
	irChal, _ := json.Marshal(probe.DomainProbeResult{Domain: "fresh-db-challenge.example.com", Challenge: true, TLSOK: true, HTTPStatus: 403, ProbedAt: now.Add(-15 * time.Minute).UnixMilli()})
	irNonHTTP, _ := json.Marshal(probe.DomainProbeResult{Domain: "fresh-db-nonhttp.example.com", DNSIPs: []string{"93.184.216.34"}, TCP443OK: false, TCP80OK: false, ProbedAt: now.Add(-15 * time.Minute).UnixMilli()})
	for _, dp := range []store.DomainProbe{
		{Domain: "ignored-exact.example.com", Status: "non_http", State: "ignored", CheckedAt: now.Add(-15 * time.Minute).UnixMilli()},
		{Domain: "*.ignored.example.com", Status: "non_http", State: "ignored", CheckedAt: now.Add(-15 * time.Minute).UnixMilli()},
		{Domain: "fresh-db-nonhttp.example.com", Status: "non_http", IRResult: irNonHTTP, ForeignResult: irNonHTTP, State: "pending", CheckedAt: now.Add(-15 * time.Minute).UnixMilli()},
		{Domain: "fresh-db-challenge.example.com", Status: "non_http", IRResult: irChal, State: "pending", CheckedAt: now.Add(-15 * time.Minute).UnixMilli()},
	} {
		if err := p.DB.UpsertDomainProbe(ctx, dp); err != nil {
			t.Fatal(err)
		}
	}

	// Helper to insert 2 settled usable A DNS rows per domain.
	idSeq := int64(1)
	insertDNS := func(dom string, gid, nid int64, qtype uint16, rcode int, answer string, age time.Duration, count int) {
		for i := 0; i < count; i++ {
			idSeq++
			_, err := p.DB.Pool.Exec(ctx,
				`INSERT INTO dns_logs(id, ts, client, domain, qtype, group_id, node_id, layer, rcode, answer) VALUES ($1, $2, $3, $4, $5, $6, $7, 1, $8, $9)`,
				idSeq, now.Add(-age+time.Duration(i)*time.Second), "198.51.100.1", dom, qtype, gid, nid, rcode, answer,
			)
			if err != nil {
				t.Fatal(err)
			}
		}
	}

	// Suppressed cases:
	insertDNS("excluded-grp.example.com", g1.ID, localNode.ID, 1, 0, "198.51.100.1", 10*time.Minute, 3)
	insertDNS("bypassed.example.com", g1.ID, localNode.ID, 1, 0, "198.51.100.1", 10*time.Minute, 3)
	insertDNS("ignored-exact.example.com", g1.ID, localNode.ID, 1, 0, "198.51.100.1", 10*time.Minute, 3)
	insertDNS("ext-1-2-3-4.ignored.example.com", g1.ID, localNode.ID, 1, 0, "198.51.100.1", 10*time.Minute, 3)
	insertDNS("dismissed.example.com", g1.ID, localNode.ID, 1, 0, "198.51.100.1", 10*time.Minute, 3)
	insertDNS("moved-to-l4.example.com", g1.ID, localNode.ID, 1, 0, "198.51.100.1", 10*time.Minute, 3)

	// Unusable DNS only (AAAA empty): must not even enter SQL results.
	insertDNS("aaaa-only.example.com", g1.ID, localNode.ID, 28, 0, "", 10*time.Minute, 5)

	// Positive / non-blackhole cases:
	insertDNS("longlived.example.com", g1.ID, localNode.ID, 1, 0, "198.51.100.1", 10*time.Minute, 3)
	insertDNS("failed-l7.example.com", g1.ID, localNode.ID, 1, 0, "198.51.100.1", 10*time.Minute, 3)
	insertDNS("active-l7.example.com", g1.ID, localNode.ID, 1, 0, "198.51.100.1", 10*time.Minute, 3)
	insertDNS("remote-offline.example.com", g1.ID, remoteNode.ID, 1, 0, "203.0.113.2", 10*time.Minute, 3)
	insertDNS("unsettled.example.com", g1.ID, localNode.ID, 1, 0, "198.51.100.1", 5*time.Second, 3)

	// Multi-scope verification: only-g2 on g2 (no conn) AND same domain on g1 with conn (if g1 had it, no MAX(group_id) bleed!).
	insertDNS("only-g2.example.com", g2.ID, localNode.ID, 1, 0, "198.51.100.1", 10*time.Minute, 3)

	// Probe reuse & nonblocking background probe cases:
	insertDNS("fresh-db-nonhttp.example.com", g1.ID, localNode.ID, 1, 0, "198.51.100.1", 10*time.Minute, 4)
	insertDNS("fresh-db-challenge.example.com", g1.ID, localNode.ID, 1, 0, "198.51.100.1", 10*time.Minute, 4)
	insertDNS("uncached-blackhole.example.com", g1.ID, localNode.ID, 1, 0, "198.51.100.1", 10*time.Minute, 4)

	// Insert connections:
	// - Long-lived stream started 48h ago, closed 5m ago
	// - Failed L7 connection on failed-l7.example.com
	// - Scoped conn on (only-g2.example.com, g1.ID, localNode.ID) — DIFFERENT group_id than g2.ID!
	//   Must NOT mask g2.ID having 0 connections!
	_, err = p.DB.Pool.Exec(ctx, `
		INSERT INTO conn_logs(id, ts, end_ts, layer, client, dest, node_id, group_id, up, down, result) VALUES
		(201, $1::timestamptz - interval '48 hours', $1::timestamptz - interval '5 minutes', 1, '198.51.100.1', 'longlived.example.com', $3, $2, 100, 200, 'closed'),
		(202, $1::timestamptz - interval '5 minutes', $1::timestamptz - interval '5 minutes', 1, '198.51.100.1', 'failed-l7.example.com', $3, $2, 0, 0, 'failed'),
		(203, $1::timestamptz - interval '5 minutes', $1::timestamptz - interval '5 minutes', 1, '198.51.100.1', 'only-g2.example.com', $3, $2, 100, 200, 'closed'),
		(204, $1::timestamptz - interval '5 minutes', $1::timestamptz - interval '5 minutes', 1, '198.51.100.2', 'uncached-blackhole.example.com', $3, $2, 100, 200, 'closed'),
		(205, $1::timestamptz - interval '20 minutes', $1::timestamptz - interval '15 minutes', 1, '198.51.100.1', 'uncached-blackhole.example.com', $3, $2, 100, 200, 'closed'),
		(206, $1::timestamptz - interval '5 minutes', $1::timestamptz - interval '5 minutes', 1, '198.51.100.1', 'uncached-blackhole.example.com', $3+100, $2, 100, 200, 'closed'),
		(207, $1::timestamptz - interval '5 minutes', $1::timestamptz - interval '5 minutes', 2, '198.51.100.1', 'uncached-blackhole.example.com', $3, $2, 100, 200, 'closed')
	`, now, g1.ID, localNode.ID)
	if err != nil {
		t.Fatal(err)
	}

	fanout := activeL7FanoutOptions{
		Now: func() time.Time { return now },
		FetchLocal: func(_ string) ([]engine.ActiveL7Conn, bool) {
			return []engine.ActiveL7Conn{
				{Client: "198.51.100.3", Host: "uncached-blackhole.example.com", Port: 443, GroupID: g1.ID, Started: now.Add(-2 * time.Minute).UnixMilli(), Count: 1},
				{Client: "198.51.100.1", Host: "active-l7.example.com", Port: 443, GroupID: g1.ID, Started: now.Add(-2 * time.Minute).UnixMilli(), Count: 1},
			}, true
		},
		FetchRemote: func(_ context.Context, _ *store.Node, _ string) ([]engine.ActiveL7Conn, error) {
			return nil, errors.New("stale remote sample")
		},
	}

	// Pass 1: Observation-only mode (AllowBackgroundProbe: false) -> zero probes run!
	var probeCalls atomic.Int32
	cache := newBoundedProbeCache(64, monitorProbeCacheTTL)
	prober := newBoundedAsyncProber(ctx, asyncProberConfig{
		Cache:    cache,
		QueueCap: 8,
		Workers:  2,
		Timeout:  time.Second,
		NowFn:    func() time.Time { return now },
		ProbeFn: func(_ context.Context, domain string) probe.DomainProbeResult {
			probeCalls.Add(1)
			return probe.DomainProbeResult{Domain: domain, DNSIPs: []string{"93.184.216.34"}, TCP443OK: false, TCP80OK: false, ProbedAt: now.UnixMilli()}
		},
	})
	defer prober.Close()

	groups := []*store.Group{gL4, g1, g2}
	obsFindings, _, err := p.evaluateMonitorL7Evidence(ctx, now, groups, monitorEvidenceOptions{
		AllowBackgroundProbe: false,
		Fanout:               fanout,
		Cache:                cache,
		Prober:               prober,
	})
	if err != nil {
		t.Fatal(err)
	}
	if probeCalls.Load() != 0 {
		t.Fatalf("observation-only report must never trigger probes, got %d calls", probeCalls.Load())
	}

	byDom := make(map[string]MonitorEvidenceFinding, len(obsFindings))
	for _, f := range obsFindings {
		byDom[f.Domain] = f
	}

	// Verify all suppressed & unusable DNS domains are absent.
	for _, suppressed := range []string{
		"excluded-grp.example.com",
		"bypassed.example.com",
		"ignored-exact.example.com",
		"ext-1-2-3-4.ignored.example.com",
		"dismissed.example.com",
		"moved-to-l4.example.com",
		"aaaa-only.example.com",
	} {
		if f, exists := byDom[suppressed]; exists {
			t.Errorf("suppressed/unusable domain %q must not appear, got %+v", suppressed, f)
		}
	}

	// Verify exact categories and scoping.
	if f := byDom["longlived.example.com"]; f.Category != DiagCatL7OK {
		t.Errorf("longlived.example.com = %+v, want l7_ok", f)
	}
	if f := byDom["failed-l7.example.com"]; f.Category != DiagCatL7Failed || f.TCPUnreachable {
		t.Errorf("failed-l7.example.com = %+v, want l7_failed", f)
	}
	if f := byDom["active-l7.example.com"]; f.Category != DiagCatL7Active || f.L7ActiveConns != 1 {
		t.Errorf("active-l7.example.com = %+v, want l7_active", f)
	}
	if f := byDom["remote-offline.example.com"]; f.Category != DiagCatIncompleteData || f.TCPUnreachable {
		t.Errorf("remote-offline.example.com = %+v, want incomplete_data", f)
	}
	if f := byDom["unsettled.example.com"]; f.Category != DiagCatInconclusive || f.TCPUnreachable {
		t.Errorf("unsettled.example.com = %+v, want inconclusive", f)
	}
	if f := byDom["only-g2.example.com"]; f.Category != DiagCatL7NoConn || f.GroupID != g2.ID {
		t.Errorf("only-g2.example.com = %+v, want l7_no_conn on g2 (g1 conn must not mask g2!)", f)
	}
	if f := byDom["fresh-db-nonhttp.example.com"]; f.Category != DiagCatL7NoConn || f.ProbeStatus != "inconclusive" {
		t.Errorf("fresh-db-nonhttp.example.com = %+v, want legacy non_http downgraded to inconclusive", f)
	}
	if f := byDom["fresh-db-challenge.example.com"]; f.Category != DiagCatL7NoConn || f.TCPUnreachable || f.ProbeStatus != "inconclusive" {
		t.Errorf("fresh-db-challenge.example.com = %+v, want conservative inconclusive (not confirmed)", f)
	}
	if f := byDom["uncached-blackhole.example.com"]; f.Category != DiagCatL7NoConn || f.TCPUnreachable || f.Scope.Client != "198.51.100.1" || f.Clients != 1 || f.Queries != 4 {
		t.Errorf("uncached-blackhole.example.com = %+v, want unconfirmed l7_no_conn in observation-only mode", f)
	}

	// Pass 2: AllowBackgroundProbe: true -> must enqueue ONLY uncached l7_no_conn domains (uncached-blackhole + only-g2),
	// NEVER re-probing fresh-db-nonhttp or fresh-db-challenge!
	bgFindings, _, err := p.evaluateMonitorL7Evidence(ctx, now, groups, monitorEvidenceOptions{
		AllowBackgroundProbe: true,
		Fanout:               fanout,
		Cache:                cache,
		Prober:               prober,
	})
	if err != nil {
		t.Fatal(err)
	}
	bgByDom := make(map[string]MonitorEvidenceFinding, len(bgFindings))
	for _, f := range bgFindings {
		bgByDom[f.Domain] = f
	}
	if bgByDom["uncached-blackhole.example.com"].ProbeStatus != "pending" {
		t.Errorf("expected pending status on first enqueue, got %+v", bgByDom["uncached-blackhole.example.com"])
	}

	// Wait for the 2 background probes to finish.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if cache.Len() == 2 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if probeCalls.Load() != 2 {
		t.Fatalf("expected exactly 2 background probes (skipping fresh DB probes), got %d", probeCalls.Load())
	}

	// Pass 3: Re-run -> uncached-blackhole.example.com retains only TCP reachability evidence, with no additional probes.
	cachedFindings, _, err := p.evaluateMonitorL7Evidence(ctx, now, groups, monitorEvidenceOptions{
		AllowBackgroundProbe: true,
		Fanout:               fanout,
		Cache:                cache,
		Prober:               prober,
	})
	if err != nil {
		t.Fatal(err)
	}
	if probeCalls.Load() != 2 {
		t.Fatalf("expected 0 redundant probes on cached re-run, got total=%d", probeCalls.Load())
	}
	foundCached := false
	for _, f := range cachedFindings {
		if f.Domain == "uncached-blackhole.example.com" && f.TCPUnreachable && f.ProbeStatus == "inconclusive" {
			foundCached = true
		}
	}
	if !foundCached {
		t.Fatal("expected uncached-blackhole.example.com to be TCPUnreachable after cache warm-up")
	}

	// Also verify drift() suppresses ignored domains from domain_probes.
	for i := 1; i <= 6; i++ {
		tsBase := now.Add(-2*time.Minute + time.Duration(i)*10*time.Second)
		client := fmt.Sprintf("drift-client-%d", i%3)
		_, err = p.DB.Pool.Exec(ctx, `
			INSERT INTO dns_logs(id, ts, client, domain, qtype, group_id, node_id, layer, rcode, answer) VALUES
			($1, $2, $3, 'api.example.com', 1, $4, $5, 1, 0, '198.51.100.1'),
			($6, $7, $3, 'ignored-exact.example.com', 1, 0, 0, 0, 0, '93.184.216.34'),
			($8, $9, $3, 'fresh-drift.example.com', 1, 0, 0, 0, 0, '93.184.216.34')
		`, 5000+int64(i*3), tsBase, client, g1.ID, localNode.ID,
			5000+int64(i*3+1), tsBase.Add(3*time.Second),
			5000+int64(i*3+2), tsBase.Add(4*time.Second))
		if err != nil {
			t.Fatal(err)
		}
	}
	suggestions, err := p.drift(ctx, now, groups)
	if err != nil {
		t.Fatal(err)
	}
	var gotDrift []string
	for _, s := range suggestions {
		gotDrift = append(gotDrift, s.Domain)
	}
	if len(gotDrift) != 1 || gotDrift[0] != "fresh-drift.example.com" {
		t.Fatalf("expected drift to suppress ignored-exact.example.com and keep only fresh-drift.example.com, got %v", gotDrift)
	}

	// A broken suppression read must abort publication instead of re-alerting ignored domains.
	if _, err := p.DB.Pool.Exec(ctx, "ALTER TABLE domain_probes RENAME TO unavailable_probes"); err != nil {
		t.Fatal(err)
	}
	if findings, _, err := p.evaluateMonitorL7Evidence(ctx, now, groups, monitorEvidenceOptions{Fanout: fanout}); err == nil || len(findings) != 0 {
		t.Fatalf("missing probe state should fail closed, got %v, %v", findings, err)
	}
	if suggestions, err := p.drift(ctx, now, groups); err == nil || len(suggestions) != 0 {
		t.Fatalf("missing probe state should suppress drift, got %v, %v", suggestions, err)
	}
}

func TestMonitorRepeatedAnswersStayClientScoped(t *testing.T) {
	p := &Panel{DB: store.OpenTestDB(t)}
	ctx := t.Context()
	now := time.Date(2026, 12, 14, 16, 0, 0, 0, time.UTC)
	_, err := p.DB.Pool.Exec(ctx, `
		INSERT INTO dns_logs(id,ts,client,domain,qtype,group_id,node_id,layer,answer)
		SELECT id, $1::timestamptz - interval '1 minute', client, 'a.example.com', 1, 10, 20, 1, '192.0.2.1'
		FROM (VALUES (1,'192.0.2.1'), (2,'192.0.2.2'), (3,'192.0.2.2')) AS q(id,client)`, now)
	if err != nil {
		t.Fatal(err)
	}
	got, err := p.queryMonitorL7EvidenceRows(ctx, now)
	if err != nil || len(got) != 1 || got[0].Queries != 2 || got[0].Client != "192.0.2.2" {
		t.Fatalf("expected only the client with repeated answers, got %+v, %v", got, err)
	}
}
