package panel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/engine"
	"github.com/Sir-MmD/dns-ui/internal/logs"
	"github.com/Sir-MmD/dns-ui/internal/probe"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

func TestDualVantageEndpointsMissingVantageAndCache(t *testing.T) {
	p := &Panel{}
	w := newWebServer(p)
	superadminCtx := context.WithValue(context.Background(), adminObjKey, &store.Admin{ID: 1, Username: "root", Role: "superadmin", Enabled: true})

	foreignNode := &store.Node{ID: 20, Name: "de-edge", Enabled: true, Joined: true, L7: true, Info: store.NodeInfo{CC: "DE"}}
	iranNode := &store.Node{ID: 10, Name: "ir-dns", Enabled: true, Joined: true, DNS: true, Info: store.NodeInfo{CC: "IR"}}

	var currentNodes []*store.Node
	now := time.Date(2026, 12, 31, 13, 0, 0, 0, time.UTC)

	rt := dualVantageStateFor(p)
	rt.cache = probe.NewDualVantageCache(3, 6*time.Hour) // small bound to verify eviction
	rt.nowFn = func() time.Time { return now }
	rt.nodesFn = func() ([]*store.Node, error) { return currentNodes, nil }

	// 1. Invalid domain -> 400
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/probes/dual-vantage", strings.NewReader(`{"domain":"192.0.2.1"}`)).WithContext(superadminCtx)
	w.probesDualVantagePost(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid domain status = %d, want 400: %s", rec.Code, rec.Body.String())
	}

	// 2. Only Foreign node present -> classification: "unknown", reason: "missing_iran_vantage"
	currentNodes = []*store.Node{foreignNode}
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/v1/probes/dual-vantage", strings.NewReader(`{"domain":"cdn.example.org"}`)).WithContext(superadminCtx)
	w.probesDualVantagePost(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("missing iran status = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	var missingIR probe.DualVantageResult
	if err := json.Unmarshal(rec.Body.Bytes(), &missingIR); err != nil {
		t.Fatal(err)
	}
	if missingIR.Classification != probe.DualVantageUnknown || missingIR.Reason != "missing_iran_vantage" {
		t.Fatalf("missing iran result = %+v, want unknown/missing_iran_vantage", missingIR)
	}
	if missingIR.IranProbe != nil || missingIR.ForeignProbe != nil {
		t.Fatalf("missing vantage must never fabricate probe observations: %+v", missingIR)
	}

	// 3. Only Iran node present -> classification: "unknown", reason: "missing_foreign_vantage"
	currentNodes = []*store.Node{iranNode}
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/v1/probes/dual-vantage", strings.NewReader(`{"domain":"cdn.example.org"}`)).WithContext(superadminCtx)
	w.probesDualVantagePost(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("missing foreign status = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	var missingForeign probe.DualVantageResult
	if err := json.Unmarshal(rec.Body.Bytes(), &missingForeign); err != nil {
		t.Fatal(err)
	}
	if missingForeign.Classification != probe.DualVantageUnknown || missingForeign.Reason != "missing_foreign_vantage" {
		t.Fatalf("missing foreign result = %+v, want unknown/missing_foreign_vantage", missingForeign)
	}

	// 4. Both Iran + Foreign nodes present -> probe, classify, cache, and return via GET.
	currentNodes = []*store.Node{iranNode, foreignNode}
	rt.probeFn = func(_ context.Context, n *store.Node, domain string) (probe.DomainProbeResult, error) {
		if n.ID == iranNode.ID {
			return probe.DomainProbeResult{
				Domain:     domain,
				DNSIPs:     []string{"93.184.216.34"},
				TCP443OK:   true,
				TLSOK:      true,
				HTTPStatus: 200,
				LatencyMS:  48,
				ProbedAt:   now.UnixMilli(),
			}, nil
		}
		return probe.DomainProbeResult{
			Domain:     domain,
			DNSIPs:     []string{"93.184.216.34"},
			TCP443OK:   true,
			TLSOK:      true,
			HTTPStatus: 200,
			LatencyMS:  19,
			ProbedAt:   now.UnixMilli(),
		}, nil
	}

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/v1/probes/dual-vantage", strings.NewReader(`{"domain":"CDN.Example.ORG."}`)).WithContext(superadminCtx)
	w.probesDualVantagePost(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("dual-vantage POST status = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	var openRes probe.DualVantageResult
	if err := json.Unmarshal(rec.Body.Bytes(), &openRes); err != nil {
		t.Fatal(err)
	}
	if openRes.Domain != "cdn.example.org" || openRes.Classification != probe.DualVantageOpen || !openRes.BypassCandidate {
		t.Fatalf("unexpected open result: %+v", openRes)
	}
	if openRes.IranNodeID == nil || *openRes.IranNodeID != iranNode.ID || openRes.ForeignNodeID == nil || *openRes.ForeignNodeID != foreignNode.ID {
		t.Fatalf("unexpected vantage node IDs: ir=%v foreign=%v", openRes.IranNodeID, openRes.ForeignNodeID)
	}

	// GET /api/v1/probes/dual-vantage returns cached items map
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/api/v1/probes/dual-vantage", nil).WithContext(superadminCtx)
	w.probesDualVantageGet(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("dual-vantage GET status = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	var listResp struct {
		Items map[string]probe.DualVantageResult `json:"items"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &listResp); err != nil {
		t.Fatal(err)
	}
	cached, ok := listResp.Items["cdn.example.org"]
	if !ok || cached.Classification != probe.DualVantageOpen || !cached.BypassCandidate {
		t.Fatalf("GET items unexpected: %+v", listResp.Items)
	}

	// 5. Bounded cache eviction: adding 3 more domains evicts oldest ("cdn.example.org") and keeps len == 3.
	for i, dom := range []string{"two.example.org", "three.example.org", "four.example.org"} {
		now = now.Add(time.Duration(i+1) * time.Minute)
		rec = httptest.NewRecorder()
		req = httptest.NewRequest(http.MethodPost, "/api/v1/probes/dual-vantage", strings.NewReader(fmt.Sprintf(`{"domain":%q}`, dom))).WithContext(superadminCtx)
		w.probesDualVantagePost(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("POST %s status = %d: %s", dom, rec.Code, rec.Body.String())
		}
	}
	snap := p.CachedDualVantageSnapshot(now)
	if len(snap) != 3 {
		t.Fatalf("bounded cache len = %d, want 3", len(snap))
	}
	if _, stillPresent := snap["cdn.example.org"]; stillPresent {
		t.Fatalf("expected oldest entry cdn.example.org to be evicted, got %+v", snap)
	}
}

func TestDualVantageConcurrencyCap(t *testing.T) {
	p := &Panel{}
	rt := dualVantageStateFor(p)
	rt.sem = make(chan struct{}, 2)

	iranNode := &store.Node{ID: 10, Name: "ir-dns", Enabled: true, Joined: true, DNS: true, Info: store.NodeInfo{CC: "IR"}}
	foreignNode := &store.Node{ID: 20, Name: "de-edge", Enabled: true, Joined: true, L7: true, Info: store.NodeInfo{CC: "DE"}}
	rt.nodesFn = func() ([]*store.Node, error) { return []*store.Node{iranNode, foreignNode}, nil }

	var activeCalls, maxActiveCalls atomic.Int32
	rt.probeFn = func(_ context.Context, n *store.Node, domain string) (probe.DomainProbeResult, error) {
		if n.ID == iranNode.ID {
			cur := activeCalls.Add(1)
			for {
				prev := maxActiveCalls.Load()
				if cur <= prev || maxActiveCalls.CompareAndSwap(prev, cur) {
					break
				}
			}
			time.Sleep(25 * time.Millisecond)
			activeCalls.Add(-1)
		}
		return probe.DomainProbeResult{
			Domain:     domain,
			DNSIPs:     []string{"93.184.216.34"},
			TCP443OK:   true,
			TLSOK:      true,
			HTTPStatus: 200,
			ProbedAt:   time.Now().UnixMilli(),
		}, nil
	}

	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			dom := fmt.Sprintf("host%d.example.org", idx)
			if _, err := p.RunDualVantageCheck(context.Background(), dom, 2*time.Second); err != nil {
				t.Errorf("RunDualVantageCheck(%s): %v", dom, err)
			}
		}(i)
	}
	wg.Wait()

	if maxActiveCalls.Load() > 2 {
		t.Fatalf("concurrency cap exceeded: maxActiveCalls = %d, want <= 2", maxActiveCalls.Load())
	}
}

func TestDualVantageSuperadminRBAC(t *testing.T) {
	w := &webServer{p: &Panel{}}

	routes := w.dualVantageRoutes()
	if len(routes) != 2 {
		t.Fatalf("dualVantageRoutes() count = %d, want 2", len(routes))
	}
	for _, rt := range routes {
		if rt.Auth != "admin" || rt.AllowReseller || rt.h == nil {
			t.Fatalf("route %s %s must be superadmin-only (Auth=admin, AllowReseller=false)", rt.Method, rt.Path)
		}
	}

	resellerCtx := context.WithValue(context.Background(), adminObjKey, &store.Admin{ID: 2, Username: "reseller1", Role: "reseller", Enabled: true})
	superadminCtx := context.WithValue(context.Background(), adminObjKey, &store.Admin{ID: 1, Username: "root", Role: "superadmin", Enabled: true})

	for _, tc := range []struct {
		name    string
		method  string
		path    string
		body    string
		handler http.HandlerFunc
	}{
		{"get_direct_reseller", http.MethodGet, "/api/v1/probes/dual-vantage", "", w.probesDualVantageGet},
		{"post_direct_reseller", http.MethodPost, "/api/v1/probes/dual-vantage", `{"domain":"example.com"}`, w.probesDualVantagePost},
		{"get_guarded_reseller", http.MethodGet, "/api/v1/probes/dual-vantage", "", w.requireSuperadmin(w.probesDualVantageGet)},
		{"post_guarded_reseller", http.MethodPost, "/api/v1/probes/dual-vantage", `{"domain":"example.com"}`, w.requireSuperadmin(w.probesDualVantagePost)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body)).WithContext(resellerCtx)
			tc.handler(rec, req)
			if rec.Code != http.StatusForbidden {
				t.Fatalf("reseller got HTTP %d, want 403: %s", rec.Code, rec.Body.String())
			}
		})
	}

	// Superadmin passes RBAC on GET (returns empty items map).
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/probes/dual-vantage", nil).WithContext(superadminCtx)
	w.requireSuperadmin(w.probesDualVantageGet)(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("superadmin GET got HTTP %d, want 200: %s", rec.Code, rec.Body.String())
	}
}

func TestDualVantageAnalyticsAttachment(t *testing.T) {
	p := &Panel{}
	now := time.Date(2026, 12, 31, 13, 0, 0, 0, time.UTC)

	// Populate bounded dual-vantage cache directly (zero DB queries).
	p.SetCachedDualVantage(probe.DualVantageResult{
		Domain:          "cdn.example.org",
		Classification:  probe.DualVantageOpen,
		Reason:          "reachable_both_vantages",
		BypassCandidate: true,
		CheckedAt:       now.UnixMilli(),
	}, now)
	p.SetCachedDualVantage(probe.DualVantageResult{
		Domain:         "unrelated.example.net",
		Classification: probe.DualVantageFiltered,
		CheckedAt:      now.UnixMilli(),
	}, now)

	out := analyticsOutput{
		AnalyticsReport: store.AnalyticsReport{
			Domains: []store.AnalyticsDomain{
				{Dest: "cdn.example.org", AnalyticsBytes: store.AnalyticsBytes{Down: 90, Up: 10, Total: 100}},
				{Dest: "uncached.example.com", AnalyticsBytes: store.AnalyticsBytes{Down: 50, Up: 5, Total: 55}},
			},
		},
	}
	attachAnalyticsReachability(p, &out, now)

	badge, ok := out.DomainReachability["cdn.example.org"]
	if !ok || badge.Classification != probe.DualVantageOpen || !badge.BypassCandidate {
		t.Fatalf("expected open reachability badge for cdn.example.org, got %+v", out.DomainReachability)
	}
	if _, leaked := out.DomainReachability["unrelated.example.net"]; leaked {
		t.Fatalf("unrelated cached domain must not be attached to analytics response: %+v", out.DomainReachability)
	}
	if _, extra := out.DomainReachability["uncached.example.com"]; extra {
		t.Fatalf("uncached domain must not appear in domain_reachability: %+v", out.DomainReachability)
	}

	raw, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"domain_reachability"`) {
		t.Fatalf("marshaled analytics output missing domain_reachability key: %s", string(raw))
	}
}

func TestBlackholeRecommendationsFallthroughWildcardAndActiveL7(t *testing.T) {
	now := time.Date(2026, 12, 31, 13, 0, 0, 0, time.UTC)

	// Group A matches *.ea.com (first in priority).
	// Group B (enabled) ALSO matches domain:ea.com -> excluding from A exposes fallthrough to B!
	// Group C (disabled) matches domain:ea.com -> must NOT appear in FallthroughGroups.
	// Group D (enabled) matches domain:ea.com BUT already excludes *.blaze.ea.com -> must NOT appear.
	gA := &store.Group{
		ID:       1,
		Name:     "EA Primary",
		Enabled:  true,
		Position: 1,
		Layer:    "L7",
		NodeID:   1,
		Domains:  []string{"*.ea.com"},
	}
	gB := &store.Group{
		ID:       2,
		Name:     "Gaming Catchall",
		Enabled:  true,
		Position: 2,
		Layer:    "L7",
		NodeID:   1,
		Domains:  []string{"domain:ea.com"},
	}
	gC := &store.Group{
		ID:       3,
		Name:     "Disabled Catchall",
		Enabled:  false,
		Position: 3,
		Layer:    "L7",
		NodeID:   1,
		Domains:  []string{"domain:ea.com"},
	}
	gD := &store.Group{
		ID:             4,
		Name:           "EA Already Excluded",
		Enabled:        true,
		Position:       4,
		Layer:          "L7",
		NodeID:         1,
		Domains:        []string{"domain:ea.com"},
		ExcludeDomains: []string{"*.blaze.ea.com"},
	}
	groups := []*store.Group{gA, gB, gC, gD}

	keyBlaze := EvidenceKey{Client: "198.51.100.1", Domain: "ext-3-40-128-89.blaze.ea.com", GroupID: gA.ID, NodeID: 1, Layer: logs.L7}
	keyGRPC := EvidenceKey{Client: "198.51.100.1", Domain: "gateway.grpc.ea.com", GroupID: gA.ID, NodeID: 1, Layer: logs.L7}
	keyChal := EvidenceKey{Client: "198.51.100.1", Domain: "waf.ea.com", GroupID: gA.ID, NodeID: 1, Layer: logs.L7}

	activeL7 := ActiveL7Collection{
		ByKey: map[EvidenceKey]activeL7Summary{
			keyGRPC: {Count: 1, OldestStarted: now.Add(-30 * time.Minute).UnixMilli()},
		},
		NodeStatus: map[int64]NodeCoverageStatus{
			1: {NodeID: 1, NodeName: "edge-local", Local: true, ActiveL7Status: "complete", ActiveSampledAt: now.UnixMilli()},
		},
		NodesQueried:   1,
		NodesSucceeded: 1,
	}

	classified, _, _, _ := classifyScopedEvidence(scopedEvidenceInput{
		Now:           now,
		WindowStart:   now.Add(-60 * time.Minute),
		SettlingGrace: 15 * time.Second,
		DNSRows: []scopedDNSRow{
			{Key: keyBlaze, Queries: 4, Clients: 1, FirstDNSTS: now.Add(-10 * time.Minute).UnixMilli(), LastDNSTS: now.Add(-5 * time.Minute).UnixMilli()},
			{Key: keyGRPC, Queries: 4, Clients: 1, FirstDNSTS: now.Add(-10 * time.Minute).UnixMilli(), LastDNSTS: now.Add(-5 * time.Minute).UnixMilli()},
			{Key: keyChal, Queries: 4, Clients: 1, FirstDNSTS: now.Add(-10 * time.Minute).UnixMilli(), LastDNSTS: now.Add(-5 * time.Minute).UnixMilli()},
		},
		ActiveL7:    activeL7,
		LogCoverage: LogCoverageStatus{State: "complete", LastCommitAt: now.UnixMilli()},
		NodeMeta:    map[int64]nodeEvidenceMeta{1: {ID: 1, Name: "edge-local", Local: true, Enabled: true, L7: true, Joined: true, PollStatus: "local"}},
		GroupNames:  map[int64]string{gA.ID: gA.Name, gB.ID: gB.Name, gC.ID: gC.Name, gD.ID: gD.Name},
		Probes: map[string]ProbeEvidence{
			"ext-3-40-128-89.blaze.ea.com": {
				Domain:         "ext-3-40-128-89.blaze.ea.com",
				Status:         "inconclusive",
				CheckedAt:      now.UnixMilli(),
				Fresh:          true,
				KnownTCP:       true,
				TCPUnreachable: true,
			},
			// Even if cached probe reports TCPUnreachable, active long-lived L7 stream must NEVER false-positive.
			"gateway.grpc.ea.com": {
				Domain:         "gateway.grpc.ea.com",
				Status:         "inconclusive",
				CheckedAt:      now.UnixMilli(),
				Fresh:          true,
				KnownTCP:       true,
				TCPUnreachable: true,
			},
			// Challenge probe must remain conservative (TCPUnreachable false -> no blackhole recommendation).
			"waf.ea.com": {
				Domain:         "waf.ea.com",
				Status:         "inconclusive",
				CheckedAt:      now.UnixMilli(),
				Fresh:          true,
				Challenge:      true,
				TCPUnreachable: true,
			},
		},
	})

	findings := make([]MonitorEvidenceFinding, 0, len(classified))
	for _, item := range classified {
		findings = append(findings, monitorEvidenceFindingFromClassified(item))
	}
	enrichMonitorBlackholeFindings(findings, groups, nil, activeL7, nil)

	byDom := make(map[string]MonitorEvidenceFinding, len(findings))
	for _, f := range findings {
		byDom[f.Domain] = f
	}

	// 1. Confirmed TCP-unreachable L7 blackhole finding gets wildcard folding, M5 fallthrough warning, and actions.
	blaze, ok := byDom["ext-3-40-128-89.blaze.ea.com"]
	if !ok {
		t.Fatalf("missing finding for ext-3-40-128-89.blaze.ea.com; got %+v", findings)
	}
	if blaze.Category != DiagCatL7NoConn || !blaze.TCPUnreachable {
		t.Fatalf("blaze finding = %+v, want l7_no_conn + TCPUnreachable", blaze)
	}
	if blaze.SuggestedWildcard != "*.blaze.ea.com" {
		t.Errorf("SuggestedWildcard = %q, want %q", blaze.SuggestedWildcard, "*.blaze.ea.com")
	}
	if !slices.Equal(blaze.FallthroughGroups, []string{"Gaming Catchall"}) {
		t.Errorf("FallthroughGroups = %v, want [Gaming Catchall]", blaze.FallthroughGroups)
	}
	for _, act := range []string{"exclude_l7", "move_l4", "dismiss"} {
		if !slices.Contains(blaze.RecommendedActions, act) {
			t.Errorf("RecommendedActions = %v, missing %q", blaze.RecommendedActions, act)
		}
	}

	// 2. Active long-lived L7 stream (gRPC/WebSocket) is NEVER false-positived as blackhole.
	grpc, ok := byDom["gateway.grpc.ea.com"]
	if !ok {
		t.Fatalf("missing finding for gateway.grpc.ea.com; got %+v", findings)
	}
	if grpc.Category != DiagCatL7Active || grpc.L7ActiveConns != 1 {
		t.Fatalf("gateway.grpc.ea.com = %+v, want l7_active with 1 active conn", grpc)
	}
	if grpc.TCPUnreachable || grpc.SuggestedWildcard != "" || len(grpc.FallthroughGroups) != 0 || len(grpc.RecommendedActions) != 0 {
		t.Errorf("active long-lived L7 stream must not receive blackhole recommendations, got %+v", grpc)
	}

	// 3. Challenge probe does not emit blackhole recommendations.
	chal, ok := byDom["waf.ea.com"]
	if !ok {
		t.Fatalf("missing finding for waf.ea.com; got %+v", findings)
	}
	if chal.TCPUnreachable || len(chal.RecommendedActions) != 0 || len(chal.FallthroughGroups) != 0 {
		t.Errorf("challenge probe must not emit blackhole recommendations, got %+v", chal)
	}

	// 4. Optional DB-backed end-to-end check when PostgreSQL test DB is configured.
	t.Run("postgres_integration", func(t *testing.T) {
		cfg, cleanup := store.TestDBConfig(t, func(c *store.Config) { c.DisableTimescale = true })
		defer cleanup()

		p, err := OpenWithConfig(t.TempDir(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer p.Close()

		ctx := context.Background()
		p.Logs = logs.New(p.DB, 1024, p.Log)

		localNode := &store.Node{Name: "edge-local", Local: true, Enabled: true, L7: true, L4: true, Joined: true}
		if err := p.DB.SaveNode(localNode); err != nil {
			t.Fatal(err)
		}
		dbGA := &store.Group{Name: "EA Primary", Enabled: true, Position: 1, Layer: "L7", NodeID: localNode.ID, Domains: []string{"*.ea.com"}}
		dbGB := &store.Group{Name: "Gaming Catchall", Enabled: true, Position: 2, Layer: "L7", NodeID: localNode.ID, Domains: []string{"domain:ea.com"}}
		for _, g := range []*store.Group{dbGA, dbGB} {
			if err := p.DB.SaveGroup(g); err != nil {
				t.Fatal(err)
			}
		}
		_, err = p.DB.Pool.Exec(ctx, `
			INSERT INTO dns_logs(id, ts, client, domain, qtype, group_id, node_id, layer, rcode, answer) VALUES
			(1, $1::timestamptz - interval '10 minutes', '198.51.100.1', 'ext-3-40-128-89.blaze.ea.com', 1, $2, $3, 1, 0, '198.51.100.1'),
			(2, $1::timestamptz - interval '9 minutes',  '198.51.100.1', 'ext-3-40-128-89.blaze.ea.com', 1, $2, $3, 1, 0, '198.51.100.1')
		`, now, dbGA.ID, localNode.ID)
		if err != nil {
			t.Fatal(err)
		}

		cache := newBoundedProbeCache(64, monitorProbeCacheTTL)
		cache.Set("ext-3-40-128-89.blaze.ea.com", now, ProbeEvidence{
			Domain:         "ext-3-40-128-89.blaze.ea.com",
			Status:         "inconclusive",
			CheckedAt:      now.UnixMilli(),
			Fresh:          true,
			KnownTCP:       true,
			TCPUnreachable: true,
		})
		fanout := activeL7FanoutOptions{
			Now:        func() time.Time { return now },
			FetchLocal: func(_ string) ([]engine.ActiveL7Conn, bool) { return nil, true },
		}
		got, _, err := p.evaluateMonitorL7Evidence(ctx, now, []*store.Group{dbGA, dbGB}, monitorEvidenceOptions{
			AllowBackgroundProbe: false,
			Fanout:               fanout,
			Cache:                cache,
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != 1 || got[0].SuggestedWildcard != "*.blaze.ea.com" || !slices.Equal(got[0].FallthroughGroups, []string{"Gaming Catchall"}) {
			t.Fatalf("unexpected postgres evaluateMonitorL7Evidence findings: %+v", got)
		}
	})
}

func TestDualVantageAnalyticsDomainsPaginationAttachment(t *testing.T) {
	p := &Panel{}
	now := time.Date(2026, 12, 31, 13, 0, 0, 0, time.UTC)

	p.SetCachedDualVantage(probe.DualVantageResult{
		Domain:          "page1.example.org",
		Classification:  probe.DualVantageOpen,
		Reason:          "reachable_both_vantages",
		BypassCandidate: true,
		CheckedAt:       now.UnixMilli(),
	}, now)
	p.SetCachedDualVantage(probe.DualVantageResult{
		Domain:         "page2.example.net",
		Classification: probe.DualVantageSanctioned,
		Reason:         "iran_geo_blocked",
		CheckedAt:      now.UnixMilli(),
	}, now)

	page1 := analyticsDomainTrafficResponse{
		Items: []analyticsDomainTrafficItem{
			{DomainTrafficRow: store.DomainTrafficRow{Dest: "page1.example.org", Total: 100}},
			{DomainTrafficRow: store.DomainTrafficRow{Dest: "uncached.example.com", Total: 50}},
		},
		Total:  3,
		Limit:  2,
		Offset: 0,
	}
	attachAnalyticsDomainsReachability(p, &page1, now)

	if badge, ok := page1.DomainReachability["page1.example.org"]; !ok || badge.Classification != probe.DualVantageOpen || !badge.BypassCandidate {
		t.Fatalf("page1 missing open badge for page1.example.org: %+v", page1.DomainReachability)
	}
	if _, leaked := page1.DomainReachability["page2.example.net"]; leaked {
		t.Fatalf("page1 must not include cached domain from page2: %+v", page1.DomainReachability)
	}
	if _, extra := page1.DomainReachability["uncached.example.com"]; extra {
		t.Fatalf("page1 must not include uncached domain: %+v", page1.DomainReachability)
	}
	raw, err := json.Marshal(page1)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"domain_reachability"`) {
		t.Fatalf("paginated response JSON missing domain_reachability: %s", string(raw))
	}

	page2 := analyticsDomainTrafficResponse{
		Items: []analyticsDomainTrafficItem{
			{DomainTrafficRow: store.DomainTrafficRow{Dest: "page2.example.net", Total: 25}},
		},
		Total:  3,
		Limit:  2,
		Offset: 2,
	}
	attachAnalyticsDomainsReachability(p, &page2, now)
	if badge, ok := page2.DomainReachability["page2.example.net"]; !ok || badge.Classification != probe.DualVantageSanctioned {
		t.Fatalf("page2 missing sanctioned badge for page2.example.net: %+v", page2.DomainReachability)
	}
	if _, leaked := page2.DomainReachability["page1.example.org"]; leaked {
		t.Fatalf("page2 must not include cached domain from page1: %+v", page2.DomainReachability)
	}

	t.Run("postgres_integration", func(t *testing.T) {
		cfg, cleanup := store.TestDBConfig(t, func(c *store.Config) { c.DisableTimescale = true })
		defer cleanup()

		dbPanel, err := OpenWithConfig(t.TempDir(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer dbPanel.Close()

		ctx := context.Background()
		n := &store.Node{Name: "edge-ir", Enabled: true, Joined: true, L7: true, Info: store.NodeInfo{CC: "IR"}}
		if err := dbPanel.DB.SaveNode(n); err != nil {
			t.Fatal(err)
		}
		bucket := time.Now().UTC().Truncate(time.Hour).Add(-15 * time.Minute)
		if _, err := dbPanel.DB.Pool.Exec(ctx, `
			INSERT INTO roll_domain_traffic(bucket, node_id, group_id, dest, via_xray, up, down, conns) VALUES
			($1, $2, 1, 'alpha.example.org', false, 100, 900, 5),
			($1, $2, 1, 'beta.example.org', false, 50, 450, 3)
		`, bucket, n.ID); err != nil {
			t.Fatal(err)
		}

		checkAt := time.Now().UTC()
		dbPanel.SetCachedDualVantage(probe.DualVantageResult{
			Domain:          "alpha.example.org",
			Classification:  probe.DualVantageOpen,
			BypassCandidate: true,
			CheckedAt:       checkAt.UnixMilli(),
		}, checkAt)
		dbPanel.SetCachedDualVantage(probe.DualVantageResult{
			Domain:         "beta.example.org",
			Classification: probe.DualVantageFiltered,
			CheckedAt:      checkAt.UnixMilli(),
		}, checkAt)

		w := newWebServer(dbPanel)
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/api/v1/analytics/domains?range=24h&limit=1&offset=0", nil)
		w.analyticsDomains(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("HTTP %d: %s", rec.Code, rec.Body.String())
		}
		var resp analyticsDomainTrafficResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatal(err)
		}
		if len(resp.Items) != 1 || resp.Items[0].Dest != "alpha.example.org" {
			t.Fatalf("unexpected page 1 items: %+v", resp.Items)
		}
		if badge, ok := resp.DomainReachability["alpha.example.org"]; !ok || badge.Classification != probe.DualVantageOpen {
			t.Fatalf("expected alpha.example.org reachability on page 1, got %+v", resp.DomainReachability)
		}
		if _, leaked := resp.DomainReachability["beta.example.org"]; leaked {
			t.Fatalf("page 1 leaked page 2 reachability: %+v", resp.DomainReachability)
		}
	})
}

func TestDualVantageRecheckUnknownOverwritesStaleCache(t *testing.T) {
	p := &Panel{}
	w := newWebServer(p)
	superadminCtx := context.WithValue(context.Background(), adminObjKey, &store.Admin{ID: 1, Username: "root", Role: "superadmin", Enabled: true})

	iranNode := &store.Node{ID: 10, Name: "ir-dns", Enabled: true, Joined: true, DNS: true, Info: store.NodeInfo{CC: "IR"}}
	foreignNode := &store.Node{ID: 20, Name: "de-edge", Enabled: true, Joined: true, L7: true, Info: store.NodeInfo{CC: "DE"}}

	now := time.Date(2026, 12, 31, 13, 0, 0, 0, time.UTC)
	var currentNodes []*store.Node
	var nodesErr error
	var iranProbeErr error

	rt := dualVantageStateFor(p)
	rt.nowFn = func() time.Time { return now }
	rt.nodesFn = func() ([]*store.Node, error) { return currentNodes, nodesErr }
	rt.probeFn = func(_ context.Context, n *store.Node, domain string) (probe.DomainProbeResult, error) {
		if n.ID == iranNode.ID && iranProbeErr != nil {
			return probe.DomainProbeResult{Domain: domain}, iranProbeErr
		}
		return probe.DomainProbeResult{
			Domain:     domain,
			DNSIPs:     []string{"93.184.216.34"},
			TCP443OK:   true,
			TLSOK:      true,
			HTTPStatus: 200,
			ProbedAt:   now.UnixMilli(),
		}, nil
	}

	seedOpen := func() {
		t.Helper()
		nodesErr = nil
		iranProbeErr = nil
		currentNodes = []*store.Node{iranNode, foreignNode}
		now = now.Add(time.Minute)
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/api/v1/probes/dual-vantage", strings.NewReader(`{"domain":"cdn.example.org"}`)).WithContext(superadminCtx)
		w.probesDualVantagePost(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("seed open POST status = %d: %s", rec.Code, rec.Body.String())
		}
		snap := p.CachedDualVantageSnapshot(now)
		if got := snap["cdn.example.org"]; got.Classification != probe.DualVantageOpen || !got.BypassCandidate {
			t.Fatalf("expected seeded open cache entry, got %+v", got)
		}
	}

	// 1. Re-check with missing Iran vantage MUST overwrite stale open cache entry with unknown.
	seedOpen()
	currentNodes = []*store.Node{foreignNode}
	now = now.Add(time.Minute)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/probes/dual-vantage", strings.NewReader(`{"domain":"cdn.example.org"}`)).WithContext(superadminCtx)
	w.probesDualVantagePost(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("recheck missing iran status = %d: %s", rec.Code, rec.Body.String())
	}
	reloaded := p.CachedDualVantageSnapshot(now)["cdn.example.org"]
	if reloaded.Classification != probe.DualVantageUnknown || reloaded.Reason != "missing_iran_vantage" || reloaded.BypassCandidate {
		t.Fatalf("stale open cache was not overwritten by missing_iran_vantage: %+v", reloaded)
	}

	// 2. Re-check with missing Foreign vantage MUST overwrite stale open cache entry with unknown.
	seedOpen()
	currentNodes = []*store.Node{iranNode}
	now = now.Add(time.Minute)
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/v1/probes/dual-vantage", strings.NewReader(`{"domain":"cdn.example.org"}`)).WithContext(superadminCtx)
	w.probesDualVantagePost(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("recheck missing foreign status = %d: %s", rec.Code, rec.Body.String())
	}
	reloaded = p.CachedDualVantageSnapshot(now)["cdn.example.org"]
	if reloaded.Classification != probe.DualVantageUnknown || reloaded.Reason != "missing_foreign_vantage" || reloaded.BypassCandidate {
		t.Fatalf("stale open cache was not overwritten by missing_foreign_vantage: %+v", reloaded)
	}

	// 3. Re-check with probe execution error MUST overwrite stale open cache entry with unknown.
	seedOpen()
	iranProbeErr = errors.New("agent unreachable")
	now = now.Add(time.Minute)
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/v1/probes/dual-vantage", strings.NewReader(`{"domain":"cdn.example.org"}`)).WithContext(superadminCtx)
	w.probesDualVantagePost(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("recheck probe error status = %d: %s", rec.Code, rec.Body.String())
	}
	reloaded = p.CachedDualVantageSnapshot(now)["cdn.example.org"]
	if reloaded.Classification != probe.DualVantageUnknown || reloaded.Reason != "iran_probe_error" || reloaded.BypassCandidate {
		t.Fatalf("stale open cache was not overwritten by iran_probe_error: %+v", reloaded)
	}

	// 4. Re-check with vantage load error MUST also clear/overwrite stale open bypass recommendation.
	seedOpen()
	nodesErr = errors.New("db unavailable")
	now = now.Add(time.Minute)
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/v1/probes/dual-vantage", strings.NewReader(`{"domain":"cdn.example.org"}`)).WithContext(superadminCtx)
	w.probesDualVantagePost(rec, req)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("recheck nodes error status = %d, want 500: %s", rec.Code, rec.Body.String())
	}
	reloaded = p.CachedDualVantageSnapshot(now)["cdn.example.org"]
	if reloaded.Classification != probe.DualVantageUnknown || reloaded.BypassCandidate {
		t.Fatalf("stale open cache was not overwritten on nodes load error: %+v", reloaded)
	}
}

func TestDualVantageSingleFlightCoalescing(t *testing.T) {
	p := &Panel{}
	rt := dualVantageStateFor(p)
	rt.sem = make(chan struct{}, 4)

	iranNode := &store.Node{ID: 10, Name: "ir-dns", Enabled: true, Joined: true, DNS: true, Info: store.NodeInfo{CC: "IR"}}
	foreignNode := &store.Node{ID: 20, Name: "de-edge", Enabled: true, Joined: true, L7: true, Info: store.NodeInfo{CC: "DE"}}
	rt.nodesFn = func() ([]*store.Node, error) { return []*store.Node{iranNode, foreignNode}, nil }

	started := make(chan struct{}, 10)
	release := make(chan struct{})
	var iranCalls, foreignCalls atomic.Int32

	rt.probeFn = func(_ context.Context, n *store.Node, domain string) (probe.DomainProbeResult, error) {
		if n.ID == iranNode.ID {
			iranCalls.Add(1)
			started <- struct{}{}
			<-release
		} else {
			foreignCalls.Add(1)
		}
		return probe.DomainProbeResult{
			Domain:     domain,
			DNSIPs:     []string{"93.184.216.34"},
			TCP443OK:   true,
			TLSOK:      true,
			HTTPStatus: 200,
			ProbedAt:   time.Now().UnixMilli(),
		}, nil
	}

	variants := []string{"CDN.Example.ORG.", "cdn.example.org", "cdn.example.org.", "  CDN.EXAMPLE.ORG  ", "cdn.example.org"}
	results := make([]probe.DualVantageResult, len(variants))
	errs := make([]error, len(variants))

	var wg sync.WaitGroup
	// Launch the first caller and wait until its probe is actively in flight.
	wg.Add(1)
	go func() {
		defer wg.Done()
		results[0], errs[0] = p.RunDualVantageCheck(context.Background(), variants[0], 5*time.Second)
	}()
	<-started

	// Launch duplicate concurrent callers for the same normalized domain.
	for i := 1; i < len(variants); i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			results[idx], errs[idx] = p.RunDualVantageCheck(context.Background(), variants[idx], 5*time.Second)
		}(i)
	}
	time.Sleep(30 * time.Millisecond)
	close(release)
	wg.Wait()

	if iranCalls.Load() != 1 || foreignCalls.Load() != 1 {
		t.Fatalf("expected single-flight to execute 1 probe pair, got iran=%d foreign=%d", iranCalls.Load(), foreignCalls.Load())
	}
	for i := range variants {
		if errs[i] != nil {
			t.Fatalf("caller %d (%q) error: %v", i, variants[i], errs[i])
		}
		if results[i].Domain != "cdn.example.org" || results[i].Classification != probe.DualVantageOpen || !results[i].BypassCandidate {
			t.Fatalf("caller %d unexpected result: %+v", i, results[i])
		}
	}

	// After completion, a subsequent check runs a fresh probe pair.
	if _, err := p.RunDualVantageCheck(context.Background(), "cdn.example.org", 5*time.Second); err != nil {
		t.Fatalf("post-completion check error: %v", err)
	}
	if iranCalls.Load() != 2 || foreignCalls.Load() != 2 {
		t.Fatalf("expected second probe pair after flight completion, got iran=%d foreign=%d", iranCalls.Load(), foreignCalls.Load())
	}
}

func TestDualVantageDeadlineBeforeSemaphoreAndBoundedBacklog(t *testing.T) {
	p := &Panel{}
	w := newWebServer(p)
	superadminCtx := context.WithValue(context.Background(), adminObjKey, &store.Admin{ID: 1, Username: "root", Role: "superadmin", Enabled: true})

	rt := dualVantageStateFor(p)
	rt.sem = make(chan struct{}, 1)
	rt.maxBacklog = 2 // 1 active + 1 queued; 3rd unique domain must be rejected immediately with 429.

	iranNode := &store.Node{ID: 10, Name: "ir-dns", Enabled: true, Joined: true, DNS: true, Info: store.NodeInfo{CC: "IR"}}
	foreignNode := &store.Node{ID: 20, Name: "de-edge", Enabled: true, Joined: true, L7: true, Info: store.NodeInfo{CC: "DE"}}
	rt.nodesFn = func() ([]*store.Node, error) { return []*store.Node{iranNode, foreignNode}, nil }

	activeStarted := make(chan struct{}, 2)
	releaseActive := make(chan struct{})
	rt.probeFn = func(ctx context.Context, n *store.Node, domain string) (probe.DomainProbeResult, error) {
		if domain == "active.example.org" && n.ID == iranNode.ID {
			activeStarted <- struct{}{}
			select {
			case <-releaseActive:
			case <-ctx.Done():
				return probe.DomainProbeResult{Domain: domain}, ctx.Err()
			}
		}
		return probe.DomainProbeResult{
			Domain:     domain,
			DNSIPs:     []string{"93.184.216.34"},
			TCP443OK:   true,
			TLSOK:      true,
			HTTPStatus: 200,
			ProbedAt:   time.Now().UnixMilli(),
		}, nil
	}

	// 1. Occupy the single semaphore slot with active.example.org.
	activeDone := make(chan error, 1)
	go func() {
		_, err := p.RunDualVantageCheck(context.Background(), "active.example.org", 5*time.Second)
		activeDone <- err
	}()
	<-activeStarted

	// 2. Queue a second domain whose 500ms deadline starts BEFORE acquiring the semaphore.
	queuedStart := time.Now()
	queuedDone := make(chan error, 1)
	go func() {
		_, err := p.RunDualVantageCheck(context.Background(), "queued.example.org", 500*time.Millisecond)
		queuedDone <- err
	}()

	// Wait briefly until queued.example.org has registered in the backlog.
	deadline := time.Now().Add(300 * time.Millisecond)
	for time.Now().Before(deadline) {
		rt.mu.Lock()
		n := rt.inFlightFlights
		rt.mu.Unlock()
		if n == 2 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	// 3. A third distinct domain exceeds maxBacklog=2 and MUST fail fast with 429 Too Many Requests.
	overflowStart := time.Now()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/probes/dual-vantage", strings.NewReader(`{"domain":"overflow.example.org"}`)).WithContext(superadminCtx)
	w.probesDualVantagePost(rec, req)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("overflow POST status = %d, want 429: %s", rec.Code, rec.Body.String())
	}
	if time.Since(overflowStart) > 250*time.Millisecond {
		t.Fatalf("overflow POST took too long (%v); expected immediate rejection", time.Since(overflowStart))
	}

	// 4. queued.example.org MUST time out at its 500ms deadline even while active.example.org still holds rt.sem!
	select {
	case err := <-queuedDone:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("queued check err = %v, want context.DeadlineExceeded", err)
		}
		elapsed := time.Since(queuedStart)
		if elapsed > 2*time.Second {
			t.Fatalf("queued check waited %v; deadline was not established before semaphore", elapsed)
		}
	case <-time.After(2 * time.Second):
		close(releaseActive)
		t.Fatal("queued check did not respect its deadline while waiting for semaphore")
	}

	// 5. Release active.example.org and verify it finishes cleanly.
	close(releaseActive)
	if err := <-activeDone; err != nil {
		t.Fatalf("active check failed: %v", err)
	}
}

func TestBlackholeGroupWideActiveStreamSafetyAndFallthroughEligibility(t *testing.T) {
	now := time.Date(2026, 12, 31, 13, 0, 0, 0, time.UTC)

	edge1 := &store.Node{ID: 1, Name: "edge-1", Enabled: true, Joined: true, L7: true, L4: true}
	edge2 := &store.Node{ID: 2, Name: "edge-2", Enabled: true, Joined: true, L7: true, L4: false}
	disabledEdge := &store.Node{ID: 3, Name: "edge-off", Enabled: false, Joined: true, L7: true, L4: true}
	nodes := []*store.Node{edge1, edge2, disabledEdge}

	gPrimary := &store.Group{
		ID:       1,
		Name:     "EA Primary",
		Enabled:  true,
		Position: 1,
		Layer:    "L7",
		NodeIDs:  []int64{edge1.ID, edge2.ID},
		Domains:  []string{"*.ea.com"},
	}
	gValidL7 := &store.Group{
		ID:       2,
		Name:     "Valid L7 Fallthrough",
		Enabled:  true,
		Position: 2,
		Layer:    "L7",
		NodeID:   edge1.ID,
		Domains:  []string{"domain:ea.com"},
	}
	gValidL4 := &store.Group{
		ID:       3,
		Name:     "Valid L4 Fallthrough",
		Enabled:  true,
		Position: 3,
		Layer:    "L4",
		NodeID:   edge1.ID,
		PoolIP:   "10.20.0.1",
		Domains:  []string{"domain:ea.com"},
	}
	gDisabled := &store.Group{
		ID:       4,
		Name:     "Disabled Group",
		Enabled:  false,
		Position: 4,
		Layer:    "L7",
		NodeID:   edge1.ID,
		Domains:  []string{"domain:ea.com"},
	}
	gNoRules := &store.Group{
		ID:       5,
		Name:     "Empty Rules Group",
		Enabled:  true,
		Position: 5,
		Layer:    "L7",
		NodeID:   edge1.ID,
		Domains:  []string{"", "   "},
	}
	gL4BadPool := &store.Group{
		ID:       6,
		Name:     "L4 Bad PoolIP",
		Enabled:  true,
		Position: 6,
		Layer:    "L4",
		NodeID:   edge1.ID,
		PoolIP:   "not-an-ip",
		Domains:  []string{"domain:ea.com"},
	}
	gL4NoL4Node := &store.Group{
		ID:       7,
		Name:     "L4 Non-L4 Node",
		Enabled:  true,
		Position: 7,
		Layer:    "L4",
		NodeID:   edge2.ID, // edge2.L4 == false
		PoolIP:   "10.20.0.2",
		Domains:  []string{"domain:ea.com"},
	}
	gDisabledNode := &store.Group{
		ID:       8,
		Name:     "Disabled Node Target",
		Enabled:  true,
		Position: 8,
		Layer:    "L7",
		NodeID:   disabledEdge.ID,
		Domains:  []string{"domain:ea.com"},
	}
	gNoTarget := &store.Group{
		ID:       9,
		Name:     "No Target Node",
		Enabled:  true,
		Position: 9,
		Layer:    "L7",
		Domains:  []string{"domain:ea.com"},
	}
	groups := []*store.Group{gPrimary, gValidL7, gValidL4, gDisabled, gNoRules, gL4BadPool, gL4NoL4Node, gDisabledNode, gNoTarget}

	// Verify M1: buildFallthroughIndex ONLY includes groups eligible for runtime routing with valid rules.
	idx := buildFallthroughIndex(groups, nodes, nil)
	gotEligibleIDs := make([]int64, 0, len(idx))
	for _, entry := range idx {
		gotEligibleIDs = append(gotEligibleIDs, entry.id)
	}
	if !slices.Equal(gotEligibleIDs, []int64{gPrimary.ID, gValidL7.ID, gValidL4.ID}) {
		t.Fatalf("buildFallthroughIndex eligible IDs = %v, want [%d %d %d]", gotEligibleIDs, gPrimary.ID, gValidL7.ID, gValidL4.ID)
	}

	// Verify I11: active L7 stream on ANY client or ANY edge in (GroupID, Domain) suppresses exclude_l7 and move_l4.
	findings := []MonitorEvidenceFinding{
		{
			Scope:          EvidenceKey{Client: "198.51.100.1", Domain: "same-edge-other-client.ea.com", GroupID: gPrimary.ID, NodeID: edge1.ID, Layer: logs.L7},
			Domain:         "same-edge-other-client.ea.com",
			GroupID:        gPrimary.ID,
			NodeID:         edge1.ID,
			Category:       DiagCatL7NoConn,
			TCPUnreachable: true,
			L7ActiveConns:  0,
		},
		{
			Scope:          EvidenceKey{Client: "198.51.100.1", Domain: "other-edge-other-client.ea.com", GroupID: gPrimary.ID, NodeID: edge1.ID, Layer: logs.L7},
			Domain:         "other-edge-other-client.ea.com",
			GroupID:        gPrimary.ID,
			NodeID:         edge1.ID,
			Category:       DiagCatL7NoConn,
			TCPUnreachable: true,
			L7ActiveConns:  0,
		},
		{
			Scope:          EvidenceKey{Client: "198.51.100.1", Domain: "truly-blackholed.blaze.ea.com", GroupID: gPrimary.ID, NodeID: edge1.ID, Layer: logs.L7},
			Domain:         "truly-blackholed.blaze.ea.com",
			GroupID:        gPrimary.ID,
			NodeID:         edge1.ID,
			Category:       DiagCatL7NoConn,
			TCPUnreachable: true,
			L7ActiveConns:  0,
		},
	}

	activeL7 := ActiveL7Collection{
		ByKey: map[EvidenceKey]activeL7Summary{
			// Another client on the same edge has an active stream in gPrimary.
			{Client: "198.51.100.2", Domain: "same-edge-other-client.ea.com", GroupID: gPrimary.ID, NodeID: edge1.ID, Layer: logs.L7}: {
				Count: 1, OldestStarted: now.Add(-5 * time.Minute).UnixMilli(),
			},
			// Another client on a DIFFERENT edge has an active stream in gPrimary.
			{Client: "198.51.100.3", Domain: "other-edge-other-client.ea.com", GroupID: gPrimary.ID, NodeID: edge2.ID, Layer: logs.L7}: {
				Count: 2, OldestStarted: now.Add(-10 * time.Minute).UnixMilli(),
			},
			// An active stream in a DIFFERENT group (gValidL7) must NOT suppress gPrimary's truly-blackholed finding.
			{Client: "198.51.100.4", Domain: "truly-blackholed.blaze.ea.com", GroupID: gValidL7.ID, NodeID: edge1.ID, Layer: logs.L7}: {
				Count: 1, OldestStarted: now.Add(-3 * time.Minute).UnixMilli(),
			},
		},
	}

	enrichMonitorBlackholeFindings(findings, groups, nodes, activeL7, nil)

	byDom := make(map[string]MonitorEvidenceFinding, len(findings))
	for _, f := range findings {
		byDom[f.Domain] = f
	}

	for _, dom := range []string{"same-edge-other-client.ea.com", "other-edge-other-client.ea.com"} {
		f := byDom[dom]
		if slices.Contains(f.RecommendedActions, "exclude_l7") || slices.Contains(f.RecommendedActions, "move_l4") {
			t.Errorf("%s has group-wide active L7 stream; must NOT recommend exclude_l7 or move_l4, got %v", dom, f.RecommendedActions)
		}
	}

	bh := byDom["truly-blackholed.blaze.ea.com"]
	for _, act := range []string{"exclude_l7", "move_l4", "dismiss"} {
		if !slices.Contains(bh.RecommendedActions, act) {
			t.Errorf("truly-blackholed.blaze.ea.com missing %q in RecommendedActions=%v", act, bh.RecommendedActions)
		}
	}
	if !slices.Equal(bh.FallthroughGroups, []string{"Valid L7 Fallthrough", "Valid L4 Fallthrough"}) {
		t.Errorf("truly-blackholed.blaze.ea.com FallthroughGroups = %v, want [Valid L7 Fallthrough Valid L4 Fallthrough]", bh.FallthroughGroups)
	}
}
