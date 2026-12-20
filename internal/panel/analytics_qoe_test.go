package panel

import (
	"encoding/csv"
	"net/http"
	"strings"
	"testing"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

func TestFormatAnalyticsDigestQoE(t *testing.T) {
	empty := FormatAnalyticsDigest(store.AnalyticsReport{}, analyticsCostROI{}, nil, "daily")
	for _, want := range []string{"Traffic: 0 B", "0 queries", "Cache hit: 0.0%", "p95/p99: 0/0ms", "SERVFAIL: 0", "Active clients: 0", "Abuse alerts: 0"} {
		if !strings.Contains(empty, want) {
			t.Errorf("empty digest missing %q: %s", want, empty)
		}
	}
	r := store.AnalyticsReport{Comparison: store.AnalyticsComparison{TotalBytes: 1024, CacheHitPct: 75, ServfailPct: 5, L7FailurePct: 25, ActiveClients: 3}, DNSNodeQoE: []store.AnalyticsDNSNodeQoE{{Queries: 20, Servfail: 1, P95: 10, P99: 20}}, Domains: []store.AnalyticsDomain{{Dest: "example.org", AnalyticsBytes: store.AnalyticsBytes{Total: 1024}}}, Abuse: store.AnalyticsAbuseReport{IPHopping: []store.AnalyticsIPHopper{{}}, Spikes: []store.AnalyticsSpike{{}}}}
	text := FormatAnalyticsDigest(r, analyticsCostROI{ExpensiveBytes: 1024, DirectForeignBytes: 2048, EstimatedSavedBytes: 2048}, nil, "weekly")
	for _, want := range []string{"weekly", "Traffic: 1.0 KB", "Expensive (1x): 1.0 KB", "Foreign direct (0x): 2.0 KB", "Estimated saved: 2.0 KB", "20 queries", "75.0%", "10/20ms", "SERVFAIL: 1 (5.00%)", "25.00%", "Active clients: 3", "1 IP-hopping · 1 spikes", "example.org"} {
		if !strings.Contains(text, want) {
			t.Errorf("digest missing %q: %s", want, text)
		}
	}

	dup := store.AnalyticsReport{
		Domains: []store.AnalyticsDomain{
			{Dest: "shared.fastly.steamstatic.com", NodeID: 5, AnalyticsBytes: store.AnalyticsBytes{Total: 25 << 20}},
			{Dest: "shared.fastly.steamstatic.com", NodeID: 6, AnalyticsBytes: store.AnalyticsBytes{Total: 21 << 20}},
			{Dest: "cdn.steamusercontent.com", NodeID: 5, AnalyticsBytes: store.AnalyticsBytes{Total: 40 << 20}},
		},
	}
	dupText := FormatAnalyticsDigest(dup, analyticsCostROI{}, nil, "daily")
	if strings.Count(dupText, "shared.fastly.steamstatic.com") != 1 {
		t.Errorf("expected deduplicated domain in digest, got:\n%s", dupText)
	}
	if !strings.Contains(dupText, "1. shared.fastly.steamstatic.com (46.0 MB)") {
		t.Errorf("expected aggregated total (46.0 MB) ranked #1, got:\n%s", dupText)
	}
}

func TestAnalyticsQoEAccessAndExport(t *testing.T) {
	w, tok := newMCPTestWeb(t)
	h := w.api()
	a := &store.Admin{Username: "qoe-reseller", PassHash: "x", Role: "reseller", Enabled: true}
	if err := w.p.DB.CreateAdmin(a); err != nil {
		t.Fatal(err)
	}
	_, reseller, err := w.p.DB.NewTokenForAdmin(&a.ID, "qoe-reseller", 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, ep := range []struct{ method, path string }{{"GET", "/api/v1/analytics"}, {"GET", "/api/v1/analytics/live"}, {"GET", "/api/v1/analytics/domains"}, {"GET", "/api/v1/analytics/export?table=domains"}, {"POST", "/api/v1/analytics/digest/send"}, {"POST", "/api/v1/analytics/bypass"}} {
		t.Run(ep.path, func(t *testing.T) {
			rec := doAPI(t, h, ep.method, ep.path, reseller, nil)
			if rec.Code != http.StatusForbidden {
				t.Errorf("reseller status %d: %s", rec.Code, rec.Body)
			}
			rec = doAPI(t, h, ep.method, ep.path, tok, nil)
			if rec.Code == http.StatusForbidden || rec.Code == http.StatusUnauthorized {
				t.Errorf("superadmin status %d: %s", rec.Code, rec.Body)
			}
		})
	}
	for _, table := range []string{"domains", "services", "clients", "edge_qoe", "dns_qoe", "abuse"} {
		t.Run(table, func(t *testing.T) {
			rec := doAPI(t, h, "GET", "/api/v1/analytics/export?table="+table, tok, nil)
			if rec.Code != 200 {
				t.Fatalf("status %d: %s", rec.Code, rec.Body)
			}
			if got := rec.Header().Get("Content-Type"); got != "text/csv; charset=utf-8" {
				t.Errorf("content type %q", got)
			}
			if !strings.Contains(rec.Header().Get("Content-Disposition"), "attachment;") {
				t.Error("missing attachment")
			}
			rows, err := csv.NewReader(strings.NewReader(rec.Body.String())).ReadAll()
			if err != nil || len(rows) == 0 {
				t.Errorf("CSV rows %v: %v", rows, err)
			}
		})
	}
	rec := doAPI(t, h, "GET", "/api/v1/analytics/export?table=invalid", tok, nil)
	if rec.Code != 400 {
		t.Errorf("invalid table = %d", rec.Code)
	}
	rec = doAPI(t, h, "POST", "/api/v1/analytics/digest/send", tok, map[string]any{"period": "invalid"})
	if rec.Code != 400 {
		t.Errorf("invalid digest = %d", rec.Code)
	}
	api := config.LoadAPI(w.p.DB)
	api.MCPEnabled = true
	w.p.DB.PutJSON(config.KeyAPI, api)
	if _, bad, rpc := mcpCallTool(t, h, tok, "get_analytics_summary", map[string]any{}); bad {
		t.Errorf("superadmin MCP: %s", rpc)
	}
	if _, bad, rpc := mcpCallTool(t, h, reseller, "get_analytics_summary", map[string]any{}); !bad || !strings.Contains(rpc, "unknown tool") {
		t.Errorf("reseller MCP: %s", rpc)
	}

	// Telegram digest_mode validation
	for _, mode := range []string{"off", "daily", "weekly"} {
		rec = doAPI(t, h, "PUT", "/api/v1/settings/telegram", tok, map[string]any{"digest_mode": mode})
		if rec.Code != 200 {
			t.Errorf("telegram digest_mode=%q status %d: %s", mode, rec.Code, rec.Body)
		}
	}
	rec = doAPI(t, h, "PUT", "/api/v1/settings/telegram", tok, map[string]any{"digest_mode": "hourly"})
	if rec.Code != 400 {
		t.Errorf("invalid digest_mode status %d, want 400", rec.Code)
	}

	// CSV formula injection sanitization
	nd := &store.Node{Name: "csv-edge", L7: true, Enabled: true, Joined: true}
	if err := w.p.DB.SaveNode(nd); err != nil {
		t.Fatal(err)
	}
	grp := &store.Group{Name: "=CMD('calc')", NodeID: nd.ID, Domains: []string{"evil.example"}, Enabled: true}
	if err := w.p.DB.SaveGroup(grp); err != nil {
		t.Fatal(err)
	}
	if _, err := w.p.DB.Pool.Exec(t.Context(), `INSERT INTO roll_domain_traffic(bucket,node_id,group_id,dest,via_xray,up,down,conns) VALUES(NOW()-INTERVAL '5 minutes',$1,$2,'evil.example',false,10,20,1)`, nd.ID, grp.ID); err != nil {
		t.Fatal(err)
	}
	rec = doAPI(t, h, "GET", "/api/v1/analytics/export?table=services", tok, nil)
	if rec.Code != 200 {
		t.Fatalf("services export status %d: %s", rec.Code, rec.Body)
	}
	rows, err := csv.NewReader(strings.NewReader(rec.Body.String())).ReadAll()
	if err != nil || len(rows) < 2 {
		t.Fatalf("services CSV parse: %v %v", rows, err)
	}
	if rows[1][1] != "'=CMD('calc')" {
		t.Errorf("CSV formula injection not sanitized: got %q", rows[1][1])
	}
}
