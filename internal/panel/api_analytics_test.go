package panel

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

func TestAnalyticsReportsAndBypass(t *testing.T) {
	for _, plain := range []bool{false, true} {
		t.Run(fmt.Sprintf("plain-%t", plain), func(t *testing.T) {
			cfg, cleanup := store.TestDBConfig(t, func(c *store.Config) {
				c.DisableTimescale, c.PgBouncer, c.ExecMode = plain, true, "exec"
			})
			defer cleanup()
			p, err := OpenWithConfig(t.TempDir(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer p.Close()
			ctx := context.Background()
			for _, node := range []*store.Node{
				{Name: "foreign", L7: true, Enabled: true, Joined: true, Info: store.NodeInfo{CC: "DE"}},
				{Name: "iran", L7: true, Enabled: true, Joined: true, Info: store.NodeInfo{CC: "IR"}},
				{Name: "unknown", L7: true, Enabled: true, Joined: true},
			} {
				if err := p.DB.SaveNode(node); err != nil {
					t.Fatal(err)
				}
			}
			at := time.Now().UTC().Truncate(24 * time.Hour).Add(-24*time.Hour + 2*time.Hour + 5*time.Minute)
			shards := []string{
				`INSERT INTO roll_traffic VALUES($1,1,1,200,300,1)`,
				`INSERT INTO roll_outbound_traffic VALUES($1,1,'',false,8,2,1),($1,2,'',false,9,1,1),($1,3,'',false,7,3,1)`,
				`INSERT INTO roll_outbound_traffic SELECT $1,2,'route-'||i,true,i,0,1 FROM generate_series(1,10) i`,
				`INSERT INTO roll_domain_traffic VALUES($1,2,1,'cdn.example.org',true,4,36,1)`,
				`INSERT INTO roll_dns(bucket,node_id,group_id,layer,cc,rcode,n,ms,hits,slow,dot,latency) VALUES($1,2,1,1,'',0,10,20,7,0,10,ARRAY[0,0,10]::bigint[])`,
				`INSERT INTO node_sys_stats VALUES($1,1,25,40,50,0.5)`,
			}
			for _, sql := range shards {
				if _, err := p.DB.Pool.Exec(ctx, sql, at); err != nil {
					t.Fatal(err)
				}
			}
			if p.DB.HasTimescaleDB() {
				var aggregates, refreshJobs int
				if err := p.DB.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM timescaledb_information.continuous_aggregates WHERE view_schema = current_schema()`).Scan(&aggregates); err != nil || aggregates != 8 {
					t.Fatalf("continuous aggregates = %d, error = %v", aggregates, err)
				}
				if err := p.DB.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM timescaledb_information.jobs j JOIN timescaledb_information.continuous_aggregates a ON j.hypertable_name = a.view_name AND j.hypertable_schema = a.view_schema WHERE a.view_schema = current_schema() AND j.proc_name = 'policy_refresh_continuous_aggregate'`).Scan(&refreshJobs); err != nil || refreshJobs != 8 {
					t.Fatalf("continuous aggregate jobs = %d, error = %v", refreshJobs, err)
				}
				for _, source := range []string{"roll_traffic", "roll_dns", "roll_outbound_traffic", "roll_domain_traffic"} {
					for _, suffix := range []string{"_hour", "_day"} {
						var rerr error
						for attempt := 0; attempt < 10; attempt++ {
							_, rerr = p.DB.Pool.Exec(ctx, `CALL refresh_continuous_aggregate('`+source+suffix+`', NULL, NULL)`)
							if rerr == nil || !strings.Contains(rerr.Error(), "55P03") {
								break
							}
							time.Sleep(200 * time.Millisecond)
						}
						if rerr != nil {
							t.Fatal(rerr)
						}
					}
				}
			}
			w := newWebServer(p)
			getReport := func(period, filter string) analyticsOutput {
				t.Helper()
				rec := httptest.NewRecorder()
				from, to := at.Truncate(24*time.Hour), at.Truncate(24*time.Hour).Add(24*time.Hour)
				r := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/v1/analytics?from=%d&to=%d&period=%s%s", from.UnixMilli(), to.UnixMilli(), period, filter), nil)
				w.analytics(rec, r)
				if rec.Code != http.StatusOK {
					t.Fatalf("Analytics HTTP %d: %s", rec.Code, rec.Body.String())
				}
				var out analyticsOutput
				if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
					t.Fatal(err)
				}
				return out
			}
			for _, period := range []string{"5m", "1h", "1d"} {
				out := getReport(period, "")
				if len(out.Traffic) != 1 || out.Traffic[0].Total != 500 || len(out.DNS) != 1 || out.DNS[0].DoT != 10 || out.DNS[0].P95 != 2 || out.DNS[0].Misses != 3 || len(out.History) != 1 || !out.Database.PgBouncer || len(out.Domains) != 1 || out.Domains[0].Total != 40 {
					t.Fatalf("unexpected %s report: %+v", period, out)
				}
				cost := map[string]int64{}
				for _, item := range out.Cost {
					cost[item.Label] = item.Total
				}
				if len(cost) != 12 || cost["Foreign Direct"] != 10 || cost["Iran Direct"] != 10 || cost["Other Direct"] != 10 || cost["Other"] != 3 {
					t.Fatalf("unexpected %s report cost: %v", period, cost)
				}
			}
			filtered := getReport("5m", "&node_id=1")
			if len(filtered.Domains) != 0 || len(filtered.Cost) != 1 || filtered.Cost[0].Label != "Foreign Direct" {
				t.Fatalf("node filter returned %+v", filtered)
			}
			unconfirmed := httptest.NewRecorder()
			w.analyticsBypass(unconfirmed, httptest.NewRequest(http.MethodPost, "/api/v1/analytics/bypass", strings.NewReader(`{"domain":"cdn.example.org"}`)))
			if unconfirmed.Code != http.StatusBadRequest || !strings.Contains(unconfirmed.Body.String(), "confirm_global") {
				t.Fatalf("unconfirmed global bypass: %d %s", unconfirmed.Code, unconfirmed.Body)
			}
			for _, test := range []struct {
				domain  string
				status  int
				changed bool
			}{
				{"192.0.2.10", http.StatusBadRequest, false}, {"*.example.org", http.StatusBadRequest, false},
				{"CDN.Example.ORG.", http.StatusOK, true}, {"cdn.example.org", http.StatusOK, false},
			} {
				rec := httptest.NewRecorder()
				w.analyticsBypass(rec, httptest.NewRequest(http.MethodPost, "/api/v1/analytics/bypass", strings.NewReader(fmt.Sprintf(`{"domain":%q,"confirm_global":true}`, test.domain))))
				if rec.Code != test.status || (test.status == http.StatusOK && !strings.Contains(rec.Body.String(), fmt.Sprintf(`"changed":%t`, test.changed))) {
					t.Fatalf("Bypass %q HTTP %d: %s", test.domain, rec.Code, rec.Body.String())
				}
			}
			settings := config.LoadDNS(p.DB)
			if len(settings.GlobalBypassDomains) != 1 || settings.GlobalBypassDomains[0] != "cdn.example.org" || !getReport("1h", "").Domains[0].Bypassed {
				t.Fatalf("unexpected bypass settings: %+v", settings.GlobalBypassDomains)
			}
		})
	}
}

func TestCostROIWatTunnelThreeWayMath(t *testing.T) {
	costRows := []store.AnalyticsCost{
		{Label: "wt:pars-to-gcore-tr", ViaXray: false, Transport: "wattunnel", AnalyticsBytes: store.AnalyticsBytes{Up: 1000, Down: 2000, Total: 3000}},
		{Label: "WatTunnel", ViaXray: false, Transport: "wattunnel", AnalyticsBytes: store.AnalyticsBytes{Up: 100, Down: 400, Total: 500}},
		{Label: "xray-eu", ViaXray: true, Transport: "xray", AnalyticsBytes: store.AnalyticsBytes{Up: 500, Down: 1500, Total: 2000}},
		{Label: "Iran Direct", ViaXray: false, Transport: "direct", AnalyticsBytes: store.AnalyticsBytes{Up: 200, Down: 800, Total: 1000}},
		{Label: "Foreign Direct", ViaXray: false, Transport: "direct", AnalyticsBytes: store.AnalyticsBytes{Up: 500, Down: 2000, Total: 2500}},
		{Label: "Other Direct", ViaXray: false, Transport: "direct", AnalyticsBytes: store.AnalyticsBytes{Up: 250, Down: 750, Total: 1000}},
	}

	t.Run("unit", func(t *testing.T) {
		var roi analyticsCostROI
		applyCostROITotals(&roi, costRows)
		if roi.WatTunnelBytes != 3500 {
			t.Fatalf("WatTunnelBytes = %d, want 3500", roi.WatTunnelBytes)
		}
		// WatTunnel (3500) + Xray (2000) + Iran Direct (1000) = 6500 (all 1x expensive)
		if roi.ExpensiveBytes != 6500 {
			t.Fatalf("ExpensiveBytes = %d, want 6500", roi.ExpensiveBytes)
		}
		if roi.DirectForeignBytes != 2500 {
			t.Fatalf("DirectForeignBytes = %d, want 2500", roi.DirectForeignBytes)
		}
		if roi.OtherDirectBytes != 1000 {
			t.Fatalf("OtherDirectBytes = %d, want 1000", roi.OtherDirectBytes)
		}
		if roi.ExpensivePct != 65.0 {
			t.Fatalf("ExpensivePct = %v, want 65", roi.ExpensivePct)
		}
		if roi.ExpensiveBytes+roi.DirectForeignBytes+roi.OtherDirectBytes != 10000 {
			t.Fatalf("ROI total mismatch: %d != 10000", roi.ExpensiveBytes+roi.DirectForeignBytes+roi.OtherDirectBytes)
		}

		// Legacy cost row with wt: prefix and empty Transport still classifies as WatTunnel.
		var fallback analyticsCostROI
		applyCostROITotals(&fallback, []store.AnalyticsCost{
			{Label: "wt:legacy-row", ViaXray: false, AnalyticsBytes: store.AnalyticsBytes{Total: 1200}},
			{Label: "Foreign Direct", ViaXray: false, AnalyticsBytes: store.AnalyticsBytes{Total: 800}},
		})
		if fallback.WatTunnelBytes != 1200 || fallback.ExpensiveBytes != 1200 || fallback.DirectForeignBytes != 800 {
			t.Fatalf("fallback ROI = %+v", fallback)
		}

		raw, err := json.Marshal(roi)
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]any
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatal(err)
		}
		if m["wattunnel_bytes"] != float64(3500) {
			t.Fatalf("wattunnel_bytes JSON = %v, want 3500", m["wattunnel_bytes"])
		}
	})

	t.Run("integration", func(t *testing.T) {
		cfg, cleanup := store.TestDBConfig(t, func(c *store.Config) {
			c.DisableTimescale = true
		})
		defer cleanup()
		p, err := OpenWithConfig(t.TempDir(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer p.Close()

		ctx := context.Background()
		now := time.Now().UTC().Truncate(time.Hour)
		report := store.AnalyticsReport{Cost: costRows}

		roi, err := p.buildCostROI(ctx, store.AnalyticsFilter{From: now.Add(-time.Hour), To: now}, report, nil)
		if err != nil {
			t.Fatalf("buildCostROI: %v", err)
		}
		if roi.WatTunnelBytes != 3500 || roi.ExpensiveBytes != 6500 || roi.DirectForeignBytes != 2500 || roi.OtherDirectBytes != 1000 || roi.ExpensivePct != 65.0 {
			t.Fatalf("unexpected buildCostROI result: %+v", roi)
		}

		// Verify end-to-end /api/v1/analytics JSON includes 3-way transport_summary, cost_roi.wattunnel_bytes,
		// cost[].transport, and outbound_series[].wattunnel.
		for _, node := range []*store.Node{
			{Name: "foreign-de", L7: true, Enabled: true, Joined: true, Info: store.NodeInfo{CC: "DE"}},
			{Name: "iran-tehran", L7: true, Enabled: true, Joined: true, Info: store.NodeInfo{CC: "IR"}},
		} {
			if err := p.DB.SaveNode(node); err != nil {
				t.Fatal(err)
			}
		}
		at := now.Add(-15 * time.Minute)
		if _, err := p.DB.Pool.Exec(ctx, `INSERT INTO roll_outbound_traffic (bucket, node_id, outbound_tag, via_xray, up, down, conns) VALUES
			($1, 1, '', false, 100, 900, 1),
			($1, 2, '', false, 200, 800, 2),
			($1, 2, 'xray-eu', true, 300, 1700, 3),
			($1, 2, 'wt:pars-to-gcore-tr', false, 500, 2500, 4)
		`, at); err != nil {
			t.Fatal(err)
		}

		w := newWebServer(p)
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/v1/analytics?from=%d&to=%d&period=5m", now.Add(-time.Hour).UnixMilli(), now.UnixMilli()), nil)
		w.analytics(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("HTTP %d: %s", rec.Code, rec.Body.String())
		}
		var out analyticsOutput
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		if out.TransportSummary.DirectBytes != 2000 || out.TransportSummary.XrayBytes != 2000 || out.TransportSummary.WatTunnelBytes != 3000 {
			t.Fatalf("unexpected API TransportSummary: %+v", out.TransportSummary)
		}
		if out.CostROI.WatTunnelBytes != 3000 || out.CostROI.ExpensiveBytes != 6000 || out.CostROI.DirectForeignBytes != 1000 || out.CostROI.OtherDirectBytes != 0 {
			t.Fatalf("unexpected API CostROI: %+v", out.CostROI)
		}

		var payload map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
			t.Fatal(err)
		}
		costROIJSON, _ := payload["cost_roi"].(map[string]any)
		if costROIJSON["wattunnel_bytes"] != float64(3000) {
			t.Fatalf("cost_roi.wattunnel_bytes = %v, want 3000", costROIJSON["wattunnel_bytes"])
		}
		tsJSON, _ := payload["transport_summary"].(map[string]any)
		if tsJSON["wattunnel_bytes"] != float64(3000) || tsJSON["xray_bytes"] != float64(2000) || tsJSON["direct_bytes"] != float64(2000) {
			t.Fatalf("transport_summary JSON = %v", tsJSON)
		}
	})
}
