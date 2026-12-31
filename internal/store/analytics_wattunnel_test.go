package store

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

func refreshAnalyticsViews(t *testing.T, db *DB) {
	t.Helper()
	if !db.HasTimescaleDB() {
		return
	}
	ctx := context.Background()
	for _, source := range []string{"roll_traffic", "roll_dns", "roll_outbound_traffic", "roll_domain_traffic"} {
		for _, suffix := range []string{"_hour", "_day"} {
			var err error
			for attempt := 0; attempt < 10; attempt++ {
				_, err = db.Pool.Exec(ctx, `CALL refresh_continuous_aggregate('`+source+suffix+`', NULL, NULL)`)
				if err == nil || !strings.Contains(err.Error(), "55P03") {
					break
				}
				time.Sleep(200 * time.Millisecond)
			}
			if err != nil {
				t.Fatalf("refresh %s%s: %v", source, suffix, err)
			}
		}
	}
}

func TestClassifyTransportStore(t *testing.T) {
	if got := ClassifyTransport("wt:pars-to-gcore-tr", false); got != TransportWatTunnel {
		t.Fatalf("got %q, want %q", got, TransportWatTunnel)
	}
	if got := ClassifyTransport("wt:pars-to-gcore-tr", true); got != TransportWatTunnel {
		t.Fatalf("got %q, want %q", got, TransportWatTunnel)
	}
	if got := ClassifyTransport("", true); got != TransportXray {
		t.Fatalf("got %q, want %q", got, TransportXray)
	}
	if got := ClassifyTransport("", false); got != TransportDirect {
		t.Fatalf("got %q, want %q", got, TransportDirect)
	}
	if sqlExpr := SQLTransportCase("outbound_tag", "via_xray"); !strings.Contains(sqlExpr, "outbound_tag LIKE 'wt:%'") {
		t.Fatalf("unexpected SQLTransportCase: %s", sqlExpr)
	}

	sample := AnalyticsReport{
		TransportSummary: AnalyticsTransportSummary{
			DirectBytes: 100, XrayBytes: 200, WatTunnelBytes: 300,
			DirectConns: 1, XrayConns: 2, WatTunnelConns: 3,
			DirectUp: 40, DirectDown: 60, XrayUp: 80, XrayDown: 120, WatTunnelUp: 100, WatTunnelDown: 200,
		},
		Cost: []AnalyticsCost{
			{Label: "wt:pars-to-gcore-tr", ViaXray: false, Transport: TransportWatTunnel, AnalyticsBytes: AnalyticsBytes{Up: 100, Down: 200, Total: 300}},
		},
		OutboundSeries: []AnalyticsOutboundPoint{
			{TS: 1700000000000, Label: "wt:pars-to-gcore-tr", ViaXray: false, Transport: TransportWatTunnel, WatTunnel: 300, AnalyticsBytes: AnalyticsBytes{Up: 100, Down: 200, Total: 300}},
		},
	}
	raw, err := json.Marshal(sample)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}
	tsJSON, ok := m["transport_summary"].(map[string]any)
	if !ok || tsJSON["wattunnel_bytes"] != float64(300) || tsJSON["direct_bytes"] != float64(100) || tsJSON["xray_bytes"] != float64(200) {
		t.Fatalf("unexpected transport_summary JSON: %v", m["transport_summary"])
	}
	costList, _ := m["cost"].([]any)
	if len(costList) != 1 || costList[0].(map[string]any)["transport"] != "wattunnel" {
		t.Fatalf("unexpected cost JSON: %v", m["cost"])
	}
	seriesList, _ := m["outbound_series"].([]any)
	if len(seriesList) != 1 || seriesList[0].(map[string]any)["wattunnel"] != float64(300) {
		t.Fatalf("unexpected outbound_series JSON: %v", m["outbound_series"])
	}
}

func TestWatTunnelAnalyticsThreeWayAttribution(t *testing.T) {
	for _, plain := range []bool{false, true} {
		t.Run(fmt.Sprintf("plain-%t", plain), func(t *testing.T) {
			db := OpenTestDB(t, func(c *Config) {
				c.DisableTimescale = plain
				c.PgBouncer = true
				c.ExecMode = "exec"
			})
			ctx := context.Background()
			at := time.Now().UTC().Truncate(24 * time.Hour).Add(-24*time.Hour + 2*time.Hour + 5*time.Minute)

			// Seed mixed Direct (Foreign + Iran), Xray, and WatTunnel (both via_xray=false and via_xray=true).
			_, err := db.Pool.Exec(ctx, `INSERT INTO roll_outbound_traffic (bucket, node_id, outbound_tag, via_xray, up, down, conns) VALUES
				($1, 1, '', false, 100, 300, 2),
				($1, 2, '', false, 50, 150, 1),
				($1, 2, 'xray-tr', true, 200, 600, 3),
				($1, 2, 'wt:pars-to-gcore-tr', false, 400, 1100, 4),
				($1, 1, 'wt:edge-relay', true, 100, 400, 2)
			`, at)
			if err != nil {
				t.Fatalf("insert roll_outbound_traffic: %v", err)
			}
			refreshAnalyticsViews(t, db)

			from := at.Truncate(24 * time.Hour)
			to := from.Add(24 * time.Hour)
			for _, period := range []time.Duration{5 * time.Minute, time.Hour, 24 * time.Hour} {
				report, err := db.Analytics(ctx, AnalyticsFilter{
					From:           from,
					To:             to,
					Period:         period,
					ForeignNodeIDs: []int64{1},
					IranNodeIDs:    []int64{2},
				})
				if err != nil {
					t.Fatalf("Analytics(%s): %v", period, err)
				}

				ts := report.TransportSummary
				if ts.DirectUp != 150 || ts.DirectDown != 450 || ts.DirectBytes != 600 || ts.DirectConns != 3 {
					t.Fatalf("%s Direct summary = %+v, want up=150 down=450 bytes=600 conns=3", period, ts)
				}
				if ts.XrayUp != 200 || ts.XrayDown != 600 || ts.XrayBytes != 800 || ts.XrayConns != 3 {
					t.Fatalf("%s Xray summary = %+v, want up=200 down=600 bytes=800 conns=3", period, ts)
				}
				if ts.WatTunnelUp != 500 || ts.WatTunnelDown != 1500 || ts.WatTunnelBytes != 2000 || ts.WatTunnelConns != 6 {
					t.Fatalf("%s WatTunnel summary = %+v, want up=500 down=1500 bytes=2000 conns=6", period, ts)
				}
				if ts.DirectBytes+ts.XrayBytes+ts.WatTunnelBytes != 3400 {
					t.Fatalf("%s sum mismatch: %d != 3400", period, ts.DirectBytes+ts.XrayBytes+ts.WatTunnelBytes)
				}

				costByLabel := map[string]AnalyticsCost{}
				var costSum int64
				for _, c := range report.Cost {
					costByLabel[c.Label] = c
					costSum += c.Total
				}
				if costSum != 3400 {
					t.Fatalf("%s cost sum = %d, want 3400 (cost=%+v)", period, costSum, report.Cost)
				}
				if c := costByLabel["Foreign Direct"]; c.Transport != "direct" || c.ViaXray || c.Total != 400 {
					t.Fatalf("%s Foreign Direct = %+v", period, c)
				}
				if c := costByLabel["Iran Direct"]; c.Transport != "direct" || c.ViaXray || c.Total != 200 {
					t.Fatalf("%s Iran Direct = %+v", period, c)
				}
				if c := costByLabel["xray-tr"]; c.Transport != "xray" || !c.ViaXray || c.Total != 800 {
					t.Fatalf("%s xray-tr = %+v", period, c)
				}
				if c := costByLabel["wt:pars-to-gcore-tr"]; c.Transport != "wattunnel" || c.ViaXray || c.Total != 1500 {
					t.Fatalf("%s wt:pars-to-gcore-tr = %+v", period, c)
				}
				if c := costByLabel["wt:edge-relay"]; c.Transport != "wattunnel" || c.ViaXray || c.Total != 500 {
					t.Fatalf("%s wt:edge-relay = %+v", period, c)
				}

				var directSeries, xraySeries, wtSeries, totalSeries int64
				for _, p := range report.OutboundSeries {
					directSeries += p.Direct
					xraySeries += p.Xray
					wtSeries += p.WatTunnel
					totalSeries += p.Total
					if p.Direct+p.Xray+p.WatTunnel != p.Total {
						t.Fatalf("%s point double-count/mismatch: %+v", period, p)
					}
					if strings.HasPrefix(p.Label, "wt:") && (p.Transport != "wattunnel" || p.WatTunnel != p.Total || p.Direct != 0 || p.Xray != 0) {
						t.Fatalf("%s WatTunnel series point misclassified: %+v", period, p)
					}
				}
				if directSeries != 600 || xraySeries != 800 || wtSeries != 2000 || totalSeries != 3400 {
					t.Fatalf("%s OutboundSeries totals direct=%d xray=%d wt=%d total=%d", period, directSeries, xraySeries, wtSeries, totalSeries)
				}

				// Comparison ExpensiveBytes must include WatTunnel (even on foreign node 1) + Xray + Iran Direct = 3000.
				if report.Comparison.ExpensiveBytes != 3000 {
					t.Fatalf("%s Comparison.ExpensiveBytes = %d, want 3000", period, report.Comparison.ExpensiveBytes)
				}

				// Verify JSON contract keys.
				raw, err := json.Marshal(report)
				if err != nil {
					t.Fatalf("json.Marshal: %v", err)
				}
				var decoded map[string]any
				if err := json.Unmarshal(raw, &decoded); err != nil {
					t.Fatalf("json.Unmarshal: %v", err)
				}
				if _, ok := decoded["transport_summary"]; !ok {
					t.Fatalf("missing transport_summary JSON key")
				}
			}
		})
	}
}

func TestWatTunnelAnalyticsPartialMinutes(t *testing.T) {
	db := OpenTestDB(t, func(c *Config) { c.DisableTimescale = true })
	start := time.Now().UTC().Truncate(time.Hour).Add(-2 * time.Hour)
	prev := start.Add(-time.Hour)
	_, err := db.Pool.Exec(t.Context(), `INSERT INTO roll_outbound_traffic
		(bucket,node_id,outbound_tag,via_xray,up,down,conns) VALUES
		($1,1,'wt:edge',false,10,0,1), ($2,1,'wt:edge',false,20,0,1),
		($3,1,'wt:edge',false,30,0,1)`, prev, start, start.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	report, err := db.Analytics(t.Context(), AnalyticsFilter{
		From: start.Add(30 * time.Second), To: start.Add(time.Hour + 30*time.Second), Period: time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	var cost, series int64
	for _, row := range report.Cost {
		cost += row.Total
	}
	for _, row := range report.OutboundSeries {
		series += row.WatTunnel
	}
	c := report.Comparison
	if report.TransportSummary.WatTunnelBytes != 50 || cost != 50 || series != 50 || c.ExpensiveBytes != 50 {
		t.Errorf("want 50 bytes including both partial minutes, got summary=%d cost=%d series=%d comparison=%d",
			report.TransportSummary.WatTunnelBytes, cost, series, c.ExpensiveBytes)
	}
	if c.PrevExpensiveBytes != 10 || c.PrevFrom != prev.UnixMilli() || c.PrevTo != start.UnixMilli() {
		t.Errorf("want only 10 bytes from preceding hour, got %+v", c)
	}
}

func TestWatTunnelAnalyticsOverflowGrouping(t *testing.T) {
	db := OpenTestDB(t, func(c *Config) { c.DisableTimescale = true })
	ctx := context.Background()
	at := time.Now().UTC().Truncate(time.Hour).Add(-30 * time.Minute)

	// Insert 10 WatTunnel tunnels with totals 1..10 (sum = 55). Top 8 are 10..3 (sum = 52), overflow 2+1 = 3.
	if _, err := db.Pool.Exec(ctx,
		`INSERT INTO roll_outbound_traffic SELECT $1, 2, 'wt:tun-'||i, false, i, 0, 1 FROM generate_series(1, 10) i`, at); err != nil {
		t.Fatalf("insert overflow tunnels: %v", err)
	}

	report, err := db.Analytics(ctx, AnalyticsFilter{
		From:        at.Add(-10 * time.Minute),
		To:          at.Add(10 * time.Minute),
		Period:      5 * time.Minute,
		IranNodeIDs: []int64{2},
	})
	if err != nil {
		t.Fatalf("Analytics: %v", err)
	}

	if report.TransportSummary.WatTunnelBytes != 55 || report.TransportSummary.DirectBytes != 0 || report.TransportSummary.XrayBytes != 0 {
		t.Fatalf("unexpected TransportSummary: %+v", report.TransportSummary)
	}
	if len(report.Cost) != 9 {
		t.Fatalf("len(Cost) = %d, want 9 (top 8 + WatTunnel overflow): %+v", len(report.Cost), report.Cost)
	}
	var overflowFound bool
	var total int64
	for _, c := range report.Cost {
		total += c.Total
		if c.Transport != "wattunnel" || c.ViaXray {
			t.Fatalf("expected all rows transport=wattunnel via_xray=false, got %+v", c)
		}
		if c.Label == "WatTunnel" {
			overflowFound = true
			if c.Total != 3 {
				t.Fatalf("WatTunnel overflow total = %d, want 3", c.Total)
			}
		}
	}
	if !overflowFound || total != 55 {
		t.Fatalf("overflowFound=%t total=%d cost=%+v", overflowFound, total, report.Cost)
	}
}

func TestWatTunnelAnalyticsLegacyCompatibility(t *testing.T) {
	db := OpenTestDB(t, func(c *Config) { c.DisableTimescale = true })
	ctx := context.Background()
	at := time.Now().UTC().Truncate(time.Hour).Add(-30 * time.Minute)

	_, err := db.Pool.Exec(ctx, `INSERT INTO roll_outbound_traffic (bucket, node_id, outbound_tag, via_xray, up, down, conns) VALUES
		($1, 1, '', false, 10, 20, 1),
		($1, 2, '', false, 30, 40, 2),
		($1, 2, '', true, 50, 60, 3),
		($1, 2, 'route-1', true, 70, 80, 4)
	`, at)
	if err != nil {
		t.Fatalf("insert legacy rows: %v", err)
	}

	report, err := db.Analytics(ctx, AnalyticsFilter{
		From:           at.Add(-10 * time.Minute),
		To:             at.Add(10 * time.Minute),
		Period:         5 * time.Minute,
		ForeignNodeIDs: []int64{1},
		IranNodeIDs:    []int64{2},
	})
	if err != nil {
		t.Fatalf("Analytics: %v", err)
	}

	ts := report.TransportSummary
	if ts.WatTunnelBytes != 0 || ts.WatTunnelConns != 0 || ts.WatTunnelUp != 0 || ts.WatTunnelDown != 0 {
		t.Fatalf("legacy rows must have zero WatTunnel traffic: %+v", ts)
	}
	if ts.DirectBytes != 100 || ts.DirectConns != 3 || ts.XrayBytes != 260 || ts.XrayConns != 7 {
		t.Fatalf("legacy Direct/Xray mismatch: %+v", ts)
	}
	cost := map[string]AnalyticsCost{}
	for _, c := range report.Cost {
		cost[c.Label] = c
	}
	if cost["Foreign Direct"].Total != 30 || cost["Foreign Direct"].Transport != "direct" {
		t.Fatalf("Foreign Direct = %+v", cost["Foreign Direct"])
	}
	if cost["Iran Direct"].Total != 70 || cost["Iran Direct"].Transport != "direct" {
		t.Fatalf("Iran Direct = %+v", cost["Iran Direct"])
	}
	if cost["Xray"].Total != 110 || cost["Xray"].Transport != "xray" || !cost["Xray"].ViaXray {
		t.Fatalf("Xray = %+v", cost["Xray"])
	}
	if cost["route-1"].Total != 150 || cost["route-1"].Transport != "xray" || !cost["route-1"].ViaXray {
		t.Fatalf("route-1 = %+v", cost["route-1"])
	}
}
