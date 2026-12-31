package logs

import (
	"context"
	"testing"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/store"
)

func TestClassifyTransport(t *testing.T) {
	cases := []struct {
		name        string
		outboundTag string
		viaXray     bool
		want        string
	}{
		{name: "wattunnel with via_xray false", outboundTag: "wt:pars-to-gcore-tr", viaXray: false, want: "wattunnel"},
		{name: "wattunnel with via_xray true", outboundTag: "wt:pars-to-gcore-tr", viaXray: true, want: "wattunnel"},
		{name: "wattunnel bare prefix", outboundTag: "wt:", viaXray: false, want: "wattunnel"},
		{name: "legacy direct empty tag", outboundTag: "", viaXray: false, want: "direct"},
		{name: "direct non-wt tag", outboundTag: "direct", viaXray: false, want: "direct"},
		{name: "legacy xray empty tag", outboundTag: "", viaXray: true, want: "xray"},
		{name: "xray named tag", outboundTag: "xray-de", viaXray: true, want: "xray"},
		{name: "non-prefix wt substring direct", outboundTag: "not-wt:foo", viaXray: false, want: "direct"},
		{name: "non-prefix wt substring xray", outboundTag: "not-wt:foo", viaXray: true, want: "xray"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ClassifyTransport(tc.outboundTag, tc.viaXray); got != tc.want {
				t.Fatalf("ClassifyTransport(%q, %t) = %q, want %q", tc.outboundTag, tc.viaXray, got, tc.want)
			}
		})
	}
}

func TestWatTunnelAnalyticsSummarizeTransports(t *testing.T) {
	conns := []Conn{
		{OutboundTag: "wt:pars-to-gcore-tr", ViaXray: false, Up: 1000, Down: 4000, Result: "closed"},
		{OutboundTag: "wt:edge-relay", ViaXray: true, Up: 200, Down: 800, Result: "traffic"},
		{OutboundTag: "", ViaXray: false, Up: 500, Down: 1500, Result: "closed"},
		{OutboundTag: "xray-de", ViaXray: true, Up: 700, Down: 2300, Result: "closed"},
		{OutboundTag: "wt:open-zero", ViaXray: false, Up: 0, Down: 0, Result: "open"},
	}
	got := SummarizeTransports(conns)
	if got.WatTunnelUp != 1200 || got.WatTunnelDown != 4800 || got.WatTunnelBytes != 6000 || got.WatTunnelConns != 1 {
		t.Fatalf("unexpected WatTunnel summary: %+v", got)
	}
	if got.DirectUp != 500 || got.DirectDown != 1500 || got.DirectBytes != 2000 || got.DirectConns != 1 {
		t.Fatalf("unexpected Direct summary: %+v", got)
	}
	if got.XrayUp != 700 || got.XrayDown != 2300 || got.XrayBytes != 3000 || got.XrayConns != 1 {
		t.Fatalf("unexpected Xray summary: %+v", got)
	}
	if got.DirectBytes+got.XrayBytes+got.WatTunnelBytes != 11000 {
		t.Fatalf("3-way sum = %d, want 11000", got.DirectBytes+got.XrayBytes+got.WatTunnelBytes)
	}
}

func TestWatTunnelAnalyticsRollupAndSummary(t *testing.T) {
	db := store.OpenTestDB(t)
	l := New(db, 256, testLogger())

	at := time.Now().UTC().Truncate(time.Hour).Add(-30 * time.Minute)
	ts := at.UnixMilli()

	conns := []Conn{
		{
			ID:          l.NextID(ts),
			TS:          ts,
			End:         ts + 500,
			Layer:       L7,
			Client:      "10.0.0.1",
			Dest:        "wt.example.com",
			Port:        443,
			Proto:       "tcp",
			NodeID:      2,
			GroupID:     1,
			Up:          1000,
			Down:        4000,
			Result:      "closed",
			OutboundTag: "wt:pars-to-gcore-tr",
			ViaXray:     false,
		},
		{
			ID:          l.NextID(ts + 100),
			TS:          ts + 100,
			End:         ts + 600,
			Layer:       L7,
			Client:      "10.0.0.2",
			Dest:        "direct.example.com",
			Port:        443,
			Proto:       "tcp",
			NodeID:      2,
			GroupID:     1,
			Up:          500,
			Down:        1500,
			Result:      "closed",
			OutboundTag: "",
			ViaXray:     false,
		},
		{
			ID:          l.NextID(ts + 200),
			TS:          ts + 200,
			End:         ts + 700,
			Layer:       L7,
			Client:      "10.0.0.3",
			Dest:        "xray.example.com",
			Port:        443,
			Proto:       "tcp",
			NodeID:      2,
			GroupID:     1,
			Up:          700,
			Down:        2300,
			Result:      "closed",
			OutboundTag: "xray-de",
			ViaXray:     true,
		},
		{
			ID:          l.NextID(ts + 300),
			TS:          ts + 300,
			End:         0,
			Layer:       L4,
			Client:      "10.0.0.4",
			Dest:        "udp.example.com",
			Port:        443,
			Proto:       "udp",
			NodeID:      2,
			GroupID:     1,
			Up:          200,
			Down:        800,
			Result:      "traffic",
			OutboundTag: "wt:pars-to-gcore-tr",
			ViaXray:     false,
		},
		{
			// Open connection with zero bytes should not affect rollup totals.
			ID:          l.NextID(ts + 400),
			TS:          ts + 400,
			End:         0,
			Layer:       L7,
			Client:      "10.0.0.5",
			Dest:        "open.example.com",
			Port:        443,
			Proto:       "tcp",
			NodeID:      2,
			GroupID:     1,
			Up:          0,
			Down:        0,
			Result:      "open",
			OutboundTag: "wt:pars-to-gcore-tr",
			ViaXray:     false,
		},
	}

	// Verify in-memory transport summary matches rollup rules.
	memSummary := SummarizeTransports(conns)
	if memSummary.WatTunnelBytes != 6000 || memSummary.WatTunnelUp != 1200 || memSummary.WatTunnelDown != 4800 || memSummary.WatTunnelConns != 1 {
		t.Fatalf("unexpected in-memory WatTunnel summary: %+v", memSummary)
	}
	if memSummary.DirectBytes != 2000 || memSummary.DirectUp != 500 || memSummary.DirectDown != 1500 || memSummary.DirectConns != 1 {
		t.Fatalf("unexpected in-memory Direct summary: %+v", memSummary)
	}
	if memSummary.XrayBytes != 3000 || memSummary.XrayUp != 700 || memSummary.XrayDown != 2300 || memSummary.XrayConns != 1 {
		t.Fatalf("unexpected in-memory Xray summary: %+v", memSummary)
	}

	batch := make([]any, 0, len(conns))
	for _, c := range conns {
		batch = append(batch, c)
	}
	if err := l.write(context.Background(), batch); err != nil {
		t.Fatalf("write: %v", err)
	}

	report, err := db.Analytics(context.Background(), store.AnalyticsFilter{
		From:        at.Add(-5 * time.Minute),
		To:          at.Add(5 * time.Minute),
		Period:      5 * time.Minute,
		IranNodeIDs: []int64{2},
	})
	if err != nil {
		t.Fatalf("db.Analytics: %v", err)
	}

	got := report.TransportSummary
	if got != memSummary {
		t.Fatalf("DB TransportSummary = %+v, want %+v", got, memSummary)
	}
	if got.DirectBytes+got.XrayBytes+got.WatTunnelBytes != 11000 {
		t.Fatalf("3-way sum = %d, want 11000", got.DirectBytes+got.XrayBytes+got.WatTunnelBytes)
	}

	var foundWT, foundIranDirect bool
	for _, c := range report.Cost {
		switch c.Label {
		case "wt:pars-to-gcore-tr":
			foundWT = true
			if c.Transport != "wattunnel" || c.ViaXray || c.Total != 6000 {
				t.Fatalf("unexpected WatTunnel cost entry: %+v", c)
			}
		case "Iran Direct":
			foundIranDirect = true
			if c.Transport != "direct" || c.Total != 2000 {
				t.Fatalf("Iran Direct must exclude WatTunnel bytes, got: %+v", c)
			}
		}
	}
	if !foundWT || !foundIranDirect {
		t.Fatalf("expected both wt:pars-to-gcore-tr and Iran Direct in report.Cost, got: %+v", report.Cost)
	}
}
