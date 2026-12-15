package store

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestPacketwayMeterReconciliation(t *testing.T) {
	db := OpenTestDB(t)
	ctx := t.Context()
	tariff := PacketwayTariff{Provider: "demo", Edge: 2, Path: "p", Effective: "2026-04-01", Currency: "USD", Zone: "UTC", Cycle: 1, Unit: "GB", Included: 200, Fixed: "0", Direction: "both", Tiers: []PacketwayTier{{0, "0.10"}}, Budget: "9", Samples: map[string]int64{}}
	// A future April keeps the fixed 30-day cycle outside Timescale retention cleanup.
	start := time.Date(time.Now().UTC().Year()+1, 4, 1, 0, 0, 0, 0, time.UTC)
	tariff.Effective = start.Format(time.DateOnly)
	for i := range 11 {
		d := start.AddDate(0, 0, i)
		for retry := range 2 {
			_, err := db.Pool.Exec(ctx, `INSERT INTO conn_logs(id,ts,end_ts,client,dest,node_id,group_id,up,down,outbound_tag) VALUES ($1,$2,$2,'','example.test',2,1,1000000000,9000000000,'p') ON CONFLICT DO NOTHING`, i+retry*100, d)
			if err != nil {
				t.Fatal(err)
			}
		}
		tariff.Samples[d.Format(time.DateOnly)] = 10e9
	}
	now := start.AddDate(0, 0, 10).Add(time.Hour)
	f, rows, err := db.PacketwayMeter(ctx, tariff, now, true)
	if err != nil || f.Charge != "10.00" || f.Projected != "300000000000" || f.Today != 10e9 || !f.Alert || len(rows) != 10 {
		t.Fatalf("%+v %v %d", f, err, len(rows))
	}
	data, _ := json.Marshal(rows[0])
	if !strings.Contains(string(data), `"estimated_savings":null`) || rows[0].SchemaVersion != 1 {
		t.Fatal(string(data))
	}
	tariff.FreeBypass = true
	_, priced, err := db.PacketwayMeter(ctx, tariff, now, true)
	if err != nil || len(priced) != 10 || priced[0].EstimatedSavings == nil || *priced[0].EstimatedSavings != "0.33333333" {
		t.Fatalf("allocated variable charge: %+v %v", priced, err)
	}
	for _, enabled := range []bool{false, true} {
		delete(tariff.Samples, start.AddDate(0, 0, 1).Format(time.DateOnly))
		g, out, e := db.PacketwayMeter(ctx, tariff, now, enabled)
		if e != nil || g.Actual != f.Actual || g.Charge != "" || len(out) != 0 || g.Reason == "" {
			t.Fatalf("%+v %v", g, e)
		}
	}
	tariff.Effective = start.AddDate(0, 0, 6).Format(time.DateOnly)
	g, _, _ := db.PacketwayMeter(ctx, tariff, now, true)
	if g.Reason != "tariff_changed_during_cycle" {
		t.Fatal(g)
	}
}
