package panel

import (
	"context"
	"testing"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/probe"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

func TestPacketwayCombinedCostBridgeReconciliation(t *testing.T) {
	db := store.OpenTestDB(t)
	p := &Panel{DB: db}
	p.bindPacketWay()
	now := time.Now().UTC()
	start := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
	cycle := 1
	if now.Day() < 3 {
		cycle = 28
		start = time.Date(now.Year(), now.Month()-1, cycle, 0, 0, 0, 0, time.UTC)
	}
	tariff := store.PacketwayTariff{Provider: "demo", Edge: 2, Path: "p", Effective: start.AddDate(0, -1, 0).Format(time.DateOnly), Currency: "USD", Zone: "UTC", Cycle: cycle, Unit: "GB", Included: 200, Fixed: "0", Direction: "both", Tiers: []store.PacketwayTier{{Until: 0, Price: "0.10"}}, Budget: "9", Samples: map[string]int64{}}
	for day := start; day.Before(time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)); day = day.AddDate(0, 0, 1) {
		tariff.Samples[day.Format(time.DateOnly)] = 1000
		_, err := db.Pool.Exec(t.Context(), `INSERT INTO conn_logs(id,ts,end_ts,client,dest,node_id,group_id,up,down,outbound_tag) VALUES ($1,$2,$2,'','Example.org',2,3,400,600,'p')`, day.Day(), day.Add(time.Hour))
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := db.PutJSON(packetwayCostsSetting, packetwayCostSettings{Enabled: true, Tariffs: []store.PacketwayTariff{tariff}}); err != nil {
		t.Fatal(err)
	}
	_, cost, _ := p.downloadHooks()
	rows, available, err := cost.CostEstimates(context.Background(), []string{"EXAMPLE.ORG"}, start, now)
	if err != nil || !available || len(rows) != len(tariff.Samples) {
		t.Fatalf("rows=%+v available=%v err=%v", rows, available, err)
	}
	for _, row := range rows {
		if row.Hostname != "example.org" || row.GroupID != 3 || row.EdgeID != 2 || row.BillableBytes != 1000 || row.Currency != "USD" {
			t.Fatalf("unexpected cost: %+v", row)
		}
	}
	rows, available, err = cost.CostEstimates(context.Background(), []string{"other.example"}, start, now)
	if err != nil || available || len(rows) != 0 {
		t.Fatalf("host filter rows=%+v available=%v err=%v", rows, available, err)
	}
	delete(tariff.Samples, start.Format(time.DateOnly))
	if err := db.PutJSON(packetwayCostsSetting, packetwayCostSettings{Enabled: true, Tariffs: []store.PacketwayTariff{tariff}}); err != nil {
		t.Fatal(err)
	}
	rows, available, err = cost.CostEstimates(context.Background(), nil, start, now)
	if err != nil || available || len(rows) != 0 {
		t.Fatalf("unreconciled rows=%+v available=%v err=%v", rows, available, err)
	}
}

func TestPacketwayCombinedEncryptedReadiness(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	var observations []probe.HealthObservation
	for _, proto := range []string{"doh_get", "doh_post", "dot"} {
		for _, vantage := range []string{"a", "b"} {
			observations = append(observations, probe.NewHealthObservation(now.Add(-time.Second), now.Add(time.Minute), probe.HealthObservation{VantageID: vantage, ResolverID: 5, Hostname: "dns.example.org", Protocol: proto, Stage: "tls_answer", Outcome: "pass", Synthetic: true, PolicyRevision: "8"}))
		}
	}
	p := &Panel{}
	p.SetPathHealthReport(PathHealthReport{Enabled: true, Results: []PathProbeRecord{{}}, Observations: observations})
	p.bindPacketWay()
	health, _, _ := p.downloadHooks()
	rows, available, err := health.HealthObservations(context.Background(), []string{"dns.example.org"}, now)
	d := config.DNS{Listeners: []config.Listener{{Proto: "dot", Enabled: true}, {Proto: "doh", Enabled: true}}}
	if err != nil || !available || !encryptedReady(5, "dns.example.org", "8", d, rows, now) {
		t.Fatalf("readiness rows=%+v available=%v err=%v", rows, available, err)
	}
	if encryptedReady(5, "dns.example.org", "9", d, rows, now) || encryptedReady(5, "dns.example.org", "8", d, rows, now.Add(time.Minute)) {
		t.Fatal("accepted stale or wrong revision observations")
	}
}
