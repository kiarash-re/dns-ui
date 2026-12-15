package panel

import (
	"context"
	"testing"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/probe"
)

func TestPacketwayBridgeHealth(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	o := probe.NewHealthObservation(now.Add(-time.Minute), now.Add(time.Minute), probe.HealthObservation{VantageID: "v1", ResolverID: 1, GroupID: 2, EdgeID: 3, Hostname: "Example.org", Protocol: "tcp", Stage: probe.PathStageApp, Outcome: "pass", PolicyRevision: "7"})
	p := &Panel{}
	p.SetPathHealthReport(PathHealthReport{Enabled: true, Results: []PathProbeRecord{{}}, Observations: []probe.HealthObservation{o}})
	p.bindPacketWay()
	rows := p.packetwayHealth()
	if len(rows) != 1 || rows[0].Stage != "application" || rows[0].PolicyRevision != "7" {
		t.Fatalf("B observations: %+v", rows)
	}
	health, cost, _ := p.downloadHooks()
	got, available, err := health.HealthObservations(context.Background(), []string{"example.org"}, now)
	if err != nil || !available || len(got) != 1 || got[0].Stage != "app" || got[0].PolicyRevision != "7" {
		t.Fatalf("C observations: %+v available=%v err=%v", got, available, err)
	}
	_, available, err = health.HealthObservations(context.Background(), []string{"other.example"}, now)
	if err != nil || available {
		t.Fatalf("unexpected host available=%v err=%v", available, err)
	}
	_, available, err = health.HealthObservations(context.Background(), nil, now.Add(2*time.Minute))
	if err != nil || available {
		t.Fatalf("expired observations available=%v err=%v", available, err)
	}
	_, available, err = cost.CostEstimates(context.Background(), nil, now.Add(-time.Hour), now)
	if err != nil || available {
		t.Fatalf("missing meter available=%v err=%v", available, err)
	}
}
