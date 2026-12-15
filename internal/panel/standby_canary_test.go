package panel

import (
	"context"
	"testing"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/probe"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

func TestStandbyCanaryBridge(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	ports := []store.Port{{Proto: "both", From: 5223}}
	g := &store.Group{ID: 1, Layer: "L4", Enabled: true, Domains: []string{"game.example.org"}, NodeID: 2, StandbyNodeID: 3, PoolIP: "192.0.2.1", StandbyPoolIP: "192.0.2.2", Ports: ports, StandbyPorts: ports}
	target := probe.PathTarget{Kind: "l4", Hostname: g.Domains[0], GroupID: 1, ExpectedBody: "ready", Port: 5223, Enabled: true}
	cfg := withStandbyTargets(probe.PathConfig{Enabled: true, Targets: []probe.PathTarget{target}}, []*store.Group{g})
	snap := PathPolicySnapshot{PolicyRevision: "8", StandbyGroups: map[int64]*store.Group{1: g}}
	job := pathProbeJob{target: cfg.Targets[0], resolver: probe.PathResolver{ID: 4}, req: probe.PathProbeRequest{TestID: "case"}}
	res := probe.PathProbeResult{TestID: "case", GroupID: 1, ResolverID: 4, Hostname: target.Hostname, Protocol: "tcp", PrimaryOutcome: "fail", StandbyOutcome: "pass"}
	record := PathProbeRecord{Correlated: true, AnswerValid: true, ObservedPolicyRevision: "8"}
	p := &Panel{standbyEvents: make(chan struct{}, 1)}
	p.bindPacketWay()
	defer ClearDownloadEvidenceHooks(p)
	defer p.ClosePathMonitor()
	for _, network := range []string{"a", "b"} {
		job.vantage.Network = network
		appendStandbyObservation(&record, res, job, snap, now, time.Minute)
	}
	if len(record.Observations) != 2 {
		t.Fatal(record.Observations)
	}
	p.recordPathReport(PathHealthReport{Enabled: true, Observations: record.Observations})
	select {
	case <-p.standbyEvents:
	default:
		t.Fatal("missing reconciliation notification")
	}
	p.SetPathHealthReport(PathHealthReport{Enabled: true, Results: []PathProbeRecord{record}, Observations: record.Observations})
	rows := p.healthRows(context.Background(), g.Domains, now)
	rev := standbyRevision(g)
	if got := confirmedHealth(now, g, rev, rows); !got.Confirmed || got.Outcome != "fail" {
		t.Fatalf("missing paired evidence: %+v %+v", got, rows)
	}
	if confirmedHealth(now, g, rev+1, rows).Confirmed || confirmedHealth(now.Add(time.Minute), g, rev, rows).Confirmed {
		t.Fatal("stale evidence activated")
	}
	res.StandbyOutcome = "fail"
	appendStandbyObservation(&record, res, job, snap, now, time.Minute)
	if record.Observations[2].Outcome != "unknown" {
		t.Fatal("dual failure permitted cutover")
	}
	record.Correlated = false
	appendStandbyObservation(&record, res, job, snap, now, time.Minute)
	if len(record.Observations) != 3 {
		t.Fatal("uncorrelated path accepted")
	}
}

func TestRoutingHistoryAcrossStandbyRefresh(t *testing.T) {
	p := &Panel{standbyEvents: make(chan struct{}, 1)}
	p.bindPacketWay()
	defer p.ClosePathMonitor()
	defer ClearDownloadEvidenceHooks(p)
	s := &snapshot{nodes: []*store.Node{{ID: 1, Enabled: true}}}
	cfg := packetSettings{Path: probe.PathConfig{Enabled: true}}
	p.cachePathConfig(cfg.Path)
	p.pathState().lastSnapshot = PathPolicySnapshot{PolicyRevision: "7"}
	now := time.Now().UTC().Truncate(time.Minute)
	for i := range 3 {
		p.updatePathRevision(s, cfg, "cert", int64(7+i))
		p.cfgVer.Store(int64(7 + i))
		if p.pathRevision() != 7 {
			t.Fatal("unchanged delivery invalidated path history")
		}
		report := PathHealthReport{Enabled: true, PolicyRevision: "7"}
		for _, edge := range []int64{2, 3} {
			for j := range 3 {
				o := probe.NewHealthObservation(now.Add(time.Duration(i-3)*time.Minute+time.Duration(j)*time.Second), now.Add(10*time.Minute), probe.HealthObservation{Stage: probe.PathStageApp, Protocol: "https", Outcome: "pass", VantageID: "ir", GroupID: 1, EdgeID: edge, ResolverID: 1, Hostname: "app.example.org", PolicyRevision: "7", LatencyMS: float64(edge)})
				report.Observations = append(report.Observations, o)
			}
		}
		report.Observations = append(report.Observations, probe.HealthObservation{Stage: "l4"})
		p.recordPathReport(report)
		<-p.standbyEvents
	}
	var samples []packetwaySample
	for _, o := range p.packetwayHealth() {
		samples = append(samples, packetwaySample{EdgeID: o.EdgeID, At: o.ObservedAt, ExpiresAt: o.ExpiresAt, Outcome: o.Outcome, LatencyMS: o.LatencyMS})
	}
	choice, d := routeWindows(routingKey{1, 1, "app"}, samples, map[int64]bool{2: true, 3: true}, 3, now, time.Time{})
	if d.Edge != 2 || choice.Reason != "sustained_advantage" {
		t.Fatalf("history lost: %d samples %+v", len(samples), choice)
	}
	s.nodes[0].Drain = true
	p.updatePathRevision(s, cfg, "cert", 10)
	if len(p.packetwayHealth()) != 0 {
		t.Fatal("changed eligibility retained stale history")
	}
}
