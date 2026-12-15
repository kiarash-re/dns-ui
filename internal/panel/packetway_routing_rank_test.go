package panel

import (
	"github.com/Sir-MmD/dns-ui/internal/packetway"
	"testing"
	"time"
)

func TestPacketwayRankRequiresFreshEvidence(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	sample := func(id int64, outcome string, latency float64) packetwaySample {
		return packetwaySample{EdgeID: id, At: now.Add(-time.Minute), ExpiresAt: now.Add(time.Minute), Outcome: outcome, LatencyMS: latency}
	}
	samples := []packetwaySample{sample(1, "pass", 100), sample(1, "fail", 0), sample(2, "pass", 30), sample(2, "pass", 40), sample(3, "pass", 1)}
	stale := sample(1, "pass", 1)
	stale.ExpiresAt = now
	samples = append(samples, stale)
	got := packetwayRank(samples, map[int64]bool{1: true, 2: true}, now, 2)
	if len(got) != 2 || got[0].EdgeID != 2 || got[1].Samples != 2 {
		t.Fatalf("unexpected ranking: %+v", got)
	}
	if got := packetwayRank(samples, map[int64]bool{1: true}, now, 3); len(got) != 0 {
		t.Fatalf("sparse evidence ranked: %+v", got)
	}
}

func TestPacketwayWindows(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Minute)
	eligible := map[int64]bool{1: true, 2: true}
	var samples []packetwaySample
	for i := 1; i <= 3; i++ {
		for edge := int64(1); edge <= 2; edge++ {
			for j := range 3 {
				samples = append(samples, packetwaySample{EdgeID: edge, At: now.Add(-time.Duration(i)*time.Minute + time.Duration(j)*time.Second), ExpiresAt: now.Add(time.Minute), Outcome: "pass", LatencyMS: 100 / float64(edge)})
			}
		}
	}
	run := func(in []packetwaySample, last time.Time) (routingChoice, packetway.Decision) {
		return routeWindows(routingKey{1, 2, "svc"}, in, eligible, 1, now, last)
	}
	if _, d := run(samples[:6], time.Time{}); d.Edge != 0 {
		t.Fatal("transient spike")
	}
	if _, d := run(samples, time.Time{}); d.Edge != 2 {
		t.Fatal("three windows")
	}
	if _, d := run(samples, now); d.Edge != 1 {
		t.Fatal("cooldown")
	}
	for i := range 3 {
		samples[i].Outcome = "fail"
	}
	if _, d := run(samples, now); d.Edge != 2 || !d.Unhealthy[1] {
		t.Fatal("confirmed failure")
	}
	for i := range 6 {
		samples[i].Outcome = "fail"
	}
	if c, d := run(samples, now); !c.Degraded || d.Edge != 0 {
		t.Fatal("total outage")
	}
	for i := range samples {
		samples[i].ExpiresAt = now
	}
	if _, d := run(samples, time.Time{}); d.Edge != 0 {
		t.Fatal("stale evidence")
	}
}
