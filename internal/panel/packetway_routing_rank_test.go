package panel

import (
	"context"
	"testing"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/packetway"
	"github.com/Sir-MmD/dns-ui/internal/store"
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

func makeWindowSamples(now time.Time, edge int64, windowOffset int, outcome string, latencies []float64) []packetwaySample {
	out := make([]packetwaySample, 0, len(latencies))
	base := now.Truncate(time.Minute).Add(-time.Duration(windowOffset) * time.Minute)
	for i, lat := range latencies {
		out = append(out, packetwaySample{
			EdgeID:    edge,
			At:        base.Add(time.Duration(i+1) * time.Second),
			ExpiresAt: now.Add(2 * time.Minute),
			Outcome:   outcome,
			LatencyMS: lat,
		})
	}
	return out
}

func TestB1SyntheticReplayScenarios(t *testing.T) {
	now := time.Date(2026, 12, 15, 14, 10, 30, 0, time.UTC)
	key := routingKey{resolver: 1, group: 10, service: "game-a"}
	eligible2 := map[int64]bool{1: true, 2: true}

	t.Run("sparse traffic does not switch", func(t *testing.T) {
		// Only 2 samples per edge (< minSamples=3) across all 3 windows.
		var in []packetwaySample
		for w := 1; w <= 3; w++ {
			in = append(in, makeWindowSamples(now, 1, w, "pass", []float64{250, 260})...)
			in = append(in, makeWindowSamples(now, 2, w, "pass", []float64{10, 12})...)
		}
		c, d := routeWindows(key, in, eligible2, 1, now, time.Time{})
		if d.Edge != 0 || c.Reason != "insufficient_evidence" || c.Degraded {
			t.Fatalf("expected no switch on sparse data, got choice=%+v decision=%+v", c, d)
		}
	})

	t.Run("incomplete current minute ignored and transient 1-window spike does not switch", func(t *testing.T) {
		var in []packetwaySample
		// Window 0 (current incomplete minute): should be ignored completely.
		in = append(in, makeWindowSamples(now, 1, 0, "fail", []float64{0, 0, 0})...)
		in = append(in, makeWindowSamples(now, 2, 0, "pass", []float64{5, 5, 5})...)
		// Most recent complete window (offset 1): Edge 2 faster (transient spike on Edge 1).
		in = append(in, makeWindowSamples(now, 1, 1, "pass", []float64{250, 260, 270})...)
		in = append(in, makeWindowSamples(now, 2, 1, "pass", []float64{20, 22, 25})...)
		// Older two complete windows (offset 2, 3): Edge 1 was faster.
		for w := 2; w <= 3; w++ {
			in = append(in, makeWindowSamples(now, 1, w, "pass", []float64{20, 22, 24})...)
			in = append(in, makeWindowSamples(now, 2, w, "pass", []float64{80, 85, 90})...)
		}
		c, d := routeWindows(key, in, eligible2, 1, now, time.Time{})
		if d.Edge != 0 || c.Reason != "waiting_for_evidence" || len(d.Unhealthy) != 0 {
			t.Fatalf("transient 1-window spike should not switch, got choice=%+v decision=%+v", c, d)
		}
	})

	t.Run("sustained 3-window advantage switches and enforces cooldown", func(t *testing.T) {
		var in []packetwaySample
		for w := 1; w <= 3; w++ {
			in = append(in, makeWindowSamples(now, 1, w, "pass", []float64{120, 125, 130})...)
			in = append(in, makeWindowSamples(now, 2, w, "pass", []float64{25, 28, 30})...)
		}
		c, d := routeWindows(key, in, eligible2, 1, now, time.Time{})
		if d.Edge != 2 || c.Reason != "sustained_advantage" {
			t.Fatalf("expected sustained switch to edge 2, got choice=%+v decision=%+v", c, d)
		}
		if len(d.Ranked) != 2 || d.Ranked[0] != 2 || d.Ranked[1] != 1 {
			t.Fatalf("expected Ranked=[2 1], got %v", d.Ranked)
		}
		// Immediately after switching (within 10m cooldown), a reverse advantage does not flap.
		var rev []packetwaySample
		for w := 1; w <= 3; w++ {
			rev = append(rev, makeWindowSamples(now.Add(5*time.Minute), 1, w, "pass", []float64{15, 18, 20})...)
			rev = append(rev, makeWindowSamples(now.Add(5*time.Minute), 2, w, "pass", []float64{90, 95, 100})...)
		}
		cCool, dCool := routeWindows(key, rev, eligible2, 2, now.Add(5*time.Minute), now)
		if dCool.Edge != 2 || cCool.Reason != "cooldown" {
			t.Fatalf("expected cooldown to hold edge 2, got choice=%+v decision=%+v", cCool, dCool)
		}
		// After 10-minute cooldown expires, sustained advantage switches back to edge 1.
		var afterCool []packetwaySample
		tAfter := now.Add(11 * time.Minute)
		for w := 1; w <= 3; w++ {
			afterCool = append(afterCool, makeWindowSamples(tAfter, 1, w, "pass", []float64{15, 18, 20})...)
			afterCool = append(afterCool, makeWindowSamples(tAfter, 2, w, "pass", []float64{90, 95, 100})...)
		}
		cRec, dRec := routeWindows(key, afterCool, eligible2, 2, tAfter, now)
		if dRec.Edge != 1 || cRec.Reason != "sustained_advantage" {
			t.Fatalf("expected recovery switch after cooldown, got choice=%+v decision=%+v", cRec, dRec)
		}
	})

	t.Run("confirmed failure removes unhealthy edge immediately bypassing cooldown", func(t *testing.T) {
		var in []packetwaySample
		// Only 1 complete window needed for confirmed failure.
		in = append(in, makeWindowSamples(now, 1, 1, "fail", []float64{0, 0, 0})...)
		in = append(in, makeWindowSamples(now, 2, 1, "pass", []float64{40, 45, 50})...)
		c, d := routeWindows(key, in, eligible2, 1, now, now.Add(-time.Minute))
		if d.Edge != 2 || !d.Unhealthy[1] || c.Reason != "confirmed_failure" {
			t.Fatalf("expected immediate failover on confirmed failure, got choice=%+v decision=%+v", c, d)
		}
		if len(d.Ranked) != 1 || d.Ranked[0] != 2 {
			t.Fatalf("expected Ranked=[2] excluding unhealthy edge, got %v", d.Ranked)
		}
	})

	t.Run("total outage flags degraded coverage and marks all remaining edges unhealthy", func(t *testing.T) {
		var in []packetwaySample
		in = append(in, makeWindowSamples(now, 1, 1, "fail", []float64{0, 0, 0})...)
		in = append(in, makeWindowSamples(now, 2, 1, "fail", []float64{0, 0, 0})...)
		c, d := routeWindows(key, in, eligible2, 1, now, time.Time{})
		if !c.Degraded || c.Reason != "all_unhealthy" || d.Edge != 0 {
			t.Fatalf("expected degraded all_unhealthy, got choice=%+v decision=%+v", c, d)
		}
		if !d.Unhealthy[1] || !d.Unhealthy[2] {
			t.Fatalf("expected both edges marked unhealthy on total outage, got %+v", d.Unhealthy)
		}
	})

	t.Run("single remaining non-drained edge unhealthy also flags degraded coverage", func(t *testing.T) {
		eligible1 := map[int64]bool{1: true}
		in := makeWindowSamples(now, 1, 1, "fail", []float64{0, 0, 0})
		c, d := routeWindows(key, in, eligible1, 1, now, time.Time{})
		if !c.Degraded || c.Reason != "all_unhealthy" || !d.Unhealthy[1] || d.Edge != 0 {
			t.Fatalf("expected degraded all_unhealthy for single remaining edge, got choice=%+v decision=%+v", c, d)
		}
	})

	t.Run("all edges drained reports degraded all_drained", func(t *testing.T) {
		in := makeWindowSamples(now, 1, 1, "pass", []float64{10, 10, 10})
		c, d := routeWindows(key, in, map[int64]bool{}, 0, now, time.Time{})
		if !c.Degraded || c.Reason != "all_drained" || d.Edge != 0 {
			t.Fatalf("expected all_drained, got choice=%+v decision=%+v", c, d)
		}
	})
}

func TestB1ServiceIsolationPreferenceAndShadowToggle(t *testing.T) {
	now := time.Date(2026, 12, 15, 15, 0, 30, 0, time.UTC)

	makeObs := func(host string, edge int64, windowOffset int, outcome string, lat float64) []packetwayHealthObservation {
		base := now.Truncate(time.Minute).Add(-time.Duration(windowOffset) * time.Minute)
		var out []packetwayHealthObservation
		for i := range 3 {
			out = append(out, packetwayHealthObservation{
				SchemaVersion:  1,
				ObservedAt:     base.Add(time.Duration(i+1) * time.Second),
				ExpiresAt:      now.Add(2 * time.Minute),
				VantageID:      "vantage-a",
				ResolverID:     1,
				GroupID:        10,
				EdgeID:         edge,
				Hostname:       host,
				Protocol:       "https",
				Stage:          "application",
				Outcome:        outcome,
				LatencyMS:      lat,
				Synthetic:      true,
				PolicyRevision: "rev-1",
			})
		}
		return out
	}

	nodes := []*store.Node{
		{ID: 1, Name: "edge-1", Enabled: true, L7: true, Local: true, Addr: "192.0.2.1"},
		{ID: 2, Name: "edge-2", Enabled: true, L7: true, Local: false, Addr: "192.0.2.2"},
	}
	nodeMap := map[int64]*store.Node{1: nodes[0], 2: nodes[1]}
	grp := &store.Group{ID: 10, Name: "Gaming", Enabled: true, Layer: "L7", NodeIDs: []int64{1, 2}}
	s := &snapshot{
		nodes:  nodes,
		groups: []*store.Group{grp},
		routing: routingConfig{
			Enabled: true,
			Mode:    "shadow",
			Hosts: map[int64]map[string]string{
				10: {"svc-a.example": "svc-a", "svc-b.example": "svc-b"},
			},
		},
	}

	// Single-service sustained outage: svc-a fails on edge 1, passes on edge 2.
	// svc-b stays healthy and faster on edge 1 across all 3 windows.
	var obs []packetwayHealthObservation
	for w := 1; w <= 3; w++ {
		obs = append(obs, makeObs("svc-a.example", 1, w, "fail", 0)...)
		obs = append(obs, makeObs("svc-a.example", 2, w, "pass", 30)...)
		obs = append(obs, makeObs("svc-b.example", 1, w, "pass", 20)...)
		obs = append(obs, makeObs("svc-b.example", 2, w, "pass", 90)...)
	}

	p := &Panel{
		packetwayObservations: func() []packetwayHealthObservation { return obs },
	}

	// 1. Shadow mode computes choices but servicePolicy returns nil (zero runtime impact).
	p.refreshPacketwaySnapshot(context.Background(), s, now)
	if pol := p.servicePolicy(s, grp, 1, nodeMap); pol != nil {
		t.Fatalf("shadow mode must not emit active runtime policy, got %+v", pol)
	}
	snap := p.pwSnapshot.Load()
	if snap == nil || len(snap.choices) != 2 {
		t.Fatalf("expected 2 shadow choices, got %+v", snap)
	}
	if snap.decisions[routingKey{1, 10, "svc-a"}].Edge != 2 {
		t.Fatalf("expected svc-a to move to edge 2, got %+v", snap.decisions)
	}
	if snap.decisions[routingKey{1, 10, "svc-b"}].Edge != 1 {
		t.Fatalf("expected svc-b to stay on edge 1, got %+v", snap.decisions)
	}

	// 2. Toggle shadow -> active: servicePolicy emits active per-service decisions.
	s.routing.Mode = "active"
	p.refreshPacketwaySnapshot(context.Background(), s, now)
	pol := p.servicePolicy(s, grp, 1, nodeMap)
	if pol == nil {
		t.Fatal("active mode must emit packetway policy")
	}
	if pol.Services["svc-a"].Edge != 2 || !pol.Services["svc-a"].Unhealthy[1] {
		t.Fatalf("active svc-a decision mismatch: %+v", pol.Services["svc-a"])
	}
	if pol.Services["svc-b"].Edge != 1 || pol.Services["svc-b"].Unhealthy[1] {
		t.Fatalf("active svc-b should remain healthy on edge 1: %+v", pol.Services["svc-b"])
	}

	// 3. Healthy explicit operator preference (Edge 1) is never overridden for healthy svc-b,
	// even if Edge 2 becomes faster for 3 windows, while unhealthy svc-a STILL moves to Edge 2!
	nodes[0].PreferredEdgeID = 1
	var obs2 []packetwayHealthObservation
	for w := 1; w <= 3; w++ {
		obs2 = append(obs2, makeObs("svc-a.example", 1, w, "fail", 0)...)
		obs2 = append(obs2, makeObs("svc-a.example", 2, w, "pass", 30)...)
		obs2 = append(obs2, makeObs("svc-b.example", 1, w, "pass", 120)...)
		obs2 = append(obs2, makeObs("svc-b.example", 2, w, "pass", 20)...)
	}
	p.packetwayObservations = func() []packetwayHealthObservation { return obs2 }
	p.refreshPacketwaySnapshot(context.Background(), s, now)
	pol = p.servicePolicy(s, grp, 1, nodeMap)
	if pol.Services["svc-b"].Edge != 1 {
		t.Fatalf("healthy operator preference overridden for svc-b: %+v", pol.Services["svc-b"])
	}
	if pol.Services["svc-a"].Edge != 2 || !pol.Services["svc-a"].Unhealthy[1] {
		t.Fatalf("unhealthy operator preference must fail over for svc-a: %+v", pol.Services["svc-a"])
	}

	// 4. Preserving current selected edge across fresh tied windows after initial expiry.
	nodes[0].PreferredEdgeID = 0
	tLater := now.Add(3 * time.Minute)
	var obsTied []packetwayHealthObservation
	for w := 1; w <= 3; w++ {
		base := tLater.Truncate(time.Minute).Add(-time.Duration(w) * time.Minute)
		for _, edge := range []int64{1, 2} {
			for i := range 3 {
				obsTied = append(obsTied, packetwayHealthObservation{
					SchemaVersion: 1, ObservedAt: base.Add(time.Duration(i+1) * time.Second), ExpiresAt: tLater.Add(2 * time.Minute),
					VantageID: "vantage-a", ResolverID: 1, GroupID: 10, EdgeID: edge, Hostname: "svc-a.example",
					Protocol: "https", Stage: "application", Outcome: "pass", LatencyMS: 50, Synthetic: true, PolicyRevision: "rev-1",
				})
			}
		}
	}
	p.packetwayObservations = func() []packetwayHealthObservation { return obsTied }
	p.refreshPacketwaySnapshot(context.Background(), s, tLater)
	pol = p.servicePolicy(s, grp, 1, nodeMap)
	if pol.Services["svc-a"].Edge != 2 || !pol.Services["svc-a"].Expires.After(tLater) {
		t.Fatalf("expected fresh tied window to preserve current edge 2 with renewed expiry, got %+v", pol.Services["svc-a"])
	}

	// 5. Disabling B1 cleanly restores nil policy (restoring previous preference & round-robin).
	s.routing.Enabled = false
	if pol := p.servicePolicy(s, grp, 1, nodeMap); pol != nil {
		t.Fatalf("disabled B1 must return nil policy, got %+v", pol)
	}
}

// Each row describes a complete minute, newest first. A zero latency omits
// that edge's evidence entirely.
func replayB1Ranking(t *testing.T, p *Panel, now time.Time, windows ...[3]int) packetway.Decision {
	t.Helper()
	s := &snapshot{
		routing: routingConfig{Enabled: true, Mode: "active"},
		groups:  []*store.Group{{ID: 10, Enabled: true, Layer: "L7", AllNodes: true}},
		nodes:   []*store.Node{{ID: 1, Enabled: true, L7: true}, {ID: 2, Enabled: true, L7: true}, {ID: 3, Enabled: true, L7: true}},
	}
	var obs []packetwayHealthObservation
	for i, row := range windows {
		for edge, latency := range row {
			if latency == 0 {
				continue
			}
			for j := range 3 {
				obs = append(obs, packetwayHealthObservation{
					SchemaVersion: 1, VantageID: "v1", ResolverID: 1, GroupID: 10, EdgeID: int64(edge + 1),
					ObservedAt: now.Truncate(time.Minute).Add(-time.Duration(i+1)*time.Minute + time.Duration(j)*time.Second),
					ExpiresAt:  now.Add(2 * time.Minute), Hostname: "game.test", Protocol: "https",
					Stage: "application", Outcome: "pass", LatencyMS: float64(latency), PolicyRevision: "r1",
				})
			}
		}
	}
	p.packetwayObservations = func() []packetwayHealthObservation { return obs }
	return p.refreshPacketwaySnapshot(t.Context(), s, now).decisions[routingKey{1, 10, "10"}]
}

func TestB1MissingEdgeEvidenceCannotRenewDecision(t *testing.T) {
	now := time.Date(2026, 12, 15, 14, 10, 30, 0, time.UTC)
	p := &Panel{}
	first := [3]int{20, 30, 10}
	d := replayB1Ranking(t, p, now, first, first, first)
	if d.Edge != 3 || !d.Expires.Equal(now.Add(2*time.Minute)) {
		t.Fatalf("initial decision: %+v", d)
	}
	others := [3]int{20, 30, 0}
	held := replayB1Ranking(t, p, now.Add(time.Minute), others)
	if held.Edge != 3 || !held.Expires.Equal(d.Expires) {
		t.Errorf("evidence for other edges changed the previous deadline: %+v", held)
	}
	if expired := replayB1Ranking(t, p, d.Expires, others); expired.Edge != 0 || len(expired.Ranked) != 0 {
		t.Fatalf("unobserved edge survived its deadline: %+v", expired)
	}
}

func TestB1CooldownPreservesWithinCountryOrder(t *testing.T) {
	now := time.Date(2026, 12, 15, 14, 10, 30, 0, time.UTC)
	p := &Panel{}
	// Edge 3 wins globally. Edges 1 and 2 compete in a different country.
	first, spike := [3]int{20, 30, 10}, [3]int{30, 20, 10}
	check := func(d packetway.Decision, second int64) {
		t.Helper()
		if d.Edge != 3 || len(d.Ranked) != 3 || d.Ranked[0] != 3 || d.Ranked[1] != second {
			t.Errorf("want global winner 3 and within-country winner %d, got %+v", second, d)
		}
	}
	check(replayB1Ranking(t, p, now, first, first, first), 1)
	check(replayB1Ranking(t, p, now.Add(time.Minute), spike, first, first), 1)
	check(replayB1Ranking(t, p, now.Add(4*time.Minute), spike, spike, spike), 1)
	check(replayB1Ranking(t, p, now.Add(11*time.Minute), spike, spike, spike), 2)
	check(replayB1Ranking(t, p, now.Add(12*time.Minute), first, spike, spike), 2)
}
