package panel

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/probe"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

func directHTTPResult(ms int64) probe.DomainProbeResult {
	return probe.DomainProbeResult{Domain: "store.steampowered.com", TCP443OK: true, TLSOK: true, HTTPStatus: 200, LatencyMS: ms}
}

func TestDirectQualityLimits(t *testing.T) {
	check := DiscoverySettings{DirectQualityEnabled: true}
	for _, tc := range []struct {
		name        string
		ir, foreign int64
		settings    DiscoverySettings
		want        string
	}{
		{"legacy defaults", 736, 348, DiscoverySettings{}, "open"},
		{"Steam Store", 736, 348, check, "degraded_direct"},
		{"absolute only", 401, 400, check, "degraded_direct"},
		{"relative only", 201, 100, check, "degraded_direct"},
		{"exact limits", 400, 200, check, "open"},
		{"both fast", 80, 70, check, "open"},
		{"foreign missing", 80, 0, check, "inconclusive"},
		{"absolute with missing foreign timer", 500, 0, check, "degraded_direct"},
		{"Iran missing", 0, 200, check, "inconclusive"},
		{"custom limits", 736, 348, DiscoverySettings{DirectQualityEnabled: true, DirectMaxLatencyMS: 800, DirectMaxRatio: 2.2}, "open"},
		{"custom ratio", 151, 100, DiscoverySettings{DirectQualityEnabled: true, DirectMaxRatio: 1.5}, "degraded_direct"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			status, reason := tc.settings.classifyDualVantage(directHTTPResult(tc.ir), directHTTPResult(tc.foreign))
			if status != tc.want || reason == "" {
				t.Fatalf("got %s (%s), want %s", status, reason, tc.want)
			}
		})
	}
	limits := DiscoverySettings{DirectMaxLatencyMS: 8000, DirectMaxRatio: 1000}.normalized()
	if limits.DirectMaxLatencyMS != 5000 || limits.DirectMaxRatio != 100 {
		t.Fatal(limits)
	}
	for _, change := range []func(*probe.DomainProbeResult){
		func(ir *probe.DomainProbeResult) { ir.Challenge = true },
		func(ir *probe.DomainProbeResult) { ir.Err = "unexpected EOF" },
		func(ir *probe.DomainProbeResult) { ir.DNSErr = "timeout" },
		func(ir *probe.DomainProbeResult) { ir.HTTPStatus = 500 },
	} {
		ir := directHTTPResult(736)
		change(&ir)
		if got, _ := check.classifyDualVantage(ir, directHTTPResult(348)); got != "inconclusive" {
			t.Fatal(got)
		}
	}
	ir := directHTTPResult(736)
	ir.HTTPStatus = 451
	if got, _ := check.classifyDualVantage(ir, directHTTPResult(348)); got != "sanctioned" {
		t.Fatal(got)
	}
}

func TestDirectQualityCachedAndAutomation(t *testing.T) {
	settings := DiscoverySettings{DirectQualityEnabled: true}
	ir, _ := json.Marshal(directHTTPResult(736))
	foreign, _ := json.Marshal(directHTTPResult(348))
	now := time.Now()
	dp := store.DomainProbe{Domain: "store.steampowered.com", Status: "open", IRResult: ir, ForeignResult: foreign, CheckedAt: now.UnixMilli()}
	if got := effectiveProbeStatus(dp, settings); got != "degraded_direct" {
		t.Fatal(got)
	}
	if got := effectiveProbeStatus(dp, DiscoverySettings{}); got != "open" {
		t.Fatal(got)
	}
	policy := diagnosticPolicy{discovery: settings}
	ev := policy.probeEvidenceFromStore(dp, now, time.Hour)
	item := ClassifiedEvidence{Key: EvidenceKey{Domain: dp.Domain, Client: "client", GroupID: 1, NodeID: 2, Layer: 1}, Coverage: EvidenceCoverage{ActiveL7: "complete", LogIngestion: "complete", NodeTelemetry: "local", Settled: true}, Probe: &ev, ProbeStatus: ev.Status, CDNSuspect: true}
	if policy.suggestBypass(item) || !automationDirectDegraded([]ClassifiedEvidence{item}) {
		t.Fatalf("unsafe recommendation for %+v", item)
	}
	for _, stored := range []string{"degraded_direct", "open"} {
		old := dp
		old.Status = stored
		stale := policy.probeEvidenceFromStore(old, now.Add(7*time.Hour), 6*time.Hour)
		if stale.Fresh || stale.KnownTCP || stale.Status != "degraded_direct" {
			t.Fatalf("expiry cleared DIRECT veto or preserved protocol evidence: %+v", stale)
		}
	}
	dp.IRResult = nil
	if got := effectiveProbeStatus(dp, settings); got != "inconclusive" {
		t.Fatal(got)
	}
	dp.Status = "filtered"
	if got := effectiveProbeStatus(dp, settings); got != "filtered" {
		t.Fatal(got)
	}
}

func TestDirectQualityDiagnosticDownloadGuard(t *testing.T) {
	policy := diagnosticPolicy{guard: true, discovery: DiscoverySettings{DirectQualityEnabled: true}}
	item := ClassifiedEvidence{Key: EvidenceKey{Domain: "cdn.steamcontent.com"}, ProbeStatus: "open", Probe: &ProbeEvidence{Fresh: true}, CDNSuspect: true, BytesDown: 40 << 20, L7Conns: 2}
	if !policy.suggestBypass(item) {
		t.Fatal("healthy heavy CDN was suppressed")
	}
	for _, change := range []func(*ClassifiedEvidence){
		func(e *ClassifiedEvidence) { e.Key.Domain = "api.example.com" },
		func(e *ClassifiedEvidence) { e.ProbeStatus = "degraded_direct" },
		func(e *ClassifiedEvidence) { e.Probe = nil },
		func(e *ClassifiedEvidence) { e.Probe = &ProbeEvidence{} },
		func(e *ClassifiedEvidence) { e.L7Conns = 512 },
		func(e *ClassifiedEvidence) { e.BytesDown = 1 << 20 },
	} {
		unsafe := item
		change(&unsafe)
		if policy.suggestBypass(unsafe) {
			t.Fatalf("unsafe recommendation for %+v", unsafe)
		}
	}
}

func TestDirectQualityLiveAndSavedProbe(t *testing.T) {
	ctx := context.Background()
	db := store.OpenTestDB(t)
	irNode, _ := seedDiscoveryTestNodes(t, db, "IR", "DE")
	p := &Panel{DB: db}
	if err := db.PutJSON(discoverySettingsKey, DiscoverySettings{DirectQualityEnabled: true}); err != nil {
		t.Fatal(err)
	}
	discoveryStateFor(p).probeFn = func(_ context.Context, n *store.Node, domain string) (probe.DomainProbeResult, error) {
		r := directHTTPResult(348)
		if n.ID == irNode.ID {
			r.LatencyMS = 736
		}
		r.ProbedAt = time.Now().UnixMilli()
		return r, nil
	}
	out, err := p.ProbeDomainDualVantage(ctx, "store.steampowered.com", true)
	if err != nil {
		t.Fatal(err)
	}
	if out.Status != "degraded_direct" || out.Confidence != "medium" || out.Coverage.Partial || !strings.Contains(out.Reason, "736") || !strings.Contains(out.Reason, "348") || !strings.Contains(out.Recommendation, "Avoid DIRECT") {
		t.Fatalf("unexpected result %+v", out)
	}
	rows, n, err := db.ListDomainProbes(ctx, store.DomainProbeFilter{Status: "degraded_direct"})
	if err != nil || n != 1 || len(rows) != 1 || rows[0].Domain != out.Domain || rows[0].NextCheckAt-rows[0].CheckedAt != (24*time.Hour).Milliseconds() {
		t.Fatalf("stored probes %+v, n=%d err=%v", rows, n, err)
	}
	rows[0].Status = "open"
	p.assessDiscoveryList(rows)
	if rows[0].QualityStatus != "degraded_direct" || rows[0].Status != "open" {
		t.Fatal(rows)
	}
}
