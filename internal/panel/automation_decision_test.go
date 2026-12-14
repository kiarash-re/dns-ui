package panel

import (
	"testing"

	"github.com/Sir-MmD/dns-ui/internal/store"
)

func TestAutomationIndependentEvidence(t *testing.T) {
	g := store.AutomationGroup{MinObservations: 3, IntervalMinutes: 5, WindowMinutes: 30}
	observation := func(id string, end int64) store.AutomationObservation {
		return store.AutomationObservation{ID: id, Domain: "example.com", GroupID: 1, NodeID: 2, ClientHash: "client", Layer: 1, Revision: "r", Start: end - 300000, End: end, Category: DiagCatL7Failed, DNS: 1, Failed: 1, Usable: true, Complete: true}
	}
	a, b, c := observation("a", 300000), observation("b", 1200000), observation("c", 2100000)
	// The first window must have a positive start.
	a.Start = 1
	count, ok := automationEvidenceQualified([]store.AutomationObservation{a, b, c, a}, c, g)
	if count != 3 || !ok {
		t.Fatalf("count=%d qualified=%v", count, ok)
	}
	overlap := b
	overlap.ID = "overlap"
	overlap.Start = a.End - 1
	count, ok = automationEvidenceQualified([]store.AutomationObservation{a, overlap, c}, c, g)
	if count != 2 || ok {
		t.Fatalf("overlap counted: %d %v", count, ok)
	}
	for _, mutate := range []func(*store.AutomationObservation){func(o *store.AutomationObservation) { o.ClientHash = "other" }, func(o *store.AutomationObservation) { o.GroupID = 0 }, func(o *store.AutomationObservation) { o.NodeID = 3 }, func(o *store.AutomationObservation) { o.Revision = "new" }, func(o *store.AutomationObservation) { o.Complete = false }, func(o *store.AutomationObservation) { o.Contradiction = true }, func(o *store.AutomationObservation) { o.DNS = 0 }, func(o *store.AutomationObservation) { o.Completed = 1 }} {
		x := b
		mutate(&x)
		if _, ok = automationEvidenceQualified([]store.AutomationObservation{a, x, c}, c, g); ok {
			t.Fatal("invalid evidence qualified")
		}
	}
}

func TestAutomationScopeAndPreviewGates(t *testing.T) {
	good := ClassifiedEvidence{Key: EvidenceKey{Domain: "example.com", Client: "client", GroupID: 1, NodeID: 2, Layer: 1}, Coverage: EvidenceCoverage{ActiveL7: "complete", LogIngestion: "complete", NodeTelemetry: "local", Settled: true}}
	if got := automationScopeVeto([]ClassifiedEvidence{good}, 1); got != "" {
		t.Fatal(got)
	}
	bad := good
	bad.L7ActiveConns = 1
	if automationScopeVeto([]ClassifiedEvidence{good, bad}, 1) == "" {
		t.Fatal("active sibling accepted")
	}
	bad = good
	bad.Key.GroupID = 0
	if automationScopeVeto([]ClassifiedEvidence{good, bad}, 1) == "" {
		t.Fatal("unattributed scope accepted")
	}
	bad = good
	bad.Coverage.NodeTelemetry = "stale"
	if automationScopeVeto([]ClassifiedEvidence{good, bad}, 1) == "" {
		t.Fatal("stale scope accepted")
	}
	p := DiscoveryReviewResult{OK: true, Changed: true, Action: "exclude_from_group", Pattern: "example.com", Scope: "exact", Before: EffectiveRoute{GroupID: 1}, After: EffectiveRoute{GroupName: "DIRECT", Layer: "DIRECT"}}
	if err := automationExactPreviewSafe(p, "example.com", 1); err != nil {
		t.Fatal(err)
	}
	p.After = EffectiveRoute{GroupID: 2, Layer: "L7"}
	if automationExactPreviewSafe(p, "example.com", 1) == nil {
		t.Fatal("fallthrough accepted")
	}
}
