package panel

import (
	"encoding/json"
	"testing"
	"time"
)

func TestDownloadArtifactApprovalIsServerSideAndExact(t *testing.T) {
	p := &Panel{}
	defer ClearDownloadEvidenceHooks(p)
	if p.approvedDownloadArtifact("cdn.example.org", "/files/a.bin") {
		t.Fatal("unconfigured artifact approved")
	}
	RegisterApprovedDownloadArtifacts(p, map[string][]string{"cdn.example.org": {"/files/a.bin"}})
	if !p.approvedDownloadArtifact("CDN.EXAMPLE.ORG.", "/files/a.bin") {
		t.Fatal("registered artifact rejected")
	}
	for _, pair := range [][2]string{{"other.example.org", "/files/a.bin"}, {"cdn.example.org", "/files/b.bin"}} {
		if p.approvedDownloadArtifact(pair[0], pair[1]) {
			t.Fatal("unregistered artifact approved", pair)
		}
	}
}

func TestCostEstimateDecimalContract(t *testing.T) {
	now := time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)
	raw := []byte(`[{"schema_version":1,"group_id":1,"edge_id":2,"hostname":"cdn.example.org","period_start":"2026-01-01T00:00:00Z","period_end":"2026-01-02T00:00:00Z","billable_bytes":50,"currency":"USD","estimated_savings":"0.10"},{"schema_version":1,"group_id":2,"edge_id":2,"hostname":"cdn.example.org","period_start":"2026-01-01T00:00:00Z","period_end":"2026-01-02T00:00:00Z","billable_bytes":20,"currency":"USD","estimated_savings":"0.20"}]`)
	var items []CostEstimateV1
	if err := json.Unmarshal(raw, &items); err != nil {
		t.Fatal(err)
	}
	got, status := aggregateCostEstimates(items, now.Add(-24*time.Hour), now)
	if status != "available" || got["cdn.example.org"].savings == nil || *got["cdn.example.org"].savings != "0.30" {
		t.Fatalf("unexpected result: %+v %s", got, status)
	}
	if err := json.Unmarshal([]byte(`{"estimated_savings":0.1}`), &CostEstimateV1{}); err == nil {
		t.Fatal("numeric savings accepted")
	}
	for _, v := range []string{"-1", "1e3", ".1", "1."} {
		if _, _, err := parseNonNegativeDecimal(v); err == nil {
			t.Fatalf("accepted %q", v)
		}
	}
}
