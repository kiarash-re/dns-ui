package panel

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

func TestMonitorEvidenceParityAndSuppression(t *testing.T) {
	w, tok := newMCPTestWeb(t)
	p := w.p
	cfg := config.LoadAPI(p.DB)
	cfg.Enabled, cfg.MCPEnabled, cfg.MCPReadOnly = true, true, true
	if err := p.DB.PutJSON(config.KeyAPI, cfg); err != nil {
		t.Fatal(err)
	}
	if err := p.DB.PutJSON(monitorKey, monitorSettings{Enabled: true, Minutes: 5, Revision: 7}); err != nil {
		t.Fatal(err)
	}
	n := &store.Node{Name: "local", Local: true, Enabled: true, L7: true, Addr: "192.0.2.8"}
	if err := p.DB.SaveNode(n); err != nil {
		t.Fatal(err)
	}
	g := &store.Group{Name: "Test", Enabled: true, Layer: "L7", NodeID: n.ID, Domains: []string{"stream.example.org"}}
	if err := p.DB.SaveGroup(g); err != nil {
		t.Fatal(err)
	}
	p.monitor.revision = 7
	p.monitor.evidenceAt = time.Now().Add(-11 * time.Minute)
	p.monitor.evidenceFindings = []MonitorEvidenceFinding{{Domain: g.Domains[0], GroupID: g.ID, NodeID: n.ID, Category: DiagCatL7Active}}
	h := w.api()
	check := func(want int, stale bool) {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/api/v1/probes/evidence", nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != 200 {
			t.Fatalf("REST: %d %s", rec.Code, rec.Body.String())
		}
		txt, bad, rpc := mcpCallTool(t, h, tok, "list_monitor_evidence", map[string]any{})
		if bad || rpc != "" {
			t.Fatalf("MCP: %s %s", txt, rpc)
		}
		var a, b MonitorReport
		if err := json.Unmarshal(rec.Body.Bytes(), &a); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal([]byte(txt), &b); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(a, b) || len(a.Findings) != want || a.Stale != stale {
			t.Fatalf("unexpected REST/MCP samples: %+v %+v", a, b)
		}
	}
	check(1, true)
	p.monitor.evidenceAt = time.Now()
	if err := p.DB.IgnoreDomainProbe(t.Context(), g.Domains[0], "example.org"); err != nil {
		t.Fatal(err)
	}
	check(0, false)
	p.monitor.revision++
	check(0, true)
}
