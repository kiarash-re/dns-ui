package panel

import (
	"encoding/json"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/Sir-MmD/dns-ui/internal/config"
)

func TestPolicyTransportAccessAndParity(t *testing.T) {
	w, h, tok, group := setupIntegrityPanel(t)
	_, reseller := createTestReseller(t, w, h, tok, "reviewRes", 10, 100, []int64{group.ID})
	const endpoint = "/api/v1/discovery/review"
	const domain = "api.example.com"
	args := map[string]any{"mode": "preview", "action": "global_bypass", "domain": domain, "pattern": "*.example.com"}
	if rec := doAPI(t, h, http.MethodPost, endpoint, reseller, args); rec.Code != http.StatusForbidden {
		t.Fatalf("reseller review HTTP %d: %s", rec.Code, rec.Body)
	}
	for _, name := range []string{"preview_domain_policy", "review_discovered_domain"} {
		if _, bad, rpc := mcpCallTool(t, h, reseller, name, args); !bad || !strings.Contains(rpc, "unknown tool") {
			t.Fatalf("reseller could access %s: %q", name, rpc)
		}
	}

	setReadOnly := func(readOnly bool) {
		t.Helper()
		cfg := config.LoadAPI(w.p.DB)
		cfg.MCPReadOnly = readOnly
		if err := w.p.DB.PutJSON(config.KeyAPI, cfg); err != nil {
			t.Fatal(err)
		}
	}
	call := func(name string, args map[string]any) DiscoveryReviewResult {
		t.Helper()
		text, bad, rpc := mcpCallTool(t, h, tok, name, args)
		if bad || rpc != "" {
			t.Fatalf("%s failed: %s %s", name, text, rpc)
		}
		var result DiscoveryReviewResult
		if err := json.Unmarshal([]byte(text), &result); err != nil {
			t.Fatal(err)
		}
		return result
	}
	setReadOnly(true)
	rec := doAPI(t, h, http.MethodPost, endpoint, tok, args)
	var want DiscoveryReviewResult
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &want) != nil || !want.RequiresConfirmWildcard || !want.RequiresConfirmGlobal || want.Revision == "" {
		t.Fatalf("unexpected preview HTTP %d: %s", rec.Code, rec.Body)
	}
	args["mode"], args["confirm_global"], args["confirm_wildcard"] = "apply", true, true
	got := call("preview_domain_policy", args)
	if !reflect.DeepEqual(got, want) || got.Persisted || got.Mode != "preview" {
		t.Fatalf("MCP %+v differs from REST %+v", got, want)
	}
	if _, bad, rpc := mcpCallTool(t, h, tok, "review_discovered_domain", args); !bad || !strings.Contains(rpc, "read-only") {
		t.Fatalf("expected read-only denial: %q", rpc)
	}
	if history, err := w.p.DB.ReviewHistory(t.Context(), domain, 10, 0); err != nil || len(history) != 0 {
		t.Fatalf("unexpected history after read-only calls: %+v %v", history, err)
	}

	setReadOnly(false)
	applied := call("review_discovered_domain", map[string]any{
		"domain": domain, "action": "ignore", "operation_id": "transport-ignore", "expected_revision": want.Revision,
	})
	if !applied.Persisted || applied.State != "ignored" || applied.OperationID != "transport-ignore" {
		t.Fatalf("apply: %+v", applied)
	}
	op, err := w.p.DB.ReviewOperation(t.Context(), applied.OperationID)
	if err != nil || op.Actor != "superadmin" {
		t.Fatalf("actor %q: %v", op.Actor, err)
	}
	inverse := call("preview_domain_policy", map[string]any{"rollback_of": applied.OperationID, "mode": "rollback"})
	if inverse.Persisted || inverse.Action != "rollback" || inverse.Revision != applied.Revision {
		t.Fatalf("inverse preview: %+v", inverse)
	}
	undo := call("review_discovered_domain", map[string]any{
		"mode": "rollback", "rollback_of": applied.OperationID, "operation_id": "transport-undo", "expected_revision": inverse.Revision,
	})
	if !undo.Persisted || undo.State != "pending" {
		t.Fatalf("rollback: %+v", undo)
	}
}
