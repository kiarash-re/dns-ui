package panel

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Sir-MmD/dns-ui/internal/mcp"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

func TestAutomationTransportAuthorizationAndReadOnly(t *testing.T) {
	w := &webServer{}
	for _, a := range []*store.Admin{nil, {Role: "reseller"}} {
		r := httptest.NewRequest("GET", "/api/v1/automation/config", nil)
		r = r.WithContext(context.WithValue(r.Context(), adminObjKey, a))
		out := httptest.NewRecorder()
		w.automationAPI("config")(out, r)
		if out.Code != http.StatusForbidden {
			t.Fatalf("authorization: %d", out.Code)
		}
		s := mcp.NewServer("test", "test", nil)
		w.registerAutomationMCP(s, a)
		res := s.Handle(context.Background(), &mcp.Request{JSONRPC: "2.0", ID: json.RawMessage(`1`), Method: "tools/list"}, false)
		b, _ := json.Marshal(res)
		if strings.Contains(string(b), "automation_") {
			t.Fatalf("tools visible: %s", b)
		}
	}
	admin := &store.Admin{Username: "automation", Role: "superadmin"}
	if automationActor(admin) != "admin:automation" {
		t.Fatal("scheduler actor collision")
	}
	s := mcp.NewServer("test", "test", nil)
	w.registerAutomationMCP(s, admin)
	res := s.Handle(context.Background(), &mcp.Request{JSONRPC: "2.0", ID: json.RawMessage(`1`), Method: "tools/list"}, true)
	b, _ := json.Marshal(res)
	for _, name := range []string{"automation_config", "automation_preview"} {
		if !strings.Contains(string(b), name) {
			t.Fatalf("missing %s: %s", name, b)
		}
	}
	for _, name := range []string{"automation_evaluate", "automation_approve", "automation_disable"} {
		if strings.Contains(string(b), name) {
			t.Fatalf("write tool visible: %s", b)
		}
	}
}

func TestAutomationRESTQueryValidation(t *testing.T) {
	w := &webServer{}
	admin := &store.Admin{Username: "operator", Role: "superadmin"}
	for _, query := range []string{"?group_id=-1", "?node_id=oops", "?limit=-1", "?offset=x"} {
		r := httptest.NewRequest("GET", "/api/v1/automation/recommendations"+query, nil)
		r = r.WithContext(context.WithValue(r.Context(), adminObjKey, admin))
		out := httptest.NewRecorder()
		w.automationAPI("recommendations")(out, r)
		if out.Code != http.StatusBadRequest {
			t.Fatalf("%s: %d", query, out.Code)
		}
	}
}

func TestAutomationRESTMCPParity(t *testing.T) {
	p, _ := openTestPanel(t)
	w := &webServer{p: p}
	admin := &store.Admin{Username: "operator", Role: "superadmin"}
	ctx := context.Background()
	for _, id := range []string{"first", "second"} {
		_, err := p.DB.SaveAutomation(ctx, store.AutomationRecord{ID: id, Domain: id + ".example", GroupID: 1, State: "recommended"}, "admin:operator")
		if err != nil {
			t.Fatal(err)
		}
	}
	rest := func(path string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", path, nil)
		r = r.WithContext(context.WithValue(r.Context(), adminObjKey, admin))
		out := httptest.NewRecorder()
		command := "recommendations"
		if strings.Contains(path, "/detail") {
			command = "detail"
		}
		w.automationAPI(command)(out, r)
		return out
	}
	out := rest("/api/v1/automation/recommendations?domain=first&limit=1&offset=0")
	if out.Code != 200 {
		t.Fatalf("REST: %d %s", out.Code, out.Body)
	}
	var restResult AutomationResponse
	if err := json.Unmarshal(out.Body.Bytes(), &restResult); err != nil {
		t.Fatal(err)
	}
	s := mcp.NewServer("test", "test", nil)
	w.registerAutomationMCP(s, admin)
	params := json.RawMessage(`{"name":"automation_recommendations","arguments":{"domain":"first","limit":1,"offset":0}}`)
	response := s.Handle(ctx, &mcp.Request{JSONRPC: "2.0", ID: json.RawMessage(`1`), Method: "tools/call", Params: params}, true)
	if response.Error != nil {
		t.Fatal(response.Error)
	}
	result, ok := response.Result.(map[string]any)
	if !ok {
		t.Fatalf("MCP result: %+v", response.Result)
	}
	content := result["content"].([]map[string]any)
	var mcpResult AutomationResponse
	if err := json.Unmarshal([]byte(content[0]["text"].(string)), &mcpResult); err != nil {
		t.Fatal(err)
	}
	if restResult.Total != 1 || mcpResult.Total != 1 || len(restResult.Items) != 1 || len(mcpResult.Items) != 1 || restResult.Items[0].ID != mcpResult.Items[0].ID {
		t.Fatalf("REST/MCP mismatch: %+v %+v", restResult, mcpResult)
	}
	if missing := rest("/api/v1/automation/detail?id=missing"); missing.Code != http.StatusNotFound {
		t.Fatalf("missing: %d %s", missing.Code, missing.Body)
	}
}
