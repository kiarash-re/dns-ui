package panel

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/mcp"
	"github.com/Sir-MmD/dns-ui/internal/store"
	"github.com/Sir-MmD/dns-ui/internal/wattunnel"
)

func TestMCPWatTunnelAccess(t *testing.T) {
	reads := []string{
		"wattunnel_overview", "wattunnel_capabilities", "list_wattunnel_tunnels", "get_wattunnel_tunnel",
		"list_wattunnel_exits", "get_wattunnel_core_status", "get_node_wattunnel_mgmt", "run_wattunnel_diagnostics",
		"get_wattunnel_history", "benchmark_wattunnel",
	}
	writes := []string{
		"save_wattunnel_tunnel", "delete_wattunnel_tunnel", "toggle_wattunnel_tunnel", "restart_wattunnel_tunnel",
		"toggle_wattunnel_carrier",
		"apply_node_wattunnel_mgmt", "disconnect_node_wattunnel_mgmt", "delete_node_wattunnel_mgmt",
		"install_wattunnel_core", "rollback_wattunnel_core",
	}
	for _, tc := range []struct {
		role     string
		readOnly bool
	}{
		{"superadmin", false}, {"superadmin", true}, {"reseller", false}, {"reseller", true},
	} {
		s := mcp.NewServer("dns-ui", "test", nil)
		(&webServer{}).registerMCPTools(s, &store.Admin{Role: tc.role})
		resp := s.Handle(t.Context(), &mcp.Request{ID: json.RawMessage("1"), JSONRPC: "2.0", Method: "tools/list"}, tc.readOnly)
		if resp.Error != nil {
			t.Fatal(resp.Error)
		}
		listed := map[string]mcp.Tool{}
		for _, tool := range resp.Result.(map[string]any)["tools"].([]mcp.Tool) {
			if strings.Contains(tool.Name, "wattunnel") {
				listed[tool.Name] = tool
			}
		}
		for _, group := range []struct {
			names []string
			read  bool
		}{{reads, true}, {writes, false}} {
			for _, name := range group.names {
				tool, found := listed[name]
				want := tc.role == "superadmin" && (!tc.readOnly || group.read)
				if found != want || found && (tool.ReadOnly != group.read || tool.Annotations.ReadOnlyHint != group.read) {
					t.Errorf("%s readOnly=%t: wrong visibility or classification for %s", tc.role, tc.readOnly, name)
				}
				delete(listed, name)
				if want {
					continue
				}
				code := mcp.CodeForbidden
				if tc.role == "reseller" {
					code = mcp.CodeInvalidParams // unknown tool
				}
				params, _ := json.Marshal(map[string]string{"name": name})
				call := s.Handle(t.Context(), &mcp.Request{ID: json.RawMessage("2"), JSONRPC: "2.0", Method: "tools/call", Params: params}, tc.readOnly)
				if call.Error == nil || call.Error.Code != code {
					t.Errorf("%s readOnly=%t: %s was not rejected with %d", tc.role, tc.readOnly, name, code)
				}
			}
		}
		for name := range listed {
			t.Errorf("unexpected WatTunnel tool %s", name)
		}
	}
}

func callWatTunnelTestTool(t *testing.T, s *mcp.Server, readOnly bool, name string, args map[string]any) string {
	t.Helper()
	params, err := json.Marshal(map[string]any{"name": name, "arguments": args})
	if err != nil {
		t.Fatal(err)
	}
	resp := s.Handle(t.Context(), &mcp.Request{ID: json.RawMessage("1"), JSONRPC: "2.0", Method: "tools/call", Params: params}, readOnly)
	if resp.Error != nil {
		t.Fatal(resp.Error)
	}
	result := resp.Result.(map[string]any)
	body := result["content"].([]map[string]any)[0]["text"].(string)
	checkWatTunnelMCPSecrets(t, body)
	if result["isError"] == true || !json.Valid([]byte(body)) {
		t.Fatalf("%s failed: %s", name, body)
	}
	return body
}

func TestMCPWatTunnelCapabilities(t *testing.T) {
	s := mcp.NewServer("dns-ui", "test", nil)
	(&webServer{}).registerWatTunnelMCP(s, &store.Admin{Role: "superadmin"})
	body := callWatTunnelTestTool(t, s, true, "wattunnel_capabilities", map[string]any{})
	var got struct {
		Version  string
		Carriers []wattunnel.Carrier
		Presets  []string
		Matrix   []wattunnel.CapabilityEntry `json:"capability_matrix"`
	}
	if err := json.Unmarshal([]byte(body), &got); err != nil {
		t.Fatal(err)
	}
	if got.Version != "v5.0.2" || len(got.Carriers) != len(wattunnel.Carriers()) || len(got.Presets) != len(wattunnel.Presets()) || len(got.Matrix) != len(wattunnel.CapabilityMatrix()) {
		t.Fatal("incomplete upstream capabilities")
	}
}

func checkWatTunnelMCPSecrets(t *testing.T, body string, secrets ...string) {
	t.Helper()
	for _, secret := range append(secrets, `"psk"`, `"private_key"`, "PRIVATE KEY", "cf-super-secret-token", "backup-secret-pw") {
		if strings.Contains(body, secret) {
			t.Fatal("secret material in WatTunnel tool result")
		}
	}
}

func TestMCPWatTunnelOverviewAndTunnels(t *testing.T) {
	w, token := newMCPTestWeb(t)
	cfg := config.LoadAPI(w.p.DB)
	cfg.MCPEnabled, cfg.MCPReadOnly = true, true
	if err := w.p.DB.PutJSON(config.KeyAPI, cfg); err != nil {
		t.Fatal(err)
	}
	tunnel := wtFixture(t, 1)
	tunnel.ID = 0
	tunnel.HealthState = json.RawMessage(`{"connected":true}`)
	tunnel.StatsSnapshot = json.RawMessage(`{"rate_bps":1234,"srtt_ms":35,"loss_pct":1}`)
	id, err := w.p.DB.SaveWatTunnel(t.Context(), &tunnel)
	if err != nil {
		t.Fatal(err)
	}
	ev := store.WatTunnelEvent{TunnelID: id, Action: "test", Message: "failure " + tunnel.PSK,
		Detail: json.RawMessage(`{"nested":[{"private_key":"hidden-private","psk":"hidden-psk"}]}`)}
	if err := w.p.DB.AddWatTunnelEvent(t.Context(), ev); err != nil {
		t.Fatal(err)
	}
	h := w.api()
	call := func(name string, args map[string]any) string {
		t.Helper()
		body, failed, rpcErr := mcpCallTool(t, h, token, name, args)
		checkWatTunnelMCPSecrets(t, body, tunnel.PSK, "hidden-private", "hidden-psk")
		if failed || rpcErr != "" || !json.Valid([]byte(body)) {
			t.Fatalf("%s failed or returned invalid JSON: %s", name, rpcErr)
		}
		return body
	}
	var overview struct {
		Core          *wattunnel.CoreStatus
		Total, Active int
		Stats         wattunnel.LiveStats
		Events        []store.WatTunnelEvent
	}
	if err := json.Unmarshal([]byte(call("wattunnel_overview", map[string]any{})), &overview); err != nil {
		t.Fatal(err)
	}
	if overview.Core == nil || overview.Total != 1 || overview.Active != 1 || overview.Stats.RateBps != 1234 ||
		overview.Stats.SRTTMs != 35 || overview.Stats.LossPct != 1 || len(overview.Events) != 1 || overview.Events[0].Action != "test" {
		t.Fatal("overview did not include core, active tunnel, live stats and event")
	}
	for _, body := range []string{
		call("list_wattunnel_tunnels", map[string]any{}),
		call("get_wattunnel_tunnel", map[string]any{"id": id}),
	} {
		if !strings.Contains(body, tunnel.WGEntryPub) || !strings.Contains(body, `"has_psk": true`) {
			t.Fatal("missing public key or PSK presence flag")
		}
	}

	cfg.MCPReadOnly = false
	if err := w.p.DB.PutJSON(config.KeyAPI, cfg); err != nil {
		t.Fatal(err)
	}
	// A no-op toggle exercises the write path without starting any tunnel.
	call("toggle_wattunnel_tunnel", map[string]any{"id": id, "enabled": true})
	audit, _, _, err := w.p.DB.ListAudit(t.Context(), 0, "change", "MCP tool toggle_wattunnel_tunnel", 10)
	if err != nil || len(audit) != 1 || audit[0].Result != "ok" {
		t.Fatalf("expected one successful write audit, got %d: %v", len(audit), err)
	}
}

func TestMCPWatTunnelLifecycle(t *testing.T) {
	p := wtIntegrationPanel(t)
	entry := wtIntegrationNode(t, p, "entry", false)
	exit := wtIntegrationNode(t, p, "exit", true)
	s := mcp.NewServer("dns-ui", "test", nil)
	(&webServer{p: p}).registerWatTunnelMCP(s, &store.Admin{Role: "superadmin"})
	body := callWatTunnelTestTool(t, s, false, "save_wattunnel_tunnel", map[string]any{
		"name": "edge", "entry_node_id": entry.n.ID, "exit_node_id": exit.n.ID,
	})
	var created store.WatTunnel
	if err := json.Unmarshal([]byte(body), &created); err != nil || created.ID <= 0 || !created.HasPSK || entry.count() != 1 || exit.count() != 1 {
		t.Fatalf("tunnel was not provisioned: %v", err)
	}
	saved, err := p.DB.GetWatTunnel(t.Context(), created.ID)
	if err != nil {
		t.Fatal(err)
	}
	checkWatTunnelMCPSecrets(t, body, saved.PSK)
	diagnostic := callWatTunnelTestTool(t, s, true, "run_wattunnel_diagnostics", map[string]any{
		"tunnel_id": created.ID, "type": "connectivity",
	})
	var status struct{ OK bool }
	if err := json.Unmarshal([]byte(diagnostic), &status); err != nil || !status.OK {
		t.Fatalf("connectivity test failed: %v", err)
	}
	updated := callWatTunnelTestTool(t, s, false, "save_wattunnel_tunnel", map[string]any{"id": created.ID, "name": "renamed"})
	checkWatTunnelMCPSecrets(t, updated, saved.PSK)
	after, err := p.DB.GetWatTunnel(t.Context(), created.ID)
	if err != nil || after.Name != "renamed" || after.PSK != saved.PSK {
		t.Fatalf("edit did not retain the tunnel and key: %v", err)
	}
	callWatTunnelTestTool(t, s, false, "delete_wattunnel_tunnel", map[string]any{"id": created.ID})
	if entry.count() != 0 || exit.count() != 0 {
		t.Fatal("tunnel still running after deletion")
	}
}
