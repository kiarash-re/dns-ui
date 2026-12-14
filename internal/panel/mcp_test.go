package panel

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

func newMCPTestWeb(t *testing.T) (*webServer, string) {
	t.Helper()
	dir := t.TempDir()
	cfg, cleanup := store.TestDBConfig(t)
	t.Cleanup(cleanup)
	p, err := OpenWithConfig(dir, cfg)
	if err != nil {
		t.Fatalf("OpenWithConfig: %v", err)
	}
	t.Cleanup(func() { p.Close() })
	if err := p.DB.SetAdmin("admin", "secretpass123"); err != nil {
		t.Fatal(err)
	}
	_, secret, err := p.DB.NewToken("mcp-test", 0)
	if err != nil {
		t.Fatal(err)
	}
	// Seed secrets to verify redaction.
	ssl := config.LoadSSL(p.DB)
	ssl.CFToken = "cf-super-secret-token"
	p.DB.PutJSON(config.KeySSL, ssl)
	tg := config.LoadTelegram(p.DB)
	tg.Token = "12345:TELEGRAM_SECRET"
	tg.BackupPassword = "backup-secret-pw"
	p.DB.PutJSON(config.KeyTelegram, tg)
	gen := config.LoadGeneral(p.DB)
	gen.Path = "/ultra-secret-panel-path/"
	p.DB.PutJSON(config.KeyGeneral, gen)

	return newWebServer(p), secret
}

func TestMCPEndpointSecurityAndRedaction(t *testing.T) {
	w, tok := newMCPTestWeb(t)
	h := w.api()

	call := func(authHeader, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/mcp", strings.NewReader(body))
		req.RemoteAddr = "198.51.100.10:12345"
		if authHeader != "" {
			req.Header.Set("Authorization", authHeader)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// 1. Disabled by default -> 403
	rec := call("Bearer "+tok, `{"jsonrpc":"2.0","id":1,"method":"ping"}`)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when MCP is disabled by default, got %d: %s", rec.Code, rec.Body.String())
	}

	// Enable MCP (stays read-only by default)
	apiCfg := config.LoadAPI(w.p.DB)
	apiCfg.MCPEnabled = true
	w.p.DB.PutJSON(config.KeyAPI, apiCfg)

	// 2. Missing Bearer token (even with session cookie) -> 401
	a, _ := w.p.DB.FirstAdmin()
	sess, _ := w.p.DB.NewSession(a.ID, "198.51.100.10", 3600)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	req.RemoteAddr = "198.51.100.10:12345"
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: sess})
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 when using cookie instead of Bearer token, got %d", rec.Code)
	}

	// 3. Valid Bearer token -> ping succeeds
	rec = call("Bearer "+tok, `{"jsonrpc":"2.0","id":1,"method":"ping"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on ping, got %d: %s", rec.Code, rec.Body.String())
	}

	// 4. Write tool rejected while read-only is on
	rec = call("Bearer "+tok, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"delete_group","arguments":{"id":1}}}`)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "read-only") {
		t.Fatalf("expected read-only rejection, got %d: %s", rec.Code, rec.Body.String())
	}

	// 5. get_settings redacts all secrets and secret panel path
	rec = call("Bearer "+tok, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"get_settings","arguments":{}}}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("get_settings failed: %d %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	for _, secret := range []string{"cf-super-secret-token", "TELEGRAM_SECRET", "backup-secret-pw", "ultra-secret-panel-path"} {
		if strings.Contains(body, secret) {
			t.Fatalf("secret %q leaked in get_settings MCP response: %s", secret, body)
		}
	}

	// 6. Prompts & Resources work
	rec = call("Bearer "+tok, `{"jsonrpc":"2.0","id":4,"method":"prompts/list"}`)
	var pr struct {
		Result struct {
			Prompts []map[string]any `json:"prompts"`
		} `json:"result"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &pr); err != nil || len(pr.Result.Prompts) < 3 {
		t.Fatalf("expected >=3 prompts, got %s", rec.Body.String())
	}
	rec = call("Bearer "+tok, `{"jsonrpc":"2.0","id":5,"method":"resources/read","params":{"uri":"dns-ui://status"}}`)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "dns-ui://status") {
		t.Fatalf("resources/read failed: %d %s", rec.Code, rec.Body.String())
	}

	// 7. Turning API off blocks MCP even if MCPEnabled is true
	apiCfg.Enabled = false
	w.p.DB.PutJSON(config.KeyAPI, apiCfg)
	rec = call("Bearer "+tok, `{"jsonrpc":"2.0","id":6,"method":"ping"}`)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when API is disabled, got %d", rec.Code)
	}
	_ = store.ErrNotFound
}

func mcpCallTool(t *testing.T, h http.Handler, tok, name string, args map[string]any) (string, bool, string) {
	t.Helper()
	payload, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      name,
			"arguments": args,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/mcp", strings.NewReader(string(payload)))
	req.RemoteAddr = "198.51.100.10:12345"
	req.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("tool %s HTTP %d: %s", name, rec.Code, rec.Body.String())
	}
	var resp struct {
		Result *struct {
			IsError bool `json:"isError"`
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
		} `json:"result"`
		Error *struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal response for %s: %v (%s)", name, err, rec.Body.String())
	}
	if resp.Error != nil {
		return "", true, resp.Error.Message
	}
	if resp.Result == nil || len(resp.Result.Content) == 0 {
		t.Fatalf("empty tool result for %s: %s", name, rec.Body.String())
	}
	return resp.Result.Content[0].Text, resp.Result.IsError, ""
}

func TestMCPToolsV050(t *testing.T) {
	w, tok := newMCPTestWeb(t)
	h := w.api()

	if err := w.p.DB.SaveNode(&store.Node{
		Name: "This server", Local: true, Enabled: true, Joined: true,
		Addr: "198.51.100.1", L7: true, L4: true, Xray: true, Pool: []string{},
	}); err != nil {
		t.Fatalf("seed local node: %v", err)
	}

	apiCfg := config.LoadAPI(w.p.DB)
	apiCfg.MCPEnabled = true
	apiCfg.MCPReadOnly = true
	w.p.DB.PutJSON(config.KeyAPI, apiCfg)

	// 1. Read-only mode enforces write block on save_node
	_, isErr, rpcErr := mcpCallTool(t, h, tok, "save_node", map[string]any{
		"name": "eu-1", "addr": "203.0.113.10", "dns": true,
	})
	if !isErr || !strings.Contains(rpcErr, "read-only") {
		t.Fatalf("expected read-only RPC error for save_node, got isErr=%v rpcErr=%q", isErr, rpcErr)
	}

	// 2. list_nodes exposes dns & xray flags; get_dns_status & get_settings expose panel_dns
	txt, isErr, rpcErr := mcpCallTool(t, h, tok, "list_nodes", map[string]any{})
	if isErr || rpcErr != "" {
		t.Fatalf("list_nodes failed: %s %s", txt, rpcErr)
	}
	var nodesRaw []map[string]any
	if err := json.Unmarshal([]byte(txt), &nodesRaw); err != nil || len(nodesRaw) == 0 {
		t.Fatalf("list_nodes parse failed: %v (%s)", err, txt)
	}
	if _, ok := nodesRaw[0]["dns"]; !ok {
		t.Fatalf("list_nodes missing dns field: %s", txt)
	}
	if _, ok := nodesRaw[0]["xray"]; !ok {
		t.Fatalf("list_nodes missing xray field: %s", txt)
	}

	txt, isErr, rpcErr = mcpCallTool(t, h, tok, "get_dns_status", map[string]any{})
	if isErr || rpcErr != "" {
		t.Fatalf("get_dns_status failed: %s %s", txt, rpcErr)
	}
	var dnsStatus map[string]any
	if err := json.Unmarshal([]byte(txt), &dnsStatus); err != nil {
		t.Fatalf("get_dns_status parse failed: %v", err)
	}
	if v, ok := dnsStatus["panel_dns"].(bool); !ok || !v {
		t.Fatalf("expected panel_dns=true in get_dns_status, got %v (%s)", dnsStatus["panel_dns"], txt)
	}

	txt, isErr, rpcErr = mcpCallTool(t, h, tok, "get_settings", map[string]any{})
	if isErr || rpcErr != "" {
		t.Fatalf("get_settings failed: %s %s", txt, rpcErr)
	}
	var settings struct {
		DNS struct {
			PanelDNS bool `json:"panel_dns"`
		} `json:"dns"`
	}
	if err := json.Unmarshal([]byte(txt), &settings); err != nil || !settings.DNS.PanelDNS {
		t.Fatalf("expected dns.panel_dns=true in get_settings, got err=%v (%s)", err, txt)
	}

	// Enable write tools
	apiCfg.MCPReadOnly = false
	w.p.DB.PutJSON(config.KeyAPI, apiCfg)

	// 3. save_node create remote node with dns & xray flags
	txt, isErr, rpcErr = mcpCallTool(t, h, tok, "save_node", map[string]any{
		"name": "eu-1", "addr": "203.0.113.10", "l7": true, "dns": true, "xray": true,
	})
	if isErr || rpcErr != "" {
		t.Fatalf("save_node create failed: %s %s", txt, rpcErr)
	}
	var remote store.Node
	if err := json.Unmarshal([]byte(txt), &remote); err != nil {
		t.Fatalf("unmarshal created node: %v", err)
	}
	if remote.ID == 0 || !remote.Enabled || remote.APIPort != 2097 || !remote.L7 || !remote.DNS || !remote.Xray {
		t.Fatalf("unexpected created node: %+v", remote)
	}

	// 4. save_node update remote node flags without overwriting name/addr
	txt, isErr, rpcErr = mcpCallTool(t, h, tok, "save_node", map[string]any{
		"id": remote.ID, "dns": false, "xray": true,
	})
	if isErr || rpcErr != "" {
		t.Fatalf("save_node update failed: %s %s", txt, rpcErr)
	}
	var updated store.Node
	if err := json.Unmarshal([]byte(txt), &updated); err != nil {
		t.Fatalf("unmarshal updated node: %v", err)
	}
	if updated.Name != "eu-1" || updated.Addr != "203.0.113.10" || updated.DNS || !updated.Xray {
		t.Fatalf("unexpected updated node: %+v", updated)
	}

	// 5. save_node local constraints: cannot enable dns or overwrite addr on local node
	local, err := w.p.DB.LocalNode()
	if err != nil {
		t.Fatalf("LocalNode: %v", err)
	}
	origLocalAddr := local.Addr
	txt, isErr, rpcErr = mcpCallTool(t, h, tok, "save_node", map[string]any{
		"id": local.ID, "addr": "198.51.100.99", "dns": true, "xray": true,
	})
	if isErr || rpcErr != "" {
		t.Fatalf("save_node local update failed: %s %s", txt, rpcErr)
	}
	var localAfter store.Node
	if err := json.Unmarshal([]byte(txt), &localAfter); err != nil {
		t.Fatalf("unmarshal local node: %v", err)
	}
	if localAfter.Addr != origLocalAddr || localAfter.DNS || !localAfter.Xray {
		t.Fatalf("local node constraints violated: %+v (origAddr=%q)", localAfter, origLocalAddr)
	}

	// 6. save_group with node_ids and xray_outbound
	txt, isErr, rpcErr = mcpCallTool(t, h, tok, "save_group", map[string]any{
		"name":          "multi-l7",
		"layer":         "L7",
		"node_ids":      []int64{local.ID, remote.ID},
		"domains":       []string{"example.com"},
		"xray_outbound": "vless-eu",
	})
	if isErr || rpcErr != "" {
		t.Fatalf("save_group multi-node failed: %s %s", txt, rpcErr)
	}
	var g1 store.Group
	if err := json.Unmarshal([]byte(txt), &g1); err != nil {
		t.Fatalf("unmarshal g1: %v", err)
	}
	if g1.NodeID != local.ID || len(g1.NodeIDs) != 2 || g1.AllNodes || g1.XrayOutbound != "vless-eu" {
		t.Fatalf("unexpected g1: %+v", g1)
	}

	// 7. save_group with all_nodes=true (no node_id specified)
	txt, isErr, rpcErr = mcpCallTool(t, h, tok, "save_group", map[string]any{
		"name":      "all-l7",
		"layer":     "L7",
		"all_nodes": true,
		"domains":   []string{"all.example.com"},
	})
	if isErr || rpcErr != "" {
		t.Fatalf("save_group all_nodes failed: %s %s", txt, rpcErr)
	}
	var g2 store.Group
	if err := json.Unmarshal([]byte(txt), &g2); err != nil {
		t.Fatalf("unmarshal g2: %v", err)
	}
	if !g2.AllNodes || g2.NodeID == 0 {
		t.Fatalf("unexpected g2: %+v", g2)
	}

	// 8. list_groups exposes node_ids, all_nodes, and xray_outbound
	txt, isErr, rpcErr = mcpCallTool(t, h, tok, "list_groups", map[string]any{})
	if isErr || rpcErr != "" {
		t.Fatalf("list_groups failed: %s %s", txt, rpcErr)
	}
	if !strings.Contains(txt, `"node_ids"`) || !strings.Contains(txt, `"all_nodes"`) || !strings.Contains(txt, `"vless-eu"`) {
		t.Fatalf("list_groups missing v0.5.0 fields: %s", txt)
	}

	// 9. dns_action can toggle panel_dns off and get_dns_status/get_settings reflect it
	txt, isErr, rpcErr = mcpCallTool(t, h, tok, "dns_action", map[string]any{"panel_dns": false})
	if isErr || rpcErr != "" {
		t.Fatalf("dns_action panel_dns=false failed: %s %s", txt, rpcErr)
	}
	txt, isErr, rpcErr = mcpCallTool(t, h, tok, "get_dns_status", map[string]any{})
	if isErr || rpcErr != "" {
		t.Fatalf("get_dns_status after toggle failed: %s %s", txt, rpcErr)
	}
	if err := json.Unmarshal([]byte(txt), &dnsStatus); err != nil {
		t.Fatalf("unmarshal dnsStatus: %v", err)
	}
	if v, ok := dnsStatus["panel_dns"].(bool); !ok || v {
		t.Fatalf("expected panel_dns=false in get_dns_status, got %v", dnsStatus["panel_dns"])
	}
}

func TestMCPSaveClientPreservesAuthKeyAndAuthIP(t *testing.T) {
	w, tok := newMCPTestWeb(t)
	h := w.api()

	apiCfg := config.LoadAPI(w.p.DB)
	apiCfg.MCPEnabled = true
	apiCfg.MCPReadOnly = false
	w.p.DB.PutJSON(config.KeyAPI, apiCfg)

	seed := &store.Client{
		Name:      "Alice",
		Enabled:   true,
		IPs:       []string{"198.51.100.20"},
		AllGroups: true,
		Groups:    []int64{},
		LimitGB:   10,
		SpeedMbps: 5,
		Reset:     "month",
		AuthKey:   "portal-key-keep-me",
		AuthIP:    "198.51.100.20",
	}
	if err := w.p.DB.SaveClient(seed); err != nil {
		t.Fatalf("seed client: %v", err)
	}

	txt, isErr, rpcErr := mcpCallTool(t, h, tok, "save_client", map[string]any{
		"id":       seed.ID,
		"name":     "Alice Updated",
		"ips":      []string{"198.51.100.20", "198.51.100.21"},
		"limit_gb": 25,
	})
	if isErr || rpcErr != "" {
		t.Fatalf("save_client edit failed: %s %s", txt, rpcErr)
	}

	after, err := w.p.DB.Client(seed.ID)
	if err != nil {
		t.Fatalf("reload client: %v", err)
	}
	if after.Name != "Alice Updated" || after.LimitGB != 25 {
		t.Fatalf("expected updated fields, got %+v", after)
	}
	if after.AuthKey != "portal-key-keep-me" {
		t.Fatalf("auth_key was wiped on save_client edit: got %q", after.AuthKey)
	}
	if after.AuthIP != "198.51.100.20" {
		t.Fatalf("auth_ip was wiped on save_client edit: got %q", after.AuthIP)
	}
}

func TestMCPSaveDNSSettings(t *testing.T) {
	w, tok := newMCPTestWeb(t)
	h := w.api()

	apiCfg := config.LoadAPI(w.p.DB)
	apiCfg.MCPEnabled = true
	apiCfg.MCPReadOnly = true
	w.p.DB.PutJSON(config.KeyAPI, apiCfg)

	// 1. Blocked in read-only mode
	_, isErr, rpcErr := mcpCallTool(t, h, tok, "save_dns_settings", map[string]any{
		"global_bypass_domains": []string{"*.steamcontent.com"},
	})
	if !isErr || !strings.Contains(rpcErr, "read-only") {
		t.Fatalf("expected read-only rejection for save_dns_settings, got isErr=%v rpcErr=%q", isErr, rpcErr)
	}

	apiCfg.MCPReadOnly = false
	w.p.DB.PutJSON(config.KeyAPI, apiCfg)

	// 2. Replace global_bypass_domains with normalization and dedup, preserving other DNS settings
	txt, isErr, rpcErr := mcpCallTool(t, h, tok, "save_dns_settings", map[string]any{
		"global_bypass_domains": []string{" *.SteamContent.com ", "*.akamai.steamstatic.com", "*.steamcontent.com"},
		"ttl":                   120,
		"flush_cache":           true,
	})
	if isErr || rpcErr != "" {
		t.Fatalf("save_dns_settings replace failed: %s %s", txt, rpcErr)
	}
	var resp struct {
		DNS          config.DNS `json:"dns"`
		CacheFlushed bool       `json:"cache_flushed"`
	}
	if err := json.Unmarshal([]byte(txt), &resp); err != nil {
		t.Fatalf("unmarshal response: %v (%s)", err, txt)
	}
	if !resp.CacheFlushed || resp.DNS.TTL != 120 || len(resp.DNS.Upstreams) == 0 {
		t.Fatalf("unexpected saved DNS settings: %+v", resp)
	}
	if len(resp.DNS.GlobalBypassDomains) != 2 || resp.DNS.GlobalBypassDomains[0] != "*.steamcontent.com" || resp.DNS.GlobalBypassDomains[1] != "*.akamai.steamstatic.com" {
		t.Fatalf("unexpected bypass list: %+v", resp.DNS.GlobalBypassDomains)
	}

	// 3. Remove one bypass domain and add another without touching ttl/upstreams
	txt, isErr, rpcErr = mcpCallTool(t, h, tok, "save_dns_settings", map[string]any{
		"remove_bypass_domains": []string{"*.AKAMAI.steamstatic.com"},
		"add_bypass_domains":    []string{"*.dl.playstation.net"},
	})
	if isErr || rpcErr != "" {
		t.Fatalf("save_dns_settings add/remove failed: %s %s", txt, rpcErr)
	}
	stored := config.LoadDNS(w.p.DB)
	if stored.TTL != 120 {
		t.Fatalf("expected ttl=120 preserved, got %d", stored.TTL)
	}
	if len(stored.GlobalBypassDomains) != 2 || stored.GlobalBypassDomains[0] != "*.steamcontent.com" || stored.GlobalBypassDomains[1] != "*.dl.playstation.net" {
		t.Fatalf("unexpected bypass list after add/remove: %+v", stored.GlobalBypassDomains)
	}

	// 4. Reject conflicting replace + add/remove
	txt, isErr, rpcErr = mcpCallTool(t, h, tok, "save_dns_settings", map[string]any{
		"global_bypass_domains": []string{"*.steamcontent.com"},
		"remove_bypass_domains": []string{"*.akamai.steamstatic.com"},
	})
	if !isErr || rpcErr != "" || !strings.Contains(txt, "cannot combine") {
		t.Fatalf("expected conflict error, got isErr=%v rpcErr=%q txt=%q", isErr, rpcErr, txt)
	}

	// 5. Reject invalid domain rule and out-of-range TTL
	txt, isErr, _ = mcpCallTool(t, h, tok, "save_dns_settings", map[string]any{
		"add_bypass_domains": []string{"regexp:[unclosed"},
	})
	if !isErr || !strings.Contains(txt, "bypass") {
		t.Fatalf("expected invalid bypass rule error, got isErr=%v txt=%q", isErr, txt)
	}
	txt, isErr, _ = mcpCallTool(t, h, tok, "save_dns_settings", map[string]any{
		"ttl": 999999,
	})
	if !isErr || !strings.Contains(txt, "ttl") {
		t.Fatalf("expected invalid ttl error, got isErr=%v txt=%q", isErr, txt)
	}
}

func TestNormalizeBypassDomains(t *testing.T) {
	got, err := normalizeBypassDomains([]string{" *.SteamContent.com ", "", "*.steamcontent.com", "regexp:^CDN\\.[0-9]+\\.example\\.com$"})
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if len(got) != 2 || got[0] != "*.steamcontent.com" || got[1] != "regexp:^CDN\\.[0-9]+\\.example\\.com$" {
		t.Fatalf("unexpected normalized bypass domains: %#v", got)
	}
	if _, err := normalizeBypassDomains([]string{"regexp:[invalid"}); err == nil {
		t.Fatal("expected error for invalid regexp rule")
	}
}

func TestMCPProbeSaveRequiresWriteAccess(t *testing.T) {
	w, tok := newMCPTestWeb(t)
	cfg := config.LoadAPI(w.p.DB)
	cfg.Enabled, cfg.MCPEnabled, cfg.MCPReadOnly = true, true, true
	if err := w.p.DB.PutJSON(config.KeyAPI, cfg); err != nil {
		t.Fatal(err)
	}
	h := w.api()
	for _, save := range []bool{false, true} {
		txt, bad, rpc := mcpCallTool(t, h, tok, "probe_domain", map[string]any{"domain": "invalid name", "save": save})
		if !bad || (save && !strings.Contains(rpc, "read-only")) || (!save && (rpc != "" || !strings.Contains(txt, "invalid domain"))) {
			t.Fatalf("save=%v, bad=%v rpc=%q text=%q", save, bad, rpc, txt)
		}
	}
}
