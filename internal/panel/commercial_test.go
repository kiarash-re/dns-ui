package panel

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/dnssrv"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

func doAPI(t *testing.T, h http.Handler, method, path, bearer string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var rd *bytes.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		rd = bytes.NewReader(b)
	} else {
		rd = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, path, rd)
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestCommercialLifecycleBulkImportAndMetrics(t *testing.T) {
	w, _, _ := newPortalTestWeb(t)
	if err := w.p.DB.SetAdmin("superadmin", "superpassword123"); err != nil {
		t.Fatal(err)
	}
	superAdmin, err := w.p.DB.FirstAdmin()
	if err != nil {
		t.Fatal(err)
	}
	_, superTok, err := w.p.DB.NewTokenForAdmin(&superAdmin.ID, "super", 0)
	if err != nil {
		t.Fatal(err)
	}
	apiCfg := config.DefaultAPI()
	apiCfg.Enabled = true
	apiCfg.MCPEnabled = true
	apiCfg.MCPReadOnly = false
	apiCfg.MetricsEnabled = false
	if err := w.p.DB.PutJSON(config.KeyAPI, apiCfg); err != nil {
		t.Fatal(err)
	}
	apiMux := w.api()

	// 1. Create a template
	rec := doAPI(t, apiMux, http.MethodPost, "/api/v1/templates", superTok, map[string]any{
		"name":            "Starter 10GB",
		"limit_gb":        10,
		"speed_mbps":      2,
		"duration_days":   30,
		"reset":           "month",
		"all_groups":      true,
		"max_devices":     3,
		"on_hold_default": true,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("create template: %d %s", rec.Code, rec.Body)
	}
	var tpl store.Template
	_ = json.Unmarshal(rec.Body.Bytes(), &tpl)
	if tpl.ID == 0 || !tpl.OnHoldDefault {
		t.Fatalf("unexpected template: %+v", tpl)
	}

	// 2. Create an on_hold client using the template and verify zero-DB DNS first-seen activation
	rec = doAPI(t, apiMux, http.MethodPost, "/api/v1/clients", superTok, map[string]any{
		"name":        "HoldUser",
		"template_id": tpl.ID,
		"ips":         []string{"198.51.100.77"},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("create on_hold client: %d %s", rec.Code, rec.Body)
	}
	var holdClient store.Client
	_ = json.Unmarshal(rec.Body.Bytes(), &holdClient)
	if holdClient.Status != "on_hold" || holdClient.OnHoldDays != 30 {
		t.Fatalf("expected on_hold client, got status=%q days=%d", holdClient.Status, holdClient.OnHoldDays)
	}
	if clientBlocked(&holdClient) {
		t.Fatal("on_hold enabled client must not be blocked before first DNS query")
	}
	// Verify atomic CompareAndSwap activation via activateOnHold
	activated, ok, err := w.p.activateOnHold(holdClient.ID, true)
	if err != nil || !ok || activated == nil || activated.Status != "active" || activated.FirstSeenAt == 0 || activated.Expires == "" {
		t.Fatalf("activateOnHold failed: err=%v ok=%v client=%+v", err, ok, activated)
	}
	// Second activation must be a no-op
	if _, ok2, err2 := w.p.activateOnHold(holdClient.ID, true); err2 != nil || ok2 {
		t.Fatalf("second activateOnHold should be a no-op, got ok=%v err=%v", ok2, err2)
	}

	// 3. Test next_plan auto-renewal on quota reached
	renewedClient := &store.Client{
		Name:      "AutoRenewUser",
		Enabled:   true,
		Status:    "active",
		IPs:       []string{"198.51.100.88"},
		AllGroups: true,
		LimitGB:   1,
		SpeedMbps: 0,
		Reset:     "month",
		UsedBytes: 2_000_000_000, // exceeded 1 GB
		NextPlan: &store.NextPlan{
			LimitGB:      25,
			SpeedMbps:    5,
			DurationDays: 60,
			Reset:        "month",
			AllGroups:    true,
			MaxDevices:   4,
		},
	}
	if err := w.p.DB.SaveClient(renewedClient); err != nil {
		t.Fatal(err)
	}
	rows := []*store.Client{renewedClient}
	w.p.processClientLifecycle(rows)
	gotRenewed, err := w.p.DB.Client(renewedClient.ID)
	if err != nil {
		t.Fatal(err)
	}
	if gotRenewed.UsedBytes != 0 || gotRenewed.LimitGB != 25 || gotRenewed.NextPlan != nil || gotRenewed.Status != "active" || gotRenewed.Expires == "" {
		t.Fatalf("next_plan auto-renewal did not apply cleanly: %+v", gotRenewed)
	}

	// 4. Bulk actions (extenddays + disable)
	rec = doAPI(t, apiMux, http.MethodPost, "/api/v1/clients/bulk", superTok, map[string]any{
		"ids":    []int64{holdClient.ID, renewedClient.ID},
		"action": "extenddays",
		"days":   15,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("bulk extenddays: %d %s", rec.Code, rec.Body)
	}

	// 5. CSV Import dry-run (with IP conflict) and confirm, plus CSV/JSON export
	csvData := "name,ips,limit_gb\nImportedOK,198.51.100.91,20\nConflictIP,198.51.100.77,20\n"
	rec = doAPI(t, apiMux, http.MethodPost, "/api/v1/clients/import", superTok, map[string]any{
		"format":  "csv",
		"data":    csvData,
		"dry_run": true,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("import dry_run: %d %s", rec.Code, rec.Body)
	}
	var dryRes struct {
		Valid     int   `json:"valid"`
		Conflicts []any `json:"conflicts"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &dryRes)
	if dryRes.Valid != 1 || len(dryRes.Conflicts) != 1 {
		t.Fatalf("unexpected dry_run result: %+v", dryRes)
	}
	rec = doAPI(t, apiMux, http.MethodPost, "/api/v1/clients/import", superTok, map[string]any{
		"format":  "csv",
		"data":    csvData,
		"dry_run": false,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("import commit: %d %s", rec.Code, rec.Body)
	}

	rec = doAPI(t, apiMux, http.MethodGet, "/api/v1/clients/export?format=csv", superTok, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "ImportedOK") {
		t.Fatalf("export csv failed: %d %s", rec.Code, rec.Body)
	}

	// 6. Prometheus /metrics auth & exposition
	mRec := httptest.NewRecorder()
	w.prometheusMetrics(mRec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if mRec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 when metrics_enabled=false, got %d", mRec.Code)
	}
	apiCfg.MetricsEnabled = true
	_ = w.p.DB.PutJSON(config.KeyAPI, apiCfg)

	mRec = httptest.NewRecorder()
	w.prometheusMetrics(mRec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if mRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without Bearer token, got %d", mRec.Code)
	}

	mReq := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	mReq.Header.Set("Authorization", "Bearer "+superTok)
	mRec = httptest.NewRecorder()
	w.prometheusMetrics(mRec, mReq)
	if mRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /metrics, got %d: %s", mRec.Code, mRec.Body)
	}
	body := mRec.Body.String()
	for _, metric := range []string{"dnsui_logs_dropped_total", "dnsui_pgxpool_total_conns", "dnsui_clients_total{status=\"active\"}"} {
		if !strings.Contains(body, metric) {
			t.Fatalf("missing metric %q in /metrics output:\n%s", metric, body)
		}
	}
}

func TestResellerRBACIsolationAcrossAPIAndMCP(t *testing.T) {
	w, alice, _ := newPortalTestWeb(t)
	if err := w.p.DB.SetAdmin("superadmin", "superpassword123"); err != nil {
		t.Fatal(err)
	}
	superAdmin, _ := w.p.DB.FirstAdmin()
	_, superTok, _ := w.p.DB.NewTokenForAdmin(&superAdmin.ID, "super", 0)
	apiCfg := config.DefaultAPI()
	apiCfg.Enabled = true
	apiCfg.MCPEnabled = true
	apiCfg.MCPReadOnly = false
	apiCfg.MetricsEnabled = true
	_ = w.p.DB.PutJSON(config.KeyAPI, apiCfg)

	// Create local node + 2 DNS groups
	localNode := &store.Node{Name: "This server", Local: true, Enabled: true, Addr: "198.51.100.1", L7: true, DNS: true, Joined: true}
	if err := w.p.DB.SaveNode(localNode); err != nil {
		t.Fatal(err)
	}
	g1 := &store.Group{Name: "AllowedGrp", Enabled: true, Layer: "L7", NodeID: localNode.ID, Domains: []string{"example.com"}}
	g2 := &store.Group{Name: "ForbiddenGrp", Enabled: true, Layer: "L7", NodeID: localNode.ID, Domains: []string{"secret.com"}}
	if err := w.p.DB.SaveGroup(g1); err != nil {
		t.Fatal(err)
	}
	if err := w.p.DB.SaveGroup(g2); err != nil {
		t.Fatal(err)
	}

	apiMux := w.api()

	// Create reseller with max_clients=1, max_traffic_gb=50, allowed_group_ids=[g1.ID]
	rec := doAPI(t, apiMux, http.MethodPost, "/api/v1/admins", superTok, map[string]any{
		"username":          "reseller1",
		"password":          "resellerpass123",
		"role":              "reseller",
		"enabled":           true,
		"max_clients":       1,
		"max_traffic_gb":    50,
		"allowed_group_ids": []int64{g1.ID},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("create reseller: %d %s", rec.Code, rec.Body)
	}
	var reseller store.Admin
	_ = json.Unmarshal(rec.Body.Bytes(), &reseller)
	_, resTok, err := w.p.DB.NewTokenForAdmin(&reseller.ID, "reseller-bot", 0)
	if err != nil {
		t.Fatal(err)
	}

	// Reseller cannot access superadmin endpoints
	for _, ep := range []struct{ m, p string }{
		{http.MethodGet, "/api/v1/settings"},
		{http.MethodGet, "/api/v1/admins"},
		{http.MethodGet, "/api/v1/webhooks"},
		{http.MethodGet, "/api/v1/nodes"},
	} {
		r := doAPI(t, apiMux, ep.m, ep.p, resTok, nil)
		if r.Code != http.StatusForbidden {
			t.Fatalf("reseller %s %s: expected 403, got %d", ep.m, ep.p, r.Code)
		}
	}

	// Reseller cannot scrape /metrics
	mReq := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	mReq.Header.Set("Authorization", "Bearer "+resTok)
	mRec := httptest.NewRecorder()
	w.prometheusMetrics(mRec, mReq)
	if mRec.Code != http.StatusForbidden {
		t.Fatalf("reseller /metrics: expected 403, got %d", mRec.Code)
	}

	// Reseller cannot read or delete superadmin's client (alice)
	if r := doAPI(t, apiMux, http.MethodGet, "/api/v1/clients/"+itoa(int(alice.ID)), resTok, nil); r.Code != http.StatusForbidden {
		t.Fatalf("reseller get foreign client: expected 403, got %d", r.Code)
	}
	if r := doAPI(t, apiMux, http.MethodPost, "/api/v1/clients/bulk", resTok, map[string]any{"ids": []int64{alice.ID}, "action": "delete"}); r.Code != http.StatusForbidden {
		t.Fatalf("reseller bulk delete foreign client: expected 403, got %d", r.Code)
	}

	// Reseller cannot assign forbidden group or exceed traffic quota
	if r := doAPI(t, apiMux, http.MethodPost, "/api/v1/clients", resTok, map[string]any{
		"name": "BadGrp", "ips": []string{"198.51.100.101"}, "all_groups": false, "groups": []int64{g2.ID}, "limit_gb": 10,
	}); r.Code != http.StatusForbidden {
		t.Fatalf("reseller forbidden group: expected 403, got %d %s", r.Code, r.Body)
	}
	if r := doAPI(t, apiMux, http.MethodPost, "/api/v1/clients", resTok, map[string]any{
		"name": "TooMuchGB", "ips": []string{"198.51.100.102"}, "all_groups": false, "groups": []int64{g1.ID}, "limit_gb": 60,
	}); r.Code != http.StatusForbidden {
		t.Fatalf("reseller traffic quota: expected 403, got %d %s", r.Code, r.Body)
	}

	// Reseller CAN create 1 valid client inside quota
	rec = doAPI(t, apiMux, http.MethodPost, "/api/v1/clients", resTok, map[string]any{
		"name": "ResellerClient1", "ips": []string{"198.51.100.103"}, "all_groups": false, "groups": []int64{g1.ID}, "limit_gb": 30,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("reseller valid client: expected 200, got %d %s", rec.Code, rec.Body)
	}

	// Reseller hits max_clients=1 on 2nd client
	if r := doAPI(t, apiMux, http.MethodPost, "/api/v1/clients", resTok, map[string]any{
		"name": "ResellerClient2", "ips": []string{"198.51.100.104"}, "all_groups": false, "groups": []int64{g1.ID}, "limit_gb": 10,
	}); r.Code != http.StatusForbidden {
		t.Fatalf("reseller max_clients: expected 403, got %d %s", r.Code, r.Body)
	}

	// Reseller MCP isolation: tools/list must NOT contain get_settings or list_nodes, and list_clients only sees ResellerClient1
	mcpRec := doAPI(t, apiMux, http.MethodPost, "/api/v1/mcp", resTok, map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/list",
	})
	if mcpRec.Code != http.StatusOK {
		t.Fatalf("reseller mcp tools/list: %d %s", mcpRec.Code, mcpRec.Body)
	}
	if strings.Contains(mcpRec.Body.String(), "get_settings") || strings.Contains(mcpRec.Body.String(), "list_nodes") {
		t.Fatalf("reseller MCP exposed superadmin tools: %s", mcpRec.Body)
	}
	mcpRec = doAPI(t, apiMux, http.MethodPost, "/api/v1/mcp", resTok, map[string]any{
		"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": map[string]any{"name": "list_clients", "arguments": map[string]any{}},
	})
	if mcpRec.Code != http.StatusOK || strings.Contains(mcpRec.Body.String(), alice.Name) || !strings.Contains(mcpRec.Body.String(), "ResellerClient1") {
		t.Fatalf("reseller MCP list_clients isolation failed: %d %s", mcpRec.Code, mcpRec.Body)
	}

	// Verify dnssrv.ClientRule OnHold hot-path atomic transition
	rule := &dnssrv.ClientRule{ID: 99, Name: "hot", All: true}
	rule.OnHold.Store(true)
	if !rule.OnHold.CompareAndSwap(true, false) {
		t.Fatal("expected first CAS on OnHold to succeed")
	}
	if rule.OnHold.CompareAndSwap(true, false) {
		t.Fatal("expected second CAS on OnHold to fail")
	}

	// Backup v2 round-trip with templates, webhooks, resellers & lifecycle clients
	if err := w.p.DB.SaveWebhook(&store.Webhook{Name: "Hook1", URL: "https://hooks.example.com/v1", Secret: "wh-sec", Enabled: true, Events: []string{"quota_reached"}}); err != nil {
		t.Fatal(err)
	}
	snap, err := w.p.exportSnapshot(context.Background())
	if err != nil {
		t.Fatalf("exportSnapshot: %v", err)
	}
	if len(snap.Webhooks) != 1 || len(snap.Admins) != 2 {
		t.Fatalf("expected 1 webhook and 2 admins in snapshot, got webhooks=%d admins=%d", len(snap.Webhooks), len(snap.Admins))
	}
	if err := w.p.importSnapshot(context.Background(), snap); err != nil {
		t.Fatalf("importSnapshot: %v", err)
	}
	hooks, err := w.p.DB.Webhooks()
	if err != nil || len(hooks) != 1 || hooks[0].Secret != "wh-sec" {
		t.Fatalf("restored webhooks mismatch: %+v err=%v", hooks, err)
	}
	// Legacy pre-v1.0.0 snapshot compatibility (no role/enabled on admin, no status on client)
	legacy := &backupSnapshot{
		Version:   2,
		CreatedAt: time.Now().UTC(),
		Admins: []snapAdmin{{
			ID: 1, Username: "legacyadmin", PassHash: superAdmin.PassHash, Created: time.Now().UTC(),
		}},
		Clients: []snapClient{{
			ID: 1, Name: "LegacyClient", Enabled: true, IPs: json.RawMessage(`["198.51.100.5"]`),
			AllGroups: true, GroupIDs: json.RawMessage(`[]`), Reset: "month", Created: time.Now().UTC(),
		}},
	}
	if err := w.p.importSnapshot(context.Background(), legacy); err != nil {
		t.Fatalf("import legacy snapshot: %v", err)
	}
	la, err := w.p.DB.Admin(1)
	if err != nil || la.Role != "superadmin" || !la.Enabled {
		t.Fatalf("legacy admin restore defaults wrong: %+v err=%v", la, err)
	}
	lc, err := w.p.DB.Client(1)
	if err != nil || lc.Status != "active" {
		t.Fatalf("legacy client restore defaults wrong: %+v err=%v", lc, err)
	}
}

func TestResellerNextPlanAndNonFiniteLimitsAreRejected(t *testing.T) {
	w, _, _ := newPortalTestWeb(t)
	if err := w.p.DB.SetAdmin("superadmin", "superpassword123"); err != nil {
		t.Fatal(err)
	}
	superAdmin, _ := w.p.DB.FirstAdmin()
	_, superTok, _ := w.p.DB.NewTokenForAdmin(&superAdmin.ID, "super", 0)
	cfg := config.DefaultAPI()
	cfg.Enabled, cfg.MCPEnabled, cfg.MCPReadOnly = true, true, false
	_ = w.p.DB.PutJSON(config.KeyAPI, cfg)
	node := &store.Node{Name: "n1", Local: true, Enabled: true, Addr: "198.51.100.1", L7: true, Joined: true}
	if err := w.p.DB.SaveNode(node); err != nil {
		t.Fatal(err)
	}
	g1 := &store.Group{Name: "G1", Enabled: true, Layer: "L7", NodeID: node.ID, Domains: []string{"a.example"}}
	g2 := &store.Group{Name: "G2", Enabled: true, Layer: "L7", NodeID: node.ID, Domains: []string{"b.example"}}
	_ = w.p.DB.SaveGroup(g1)
	_ = w.p.DB.SaveGroup(g2)
	mux := w.api()
	rec := doAPI(t, mux, http.MethodPost, "/api/v1/admins", superTok, map[string]any{
		"username": "res2", "password": "resellerpass123", "role": "reseller", "enabled": true,
		"max_clients": 5, "max_traffic_gb": 50, "allowed_group_ids": []int64{g1.ID},
	})
	var res store.Admin
	_ = json.Unmarshal(rec.Body.Bytes(), &res)
	_, resTok, _ := w.p.DB.NewTokenForAdmin(&res.ID, "bot", 0)

	// REST: next_plan with a forbidden group or all_groups is refused
	for _, np := range []map[string]any{
		{"limit_gb": 10, "all_groups": true},
		{"limit_gb": 10, "all_groups": false, "group_ids": []int64{g2.ID}},
	} {
		r := doAPI(t, mux, http.MethodPost, "/api/v1/clients", resTok, map[string]any{
			"name": "np-rest", "ips": []string{"198.51.100.201"}, "groups": []int64{g1.ID}, "limit_gb": 5, "next_plan": np,
		})
		if r.Code == http.StatusOK {
			t.Fatalf("REST next_plan %v must be refused", np)
		}
	}
	// MCP: the same plan is refused as well
	r := doAPI(t, mux, http.MethodPost, "/api/v1/mcp", resTok, map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": "save_client", "arguments": map[string]any{
			"name": "np-mcp", "ips": []string{"198.51.100.202"}, "groups": []int64{g1.ID}, "limit_gb": 5,
			"next_plan": map[string]any{"limit_gb": 10, "all_groups": true},
		}},
	})
	if !strings.Contains(r.Body.String(), "isError") {
		t.Fatalf("MCP next_plan all_groups must be refused: %s", r.Body)
	}
	if cs, _ := w.p.DB.Clients(); len(cs) != 0 {
		for _, c := range cs {
			if c.Name == "np-mcp" || c.Name == "np-rest" {
				t.Fatalf("client %q must not exist", c.Name)
			}
		}
	}
	// CSV import: NaN / Inf limits are row errors
	csv := "name,ips,limit_gb,groups\nnanrow,198.51.100.210,NaN,%d\ninfrow,198.51.100.211,+Inf,%d\n"
	body := strings.NewReplacer("%d", strconv.FormatInt(g1.ID, 10)).Replace(csv)
	r = doAPI(t, mux, http.MethodPost, "/api/v1/clients/import", resTok, map[string]any{"format": "csv", "data": body, "dry_run": true})
	var dry struct {
		Valid  int   `json:"valid"`
		Errors []any `json:"errors"`
	}
	_ = json.Unmarshal(r.Body.Bytes(), &dry)
	if dry.Valid != 0 || len(dry.Errors) != 2 {
		t.Fatalf("NaN/Inf rows must be errors: %s", r.Body)
	}
}

func TestAuditHardeningMetricsRBACPagesAndUTCExpiry(t *testing.T) {
	w, _, _ := newPortalTestWeb(t)
	if err := w.p.DB.SetAdmin("superadmin", "superpassword123"); err != nil {
		t.Fatal(err)
	}
	superAdmin, _ := w.p.DB.FirstAdmin()
	_, superTok, _ := w.p.DB.NewTokenForAdmin(&superAdmin.ID, "super", 0)

	// 1. /metrics returns 404 when disabled
	mReq := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	mReq.Header.Set("Authorization", "Bearer "+superTok)
	mRec := httptest.NewRecorder()
	w.prometheusMetrics(mRec, mReq)
	if mRec.Code != http.StatusNotFound {
		t.Fatalf("disabled /metrics: got %d, want 404", mRec.Code)
	}

	// Enable API + metrics; repeated bad tokens trigger 429 rate limit
	apiCfg := config.DefaultAPI()
	apiCfg.Enabled, apiCfg.MetricsEnabled = true, true
	_ = w.p.DB.PutJSON(config.KeyAPI, apiCfg)
	got429 := false
	for i := 0; i < 8; i++ {
		req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
		req.RemoteAddr = "198.51.100.55:12345"
		req.Header.Set("Authorization", "Bearer invalid-token")
		rec := httptest.NewRecorder()
		w.prometheusMetrics(rec, req)
		if rec.Code == http.StatusTooManyRequests {
			got429 = true
			break
		}
	}
	if !got429 {
		t.Fatal("expected /metrics rate limit (429) after repeated invalid bearer tokens")
	}

	// 2. Reseller HTML page guard redirects away from /nodes; disabled admin redirects to /login
	reseller := &store.Admin{Username: "reshtml", PassHash: "x", Role: "reseller", Enabled: true}
	if err := w.p.DB.CreateAdmin(reseller); err != nil {
		t.Fatal(err)
	}
	resSess, err := w.p.DB.NewSession(reseller.ID, "127.0.0.1", 3600)
	if err != nil {
		t.Fatal(err)
	}
	w.base = "/"
	app := w.app()
	reqNodes := httptest.NewRequest(http.MethodGet, "/nodes", nil)
	reqNodes.AddCookie(&http.Cookie{Name: sessionCookie, Value: resSess})
	recNodes := httptest.NewRecorder()
	app.ServeHTTP(recNodes, reqNodes)
	if recNodes.Code != http.StatusFound || recNodes.Header().Get("Location") != "/clients" {
		t.Fatalf("reseller /nodes: got %d loc=%q, want 302 /clients", recNodes.Code, recNodes.Header().Get("Location"))
	}

	// Disable reseller -> /login should render login page (not redirect loop) and /clients should redirect to /login
	reseller.Enabled = false
	if err := w.p.DB.UpdateAdmin(reseller); err != nil {
		t.Fatal(err)
	}
	reqClients := httptest.NewRequest(http.MethodGet, "/clients", nil)
	reqClients.AddCookie(&http.Cookie{Name: sessionCookie, Value: resSess})
	recClients := httptest.NewRecorder()
	app.ServeHTTP(recClients, reqClients)
	if recClients.Code != http.StatusFound || recClients.Header().Get("Location") != "/login" {
		t.Fatalf("disabled admin /clients: got %d loc=%q, want 302 /login", recClients.Code, recClients.Header().Get("Location"))
	}

	// 3. UTC expiry consistency + ClientStatusCounts
	yesterday := time.Now().UTC().AddDate(0, 0, -1).Format(time.DateOnly)
	today := time.Now().UTC().Format(time.DateOnly)
	if !store.IsClientExpired(yesterday, time.Now()) {
		t.Fatalf("yesterday (%s) should be expired", yesterday)
	}
	if store.IsClientExpired(today, time.Now()) {
		t.Fatalf("today (%s) should NOT be expired", today)
	}
	counts, err := w.p.DB.ClientStatusCounts(context.Background(), time.Now())
	if err != nil {
		t.Fatalf("ClientStatusCounts: %v", err)
	}
	if counts["active"] < 1 {
		t.Fatalf("expected at least 1 active client in counts, got %+v", counts)
	}
}

func TestResellerConcurrentOverlappingIPAndCIDR(t *testing.T) {
	w, _, _ := newPortalTestWeb(t)
	if err := w.p.DB.SetAdmin("superadmin", "superpassword123"); err != nil {
		t.Fatal(err)
	}
	superAdmin, _ := w.p.DB.FirstAdmin()
	_, superTok, _ := w.p.DB.NewTokenForAdmin(&superAdmin.ID, "super", 0)
	apiCfg := config.DefaultAPI()
	apiCfg.Enabled = true
	_ = w.p.DB.PutJSON(config.KeyAPI, apiCfg)

	localNode := &store.Node{Name: "This server", Local: true, Enabled: true, Addr: "198.51.100.1", L7: true, DNS: true, Joined: true}
	if err := w.p.DB.SaveNode(localNode); err != nil {
		t.Fatal(err)
	}
	g1 := &store.Group{Name: "SharedGrp", Enabled: true, Layer: "L7", NodeID: localNode.ID, Domains: []string{"example.com"}}
	if err := w.p.DB.SaveGroup(g1); err != nil {
		t.Fatal(err)
	}
	apiMux := w.api()

	createReseller := func(username string) string {
		rec := doAPI(t, apiMux, http.MethodPost, "/api/v1/admins", superTok, map[string]any{
			"username":          username,
			"password":          "resellerpass123",
			"role":              "reseller",
			"enabled":           true,
			"max_clients":       10,
			"max_traffic_gb":    100,
			"allowed_group_ids": []int64{g1.ID},
		})
		if rec.Code != http.StatusOK {
			t.Fatalf("create reseller %s: %d %s", username, rec.Code, rec.Body)
		}
		var a store.Admin
		_ = json.Unmarshal(rec.Body.Bytes(), &a)
		_, tok, err := w.p.DB.NewTokenForAdmin(&a.ID, username+"-tok", 0)
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}

	tokA := createReseller("resellerAlpha")
	tokB := createReseller("resellerBeta")

	type result struct {
		code int
		body string
	}
	results := make([]result, 2)
	start := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		<-start
		rec := doAPI(t, apiMux, http.MethodPost, "/api/v1/clients", tokA, map[string]any{
			"name":       "AlphaSingleIP",
			"ips":        []string{"203.0.113.42"},
			"all_groups": false,
			"groups":     []int64{g1.ID},
			"limit_gb":   10,
		})
		results[0] = result{code: rec.Code, body: rec.Body.String()}
	}()
	go func() {
		defer wg.Done()
		<-start
		rec := doAPI(t, apiMux, http.MethodPost, "/api/v1/clients", tokB, map[string]any{
			"name":       "BetaOverlappingCIDR",
			"ips":        []string{"203.0.113.0/24"},
			"all_groups": false,
			"groups":     []int64{g1.ID},
			"limit_gb":   10,
		})
		results[1] = result{code: rec.Code, body: rec.Body.String()}
	}()
	close(start)
	wg.Wait()

	var okCount, conflictCount int
	for i, r := range results {
		switch r.code {
		case http.StatusOK:
			okCount++
		case http.StatusConflict:
			conflictCount++
			// Conflict response must NOT leak the winning client's name or reseller username.
			for _, secret := range []string{"AlphaSingleIP", "BetaOverlappingCIDR", "resellerAlpha", "resellerBeta"} {
				if strings.Contains(r.body, secret) {
					t.Fatalf("conflict response %d leaked owner info %q: %s", i, secret, r.body)
				}
			}
		default:
			t.Fatalf("unexpected HTTP status for writer %d: %d %s", i, r.code, r.body)
		}
	}
	if okCount != 1 || conflictCount != 1 {
		t.Fatalf("expected exactly 1 success and 1 conflict, got ok=%d conflict=%d (res0=%+v res1=%+v)", okCount, conflictCount, results[0], results[1])
	}
}

func TestResellerQuotaResaveNextPlanAndConcurrentCap(t *testing.T) {
	w, _, _ := newPortalTestWeb(t)
	if err := w.p.DB.SetAdmin("superadmin", "superpassword123"); err != nil {
		t.Fatal(err)
	}
	superAdmin, _ := w.p.DB.FirstAdmin()
	_, superTok, _ := w.p.DB.NewTokenForAdmin(&superAdmin.ID, "super", 0)
	apiCfg := config.DefaultAPI()
	apiCfg.Enabled = true
	_ = w.p.DB.PutJSON(config.KeyAPI, apiCfg)

	localNode := &store.Node{Name: "This server", Local: true, Enabled: true, Addr: "198.51.100.1", L7: true, DNS: true, Joined: true}
	if err := w.p.DB.SaveNode(localNode); err != nil {
		t.Fatal(err)
	}
	g1 := &store.Group{Name: "QuotaGrp", Enabled: true, Layer: "L7", NodeID: localNode.ID, Domains: []string{"example.com"}}
	if err := w.p.DB.SaveGroup(g1); err != nil {
		t.Fatal(err)
	}
	apiMux := w.api()

	createReseller := func(username string) (int64, string) {
		rec := doAPI(t, apiMux, http.MethodPost, "/api/v1/admins", superTok, map[string]any{
			"username":          username,
			"password":          "resellerpass123",
			"role":              "reseller",
			"enabled":           true,
			"max_clients":       10,
			"max_traffic_gb":    100,
			"allowed_group_ids": []int64{g1.ID},
		})
		if rec.Code != http.StatusOK {
			t.Fatalf("create reseller %s: %d %s", username, rec.Code, rec.Body)
		}
		var a store.Admin
		_ = json.Unmarshal(rec.Body.Bytes(), &a)
		_, tok, err := w.p.DB.NewTokenForAdmin(&a.ID, username+"-tok", 0)
		if err != nil {
			t.Fatal(err)
		}
		return a.ID, tok
	}

	// Part A: Under 100GB cap, creating and re-saving current 10GB + next_plan 100GB stays 100GB.
	res1ID, res1Tok := createReseller("resQuota1")
	payload := map[string]any{
		"name":       "QueuedPlanClient",
		"ips":        []string{"203.0.113.101"},
		"all_groups": false,
		"groups":     []int64{g1.ID},
		"limit_gb":   10,
		"next_plan": map[string]any{
			"limit_gb":   100,
			"all_groups": false,
			"group_ids":  []int64{g1.ID},
		},
	}
	rec := doAPI(t, apiMux, http.MethodPost, "/api/v1/clients", res1Tok, payload)
	if rec.Code != http.StatusOK {
		t.Fatalf("create client with 10GB + next_plan 100GB: %d %s", rec.Code, rec.Body)
	}
	var created store.Client
	_ = json.Unmarshal(rec.Body.Bytes(), &created)

	_, allocGB, _, err := w.p.DB.OwnerQuotaUsage(context.Background(), res1ID)
	if err != nil || allocGB != 100 {
		t.Fatalf("initial OwnerQuotaUsage: allocGB=%v err=%v, want 100", allocGB, err)
	}

	// Re-save the same client with 10GB + next_plan 100GB -> must succeed and stay 100GB.
	rec = doAPI(t, apiMux, http.MethodPut, "/api/v1/clients/"+strconv.FormatInt(created.ID, 10), res1Tok, payload)
	if rec.Code != http.StatusOK {
		t.Fatalf("re-save client with 10GB + next_plan 100GB: %d %s", rec.Code, rec.Body)
	}
	_, allocGB, _, err = w.p.DB.OwnerQuotaUsage(context.Background(), res1ID)
	if err != nil || allocGB != 100 {
		t.Fatalf("re-saved OwnerQuotaUsage: allocGB=%v err=%v, want 100", allocGB, err)
	}

	// Part B: Two concurrent 60GB allocations out of 100GB cap -> exactly one succeeds.
	res2ID, res2Tok := createReseller("resQuota2")
	codes := make([]int, 2)
	bodies := make([]string, 2)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			r := doAPI(t, apiMux, http.MethodPost, "/api/v1/clients", res2Tok, map[string]any{
				"name":       "Concurrent60GB-" + strconv.Itoa(idx),
				"ips":        []string{"203.0.113." + strconv.Itoa(110+idx)},
				"all_groups": false,
				"groups":     []int64{g1.ID},
				"limit_gb":   60,
			})
			codes[idx] = r.Code
			bodies[idx] = r.Body.String()
		}(i)
	}
	close(start)
	wg.Wait()

	var okCount, rejectedCount int
	for i, code := range codes {
		switch code {
		case http.StatusOK:
			okCount++
		case http.StatusForbidden, http.StatusConflict:
			rejectedCount++
		default:
			t.Fatalf("unexpected status for concurrent 60GB writer %d: %d %s", i, code, bodies[i])
		}
	}
	if okCount != 1 || rejectedCount != 1 {
		t.Fatalf("expected exactly 1 success and 1 rejection for two concurrent 60GB allocations under 100GB cap, got ok=%d rejected=%d (codes=%v bodies=%v)", okCount, rejectedCount, codes, bodies)
	}
	cnt, allocGB, _, err := w.p.DB.OwnerQuotaUsage(context.Background(), res2ID)
	if err != nil || cnt != 1 || allocGB != 60 {
		t.Fatalf("final reseller2 quota usage: count=%d allocGB=%v err=%v, want count=1 allocGB=60", cnt, allocGB, err)
	}
}
