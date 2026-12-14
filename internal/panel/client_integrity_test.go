package panel

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

func setupIntegrityPanel(t *testing.T) (*webServer, http.Handler, string, *store.Group) {
	t.Helper()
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
	if err := w.p.DB.PutJSON(config.KeyAPI, apiCfg); err != nil {
		t.Fatal(err)
	}
	node := &store.Node{Name: "This server", Local: true, Enabled: true, Joined: true, Addr: "198.51.100.1", L7: true, DNS: true}
	if err := w.p.DB.SaveNode(node); err != nil {
		t.Fatal(err)
	}
	g1 := &store.Group{Name: "IntegrityGrp", Enabled: true, Layer: "L7", NodeID: node.ID, Domains: []string{"example.com"}}
	if err := w.p.DB.SaveGroup(g1); err != nil {
		t.Fatal(err)
	}
	return w, w.api(), superTok, g1
}

func createTestReseller(t *testing.T, w *webServer, apiMux http.Handler, superTok, username string, maxClients int, maxGB float64, groups []int64) (int64, string) {
	t.Helper()
	rec := doAPI(t, apiMux, http.MethodPost, "/api/v1/admins", superTok, map[string]any{
		"username":          username,
		"password":          "resellerpass123",
		"role":              "reseller",
		"enabled":           true,
		"max_clients":       maxClients,
		"max_traffic_gb":    maxGB,
		"allowed_group_ids": groups,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("create reseller %s: %d %s", username, rec.Code, rec.Body)
	}
	var a store.Admin
	if err := json.Unmarshal(rec.Body.Bytes(), &a); err != nil {
		t.Fatal(err)
	}
	_, tok, err := w.p.DB.NewTokenForAdmin(&a.ID, username+"-tok", 0)
	if err != nil {
		t.Fatal(err)
	}
	return a.ID, tok
}

func TestSimultaneousConflictingPrefixAcrossRESTMCPAndImport(t *testing.T) {
	w, apiMux, superTok, g1 := setupIntegrityPanel(t)
	_, tokA := createTestReseller(t, w, apiMux, superTok, "prefixResA", 10, 100, []int64{g1.ID})
	_, tokB := createTestReseller(t, w, apiMux, superTok, "prefixResB", 10, 100, []int64{g1.ID})
	_, tokC := createTestReseller(t, w, apiMux, superTok, "prefixResC", 10, 100, []int64{g1.ID})

	type outcome struct {
		won      bool
		conflict bool
		detail   string
	}
	out := make([]outcome, 3)
	start := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(3)

	// Writer 0: REST POST with /24 CIDR
	go func() {
		defer wg.Done()
		<-start
		rec := doAPI(t, apiMux, http.MethodPost, "/api/v1/clients", tokA, map[string]any{
			"name": "rest-cidr", "ips": []string{"203.0.113.5/24"},
			"all_groups": false, "groups": []int64{g1.ID}, "limit_gb": 10,
		})
		out[0] = outcome{
			won:      rec.Code == http.StatusOK,
			conflict: rec.Code == http.StatusConflict,
			detail:   strconv.Itoa(rec.Code) + " " + rec.Body.String(),
		}
	}()

	// Writer 1: MCP save_client with IPv4-mapped IPv6 inside the same /24
	go func() {
		defer wg.Done()
		<-start
		rec := doAPI(t, apiMux, http.MethodPost, "/api/v1/mcp", tokB, map[string]any{
			"jsonrpc": "2.0", "id": 1, "method": "tools/call",
			"params": map[string]any{
				"name": "save_client",
				"arguments": map[string]any{
					"name": "mcp-mapped", "ips": []string{"::ffff:203.0.113.77"},
					"all_groups": false, "groups": []int64{g1.ID}, "limit_gb": 10,
				},
			},
		})
		body := rec.Body.String()
		isErr := strings.Contains(body, `"isError":true`) || strings.Contains(body, "conflicts")
		out[1] = outcome{
			won:      rec.Code == http.StatusOK && !isErr,
			conflict: isErr,
			detail:   strconv.Itoa(rec.Code) + " " + body,
		}
	}()

	// Writer 2: REST bulk import with /25 overlapping the same /24
	go func() {
		defer wg.Done()
		<-start
		rec := doAPI(t, apiMux, http.MethodPost, "/api/v1/clients/import", tokC, map[string]any{
			"dry_run": false,
			"items": []map[string]any{{
				"name": "import-cidr25", "ips": []string{"203.0.113.0/25"},
				"all_groups": false, "groups": []int64{g1.ID}, "limit_gb": 10,
			}},
		})
		out[2] = outcome{
			won:      rec.Code == http.StatusOK,
			conflict: rec.Code == http.StatusConflict || rec.Code == http.StatusBadRequest,
			detail:   strconv.Itoa(rec.Code) + " " + rec.Body.String(),
		}
	}()

	close(start)
	wg.Wait()

	winners, conflicts := 0, 0
	for i, o := range out {
		if o.won {
			winners++
		} else if o.conflict {
			conflicts++
		} else {
			t.Fatalf("writer %d unexpected outcome: %s", i, o.detail)
		}
	}
	if winners != 1 || conflicts != 2 {
		t.Fatalf("expected 1 winner and 2 conflicts across REST/MCP/import, got winners=%d conflicts=%d outcomes=%+v", winners, conflicts, out)
	}

	var netCount int
	if err := w.p.DB.Pool.QueryRow(context.Background(), `SELECT count(*) FROM client_networks WHERE network && '203.0.113.0/24'::cidr`).Scan(&netCount); err != nil {
		t.Fatal(err)
	}
	if netCount != 1 {
		t.Fatalf("expected exactly 1 committed prefix in 203.0.113.0/24, got %d", netCount)
	}
}

func TestReseller10And100NextPlanAcrossRESTMCPTemplatesBulkAndRenewal(t *testing.T) {
	w, apiMux, superTok, g1 := setupIntegrityPanel(t)
	resID, resTok := createTestReseller(t, w, apiMux, superTok, "res10100", 5, 100, []int64{g1.ID})

	// Create two templates: 20GB (fits under 100GB when 100GB next_plan is already queued) and 120GB (exceeds 100GB cap).
	createTpl := func(name string, gb float64) int64 {
		rec := doAPI(t, apiMux, http.MethodPost, "/api/v1/templates", superTok, map[string]any{
			"name": name, "limit_gb": gb, "duration_days": 30, "reset": "month",
			"all_groups": false, "group_ids": []int64{g1.ID}, "max_devices": 3,
		})
		if rec.Code != http.StatusOK {
			t.Fatalf("create template %s: %d %s", name, rec.Code, rec.Body)
		}
		var tpl store.Template
		_ = json.Unmarshal(rec.Body.Bytes(), &tpl)
		if tpl.AllGroups || len(tpl.Groups) != 1 || tpl.Groups[0] != g1.ID {
			t.Fatalf("template %s groups mismatch: %+v", name, tpl)
		}
		return tpl.ID
	}
	tpl20 := createTpl("T20", 20)
	tpl120 := createTpl("T120", 120)

	// 1. Create client with 10GB active + 100GB next_plan under 100GB reseller cap.
	payload := map[string]any{
		"name": "Plan10-100", "ips": []string{"198.51.100.150"},
		"all_groups": false, "groups": []int64{g1.ID}, "limit_gb": 10,
		"next_plan": map[string]any{
			"limit_gb": 100, "duration_days": 30, "reset": "month",
			"all_groups": false, "group_ids": []int64{g1.ID},
		},
	}
	rec := doAPI(t, apiMux, http.MethodPost, "/api/v1/clients", resTok, payload)
	if rec.Code != http.StatusOK {
		t.Fatalf("create 10/100 client: %d %s", rec.Code, rec.Body)
	}
	var cl store.Client
	_ = json.Unmarshal(rec.Body.Bytes(), &cl)

	// 2. Re-save unchanged via REST PUT -> must succeed.
	rec = doAPI(t, apiMux, http.MethodPut, "/api/v1/clients/"+strconv.FormatInt(cl.ID, 10), resTok, payload)
	if rec.Code != http.StatusOK {
		t.Fatalf("REST re-save 10/100 failed: %d %s", rec.Code, rec.Body)
	}

	// 3. Re-save unchanged via MCP save_client (explicit next_plan) -> must succeed.
	rec = doAPI(t, apiMux, http.MethodPost, "/api/v1/mcp", resTok, map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{
			"name": "save_client",
			"arguments": map[string]any{
				"id": cl.ID, "name": "Plan10-100", "ips": []string{"198.51.100.150"},
				"all_groups": false, "groups": []int64{g1.ID}, "limit_gb": 10,
				"next_plan": map[string]any{
					"limit_gb": 100, "duration_days": 30, "reset": "month",
					"all_groups": false, "group_ids": []int64{g1.ID},
				},
			},
		},
	})
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), `"isError":true`) {
		t.Fatalf("MCP explicit next_plan re-save failed: %d %s", rec.Code, rec.Body)
	}

	// 4. Edit via MCP save_client omitting next_plan (preserving queued 100GB) -> must succeed.
	rec = doAPI(t, apiMux, http.MethodPost, "/api/v1/mcp", resTok, map[string]any{
		"jsonrpc": "2.0", "id": 2, "method": "tools/call",
		"params": map[string]any{
			"name": "save_client",
			"arguments": map[string]any{
				"id": cl.ID, "name": "Plan10-100-Renamed", "limit_gb": 15,
			},
		},
	})
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), `"isError":true`) {
		t.Fatalf("MCP omitted next_plan edit failed: %d %s", rec.Code, rec.Body)
	}

	// 5. Apply 20GB template via MCP apply_template while 100GB next_plan is queued -> effective stays 100GB, must succeed.
	rec = doAPI(t, apiMux, http.MethodPost, "/api/v1/mcp", resTok, map[string]any{
		"jsonrpc": "2.0", "id": 3, "method": "tools/call",
		"params": map[string]any{
			"name":      "apply_template",
			"arguments": map[string]any{"client_id": cl.ID, "template_id": tpl20},
		},
	})
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), `"isError":true`) {
		t.Fatalf("MCP apply_template(20GB) while 100GB queued failed: %d %s", rec.Code, rec.Body)
	}

	// 6. Apply 20GB template via HTTP bulk applytemplate -> effective stays 100GB, must succeed.
	rec = doAPI(t, apiMux, http.MethodPost, "/api/v1/clients/bulk", resTok, map[string]any{
		"ids": []int64{cl.ID}, "action": "applytemplate", "template_id": tpl20,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("bulk applytemplate(20GB) failed: %d %s", rec.Code, rec.Body)
	}

	// 7. Apply 120GB template via MCP and bulk -> both must be rejected.
	rec = doAPI(t, apiMux, http.MethodPost, "/api/v1/mcp", resTok, map[string]any{
		"jsonrpc": "2.0", "id": 4, "method": "tools/call",
		"params": map[string]any{
			"name":      "apply_template",
			"arguments": map[string]any{"client_id": cl.ID, "template_id": tpl120},
		},
	})
	if !strings.Contains(rec.Body.String(), `"isError":true`) {
		t.Fatalf("MCP apply_template(120GB) must be rejected: %s", rec.Body)
	}
	rec = doAPI(t, apiMux, http.MethodPost, "/api/v1/clients/bulk", resTok, map[string]any{
		"ids": []int64{cl.ID}, "action": "applytemplate", "template_id": tpl120,
	})
	if rec.Code == http.StatusOK {
		t.Fatalf("bulk applytemplate(120GB) must be rejected, got 200")
	}

	// 8. Auto-renewal via lifecycle transitions 20GB -> 100GB cleanly and keeps OwnerQuotaUsage == 100GB.
	if err := w.p.DB.AddClientUsage(map[int64]int64{cl.ID: 25_000_000_000}); err != nil {
		t.Fatal(err)
	}
	reloaded, err := w.p.DB.Client(cl.ID)
	if err != nil {
		t.Fatal(err)
	}
	w.p.processClientLifecycle([]*store.Client{reloaded})
	after, err := w.p.DB.Client(cl.ID)
	if err != nil {
		t.Fatal(err)
	}
	if after.LimitGB != 100 || after.NextPlan != nil || after.UsedBytes != 0 {
		t.Fatalf("lifecycle renewal did not apply cleanly: %+v", after)
	}
	_, allocGB, _, err := w.p.DB.OwnerQuotaUsage(context.Background(), resID)
	if err != nil || allocGB != 100 {
		t.Fatalf("OwnerQuotaUsage after lifecycle renewal = (%v, %v), want (100, nil)", allocGB, err)
	}
}

func TestSameOwnerQuotaConcurrentAcrossRESTAndMCPApplyTemplate(t *testing.T) {
	w, apiMux, superTok, g1 := setupIntegrityPanel(t)
	resID, resTok := createTestReseller(t, w, apiMux, superTok, "resRaceQuota", 10, 100, []int64{g1.ID})

	// Seed two 10GB clients for this reseller (20GB used, 80GB remaining) and a 60GB template.
	seed := make([]*store.Client, 2)
	for i := range seed {
		rec := doAPI(t, apiMux, http.MethodPost, "/api/v1/clients", resTok, map[string]any{
			"name": "seed-" + strconv.Itoa(i), "ips": []string{"198.51.100." + strconv.Itoa(160+i)},
			"all_groups": false, "groups": []int64{g1.ID}, "limit_gb": 10,
		})
		if rec.Code != http.StatusOK {
			t.Fatalf("seed client %d: %d %s", i, rec.Code, rec.Body)
		}
		var c store.Client
		_ = json.Unmarshal(rec.Body.Bytes(), &c)
		seed[i] = &c
	}
	rec := doAPI(t, apiMux, http.MethodPost, "/api/v1/templates", superTok, map[string]any{
		"name": "Upgrade60", "limit_gb": 60, "duration_days": 30, "reset": "month",
		"all_groups": false, "group_ids": []int64{g1.ID}, "max_devices": 3,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("create template: %d %s", rec.Code, rec.Body)
	}
	var tpl60 store.Template
	_ = json.Unmarshal(rec.Body.Bytes(), &tpl60)
	if tpl60.AllGroups || len(tpl60.Groups) != 1 || tpl60.Groups[0] != g1.ID {
		t.Fatalf("template Upgrade60 groups mismatch: %+v", tpl60)
	}

	// Concurrently upgrade BOTH 10GB clients to 60GB via MCP apply_template (+50GB each = +100GB total -> 120GB > 100GB cap)
	// AND create a new 60GB client via REST -> exactly one +50/+60 operation can succeed, total must stay <= 100GB.
	mcpBodies := make([]string, 2)
	restCode := 0
	start := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(3)
	for i := 0; i < 2; i++ {
		go func(idx int, cid int64, reqID int) {
			defer wg.Done()
			<-start
			r := doAPI(t, apiMux, http.MethodPost, "/api/v1/mcp", resTok, map[string]any{
				"jsonrpc": "2.0", "id": reqID, "method": "tools/call",
				"params": map[string]any{
					"name":      "apply_template",
					"arguments": map[string]any{"client_id": cid, "template_id": tpl60.ID},
				},
			})
			mcpBodies[idx] = r.Body.String()
		}(i, seed[i].ID, i+1)
	}
	go func() {
		defer wg.Done()
		<-start
		r := doAPI(t, apiMux, http.MethodPost, "/api/v1/clients", resTok, map[string]any{
			"name": "race-new-60", "ips": []string{"198.51.100.165"},
			"all_groups": false, "groups": []int64{g1.ID}, "limit_gb": 60,
		})
		restCode = r.Code
	}()
	close(start)
	wg.Wait()

	wins := 0
	for i, body := range mcpBodies {
		if strings.Contains(body, "not allowed") {
			t.Fatalf("MCP apply_template %d rejected for wrong reason: %s", i, body)
		}
		if !strings.Contains(body, `"isError":true`) {
			wins++
		}
	}
	if restCode == http.StatusOK {
		wins++
	} else if restCode != http.StatusForbidden && restCode != http.StatusConflict {
		t.Fatalf("unexpected REST status: %d", restCode)
	}
	if wins != 1 {
		t.Fatalf("expected exactly 1 winning +50/+60GB operation under 100GB cap, got wins=%d restCode=%d mcp=%v", wins, restCode, mcpBodies)
	}

	_, allocGB, _, err := w.p.DB.OwnerQuotaUsage(context.Background(), resID)
	if err != nil {
		t.Fatal(err)
	}
	if allocGB > 100+1e-9 {
		t.Fatalf("same-owner concurrent quota exceeded cap: allocGB=%v > 100", allocGB)
	}
	if allocGB < 70 {
		t.Fatalf("expected at least one upgrade/create to succeed, got allocGB=%v", allocGB)
	}
}

func TestPortalHTTPStaleCacheStaticConflictAndConcurrentRace(t *testing.T) {
	w, apiMux, superTok, _ := setupIntegrityPanel(t)
	portalH := w.portalHandler("/connect")

	// Warm clientIPIdx before adding a static client directly to DB (simulating stale cache).
	if err := w.p.ensureClientIPIndex(); err != nil {
		t.Fatal(err)
	}
	staticHolder := &store.Client{
		Name: "DirectStatic", Enabled: true, IPs: []string{"203.0.113.200/29"},
		AllGroups: true, Reset: "month", AuthKey: "direct-static-key-123456",
	}
	if err := w.p.DB.SaveClient(staticHolder); err != nil {
		t.Fatal(err)
	}

	portalClient := &store.Client{
		Name: "PortalClaimer", Enabled: true, IPs: []string{},
		AllGroups: true, Reset: "month", AuthKey: "portal-claimer-key-123456",
	}
	if err := w.p.DB.SaveClient(portalClient); err != nil {
		t.Fatal(err)
	}

	// Portal register for IP inside DirectStatic's /29 must return 409 Conflict even with stale clientIPIdx.
	req := httptest.NewRequest(http.MethodPost, "/api/register", strings.NewReader(`{"key":"`+portalClient.AuthKey+`"}`))
	req.RemoteAddr = "203.0.113.205:5555"
	req.Header.Set("X-DNS-UI", "1")
	rec := httptest.NewRecorder()
	portalH.ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 Conflict on stale cache static CIDR overlap, got %d: %s", rec.Code, rec.Body)
	}

	// Concurrent regression: 4 portal clients racing /api/register on 203.0.113.220 while REST tries to claim
	// 203.0.113.220 statically -> either static wins (portal gets 409) or dynamic wins (REST gets 409, portal LWW leaves 1 owner).
	keys := make([]string, 4)
	for i := range keys {
		k := store.RandomAlnum(20)
		keys[i] = k
		c := &store.Client{Name: "PortalRace-" + strconv.Itoa(i), Enabled: true, IPs: []string{}, AllGroups: true, Reset: "month", AuthKey: k}
		if err := w.p.DB.SaveClient(c); err != nil {
			t.Fatal(err)
		}
	}
	w.p.clientIPIdx.Invalidate()

	start := make(chan struct{})
	var wg sync.WaitGroup
	restCode := 0
	wg.Add(1)
	go func() {
		defer wg.Done()
		<-start
		r := doAPI(t, apiMux, http.MethodPost, "/api/v1/clients", superTok, map[string]any{
			"name": "StaticRacer", "ips": []string{"203.0.113.220"}, "all_groups": true,
		})
		restCode = r.Code
	}()

	portalCodes := make([]int, len(keys))
	for i, k := range keys {
		wg.Add(1)
		go func(idx int, key string) {
			defer wg.Done()
			<-start
			pr := httptest.NewRequest(http.MethodPost, "/api/register", strings.NewReader(`{"key":"`+key+`"}`))
			pr.RemoteAddr = "203.0.113.220:6000"
			pr.Header.Set("X-DNS-UI", "1")
			prec := httptest.NewRecorder()
			portalH.ServeHTTP(prec, pr)
			portalCodes[idx] = prec.Code
		}(i, k)
	}
	close(start)
	wg.Wait()

	if restCode != http.StatusOK && restCode != http.StatusConflict {
		t.Fatalf("unexpected REST status: %d", restCode)
	}
	for i, code := range portalCodes {
		if code != http.StatusOK && code != http.StatusConflict {
			t.Fatalf("unexpected portal status for racer %d: %d", i, code)
		}
	}

	all, err := w.p.DB.Clients()
	if err != nil {
		t.Fatal(err)
	}
	ipOwners := 0
	for _, c := range all {
		for _, ip := range c.IPs {
			if ip == "203.0.113.220" {
				ipOwners++
			}
		}
	}
	if ipOwners != 1 {
		t.Fatalf("expected exactly 1 final owner of 203.0.113.220, got %d (restCode=%d portalCodes=%v)", ipOwners, restCode, portalCodes)
	}
}

func TestClientManagementInPublicMode(t *testing.T) {
	w, apiMux, superTok, g1 := setupIntegrityPanel(t)
	gen := config.LoadGeneral(w.p.DB)
	gen.Whitelist = false
	if err := w.p.DB.PutJSON(config.KeyGeneral, gen); err != nil {
		t.Fatal(err)
	}

	// Create a client while whitelist is false (Public Mode).
	rec := doAPI(t, apiMux, http.MethodPost, "/api/v1/clients", superTok, map[string]any{
		"name": "public-mode-client", "ips": []string{"203.0.113.55"},
		"all_groups": false, "groups": []int64{g1.ID}, "limit_gb": 25,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("create client in public mode: %d %s", rec.Code, rec.Body)
	}
	var created struct {
		ID   int64  `json:"id"`
		Name string `json:"name"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	idStr := strconv.FormatInt(created.ID, 10)

	// List clients.
	rec = doAPI(t, apiMux, http.MethodGet, "/api/v1/clients?page=1&limit=50", superTok, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "public-mode-client") {
		t.Fatalf("list clients in public mode: %d %s", rec.Code, rec.Body)
	}

	// Update client.
	rec = doAPI(t, apiMux, http.MethodPut, "/api/v1/clients/"+idStr, superTok, map[string]any{
		"name": "public-mode-client-edited", "ips": []string{"203.0.113.56"},
		"all_groups": true, "groups": []int64{}, "limit_gb": 50,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("update client in public mode: %d %s", rec.Code, rec.Body)
	}

	// Toggle client.
	rec = doAPI(t, apiMux, http.MethodPatch, "/api/v1/clients/"+idStr, superTok, map[string]any{"enabled": false})
	if rec.Code != http.StatusOK {
		t.Fatalf("toggle client in public mode: %d %s", rec.Code, rec.Body)
	}

	// Reset usage.
	rec = doAPI(t, apiMux, http.MethodPost, "/api/v1/clients/"+idStr+"/reset", superTok, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("reset client usage in public mode: %d %s", rec.Code, rec.Body)
	}

	// Bulk enable.
	rec = doAPI(t, apiMux, http.MethodPost, "/api/v1/clients/bulk", superTok, map[string]any{
		"ids": []int64{created.ID}, "action": "enable",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("bulk enable in public mode: %d %s", rec.Code, rec.Body)
	}

	// Delete client.
	rec = doAPI(t, apiMux, http.MethodDelete, "/api/v1/clients/"+idStr, superTok, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("delete client in public mode: %d %s", rec.Code, rec.Body)
	}

	// Verify Public Mode remained unchanged.
	if after := config.LoadGeneral(w.p.DB); after.Whitelist {
		t.Fatalf("expected whitelist to remain false in public mode, got true")
	}
}
