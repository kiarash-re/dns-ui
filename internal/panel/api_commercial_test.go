package panel

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/dnssrv"
	"github.com/Sir-MmD/dns-ui/internal/engine"
	"github.com/Sir-MmD/dns-ui/internal/store"
	"github.com/Sir-MmD/dns-ui/internal/webhook"
)

// Exercise the commercial route bundle with the panel's real auth middleware.
func commercialTestMux(t *testing.T, w *webServer) http.Handler {
	t.Helper()
	m := http.NewServeMux()
	for _, rt := range w.commercialRoutes() {
		if rt.Auth != "admin" || !rt.AllowReseller {
			t.Fatalf("incorrect auth on %s", rt.Path)
		}
		m.HandleFunc(rt.Method+" /api/v1"+rt.Path, w.authed(rt.h))
	}
	return m
}

func shopRequest(h http.Handler, token, path, body, key string) *httptest.ResponseRecorder {
	method := "POST"
	if strings.HasSuffix(path, "/usage") {
		method = "GET"
	}
	req := httptest.NewRequest(method, "/api/v1/commercial/clients/"+path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if strings.HasPrefix(token, "session:") {
		req.AddCookie(&http.Cookie{Name: sessionCookie, Value: strings.TrimPrefix(token, "session:")})
		req.Header.Set("X-DNS-UI", "1")
	} else if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if key != "" {
		req.Header.Set("Idempotency-Key", key)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func shopSuccess(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	if rec.Code != 200 && rec.Code != 201 {
		t.Fatalf("shop returned %d %s", rec.Code, rec.Body)
	}
	if !strings.Contains(rec.Header().Get("Cache-Control"), "no-store") {
		t.Fatal("cacheable client credentials")
	}
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestCommercialShopIsolation(t *testing.T) {
	w, api, root, g := setupIntegrityPanel(t)
	aID, a := createTestReseller(t, w, api, root, "shopA", 1, 150, []int64{g.ID})
	bID, b := createTestReseller(t, w, api, root, "shopB", 1, 150, []int64{g.ID})
	super, err := w.p.DB.FirstAdmin()
	if err != nil {
		t.Fatal(err)
	}
	h := commercialTestMux(t, w)
	if rec := shopRequest(h, "", "provision", "{}", ""); rec.Code != 401 {
		t.Fatalf("anonymous provision: %d", rec.Code)
	}
	owners := []int64{aID, bID, super.ID}
	tokens := []string{a, b, root}
	var ids []int64
	for i, token := range tokens {
		body := fmt.Sprintf(`{"external_order_id":"same-order","name":"shop-%d","days":30,"limit_gb":100,"groups":[%d],"note":"order memo"}`, i, g.ID)
		result := shopSuccess(t, shopRequest(h, token, "provision", body, "shared-key"))
		id := int64(result["id"].(float64))
		c, err := w.p.DB.Client(id)
		if err != nil || c.OwnerID == nil || *c.OwnerID != owners[i] || c.AuthKey == "" || result["auth_key"] != c.AuthKey || !strings.HasSuffix(result["portal_url"].(string), "/connect/#"+c.AuthKey) {
			t.Fatalf("wrong provisioned owner or credentials for tenant %d", i)
		}
		ids = append(ids, id)
		for _, key := range []string{"", "shared-key"} {
			replay := shopSuccess(t, shopRequest(h, token, "provision", body, key))
			if replay["id"] != result["id"] || replay["auth_key"] != c.AuthKey {
				t.Fatal("retry changed client or credentials")
			}
		}
	}
	// A different order may happen to have the text of a previous HTTP key.
	other := shopSuccess(t, shopRequest(h, root, "provision", `{"external_order_id":"shared-key","name":"another-order","days":1}`, "new-http-key"))
	if int64(other["id"].(float64)) == ids[2] {
		t.Error("unrelated order received the original client's credentials")
	}
	for i, token := range tokens[:2] {
		for j, id := range ids {
			if i == j {
				continue
			}
			for action, body := range map[string]string{"renew": `{"add_days":7}`, "ip": `{"action":"bind","ip":"1.2.3.4"}`, "usage": ""} {
				rec := shopRequest(h, token, fmt.Sprintf("%d/%s", id, action), body, "shared-key")
				if rec.Code != 403 && rec.Code != 404 {
					t.Errorf("tenant %d accessing %d %s: %d", i, j, action, rec.Code)
				}
				if strings.Contains(rec.Body.String(), "shop-") || strings.Contains(rec.Body.String(), "portal_url") {
					t.Fatal("foreign data leaked")
				}
			}
		}
	}
	if rec := shopRequest(h, a, "provision", fmt.Sprintf(`{"name":"injected","owner_id":%d,"groups":[%d],"days":1}`, bID, g.ID), "fake"); rec.Code != 400 {
		t.Fatalf("owner override: %d", rec.Code)
	}
	if rec := shopRequest(h, a, fmt.Sprintf("%d/renew", ids[0]), `{"add_gb":51}`, "bad"); rec.Code != 403 {
		t.Fatalf("traffic quota bypass: %d", rec.Code)
	}
	session, err := w.p.DB.NewSession(aID, "127.0.0.1", 3600)
	if err != nil {
		t.Fatal(err)
	}
	for _, token := range []string{"session:" + session, root} {
		got := shopSuccess(t, shopRequest(h, token, fmt.Sprintf("%d/usage", ids[0]), "", ""))
		if got["name"] != "shop-0" || got["limit_gb"] != 100.0 || got["remaining_bytes"] != 1e11 || got["status"] != "active" {
			t.Fatal("wrong usage")
		}
		for _, key := range []string{"id", "name", "enabled", "status", "used_bytes", "limit_gb", "remaining_bytes", "expires", "ips", "portal_url"} {
			if _, ok := got[key]; !ok {
				t.Errorf("missing %s", key)
			}
			delete(got, key)
		}
		if len(got) != 0 {
			t.Fatal("unexpected usage fields")
		}
	}
	c, err := w.p.DB.Client(ids[0])
	if err != nil {
		t.Fatal(err)
	}
	c.OwnerID = &super.ID
	if err := w.p.DB.SaveClient(c); err != nil {
		t.Fatal(err)
	}
	rec := shopRequest(h, a, "provision", `{"name":"shop-0","external_order_id":"same-order","days":30}`, "shared-key")
	if rec.Code != 403 && rec.Code != 404 {
		t.Fatalf("replayed credentials after ownership changed: %d", rec.Code)
	}
}

func TestCommercialShopRetryAndIP(t *testing.T) {
	w, api, root, g := setupIntegrityPanel(t)
	_, token := createTestReseller(t, w, api, root, "bot", 3, 200, []int64{g.ID})
	h := commercialTestMux(t, w)
	bodies := make(chan string, 16)
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		var body json.RawMessage
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		bodies <- string(body)
	}))
	defer srv.Close()
	if err := w.p.DB.SaveWebhook(&store.Webhook{Name: "bot", URL: srv.URL, Enabled: true, Secret: "signing-key"}); err != nil {
		t.Fatal(err)
	}
	dispatch := webhook.New(w.p.DB, nil, webhook.WithAllowLoopback(true))
	dispatch.Start(t.Context())
	defer dispatch.Close()
	old := w.p.Webhooks
	w.p.Webhooks = dispatch
	defer func() { w.p.Webhooks = old }()

	retry := func(path, body, key string) map[string]any {
		var wg sync.WaitGroup
		results := make([]*httptest.ResponseRecorder, 6)
		for i := range results {
			wg.Go(func() { results[i] = shopRequest(h, token, path, body, key) })
		}
		wg.Wait()
		first := shopSuccess(t, results[0])
		for _, rec := range results[1:] {
			if got := shopSuccess(t, rec); got["id"] != first["id"] {
				t.Fatal("different client on retry")
			}
		}
		return first
	}
	body := fmt.Sprintf(`{"name":"shop-retry","days":30,"limit_gb":100,"groups":[%d],"max_devices":2,"ip":"1.2.3.4","note":"private memo"}`, g.ID)
	first := retry("provision", body, "key-only")
	id := int64(first["id"].(float64))
	base := fmt.Sprintf("%d/", id)
	c, err := w.p.DB.Client(id)
	if err != nil {
		t.Fatal(err)
	}
	if c.Expires != time.Now().UTC().AddDate(0, 0, 30).Format(time.DateOnly) {
		t.Fatalf("expiry %s", c.Expires)
	}
	if _, err := w.p.DB.Pool.Exec(t.Context(), `UPDATE clients SET used_bytes=123 WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}
	retry(base+"renew", `{"add_days":30,"add_gb":50,"reset_usage":false}`, "key-only")
	c, err = w.p.DB.Client(id)
	if err != nil || c.LimitGB != 150 || c.UsedBytes != 123 || c.Expires != time.Now().UTC().AddDate(0, 0, 60).Format(time.DateOnly) {
		t.Fatal("non-idempotent renewal or usage lost")
	}
	c.Expires = "2000-01-01"
	if err := w.p.DB.SaveClient(c); err != nil {
		t.Fatal(err)
	}
	shopSuccess(t, shopRequest(h, token, base+"renew", `{"add_days":5,"reset_usage":true}`, ""))
	c, err = w.p.DB.Client(id)
	if err != nil || c.UsedBytes != 0 || c.Expires != time.Now().UTC().AddDate(0, 0, 5).Format(time.DateOnly) {
		t.Fatal("expired renewal did not reset from today")
	}
	ip := func(action, addr string) *httptest.ResponseRecorder {
		return shopRequest(h, token, base+"ip", fmt.Sprintf(`{"action":%q,"ip":%q}`, action, addr), "")
	}
	for _, addr := range []string{"bad", "10.0.0.1", "127.0.0.1", "fe80::1%eth0", "1.2.3.4/24"} {
		if rec := ip("bind", addr); rec.Code != 400 {
			t.Errorf("invalid IP %s: %d", addr, rec.Code)
		}
	}
	shopSuccess(t, ip("bind", "::ffff:8.8.8.8"))
	shopSuccess(t, ip("bind", "8.8.8.8"))
	if rec := ip("bind", "9.9.9.9"); rec.Code != 409 {
		t.Fatalf("device limit: %d", rec.Code)
	}
	shopSuccess(t, ip("unbind", "1.2.3.4"))
	c, err = w.p.DB.Client(id)
	if err != nil || len(c.IPs) != 1 || c.IPs[0] != "8.8.8.8" {
		t.Fatal("incorrect IP list")
	}
	dispatch.Close()
	close(bodies)
	counts := map[string]int{}
	for raw := range bodies {
		if strings.Contains(raw, c.AuthKey) || strings.Contains(raw, "private memo") || strings.Contains(raw, "key-only") {
			t.Error("private data in webhook")
		}
		var event struct{ Event string }
		if err := json.Unmarshal([]byte(raw), &event); err != nil {
			t.Fatal(err)
		}
		counts[event.Event]++
	}
	for event, want := range map[string]int{"commercial.client_provisioned": 1, "commercial.client_renewed": 2, "commercial.client_ip_updated": 2} {
		if counts[event] != want {
			t.Errorf("%s emitted %d times, want %d", event, counts[event], want)
		}
		var audits int
		if err := w.p.DB.Pool.QueryRow(t.Context(), `SELECT count(*) FROM audit WHERE event=$1`, event).Scan(&audits); err != nil || audits != want {
			t.Errorf("%s audit count %d, err %v", event, audits, err)
		}
	}
}

func rememberTestOrder(t *testing.T, s *commercialAPI, adminID int64, key string, id int64) {
	t.Helper()
	finish := s.reserve(adminID, commercialKey{key: key})
	if finish == nil {
		t.Fatal("could not reserve receipt")
	}
	finish(commercialReceipt{id: id})
}

func TestCommercialReceiptLifetime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := &commercialAPI{}
		first := commercialKey{key: "first"}
		rememberTestOrder(t, s, 1, first.key, 1)
		time.Sleep(time.Minute)
		for i := range 4096 {
			rememberTestOrder(t, s, 1, fmt.Sprint(i), int64(i+2))
		}
		last := commercialKey{key: "4095"}
		if s.lookup(1, first).id != 0 || s.lookup(1, last).id != 4097 {
			t.Fatal("oldest entry not evicted or newest lost")
		}
		time.Sleep(24 * time.Hour)
		if s.lookup(1, last).id != 0 {
			t.Fatal("expired receipt reused")
		}
	})
}

func TestCommercialShopIPPreservesNetworks(t *testing.T) {
	w, _, root, _ := setupIntegrityPanel(t)
	h := commercialTestMux(t, w)
	c := &store.Client{Name: "legacy", Enabled: true, AllGroups: true, Reset: "never", IPs: []string{"1.2.3.4/32", "9.9.9.0/24"}, MaxDevices: 2, AuthIP: "1.2.3.4"}
	if err := w.p.DB.SaveClient(c); err != nil {
		t.Fatal(err)
	}
	path := fmt.Sprintf("%d/ip", c.ID)
	shopSuccess(t, shopRequest(h, root, path, `{"action":"bind","ip":"1.2.3.4"}`, ""))
	shopSuccess(t, shopRequest(h, root, path, `{"action":"unbind","ip":"1.2.3.4"}`, ""))
	c, err := w.p.DB.Client(c.ID)
	if err != nil || c.AuthIP != "" || len(c.IPs) != 1 || c.IPs[0] != "9.9.9.0/24" {
		t.Fatal("single-host prefix not removed cleanly")
	}
}

func TestCommercialTransferRevokesPortalKey(t *testing.T) {
	w, api, root, g := setupIntegrityPanel(t)
	_, a := createTestReseller(t, w, api, root, "transferA", 2, 100, []int64{g.ID})
	bID, _ := createTestReseller(t, w, api, root, "transferB", 2, 100, []int64{g.ID})
	p := w.p
	p.Engine = engine.New(engine.Options{StateDir: p.Dir, Log: p.Log})
	defer p.Engine.Close()
	if err := p.Engine.Apply(engine.Config{Version: 1, Whitelist: true}); err != nil {
		t.Fatal(err)
	}
	p.DNS = dnssrv.New(p.Log, nil, nil, nil, nil)
	policy := dnssrv.NewPolicy()
	p.DNS.SetPolicy(policy)
	body := fmt.Sprintf(`{"name":"transfer","days":30,"limit_gb":10,"ip":"8.8.8.8","groups":[%d]}`, g.ID)
	result := shopSuccess(t, shopRequest(commercialTestMux(t, w), a, "provision", body, "transfer"))
	id := int64(result["id"].(float64))
	old := result["auth_key"].(string)
	portal := http.NewServeMux()
	w.mountPortal(portal, config.LoadGeneral(p.DB))
	check := func(action, key string, want int) {
		t.Helper()
		req := httptest.NewRequest("POST", "/connect/api/"+action, strings.NewReader(fmt.Sprintf(`{"key":%q}`, key)))
		req.RemoteAddr = "203.0.113.70:1234"
		req.Header.Set("X-DNS-UI", "1")
		rec := httptest.NewRecorder()
		portal.ServeHTTP(rec, req)
		if rec.Code != want {
			t.Errorf("%s returned %d, want %d", action, rec.Code, want)
		}
	}
	check("status", old, 200)
	if _, ok := policy.ClientByToken(old); !ok {
		t.Fatal("missing initial DNS key")
	}
	if err := p.DB.SetClientAuthIP(id, []string{"8.8.8.8", "203.0.113.70"}, "203.0.113.70"); err != nil {
		t.Fatal(err)
	}
	p.DNS.RecordLearned(id, 3, netip.MustParseAddr("9.9.9.9"))
	p.DNS.RecordLearned(1, 3, netip.MustParseAddr("1.1.1.1"))
	c, err := p.DB.Client(id)
	if err != nil {
		t.Fatal(err)
	}
	c.OwnerID = &bID
	rec := doAPI(t, api, "PUT", fmt.Sprintf("/api/v1/clients/%d", id), root, c)
	if rec.Code != 200 {
		t.Fatalf("transfer: %d %s", rec.Code, rec.Body)
	}
	c, err = p.DB.Client(id)
	if err != nil || c.OwnerID == nil || *c.OwnerID != bID {
		t.Fatal("transfer was not persisted")
	}
	if len(c.AuthKey) != 24 || c.AuthKey == old || c.AuthIP != "" || len(c.IPs) != 1 || c.IPs[0] != "8.8.8.8" {
		t.Error("did not rotate key and remove only the dynamic IP")
	}
	if _, ok := policy.ClientByToken(old); ok || p.DNS.LearnedCount(id) != 0 || p.DNS.LearnedCount(1) != 1 {
		t.Error("DNS retained old credentials or cleared another client's devices")
	}
	if _, ok := policy.ClientByToken(c.AuthKey); !ok {
		t.Error("DNS missing transferred client's new key")
	}
	for _, action := range []string{"status", "check", "register"} {
		check(action, old, 401)
	}
	check("status", c.AuthKey, 200)
}

func TestCommercialProvisionFingerprint(t *testing.T) {
	w, _, root, g := setupIntegrityPanel(t)
	h := commercialTestMux(t, w)
	body := fmt.Sprintf(`{"external_order_id":"order","name":" Alice ","days":30,"limit_gb":10,"ip":"::ffff:8.8.8.8","groups":[%d]}`, g.ID)
	first := shopSuccess(t, shopRequest(h, root, "provision", body, "key"))
	equivalent := fmt.Sprintf(`{"groups":[%d],"ip":"8.8.8.8","max_devices":3,"limit_gb":10.0,"name":"Alice","days":30,"external_order_id":" order "}`, g.ID)
	retry := shopSuccess(t, shopRequest(h, root, "provision", equivalent, "key"))
	if retry["id"] != first["id"] || retry["auth_key"] != first["auth_key"] {
		t.Fatal("equivalent order did not replay the original receipt")
	}
	for _, tc := range []struct{ field, old, changed, key string }{
		{"name", "Alice", "Bob", "key"},
		{"order", `" order "`, `"another"`, "key"},
		{"duration", "30", "31", ""},
		{"quota", "10.0", "11", "new-key"},
		{"devices", `"max_devices":3`, `"max_devices":4`, ""},
		{"ip", "8.8.8.8", "9.9.9.9", "key"},
		{"groups", fmt.Sprintf("[%d]", g.ID), "[]", "key"},
	} {
		rec := shopRequest(h, root, "provision", strings.Replace(equivalent, tc.old, tc.changed, 1), tc.key)
		if rec.Code != http.StatusConflict || strings.Contains(rec.Body.String(), first["auth_key"].(string)) {
			t.Errorf("changed %s returned %d or disclosed credentials", tc.field, rec.Code)
		}
	}
	shopSuccess(t, shopRequest(h, root, "provision", equivalent, "retry-key"))
	if rec := shopRequest(h, root, "provision", `{"name":"Someone else","days":1}`, "retry-key"); rec.Code != http.StatusConflict {
		t.Errorf("header from a successful order replay was reusable: %d", rec.Code)
	}
	// A header by itself must also bind the request.
	shopSuccess(t, shopRequest(h, root, "provision", `{"name":"Bob","days":1}`, "header-only"))
	if rec := shopRequest(h, root, "provision", `{"name":"Eve","days":1}`, "header-only"); rec.Code != http.StatusConflict {
		t.Errorf("reused header returned %d", rec.Code)
	}
}

func TestCommercialRenewFingerprint(t *testing.T) {
	w, _, root, _ := setupIntegrityPanel(t)
	h := commercialTestMux(t, w)
	client := shopSuccess(t, shopRequest(h, root, "provision", `{"name":"Alice","days":1,"limit_gb":10}`, "order"))
	path := fmt.Sprintf("%d/renew", int64(client["id"].(float64)))
	shopSuccess(t, shopRequest(h, root, path, `{"add_days":7,"add_gb":5}`, "renew"))
	for _, body := range []string{
		`{"add_days":8,"add_gb":5}`,
		`{"add_days":7,"add_gb":50}`,
		`{"add_days":7,"add_gb":5,"reset_usage":true}`,
	} {
		rec := shopRequest(h, root, path, body, "renew")
		if rec.Code != http.StatusConflict || strings.Contains(rec.Body.String(), "portal_url") {
			t.Errorf("changed renewal %s returned %d or disclosed credentials", body, rec.Code)
		}
	}
	retry := shopSuccess(t, shopRequest(h, root, path, `{"reset_usage":false, "add_gb":5.0, "add_days":7}`, "renew"))
	if retry["limit_gb"] != 15.0 {
		t.Fatal("retry or conflict changed quota")
	}
	other := shopSuccess(t, shopRequest(h, root, "provision", `{"name":"Bob","days":1}`, "other"))
	otherPath := fmt.Sprintf("%d/renew", int64(other["id"].(float64)))
	if rec := shopRequest(h, root, otherPath, `{"add_days":7,"add_gb":5}`, "renew"); rec.Code != http.StatusConflict {
		t.Errorf("same renewal key for a different client returned %d", rec.Code)
	}
}

func TestCommercialReceiptTenantIsolation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := &commercialAPI{}
		quiet := commercialKey{key: "shared"}
		busy := commercialKey{key: "shared"}
		rememberTestOrder(t, s, 2, quiet.key, 42)
		time.Sleep(time.Minute)
		rememberTestOrder(t, s, 1, busy.key, 17)
		time.Sleep(time.Minute)
		for i := range 8192 {
			rememberTestOrder(t, s, 1, fmt.Sprint(i), int64(i+1))
			if i == 511 && s.lookup(1, busy).id != 0 {
				t.Error("busy tenant exceeded its receipt budget")
			}
		}
		if s.lookup(2, quiet).id != 42 {
			t.Error("busy tenant evicted another tenant's unexpired order")
		}
	})
}

func TestCommercialReceiptGlobalLimit(t *testing.T) {
	w, _, root, _ := setupIntegrityPanel(t)
	s := &commercialAPI{webServer: w}
	for tenant := int64(100); tenant < 116; tenant++ {
		for i := range 512 {
			rememberTestOrder(t, s, tenant, fmt.Sprint(i), int64(i+1))
		}
	}
	rec := shopRequest(w.authed(s.provision), root, "provision", `{"name":"overflow","days":1}`, "new")
	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("full cache returned %d", rec.Code)
	}
	var count int
	if err := w.p.DB.Pool.QueryRow(t.Context(), "SELECT count(*) FROM clients WHERE name='overflow'").Scan(&count); err != nil || count != 0 {
		t.Fatalf("order committed without retry protection: count=%d, error=%v", count, err)
	}
}

func TestCommercialTransferSuperadminOwnership(t *testing.T) {
	w, api, root, g := setupIntegrityPanel(t)
	resellerID, _ := createTestReseller(t, w, api, root, "transferOwner", 3, 100, []int64{g.ID})
	c := &store.Client{Name: "unassigned", Enabled: true, Reset: "never", AuthKey: "initial-key", Groups: []int64{g.ID}}
	if err := w.p.DB.SaveClient(c); err != nil {
		t.Fatal(err)
	}
	w.p.DNS = dnssrv.New(w.p.Log, nil, nil, nil, nil)
	policy := dnssrv.NewPolicy()
	w.p.DNS.SetPolicy(policy)
	w.p.DNS.UpdateClients([]dnssrv.ClientUpdate{dnsClient(c)}, nil)
	path := fmt.Sprintf("/api/v1/clients/%d", c.ID)
	payload := map[string]any{"name": c.Name, "groups": c.Groups, "limit_gb": 10}
	save := func() *store.Client {
		t.Helper()
		rec := doAPI(t, api, "PUT", path, root, payload)
		if rec.Code != 200 {
			t.Fatalf("save: %d %s", rec.Code, rec.Body)
		}
		saved, err := w.p.DB.Client(c.ID)
		if err != nil {
			t.Fatal(err)
		}
		return saved
	}
	payload["owner_id"] = resellerID
	assigned := save()
	if _, ok := policy.ClientByToken(c.AuthKey); ok || assigned.OwnerID == nil || *assigned.OwnerID != resellerID || len(assigned.AuthKey) != 24 || assigned.AuthKey == c.AuthKey {
		t.Error("assigning a superadmin-managed client failed to revoke its old key")
	}
	for _, edit := range []string{"same", "omitted"} {
		if edit == "omitted" {
			delete(payload, "owner_id")
		}
		if updated := save(); updated.OwnerID == nil || *updated.OwnerID != resellerID || updated.AuthKey != assigned.AuthKey {
			t.Errorf("%s owner unexpectedly changed ownership or credentials", edit)
		}
	}
	payload["owner_id"] = nil
	unassigned := save()
	if unassigned.OwnerID != nil || len(unassigned.AuthKey) != 24 || unassigned.AuthKey == assigned.AuthKey {
		t.Error("explicit null did not transfer back to superadmin control and rotate the key")
	}
	if _, ok := policy.ClientByToken(unassigned.AuthKey); !ok {
		t.Error("DNS-only policy missing current key")
	}
}
