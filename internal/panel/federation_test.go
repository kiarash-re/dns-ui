package panel

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/dnssrv"
	"github.com/Sir-MmD/dns-ui/internal/pki"
	"github.com/Sir-MmD/dns-ui/internal/store"
	"github.com/Sir-MmD/dns-ui/internal/webhook"
)

func TestFederationPlacement(t *testing.T) {
	shard := func(id int64, region string, clients, weight int) FederationShardHealth {
		return FederationShardHealth{FederationShard: store.FederationShard{ID: id, Enabled: true, LastStatus: "ok", MaxClients: 100, LastClients: clients, Weight: weight, Region: region}}
	}
	a, b := shard(1, "eu", 10, 50), shard(2, "us", 50, 100)
	full, down, disabled, open := shard(3, "eu", 100, 500), shard(4, "eu", 0, 500), shard(5, "eu", 0, 500), shard(6, "eu", 0, 500)
	down.LastStatus = "down"
	disabled.Enabled = false
	open.CircuitOpen = true
	all := []FederationShardHealth{full, down, disabled, open, a, b}
	for _, tc := range []struct {
		region         string
		explicit, want int64
	}{
		{"", 0, 2}, {"EU", 0, 1}, {"other", 0, 2}, {"eu", 2, 2}, {"", 1, 1}, {"", 3, 0}, {"", 6, 0}, {"", 99, 0},
	} {
		got, err := SelectBestShard(all, tc.region, tc.explicit)
		if (err != nil) != (tc.want == 0) || got.ID != tc.want {
			t.Errorf("%+v got %d err %v", tc, got.ID, err)
		}
	}
	if _, err := SelectBestShard(all[:4], "", 0); err == nil {
		t.Fatal("placed on unavailable shards")
	}
}

func TestFederationSSRFAndCircuit(t *testing.T) {
	for _, raw := range []string{"http://public.example.org", "https://127.0.0.1", "https://[::1]", "https://169.254.169.254", "https://private.internal", "https://user:token@example.org", "https://example.org?token=bad", "https://example.org#frag", "https://example.org:99999"} {
		if _, err := federationURL(raw, false); err == nil {
			t.Errorf("accepted %q", raw)
		}
	}
	if _, err := federationURL("https://panel.example.org:2053/secret/", false); err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	var healthy atomic.Bool
	peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		if r.URL.Path != "/prefix/api/v1/status" || r.Header.Get("Authorization") != "Bearer "+fedTestToken {
			t.Error("wrong peer path or bearer")
		}
		if healthy.Load() {
			fmt.Fprint(w, `{"version":"v2","clients":4,"active_clients":2}`)
			return
		}
		if n == 1 {
			http.Redirect(w, r, "/follow", http.StatusTemporaryRedirect)
			return
		}
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
	}))
	defer peer.Close()
	s := store.FederationShard{ID: 5, BaseURL: peer.URL + "/prefix", APIToken: fedTestToken, LastClients: 7}
	h := newFederationHub(nil, true)
	h.cooldown = time.Minute
	for range 5 {
		got := h.probeShard(t.Context(), s)
		if got.LastStatus != "down" || !got.Stale || got.LastClients != 7 {
			t.Fatal("failed probe not stale")
		}
	}
	if calls.Load() != 4 {
		t.Fatalf("redirect followed or breaker failed (%d calls)", calls.Load())
	}
	healthy.Store(true)
	h.cooldown = 0
	got := h.probeShard(t.Context(), s)
	if got.CircuitOpen || got.LastStatus != "ok" || got.LastClients != 4 || got.LastActiveClients != 2 {
		t.Fatal("half-open recovery failed")
	}
}

const fedTestToken = "peer-token-must-never-leak"
const fedPath = "/api/v1/federation"

func setupFederationPanel(t *testing.T) (*webServer, http.Handler, string, *store.Group) {
	t.Helper()
	w, api, root, g := setupIntegrityPanel(t)
	// Panel.Run normally loads the installation CA before serving requests.
	ca, err := pki.LoadOrCreateCA(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	w.p.CA = ca
	return w, api, root, g
}

func federationTestMux(t *testing.T, h *federationHub) http.Handler {
	t.Helper()
	mux := http.NewServeMux()
	for _, rt := range h.routes() {
		if rt.Auth != "admin" || rt.AllowReseller || rt.h == nil {
			t.Fatalf("unprotected %s", rt.Path)
		}
		mux.HandleFunc(rt.Method+" /api/v1"+rt.Path, h.authed(h.requireSuperadmin(rt.h)))
	}
	return mux
}

func federationRequest(api http.Handler, token, method, path, body, key string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, fedPath+path, strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+token)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Idempotency-Key", key)
	rw := httptest.NewRecorder()
	api.ServeHTTP(rw, r)
	return rw
}

func fedCall(t *testing.T, api http.Handler, token, method, path, body string, want int) string {
	t.Helper()
	rw := federationRequest(api, token, method, path, body, "")
	if strings.Contains(rw.Body.String(), fedTestToken) {
		t.Fatal("shard credential exposed")
	}
	if rw.Code != want {
		t.Fatalf("%s %s: got %d %s, want %d", method, path, rw.Code, rw.Body, want)
	}
	return rw.Body.String()
}

func fedAddPeer(t *testing.T, api http.Handler, root, name, base, token string) store.FederationShard {
	t.Helper()
	body := fmt.Sprintf(`{"name":%q,"base_url":%q,"api_token":%q,"max_clients":100}`, name, base, token)
	raw := fedCall(t, api, root, "POST", "/shards", body, 200)
	var s store.FederationShard
	if strings.Contains(raw, token) || json.Unmarshal([]byte(raw), &s) != nil || !s.HasToken || !s.Enabled || s.ID < 1 {
		t.Fatal("invalid created shard or leaked token")
	}
	return s
}

func TestFederationShardAdminAndRedaction(t *testing.T) {
	w, api, root, g := setupFederationPanel(t)
	_, reseller := createTestReseller(t, w, api, root, "federated", 2, 100, []int64{g.ID})
	h := newFederationHub(w, true)
	mux := federationTestMux(t, h)
	for _, rt := range w.federationRoutes() {
		path := strings.ReplaceAll(strings.ReplaceAll(rt.Path, "{id}", "1"), "{external_id}", "sub-1")
		rec := doAPI(t, mux, rt.Method, "/api/v1"+path, reseller, nil)
		if rec.Code != 403 {
			t.Fatalf("reseller %s %s: %d", rt.Method, path, rec.Code)
		}
	}
	prod := federationTestMux(t, newFederationHub(w, false))
	fedCall(t, prod, root, "POST", "/shards", `{"name":"bad","base_url":"http://127.0.0.1","api_token":"secret"}`, 400)
	peer := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+fedTestToken {
			t.Error("wrong token after PUT")
		}
		http.Error(rw, fedTestToken, 500)
	}))
	defer peer.Close()
	s := fedAddPeer(t, mux, root, "admin", peer.URL, fedTestToken)
	path := fmt.Sprintf("/shards/%d", s.ID)
	fedCall(t, mux, root, "PUT", path, `{"region":"eu","api_token":" "}`, 200)
	fedCall(t, mux, root, "PUT", path, `{"weight":45}`, 200)
	if raw := fedCall(t, mux, root, "POST", path+"/test", "", 200); !strings.Contains(raw, `"last_status":"down"`) {
		t.Fatal("failed probe not reported")
	}
	if raw := fedCall(t, mux, root, "GET", "/shards", "", 200); !strings.Contains(raw, `"region":"eu"`) || !strings.Contains(raw, `"last_status":"down"`) {
		t.Fatal("lost health or configuration")
	}
	fedCall(t, mux, root, "DELETE", path, "", 200)
	audit, _, _, err := w.p.DB.ListAudit(t.Context(), 0, "", "", 100)
	raw, _ := json.Marshal(audit)
	if err != nil || strings.Contains(string(raw), fedTestToken) || strings.Count(string(raw), "federation.shard") < 4 {
		t.Fatal("shard audit missing or unsafe", err)
	}
}

func TestFederationPartialOutageAndRetry(t *testing.T) {
	w, _, root, _ := setupFederationPanel(t)
	h := newFederationHub(w, true)
	h.healthTimeout = 200 * time.Millisecond
	mux := federationTestMux(t, h)
	var stalled atomic.Int32
	slow := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) { stalled.Add(1); <-r.Context().Done() }))
	defer slow.Close()
	fedAddPeer(t, mux, root, "slow", slow.URL, fedTestToken)
	var attempts atomic.Int32
	fast := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "GET /api/v1/status":
			fmt.Fprint(rw, `{"version":"v2","clients":12,"active_clients":9}`)
		case "POST /api/v1/commercial/clients/provision":
			if r.Header.Get("Idempotency-Key") != "header-key" {
				t.Error("lost retry key")
			}
			if attempts.Add(1) == 1 {
				http.Error(rw, fedTestToken, 500)
				return
			}
			fmt.Fprint(rw, `{"id":47,"status":"active","auth_key":"private-client-key"}`)
		case "GET /api/v1/commercial/clients/47/usage":
			fmt.Fprintf(rw, `{"id":47,"portal_url":%q,"used_bytes":12}`, fedTestToken)
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
			rw.WriteHeader(404)
		}
	}))
	defer fast.Close()
	good := fedAddPeer(t, mux, root, "fast", fast.URL, fedTestToken)
	start := time.Now()
	raw := fedCall(t, mux, root, "GET", "/overview", "", 200)
	if stalled.Load() != 1 || time.Since(start) > 2*time.Second || !strings.Contains(raw, `"total_clients":12`) || !strings.Contains(raw, `"active_clients":9`) || !strings.Contains(raw, `"headroom":88`) || !strings.Contains(raw, `"stale":true`) {
		t.Fatalf("degraded overview: %s", raw)
	}
	provision := func(days int) *httptest.ResponseRecorder {
		return federationRequest(mux, root, "POST", "/clients/provision", fmt.Sprintf(`{"external_id":"sub1","username":"Alice","days":%d}`, days), "header-key")
	}
	if rec := federationRequest(mux, root, "POST", "/clients/provision", `{"external_id":"secret-copy","username":"peer-token-must-never-leak","days":30}`, "unsafe"); rec.Code != 400 || strings.Contains(rec.Body.String(), fedTestToken) {
		t.Error("allowed a credential in public client metadata")
	}
	if rec := provision(30); rec.Code != 502 || strings.Contains(rec.Body.String(), fedTestToken) {
		t.Fatal("unsafe or unexpected upstream error", rec.Code)
	}
	if rec := provision(31); rec.Code != 409 {
		t.Fatalf("changed retry: %d", rec.Code)
	}
	var wg sync.WaitGroup
	for range 5 {
		wg.Go(func() {
			rec := provision(30)
			var c store.FederationClient
			if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &c) != nil || c.RemoteClientID != 47 || c.ShardID != good.ID || strings.Contains(rec.Body.String(), "private-client-key") {
				t.Errorf("bad replay %d %s", rec.Code, rec.Body)
			}
		})
	}
	wg.Wait()
	if attempts.Load() != 2 {
		t.Fatalf("duplicated provisioning: %d", attempts.Load())
	}
	rec := federationRequest(mux, root, "GET", "/clients/sub1/usage", "", "")
	if rec.Code != 502 || strings.Contains(rec.Body.String(), fedTestToken) {
		t.Fatal("peer echoed bearer in successful response")
	}
}

func TestFederationCommercialLifecycle(t *testing.T) {
	w, _, root, _ := setupFederationPanel(t)
	peerWeb, peerAPI, peerToken, _ := setupIntegrityPanel(t)
	events := make(chan string, 8)
	const signingKey = "billing-hook-key"
	receiver := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil || !webhook.VerifyTimestamped(body, signingKey, r.Header.Get("X-DNS-UI-Signature"), r.Header.Get("X-DNS-UI-Timestamp"), time.Now(), time.Minute) || !strings.Contains(string(body), `"external_id":"bill-123"`) || strings.Contains(string(body), peerToken) {
			t.Error("invalid billing webhook")
		}
		events <- r.Header.Get("X-DNS-UI-Event")
	}))
	defer receiver.Close()
	if err := w.p.DB.SaveWebhook(&store.Webhook{Name: "billing", URL: receiver.URL, Secret: signingKey, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	w.p.Webhooks = webhook.New(w.p.DB, nil, webhook.WithAllowLoopback(true))
	w.p.Webhooks.Start(t.Context())
	defer w.p.Webhooks.Close()
	peerWeb.p.nodes = newNodeManager(peerWeb.p)
	peerWeb.p.DNS = dnssrv.New(peerWeb.p.Log, nil, nil, nil, nil)
	var renewals atomic.Int32
	peer := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/renew") {
			renewals.Add(1)
			if r.Header.Get("Idempotency-Key") != "renew-order" {
				t.Error("renewal key not forwarded")
			}
		}
		peerAPI.ServeHTTP(rw, r)
	}))
	defer peer.Close()
	mux := federationTestMux(t, newFederationHub(w, true))
	other := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.Path != "/api/v1/status" {
			t.Error("client request sent to wrong shard")
		}
		fmt.Fprint(rw, `{"version":"v2","clients":0,"active_clients":0}`)
	}))
	defer other.Close()
	fedAddPeer(t, mux, root, "other", other.URL, fedTestToken)
	s := fedAddPeer(t, mux, root, "owner", peer.URL, peerToken)
	body := fmt.Sprintf(`{"external_id":"bill-123","order_id":"order1","name":"Customer","plan_name":"Gold","days":30,"limit_gb":4,"shard_id":%d}`, s.ID)
	raw := fedCall(t, mux, root, "POST", "/clients/provision", body, 200)
	var c store.FederationClient
	if json.Unmarshal([]byte(raw), &c) != nil || c.RemoteClientID < 1 || c.ShardID != s.ID || c.Status != "active" {
		t.Fatal("wrong mapping", raw)
	}
	if retry := fedCall(t, mux, root, "POST", "/clients/provision", body, 200); retry != raw {
		t.Fatal("replay changed response")
	}
	fedCall(t, mux, root, "POST", "/clients/provision", strings.Replace(body, "Gold", "Silver", 1), 409)
	path := "/clients/bill-123"
	renew := func(gb int) *httptest.ResponseRecorder {
		return federationRequest(mux, root, "POST", path+"/renew", fmt.Sprintf(`{"add_gb":%d}`, gb), "renew-order")
	}
	first := renew(3)
	if replay := renew(3); first.Code != 200 || replay.Code != 200 || replay.Body.String() != first.Body.String() {
		t.Errorf("renewal replay changed response: %s vs %s", first.Body, replay.Body)
	}
	if conflict := renew(4); conflict.Code != 409 {
		t.Errorf("changed renewal returned %d", conflict.Code)
	}
	if renewals.Load() != 1 {
		t.Errorf("renewal reached peer %d times", renewals.Load())
	}
	w.p.Webhooks.Close()
	if len(events) != 2 {
		t.Errorf("expected one provision and one renewal webhook, got %d events", len(events))
	}
	seen := map[string]bool{}
	for range 2 {
		select {
		case event := <-events:
			seen[event] = true
		case <-time.After(3 * time.Second):
			t.Fatal("missing billing webhook")
		}
	}
	if !seen[webhook.EventCommercialProvisioned] || !seen[webhook.EventCommercialRenewed] {
		t.Fatal("missing or duplicate event", seen)
	}
	for _, change := range []struct {
		action, status string
		enabled        bool
	}{{"suspend", "suspended", false}, {"unsuspend", "active", true}} {
		fedCall(t, mux, root, "POST", path+"/"+change.action, "", 200)
		q := fmt.Sprintf("/clients?q=customer&shard_id=%d&status=%s&page=1&limit=1", s.ID, change.status)
		if got := fedCall(t, mux, root, "GET", q, "", 200); !strings.Contains(got, `"total":1`) || !strings.Contains(got, `"external_id":"bill-123"`) {
			t.Fatal("missing mapping", got)
		}
		usage := fedCall(t, mux, root, "GET", path+"/usage", "", 200)
		if !strings.Contains(usage, `"limit_gb":7`) || !strings.Contains(usage, fmt.Sprintf(`"enabled":%t`, change.enabled)) || strings.Contains(usage, peerToken) {
			t.Fatal("usage or change incorrect")
		}
	}
	fedCall(t, mux, root, "DELETE", path, "", 200)
	fedCall(t, mux, root, "GET", path+"/usage", "", 404)
	if got := doAPI(t, peerAPI, "GET", fmt.Sprintf("/api/v1/clients/%d", c.RemoteClientID), peerToken, nil); got.Code != 404 {
		t.Fatal("remote client not deleted")
	}
}

func TestFederationLastSlot(t *testing.T) {
	w, _, root, _ := setupFederationPanel(t)
	mux := federationTestMux(t, newFederationHub(w, true))
	started, release := make(chan struct{}), make(chan struct{})
	probeStarted, finishProbe := make(chan struct{}), make(chan struct{})
	var calls, probes atomic.Int32
	peer := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" {
			if probes.Add(1) == 3 {
				close(probeStarted)
				select {
				case <-finishProbe:
				case <-r.Context().Done():
					return
				}
			}
			fmt.Fprint(rw, `{"version":"v2","clients":99,"active_clients":90}`)
			return
		}
		if calls.Add(1) == 1 {
			close(started)
			<-release
		}
		fmt.Fprint(rw, `{"id":100}`)
	}))
	defer peer.Close()
	fedAddPeer(t, mux, root, "one left", peer.URL, fedTestToken)
	order := func(id string) *httptest.ResponseRecorder {
		return federationRequest(mux, root, "POST", "/clients/provision", fmt.Sprintf(`{"external_id":%q,"username":"last","days":30}`, id), id)
	}
	result := make(chan *httptest.ResponseRecorder, 1)
	go func() { result <- order("first") }()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		close(release)
		t.Fatal("first order never reached peer")
	}
	// This ID used to collide with "first" in the subscription lock table.
	// A different order must be able to check for capacity immediately.
	go func() { result <- order("sub-526") }()
	var second *httptest.ResponseRecorder
	select {
	case second = <-result:
	case <-time.After(2 * time.Second):
		close(release)
		<-result
		<-result
		t.Fatal("unrelated orders shared a lock during peer I/O")
	}
	// This probe reads 99 before activation but returns after the commit.
	late := make(chan *httptest.ResponseRecorder, 1)
	go func() { late <- order("late") }()
	select {
	case <-probeStarted:
	case <-time.After(3 * time.Second):
		close(release)
		close(finishProbe)
		<-result
		<-late
		t.Fatal("late probe never reached peer")
	}
	close(release)
	first := <-result
	close(finishProbe)
	if third := <-late; first.Code != 200 || second.Code != 503 || third.Code != 503 || calls.Load() != 1 {
		t.Fatalf("oversubscribed last slot: first=%d second=%d late=%d calls=%d", first.Code, second.Code, third.Code, calls.Load())
	}
}

func TestFederationShardURLRotation(t *testing.T) {
	w, _, root, _ := setupFederationPanel(t)
	mux := federationTestMux(t, newFederationHub(w, true))
	s := fedAddPeer(t, mux, root, "west", "https://peer.example.org", fedTestToken)
	path := fmt.Sprintf("/shards/%d", s.ID)
	fedCall(t, mux, root, "PUT", path, `{"base_url":"https://peer.example.org/"}`, 200)
	fedCall(t, mux, root, "PUT", path, `{"base_url":"https://new.example.org","api_token":" "}`, 400)
	fedCall(t, mux, root, "PUT", path, `{"base_url":"https://new.example.org","api_token":"replacement-token"}`, 200)
	got, err := w.p.DB.GetFederationShard(t.Context(), s.ID, w.p.relaySecret())
	if err != nil || got.BaseURL != "https://new.example.org" || got.APIToken != "replacement-token" {
		t.Fatal("URL rotation failed", err)
	}
}

func TestFederationPeerRejections(t *testing.T) {
	w, _, root, _ := setupFederationPanel(t)
	h := newFederationHub(w, true)
	mux := federationTestMux(t, h)
	var probes atomic.Int32
	peer := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/status":
			if probes.Add(1) > 1 {
				http.Error(rw, fedTestToken, 403)
				return
			}
			fmt.Fprint(rw, `{"version":"v2","clients":99,"active_clients":90}`)
		case "/api/v1/commercial/clients/provision":
			http.Error(rw, fedTestToken, 403)
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
		}
	}))
	defer peer.Close()
	s := fedAddPeer(t, mux, root, "west", peer.URL, fedTestToken)
	rec := federationRequest(mux, root, "POST", "/clients/provision", `{"external_id":"blocked","name":"Alice","days":30}`, "one")
	if rec.Code != 403 || strings.Contains(rec.Body.String(), fedTestToken) {
		t.Errorf("unexpected rejection %d %s", rec.Code, rec.Body)
	}
	if _, err := w.p.DB.GetFederationClientByExternalID(t.Context(), "blocked"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("rejection left a reservation: %v", err)
	}
	for range 4 {
		raw := fedCall(t, mux, root, "POST", fmt.Sprintf("/shards/%d/test", s.ID), "", 200)
		if strings.Contains(raw, `"circuit_open":true`) {
			t.Error("policy rejection opened circuit")
		}
	}
	if probes.Load() != 5 {
		t.Errorf("policy rejections blocked further requests (%d probes)", probes.Load())
	}
}

func TestFederationPeerIdentityAndMissingDelete(t *testing.T) {
	w, _, root, _ := setupFederationPanel(t)
	mux := federationTestMux(t, newFederationHub(w, true))
	peer := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "GET /api/v1/commercial/clients/42/usage":
			fmt.Fprint(rw, `{"id":43,"client_id":42,"name":"wrong-client"}`)
		case "POST /api/v1/commercial/clients/42/renew":
			fmt.Fprint(rw, `{"client_id":43,"status":"disabled"}`)
		case "DELETE /api/v1/clients/42":
			http.Error(rw, fedTestToken, 404)
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
		}
	}))
	defer peer.Close()
	s := fedAddPeer(t, mux, root, "west", peer.URL, fedTestToken)
	c := store.FederationClient{ExternalID: "sub", ShardID: s.ID, RemoteClientID: 42, Status: "active"}
	if err := w.p.DB.UpsertFederationClient(t.Context(), &c); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ method, path, body string }{
		{"GET", "/clients/sub/usage", ""},
		{"POST", "/clients/sub/renew", `{"add_days":1}`},
	} {
		rec := federationRequest(mux, root, tc.method, tc.path, tc.body, "renew-key")
		if rec.Code != 502 || strings.Contains(rec.Body.String(), "wrong-client") {
			t.Errorf("%s accepted another client's response: %d %s", tc.path, rec.Code, rec.Body)
		}
	}
	if got, err := w.p.DB.GetFederationClientByExternalID(t.Context(), "sub"); err != nil || got.Status != "active" {
		t.Error("invalid renewal changed local status", err)
	}
	fedCall(t, mux, root, "DELETE", "/clients/sub", "", 200)
	fedCall(t, mux, root, "GET", "/clients/sub/usage", "", 404)
}

func TestFederationRenewOrderID(t *testing.T) {
	w, _, root, _ := setupFederationPanel(t)
	mux := federationTestMux(t, newFederationHub(w, true))
	var calls atomic.Int32
	peer := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Header.Get("Idempotency-Key") != "billing-1" {
			t.Error("missing renewal order key")
		}
		fmt.Fprint(rw, `{"client_id":42,"status":"active"}`)
	}))
	defer peer.Close()
	s := fedAddPeer(t, mux, root, "west", peer.URL, fedTestToken)
	for i, external := range []string{"sub", "other"} {
		c := store.FederationClient{ExternalID: external, ShardID: s.ID, RemoteClientID: 42 + int64(i), Status: "active"}
		if err := w.p.DB.UpsertFederationClient(t.Context(), &c); err != nil {
			t.Fatal(err)
		}
	}
	const body = `{"order_id":"billing-1","add_days":30}`
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			if rec := federationRequest(mux, root, "POST", "/clients/sub/renew", body, ""); rec.Code != 200 {
				t.Errorf("renewal returned %d %s", rec.Code, rec.Body)
			}
		})
	}
	wg.Wait()
	fedCall(t, mux, root, "POST", "/clients/other/renew", body, 409)
	if calls.Load() != 1 {
		t.Errorf("renewal reached peer %d times", calls.Load())
	}
}
