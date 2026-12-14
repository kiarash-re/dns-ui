package panel

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

func newPortalTestWeb(t *testing.T) (*webServer, *store.Client, *store.Client) {
	t.Helper()
	cfg, cleanup := store.TestDBConfig(t)
	t.Cleanup(cleanup)
	p, err := OpenWithConfig(t.TempDir(), cfg)
	if err != nil {
		t.Fatalf("OpenWithConfig: %v", err)
	}
	t.Cleanup(func() { p.Close() })

	gen := config.LoadGeneral(p.DB)
	gen.Whitelist = true
	gen.ClientPortal = true
	gen.PortalPath = "/connect"
	p.DB.PutJSON(config.KeyGeneral, gen)

	c1 := &store.Client{Name: "Alice", Enabled: true, IPs: []string{"198.51.100.1"}, AllGroups: true, Reset: "month", AuthKey: "alice-key-1234567890"}
	c2 := &store.Client{Name: "Bob", Enabled: true, IPs: []string{"198.51.100.2"}, AllGroups: true, Reset: "month", AuthKey: "bob-key-1234567890"}
	if err := p.DB.SaveClient(c1); err != nil {
		t.Fatal(err)
	}
	if err := p.DB.SaveClient(c2); err != nil {
		t.Fatal(err)
	}
	return newWebServer(p), c1, c2
}

func TestPortalSecurityRegistrationAndPreservesStaticIPs(t *testing.T) {
	w, c1, c2 := newPortalTestWeb(t)
	h := w.portalHandler("/connect")

	postPortal := func(path, remoteAddr, key string, withHeader bool) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{"key":"`+key+`"}`))
		req.RemoteAddr = remoteAddr
		if withHeader {
			req.Header.Set("X-DNS-UI", "1")
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// 1. Manifest & Service Worker
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/manifest.json", nil))
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"display":"standalone"`) {
		t.Fatalf("manifest failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/sw.js", nil))
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "dns-ui-connect") {
		t.Fatalf("sw.js failed: %d", rec.Code)
	}

	// 2. Missing X-DNS-UI header -> 403
	if r := postPortal("/api/register", "203.0.113.10:5000", c1.AuthKey, false); r.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without CSRF header, got %d", r.Code)
	}

	// 3. Loopback IP rejected -> 400
	if r := postPortal("/api/register", "127.0.0.1:5000", c1.AuthKey, true); r.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for loopback IP, got %d: %s", r.Code, r.Body.String())
	}

	// 4. First dynamic registration succeeds & preserves Alice's static IP 198.51.100.1
	r := postPortal("/api/register", "203.0.113.10:5000", c1.AuthKey, true)
	if r.Code != 200 {
		t.Fatalf("register 1 failed: %d %s", r.Code, r.Body.String())
	}
	got, _ := w.p.DB.Client(c1.ID)
	if got.AuthIP != "203.0.113.10" || len(got.IPs) != 2 {
		t.Fatalf("expected static + dynamic IP, got auth_ip=%q ips=%v", got.AuthIP, got.IPs)
	}

	// 5. Second dynamic registration replaces previous auth_ip (203.0.113.10 -> 203.0.113.11) while keeping static IP
	r = postPortal("/api/register", "203.0.113.11:5000", c1.AuthKey, true)
	if r.Code != 200 {
		t.Fatalf("register 2 failed: %d %s", r.Code, r.Body.String())
	}
	got, _ = w.p.DB.Client(c1.ID)
	if got.AuthIP != "203.0.113.11" || len(got.IPs) != 2 || got.IPs[0] != "198.51.100.1" || got.IPs[1] != "203.0.113.11" {
		t.Fatalf("expected static IP preserved and old dynamic IP replaced, got auth_ip=%q ips=%v", got.AuthIP, got.IPs)
	}

	// 6a. Bob trying to claim Alice's STATIC IP -> 409 Conflict
	if r := postPortal("/api/register", "198.51.100.1:5000", c2.AuthKey, true); r.Code != http.StatusConflict {
		t.Fatalf("expected 409 conflict for static IP, got %d: %s", r.Code, r.Body.String())
	}

	// 6b. Bob claiming Alice's DYNAMIC auth_ip -> atomic LWW transfer (200 OK)
	if r := postPortal("/api/register", "203.0.113.11:5000", c2.AuthKey, true); r.Code != http.StatusOK {
		t.Fatalf("expected 200 LWW transfer for dynamic auth_ip, got %d: %s", r.Code, r.Body.String())
	}
	gotAlice, _ := w.p.DB.Client(c1.ID)
	gotBob, _ := w.p.DB.Client(c2.ID)
	if gotAlice.AuthIP != "" || len(gotAlice.IPs) != 1 || gotAlice.IPs[0] != "198.51.100.1" {
		t.Fatalf("expected Alice dynamic IP cleared and static IP preserved, got auth_ip=%q ips=%v", gotAlice.AuthIP, gotAlice.IPs)
	}
	if gotBob.AuthIP != "203.0.113.11" || len(gotBob.IPs) != 2 || gotBob.IPs[0] != "198.51.100.2" || gotBob.IPs[1] != "203.0.113.11" {
		t.Fatalf("expected Bob to receive transferred dynamic IP while keeping static IP, got auth_ip=%q ips=%v", gotBob.AuthIP, gotBob.IPs)
	}

	// 6c. Static CIDR protection -> 409 Conflict
	cCIDR := &store.Client{Name: "CIDROwner", Enabled: true, IPs: []string{"192.0.2.0/24"}, AllGroups: true, Reset: "month", AuthKey: "cidr-key-1234567890"}
	if err := w.p.DB.SaveClient(cCIDR); err != nil {
		t.Fatal(err)
	}
	w.p.clientIPIdx.Upsert(cCIDR)
	if r := postPortal("/api/register", "192.0.2.42:5000", c1.AuthKey, true); r.Code != http.StatusConflict {
		t.Fatalf("expected 409 conflict for static CIDR, got %d: %s", r.Code, r.Body.String())
	}

	// 7. Status response does not expose Bob's static IPs or auth key
	r = postPortal("/api/status", "203.0.113.11:5000", c2.AuthKey, true)
	if r.Code != 200 {
		t.Fatalf("status failed: %d", r.Code)
	}
	if strings.Contains(r.Body.String(), "198.51.100.2") || strings.Contains(r.Body.String(), c2.AuthKey) {
		t.Fatalf("portal status leaked static IP or key: %s", r.Body.String())
	}
	var st map[string]any
	_ = json.Unmarshal(r.Body.Bytes(), &st)
	if st["matched"] != true {
		t.Fatalf("expected matched=true, got %+v", st)
	}
}

func TestPortalConcurrentRegistrationConflict(t *testing.T) {
	w, _, _ := newPortalTestWeb(t)
	h := w.portalHandler("/connect")

	// Create 6 clients all racing to claim the exact same IP concurrently.
	keys := make([]string, 6)
	for i := range keys {
		k := store.RandomAlnum(20)
		keys[i] = k
		c := &store.Client{Name: "Race" + k[:4], Enabled: true, IPs: []string{}, AllGroups: true, Reset: "month", AuthKey: k}
		if err := w.p.DB.SaveClient(c); err != nil {
			t.Fatal(err)
		}
	}

	var wins, conflicts atomic.Int32
	var wg sync.WaitGroup
	for _, k := range keys {
		wg.Add(1)
		go func(key string) {
			defer wg.Done()
			req := httptest.NewRequest(http.MethodPost, "/api/register", strings.NewReader(`{"key":"`+key+`"}`))
			req.RemoteAddr = "203.0.113.99:4444"
			req.Header.Set("X-DNS-UI", "1")
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			switch rec.Code {
			case http.StatusOK:
				wins.Add(1)
			case http.StatusConflict:
				conflicts.Add(1)
			}
		}(k)
	}
	wg.Wait()
	// Under Last-Writer-Wins, all 6 dynamic registrations succeed atomically, and exactly ONE
	// client ends up owning 203.0.113.99 in the database.
	if wins.Load() != 6 || conflicts.Load() != 0 {
		t.Fatalf("expected 6 LWW wins and 0 conflicts, got wins=%d conflicts=%d", wins.Load(), conflicts.Load())
	}
	all, err := w.p.DB.Clients()
	if err != nil {
		t.Fatal(err)
	}
	owners := 0
	for _, cl := range all {
		if cl.AuthIP == "203.0.113.99" {
			owners++
		}
		for _, ip := range cl.IPs {
			if ip == "203.0.113.99" && cl.AuthIP != "203.0.113.99" {
				t.Fatalf("stale dynamic IP left in client %d IPs: %v", cl.ID, cl.IPs)
			}
		}
	}
	if owners != 1 {
		t.Fatalf("expected exactly 1 final owner of 203.0.113.99, got %d", owners)
	}
}

func TestPortalDNSServersAndQuota(t *testing.T) {
	w, c1, c2 := newPortalTestWeb(t)
	h := w.portalHandler("/connect")

	// Seed local node address.
	local := &store.Node{
		Name: "This server", Local: true, Enabled: true, Joined: true,
		Addr: "198.51.100.10", Addr6: "2001:db8::10", L7: true, L4: true, Pool: []string{},
	}
	if err := w.p.DB.SaveNode(local); err != nil {
		t.Fatalf("SaveNode(local): %v", err)
	}

	// Add remote nodes: two active Edge DNS nodes, plus inactive/non-DNS nodes that must be excluded.
	remoteNodes := []*store.Node{
		{Name: "Edge-1", Enabled: true, Joined: true, DNS: true, Addr: "198.51.100.20", Addr6: "2001:db8::20"},
		{Name: "Edge-2", Enabled: true, Joined: true, DNS: true, Addr: "198.51.100.30"},
		{Name: "Proxy-Only", Enabled: true, Joined: true, DNS: false, Addr: "198.51.100.40"},
		{Name: "Unjoined-DNS", Enabled: true, Joined: false, DNS: true, Addr: "198.51.100.50"},
		{Name: "Disabled-DNS", Enabled: false, Joined: true, DNS: true, Addr: "198.51.100.60"},
	}
	for _, n := range remoteNodes {
		if err := w.p.DB.SaveNode(n); err != nil {
			t.Fatalf("SaveNode(%s): %v", n.Name, err)
		}
	}

	// Configure quota, expiry, reset, and speed on c1; leave c2 unlimited.
	c1.LimitGB = 50
	c1.Reset = "month"
	c1.Expires = "2099-12-31"
	c1.SpeedMbps = 100
	if err := w.p.DB.SaveClient(c1); err != nil {
		t.Fatalf("SaveClient(c1): %v", err)
	}
	if err := w.p.DB.AddClientUsage(map[int64]int64{c1.ID: 1_200_000_000}); err != nil {
		t.Fatalf("AddClientUsage: %v", err)
	}

	postPortal := func(path, key string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{"key":"`+key+`"}`))
		req.RemoteAddr = "203.0.113.55:5000"
		req.Header.Set("X-DNS-UI", "1")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	type portalResp struct {
		DNSServer      string            `json:"dns_server"`
		DNSServers     []portalDNSServer `json:"dns_servers"`
		UsedBytes      int64             `json:"used_bytes"`
		LimitGB        float64           `json:"limit_gb"`
		RemainingBytes int64             `json:"remaining_bytes"`
		Expires        string            `json:"expires"`
		Reset          string            `json:"reset"`
		SpeedMbps      float64           `json:"speed_mbps"`
	}

	// 1. Standard mode (PanelDNS=true): panel IP is Primary DNS, Edge-1 is Secondary DNS, Edge-2 is third.
	rec := postPortal("/api/status", c1.AuthKey)
	if rec.Code != http.StatusOK {
		t.Fatalf("status failed: %d %s", rec.Code, rec.Body.String())
	}
	var st portalResp
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
		t.Fatalf("unmarshal status: %v", err)
	}
	if len(st.DNSServers) != 3 {
		t.Fatalf("expected 3 dns_servers, got %+v", st.DNSServers)
	}
	if st.DNSServers[0].Label != "Primary DNS" || st.DNSServers[0].IP != "198.51.100.10" {
		t.Fatalf("unexpected primary dns: %+v", st.DNSServers[0])
	}
	if st.DNSServers[1].Label != "Secondary DNS" || st.DNSServers[1].IP != "198.51.100.20" {
		t.Fatalf("unexpected secondary dns: %+v", st.DNSServers[1])
	}
	if strings.Contains(rec.Body.String(), "2001:db8::") || strings.Contains(rec.Body.String(), `"ip6"`) {
		t.Fatalf("expected IPv4-only portal DNS servers (no IPv6), got %s", rec.Body.String())
	}
	if st.DNSServers[2].Label != "Edge-2" || st.DNSServers[2].IP != "198.51.100.30" {
		t.Fatalf("unexpected third dns: %+v", st.DNSServers[2])
	}
	if st.UsedBytes != 1_200_000_000 || st.LimitGB != 50 || st.RemainingBytes != 48_800_000_000 {
		t.Fatalf("unexpected quota: used=%d limit=%v remaining=%d", st.UsedBytes, st.LimitGB, st.RemainingBytes)
	}
	if st.Expires != "2099-12-31" || st.Reset != "month" || st.SpeedMbps != 100 {
		t.Fatalf("unexpected account fields: expires=%q reset=%q speed=%v", st.Expires, st.Reset, st.SpeedMbps)
	}

	// 2. Register endpoint also returns dns_servers and quota/expiry fields.
	rec = postPortal("/api/register", c1.AuthKey)
	if rec.Code != http.StatusOK {
		t.Fatalf("register failed: %d %s", rec.Code, rec.Body.String())
	}
	var reg portalResp
	if err := json.Unmarshal(rec.Body.Bytes(), &reg); err != nil {
		t.Fatalf("unmarshal register: %v", err)
	}
	if len(reg.DNSServers) != 3 || reg.RemainingBytes != 48_800_000_000 || reg.Expires != "2099-12-31" {
		t.Fatalf("unexpected register response: %+v", reg)
	}

	// 3. Panel-Only Mode (PanelDNS=false): excludes panel IP and promotes Edge-1 to Primary DNS.
	dcfg := config.LoadDNS(w.p.DB)
	dcfg.PanelDNS = false
	w.p.DB.PutJSON(config.KeyDNS, dcfg)

	rec = postPortal("/api/status", c1.AuthKey)
	if rec.Code != http.StatusOK {
		t.Fatalf("panel-only status failed: %d %s", rec.Code, rec.Body.String())
	}
	var po portalResp
	if err := json.Unmarshal(rec.Body.Bytes(), &po); err != nil {
		t.Fatalf("unmarshal panel-only: %v", err)
	}
	if len(po.DNSServers) != 2 {
		t.Fatalf("expected 2 dns_servers in Panel-Only Mode, got %+v", po.DNSServers)
	}
	if po.DNSServers[0].Label != "Primary DNS" || po.DNSServers[0].IP != "198.51.100.20" {
		t.Fatalf("expected Edge-1 as Primary DNS in Panel-Only Mode, got %+v", po.DNSServers[0])
	}
	if po.DNSServers[1].Label != "Secondary DNS" || po.DNSServers[1].IP != "198.51.100.30" {
		t.Fatalf("expected Edge-2 as Secondary DNS in Panel-Only Mode, got %+v", po.DNSServers[1])
	}
	if po.DNSServer != "198.51.100.20" {
		t.Fatalf("expected dns_server fallback to match Edge-1, got %q", po.DNSServer)
	}

	// 4. Unlimited client (c2): remaining_bytes is -1 and expires is empty.
	rec = postPortal("/api/status", c2.AuthKey)
	if rec.Code != http.StatusOK {
		t.Fatalf("unlimited status failed: %d %s", rec.Code, rec.Body.String())
	}
	var unlim portalResp
	if err := json.Unmarshal(rec.Body.Bytes(), &unlim); err != nil {
		t.Fatalf("unmarshal unlimited: %v", err)
	}
	if unlim.LimitGB != 0 || unlim.RemainingBytes != -1 || unlim.Expires != "" {
		t.Fatalf("expected unlimited quota fields, got limit=%v rem=%d expires=%q", unlim.LimitGB, unlim.RemainingBytes, unlim.Expires)
	}
}

func TestPortalMobileConfig(t *testing.T) {
	w, c1, _ := newPortalTestWeb(t)
	h := w.portalHandler("/connect")

	gen := config.LoadGeneral(w.p.DB)
	gen.Domain = "dns.example.com"
	gen.Port = 2053
	w.p.DB.PutJSON(config.KeyGeneral, gen)

	local := &store.Node{
		Name: "This server", Local: true, Enabled: true, Joined: true,
		Addr: "198.51.100.10", L7: true, L4: true, Pool: []string{},
	}
	if err := w.p.DB.SaveNode(local); err != nil {
		t.Fatalf("SaveNode: %v", err)
	}

	dcfg := config.LoadDNS(w.p.DB)
	for i := range dcfg.Listeners {
		if dcfg.Listeners[i].Proto == "doh" {
			dcfg.Listeners[i].Enabled = true
			dcfg.Listeners[i].Port = 0
			dcfg.Listeners[i].Path = "/dns-query"
		}
		if dcfg.Listeners[i].Proto == "dot" {
			dcfg.Listeners[i].Enabled = true
		}
	}
	w.p.DB.PutJSON(config.KeyDNS, dcfg)

	// 1. /api/status exposes DoH/DoT metadata without leaking c.AuthKey or static c.IPs.
	stReq := httptest.NewRequest(http.MethodPost, "/api/status", strings.NewReader(`{"key":"`+c1.AuthKey+`"}`))
	stReq.RemoteAddr = "203.0.113.55:5000"
	stReq.Header.Set("X-DNS-UI", "1")
	stRec := httptest.NewRecorder()
	h.ServeHTTP(stRec, stReq)
	if stRec.Code != http.StatusOK {
		t.Fatalf("status failed: %d %s", stRec.Code, stRec.Body.String())
	}
	if strings.Contains(stRec.Body.String(), c1.AuthKey) {
		t.Fatal("status leaked the client auth key")
	}
	for _, ip := range c1.IPs {
		if strings.Contains(stRec.Body.String(), strconv.Quote(ip)) {
			t.Fatal("status leaked a static client IP")
		}
	}
	var st map[string]any
	if err := json.Unmarshal(stRec.Body.Bytes(), &st); err != nil {
		t.Fatalf("unmarshal status: %v", err)
	}
	if st["doh_enabled"] != true || st["doh_base"] != "https://dns.example.com:2053/dns-query" ||
		st["dot_enabled"] != true || st["dot_domain"] != "dns.example.com" ||
		st["mobileconfig_available"] != true || st["max_devices"] != float64(3) {
		t.Fatalf("unexpected status encrypted DNS fields: %+v", st)
	}

	// 2. Invalid key rejected with 401.
	badReq := httptest.NewRequest(http.MethodGet, "/api/profile.mobileconfig?key=wrong-key", nil)
	badReq.RemoteAddr = "203.0.113.56:5000"
	badRec := httptest.NewRecorder()
	h.ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for invalid key, got %d", badRec.Code)
	}

	// 3. GET /api/profile.mobileconfig returns valid Apple XML plist with HTTPS DoH.
	getReq := httptest.NewRequest(http.MethodGet, "/api/profile.mobileconfig?key="+c1.AuthKey, nil)
	getReq.RemoteAddr = "203.0.113.55:5000"
	getRec := httptest.NewRecorder()
	h.ServeHTTP(getRec, getReq)
	if getRec.Code != http.StatusOK {
		t.Fatalf("GET mobileconfig failed: %d %s", getRec.Code, getRec.Body.String())
	}
	if ct := getRec.Header().Get("Content-Type"); ct != "application/x-apple-aspen-config" {
		t.Fatalf("unexpected Content-Type: %q", ct)
	}
	if cd := getRec.Header().Get("Content-Disposition"); !strings.Contains(cd, "dns-ui.mobileconfig") {
		t.Fatalf("unexpected Content-Disposition: %q", cd)
	}
	if cc := getRec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("unexpected Cache-Control: %q", cc)
	}
	body := getRec.Body.String()
	var parsed any
	if err := xml.Unmarshal([]byte(body), &parsed); err != nil {
		t.Fatalf("invalid XML plist: %v\n%s", err, body)
	}
	for _, want := range []string{
		"com.apple.dnsSettings.managed",
		"<string>HTTPS</string>",
		"https://dns.example.com:2053/dns-query/" + c1.AuthKey,
		"198.51.100.10",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("mobileconfig missing %q:\n%s", want, body)
		}
	}

	// 4. POST /api/profile.mobileconfig works too.
	postReq := httptest.NewRequest(http.MethodPost, "/api/profile.mobileconfig", strings.NewReader(`{"key":"`+c1.AuthKey+`"}`))
	postReq.RemoteAddr = "203.0.113.55:5000"
	postRec := httptest.NewRecorder()
	h.ServeHTTP(postRec, postReq)
	if postRec.Code != http.StatusOK {
		t.Fatalf("POST mobileconfig failed: %d %s", postRec.Code, postRec.Body.String())
	}

	// 5. When DoH is disabled and DoT is enabled, profile uses TLS with <lowercase_auth_key>.<domain>.
	for i := range dcfg.Listeners {
		if dcfg.Listeners[i].Proto == "doh" {
			dcfg.Listeners[i].Enabled = false
		}
	}
	w.p.DB.PutJSON(config.KeyDNS, dcfg)
	dotReq := httptest.NewRequest(http.MethodGet, "/api/profile.mobileconfig?key="+c1.AuthKey, nil)
	dotReq.RemoteAddr = "203.0.113.55:5000"
	dotRec := httptest.NewRecorder()
	h.ServeHTTP(dotRec, dotReq)
	if dotRec.Code != http.StatusOK {
		t.Fatalf("DoT mobileconfig failed: %d %s", dotRec.Code, dotRec.Body.String())
	}
	dotBody := dotRec.Body.String()
	if !strings.Contains(dotBody, "<string>TLS</string>") || !strings.Contains(dotBody, strings.ToLower(c1.AuthKey)+".dns.example.com") {
		t.Fatalf("expected DoT TLS profile, got:\n%s", dotBody)
	}
}

func TestPortalDynamicTransferVsStaticOwnership(t *testing.T) {
	w, alice, bob := newPortalTestWeb(t)
	ctx := context.Background()

	// Alice owns 198.51.100.1 statically; add another client owning 192.0.2.0/24 statically.
	cidrOwner := &store.Client{
		Name:      "StaticCIDR",
		Enabled:   true,
		IPs:       []string{"192.0.2.0/24"},
		AllGroups: true,
		Reset:     "month",
		AuthKey:   "static-cidr-key-1234567890",
	}
	if err := w.p.DB.SaveClient(cidrOwner); err != nil {
		t.Fatalf("SaveClient(cidrOwner): %v", err)
	}

	// 1. Even bypassing the in-memory index (e.g. stale cache), DB-level TransferClientAuthIP
	// must refuse to steal a static single IP or an IP inside a static CIDR.
	if _, _, err := w.p.DB.TransferClientAuthIP(ctx, 0, bob.ID, "198.51.100.1"); !errors.Is(err, store.ErrAddressConflict) {
		t.Fatalf("expected ErrAddressConflict transferring Alice's static IP, got %v", err)
	}
	if _, _, err := w.p.DB.TransferClientAuthIP(ctx, 0, bob.ID, "192.0.2.77"); !errors.Is(err, store.ErrAddressConflict) {
		t.Fatalf("expected ErrAddressConflict transferring IP inside static CIDR, got %v", err)
	}

	// Verify static owners were untouched.
	gotAlice, err := w.p.DB.Client(alice.ID)
	if err != nil || len(gotAlice.IPs) != 1 || gotAlice.IPs[0] != "198.51.100.1" {
		t.Fatalf("Alice static IP altered: %+v err=%v", gotAlice, err)
	}
	gotBob, err := w.p.DB.Client(bob.ID)
	if err != nil || gotBob.AuthIP != "" {
		t.Fatalf("Bob should not have acquired static IP: %+v err=%v", gotBob, err)
	}

	// 2. Concurrent race between static IP save (Alice claiming 198.51.100.222 statically)
	// and dynamic transfer (Bob claiming 198.51.100.222 dynamically): at most one wins,
	// the loser gets ErrAddressConflict, and no two clients ever share 198.51.100.222.
	alice.IPs = append(alice.IPs, "198.51.100.222")
	var staticErr, dynErr error
	start := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		<-start
		staticErr = w.p.DB.SaveClient(alice)
	}()
	go func() {
		defer wg.Done()
		<-start
		_, _, dynErr = w.p.DB.TransferClientAuthIP(ctx, 0, bob.ID, "198.51.100.222")
	}()
	close(start)
	wg.Wait()

	// Exactly one must succeed and the other must get ErrAddressConflict.
	staticWon := staticErr == nil && errors.Is(dynErr, store.ErrAddressConflict)
	dynWon := dynErr == nil && errors.Is(staticErr, store.ErrAddressConflict)
	if !staticWon && !dynWon {
		t.Fatalf("expected exactly one winner and one ErrAddressConflict; staticErr=%v dynErr=%v", staticErr, dynErr)
	}

	all, err := w.p.DB.Clients()
	if err != nil {
		t.Fatal(err)
	}
	owners := 0
	for _, cl := range all {
		for _, ip := range cl.IPs {
			if ip == "198.51.100.222" {
				owners++
			}
		}
	}
	if owners != 1 {
		t.Fatalf("expected exactly 1 owner of 198.51.100.222 after race, got %d", owners)
	}
}
