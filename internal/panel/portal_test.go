package panel

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/logs"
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
	if st.DNSServers[2].Label != "DNS Server #3" || st.DNSServers[2].IP != "198.51.100.30" {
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

func containsHint(hints []string, want string) bool {
	for _, h := range hints {
		if h == want {
			return true
		}
	}
	return false
}

// memPortalStore is an in-memory portalStore for deterministic, DB-free unit tests
// (mirrors memPacketwayPublicStore in packetway_public_test.go).
type memPortalStore struct {
	mu           sync.Mutex
	gen          config.General
	dns          config.DNS
	clients      map[string]*store.Client
	nodes        []*store.Node
	pubSettings  store.PacketwayPublicSettings
	reports      []store.PacketwayPublicReport
	reportsByKey map[string]int
	audits       []store.AuditEntry
	nextNodeID   int64
	nextRepID    int64
	reportErr    error
}

func newMemPortalStore() *memPortalStore {
	return &memPortalStore{
		gen: config.General{
			Whitelist:    true,
			ClientPortal: true,
			PortalPath:   "/connect",
			Port:         2053,
		},
		dns: config.DNS{
			PanelDNS: true,
			Listeners: []config.Listener{
				{Proto: "doh", Port: 0, Path: "/dns-query", Enabled: false},
				{Proto: "dot", Port: 853, Enabled: false},
			},
		},
		clients:      make(map[string]*store.Client),
		pubSettings:  store.DefaultPacketwayPublicSettings(),
		reportsByKey: make(map[string]int),
		nextNodeID:   1,
		nextRepID:    1,
	}
}

func (m *memPortalStore) LoadGeneral() config.General {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.gen
}

func (m *memPortalStore) LoadDNS() config.DNS {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := m.dns
	cp.Listeners = append([]config.Listener(nil), m.dns.Listeners...)
	return cp
}

func (m *memPortalStore) ClientByAuthKey(key string) (*store.Client, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.clients[key]
	if !ok {
		return nil, errors.New("not found")
	}
	cp := *c
	cp.IPs = append([]string(nil), c.IPs...)
	return &cp, nil
}

func (m *memPortalStore) Nodes() ([]*store.Node, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]*store.Node, len(m.nodes))
	for i, n := range m.nodes {
		cp := *n
		cp.Pool = append([]string(nil), n.Pool...)
		out[i] = &cp
	}
	return out, nil
}

func (m *memPortalStore) GetPacketwayPublicSettings(_ context.Context) (store.PacketwayPublicSettings, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.pubSettings, nil
}

func (m *memPortalStore) SubmitPacketwayReport(_ context.Context, in store.PacketwayReportSubmission, now time.Time) (store.PacketwayPublicReport, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.reportErr != nil {
		return store.PacketwayPublicReport{}, false, m.reportErr
	}
	if idx, ok := m.reportsByKey[in.DedupKey]; ok && m.reports[idx].ExpiresAt.After(now) {
		r := &m.reports[idx]
		r.ReportCount++
		r.LastReportedAt = now.UTC()
		r.UpdatedAt = now.UTC()
		return *r, true, nil
	}
	rep := store.PacketwayPublicReport{
		ID:             m.nextRepID,
		Receipt:        in.Receipt,
		DedupKey:       in.DedupKey,
		ServiceID:      in.ServiceID,
		Hostname:       in.Hostname,
		Symptom:        in.Symptom,
		OccurredAt:     in.OccurredAt,
		BucketStart:    in.BucketStart,
		ISP:            in.ISP,
		DeviceClass:    in.DeviceClass,
		Notes:          in.Notes,
		Status:         "new",
		ReportCount:    1,
		CreatedAt:      now.UTC(),
		UpdatedAt:      now.UTC(),
		LastReportedAt: now.UTC(),
		ExpiresAt:      in.ExpiresAt.UTC(),
	}
	m.nextRepID++
	m.reportsByKey[in.DedupKey] = len(m.reports)
	m.reports = append(m.reports, rep)
	return rep, false, nil
}

func (m *memPortalStore) Audit(e store.AuditEntry) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.audits = append(m.audits, e)
}

func (m *memPortalStore) saveNode(n *store.Node) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if n.ID == 0 {
		n.ID = m.nextNodeID
		m.nextNodeID++
	}
	cp := *n
	m.nodes = append(m.nodes, &cp)
}

func (m *memPortalStore) saveClient(c *store.Client) {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := *c
	cp.IPs = append([]string(nil), c.IPs...)
	m.clients[c.AuthKey] = &cp
}

func newPortalUnitHarness(t *testing.T) (*webServer, *memPortalStore, http.Handler, *store.Client, *store.Client) {
	t.Helper()
	ms := newMemPortalStore()
	c1 := &store.Client{ID: 1, Name: "Alice", Enabled: true, IPs: []string{"198.51.100.1"}, AllGroups: true, Reset: "month", AuthKey: "alice-key-1234567890"}
	c2 := &store.Client{ID: 2, Name: "Bob", Enabled: true, IPs: []string{"198.51.100.2"}, AllGroups: true, Reset: "month", AuthKey: "bob-key-1234567890"}
	ms.saveClient(c1)
	ms.saveClient(c2)
	p := &Panel{Logs: logs.New(nil, 4096, nil)}
	w := newWebServer(p)
	h := w.portalHandlerWithStore("/connect", ms)
	return w, ms, h, c1, c2
}

func TestPortalCheckEndpoint(t *testing.T) {
	type checkResp struct {
		Status        string   `json:"status"`
		IPMatched     bool     `json:"ip_matched"`
		DNSActive     bool     `json:"dns_active"`
		EdgeActive    bool     `json:"edge_active"`
		ResolverLabel string   `json:"resolver_label"`
		EdgeLabel     string   `json:"edge_label"`
		LastQueryAt   int64    `json:"last_query_at"`
		LastConnAt    int64    `json:"last_conn_at"`
		CheckedAt     int64    `json:"checked_at"`
		Hints         []string `json:"hints"`
	}

	postCheck := func(h http.Handler, remoteAddr, key string, withHeader bool) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/check", strings.NewReader(`{"key":"`+key+`"}`))
		req.RemoteAddr = remoteAddr
		if withHeader {
			req.Header.Set("X-DNS-UI", "1")
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	t.Run("missing header and auth", func(t *testing.T) {
		_, _, h, c1, _ := newPortalUnitHarness(t)
		if rec := postCheck(h, "198.51.100.1:5000", c1.AuthKey, false); rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 without X-DNS-UI, got %d: %s", rec.Code, rec.Body.String())
		}
		if rec := postCheck(h, "198.51.100.1:5000", "wrong-key", true); rec.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 for wrong key, got %d: %s", rec.Code, rec.Body.String())
		}
	})

	t.Run("not_detected partial connected and stale queries", func(t *testing.T) {
		w, ms, h, c1, _ := newPortalUnitHarness(t)

		local := &store.Node{
			Name: "This server", Local: true, Enabled: true, Joined: true,
			Addr: "198.51.100.10", MgmtAddr: "10.200.0.1", L7: true, L4: true, Pool: []string{"10.66.0.1"},
		}
		ms.saveNode(local)
		edge := &store.Node{
			Name: "Frankfurt Edge", Enabled: true, Joined: true, DNS: true, L7: true,
			Addr: "198.51.100.20", Addr6: "2001:db8::20", MgmtAddr: "10.200.0.2", Pool: []string{"10.66.0.2"},
		}
		ms.saveNode(edge)

		// 1. Unregistered IP and no queries -> not_detected
		rec := postCheck(h, "203.0.113.50:5000", c1.AuthKey, true)
		if rec.Code != http.StatusOK {
			t.Fatalf("check failed: %d %s", rec.Code, rec.Body.String())
		}
		var got checkResp
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if got.Status != "not_detected" || got.IPMatched || got.DNSActive || got.EdgeActive || got.CheckedAt <= 0 {
			t.Fatalf("unexpected not_detected response: %+v", got)
		}
		if !containsHint(got.Hints, "ip_not_registered") || !containsHint(got.Hints, "no_recent_dns_queries") {
			t.Fatalf("expected ip_not_registered + no_recent_dns_queries hints, got %v", got.Hints)
		}

		// 2. Stale query (>10 min old) and REFUSED (rcode=5) query must not count as active; matched IP without recent DNS -> partial
		staleTS := time.Now().Add(-15 * time.Minute).UnixMilli()
		w.p.Logs.AddQuery(logs.Query{TS: staleTS, Client: "198.51.100.1", Name: "stale.example.com", Rcode: 0, Proto: "udp"})
		w.p.Logs.AddQuery(logs.Query{TS: time.Now().Add(-5 * time.Second).UnixMilli(), Client: "198.51.100.1", Name: "refused.example.com", Rcode: 5, Proto: "udp"})

		rec = postCheck(h, "198.51.100.1:5000", c1.AuthKey, true)
		if rec.Code != http.StatusOK {
			t.Fatalf("check failed: %d %s", rec.Code, rec.Body.String())
		}
		got = checkResp{}
		_ = json.Unmarshal(rec.Body.Bytes(), &got)
		if got.Status != "partial" || !got.IPMatched || got.DNSActive {
			t.Fatalf("expected partial (ip_matched, !dns_active), got %+v", got)
		}
		if !containsHint(got.Hints, "no_recent_dns_queries") {
			t.Fatalf("expected no_recent_dns_queries hint, got %v", got.Hints)
		}

		// 3. Recent DNS query from c1's registered IP while calling from unregistered IP -> partial
		recentQ := time.Now().Add(-30 * time.Second).UnixMilli()
		w.p.Logs.AddQuery(logs.Query{TS: recentQ, Client: "198.51.100.1", Name: "secret-domain.example.com", Rcode: 0, Proto: "udp"})

		rec = postCheck(h, "203.0.113.50:5000", c1.AuthKey, true)
		got = checkResp{}
		_ = json.Unmarshal(rec.Body.Bytes(), &got)
		if got.Status != "partial" || got.IPMatched || !got.DNSActive || got.LastQueryAt != recentQ {
			t.Fatalf("expected partial (!ip_matched, dns_active), got %+v", got)
		}
		if !containsHint(got.Hints, "ip_not_registered") {
			t.Fatalf("expected ip_not_registered hint, got %v", got.Hints)
		}

		// 4. Matched IP + recent DNS query (no proxied conn yet) -> connected + dns_active_no_proxied_traffic
		rec = postCheck(h, "198.51.100.1:5000", c1.AuthKey, true)
		got = checkResp{}
		_ = json.Unmarshal(rec.Body.Bytes(), &got)
		if got.Status != "connected" || !got.IPMatched || !got.DNSActive || got.EdgeActive {
			t.Fatalf("expected connected without edge, got %+v", got)
		}
		if got.ResolverLabel != "Primary DNS" {
			t.Fatalf("expected Primary DNS resolver_label, got %q", got.ResolverLabel)
		}
		if !containsHint(got.Hints, "dns_active_no_proxied_traffic") {
			t.Fatalf("expected dns_active_no_proxied_traffic hint, got %v", got.Hints)
		}

		// 5. Add recent L7 proxied connection for c1 on edge node -> connected + edge_active + all_good
		recentC := time.Now().Add(-10 * time.Second).UnixMilli()
		w.p.Logs.AddConn(logs.Conn{
			TS: recentC, Layer: logs.L7, Client: "198.51.100.1", ClientID: c1.ID,
			Dest: "private-dest.example.com", NodeID: edge.ID, Result: "closed",
		})
		rec = postCheck(h, "198.51.100.1:5000", c1.AuthKey, true)
		got = checkResp{}
		_ = json.Unmarshal(rec.Body.Bytes(), &got)
		if got.Status != "connected" || !got.IPMatched || !got.DNSActive || !got.EdgeActive {
			t.Fatalf("expected full connected state, got %+v", got)
		}
		if got.EdgeLabel != "Edge Server" || got.LastConnAt != recentC {
			t.Fatalf("expected Edge Server label and last_conn_at=%d, got %+v", recentC, got)
		}
		if strings.Contains(rec.Body.String(), "Frankfurt Edge") {
			t.Fatalf("portal check leaked raw node name Frankfurt Edge: %s", rec.Body.String())
		}
		if !containsHint(got.Hints, "all_good") {
			t.Fatalf("expected all_good hint, got %v", got.Hints)
		}

		// 6. Zero internal IP / topology / secret leakage check
		body := rec.Body.String()
		for _, forbidden := range []string{
			"198.51.100.10", "198.51.100.20", "2001:db8::20", "10.200.0.1", "10.200.0.2",
			"10.66.0.1", "10.66.0.2", "secret-domain.example.com", "private-dest.example.com",
			c1.AuthKey, `"node_id"`, `"resolver_id"`, `"edge_id"`, `"client_id"`,
		} {
			if strings.Contains(body, forbidden) {
				t.Fatalf("portal check leaked %q in response: %s", forbidden, body)
			}
		}
	})

	t.Run("cross-client isolation and safe labels", func(t *testing.T) {
		w, ms, h, c1, c2 := newPortalUnitHarness(t)

		// Node whose name contains an IP must NEVER leak that IP in resolver_label / edge_label.
		ipNamedNode := &store.Node{
			Name: "edge-10.99.88.77", Enabled: true, Joined: true, DNS: true, L7: true,
			Addr: "198.51.100.30",
		}
		ms.saveNode(ipNamedNode)

		nowMS := time.Now().UnixMilli()
		// Client B (198.51.100.2) has active DNS + Edge connections.
		w.p.Logs.AddQuery(logs.Query{TS: nowMS, ResolverID: ipNamedNode.ID, Client: "198.51.100.2", Name: "bob.example.com", Rcode: 0, Proto: "udp"})
		w.p.Logs.AddConn(logs.Conn{TS: nowMS, Layer: logs.L7, Client: "198.51.100.2", ClientID: c2.ID, NodeID: ipNamedNode.ID, Result: "open"})
		// Even a conn with Client A's IP string but Client B's ClientID must NEVER match Client A.
		w.p.Logs.AddConn(logs.Conn{TS: nowMS, Layer: logs.L7, Client: "198.51.100.1", ClientID: c2.ID, NodeID: ipNamedNode.ID, Result: "open"})

		// Client A checking from its own IP must NOT see Client B's DNS or Edge activity.
		recA := postCheck(h, "198.51.100.1:5000", c1.AuthKey, true)
		var gotA checkResp
		_ = json.Unmarshal(recA.Body.Bytes(), &gotA)
		if gotA.DNSActive || gotA.EdgeActive || gotA.Status == "connected" {
			t.Fatalf("cross-client leak for A from own IP: %+v", gotA)
		}

		// Client A checking from Client B's IP must STILL NOT see Client B's DNS or Edge activity.
		recA2 := postCheck(h, "198.51.100.2:5000", c1.AuthKey, true)
		var gotA2 checkResp
		_ = json.Unmarshal(recA2.Body.Bytes(), &gotA2)
		if gotA2.Status != "not_detected" || gotA2.IPMatched || gotA2.DNSActive || gotA2.EdgeActive {
			t.Fatalf("cross-client leak for A from B's IP: %+v", gotA2)
		}

		// Client B sees its own connection, and IP-named node is sanitized to generic fallback label.
		recB := postCheck(h, "198.51.100.2:5000", c2.AuthKey, true)
		var gotB checkResp
		_ = json.Unmarshal(recB.Body.Bytes(), &gotB)
		if gotB.Status != "connected" || !gotB.DNSActive || !gotB.EdgeActive {
			t.Fatalf("expected B connected, got %+v", gotB)
		}
		if strings.Contains(recB.Body.String(), "10.99.88.77") || strings.Contains(recB.Body.String(), "198.51.100.30") {
			t.Fatalf("IP-named node leaked IP in labels: %s", recB.Body.String())
		}
		if gotB.ResolverLabel == "" || gotB.EdgeLabel == "" {
			t.Fatalf("expected non-empty fallback labels, got %+v", gotB)
		}
	})

	t.Run("disabled expired and quota hints", func(t *testing.T) {
		w, ms, h, c1, _ := newPortalUnitHarness(t)
		w.p.Logs.AddQuery(logs.Query{TS: time.Now().UnixMilli(), Client: "198.51.100.1", Name: "example.com", Rcode: 0})

		// Disabled account -> not_detected + account_disabled
		c1.Enabled = false
		ms.saveClient(c1)
		rec := postCheck(h, "198.51.100.1:5000", c1.AuthKey, true)
		var got checkResp
		_ = json.Unmarshal(rec.Body.Bytes(), &got)
		if rec.Code != http.StatusOK || got.Status != "not_detected" || !containsHint(got.Hints, "account_disabled") {
			t.Fatalf("expected not_detected + account_disabled, got %d %+v", rec.Code, got)
		}

		// Expired account -> not_detected + account_expired
		c1.Enabled = true
		c1.Expires = "2020-01-01"
		ms.saveClient(c1)
		rec = postCheck(h, "198.51.100.1:5000", c1.AuthKey, true)
		got = checkResp{}
		_ = json.Unmarshal(rec.Body.Bytes(), &got)
		if rec.Code != http.StatusOK || got.Status != "not_detected" || !containsHint(got.Hints, "account_expired") {
			t.Fatalf("expected not_detected + account_expired, got %d %+v", rec.Code, got)
		}

		// Quota exceeded -> not_detected + quota_exceeded
		c1.Expires = "2099-12-31"
		c1.LimitGB = 1
		c1.SpeedMbps = 0
		c1.UsedBytes = 2_000_000_000
		ms.saveClient(c1)
		rec = postCheck(h, "198.51.100.1:5000", c1.AuthKey, true)
		got = checkResp{}
		_ = json.Unmarshal(rec.Body.Bytes(), &got)
		if rec.Code != http.StatusOK || got.Status != "not_detected" || !containsHint(got.Hints, "quota_exceeded") {
			t.Fatalf("expected not_detected + quota_exceeded, got %d %+v", rec.Code, got)
		}
	})

	t.Run("per-client check rate limit", func(t *testing.T) {
		_, _, h, c1, c2 := newPortalUnitHarness(t)

		rateLimited := false
		for i := 0; i < 20; i++ {
			rec := postCheck(h, "198.51.100.1:5000", c1.AuthKey, true)
			if rec.Code == http.StatusTooManyRequests {
				rateLimited = true
				break
			}
			if rec.Code != http.StatusOK {
				t.Fatalf("unexpected status on check #%d: %d %s", i+1, rec.Code, rec.Body.String())
			}
		}
		if !rateLimited {
			t.Fatal("expected per-client rate limit (429) after repeated /api/check requests")
		}
		// Client B is not blocked by Client A's rate limit.
		if rec := postCheck(h, "198.51.100.2:5000", c2.AuthKey, true); rec.Code != http.StatusOK {
			t.Fatalf("expected client B unaffected by client A rate limit, got %d", rec.Code)
		}
	})
}

func TestPortalMobileConfigXMLSafetyAndValidation(t *testing.T) {
	_, ms, h, c1, _ := newPortalUnitHarness(t)

	// Give client a name containing all XML special characters: < > & " '
	c1.Name = `Alice & <Bob> "Dev's" Phone`
	c1.LimitGB = 50
	c1.UsedBytes = 1_200_000_000
	c1.Expires = "2099-12-31"
	c1.SpeedMbps = 100
	ms.saveClient(c1)

	ms.saveNode(&store.Node{
		Name: "This server", Local: true, Enabled: true, Joined: true, Addr: "198.51.100.10",
	})
	ms.mu.Lock()
	ms.gen.Domain = "dns.example.com"
	ms.gen.Port = 443
	ms.dns.Listeners[0].Enabled = true
	ms.dns.Listeners[0].Port = 443
	ms.dns.Listeners[0].Path = "/dns-query"
	ms.dns.Listeners[1].Enabled = true
	ms.mu.Unlock()

	// 1. portalStatus returns all structured setup fields cleanly.
	stReq := httptest.NewRequest(http.MethodPost, "/api/status", strings.NewReader(`{"key":"`+c1.AuthKey+`"}`))
	stReq.RemoteAddr = "198.51.100.1:5000"
	stReq.Header.Set("X-DNS-UI", "1")
	stRec := httptest.NewRecorder()
	h.ServeHTTP(stRec, stReq)
	if stRec.Code != http.StatusOK {
		t.Fatalf("status failed: %d %s", stRec.Code, stRec.Body.String())
	}
	var st map[string]any
	if err := json.Unmarshal(stRec.Body.Bytes(), &st); err != nil {
		t.Fatalf("unmarshal status: %v", err)
	}
	for _, field := range []string{
		"dns_servers", "doh_base", "dot_domain", "doh_enabled", "dot_enabled",
		"mobileconfig_available", "used_bytes", "limit_gb", "remaining_bytes",
		"expires", "reset", "speed_mbps", "max_devices", "active_devices",
	} {
		if _, ok := st[field]; !ok {
			t.Fatalf("portalStatus missing required field %q: %+v", field, st)
		}
	}
	if st["mobileconfig_available"] != true || st["doh_base"] != "https://dns.example.com/dns-query" || st["dot_domain"] != "dns.example.com" {
		t.Fatalf("unexpected setup fields: %+v", st)
	}

	// 2. .mobileconfig escapes XML special chars (<>&"') and parses cleanly as valid XML.
	req := httptest.NewRequest(http.MethodGet, "/api/profile.mobileconfig?key="+c1.AuthKey, nil)
	req.RemoteAddr = "203.0.113.55:5000"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("mobileconfig failed: %d %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if strings.Contains(body, "<Bob>") || strings.Contains(body, `Alice & <Bob>`) {
		t.Fatalf("unescaped XML characters in mobileconfig:\n%s", body)
	}
	var parsed any
	if err := xml.Unmarshal([]byte(body), &parsed); err != nil {
		t.Fatalf("xml.Unmarshal failed: %v\n%s", err, body)
	}
	dec := xml.NewDecoder(strings.NewReader(body))
	var foundDisplayName bool
	for {
		tok, err := dec.Token()
		if err != nil {
			if err.Error() == "EOF" {
				break
			}
			t.Fatalf("invalid XML token: %v\n%s", err, body)
		}
		if cd, ok := tok.(xml.CharData); ok {
			if string(cd) == "DNS-UI ("+c1.Name+")" {
				foundDisplayName = true
			}
		}
	}
	if !foundDisplayName {
		t.Fatalf("decoded XML did not contain expected display name %q:\n%s", "DNS-UI ("+c1.Name+")", body)
	}

	// 3. Invalid hostname must be rejected cleanly with 400 and NEVER leak auth key.
	ms.mu.Lock()
	ms.gen.Domain = "bad host/<script>"
	ms.mu.Unlock()

	stReq2 := httptest.NewRequest(http.MethodPost, "/api/status", strings.NewReader(`{"key":"`+c1.AuthKey+`"}`))
	stReq2.RemoteAddr = "203.0.113.55:5000"
	stReq2.Header.Set("X-DNS-UI", "1")
	stRec2 := httptest.NewRecorder()
	h.ServeHTTP(stRec2, stReq2)
	var st2 map[string]any
	_ = json.Unmarshal(stRec2.Body.Bytes(), &st2)
	if st2["mobileconfig_available"] != false || st2["doh_base"] != "" || st2["dot_domain"] != "" {
		t.Fatalf("expected invalid hostname rejected in portalStatus, got %+v", st2)
	}

	badHostReq := httptest.NewRequest(http.MethodGet, "/api/profile.mobileconfig?key="+c1.AuthKey, nil)
	badHostReq.RemoteAddr = "203.0.113.55:5000"
	badHostRec := httptest.NewRecorder()
	h.ServeHTTP(badHostRec, badHostReq)
	if badHostRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid hostname, got %d: %s", badHostRec.Code, badHostRec.Body.String())
	}
	if strings.Contains(badHostRec.Body.String(), c1.AuthKey) {
		t.Fatalf("error response leaked auth key: %s", badHostRec.Body.String())
	}

	// 4. Invalid key error must not leak the submitted key in response or audit log.
	secretAttempt := "super-secret-invalid-key-999"
	badKeyReq := httptest.NewRequest(http.MethodGet, "/api/profile.mobileconfig?key="+secretAttempt, nil)
	badKeyReq.RemoteAddr = "203.0.113.77:5000"
	badKeyRec := httptest.NewRecorder()
	h.ServeHTTP(badKeyRec, badKeyReq)
	if badKeyRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", badKeyRec.Code)
	}
	if strings.Contains(badKeyRec.Body.String(), secretAttempt) {
		t.Fatalf("401 response leaked attempted key: %s", badKeyRec.Body.String())
	}
	ms.mu.Lock()
	audits := append([]store.AuditEntry(nil), ms.audits...)
	ms.mu.Unlock()
	for _, a := range audits {
		if strings.Contains(a.Details, secretAttempt) || strings.Contains(a.Event, secretAttempt) {
			t.Fatalf("audit log leaked attempted key: %+v", a)
		}
	}

	// 5. Control chars in name are stripped safely and DoT with IP-only host is rejected cleanly.
	c1.Name = "Alice\x00\x07 & <Test>"
	ms.saveClient(c1)
	ms.mu.Lock()
	ms.gen.Domain = "198.51.100.10"
	ms.dns.Listeners[0].Enabled = false
	ms.dns.Listeners[1].Enabled = true
	ms.mu.Unlock()
	dotIPReq := httptest.NewRequest(http.MethodGet, "/api/profile.mobileconfig?key="+c1.AuthKey, nil)
	dotIPReq.RemoteAddr = "203.0.113.55:5000"
	dotIPRec := httptest.NewRecorder()
	h.ServeHTTP(dotIPRec, dotIPReq)
	if dotIPRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for DoT with IP-only host, got %d: %s", dotIPRec.Code, dotIPRec.Body.String())
	}
	ms.mu.Lock()
	ms.gen.Domain = "dns.example.com"
	ms.mu.Unlock()
	dotOKReq := httptest.NewRequest(http.MethodGet, "/api/profile.mobileconfig?key="+c1.AuthKey, nil)
	dotOKReq.RemoteAddr = "203.0.113.55:5000"
	dotOKRec := httptest.NewRecorder()
	h.ServeHTTP(dotOKRec, dotOKReq)
	if dotOKRec.Code != http.StatusOK {
		t.Fatalf("expected 200 for DoT with valid host, got %d: %s", dotOKRec.Code, dotOKRec.Body.String())
	}
	var parsedDot any
	if err := xml.Unmarshal(dotOKRec.Body.Bytes(), &parsedDot); err != nil {
		t.Fatalf("DoT XML unmarshal failed with control chars stripped: %v", err)
	}
}

func TestPortalReportEndpoint(t *testing.T) {
	type reportResp struct {
		Receipt      string `json:"receipt"`
		Status       string `json:"status"`
		Domain       string `json:"domain"`
		Deduplicated bool   `json:"deduplicated"`
	}

	postReport := func(h http.Handler, remoteAddr, body string, withHeader bool) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/report", strings.NewReader(body))
		req.RemoteAddr = remoteAddr
		if withHeader {
			req.Header.Set("X-DNS-UI", "1")
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	t.Run("valid submission URL stripping deduplication and zero side effects", func(t *testing.T) {
		w, ms, h, c1, c2 := newPortalUnitHarness(t)

		// Missing X-DNS-UI -> 403
		rec := postReport(h, "198.51.100.1:5000", fmt.Sprintf(`{"key":%q,"domain":"example.com","symptom":"unreachable"}`, c1.AuthKey), false)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 without header, got %d", rec.Code)
		}

		// Record routing/config versions before submission to assert zero mutation.
		cfgVerBefore := w.p.cfgVer.Load()
		pathVerBefore := w.p.pathVersion.Load()

		// Valid submission with full URL (scheme + uppercase + port + path + query + fragment)
		payload := fmt.Sprintf(`{"key":%q,"domain":"https://Example.COM:8443/watch?v=123#top","symptom":"unreachable","device":"mobile","note":"Page times out on LTE"}`, c1.AuthKey)
		rec = postReport(h, "198.51.100.1:5000", payload, true)
		if rec.Code != http.StatusOK {
			t.Fatalf("report submission failed: %d %s", rec.Code, rec.Body.String())
		}
		var got reportResp
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if !strings.HasPrefix(got.Receipt, "RPT-") || len(got.Receipt) < 12 {
			t.Fatalf("expected opaque RPT-... receipt, got %q", got.Receipt)
		}
		if got.Status != "received" || got.Domain != "example.com" || got.Deduplicated {
			t.Fatalf("unexpected report response: %+v", got)
		}

		// Same client submitting identical domain+symptom within window -> deduplicated=true
		recDup := postReport(h, "198.51.100.1:5000", fmt.Sprintf(`{"key":%q,"domain":"example.com","symptom":"unreachable","device":"mobile"}`, c1.AuthKey), true)
		if recDup.Code != http.StatusOK {
			t.Fatalf("duplicate report failed: %d %s", recDup.Code, recDup.Body.String())
		}
		var gotDup reportResp
		_ = json.Unmarshal(recDup.Body.Bytes(), &gotDup)
		if !gotDup.Deduplicated || gotDup.Status != "received" || gotDup.Domain != "example.com" {
			t.Fatalf("expected deduplicated=true for same client repeat, got %+v", gotDup)
		}

		// Cross-client isolation: Client B reporting the same domain+symptom MUST NOT see Client A's receipt or deduplication.
		recB := postReport(h, "198.51.100.2:5000", fmt.Sprintf(`{"key":%q,"domain":"example.com","symptom":"unreachable","device":"desktop"}`, c2.AuthKey), true)
		if recB.Code != http.StatusOK {
			t.Fatalf("client B report failed: %d %s", recB.Code, recB.Body.String())
		}
		var gotB reportResp
		_ = json.Unmarshal(recB.Body.Bytes(), &gotB)
		if gotB.Deduplicated || gotB.Receipt == got.Receipt || !strings.HasPrefix(gotB.Receipt, "RPT-") {
			t.Fatalf("cross-client leak in report submission: A=%+v B=%+v", got, gotB)
		}

		// Verify stored in B5 private queue and zero routing/config side effects.
		ms.mu.Lock()
		nReports := len(ms.reports)
		ms.mu.Unlock()
		if nReports != 2 {
			t.Fatalf("expected 2 stored reports (one per client), got %d", nReports)
		}
		if w.p.cfgVer.Load() != cfgVerBefore || w.p.pathVersion.Load() != pathVerBefore {
			t.Fatalf("report submission mutated routing/config versions!")
		}
	})

	t.Run("validation rejects credentials attachments private hosts bad symptoms and oversize", func(t *testing.T) {
		_, _, h, c1, _ := newPortalUnitHarness(t)

		cases := []struct {
			name   string
			body   string
			status int
		}{
			{
				name:   "private/local host",
				body:   fmt.Sprintf(`{"key":%q,"domain":"router.local","symptom":"unreachable"}`, c1.AuthKey),
				status: http.StatusBadRequest,
			},
			{
				name:   "ip address host",
				body:   fmt.Sprintf(`{"key":%q,"domain":"192.168.1.1","symptom":"unreachable"}`, c1.AuthKey),
				status: http.StatusBadRequest,
			},
			{
				name:   "invalid symptom",
				body:   fmt.Sprintf(`{"key":%q,"domain":"example.com","symptom":"totally_fake"}`, c1.AuthKey),
				status: http.StatusBadRequest,
			},
			{
				name:   "invalid device",
				body:   fmt.Sprintf(`{"key":%q,"domain":"example.com","symptom":"slow","device":"toaster"}`, c1.AuthKey),
				status: http.StatusBadRequest,
			},
			{
				name:   "credential in note",
				body:   fmt.Sprintf(`{"key":%q,"domain":"example.com","symptom":"slow","note":"Authorization: Bearer secret123"}`, c1.AuthKey),
				status: http.StatusBadRequest,
			},
			{
				name:   "client own auth key in note",
				body:   fmt.Sprintf(`{"key":%q,"domain":"example.com","symptom":"slow","note":"my key is %s"}`, c1.AuthKey, c1.AuthKey),
				status: http.StatusBadRequest,
			},
			{
				name:   "base64 attachment in note",
				body:   fmt.Sprintf(`{"key":%q,"domain":"example.com","symptom":"slow","note":"data:image/png;base64,iVBORw0KGgo="}`, c1.AuthKey),
				status: http.StatusBadRequest,
			},
			{
				name:   "note over 400 chars",
				body:   fmt.Sprintf(`{"key":%q,"domain":"example.com","symptom":"slow","note":%q}`, c1.AuthKey, strings.Repeat("a", 401)),
				status: http.StatusBadRequest,
			},
			{
				name:   "body over 4096 bytes",
				body:   fmt.Sprintf(`{"key":%q,"domain":"example.com","symptom":"slow","note":%q}`, c1.AuthKey, strings.Repeat("x", 4500)),
				status: http.StatusRequestEntityTooLarge,
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				rec := postReport(h, "198.51.100.1:5000", tc.body, true)
				if rec.Code != tc.status {
					t.Fatalf("expected %d, got %d: %s", tc.status, rec.Code, rec.Body.String())
				}
			})
		}
	})

	t.Run("per-client report rate limit", func(t *testing.T) {
		_, _, h, c1, c2 := newPortalUnitHarness(t)

		for i := 1; i <= 5; i++ {
			body := fmt.Sprintf(`{"key":%q,"domain":"site%d.example.com","symptom":"slow","device":"mobile"}`, c1.AuthKey, i)
			rec := postReport(h, "198.51.100.1:5000", body, true)
			if rec.Code != http.StatusOK {
				t.Fatalf("report #%d failed unexpectedly: %d %s", i, rec.Code, rec.Body.String())
			}
		}
		// 6th report within 15 min must be rate limited (429).
		rec6 := postReport(h, "198.51.100.1:5000", fmt.Sprintf(`{"key":%q,"domain":"site6.example.com","symptom":"slow"}`, c1.AuthKey), true)
		if rec6.Code != http.StatusTooManyRequests {
			t.Fatalf("expected 429 on 6th report, got %d: %s", rec6.Code, rec6.Body.String())
		}
		if rec6.Header().Get("Retry-After") == "" {
			t.Fatalf("expected Retry-After header on 429")
		}
		// Client B is completely unaffected by Client A's rate limit.
		recB := postReport(h, "198.51.100.2:5000", fmt.Sprintf(`{"key":%q,"domain":"site1.example.com","symptom":"slow"}`, c2.AuthKey), true)
		if recB.Code != http.StatusOK {
			t.Fatalf("expected client B unaffected by client A rate limit, got %d: %s", recB.Code, recB.Body.String())
		}
	})

	t.Run("multipart rejected and DB unavailable returns clean 503", func(t *testing.T) {
		_, ms, h, c1, _ := newPortalUnitHarness(t)

		mpReq := httptest.NewRequest(http.MethodPost, "/api/report", strings.NewReader(`--boundary`))
		mpReq.RemoteAddr = "198.51.100.1:5000"
		mpReq.Header.Set("X-DNS-UI", "1")
		mpReq.Header.Set("Content-Type", "multipart/form-data; boundary=boundary")
		mpRec := httptest.NewRecorder()
		h.ServeHTTP(mpRec, mpReq)
		if mpRec.Code != http.StatusUnsupportedMediaType {
			t.Fatalf("expected 415 for multipart upload, got %d: %s", mpRec.Code, mpRec.Body.String())
		}

		ms.mu.Lock()
		ms.reportErr = errors.New("connection refused to postgres://internal-secret")
		ms.mu.Unlock()
		rec := postReport(h, "198.51.100.1:5000", fmt.Sprintf(`{"key":%q,"domain":"example.com","symptom":"unreachable"}`, c1.AuthKey), true)
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("expected 503 when DB unavailable, got %d: %s", rec.Code, rec.Body.String())
		}
		if strings.Contains(rec.Body.String(), "internal-secret") || strings.Contains(rec.Body.String(), c1.AuthKey) {
			t.Fatalf("503 response leaked internal error or key: %s", rec.Body.String())
		}
	})
}

func TestPortalPreAuthFailMapBounded(t *testing.T) {
	w, _, h, _, _ := newPortalUnitHarness(t)

	// Flood >10k distinct source IPs with invalid keys against /api/status.
	const totalIPs = 10500
	var got429 int
	for i := 0; i < totalIPs; i++ {
		ip := fmt.Sprintf("198.18.%d.%d:5000", (i/250)+1, (i%250)+1)
		req := httptest.NewRequest(http.MethodPost, "/api/status", strings.NewReader(`{"key":"invalid-key"}`))
		req.RemoteAddr = ip
		req.Header.Set("X-DNS-UI", "1")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code == http.StatusTooManyRequests {
			got429++
		} else if rec.Code != http.StatusUnauthorized {
			t.Fatalf("unexpected status on IP #%d: %d %s", i, rec.Code, rec.Body.String())
		}
	}
	if n := w.failCountLen(); n > maxFailKeys {
		t.Fatalf("w.fails grew beyond cap %d: got %d entries", maxFailKeys, n)
	}
	if got429 == 0 {
		t.Fatalf("expected bounded overflow fallback (429) under %d distinct source IPs, got 0", totalIPs)
	}

	// Verify opportunistic sweep reclaims expired entries once trySpan elapses.
	future := time.Now().Add(trySpan + time.Minute)
	if _, ok := w.tryAt("portal:203.0.113.200", future); !ok {
		t.Fatalf("expected fresh IP to be allowed after expired entries are swept")
	}
	if n := w.failCountLen(); n != 1 {
		t.Fatalf("expected expired entries swept leaving 1 active key, got %d", n)
	}
}

func TestPortalPublicLabelsAndAddressesOnly(t *testing.T) {
	w, ms, h, c1, _ := newPortalUnitHarness(t)

	ms.mu.Lock()
	ms.gen.Domain = "dns.example.com"
	ms.gen.Port = 443
	ms.dns.Listeners[0].Enabled = true
	ms.dns.Listeners[0].Port = 443
	ms.dns.Listeners[0].Path = "/dns-query"
	ms.mu.Unlock()

	localNode := &store.Node{
		Name: "iran-core-local-01.corp", Local: true, Enabled: true, Joined: true,
		Addr: "198.51.100.10", L7: true, L4: true,
	}
	ms.saveNode(localNode)

	privateNodes := []*store.Node{
		{Name: "priv-rfc1918-10.corp", Enabled: true, Joined: true, DNS: true, L7: true, Addr: "10.0.0.5"},
		{Name: "priv-rfc1918-192.corp", Enabled: true, Joined: true, DNS: true, L7: true, Addr: "192.168.1.50"},
		{Name: "priv-loopback.corp", Enabled: true, Joined: true, DNS: true, L7: true, Addr: "127.0.0.1"},
		{Name: "priv-linklocal.corp", Enabled: true, Joined: true, DNS: true, L7: true, Addr: "169.254.1.10"},
	}
	for _, n := range privateNodes {
		ms.saveNode(n)
	}

	edge2 := &store.Node{
		Name: "iran-edge-prod-01.corp", Enabled: true, Joined: true, DNS: true, L7: true,
		Addr: "198.51.100.20",
	}
	ms.saveNode(edge2)
	edge3 := &store.Node{
		Name: "germany-edge-prod-02.corp", Enabled: true, Joined: true, DNS: true, L7: true,
		Addr: "198.51.100.30",
	}
	ms.saveNode(edge3)

	// 1. /api/status must filter out private/loopback/link-local IPs and never leak internal node names.
	stReq := httptest.NewRequest(http.MethodPost, "/api/status", strings.NewReader(`{"key":"`+c1.AuthKey+`"}`))
	stReq.RemoteAddr = "198.51.100.1:5000"
	stReq.Header.Set("X-DNS-UI", "1")
	stRec := httptest.NewRecorder()
	h.ServeHTTP(stRec, stReq)
	if stRec.Code != http.StatusOK {
		t.Fatalf("status failed: %d %s", stRec.Code, stRec.Body.String())
	}
	stBody := stRec.Body.String()
	for _, forbidden := range []string{
		"iran-core-local-01.corp", "iran-edge-prod-01.corp", "germany-edge-prod-02.corp",
		"10.0.0.5", "192.168.1.50", "127.0.0.1", "169.254.1.10",
	} {
		if strings.Contains(stBody, forbidden) {
			t.Fatalf("/api/status leaked %q: %s", forbidden, stBody)
		}
	}
	var st struct {
		DNSServers []portalDNSServer `json:"dns_servers"`
	}
	if err := json.Unmarshal(stRec.Body.Bytes(), &st); err != nil {
		t.Fatalf("unmarshal status: %v", err)
	}
	if len(st.DNSServers) != 3 {
		t.Fatalf("expected 3 public dns_servers, got %+v", st.DNSServers)
	}
	if st.DNSServers[0].Label != "Primary DNS" || st.DNSServers[0].IP != "198.51.100.10" ||
		st.DNSServers[1].Label != "Secondary DNS" || st.DNSServers[1].IP != "198.51.100.20" ||
		st.DNSServers[2].Label != "DNS Server #3" || st.DNSServers[2].IP != "198.51.100.30" {
		t.Fatalf("unexpected public dns_servers: %+v", st.DNSServers)
	}

	// 2. /api/check must never leak internal node hostnames in resolver_label or edge_label.
	nowMS := time.Now().UnixMilli()
	w.p.Logs.AddQuery(logs.Query{TS: nowMS, ResolverID: edge2.ID, Client: "198.51.100.1", Name: "example.com", Rcode: 0, Proto: "udp"})
	w.p.Logs.AddConn(logs.Conn{TS: nowMS, Layer: logs.L7, Client: "198.51.100.1", ClientID: c1.ID, NodeID: edge2.ID, Result: "open"})

	chkReq := httptest.NewRequest(http.MethodPost, "/api/check", strings.NewReader(`{"key":"`+c1.AuthKey+`"}`))
	chkReq.RemoteAddr = "198.51.100.1:5000"
	chkReq.Header.Set("X-DNS-UI", "1")
	chkRec := httptest.NewRecorder()
	h.ServeHTTP(chkRec, chkReq)
	if chkRec.Code != http.StatusOK {
		t.Fatalf("check failed: %d %s", chkRec.Code, chkRec.Body.String())
	}
	chkBody := chkRec.Body.String()
	for _, forbidden := range []string{
		"iran-edge-prod-01.corp", "germany-edge-prod-02.corp", "10.0.0.5", "198.51.100.20",
	} {
		if strings.Contains(chkBody, forbidden) {
			t.Fatalf("/api/check leaked %q: %s", forbidden, chkBody)
		}
	}
	var chk struct {
		ResolverLabel string `json:"resolver_label"`
		EdgeLabel     string `json:"edge_label"`
	}
	_ = json.Unmarshal(chkRec.Body.Bytes(), &chk)
	if chk.ResolverLabel != "Secondary DNS" || chk.EdgeLabel != "Edge Server" {
		t.Fatalf("expected generic public labels (Secondary DNS / Edge Server), got %+v", chk)
	}

	// 3. .mobileconfig ServerAddresses must only include public unicast IPs and never internal hostnames/private IPs.
	mcReq := httptest.NewRequest(http.MethodGet, "/api/profile.mobileconfig?key="+c1.AuthKey, nil)
	mcReq.RemoteAddr = "198.51.100.1:5000"
	mcRec := httptest.NewRecorder()
	h.ServeHTTP(mcRec, mcReq)
	if mcRec.Code != http.StatusOK {
		t.Fatalf("mobileconfig failed: %d %s", mcRec.Code, mcRec.Body.String())
	}
	mcBody := mcRec.Body.String()
	for _, forbidden := range []string{
		"iran-edge-prod-01.corp", "10.0.0.5", "192.168.1.50", "127.0.0.1", "169.254.1.10",
	} {
		if strings.Contains(mcBody, forbidden) {
			t.Fatalf(".mobileconfig leaked %q:\n%s", forbidden, mcBody)
		}
	}
	for _, want := range []string{"198.51.100.10", "198.51.100.20", "198.51.100.30"} {
		if !strings.Contains(mcBody, want) {
			t.Fatalf(".mobileconfig missing public IP %q:\n%s", want, mcBody)
		}
	}
}

func TestPortalStatusPlanNameAndRemainingDays(t *testing.T) {
	_, ms, h, c1, _ := newPortalUnitHarness(t)

	postStatus := func(key string) map[string]any {
		req := httptest.NewRequest(http.MethodPost, "/api/status", strings.NewReader(`{"key":"`+key+`"}`))
		req.RemoteAddr = "198.51.100.1:5000"
		req.Header.Set("X-DNS-UI", "1")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("status failed: %d %s", rec.Code, rec.Body.String())
		}
		var out map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		return out
	}

	nowUTC := time.Now().UTC()
	today := nowUTC.Format(time.DateOnly)
	future30 := nowUTC.AddDate(0, 0, 30).Format(time.DateOnly)
	expired5 := nowUTC.AddDate(0, 0, -5).Format(time.DateOnly)

	t.Run("future expiry with quota", func(t *testing.T) {
		c1.LimitGB = 100
		c1.SpeedMbps = 0
		c1.AllGroups = true
		c1.Groups = nil
		c1.Expires = future30
		ms.saveClient(c1)

		st := postStatus(c1.AuthKey)
		if st["plan_name"] != "100 GB · 30d" {
			t.Fatalf("expected plan_name %q, got %#v", "100 GB · 30d", st["plan_name"])
		}
		if st["remaining_days"] != float64(30) {
			t.Fatalf("expected remaining_days=30, got %#v", st["remaining_days"])
		}
	})

	t.Run("expires today", func(t *testing.T) {
		c1.LimitGB = 50
		c1.SpeedMbps = 100
		c1.AllGroups = true
		c1.Expires = today
		ms.saveClient(c1)

		st := postStatus(c1.AuthKey)
		if st["remaining_days"] != float64(0) {
			t.Fatalf("expected remaining_days=0 for today expiry, got %#v", st["remaining_days"])
		}
		planName, _ := st["plan_name"].(string)
		if !strings.Contains(planName, "50 GB") || !strings.Contains(planName, "100 Mbps") {
			t.Fatalf("expected truthful plan_name with quota and speed, got %q", planName)
		}
	})

	t.Run("expired in past clamps to zero", func(t *testing.T) {
		c1.LimitGB = 20
		c1.SpeedMbps = 0
		c1.AllGroups = false
		c1.Groups = []int64{1, 2}
		c1.Expires = expired5
		ms.saveClient(c1)

		st := postStatus(c1.AuthKey)
		if st["remaining_days"] != float64(0) {
			t.Fatalf("expected remaining_days=0 for expired client, got %#v", st["remaining_days"])
		}
		planName, _ := st["plan_name"].(string)
		if !strings.Contains(planName, "20 GB") || !strings.Contains(planName, "2 groups") {
			t.Fatalf("expected truthful plan_name with quota and group count, got %q", planName)
		}
	})

	t.Run("never expires omits remaining_days", func(t *testing.T) {
		c1.LimitGB = 0
		c1.SpeedMbps = 0
		c1.AllGroups = true
		c1.Groups = nil
		c1.Expires = ""
		ms.saveClient(c1)

		st := postStatus(c1.AuthKey)
		if _, exists := st["remaining_days"]; exists {
			t.Fatalf("expected remaining_days omitted when c.Expires is empty, got %#v", st["remaining_days"])
		}
		if st["plan_name"] != "Unlimited" {
			t.Fatalf("expected plan_name %q, got %#v", "Unlimited", st["plan_name"])
		}
	})
}

func TestPortalReportRejectsCaseInsensitiveAuthKey(t *testing.T) {
	_, ms, h, _, _ := newPortalUnitHarness(t)

	mixed := &store.Client{
		ID:        99,
		Name:      "MixedCaseUser",
		Enabled:   true,
		IPs:       []string{"198.51.100.99"},
		AllGroups: true,
		Reset:     "month",
		AuthKey:   "AbCdEfGh12345678XyZwVuTs",
	}
	ms.saveClient(mixed)

	lowerDotHost := strings.ToLower(mixed.AuthKey) + ".dns.example.com"
	cases := []struct {
		name string
		body string
	}{
		{
			name: "lowercase auth key in DoT hostname",
			body: fmt.Sprintf(`{"key":%q,"domain":%q,"symptom":"dns_error","device":"mobile"}`, mixed.AuthKey, lowerDotHost),
		},
		{
			name: "uppercase auth key in note",
			body: fmt.Sprintf(`{"key":%q,"domain":"example.com","symptom":"slow","device":"mobile","note":"DoT host %s failed"}`, mixed.AuthKey, strings.ToUpper(mixed.AuthKey)),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/api/report", strings.NewReader(tc.body))
			req.RemoteAddr = "198.51.100.99:5000"
			req.Header.Set("X-DNS-UI", "1")
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusBadRequest || !strings.Contains(strings.ToLower(rec.Body.String()), "credential") {
				t.Fatalf("expected 400 rejecting case-insensitive auth key, got %d: %s", rec.Code, rec.Body.String())
			}
		})
	}

	ms.mu.Lock()
	nReports := len(ms.reports)
	ms.mu.Unlock()
	if nReports != 0 {
		t.Fatalf("expected 0 reports persisted when auth key leaked, got %d", nReports)
	}
}
