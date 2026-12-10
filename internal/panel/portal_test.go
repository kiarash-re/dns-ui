package panel

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

func newPortalTestWeb(t *testing.T) (*webServer, *store.Client, *store.Client) {
	t.Helper()
	p, err := Open(t.TempDir())
	if err != nil {
		t.Fatalf("Open: %v", err)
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

	// 6. Bob trying to claim Alice's IP -> 409 Conflict
	if r := postPortal("/api/register", "203.0.113.11:5000", c2.AuthKey, true); r.Code != http.StatusConflict {
		t.Fatalf("expected 409 conflict for duplicate IP, got %d: %s", r.Code, r.Body.String())
	}

	// 7. Status response does not expose Alice's static IPs or auth key
	r = postPortal("/api/status", "203.0.113.11:5000", c1.AuthKey, true)
	if r.Code != 200 {
		t.Fatalf("status failed: %d", r.Code)
	}
	if strings.Contains(r.Body.String(), "198.51.100.1") || strings.Contains(r.Body.String(), c1.AuthKey) {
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
	if wins.Load() != 1 || conflicts.Load() != 5 {
		t.Fatalf("expected 1 winner and 5 conflicts, got wins=%d conflicts=%d", wins.Load(), conflicts.Load())
	}
}
