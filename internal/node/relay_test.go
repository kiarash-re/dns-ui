package node

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/dnssrv"
	"github.com/Sir-MmD/dns-ui/internal/engine"
)

func TestNodeMapperRelayMapL4(t *testing.T) {
	var (
		mu       sync.Mutex
		gotPath  string
		gotBody  RelayMapL4Request
		respCode = http.StatusOK
		respBody = `{"ok":true}`
	)
	const key = "test-relay-key"
	var auth RelayAuthorizer
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(r.Body)
		if err != nil || !auth.Authorized(7, key, RelayMapL4Path, r, b, time.Now()) {
			http.Error(w, "relay proof failed", http.StatusForbidden)
			return
		}
		mu.Lock()
		gotPath = r.URL.Path
		_ = json.Unmarshal(b, &gotBody)
		code := respCode
		body := respBody
		mu.Unlock()
		w.WriteHeader(code)
		_, _ = w.Write([]byte(body))
	}))
	defer ts.Close()

	s := &Server{state: State{ID: 7, Name: "edge-7"}}
	s.setRelay(ts.URL, key, "")
	m := nodeMapper{s: s}

	pool := netip.MustParseAddr("198.18.0.10")
	client := netip.MustParseAddr("203.0.113.42")
	if err := m.MapL4(context.Background(), 9, 3, pool, client, "game.example.com"); err != nil {
		t.Fatalf("expected 200 OK relay, got error: %v", err)
	}

	mu.Lock()
	if gotPath != "/api/v1/node/mapl4" {
		t.Fatalf("path = %q, want /api/v1/node/mapl4", gotPath)
	}
	if gotBody.NodeID != 7 || gotBody.TargetNodeID != 9 || gotBody.GroupID != 3 ||
		gotBody.Pool != pool.String() || gotBody.Client != client.String() || gotBody.Name != "game.example.com" {
		t.Fatalf("unexpected relay payload: %+v", gotBody)
	}
	respCode = http.StatusBadGateway
	respBody = `{"error":"target node offline"}`
	mu.Unlock()

	err := m.MapL4(context.Background(), 9, 3, pool, client, "game.example.com")
	if err == nil {
		t.Fatal("expected error on 502 response, got nil")
	}
	if !strings.Contains(err.Error(), "502") || !strings.Contains(err.Error(), "target node offline") {
		t.Fatalf("unexpected 502 error message: %v", err)
	}

	// Missing relay configuration should fail with a descriptive error.
	s.setRelay(ts.URL, "", "")
	if err := m.MapL4(context.Background(), 9, 3, pool, client, "game.example.com"); err == nil {
		t.Fatal("expected error when relay token is empty")
	}
}

func TestRelayAuthorization(t *testing.T) {
	const key = "test-relay-key"
	now := time.Unix(1_800_000_000, 0)
	body := []byte("{\"node_id\":7}")
	req := httptest.NewRequest(http.MethodPost, RelayMapL4Path, nil)
	proof := signRelay(key, req.Method, RelayMapL4Path, body, now)

	var auth RelayAuthorizer
	for _, tc := range []struct {
		name   string
		proof  string
		method string
		action string
		body   []byte
	}{
		{"raw key", key, http.MethodPost, RelayMapL4Path, body},
		{"wrong method", proof, http.MethodGet, RelayMapL4Path, body},
		{"wrong action", proof, http.MethodPost, RelayLearnPath, body},
		{"changed body", proof, http.MethodPost, RelayMapL4Path, []byte("{\"node_id\":8}")},
		{"expired", signRelay(key, http.MethodPost, RelayMapL4Path, body, now.Add(-time.Minute)), http.MethodPost, RelayMapL4Path, body},
		{"early", signRelay(key, http.MethodPost, RelayMapL4Path, body, now.Add(time.Minute)), http.MethodPost, RelayMapL4Path, body},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req.Method = tc.method
			req.Header.Set(RelayAuthorizationHeader, tc.proof)
			if auth.Authorized(7, key, tc.action, req, tc.body, now) {
				t.Fatal("invalid proof accepted")
			}
		})
	}
	req.Method = http.MethodPost
	req.Header.Set(RelayAuthorizationHeader, proof)
	if !auth.Authorized(7, key, RelayMapL4Path, req, body, now) {
		t.Fatal("valid proof rejected")
	}
	if auth.Authorized(7, key, RelayMapL4Path, req, body, now) {
		t.Fatal("replayed proof accepted")
	}
}

func TestRelayHTTPSVerificationAndRedirect(t *testing.T) {
	const key = "test-relay-key"
	var redirected atomic.Bool
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/elsewhere" {
			redirected.Store(true)
			return
		}
		http.Redirect(w, r, "/elsewhere", http.StatusTemporaryRedirect)
	}))
	defer ts.Close()
	s := &Server{}
	s.setRelay(ts.URL, key, "")
	if resp, err := s.relayRequest(context.Background(), RelayLearnPath, RelayLearnRequest{}); err == nil {
		resp.Body.Close()
		t.Fatal("untrusted TLS certificate accepted")
	}

	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ts.Certificate().Raw})
	s.setRelay(ts.URL, key, string(cert))
	resp, err := s.relayRequest(context.Background(), RelayLearnPath, RelayLearnRequest{})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusTemporaryRedirect || redirected.Load() {
		t.Fatalf("relay followed redirect, final status %d", resp.StatusCode)
	}
}

func TestLogBufferRingAndFiltering(t *testing.T) {
	inner := slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelDebug})
	buf := NewLogBuffer(inner, 5)
	logger := slog.New(buf)
	xrayLog := logger.With("comp", "xray")

	// Emit 7 entries into capacity-5 ring so the first 2 are evicted.
	logger.Debug("d0")
	logger.Info("i1")
	xrayLog.Warn("w2", "port", 443)
	logger.Error("e3", "err", "boom")
	logger.Info("i4")
	xrayLog.Info("i5")
	logger.Warn("w6")

	all := buf.Query(100, "", 0)
	if len(all) != 5 {
		t.Fatalf("len(all) = %d, want 5", len(all))
	}
	if !strings.HasPrefix(all[0].Msg, "w2") || all[0].Comp != "xray" || all[0].Level != "warn" {
		t.Fatalf("oldest retained entry mismatch: %+v", all[0])
	}
	if !strings.Contains(all[0].Msg, "port=443") {
		t.Fatalf("expected attrs in msg, got %q", all[0].Msg)
	}
	if all[4].Msg != "w6" {
		t.Fatalf("newest entry = %+v, want w6", all[4])
	}

	// Level filtering
	warns := buf.Query(100, "WARN", 0)
	if len(warns) != 2 || !strings.HasPrefix(warns[0].Msg, "w2") || warns[1].Msg != "w6" {
		t.Fatalf("warn filter mismatch: %+v", warns)
	}
	allExplicit := buf.Query(2, "all", 0)
	if len(allExplicit) != 2 || allExplicit[0].Msg != "i5" || allExplicit[1].Msg != "w6" {
		t.Fatalf("lines=2 limit mismatch: %+v", allExplicit)
	}

	// Since filtering (both Unix seconds and Unix milliseconds)
	futureSec := time.Now().Add(10 * time.Second).Unix()
	if got := buf.Query(100, "", futureSec); len(got) != 0 {
		t.Fatalf("expected 0 entries for future since (seconds), got %d", len(got))
	}
	pastSec := time.Now().Add(-10 * time.Second).Unix()
	if got := buf.Query(100, "", pastSec); len(got) != 5 {
		t.Fatalf("expected 5 entries for past since (seconds), got %d", len(got))
	}
	// Exact millisecond cutoff on the 4th entry
	cutoffMS := all[3].TS
	gotMS := buf.Query(100, "", cutoffMS)
	if len(gotMS) < 2 {
		t.Fatalf("expected at least 2 entries for cutoffMS=%d, got %d", cutoffMS, len(gotMS))
	}
	for _, e := range gotMS {
		if e.TS < cutoffMS {
			t.Fatalf("entry TS %d < cutoff %d", e.TS, cutoffMS)
		}
	}
}

func TestPatchClients(t *testing.T) {
	discard := slog.New(slog.NewTextHandler(io.Discard, nil))
	eng := engine.New(engine.Options{Log: discard})
	defer eng.Close()

	// Seed initial config with whitelist enabled and one client.
	initial := engine.Config{
		Version:   1,
		Whitelist: true,
		Clients: []engine.ClientConf{
			{ID: 1, IPs: []string{"198.51.100.1"}, All: true},
		},
	}
	if err := eng.Apply(initial); err != nil {
		t.Fatalf("eng.Apply: %v", err)
	}

	dnsSrv := dnssrv.New(discard, nil, nil, nil, nil)
	pol := dnssrv.NewPolicy()
	pol.Whitelist = true
	pol.Domain = "dns.example.com"
	pol.AddClient(&dnssrv.ClientRule{ID: 1, All: true}, []string{"198.51.100.1"})
	dnsSrv.SetPolicy(pol)

	s := &Server{
		eng: eng,
		dns: dnsSrv,
		log: discard,
	}

	patch := ClientsPatchRequest{
		Clients: []engine.ClientConf{
			{ID: 2, IPs: []string{"198.51.100.2"}, AuthKey: "tok-2", MaxDevices: 4, All: true},
		},
	}
	body, _ := json.Marshal(patch)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPatch, "/v1/clients", bytes.NewReader(body))
	s.patchClients(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("patchClients status = %d, body = %s", rec.Code, rec.Body.String())
	}

	gotCfg := eng.Config()
	if len(gotCfg.Clients) != 1 || gotCfg.Clients[0].ID != 2 || gotCfg.Clients[0].IPs[0] != "198.51.100.2" {
		t.Fatalf("engine clients not updated: %+v", gotCfg.Clients)
	}
	// Ensure DNS policy was updated without losing Domain/Whitelist.
	newPol := dnsSrv.Policy()
	if !newPol.Whitelist || newPol.Domain != "dns.example.com" {
		t.Fatalf("dns policy metadata lost: whitelist=%v domain=%q", newPol.Whitelist, newPol.Domain)
	}
	if _, ok := newPol.Client(netip.MustParseAddr("198.51.100.1")); ok {
		t.Fatal("old client IP should no longer be allowed in DNS policy")
	}
	cl, ok := newPol.ClientByToken("tok-2")
	if !ok || cl == nil || cl.ID != 2 || cl.MaxDevices != 4 {
		t.Fatalf("new client token lookup failed: cl=%+v ok=%v", cl, ok)
	}
}

func TestClient404ReturnsErrUnsupported(t *testing.T) {
	ca, s := testNode(t, time.Now().Add(24*time.Hour))
	host, port := serve(t, s)
	c := NewClient(2, host, port, ca, func(string) bool { return true })

	if _, err := c.NodeLogs(context.Background(), 50, "info", 0); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("NodeLogs 404 err = %v, want ErrUnsupported", err)
	}
	if _, err := c.GeoUpdate(context.Background()); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("GeoUpdate 404 err = %v, want ErrUnsupported", err)
	}
	if err := c.PatchClients(context.Background(), nil); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("PatchClients 404 err = %v, want ErrUnsupported", err)
	}
}
