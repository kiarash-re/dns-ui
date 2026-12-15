package panel

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/engine"
	"github.com/Sir-MmD/dns-ui/internal/node"
	"github.com/Sir-MmD/dns-ui/internal/pki"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

func managementServer(t *testing.T, ca *pki.CA, id int64, handler http.Handler) *net.TCPAddr {
	t.Helper()
	key, csr, err := pki.NewNodeKey()
	if err != nil {
		t.Fatal(err)
	}
	cert, _, _, err := ca.SignNode(csr, id, []string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	pair, err := tls.X509KeyPair(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{pair}, ClientCAs: ca.Pool(), ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS13}
	srv.EnableHTTP2 = true
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv.Listener.Addr().(*net.TCPAddr)
}

func TestIndependentManagementLoops(t *testing.T) {
	ca, err := pki.LoadOrCreateCA(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	var hellos, polls, puts atomic.Int32
	var version atomic.Int64
	started, release := make(chan struct{}), make(chan struct{})
	addr := managementServer(t, ca, 2, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/hello":
			hellos.Add(1)
			w.Header().Set("X-DNS-UI-Gzip", "1")
			writeJSON(w, node.Hello{Version: "test", Config: version.Load()})
		case "/v1/poll":
			writeJSON(w, node.Poll{Seq: int64(polls.Add(1))})
		case "/v1/config":
			if hellos.Load() == 0 || r.Header.Get("Content-Encoding") != "gzip" {
				t.Error("first config did not negotiate gzip")
			}
			_, _ = io.Copy(io.Discard, r.Body)
			if puts.Add(1) == 1 {
				close(started)
				select {
				case <-release:
				case <-r.Context().Done():
					return
				}
				http.Error(w, "secret-config-value", 502)
				return
			}
			version.Store(10)
			writeJSON(w, map[string]bool{"ok": true})
		default:
			t.Error(r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	n := &store.Node{ID: 2, Joined: true, Enabled: true, Addr: addr.IP.String(), APIPort: addr.Port}
	p := &Panel{CA: ca}
	m := newNodeManager(p)
	p.nodes = m
	r := newRemoteNode(2)
	m.remote[2] = r
	r.settings = n.EffectiveMgmtSettings()
	r.client = node.NewClient(2, n.Addr, n.APIPort, ca, nil)
	defer r.client.ResetConnections()
	r.cfg = engine.Config{Version: 10, Trusted: []string{strings.Repeat("x", 8192)}}
	check := func(state string, eligible bool) {
		t.Helper()
		l := m.live(n)
		if l.HealthState != state || l.TrafficEligible != eligible || m.isUp(n) != eligible {
			t.Fatalf("expected %s eligible=%v got %+v", state, eligible, l)
		}
	}
	check("connecting", false)
	m.tick(ctx, r, time.Now())
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("sync did not start")
	}
	wait := func(cond func() bool) {
		t.Helper()
		for end := time.Now().Add(2 * time.Second); time.Now().Before(end); {
			r.mu.Lock()
			ok := cond()
			r.mu.Unlock()
			if ok {
				return
			}
			time.Sleep(time.Millisecond)
		}
		t.Fatal("management operation did not complete")
	}
	wait(func() bool { return !r.pollBusy && r.seq == 1 })
	check("syncing", false)
	m.tick(ctx, r, time.Now().Add(4*time.Second))
	wait(func() bool { return !r.healthBusy && !r.pollBusy && r.seq == 2 && hellos.Load() >= 2 })
	if d := r.client.DiagnosePersistent(ctx, 2); d.SuccessCount != 2 || d.ReusedCount != 1 {
		t.Fatalf("concurrent diagnostics %+v", d)
	}
	close(release)
	wait(func() bool { return !r.syncBusy })
	check("online_sync_failed", false)
	l := m.live(n)
	if l.SyncRetryCount != 1 || l.NextSyncRetryAt <= time.Now().Unix() || strings.Contains(l.SyncError, "secret") {
		t.Fatalf("invalid backoff %+v", l)
	}
	r.mu.Lock()
	r.nextPoll = time.Time{}
	r.mu.Unlock()
	m.tick(ctx, r, time.Now())
	wait(func() bool { return r.seq == 3 && !r.pollBusy })
	if puts.Load() != 1 {
		t.Fatal("ignored backoff")
	}
	if err := m.forceSync(ctx, 2); err != nil {
		t.Fatal(err)
	}
	if m.isUp(n) {
		t.Fatal("node still reports zero config")
	}
	m.health(ctx, r, r.client)
	check("online", true)
	r.mu.Lock()
	r.hello.Errors = "invalid"
	r.mu.Unlock()
	check("config_error", false)
	r.mu.Lock()
	r.hello.Errors = ""
	r.syncErr = "failed"
	r.mu.Unlock()
	check("online_sync_failed", false)
	r.mu.Lock()
	r.syncErr = ""
	r.authFailed = true
	r.authOK = false
	r.mu.Unlock()
	check("auth_failed", false)
	r.mu.Lock()
	r.authFailed = false
	r.lastSeen = time.Now().Add(-20 * time.Second)
	r.mu.Unlock()
	check("unreachable", false)
	m.health(ctx, r, r.client)
	check("online", true)
	n.Drain = true
	check("online", false)
	r.mu.Lock()
	r.syncRetryCount = 3
	r.nextSyncRetryAt = time.Now().Add(time.Minute)
	r.mu.Unlock()
	m.setConfig(n, engine.Config{Version: 11})
	if m.live(n).NextSyncRetryAt != 0 {
		t.Fatal("version change did not reset backoff")
	}
}

func TestManagementSettingsRebuildAndLimits(t *testing.T) {
	ca, err := pki.LoadOrCreateCA(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	m := newNodeManager(&Panel{CA: ca})
	n := &store.Node{ID: 20, Enabled: true, Joined: true, Addr: "127.0.0.1", APIPort: 443}
	m.sync([]*store.Node{n})
	old := m.get(n.ID).client
	n.MgmtSettings.Protocol = "http1"
	m.sync([]*store.Node{n})
	if old == m.get(n.ID).client {
		t.Fatal("client retained after protocol change")
	}
	for id := range int64(4) {
		release, err := acquireDiagnostic(id + 100)
		if err != nil {
			t.Fatal(err)
		}
		defer release()
		if _, err := acquireDiagnostic(id + 100); err != errDiagnosticBusy {
			t.Fatal("per-node cap")
		}
	}
	if _, err := acquireDiagnostic(200); err != errDiagnosticBusy {
		t.Fatal("global cap")
	}
	for _, msg := range []string{"x509: bad certificate", "tls: bad certificate", "not the panel", "revoked", "HTTP 401", "HTTP 403"} {
		if !authError(fmt.Errorf("%s", msg)) {
			t.Fatal(msg)
		}
	}
}

func TestMCPManagementDiagnostics(t *testing.T) {
	w, token := newMCPTestWeb(t)
	ca, err := pki.LoadOrCreateCA(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	w.p.CA = ca
	w.p.nodes = newNodeManager(w.p)
	cfg := config.LoadAPI(w.p.DB)
	cfg.MCPEnabled = true
	cfg.MCPReadOnly = true
	w.p.DB.PutJSON(config.KeyAPI, cfg)
	n := &store.Node{Name: "diagnostic", Enabled: true, Joined: true, Addr: "127.0.0.1"}
	if err := w.p.DB.SaveNode(n); err != nil {
		t.Fatal(err)
	}
	addr := managementServer(t, w.p.CA, n.ID, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/hello" {
			t.Error(r.URL.Path)
		}
		writeJSON(w, node.Hello{Version: "test", Errors: "private-test-key"})
	}))
	n.APIPort = addr.Port
	if err := w.p.DB.SaveNode(n); err != nil {
		t.Fatal(err)
	}
	w.p.nodes.sync([]*store.Node{n})
	c, _ := w.p.nodes.clientFor(n.ID)
	if _, err := c.Hello(t.Context()); err != nil {
		t.Fatal(err)
	}
	h := w.api()
	for _, tc := range []struct {
		name, kind, want string
		reject           bool
	}{
		{"get_node_diagnostics", "", "recent_traces", false},
		{"run_node_diagnostics", "single", "correlation_id", false},
		{"run_node_diagnostics", "persistent", "reused_count", false},
		{"run_node_diagnostics", "full", "", true},
		{"run_node_diagnostics", "unknown", "", true},
	} {
		txt, bad, rpc := mcpCallTool(t, h, token, tc.name, map[string]any{"node_id": n.ID, "test": tc.kind, "mode": "current", "protocol": "h2"})
		if bad != tc.reject || strings.Contains(txt, "private-test-key") || !strings.Contains(txt, tc.want) {
			t.Fatalf("%s %s: %v %s %s", tc.name, tc.kind, bad, rpc, txt)
		}
	}
	req := httptest.NewRequest("POST", "/", strings.NewReader(`{"mode":"direct"}`))
	req.SetPathValue("id", fmt.Sprint(n.ID))
	rec := httptest.NewRecorder()
	w.nodeDiagnostics(rec, req)
	var d node.ConnectionDiagnostics
	if json.Unmarshal(rec.Body.Bytes(), &d) != nil || !d.OK || !d.MTLS || d.Mode != "direct" || d.Stage != "done" {
		t.Fatalf("legacy response %s", rec.Body.String())
	}
}

func TestHealthRecoversAfterNetworkAndAuthFailures(t *testing.T) {
	ca, err := pki.LoadOrCreateCA(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	var denied, offline atomic.Bool
	addr := managementServer(t, ca, 2, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if denied.Load() {
			w.WriteHeader(403)
			return
		}
		writeJSON(w, node.Hello{Version: "ok", Config: 1})
	}))
	m := newNodeManager(&Panel{CA: ca})
	n := &store.Node{ID: 2, Joined: true, Enabled: true}
	r := newRemoteNode(2)
	m.remote[2] = r
	r.client = node.NewClientWithDialer(2, addr.IP.String(), addr.Port, ca, nil, func(ctx context.Context, network, addr string) (net.Conn, error) {
		if offline.Load() {
			return nil, context.DeadlineExceeded
		}
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	})
	defer r.client.Close()
	r.cfg.Version = 1
	r.pushed = 1
	r.settings = n.EffectiveMgmtSettings()
	r.nextHealth = time.Now().Add(time.Minute)
	r.nextPoll = r.nextHealth
	check := func(state string, eligible bool) {
		t.Helper()
		m.health(t.Context(), r, r.client)
		l := m.live(n)
		if l.HealthState != state || m.isUp(n) != eligible {
			t.Fatalf("want %s, got %+v", state, l)
		}
	}
	check("online", true)
	denied.Store(true)
	check("auth_failed", false)
	denied.Store(false)
	check("recovering", false)
	check("recovering", false)
	r.recoveryFirstOK = time.Now().Add(-recoveryMinGap)
	check("online", true)
	offline.Store(true)
	r.client.ResetConnections()
	r.lastSeen = time.Now().Add(-20 * time.Second)
	check("unreachable", false)
	offline.Store(false)
	check("recovering", false)
	r.recoveryFirstOK = time.Now().Add(-recoveryMinGap)
	offline.Store(true)
	r.client.ResetConnections()
	check("degraded", false)
	offline.Store(false)
	check("recovering", false)
	r.recoveryFirstOK = time.Now().Add(-recoveryMinGap)
	check("online", true)
}

func TestServingNodeSyncHealth(t *testing.T) {
	m, n, r := setupLiveRemoteNode(engine.Config{Version: 1}, 1, 0)
	observeAndMarkSeen(r, node.Hello{Config: 1})
	m.setConfig(n, engine.Config{Version: 2, L7: true})
	check := func(state, status string) {
		t.Helper()
		if l := m.live(n); l.HealthState != state || l.Status != status || l.Synced || !l.TrafficEligible {
			t.Fatalf("want %s/%s while serving, got %+v", state, status, l)
		}
	}
	check("syncing", "ok")
	r.configApplied(r.cfg)
	check("syncing", "ok")
	r.pollErr = "timeout"
	check("degraded", "warn")
	r.pollErr = ""
	r.lastPollOK = time.Now().Add(-time.Minute)
	check("degraded", "warn")
	r.lastPollOK = time.Now()
	r.syncPendingSince = time.Now().Add(-time.Hour)
	check("degraded", "warn")
	observeAndMarkSeen(r, node.Hello{Config: 2})
	if l := m.live(n); !l.Synced || l.HealthState != "online" {
		t.Fatalf("failed to converge: %+v", l)
	}
}

func TestManagementSettingsAPI(t *testing.T) {
	w, _ := newMCPTestWeb(t)
	w.p.nodes = newNodeManager(w.p)
	n := &store.Node{Name: "remote", Addr: "192.0.2.1", L7: true}
	if err := w.p.DB.SaveNode(n); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		settings string
		status   int
		want     string
	}{
		{`,"mgmt_settings":{"protocol":"h2","connect_timeout_ms":2000}`, 200, "h2"},
		{"", 200, "h2"},
		{`,"mgmt_settings":{"protocol":"invalid"}`, 400, "h2"},
		{`,"mgmt_settings":{"poll_interval_sec":1}`, 400, "h2"},
		{`,"mgmt_settings":{}`, 200, "auto"},
	} {
		req := httptest.NewRequest("PUT", "/", strings.NewReader(`{"name":"remote","addr":"192.0.2.1","l7":true`+test.settings+"}"))
		req.SetPathValue("id", fmt.Sprint(n.ID))
		rec := httptest.NewRecorder()
		w.saveNode(rec, req)
		if rec.Code != test.status {
			t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
		}
		got, err := w.p.DB.Node(n.ID)
		if err != nil || got.EffectiveMgmtSettings().Protocol != test.want {
			t.Fatalf("settings %+v %v", got, err)
		}
	}
}
