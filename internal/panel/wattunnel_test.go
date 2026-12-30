package panel

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/engine"
	"github.com/Sir-MmD/dns-ui/internal/node"
	"github.com/Sir-MmD/dns-ui/internal/pki"
	"github.com/Sir-MmD/dns-ui/internal/store"
	"github.com/Sir-MmD/dns-ui/internal/wattunnel"
)

func wtFixture(t *testing.T, id int64) store.WatTunnel {
	t.Helper()
	v := store.WatTunnel{ID: id, Name: "test", Purpose: wattunnel.PurposeEdgeTraffic, Carrier: "udp", Enabled: true, EntryNodeID: 3, ExitNodeID: 8, LocalBindPort: 26001, MetricsPort: 28001, TransportPort: 24001, WGListenPort: 30001, RouteSlot: 1, WGMTU: 1360, PSK: wtPSK(), WGEntryPub: wtPSK(), WGExitPub: wtPSK()}
	if err := wtAddress(&v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestWatTunnelAllocationAndRoles(t *testing.T) {
	v := wtFixture(t, 1)
	key, err := base64.StdEncoding.DecodeString(v.PSK)
	if err != nil || len(key) != 32 || wtPSK() == v.PSK {
		t.Fatal("invalid secret")
	}
	if v.RouteTable != 261 || v.FWMark != 0x0d610000 || v.WGIface != "dnswt1" || v.WGSubnet != "10.214.0.4/30" {
		t.Fatal("wrong routing allocation")
	}
	for _, slot := range []int{0, 16, -1} {
		v.RouteSlot = slot
		if wtAddress(&v) == nil {
			t.Fatal("invalid route slot accepted")
		}
	}
	v.RouteSlot = 15
	if err = wtAddress(&v); err != nil || v.FWMark != 0x0d6f0000 || v.RouteTable != 275 {
		t.Fatal("wrong last slot")
	}
	a, err := wtRequest(&v, true, "203.0.113.1")
	if err != nil {
		t.Fatal(err)
	}
	b, err := wtRequest(&v, false, "203.0.113.2")
	if err != nil {
		t.Fatal(err)
	}
	if a.Config.Ports[0] != "26001:30001/udp" || a.Config.Bind != "127.0.0.1" || a.Config.Peer != "203.0.113.1:24001" || a.WGConfig.Peers[0].Endpoint != "127.0.0.1:26001" || a.EdgeRouting.Slot != 15 {
		t.Fatal("wrong entry")
	}
	if b.Config.Ports[0] != "30001/udp" || b.Config.Bind != "127.0.0.1" || b.WGConfig.Peers[0].AllowedIPs[0] != v.WGEntryIP+"/32" || b.ExitNetworking.EdgeInnerIPs[0] != v.WGEntryIP {
		t.Fatal("exit allowlist")
	}
	other := wtFixture(t, 2)
	if other.WGSubnet == v.WGSubnet || other.WGIface == v.WGIface {
		t.Fatal("shared Exit collision")
	}
	for _, carrier := range wattunnel.Carriers() {
		v.Carrier = carrier.Name
		for _, entry := range []bool{false, true} {
			if _, err := wtRequest(&v, entry, "203.0.113.1"); err != nil {
				t.Errorf("%s %t: %v", carrier.Name, entry, err)
			}
		}
	}
	n := &store.Node{Enabled: true, Joined: true, WTExit: true}
	if wtValidateNode(n, true, false) == nil || wtValidateNode(n, false, false) != nil || wtValidateNode(n, true, true) != nil {
		t.Fatal("role validation")
	}
	n.Joined = false
	if wtValidateNode(n, false, true) == nil {
		t.Fatal("unjoined node accepted")
	}
}

func TestWatTunnelInputAndRedaction(t *testing.T) {
	for _, body := range []string{
		`{"entry_node_id":5,"exit_node_id":5}`,
		`{"carrier":"unknown"}`,
		`{"advanced":{"psk":"sensitive"}}`,
		`{"advanced":{"ports":["8888"]}}`,
		`{"advanced":{"per_leg_peers":{"udp":"example.org:443"}}}`,
		`{"wg_mtu":10}`,
	} {
		v := wtFixture(t, 1)
		if _, e := wtEdit(httptest.NewRequest("PUT", "/", strings.NewReader(body)), &v); e == nil {
			t.Errorf("accepted %s", body)
		}
	}
	v := wtFixture(t, 3)
	if _, e := wtEdit(httptest.NewRequest("PUT", "/", strings.NewReader(`{"name":"new","psk":"override","id":9,"route_slot":12,"wg_iface":"unsafe"}`)), &v); e != nil {
		t.Fatal(e)
	}
	if v.ID != 3 || v.Name != "new" || v.PSK == "override" || v.RouteSlot != 1 || v.WGIface != "dnswt3" {
		t.Fatal("overrode managed fields")
	}
	err := wtStage(&v, "test", func() error { return errors.New("redact " + v.PSK) })
	if err == nil || strings.Contains(err.Error(), v.PSK) {
		t.Fatal("unredacted error")
	}
	n := store.Node{MgmtWT: wtMgmtConfig(&v, "direct")}
	for _, value := range []any{v, n, nodeOut{Node: &n}, v.DeployStages} {
		data, e := json.Marshal(value)
		if e != nil || strings.Contains(string(data), v.PSK) || strings.Contains(string(data), `"psk"`) {
			t.Fatal("secret in response")
		}
	}
}

func TestWatTunnelGroupAndOlderNode(t *testing.T) {
	v := wtFixture(t, 4)
	n := &store.Node{ID: v.EntryNodeID, Enabled: true, Joined: true, L7: true}
	g := &store.Group{ID: 1, Layer: "L7", Enabled: true, NodeID: n.ID, WTTunnelID: v.ID}
	if e := validateWTGroup(g, &v, []*store.Node{n}); e != nil {
		t.Fatal(e)
	}
	if validateWTGroup(g, &v, []*store.Node{n, {ID: 77}}) == nil {
		t.Fatal("incompatible Edge accepted")
	}
	g.XrayOutbound = "x"
	if validateWTGroup(g, &v, []*store.Node{n}) == nil {
		t.Fatal("ambiguous outbound")
	}
	g.XrayOutbound = ""
	g.StandbyNodeID = 42
	if validateWTGroup(g, &v, []*store.Node{n}) == nil {
		t.Fatal("incompatible standby accepted")
	}
	g.StandbyNodeID = 0
	p := &Panel{}
	p.nodes = newNodeManager(p)
	r := newRemoteNode(n.ID)
	p.nodes.remote[n.ID] = r
	for _, status := range []*node.WatTunnelHelloStatus{nil, {}, {Supported: true}} {
		r.hello.WatTunnel = status
		if got := p.wtTarget(n, v); got != (status != nil && status.Supported) {
			t.Fatalf("bad capability guard for %+v", status)
		}
	}
	cfg := wtGroupConf(g, v)
	if cfg.WTTunnelID != v.ID || cfg.WTTunnelSlot != v.RouteSlot || cfg.WTTunnelLocalIP != v.WGEntryIP || cfg.WTTunnelIface != v.WGIface || cfg.WTTunnelName != v.Name || cfg.WTFailOpen {
		t.Fatal("bad group config")
	}
	v.Enabled = false
	cfg = wtGroupConf(g, v)
	if cfg.WTTunnelID == 0 || cfg.WTTunnelIface != "" || cfg.WTFailOpen {
		t.Fatal("disabled tunnel failed open")
	}
	v.Purpose = wattunnel.PurposeMgmt
	if validateWTGroup(g, &v, []*store.Node{n}) == nil || p.wtTarget(n, v) {
		t.Fatal("management tunnel used for edge traffic")
	}
}

func TestWatTunnelRoutes(t *testing.T) {
	w := &webServer{}
	routes := w.wtRoutes()
	if len(routes) != 26 {
		t.Fatalf("%d routes", len(routes))
	}
	m := http.NewServeMux()
	for _, r := range routes {
		if r.Auth != "admin" || r.AllowReseller || r.h == nil {
			t.Errorf("unprotected %s", r.Path)
		}
		m.HandleFunc(r.Method+" "+r.Path, r.h)
	}
}

func wtTestServer(t *testing.T, p *Panel, n *store.Node, handler http.Handler) *httptest.Server {
	t.Helper()
	key, csr, e := pki.NewNodeKey()
	if e != nil {
		t.Fatal(e)
	}
	cert, _, serial, e := p.CA.SignNode(csr, n.ID, []string{"127.0.0.1"})
	if e != nil {
		t.Fatal(e)
	}
	pair, e := tls.X509KeyPair(cert, key)
	if e != nil {
		t.Fatal(e)
	}
	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{pair}, ClientCAs: p.CA.Pool(), ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS13}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	n.APIPort = srv.Listener.Addr().(*net.TCPAddr).Port
	n.CertSerial = serial
	return srv
}

func TestWatTunnelStagedRollback(t *testing.T) {
	p, _, _, _, n := newPanelGRETestEnv(t)
	var rollbacks, deletes atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/mgmt/wattunnel/rollback", func(w http.ResponseWriter, r *http.Request) {
		rollbacks.Add(1)
		writeJSON(w, node.MgmtWatTunnelStatusResponse{})
	})
	mux.HandleFunc("DELETE /v1/mgmt/wattunnel", func(w http.ResponseWriter, r *http.Request) {
		deletes.Add(1)
		writeJSON(w, node.MgmtWatTunnelStatusResponse{})
	})
	wtTestServer(t, p, n, mux)
	if e := p.greStore.SaveNode(n); e != nil {
		t.Fatal(e)
	}
	n.MgmtWT.LocalBindPort = n.APIPort
	n.APIPort = 1
	c := p.managementClient(n, store.MgmtModeWatTunnel)
	defer c.Close()
	if c.Addr != fmt.Sprintf("127.0.0.1:%d", n.MgmtWT.LocalBindPort) {
		t.Fatal(c.Addr)
	}
	x := wtCutover{current: c, staged: true, started: true, manager: wattunnel.NewManager(t.TempDir()), local: wattunnel.TunnelConfig{Name: "mgmt-2"}}
	if e := x.rollback(t.Context()); e != nil {
		t.Fatal(e)
	}
	if rollbacks.Load() != 1 || deletes.Load() != 0 || c.Serial() != n.CertSerial {
		t.Fatal("rollback was not authenticated")
	}
	x.commitAttempted = true
	if e := x.rollback(t.Context()); e != nil || deletes.Load() != 1 {
		t.Fatal("unresolved commit", e)
	}
}

func wtIntegrationPanel(t *testing.T) *Panel {
	t.Helper()
	p, _ := openTestPanel(t)
	var e error
	p.CA, e = pki.LoadOrCreateCA(filepath.Join(p.Dir, "pki"))
	if e != nil {
		t.Fatal(e)
	}
	p.nodes = newNodeManager(p)
	t.Cleanup(func() { p.nodes.sync(nil); p.WatTunnel.StopAll() })
	if e = p.DB.SaveNode(&store.Node{Name: "panel", Addr: "203.0.113.11", Local: true, Joined: true, Enabled: true}); e != nil {
		t.Fatal(e)
	}
	return p
}

type wtFakeNode struct {
	mu      sync.Mutex
	n       *store.Node
	specs   map[string]node.WatTunnelEnsureRequest
	reject  atomic.Bool
	deletes atomic.Int32
}

func (f *wtFakeNode) count() int { f.mu.Lock(); defer f.mu.Unlock(); return len(f.specs) }

func wtIntegrationNode(t *testing.T, p *Panel, name string, exit bool) *wtFakeNode {
	t.Helper()
	n := &store.Node{Name: name, Addr: "127.0.0.1", Enabled: true, Joined: true, L7: !exit, Xray: !exit, WTEntry: !exit, WTExit: exit}
	if e := p.DB.SaveNode(n); e != nil {
		t.Fatal(e)
	}
	f := &wtFakeNode{n: n, specs: map[string]node.WatTunnelEnsureRequest{}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/hello", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, node.Hello{WatTunnel: &node.WatTunnelHelloStatus{Supported: true, CoreInstalled: true, WGReady: true}})
	})
	pub := wtPSK()
	mux.HandleFunc("POST /v1/wattunnel/wg/keygen", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, node.WGKeyResponse{PublicKey: pub}) })
	mux.HandleFunc("PUT /v1/wattunnel/tunnels/{name}", func(w http.ResponseWriter, r *http.Request) {
		var req node.WatTunnelEnsureRequest
		if readJSON(r, &req) != nil || req.WGConfig == nil || req.WGConfig.Validate() != nil || req.Key == "" {
			http.Error(w, "invalid config", 400)
			return
		}
		if f.reject.Load() {
			http.Error(w, "test failure", 500)
			return
		}
		f.mu.Lock()
		f.specs[r.PathValue("name")] = req
		f.mu.Unlock()
		writeJSON(w, node.WatTunnelEnsureResponse{OK: true, WGPublicKey: pub})
	})
	mux.HandleFunc("DELETE /v1/wattunnel/tunnels/{name}", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		delete(f.specs, r.PathValue("name"))
		f.mu.Unlock()
		f.deletes.Add(1)
		writeJSON(w, map[string]bool{"ok": true})
	})
	status := func(req node.WatTunnelEnsureRequest) wattunnel.WGStatus {
		return wattunnel.WGStatus{Interface: req.Config.Name, Up: true, MTU: 1360, Peers: []wattunnel.WGPeerStatus{{PublicKey: req.WGConfig.Peers[0].PublicKey, LatestHandshakeUnix: time.Now().Unix()}}}
	}
	mux.HandleFunc("GET /v1/wattunnel/status", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		st := node.WatTunnelStatusResponse{Core: wattunnel.CoreStatus{Installed: true}, WGPreflight: wattunnel.WGPreflightResult{OK: true}}
		for name, req := range f.specs {
			st.Tunnels = append(st.Tunnels, wattunnel.TunnelRuntimeStatus{Name: name, Running: true, Stats: &wattunnel.LiveStats{Alive: true}})
			st.WGInterfaces = append(st.WGInterfaces, status(req))
		}
		writeJSON(w, st)
	})
	mux.HandleFunc("POST /v1/wattunnel/diag/exit-ip", func(w http.ResponseWriter, r *http.Request) {
		var q node.WatTunnelExitIPRequest
		if e := readJSON(r, &q); e != nil {
			http.Error(w, e.Error(), 400)
			return
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		spec, ok := f.specs[q.Interface]
		if !ok {
			http.Error(w, "unknown interface", 400)
			return
		}
		wg := status(spec)
		if exit {
			writeJSON(w, node.WatTunnelExitIPResponse{Firewall: &wattunnel.ExitNetVerification{OK: true}, Error: "run the exit IP probe on the entry node"})
			return
		}
		writeJSON(w, node.WatTunnelExitIPResponse{Routing: &wattunnel.RoutingVerification{OK: true}, EdgeFirewallOK: &ok, ExitIP: "203.0.113.9", WGStatus: &wg})
	})
	wtTestServer(t, p, n, mux)
	if e := p.DB.SaveNode(n); e != nil {
		t.Fatal(e)
	}
	all, e := p.DB.Nodes()
	if e != nil {
		t.Fatal(e)
	}
	p.nodes.sync(all)
	return f
}

func TestWatTunnelProvisionSharedExitAndRollback(t *testing.T) {
	p := wtIntegrationPanel(t)
	a := wtIntegrationNode(t, p, "edge-a", false)
	b := wtIntegrationNode(t, p, "edge-b", false)
	x := wtIntegrationNode(t, p, "exit", true)
	create := func(name string, id int64) (*store.WatTunnel, error) {
		body := fmt.Sprintf(`{"name":%q,"entry_node_id":%d,"exit_node_id":%d}`, name, id, x.n.ID)
		return p.mutateWT(httptest.NewRequest("POST", "/", strings.NewReader(body)), 0, "create")
	}
	first, e := create("first", a.n.ID)
	if e != nil {
		t.Fatal(e)
	}
	second, e := create("second", b.n.ID)
	if e != nil {
		t.Fatal(e)
	}
	if first.WGIface == second.WGIface || first.MetricsPort == second.MetricsPort || x.count() != 2 || len(first.DeployStages) != 14 || first.AppliedEntryRev != first.DesiredRev {
		t.Fatal("missing or overlapping resources")
	}
	g := store.Group{Name: "edge", Enabled: true, Layer: "L7", NodeID: a.n.ID, WTTunnelID: first.ID, WTFailOpen: true, Domains: []string{"example.org"}}
	if e = p.DB.SaveGroup(&g); e != nil {
		t.Fatal(e)
	}
	w := &webServer{p: p}
	update := func(body string, want int) {
		req := httptest.NewRequest("PUT", "/", strings.NewReader(body))
		req.SetPathValue("id", strconv.FormatInt(g.ID, 10))
		rr := httptest.NewRecorder()
		w.saveGroup(rr, req)
		if rr.Code != want {
			t.Fatalf("%s: %d %s", body, rr.Code, rr.Body.String())
		}
	}
	update(`{"name":"renamed"}`, 200)
	saved, e := p.DB.Group(g.ID)
	if e != nil || saved.WTTunnelID != first.ID || !saved.WTFailOpen {
		t.Fatal("lost WatTunnel outbound", e)
	}
	update(fmt.Sprintf(`{"wt_tunnel_id":%d}`, second.ID), 400)
	if e = p.DeleteTunnel(t.Context(), first.ID, false); !errors.Is(e, errWTConflict) {
		t.Fatal("unsafe deletion", e)
	}
	if e = p.DeleteTunnel(t.Context(), first.ID, true); e != nil {
		t.Fatal(e)
	}
	if x.count() != 1 || a.count() != 0 || b.count() != 1 {
		t.Fatal("shared Exit disrupted")
	}
	update(`{"xray_outbound":"route"}`, 200)
	update(`{"name":"renamed-again"}`, 200)
	saved, e = p.DB.Group(g.ID)
	if e != nil || saved.XrayOutbound != "route" || saved.Enabled {
		t.Fatal("lost Xray outbound or failed to disable dependent group")
	}
	a.reject.Store(true)
	bad, e := create("bad", a.n.ID)
	if e == nil || bad.DeployStatus != "failed" || !strings.Contains(bad.LastError, "entry_client") || x.count() != 1 || a.deletes.Load() != 2 {
		t.Fatalf("rollback failed: %v", e)
	}
	events, e := p.DB.ListWatTunnelEvents(t.Context(), bad.ID, 5)
	if e != nil || len(events) == 0 || events[0].Level != "error" {
		t.Fatal("missing rollback event")
	}
}

func TestWatTunnelManagementRollbackAndCutover(t *testing.T) {
	p := wtIntegrationPanel(t)
	n := &store.Node{Name: "managed", Addr: "127.0.0.1", Enabled: true, Joined: true, WTExit: true}
	if err := p.DB.SaveNode(n); err != nil {
		t.Fatal(err)
	}
	var staged, rollback, commits, echo atomic.Int32
	var reject atomic.Bool
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/hello", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, node.Hello{WatTunnel: &node.WatTunnelHelloStatus{Supported: true}})
	})
	mux.HandleFunc("GET /v1/wattunnel/status", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, node.WatTunnelStatusResponse{Core: wattunnel.CoreStatus{Installed: true}})
	})
	mux.HandleFunc("PUT /v1/mgmt/wattunnel", func(w http.ResponseWriter, r *http.Request) {
		var req node.MgmtWatTunnelApplyRequest
		if readJSON(r, &req) != nil || !req.Staged || req.CommitTimeoutSec != 45 || req.Key == "" || req.Config.Mode != "server" || req.Config.Bind != "127.0.0.1" || req.Config.Ports[0] != fmt.Sprintf("%d/tcp", n.APIPort) {
			http.Error(w, "invalid management stage", 400)
			return
		}
		staged.Add(1)
		writeJSON(w, node.MgmtWatTunnelStatusResponse{Staged: &req.Config})
	})
	mux.HandleFunc("POST /v1/diag/echo", func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if len(b) != 4096 {
			http.Error(w, "incorrect echo length", 400)
			return
		}
		echo.Add(1)
		w.Header().Set("X-DNS-UI-Diag-Bytes", "4096")
		w.Header().Set("X-DNS-UI-Diag-SHA256", fmt.Sprintf("%x", sha256.Sum256(b)))
		w.Write(b)
	})
	mux.HandleFunc("POST /v1/mgmt/wattunnel/commit", func(w http.ResponseWriter, r *http.Request) {
		if reject.Load() {
			http.Error(w, "commit failed", 500)
			return
		}
		commits.Add(1)
		writeJSON(w, node.MgmtWatTunnelStatusResponse{Committed: &wattunnel.TunnelConfig{Mode: "server"}})
	})
	mux.HandleFunc("POST /v1/mgmt/wattunnel/rollback", func(w http.ResponseWriter, r *http.Request) {
		rollback.Add(1)
		writeJSON(w, node.MgmtWatTunnelStatusResponse{})
	})
	mux.HandleFunc("DELETE /v1/mgmt/wattunnel", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, node.MgmtWatTunnelStatusResponse{}) })
	srv := wtTestServer(t, p, n, mux)
	if err := p.DB.SaveNode(n); err != nil {
		t.Fatal(err)
	}
	// Model the forwarded listener with a second socket using the same node
	// certificate. The manager still starts and removes a supervised process.
	forwarded := httptest.NewUnstartedServer(mux)
	forwarded.TLS = srv.TLS.Clone()
	forwarded.StartTLS()
	defer forwarded.Close()
	port := forwarded.Listener.Addr().(*net.TCPAddr).Port
	data := []byte("#!/bin/sh\nexec sleep 60\n")
	if err := os.WriteFile(p.WatTunnel.BinPath(), data, 0700); err != nil {
		t.Fatal(err)
	}
	meta := fmt.Sprintf(`{"version":"test","sha256":"%x"}`, sha256.Sum256(data))
	if err := os.WriteFile(filepath.Join(p.WatTunnel.Dir(), "bin", "meta.json"), []byte(meta), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := store.NodeWTMgmtConfig{LocalBindPort: port, Carrier: "tls"}
	reject.Store(true)
	failed, err := p.ApplyNodeMgmtWatTunnel(t.Context(), n.ID, cfg)
	saved, _ := p.DB.Node(n.ID)
	if err == nil || staged.Load() != 1 || rollback.Load() != 1 || commits.Load() != 0 || saved.EffectiveMgmtMode() != "direct" || saved.MgmtWT.Enabled || len(p.WatTunnel.AllTunnelStatuses()) != 0 {
		t.Fatalf("failed cutover: %v", err)
	}
	if strings.Contains(failed.LastError, failed.PSK) {
		t.Fatal("secret in error")
	}
	reject.Store(false)
	active, err := p.ApplyNodeMgmtWatTunnel(t.Context(), n.ID, cfg)
	if err != nil {
		t.Fatal(err)
	}
	saved, _ = p.DB.Node(n.ID)
	if echo.Load() != 2 || commits.Load() != 1 || !saved.MgmtWTState.Active || saved.MgmtWT.PSK != active.PSK || saved.MgmtWT.TunnelID != active.ID || len(active.DeployStages) != 6 {
		t.Fatal("cutover state")
	}
	client, e := p.nodes.clientFor(n.ID)
	if e != nil || client.Addr != forwarded.Listener.Addr().String() {
		t.Fatal("live client did not cut over")
	}
	if err = p.DisconnectNodeMgmtWatTunnel(context.Background(), n.ID, greFallbackRequest{FallbackMode: "direct"}); err != nil {
		t.Fatal(err)
	}
	saved, _ = p.DB.Node(n.ID)
	if saved.EffectiveMgmtMode() != "direct" || saved.MgmtWT.Enabled || saved.MgmtWT.PSK == "" {
		t.Fatal("fallback incorrect")
	}
}

func TestWatTunnelDowngradeBeforeSync(t *testing.T) {
	p, _, _, _, n := newPanelGRETestEnv(t)
	r := p.nodes.get(n.ID)
	r.cfg = engine.Config{Version: 1, Groups: []engine.GroupConf{{WTTunnelID: 1}}}
	if err := p.nodes.sendConfig(t.Context(), r, true); err == nil || !strings.Contains(err.Error(), "lacks WatTunnel") {
		t.Fatalf("unsafe sync: %v", err)
	}
}
