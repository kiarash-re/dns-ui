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
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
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

func TestWatTunnelBondedReverseConfig(t *testing.T) {
	v := wtFixture(t, 1)
	v.Carrier = "tls:up+tls-rev"
	v.PerLegPorts = map[string]int{"tls": 4411, "tls-rev": 4412}
	client, err := wtConfig(&v, true, "2001:db8::1", v.WGListenPort)
	if err != nil {
		t.Fatal(err)
	}
	server, err := wtConfig(&v, false, "2001:db8::2", v.WGListenPort)
	if err != nil {
		t.Fatal(err)
	}
	if client.PerLegPeers["tls"] != "[2001:db8::1]:4411" || server.PerLegListens["tls"] != ":4411" ||
		server.PerLegPeers["tls-rev"] != "[2001:db8::2]:4412" || client.PerLegListens["tls-rev"] != ":4412" {
		t.Fatal("bonded endpoints ignored leg IDs, ports or direction")
	}
}

func TestWatTunnelBondedPerLegPorts(t *testing.T) {
	ctx := t.Context()
	p := &Panel{DB: store.OpenTestDB(t)}
	disabled := store.WatTunnel{Name: "disabled", EntryNodeID: 1, ExitNodeID: 2, Carrier: "tcp+tls",
		TransportPort: 24000, MetricsPort: 28000, LocalBindPort: 26000, WGListenPort: 30000,
		PerLegPorts: map[string]int{"tcp": 24001, "tls": 24002}}
	if _, err := p.DB.SaveWatTunnel(ctx, &disabled); err != nil {
		t.Fatal(err)
	}
	for carrier, ids := range map[string][]string{
		"fortress":    {"tcp", "tls", "wss", "udp"},
		"tcp+tls":     {"tcp", "tls"},
		"tls+wss+udp": {"tls", "wss", "udp"},
		"icmp+udp":    {"udp"},
	} {
		t.Run(carrier, func(t *testing.T) {
			v := store.WatTunnel{Purpose: wattunnel.PurposeEdgeTraffic, Carrier: carrier, WGIface: "dnswt2"}
			if carrier == "tls+wss+udp" {
				v.PerLegPorts = map[string]int{"wss": 24003}
			}
			if err := p.allocateWTPorts(ctx, &v); err != nil {
				t.Fatal(err)
			}
			client, err := wtConfig(&v, true, "203.0.113.1", v.WGListenPort)
			if err != nil {
				t.Fatal(err)
			}
			server, err := wtConfig(&v, false, "203.0.113.2", v.WGListenPort)
			if err != nil {
				t.Fatal(err)
			}
			if len(v.PerLegPorts) != len(ids) || len(server.PerLegListens) != len(ids) || server.Listen != "" || client.Peer != "" {
				t.Fatalf("unexpected listeners %v, global listen %q", server.PerLegListens, server.Listen)
			}
			used := map[int]bool{24000: true, 24001: true, 24002: true, 26000: true, 28000: true, 30000: true}
			check := func(port int) {
				t.Helper()
				if port < 1 || port > 65535 || used[port] {
					t.Fatalf("invalid or reused port %d", port)
				}
				used[port] = true
			}
			for _, port := range []int{v.TransportPort, v.LocalBindPort, v.MetricsPort, v.WGListenPort} {
				check(port)
			}
			for _, id := range ids {
				port := v.PerLegPorts[id]
				check(port)
				listen := fmt.Sprintf(":%d", port)
				if server.PerLegListens[id] != listen || client.PerLegPeers[id] != "203.0.113.1"+listen {
					t.Fatalf("%s port %d, listen %q, peer %q", id, port, server.PerLegListens[id], client.PerLegPeers[id])
				}
			}
			if carrier == "tls+wss+udp" && server.PerLegListens["wss"] != ":24003" {
				t.Fatal("explicit override lost")
			}
			if (carrier == "fortress" || carrier == "icmp+udp") && client.PerLegPeers["icmp"] != "203.0.113.1" {
				t.Fatal("ICMP needs a bare address")
			}
		})
	}
	for name, ports := range map[string]map[string]int{
		"duplicate":     {"tls": 4400, "tcp": 4400},
		"disabled leg":  {"tls": 24001},
		"disabled WG":   {"tcp": 30000},
		"own transport": {"tls": 4500},
		"own metrics":   {"tcp": 4501},
	} {
		t.Run(name, func(t *testing.T) {
			v := store.WatTunnel{Carrier: "tcp+tls", Purpose: wattunnel.PurposeEdgeTraffic,
				TransportPort: 4500, MetricsPort: 4501, PerLegPorts: ports}
			before := v
			before.PerLegPorts = maps.Clone(ports)
			if err := p.allocateWTPorts(ctx, &v); !errors.Is(err, errWTConflict) {
				t.Fatalf("expected port conflict, got %v", err)
			}
			if !reflect.DeepEqual(before, v) {
				t.Fatal("failed allocation modified the tunnel")
			}
		})
	}
}

func TestWatTunnelBondedEditConflict(t *testing.T) {
	p := wtIntegrationPanel(t)
	a := wtIntegrationNode(t, p, "entry", false)
	b := wtIntegrationNode(t, p, "exit", true)
	body := fmt.Sprintf(`{"name":"bond","entry_node_id":%d,"exit_node_id":%d,"carrier":"tcp+tls"}`, a.n.ID, b.n.ID)
	v, err := p.mutateWT(httptest.NewRequest("POST", "/", strings.NewReader(body)), 0, "create")
	if err != nil {
		t.Fatal(err)
	}
	if len(v.PerLegPorts) != 2 || v.PerLegPorts["tcp"] == v.PerLegPorts["tls"] {
		t.Fatalf("invalid provisioned ports %v", v.PerLegPorts)
	}
	body = fmt.Sprintf(`{"per_leg_ports":{"tls":%d}}`, v.PerLegPorts["tcp"])
	if _, err := p.mutateWT(httptest.NewRequest("PUT", "/", strings.NewReader(body)), v.ID, "update"); !errors.Is(err, errWTConflict) {
		t.Errorf("expected conflict from provisioning, got %v", err)
	}
	saved, err := p.DB.GetWatTunnel(t.Context(), v.ID)
	if err != nil || !maps.Equal(saved.PerLegPorts, v.PerLegPorts) || saved.DesiredRev != v.DesiredRev {
		t.Fatalf("failed edit changed the saved allocation: %v", err)
	}
}

func TestBackupWatTunnelLegacyPorts(t *testing.T) {
	p, _ := openTestPanel(t)
	ctx := t.Context()
	v := store.WatTunnel{Name: "legacy", EntryNodeID: 1, ExitNodeID: 2, Carrier: "udp", TransportPort: 4411}
	if _, err := p.DB.SaveWatTunnel(ctx, &v); err != nil {
		t.Fatal(err)
	}
	for _, version := range []int{1, 2} {
		snap := &backupSnapshot{Version: version}
		if err := p.DB.Pool.QueryRow(ctx, `SELECT jsonb_agg(to_jsonb(t) - 'per_leg_ports') FROM wattunnel_tunnels t`).Scan(&snap.WatTunnels); err != nil {
			t.Fatal(err)
		}
		if err := p.importSnapshot(ctx, snap); err != nil {
			t.Fatal(err)
		}
		var ok bool
		if err := p.DB.Pool.QueryRow(ctx, `SELECT per_leg_ports='{}'::jsonb AND transport_port=4411 FROM wattunnel_tunnels WHERE id=$1`, v.ID).Scan(&ok); err != nil || !ok {
			t.Fatalf("legacy v%d restore: %v", snap.Version, err)
		}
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
	if validateWTGroup(g, &v, []*store.Node{{ID: 77}}) == nil || validateWTGroup(g, &v, nil) == nil {
		t.Fatal("L7 group without Entry accepted")
	}
	g.XrayOutbound = "x"
	if validateWTGroup(g, &v, []*store.Node{n}) == nil {
		t.Fatal("ambiguous outbound")
	}
	g.XrayOutbound = ""
	g.Layer = "L4"
	if validateWTGroup(g, &v, []*store.Node{n, {ID: 77}}) == nil {
		t.Fatal("L4 group with non-Entry target accepted")
	}
	g.StandbyNodeID = 42
	if validateWTGroup(g, &v, []*store.Node{n}) == nil {
		t.Fatal("incompatible standby accepted")
	}
	g.StandbyNodeID = 0
	g.Layer = "L7"
	p := &Panel{}
	p.nodes = newNodeManager(p)
	r := newRemoteNode(n.ID)
	p.nodes.remote[n.ID] = r
	for _, status := range []*node.WatTunnelHelloStatus{nil, {}, {Supported: true}} {
		r.hello.WatTunnel = status
		if got := p.wtTarget(g, n, v); got != (status != nil && status.Supported) {
			t.Fatalf("bad capability guard for %+v", status)
		}
	}
	cfg := wtGroupConf(g, v, n.ID)
	if cfg.WTTunnelID != v.ID || cfg.WTTunnelSlot != v.RouteSlot || cfg.WTTunnelLocalIP != v.WGEntryIP || cfg.WTTunnelIface != v.WGIface || cfg.WTTunnelName != v.Name || cfg.WTFailOpen {
		t.Fatal("bad group config")
	}
	v.Enabled = false
	cfg = wtGroupConf(g, v, n.ID)
	if cfg.WTTunnelID == 0 || cfg.WTTunnelIface != "" || cfg.WTFailOpen {
		t.Fatal("disabled tunnel failed open")
	}
	v.Purpose = wattunnel.PurposeMgmt
	if validateWTGroup(g, &v, []*store.Node{n}) == nil || p.wtTarget(g, n, v) {
		t.Fatal("management tunnel used for edge traffic")
	}
}

func TestWatTunnelMixedL7(t *testing.T) {
	v := wtFixture(t, 3)
	entry := &store.Node{ID: v.EntryNodeID, Enabled: true, Joined: true, L7: true}
	foreign := &store.Node{ID: v.ExitNodeID, Enabled: true, Joined: true, L7: true}
	g := &store.Group{ID: 1, Layer: "L7", Enabled: true, NodeID: foreign.ID, NodeIDs: []int64{foreign.ID, entry.ID}, WTTunnelID: v.ID, WTFailOpen: true}
	if err := validateWTGroup(g, &v, []*store.Node{foreign, entry}); err != nil {
		t.Fatal(err)
	}
	p := dnsBuildPanel(t)
	s := &snapshot{nodes: []*store.Node{foreign, entry}, groups: []*store.Group{g}, tunnels: map[int64]store.WatTunnel{v.ID: v}}
	s.dns.Upstreams = []string{"1.1.1.1"}
	applyDNSBuild(t, p, s, 1)
	r := p.nodes.get(entry.ID)
	if len(r.cfg.Groups) != 0 || len(p.nodes.get(foreign.ID).cfg.Groups) != 1 || p.wtTarget(g, foreign, store.WatTunnel{}) {
		t.Fatal("only the foreign member of a known tunnel can serve directly")
	}
	r.hello.WatTunnel = &node.WatTunnelHelloStatus{Supported: true}
	applyDNSBuild(t, p, s, 2)
	if len(r.cfg.Groups) != 1 || len(p.nodes.get(foreign.ID).cfg.Groups) != 1 {
		t.Fatal("mixed group missing from node configs")
	}
	direct := p.nodes.get(foreign.ID).cfg.Groups[0]
	if direct.ID != g.ID || direct.WTTunnelID != 0 || direct.WTTunnelSlot != 0 || direct.WTTunnelIface != "" || direct.WTTunnelName != "" || direct.WTTunnelLocalIP != "" || direct.WTFailOpen {
		t.Fatal("foreign member did not receive a direct config")
	}
	tunneled := r.cfg.Groups[0]
	if tunneled.WTTunnelID != v.ID || tunneled.WTTunnelSlot != v.RouteSlot || tunneled.WTTunnelIface != v.WGIface || tunneled.WTTunnelName != v.Name || tunneled.WTTunnelLocalIP != v.WGEntryIP || !tunneled.WTFailOpen {
		t.Fatal("Entry did not receive its tunnel config")
	}
	g.Layer = "L4"
	if p.wtTarget(g, foreign, v) {
		t.Fatal("L4 target outside the Entry accepted")
	}
}

func TestWatTunnelInspectConfigRedaction(t *testing.T) {
	v := wtFixture(t, 3)
	for _, entry := range []bool{true, false} {
		config, err := wtRedactedConfig(&v, entry, "203.0.113.1", v.WGListenPort)
		if err != nil || !strings.Contains(config, "key: [redacted]") || strings.Contains(config, v.PSK) {
			t.Fatalf("unsafe or missing config for entry=%t: %v", entry, err)
		}
	}
}

func TestWatTunnelRoutes(t *testing.T) {
	w := &webServer{}
	routes := w.wtRoutes()
	if len(routes) != 31 {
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
		ms := int64(21)
		writeJSON(w, node.WatTunnelExitIPResponse{Routing: &wattunnel.RoutingVerification{OK: true}, EdgeFirewallOK: &ok, ExitIP: "203.0.113.9", LatencyMS: &ms, WGStatus: &wg})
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

func TestWatTunnelInspectAndFullCheck(t *testing.T) {
	p := wtIntegrationPanel(t)
	a := wtIntegrationNode(t, p, "entry", false)
	b := wtIntegrationNode(t, p, "exit", true)
	body := fmt.Sprintf(`{"name":"test","entry_node_id":%d,"exit_node_id":%d}`, a.n.ID, b.n.ID)
	v, err := p.mutateWT(httptest.NewRequest("POST", "/", strings.NewReader(body)), 0, "create")
	if err != nil {
		t.Fatal(err)
	}
	g := store.Group{Name: "edge", Layer: "L7", NodeID: a.n.ID, WTTunnelID: v.ID, Domains: []string{"example.org"}}
	if err = p.DB.SaveGroup(&g); err != nil {
		t.Fatal(err)
	}
	w := &webServer{p: p}
	mux := http.NewServeMux()
	for _, route := range w.wtRoutes() {
		mux.HandleFunc(route.Method+" "+route.Path, route.h)
	}
	request := func(method, path string, result any) {
		t.Helper()
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, httptest.NewRequest(method, "/wattunnel/"+path, nil))
		if rr.Code != 200 || strings.Contains(rr.Body.String(), v.PSK) {
			t.Fatalf("%s: failed or leaked secret (status %d)", path, rr.Code)
		}
		if err := json.Unmarshal(rr.Body.Bytes(), result); err != nil {
			t.Fatal(err)
		}
	}
	base := fmt.Sprintf("tunnels/%d/", v.ID)
	var inspect struct {
		EntryRuntime *wattunnel.TunnelRuntimeStatus `json:"entry_runtime"`
		ExitRuntime  *wattunnel.TunnelRuntimeStatus `json:"exit_runtime"`
		EntryWG      *wattunnel.WGStatus            `json:"entry_wg"`
		ExitWG       *wattunnel.WGStatus            `json:"exit_wg"`
		EntryConfig  string                         `json:"entry_config_redacted"`
		ExitConfig   string                         `json:"exit_config_redacted"`
		Groups       []store.Group                  `json:"groups"`
	}
	request("GET", base+"inspect", &inspect)
	if inspect.EntryRuntime == nil || inspect.ExitRuntime == nil || inspect.EntryWG == nil || inspect.ExitWG == nil ||
		!strings.Contains(inspect.EntryConfig, "key: [redacted]") || !strings.Contains(inspect.ExitConfig, "key: [redacted]") ||
		len(inspect.Groups) != 1 || inspect.Groups[0].ID != g.ID || inspect.Groups[0].Enabled {
		t.Fatal("incomplete inspect response")
	}
	var overview struct {
		Groups map[int64][]store.Group `json:"groups_by_tunnel"`
	}
	request("GET", "overview", &overview)
	if groups := overview.Groups[v.ID]; len(groups) != 1 || groups[0].ID != g.ID {
		t.Fatal("missing group in overview")
	}
	var report wtCheckReport
	request("POST", base+"full-check", &report)
	checkWTReport(t, report, "core_entry", "core_exit", "connectivity", "wg_handshake", "routing_killswitch", "exit_firewall", "exit_ip")
	detail := report.Checks[6].Detail.(map[string]any)
	if detail["exit_ip"] != "203.0.113.9" || detail["latency_ms"] != float64(21) {
		t.Fatal("missing exit observation")
	}
	p.nodes.sync([]*store.Node{a.n})
	var offline struct {
		ExitRuntime *wattunnel.TunnelRuntimeStatus `json:"exit_runtime"`
		ExitConfig  string                         `json:"exit_config_redacted"`
		ExitError   string                         `json:"exit_error"`
	}
	request("GET", base+"inspect", &offline)
	if offline.ExitRuntime != nil || offline.ExitError == "" || !strings.Contains(offline.ExitConfig, "key: [redacted]") {
		t.Fatal("offline Exit should retain its redacted config and report the connection failure")
	}
	var partial wtCheckReport
	request("POST", base+"full-check", &partial)
	if partial.OK || len(partial.Checks) != 7 || !partial.Checks[0].OK || partial.Checks[1].OK || partial.Checks[5].OK || !partial.Checks[6].OK {
		t.Fatal("unavailable Exit should fail its own checks without suppressing Entry observations")
	}
}

func checkWTReport(t *testing.T, report wtCheckReport, names ...string) {
	t.Helper()
	if !report.OK || len(report.Checks) != len(names) {
		t.Fatalf("unexpected report: %+v", report)
	}
	for i, name := range names {
		c := report.Checks[i]
		if !c.OK || c.Name != name || c.Summary == "" || c.DurationMS < 0 {
			t.Fatalf("unexpected %s check: %+v", name, c)
		}
	}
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
	var restored atomic.Value
	var reject atomic.Bool
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/hello", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, node.Hello{WatTunnel: &node.WatTunnelHelloStatus{Supported: true}})
	})
	mux.HandleFunc("GET /v1/wattunnel/status", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, node.WatTunnelStatusResponse{Core: wattunnel.CoreStatus{Installed: true},
			Tunnels: []wattunnel.TunnelRuntimeStatus{{Name: fmt.Sprintf("mgmt-%d", n.ID), Running: true}}})
	})
	mux.HandleFunc("PUT /v1/mgmt/wattunnel", func(w http.ResponseWriter, r *http.Request) {
		var req node.MgmtWatTunnelApplyRequest
		if readJSON(r, &req) != nil {
			http.Error(w, "invalid request", 400)
			return
		}
		if !req.Staged {
			restored.Store(req.Config.PerLegListens)
			writeJSON(w, node.MgmtWatTunnelStatusResponse{Committed: &req.Config})
			return
		}
		if req.CommitTimeoutSec != 45 || req.Key == "" || req.Config.Mode != "server" || req.Config.Bind != "127.0.0.1" || req.Config.Ports[0] != fmt.Sprintf("%d/tcp", n.APIPort) {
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
	cfg := store.NodeWTMgmtConfig{LocalBindPort: port, Carrier: "tcp+tls"}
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
	checkWTReport(t, p.wtFullCheck(t.Context(), active), "core_entry", "core_exit", "connectivity", "mtls_echo")
	ctx := t.Context()
	wantPorts := maps.Clone(active.PerLegPorts)
	if len(wantPorts) != 2 || !maps.Equal(mgmtTunnel(saved).PerLegPorts, wantPorts) {
		t.Error("bonded ports missing from persisted management state")
	}
	before, ok := p.WatTunnel.TunnelStatus(wtName(active))
	if !ok || !before.Running {
		t.Fatal("missing initial client")
	}
	// Pre-migration nodes can have no cached leg map. The tunnel row is authoritative.
	if _, err := p.DB.Pool.Exec(ctx, `UPDATE nodes SET mgmt_wt=mgmt_wt-'per_leg_ports' WHERE id=$1`, n.ID); err != nil {
		t.Fatal(err)
	}
	checkClient := func(stage string) {
		t.Helper()
		st, ok := p.WatTunnel.TunnelStatus(wtName(active))
		if !ok || !st.Running || st.ConfigHash != before.ConfigHash {
			t.Errorf("%s changed management client endpoints", stage)
		}
	}
	for _, recovery := range []struct {
		name string
		run  func(context.Context)
	}{{"startup", p.restoreLocalWatTunnels}, {"autoheal", p.refreshWT}} {
		if err := p.WatTunnel.RemoveTunnel(wtName(active)); err != nil {
			t.Fatal(err)
		}
		recovery.run(ctx)
		checkClient(recovery.name)
	}
	edit := func(tlsPort int) error {
		body := fmt.Sprintf(`{"per_leg_ports":{"tls":%d}}`, tlsPort)
		_, err := p.mutateWT(httptest.NewRequest("PUT", "/", strings.NewReader(body)), active.ID, "update")
		return err
	}
	reject.Store(true)
	count := staged.Load()
	if err := edit(n.APIPort); err == nil || !strings.Contains(err.Error(), "node API port") || staged.Load() != count {
		t.Errorf("API conflict reached stage: %v", err)
	}
	if err := edit(wantPorts["tcp"]); !errors.Is(err, errWTConflict) {
		t.Errorf("duplicate listener: %v", err)
	}
	if err := edit(4301); err == nil {
		t.Error("accepted rejected cutover")
	}
	got, err := p.DB.GetWatTunnel(ctx, active.ID)
	if err != nil || !maps.Equal(got.PerLegPorts, wantPorts) || got.DesiredRev != active.DesiredRev {
		t.Errorf("rollback lost saved leg ports: %v", err)
	}
	listens, _ := restored.Load().(map[string]string)
	for leg, port := range wantPorts {
		if listens[leg] != fmt.Sprintf(":%d", port) {
			t.Errorf("rollback lost %s listener: %v", leg, listens)
		}
	}
	checkClient("rollback")
	reject.Store(false)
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

func TestWatTunnelReverseUDPSharedExit(t *testing.T) {
	p := &Panel{DB: store.OpenTestDB(t)}
	seen := map[string]bool{}
	for i, carrier := range []string{"fortress", "fortress", "tls+wss+udp", "tls+wss+udp", "udp"} {
		v := store.WatTunnel{Name: fmt.Sprintf("reverse-%d", i), EntryNodeID: int64(i + 1), ExitNodeID: 9, Carrier: carrier, ReverseMode: true, WGIface: fmt.Sprintf("dnswt%d", i+1)}
		if err := p.allocateWTPorts(t.Context(), &v); err != nil {
			t.Fatal(err)
		}
		if _, err := p.DB.SaveWatTunnel(t.Context(), &v); err != nil {
			t.Fatal(err)
		}
		cfg, err := wtConfig(&v, false, "203.0.113.1", v.WGListenPort)
		if err != nil {
			t.Fatal(err)
		}
		port, listen, peer := v.PerLegPorts["udp"], cfg.PerLegListens["udp"], cfg.PerLegPeers["udp"]
		if carrier == "udp" {
			port, listen, peer = v.TransportPort, cfg.Listen, cfg.Peer
		}
		if port == 0 || seen[listen] || listen != fmt.Sprintf(":%d", port) || peer != "203.0.113.1"+listen {
			t.Errorf("%s reverse UDP port %d, listener %q, peer %q", carrier, port, listen, peer)
		}
		seen[listen] = true
	}
}

func TestWatTunnelManagementPortCopies(t *testing.T) {
	v := store.WatTunnel{ID: 1, Carrier: "tcp+tls", PerLegPorts: map[string]int{"tcp": 4810, "tls": 4811}}
	n := store.Node{ID: 2, MgmtWT: wtMgmtConfig(&v, "direct")}
	v.PerLegPorts["tcp"] = 4812
	restored := mgmtTunnel(&n)
	if !maps.Equal(restored.PerLegPorts, map[string]int{"tcp": 4810, "tls": 4811}) {
		t.Fatal("management snapshot lost or shared ports")
	}
	restored.PerLegPorts["tls"] = 4813
	if mgmtTunnel(&n).PerLegPorts["tls"] != 4811 {
		t.Error("restored tunnel aliases node state")
	}
}

func TestWatTunnelManagementEditDecodeIsolation(t *testing.T) {
	for _, body := range []string{`{"per_leg_ports":{"tls":4810}}`, `{"per_leg_ports":{"tls":4812},"name":5}`} {
		old := store.WatTunnel{ID: 1, Name: "mgmt", ExitNodeID: 2, Purpose: wattunnel.PurposeMgmt, Carrier: "tcp+tls", PerLegPorts: map[string]int{"tcp": 4810, "tls": 4811}}
		candidate := old
		_, _ = wtEdit(httptest.NewRequest("PUT", "/", strings.NewReader(body)), &candidate)
		if old.PerLegPorts["tls"] != 4811 {
			t.Errorf("decode modified rollback snapshot: %v", old.PerLegPorts)
		}
	}
}

func TestWatTunnelDisabledPortConflict(t *testing.T) {
	p := wtIntegrationPanel(t)
	a := wtIntegrationNode(t, p, "entry", false)
	b := wtIntegrationNode(t, p, "exit", true)
	create := func(name string, port int) (*store.WatTunnel, error) {
		body := fmt.Sprintf(`{"name":%q,"enabled":false,"entry_node_id":%d,"exit_node_id":%d,"carrier":"tcp+tls","per_leg_ports":{"tls":%d}}`, name, a.n.ID, b.n.ID, port)
		return p.mutateWT(httptest.NewRequest("POST", "/", strings.NewReader(body)), 0, "create")
	}
	if _, err := create("first", 4850); err != nil {
		t.Fatal(err)
	}
	if _, err := create("duplicate", 4850); !errors.Is(err, errWTConflict) {
		t.Errorf("disabled create: %v", err)
	}
	v, err := create("second", 4851)
	if err != nil {
		t.Fatal(err)
	}
	for _, body := range []string{`{"per_leg_ports":{"tls":4850}}`, `{"per_leg_ports":{"wss":4852}}`} {
		if _, err = p.mutateWT(httptest.NewRequest("PUT", "/", strings.NewReader(body)), v.ID, "update"); err == nil {
			t.Errorf("accepted disabled edit %s", body)
		}
	}
	got, err := p.DB.GetWatTunnel(t.Context(), v.ID)
	if err != nil || !maps.Equal(got.PerLegPorts, v.PerLegPorts) {
		t.Fatalf("disabled edit corrupted allocation: %v", err)
	}
}

func TestBackupWatTunnelPortConflicts(t *testing.T) {
	p, _ := openTestPanel(t)
	ctx := t.Context()
	for _, v := range []store.WatTunnel{
		{Name: "first", Carrier: "tcp+tls", EntryNodeID: 1, ExitNodeID: 2, TransportPort: 4800, PerLegPorts: map[string]int{"tls": 4801}},
		{Name: "second", Carrier: "tcp+tls", EntryNodeID: 1, ExitNodeID: 2, MetricsPort: 4802},
	} {
		if _, err := p.DB.SaveWatTunnel(ctx, &v); err != nil {
			t.Fatal(err)
		}
	}
	snap, err := p.exportSnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, ports := range []map[string]int{{"tcp": 4800}, {"tcp": 4801}, {"tcp": 4802}, {"tcp": 4803, "tls": 4803}, {"udp": 4804}} {
		snap.WatTunnels[1].PerLegPorts = ports
		if err := p.importSnapshot(ctx, snap); err == nil {
			t.Errorf("imported conflicting backup %v", ports)
		}
		got, err := p.DB.GetWatTunnelByName(ctx, "second")
		if err != nil || len(got.PerLegPorts) != 0 {
			t.Errorf("restore changed live rows: %v", err)
		}
	}
	snap.WatTunnels[1].PerLegPorts = map[string]int{}
	if err := p.importSnapshot(ctx, snap); err != nil {
		t.Fatalf("empty leg map: %v", err)
	}
}

func TestBackupWatTunnelNodeLegConflicts(t *testing.T) {
	p, _ := openTestPanel(t)
	n := &store.Node{Name: "managed"}
	if err := p.DB.SaveNode(n); err != nil {
		t.Fatal(err)
	}
	row := store.WatTunnel{Name: "bond", EntryNodeID: 1, ExitNodeID: 2, Carrier: "tcp+tls", PerLegPorts: map[string]int{"tls": 4510}}
	if _, err := p.DB.SaveWatTunnel(t.Context(), &row); err != nil {
		t.Fatal(err)
	}
	mgmt := store.WatTunnel{Name: "mgmt", Purpose: wattunnel.PurposeMgmt, ExitNodeID: n.ID, Carrier: "tcp+tls", PerLegPorts: map[string]int{"tls": 4511}}
	if _, err := p.DB.SaveWatTunnel(t.Context(), &mgmt); err != nil {
		t.Fatal(err)
	}
	snap, err := p.exportSnapshot(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{`{"carrier":"tcp+tls","per_leg_ports":{"udp":4500}}`, `{"carrier":"tcp+tls","per_leg_ports":{"tls":4510}}`} {
		snap.Nodes[0].MgmtWT = json.RawMessage(raw)
		if err := p.importSnapshot(t.Context(), snap); err == nil {
			t.Errorf("accepted invalid management fallback %s", raw)
		}
	}
	n.MgmtWT = wtMgmtConfig(&mgmt, "direct")
	snap.Nodes[0].MgmtWT, err = json.Marshal(n.MgmtWT)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.importSnapshot(t.Context(), snap); err != nil {
		t.Fatalf("rejected management mirror: %v", err)
	}
	n.MgmtWT.PerLegPorts["tls"] = 4510
	snap.Nodes[0].MgmtWT, err = json.Marshal(n.MgmtWT)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.importSnapshot(t.Context(), snap); err == nil {
		t.Error("management mirror collides with another tunnel")
	}
}

func TestWatTunnelEditCarrierMembership(t *testing.T) {
	old := store.WatTunnel{ID: 1, Name: "test", EntryNodeID: 1, ExitNodeID: 2, Carrier: "tcp+tls", PerLegPorts: map[string]int{"tcp": 4710, "tls": 4711}}
	for _, tc := range []struct {
		body string
		want map[string]int
	}{
		{`{"carrier":"tls+wss"}`, map[string]int{"tls": 4711}},
		{`{"carrier":"tls+wss","per_leg_ports":{"wss":4712}}`, map[string]int{"tls": 4711, "wss": 4712}},
		{`{"carrier":"udp"}`, nil},
	} {
		v := old
		_, err := wtEdit(httptest.NewRequest("PUT", "/", strings.NewReader(tc.body)), &v)
		if err != nil || !maps.Equal(v.PerLegPorts, tc.want) {
			t.Errorf("%s: got %v, %v", tc.body, v.PerLegPorts, err)
		}
	}
	v := old
	if _, err := wtEdit(httptest.NewRequest("PUT", "/", strings.NewReader(`{"carrier":"tls+wss","per_leg_ports":{"tcp":4710}}`)), &v); err == nil {
		t.Error("accepted explicitly requested port for a removed leg")
	}
}
