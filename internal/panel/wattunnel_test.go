package panel

import (
	"bytes"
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
	if len(routes) != 33 {
		t.Fatalf("%d routes", len(routes))
	}
	m := http.NewServeMux()
	seen := map[string]bool{}
	for _, r := range routes {
		if r.Auth != "admin" || r.AllowReseller || r.h == nil {
			t.Errorf("unprotected %s", r.Path)
		}
		seen[r.Method+" "+r.Path] = true
		m.HandleFunc(r.Method+" "+r.Path, r.h)
	}
	for _, want := range []string{"POST /wattunnel/parse-uri", "GET /wattunnel/tunnels/{id}/external-snippet"} {
		if !seen[want] {
			t.Errorf("missing expected route %s", want)
		}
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
	mu           sync.Mutex
	n            *store.Node
	specs        map[string]node.WatTunnelEnsureRequest
	reject       atomic.Bool
	deletes      atomic.Int32
	removeKeys   []string
	staleWG      atomic.Bool
	dropRuntime  atomic.Bool
	entryPubKey  string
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
	f.entryPubKey = pub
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
		f.removeKeys = append(f.removeKeys, r.URL.Query().Get("remove_key"))
		f.mu.Unlock()
		f.deletes.Add(1)
		writeJSON(w, map[string]bool{"ok": true})
	})
	status := func(req node.WatTunnelEnsureRequest) wattunnel.WGStatus {
		hsUnix := time.Now().Unix()
		ageSec := int64(5)
		if f.staleWG.Load() {
			hsUnix = time.Now().Add(-10 * time.Minute).Unix()
			ageSec = 600
		}
		return wattunnel.WGStatus{Interface: req.Config.Name, Up: true, MTU: 1360, Peers: []wattunnel.WGPeerStatus{{PublicKey: req.WGConfig.Peers[0].PublicKey, LatestHandshakeUnix: hsUnix, HandshakeAgeSec: ageSec}}}
	}
	mux.HandleFunc("GET /v1/wattunnel/status", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		st := node.WatTunnelStatusResponse{Core: wattunnel.CoreStatus{Installed: true}, WGPreflight: wattunnel.WGPreflightResult{OK: true}}
		if !f.dropRuntime.Load() {
			for name, req := range f.specs {
				st.Tunnels = append(st.Tunnels, wattunnel.TunnelRuntimeStatus{Name: name, Running: true, Stats: &wattunnel.LiveStats{Alive: true}})
				st.WGInterfaces = append(st.WGInterfaces, status(req))
			}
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

func TestParseWat1URI(t *testing.T) {
	_, wgPub, err := wattunnel.GenerateWGKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	const secretPSK = "VerySecretWatTunnelKey0123456789abcdef=="

	// Base64 URL-safe JSON payload
	payload := map[string]any{
		"endpoint":    "exit.example.org:443",
		"carrier":     "wss",
		"psk":         secretPSK,
		"reverse":     true,
		"sni":         "cdn.example.org",
		"host":        "cdn.example.org",
		"path":        "/tunnel",
		"fingerprint": "chrome",
		"wg_pub":      wgPub,
	}
	rawJSON, _ := json.Marshal(payload)
	b64URI := "wat1:" + base64.RawURLEncoding.EncodeToString(rawJSON)

	parsed, err := ParseWat1URI(b64URI)
	if err != nil {
		t.Fatalf("ParseWat1URI(base64 JSON): %v", err)
	}
	if parsed.Endpoint != "exit.example.org:443" || parsed.Carrier != "wss" || parsed.PSK != secretPSK || !parsed.HasPSK ||
		!parsed.Reverse || parsed.SNI != "cdn.example.org" || parsed.Host != "cdn.example.org" || parsed.Path != "/tunnel" ||
		parsed.Fingerprint != "chrome" || parsed.WGPub != wgPub {
		t.Fatalf("unexpected parsed URI: %+v", parsed)
	}
	// JSON serialization MUST NEVER expose the PSK.
	encoded, err := json.Marshal(parsed)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), secretPSK) || strings.Contains(string(encoded), `"psk"`) || !strings.Contains(string(encoded), `"has_psk":true`) {
		t.Fatalf("ParsedWat1 JSON exposed secret or missed has_psk: %s", string(encoded))
	}

	// Standard base64 JSON with padding + IPv6 literal endpoint
	v6JSON := `{"endpoint":"[2001:db8::9]:8443","carrier":"tls","key":"` + secretPSK + `","fp":"firefox"}`
	v6Parsed, err := ParseWat1URI("wat1:" + base64.StdEncoding.EncodeToString([]byte(v6JSON)))
	if err != nil || v6Parsed.Endpoint != "[2001:db8::9]:8443" || v6Parsed.Carrier != "tls" || v6Parsed.Fingerprint != "firefox" || !v6Parsed.HasPSK {
		t.Fatalf("ParseWat1URI(std base64 IPv6): %+v, err=%v", v6Parsed, err)
	}

	// Query-style wat1://host:port?...
	qURI := fmt.Sprintf("wat1://203.0.113.20:443?carrier=tls&psk=%s&sni=edge.example.com&fp=safari&wg_pub=%s",
		strings.ReplaceAll(secretPSK, "=", "%3D"), strings.ReplaceAll(strings.ReplaceAll(wgPub, "+", "%2B"), "=", "%3D"))
	qParsed, err := ParseWat1URI(qURI)
	if err != nil || qParsed.Endpoint != "203.0.113.20:443" || qParsed.Carrier != "tls" || qParsed.PSK != secretPSK || !qParsed.HasPSK || qParsed.SNI != "edge.example.com" || qParsed.Fingerprint != "safari" || qParsed.WGPub != wgPub {
		t.Fatalf("ParseWat1URI(query URL): %+v, err=%v", qParsed, err)
	}

	// Bare query-style wat1:endpoint=...&...
	bareURI := "wat1:endpoint=203.0.113.21:8443&carrier=udp&psk=" + strings.ReplaceAll(secretPSK, "=", "%3D")
	bareParsed, err := ParseWat1URI(bareURI)
	if err != nil || bareParsed.Endpoint != "203.0.113.21:8443" || bareParsed.Carrier != "udp" || bareParsed.PSK != secretPSK {
		t.Fatalf("ParseWat1URI(bare query): %+v, err=%v", bareParsed, err)
	}

	// Invalid / malformed / oversized / secret redaction cases
	badCases := map[string]string{
		"empty":          "",
		"wrong_scheme":   "https://exit.example.org:443?psk=" + secretPSK,
		"oversized":      "wat1:" + strings.Repeat("A", 9000),
		"control_char":   "wat1:endpoint=exit.example.org:443&psk=" + secretPSK + "\n",
		"nul_char":       "wat1:endpoint=exit.example.org:443\x00&psk=" + secretPSK,
		"bad_base64":     "wat1:!!!not-base64!!!",
		"missing_ep":     "wat1:" + base64.RawURLEncoding.EncodeToString([]byte(`{"carrier":"tls","psk":"`+secretPSK+`"}`)),
		"bad_ep":         "wat1:" + base64.RawURLEncoding.EncodeToString([]byte(`{"endpoint":"no-port","psk":"`+secretPSK+`"}`)),
		"bad_carrier":    "wat1:" + base64.RawURLEncoding.EncodeToString([]byte(`{"endpoint":"1.2.3.4:443","carrier":"bogus","psk":"`+secretPSK+`"}`)),
		"bad_reverse":    "wat1:" + base64.RawURLEncoding.EncodeToString([]byte(`{"endpoint":"1.2.3.4:443","carrier":"gre","reverse":true,"psk":"`+secretPSK+`"}`)),
		"bad_wg_pub":     "wat1:" + base64.RawURLEncoding.EncodeToString([]byte(`{"endpoint":"1.2.3.4:443","wg_pub":"invalid","psk":"`+secretPSK+`"}`)),
		"bad_path":       "wat1:" + base64.RawURLEncoding.EncodeToString([]byte(`{"endpoint":"1.2.3.4:443","path":"no-slash","psk":"`+secretPSK+`"}`)),
		"bad_fp":         "wat1:" + base64.RawURLEncoding.EncodeToString([]byte(`{"endpoint":"1.2.3.4:443","fingerprint":"ie6","psk":"`+secretPSK+`"}`)),
		"unsafe_psk":     "wat1:" + base64.RawURLEncoding.EncodeToString([]byte(`{"endpoint":"1.2.3.4:443","psk":"bad key with spaces"}`)),
	}
	for name, uri := range badCases {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseWat1URI(uri); err == nil {
				t.Errorf("accepted invalid URI %s", name)
			} else if strings.Contains(err.Error(), secretPSK) {
				t.Errorf("error for %s leaked PSK: %v", name, err)
			}
		})
	}
}

func TestBuildExternalExitSnippet(t *testing.T) {
	_, entryPub, _ := wattunnel.GenerateWGKeyPair()
	_, exitPub, _ := wattunnel.GenerateWGKeyPair()
	const secretPSK = "TopSecretExternalPSK1234567890abcdef=="
	tun := &store.WatTunnel{
		ID:               7,
		Name:             "ext-de",
		Purpose:          wattunnel.PurposeEdgeTraffic,
		ExitMode:         store.WTExitModeExternal,
		ExternalEndpoint: "de-exit.example.com:8443",
		ExternalWGPub:    exitPub,
		Carrier:          "wss",
		Advanced:         json.RawMessage(`{"sni":"cdn.example.com","host":"cdn.example.com","path":"/ws","fingerprint":"chrome"}`),
		PSK:              secretPSK,
		HasPSK:           true,
		WGEnabled:        true,
		WGIface:          "dnswt7",
		WGSubnet:         "10.214.0.28/30",
		WGEntryIP:        "10.214.0.30",
		WGExitIP:         "10.214.0.29",
		WGEntryPub:       entryPub,
		WGExitPub:        exitPub,
		WGListenPort:     30007,
		WGMTU:            1360,
	}
	entry := &store.Node{ID: 3, Name: "edge-ir"}

	snipV4 := BuildExternalExitSnippet(tun, entry)
	rawV4, err := json.Marshal(snipV4)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawV4), secretPSK) {
		t.Fatal("v4 snippet leaked raw PSK")
	}
	if !strings.Contains(snipV4.WatTunnelCommand, "<YOUR_WATTUNNEL_PSK>") ||
		!strings.Contains(snipV4.WatTunnelConfig, "<YOUR_WATTUNNEL_PSK>") ||
		!strings.Contains(snipV4.WatTunnelCommand, ":8443") ||
		!strings.Contains(snipV4.WatTunnelCommand, "30007/udp") ||
		!strings.Contains(snipV4.WireGuardConfig, "Address = 10.214.0.29/30") ||
		!strings.Contains(snipV4.WireGuardConfig, "PublicKey = "+entryPub) ||
		!strings.Contains(snipV4.WireGuardConfig, "AllowedIPs = 10.214.0.30/32") ||
		strings.Contains(snipV4.WireGuardConfig, "fd14:214:") ||
		len(snipV4.Notes) == 0 {
		t.Fatalf("unexpected v4 snippet: %+v", snipV4)
	}

	// Dual-stack IPv6 snippet
	tun.IPv6Enabled = true
	tun.IPv6Subnet = "fd14:214:7::/126"
	tun.WGEntryIP6 = "fd14:214:7::2"
	tun.WGExitIP6 = "fd14:214:7::1"
	snipV6 := BuildExternalExitSnippet(tun, entry)
	rawV6, err := json.Marshal(snipV6)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawV6), secretPSK) {
		t.Fatal("v6 snippet leaked raw PSK")
	}
	if !snipV6.IPv6Enabled ||
		!strings.Contains(snipV6.WireGuardConfig, "Address = 10.214.0.29/30, fd14:214:7::1/126") ||
		!strings.Contains(snipV6.WireGuardConfig, "AllowedIPs = 10.214.0.30/32, fd14:214:7::2/128") ||
		!strings.Contains(snipV6.FirewallCommands, "net.ipv6.conf.all.forwarding=1") {
		t.Fatalf("unexpected v6 snippet: %+v", snipV6)
	}
}

func TestWatTunnelExternalExitLifecycleAndRollback(t *testing.T) {
	p := wtIntegrationPanel(t)
	a := wtIntegrationNode(t, p, "entry-ext", false)
	managedExit := wtIntegrationNode(t, p, "managed-exit", true)

	_, extPub, err := wattunnel.GenerateWGKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	const secretPSK = "ExternalLifecycleSecretKey0123456789abcd=="
	uriPayload, _ := json.Marshal(map[string]any{
		"endpoint": "203.0.113.77:8443",
		"carrier":  "tls",
		"psk":      secretPSK,
		"sni":      "cdn.example.net",
		"wg_pub":   extPub,
	})
	wat1URI := "wat1:" + base64.RawURLEncoding.EncodeToString(uriPayload)

	w := &webServer{p: p}
	mux := http.NewServeMux()
	for _, route := range w.wtRoutes() {
		mux.HandleFunc(route.Method+" "+route.Path, route.h)
	}

	// 1. POST /wattunnel/parse-uri must return non-secret fields + has_psk=true and NEVER raw PSK.
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest("POST", "/wattunnel/parse-uri", strings.NewReader(fmt.Sprintf(`{"uri":%q}`, wat1URI))))
	if rr.Code != 200 || strings.Contains(rr.Body.String(), secretPSK) || !strings.Contains(rr.Body.String(), `"has_psk":true`) || !strings.Contains(rr.Body.String(), `"endpoint":"203.0.113.77:8443"`) {
		t.Fatalf("parse-uri failed: status=%d body=%s", rr.Code, rr.Body.String())
	}

	// 2. Create external exit tunnel via POST /wattunnel/tunnels with wat1_uri + ipv6_enabled.
	createBody := fmt.Sprintf(`{"name":"ext-tun","entry_node_id":%d,"wat1_uri":%q,"ipv6_enabled":true}`, a.n.ID, wat1URI)
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest("POST", "/wattunnel/tunnels", strings.NewReader(createBody)))
	if rr.Code != 200 {
		t.Fatalf("create external tunnel failed: status=%d body=%s", rr.Code, rr.Body.String())
	}
	if strings.Contains(rr.Body.String(), secretPSK) {
		t.Fatal("create external tunnel leaked raw PSK in JSON response")
	}
	var created store.WatTunnel
	if err := json.Unmarshal(rr.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created.ExitMode != store.WTExitModeExternal || created.ExitNodeID != 0 || created.ExternalEndpoint != "203.0.113.77:8443" ||
		created.ExternalWGPub != extPub || created.WGExitPub != extPub || !created.HasPSK || !created.IPv6Enabled ||
		!strings.HasPrefix(created.IPv6Subnet, "fd14:214:") || created.DeployStatus != "active" ||
		created.AppliedEntryRev != created.DesiredRev || created.AppliedExitRev != created.DesiredRev {
		t.Fatalf("unexpected external tunnel state: %+v", created)
	}
	// Verify Entry node received client config pointing to ExternalEndpoint and WG peer with ExternalWGPub.
	a.mu.Lock()
	entrySpec, ok := a.specs[created.WGIface]
	a.mu.Unlock()
	if !ok || entrySpec.Config.Peer != "203.0.113.77:8443" || entrySpec.Key != secretPSK || entrySpec.WGConfig.Peers[0].PublicKey != extPub {
		t.Fatalf("entry spec mismatch: ok=%v spec=%+v", ok, entrySpec)
	}
	// Verify exit_external_skipped stage was recorded.
	foundSkip := false
	for _, st := range created.DeployStages {
		if st.Stage == "exit_external_skipped" && st.Status == "ok" {
			foundSkip = true
		}
	}
	if !foundSkip {
		t.Fatalf("missing exit_external_skipped stage: %+v", created.DeployStages)
	}

	// 3. GET /wattunnel/tunnels/{id}/external-snippet returns snippet without raw PSK.
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest("GET", fmt.Sprintf("/wattunnel/tunnels/%d/external-snippet", created.ID), nil))
	if rr.Code != 200 || strings.Contains(rr.Body.String(), secretPSK) {
		t.Fatalf("external-snippet failed or leaked PSK: status=%d body=%s", rr.Code, rr.Body.String())
	}
	var snippet ExternalExitSnippet
	if err := json.Unmarshal(rr.Body.Bytes(), &snippet); err != nil {
		t.Fatalf("unmarshal external-snippet: %v", err)
	}
	if !strings.Contains(snippet.WatTunnelConfig, "<YOUR_WATTUNNEL_PSK>") ||
		!strings.Contains(snippet.WatTunnelCommand, "<YOUR_WATTUNNEL_PSK>") ||
		!strings.Contains(snippet.WireGuardConfig, created.WGExitIP6) ||
		!strings.Contains(snippet.WireGuardConfig, created.WGEntryIP6) {
		t.Fatalf("unexpected external-snippet content: %+v", snippet)
	}

	// 4. Managed tunnel returns 400 on external-snippet.
	managed, err := p.mutateWT(httptest.NewRequest("POST", "/", strings.NewReader(fmt.Sprintf(`{"name":"managed-tun","entry_node_id":%d,"exit_node_id":%d}`, a.n.ID, managedExit.n.ID))), 0, "create")
	if err != nil {
		t.Fatal(err)
	}
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest("GET", fmt.Sprintf("/wattunnel/tunnels/%d/external-snippet", managed.ID), nil))
	if rr.Code != 400 {
		t.Fatalf("expected 400 for managed tunnel external-snippet, got %d: %s", rr.Code, rr.Body.String())
	}

	// 5. Inspect, full-check, logs, and diagnostics work cleanly for external exit without touching any remote exit.
	for _, ep := range []struct {
		method, path, body string
	}{
		{"GET", fmt.Sprintf("/wattunnel/tunnels/%d/inspect", created.ID), ""},
		{"POST", fmt.Sprintf("/wattunnel/tunnels/%d/full-check", created.ID), ""},
		{"GET", fmt.Sprintf("/wattunnel/tunnels/%d/logs", created.ID), ""},
		{"POST", fmt.Sprintf("/wattunnel/tunnels/%d/test", created.ID), ""},
		{"POST", "/wattunnel/diagnostics", fmt.Sprintf(`{"tunnel_id":%d,"type":"wg_handshake"}`, created.ID)},
	} {
		rr = httptest.NewRecorder()
		mux.ServeHTTP(rr, httptest.NewRequest(ep.method, ep.path, strings.NewReader(ep.body)))
		if rr.Code != 200 || strings.Contains(rr.Body.String(), secretPSK) {
			t.Fatalf("%s %s failed or leaked secret: status=%d body=%s", ep.method, ep.path, rr.Code, rr.Body.String())
		}
	}
	// Requesting exit-side history on an external tunnel must be rejected cleanly with 400.
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest("GET", fmt.Sprintf("/wattunnel/tunnels/%d/history?side=exit", created.ID), nil))
	if rr.Code != 400 {
		t.Fatalf("expected 400 for external exit-side history, got %d: %s", rr.Code, rr.Body.String())
	}
	// Verify wtIPv6SpecParams helper for dual-stack tunnel.
	if l6, p6, bits6, ok6 := wtIPv6SpecParams(&created, true); !ok6 || l6 != created.WGEntryIP6 || p6 != created.WGExitIP6 || bits6 != 126 {
		t.Fatalf("wtIPv6SpecParams(entry): %q %q %d %v", l6, p6, bits6, ok6)
	}
	if l6, p6, bits6, ok6 := wtIPv6SpecParams(&created, false); !ok6 || l6 != created.WGExitIP6 || p6 != created.WGEntryIP6 || bits6 != 126 {
		t.Fatalf("wtIPv6SpecParams(exit): %q %q %d %v", l6, p6, bits6, ok6)
	}

	// 6. Rollback on Entry deploy failure for an external tunnel.
	a.reject.Store(true)
	beforeDeletes := a.deletes.Load()
	failBody := fmt.Sprintf(`{"name":"ext-fail","entry_node_id":%d,"exit_mode":"external","external_endpoint":"203.0.113.88:443","external_wg_pub":%q}`, a.n.ID, extPub)
	failedTun, err := p.mutateWT(httptest.NewRequest("POST", "/", strings.NewReader(failBody)), 0, "create")
	if err == nil || failedTun == nil || failedTun.DeployStatus != "failed" || a.deletes.Load() != beforeDeletes+1 {
		t.Fatalf("external rollback failed: err=%v tun=%+v deletes=%d", err, failedTun, a.deletes.Load())
	}
	a.reject.Store(false)

	// 7. Teardown / DeleteTunnel skips Exit mTLS cleanly.
	if err := p.DeleteTunnel(t.Context(), created.ID, false); err != nil {
		t.Fatalf("delete external tunnel: %v", err)
	}
	if _, err := p.DB.GetWatTunnel(t.Context(), created.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("external tunnel still exists after delete: %v", err)
	}
}

func TestBackupWatTunnelPreV2Compat(t *testing.T) {
	p, _ := openTestPanel(t)
	ctx := t.Context()
	v := store.WatTunnel{Name: "pre-v2", EntryNodeID: 1, ExitNodeID: 2, Carrier: "udp", TransportPort: 4412}
	if _, err := p.DB.SaveWatTunnel(ctx, &v); err != nil {
		t.Fatal(err)
	}
	snap := &backupSnapshot{Version: 2}
	if err := p.DB.Pool.QueryRow(ctx, `SELECT jsonb_agg(to_jsonb(t) - 'exit_mode' - 'external_endpoint' - 'external_wg_pub' - 'ipv6_enabled' - 'ipv6_subnet' - 'wg_entry_ip6' - 'wg_exit_ip6') FROM wattunnel_tunnels t`).Scan(&snap.WatTunnels); err != nil {
		t.Fatal(err)
	}
	if err := p.importSnapshot(ctx, snap); err != nil {
		t.Fatalf("importSnapshot pre-v2: %v", err)
	}
	got, err := p.DB.GetWatTunnel(ctx, v.ID)
	if err != nil || got.ExitMode != store.WTExitModeManaged || got.ExternalEndpoint != "" || got.ExternalWGPub != "" || got.IPv6Enabled || got.IPv6Subnet != "" || got.WGEntryIP6 != "" || got.WGExitIP6 != "" {
		t.Fatalf("pre-v2 restore mismatch: %+v, err=%v", got, err)
	}
}

func TestExternalExitSnippetShellSafetyAndIPv6RA(t *testing.T) {
	// Direct shellQuote unit assertions.
	for in, want := range map[string]string{
		"":                `''`,
		"wss":             `'wss'`,
		"a'b":             `'a'\''b'`,
		"$(id);`whoami`":  `'$(id);` + "`whoami`" + `'`,
		"'; rm -rf /; '":  `''\''; rm -rf /; '\'''`,
	} {
		if got := shellQuote(in); got != want {
			t.Errorf("shellQuote(%q) = %q, want %q", in, got, want)
		}
	}

	_, entryPub, _ := wattunnel.GenerateWGKeyPair()
	_, exitPub, _ := wattunnel.GenerateWGKeyPair()
	const secretPSK = "ShellSafetySecretPSK0123456789abcdef=="
	tun := &store.WatTunnel{
		ID:               9,
		Name:             "ext-shell",
		Purpose:          wattunnel.PurposeEdgeTraffic,
		ExitMode:         store.WTExitModeExternal,
		ExternalEndpoint: "ext.example.com:8443",
		ExternalWGPub:    exitPub,
		Carrier:          "wss'$(id)",
		Advanced:         json.RawMessage(`{"sni":"cdn.example.com;id","host":"host$(uname)","path":"/ws'quote","fingerprint":"chrome` + "`id`" + `"}`),
		PSK:              secretPSK,
		HasPSK:           true,
		WGEnabled:        true,
		WGIface:          "dnswt9;rm -rf /", // malicious iface must be rejected/sanitized
		WGSubnet:         "10.214.0.36/30",
		WGEntryIP:        "10.214.0.38",
		WGExitIP:         "10.214.0.37",
		WGEntryPub:       entryPub,
		WGExitPub:        exitPub,
		WGListenPort:     30009,
		WGMTU:            1360,
		IPv6Enabled:      true,
		IPv6Subnet:       "fd14:214:9::/126",
		WGEntryIP6:       "fd14:214:9::2",
		WGExitIP6:        "fd14:214:9::1",
	}
	snip := BuildExternalExitSnippet(tun, &store.Node{ID: 1, Name: "edge"})
	if snip.WGIface != "dnswt9" {
		t.Fatalf("malicious WGIface was not sanitized: %q", snip.WGIface)
	}
	// Preferred YAML config file invocation must be present.
	if !strings.Contains(snip.WatTunnelCommand, "wattunnel -config /etc/wattunnel/dnswt9.yaml") {
		t.Fatalf("expected preferred YAML config invocation, got: %s", snip.WatTunnelCommand)
	}
	// Every dynamic value in CLI fallback must be strictly single-quoted.
	for _, want := range []string{
		"--carrier " + shellQuote("wss'$(id)"),
		"--listen " + shellQuote(":8443"),
		"--ports " + shellQuote("30009/udp"),
		"--key " + shellQuote(externalExitPSKPlaceholder),
		"--sni " + shellQuote("cdn.example.com;id"),
		"--host " + shellQuote("host$(uname)"),
		"--path " + shellQuote("/ws'quote"),
		"--fp " + shellQuote("chrome`id`"),
	} {
		if !strings.Contains(snip.WatTunnelCommand, want) {
			t.Errorf("missing shell-quoted argument %s in command:\n%s", want, snip.WatTunnelCommand)
		}
	}
	if strings.Contains(snip.WatTunnelCommand, secretPSK) || strings.Contains(snip.FirewallCommands, secretPSK) {
		t.Fatal("snippet leaked raw PSK")
	}

	// I4: IPv6 forwarding must be guarded by set -e, default uplink detection, abort on empty, and accept_ra=2 BEFORE forwarding=1.
	fw := snip.FirewallCommands
	for _, token := range []string{
		"set -e",
		"ip -6 route show default",
		`if [ -z "$UPLINK" ]`,
		"exit 1",
		`sysctl -w net.ipv6.conf."$UPLINK".accept_ra=2`,
		"sysctl -w net.ipv6.conf.default.accept_ra=2",
		"sysctl -w net.ipv6.conf.all.forwarding=1",
	} {
		if !strings.Contains(fw, token) {
			t.Errorf("IPv6 firewall snippet missing %q:\n%s", token, fw)
		}
	}
	raUplinkIdx := strings.Index(fw, `net.ipv6.conf."$UPLINK".accept_ra=2`)
	raDefaultIdx := strings.Index(fw, "net.ipv6.conf.default.accept_ra=2")
	fwdIdx := strings.Index(fw, "net.ipv6.conf.all.forwarding=1")
	if !(raUplinkIdx > 0 && raDefaultIdx > raUplinkIdx && fwdIdx > raDefaultIdx) {
		t.Fatalf("accept_ra=2 must precede net.ipv6.conf.all.forwarding=1:\n%s", fw)
	}
	if strings.Contains(fw, "rm -rf") {
		t.Fatalf("malicious iface leaked into firewall commands:\n%s", fw)
	}

	// When IPv6 is disabled, IPv6 sysctls must not appear.
	tun.IPv6Enabled = false
	snipV4 := BuildExternalExitSnippet(tun, &store.Node{ID: 1, Name: "edge"})
	if strings.Contains(snipV4.FirewallCommands, "net.ipv6.conf") || strings.Contains(snipV4.FirewallCommands, "ip -6 route") {
		t.Fatalf("IPv4-only snippet should not contain IPv6 sysctls:\n%s", snipV4.FirewallCommands)
	}
}

func TestWatTunnelExternalExitBootstrapAndRollbackPreservesKey(t *testing.T) {
	p := wtIntegrationPanel(t)
	a := wtIntegrationNode(t, p, "entry-boot", false)
	managedExit := wtIntegrationNode(t, p, "exit-managed", true)
	_, extPub, err := wattunnel.GenerateWGKeyPair()
	if err != nil {
		t.Fatal(err)
	}

	w := &webServer{p: p}
	mux := http.NewServeMux()
	for _, route := range w.wtRoutes() {
		mux.HandleFunc(route.Method+" "+route.Path, route.h)
	}

	// 1. Saving a NEW disabled external exit tunnel (even without external_wg_pub)
	// must immediately allocate WGIface/ports/subnets and persist Entry WGEntryPub.
	draftBody := fmt.Sprintf(`{"name":"ext-draft","enabled":false,"entry_node_id":%d,"exit_mode":"external","external_endpoint":"203.0.113.90:443","ipv6_enabled":true}`, a.n.ID)
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest("POST", "/wattunnel/tunnels", strings.NewReader(draftBody)))
	if rr.Code != 200 {
		t.Fatalf("create disabled external draft failed: %d %s", rr.Code, rr.Body.String())
	}
	var draft store.WatTunnel
	if err := json.Unmarshal(rr.Body.Bytes(), &draft); err != nil {
		t.Fatal(err)
	}
	if draft.Enabled || draft.WGIface != fmt.Sprintf("dnswt%d", draft.ID) || draft.WGEntryPub != a.entryPubKey ||
		draft.WGListenPort == 0 || draft.LocalBindPort == 0 || draft.MetricsPort == 0 || draft.TransportPort == 0 ||
		draft.RouteSlot == 0 || draft.WGSubnet == "" || draft.WGEntryIP == "" || draft.WGExitIP == "" ||
		!draft.HasPSK || draft.IPv6Subnet == "" || draft.WGEntryIP6 == "" || draft.WGExitIP6 == "" {
		t.Fatalf("disabled external draft missing bootstrap fields: %+v", draft)
	}
	// External setup snippet must immediately expose the REAL Entry WG public key BEFORE activation.
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest("GET", fmt.Sprintf("/wattunnel/tunnels/%d/external-snippet", draft.ID), nil))
	if rr.Code != 200 {
		t.Fatalf("external-snippet on disabled draft failed: %d %s", rr.Code, rr.Body.String())
	}
	var snip ExternalExitSnippet
	if err := json.Unmarshal(rr.Body.Bytes(), &snip); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(snip.WireGuardConfig, "PublicKey = "+a.entryPubKey) || strings.Contains(snip.WireGuardConfig, "<ENTRY_WG_PUBLIC_KEY>") {
		t.Fatalf("snippet missing real Entry WG pubkey before activation:\n%s", snip.WireGuardConfig)
	}

	// 2. Rollback on failed activation of an external exit MUST pass remove_key=false
	// and preserve WGEntryPub so the operator can finish remote exit setup.
	a.reject.Store(true)
	a.mu.Lock()
	a.removeKeys = nil
	a.mu.Unlock()
	failCreateBody := fmt.Sprintf(`{"name":"ext-fail-rb","enabled":true,"entry_node_id":%d,"exit_mode":"external","external_endpoint":"203.0.113.91:443","external_wg_pub":%q}`, a.n.ID, extPub)
	failedExt, err := p.mutateWT(httptest.NewRequest("POST", "/", strings.NewReader(failCreateBody)), 0, "create")
	if err == nil || failedExt == nil || failedExt.DeployStatus != "failed" {
		t.Fatalf("expected failed external activation, got tun=%+v err=%v", failedExt, err)
	}
	a.mu.Lock()
	extRemoveKeys := append([]string(nil), a.removeKeys...)
	a.mu.Unlock()
	if len(extRemoveKeys) != 1 || extRemoveKeys[0] != "false" {
		t.Fatalf("external rollback must pass remove_key=false, got %v", extRemoveKeys)
	}
	savedFailed, err := p.DB.GetWatTunnel(t.Context(), failedExt.ID)
	if err != nil || savedFailed.WGEntryPub != a.entryPubKey {
		t.Fatalf("failed external tunnel lost WGEntryPub: %+v, err=%v", savedFailed, err)
	}

	// Also verify enabling the previously saved draft and failing preserves WGEntryPub and passes remove_key=false.
	a.mu.Lock()
	a.removeKeys = nil
	a.mu.Unlock()
	enableDraftBody := fmt.Sprintf(`{"enabled":true,"external_wg_pub":%q}`, extPub)
	if _, err := p.mutateWT(httptest.NewRequest("PUT", "/", strings.NewReader(enableDraftBody)), draft.ID, "edit"); err == nil {
		t.Fatal("expected draft activation to fail while entry rejects")
	}
	a.mu.Lock()
	draftRemoveKeys := append([]string(nil), a.removeKeys...)
	a.mu.Unlock()
	if len(draftRemoveKeys) != 1 || draftRemoveKeys[0] != "false" {
		t.Fatalf("external draft activation rollback must pass remove_key=false, got %v", draftRemoveKeys)
	}
	savedDraft, err := p.DB.GetWatTunnel(t.Context(), draft.ID)
	if err != nil || savedDraft.WGEntryPub != a.entryPubKey {
		t.Fatalf("draft lost WGEntryPub on failed activation: %+v, err=%v", savedDraft, err)
	}

	// Once the remote exit is ready (entry accepts), activation succeeds with the same Entry WG pubkey.
	a.reject.Store(false)
	activated, err := p.mutateWT(httptest.NewRequest("PUT", "/", strings.NewReader(enableDraftBody)), draft.ID, "edit")
	if err != nil || activated.DeployStatus != "active" || activated.WGEntryPub != a.entryPubKey {
		t.Fatalf("retry activation failed: tun=%+v err=%v", activated, err)
	}

	// Contrast: managed tunnel initial create rollback still removes the newly created key (remove_key=true).
	a.reject.Store(true)
	a.mu.Lock()
	a.removeKeys = nil
	a.mu.Unlock()
	managedBody := fmt.Sprintf(`{"name":"managed-fail-rb","entry_node_id":%d,"exit_node_id":%d}`, a.n.ID, managedExit.n.ID)
	if _, err := p.mutateWT(httptest.NewRequest("POST", "/", strings.NewReader(managedBody)), 0, "create"); err == nil {
		t.Fatal("expected managed create to fail while entry rejects")
	}
	a.mu.Lock()
	managedRemoveKeys := append([]string(nil), a.removeKeys...)
	a.mu.Unlock()
	if len(managedRemoveKeys) != 1 || managedRemoveKeys[0] != "true" {
		t.Fatalf("managed initial create rollback should pass remove_key=true, got %v", managedRemoveKeys)
	}
}

func TestWatTunnelRefreshExternalExitHealth(t *testing.T) {
	p := wtIntegrationPanel(t)
	a := wtIntegrationNode(t, p, "entry-health", false)
	_, extPub, err := wattunnel.GenerateWGKeyPair()
	if err != nil {
		t.Fatal(err)
	}

	createBody := fmt.Sprintf(`{"name":"ext-health","entry_node_id":%d,"exit_mode":"external","external_endpoint":"203.0.113.55:443","external_wg_pub":%q}`, a.n.ID, extPub)
	tun, err := p.mutateWT(httptest.NewRequest("POST", "/", strings.NewReader(createBody)), 0, "create")
	if err != nil {
		t.Fatalf("create external tunnel: %v", err)
	}
	// Backdate UpdatedAt so refreshWT always persists its freshly computed health.
	if _, err := p.DB.Pool.Exec(t.Context(), `UPDATE wattunnel_tunnels SET updated_at = now() - interval '2 minutes' WHERE id=$1`, tun.ID); err != nil {
		t.Fatal(err)
	}

	// Local panel has NO running tunnel for dnswt<id>. refreshWT MUST skip ExitNodeID=0
	// and compute health strictly from Entry runtime + Entry WG handshake.
	p.refreshWT(t.Context())
	got, err := p.DB.GetWatTunnel(t.Context(), tun.ID)
	if err != nil {
		t.Fatal(err)
	}
	var h struct {
		wtHealth
		Age *int64 `json:"wg_handshake_age_sec"`
	}
	if err := json.Unmarshal(got.HealthState, &h); err != nil {
		t.Fatalf("unmarshal health_state: %v (%s)", err, string(got.HealthState))
	}
	if !h.Connected || !h.Handshake || h.Error != "" || h.Age == nil || *h.Age != 5 {
		t.Fatalf("expected healthy external tunnel after refreshWT, got %+v (raw=%s)", h, string(got.HealthState))
	}

	// Stale WG handshake on Entry -> refreshWT marks Connected=false, Handshake=false.
	a.staleWG.Store(true)
	if _, err := p.DB.Pool.Exec(t.Context(), `UPDATE wattunnel_tunnels SET updated_at = now() - interval '2 minutes' WHERE id=$1`, tun.ID); err != nil {
		t.Fatal(err)
	}
	p.refreshWT(t.Context())
	got, err = p.DB.GetWatTunnel(t.Context(), tun.ID)
	if err != nil {
		t.Fatal(err)
	}
	h = struct {
		wtHealth
		Age *int64 `json:"wg_handshake_age_sec"`
	}{}
	if err := json.Unmarshal(got.HealthState, &h); err != nil {
		t.Fatal(err)
	}
	if h.Connected || h.Handshake {
		t.Fatalf("expected disconnected external tunnel on stale handshake, got %+v", h)
	}

	// Missing Entry runtime -> refreshWT records Entry error and Connected=false.
	a.dropRuntime.Store(true)
	if _, err := p.DB.Pool.Exec(t.Context(), `UPDATE wattunnel_tunnels SET updated_at = now() - interval '2 minutes' WHERE id=$1`, tun.ID); err != nil {
		t.Fatal(err)
	}
	p.refreshWT(t.Context())
	got, err = p.DB.GetWatTunnel(t.Context(), tun.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(got.HealthState, &h); err != nil {
		t.Fatal(err)
	}
	if h.Connected || h.Error == "" {
		t.Fatalf("expected Entry runtime error in health_state, got %+v", h)
	}
}

type fakeLocalWGRunner struct {
	mu       sync.Mutex
	cmds     []string
	nfts     []string
	links    map[string]bool
	v6Rules  map[string]bool
	v6Routes map[string]bool
}

func (f *fakeLocalWGRunner) LookPath(file string) (string, error) { return "/usr/sbin/" + file, nil }

func (f *fakeLocalWGRunner) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	return f.RunStdin(context.Background(), "", name, args...)
}

func (f *fakeLocalWGRunner) RunStdin(_ context.Context, stdin, name string, args ...string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	line := name + " " + strings.Join(args, " ")
	f.cmds = append(f.cmds, line)
	if name == "nft" && stdin != "" {
		f.nfts = append(f.nfts, stdin)
		return nil, nil
	}
	switch {
	case name == "ip" && len(args) >= 6 && args[0] == "-o" && args[1] == "-d" && args[2] == "link" && args[3] == "show" && args[4] == "dev":
		iface := args[5]
		if !f.links[iface] {
			return []byte("Device \"" + iface + "\" does not exist."), errors.New("exit status 1")
		}
		return []byte(fmt.Sprintf("9: %s: <POINTOPOINT,NOARP,UP,LOWER_UP> mtu 1360 qdisc noqueue state UNKNOWN mode DEFAULT group default \\    link/none  promiscuity 0 \\    wireguard numtxqueues 1", iface)), nil
	case name == "ip" && len(args) >= 4 && args[0] == "link" && args[1] == "add" && args[2] == "dev":
		f.links[args[3]] = true
		return nil, nil
	case name == "ip" && len(args) >= 4 && args[0] == "link" && args[1] == "del" && args[2] == "dev":
		delete(f.links, args[3])
		return nil, nil
	case name == "ip" && len(args) == 4 && args[0] == "-6" && args[1] == "route" && args[2] == "show" && args[3] == "default":
		return []byte("default via fe80::1 dev eth0 proto ra metric 1024 pref medium\n"), nil
	case name == "ip" && len(args) >= 3 && args[0] == "-6" && args[1] == "rule" && args[2] == "add":
		f.v6Rules[strings.Join(args[3:], " ")] = true
		return nil, nil
	case name == "ip" && len(args) >= 3 && args[0] == "-6" && args[1] == "rule" && args[2] == "del":
		delete(f.v6Rules, strings.Join(args[3:], " "))
		return nil, nil
	case name == "ip" && len(args) == 3 && args[0] == "-6" && args[1] == "rule" && args[2] == "list":
		var b strings.Builder
		for k := range f.v6Rules {
			// k looks like: fwmark 0x0d610000/0xffff0000 lookup 261 pref 1101
			fields := strings.Fields(k)
			if len(fields) == 6 {
				fmt.Fprintf(&b, "%s:\tfrom all fwmark %s lookup %s\n", fields[5], fields[1], fields[3])
			}
		}
		return []byte(b.String()), nil
	case name == "ip" && len(args) >= 3 && args[0] == "-6" && args[1] == "route" && args[2] == "replace":
		f.v6Routes[strings.Join(args[3:], " ")] = true
		return nil, nil
	case name == "ip" && len(args) >= 3 && args[0] == "-6" && args[1] == "route" && args[2] == "del":
		delete(f.v6Routes, strings.Join(args[3:], " "))
		return nil, nil
	case name == "ip" && len(args) == 5 && args[0] == "-6" && args[1] == "route" && args[2] == "show" && args[3] == "table":
		var b strings.Builder
		for k := range f.v6Routes {
			if strings.Contains(k, "table "+args[4]) {
				b.WriteString(strings.ReplaceAll(k, " table "+args[4], "") + "\n")
			}
		}
		return []byte(b.String()), nil
	}
	return nil, nil
}

func TestWatTunnelLocalHostIPv6EnsureAndRemove(t *testing.T) {
	p := wtIntegrationPanel(t)
	runner := &fakeLocalWGRunner{
		links:    map[string]bool{},
		v6Rules:  map[string]bool{},
		v6Routes: map[string]bool{},
	}
	p.WG = wattunnel.NewWGManager(p.Dir, runner)

	// Install dummy executable WatTunnel binary for local EnsureTunnel.
	binData := []byte("#!/bin/sh\nexec sleep 60\n")
	if err := os.WriteFile(p.WatTunnel.BinPath(), binData, 0700); err != nil {
		t.Fatal(err)
	}
	meta := fmt.Sprintf(`{"version":"test","sha256":"%x"}`, sha256.Sum256(binData))
	if err := os.WriteFile(filepath.Join(p.WatTunnel.Dir(), "bin", "meta.json"), []byte(meta), 0600); err != nil {
		t.Fatal(err)
	}

	localNode, err := p.DB.LocalNode()
	if err != nil {
		t.Fatal(err)
	}
	remoteNode := &store.Node{ID: 99, Name: "peer", Addr: "203.0.113.99", Enabled: true, Joined: true}

	_, peerPub, err := wattunnel.GenerateWGKeyPair()
	if err != nil {
		t.Fatal(err)
	}

	// 1. Local Entry dual-stack ensure & remove.
	entryTun := wtFixture(t, 5)
	entryTun.EntryNodeID = localNode.ID
	entryTun.ExitNodeID = remoteNode.ID
	entryTun.WGExitPub = peerPub
	entryTun.IPv6Enabled = true
	entryTun.IPv6Subnet = "fd14:214:5::/126"
	entryTun.WGEntryIP6 = "fd14:214:5::2"
	entryTun.WGExitIP6 = "fd14:214:5::1"

	h := wtHost{p: p, n: localNode}
	if err := h.ensure(t.Context(), &entryTun, wtHost{p: p, n: remoteNode}); err != nil {
		t.Fatalf("local entry ensure IPv6 failed: %v", err)
	}
	runner.mu.Lock()
	cmds := strings.Join(runner.cmds, "\n")
	nfts := strings.Join(runner.nfts, "\n")
	runner.cmds = nil
	runner.nfts = nil
	runner.mu.Unlock()
	if !strings.Contains(cmds, "ip -6 rule add fwmark 0x0d610000/0xffff0000 lookup 261 pref 1101") ||
		!strings.Contains(cmds, "ip -6 route replace default dev dnswt5 table 261 proto 147") ||
		!strings.Contains(nfts, "table ip6 dns_ui_wt_edge6 {") {
		t.Fatalf("local entry ensure missing IPv6 edge routing:\ncmds:\n%s\nnfts:\n%s", cmds, nfts)
	}

	if err := h.remove(t.Context(), &entryTun, false); err != nil {
		t.Fatalf("local entry remove IPv6 failed: %v", err)
	}
	runner.mu.Lock()
	cmds = strings.Join(runner.cmds, "\n")
	nfts = strings.Join(runner.nfts, "\n")
	runner.cmds = nil
	runner.nfts = nil
	runner.mu.Unlock()
	if !strings.Contains(cmds, "ip -6 rule del fwmark 0x0d610000/0xffff0000 lookup 261 pref 1101") ||
		!strings.Contains(nfts, "delete table ip6 dns_ui_wt_edge6") {
		t.Fatalf("local entry remove missing IPv6 edge cleanup:\ncmds:\n%s\nnfts:\n%s", cmds, nfts)
	}

	// 2. Local Exit dual-stack ensure & remove.
	exitTun := wtFixture(t, 6)
	exitTun.EntryNodeID = remoteNode.ID
	exitTun.ExitNodeID = localNode.ID
	exitTun.WGEntryPub = peerPub
	exitTun.IPv6Enabled = true
	exitTun.IPv6Subnet = "fd14:214:6::/126"
	exitTun.WGEntryIP6 = "fd14:214:6::2"
	exitTun.WGExitIP6 = "fd14:214:6::1"

	if err := h.ensure(t.Context(), &exitTun, wtHost{p: p, n: remoteNode}); err != nil {
		t.Fatalf("local exit ensure IPv6 failed: %v", err)
	}
	runner.mu.Lock()
	cmds = strings.Join(runner.cmds, "\n")
	nfts = strings.Join(runner.nfts, "\n")
	runner.cmds = nil
	runner.nfts = nil
	runner.mu.Unlock()
	if !strings.Contains(cmds, "sysctl -w net.ipv6.conf.eth0.accept_ra=2") ||
		!strings.Contains(cmds, "sysctl -w net.ipv6.conf.all.forwarding=1") ||
		!strings.Contains(nfts, "table ip6 dns_ui_wt_exit6 {") ||
		!strings.Contains(nfts, `iifname "dnswt6" oifname != "dnswt*" ip6 saddr fd14:214:6::/126 masquerade`) {
		t.Fatalf("local exit ensure missing IPv6 exit NAT:\ncmds:\n%s\nnfts:\n%s", cmds, nfts)
	}

	if err := h.remove(t.Context(), &exitTun, false); err != nil {
		t.Fatalf("local exit remove IPv6 failed: %v", err)
	}
	runner.mu.Lock()
	nfts = strings.Join(runner.nfts, "\n")
	runner.mu.Unlock()
	if !strings.Contains(nfts, "delete table ip6 dns_ui_wt_exit6") {
		t.Fatalf("local exit remove missing IPv6 exit NAT cleanup:\nnfts:\n%s", nfts)
	}
}

func TestBackupFederationShardsAndClients(t *testing.T) {
	ctx := t.Context()
	cfg, _ := store.TestDBConfig(t)
	p, err := OpenWithConfig(t.TempDir(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	t.Setenv("DNS_UI_DATABASE_URL", cfg.URL)
	if _, err := pki.LoadOrCreateCA(filepath.Join(p.Dir, "pki")); err != nil {
		t.Fatal(err)
	}
	if err := p.DB.SetAdmin("admin", "test-password"); err != nil {
		t.Fatal(err)
	}

	// Capture a pre-federation (empty federation tables) archive for backward-compat check.
	var emptyArchive bytes.Buffer
	if err := p.WriteBackup(&emptyArchive, ""); err != nil {
		t.Fatal(err)
	}

	secret := []byte("0123456789abcdef0123456789abcdef")
	shard1 := &store.FederationShard{
		Name:       "shard-eu",
		BaseURL:    "https://eu.example.com",
		APIToken:   "shard-eu-secret-token-1",
		Region:     "eu",
		Enabled:    true,
		MaxClients: 5000,
		Weight:     100,
	}
	if err := p.DB.CreateFederationShard(ctx, shard1, secret); err != nil {
		t.Fatal(err)
	}
	shard2 := &store.FederationShard{
		Name:       "shard-us",
		BaseURL:    "https://us.example.com",
		APIToken:   "shard-us-secret-token-2",
		Region:     "us",
		Enabled:    true,
		MaxClients: 8000,
		Weight:     80,
	}
	if err := p.DB.CreateFederationShard(ctx, shard2, secret); err != nil {
		t.Fatal(err)
	}
	var tokenEnc1 string
	if err := p.DB.Pool.QueryRow(ctx, `SELECT api_token_enc FROM federation_shards WHERE id=$1`, shard1.ID).Scan(&tokenEnc1); err != nil || tokenEnc1 == "" {
		t.Fatalf("expected non-empty api_token_enc: %q err=%v", tokenEnc1, err)
	}

	client1 := &store.FederationClient{
		ExternalID:     "ext-order-1",
		ShardID:        shard1.ID,
		RemoteClientID: 101,
		Username:       "alice",
		PlanName:       "pro",
		Status:         "active",
		IdempotencyKey: "idem-1",
		RequestHash:    "hash-1",
	}
	if err := p.DB.UpsertFederationClient(ctx, client1); err != nil {
		t.Fatal(err)
	}
	client2 := &store.FederationClient{
		ExternalID:     "ext-order-2",
		ShardID:        shard2.ID,
		RemoteClientID: 202,
		Username:       "bob",
		PlanName:       "starter",
		Status:         "active",
		IdempotencyKey: "idem-2",
		RequestHash:    "hash-2",
	}
	if err := p.DB.UpsertFederationClient(ctx, client2); err != nil {
		t.Fatal(err)
	}

	// 1. Plaintext backup MUST strip api_token_enc so shard credentials never leak.
	var plainArchive bytes.Buffer
	if err := p.WriteBackup(&plainArchive, ""); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(plainArchive.Bytes(), []byte(tokenEnc1)) {
		t.Fatal("plaintext backup leaked federation api_token_enc")
	}

	// 2. Encrypted backup MUST preserve both tables including api_token_enc.
	const password = "federation-backup-secret"
	var encArchive bytes.Buffer
	if err := p.WriteBackup(&encArchive, password); err != nil {
		t.Fatal(err)
	}

	// Wipe live tables to verify full restore.
	if _, err := p.DB.Pool.Exec(ctx, `TRUNCATE federation_shards, federation_clients RESTART IDENTITY CASCADE`); err != nil {
		t.Fatal(err)
	}

	if err := p.Restore(&encArchive, password); err != nil {
		t.Fatal(err)
	}
	// Migration 23 safeguard check.
	if _, err := p.DB.Pool.Exec(ctx, `ALTER TABLE federation_clients RENAME TO hidden_fed_clients`); err != nil {
		t.Fatal(err)
	}
	if err := ApplyStagedRestore(p.Dir); err == nil || !strings.Contains(err.Error(), "migration 23") {
		t.Fatalf("expected migration 23 safeguard for federation tables, got: %v", err)
	}
	if _, err := p.DB.Pool.Exec(ctx, `ALTER TABLE hidden_fed_clients RENAME TO federation_clients`); err != nil {
		t.Fatal(err)
	}
	if err := ApplyStagedRestore(p.Dir); err != nil {
		t.Fatalf("ApplyStagedRestore(encrypted): %v", err)
	}

	gotShard1, err := p.DB.GetFederationShard(ctx, shard1.ID, secret)
	if err != nil || gotShard1.Name != shard1.Name || gotShard1.APIToken != "shard-eu-secret-token-1" {
		t.Fatalf("restored shard1 mismatch: %+v err=%v", gotShard1, err)
	}
	gotShard2, err := p.DB.GetFederationShard(ctx, shard2.ID, secret)
	if err != nil || gotShard2.Name != shard2.Name || gotShard2.APIToken != "shard-us-secret-token-2" {
		t.Fatalf("restored shard2 mismatch: %+v err=%v", gotShard2, err)
	}
	gotClient1, err := p.DB.GetFederationClientByExternalID(ctx, "ext-order-1")
	if err != nil || gotClient1.ShardID != shard1.ID || gotClient1.RemoteClientID != 101 || gotClient1.IdempotencyKey != "idem-1" {
		t.Fatalf("restored client1 mismatch: %+v err=%v", gotClient1, err)
	}
	gotClient2, err := p.DB.GetFederationClientByExternalID(ctx, "ext-order-2")
	if err != nil || gotClient2.ShardID != shard2.ID || gotClient2.RemoteClientID != 202 || gotClient2.RequestHash != "hash-2" {
		t.Fatalf("restored client2 mismatch: %+v err=%v", gotClient2, err)
	}

	// Verify both sequences were reset cleanly (inserting new rows gets IDs > max restored IDs).
	shard3 := &store.FederationShard{Name: "shard-ap", BaseURL: "https://ap.example.com", APIToken: "tok-3", Enabled: true, MaxClients: 100, Weight: 10}
	if err := p.DB.CreateFederationShard(ctx, shard3, secret); err != nil || shard3.ID <= shard2.ID {
		t.Fatalf("federation_shards sequence not reset: id=%d err=%v", shard3.ID, err)
	}
	client3 := &store.FederationClient{ExternalID: "ext-order-3", ShardID: shard3.ID, RemoteClientID: 303, Username: "carol", Status: "active"}
	if err := p.DB.UpsertFederationClient(ctx, client3); err != nil || client3.ID <= client2.ID {
		t.Fatalf("federation_clients sequence not reset: id=%d err=%v", client3.ID, err)
	}

	// 3. Restoring plaintext backup succeeds, preserves metadata/clients, and strips api_token_enc.
	if err := p.Restore(&plainArchive, ""); err != nil {
		t.Fatal(err)
	}
	if err := ApplyStagedRestore(p.Dir); err != nil {
		t.Fatalf("ApplyStagedRestore(plaintext): %v", err)
	}
	shards, err := p.DB.ListFederationShards(ctx)
	if err != nil || len(shards) != 2 || shards[0].HasToken || shards[1].HasToken {
		t.Fatalf("plaintext restore should have 2 shards with stripped tokens: %+v err=%v", shards, err)
	}
	if _, err := p.DB.GetFederationClientByExternalID(ctx, "ext-order-2"); err != nil {
		t.Fatalf("plaintext restore missing client2: %v", err)
	}

	// 4. Restoring a pre-v2.0 snapshot (omitted/empty federation slices) is a clean no-op after truncate.
	if err := p.Restore(&emptyArchive, ""); err != nil {
		t.Fatal(err)
	}
	if err := ApplyStagedRestore(p.Dir); err != nil {
		t.Fatalf("ApplyStagedRestore(pre-v2): %v", err)
	}
	shards, err = p.DB.ListFederationShards(ctx)
	if err != nil || len(shards) != 0 {
		t.Fatalf("pre-v2 restore left stale federation shards: %+v err=%v", shards, err)
	}
	var clientCount int
	if err := p.DB.Pool.QueryRow(ctx, `SELECT count(*) FROM federation_clients`).Scan(&clientCount); err != nil || clientCount != 0 {
		t.Fatalf("pre-v2 restore left stale federation clients: %d err=%v", clientCount, err)
	}
}

func TestBackupPrepareSnapshotFederationTokenStrip(t *testing.T) {
	snap := &backupSnapshot{
		Version: 2,
		FederationShards: []snapFederationShard{
			{ID: 1, Name: "s1", BaseURL: "https://s1.example.com", APITokenEnc: "enc-cipher-1"},
			{ID: 2, Name: "s2", BaseURL: "https://s2.example.com", APITokenEnc: "enc-cipher-2"},
		},
		FederationClients: []snapFederationClient{
			{ID: 10, ExternalID: "ord-1", ShardID: 1},
		},
	}
	// Encrypted backups must retain api_token_enc.
	if err := prepareBackupSnapshot(snap, "strong-password"); err != nil {
		t.Fatal(err)
	}
	if snap.FederationShards[0].APITokenEnc != "enc-cipher-1" || snap.FederationShards[1].APITokenEnc != "enc-cipher-2" {
		t.Fatalf("encrypted backup unexpectedly stripped api_token_enc: %+v", snap.FederationShards)
	}
	// Plaintext backups must strip api_token_enc.
	if err := prepareBackupSnapshot(snap, ""); err != nil {
		t.Fatal(err)
	}
	if snap.FederationShards[0].APITokenEnc != "" || snap.FederationShards[1].APITokenEnc != "" {
		t.Fatalf("plaintext backup failed to strip api_token_enc: %+v", snap.FederationShards)
	}
	if len(snap.FederationClients) != 1 || snap.FederationClients[0].ExternalID != "ord-1" {
		t.Fatalf("plaintext backup altered federation_clients: %+v", snap.FederationClients)
	}
}
