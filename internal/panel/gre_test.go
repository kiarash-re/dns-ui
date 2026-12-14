package panel

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/Sir-MmD/dns-ui/internal/gre"
	"github.com/Sir-MmD/dns-ui/internal/node"
	"github.com/Sir-MmD/dns-ui/internal/pki"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

type panelFakeIface struct {
	name  string
	mtu   int
	up    bool
	addrs []string
}

type panelFakeGRERunner struct {
	mu       sync.Mutex
	ifaces   map[string]*panelFakeIface
	failAdd  error
	cmds     []string
}

func newPanelFakeGRERunner() *panelFakeGRERunner {
	return &panelFakeGRERunner{ifaces: map[string]*panelFakeIface{}}
}

func (f *panelFakeGRERunner) GOOS() string { return "linux" }

func (f *panelFakeGRERunner) LookPath(file string) (string, error) {
	if file == "ip" || file == "modprobe" {
		return "/sbin/" + file, nil
	}
	return "", errors.New("not found")
}

func (f *panelFakeGRERunner) ReadFile(path string) ([]byte, error) {
	switch path {
	case "/sys/module/ip_gre/initstate", "/sys/module/ip6_gre/initstate":
		return []byte("live\n"), nil
	case "/proc/sys/net/ipv6/conf/all/disable_ipv6":
		return []byte("0\n"), nil
	default:
		return nil, os.ErrNotExist
	}
}

func (f *panelFakeGRERunner) WriteFile(string, []byte, os.FileMode) error { return nil }

func (f *panelFakeGRERunner) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cmds = append(f.cmds, name+" "+strings.Join(args, " "))
	if name == "modprobe" {
		return nil, nil
	}
	if name != "ip" || len(args) < 2 {
		return nil, nil
	}
	if args[0] == "-o" && args[1] == "link" && args[2] == "show" {
		if len(args) == 5 && args[3] == "dev" {
			ifa, ok := f.ifaces[args[4]]
			if !ok {
				return []byte("Device \"" + args[4] + "\" does not exist."), errors.New("exit status 1")
			}
			flags := "POINTOPOINT,NOARP"
			if ifa.up {
				flags += ",UP,LOWER_UP"
			}
			return []byte(fmt.Sprintf("5: %s@NONE: <%s> mtu %d state UNKNOWN\n", ifa.name, flags, ifa.mtu)), nil
		}
		return []byte("1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 state UNKNOWN\n"), nil
	}
	if args[0] == "-o" && args[1] == "addr" && args[2] == "show" && len(args) == 5 && args[3] == "dev" {
		ifa, ok := f.ifaces[args[4]]
		if !ok {
			return []byte("Device \"" + args[4] + "\" does not exist."), errors.New("exit status 1")
		}
		var sb strings.Builder
		for _, a := range ifa.addrs {
			fam := "inet"
			if strings.Contains(a, ":") {
				fam = "inet6"
			}
			fmt.Fprintf(&sb, "5: %s    %s %s scope global %s\n", ifa.name, fam, a, ifa.name)
		}
		return []byte(sb.String()), nil
	}
	if args[0] == "link" && args[1] == "del" && len(args) == 4 && args[2] == "dev" {
		if _, ok := f.ifaces[args[3]]; !ok {
			return []byte("Cannot find device \"" + args[3] + "\""), errors.New("exit status 1")
		}
		delete(f.ifaces, args[3])
		return nil, nil
	}
	if args[0] == "link" && args[1] == "add" && len(args) >= 8 {
		if f.failAdd != nil {
			return []byte(f.failAdd.Error()), f.failAdd
		}
		f.ifaces[args[2]] = &panelFakeIface{name: args[2], mtu: 1476}
		return nil, nil
	}
	if args[0] == "link" && args[1] == "set" && len(args) >= 4 && args[2] == "dev" {
		ifa, ok := f.ifaces[args[3]]
		if !ok {
			return []byte("Cannot find device \"" + args[3] + "\""), errors.New("exit status 1")
		}
		for i := 4; i < len(args); i++ {
			if args[i] == "mtu" && i+1 < len(args) {
				ifa.mtu, _ = strconv.Atoi(args[i+1])
				i++
			} else if args[i] == "up" {
				ifa.up = true
			}
		}
		return nil, nil
	}
	if args[0] == "addr" && args[1] == "replace" && len(args) == 5 && args[3] == "dev" {
		ifa, ok := f.ifaces[args[4]]
		if !ok {
			return []byte("Cannot find device \"" + args[4] + "\""), errors.New("exit status 1")
		}
		ifa.addrs = []string{args[2]}
		return nil, nil
	}
	return nil, nil
}

func (f *panelFakeGRERunner) hasIface(name string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	_, ok := f.ifaces[name]
	return ok
}

type mockGRENode struct {
	addr        *net.TCPAddr
	unsupported atomic.Bool
	failPut     atomic.Bool
	putCount    atomic.Int32
	commitCount atomic.Int32
	rbCount     atomic.Int32
	delCount    atomic.Int32
	mu          sync.Mutex
	staged      *gre.Spec
	committed   *gre.Spec
}

func startMockGRENode(t *testing.T, ca *pki.CA, nodeID int64) (*mockGRENode, string) {
	t.Helper()
	key, csr, err := pki.NewNodeKey()
	if err != nil {
		t.Fatal(err)
	}
	certPEM, _, serial, err := ca.SignNode(csr, nodeID, []string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	pair, err := tls.X509KeyPair(certPEM, key)
	if err != nil {
		t.Fatal(err)
	}
	mn := &mockGRENode{}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/hello", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, node.Hello{Version: "test-gre"})
	})
	mux.HandleFunc("POST /v1/diag/echo", func(w http.ResponseWriter, r *http.Request) {
		size, _ := strconv.Atoi(r.URL.Query().Get("resp_bytes"))
		h := sha256.New()
		n, _ := io.Copy(h, r.Body)
		w.Header().Set("X-DNS-UI-Diag-Bytes", strconv.FormatInt(n, 10))
		w.Header().Set("X-DNS-UI-Diag-SHA256", fmt.Sprintf("%x", h.Sum(nil)))
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(make([]byte, size))
	})
	mux.HandleFunc("GET /v1/mgmt/gre", func(w http.ResponseWriter, r *http.Request) {
		if mn.unsupported.Load() {
			http.NotFound(w, r)
			return
		}
		mn.mu.Lock()
		resp := node.GREStatusResponse{
			Configured: mn.committed != nil || mn.staged != nil,
			Committed:  mn.committed,
			Staged:     mn.staged,
		}
		mn.mu.Unlock()
		writeJSON(w, resp)
	})
	mux.HandleFunc("PUT /v1/mgmt/gre", func(w http.ResponseWriter, r *http.Request) {
		mn.putCount.Add(1)
		if mn.unsupported.Load() {
			http.NotFound(w, r)
			return
		}
		if mn.failPut.Load() {
			w.WriteHeader(http.StatusInternalServerError)
			writeJSON(w, map[string]string{"error": "ip link add failed: Operation not permitted"})
			return
		}
		var req node.GREApplyRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		mn.mu.Lock()
		cp := req.Spec
		if req.Staged {
			mn.staged = &cp
		} else {
			mn.committed = &cp
			mn.staged = nil
		}
		resp := node.GREStatusResponse{Configured: true, Committed: mn.committed, Staged: mn.staged}
		mn.mu.Unlock()
		writeJSON(w, resp)
	})
	mux.HandleFunc("POST /v1/mgmt/gre/commit", func(w http.ResponseWriter, r *http.Request) {
		mn.commitCount.Add(1)
		if mn.unsupported.Load() {
			http.NotFound(w, r)
			return
		}
		mn.mu.Lock()
		if mn.staged != nil {
			cp := *mn.staged
			mn.committed = &cp
			mn.staged = nil
		}
		resp := node.GREStatusResponse{Configured: mn.committed != nil, Committed: mn.committed}
		mn.mu.Unlock()
		writeJSON(w, resp)
	})
	mux.HandleFunc("POST /v1/mgmt/gre/rollback", func(w http.ResponseWriter, r *http.Request) {
		mn.rbCount.Add(1)
		if mn.unsupported.Load() {
			http.NotFound(w, r)
			return
		}
		mn.mu.Lock()
		mn.staged = nil
		resp := node.GREStatusResponse{Configured: mn.committed != nil, Committed: mn.committed}
		mn.mu.Unlock()
		writeJSON(w, resp)
	})
	mux.HandleFunc("DELETE /v1/mgmt/gre", func(w http.ResponseWriter, r *http.Request) {
		mn.delCount.Add(1)
		if mn.unsupported.Load() {
			http.NotFound(w, r)
			return
		}
		mn.mu.Lock()
		mn.staged = nil
		mn.committed = nil
		mn.mu.Unlock()
		writeJSON(w, node.GREStatusResponse{})
	})

	srv := httptest.NewUnstartedServer(mux)
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{pair},
		ClientCAs:    ca.Pool(),
		ClientAuth:   tls.RequireAndVerifyClientCert,
		MinVersion:   tls.VersionTLS13,
	}
	srv.EnableHTTP2 = true
	srv.StartTLS()
	t.Cleanup(srv.Close)
	mn.addr = srv.Listener.Addr().(*net.TCPAddr)
	return mn, serial
}

type memGREStore struct {
	mu     sync.Mutex
	nextID int64
	nodes  map[int64]*store.Node
	audits []store.AuditEntry
}

func newMemGREStore() *memGREStore {
	return &memGREStore{nextID: 1, nodes: map[int64]*store.Node{}}
}

func (m *memGREStore) Node(id int64) (*store.Node, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n, ok := m.nodes[id]
	if !ok {
		return nil, errors.New("not found")
	}
	cp := *n
	return &cp, nil
}

func (m *memGREStore) Nodes() ([]*store.Node, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]*store.Node, 0, len(m.nodes))
	for _, n := range m.nodes {
		cp := *n
		out = append(out, &cp)
	}
	return out, nil
}

func (m *memGREStore) LocalNode() (*store.Node, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, n := range m.nodes {
		if n.Local {
			cp := *n
			return &cp, nil
		}
	}
	return nil, errors.New("no local node")
}

func (m *memGREStore) SaveNode(n *store.Node) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if n.ID == 0 {
		n.ID = m.nextID
		m.nextID++
	} else if n.ID >= m.nextID {
		m.nextID = n.ID + 1
	}
	cp := *n
	m.nodes[cp.ID] = &cp
	return nil
}

func (m *memGREStore) Audit(e store.AuditEntry) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.audits = append(m.audits, e)
}

func newPanelGRETestEnv(t *testing.T) (*Panel, *webServer, *panelFakeGRERunner, *mockGRENode, *store.Node) {
	t.Helper()
	dir := t.TempDir()
	ms := newMemGREStore()
	ca, err := pki.LoadOrCreateCA(dir + "/pki")
	if err != nil {
		t.Fatal(err)
	}
	runner := newPanelFakeGRERunner()
	p := &Panel{
		Dir:      dir,
		CA:       ca,
		greMgr:   gre.NewManager(runner),
		greStore: ms,
	}
	p.nodes = newNodeManager(p)

	local := &store.Node{Name: "This server", Local: true, Enabled: true, Joined: true, Addr: "203.0.113.1", Addr6: "2001:db8::1", L7: true}
	if err := ms.SaveNode(local); err != nil {
		t.Fatal(err)
	}

	remote := &store.Node{
		Name: "edge-de", Enabled: true, Joined: true, L7: true,
		Addr: "127.0.0.1", Addr6: "2001:db8::2", APIPort: 2097, MgmtMode: store.MgmtModeDirect,
	}
	if err := ms.SaveNode(remote); err != nil {
		t.Fatal(err)
	}
	mn, serial := startMockGRENode(t, ca, remote.ID)
	remote.APIPort = mn.addr.Port
	remote.CertSerial = serial
	if err := ms.SaveNode(remote); err != nil {
		t.Fatal(err)
	}

	// Route probe connections for fake GRE inner IPs to our mock TLS server.
	p.greProbeDial = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", mn.addr.String())
	}

	all, _ := ms.Nodes()
	p.nodes.sync(all)
	w := newWebServer(p)
	return p, w, runner, mn, remote
}

func doGREHTTP(w *webServer, method string, nodeID int64, suffix string, body any) *httptest.ResponseRecorder {
	var rdr io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rdr = bytes.NewReader(b)
	}
	req := httptest.NewRequest(method, fmt.Sprintf("/api/v1/nodes/%d/gre%s", nodeID, suffix), rdr)
	req.SetPathValue("id", strconv.FormatInt(nodeID, 10))
	rw := httptest.NewRecorder()
	switch {
	case method == http.MethodGet && suffix == "":
		w.getNodeGRE(rw, req)
	case method == http.MethodPost && suffix == "/apply":
		w.applyNodeGRE(rw, req)
	case method == http.MethodPost && suffix == "/reconnect":
		w.reconnectNodeGRE(rw, req)
	case method == http.MethodPost && suffix == "/disconnect":
		w.disconnectNodeGRE(rw, req)
	case method == http.MethodDelete && suffix == "":
		w.deleteNodeGRE(rw, req)
	}
	return rw
}

func validGRE4Config(iface string) store.NodeGREConfig {
	return store.NodeGREConfig{
		Mode:         store.MgmtModeGRE4,
		Interface:    iface,
		PanelOuterIP: "203.0.113.1",
		NodeOuterIP:  "198.51.100.2",
		PanelInnerIP: "10.250.2.1",
		NodeInnerIP:  "10.250.2.2",
		PrefixLen:    30,
		MTU:          1400,
		TTL:          64,
		FallbackMode: store.MgmtModeDirect,
	}
}

func validGRE6Config(iface string) store.NodeGREConfig {
	return store.NodeGREConfig{
		Mode:         store.MgmtModeGRE6,
		Interface:    iface,
		PanelOuterIP: "2001:db8::1",
		NodeOuterIP:  "2001:db8::2",
		PanelInnerIP: "fd00:250:2::1",
		NodeInnerIP:  "fd00:250:2::2",
		PrefixLen:    126,
		MTU:          1380,
		TTL:          64,
		FallbackMode: store.MgmtModeDirect,
	}
}

func TestPanelGREApplyHappyPathGRE4AndGRE6(t *testing.T) {
	p, w, runner, mn, remote := newPanelGRETestEnv(t)

	// 1. GRE4 happy path
	rw := doGREHTTP(w, http.MethodPost, remote.ID, "/apply", validGRE4Config("dnsgre2"))
	if rw.Code != http.StatusOK {
		t.Fatalf("GRE4 apply status = %d, body = %s", rw.Code, rw.Body.String())
	}
	var resp greApplyResponse
	if err := json.Unmarshal(rw.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if !resp.OK || resp.MgmtMode != store.MgmtModeGRE4 || resp.State.Status != "active" || !resp.State.MTUVerified {
		t.Fatalf("unexpected GRE4 apply response: %+v", resp)
	}
	if len(resp.Stages) != 6 {
		t.Fatalf("expected 6 stages, got %d: %+v", len(resp.Stages), resp.Stages)
	}
	if !runner.hasIface("dnsgre2") {
		t.Fatal("expected panel interface dnsgre2 to exist")
	}
	if mn.putCount.Load() != 1 || mn.commitCount.Load() != 1 || mn.rbCount.Load() != 0 {
		t.Fatalf("unexpected node calls: put=%d commit=%d rb=%d", mn.putCount.Load(), mn.commitCount.Load(), mn.rbCount.Load())
	}
	saved, _ := p.greDB().Node(remote.ID)
	if saved.MgmtMode != store.MgmtModeGRE4 || saved.MgmtGRE.NodeInnerIP != "10.250.2.2" {
		t.Fatalf("DB not updated properly: mode=%q gre=%+v", saved.MgmtMode, saved.MgmtGRE)
	}

	// 2. Cutover to GRE6 with a different interface name (should delete old panel iface dnsgre2)
	rw = doGREHTTP(w, http.MethodPost, remote.ID, "/apply", validGRE6Config("dnsgre6"))
	if rw.Code != http.StatusOK {
		t.Fatalf("GRE6 apply status = %d, body = %s", rw.Code, rw.Body.String())
	}
	if !runner.hasIface("dnsgre6") || runner.hasIface("dnsgre2") {
		t.Fatalf("expected dnsgre6 up and old dnsgre2 deleted: has6=%v has2=%v", runner.hasIface("dnsgre6"), runner.hasIface("dnsgre2"))
	}
	saved, _ = p.greDB().Node(remote.ID)
	if saved.MgmtMode != store.MgmtModeGRE6 || saved.MgmtGRE.NodeInnerIP != "fd00:250:2::2" {
		t.Fatalf("DB not updated for GRE6: mode=%q gre=%+v", saved.MgmtMode, saved.MgmtGRE)
	}
}

func TestPanelGREApplyPanelSetupFailure(t *testing.T) {
	p, w, runner, mn, remote := newPanelGRETestEnv(t)
	runner.failAdd = errors.New("RTNETLINK answers: Operation not permitted")

	rw := doGREHTTP(w, http.MethodPost, remote.ID, "/apply", validGRE4Config("dnsgre2"))
	if rw.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422, got %d: %s", rw.Code, rw.Body.String())
	}
	if mn.putCount.Load() != 0 {
		t.Fatalf("remote node should never be touched when panel_setup fails, putCount=%d", mn.putCount.Load())
	}
	saved, _ := p.greDB().Node(remote.ID)
	if saved.MgmtMode != store.MgmtModeDirect {
		t.Fatalf("mgmt_mode must remain direct, got %q", saved.MgmtMode)
	}
}

func TestPanelGREApplyNodeSetupFailureRollsBackPanel(t *testing.T) {
	p, w, runner, mn, remote := newPanelGRETestEnv(t)
	mn.failPut.Store(true)

	rw := doGREHTTP(w, http.MethodPost, remote.ID, "/apply", validGRE4Config("dnsgre2"))
	if rw.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422, got %d: %s", rw.Code, rw.Body.String())
	}
	if runner.hasIface("dnsgre2") {
		t.Fatal("panel interface dnsgre2 should be rolled back after node_setup failure")
	}
	saved, _ := p.greDB().Node(remote.ID)
	if saved.MgmtMode != store.MgmtModeDirect {
		t.Fatalf("mgmt_mode must remain direct, got %q", saved.MgmtMode)
	}
}

func TestPanelGREApplyVerifyFailureRollsBackBothSides(t *testing.T) {
	p, w, runner, mn, remote := newPanelGRETestEnv(t)
	// Simulate IP protocol 47 blocked: probe dial over GRE times out.
	p.greProbeDial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		return nil, context.DeadlineExceeded
	}

	rw := doGREHTTP(w, http.MethodPost, remote.ID, "/apply", validGRE4Config("dnsgre2"))
	if rw.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 on verify failure, got %d: %s", rw.Code, rw.Body.String())
	}
	var resp greApplyResponse
	if err := json.Unmarshal(rw.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.OK || resp.State.Status != "rolled_back" {
		t.Fatalf("expected rolled_back state, got %+v", resp)
	}
	if !strings.Contains(strings.ToLower(resp.Hint), "protocol 47") {
		t.Fatalf("expected protocol 47 troubleshooting hint, got %q", resp.Hint)
	}
	if runner.hasIface("dnsgre2") {
		t.Fatal("panel interface dnsgre2 was not rolled back")
	}
	if mn.rbCount.Load() != 1 {
		t.Fatalf("expected remote node RollbackMgmtGRE to be called once, got %d", mn.rbCount.Load())
	}
	saved, _ := p.greDB().Node(remote.ID)
	if saved.MgmtMode != store.MgmtModeDirect {
		t.Fatalf("mgmt_mode must remain direct after verify rollback, got %q", saved.MgmtMode)
	}
}

func TestPanelGREApplyUnsupportedNodeRollsBackPanel(t *testing.T) {
	p, w, runner, mn, remote := newPanelGRETestEnv(t)
	mn.unsupported.Store(true)

	rw := doGREHTTP(w, http.MethodPost, remote.ID, "/apply", validGRE4Config("dnsgre2"))
	if rw.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 for unsupported node, got %d: %s", rw.Code, rw.Body.String())
	}
	var resp greApplyResponse
	_ = json.Unmarshal(rw.Body.Bytes(), &resp)
	if !strings.Contains(strings.ToLower(resp.Error), "update the node") {
		t.Fatalf("expected clear update message, got %q", resp.Error)
	}
	if runner.hasIface("dnsgre2") {
		t.Fatal("panel interface dnsgre2 should be rolled back on ErrUnsupported")
	}
	saved, _ := p.greDB().Node(remote.ID)
	if saved.MgmtMode != store.MgmtModeDirect {
		t.Fatalf("mgmt_mode must remain direct, got %q", saved.MgmtMode)
	}
}

func TestPanelGREDisconnectAndDelete(t *testing.T) {
	p, w, runner, mn, remote := newPanelGRETestEnv(t)

	// Apply first.
	rw := doGREHTTP(w, http.MethodPost, remote.ID, "/apply", validGRE4Config("dnsgre2"))
	if rw.Code != http.StatusOK {
		t.Fatalf("apply failed: %d %s", rw.Code, rw.Body.String())
	}

	// Disconnect: switches to fallback (direct), deletes interfaces, PRESERVES saved config.
	rw = doGREHTTP(w, http.MethodPost, remote.ID, "/disconnect", map[string]string{"fallback_mode": "direct"})
	if rw.Code != http.StatusOK {
		t.Fatalf("disconnect failed: %d %s", rw.Code, rw.Body.String())
	}
	if runner.hasIface("dnsgre2") {
		t.Fatal("expected panel interface removed on disconnect")
	}
	if mn.delCount.Load() != 1 {
		t.Fatalf("expected remote DeleteMgmtGRE called once, got %d", mn.delCount.Load())
	}
	saved, _ := p.greDB().Node(remote.ID)
	if saved.MgmtMode != store.MgmtModeDirect || saved.MgmtGREState.Status != "disconnected" {
		t.Fatalf("unexpected state after disconnect: mode=%q state=%+v", saved.MgmtMode, saved.MgmtGREState)
	}
	if !saved.MgmtGRE.IsConfigured() || saved.MgmtGRE.Interface != "dnsgre2" {
		t.Fatalf("disconnect should preserve saved GRE config, got %+v", saved.MgmtGRE)
	}

	// Re-apply and then Delete: clears saved config and state.
	rw = doGREHTTP(w, http.MethodPost, remote.ID, "/apply", validGRE4Config("dnsgre2"))
	if rw.Code != http.StatusOK {
		t.Fatalf("re-apply failed: %d %s", rw.Code, rw.Body.String())
	}
	rw = doGREHTTP(w, http.MethodDelete, remote.ID, "", map[string]string{"fallback_mode": "xray", "mgmt_xray_tag": "de-vless"})
	if rw.Code != http.StatusOK {
		t.Fatalf("delete failed: %d %s", rw.Code, rw.Body.String())
	}
	if runner.hasIface("dnsgre2") {
		t.Fatal("expected panel interface removed on delete")
	}
	saved, _ = p.greDB().Node(remote.ID)
	if saved.MgmtMode != store.MgmtModeXray || saved.MgmtXrayTag != "de-vless" {
		t.Fatalf("expected fallback to xray/de-vless, got mode=%q tag=%q", saved.MgmtMode, saved.MgmtXrayTag)
	}
	if saved.MgmtGRE.IsConfigured() || saved.MgmtGREState.Status != "unconfigured" {
		t.Fatalf("expected GRE config cleared after delete, got cfg=%+v state=%+v", saved.MgmtGRE, saved.MgmtGREState)
	}
}

func TestPanelGRECollisionDetection(t *testing.T) {
	p, w, _, _, remote1 := newPanelGRETestEnv(t)

	// Add a second node that already owns interface "dnsgre2" and subnet 10.250.2.0/30.
	remote2 := &store.Node{
		Name: "edge-nl", Enabled: true, Joined: true, L7: true,
		Addr: "198.51.100.3", APIPort: 2097, MgmtMode: store.MgmtModeGRE4,
		MgmtGRE: validGRE4Config("dnsgre2"),
	}
	if err := p.greDB().SaveNode(remote2); err != nil {
		t.Fatal(err)
	}

	// 1. Interface name collision on remote1.
	cfgSameIface := validGRE4Config("dnsgre2")
	cfgSameIface.PanelInnerIP = "10.250.9.1"
	cfgSameIface.NodeInnerIP = "10.250.9.2"
	rw := doGREHTTP(w, http.MethodPost, remote1.ID, "/apply", cfgSameIface)
	if rw.Code != http.StatusConflict {
		t.Fatalf("expected 409 on interface collision, got %d: %s", rw.Code, rw.Body.String())
	}

	// 2. Inner CIDR overlap on remote1 (different interface name, overlapping subnet).
	cfgSameCIDR := validGRE4Config("dnsgre99")
	rw = doGREHTTP(w, http.MethodPost, remote1.ID, "/apply", cfgSameCIDR)
	if rw.Code != http.StatusConflict {
		t.Fatalf("expected 409 on inner CIDR overlap, got %d: %s", rw.Code, rw.Body.String())
	}
}
