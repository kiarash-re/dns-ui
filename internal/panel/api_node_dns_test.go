package panel

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/dnssrv"
	"github.com/Sir-MmD/dns-ui/internal/mcp"
	"github.com/Sir-MmD/dns-ui/internal/node"
	"github.com/Sir-MmD/dns-ui/internal/pki"
	"github.com/Sir-MmD/dns-ui/internal/probe"
	"github.com/Sir-MmD/dns-ui/internal/resolver"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

func TestNodeDNSSyncStatus(t *testing.T) {
	n := &store.Node{Joined: true, Enabled: true, DNS: true, L7: true}
	e := store.ResolveEffectiveUpstreams([]string{"192.0.2.1", "192.0.2.2"}, store.NodeDNSUpstreamsConfig{
		Engine: &store.EngineDNSUpstreamsConfig{Mode: "custom", Upstreams: []string{"192.0.2.3"}},
	})
	d, eng := e.EffectiveDNSUpstreams, e.EffectiveEngineUpstreams
	for _, tc := range []struct {
		name string
		live Live
		want string
	}{
		{"unreachable", Live{Synced: true, SyncError: "old"}, "offline"},
		{"failed", Live{Reachable: true, AuthOK: true, APIResponsive: true, SyncError: "failed"}, "failed"},
		{"degraded", Live{Reachable: true, AuthOK: true, APIResponsive: true, Synced: true, ConfigDegraded: true}, "failed"},
		{"auth_failed", Live{Reachable: true, AuthOK: false, APIResponsive: true, Synced: true, AppliedDNSUpstreams: d, AppliedEngineUpstreams: eng}, "failed"},
		{"api_unresponsive", Live{Reachable: true, AuthOK: true, APIResponsive: false, Synced: true, AppliedDNSUpstreams: d, AppliedEngineUpstreams: eng}, "failed"},
		{"save_error", Live{Reachable: true, AuthOK: true, APIResponsive: true, Synced: true, ConfigSaveErr: "disk full", AppliedDNSUpstreams: d, AppliedEngineUpstreams: eng}, "failed"},
		{"pushing", Live{Reachable: true, AuthOK: true, APIResponsive: true, AppliedDNSUpstreams: d, AppliedEngineUpstreams: eng}, "pending"},
		{"legacy", Live{Reachable: true, AuthOK: true, APIResponsive: true, Synced: true}, "unknown"},
		{"only DNS reported", Live{Reachable: true, AuthOK: true, APIResponsive: true, Synced: true, AppliedDNSUpstreams: d}, "unknown"},
		{"only engine reported", Live{Reachable: true, AuthOK: true, APIResponsive: true, Synced: true, AppliedEngineUpstreams: eng}, "unknown"},
		{"wrong order", Live{Reachable: true, AuthOK: true, APIResponsive: true, Synced: true, AppliedDNSUpstreams: []string{d[1], d[0]}, AppliedEngineUpstreams: eng}, "pending"},
		{"engine drift", Live{Reachable: true, AuthOK: true, APIResponsive: true, Synced: true, AppliedDNSUpstreams: d, AppliedEngineUpstreams: d}, "pending"},
		{"matched", Live{Reachable: true, AuthOK: true, APIResponsive: true, Synced: true, AppliedDNSUpstreams: d, AppliedEngineUpstreams: eng}, "applied"},
	} {
		if got := nodeDNSSyncStatus(n, n.DNS, tc.live, e); got != tc.want {
			t.Errorf("%s: got %q want %q", tc.name, got, tc.want)
		}
	}
	n.L7 = false
	live := Live{Reachable: true, AuthOK: true, APIResponsive: true, Synced: true, AppliedDNSUpstreams: d}
	if got := nodeDNSSyncStatus(n, true, live, e); got != "applied" {
		t.Errorf("DNS-only role: %s", got)
	}
	n.Joined = false
	if got := nodeDNSSyncStatus(n, true, live, e); got != "offline" {
		t.Errorf("unjoined node: %s", got)
	}
}

func TestNodeDNSLocalRuntime(t *testing.T) {
	server := dnssrv.New(slog.Default(), nil, nil, nil, nil)
	w := &webServer{p: &Panel{DNS: server}}
	n := &store.Node{Local: true, Enabled: true}
	cfg := config.DNS{PanelDNS: true, Upstreams: []string{"192.0.2.1"}, Listeners: []config.Listener{{IP: "127.0.0.1", Proto: "udp", Enabled: true}}}
	res, err := resolver.New(cfg.Upstreams, 0)
	if err != nil {
		t.Fatal(err)
	}
	server.SetResolver(res)
	check := func(status string) {
		t.Helper()
		out := w.nodeDNSResponse(n, cfg)
		if out.SyncStatus != status || !out.DiagnosticsSupported {
			t.Fatalf("want %q, got %+v", status, out)
		}
	}
	check("unknown")
	if err := server.Start(cfg); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(server.Stop)
	check("applied")
	cfg.Upstreams = []string{"192.0.2.2"}
	check("pending")
	n.L4 = true
	cfg.Upstreams = res.Upstreams()
	check("unknown")
}

func nodeDNSHTTP(t *testing.T, h http.Handler, tok, method, path string, body any, status int, out any) {
	t.Helper()
	rec := doAPI(t, h, method, path, tok, body)
	if rec.Code != status {
		t.Fatalf("%s %s: got %d want %d: %s", method, path, rec.Code, status, rec.Body)
	}
	if out != nil {
		if err := json.Unmarshal(rec.Body.Bytes(), out); err != nil {
			t.Fatalf("%s: %v: %s", path, err, rec.Body)
		}
	}
}

func TestNodeDNSConfigAndLegacyEdit(t *testing.T) {
	w, tok := newMCPTestWeb(t)
	h := w.api()
	_, remote := seedDiscoveryTestNodes(t, w.p.DB, "IR", "DE")
	var rebuilds int
	w.p.rebuildFn = func() (PolicyReconcileReport, error) { rebuilds++; return PolicyReconcileReport{}, nil }
	base := fmt.Sprintf("/api/v1/nodes/%d", remote.ID)
	path := base + "/dns-upstreams"
	global := config.LoadDNS(w.p.DB).Upstreams
	var initial NodeDNSUpstreamsResponse
	nodeDNSHTTP(t, h, tok, "GET", path, nil, 200, &initial)
	if initial.NodeID != remote.ID || initial.NodeName != remote.Name || initial.Local || initial.Configured.Mode != "inherit" || initial.SyncStatus != "offline" || !slices.Equal(initial.Effective.EffectiveEngineUpstreams, global) {
		t.Fatalf("initial: %+v", initial)
	}
	nodeDNSHTTP(t, h, tok, "GET", "/api/v1/nodes/999999/dns-upstreams", nil, 404, nil)
	for _, tc := range []struct {
		input store.NodeDNSUpstreamsConfig
		want  string
	}{
		{store.NodeDNSUpstreamsConfig{}, "mode is required"},
		{store.NodeDNSUpstreamsConfig{Upstreams: []string{"1.1.1.1"}}, "mode is required"},
		{store.NodeDNSUpstreamsConfig{Mode: "inherit", Engine: &store.EngineDNSUpstreamsConfig{Upstreams: []string{"1.1.1.1"}}}, "engine.mode is required"},
		{store.NodeDNSUpstreamsConfig{Mode: "invalid"}, "invalid mode"},
		{store.NodeDNSUpstreamsConfig{Mode: "custom"}, "at least one"},
		{store.NodeDNSUpstreamsConfig{Mode: "custom", Upstreams: []string{"1.1.1.1", "udp://1.1.1.1:53"}}, "duplicate"},
		{store.NodeDNSUpstreamsConfig{Mode: "custom", Upstreams: []string{"http://bad.example"}}, "invalid upstream"},
		{store.NodeDNSUpstreamsConfig{Mode: "inherit", Engine: &store.EngineDNSUpstreamsConfig{Mode: "custom"}}, "engine"},
	} {
		var failure map[string]string
		nodeDNSHTTP(t, h, tok, "PUT", path, tc.input, 400, &failure)
		if !strings.Contains(failure["error"], tc.want) {
			t.Errorf("input %+v: %v", tc.input, failure)
		}
	}
	custom := store.NodeDNSUpstreamsConfig{Mode: "custom", Upstreams: []string{" 192.0.2.10 ", "192.0.2.11"}, Engine: &store.EngineDNSUpstreamsConfig{Mode: "custom", Upstreams: []string{"tls://dns.example"}}}
	var saved, got NodeDNSUpstreamsResponse
	nodeDNSHTTP(t, h, tok, "PUT", path, custom, 200, &saved)
	nodeDNSHTTP(t, h, tok, "GET", path, nil, 200, &got)
	if rebuilds != 1 || !reflect.DeepEqual(saved, got) || !reflect.DeepEqual(got.Configured, custom.Normalized()) || !reflect.DeepEqual(got.Effective, store.ResolveEffectiveUpstreams(global, custom)) {
		t.Fatalf("save/get: %+v vs %+v, rebuilds=%d", saved, got, rebuilds)
	}
	var overview struct {
		Global     []string                   `json:"global_upstreams"`
		Inheriting int                        `json:"inheriting_count"`
		Custom     int                        `json:"custom_count"`
		Nodes      []NodeDNSUpstreamsResponse `json:"nodes"`
	}
	nodeDNSHTTP(t, h, tok, "GET", "/api/v1/dns/upstreams/overview", nil, 200, &overview)
	if overview.Custom != 1 || overview.Inheriting != 1 || !slices.Equal(overview.Global, global) || len(overview.Nodes) != 2 || !reflect.DeepEqual(overview.Nodes[1], got) {
		t.Fatalf("overview: %+v", overview)
	}
	health := &store.NodeDNSUpstreamHealth{Status: "healthy", TestedAt: time.Now().Add(-25 * time.Hour).Unix()}
	if err := w.p.DB.UpdateNodeDNSUpstreamsHealth(remote.ID, health); err != nil {
		t.Fatal(err)
	}
	// Simulate an edit that read the node before either DNS update completed.
	stale := *remote
	if err := w.saveNodeWithDNS(&stale, store.NodeDNSUpstreamsConfig{}); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(stale.DNSUpstreams, got.Configured) || !reflect.DeepEqual(stale.DNSUpstreamsHealth, health) {
		t.Fatalf("stale edit would overwrite DNS state: %+v", stale)
	}
	legacy := map[string]any{"name": "renamed", "addr": remote.Addr, "l7": true, "enabled": true}
	var edited nodeOut
	nodeDNSHTTP(t, h, tok, "PUT", base, legacy, 200, &edited)
	if !reflect.DeepEqual(edited.EffectiveDNSUpstreams, &got.Effective) || edited.DNSUpstreamsSyncStatus != "offline" {
		t.Fatalf("node view: %+v", edited)
	}
	after, err := w.p.DB.Node(remote.ID)
	if err != nil || after.Name != "renamed" || !reflect.DeepEqual(after.DNSUpstreams, got.Configured) || !reflect.DeepEqual(after.DNSUpstreamsHealth, health) {
		t.Fatalf("legacy edit lost configuration: %+v %v", after, err)
	}
	var snapshot struct {
		Health     *store.NodeDNSUpstreamHealth `json:"health"`
		Stale      bool                         `json:"stale"`
		SyncStatus string                       `json:"sync_status"`
	}
	nodeDNSHTTP(t, h, tok, "GET", path+"/health", nil, 200, &snapshot)
	if !snapshot.Stale || !reflect.DeepEqual(snapshot.Health, health) || snapshot.SyncStatus != "offline" {
		t.Fatalf("health: %+v", snapshot)
	}
	var reset NodeDNSUpstreamsResponse
	nodeDNSHTTP(t, h, tok, "DELETE", path, nil, 200, &reset)
	if rebuilds != 3 || !reflect.DeepEqual(reset.Configured, initial.Configured) || !reflect.DeepEqual(reset.Effective, initial.Effective) || !reflect.DeepEqual(reset.Health, health) {
		t.Fatalf("reset: %+v", reset)
	}
	events, _, _, err := w.p.DB.ListAudit(t.Context(), 0, "node", "DNS upstreams", 10)
	if err != nil || len(events) != 2 {
		t.Fatalf("audit: %+v %v", events, err)
	}
	legacy["dns_upstreams"] = custom
	nodeDNSHTTP(t, h, tok, "PUT", base, legacy, 200, nil)
	after, err = w.p.DB.Node(remote.ID)
	if err != nil || !reflect.DeepEqual(after.DNSUpstreams, got.Configured) || !reflect.DeepEqual(after.DNSUpstreamsHealth, health) {
		t.Fatalf("explicit node edit: %+v %v", after, err)
	}
}

func TestNodeDNSResellerDenied(t *testing.T) {
	w, h, tok, g := setupIntegrityPanel(t)
	_, reseller := createTestReseller(t, w, h, tok, "dnsReseller", 10, 100, []int64{g.ID})
	path := fmt.Sprintf("/api/v1/nodes/%d/dns-upstreams", g.NodeID)
	for _, tc := range []struct{ method, path, name string }{
		{"GET", path, "get_node_dns_upstreams"},
		{"PUT", path, "save_node_dns_upstreams"},
		{"DELETE", path, "reset_node_dns_upstreams"},
		{"POST", path + "/test", "test_node_dns_upstreams"},
		{"GET", path + "/health", "get_node_dns_health"},
		{"GET", "/api/v1/dns/upstreams/overview", "list_node_dns_upstreams"},
		{"POST", "/api/v1/diagnostics/probe", "probe_domain"},
	} {
		nodeDNSHTTP(t, h, reseller, tc.method, tc.path, nil, 403, nil)
		if _, bad, rpc := mcpCallTool(t, h, reseller, tc.name, map[string]any{"node_id": g.NodeID}); !bad || !strings.Contains(rpc, "unknown tool") {
			t.Errorf("reseller %s: %s", tc.name, rpc)
		}
	}
}

func nodeDNSLoopback(t *testing.T, beforeReply func()) string {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ready := make(chan struct{})
	server := &dns.Server{PacketConn: pc, NotifyStartedFunc: func() { close(ready) }, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		if beforeReply != nil {
			beforeReply()
		}
		m := new(dns.Msg).SetReply(q)
		if q.Question[0].Qtype == dns.TypeA {
			m.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.IPv4(192, 0, 2, 12)}}
		}
		_ = w.WriteMsg(m)
	})}
	go func() { _ = server.ActivateAndServe() }()
	<-ready
	t.Cleanup(func() { _ = server.Shutdown() })
	return pc.LocalAddr().String()
}

func TestNodeDNSLocalDiagnostics(t *testing.T) {
	w, tok := newMCPTestWeb(t)
	local, _ := seedDiscoveryTestNodes(t, w.p.DB, "IR", "DE")
	h := w.api()
	path := fmt.Sprintf("/api/v1/nodes/%d/dns-upstreams", local.ID)
	dnsAddr, engineAddr := nodeDNSLoopback(t, nil), nodeDNSLoopback(t, nil)
	cfg := store.NodeDNSUpstreamsConfig{Mode: "custom", Upstreams: []string{dnsAddr}, Engine: &store.EngineDNSUpstreamsConfig{Mode: "custom", Upstreams: []string{engineAddr}}}
	if err := w.p.DB.UpdateNodeDNSUpstreams(local.ID, cfg); err != nil {
		t.Fatal(err)
	}
	var snapshot struct {
		Health *store.NodeDNSUpstreamHealth `json:"health"`
		Stale  bool                         `json:"stale"`
	}
	nodeDNSHTTP(t, h, tok, "GET", path+"/health", nil, 200, &snapshot)
	if snapshot.Health != nil || snapshot.Stale {
		t.Fatal(snapshot)
	}
	for _, bad := range []map[string]any{
		{"mode": "bad"}, {"target": "other"}, {"target": "candidate"}, {"qtype": "TXT"}, {"domain": "bad domain"},
		{"upstreams": []string{"bad upstream"}}, {"upstreams": []string{dnsAddr, dnsAddr}},
	} {
		nodeDNSHTTP(t, h, tok, "POST", path+"/test", bad, 400, nil)
	}
	run := func(args map[string]any) NodeDNSTestResponse {
		t.Helper()
		var res NodeDNSTestResponse
		nodeDNSHTTP(t, h, tok, "POST", path+"/test", args, 200, &res)
		if res.NodeID != local.ID || res.NodeName != local.Name || res.ExecutionOrigin != "local_panel" || !res.CacheBypassed || res.Timestamp == 0 || res.Status != "healthy" || len(res.Results) != 1 || !res.Results[0].CacheBypassed {
			t.Fatalf("local diagnostic: %+v", res)
		}
		return res
	}
	got := run(map[string]any{"upstreams": []string{engineAddr}})
	if got.Mode != "individual" || got.Domain != "example.com" || got.QType != "A" || got.ResolverSource != "candidate" {
		t.Fatal(got)
	}
	nodeDNSHTTP(t, h, tok, "GET", path+"/health", nil, 200, &snapshot)
	if snapshot.Health != nil {
		t.Fatal("default candidate test persisted health")
	}
	got = run(map[string]any{"mode": "effective"})
	if got.SelectedUpstream != dnsAddr || got.ResolverSource != "node_custom" || !slices.Equal(got.Results[0].ARecords, []string{"192.0.2.12"}) {
		t.Fatal(got)
	}
	engine := run(map[string]any{"mode": "effective", "target": "engine", "qtype": "aaaa", "save_health": false})
	if engine.SelectedUpstream != engineAddr || engine.QType != "AAAA" || engine.ResolverSource != "engine_custom" {
		t.Fatal(engine)
	}
	nodeDNSHTTP(t, h, tok, "GET", path+"/health", nil, 200, &snapshot)
	if snapshot.Stale || !reflect.DeepEqual(snapshot.Health, got.health()) {
		t.Fatalf("saved health: %+v", snapshot.Health)
	}
	candidate := run(map[string]any{"target": "candidate", "upstreams": []string{engineAddr}, "save_health": true, "domain": "explicit.example"})
	updated, err := w.p.DB.Node(local.ID)
	if err != nil || !reflect.DeepEqual(updated.DNSUpstreamsHealth, candidate.health()) || !reflect.DeepEqual(updated.DNSUpstreams, cfg) {
		t.Fatalf("candidate health: %+v %v", updated, err)
	}
}

func TestNodeDNSRemoteDiagnostics(t *testing.T) {
	w, tok := newMCPTestWeb(t)
	_, remote := seedDiscoveryTestNodes(t, w.p.DB, "IR", "DE")
	h := w.api()
	path := fmt.Sprintf("/api/v1/nodes/%d/dns-upstreams/test", remote.ID)
	var localQueries atomic.Int32
	candidate := nodeDNSLoopback(t, func() { localQueries.Add(1) })
	args := map[string]any{"target": "candidate", "upstreams": []string{candidate}}
	var failure map[string]string
	nodeDNSHTTP(t, h, tok, "POST", path, args, 502, &failure)
	if !strings.Contains(failure["error"], "offline") || localQueries.Load() != 0 {
		t.Fatalf("offline: %v", failure)
	}
	ca, err := pki.LoadOrCreateCA(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	started, release := make(chan struct{}), make(chan struct{})
	addr := managementServer(t, ca, remote.ID, http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/probe/domain" {
			var in node.DomainProbeRequest
			if err := json.NewDecoder(r.Body).Decode(&in); err != nil || in.TimeoutMS != 875 || !in.TCPOnly || in.Domain != "remote.example" {
				t.Errorf("domain probe: %+v %v", in, err)
			}
			writeJSON(rw, probe.DomainProbeResult{Domain: in.Domain, TCP443OK: true})
			return
		}
		var req node.DNSDiagnosticsRequest
		if r.Method != "POST" || r.URL.Path != "/v1/diagnostics/dns-upstreams" || json.NewDecoder(r.Body).Decode(&req) != nil {
			t.Error("wrong diagnostics RPC")
			rw.WriteHeader(400)
			return
		}
		if req.Target == "candidate" {
			if req.TimeoutMS != 3000 || !slices.Equal(req.Upstreams, []string{candidate}) {
				t.Errorf("candidate RPC: %+v", req)
			}
			rw.WriteHeader(404)
			return
		}
		if req.Domain == "wrong.example" {
			writeJSON(rw, node.DNSDiagnosticsResponse{NodeID: remote.ID + 1, Result: &resolver.DiagnosticResult{Status: "healthy"}})
			return
		}
		if req.Mode != "effective" || req.Target != "engine" || req.Domain != "remote.example" || req.QType != "AAAA" || req.TimeoutMS != 10000 || len(req.Upstreams) != 0 {
			t.Errorf("remote active RPC: %+v", req)
		}
		close(started)
		select {
		case <-release:
		case <-r.Context().Done():
			return
		}
		writeJSON(rw, node.DNSDiagnosticsResponse{
			NodeID: remote.ID, NodeName: "old name", ExecutionOrigin: "remote_node", ResolverSource: "active_engine",
			Result: &resolver.DiagnosticResult{Status: "healthy", Timestamp: time.Now().Unix(), CacheBypassed: true, Mode: req.Mode, Domain: req.Domain, QType: req.QType, SelectedUpstream: "192.0.2.50", Results: []resolver.UpstreamDiagnostic{{Upstream: "192.0.2.50", Status: "healthy", CacheBypassed: true}}},
		})
	}))
	r := newRemoteNode(remote.ID)
	r.client = node.NewClient(remote.ID, addr.IP.String(), addr.Port, ca, nil)
	t.Cleanup(r.client.Close)
	r.cfg.Version, r.pushed, r.hello.Config = 1, 1, 1
	r.seenOnce, r.reachable, r.apiResponsive, r.authOK = true, true, true, true
	r.lastSeen, r.lastPollOK = time.Now(), time.Now()
	w.p.nodes = newNodeManager(w.p)
	w.p.nodes.remote[remote.ID] = r
	var unsupported NodeDNSTestResponse
	nodeDNSHTTP(t, h, tok, "POST", path, args, 200, &unsupported)
	if unsupported.Status != "unsupported" || unsupported.Error == "" || unsupported.ExecutionOrigin != "remote_node" || unsupported.NodeID != remote.ID || unsupported.CacheBypassed || localQueries.Load() != 0 {
		t.Fatalf("legacy response: %+v", unsupported)
	}
	nodeDNSHTTP(t, h, tok, "POST", path, map[string]any{"domain": "wrong.example"}, 502, nil)
	ch := make(chan string, 1)
	go func() {
		rec := doAPI(t, h, "POST", path, tok, map[string]any{"target": "engine", "domain": "remote.example", "qtype": "AAAA", "mode": "effective", "timeout_ms": 50000})
		ch <- rec.Body.String()
	}()
	select {
	case <-started:
	case result := <-ch:
		t.Fatalf("remote test returned early: %s", result)
	case <-time.After(5 * time.Second):
		close(release)
		t.Fatal("diagnostics RPC did not start")
	}
	busy := doAPI(t, h, "POST", path, tok, args)
	close(release)
	if busy.Code != 429 {
		t.Errorf("concurrent test: %d %s", busy.Code, busy.Body)
	}
	var got NodeDNSTestResponse
	if err := json.Unmarshal([]byte(<-ch), &got); err != nil || got.Status != "healthy" || got.ResolverSource != "active_engine" || got.NodeName != remote.Name || got.ExecutionOrigin != "remote_node" || got.SelectedUpstream != "192.0.2.50" || localQueries.Load() != 0 {
		t.Fatalf("remote response: %+v %v", got, err)
	}
	updated, err := w.p.DB.Node(remote.ID)
	if err != nil || !reflect.DeepEqual(updated.DNSUpstreamsHealth, got.health()) {
		t.Fatalf("remote health: %+v %v", updated, err)
	}
	api := config.LoadAPI(w.p.DB)
	api.MCPEnabled, api.MCPReadOnly = true, true
	if err := w.p.DB.PutJSON(config.KeyAPI, api); err != nil {
		t.Fatal(err)
	}
	txt, bad, rpc := mcpCallTool(t, h, tok, "probe_domain", map[string]any{"domain": "remote.example", "node_id": remote.ID, "timeout_ms": 875, "tcp_only": true})
	var result probe.DomainProbeResult
	if bad || rpc != "" || json.Unmarshal([]byte(txt), &result) != nil || result.NodeID == nil || *result.NodeID != remote.ID || result.ExecutionOrigin != "remote_node" || !result.TCP443OK {
		t.Fatalf("probe_domain: %s %s", txt, rpc)
	}
}

func TestMCPNodeDNSRegistrationAndProbeSchema(t *testing.T) {
	w := &webServer{p: &Panel{}}
	nodes := map[string]bool{"get_node_dns_upstreams": true, "list_node_dns_upstreams": true, "save_node_dns_upstreams": false, "reset_node_dns_upstreams": false, "test_node_dns_upstreams": true, "get_node_dns_health": true}
	for _, role := range []string{"superadmin", "reseller"} {
		s := mcp.NewServer("dns-ui", "test", nil)
		w.registerMCPTools(s, &store.Admin{Role: role})
		for _, ro := range []bool{false, true} {
			resp := s.Handle(t.Context(), &mcp.Request{JSONRPC: "2.0", ID: json.RawMessage("1"), Method: "tools/list"}, ro)
			if resp.Error != nil {
				t.Fatal(resp.Error)
			}
			tools := map[string]mcp.Tool{}
			for _, tool := range resp.Result.(map[string]any)["tools"].([]mcp.Tool) {
				tools[tool.Name] = tool
			}
			for name, readOnly := range nodes {
				tool, ok := tools[name]
				if ok != (role == "superadmin" && (!ro || readOnly)) || ok && (tool.ReadOnly != readOnly || tool.Annotations.ReadOnlyHint != readOnly || tool.Annotations.DestructiveHint) {
					t.Errorf("role=%s read-only=%v tool=%s present=%v annotations=%+v", role, ro, name, ok, tool.Annotations)
				}
			}
			if role != "superadmin" {
				continue
			}
			probeSchema := tools["probe_domain"].InputSchema
			if !reflect.DeepEqual(probeSchema["required"], []string{"domain"}) {
				t.Fatalf("probe required: %v", probeSchema)
			}
			fields := probeSchema["properties"].(map[string]any)
			for k, typ := range map[string]string{"node_id": "integer", "timeout_ms": "integer", "tcp_only": "boolean", "domain": "string", "save": "boolean"} {
				prop, ok := fields[k].(map[string]any)
				if !ok || prop["type"] != typ {
					t.Errorf("probe %s: %v", k, prop)
				}
			}
		}
	}
}

func TestMCPNodeDNSProbeCompatibility(t *testing.T) {
	w, tok := newMCPTestWeb(t)
	local, remote := seedDiscoveryTestNodes(t, w.p.DB, "IR", "DE")
	api := config.LoadAPI(w.p.DB)
	api.MCPEnabled, api.MCPReadOnly = true, false
	if err := w.p.DB.PutJSON(config.KeyAPI, api); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { discoveryStates.Delete(w.p) })
	discoveryStateFor(w.p).probeFn = func(ctx context.Context, n *store.Node, domain string) (probe.DomainProbeResult, error) {
		return probe.DomainProbeResult{Domain: domain, ProbedAt: time.Now().UnixMilli(), TCP443OK: true, TLSOK: true, HTTPStatus: 200}, nil
	}
	h := w.api()
	for _, save := range []bool{false, true} {
		args := map[string]any{"domain": "example.com"}
		if save {
			args["save"], args["timeout_ms"] = true, 2500
		}
		txt, bad, rpc := mcpCallTool(t, h, tok, "probe_domain", args)
		var got DualVantageProbeResult
		if bad || rpc != "" || json.Unmarshal([]byte(txt), &got) != nil || got.IRNodeID != local.ID || got.ForeignNodeID != remote.ID {
			t.Fatalf("legacy dual-vantage probe: %s %s", txt, rpc)
		}
		row, err := w.p.DB.GetDomainProbe(t.Context(), got.Domain)
		if err != nil || (row != nil) != save {
			t.Fatalf("save=%v, row=%+v err=%v", save, row, err)
		}
	}
	for _, args := range []map[string]any{
		{"domain": "example.com", "node_id": remote.ID, "save": true},
		{"domain": "example.com", "tcp_only": true, "save": true},
		{"domain": "example.com", "timeout_ms": 99},
	} {
		if txt, bad, rpc := mcpCallTool(t, h, tok, "probe_domain", args); !bad || rpc != "" || txt == "" {
			t.Fatalf("expected validation failure for %v: %s %s", args, txt, rpc)
		}
	}
}

func TestMCPNodeDNSTransport(t *testing.T) {
	w, h, tok, g := setupIntegrityPanel(t)
	w.p.rebuildFn = func() (PolicyReconcileReport, error) { return PolicyReconcileReport{}, nil }
	addr := nodeDNSLoopback(t, nil)
	id := map[string]any{"node_id": g.NodeID}
	call := func(name string, args map[string]any, out any) {
		t.Helper()
		txt, bad, rpc := mcpCallTool(t, h, tok, name, args)
		if bad || rpc != "" || json.Unmarshal([]byte(txt), out) != nil {
			t.Fatalf("%s: %s %s", name, txt, rpc)
		}
	}
	save := map[string]any{"node_id": g.NodeID, "mode": "custom", "upstreams": []string{addr}}
	var saved, got NodeDNSUpstreamsResponse
	call("save_node_dns_upstreams", save, &saved)
	call("get_node_dns_upstreams", id, &got)
	var rest NodeDNSUpstreamsResponse
	nodeDNSHTTP(t, h, tok, "GET", fmt.Sprintf("/api/v1/nodes/%d/dns-upstreams", g.NodeID), nil, 200, &rest)
	if !reflect.DeepEqual(got, rest) || !reflect.DeepEqual(saved, rest) || !slices.Equal(rest.Effective.EffectiveDNSUpstreams, []string{addr}) {
		t.Fatalf("MCP/REST mismatch: %+v %+v %+v", saved, got, rest)
	}
	var overview struct {
		Custom int `json:"custom_count"`
	}
	call("list_node_dns_upstreams", nil, &overview)
	if overview.Custom != 1 {
		t.Fatal(overview)
	}
	if txt, bad, rpc := mcpCallTool(t, h, tok, "save_node_dns_upstreams", map[string]any{"node_id": g.NodeID, "mode": "custom"}); !bad || rpc != "" || !strings.Contains(txt, "at least one") {
		t.Fatalf("validation: %s %s", txt, rpc)
	}
	var persisted NodeDNSTestResponse
	call("test_node_dns_upstreams", map[string]any{"node_id": g.NodeID, "mode": "effective"}, &persisted)
	checkHealth := func() {
		t.Helper()
		var health struct {
			Health *store.NodeDNSUpstreamHealth `json:"health"`
		}
		call("get_node_dns_health", id, &health)
		if !reflect.DeepEqual(health.Health, persisted.health()) {
			t.Fatalf("expected last writable diagnostic %+v, got %+v", persisted, health.Health)
		}
	}
	checkHealth()
	api := config.LoadAPI(w.p.DB)
	api.MCPReadOnly = true
	if err := w.p.DB.PutJSON(config.KeyAPI, api); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"save_node_dns_upstreams", "reset_node_dns_upstreams"} {
		if _, bad, rpc := mcpCallTool(t, h, tok, name, save); !bad || !strings.Contains(rpc, "read-only") {
			t.Fatalf("%s should be refused: %s", name, rpc)
		}
	}
	for _, args := range []map[string]any{
		{"node_id": g.NodeID, "mode": "effective", "domain": "readonly.example"},
		{"node_id": g.NodeID, "mode": "effective", "domain": "readonly.example", "save_health": true},
	} {
		var test NodeDNSTestResponse
		call("test_node_dns_upstreams", args, &test)
		if test.Status != "healthy" || test.SelectedUpstream != addr || test.Domain == persisted.Domain {
			t.Fatalf("read-only diagnostic: %+v", test)
		}
		checkHealth()
	}
	var single probe.DomainProbeResult
	call("probe_domain", map[string]any{"domain": "test.internal", "node_id": 0}, &single)
	if single.NodeID == nil || *single.NodeID != 0 || single.ExecutionOrigin != "local_panel" {
		t.Fatal(single)
	}
	api.MCPReadOnly = false
	if err := w.p.DB.PutJSON(config.KeyAPI, api); err != nil {
		t.Fatal(err)
	}
	var reset NodeDNSUpstreamsResponse
	call("reset_node_dns_upstreams", id, &reset)
	if !reset.Effective.InheritsGlobal || !reset.Effective.EngineInheritsNode {
		t.Fatal(reset)
	}
}
