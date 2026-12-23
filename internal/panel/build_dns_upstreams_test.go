package panel

import (
	"encoding/json"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/miekg/dns"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/dnssrv"
	"github.com/Sir-MmD/dns-ui/internal/engine"
	"github.com/Sir-MmD/dns-ui/internal/node"
	"github.com/Sir-MmD/dns-ui/internal/pki"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

func dnsBuildPanel(t *testing.T) *Panel {
	t.Helper()
	p := &Panel{DNS: dnssrv.New(nil, nil, nil, nil, nil), Engine: engine.New(engine.Options{})}
	p.nodes = newNodeManager(p)
	t.Cleanup(p.ClosePathMonitor)
	t.Cleanup(p.DNS.CloseSyntheticProbe)
	t.Cleanup(p.DNS.Stop)
	t.Cleanup(func() { _ = p.Engine.Close() })
	return p
}

func applyDNSBuild(t *testing.T, p *Panel, s *snapshot, version int64) {
	t.Helper()
	report, err := p.applySnapshot(s, nil, packetSettings{}, nil, version)
	if err != nil || report.LocalError != nil {
		t.Fatalf("build %d: err=%v local=%v", version, err, report.LocalError)
	}
}

func TestBuildDNSUpstreamsInheritance(t *testing.T) {
	p := dnsBuildPanel(t)
	global := []string{"1.1.1.1", "9.9.9.9"}
	custom := []string{"tls://dns.example", "8.8.8.8"}
	forward := []string{"tcp://192.0.2.1"}
	override := store.NodeDNSUpstreamsConfig{Mode: store.DNSUpstreamModeCustom, Upstreams: custom}
	engineOnly := store.NodeDNSUpstreamsConfig{Engine: &store.EngineDNSUpstreamsConfig{Mode: store.DNSUpstreamModeCustom, Upstreams: forward}}
	both := override
	both.Engine = engineOnly.Engine
	s := &snapshot{dns: config.DNS{Upstreams: global}, nodes: []*store.Node{
		{ID: 1, Enabled: true, DNS: true},
		{ID: 2, Enabled: true, DNS: true, DNSUpstreams: override},
		{ID: 3, Enabled: true, L7: true, DNSUpstreams: override},
		{ID: 4, Enabled: true, L4: true, DNSUpstreams: engineOnly},
		{ID: 5, Enabled: true, DNS: true, L7: true, L4: true, DNSUpstreams: both},
		{ID: 6, Enabled: true, DNS: true, L7: true},
		{ID: 7, DNS: true, DNSUpstreams: override},
	}}
	check := func(id, version int64, wantDNS, wantEngine []string) {
		t.Helper()
		r := p.nodes.get(id)
		if r == nil {
			t.Fatalf("missing config for node %d", id)
		}
		cfg := r.cfg
		if cfg.Version != version || !slices.Equal(cfg.Upstreams, wantEngine) {
			t.Fatalf("node %d: version=%d engine=%v, want %d %v", id, cfg.Version, cfg.Upstreams, version, wantEngine)
		}
		if (cfg.DNS == nil) != (wantDNS == nil) || cfg.DNS != nil && !slices.Equal(cfg.DNS.Upstreams, wantDNS) {
			t.Fatalf("node %d: DNS=%+v, want upstreams %v", id, cfg.DNS, wantDNS)
		}
	}
	applyDNSBuild(t, p, s, 10)
	if got := p.DNS.Resolver().Upstreams(); !slices.Equal(got, global) {
		t.Fatalf("without local node: DNS=%v, want %v", got, global)
	}
	check(1, 10, global, global)
	check(2, 10, custom, custom)
	check(3, 10, nil, custom)
	check(4, 10, nil, forward)
	check(5, 10, custom, forward)
	check(6, 10, global, global)
	check(7, 10, nil, custom)

	next := []string{"192.0.2.2"}
	s.dns.Upstreams = next
	applyDNSBuild(t, p, s, 20)
	check(1, 20, next, next)
	check(2, 10, custom, custom)
	check(3, 10, nil, custom)
	check(4, 10, nil, forward)
	check(5, 10, custom, forward)
	check(6, 20, next, next)

	for _, n := range s.nodes {
		n.DNSUpstreams = store.NodeDNSUpstreamsConfig{Mode: store.DNSUpstreamModeInherit}
	}
	applyDNSBuild(t, p, s, 30)
	check(2, 30, next, next)
	check(3, 30, nil, next)
	check(4, 30, nil, next)
	check(5, 30, next, next)
	check(7, 30, nil, next)

	first := p.nodes.get(1).cfg
	first.Upstreams[0] = "192.0.2.3"
	if first.DNS.Upstreams[0] != "192.0.2.2" {
		t.Fatal("engine shares its upstream slice with edge DNS")
	}
	first.DNS.Upstreams[0] = "192.0.2.4"
	if s.dns.Upstreams[0] != "192.0.2.2" {
		t.Fatal("generated upstreams mutated the global settings")
	}
	check(6, 20, next, next)
	check(5, 30, next, next)
}

func TestBuildDNSUpstreamsLocal(t *testing.T) {
	p := dnsBuildPanel(t)
	local := &store.Node{ID: 1, Enabled: true, Local: true, DNS: true}
	s := &snapshot{dns: config.DefaultDNS(), nodes: []*store.Node{{ID: 2, Enabled: true, DNS: true}, local}}
	applyDNSBuild(t, p, s, 1)
	initial := p.DNS.Resolver()
	if !slices.Equal(initial.Upstreams(), s.dns.Upstreams) || !slices.Equal(p.Engine.Upstreams(), s.dns.Upstreams) || p.Engine.Config().DNS != nil {
		t.Fatal("local DNS and engine should inherit global settings without an edge DNS config")
	}
	custom := []string{"192.0.2.1", "192.0.2.2"}
	local.DNSUpstreams = store.NodeDNSUpstreamsConfig{Mode: store.DNSUpstreamModeCustom, Upstreams: custom}
	applyDNSBuild(t, p, s, 2)
	active := p.DNS.Resolver()
	if active == initial || !slices.Equal(active.Upstreams(), custom) || !slices.Equal(p.Engine.Upstreams(), custom) {
		t.Fatal("local override did not replace both resolvers")
	}
	if p.nodes.get(2).cfg.Version != 1 {
		t.Fatal("local override changed the remote node's config")
	}
	s.dns.Upstreams = []string{"192.0.2.3"}
	forward := []string{"192.0.2.4"}
	local.DNSUpstreams.Engine = &store.EngineDNSUpstreamsConfig{Mode: store.DNSUpstreamModeCustom, Upstreams: forward}
	applyDNSBuild(t, p, s, 3)
	if p.DNS.Resolver() != active || !slices.Equal(p.Engine.Upstreams(), forward) {
		t.Fatal("global and engine changes should preserve the custom DNS resolver")
	}
	s.dns.Cache = !s.dns.Cache
	applyDNSBuild(t, p, s, 4)
	if p.DNS.Resolver() == active {
		t.Fatal("cache setting change did not replace the DNS resolver")
	}
	local.DNSUpstreams = store.NodeDNSUpstreamsConfig{Mode: store.DNSUpstreamModeInherit}
	applyDNSBuild(t, p, s, 5)
	if !slices.Equal(p.DNS.Resolver().Upstreams(), s.dns.Upstreams) || !slices.Equal(p.Engine.Upstreams(), s.dns.Upstreams) {
		t.Fatal("reset did not restore the latest global settings")
	}
}

func TestBuildDNSUpstreamsURLBoundaries(t *testing.T) {
	p := dnsBuildPanel(t)
	local := &store.Node{ID: 1, Local: true, Enabled: true}
	s := &snapshot{nodes: []*store.Node{local}}
	// A comma can be part of a DoH URL. Joining either list with commas
	// produces the same string, but the second list adds a fallback server.
	s.dns.Upstreams = []string{"https://dns.example/query,192.0.2.1"}
	applyDNSBuild(t, p, s, 1)
	s.dns.Upstreams = []string{"https://dns.example/query", "192.0.2.1"}
	applyDNSBuild(t, p, s, 2)
	if !slices.Equal(p.DNS.Resolver().Upstreams(), s.dns.Upstreams) || !slices.Equal(p.Engine.Upstreams(), s.dns.Upstreams) {
		t.Fatal("resolver key lost the boundary between upstreams")
	}
}

func TestSameNodeConfigDNSUpstreams(t *testing.T) {
	p := dnsBuildPanel(t)
	n := &store.Node{ID: 1, Enabled: true, DNS: true, DNSUpstreams: store.NodeDNSUpstreamsConfig{
		Mode: store.DNSUpstreamModeCustom, Upstreams: []string{"1.1.1.1", "9.9.9.9"},
		Engine: &store.EngineDNSUpstreamsConfig{Mode: store.DNSUpstreamModeCustom, Upstreams: []string{"8.8.8.8"}},
	}}
	s := &snapshot{nodes: []*store.Node{n}}
	applyDNSBuild(t, p, s, 1)
	r := p.nodes.get(n.ID)
	for _, tc := range []struct {
		version int64
		dns     []string
		changed bool
	}{
		{2, []string{"1.1.1.1", "9.9.9.9"}, false},
		{3, []string{"9.9.9.9", "1.1.1.1"}, true},
		{4, []string{"9.9.9.9", "192.0.2.1"}, true},
		{5, []string{"9.9.9.9", "192.0.2.1"}, false},
	} {
		before := r.cfg
		r.configApplied(before)
		n.DNSUpstreams.Upstreams = tc.dns
		applyDNSBuild(t, p, s, tc.version)
		wantVersion := before.Version
		if tc.changed {
			wantVersion = tc.version
		}
		if r.cfg.Version != wantVersion || r.needsSync() != tc.changed || sameNodeConfig(before, r.cfg) == tc.changed {
			t.Fatalf("build %d: version=%d sync=%v, want %d %v", tc.version, r.cfg.Version, r.needsSync(), wantVersion, tc.changed)
		}
		if !slices.Equal(r.cfg.DNS.Upstreams, tc.dns) || !slices.Equal(r.cfg.Upstreams, before.Upstreams) {
			t.Fatalf("build %d: DNS-only update not isolated", tc.version)
		}
	}
}

func TestBuildDNSUpstreamsEngineResolver(t *testing.T) {
	// Observe the private resolver through its cache. A loopback answer stops
	// MapL4 after lookup, and a group without ports never installs rules.
	upstream := func(hits *atomic.Int32) string {
		t.Helper()
		pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		server := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
			hits.Add(1)
			m := new(dns.Msg).SetReply(q)
			m.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300}, A: net.IPv4(127, 0, 0, 1)}}
			_ = w.WriteMsg(m)
		})}
		go func() { _ = server.ActivateAndServe() }()
		t.Cleanup(func() { _ = server.Shutdown() })
		return pc.LocalAddr().String()
	}
	var aHits, bHits atomic.Int32
	a, b := upstream(&aHits), upstream(&bHits)
	e := engine.New(engine.Options{})
	defer e.Close()
	cfg := engine.Config{L4: true, Groups: []engine.GroupConf{{ID: 1, Layer: "L4"}}}
	apply := func(upstreams []string, wantA, wantB int32) {
		t.Helper()
		cfg.Version++
		cfg.Upstreams = upstreams
		if err := e.Apply(cfg); err != nil {
			t.Fatal(err)
		}
		got := e.Upstreams()
		if !slices.Equal(got, upstreams) {
			t.Fatalf("active engine upstreams=%v, want %v", got, upstreams)
		}
		got[0] = "changed"
		if !slices.Equal(e.Upstreams(), upstreams) {
			t.Fatal("getter exposed mutable resolver state")
		}
		_, err := e.MapL4(t.Context(), 1, netip.MustParseAddr("192.0.2.1"), "cache.example")
		if err == nil || !strings.Contains(err.Error(), "no public address") {
			t.Fatalf("expected loopback answer, got %v", err)
		}
		if aHits.Load() != wantA || bHits.Load() != wantB {
			t.Fatalf("upstreams %v: queries=(%d,%d), want (%d,%d)", upstreams, aHits.Load(), bHits.Load(), wantA, wantB)
		}
	}
	apply([]string{a, b}, 1, 0)
	apply([]string{a, b}, 1, 0)
	apply([]string{b, a}, 1, 1)
	apply([]string{b}, 1, 2)
	apply([]string{b}, 1, 2)

	bad := engine.Config{Version: cfg.Version + 1, Upstreams: []string{"https://%zz"}}
	if err := e.Apply(bad); err == nil || e.Config().Version != cfg.Version || !slices.Equal(e.Upstreams(), cfg.Upstreams) {
		t.Fatal("invalid update should fail and leave the last configuration active")
	}
	apply([]string{b}, 1, 2)
}

func TestBuildDNSUpstreamsLive(t *testing.T) {
	p := dnsBuildPanel(t)
	local := &store.Node{ID: 1, Local: true, Enabled: true}
	remote := &store.Node{ID: 2, Enabled: true, Joined: true, DNS: true}
	s := &snapshot{nodes: []*store.Node{local, remote}, dns: config.DefaultDNS()}
	applyDNSBuild(t, p, s, 1)
	if live := p.nodes.live(local); !live.DNSDiagnosticsSupported || len(live.AppliedDNSUpstreams) != 0 || !slices.Equal(live.AppliedEngineUpstreams, s.dns.Upstreams) {
		t.Fatal("stopped local DNS must not advertise applied DNS upstreams")
	}
	if err := p.DNS.Start(config.DNS{Listeners: []config.Listener{{Enabled: true, Proto: "udp", IP: "127.0.0.1"}}}); err != nil {
		t.Fatal(err)
	}
	if live := p.nodes.live(local); !live.DNSRunning || !slices.Equal(live.AppliedDNSUpstreams, s.dns.Upstreams) {
		t.Fatal("missing active local resolver upstreams")
	}

	r := p.nodes.get(remote.ID)
	r.hello = node.Hello{DNSDiagnosticsSupported: true, AppliedDNSUpstreams: []string{"192.0.2.1"}, AppliedEngineUpstreams: []string{"192.0.2.2"}}
	live := p.nodes.live(remote)
	if !live.DNSDiagnosticsSupported || !slices.Equal(live.AppliedDNSUpstreams, r.hello.AppliedDNSUpstreams) || !slices.Equal(live.AppliedEngineUpstreams, r.hello.AppliedEngineUpstreams) {
		t.Fatal("remote status must report the node's hello, independent of desired settings")
	}
	live.AppliedDNSUpstreams[0], live.AppliedEngineUpstreams[0] = "", ""
	if r.hello.AppliedDNSUpstreams[0] == "" || r.hello.AppliedEngineUpstreams[0] == "" {
		t.Fatal("live upstreams alias the node's hello")
	}
}

func TestBuildDNSUpstreamsDiagnostics(t *testing.T) {
	m := newNodeManager(&Panel{})
	checkOffline := func() {
		t.Helper()
		resp, err := m.testDNSUpstreams(t.Context(), 2, node.DNSDiagnosticsRequest{})
		if resp != nil || err == nil || err.Error() != "node 2 is offline or not joined" {
			t.Fatalf("offline diagnostics returned %v, %v", resp, err)
		}
	}
	checkOffline()
	r := newRemoteNode(2)
	m.remote[2] = r
	r.reachable = true
	checkOffline()
	ca, err := pki.LoadOrCreateCA(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	addr := managementServer(t, ca, r.id, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		for _, mu := range []*sync.Mutex{&m.mu, &r.mu} {
			if !mu.TryLock() {
				t.Error("manager or node lock held during diagnostics")
			} else {
				mu.Unlock()
			}
		}
		var input node.DNSDiagnosticsRequest
		if err := json.NewDecoder(req.Body).Decode(&input); err != nil || input.Domain != "probe.example" {
			t.Errorf("unexpected diagnostics input: %+v, %v", input, err)
		}
		writeJSON(w, node.DNSDiagnosticsResponse{NodeID: r.id})
	}))
	r.client = node.NewClient(r.id, addr.IP.String(), addr.Port, ca, nil)
	defer r.client.Close()
	r.reachable = false
	checkOffline()
	r.reachable = true
	resp, err := m.testDNSUpstreams(t.Context(), r.id, node.DNSDiagnosticsRequest{Domain: "probe.example"})
	if err != nil || resp == nil || resp.NodeID != r.id {
		t.Fatalf("diagnostics returned %v, %v", resp, err)
	}
}
