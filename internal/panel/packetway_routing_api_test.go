package panel

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/Sir-MmD/dns-ui/internal/dnssrv"
	"github.com/Sir-MmD/dns-ui/internal/engine"
	"github.com/Sir-MmD/dns-ui/internal/logs"
	"github.com/Sir-MmD/dns-ui/internal/match"
	"github.com/Sir-MmD/dns-ui/internal/node"
	"github.com/Sir-MmD/dns-ui/internal/pki"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

func TestPacketwayRoutingUnavailable(t *testing.T) {
	p := &Panel{}
	for _, tc := range []struct {
		method, body string
		status       int
	}{
		{http.MethodGet, "", 200}, {http.MethodPut, `{"enabled":false}`, 200},
		{http.MethodPut, `{"enabled":true}`, 503}, {http.MethodPut, `{"unexpected":true}`, 400},
		{http.MethodPut, `{"enabled":true,"mode":"active","affinity":true,"strict":true,"endpoint":"https://check.example.com/cc"}`, 200},
		{http.MethodPut, `{} {}`, 400}, {http.MethodPost, "", 405},
	} {
		w := httptest.NewRecorder()
		p.packetwayRouting(w, httptest.NewRequest(tc.method, "/api/v1/packetway/routing", strings.NewReader(tc.body)))
		if w.Code != tc.status {
			t.Errorf("%s %s: got %d, want %d", tc.method, tc.body, w.Code, tc.status)
		}
	}
}

func TestRoutingAPIValidationAndShadowActiveToggle(t *testing.T) {
	now := time.Now().UTC()
	p := &Panel{
		packetwayObservations: func() []packetwayHealthObservation {
			return []packetwayHealthObservation{{
				SchemaVersion:  1,
				ObservedAt:     now.Add(-30 * time.Second),
				ExpiresAt:      now.Add(2 * time.Minute),
				VantageID:      "v1",
				ResolverID:     1,
				GroupID:        1,
				EdgeID:         2,
				Hostname:       "game.example",
				Protocol:       "https",
				Stage:          "application",
				Outcome:        "pass",
				LatencyMS:      15,
				Synthetic:      true,
				PolicyRevision: "r1",
			}}
		},
	}
	for _, tc := range []struct {
		name, body string
		want       int
	}{
		{"shadow enable", `{"enabled":true,"mode":"shadow","hosts":{"1":{"game.example":"game"}}}`, 200},
		{"active enable", `{"enabled":true,"mode":"active","hosts":{"1":{"game.example":"game"}}}`, 200},
		{"invalid mode", `{"enabled":true,"mode":"turbo"}`, 400},
		{"whitespace service id", `{"enabled":true,"mode":"shadow","hosts":{"1":{"game.example":"   "}}}`, 400},
		{"slash in service id", `{"enabled":true,"mode":"shadow","hosts":{"1":{"game.example":"bad/id"}}}`, 400},
		{"affinity missing endpoint", `{"enabled":true,"mode":"active","affinity":true}`, 400},
		{"affinity non-https endpoint", `{"enabled":true,"mode":"active","affinity":true,"endpoint":"http://example.com/cc"}`, 400},
		{"affinity valid https endpoint", `{"enabled":true,"mode":"active","affinity":true,"strict":true,"endpoint":"https://check.example.com/cc"}`, 200},
		{"disable", `{"enabled":false,"mode":"shadow"}`, 200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			p.packetwayRouting(w, httptest.NewRequest(http.MethodPut, "/api/v1/packetway/routing", strings.NewReader(tc.body)))
			if w.Code != tc.want {
				t.Fatalf("got %d (%s), want %d", w.Code, w.Body.String(), tc.want)
			}
		})
	}
}

func strictRoutingFixture(t *testing.T, edgeID, groupID int64) (*Panel, *snapshot) {
	t.Helper()
	ca, err := pki.LoadOrCreateCA(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	addr := managementServer(t, ca, edgeID, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req node.CountryRequest
		if r.URL.Path != "/v1/probe/country" || json.NewDecoder(r.Body).Decode(&req) != nil || req.GroupID != groupID || req.Endpoint != "https://check.example.com/cc" {
			t.Errorf("unexpected country check: %s %+v", r.URL.Path, req)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		writeJSON(w, node.CountryResult{Country: "DE", Outbound: "direct"})
	}))
	p := &Panel{CA: ca, DNS: dnssrv.New(slog.Default(), nil, nil, nil, nil)}
	remote := newRemoteNode(edgeID)
	remote.client = node.NewClient(edgeID, addr.IP.String(), addr.Port, ca, nil)
	t.Cleanup(remote.client.Close)
	p.nodes = &nodeManager{p: p, remote: map[int64]*remoteNode{edgeID: remote}}
	s := &snapshot{
		routing:    routingConfig{Enabled: true, Mode: "active", Affinity: true, Strict: true, Endpoint: "https://check.example.com/cc"},
		monitoring: monitorSettings{Enabled: true, Groups: []monitorGroup{{ID: groupID}}},
		nodes:      []*store.Node{{ID: edgeID, Enabled: true, L7: true, Addr: "192.0.2.2"}},
		groups:     []*store.Group{{ID: groupID, Layer: "L7", Enabled: true, NodeIDs: []int64{edgeID}, Domains: []string{"game.test"}}},
	}
	return p, s
}

func TestB2StrictActivationWithoutApplicationSamples(t *testing.T) {
	p, s := strictRoutingFixture(t, 2, 7)
	g, edge := s.groups[0], s.nodes[0]
	check := func(t *testing.T) {
		t.Helper()
		pw := p.servicePolicy(s, g, 2, map[int64]*store.Node{2: edge})
		if pw == nil || !pw.Strict || !pw.Verified(pw.Exits[2], time.Now()) || pw.Exits[2].Country != "DE" {
			t.Fatal("no verified strict exit on first policy")
		}
		pol := dnssrv.NewPolicy()
		pol.Matcher = match.Build([]match.Group{{ID: 7, Domains: g.Domains}}, nil)
		pol.Groups[7] = &dnssrv.GroupRule{ID: 7, Layer: logs.L7, NodeIDs: g.NodeIDs, Packetway: pw}
		pol.Targets[2] = &dnssrv.Target{NodeID: 2, Addr4: netip.MustParseAddr(edge.Addr), Up: true}
		p.DNS.SetPolicy(pol)
		req := new(dns.Msg)
		req.SetQuestion("game.test.", dns.TypeA)
		resp := p.DNS.Answer(t.Context(), req, netip.MustParseAddr("198.51.100.1"), "udp")
		if resp == nil || resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 1 || resp.Answer[0].(*dns.A).A.String() != edge.Addr {
			t.Fatalf("strict L7 DNS failed: %v", resp)
		}
	}
	t.Run("cold start", check)
	t.Run("enable strict over prior revision", func(t *testing.T) {
		s.routing.Strict = false
		p.refreshPacketwaySnapshot(t.Context(), s, time.Now())
		s.routing.Strict = true
		check(t)
	})
	t.Run("periodic refresh", func(t *testing.T) {
		snap := p.refreshPacketwaySnapshot(t.Context(), s, time.Now())
		if snap.exits[7][2].Country != "DE" {
			t.Fatal("refresh skipped country checks without application evidence")
		}
		check(t)
	})
}

func TestB2ColdLocalEngineChecksCandidateBeforeFirstApply(t *testing.T) {
	p := &Panel{Engine: engine.New(engine.Options{Log: slog.Default()})}
	s := &snapshot{
		routing: routingConfig{Enabled: true, Mode: "active", Affinity: true, Strict: true, Endpoint: "https://check.example.com/cc"},
		nodes:   []*store.Node{{ID: 1, Local: true, Enabled: true, L7: true}},
		groups:  []*store.Group{{ID: 7, Layer: "L7", Enabled: true, NodeID: 1}},
	}
	// The initial rebuild constructs DNS rules before Engine.Apply. Stop the
	// real HTTP probe before dialing, then verify cancellation fails closed.
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	trace := &httptrace.ClientTrace{GetConn: func(string) { cancel() }}
	snap := p.refreshPacketwaySnapshot(httptrace.WithClientTrace(ctx, trace), s, time.Now())
	if ctx.Err() == nil || len(snap.exits[7]) != 0 {
		t.Fatal("cold local route must attempt verification and reject an incomplete check")
	}
}

func TestRoutingRevisionTracksEffectiveOutbound(t *testing.T) {
	edge := &store.Node{ID: 2, Enabled: true, L7: true}
	s := &snapshot{nodes: []*store.Node{edge}}
	g := &store.Group{ID: 7, Layer: "L7", Enabled: true, NodeIDs: []int64{2}, XrayOutbound: "vpn"}
	s.xray.Enabled = true
	before := routingRevision(s, g)
	edge.Xray = true
	if routingRevision(s, g) == before {
		t.Error("per-edge Xray change retained the direct revision")
	}
	g.WTTunnelID = 5
	before = routingRevision(s, g)
	g.WTFailOpen = true
	if routingRevision(s, g) == before {
		t.Error("WatTunnel fail-open change retained the old revision")
	}
}

func TestB2RejectsDirectCountryForTunneledEdge(t *testing.T) {
	p, s := strictRoutingFixture(t, 2, 7)
	now := time.Now().UTC()
	p.packetwayObservations = func() []packetwayHealthObservation {
		o := obs("v1", 7, 2, "game.test", "pass", now.Add(-time.Minute), now.Add(time.Minute))
		o.ResolverID = 2
		return []packetwayHealthObservation{o}
	}
	g := s.groups[0]
	g.WTTunnelID = 5
	s.tunnels = map[int64]store.WatTunnel{5: {ID: 5, EntryNodeID: 2, ExitNodeID: 3}}
	if snap := p.refreshPacketwaySnapshot(t.Context(), s, now); len(snap.exits[7]) != 0 || len(snap.countries[7]) != 0 {
		t.Errorf("WatTunnel entry WAN was verified as an exit: %v", snap.exits)
	}
	g.WTTunnelID, g.XrayOutbound = 0, "vpn"
	s.xray.Enabled, s.nodes[0].Xray = true, true
	if snap := p.refreshPacketwaySnapshot(t.Context(), s, now); len(snap.exits[7]) != 0 || len(snap.countries[7]) != 0 {
		t.Errorf("stale direct result was verified for an Xray route: %v", snap.exits)
	}
}

func TestB2StrictActivationChecksCandidateBeforeSaving(t *testing.T) {
	db := store.OpenTestDB(t)
	edge := &store.Node{Name: "edge", Enabled: true, L7: true, Addr: "192.0.2.2"}
	if err := db.SaveNode(edge); err != nil {
		t.Fatal(err)
	}
	g := &store.Group{Name: "game", Enabled: true, Layer: "L7", NodeID: edge.ID, NodeIDs: []int64{edge.ID}, Domains: []string{"game.test"}}
	if err := db.SaveGroup(g); err != nil {
		t.Fatal(err)
	}
	// The runtime does not install a DNS rule for groups with no targets.
	disabled := &store.Node{Name: "disabled", L7: true, Addr: "192.0.2.3"}
	if err := db.SaveNode(disabled); err != nil {
		t.Fatal(err)
	}
	if err := db.SaveGroup(&store.Group{Name: "unassigned", Layer: "L7", Enabled: true, NodeID: disabled.ID}); err != nil {
		t.Fatal(err)
	}
	p, s := strictRoutingFixture(t, edge.ID, g.ID)
	p.DB = db
	put := func(want int) {
		t.Helper()
		w := httptest.NewRecorder()
		body, err := json.Marshal(s.routing)
		if err != nil {
			t.Fatal(err)
		}
		p.packetwayRouting(w, httptest.NewRequest(http.MethodPut, "/api/v1/packetway/routing", strings.NewReader(string(body))))
		if w.Code != want {
			t.Fatalf("PUT returned %d, want %d: %s", w.Code, want, w.Body.String())
		}
	}
	put(http.StatusOK)
	active := p.pwSnapshot.Load()
	if active == nil || active.exits[g.ID][edge.ID].Country != "DE" {
		t.Fatal("activation published no verified exits")
	}
	delete(p.nodes.remote, edge.ID)
	s.routing.Endpoint = "https://other.example.com/cc"
	put(http.StatusServiceUnavailable)
	var saved routingConfig
	if err := db.GetJSON(routingSetting, &saved); err != nil || saved.Endpoint != "https://check.example.com/cc" || p.pwSnapshot.Load() != active {
		t.Fatalf("failed verification replaced the active policy: %+v, %v", saved, err)
	}
}
