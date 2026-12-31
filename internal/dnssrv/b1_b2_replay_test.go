package dnssrv

import (
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/Sir-MmD/dns-ui/internal/logs"
	"github.com/Sir-MmD/dns-ui/internal/match"
	"github.com/Sir-MmD/dns-ui/internal/packetway"
	"github.com/Sir-MmD/dns-ui/internal/resolver"
)

func queryA(t *testing.T, s *Server, host string, clientIP string) *dns.Msg {
	t.Helper()
	req := new(dns.Msg)
	req.SetQuestion(dns.Fqdn(host), dns.TypeA)
	resp := s.Answer(t.Context(), req, netip.MustParseAddr(clientIP), "udp")
	if resp == nil {
		t.Fatalf("nil response for %s from %s", host, clientIP)
	}
	return resp
}

func TestB1RuntimeReplayOutageDrainRecoveryAndDisable(t *testing.T) {
	now := time.Now().UTC()
	later := now.Add(time.Hour)

	buildPolicy := func(pw *packetway.Policy, pref int64) *Policy {
		p := NewPolicy()
		p.Matcher = match.Build([]match.Group{{ID: 10, Domains: []string{"svc-a.example", "svc-a2.example", "svc-b.example"}}}, nil)
		p.Targets = map[int64]*Target{
			1: {NodeID: 1, Name: "edge-1", Addr4: netip.MustParseAddr("192.0.2.1"), Up: true},
			2: {NodeID: 2, Name: "edge-2", Addr4: netip.MustParseAddr("192.0.2.2"), Up: true},
		}
		p.Groups[10] = &GroupRule{
			ID:              10,
			Name:            "Apps",
			Layer:           logs.L7,
			NodeID:          1,
			NodeIDs:         []int64{1, 2},
			PreferredNodeID: pref,
			Packetway:       pw,
		}
		return p
	}

	srv := New(slog.New(slog.NewTextHandler(io.Discard, nil)), nil, nil, nil, nil)
	hosts := map[string]string{"svc-a.example": "svc-a", "svc-a2.example": "svc-a", "svc-b.example": "svc-b"}

	// 1. Single-service sustained failure: ONLY svc-a moves to Edge 2; svc-b stays on Edge 1.
	srv.SetPolicy(buildPolicy(&packetway.Policy{
		Revision: "r1",
		Hosts:    hosts,
		Drained:  map[int64]bool{},
		Services: map[string]packetway.Decision{
			"svc-a": {Edge: 2, Ranked: []int64{2}, Unhealthy: map[int64]bool{1: true}, Expires: later},
			"svc-b": {Edge: 1, Ranked: []int64{1, 2}, Unhealthy: map[int64]bool{}, Expires: later},
		},
	}, 0))
	if got := firstA(queryA(t, srv, "svc-a.example", "198.51.100.10")); got != "192.0.2.2" {
		t.Fatalf("svc-a.example should move to edge 2, got %q", got)
	}
	if got := firstA(queryA(t, srv, "svc-a2.example", "198.51.100.10")); got != "192.0.2.2" {
		t.Fatalf("related svc-a2.example should share service ID decision (edge 2), got %q", got)
	}
	if got := firstA(queryA(t, srv, "svc-b.example", "198.51.100.10")); got != "192.0.2.1" {
		t.Fatalf("unaffected svc-b.example must remain on edge 1, got %q", got)
	}

	// 2. Total outage (all remaining edges marked unhealthy, B2 not strict):
	// falls back to best-effort non-drained selection (respects PreferredNodeID if set).
	srv.SetPolicy(buildPolicy(&packetway.Policy{
		Revision: "r2",
		Hosts:    hosts,
		Drained:  map[int64]bool{},
		Services: map[string]packetway.Decision{
			"svc-a": {Edge: 0, Unhealthy: map[int64]bool{1: true, 2: true}, Expires: later},
		},
	}, 1))
	resp := queryA(t, srv, "svc-a.example", "198.51.100.10")
	if resp.Rcode != dns.RcodeSuccess || firstA(resp) != "192.0.2.1" {
		t.Fatalf("total outage without strict B2 must use best-effort non-drained selection, got rcode=%d ans=%q", resp.Rcode, firstA(resp))
	}

	// 3. All edges drained: MUST return SERVFAIL (never leak direct resolution).
	srv.SetPolicy(buildPolicy(&packetway.Policy{
		Revision: "r3",
		Hosts:    hosts,
		Drained:  map[int64]bool{1: true, 2: true},
		Services: map[string]packetway.Decision{},
	}, 1))
	resp = queryA(t, srv, "svc-a.example", "198.51.100.10")
	if resp.Rcode != dns.RcodeServerFailure || len(resp.Answer) != 0 {
		t.Fatalf("all edges drained must return SERVFAIL, got rcode=%d answers=%v", resp.Rcode, resp.Answer)
	}

	// 4. Recovery: Edge 1 recovers and becomes healthy again.
	srv.SetPolicy(buildPolicy(&packetway.Policy{
		Revision: "r4",
		Hosts:    hosts,
		Drained:  map[int64]bool{},
		Services: map[string]packetway.Decision{
			"svc-a": {Edge: 1, Ranked: []int64{1, 2}, Unhealthy: map[int64]bool{}, Expires: later},
		},
	}, 0))
	if got := firstA(queryA(t, srv, "svc-a.example", "198.51.100.10")); got != "192.0.2.1" {
		t.Fatalf("recovery should restore edge 1, got %q", got)
	}

	// 5. Disabling B1 cleanly restores previous PreferredNodeID and round-robin behavior.
	srv.SetPolicy(buildPolicy(nil, 2))
	for range 4 {
		if got := firstA(queryA(t, srv, "svc-a.example", "198.51.100.10")); got != "192.0.2.2" {
			t.Fatalf("disabled B1 with PreferredNodeID=2 should stick to edge 2, got %q", got)
		}
	}
	srv.SetPolicy(buildPolicy(nil, 0))
	a1 := firstA(queryA(t, srv, "svc-a.example", "198.51.100.10"))
	a2 := firstA(queryA(t, srv, "svc-a.example", "198.51.100.10"))
	if a1 == "" || a2 == "" || a1 == a2 {
		t.Fatalf("disabled B1 without preference must restore round-robin, got %q then %q", a1, a2)
	}
}

func TestB2DualResolverStickyCountryAndCacheIsolationReplay(t *testing.T) {
	now := time.Now().UTC()
	later := now.Add(time.Hour)
	seed := []byte("0123456789abcdef0123456789abcdef")

	// Start a counting mock upstream to verify unrelated direct DNS cache entries survive B2 disable!
	var upstreamHits atomic.Int32
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	upSrv := &dns.Server{
		PacketConn: pc,
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			upstreamHits.Add(1)
			m := new(dns.Msg)
			m.SetReply(r)
			if len(r.Question) == 1 && r.Question[0].Qtype == dns.TypeA {
				m.Answer = append(m.Answer, &dns.A{
					Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 120},
					A:   net.ParseIP("198.51.100.200").To4(),
				})
			}
			_ = w.WriteMsg(m)
		}),
	}
	started := make(chan struct{})
	upSrv.NotifyStartedFunc = func() { close(started) }
	go func() { _ = upSrv.ActivateAndServe() }()
	<-started
	t.Cleanup(func() { _ = upSrv.Shutdown() })
	upAddr := pc.LocalAddr().String()
	resA, err := resolver.New([]string{upAddr}, 256)
	if err != nil {
		t.Fatal(err)
	}
	resB, err := resolver.New([]string{upAddr}, 256)
	if err != nil {
		t.Fatal(err)
	}

	makePolicy := func(rev, outRev string, strict bool, exits map[int64]packetway.Exit, leases []packetway.Lease, pref int64, decisions map[string]packetway.Decision, withGroup8 bool) *Policy {
		p := NewPolicy()
		groups := []match.Group{{ID: 7, Domains: []string{"api.game.test", "login.game.test", "chat.game.test"}}}
		if withGroup8 {
			groups = append(groups, match.Group{ID: 8, Domains: []string{"media.test"}})
		}
		p.Matcher = match.Build(groups, nil)
		p.Targets = map[int64]*Target{
			1: {NodeID: 1, Name: "de-1", Addr4: netip.MustParseAddr("192.0.2.11"), Up: true},
			2: {NodeID: 2, Name: "de-2", Addr4: netip.MustParseAddr("192.0.2.12"), Up: true},
			3: {NodeID: 3, Name: "tr-1", Addr4: netip.MustParseAddr("192.0.2.21"), Up: true},
			4: {NodeID: 4, Name: "unk-1", Addr4: netip.MustParseAddr("192.0.2.31"), Up: true},
		}
		p.Groups[7] = &GroupRule{
			ID:              7,
			Name:            "Game",
			Layer:           logs.L7,
			NodeID:          1,
			NodeIDs:         []int64{1, 2, 3, 4},
			PreferredNodeID: pref,
			Packetway: &packetway.Policy{
				Revision:         rev,
				Hosts:            map[string]string{"api.game.test": "game-svc", "login.game.test": "game-svc"},
				Drained:          map[int64]bool{},
				Services:         decisions,
				Seed:             seed,
				Strict:           strict,
				Exits:            exits,
				OutboundRevision: outRev,
				LeaseCountries:   []string{"DE", "TR"},
				LeaseEpoch:       now.Unix() / 3600,
				Leases:           leases,
			},
		}
		if withGroup8 {
			exitsG8 := make(map[int64]packetway.Exit, len(exits))
			for id, e := range exits {
				e.Revision = "g8-out-1"
				exitsG8[id] = e
			}
			p.Groups[8] = &GroupRule{
				ID:      8,
				Name:    "Media",
				Layer:   logs.L7,
				NodeID:  1,
				NodeIDs: []int64{1, 3},
				Packetway: &packetway.Policy{
					Revision:         "g8-r1",
					Drained:          map[int64]bool{},
					Seed:             seed,
					Strict:           true,
					Exits:            exitsG8,
					OutboundRevision: "g8-out-1",
					LeaseCountries:   []string{"DE", "TR"},
					LeaseEpoch:       now.Unix() / 3600,
				},
			}
		}
		return p
	}

	exitsV1 := map[int64]packetway.Exit{
		1: {Country: "DE", Revision: "out-v1", Expires: later},
		2: {Country: "DE", Revision: "out-v1", Expires: later},
		3: {Country: "TR", Revision: "out-v1", Expires: later},
		// Edge 4 has unknown / unverified exit country ("ZZ").
		4: {Country: "ZZ", Revision: "out-v1", Expires: later},
	}
	// B1 ranks Edge 2 best inside DE (over Edge 1) while Edge 3 is best overall (TR).
	b1WithinCountry := map[string]packetway.Decision{
		"game-svc": {Edge: 3, Ranked: []int64{3, 2, 1}, Unhealthy: map[int64]bool{}, Expires: later},
	}

	// Two independent DNS resolvers sharing the same affinity seed & service ID.
	r1 := New(slog.New(slog.NewTextHandler(io.Discard, nil)), nil, nil, nil, nil)
	r2 := New(slog.New(slog.NewTextHandler(io.Discard, nil)), nil, nil, nil, nil)
	r1.SetResolver(resA)
	r2.SetResolver(resB)

	r1.SetPolicy(makePolicy("pol-1", "out-v1", true, exitsV1, nil, 0, b1WithinCountry, true))
	r2.SetPolicy(makePolicy("pol-1", "out-v1", true, exitsV1, nil, 0, b1WithinCountry, true))

	// Populate unrelated direct cache entry on resolver 1.
	if got := firstA(queryA(t, r1, "direct.example", "198.51.100.1")); got != "198.51.100.200" {
		t.Fatalf("direct.example answer=%q", got)
	}
	if resA.CacheLen() == 0 {
		t.Fatal("expected direct.example to be cached in upstream resolver")
	}

	// Find two independent anonymous clients that map to different countries (one DE, one TR).
	var clientDE, clientTR string
	countryOfIP := func(ans string) string {
		switch ans {
		case "192.0.2.11", "192.0.2.12":
			return "DE"
		case "192.0.2.21":
			return "TR"
		case "192.0.2.31":
			return "ZZ"
		default:
			return ""
		}
	}
	for i := 1; i < 200; i++ {
		ip := netip.AddrFrom4([4]byte{198, 51, 100, byte(i)}).String()
		a1 := firstA(queryA(t, r1, "api.game.test", ip))
		a2 := firstA(queryA(t, r2, "login.game.test", ip))
		cc1, cc2 := countryOfIP(a1), countryOfIP(a2)
		if cc1 == "ZZ" || cc2 == "ZZ" {
			t.Fatalf("strict mode selected unverified ZZ edge for %s: r1=%s r2=%s", ip, a1, a2)
		}
		if cc1 == "" || cc1 != cc2 {
			t.Fatalf("dual resolvers diverged for %s across related service domains: r1=%s(%s) r2=%s(%s)", ip, a1, cc1, a2, cc2)
		}
		if cc1 == "DE" && clientDE == "" {
			clientDE = ip
			// Verify B1 ranking within DE selects Edge 2 (192.0.2.12) over Edge 1 (192.0.2.11)!
			if a1 != "192.0.2.12" || a2 != "192.0.2.12" {
				t.Fatalf("expected B1 ranking within DE to select edge 2 (192.0.2.12), got r1=%s r2=%s", a1, a2)
			}
		}
		if cc1 == "TR" && clientTR == "" {
			clientTR = ip
		}
		if clientDE != "" && clientTR != "" {
			break
		}
	}
	if clientDE == "" || clientTR == "" {
		t.Fatalf("failed to find clients for both DE and TR (DE=%q TR=%q)", clientDE, clientTR)
	}

	// Alternating requests across Resolver 1 and Resolver 2 + related domains + zero cross-client cache leakage!
	for range 5 {
		if got := firstA(queryA(t, r1, "api.game.test", clientDE)); got != "192.0.2.12" {
			t.Fatalf("clientDE r1 api=%q", got)
		}
		if got := firstA(queryA(t, r1, "api.game.test", clientTR)); got != "192.0.2.21" {
			t.Fatalf("cross-client cache leak on r1! clientTR got %q", got)
		}
		if got := firstA(queryA(t, r2, "login.game.test", clientDE)); got != "192.0.2.12" {
			t.Fatalf("clientDE r2 login=%q", got)
		}
		if got := firstA(queryA(t, r2, "login.game.test", clientTR)); got != "192.0.2.21" {
			t.Fatalf("cross-client cache leak on r2! clientTR got %q", got)
		}
	}

	// Verify lease replication & restart survival (new resolver r3 receives replicated leases from r1).
	replicated := r1.Affinity.Snapshot(7, false, now)
	if len(replicated) == 0 {
		t.Fatal("expected recorded leases on r1")
	}
	for _, l := range replicated {
		if strings.Contains(l.Key, clientDE) || strings.Contains(l.Key, clientTR) {
			t.Fatalf("raw client IP leaked into lease key: %+v", l)
		}
	}
	r3 := New(slog.New(slog.NewTextHandler(io.Discard, nil)), nil, nil, nil, nil)
	r3.SetPolicy(makePolicy("pol-1", "out-v1", true, exitsV1, replicated, 0, b1WithinCountry, false))
	if got := countryOfIP(firstA(queryA(t, r3, "login.game.test", clientDE))); got != "DE" {
		t.Fatalf("restarted resolver lost replicated DE lease: %q", got)
	}

	// Verify conflicting manual operator preference overrides sticky lease when healthy & verified.
	r1.SetPolicy(makePolicy("pol-1", "out-v1", true, exitsV1, replicated, 3, b1WithinCountry, false))
	if got := firstA(queryA(t, r1, "api.game.test", clientDE)); got != "192.0.2.21" {
		t.Fatalf("healthy verified manual preference (edge 3) must override DE lease, got %q", got)
	}
	// Manual preference on unverified edge 4 in strict mode MUST NOT be used.
	r1.SetPolicy(makePolicy("pol-1", "out-v1", true, exitsV1, replicated, 4, b1WithinCountry, false))
	if got := firstA(queryA(t, r1, "api.game.test", clientDE)); got != "192.0.2.12" {
		t.Fatalf("strict mode must reject unverified manual preference (edge 4), got %q", got)
	}

	// Regional outage: take down all DE edges (1 and 2).
	pOutageStrict := makePolicy("pol-1", "out-v1", true, exitsV1, replicated, 0, b1WithinCountry, false)
	pOutageStrict.Targets[1].Up = false
	pOutageStrict.Targets[2].Up = false
	r1.SetPolicy(pOutageStrict)
	if resp := queryA(t, r1, "api.game.test", clientDE); resp.Rcode != dns.RcodeServerFailure {
		t.Fatalf("strict regional outage must return SERVFAIL, got rcode=%d ans=%q", resp.Rcode, firstA(resp))
	}
	// Client in unaffected TR still succeeds during DE outage!
	if got := firstA(queryA(t, r1, "api.game.test", clientTR)); got != "192.0.2.21" {
		t.Fatalf("unaffected TR client failed during DE outage: %q", got)
	}

	// Non-strict regional outage: allows deterministic country fallback to TR!
	pOutageFallback := makePolicy("pol-1", "out-v1", false, exitsV1, replicated, 0, b1WithinCountry, false)
	pOutageFallback.Targets[1].Up = false
	pOutageFallback.Targets[2].Up = false
	r2.SetPolicy(pOutageFallback)
	if got := firstA(queryA(t, r2, "api.game.test", clientDE)); got != "192.0.2.21" {
		t.Fatalf("non-strict regional outage should fall back to TR (192.0.2.21), got %q", got)
	}

	// Non-strict mode with NO verified exits at all must still exclude confirmed unhealthy edges!
	pNonStrictUnverified := makePolicy("pol-unv", "out-v1", false, map[int64]packetway.Exit{}, nil, 0, map[string]packetway.Decision{
		"game-svc": {Edge: 2, Unhealthy: map[int64]bool{1: true, 3: true, 4: true}, Expires: later},
	}, false)
	r2.SetPolicy(pNonStrictUnverified)
	for range 5 {
		if got := firstA(queryA(t, r2, "api.game.test", clientDE)); got != "192.0.2.12" {
			t.Fatalf("non-strict unverified fallback picked unhealthy edge: %q", got)
		}
	}

	// Outbound revision change invalidates old leases and rejects exits with old revision.
	r1.SetPolicy(makePolicy("pol-2", "out-v2", true, exitsV1, replicated, 0, b1WithinCountry, false))
	if len(r1.Affinity.Snapshot(7, false, now)) != 0 {
		t.Fatal("outbound revision change did not invalidate leases")
	}
	if resp := queryA(t, r1, "api.game.test", clientDE); resp.Rcode != dns.RcodeServerFailure {
		t.Fatalf("stale outbound revision exits must fail strict mode, got rcode=%d", resp.Rcode)
	}

	// Recovery on out-v1 restores DE for clientDE.
	r1.SetPolicy(makePolicy("pol-3", "out-v1", true, exitsV1, replicated, 0, b1WithinCountry, true))
	if got := firstA(queryA(t, r1, "api.game.test", clientDE)); got != "192.0.2.12" {
		t.Fatalf("recovery failed for clientDE: %q", got)
	}
	// Also seed a lease in group 8 so we verify per-group & full affinity-only invalidation!
	if resp := queryA(t, r1, "media.test", clientDE); resp.Rcode != dns.RcodeSuccess {
		t.Fatalf("media.test failed: rcode=%d", resp.Rcode)
	}
	if len(r1.Affinity.Snapshot(8, false, now)) != 1 {
		t.Fatal("expected group 8 lease")
	}

	// Verify total outage (all remaining edges marked unhealthy) + B2 strict returns SERVFAIL.
	pTotalStrict := makePolicy("pol-total", "out-v1", true, exitsV1, nil, 0, map[string]packetway.Decision{
		"game-svc": {Edge: 0, Unhealthy: map[int64]bool{1: true, 2: true, 3: true, 4: true}, Expires: later},
	}, false)
	r2.SetPolicy(pTotalStrict)
	if resp := queryA(t, r2, "api.game.test", clientDE); resp.Rcode != dns.RcodeServerFailure {
		t.Fatalf("total outage with strict B2 must return SERVFAIL, got rcode=%d", resp.Rcode)
	}

	// Verify lease expiry via deterministic clock advancement:
	// pinned non-default country lease holds before 1h expiry and drops after 1h expiry.
	var expBook packetway.LeaseBook
	expBook.Configure(map[int64]string{7: "out-v1"}, nil, now)
	polExp := makePolicy("pol-exp", "out-v1", true, exitsV1, nil, 0, b1WithinCountry, false)
	gExp := polExp.Groups[7]
	deAddr := netip.MustParseAddr(clientDE)
	keyDE := gExp.Packetway.LeaseKey(7, "game-svc", deAddr)
	expBook.Remember(packetway.Lease{Group: 7, Key: keyDE, Country: "TR", Revision: "out-v1", Expires: now.Add(time.Hour)})
	if picked := gExp.pickForClient(polExp.Targets, dns.TypeA, "api.game.test", deAddr, now.Add(30*time.Minute), &expBook); picked == nil || picked.NodeID != 3 {
		t.Fatalf("before expiry expected leased TR edge 3, got %+v", picked)
	}
	// Extend exit expiry past lease expiry so after lease expires, rendezvous restores DE (edge 2).
	for id, e := range gExp.Packetway.Exits {
		e.Expires = now.Add(2 * time.Hour)
		gExp.Packetway.Exits[id] = e
	}
	gExp.Packetway.Services["game-svc"] = packetway.Decision{Edge: 3, Ranked: []int64{3, 2, 1}, Unhealthy: map[int64]bool{}, Expires: now.Add(2 * time.Hour)}
	if picked := gExp.pickForClient(polExp.Targets, dns.TypeA, "api.game.test", deAddr, now.Add(61*time.Minute), &expBook); picked == nil || picked.NodeID != 2 {
		t.Fatalf("after lease expiry expected rendezvous DE edge 2, got %+v", picked)
	}

	// Disable B2 on Group 7 ONLY: invalidates Group 7 affinity leases, preserves Group 8 leases AND preserves direct.example upstream cache!
	pDisable7 := makePolicy("pol-4", "out-v1", true, exitsV1, nil, 0, b1WithinCountry, true)
	pDisable7.Groups[7].Packetway = nil
	r1.SetPolicy(pDisable7)
	if len(r1.Affinity.Snapshot(7, false, now)) != 0 {
		t.Fatal("disabling group 7 must invalidate group 7 leases")
	}
	if len(r1.Affinity.Snapshot(8, false, now)) != 1 {
		t.Fatal("disabling group 7 must preserve unrelated group 8 leases")
	}
	if resA.CacheLen() == 0 {
		t.Fatal("disabling affinity must preserve unrelated upstream DNS cache entries")
	}
	if got := firstA(queryA(t, r1, "direct.example", "198.51.100.1")); got != "198.51.100.200" {
		t.Fatalf("cached direct.example failed after disable: %q", got)
	}
	if hits := upstreamHits.Load(); hits != 1 {
		t.Fatalf("expected direct.example to be served from preserved cache (1 upstream hit), got %d", hits)
	}
}

func TestB2AuthenticatedClientIdentityAcrossIPRoaming(t *testing.T) {
	now := time.Now().UTC()
	later := now.Add(time.Hour)
	seed := []byte("0123456789abcdef0123456789abcdef")

	makePol := func() *Policy {
		p := NewPolicy()
		p.Whitelist = true
		p.Matcher = match.Build([]match.Group{{ID: 9, Domains: []string{"play.test", "auth.test"}}}, nil)
		p.Targets = map[int64]*Target{
			1: {NodeID: 1, Name: "de-1", Addr4: netip.MustParseAddr("192.0.2.1"), Up: true},
			2: {NodeID: 2, Name: "tr-1", Addr4: netip.MustParseAddr("192.0.2.2"), Up: true},
			3: {NodeID: 3, Name: "nl-1", Addr4: netip.MustParseAddr("192.0.2.3"), Up: true},
		}
		p.Groups[9] = &GroupRule{
			ID:      9,
			Name:    "AuthGame",
			Layer:   logs.L7,
			NodeID:  1,
			NodeIDs: []int64{1, 2, 3},
			Packetway: &packetway.Policy{
				Revision:         "rev-1",
				Hosts:            map[string]string{"play.test": "game", "auth.test": "game"},
				Drained:          map[int64]bool{},
				Seed:             seed,
				Strict:           true,
				OutboundRevision: "out-1",
				Exits: map[int64]packetway.Exit{
					1: {Country: "DE", Revision: "out-1", Expires: later},
					2: {Country: "TR", Revision: "out-1", Expires: later},
					3: {Country: "NL", Revision: "out-1", Expires: later},
				},
			},
		}
		// One authenticated client with two distinct IPs (roaming / dual-home) and a secret AuthKey.
		p.AddClient(&ClientRule{ID: 555, Name: "alice", AuthKey: "super-secret-token-xyz", All: true}, []string{"198.51.100.10", "203.0.113.200"})
		return p
	}

	t.Run("token identities behind NAT and on an unknown network", func(t *testing.T) {
		p := makePol()
		p.AddClient(&ClientRule{ID: 556, AuthKey: "bob-token", All: true}, nil)
		srv := New(slog.Default(), nil, nil, nil, nil)
		srv.SetPolicy(p)
		query := func(token, ip string) string {
			t.Helper()
			q := new(dns.Msg)
			q.SetQuestion("play.test.", dns.TypeA)
			m := srv.AnswerWithToken(t.Context(), q, netip.MustParseAddr(ip), "doh", token)
			if m == nil || m.Rcode != dns.RcodeSuccess || firstA(m) == "" {
				t.Fatalf("authenticated lookup from %s failed: %v", ip, m)
			}
			return firstA(m)
		}
		// The NAT address is statically associated with Alice. Bob's token wins.
		const nat = "198.51.100.10"
		alice := query("super-secret-token-xyz", nat)
		bob := query("bob-token", nat)
		pw := p.Groups[9].Packetway
		for id, answer := range map[int64]string{555: alice, 556: bob} {
			key := pw.LeaseKeyFor(9, "game", id, netip.MustParseAddr(nat))
			cc := srv.Affinity.Lookup(key, "out-1", now)
			if cc == "" || map[string]string{"DE": "192.0.2.1", "TR": "192.0.2.2", "NL": "192.0.2.3"}[cc] != answer {
				t.Errorf("client %d lease %q does not match answer %s", id, cc, answer)
			}
		}
		if got := query("bob-token", "203.0.113.99"); got != bob {
			t.Errorf("roaming changed Bob's exit from %s to %s", bob, got)
		}
		if got := len(srv.Affinity.Snapshot(9, false, now)); got != 2 {
			t.Fatalf("want exactly two identity leases, got %d", got)
		}
	})

	r1 := New(slog.New(slog.NewTextHandler(io.Discard, nil)), nil, nil, nil, nil)
	r2 := New(slog.New(slog.NewTextHandler(io.Discard, nil)), nil, nil, nil, nil)
	r1.SetPolicy(makePol())
	r2.SetPolicy(makePol())

	// Query from IP #1 on resolver 1 and IP #2 on resolver 2 for the SAME authenticated client ID.
	a1 := firstA(queryA(t, r1, "play.test", "198.51.100.10"))
	a2 := firstA(queryA(t, r2, "auth.test", "203.0.113.200"))
	if a1 == "" || a1 != a2 {
		t.Fatalf("authenticated client roaming across IPs/resolvers must keep identical exit country: r1=%q r2=%q", a1, a2)
	}

	// Verify neither raw AuthKey nor raw client IP appears in lease keys.
	leases := r1.Affinity.Snapshot(9, false, now)
	if len(leases) != 1 {
		t.Fatalf("expected 1 lease, got %d", len(leases))
	}
	if strings.Contains(leases[0].Key, "super-secret-token-xyz") || strings.Contains(leases[0].Key, "198.51.100.10") || strings.Contains(leases[0].Key, "555") {
		t.Fatalf("sensitive client material leaked in lease key: %q", leases[0].Key)
	}
}

func TestB2ScopedAnswerCacheIsolationAndAffinityOnlyInvalidation(t *testing.T) {
	now := time.Date(2026, 12, 15, 16, 0, 0, 0, time.UTC)
	seed := []byte("0123456789abcdef0123456789abcdef")
	pol := &packetway.Policy{
		Revision:         "rev-1",
		OutboundRevision: "out-1",
		Hosts:            map[string]string{"a.game.test": "game"},
		Seed:             seed,
	}
	c := NewScopedAnswerCache(64)

	kDE := pol.CacheScope(7, "a.game.test", dns.TypeA, 0, netip.MustParseAddr("198.51.100.1"), 1, "DE")
	kTR := pol.CacheScope(7, "a.game.test", dns.TypeA, 0, netip.MustParseAddr("198.51.100.2"), 2, "TR")
	kDirect := "direct|direct.example|1"

	c.Put(kDE, "192.0.2.1", true, now.Add(time.Minute))
	c.Put(kTR, "192.0.2.2", true, now.Add(time.Minute))
	c.Put(kDirect, "198.51.100.99", false, now.Add(time.Minute))

	if got, ok := c.Get(kDE, now); !ok || got != "192.0.2.1" {
		t.Fatalf("kDE get=%q ok=%v", got, ok)
	}
	if got, ok := c.Get(kTR, now); !ok || got != "192.0.2.2" {
		t.Fatalf("kTR get=%q ok=%v", got, ok)
	}

	// On disable: invalidate ONLY affinity-scoped entries; direct entry stays cached!
	c.InvalidateAffinity()
	if _, ok := c.Get(kDE, now); ok {
		t.Fatal("affinity entry kDE survived InvalidateAffinity")
	}
	if _, ok := c.Get(kTR, now); ok {
		t.Fatal("affinity entry kTR survived InvalidateAffinity")
	}
	if got, ok := c.Get(kDirect, now); !ok || got != "198.51.100.99" {
		t.Fatalf("non-affinity cache entry lost on InvalidateAffinity: got=%q ok=%v", got, ok)
	}
}

func TestB2ConcurrentDualResolverAndCacheRace(t *testing.T) {
	now := time.Now().UTC()
	later := now.Add(time.Hour)
	seed := []byte("0123456789abcdef0123456789abcdef")

	makePol := func(rev string) *Policy {
		p := NewPolicy()
		p.Whitelist = true
		p.Matcher = match.Build([]match.Group{{ID: 7, Domains: []string{"api.game.test", "login.game.test"}}}, nil)
		p.Targets = map[int64]*Target{
			1: {NodeID: 1, Name: "de-1", Addr4: netip.MustParseAddr("192.0.2.1"), Up: true},
			2: {NodeID: 2, Name: "tr-1", Addr4: netip.MustParseAddr("192.0.2.2"), Up: true},
		}
		p.Groups[7] = &GroupRule{
			ID:      7,
			Name:    "Game",
			Layer:   logs.L7,
			NodeID:  1,
			NodeIDs: []int64{1, 2},
			Packetway: &packetway.Policy{
				Revision:         rev,
				Hosts:            map[string]string{"api.game.test": "game", "login.game.test": "game"},
				Drained:          map[int64]bool{},
				Seed:             seed,
				Strict:           true,
				OutboundRevision: "out-1",
				Exits: map[int64]packetway.Exit{
					1: {Country: "DE", Revision: "out-1", Expires: later},
					2: {Country: "TR", Revision: "out-1", Expires: later},
				},
			},
		}
		for i := int64(1); i <= 16; i++ {
			ip := netip.AddrFrom4([4]byte{198, 51, 100, byte(i)}).String()
			p.AddClient(&ClientRule{ID: i, All: true}, []string{ip})
		}
		return p
	}

	srv := New(slog.New(slog.NewTextHandler(io.Discard, nil)), nil, nil, nil, nil)
	srv.SetPolicy(makePol("r1"))
	cache := NewScopedAnswerCache(128)

	var wg sync.WaitGroup
	for g := range 8 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			ip := netip.AddrFrom4([4]byte{198, 51, 100, byte((id % 16) + 1)}).String()
			for i := range 25 {
				host := "api.game.test"
				if i%2 == 1 {
					host = "login.game.test"
				}
				resp := queryA(t, srv, host, ip)
				if resp.Rcode != dns.RcodeSuccess {
					t.Errorf("worker %d iter %d rcode=%d", id, i, resp.Rcode)
					return
				}
				cache.Put("affinity|"+ip+"|"+host, firstA(resp), true, time.Now().Add(time.Minute))
				_, _ = cache.Get("affinity|"+ip+"|"+host, time.Now())
			}
		}(g)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := range 5 {
			srv.SetPolicy(makePol("r" + string(rune('2'+i))))
			cache.InvalidateAffinity()
		}
	}()
	wg.Wait()
}
