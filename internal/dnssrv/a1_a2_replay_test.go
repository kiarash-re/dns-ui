package dnssrv

import (
	"bytes"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/Sir-MmD/dns-ui/internal/abuse"
	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/logs"
	"github.com/Sir-MmD/dns-ui/internal/match"
	"github.com/Sir-MmD/dns-ui/internal/resolver"
)

func replayServer(t *testing.T, cfg AdmissionConfig) (*Server, *time.Time) {
	t.Helper()
	now := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	s := New(nil, nil, nil, nil, nil)
	s.admission.now = func() time.Time { return now }
	if err := s.SetAdmission(cfg); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.CloseSyntheticProbe)
	return s, &now
}

func TestA1SharedNATTransportReplay(t *testing.T) {
	// Count uncached work independently of the server's admission counters.
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int64
	ready := make(chan struct{})
	up := &dns.Server{PacketConn: pc, NotifyStartedFunc: func() { close(ready) }, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		calls.Add(1)
		m := new(dns.Msg).SetReply(q)
		m.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.IPv4(192, 0, 2, 9)}}
		_ = w.WriteMsg(m)
	})}
	go up.ActivateAndServe()
	<-ready
	t.Cleanup(func() { _ = up.Shutdown() })
	res, err := resolver.New([]string{pc.LocalAddr().String()}, 0)
	if err != nil {
		t.Fatal(err)
	}
	s, _ := replayServer(t, AdmissionConfig{Mode: "off"})
	s.SetResolver(res)
	ip := netip.MustParseAddr("198.51.100.7")
	mapped := netip.MustParseAddr("::ffff:198.51.100.7")
	q := new(dns.Msg).SetQuestion("update.example.", dns.TypeA)
	raw, err := q.Pack()
	if err != nil {
		t.Fatal(err)
	}
	var baseline []byte
	for _, mode := range []string{"off", "observe", "enforce", "off"} {
		if err := s.SetAdmission(AdmissionConfig{Mode: mode, QPS: 2, Burst: 4}); err != nil {
			t.Fatal(err)
		}
		before := calls.Load()
		for round := range 2 {
			for _, proto := range []string{"udp", "tcp", "dot", "doh"} {
				reject := mode == "enforce" && round == 1
				var m *dns.Msg
				if proto == "doh" {
					w := httptest.NewRecorder()
					r := httptest.NewRequest(http.MethodPost, "/dns-query", bytes.NewReader(raw))
					r.Header.Set("X-Forwarded-For", "203.0.113.1")
					s.ServeDoH(w, r, mapped)
					if reject {
						if w.Code != http.StatusTooManyRequests {
							t.Fatalf("DoH returned %d", w.Code)
						}
						continue
					}
					m = new(dns.Msg)
					if w.Code != 200 || m.Unpack(w.Body.Bytes()) != nil {
						t.Fatalf("bad DoH response %d", w.Code)
					}
				} else {
					peer := ip
					if proto == "tcp" {
						peer = mapped
					}
					m = s.Answer(t.Context(), q.Copy(), peer, proto)
					if reject {
						if proto == "udp" && m != nil || proto != "udp" && (m == nil || m.Rcode != dns.RcodeRefused) {
							t.Fatalf("%s rejection: %v", proto, m)
						}
						continue
					}
				}
				if m == nil || firstA(m) != "192.0.2.9" {
					t.Fatalf("%s %s: %v", mode, proto, m)
				}
				wire, err := m.Pack()
				if err != nil {
					t.Fatal(err)
				}
				if baseline == nil {
					baseline = wire
				}
				if !bytes.Equal(wire, baseline) {
					t.Fatalf("%s changed %s answer", mode, proto)
				}
			}
		}
		want := int64(8)
		if mode == "enforce" {
			want = 4
		}
		if got := calls.Load() - before; got != want || s.Total() != calls.Load() {
			t.Fatalf("%s upstream calls=%d, want %d, total=%d", mode, got, want, s.Total())
		}
	}
	want := []AdmissionStat{{"doh", 6, 1, 1}, {"dot", 6, 1, 1}, {"tcp", 6, 1, 1}, {"udp", 6, 1, 1}}
	if got := s.AdmissionStats(); !slices.Equal(got, want) {
		t.Fatalf("counts: %+v", got)
	}
}

func TestA1IPv6RefillAndIdleExpiry(t *testing.T) {
	s, now := replayServer(t, AdmissionConfig{Mode: "enforce", QPS: 2, Burst: 300})
	ip := netip.MustParseAddr("2001:db8::1")
	drain := func(n int) {
		t.Helper()
		for i := range n {
			if !s.admit(ip, "tcp") {
				t.Fatalf("rejected at %d of %d", i, n)
			}
		}
		if s.admit(ip, "dot") {
			t.Fatal("burst exceeded")
		}
	}
	drain(300)
	*now = now.Add(499 * time.Millisecond)
	if s.admit(ip, "doh") {
		t.Fatal("fractional token spent")
	}
	*now = now.Add(time.Millisecond)
	drain(1)
	// Normal refill would restore only 240 tokens.
	*now = now.Add(admissionIdle)
	drain(300)
}

func TestA1NodeCeilingDoesNotImplicateExemptPeers(t *testing.T) {
	s, now := replayServer(t, AdmissionConfig{Mode: "enforce", QPS: 1, Burst: 1, Ceiling: 4, Exceptions: []string{"::ffff:192.0.2.0/120", "2001:db8::/32"}})
	ip := netip.MustParseAddr("192.0.2.45")
	v6 := netip.MustParseAddr("2001:db8::1")
	s.SetSaturation(func(ip netip.Addr) { t.Errorf("node overload attributed to %v", ip) })
	for _, peer := range []netip.Addr{ip, ip, v6, v6} {
		if !s.admit(peer, "tcp") {
			t.Fatal("exception limited")
		}
	}
	if s.admit(netip.MustParseAddr("198.51.100.2"), "udp") || s.admit(ip, "doh") {
		t.Fatal("ceiling bypassed")
	}
	*now = now.Add(250 * time.Millisecond)
	if !s.admit(ip, "tcp") || s.admit(v6, "tcp") {
		t.Fatal("node refill")
	}
}

func TestA1RotatingAddressOverflow(t *testing.T) {
	s, now := replayServer(t, AdmissionConfig{Mode: "enforce", QPS: 1, Burst: 3})
	rng := rand.New(rand.NewPCG(123, 456))
	saturations := 0
	s.SetSaturation(func(netip.Addr) { saturations++ })
	for i := range admissionMaxBuckets * 4 {
		ip := netip.AddrFrom16([16]byte{0x20, 1, 0xd, 0xb8, byte(rng.Uint32()), byte(rng.Uint32()), byte(i >> 8), byte(i)})
		if s.admit(ip, "udp") != (i < admissionMaxBuckets+3) || len(s.admission.buckets) > admissionMaxBuckets {
			t.Fatalf("unexpected flood budget at %d", i)
		}
	}
	if saturations != 0 {
		t.Errorf("overflow implicated %d one-shot peers", saturations)
	}
	*now = now.Add(time.Second)
	if !s.admit(netip.MustParseAddr("192.0.2.2"), "tcp") || s.admit(netip.MustParseAddr("192.0.2.3"), "dot") {
		t.Fatal("overflow refill")
	}
	*now = now.Add(admissionIdle)
	if !s.admit(netip.MustParseAddr("192.0.2.4"), "udp") || len(s.admission.buckets) != 1 {
		t.Fatal("idle buckets not reclaimed")
	}
}

func TestA1LiveDisableOnSameConnection(t *testing.T) {
	s, _ := replayServer(t, AdmissionConfig{Mode: "enforce", QPS: 1, Burst: 1})
	up := startLocalMockUpstream(t, map[string]string{"live.example": "192.0.2.1"})
	res, err := resolver.New([]string{up}, 10)
	if err != nil {
		t.Fatal(err)
	}
	s.SetResolver(res)
	if err := s.Start(config.DNS{Listeners: []config.Listener{{Proto: "tcp", IP: "127.0.0.1", Enabled: true}}}); err != nil {
		t.Fatal(err)
	}
	defer s.Stop()
	c := &dns.Client{Net: "tcp"}
	conn, err := c.Dial(boundListenerAddr(t, s, "tcp"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	for i, want := range []int{dns.RcodeSuccess, dns.RcodeRefused, dns.RcodeSuccess} {
		if i == 2 {
			if err := s.SetAdmission(AdmissionConfig{Mode: "off"}); err != nil {
				t.Fatal(err)
			}
		}
		m, _, err := c.ExchangeWithConn(new(dns.Msg).SetQuestion("live.example.", dns.TypeA), conn)
		if err != nil || m.Rcode != want {
			t.Fatalf("request %d: %v %v", i, m, err)
		}
	}
}

func TestA2WindowReplay(t *testing.T) {
	for _, tc := range []struct {
		name string
		want string
	}{
		{"report by default", "ip:192.0.2.8"},
		{"authenticated learned address", "client:7"},
		{"partial startup", ""},
		{"shared NAT", ""},
		{"rotating IP", ""},
		{"missing window", ""},
		{"game update", ""},
		{"no sustained saturation", ""},
		{"admission interrupted", ""},
		{"operator exclusion", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := AdmissionConfig{Mode: "observe", QPS: 1, Burst: 1}
			s, now := replayServer(t, cfg)
			ip := netip.MustParseAddr("192.0.2.8")
			start := *now
			if tc.name == "partial startup" {
				*now = now.Add(time.Minute)
			}
			var control abuse.Config
			if tc.name == "operator exclusion" {
				control.Exclusions = []string{"::ffff:192.0.2.0/120"}
			}
			if err := s.SetAbuse(control, nil, 1); err != nil {
				t.Fatal(err)
			}
			if tc.name == "operator exclusion" {
				// Recycling the decoded snapshot must not change the live exclusion.
				control.Exclusions[0] = "198.51.100.0/24"
			}
			token := ""
			if tc.name == "shared NAT" || tc.name == "authenticated learned address" {
				p := NewPolicy()
				p.Whitelist = true
				token = "alpha"
				p.AddClient(&ClientRule{ID: 7, AuthKey: token}, nil)
				p.AddClient(&ClientRule{ID: 8, AuthKey: "beta"}, nil)
				s.SetPolicy(p)
				if !s.RecordLearned(7, 2, ip) {
					t.Fatal("learned address missing")
				}
			}
			for i := range 8 {
				at := start.Add(time.Duration(i) * abuse.Window)
				if tc.name == "missing window" && i == 3 {
					continue
				}
				if tc.name == "rotating IP" {
					ip = ip.Next()
				}
				if tc.name == "admission interrupted" && i == 6 {
					if err := s.SetAdmission(AdmissionConfig{Mode: "off"}); err != nil {
						t.Fatal(err)
					}
					if err := s.SetAdmission(cfg); err != nil {
						t.Fatal(err)
					}
				}
				n := 2
				if i >= 6 && !(tc.name == "game update" && i == 7) {
					n = 1500
				}
				for j := range 2 {
					*now = at.Add(time.Minute + time.Duration(j)*time.Minute)
					if tc.name == "no sustained saturation" {
						*now = at.Add(time.Minute)
					}
					for range n {
						if !s.admitToken(ip, "doh", token) {
							t.Fatal("report dropped a query")
						}
					}
				}
				if tc.name == "shared NAT" && i == 7 {
					s.admitToken(ip, "doh", "beta")
				}
			}
			end := start.Add(8 * abuse.Window)
			if got := s.Incidents(end.Add(-time.Nanosecond)); len(got) != 0 {
				t.Fatalf("early evidence %+v", got)
			}
			// A burst may end before the next window. Polling still has to close it.
			*now = end
			check := func() {
				t.Helper()
				got := s.Incidents(*now)
				if tc.want == "" {
					if len(got) != 0 {
						t.Fatalf("unsafe action %+v", got)
					}
				} else if len(got) != 1 || got[0].Subject != tc.want || got[0].Action != "report" || !got[0].Start.Equal(end.Add(-2*abuse.Window)) || !got[0].End.Equal(end) {
					t.Fatalf("want one report for %s, got %+v", tc.want, got)
				}
			}
			check()
			s.admitToken(ip, "dot", token)
			check()
			if len(s.Incidents(end.Add(abuse.Window))) != 0 {
				t.Fatal("stale incident retained")
			}
		})
	}
}

func TestA2ThrottleSnapshotsAndOperatorLimits(t *testing.T) {
	ip := netip.MustParseAddr("192.0.2.30")
	c := abuse.Config{Mode: "block"}
	s, now := replayServer(t, AdmissionConfig{Mode: "enforce", QPS: 1, Burst: 20})
	x := abuse.Action{ID: "first", Address: ip, Action: "throttle", IssuedAt: *now, ExpiresAt: now.Add(2 * time.Minute)}
	apply := func(c abuse.Config, actions ...abuse.Action) {
		t.Helper()
		if err := s.SetAbuse(c, actions, 1); err != nil {
			t.Fatal(err)
		}
	}
	apply(c, x)
	for range 10 {
		if !s.admit(ip, "tcp") {
			t.Fatal("early throttle")
		}
	}
	if s.admit(ip, "udp") {
		t.Fatal("throttle missing")
	}
	apply(c, x)
	if s.admit(ip, "dot") {
		t.Error("snapshot refill bypassed active throttle")
	}
	x.ReleasedAt = now
	apply(c, x)
	if !s.admit(ip, "tcp") {
		t.Fatal("manual release delayed")
	}
	// Emergency disable must remove the overlay without refilling A1.
	x.ReleasedAt = nil
	apply(abuse.Config{Mode: "off"}, x)
	for range 7 {
		if !s.admit(ip, "udp") {
			t.Fatal("operator burst shortened")
		}
	}
	if s.admit(ip, "udp") {
		t.Fatal("operator limit lost")
	}
}

func TestA2OfflineExpiryAndEmergencyDisable(t *testing.T) {
	ip := netip.MustParseAddr("192.0.2.22")
	s, now := replayServer(t, AdmissionConfig{Mode: "off"})
	cfg := abuse.Config{Mode: "block"}
	x := abuse.Action{ID: "repeat", Address: ip, Subject: "client:42", Identified: true, Action: "block", IssuedAt: *now, ExpiresAt: now.Add(5 * time.Minute)}
	for i := range 2 {
		if i == 1 {
			s, now = replayServer(t, AdmissionConfig{Mode: "off"})
			*now = x.ExpiresAt.Add(-time.Nanosecond)
		}
		p := NewPolicy()
		p.Whitelist = true
		p.AddClient(&ClientRule{ID: 42, AuthKey: "alpha"}, []string{ip.String()})
		s.SetPolicy(p)
		if err := s.SetAbuse(cfg, []abuse.Action{x}, 1); err != nil {
			t.Fatal(err)
		}
		if s.admitToken(ip, "doh", "alpha") || !s.admit(ip, "udp") {
			t.Fatal("authenticated block or NAT isolation failed")
		}
		if i == 0 {
			if err := s.SetAbuse(abuse.Config{Mode: "off"}, []abuse.Action{x}, 2); err != nil || !s.admitToken(ip, "doh", "alpha") {
				t.Fatal("emergency disable", err)
			}
		}
	}
	*now = x.ExpiresAt
	if !s.admitToken(ip, "doh", "alpha") {
		t.Fatal("block extended by restart")
	}
}

func TestA1RejectedQuerySkipsLearningAndMapping(t *testing.T) {
	s, now := replayServer(t, AdmissionConfig{Mode: "enforce", QPS: 1, Burst: 1})
	mapper := &spyMapper{}
	s.mapper = mapper
	p := NewPolicy()
	p.Whitelist = true
	p.AddClient(&ClientRule{ID: 1, AuthKey: "alpha", All: true}, nil)
	p.Groups[1] = &GroupRule{ID: 1, Layer: logs.L4, NodeID: 1, Pool: netip.MustParseAddr("203.0.113.1")}
	p.Targets[1] = &Target{NodeID: 1, Up: true}
	p.Matcher = match.Build([]match.Group{{ID: 1, Domains: []string{"game.example"}}}, nil)
	s.SetPolicy(p)
	ip := netip.MustParseAddr("198.51.100.8")
	query := func() *dns.Msg {
		return s.AnswerWithToken(t.Context(), new(dns.Msg).SetQuestion("game.example.", dns.TypeA), ip, "dot", "alpha")
	}
	if !s.admit(ip, "udp") {
		t.Fatal("burst unavailable")
	}
	if got := query(); got.Rcode != dns.RcodeRefused || mapper.calls.Load() != 0 || s.LearnedCount(1) != 0 {
		t.Fatal("rejected query mutated policy or L4 state")
	}
	*now = now.Add(time.Second)
	if got := query(); got.Rcode != dns.RcodeSuccess || mapper.calls.Load() != 1 || s.LearnedCount(1) != 1 {
		t.Fatal("control failed to learn and install mapping")
	}
}

func TestA2UnknownActionCannotThrottle(t *testing.T) {
	s, now := replayServer(t, AdmissionConfig{Mode: "off"})
	ip := netip.MustParseAddr("198.51.100.12")
	x := abuse.Action{Action: "unknown", Address: ip, IssuedAt: *now, ExpiresAt: now.Add(time.Minute)}
	if err := s.SetAbuse(abuse.Config{Mode: "throttle"}, []abuse.Action{x}, 1); err != nil {
		t.Fatal(err)
	}
	for range 12 {
		if !s.admit(ip, "tcp") {
			t.Fatal("unknown action enforced as throttle")
		}
	}
}

func TestA1ExactRefillUnderContinuousLoad(t *testing.T) {
	s, now := replayServer(t, AdmissionConfig{Mode: "enforce", QPS: 1, Burst: 1})
	ip := netip.MustParseAddr("192.0.2.90")
	*now = time.Time{}
	for tick := range 31 {
		if got := s.admit(ip, "tcp"); got != (tick%10 == 0) {
			t.Fatalf("100ms tick %d: admitted=%v", tick, got)
		}
		*now = now.Add(100 * time.Millisecond)
	}
}

func TestA1ClockCorrectionCannotMintTokens(t *testing.T) {
	s, now := replayServer(t, AdmissionConfig{Mode: "enforce", QPS: 1, Burst: 1})
	ip := netip.MustParseAddr("192.0.2.90")
	if !s.admit(ip, "udp") {
		t.Fatal("initial burst missing")
	}
	*now = now.Add(-time.Second)
	if s.admit(ip, "tcp") {
		t.Fatal("backward clock refilled bucket")
	}
	*now = now.Add(time.Second)
	if s.admit(ip, "dot") {
		t.Fatal("same elapsed interval counted twice")
	}
}
