package dnssrv

import (
	"bytes"
	"context"
	"encoding/base64"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/Sir-MmD/dns-ui/internal/logs"
	"github.com/Sir-MmD/dns-ui/internal/match"
	"github.com/Sir-MmD/dns-ui/internal/probe"
	"github.com/Sir-MmD/dns-ui/internal/resolver"
)

type spyMapper struct {
	calls atomic.Int64
}

func TestSignedDoHProbeBypassesAdmissionButKeepsAuthorization(t *testing.T) {
	s := New(nil, nil, nil, nil, nil)
	defer s.CloseSyntheticProbe()
	p := NewPolicy()
	p.Whitelist = true
	s.SetPolicy(p)
	ip := netip.MustParseAddr("192.0.2.10")
	if err := s.SetSyntheticConfig(SyntheticConfig{Enabled: true, AllowedSources: []string{ip.String()}, Secret: "fixture"}); err != nil {
		t.Fatal(err)
	}
	if err := s.SetAdmission(AdmissionConfig{Mode: "enforce", QPS: 1, Burst: 1}); err != nil {
		t.Fatal(err)
	}
	if !s.admit(ip, "udp") {
		t.Fatal("initial admission failed")
	}
	q := new(dns.Msg)
	q.SetQuestion("app.example.com.", dns.TypeA)
	probe.AttachSyntheticEDNS(q, "test000000000003", "fixture")
	wire, err := q.Pack()
	if err != nil {
		t.Fatal(err)
	}
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		url := "/dns-query"
		if method == http.MethodGet {
			url += "?dns=" + base64.RawURLEncoding.EncodeToString(wire)
		}
		w := httptest.NewRecorder()
		s.ServeDoH(w, httptest.NewRequest(method, url, bytes.NewReader(wire)), ip)
		if w.Code != http.StatusOK {
			t.Fatalf("%s: status %d", method, w.Code)
		}
		var answer dns.Msg
		if err := answer.Unpack(w.Body.Bytes()); err != nil || answer.Rcode != dns.RcodeRefused {
			t.Fatalf("%s: answer %v, error %v", method, answer.Rcode, err)
		}
	}
	if s.Total() != 0 || len(s.SyntheticObservations(time.Time{}, "")) != 2 {
		t.Fatal("probe accounting or observations incorrect")
	}
}

func (m *spyMapper) MapL4(context.Context, int64, int64, netip.Addr, netip.Addr, string) error {
	m.calls.Add(1)
	return nil
}

func TestSyntheticConfigValidation(t *testing.T) {
	if err := (SyntheticConfig{}).Validate(); err != nil {
		t.Fatalf("zero SyntheticConfig should be valid: %v", err)
	}
	if err := (SyntheticConfig{Enabled: true}).Validate(); err == nil {
		t.Fatal("enabled SyntheticConfig without allowed_sources or secret must be rejected")
	}
	if err := (SyntheticConfig{Enabled: true, AllowedSources: []string{"not-an-ip"}}).Validate(); err == nil {
		t.Fatal("invalid allowed_sources must be rejected")
	}
	if err := (SyntheticConfig{Enabled: true, AllowedSources: []string{"198.51.100.10"}, Secret: "k", MaxQPS: 10}).Validate(); err != nil {
		t.Fatalf("valid SyntheticConfig rejected: %v", err)
	}
}

func TestAnswerSyntheticProbeExcludesClientAndAbuseMetrics(t *testing.T) {
	// Start isolated local upstream DNS for direct-control verification.
	var upstreamSawSyntheticOption atomic.Bool
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	upReady := make(chan struct{})
	upSrv := &dns.Server{
		PacketConn: pc,
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			if _, ok := probe.ExtractSyntheticEDNS(r, ""); ok {
				upstreamSawSyntheticOption.Store(true)
			}
			m := new(dns.Msg)
			m.SetReply(r)
			if len(r.Question) == 1 {
				m.Answer = append(m.Answer, &dns.A{
					Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 30},
					A:   net.ParseIP("93.184.216.34").To4(),
				})
			}
			_ = w.WriteMsg(m)
		}),
		NotifyStartedFunc: func() { close(upReady) },
	}
	go func() { _ = upSrv.ActivateAndServe() }()
	<-upReady
	defer upSrv.Shutdown()

	mapper := &spyMapper{}
	srv := New(slog.Default(), nil, nil, mapper, nil)
	defer srv.CloseSyntheticProbe()

	var onQueryCount atomic.Int64
	srv.SetOnQuery(func(logs.Query) { onQueryCount.Add(1) })

	// Enable strict whitelist + A1 admission to confirm synthetic probes work under whitelist
	// AND never pollute client logs, query counters, A1 admission stats, or L4 mappings.
	if err := srv.SetAdmission(AdmissionConfig{Mode: "enforce", QPS: 1, Burst: 1}); err != nil {
		t.Fatal(err)
	}
	res, err := resolver.New([]string{pc.LocalAddr().String()}, 0)
	if err != nil {
		t.Fatal(err)
	}
	srv.SetResolver(res)

	pol := NewPolicy()
	pol.Whitelist = true
	pol.AddClient(&ClientRule{ID: 1, All: true}, []string{"2.176.10.10"})
	pol.Targets[101] = &Target{NodeID: 101, Name: "edge-1", Addr4: netip.MustParseAddr("198.51.100.101"), Up: true}
	pol.Groups[7] = &GroupRule{ID: 7, Name: "l7-group", Layer: logs.L7, NodeID: 101, NodeIDs: []int64{101}}
	pol.Matcher = match.Build([]match.Group{{ID: 7, Domains: []string{"app.example.com"}}}, nil)
	srv.SetPolicy(pol)

	now := time.Date(2026, 12, 15, 13, 0, 0, 0, time.UTC)
	srv.SetSyntheticClock(func() time.Time { return now })

	if err := srv.SetSyntheticConfig(SyntheticConfig{
		Enabled:        true,
		AllowedSources: []string{"2.176.10.10"},
		Secret:         "secret-a3",
		PolicyRevision: "rev-99",
		MaxQPS:         10,
	}); err != nil {
		t.Fatal(err)
	}

	vantageIP := netip.MustParseAddr("2.176.10.10")
	untrustedIP := netip.MustParseAddr("203.0.113.55")

	// Untrusted source IP with forged/copied EDNS0 tag must NOT be recognized as synthetic.
	qUntrusted := new(dns.Msg)
	qUntrusted.SetQuestion("app.example.com.", dns.TypeA)
	probe.AttachSyntheticEDNS(qUntrusted, "test000000000001", "secret-a3")
	if _, ok := srv.AnswerSyntheticProbe(context.Background(), qUntrusted, untrustedIP, "udp"); ok {
		t.Fatal("untrusted source IP must not be admitted as synthetic probe")
	}

	// Authorized IP with wrong HMAC secret must NOT be recognized as synthetic.
	qBadSecret := new(dns.Msg)
	qBadSecret.SetQuestion("app.example.com.", dns.TypeA)
	probe.AttachSyntheticEDNS(qBadSecret, "test000000000002", "wrong-secret")
	if _, ok := srv.AnswerSyntheticProbe(context.Background(), qBadSecret, vantageIP, "udp"); ok {
		t.Fatal("wrong synthetic secret must not be admitted as synthetic probe")
	}

	// Authorized L7 synthetic probe over UDP returns eligible edge IP and records correlated observation.
	qL7 := new(dns.Msg)
	qL7.SetQuestion("app.example.com.", dns.TypeA)
	probe.AttachSyntheticEDNS(qL7, "test000000000003", "secret-a3")
	replyL7, ok := srv.AnswerSyntheticProbe(context.Background(), qL7, vantageIP, "udp")
	if !ok || replyL7 == nil || replyL7.Rcode != dns.RcodeSuccess {
		t.Fatalf("expected synthetic L7 answer, got ok=%v reply=%v", ok, replyL7)
	}
	if ips := extractAnswerIPs(replyL7); len(ips) != 1 || ips[0] != "198.51.100.101" {
		t.Fatalf("L7 synthetic answer IPs = %v, want [198.51.100.101]", ips)
	}

	// Authorized direct-control synthetic probe over TCP forwards upstream WITHOUT leaking EDNS0 option.
	qDirect := new(dns.Msg)
	qDirect.SetQuestion("control.example.com.", dns.TypeA)
	probe.AttachSyntheticEDNS(qDirect, "test000000000004", "secret-a3")
	replyDirect, ok := srv.AnswerSyntheticProbe(context.Background(), qDirect, vantageIP, "tcp")
	if !ok || replyDirect == nil || replyDirect.Rcode != dns.RcodeSuccess {
		t.Fatalf("expected synthetic direct answer, got ok=%v reply=%v", ok, replyDirect)
	}
	if upstreamSawSyntheticOption.Load() {
		t.Fatal("synthetic EDNS0 option leaked to upstream resolver")
	}
	if ips := extractAnswerIPs(replyDirect); len(ips) != 1 || ips[0] != "93.184.216.34" {
		t.Fatalf("direct control answer IPs = %v, want [93.184.216.34]", ips)
	}

	// Verify complete exclusion from client counters, onQuery logs, A1 admission stats, and L4 mappings.
	if srv.Total() != 0 {
		t.Fatalf("srv.Total() = %d, want 0 (synthetic must be excluded)", srv.Total())
	}
	if len(srv.QueryCounters()) != 0 {
		t.Fatalf("srv.QueryCounters() = %v, want empty", srv.QueryCounters())
	}
	if onQueryCount.Load() != 0 {
		t.Fatalf("onQueryCount = %d, want 0", onQueryCount.Load())
	}
	if len(srv.AdmissionStats()) != 0 {
		t.Fatalf("AdmissionStats = %v, want empty", srv.AdmissionStats())
	}
	if mapper.calls.Load() != 0 {
		t.Fatalf("MapL4 calls = %d, want 0", mapper.calls.Load())
	}

	// Verify recorded synthetic observations.
	obs := srv.SyntheticObservations(now.Add(-time.Minute), "")
	if len(obs) != 2 {
		t.Fatalf("len(SyntheticObservations) = %d, want 2", len(obs))
	}
	if obs[0].TestID != "test000000000003" || obs[0].GroupID != 7 || obs[0].EdgeID != 101 || obs[0].PolicyRevision != "rev-99" || obs[0].Protocol != "udp" {
		t.Fatalf("unexpected L7 synthetic observation: %+v", obs[0])
	}
	if obs[1].TestID != "test000000000004" || obs[1].GroupID != 0 || obs[1].EdgeID != 0 || obs[1].Protocol != "tcp" {
		t.Fatalf("unexpected direct synthetic observation: %+v", obs[1])
	}

	// Advancing clock beyond retention prunes expired observations.
	now = now.Add(syntheticObservationMaxAge + time.Minute)
	if pruned := srv.SyntheticObservations(time.Time{}, ""); len(pruned) != 0 {
		t.Fatalf("expected observations to prune after max age, got %d", len(pruned))
	}
}

func TestProbeAndOrdinaryRequestShareAuthorization(t *testing.T) {
	s := New(nil, nil, nil, nil, nil)
	defer s.CloseSyntheticProbe()
	p := NewPolicy()
	p.Whitelist = true
	s.SetPolicy(p)
	ip := netip.MustParseAddr("192.0.2.10")
	if err := s.SetSyntheticConfig(SyntheticConfig{Enabled: true, AllowedSources: []string{ip.String()}, Secret: "fixture"}); err != nil {
		t.Fatal(err)
	}
	q := new(dns.Msg)
	q.SetQuestion("app.example.com.", dns.TypeA)
	plain := s.Answer(t.Context(), q, ip, "tcp")
	probe.AttachSyntheticEDNS(q, "test000000000003", "fixture")
	marked := s.Answer(t.Context(), q, ip, "tcp")
	if plain.Rcode != dns.RcodeRefused || marked.Rcode != plain.Rcode || s.Total() != 1 {
		t.Fatal("authorization or accounting diverged")
	}
}
