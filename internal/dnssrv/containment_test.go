package dnssrv

import (
	"bytes"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/abuse"
	"github.com/miekg/dns"
)

func TestPacketWayTransportRejectionsBeforeResolution(t *testing.T) {
	s := New(nil, nil, nil, nil, nil)
	defer s.CloseSyntheticProbe()
	s.resolver.Store(nil)
	ip := netip.MustParseAddr("2001:db8::5")
	q := new(dns.Msg)
	q.SetQuestion("example.test.", dns.TypeA)
	if err := s.SetAdmission(AdmissionConfig{Mode: "enforce", QPS: 1, Burst: 1}); err != nil {
		t.Fatal(err)
	}
	if !s.admit(ip, "tcp") {
		t.Fatal("first admission")
	}
	if s.Answer(t.Context(), q, ip, "udp") != nil {
		t.Fatal("expected drop")
	}
	for _, p := range []string{"tcp", "dot"} {
		if s.Answer(t.Context(), q, ip, p).Rcode != dns.RcodeRefused {
			t.Fatal(p)
		}
	}
	b, err := q.Pack()
	if err != nil {
		t.Fatal(err)
	}
	rw := httptest.NewRecorder()
	s.ServeDoH(rw, httptest.NewRequest("POST", "/", bytes.NewReader(b)), ip)
	if rw.Code != 429 || s.Total() != 0 {
		t.Fatal(rw.Code, s.Total())
	}
}

func TestPacketWayCompletedWindowsAndOfflineExpiry(t *testing.T) {
	s := New(nil, nil, nil, nil, nil)
	now := time.Now().UTC().Truncate(abuse.Window).Add(abuse.Window)
	s.admission.now = func() time.Time { return now }
	ip := netip.MustParseAddr("192.0.2.10")
	c := abuse.Config{Mode: "throttle"}
	if err := s.SetAbuse(c, nil, 1); err != nil {
		t.Fatal(err)
	}
	if err := s.SetAdmission(AdmissionConfig{Mode: "observe", QPS: 1, Burst: 1}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 8; i++ {
		n := 2
		if i >= 6 {
			n = 1600
		}
		for range 2 {
			for range n {
				if !s.admit(ip, "udp") {
					t.Fatal("observe dropped")
				}
			}
			now = now.Add(abuse.Window / 2)
		}
	}
	s.admit(ip, "tcp")
	if len(s.Incidents(now)) != 1 {
		t.Fatal("missing incident")
	}
	a := abuse.Action{Action: "throttle", Address: ip, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
	for range 2 {
		s = New(nil, nil, nil, nil, nil)
		s.admission.now = func() time.Time { return now }
		if err := s.SetAbuse(c, []abuse.Action{a}, 1); err != nil {
			t.Fatal(err)
		}
		for range 10 {
			if !s.admit(ip, "udp") {
				t.Fatal("early throttle")
			}
		}
		if s.admit(ip, "tcp") {
			t.Fatal("missing throttle")
		}
	}
	now = a.ExpiresAt
	if !s.admit(ip, "udp") {
		t.Fatal("expired restriction")
	}
}

func TestContainmentRequiresMatchingAuthenticatedSubject(t *testing.T) {
	s := New(nil, nil, nil, nil, nil)
	ip := netip.MustParseAddr("192.0.2.21")
	p := NewPolicy()
	p.Whitelist = true
	p.AddClient(&ClientRule{ID: 1, AuthKey: "one"}, []string{ip.String()})
	p.AddClient(&ClientRule{ID: 2, AuthKey: "two"}, nil)
	s.SetPolicy(p)
	now := time.Now()
	c := abuse.Config{Mode: "block"}
	action := abuse.Action{Action: "block", Address: ip, Subject: "client:1", Identified: true, IssuedAt: now.Add(-time.Second), ExpiresAt: now.Add(time.Minute)}
	if err := s.SetAbuse(c, []abuse.Action{action}, 2); err != nil {
		t.Fatal(err)
	}
	if err := s.SetAdmission(AdmissionConfig{Mode: "observe", QPS: 1, Burst: 1}); err != nil {
		t.Fatal(err)
	}
	if s.admitToken(ip, "doh", "one") || !s.admitToken(ip, "doh", "two") || !s.admit(ip, "udp") {
		t.Fatal("shared NAT misattribution")
	}
	if !s.admission.windows[ip].current.Ambiguous {
		t.Fatal("mixed identities should suppress decisions")
	}
	if err := s.SetAbuse(c, nil, 2); err != nil || !s.admitToken(ip, "doh", "one") {
		t.Fatal("manual release failed", err)
	}
}
