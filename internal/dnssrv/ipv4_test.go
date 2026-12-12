package dnssrv

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"testing"

	"github.com/miekg/dns"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/logs"
	"github.com/Sir-MmD/dns-ui/internal/match"
	"github.com/Sir-MmD/dns-ui/internal/resolver"
)

func TestIPv4OnlyProxiedAAAAAndDirectUpstreamAAAA(t *testing.T) {
	// Start a local mock upstream DNS server that answers both A and AAAA for any name.
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	up := &dns.Server{
		PacketConn: pc,
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			m := new(dns.Msg)
			m.SetReply(r)
			q := r.Question[0]
			switch q.Qtype {
			case dns.TypeA:
				m.Answer = append(m.Answer, &dns.A{
					Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
					A:   net.ParseIP("198.51.100.88").To4(),
				})
			case dns.TypeAAAA:
				m.Answer = append(m.Answer, &dns.AAAA{
					Hdr:  dns.RR_Header{Name: q.Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 60},
					AAAA: net.ParseIP("2001:db8::88"),
				})
			}
			_ = w.WriteMsg(m)
		}),
	}
	started := make(chan struct{})
	up.NotifyStartedFunc = func() { close(started) }
	go up.ActivateAndServe()
	<-started
	defer up.Shutdown()

	srv := New(slog.New(slog.NewTextHandler(io.Discard, nil)), nil, nil, nil, nil)
	res, err := resolver.New([]string{pc.LocalAddr().String()}, 0)
	if err != nil {
		t.Fatal(err)
	}
	srv.SetResolver(res)

	pol := NewPolicy()
	pol.Whitelist = false
	pol.Targets[1] = &Target{
		NodeID: 1,
		Name:   "de-01",
		Addr4:  netip.MustParseAddr("203.0.113.10"),
		Addr6:  netip.MustParseAddr("2001:db8::10"), // even if Addr6 is present, proxied AAAA must be suppressed
		Up:     true,
	}
	pol.Groups[1] = &GroupRule{
		ID:      1,
		Name:    "Proxied",
		Layer:   logs.L7,
		NodeID:  1,
		NodeIDs: []int64{1},
	}
	pol.Matcher = match.Build([]match.Group{{ID: 1, Domains: []string{"proxied.example"}}}, nil)
	srv.SetPolicy(pol)

	client := netip.MustParseAddr("198.51.100.5")

	// 1. Proxied domain A query -> returns target IPv4.
	qA := new(dns.Msg)
	qA.SetQuestion("proxied.example.", dns.TypeA)
	ansA := srv.Answer(context.Background(), qA, client, "udp")
	if ansA.Rcode != dns.RcodeSuccess || len(ansA.Answer) != 1 {
		t.Fatalf("expected 1 A answer for proxied domain, got rcode=%d answers=%v", ansA.Rcode, ansA.Answer)
	}
	if aRec, ok := ansA.Answer[0].(*dns.A); !ok || aRec.A.String() != "203.0.113.10" {
		t.Fatalf("unexpected proxied A answer: %v", ansA.Answer[0])
	}

	// 2. Proxied domain AAAA query -> NOERROR with 0 answers (IPv4-only).
	qAAAA := new(dns.Msg)
	qAAAA.SetQuestion("proxied.example.", dns.TypeAAAA)
	ansAAAA := srv.Answer(context.Background(), qAAAA, client, "udp")
	if ansAAAA.Rcode != dns.RcodeSuccess || len(ansAAAA.Answer) != 0 {
		t.Fatalf("expected empty NOERROR for proxied AAAA, got rcode=%d answers=%v", ansAAAA.Rcode, ansAAAA.Answer)
	}

	// 3. DIRECT domain AAAA query -> passes through to upstream and returns upstream AAAA.
	qDirect := new(dns.Msg)
	qDirect.SetQuestion("direct.example.", dns.TypeAAAA)
	ansDirect := srv.Answer(context.Background(), qDirect, client, "udp")
	if ansDirect.Rcode != dns.RcodeSuccess || len(ansDirect.Answer) != 1 {
		t.Fatalf("expected upstream AAAA for DIRECT domain, got rcode=%d answers=%v", ansDirect.Rcode, ansDirect.Answer)
	}
	if aaaa, ok := ansDirect.Answer[0].(*dns.AAAA); !ok || aaaa.AAAA.String() != "2001:db8::88" {
		t.Fatalf("unexpected DIRECT AAAA answer: %v", ansDirect.Answer[0])
	}
}

func TestIPv6ListenersDisabled(t *testing.T) {
	srv := New(slog.New(slog.NewTextHandler(io.Discard, nil)), nil, nil, nil, nil)
	defer srv.Stop()

	if _, err := srv.listenAll("udp", "::1", 0); err == nil {
		t.Fatal("expected IPv6 listener ::1 to be rejected")
	}

	// Start with only an IPv6 listener: should skip it and leave server not running (no error).
	err := srv.Start(config.DNS{
		Listeners: []config.Listener{
			{Proto: "udp", IP: "::", Port: 5353, Enabled: true},
		},
	})
	if err != nil {
		t.Fatalf("Start with legacy IPv6 listener should skip cleanly, got err=%v", err)
	}
	running, _, status := srv.Running()
	if running || len(status) != 0 {
		t.Fatalf("expected IPv6 listener skipped, running=%v status=%+v", running, status)
	}
}
