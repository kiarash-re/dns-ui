package dnssrv

import (
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"

	"github.com/Sir-MmD/dns-ui/internal/resolver"
	"github.com/miekg/dns"
)

func TestServerCacheBypassForECSAndCookies(t *testing.T) {
	var upstreamCalls atomic.Int32
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	ready := make(chan struct{})
	up := &dns.Server{
		PacketConn:        pc,
		NotifyStartedFunc: func() { close(ready) },
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			upstreamCalls.Add(1)
			resp := new(dns.Msg)
			resp.SetReply(r)
			ip := net.ParseIP("192.0.2.1").To4()
			var opts []dns.EDNS0
			if opt := r.IsEdns0(); opt != nil {
				for _, o := range opt.Option {
					switch v := o.(type) {
					case *dns.EDNS0_SUBNET:
						if v.Address.Equal(net.ParseIP("198.51.100.0")) {
							ip = net.ParseIP("192.0.2.10").To4()
						} else if v.Address.Equal(net.ParseIP("203.0.113.0")) {
							ip = net.ParseIP("192.0.2.20").To4()
						}
						opts = append(opts, &dns.EDNS0_SUBNET{
							Code:          dns.EDNS0SUBNET,
							Family:        v.Family,
							SourceNetmask: v.SourceNetmask,
							SourceScope:   v.SourceNetmask,
							Address:       v.Address,
						})
					case *dns.EDNS0_COOKIE:
						opts = append(opts, &dns.EDNS0_COOKIE{
							Code:   dns.EDNS0COOKIE,
							Cookie: v.Cookie + "1122334455667788",
						})
					}
				}
			}
			resp.Answer = append(resp.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 120},
				A:   ip,
			})
			if len(opts) > 0 {
				resp.SetEdns0(1232, false)
				resp.IsEdns0().Option = opts
			}
			_ = w.WriteMsg(resp)
		}),
	}
	go func() { _ = up.ActivateAndServe() }()
	<-ready
	t.Cleanup(func() { _ = up.Shutdown() })

	res, err := resolver.New([]string{"udp://" + pc.LocalAddr().String()}, 100)
	if err != nil {
		t.Fatalf("resolver.New: %v", err)
	}
	srv := New(slog.New(slog.NewTextHandler(io.Discard, nil)), nil, nil, nil, nil)
	srv.SetResolver(res)
	client := netip.MustParseAddr("198.51.100.9")

	// Normal query is cached.
	q1 := new(dns.Msg).SetQuestion("direct.example.", dns.TypeA)
	a1 := srv.Answer(t.Context(), q1, client, "udp")
	if firstAnswer(a1) != "192.0.2.1" {
		t.Fatalf("first plain answer: %q", firstAnswer(a1))
	}
	a2 := srv.Answer(t.Context(), new(dns.Msg).SetQuestion("direct.example.", dns.TypeA), client, "udp")
	if firstAnswer(a2) != "192.0.2.1" {
		t.Fatalf("cached plain answer: %q", firstAnswer(a2))
	}
	if upstreamCalls.Load() != 1 {
		t.Fatalf("expected 1 upstream call after plain cache hit, got %d", upstreamCalls.Load())
	}

	// ECS queries are isolated per subnet.
	ecs1 := new(dns.Msg).SetQuestion("direct.example.", dns.TypeA)
	ecs1.SetEdns0(1232, false)
	ecs1.IsEdns0().Option = []dns.EDNS0{&dns.EDNS0_SUBNET{Code: dns.EDNS0SUBNET, Family: 1, SourceNetmask: 24, Address: net.ParseIP("198.51.100.0").To4()}}
	if got := firstAnswer(srv.Answer(t.Context(), ecs1, client, "udp")); got != "192.0.2.10" {
		t.Fatalf("ecs1 answer: %q", got)
	}
	ecs2 := new(dns.Msg).SetQuestion("direct.example.", dns.TypeA)
	ecs2.SetEdns0(1232, false)
	ecs2.IsEdns0().Option = []dns.EDNS0{&dns.EDNS0_SUBNET{Code: dns.EDNS0SUBNET, Family: 1, SourceNetmask: 24, Address: net.ParseIP("203.0.113.0").To4()}}
	if got := firstAnswer(srv.Answer(t.Context(), ecs2, client, "udp")); got != "192.0.2.20" {
		t.Fatalf("ecs2 answer: %q", got)
	}

	// DNS Cookie queries are isolated per cookie.
	cookieOf := func(m *dns.Msg) string {
		if opt := m.IsEdns0(); opt != nil {
			for _, o := range opt.Option {
				if c, ok := o.(*dns.EDNS0_COOKIE); ok {
					return c.Cookie
				}
			}
		}
		return ""
	}
	ck1 := new(dns.Msg).SetQuestion("direct.example.", dns.TypeA)
	ck1.SetEdns0(1232, false)
	ck1.IsEdns0().Option = []dns.EDNS0{&dns.EDNS0_COOKIE{Code: dns.EDNS0COOKIE, Cookie: "aaaaaaaaaaaaaaaa"}}
	if got := cookieOf(srv.Answer(t.Context(), ck1, client, "udp")); got != "aaaaaaaaaaaaaaaa1122334455667788" {
		t.Fatalf("cookie1 answer: %q", got)
	}
	ck2 := new(dns.Msg).SetQuestion("direct.example.", dns.TypeA)
	ck2.SetEdns0(1232, false)
	ck2.IsEdns0().Option = []dns.EDNS0{&dns.EDNS0_COOKIE{Code: dns.EDNS0COOKIE, Cookie: "bbbbbbbbbbbbbbbb"}}
	if got := cookieOf(srv.Answer(t.Context(), ck2, client, "udp")); got != "bbbbbbbbbbbbbbbb1122334455667788" {
		t.Fatalf("cookie2 answer: %q", got)
	}
	if upstreamCalls.Load() != 5 {
		t.Fatalf("expected 5 upstream calls (1 plain + 2 ECS + 2 cookie), got %d", upstreamCalls.Load())
	}
}
