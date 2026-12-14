package resolver

import (
	"net"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/miekg/dns"
)

func startMockUpstream(t *testing.T, handler dns.HandlerFunc) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	ready := make(chan struct{})
	srv := &dns.Server{
		PacketConn:        pc,
		Handler:           handler,
		NotifyStartedFunc: func() { close(ready) },
	}
	go func() {
		_ = srv.ActivateAndServe()
	}()
	<-ready
	t.Cleanup(func() {
		_ = srv.Shutdown()
	})
	return pc.LocalAddr().String()
}

func firstA(m *dns.Msg) string {
	for _, rr := range m.Answer {
		if a, ok := rr.(*dns.A); ok {
			return a.A.String()
		}
	}
	return ""
}

func responseCookie(m *dns.Msg) string {
	opt := m.IsEdns0()
	if opt == nil {
		return ""
	}
	for _, o := range opt.Option {
		if c, ok := o.(*dns.EDNS0_COOKIE); ok {
			return c.Cookie
		}
	}
	return ""
}

func withECS(q *dns.Msg, ip string, mask uint8) *dns.Msg {
	q.SetEdns0(1232, false)
	opt := q.IsEdns0()
	opt.Option = append(opt.Option, &dns.EDNS0_SUBNET{
		Code:          dns.EDNS0SUBNET,
		Family:        1,
		SourceNetmask: mask,
		Address:       net.ParseIP(ip).To4(),
	})
	return q
}

func withCookie(q *dns.Msg, cookie string) *dns.Msg {
	q.SetEdns0(1232, false)
	opt := q.IsEdns0()
	opt.Option = append(opt.Option, &dns.EDNS0_COOKIE{
		Code:   dns.EDNS0COOKIE,
		Cookie: cookie,
	})
	return q
}

func TestCacheBypassForECSAndCookies(t *testing.T) {
	var upstreamCalls atomic.Int32
	addr := startMockUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
		upstreamCalls.Add(1)
		resp := new(dns.Msg)
		resp.SetReply(r)

		ip := net.ParseIP("192.0.2.10").To4()
		var respOpts []dns.EDNS0
		if opt := r.IsEdns0(); opt != nil {
			for _, o := range opt.Option {
				switch v := o.(type) {
				case *dns.EDNS0_SUBNET:
					if v.Address.Equal(net.ParseIP("198.51.100.0")) {
						ip = net.ParseIP("192.0.2.101").To4()
					} else if v.Address.Equal(net.ParseIP("203.0.113.0")) {
						ip = net.ParseIP("192.0.2.202").To4()
					}
					respOpts = append(respOpts, &dns.EDNS0_SUBNET{
						Code:          dns.EDNS0SUBNET,
						Family:        v.Family,
						SourceNetmask: v.SourceNetmask,
						SourceScope:   v.SourceNetmask,
						Address:       v.Address,
					})
				case *dns.EDNS0_COOKIE:
					respOpts = append(respOpts, &dns.EDNS0_COOKIE{
						Code:   dns.EDNS0COOKIE,
						Cookie: v.Cookie + "deadbeefcafebabe",
					})
				}
			}
		}
		resp.Answer = append(resp.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
			A:   ip,
		})
		if len(respOpts) > 0 {
			resp.SetEdns0(1232, false)
			resp.IsEdns0().Option = respOpts
		}
		_ = w.WriteMsg(resp)
	})

	res, err := New([]string{"udp://" + addr}, 100)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// 1. Plain query populates and hits cache.
	plain1 := new(dns.Msg).SetQuestion("cdn.example.", dns.TypeA)
	m, cached, err := res.Exchange(t.Context(), plain1)
	if err != nil || cached || firstA(m) != "192.0.2.10" {
		t.Fatalf("plain1: cached=%v ip=%q err=%v", cached, firstA(m), err)
	}
	plain2 := new(dns.Msg).SetQuestion("cdn.example.", dns.TypeA)
	plain2.SetEdns0(1232, false) // standard OPT without options still hits cache
	m, cached, err = res.Exchange(t.Context(), plain2)
	if err != nil || !cached || firstA(m) != "192.0.2.10" {
		t.Fatalf("plain2: cached=%v ip=%q err=%v", cached, firstA(m), err)
	}
	if got := upstreamCalls.Load(); got != 1 {
		t.Fatalf("expected 1 upstream call for cached plain queries, got %d", got)
	}

	// 2. Distinct ECS subnets bypass shared cache and stay isolated from plain cache and each other.
	ecsA := withECS(new(dns.Msg).SetQuestion("cdn.example.", dns.TypeA), "198.51.100.0", 24)
	m, cached, err = res.Exchange(t.Context(), ecsA)
	if err != nil || cached || firstA(m) != "192.0.2.101" {
		t.Fatalf("ecsA: cached=%v ip=%q err=%v", cached, firstA(m), err)
	}
	ecsB := withECS(new(dns.Msg).SetQuestion("cdn.example.", dns.TypeA), "203.0.113.0", 24)
	m, cached, err = res.Exchange(t.Context(), ecsB)
	if err != nil || cached || firstA(m) != "192.0.2.202" {
		t.Fatalf("ecsB: cached=%v ip=%q err=%v", cached, firstA(m), err)
	}
	// Repeating ecsA still bypasses cache and gets subnet A's answer.
	m, cached, err = res.Exchange(t.Context(), withECS(new(dns.Msg).SetQuestion("cdn.example.", dns.TypeA), "198.51.100.0", 24))
	if err != nil || cached || firstA(m) != "192.0.2.101" {
		t.Fatalf("ecsA repeat: cached=%v ip=%q err=%v", cached, firstA(m), err)
	}

	// 3. Distinct DNS Cookies bypass shared cache and never leak cookies across requests.
	cookie1 := "0102030405060708"
	cookie2 := "a1a2a3a4a5a6a7a8"
	m, cached, err = res.Exchange(t.Context(), withCookie(new(dns.Msg).SetQuestion("cdn.example.", dns.TypeA), cookie1))
	if err != nil || cached || responseCookie(m) != cookie1+"deadbeefcafebabe" {
		t.Fatalf("cookie1: cached=%v cookie=%q err=%v", cached, responseCookie(m), err)
	}
	m, cached, err = res.Exchange(t.Context(), withCookie(new(dns.Msg).SetQuestion("cdn.example.", dns.TypeA), cookie2))
	if err != nil || cached || responseCookie(m) != cookie2+"deadbeefcafebabe" {
		t.Fatalf("cookie2: cached=%v cookie=%q err=%v", cached, responseCookie(m), err)
	}

	// 4. Plain cache entry remains intact and uncontaminated (no leaked ECS/Cookie).
	m, cached, err = res.Exchange(t.Context(), new(dns.Msg).SetQuestion("cdn.example.", dns.TypeA))
	if err != nil || !cached || firstA(m) != "192.0.2.10" || responseCookie(m) != "" {
		t.Fatalf("plain after variants: cached=%v ip=%q cookie=%q err=%v", cached, firstA(m), responseCookie(m), err)
	}
	if res.CacheLen() != 1 {
		t.Fatalf("expected CacheLen=1, got %d", res.CacheLen())
	}

	// 5. Concurrent mixed requests are race-free and isolated.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(3)
		go func() {
			defer wg.Done()
			ans, c, err := res.Exchange(t.Context(), new(dns.Msg).SetQuestion("cdn.example.", dns.TypeA))
			if err != nil || !c || firstA(ans) != "192.0.2.10" {
				t.Errorf("concurrent plain: cached=%v ip=%q err=%v", c, firstA(ans), err)
			}
		}()
		go func() {
			defer wg.Done()
			ans, c, err := res.Exchange(t.Context(), withECS(new(dns.Msg).SetQuestion("cdn.example.", dns.TypeA), "198.51.100.0", 24))
			if err != nil || c || firstA(ans) != "192.0.2.101" {
				t.Errorf("concurrent ecs: cached=%v ip=%q err=%v", c, firstA(ans), err)
			}
		}()
		go func() {
			defer wg.Done()
			ans, c, err := res.Exchange(t.Context(), withCookie(new(dns.Msg).SetQuestion("cdn.example.", dns.TypeA), cookie2))
			if err != nil || c || responseCookie(ans) != cookie2+"deadbeefcafebabe" {
				t.Errorf("concurrent cookie: cached=%v cookie=%q err=%v", c, responseCookie(ans), err)
			}
		}()
	}
	wg.Wait()
}

func TestResponseWithECSOrCookieNotCached(t *testing.T) {
	var calls atomic.Int32
	addr := startMockUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
		calls.Add(1)
		resp := new(dns.Msg)
		resp.SetReply(r)
		resp.Answer = append(resp.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
			A:   net.ParseIP("192.0.2.55").To4(),
		})
		resp.SetEdns0(1232, false)
		resp.IsEdns0().Option = []dns.EDNS0{
			&dns.EDNS0_SUBNET{
				Code:          dns.EDNS0SUBNET,
				Family:        1,
				SourceNetmask: 24,
				SourceScope:   24,
				Address:       net.ParseIP("198.51.100.0").To4(),
			},
		}
		_ = w.WriteMsg(resp)
	})

	res, err := New([]string{"udp://" + addr}, 100)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	for i := 0; i < 2; i++ {
		_, cached, err := res.Exchange(t.Context(), new(dns.Msg).SetQuestion("ecs-resp.example.", dns.TypeA))
		if err != nil {
			t.Fatalf("call %d: %v", i, err)
		}
		if cached {
			t.Fatalf("call %d: expected uncached when upstream returns ECS", i)
		}
	}
	if calls.Load() != 2 || res.CacheLen() != 0 {
		t.Fatalf("expected 2 upstream calls and 0 cached entries, got calls=%d cache=%d", calls.Load(), res.CacheLen())
	}
}
