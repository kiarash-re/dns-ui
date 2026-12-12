package dnssrv

import (
	"bytes"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/Sir-MmD/dns-ui/internal/logs"
	"github.com/Sir-MmD/dns-ui/internal/match"
)

func TestPolicyClientByToken(t *testing.T) {
	p := NewPolicy()
	p.Whitelist = true

	active := &ClientRule{ID: 1, Name: "alice", AuthKey: "AbC123XyZ", MaxDevices: 3, All: true}
	blocked := &ClientRule{ID: 2, Name: "bob", AuthKey: "blockedKey", MaxDevices: 3, All: true, Blocked: true}
	p.AddClient(active, nil)
	p.AddClient(blocked, nil)

	// Case-insensitive lookup succeeds for active client.
	if cl, ok := p.ClientByToken("abc123xyz"); !ok || cl != active {
		t.Fatalf("ClientByToken(lowercase) = (%v, %v), want (%v, true)", cl, ok, active)
	}
	if cl, ok := p.ClientByToken("ABC123XYZ"); !ok || cl != active {
		t.Fatalf("ClientByToken(uppercase) = (%v, %v), want (%v, true)", cl, ok, active)
	}

	// Blocked client is rejected.
	if cl, ok := p.ClientByToken("blockedkey"); ok || cl != blocked {
		t.Fatalf("ClientByToken(blocked) = (%v, %v), want (%v, false)", cl, ok, blocked)
	}

	// Unknown and empty tokens are rejected.
	if cl, ok := p.ClientByToken("unknown"); ok || cl != nil {
		t.Fatalf("ClientByToken(unknown) = (%v, %v), want (nil, false)", cl, ok)
	}
	if cl, ok := p.ClientByToken(""); ok || cl != nil {
		t.Fatalf("ClientByToken(empty) = (%v, %v), want (nil, false)", cl, ok)
	}

	// ClientByID checks active vs blocked vs unknown.
	if cl, ok := p.ClientByID(1); !ok || cl != active {
		t.Fatalf("ClientByID(1) = (%v, %v), want (%v, true)", cl, ok, active)
	}
	if cl, ok := p.ClientByID(2); ok || cl != blocked {
		t.Fatalf("ClientByID(2) = (%v, %v), want (%v, false)", cl, ok, blocked)
	}
	if cl, ok := p.ClientByID(999); ok || cl != nil {
		t.Fatalf("ClientByID(999) = (%v, %v), want (nil, false)", cl, ok)
	}
}

func TestExtractDoTToken(t *testing.T) {
	tests := []struct {
		name   string
		sni    string
		domain string
		want   string
	}{
		{"valid single-label", "tok123.dns.example.com", "dns.example.com", "tok123"},
		{"uppercase SNI", "TOK123.DNS.EXAMPLE.COM", "dns.example.com", "tok123"},
		{"uppercase domain", "tok123.dns.example.com", "DNS.EXAMPLE.COM", "tok123"},
		{"multi-label rejected", "a.b.dns.example.com", "dns.example.com", ""},
		{"bare domain rejected", "dns.example.com", "dns.example.com", ""},
		{"leading dot rejected", ".dns.example.com", "dns.example.com", ""},
		{"wrong domain rejected", "tok123.other.example.com", "dns.example.com", ""},
		{"empty domain", "tok123.dns.example.com", "", ""},
		{"empty sni", "", "dns.example.com", ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := ExtractDoTToken(tc.sni, tc.domain); got != tc.want {
				t.Errorf("ExtractDoTToken(%q, %q) = %q, want %q", tc.sni, tc.domain, got, tc.want)
			}
		})
	}
}

func TestLearnStoreTTLAndEviction(t *testing.T) {
	ls := NewLearnStore(80 * time.Millisecond)

	ip1 := netip.MustParseAddr("198.51.100.1")
	ip2 := netip.MustParseAddr("198.51.100.2")
	ip3 := netip.MustParseAddr("198.51.100.3")

	var changed atomic.Int32
	ls.SetOnChange(func(clientID int64, ip netip.Addr) {
		changed.Add(1)
	})

	// Record 2 IPs with maxDevices=2.
	if !ls.Record(1, 2, ip1) {
		t.Fatal("expected first Record(ip1) to return true")
	}
	// Duplicate within 5m hits fast RLock path and returns false.
	if ls.Record(1, 2, ip1) {
		t.Fatal("expected duplicate Record(ip1) to return false")
	}

	time.Sleep(5 * time.Millisecond)
	if !ls.Record(1, 2, ip2) {
		t.Fatal("expected Record(ip2) to return true")
	}
	if ls.Count(1) != 2 {
		t.Fatalf("Count(1) = %d, want 2", ls.Count(1))
	}

	// Third IP evicts oldest (ip1).
	time.Sleep(5 * time.Millisecond)
	if !ls.Record(1, 2, ip3) {
		t.Fatal("expected Record(ip3) to return true")
	}
	if ls.Count(1) != 2 {
		t.Fatalf("Count(1) after eviction = %d, want 2", ls.Count(1))
	}
	if _, ok := ls.ClientID(ip1); ok {
		t.Fatal("expected ip1 to be evicted")
	}
	if cid, ok := ls.ClientID(ip2); !ok || cid != 1 {
		t.Fatalf("ClientID(ip2) = (%d, %v), want (1, true)", cid, ok)
	}
	if cid, ok := ls.ClientID(ip3); !ok || cid != 1 {
		t.Fatalf("ClientID(ip3) = (%d, %v), want (1, true)", cid, ok)
	}

	// Wait for TTL expiration.
	time.Sleep(100 * time.Millisecond)
	if _, ok := ls.ClientID(ip2); ok {
		t.Fatal("expected ip2 to expire")
	}
	if ls.Count(1) != 0 {
		t.Fatalf("Count(1) after TTL = %d, want 0", ls.Count(1))
	}
	if got := len(ls.ActiveIPs(1)); got != 0 {
		t.Fatalf("len(ActiveIPs(1)) after TTL = %d, want 0", got)
	}
	if got := len(ls.AllActive()); got != 0 {
		t.Fatalf("len(AllActive()) after TTL = %d, want 0", got)
	}

	// Async callback should have fired 3 times (ip1, ip2, ip3).
	deadline := time.Now().Add(500 * time.Millisecond)
	for changed.Load() < 3 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := changed.Load(); got != 3 {
		t.Fatalf("onChange count = %d, want 3", got)
	}
}

func TestLearnStoreCGNATReassignmentAndIgnoredIPs(t *testing.T) {
	ls := NewLearnStore(time.Hour)

	// Ignored special addresses.
	ignored := []netip.Addr{
		netip.Addr{},
		netip.MustParseAddr("127.0.0.1"),
		netip.MustParseAddr("::1"),
		netip.MustParseAddr("169.254.1.1"),
		netip.MustParseAddr("fe80::1"),
		netip.MustParseAddr("224.0.0.1"),
		netip.MustParseAddr("ff02::1"),
		netip.MustParseAddr("0.0.0.0"),
		netip.MustParseAddr("::"),
	}
	for _, ip := range ignored {
		if ls.Record(1, 3, ip) {
			t.Errorf("expected Record(%v) to be ignored", ip)
		}
	}
	if ls.Count(1) != 0 {
		t.Fatalf("Count(1) = %d, want 0", ls.Count(1))
	}

	// CGNAT IP reassignment between client 1 and client 2.
	shared := netip.MustParseAddr("203.0.113.55")
	if !ls.Record(1, 3, shared) {
		t.Fatal("expected Record(client 1, shared) = true")
	}
	if cid, ok := ls.ClientID(shared); !ok || cid != 1 {
		t.Fatalf("ClientID(shared) = (%d, %v), want (1, true)", cid, ok)
	}

	if !ls.Record(2, 3, shared) {
		t.Fatal("expected Record(client 2, shared) = true on reassignment")
	}
	if cid, ok := ls.ClientID(shared); !ok || cid != 2 {
		t.Fatalf("ClientID(shared) after reassignment = (%d, %v), want (2, true)", cid, ok)
	}
	if ls.Count(1) != 0 {
		t.Fatalf("Count(1) after reassignment = %d, want 0", ls.Count(1))
	}
	if ls.Count(2) != 1 {
		t.Fatalf("Count(2) after reassignment = %d, want 1", ls.Count(2))
	}

	// Prune removes deleted clients.
	ls.Prune(map[int64]bool{1: true})
	if ls.Count(2) != 0 {
		t.Fatalf("Count(2) after Prune = %d, want 0", ls.Count(2))
	}
	if _, ok := ls.ClientID(shared); ok {
		t.Fatal("expected shared IP to be removed by Prune")
	}
}

func TestLearnStoreConcurrentRace(t *testing.T) {
	ls := NewLearnStore(time.Minute)
	ls.SetOnChange(func(clientID int64, ip netip.Addr) {})

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 100; i++ {
				cid := int64((id+i)%4 + 1)
				ip := netip.MustParseAddr(fmt.Sprintf("198.51.100.%d", (i%20)+1))
				ls.Record(cid, 3, ip)
				_, _ = ls.ClientID(ip)
				_ = ls.ActiveIPs(cid)
				_ = ls.Count(cid)
				if i%25 == 0 {
					_ = ls.AllActive()
					ls.Prune(map[int64]bool{1: true, 2: true, 3: true, 4: true})
				}
			}
		}(g)
	}
	wg.Wait()
}

func TestServerServeDoHWithToken(t *testing.T) {
	srv := New(slog.New(slog.NewTextHandler(io.Discard, nil)), nil, nil, nil, nil)

	// Build a whitelist policy with one L7 group and one token-authenticated client.
	// Note: UDP/TCP listeners are intentionally NOT started (s.running == false).
	p := NewPolicy()
	p.Whitelist = true
	p.Domain = "dns.example.com"
	p.Targets[1] = &Target{
		NodeID: 1,
		Name:   "exit-1",
		Addr4:  netip.MustParseAddr("203.0.113.10"),
		Up:     true,
	}
	p.Groups[10] = &GroupRule{
		ID:      10,
		Name:    "test-group",
		Layer:   logs.L7,
		NodeID:  1,
		NodeIDs: []int64{1},
	}
	p.Matcher = match.Build([]match.Group{{ID: 10, Domains: []string{"app.example.com"}}}, nil)
	p.AddClient(&ClientRule{
		ID:         42,
		Name:       "mobile",
		AuthKey:    "SecretTok99",
		MaxDevices: 3,
		All:        true,
	}, nil)
	srv.SetPolicy(p)

	clientIP := netip.MustParseAddr("198.51.100.77")

	makeDoHReq := func(name string) *http.Request {
		q := new(dns.Msg)
		q.SetQuestion(dns.Fqdn(name), dns.TypeA)
		wire, err := q.Pack()
		if err != nil {
			t.Fatalf("Pack: %v", err)
		}
		req := httptest.NewRequest(http.MethodPost, "/dns-query", bytes.NewReader(wire))
		req.Header.Set("Content-Type", "application/dns-message")
		return req
	}

	// 1. Valid token succeeds even without UDP/TCP listeners started, and auto-learns IP.
	rec := httptest.NewRecorder()
	srv.ServeDoHWithToken(rec, makeDoHReq("app.example.com"), clientIP, "secrettok99")
	if rec.Code != http.StatusOK {
		t.Fatalf("valid token HTTP status = %d, want 200; body=%q", rec.Code, rec.Body.String())
	}
	resp := new(dns.Msg)
	if err := resp.Unpack(rec.Body.Bytes()); err != nil {
		t.Fatalf("Unpack valid response: %v", err)
	}
	if resp.Rcode != dns.RcodeSuccess {
		t.Fatalf("valid token Rcode = %s, want NOERROR", dns.RcodeToString[resp.Rcode])
	}
	if len(resp.Answer) != 1 {
		t.Fatalf("valid token Answer count = %d, want 1", len(resp.Answer))
	}
	if a, ok := resp.Answer[0].(*dns.A); !ok || a.A.String() != "203.0.113.10" {
		t.Fatalf("valid token Answer = %v, want 203.0.113.10", resp.Answer[0])
	}

	// Verify IP was auto-learned and ClientForIP resolves it.
	if srv.LearnedCount(42) != 1 {
		t.Fatalf("LearnedCount(42) = %d, want 1", srv.LearnedCount(42))
	}
	if cl, ok := srv.ClientForIP(clientIP); !ok || cl == nil || cl.ID != 42 {
		t.Fatalf("ClientForIP(%s) = (%v, %v), want client 42", clientIP, cl, ok)
	}

	// 2. Invalid token returns REFUSED.
	rec2 := httptest.NewRecorder()
	srv.ServeDoHWithToken(rec2, makeDoHReq("app.example.com"), netip.MustParseAddr("198.51.100.88"), "wrongtoken")
	if rec2.Code != http.StatusOK {
		t.Fatalf("invalid token HTTP status = %d, want 200 (DNS REFUSED inside DoH)", rec2.Code)
	}
	resp2 := new(dns.Msg)
	if err := resp2.Unpack(rec2.Body.Bytes()); err != nil {
		t.Fatalf("Unpack refused response: %v", err)
	}
	if resp2.Rcode != dns.RcodeRefused {
		t.Fatalf("invalid token Rcode = %s, want REFUSED", dns.RcodeToString[resp2.Rcode])
	}

	// 3. After Stop(), ServeDoHWithToken returns 503.
	srv.Stop()
	rec3 := httptest.NewRecorder()
	srv.ServeDoHWithToken(rec3, makeDoHReq("app.example.com"), clientIP, "secrettok99")
	if rec3.Code != http.StatusServiceUnavailable {
		t.Fatalf("stopped server HTTP status = %d, want 503", rec3.Code)
	}
}

func TestLearnStoreRefreshHeartbeatAndPrune(t *testing.T) {
	ls := NewLearnStore(90 * time.Millisecond)
	refreshed := make(chan netip.Addr, 4)
	ls.SetOnRefresh(func(_ int64, ip netip.Addr) { refreshed <- ip })
	ip := netip.MustParseAddr("198.51.100.77")
	if !ls.Record(1, 3, ip) {
		t.Fatal("first Record should return true")
	}
	// Immediately refreshing within ttl/3 should NOT trigger onRefresh
	ls.Record(1, 3, ip)
	select {
	case <-refreshed:
		t.Fatal("onRefresh fired too early")
	case <-time.After(15 * time.Millisecond):
	}
	// Simulate elapsed time past 5m fast-path and ttl/3 by backdating entry timestamps
	ls.mu.Lock()
	ls.byClient[1][0].seen = time.Now().Add(-10 * time.Minute)
	ls.byClient[1][0].relayedAt = time.Now().Add(-60 * time.Millisecond)
	ls.mu.Unlock()
	ls.Record(1, 3, ip)
	select {
	case got := <-refreshed:
		if got != ip {
			t.Fatalf("onRefresh ip = %s, want %s", got, ip)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("expected onRefresh heartbeat after ttl/3")
	}
	// Prune removes clients not in validIDs
	ls.Prune(map[int64]bool{2: true})
	if ls.Count(1) != 0 {
		t.Fatalf("expected pruned client 1 count = 0, got %d", ls.Count(1))
	}
}

func TestServerUpdateClientsClearsRecentAndPreservesBlockedClientForIP(t *testing.T) {
	srv := New(slog.New(slog.NewTextHandler(io.Discard, nil)), nil, nil, nil, nil)
	pol := NewPolicy()
	pol.Whitelist = true
	pol.AddClient(&ClientRule{ID: 7, Name: "blocked-user", All: true, Blocked: true}, []string{"198.51.100.70"})
	srv.SetPolicy(pol)

	ip := netip.MustParseAddr("198.51.100.70")
	cl, ok := srv.ClientForIP(ip)
	if ok || cl == nil || cl.ID != 7 {
		t.Fatalf("ClientForIP(blocked) = (%v, %v), want (id=7, false)", cl, ok)
	}

	key := mapKey{group: 1, client: ip}
	srv.remember(key, "game.example.com")
	if _, found := srv.recent.Load(key); !found {
		t.Fatal("expected recent entry to be stored")
	}
	srv.UpdateClients([]ClientUpdate{{Rule: &ClientRule{ID: 7, Name: "unblocked", All: true, Blocked: false}, IPs: []string{"198.51.100.70"}}}, nil)
	if _, found := srv.recent.Load(key); found {
		t.Fatal("UpdateClients must clear recent L4 mapping cache")
	}
	if cl2, ok2 := srv.ClientForIP(ip); !ok2 || cl2 == nil || cl2.ID != 7 {
		t.Fatalf("ClientForIP(unblocked) = (%v, %v), want (id=7, true)", cl2, ok2)
	}
}
