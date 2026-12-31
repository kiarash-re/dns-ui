package packetway

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func TestLeaseBookCapacityPruning(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		now := time.Now()
		lease := func(id int) Lease {
			return Lease{Key: fmt.Sprintf("%064x", id), Group: 1, Revision: "r", Country: "DE", Expires: now.Add(time.Hour)}
		}
		var book LeaseBook
		book.Configure(map[int64]string{1: "r"}, nil, now)
		for i := range MaxLeases {
			l := lease(i)
			if i < 2 {
				l.Expires = now.Add(time.Millisecond)
			}
			book.Remember(l)
		}
		next := lease(MaxLeases)
		book.Remember(next) // full, no expired entries yet
		time.Sleep(2 * time.Millisecond)
		book.Remember(next)
		if book.Lookup(next.Key, "r", time.Now()) != "" {
			t.Error("second new key immediately rescanned the full book")
		}
		time.Sleep(time.Second)
		book.Remember(next)
		if book.Lookup(next.Key, "r", time.Now()) != "DE" {
			t.Fatal("expired capacity was never reclaimed")
		}
		book.Merge([]Lease{lease(MaxLeases + 1), lease(MaxLeases + 2), lease(MaxLeases + 3)}, time.Now())
		if len(book.entries) != MaxLeases || len(book.pending) != MaxLeases-1 {
			t.Fatalf("capacity or pending eviction violated: entries=%d pending=%d", len(book.entries), len(book.pending))
		}
	})
}

func TestLeaseMergePrunesExpiredPendingBeforeBatch(t *testing.T) {
	now := time.Now()
	var book LeaseBook
	book.Configure(map[int64]string{1: "r"}, nil, now)
	l := Lease{Key: strings.Repeat("a", 64), Group: 1, Revision: "r", Country: "DE", Expires: now.Add(time.Second)}
	book.Remember(l)
	// A replicated assignment replacing an expired local one isn't pending.
	l.Country, l.Expires = "NL", now.Add(time.Hour)
	book.Merge([]Lease{l}, now.Add(time.Minute))
	if got := book.Lookup(l.Key, "r", now.Add(time.Minute)); got != "NL" || len(book.Snapshot(1, true, now.Add(time.Minute))) != 0 {
		t.Fatalf("batch retained expired pending state for %q", got)
	}
}

func TestLeaseReplication(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 59, 0, 0, time.UTC)
	p := Policy{Seed: make([]byte, 32)}
	key := p.LeaseKey(8, "game", netip.MustParseAddr("192.0.2.1"))
	if key != p.LeaseKey(8, "game", netip.MustParseAddr("::ffff:192.0.2.1")) {
		t.Fatal("normalization")
	}
	var first, central, restarted LeaseBook
	rev := map[int64]string{8: "r1"}
	first.Configure(rev, nil, now)
	central.Configure(rev, nil, now)
	first.Remember(Lease{Group: 8, Key: key, Country: "NL", Revision: "r1", Expires: now.Add(time.Hour)})
	if len(first.Snapshot(0, true, now)) != 1 {
		t.Fatal("missing initial poll")
	}
	// Discard the first poll response. It must still be sent on retry.
	central.Merge(first.Snapshot(0, true, now), now)
	first.Configure(rev, central.Snapshot(8, false, now), now)
	if len(first.Snapshot(0, true, now)) != 0 {
		t.Fatal("acknowledged lease sent again")
	}
	restarted.Configure(rev, central.Snapshot(8, false, now), now)
	if restarted.Lookup(key, "r1", now.Add(2*time.Minute)) != "NL" {
		t.Fatal("lost lease across hour or restart")
	}
	if restarted.Lookup(key, "r1", now.Add(time.Hour)) != "" {
		t.Fatal("expired lease")
	}
	restarted.Configure(map[int64]string{8: "r2"}, nil, now)
	if restarted.Lookup(key, "r1", now) != "" {
		t.Fatal("revision change retained lease")
	}
	first.Configure(nil, nil, now)
	if len(first.Snapshot(0, false, now)) != 0 {
		t.Fatal("disable retained lease")
	}
}

func TestLeaseKeyPrivacyAndValidation(t *testing.T) {
	seed := []byte("0123456789abcdef0123456789abcdef")
	p := Policy{Seed: seed, Revision: "pol-1", OutboundRevision: "out-1", Hosts: map[string]string{"a.game.test": "game", "b.game.test": "game"}}

	ip4 := netip.MustParseAddr("198.51.100.42")
	ipMapped := netip.MustParseAddr("::ffff:198.51.100.42")

	// Normalized IPv4 and IPv4-mapped IPv6 produce identical 64-char hex HMAC keys.
	k1 := p.LeaseKey(5, "game", ip4)
	k2 := p.LeaseKey(5, "game", ipMapped)
	if len(k1) != 64 || k1 != k2 {
		t.Fatalf("expected identical 64-hex lease key, got %q vs %q", k1, k2)
	}
	if strings.Contains(k1, "198.51.100.42") || strings.Contains(k1, "game") {
		t.Fatalf("raw IP or service leaked into lease key: %q", k1)
	}

	// Authenticated client ID overrides source IP so roaming clients keep one lease key.
	cKeyA := p.LeaseKeyFor(5, "game", 77, ip4)
	cKeyB := p.LeaseKeyFor(5, "game", 77, netip.MustParseAddr("203.0.113.99"))
	if len(cKeyA) != 64 || cKeyA != cKeyB {
		t.Fatalf("authenticated client lease key must be stable across IPs: %q vs %q", cKeyA, cKeyB)
	}
	if cKeyA == k1 {
		t.Fatal("authenticated client key must be domain-separated from IP key")
	}
	// Anonymous fallback (clientID == 0) matches LeaseKey.
	if got := p.LeaseKeyFor(5, "game", 0, ip4); got != k1 {
		t.Fatalf("anonymous LeaseKeyFor=%q != LeaseKey=%q", got, k1)
	}

	// Short seed or invalid IP returns empty key.
	if got := (&Policy{Seed: []byte("short")}).LeaseKey(5, "game", ip4); got != "" {
		t.Fatalf("short seed must return empty lease key, got %q", got)
	}
	if got := p.LeaseKey(5, "game", netip.Addr{}); got != "" {
		t.Fatalf("invalid IP must return empty lease key, got %q", got)
	}
	if got := p.LeaseKeyFor(5, "game", 0, netip.Addr{}); got != "" {
		t.Fatalf("empty subject must return empty lease key, got %q", got)
	}

	// CacheScope isolates by client, country, edge, and revision without leaking raw IP or token.
	s1 := p.CacheScope(5, "a.game.test.", 1, 0, ip4, 10, "DE")
	s2 := p.CacheScope(5, "a.game.test", 1, 0, netip.MustParseAddr("198.51.100.43"), 10, "DE")
	s3 := p.CacheScope(5, "a.game.test", 1, 0, ip4, 10, "TR")
	s4 := p.CacheScope(5, "a.game.test", 1, 0, ip4, 11, "DE")
	if s1 == "" || s1 == s2 || s1 == s3 || s1 == s4 {
		t.Fatalf("cache scopes did not isolate selections: s1=%q s2=%q s3=%q s4=%q", s1, s2, s3, s4)
	}
	if strings.Contains(s1, "198.51.100.42") {
		t.Fatalf("raw client IP leaked into cache scope: %q", s1)
	}
	p2 := p
	p2.OutboundRevision = "out-2"
	if p2.CacheScope(5, "a.game.test", 1, 0, ip4, 10, "DE") == s1 {
		t.Fatal("outbound revision change must change cache scope")
	}
}

func TestLeaseBookHardeningAndCountryValidation(t *testing.T) {
	now := time.Date(2026, 12, 15, 13, 0, 0, 0, time.UTC)
	seed := []byte("0123456789abcdef0123456789abcdef")
	p := Policy{
		Seed:             seed,
		OutboundRevision: "rev-1",
		Exits: map[int64]Exit{
			1: {Country: "DE", Revision: "rev-1", Expires: now.Add(time.Hour)},
			2: {Country: "ZZ", Revision: "rev-1", Expires: now.Add(time.Hour)},
			3: {Country: "de", Revision: "rev-1", Expires: now.Add(time.Hour)},
			4: {Country: "??", Revision: "rev-1", Expires: now.Add(time.Hour)},
			5: {Country: "TR", Revision: "rev-old", Expires: now.Add(time.Hour)},
		},
	}

	if !p.Verified(p.Exits[1], now) {
		t.Fatal("expected valid DE exit to be verified")
	}
	for _, id := range []int64{2, 3, 4, 5} {
		if p.Verified(p.Exits[id], now) {
			t.Fatalf("expected exit %d (%+v) to fail verification", id, p.Exits[id])
		}
	}

	// LeaseBook rejects invalid keys/countries in Remember and isolates revisions map mutation.
	var book LeaseBook
	revs := map[int64]string{7: "rev-1", 8: "rev-8"}
	book.Configure(revs, nil, now)
	revs[7] = "mutated-externally"

	validKey := p.LeaseKey(7, "svc", netip.MustParseAddr("192.0.2.9"))
	validKey8 := p.LeaseKey(8, "svc", netip.MustParseAddr("192.0.2.9"))
	book.Remember(Lease{Group: 7, Key: "not-a-hex-key", Country: "DE", Revision: "rev-1", Expires: now.Add(time.Hour)})
	book.Remember(Lease{Group: 7, Key: validKey, Country: "ZZ", Revision: "rev-1", Expires: now.Add(time.Hour)})
	book.Remember(Lease{Group: 7, Key: validKey, Country: "DE", Revision: "rev-1", Expires: now.Add(time.Hour)})
	book.Remember(Lease{Group: 8, Key: validKey8, Country: "NL", Revision: "rev-8", Expires: now.Add(time.Hour)})

	if got := book.Lookup(validKey, "rev-1", now); got != "DE" {
		t.Fatalf("expected DE after external map mutation, got %q", got)
	}
	if got := book.Lookup("not-a-hex-key", "rev-1", now); got != "" {
		t.Fatalf("invalid lease key was stored: %q", got)
	}

	// Disabling group 7 invalidates ONLY group 7 leases while preserving group 8 leases.
	book.Configure(map[int64]string{8: "rev-8"}, nil, now)
	if got := book.Lookup(validKey, "rev-1", now); got != "" {
		t.Fatalf("disabled group 7 lease survived: %q", got)
	}
	if got := book.Lookup(validKey8, "rev-8", now); got != "NL" {
		t.Fatalf("unrelated group 8 lease was lost: %q", got)
	}
}

func TestB2CountryForAuthenticatedClientDeterminism(t *testing.T) {
	now := time.Date(2026, 12, 15, 13, 0, 0, 0, time.UTC)
	seed := []byte("0123456789abcdef0123456789abcdef")
	p := Policy{
		Seed:             seed,
		OutboundRevision: "rev-1",
		Exits: map[int64]Exit{
			1: {Country: "DE", Revision: "rev-1", Expires: now.Add(time.Hour)},
			2: {Country: "TR", Revision: "rev-1", Expires: now.Add(time.Hour)},
			3: {Country: "NL", Revision: "rev-1", Expires: now.Add(time.Hour)},
		},
	}
	// Same authenticated client ID from two completely different IPs picks the exact same country.
	c1 := p.CountryFor(5, "game", 101, netip.MustParseAddr("198.51.100.1"), now, nil)
	c2 := p.CountryFor(5, "game", 101, netip.MustParseAddr("203.0.113.250"), now, nil)
	if c1 == "" || c1 != c2 {
		t.Fatalf("authenticated client country diverged across IPs: %q vs %q", c1, c2)
	}
	// Distinct authenticated clients distribute across countries.
	seen := map[string]bool{}
	for id := int64(1); id <= 60; id++ {
		cc := p.CountryFor(5, "game", id, netip.MustParseAddr("198.51.100.1"), now, nil)
		if cc == "" {
			t.Fatalf("empty country for client %d", id)
		}
		seen[cc] = true
	}
	if len(seen) < 2 {
		t.Fatalf("expected distribution across countries, got %v", seen)
	}
}
