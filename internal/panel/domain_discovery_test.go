package panel

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/probe"
)

func TestClassifyDualVantage(t *testing.T) {
	tests := []struct {
		name       string
		ir         probe.DomainProbeResult
		foreign    probe.DomainProbeResult
		wantStatus string
	}{
		{
			name: "poisoned DNS in Iran",
			ir: probe.DomainProbeResult{
				Domain:      "youtube.com",
				DNSPoisoned: true,
				TCP443OK:    false,
				TCP80OK:     false,
			},
			foreign: probe.DomainProbeResult{
				Domain:     "youtube.com",
				TCP443OK:   true,
				TLSOK:      true,
				HTTPStatus: 200,
			},
			wantStatus: "filtered",
		},
		{
			name: "TLS reset in Iran",
			ir: probe.DomainProbeResult{
				Domain:   "twitter.com",
				TCP443OK: true,
				TLSOK:    false,
				TLSErr:   "connection reset by peer",
			},
			foreign: probe.DomainProbeResult{
				Domain:     "twitter.com",
				TCP443OK:   true,
				TLSOK:      true,
				HTTPStatus: 200,
			},
			wantStatus: "filtered",
		},
		{
			name: "TCP 443 and 80 blocked in Iran",
			ir: probe.DomainProbeResult{
				Domain:   "blocked.example.com",
				TCP443OK: false,
				TCP80OK:  false,
			},
			foreign: probe.DomainProbeResult{
				Domain:     "blocked.example.com",
				TCP443OK:   true,
				TLSOK:      true,
				HTTPStatus: 200,
			},
			wantStatus: "filtered",
		},
		{
			name: "geo-block 403 in Iran vs 200 Foreign",
			ir: probe.DomainProbeResult{
				Domain:     "chatgpt.com",
				TCP443OK:   true,
				TLSOK:      true,
				HTTPStatus: 403,
				GeoBlocked: true,
				GeoHint:    "unsupported_country",
			},
			foreign: probe.DomainProbeResult{
				Domain:     "chatgpt.com",
				TCP443OK:   true,
				TLSOK:      true,
				HTTPStatus: 200,
			},
			wantStatus: "sanctioned",
		},
		{
			name: "HTTP 451 in Iran vs 200 Foreign",
			ir: probe.DomainProbeResult{
				Domain:     "sanctioned.example.com",
				TCP443OK:   true,
				TLSOK:      true,
				HTTPStatus: 451,
			},
			foreign: probe.DomainProbeResult{
				Domain:     "sanctioned.example.com",
				TCP443OK:   true,
				TLSOK:      true,
				HTTPStatus: 200,
			},
			wantStatus: "sanctioned",
		},
		{
			name: "matching 403 on both sides",
			ir: probe.DomainProbeResult{
				Domain:     "api.private.example.com",
				TCP443OK:   true,
				TLSOK:      true,
				HTTPStatus: 403,
			},
			foreign: probe.DomainProbeResult{
				Domain:     "api.private.example.com",
				TCP443OK:   true,
				TLSOK:      true,
				HTTPStatus: 403,
			},
			wantStatus: "inconclusive",
		},
		{
			name: "matching 401 on both sides",
			ir: probe.DomainProbeResult{
				Domain:     "auth.api.example.com",
				TCP443OK:   true,
				TLSOK:      true,
				HTTPStatus: 401,
			},
			foreign: probe.DomainProbeResult{
				Domain:     "auth.api.example.com",
				TCP443OK:   true,
				TLSOK:      true,
				HTTPStatus: 401,
			},
			wantStatus: "inconclusive",
		},
		{
			name: "Cloudflare challenge on both sides",
			ir: probe.DomainProbeResult{
				Domain:     "cf.example.com",
				TCP443OK:   true,
				TLSOK:      true,
				HTTPStatus: 403,
				Challenge:  true,
			},
			foreign: probe.DomainProbeResult{
				Domain:     "cf.example.com",
				TCP443OK:   true,
				TLSOK:      true,
				HTTPStatus: 403,
				Challenge:  true,
			},
			wantStatus: "inconclusive",
		},
		{
			name: "Cloudflare challenge 403 in Iran vs 200 Foreign",
			ir: probe.DomainProbeResult{
				Domain:     "cf-ir.example.com",
				TCP443OK:   true,
				TLSOK:      true,
				HTTPStatus: 403,
				Challenge:  true,
			},
			foreign: probe.DomainProbeResult{
				Domain:     "cf-ir.example.com",
				TCP443OK:   true,
				TLSOK:      true,
				HTTPStatus: 200,
			},
			wantStatus: "inconclusive",
		},
		{
			name: "non-HTTP service on both sides",
			ir: probe.DomainProbeResult{
				Domain:   "game-udp.example.com",
				TCP443OK: false,
				TCP80OK:  false,
			},
			foreign: probe.DomainProbeResult{
				Domain:   "game-udp.example.com",
				TCP443OK: false,
				TCP80OK:  false,
			},
			wantStatus: "non_http",
		},
		{
			name: "healthy 200 on both sides",
			ir: probe.DomainProbeResult{
				Domain:     "example.com",
				TCP443OK:   true,
				TLSOK:      true,
				HTTPStatus: 200,
			},
			foreign: probe.DomainProbeResult{
				Domain:     "example.com",
				TCP443OK:   true,
				TLSOK:      true,
				HTTPStatus: 200,
			},
			wantStatus: "open",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			status, reason := ClassifyDualVantage(tc.ir, tc.foreign)
			if status != tc.wantStatus {
				t.Fatalf("ClassifyDualVantage() status = %q (reason: %q), want %q", status, reason, tc.wantStatus)
			}
			if reason == "" {
				t.Fatalf("ClassifyDualVantage() returned empty reason for status %q", status)
			}
		})
	}
}

func TestShouldSkipDiscoveryDomain(t *testing.T) {
	bypass := []string{
		"downloads.example.org",
		"*.cdn.example.net",
		"domain:steamcontent.com",
	}

	tests := []struct {
		domain string
		want   bool
	}{
		{"digikala.ir", true},
		{"sub.bank.ir", true},
		{"printer.local", true},
		{"dev.localhost", true},
		{"1.0.0.127.in-addr.arpa", true},
		{"router.lan", true},
		{"svc.internal", true},
		{"hidden.onion", true},
		{"192.168.1.1", true},
		{"localhost", true},
		{"", true},
		{"downloads.example.org", true},
		{"edge1.cdn.example.net", true},
		{"cache1.steamcontent.com", true},
		{"steamcontent.com", true},
		{"api.openai.com", false},
		{"netflix.com", false},
		{"example.org", false},
	}

	for _, tc := range tests {
		if got := ShouldSkipDiscoveryDomain(tc.domain, bypass); got != tc.want {
			t.Errorf("ShouldSkipDiscoveryDomain(%q) = %v, want %v", tc.domain, got, tc.want)
		}
	}
}

func TestDiscoveryRateLimiterCap(t *testing.T) {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	lim := &discoveryRateLimiter{
		nowFn: func() time.Time { return now },
	}

	// Requesting a cap higher than 100 must still be capped at 100/hour.
	for i := 0; i < 100; i++ {
		if !lim.allow(500) {
			t.Fatalf("expected allow #%d to succeed", i+1)
		}
	}
	if lim.allow(500) {
		t.Fatal("expected 101st request within the same hour to be denied")
	}
	if rem := lim.remaining(500); rem != 0 {
		t.Fatalf("remaining = %d, want 0", rem)
	}

	// Advance past the 1-hour sliding window; budget should refill.
	now = now.Add(61 * time.Minute)
	if rem := lim.remaining(100); rem != 100 {
		t.Fatalf("remaining after window expiry = %d, want 100", rem)
	}
	if !lim.allow(100) {
		t.Fatal("expected allow after window expiry to succeed")
	}
}

func TestDiscoverySettingsConcurrencyAndRateCaps(t *testing.T) {
	s := (DiscoverySettings{
		IntervalHours: 99,
		MinHits:       5000,
		MaxPerHour:    500,
		Concurrency:   32,
		IRNodeID:      -5,
		ForeignNodeID: -2,
	}).normalized()

	if s.IntervalHours != 24 {
		t.Errorf("IntervalHours = %d, want 24", s.IntervalHours)
	}
	if s.MinHits != 1000 {
		t.Errorf("MinHits = %d, want 1000", s.MinHits)
	}
	if s.MaxPerHour != 100 {
		t.Errorf("MaxPerHour = %d, want 100", s.MaxPerHour)
	}
	if s.Concurrency != 4 {
		t.Errorf("Concurrency = %d, want 4", s.Concurrency)
	}
	if s.IRNodeID != 0 || s.ForeignNodeID != 0 {
		t.Errorf("negative node IDs should normalize to 0, got ir=%d foreign=%d", s.IRNodeID, s.ForeignNodeID)
	}

	// Verify bounded semaphore enforces concurrency <= 4.
	sem := make(chan struct{}, s.Concurrency)
	var cur, peak atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		sem <- struct{}{}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			n := cur.Add(1)
			for {
				p := peak.Load()
				if n <= p || peak.CompareAndSwap(p, n) {
					break
				}
			}
			time.Sleep(2 * time.Millisecond)
			cur.Add(-1)
		}()
	}
	wg.Wait()
	if peak.Load() > 4 {
		t.Fatalf("observed peak concurrency %d > 4", peak.Load())
	}
}
