package panel

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/probe"
	"github.com/Sir-MmD/dns-ui/internal/store"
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
			name: "TCP 443 and 80 blocked in Iran with valid DNS observation",
			ir: probe.DomainProbeResult{
				Domain:   "blocked.example.com",
				DNSIPs:   []string{"93.184.216.34"},
				TCP443OK: false,
				TCP80OK:  false,
				ProbedAt: 1700000000000,
			},
			foreign: probe.DomainProbeResult{
				Domain:     "blocked.example.com",
				DNSIPs:     []string{"93.184.216.34"},
				TCP443OK:   true,
				TLSOK:      true,
				HTTPStatus: 200,
				ProbedAt:   1700000000000,
			},
			wantStatus: "filtered",
		},
		{
			name: "missing Iran observation",
			ir: probe.DomainProbeResult{
				Domain: "missing-ir.example.com",
			},
			foreign: probe.DomainProbeResult{
				Domain:     "missing-ir.example.com",
				TCP443OK:   true,
				TLSOK:      true,
				HTTPStatus: 200,
				ProbedAt:   1700000000000,
			},
			wantStatus: "inconclusive",
		},
		{
			name: "missing Foreign observation",
			ir: probe.DomainProbeResult{
				Domain:      "missing-foreign.example.com",
				DNSPoisoned: true,
				ProbedAt:    1700000000000,
			},
			foreign:    probe.DomainProbeResult{},
			wantStatus: "inconclusive",
		},
		{
			name: "cancelled Iran observation",
			ir: probe.DomainProbeResult{
				Domain:   "cancelled.example.com",
				Err:      "context canceled",
				ProbedAt: 1700000000000,
			},
			foreign: probe.DomainProbeResult{
				Domain:     "cancelled.example.com",
				TCP443OK:   true,
				TLSOK:      true,
				HTTPStatus: 200,
				ProbedAt:   1700000000000,
			},
			wantStatus: "inconclusive",
		},
		{
			name: "cancelled TLS handshake in Iran",
			ir: probe.DomainProbeResult{
				Domain:   "cancelled-tls.example.com",
				TCP443OK: true,
				TLSOK:    false,
				TLSErr:   "context canceled",
				ProbedAt: 1700000000000,
			},
			foreign: probe.DomainProbeResult{
				Domain:     "cancelled-tls.example.com",
				TCP443OK:   true,
				TLSOK:      true,
				HTTPStatus: 200,
				ProbedAt:   1700000000000,
			},
			wantStatus: "inconclusive",
		},
		{
			name: "Iran DNS error",
			ir: probe.DomainProbeResult{
				Domain:   "dnserr.example.com",
				DNSErr:   "i/o timeout",
				Err:      "i/o timeout",
				ProbedAt: 1700000000000,
			},
			foreign: probe.DomainProbeResult{
				Domain:     "dnserr.example.com",
				TCP443OK:   true,
				TLSOK:      true,
				HTTPStatus: 200,
				ProbedAt:   1700000000000,
			},
			wantStatus: "inconclusive",
		},
		{
			name: "TCP-only probe on Iran without TLS attempt",
			ir: probe.DomainProbeResult{
				Domain:   "tcponly.example.com",
				DNSIPs:   []string{"93.184.216.34"},
				TCP443OK: true,
				TLSOK:    false,
				ProbedAt: 1700000000000,
			},
			foreign: probe.DomainProbeResult{
				Domain:     "tcponly.example.com",
				TCP443OK:   true,
				TLSOK:      true,
				HTTPStatus: 200,
				ProbedAt:   1700000000000,
			},
			wantStatus: "inconclusive",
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
			name: "WAF challenge with geo flag set still inconclusive",
			ir: probe.DomainProbeResult{
				Domain:     "cf-geo.example.com",
				TCP443OK:   true,
				TLSOK:      true,
				HTTPStatus: 403,
				Challenge:  true,
				GeoBlocked: true,
				GeoHint:    "error 1009",
			},
			foreign: probe.DomainProbeResult{
				Domain:     "cf-geo.example.com",
				TCP443OK:   true,
				TLSOK:      true,
				HTTPStatus: 200,
			},
			wantStatus: "inconclusive",
		},
		{
			name: "WAF challenge on Foreign vantage",
			ir: probe.DomainProbeResult{
				Domain:     "cf-foreign.example.com",
				TCP443OK:   true,
				TLSOK:      true,
				HTTPStatus: 403,
				GeoBlocked: true,
				GeoHint:    "unsupported_country",
			},
			foreign: probe.DomainProbeResult{
				Domain:     "cf-foreign.example.com",
				TCP443OK:   true,
				TLSOK:      true,
				HTTPStatus: 403,
				Challenge:  true,
			},
			wantStatus: "inconclusive",
		},
		{
			name: "plain 403 in Iran without clear geo evidence vs 200 Foreign",
			ir: probe.DomainProbeResult{
				Domain:     "waf-403.example.com",
				TCP443OK:   true,
				TLSOK:      true,
				HTTPStatus: 403,
			},
			foreign: probe.DomainProbeResult{
				Domain:     "waf-403.example.com",
				TCP443OK:   true,
				TLSOK:      true,
				HTTPStatus: 200,
			},
			wantStatus: "inconclusive",
		},
		{
			name: "legacy generic access denied 403 in Iran vs 200 Foreign",
			ir: probe.DomainProbeResult{
				Domain:     "legacy-denied.example.com",
				TCP443OK:   true,
				TLSOK:      true,
				HTTPStatus: 403,
				GeoBlocked: true,
				GeoHint:    "access denied",
			},
			foreign: probe.DomainProbeResult{
				Domain:     "legacy-denied.example.com",
				TCP443OK:   true,
				TLSOK:      true,
				HTTPStatus: 200,
			},
			wantStatus: "inconclusive",
		},
		{
			name: "geo-blocked on both vantages",
			ir: probe.DomainProbeResult{
				Domain:     "both-geo.example.com",
				TCP443OK:   true,
				TLSOK:      true,
				HTTPStatus: 451,
				GeoBlocked: true,
				GeoHint:    "http 451",
			},
			foreign: probe.DomainProbeResult{
				Domain:     "both-geo.example.com",
				TCP443OK:   true,
				TLSOK:      true,
				HTTPStatus: 451,
				GeoBlocked: true,
				GeoHint:    "http 451",
			},
			wantStatus: "inconclusive",
		},
		{
			name: "failed TCP alone on both sides is inconclusive",
			ir: probe.DomainProbeResult{
				Domain:   "game-udp.example.com",
				DNSIPs:   []string{"93.184.216.34"},
				TCP443OK: false,
				TCP80OK:  false,
				ProbedAt: 1700000000000,
			},
			foreign: probe.DomainProbeResult{
				Domain:   "game-udp.example.com",
				DNSIPs:   []string{"93.184.216.34"},
				TCP443OK: false,
				TCP80OK:  false,
				ProbedAt: 1700000000000,
			},
			wantStatus: "inconclusive",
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

func seedDiscoveryTestNodes(t *testing.T, db *store.DB, irCC, foreignCC string) (*store.Node, *store.Node) {
	t.Helper()
	irNode := &store.Node{
		Name:    "ir-vantage",
		Local:   true,
		Enabled: true,
		Joined:  true,
		Addr:    "198.51.100.10",
		L7:      true,
		DNS:     true,
	}
	foreignNode := &store.Node{
		Name:    "foreign-vantage",
		Local:   false,
		Enabled: true,
		Joined:  true,
		Addr:    "203.0.113.20",
		L7:      true,
	}
	if err := db.SaveNode(irNode); err != nil {
		t.Fatalf("SaveNode ir: %v", err)
	}
	if err := db.SaveNode(foreignNode); err != nil {
		t.Fatalf("SaveNode foreign: %v", err)
	}
	if err := db.SetNodeInfo(irNode.ID, store.NodeInfo{CC: irCC}); err != nil {
		t.Fatalf("SetNodeInfo ir: %v", err)
	}
	if err := db.SetNodeInfo(foreignNode.ID, store.NodeInfo{CC: foreignCC}); err != nil {
		t.Fatalf("SetNodeInfo foreign: %v", err)
	}
	return irNode, foreignNode
}

func TestProbeDomainDualVantageLiveOutputAndGeography(t *testing.T) {
	t.Run("clear_geography_preserves_raw_facts_and_metadata", func(t *testing.T) {
		db := store.OpenTestDB(t)
		irNode, foreignNode := seedDiscoveryTestNodes(t, db, "IR", "DE")
		p := &Panel{DB: db}
		rt := discoveryStateFor(p)
		rt.probeFn = func(_ context.Context, n *store.Node, domain string) (probe.DomainProbeResult, error) {
			if n.ID == irNode.ID {
				return probe.DomainProbeResult{
					Domain:      domain,
					DNSIPs:      []string{"10.10.34.35"},
					DNSPoisoned: true,
					LatencyMS:   18,
					ProbedAt:    time.Now().UnixMilli(),
				}, nil
			}
			return probe.DomainProbeResult{
				Domain:     domain,
				DNSIPs:     []string{"93.184.216.34"},
				TCP443OK:   true,
				TLSOK:      true,
				HTTPStatus: 200,
				LatencyMS:  42,
				ProbedAt:   time.Now().UnixMilli(),
			}, nil
		}

		res, err := p.ProbeDomainDualVantage(context.Background(), "blocked.example.com", false)
		if err != nil {
			t.Fatalf("ProbeDomainDualVantage: %v", err)
		}
		if res.Status != "filtered" || res.Confidence != "high" {
			t.Fatalf("got status=%q confidence=%q, want filtered/high", res.Status, res.Confidence)
		}
		if res.CheckedAt <= 0 {
			t.Fatalf("expected CheckedAt > 0, got %d", res.CheckedAt)
		}
		if !res.Coverage.GeographyClear || res.Coverage.Partial || res.Coverage.Cancelled {
			t.Fatalf("unexpected coverage: %+v", res.Coverage)
		}
		if res.Coverage.IRCountry != "IR" || res.Coverage.ForeignCountry != "DE" || !res.Coverage.IRCompleted || !res.Coverage.ForeignCompleted {
			t.Fatalf("unexpected coverage details: %+v", res.Coverage)
		}
		if res.IRNodeID != irNode.ID || res.ForeignNodeID != foreignNode.ID {
			t.Fatalf("unexpected node IDs: ir=%d foreign=%d", res.IRNodeID, res.ForeignNodeID)
		}
		if !res.IRResult.DNSPoisoned || res.ForeignResult.HTTPStatus != 200 {
			t.Fatalf("raw facts were not preserved: ir=%+v foreign=%+v", res.IRResult, res.ForeignResult)
		}
		if !strings.Contains(strings.ToLower(res.Recommendation), "exact domain") {
			t.Fatalf("expected conservative exact-domain recommendation, got %q", res.Recommendation)
		}

		// Verify JSON serialization contains confidence, coverage, checked_at, recommendation, and raw facts.
		raw, err := json.Marshal(res)
		if err != nil {
			t.Fatalf("json.Marshal: %v", err)
		}
		var payload map[string]any
		if err := json.Unmarshal(raw, &payload); err != nil {
			t.Fatalf("json.Unmarshal: %v", err)
		}
		for _, field := range []string{"status", "reason", "confidence", "coverage", "recommendation", "checked_at", "ir_result", "foreign_result"} {
			if _, ok := payload[field]; !ok {
				t.Fatalf("missing JSON field %q in %s", field, string(raw))
			}
		}
	})

	t.Run("unclear_vantage_geography_is_inconclusive_with_raw_facts", func(t *testing.T) {
		for _, tc := range []struct {
			name      string
			irCC      string
			foreignCC string
		}{
			{"unknown_ir_country", "", "DE"},
			{"non_ir_local_vantage", "NL", "DE"},
			{"unknown_foreign_country", "IR", ""},
		} {
			t.Run(tc.name, func(t *testing.T) {
				db := store.OpenTestDB(t)
				irNode, _ := seedDiscoveryTestNodes(t, db, tc.irCC, tc.foreignCC)
				p := &Panel{DB: db}
				rt := discoveryStateFor(p)
				rt.probeFn = func(_ context.Context, n *store.Node, domain string) (probe.DomainProbeResult, error) {
					if n.ID == irNode.ID {
						return probe.DomainProbeResult{
							Domain:      domain,
							DNSIPs:      []string{"10.10.34.35"},
							DNSPoisoned: true,
							ProbedAt:    time.Now().UnixMilli(),
						}, nil
					}
					return probe.DomainProbeResult{
						Domain:     domain,
						DNSIPs:     []string{"93.184.216.34"},
						TCP443OK:   true,
						TLSOK:      true,
						HTTPStatus: 200,
						ProbedAt:   time.Now().UnixMilli(),
					}, nil
				}

				res, err := p.ProbeDomainDualVantage(context.Background(), "geo-unclear.example.com", false)
				if err != nil {
					t.Fatalf("ProbeDomainDualVantage: %v", err)
				}
				if res.Status != "inconclusive" || res.Confidence != "low" {
					t.Fatalf("got status=%q confidence=%q, want inconclusive/low (reason=%q)", res.Status, res.Confidence, res.Reason)
				}
				if res.Coverage.GeographyClear || !res.Coverage.Partial {
					t.Fatalf("expected GeographyClear=false Partial=true, got %+v", res.Coverage)
				}
				if !res.IRResult.DNSPoisoned || res.ForeignResult.HTTPStatus != 200 {
					t.Fatalf("raw facts must be preserved on unclear geography: ir=%+v foreign=%+v", res.IRResult, res.ForeignResult)
				}
				if res.CheckedAt <= 0 {
					t.Fatalf("expected CheckedAt > 0")
				}
				if !strings.Contains(strings.ToLower(res.Recommendation), "no routing change") {
					t.Fatalf("expected conservative recommendation, got %q", res.Recommendation)
				}
			})
		}
	})

	t.Run("cancelled_live_probe_returns_inconclusive", func(t *testing.T) {
		db := store.OpenTestDB(t)
		seedDiscoveryTestNodes(t, db, "IR", "DE")
		p := &Panel{DB: db}
		rt := discoveryStateFor(p)
		rt.probeFn = func(ctx context.Context, _ *store.Node, domain string) (probe.DomainProbeResult, error) {
			return probe.DomainProbeResult{Domain: domain, Err: ctx.Err().Error()}, ctx.Err()
		}

		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		res, err := p.ProbeDomainDualVantage(ctx, "cancel.example.com", false)
		if err != nil {
			t.Fatalf("live cancelled ProbeDomainDualVantage(save=false) returned error: %v", err)
		}
		if res.Status != "inconclusive" || res.Confidence != "low" {
			t.Fatalf("got status=%q confidence=%q, want inconclusive/low", res.Status, res.Confidence)
		}
		if !res.Coverage.Cancelled || !res.Coverage.Partial {
			t.Fatalf("expected Cancelled=true Partial=true, got %+v", res.Coverage)
		}
		if !strings.Contains(res.IRResult.Err, context.Canceled.Error()) {
			t.Fatalf("expected raw cancelled error preserved, got %+v", res.IRResult)
		}
		if res.CheckedAt <= 0 {
			t.Fatalf("expected CheckedAt > 0")
		}
	})

	t.Run("select_vantage_prefers_known_non_ir_country_over_unknown", func(t *testing.T) {
		db := store.OpenTestDB(t)
		irNode := &store.Node{Name: "ir-local", Local: true, Enabled: true, Joined: true, Addr: "198.51.100.1", L7: true}
		unknownNode := &store.Node{Name: "unknown-remote", Enabled: true, Joined: true, Addr: "203.0.113.10", L7: true}
		deNode := &store.Node{Name: "de-remote", Enabled: true, Joined: true, Addr: "203.0.113.11", L7: true}
		for _, n := range []*store.Node{irNode, unknownNode, deNode} {
			if err := db.SaveNode(n); err != nil {
				t.Fatalf("SaveNode %s: %v", n.Name, err)
			}
		}
		_ = db.SetNodeInfo(irNode.ID, store.NodeInfo{CC: "IR"})
		_ = db.SetNodeInfo(deNode.ID, store.NodeInfo{CC: "DE"})

		p := &Panel{DB: db}
		gotIR, gotForeign, err := p.selectVantageNodes(defaultDiscoverySettings())
		if err != nil {
			t.Fatalf("selectVantageNodes: %v", err)
		}
		if gotIR.ID != irNode.ID || gotForeign.ID != deNode.ID {
			t.Fatalf("selected (ir=%d, foreign=%d), want (ir=%d, foreign=%d)", gotIR.ID, gotForeign.ID, irNode.ID, deNode.ID)
		}
	})

	t.Run("configured_same_vantage_node_is_inconclusive", func(t *testing.T) {
		db := store.OpenTestDB(t)
		irNode, _ := seedDiscoveryTestNodes(t, db, "IR", "DE")
		if err := db.PutJSON(discoverySettingsKey, DiscoverySettings{
			IRNodeID:      irNode.ID,
			ForeignNodeID: irNode.ID,
		}); err != nil {
			t.Fatalf("PutJSON: %v", err)
		}
		p := &Panel{DB: db}
		rt := discoveryStateFor(p)
		rt.probeFn = func(_ context.Context, _ *store.Node, domain string) (probe.DomainProbeResult, error) {
			return probe.DomainProbeResult{
				Domain:     domain,
				DNSIPs:     []string{"93.184.216.34"},
				TCP443OK:   true,
				TLSOK:      true,
				HTTPStatus: 200,
				ProbedAt:   time.Now().UnixMilli(),
			}, nil
		}

		res, err := p.ProbeDomainDualVantage(context.Background(), "same-node.example.com", false)
		if err != nil {
			t.Fatalf("ProbeDomainDualVantage: %v", err)
		}
		if res.Status != "inconclusive" || res.Confidence != "low" || res.Coverage.GeographyClear {
			t.Fatalf("expected inconclusive/low with GeographyClear=false, got status=%q conf=%q cov=%+v", res.Status, res.Confidence, res.Coverage)
		}
		if res.IRResult.HTTPStatus != 200 || res.ForeignResult.HTTPStatus != 200 {
			t.Fatalf("raw facts must be preserved: ir=%+v foreign=%+v", res.IRResult, res.ForeignResult)
		}
	})

	t.Run("manual_save_does_not_undo_concurrent_ignore", func(t *testing.T) {
		db := store.OpenTestDB(t)
		ctx := context.Background()
		irNode, _ := seedDiscoveryTestNodes(t, db, "IR", "DE")
		p := &Panel{DB: db}
		started := make(chan struct{})
		release := make(chan struct{})
		var once sync.Once

		rt := discoveryStateFor(p)
		rt.probeFn = func(_ context.Context, n *store.Node, domain string) (probe.DomainProbeResult, error) {
			once.Do(func() { close(started) })
			<-release
			if n.ID == irNode.ID {
				return probe.DomainProbeResult{
					Domain:      domain,
					DNSIPs:      []string{"10.10.34.35"},
					DNSPoisoned: true,
					ProbedAt:    time.Now().UnixMilli(),
				}, nil
			}
			return probe.DomainProbeResult{
				Domain:     domain,
				DNSIPs:     []string{"93.184.216.34"},
				TCP443OK:   true,
				TLSOK:      true,
				HTTPStatus: 200,
				ProbedAt:   time.Now().UnixMilli(),
			}, nil
		}

		type resErr struct {
			res DualVantageProbeResult
			err error
		}
		done := make(chan resErr, 1)
		go func() {
			r, e := p.ProbeDomainDualVantage(ctx, "manual-race.example.com", true)
			done <- resErr{r, e}
		}()

		<-started
		if _, err := p.ReviewDiscoveredDomain(ctx, "operator", DiscoveryReviewRequest{
			Domain: "manual-race.example.com",
			Action: "ignore",
		}); err != nil {
			t.Fatalf("ReviewDiscoveredDomain ignore: %v", err)
		}
		close(release)

		out := <-done
		if out.err != nil {
			t.Fatalf("ProbeDomainDualVantage(save=true) error: %v", out.err)
		}
		if out.res.Status != "filtered" || out.res.Confidence != "high" || out.res.CheckedAt <= 0 {
			t.Fatalf("live probe output should still return fresh facts: %+v", out.res)
		}
		got, err := db.GetDomainProbe(ctx, "manual-race.example.com")
		if err != nil || got == nil {
			t.Fatalf("GetDomainProbe: (%+v, %v)", got, err)
		}
		if got.State != "ignored" {
			t.Fatalf("manual save undid concurrent ignore: %+v", got)
		}
	})
}

func TestDiscoverySweepUsableDNSIgnoredAndConcurrentIgnore(t *testing.T) {
	db := store.OpenTestDB(t)
	ctx := context.Background()
	irNode, _ := seedDiscoveryTestNodes(t, db, "IR", "DE")

	now := time.Now().UTC()
	var dnsID int64 = 100
	insertDNS := func(domain string, qtype, layer, rcode int, answer string, count int) {
		t.Helper()
		for i := 0; i < count; i++ {
			dnsID++
			if _, err := db.Pool.Exec(ctx,
				`INSERT INTO dns_logs (id, ts, client, domain, qtype, group_id, node_id, layer, rcode, answer)
				 VALUES ($1, $2, '192.0.2.50', $3, $4, 0, $5, $6, $7, $8)`,
				dnsID, now.Add(-30*time.Minute), domain, qtype, irNode.ID, layer, rcode, answer,
			); err != nil {
				t.Fatalf("insert dns_logs %s: %v", domain, err)
			}
		}
	}

	// Usable DNS candidates:
	insertDNS("filtered-usable.example.com", 1, 0, 0, "10.10.34.35", 6)
	insertDNS("concurrent-ignore.example.com", 1, 0, 0, "93.184.216.34", 7)
	insertDNS("already-ignored.example.com", 1, 0, 0, "93.184.216.34", 8)

	// Non-usable DNS noise (must never be discovered/probed):
	insertDNS("aaaa-empty-l7.example.com", 28, 1, 0, "", 10)
	insertDNS("https-query.example.com", 65, 0, 0, "", 10)
	insertDNS("cname-only.example.com", 1, 0, 0, "alias.cdn.example.net", 10)

	// Pre-ignore already-ignored.example.com.
	if err := db.IgnoreDomainProbe(ctx, "already-ignored.example.com", "example.com"); err != nil {
		t.Fatalf("IgnoreDomainProbe: %v", err)
	}

	p := &Panel{DB: db}
	if err := db.PutJSON(discoverySettingsKey, DiscoverySettings{
		Enabled:       true,
		IntervalHours: 6,
		MinHits:       5,
		MaxPerHour:    20,
		Concurrency:   2,
	}); err != nil {
		t.Fatalf("PutJSON settings: %v", err)
	}

	var (
		probedMu      sync.Mutex
		probedDomains = make(map[string]int)
		inflightStart = make(chan struct{})
		inflightOnce  sync.Once
		releaseProbe  = make(chan struct{})
	)
	rt := discoveryStateFor(p)
	rt.probeFn = func(_ context.Context, n *store.Node, domain string) (probe.DomainProbeResult, error) {
		if n.ID == irNode.ID {
			probedMu.Lock()
			probedDomains[domain]++
			probedMu.Unlock()
		}
		if domain == "concurrent-ignore.example.com" {
			inflightOnce.Do(func() { close(inflightStart) })
			<-releaseProbe
		}
		if n.ID == irNode.ID {
			return probe.DomainProbeResult{
				Domain:      domain,
				DNSIPs:      []string{"10.10.34.35"},
				DNSPoisoned: true,
				ProbedAt:    now.UnixMilli(),
			}, nil
		}
		return probe.DomainProbeResult{
			Domain:     domain,
			DNSIPs:     []string{"93.184.216.34"},
			TCP443OK:   true,
			TLSOK:      true,
			HTTPStatus: 200,
			ProbedAt:   now.UnixMilli(),
		}, nil
	}

	type sweepOut struct {
		probed  int
		flagged int
		err     error
	}
	done := make(chan sweepOut, 1)
	go func() {
		pr, fl, err := p.RunDiscoverySweep(ctx, true)
		done <- sweepOut{probed: pr, flagged: fl, err: err}
	}()

	// Wait until concurrent-ignore.example.com is actively in-flight, then ignore it concurrently.
	select {
	case <-inflightStart:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for concurrent-ignore.example.com probe to start")
	}
	if _, err := p.ReviewDiscoveredDomain(ctx, "operator", DiscoveryReviewRequest{
		Domain: "concurrent-ignore.example.com",
		Action: "ignore",
	}); err != nil {
		t.Fatalf("ReviewDiscoveredDomain ignore: %v", err)
	}
	close(releaseProbe)

	var out sweepOut
	select {
	case out = <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for RunDiscoverySweep")
	}
	if out.err != nil {
		t.Fatalf("RunDiscoverySweep error: %v", out.err)
	}

	// Only filtered-usable.example.com should be persisted & flagged; concurrent-ignore must NOT be flagged.
	if out.probed != 1 || out.flagged != 1 {
		t.Fatalf("RunDiscoverySweep = (probed=%d, flagged=%d), want (1, 1)", out.probed, out.flagged)
	}

	// Verify non-usable and pre-ignored domains were never probed.
	probedMu.Lock()
	for _, skipped := range []string{
		"already-ignored.example.com",
		"aaaa-empty-l7.example.com",
		"https-query.example.com",
		"cname-only.example.com",
	} {
		if probedDomains[skipped] != 0 {
			t.Errorf("expected %q to be skipped, but it was probed %d time(s)", skipped, probedDomains[skipped])
		}
	}
	probedMu.Unlock()

	// Verify concurrent ignore was NOT undone by the finishing probe.
	gotIgnored, err := db.GetDomainProbe(ctx, "concurrent-ignore.example.com")
	if err != nil || gotIgnored == nil {
		t.Fatalf("GetDomainProbe concurrent-ignore: (%+v, %v)", gotIgnored, err)
	}
	if gotIgnored.State != "ignored" {
		t.Fatalf("concurrent-ignore state = %q, want ignored", gotIgnored.State)
	}
	if gotIgnored.Status != "inconclusive" {
		t.Fatalf("concurrent-ignore row was overwritten by in-flight probe: %+v", gotIgnored)
	}

	// Verify usable candidate was persisted as filtered/pending.
	gotFiltered, err := db.GetDomainProbe(ctx, "filtered-usable.example.com")
	if err != nil || gotFiltered == nil {
		t.Fatalf("GetDomainProbe filtered-usable: (%+v, %v)", gotFiltered, err)
	}
	if gotFiltered.Status != "filtered" || gotFiltered.State != "pending" {
		t.Fatalf("unexpected filtered-usable probe: %+v", gotFiltered)
	}
}

func TestDiscoverySweepScopedExclusions(t *testing.T) {
	db := store.OpenTestDB(t)
	ctx := t.Context()
	n, _ := seedDiscoveryTestNodes(t, db, "IR", "DE")
	p := &Panel{DB: db}
	g1 := &store.Group{Name: "first", Enabled: true, Layer: "L7", NodeID: n.ID, ExcludeDomains: []string{"*.skip.example.com", "shared.example.com"}}
	g2 := &store.Group{Name: "second", Enabled: true, Layer: "L7", NodeID: n.ID}
	for _, g := range []*store.Group{g1, g2} {
		if err := db.SaveGroup(g); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.PutJSON("dns", map[string]any{"global_bypass_domains": []string{"*.global.example.com"}}); err != nil {
		t.Fatal(err)
	}
	_, err := db.Pool.Exec(ctx, `INSERT INTO dns_logs(id,ts,client,domain,qtype,group_id,node_id,layer,answer)
		SELECT row_number() OVER (), now() - interval '1 hour', '192.0.2.1', domain, 1, gid, $3, 1, '198.51.100.1'
		FROM (VALUES ('a.skip.example.com', $1::bigint), ('shared.example.com', $1::bigint),
			('shared.example.com', $2::bigint), ('b.global.example.com', $2::bigint)) d(domain,gid)
		CROSS JOIN generate_series(1,2)`, g1.ID, g2.ID, n.ID)
	if err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	discoveryStateFor(p).probeFn = func(_ context.Context, _ *store.Node, domain string) (probe.DomainProbeResult, error) {
		calls.Add(1)
		if domain != "shared.example.com" {
			t.Errorf("unexpected probe %q", domain)
		}
		return probe.DomainProbeResult{Domain: domain, ProbedAt: time.Now().UnixMilli(), TCP443OK: true, TLSOK: true, HTTPStatus: 200}, nil
	}
	count, flagged, err := p.RunDiscoverySweep(ctx, true)
	if err != nil || count != 1 || flagged != 0 || calls.Load() != 2 {
		t.Fatalf("sweep = (%d,%d,%v), calls=%d, want one dual-vantage probe", count, flagged, err, calls.Load())
	}
}

func TestDiscoveryStaleObservationAndCancellation(t *testing.T) {
	db := store.OpenTestDB(t)
	ir, _ := seedDiscoveryTestNodes(t, db, "IR", "DE")
	p := &Panel{DB: db}
	discoveryStateFor(p).probeFn = func(_ context.Context, n *store.Node, domain string) (probe.DomainProbeResult, error) {
		if n.ID == ir.ID {
			return probe.DomainProbeResult{Domain: domain, ProbedAt: time.Now().Add(-time.Hour).UnixMilli(), DNSPoisoned: true}, nil
		}
		return probe.DomainProbeResult{Domain: domain, ProbedAt: time.Now().UnixMilli(), TCP443OK: true, TLSOK: true, HTTPStatus: 200}, nil
	}
	result, err := p.ProbeDomainDualVantage(t.Context(), "stale.example.com", false)
	if err != nil || !result.Coverage.Partial || result.Status != "inconclusive" || result.Coverage.IRCompleted {
		t.Fatalf("stale observation was not rejected: %+v err=%v", result, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, _, err := p.RunDiscoverySweep(ctx, true); err != context.Canceled {
		t.Fatalf("canceled sweep: %v", err)
	}
}

func TestDiscoveryScheduledBackoff(t *testing.T) {
	now := time.Unix(1700000000, 0)
	var rt discoveryRuntime
	rt.running.Store(true)
	if rt.reserveScheduledAttempt(now) {
		t.Fatal("scheduled while sweep in progress")
	}
	rt.running.Store(false)
	if !rt.reserveScheduledAttempt(now) || rt.reserveScheduledAttempt(now.Add(time.Minute)) || !rt.reserveScheduledAttempt(now.Add(5*time.Minute)) {
		t.Fatal("failed attempts must wait five minutes")
	}
	db := store.OpenTestDB(t)
	p := &Panel{DB: db}
	if err := db.PutJSON(discoverySettingsKey, DiscoverySettings{Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := p.RunDiscoverySweep(t.Context(), false); err == nil {
		t.Fatal("missing nodes must fail the sweep")
	}
	if p.loadDiscoverySettings().LastRun != 0 {
		t.Fatal("failed sweep recorded as successful")
	}
}

func TestDiscoverySweepPreservesConcurrentSettings(t *testing.T) {
	db := store.OpenTestDB(t)
	p := &Panel{DB: db}
	ir, _ := seedDiscoveryTestNodes(t, db, "IR", "DE")
	if err := db.PutJSON(discoverySettingsKey, DiscoverySettings{Enabled: true, MinHits: 2}); err != nil {
		t.Fatal(err)
	}
	_, err := db.Pool.Exec(t.Context(), `INSERT INTO dns_logs(id,ts,client,domain,qtype,layer,answer)
		SELECT n, now() - interval '1 hour', '192.0.2.1', 'sample.example.com', 1, 0, '198.51.100.1'
		FROM generate_series(1,2) n`)
	if err != nil {
		t.Fatal(err)
	}
	discoveryStateFor(p).probeFn = func(_ context.Context, n *store.Node, domain string) (probe.DomainProbeResult, error) {
		if n.ID == ir.ID {
			if err := db.PutJSON(discoverySettingsKey, DiscoverySettings{Enabled: false, MinHits: 25}); err != nil {
				return probe.DomainProbeResult{}, err
			}
		}
		return probe.DomainProbeResult{Domain: domain, ProbedAt: time.Now().UnixMilli(), TCP443OK: true, TLSOK: true, HTTPStatus: 200}, nil
	}
	if _, _, err := p.RunDiscoverySweep(t.Context(), false); !errors.Is(err, store.ErrSettingConflict) {
		t.Fatalf("settings race: %v", err)
	}
	if got := p.loadDiscoverySettings(); got.Enabled || got.MinHits != 25 || got.LastRun != 0 {
		t.Fatalf("stale settings overwrote edit: %+v", got)
	}
}
