package probe

import (
	"testing"
	"time"
)

func int64Ptr(v int64) *int64 { return &v }

func TestDualVantageClassifyAllStates(t *testing.T) {
	now := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)

	tests := []struct {
		name            string
		domain          string
		iran            *DomainProbeResult
		foreign         *DomainProbeResult
		wantClass       string
		wantReason      string
		wantBypass      bool
		wantIranLat     *int64
		wantForeignLat  *int64
		wantIranNode    *int64
		wantForeignNode *int64
	}{
		{
			name:   "open_https_both_vantages",
			domain: "CDN.Example.COM.",
			iran: &DomainProbeResult{
				Domain:     "cdn.example.com",
				DNSIPs:     []string{"93.184.216.34"},
				TCP443OK:   true,
				TLSOK:      true,
				HTTPStatus: 200,
				LatencyMS:  42,
				NodeID:     int64Ptr(10),
			},
			foreign: &DomainProbeResult{
				Domain:     "cdn.example.com",
				DNSIPs:     []string{"93.184.216.34"},
				TCP443OK:   true,
				TLSOK:      true,
				HTTPStatus: 200,
				LatencyMS:  18,
				NodeID:     int64Ptr(20),
			},
			wantClass:       DualVantageOpen,
			wantReason:      "reachable_both_vantages",
			wantBypass:      true,
			wantIranLat:     int64Ptr(42),
			wantForeignLat:  int64Ptr(18),
			wantIranNode:    int64Ptr(10),
			wantForeignNode: int64Ptr(20),
		},
		{
			name:   "open_http_80_redirect",
			domain: "dl.example.org",
			iran: &DomainProbeResult{
				Domain:     "dl.example.org",
				DNSIPs:     []string{"93.184.216.34"},
				TCP80OK:    true,
				HTTPStatus: 301,
				LatencyMS:  55,
			},
			foreign: &DomainProbeResult{
				Domain:     "dl.example.org",
				DNSIPs:     []string{"93.184.216.34"},
				TCP80OK:    true,
				HTTPStatus: 301,
				LatencyMS:  25,
			},
			wantClass:      DualVantageOpen,
			wantReason:     "reachable_both_vantages",
			wantBypass:     true,
			wantIranLat:    int64Ptr(55),
			wantForeignLat: int64Ptr(25),
		},
		{
			name:   "sanctioned_geo_blocked",
			domain: "api.openai.com",
			iran: &DomainProbeResult{
				Domain:     "api.openai.com",
				DNSIPs:     []string{"104.18.7.192"},
				TCP443OK:   true,
				TLSOK:      true,
				HTTPStatus: 403,
				GeoBlocked: true,
				GeoHint:    "unsupported_country",
				LatencyMS:  60,
			},
			foreign: &DomainProbeResult{
				Domain:     "api.openai.com",
				DNSIPs:     []string{"104.18.7.192"},
				TCP443OK:   true,
				TLSOK:      true,
				HTTPStatus: 200,
				LatencyMS:  22,
			},
			wantClass:  DualVantageSanctioned,
			wantReason: "iran_geo_blocked",
			wantBypass: false,
		},
		{
			name:   "sanctioned_challenge",
			domain: "app.example.com",
			iran: &DomainProbeResult{
				Domain:     "app.example.com",
				DNSIPs:     []string{"104.18.7.192"},
				TCP443OK:   true,
				TLSOK:      true,
				HTTPStatus: 403,
				Challenge:  true,
			},
			foreign: &DomainProbeResult{
				Domain:     "app.example.com",
				DNSIPs:     []string{"104.18.7.192"},
				TCP443OK:   true,
				TLSOK:      true,
				HTTPStatus: 200,
			},
			wantClass:  DualVantageSanctioned,
			wantReason: "iran_challenge",
			wantBypass: false,
		},
		{
			name:   "sanctioned_http_403",
			domain: "store.example.com",
			iran: &DomainProbeResult{
				Domain:     "store.example.com",
				DNSIPs:     []string{"93.184.216.34"},
				TCP443OK:   true,
				TLSOK:      true,
				HTTPStatus: 403,
			},
			foreign: &DomainProbeResult{
				Domain:     "store.example.com",
				DNSIPs:     []string{"93.184.216.34"},
				TCP443OK:   true,
				TLSOK:      true,
				HTTPStatus: 200,
			},
			wantClass:  DualVantageSanctioned,
			wantReason: "iran_http_403",
			wantBypass: false,
		},
		{
			name:   "sanctioned_http_451",
			domain: "media.example.com",
			iran: &DomainProbeResult{
				Domain:     "media.example.com",
				DNSIPs:     []string{"93.184.216.34"},
				TCP443OK:   true,
				TLSOK:      true,
				HTTPStatus: 451,
			},
			foreign: &DomainProbeResult{
				Domain:     "media.example.com",
				DNSIPs:     []string{"93.184.216.34"},
				TCP443OK:   true,
				TLSOK:      true,
				HTTPStatus: 302,
			},
			wantClass:  DualVantageSanctioned,
			wantReason: "iran_http_451",
			wantBypass: false,
		},
		{
			name:   "filtered_dns_poisoned",
			domain: "youtube.com",
			iran: &DomainProbeResult{
				Domain:      "youtube.com",
				DNSIPs:      []string{"10.10.34.35"},
				DNSPoisoned: true,
			},
			foreign: &DomainProbeResult{
				Domain:     "youtube.com",
				DNSIPs:     []string{"142.250.185.78"},
				TCP443OK:   true,
				TLSOK:      true,
				HTTPStatus: 200,
			},
			wantClass:  DualVantageFiltered,
			wantReason: "iran_dns_poisoned",
			wantBypass: false,
		},
		{
			name:   "filtered_dns_err",
			domain: "blocked-dns.example.com",
			iran: &DomainProbeResult{
				Domain: "blocked-dns.example.com",
				DNSErr: "lookup blocked-dns.example.com: i/o timeout",
				Err:    "lookup blocked-dns.example.com: i/o timeout",
			},
			foreign: &DomainProbeResult{
				Domain:   "blocked-dns.example.com",
				DNSIPs:   []string{"93.184.216.34"},
				TCP443OK: true,
				TLSOK:    true,
			},
			wantClass:  DualVantageFiltered,
			wantReason: "iran_dns_error",
			wantBypass: false,
		},
		{
			name:   "filtered_tcp_blocked_in_iran",
			domain: "tcp-blocked.example.com",
			iran: &DomainProbeResult{
				Domain:   "tcp-blocked.example.com",
				DNSIPs:   []string{"93.184.216.34"},
				TCP443OK: false,
				TCP80OK:  false,
			},
			foreign: &DomainProbeResult{
				Domain:     "tcp-blocked.example.com",
				DNSIPs:     []string{"93.184.216.34"},
				TCP443OK:   true,
				TLSOK:      true,
				HTTPStatus: 200,
			},
			wantClass:  DualVantageFiltered,
			wantReason: "iran_tcp_443_80_unreachable",
			wantBypass: false,
		},
		{
			name:   "filtered_tls_sni_reset",
			domain: "sni-reset.example.com",
			iran: &DomainProbeResult{
				Domain:   "sni-reset.example.com",
				DNSIPs:   []string{"93.184.216.34"},
				TCP443OK: true,
				TLSOK:    false,
				TLSErr:   "read tcp: connection reset by peer",
			},
			foreign: &DomainProbeResult{
				Domain:     "sni-reset.example.com",
				DNSIPs:     []string{"93.184.216.34"},
				TCP443OK:   true,
				TLSOK:      true,
				HTTPStatus: 200,
			},
			wantClass:  DualVantageFiltered,
			wantReason: "iran_tls_error",
			wantBypass: false,
		},
		{
			name:   "non_http_both_tcp_unreachable_clean_dns",
			domain: "ext-3-40-128-89.blaze.ea.com",
			iran: &DomainProbeResult{
				Domain:   "ext-3-40-128-89.blaze.ea.com",
				DNSIPs:   []string{"3.40.128.89"},
				TCP443OK: false,
				TCP80OK:  false,
			},
			foreign: &DomainProbeResult{
				Domain:   "ext-3-40-128-89.blaze.ea.com",
				DNSIPs:   []string{"3.40.128.89"},
				TCP443OK: false,
				TCP80OK:  false,
			},
			wantClass:  DualVantageNonHTTP,
			wantReason: "tcp_443_80_unreachable_unconfirmed",
			wantBypass: false,
		},
		{
			name:   "unknown_missing_iran_vantage",
			domain: "example.com",
			iran:   nil,
			foreign: &DomainProbeResult{
				Domain:     "example.com",
				DNSIPs:     []string{"93.184.216.34"},
				TCP443OK:   true,
				TLSOK:      true,
				HTTPStatus: 200,
			},
			wantClass:  DualVantageUnknown,
			wantReason: "missing_iran_vantage",
			wantBypass: false,
		},
		{
			name:   "unknown_missing_foreign_vantage",
			domain: "example.com",
			iran: &DomainProbeResult{
				Domain:     "example.com",
				DNSIPs:     []string{"93.184.216.34"},
				TCP443OK:   true,
				TLSOK:      true,
				HTTPStatus: 200,
			},
			foreign:    nil,
			wantClass:  DualVantageUnknown,
			wantReason: "missing_foreign_vantage",
			wantBypass: false,
		},
		{
			name:       "unknown_missing_both_vantages",
			domain:     "example.com",
			iran:       nil,
			foreign:    nil,
			wantClass:  DualVantageUnknown,
			wantReason: "missing_both_vantages",
			wantBypass: false,
		},
		{
			name:   "unknown_iran_internal_error_without_observation",
			domain: "example.com",
			iran: &DomainProbeResult{
				Domain: "example.com",
				Err:    "node manager unavailable",
			},
			foreign: &DomainProbeResult{
				Domain:     "example.com",
				DNSIPs:     []string{"93.184.216.34"},
				TCP443OK:   true,
				TLSOK:      true,
				HTTPStatus: 200,
			},
			wantClass:  DualVantageUnknown,
			wantReason: "iran_probe_error",
			wantBypass: false,
		},
		{
			name:   "unknown_foreign_internal_error_without_observation",
			domain: "example.com",
			iran: &DomainProbeResult{
				Domain:     "example.com",
				DNSIPs:     []string{"93.184.216.34"},
				TCP443OK:   true,
				TLSOK:      true,
				HTTPStatus: 200,
			},
			foreign: &DomainProbeResult{
				Domain: "example.com",
				Err:    "context canceled",
			},
			wantClass:  DualVantageUnknown,
			wantReason: "foreign_probe_error",
			wantBypass: false,
		},
		{
			name:   "unknown_iran_non_public_ip_refusal",
			domain: "internal-dns.example.com",
			iran: &DomainProbeResult{
				Domain:   "internal-dns.example.com",
				DNSIPs:   []string{"192.168.1.10"},
				TCP443OK: false,
				TCP80OK:  false,
				Err:      "hostname resolves to a non-public address",
			},
			foreign: &DomainProbeResult{
				Domain:     "internal-dns.example.com",
				DNSIPs:     []string{"93.184.216.34"},
				TCP443OK:   true,
				TLSOK:      true,
				HTTPStatus: 200,
			},
			wantClass:  DualVantageUnknown,
			wantReason: "iran_probe_error",
			wantBypass: false,
		},
		{
			name:   "unknown_iran_aborted_before_tcp",
			domain: "aborted-tcp.example.com",
			iran: &DomainProbeResult{
				Domain:   "aborted-tcp.example.com",
				DNSIPs:   []string{"93.184.216.34"},
				TCP443OK: false,
				TCP80OK:  false,
				Err:      "context deadline exceeded",
			},
			foreign: &DomainProbeResult{
				Domain:     "aborted-tcp.example.com",
				DNSIPs:     []string{"93.184.216.34"},
				TCP443OK:   true,
				TLSOK:      true,
				HTTPStatus: 200,
			},
			wantClass:  DualVantageUnknown,
			wantReason: "iran_probe_error",
			wantBypass: false,
		},
		{
			name:   "unknown_iran_aborted_during_tls",
			domain: "aborted-tls.example.com",
			iran: &DomainProbeResult{
				Domain:   "aborted-tls.example.com",
				DNSIPs:   []string{"93.184.216.34"},
				TCP443OK: true,
				TLSOK:    false,
				TLSErr:   "context deadline exceeded",
				Err:      "context deadline exceeded",
			},
			foreign: &DomainProbeResult{
				Domain:     "aborted-tls.example.com",
				DNSIPs:     []string{"93.184.216.34"},
				TCP443OK:   true,
				TLSOK:      true,
				HTTPStatus: 200,
			},
			wantClass:  DualVantageUnknown,
			wantReason: "iran_probe_error",
			wantBypass: false,
		},
		{
			name:   "unknown_foreign_non_public_ip_refusal",
			domain: "foreign-private.example.com",
			iran: &DomainProbeResult{
				Domain:     "foreign-private.example.com",
				DNSIPs:     []string{"93.184.216.34"},
				TCP443OK:   true,
				TLSOK:      true,
				HTTPStatus: 200,
			},
			foreign: &DomainProbeResult{
				Domain:   "foreign-private.example.com",
				DNSIPs:   []string{"127.0.0.1"},
				TCP443OK: false,
				TCP80OK:  false,
				Err:      "hostname resolves to a non-public address",
			},
			wantClass:  DualVantageUnknown,
			wantReason: "foreign_probe_error",
			wantBypass: false,
		},
		{
			name:   "unknown_both_403",
			domain: "private.example.com",
			iran: &DomainProbeResult{
				Domain:     "private.example.com",
				DNSIPs:     []string{"93.184.216.34"},
				TCP443OK:   true,
				TLSOK:      true,
				HTTPStatus: 403,
			},
			foreign: &DomainProbeResult{
				Domain:     "private.example.com",
				DNSIPs:     []string{"93.184.216.34"},
				TCP443OK:   true,
				TLSOK:      true,
				HTTPStatus: 403,
			},
			wantClass:  DualVantageUnknown,
			wantReason: "insufficient_signal",
			wantBypass: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := ClassifyDualVantage(tc.domain, tc.iran, tc.foreign, now)
			if got.Classification != tc.wantClass {
				t.Fatalf("Classification = %q, want %q (reason=%q)", got.Classification, tc.wantClass, got.Reason)
			}
			if tc.wantReason != "" && got.Reason != tc.wantReason {
				t.Errorf("Reason = %q, want %q", got.Reason, tc.wantReason)
			}
			if got.BypassCandidate != tc.wantBypass {
				t.Errorf("BypassCandidate = %v, want %v", got.BypassCandidate, tc.wantBypass)
			}
			if got.CheckedAt != now.UnixMilli() {
				t.Errorf("CheckedAt = %d, want %d", got.CheckedAt, now.UnixMilli())
			}
			if tc.wantIranLat != nil {
				if got.IranLatencyMS == nil || *got.IranLatencyMS != *tc.wantIranLat {
					t.Errorf("IranLatencyMS = %v, want %d", got.IranLatencyMS, *tc.wantIranLat)
				}
			}
			if tc.wantForeignLat != nil {
				if got.ForeignLatencyMS == nil || *got.ForeignLatencyMS != *tc.wantForeignLat {
					t.Errorf("ForeignLatencyMS = %v, want %d", got.ForeignLatencyMS, *tc.wantForeignLat)
				}
			}
			if tc.wantIranNode != nil {
				if got.IranNodeID == nil || *got.IranNodeID != *tc.wantIranNode {
					t.Errorf("IranNodeID = %v, want %d", got.IranNodeID, *tc.wantIranNode)
				}
			}
			if tc.wantForeignNode != nil {
				if got.ForeignNodeID == nil || *got.ForeignNodeID != *tc.wantForeignNode {
					t.Errorf("ForeignNodeID = %v, want %d", got.ForeignNodeID, *tc.wantForeignNode)
				}
			}
		})
	}
}

func TestDualVantageCacheBoundedEvictionAndTTL(t *testing.T) {
	base := time.Date(2026, 12, 31, 10, 0, 0, 0, time.UTC)
	cache := NewDualVantageCache(3, 6*time.Hour)

	cache.Set(DualVantageResult{Domain: "a.example.com", Classification: DualVantageOpen, BypassCandidate: true, CheckedAt: base.UnixMilli()}, base)
	cache.Set(DualVantageResult{Domain: "b.example.com", Classification: DualVantageFiltered, CheckedAt: base.Add(time.Minute).UnixMilli()}, base.Add(time.Minute))
	cache.Set(DualVantageResult{Domain: "c.example.com", Classification: DualVantageSanctioned, CheckedAt: base.Add(2 * time.Minute).UnixMilli()}, base.Add(2*time.Minute))
	if cache.Len() != 3 {
		t.Fatalf("Len() = %d, want 3", cache.Len())
	}

	// Fourth insert evicts the oldest entry deterministically.
	cache.Set(DualVantageResult{Domain: "d.example.com", Classification: DualVantageNonHTTP, CheckedAt: base.Add(3 * time.Minute).UnixMilli()}, base.Add(3*time.Minute))
	if cache.Len() != 3 {
		t.Fatalf("Len() after eviction = %d, want 3", cache.Len())
	}
	if _, ok := cache.Get("a.example.com", base.Add(3*time.Minute)); ok {
		t.Fatal("expected oldest entry a.example.com to be evicted")
	}
	gotB, ok := cache.Get("B.EXAMPLE.COM.", base.Add(3*time.Minute))
	if !ok || gotB.Classification != DualVantageFiltered {
		t.Fatalf("Get(b.example.com) = %+v, %v", gotB, ok)
	}

	many := cache.GetMany([]string{"b.example.com", "d.example.com", "missing.example.com"}, base.Add(3*time.Minute))
	if len(many) != 2 || many["b.example.com"].Classification != DualVantageFiltered || many["d.example.com"].Classification != DualVantageNonHTTP {
		t.Fatalf("GetMany unexpected: %+v", many)
	}

	// Entries expire after TTL.
	if _, ok := cache.Get("d.example.com", base.Add(7*time.Hour)); ok {
		t.Fatal("expected d.example.com to expire after TTL")
	}
	if snap := cache.Snapshot(base.Add(7 * time.Hour)); len(snap) != 0 {
		t.Fatalf("expected empty snapshot after TTL, got %+v", snap)
	}
}
