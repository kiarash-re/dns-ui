package probe

import (
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	DualVantageOpen       = "open"
	DualVantageSanctioned = "sanctioned"
	DualVantageFiltered   = "filtered"
	DualVantageNonHTTP    = "non_http"
	DualVantageUnknown    = "unknown"

	DefaultDualVantageCacheMaxEntries = 500
	DefaultDualVantageCacheTTL        = 6 * time.Hour
	DefaultDualVantageMaxConcurrency  = 4
)

// DualVantageResult captures the deterministic classification comparing an Iran
// direct vantage against a Foreign edge vantage for a single domain.
type DualVantageResult struct {
	Domain           string             `json:"domain"`
	Classification   string             `json:"classification"` // open|sanctioned|filtered|non_http|unknown
	Reason           string             `json:"reason,omitempty"`
	BypassCandidate  bool               `json:"bypass_candidate,omitempty"`
	IranLatencyMS    *int64             `json:"iran_latency_ms,omitempty"`
	ForeignLatencyMS *int64             `json:"foreign_latency_ms,omitempty"`
	IranNodeID       *int64             `json:"iran_node_id,omitempty"`
	ForeignNodeID    *int64             `json:"foreign_node_id,omitempty"`
	IranProbe        *DomainProbeResult `json:"iran_probe,omitempty"`
	ForeignProbe     *DomainProbeResult `json:"foreign_probe,omitempty"`
	CheckedAt        int64              `json:"checked_at"`
}

func normalizeDualVantageDomain(raw string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), ".")
}

func cloneDomainProbeResult(r *DomainProbeResult) *DomainProbeResult {
	if r == nil {
		return nil
	}
	cp := *r
	if r.DNSIPs != nil {
		cp.DNSIPs = slices.Clone(r.DNSIPs)
	}
	if r.NodeID != nil {
		id := *r.NodeID
		cp.NodeID = &id
	}
	return &cp
}

// Clone returns a deep copy of DualVantageResult so callers can safely read or
// modify the returned value independently of cached or coalesced copies.
func (r DualVantageResult) Clone() DualVantageResult {
	return cloneDualVantageResult(r)
}

func cloneDualVantageResult(r DualVantageResult) DualVantageResult {
	cp := r
	if r.IranLatencyMS != nil {
		v := *r.IranLatencyMS
		cp.IranLatencyMS = &v
	}
	if r.ForeignLatencyMS != nil {
		v := *r.ForeignLatencyMS
		cp.ForeignLatencyMS = &v
	}
	if r.IranNodeID != nil {
		v := *r.IranNodeID
		cp.IranNodeID = &v
	}
	if r.ForeignNodeID != nil {
		v := *r.ForeignNodeID
		cp.ForeignNodeID = &v
	}
	cp.IranProbe = cloneDomainProbeResult(r.IranProbe)
	cp.ForeignProbe = cloneDomainProbeResult(r.ForeignProbe)
	return cp
}

func hasDualVantageObservation(r *DomainProbeResult) bool {
	if r == nil {
		return false
	}
	return len(r.DNSIPs) > 0 ||
		r.DNSPoisoned ||
		r.TCP443OK ||
		r.TCP80OK ||
		r.TLSOK ||
		strings.TrimSpace(r.TLSErr) != "" ||
		r.HTTPStatus > 0 ||
		r.GeoBlocked ||
		r.Challenge
}

func isDualVantageCancelled(msg string) bool {
	low := strings.ToLower(strings.TrimSpace(msg))
	return strings.Contains(low, "context canceled") ||
		strings.Contains(low, "operation was canceled")
}

func isDualVantageAborted(msg string) bool {
	if isDualVantageCancelled(msg) {
		return true
	}
	low := strings.ToLower(strings.TrimSpace(msg))
	return strings.Contains(low, "context deadline exceeded")
}

func hasInternalExecutionError(r *DomainProbeResult) bool {
	if r == nil {
		return true
	}
	if isDualVantageCancelled(r.Err) || isDualVantageCancelled(r.DNSErr) {
		return true
	}
	if strings.TrimSpace(r.Err) != "" && strings.TrimSpace(r.DNSErr) == "" {
		// Aborted/timed-out probes or probes that errored before attempting/completing TCP
		// (e.g. non-public/rejected IP refusal or node RPC failure) must resolve to "unknown"
		// rather than being misclassified as "filtered".
		if isDualVantageAborted(r.Err) || (!r.DNSPoisoned && !r.TCP443OK && !r.TCP80OK) {
			return true
		}
	}
	return false
}

// ClassifyDualVantage deterministically classifies domain reachability by comparing
// Iran direct and Foreign edge probe observations. Missing or errored vantages always
// resolve conservatively to "unknown".
func ClassifyDualVantage(domain string, iran, foreign *DomainProbeResult, now time.Time) DualVantageResult {
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}

	res := DualVantageResult{
		Domain:       normalizeDualVantageDomain(domain),
		IranProbe:    cloneDomainProbeResult(iran),
		ForeignProbe: cloneDomainProbeResult(foreign),
		CheckedAt:    now.UnixMilli(),
	}
	if iran != nil {
		lat := iran.LatencyMS
		res.IranLatencyMS = &lat
		if iran.NodeID != nil {
			nid := *iran.NodeID
			res.IranNodeID = &nid
		}
	}
	if foreign != nil {
		lat := foreign.LatencyMS
		res.ForeignLatencyMS = &lat
		if foreign.NodeID != nil {
			nid := *foreign.NodeID
			res.ForeignNodeID = &nid
		}
	}

	if iran == nil && foreign == nil {
		res.Classification = DualVantageUnknown
		res.Reason = "missing_both_vantages"
		return res
	}
	if iran == nil {
		res.Classification = DualVantageUnknown
		res.Reason = "missing_iran_vantage"
		return res
	}
	if foreign == nil {
		res.Classification = DualVantageUnknown
		res.Reason = "missing_foreign_vantage"
		return res
	}

	if hasInternalExecutionError(iran) {
		res.Classification = DualVantageUnknown
		res.Reason = "iran_probe_error"
		return res
	}
	if hasInternalExecutionError(foreign) {
		res.Classification = DualVantageUnknown
		res.Reason = "foreign_probe_error"
		return res
	}

	iranObs := hasDualVantageObservation(iran)
	foreignObs := hasDualVantageObservation(foreign)
	if !iranObs && strings.TrimSpace(iran.DNSErr) == "" {
		res.Classification = DualVantageUnknown
		res.Reason = "missing_iran_observation"
		return res
	}
	if !foreignObs && strings.TrimSpace(foreign.DNSErr) == "" {
		res.Classification = DualVantageUnknown
		res.Reason = "missing_foreign_observation"
		return res
	}

	iranCleanDNS := !iran.DNSPoisoned && strings.TrimSpace(iran.DNSErr) == "" && len(iran.DNSIPs) > 0
	foreignCleanDNS := !foreign.DNSPoisoned && strings.TrimSpace(foreign.DNSErr) == "" && len(foreign.DNSIPs) > 0

	// 1. Both vantages resolved DNS cleanly without poisoning, yet neither TCP 443 nor 80 connected.
	// Keep the reason explicitly conservative because two failed TCP probes alone do not confirm the protocol.
	if !iran.TCP443OK && !iran.TCP80OK && !foreign.TCP443OK && !foreign.TCP80OK &&
		iranCleanDNS && foreignCleanDNS &&
		strings.TrimSpace(iran.Err) == "" && strings.TrimSpace(foreign.Err) == "" {
		res.Classification = DualVantageNonHTTP
		res.Reason = "tcp_443_80_unreachable_unconfirmed"
		return res
	}

	foreignHTTP2xx3xx := foreign.HTTPStatus >= 200 && foreign.HTTPStatus < 400
	foreignSucceeded := !foreign.DNSPoisoned && strings.TrimSpace(foreign.DNSErr) == "" && strings.TrimSpace(foreign.Err) == "" &&
		(foreignHTTP2xx3xx || foreign.TLSOK)

	// 2. Filtered: Foreign succeeds while Iran fails DNS, TCP, or TLS.
	if foreignSucceeded {
		switch {
		case iran.DNSPoisoned:
			res.Classification = DualVantageFiltered
			res.Reason = "iran_dns_poisoned"
			return res
		case strings.TrimSpace(iran.DNSErr) != "":
			res.Classification = DualVantageFiltered
			res.Reason = "iran_dns_error"
			return res
		case !iran.TCP443OK && !iran.TCP80OK:
			res.Classification = DualVantageFiltered
			res.Reason = "iran_tcp_443_80_unreachable"
			return res
		case strings.TrimSpace(iran.TLSErr) != "":
			res.Classification = DualVantageFiltered
			res.Reason = "iran_tls_error"
			return res
		}
	}

	// 3. Sanctioned: Iran completes TLS but receives geo-block, challenge, or HTTP 403/451
	// while Foreign succeeds with 2xx/3xx and no geo-block.
	foreignCleanHTTP := !foreign.DNSPoisoned && strings.TrimSpace(foreign.DNSErr) == "" && strings.TrimSpace(foreign.Err) == "" &&
		foreignHTTP2xx3xx && !foreign.GeoBlocked && !foreign.Challenge
	if iran.TLSOK && foreignCleanHTTP &&
		(iran.GeoBlocked || iran.Challenge || iran.HTTPStatus == http.StatusForbidden || iran.HTTPStatus == http.StatusUnavailableForLegalReasons) {
		res.Classification = DualVantageSanctioned
		switch {
		case iran.GeoBlocked:
			res.Reason = "iran_geo_blocked"
		case iran.Challenge:
			res.Reason = "iran_challenge"
		case iran.HTTPStatus == http.StatusUnavailableForLegalReasons:
			res.Reason = "iran_http_451"
		default:
			res.Reason = "iran_http_403"
		}
		return res
	}

	// 4. Open: Both Iran and Foreign succeed (TLS or TCP 80) with HTTP 2xx/3xx and no geo-block or challenge.
	iranHTTP2xx3xx := iran.HTTPStatus >= 200 && iran.HTTPStatus < 400
	iranOpen := (iran.TLSOK || iran.TCP80OK) && iranHTTP2xx3xx &&
		!iran.GeoBlocked && !iran.Challenge && !iran.DNSPoisoned &&
		strings.TrimSpace(iran.DNSErr) == "" && strings.TrimSpace(iran.Err) == ""
	foreignOpen := (foreign.TLSOK || foreign.TCP80OK) && foreignHTTP2xx3xx &&
		!foreign.GeoBlocked && !foreign.Challenge && !foreign.DNSPoisoned &&
		strings.TrimSpace(foreign.DNSErr) == "" && strings.TrimSpace(foreign.Err) == ""
	if iranOpen && foreignOpen {
		res.Classification = DualVantageOpen
		res.Reason = "reachable_both_vantages"
		res.BypassCandidate = true
		return res
	}

	res.Classification = DualVantageUnknown
	if !foreignSucceeded {
		res.Reason = "foreign_vantage_unconfirmed"
	} else {
		res.Reason = "insufficient_signal"
	}
	return res
}

type dualVantageCacheEntry struct {
	storedAt time.Time
	result   DualVantageResult
}

// DualVantageCache is a bounded, TTL-expiring, concurrency-safe in-memory cache of
// DualVantageResult entries keyed by normalized domain.
type DualVantageCache struct {
	mu         sync.Mutex
	maxEntries int
	ttl        time.Duration
	entries    map[string]dualVantageCacheEntry
}

// NewDualVantageCache creates a bounded cache with defaults of 500 entries and 6h TTL.
func NewDualVantageCache(maxEntries int, ttl time.Duration) *DualVantageCache {
	if maxEntries <= 0 {
		maxEntries = DefaultDualVantageCacheMaxEntries
	}
	if ttl <= 0 {
		ttl = DefaultDualVantageCacheTTL
	}
	return &DualVantageCache{
		maxEntries: maxEntries,
		ttl:        ttl,
		entries:    make(map[string]dualVantageCacheEntry),
	}
}

func (c *DualVantageCache) Get(domain string, now time.Time) (DualVantageResult, bool) {
	if c == nil {
		return DualVantageResult{}, false
	}
	key := normalizeDualVantageDomain(domain)
	if key == "" {
		return DualVantageResult{}, false
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.entries[key]
	if !ok {
		return DualVantageResult{}, false
	}
	if now.Before(e.storedAt) || now.Sub(e.storedAt) >= c.ttl {
		delete(c.entries, key)
		return DualVantageResult{}, false
	}
	return cloneDualVantageResult(e.result), true
}

func (c *DualVantageCache) Set(res DualVantageResult, now time.Time) {
	if c == nil {
		return
	}
	key := normalizeDualVantageDomain(res.Domain)
	if key == "" {
		return
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	stored := cloneDualVantageResult(res)
	stored.Domain = key
	if stored.CheckedAt <= 0 {
		stored.CheckedAt = now.UnixMilli()
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries == nil {
		c.entries = make(map[string]dualVantageCacheEntry)
	}
	if _, exists := c.entries[key]; !exists && len(c.entries) >= c.maxEntries {
		for k, v := range c.entries {
			if now.Sub(v.storedAt) >= c.ttl {
				delete(c.entries, k)
			}
		}
		for len(c.entries) >= c.maxEntries {
			var oldestKey string
			var oldestAt time.Time
			for k, v := range c.entries {
				if oldestKey == "" || v.storedAt.Before(oldestAt) || (v.storedAt.Equal(oldestAt) && k < oldestKey) {
					oldestKey = k
					oldestAt = v.storedAt
				}
			}
			if oldestKey == "" {
				break
			}
			delete(c.entries, oldestKey)
		}
	}
	c.entries[key] = dualVantageCacheEntry{storedAt: now, result: stored}
}

func (c *DualVantageCache) GetMany(domains []string, now time.Time) map[string]DualVantageResult {
	if c == nil || len(domains) == 0 {
		return nil
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	var out map[string]DualVantageResult
	for _, raw := range domains {
		key := normalizeDualVantageDomain(raw)
		if key == "" {
			continue
		}
		e, ok := c.entries[key]
		if !ok {
			continue
		}
		if now.Before(e.storedAt) || now.Sub(e.storedAt) >= c.ttl {
			delete(c.entries, key)
			continue
		}
		if out == nil {
			out = make(map[string]DualVantageResult)
		}
		out[key] = cloneDualVantageResult(e.result)
	}
	return out
}

func (c *DualVantageCache) Snapshot(now time.Time) map[string]DualVantageResult {
	out := make(map[string]DualVantageResult)
	if c == nil {
		return out
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for k, v := range c.entries {
		if now.Before(v.storedAt) || now.Sub(v.storedAt) >= c.ttl {
			delete(c.entries, k)
			continue
		}
		out[k] = cloneDualVantageResult(v.result)
	}
	return out
}

func (c *DualVantageCache) Len() int {
	if c == nil {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.entries)
}
