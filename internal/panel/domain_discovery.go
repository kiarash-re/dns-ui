package panel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/match"
	"github.com/Sir-MmD/dns-ui/internal/node"
	"github.com/Sir-MmD/dns-ui/internal/probe"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

const (
	discoverySettingsKey       = "domain_discovery"
	discoveryDefaultIntervalH  = 6
	discoveryDefaultMinHits    = 5
	discoveryDefaultMaxPerHour = 100
	discoveryDefaultConcur     = 4
	discoveryMaxPerHourCap     = 100
	discoveryMaxConcurrencyCap = 4
	discoveryProbeTimeout      = 5 * time.Second
)

// DiscoverySettings configures scheduled dual-vantage domain discovery.
type DiscoverySettings struct {
	DirectQualityEnabled bool    `json:"direct_quality_enabled"`
	DirectMaxLatencyMS   int64   `json:"direct_max_latency_ms"`
	DirectMaxRatio       float64 `json:"direct_max_ratio"`
	Enabled              bool    `json:"enabled"`
	IntervalHours        int     `json:"interval_hours"`  // default 6, clamped [1, 24]
	MinHits              int     `json:"min_hits"`        // default 5, clamped [1, 1000]
	MaxPerHour           int     `json:"max_per_hour"`    // default 100, clamped [1, 100]
	Concurrency          int     `json:"concurrency"`     // default 4, clamped [1, 4]
	IRNodeID             int64   `json:"ir_node_id"`      // 0 = auto-select Iran node (or local if IR)
	ForeignNodeID        int64   `json:"foreign_node_id"` // 0 = auto-select non-IR online node
	NotifyTelegram       bool    `json:"notify_telegram"`
	LastRun              int64   `json:"last_run,omitempty"`
}

func defaultDiscoverySettings() DiscoverySettings {
	return DiscoverySettings{
		IntervalHours: discoveryDefaultIntervalH,
		MinHits:       discoveryDefaultMinHits,
		MaxPerHour:    discoveryDefaultMaxPerHour,
		Concurrency:   discoveryDefaultConcur,
	}
}

func (s DiscoverySettings) normalized() DiscoverySettings {
	if s.DirectMaxLatencyMS <= 0 {
		s.DirectMaxLatencyMS = 400
	}
	s.DirectMaxLatencyMS = min(s.DirectMaxLatencyMS, discoveryProbeTimeout.Milliseconds())
	if s.DirectMaxRatio < 1 {
		s.DirectMaxRatio = 2
	}
	s.DirectMaxRatio = min(s.DirectMaxRatio, 100)
	if s.IntervalHours <= 0 {
		s.IntervalHours = discoveryDefaultIntervalH
	}
	s.IntervalHours = max(1, min(24, s.IntervalHours))

	if s.MinHits <= 0 {
		s.MinHits = discoveryDefaultMinHits
	}
	s.MinHits = max(1, min(1000, s.MinHits))

	if s.MaxPerHour <= 0 {
		s.MaxPerHour = discoveryDefaultMaxPerHour
	}
	s.MaxPerHour = max(1, min(discoveryMaxPerHourCap, s.MaxPerHour))

	if s.Concurrency <= 0 {
		s.Concurrency = discoveryDefaultConcur
	}
	s.Concurrency = max(1, min(discoveryMaxConcurrencyCap, s.Concurrency))

	if s.IRNodeID < 0 {
		s.IRNodeID = 0
	}
	if s.ForeignNodeID < 0 {
		s.ForeignNodeID = 0
	}
	return s
}

func (p *Panel) loadDiscoverySettings() DiscoverySettings {
	s := defaultDiscoverySettings()
	if p != nil && p.DB != nil {
		_ = p.DB.GetJSON(discoverySettingsKey, &s)
	}
	return s.normalized()
}

// DualVantageCoverage describes observation completeness and vantage geography for a live dual-vantage probe.
type DualVantageCoverage struct {
	IRCountry        string `json:"ir_country,omitempty"`
	ForeignCountry   string `json:"foreign_country,omitempty"`
	IRObserved       bool   `json:"ir_observed"`
	ForeignObserved  bool   `json:"foreign_observed"`
	IRCompleted      bool   `json:"ir_completed"`
	ForeignCompleted bool   `json:"foreign_completed"`
	GeographyClear   bool   `json:"geography_clear"`
	Cancelled        bool   `json:"cancelled,omitempty"`
	Partial          bool   `json:"partial"`
}

// DualVantageProbeResult captures the parallel Iran vs Foreign probe outcomes and classification.
type DualVantageProbeResult struct {
	Domain         string                  `json:"domain"`
	RootDomain     string                  `json:"root_domain"`
	Status         string                  `json:"status"` // open | degraded_direct | filtered | sanctioned | non_http | inconclusive
	Reason         string                  `json:"reason"`
	Confidence     string                  `json:"confidence"` // high | medium | low
	Coverage       DualVantageCoverage     `json:"coverage"`
	Recommendation string                  `json:"recommendation"`
	IRNodeID       int64                   `json:"ir_node_id,omitempty"`
	IRNodeName     string                  `json:"ir_node_name,omitempty"`
	ForeignNodeID  int64                   `json:"foreign_node_id,omitempty"`
	ForeignName    string                  `json:"foreign_node_name,omitempty"`
	IRResult       probe.DomainProbeResult `json:"ir_result"`
	ForeignResult  probe.DomainProbeResult `json:"foreign_result"`
	CheckedAt      int64                   `json:"checked_at"`
}

// DiscoveryReviewRequest is the input for previewing, validating, applying, retrying, or rolling back a policy review action.
type DiscoveryReviewRequest struct {
	automationID      string // Set only by the internal M7 executor.
	Domain            string `json:"domain"`
	Action            string `json:"action"` // add_to_group | exclude_from_group | move_to_l4 | global_bypass | ignore | restore
	GroupID           int64  `json:"group_id"`
	Pattern           string `json:"pattern"`
	TargetGroupID     int64  `json:"target_group_id,omitempty"`
	Mode              string `json:"mode,omitempty"` // preview | validate | apply (default) | retry | rollback
	OperationID       string `json:"operation_id,omitempty"`
	ExpectedRevision  string `json:"expected_revision,omitempty"`
	RollbackOf        string `json:"rollback_of,omitempty"`
	ConfirmBypassRisk bool   `json:"confirm_bypass_risk,omitempty"`
	ConfirmGlobal     bool   `json:"confirm_global,omitempty"`
	ConfirmWildcard   bool   `json:"confirm_wildcard,omitempty"`
}

// DiscoveryReviewResult summarizes a previewed, validated, applied, retried, or rolled-back policy review action.
type DiscoveryReviewResult struct {
	OK                        bool               `json:"ok"`
	Domain                    string             `json:"domain"`
	Action                    string             `json:"action"`
	Pattern                   string             `json:"pattern,omitempty"`
	GroupID                   int64              `json:"group_id,omitempty"`
	GroupName                 string             `json:"group_name,omitempty"`
	TargetGroupID             int64              `json:"target_group_id,omitempty"`
	TargetGroupName           string             `json:"target_group_name,omitempty"`
	Mode                      string             `json:"mode"`
	Revision                  string             `json:"revision"`
	OperationID               string             `json:"operation_id,omitempty"`
	Scope                     string             `json:"scope"`
	Before                    EffectiveRoute     `json:"before"`
	After                     EffectiveRoute     `json:"after"`
	RollbackHint              string             `json:"rollback_hint,omitempty"`
	Warnings                  []string           `json:"warnings,omitempty"`
	RequiresConfirmBypassRisk bool               `json:"requires_confirm_bypass_risk,omitempty"`
	RequiresConfirmGlobal     bool               `json:"requires_confirm_global,omitempty"`
	RequiresConfirmWildcard   bool               `json:"requires_confirm_wildcard,omitempty"`
	Persisted                 bool               `json:"persisted"`
	Applied                   bool               `json:"applied"`
	Partial                   bool               `json:"partial"`
	ReconcileError            string             `json:"reconcile_error,omitempty"`
	Nodes                     []PolicyNodeStatus `json:"nodes,omitempty"`
	State                     string             `json:"state,omitempty"`
	Changed                   bool               `json:"changed"`
}

// DiscoveryReviewResponse is kept as an alias for backward source compatibility.
type DiscoveryReviewResponse = DiscoveryReviewResult

func hasProbeObservation(r probe.DomainProbeResult) bool {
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

func isCancelledErrText(s string) bool {
	low := strings.ToLower(strings.TrimSpace(s))
	return strings.Contains(low, "context canceled") ||
		strings.Contains(low, "operation was canceled") || strings.Contains(low, "context deadline exceeded")
}

func isCancelledProbe(r probe.DomainProbeResult) bool {
	return isCancelledErrText(r.Err) || isCancelledErrText(r.DNSErr) || isCancelledErrText(r.TLSErr)
}

func hasClearGeoBlock(r probe.DomainProbeResult) bool {
	if r.Challenge {
		return false
	}
	if r.HTTPStatus == http.StatusUnavailableForLegalReasons {
		return true
	}
	if !r.GeoBlocked {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(r.GeoHint), "access denied") {
		return false
	}
	return true
}

// ClassifyDualVantage compares Iran and Foreign probe results to classify domain reachability.
func ClassifyDualVantage(ir, foreign probe.DomainProbeResult) (status, reason string) {
	if isCancelledProbe(ir) || isCancelledProbe(foreign) {
		return "inconclusive", "Probe was cancelled before completing dual-vantage observations"
	}

	if strings.TrimSpace(ir.Err) != "" || strings.TrimSpace(ir.DNSErr) != "" {
		return "inconclusive", "Iran vantage probe did not complete cleanly"
	}
	if strings.TrimSpace(foreign.Err) != "" || strings.TrimSpace(foreign.DNSErr) != "" {
		return "inconclusive", "Foreign vantage probe did not complete cleanly"
	}

	irObserved := hasProbeObservation(ir)
	foreignObserved := hasProbeObservation(foreign)
	if !irObserved && !foreignObserved {
		return "inconclusive", "Missing probe observations from both Iran and Foreign vantages"
	}
	if !irObserved {
		return "inconclusive", "Missing probe observation from Iran vantage"
	}
	if !foreignObserved {
		return "inconclusive", "Missing probe observation from Foreign vantage"
	}

	if ir.Challenge || foreign.Challenge {
		return "inconclusive", "Bot/WAF challenge detected on one or both vantages"
	}

	if !ir.TCP443OK && !ir.TCP80OK && !foreign.TCP443OK && !foreign.TCP80OK && !ir.DNSPoisoned {
		return "inconclusive", "Neither TCP 443 nor 80 connected from Iran or Foreign; failed TCP alone cannot identify protocol or reachability"
	}

	foreignHTTPGood := foreign.HTTPStatus >= 200 && foreign.HTTPStatus < 400
	foreignReachable := !foreign.DNSPoisoned && (foreign.TLSOK || foreignHTTPGood || foreign.HTTPStatus == 404)
	foreignHealthyHTTP := !foreign.DNSPoisoned && !foreign.GeoBlocked && !hasClearGeoBlock(foreign) && foreignHTTPGood

	if foreignReachable && (ir.DNSPoisoned || (!ir.TCP443OK && !ir.TCP80OK) || (ir.TCP443OK && !ir.TLSOK && strings.TrimSpace(ir.TLSErr) != "" && foreign.TLSOK)) {
		switch {
		case ir.DNSPoisoned:
			return "filtered", "Iran DNS returned poisoned sinkhole IP while Foreign is reachable"
		case !ir.TCP443OK && !ir.TCP80OK:
			return "filtered", "TCP 443 and 80 unreachable from Iran while Foreign is reachable"
		default:
			return "filtered", "TLS handshake failed from Iran while Foreign TLS succeeded"
		}
	}

	if foreignHealthyHTTP && ir.TLSOK && hasClearGeoBlock(ir) {
		if ir.GeoBlocked && strings.TrimSpace(ir.GeoHint) != "" {
			return "sanctioned", fmt.Sprintf("Iran received geo-block response (%s) while Foreign returned HTTP %d", ir.GeoHint, foreign.HTTPStatus)
		}
		if ir.HTTPStatus == http.StatusUnavailableForLegalReasons {
			return "sanctioned", fmt.Sprintf("Iran returned HTTP 451 while Foreign returned HTTP %d", foreign.HTTPStatus)
		}
		return "sanctioned", "Iran received geo-block response while Foreign is reachable"
	}

	if foreignHealthyHTTP && ir.TLSOK && (ir.HTTPStatus == http.StatusForbidden || ir.HTTPStatus == http.StatusNotAcceptable) {
		return "inconclusive", fmt.Sprintf("Iran returned HTTP %d without clear geo-block evidence while Foreign returned HTTP %d", ir.HTTPStatus, foreign.HTTPStatus)
	}

	if ir.HTTPStatus > 0 && ir.HTTPStatus == foreign.HTTPStatus &&
		(ir.HTTPStatus == 401 || ir.HTTPStatus == 403 || ir.HTTPStatus == 404 || ir.HTTPStatus == 451) {
		return "inconclusive", fmt.Sprintf("Both Iran and Foreign returned HTTP %d", ir.HTTPStatus)
	}

	if ir.TLSOK && foreign.TLSOK &&
		ir.HTTPStatus >= 200 && ir.HTTPStatus < 400 &&
		foreign.HTTPStatus >= 200 && foreign.HTTPStatus < 400 &&
		!ir.GeoBlocked && !foreign.GeoBlocked &&
		!hasClearGeoBlock(ir) && !hasClearGeoBlock(foreign) {
		return "open", "Reachable from both Iran and Foreign"
	}

	if !foreignReachable {
		return "inconclusive", "Foreign vantage could not confirm reachability"
	}
	return "inconclusive", "Insufficient signal to classify"
}

// Only judge quality after both vantages establish clean HTTP reachability.
// Latency includes DNS, TCP, TLS and the bounded response read, not only TTFB.
func (s DiscoverySettings) classifyDualVantage(ir, foreign probe.DomainProbeResult) (string, string) {
	status, reason := ClassifyDualVantage(ir, foreign)
	if !s.DirectQualityEnabled || status != "open" {
		return status, reason
	}
	s = s.normalized()
	if ir.LatencyMS > s.DirectMaxLatencyMS ||
		(foreign.LatencyMS > 0 && float64(ir.LatencyMS) > s.DirectMaxRatio*float64(foreign.LatencyMS)) {
		return "degraded_direct", fmt.Sprintf("Iran %d ms vs Foreign %d ms. Iran exceeds the %d ms or %gx latency limit.", ir.LatencyMS, foreign.LatencyMS, s.DirectMaxLatencyMS, s.DirectMaxRatio)
	}
	if ir.LatencyMS <= 0 || foreign.LatencyMS <= 0 {
		return "inconclusive", "Missing dual-vantage latency measurement"
	}
	return status, reason
}

// Recheck earlier open observations under current limits. Never upgrade a
// negative result without a new probe, or rewrite the measurement history.
func effectiveProbeStatus(dp store.DomainProbe, settings DiscoverySettings) string {
	if !settings.DirectQualityEnabled || dp.Status != "open" {
		return dp.Status
	}
	var ir, foreign probe.DomainProbeResult
	if json.Unmarshal(dp.IRResult, &ir) != nil || json.Unmarshal(dp.ForeignResult, &foreign) != nil {
		return "inconclusive"
	}
	status, _ := settings.classifyDualVantage(ir, foreign)
	return status
}

// The list filter and totals describe the stored classification. Report the
// current assessment separately when limits have changed since that probe.
func (p *Panel) assessDiscoveryList(items []store.DomainProbe) DiscoverySettings {
	settings := p.loadDiscoverySettings()
	for i, dp := range items {
		if status := effectiveProbeStatus(dp, settings); status != dp.Status {
			items[i].QualityStatus = status
		}
	}
	return settings
}

// Domain traffic rows only include the stored status. Reassess open rows in
// one batch so the analytics page, domain detail and MCP agree after opt-in.
func (p *Panel) domainTraffic(ctx context.Context, filter store.DomainTrafficFilter) (store.DomainTrafficPage, error) {
	page, err := p.DB.DomainTraffic(ctx, filter)
	if err != nil {
		return page, err
	}
	settings := p.loadDiscoverySettings()
	if !settings.DirectQualityEnabled {
		return page, nil
	}
	var hosts []string
	for _, row := range page.Items {
		if row.ProbeStatus == "open" {
			hosts = append(hosts, row.Dest)
		}
	}
	probes, err := p.DB.GetDomainProbesMap(ctx, hosts)
	if err != nil {
		return store.DomainTrafficPage{}, err
	}
	for i, row := range page.Items {
		if dp, ok := probes[row.Dest]; ok {
			page.Items[i].ProbeStatus = effectiveProbeStatus(dp, settings)
			page.Items[i].ProbeCheckedAt = dp.CheckedAt
		}
	}
	return page, nil
}

func orUnknownCountry(cc string) string {
	if cc == "" {
		return "unknown"
	}
	return cc
}

func unclearVantageGeographyReason(irNode, foreignNode *store.Node, irCC, foreignCC string) string {
	if irNode != nil && foreignNode != nil && irNode.ID == foreignNode.ID {
		return "Iran and Foreign vantages resolved to the same node; dual-vantage geography is unclear"
	}
	if irCC != "IR" && (foreignCC == "" || foreignCC == "IR") {
		return fmt.Sprintf("Vantage geography is unclear (IR vantage country=%s, Foreign vantage country=%s)", orUnknownCountry(irCC), orUnknownCountry(foreignCC))
	}
	if irCC != "IR" {
		return fmt.Sprintf("Iran vantage node country is %s instead of IR; geography is unclear", orUnknownCountry(irCC))
	}
	return fmt.Sprintf("Foreign vantage node country is %s; non-IR geography is unclear", orUnknownCountry(foreignCC))
}

func dualVantageConfidence(status string, ir, foreign probe.DomainProbeResult, cov DualVantageCoverage) string {
	if status == "inconclusive" || cov.Partial || !cov.GeographyClear || cov.Cancelled {
		return "low"
	}
	switch status {
	case "degraded_direct":
		return "medium"
	case "open":
		return "high"
	case "filtered":
		foreignHTTPGood := foreign.HTTPStatus >= 200 && foreign.HTTPStatus < 400
		if ir.DNSPoisoned && foreignHTTPGood {
			return "high"
		}
		if ir.TCP443OK && !ir.TLSOK && strings.TrimSpace(ir.TLSErr) != "" && foreign.TLSOK && foreignHTTPGood {
			return "high"
		}
		return "medium"
	case "sanctioned":
		if (ir.GeoBlocked && strings.TrimSpace(ir.GeoHint) != "") || ir.HTTPStatus == http.StatusUnavailableForLegalReasons {
			return "high"
		}
		return "medium"
	default:
		return "low"
	}
}

func dualVantageRecommendation(status string, ir, foreign probe.DomainProbeResult, cov DualVantageCoverage) string {
	switch status {
	case "filtered":
		return "Review routing this exact domain through a proxy group; verify client impact and do not broaden to a wildcard automatically."
	case "sanctioned":
		return "Review routing this exact domain through a non-sanctioned foreign node after confirming region restriction affects clients."
	case "degraded_direct":
		return "Avoid DIRECT and global bypass. Recheck from an affected Iranian ISP before changing this domain’s route."
	case "open":
		return "Both vantages reached the domain. Reachability alone does not establish that DIRECT is safe."
	default:
		if cov.Cancelled || !cov.IRCompleted || !cov.ForeignCompleted {
			return "No routing change recommended; probe observations are incomplete or cancelled—retry when both vantages respond."
		}
		if !cov.GeographyClear {
			return "No routing change recommended; verify Iran and Foreign vantage node geography before re-probing."
		}
		if ir.Challenge || foreign.Challenge {
			return "No routing change recommended; bot/WAF challenge prevents reliable classification—re-check manually."
		}
		return "No routing change recommended; evidence is inconclusive—review DNS and connection logs before changing routing."
	}
}

var discoverySkipSuffixes = []string{
	".ir",
	".local",
	".localhost",
	".arpa",
	".lan",
	".internal",
	".onion",
}

// ShouldSkipDiscoveryDomain reports whether a domain should be skipped by automatic discovery.
func ShouldSkipDiscoveryDomain(domain string, bypass []string) bool {
	host, ok := probe.Domain(domain)
	if !ok {
		return true
	}
	for _, suf := range discoverySkipSuffixes {
		if strings.HasSuffix(host, suf) {
			return true
		}
	}
	if len(bypass) > 0 {
		m := match.Build([]match.Group{{ID: 1, Domains: bypass}}, nil)
		if m.Match(host) != 0 {
			return true
		}
	}
	return false
}

var commonMultiPartTLDs = map[string]bool{
	"co.uk": true, "org.uk": true, "gov.uk": true, "ac.uk": true,
	"com.au": true, "net.au": true, "org.au": true,
	"co.jp": true, "ne.jp": true, "or.jp": true,
	"com.br": true, "com.cn": true, "com.tr": true,
	"co.in": true, "co.kr": true, "com.sg": true,
	"com.mx": true, "co.nz": true, "co.za": true,
	"com.tw": true, "com.hk": true, "co.id": true,
	"com.ua": true, "com.ar": true, "com.pl": true,
	"com.sa": true, "com.eg": true, "co.il": true,
}

func discoveryRootDomain(host string) string {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	parts := strings.Split(host, ".")
	if len(parts) <= 2 {
		return host
	}
	lastTwo := parts[len(parts)-2] + "." + parts[len(parts)-1]
	if commonMultiPartTLDs[lastTwo] && len(parts) >= 3 {
		return parts[len(parts)-3] + "." + lastTwo
	}
	return lastTwo
}

// discoveryRateLimiter enforces a sliding 1-hour window probe budget.
type discoveryRateLimiter struct {
	mu         sync.Mutex
	timestamps []time.Time
	nowFn      func() time.Time
}

func newDiscoveryRateLimiter() *discoveryRateLimiter {
	return &discoveryRateLimiter{nowFn: time.Now}
}

func (l *discoveryRateLimiter) now() time.Time {
	if l.nowFn != nil {
		return l.nowFn()
	}
	return time.Now()
}

func (l *discoveryRateLimiter) pruneLocked(now time.Time) {
	cutoff := now.Add(-time.Hour)
	keep := 0
	for _, ts := range l.timestamps {
		if ts.After(cutoff) {
			l.timestamps[keep] = ts
			keep++
		}
	}
	l.timestamps = l.timestamps[:keep]
}

func (l *discoveryRateLimiter) remaining(maxPerHour int) int {
	if maxPerHour <= 0 {
		maxPerHour = discoveryDefaultMaxPerHour
	}
	if maxPerHour > discoveryMaxPerHourCap {
		maxPerHour = discoveryMaxPerHourCap
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.pruneLocked(l.now())
	rem := maxPerHour - len(l.timestamps)
	if rem < 0 {
		return 0
	}
	return rem
}

func (l *discoveryRateLimiter) allow(maxPerHour int) bool {
	if maxPerHour <= 0 {
		maxPerHour = discoveryDefaultMaxPerHour
	}
	if maxPerHour > discoveryMaxPerHourCap {
		maxPerHour = discoveryMaxPerHourCap
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	l.pruneLocked(now)
	if len(l.timestamps) >= maxPerHour {
		return false
	}
	l.timestamps = append(l.timestamps, now)
	return true
}

type discoveryRuntime struct {
	limiter              *discoveryRateLimiter
	running              atomic.Bool
	nextScheduledAttempt atomic.Int64 // unix seconds, in-process backoff independent of LastRun
	probeFn              func(ctx context.Context, n *store.Node, domain string) (probe.DomainProbeResult, error)
}

var discoveryStates sync.Map // *Panel -> *discoveryRuntime

func discoveryStateFor(p *Panel) *discoveryRuntime {
	if v, ok := discoveryStates.Load(p); ok {
		return v.(*discoveryRuntime)
	}
	rt := &discoveryRuntime{limiter: newDiscoveryRateLimiter()}
	actual, _ := discoveryStates.LoadOrStore(p, rt)
	return actual.(*discoveryRuntime)
}

func (p *Panel) isNodeOnline(n *store.Node) bool {
	if n == nil || !n.Enabled {
		return false
	}
	if n.Local {
		return true
	}
	if !n.Joined {
		return false
	}
	if p.nodes == nil {
		return false
	}
	return p.nodes.live(n).Status == "ok"
}

func (p *Panel) selectVantageNodes(s DiscoverySettings) (irNode, foreignNode *store.Node, err error) {
	nodes, err := p.DB.Nodes()
	if err != nil {
		return nil, nil, fmt.Errorf("load nodes: %w", err)
	}
	byID := make(map[int64]*store.Node, len(nodes))
	var localNode *store.Node
	for _, n := range nodes {
		byID[n.ID] = n
		if n.Local && n.Enabled {
			localNode = n
		}
	}

	// Select IR node: configured IRNodeID -> enabled IR node -> local node.
	if s.IRNodeID > 0 {
		if n := byID[s.IRNodeID]; n != nil && n.Enabled && (n.Local || n.Joined) {
			irNode = n
		} else {
			return nil, nil, fmt.Errorf("configured Iran vantage node %d is unavailable", s.IRNodeID)
		}
	} else {
		var fallbackIR *store.Node
		for _, n := range nodes {
			if !n.Enabled || (!n.Local && !n.Joined) {
				continue
			}
			if !strings.EqualFold(p.monitorCountry(n), "IR") {
				continue
			}
			if p.isNodeOnline(n) {
				irNode = n
				break
			}
			if fallbackIR == nil {
				fallbackIR = n
			}
		}
		if irNode == nil {
			irNode = fallbackIR
		}
		if irNode == nil {
			irNode = localNode
		}
	}
	if irNode == nil {
		return nil, nil, errors.New("no Iran or local node available for dual-vantage probe")
	}

	// Select Foreign node: configured ForeignNodeID -> online non-IR node with known country
	// -> fallback non-IR node with known country -> unknown-country non-IR node.
	if s.ForeignNodeID > 0 {
		if n := byID[s.ForeignNodeID]; n != nil && n.Enabled && (n.Local || n.Joined) {
			foreignNode = n
		} else {
			return nil, nil, fmt.Errorf("configured Foreign vantage node %d is unavailable", s.ForeignNodeID)
		}
	} else {
		var (
			fallbackKnown   *store.Node
			onlineUnknown   *store.Node
			fallbackUnknown *store.Node
		)
		for _, n := range nodes {
			if !n.Enabled || n.ID == irNode.ID {
				continue
			}
			if !n.Local && !n.Joined {
				continue
			}
			cc := strings.TrimSpace(p.monitorCountry(n))
			if strings.EqualFold(cc, "IR") {
				continue
			}
			if cc != "" {
				if p.isNodeOnline(n) {
					foreignNode = n
					break
				}
				if fallbackKnown == nil {
					fallbackKnown = n
				}
				continue
			}
			if p.isNodeOnline(n) {
				if onlineUnknown == nil {
					onlineUnknown = n
				}
			} else if fallbackUnknown == nil {
				fallbackUnknown = n
			}
		}
		if foreignNode == nil {
			foreignNode = fallbackKnown
		}
		if foreignNode == nil {
			foreignNode = onlineUnknown
		}
		if foreignNode == nil {
			foreignNode = fallbackUnknown
		}
	}
	if foreignNode == nil {
		return nil, nil, errors.New("no online Foreign node available for dual-vantage probe")
	}

	return irNode, foreignNode, nil
}

func (p *Panel) probeFromNode(ctx context.Context, n *store.Node, domain string) (probe.DomainProbeResult, error) {
	if rt := discoveryStateFor(p); rt.probeFn != nil {
		return rt.probeFn(ctx, n, domain)
	}
	if n == nil {
		return probe.DomainProbeResult{Domain: domain, Err: "node is nil"}, errors.New("node is nil")
	}
	if n.Local {
		return probe.ProbeDomain(ctx, domain, probe.DomainProbeOptions{Timeout: discoveryProbeTimeout}), nil
	}
	if p.nodes == nil {
		return probe.DomainProbeResult{Domain: domain, Err: "node manager unavailable"}, errors.New("node manager unavailable")
	}
	c, err := p.nodes.clientFor(n.ID)
	if err != nil {
		return probe.DomainProbeResult{Domain: domain, Err: err.Error()}, err
	}
	res, err := c.ProbeDomain(ctx, node.DomainProbeRequest{
		Domain:    domain,
		TimeoutMS: int(discoveryProbeTimeout.Milliseconds()),
		TCPOnly:   false,
	})
	if err != nil {
		return probe.DomainProbeResult{Domain: domain, Err: err.Error()}, err
	}
	return res, nil
}

// ProbeDomainDualVantage probes rawDomain in parallel from an Iran vantage and a Foreign vantage,
// classifies the result, and optionally saves it into domain_probes.
func (p *Panel) ProbeDomainDualVantage(ctx context.Context, rawDomain string, save bool) (DualVantageProbeResult, error) {
	res, _, err := p.probeDomainDualVantageWithMetaTracked(ctx, rawDomain, save, 0, 0, "manual")
	return res, err
}

func (p *Panel) probeDomainDualVantageWithMeta(ctx context.Context, rawDomain string, save bool, hits24h, bytes24h int64, source string) (DualVantageProbeResult, error) {
	res, _, err := p.probeDomainDualVantageWithMetaTracked(ctx, rawDomain, save, hits24h, bytes24h, source)
	return res, err
}

func (p *Panel) probeDomainDualVantageWithMetaTracked(ctx context.Context, rawDomain string, save bool, hits24h, bytes24h int64, source string) (DualVantageProbeResult, bool, error) {
	host, ok := probe.Domain(rawDomain)
	if !ok {
		return DualVantageProbeResult{}, false, errors.New("invalid domain name")
	}
	s := p.loadDiscoverySettings()
	irNode, foreignNode, err := p.selectVantageNodes(s)
	if err != nil {
		return DualVantageProbeResult{}, false, err
	}

	probeCtx, cancel := context.WithTimeout(ctx, discoveryProbeTimeout)
	defer cancel()

	var (
		irRes, foreignRes probe.DomainProbeResult
		irErr, foreignErr error
		wg                sync.WaitGroup
	)
	wg.Add(2)
	go func() {
		defer wg.Done()
		irRes, irErr = p.probeFromNode(probeCtx, irNode, host)
	}()
	go func() {
		defer wg.Done()
		foreignRes, foreignErr = p.probeFromNode(probeCtx, foreignNode, host)
	}()
	wg.Wait()

	if irErr != nil && irRes.Err == "" {
		irRes.Err = irErr.Error()
	}
	if foreignErr != nil && foreignRes.Err == "" {
		foreignRes.Err = foreignErr.Error()
	}

	irCC := strings.ToUpper(strings.TrimSpace(p.monitorCountry(irNode)))
	foreignCC := strings.ToUpper(strings.TrimSpace(p.monitorCountry(foreignNode)))
	now := time.Now().UTC()
	observed := func(r probe.DomainProbeResult) bool {
		age := now.Sub(time.UnixMilli(r.ProbedAt))
		return strings.EqualFold(strings.TrimSuffix(r.Domain, "."), host) &&
			age >= -node.ActiveL7MaxFutureSkew && age <= node.ActiveL7MaxAge && hasProbeObservation(r)
	}
	irObserved := observed(irRes)
	foreignObserved := observed(foreignRes)
	irCompleted := irObserved && strings.TrimSpace(irRes.Err) == "" && strings.TrimSpace(irRes.DNSErr) == "" && !isCancelledProbe(irRes)
	foreignCompleted := foreignObserved && strings.TrimSpace(foreignRes.Err) == "" && strings.TrimSpace(foreignRes.DNSErr) == "" && !isCancelledProbe(foreignRes)
	geographyClear := irNode.ID != foreignNode.ID && irCC == "IR" && foreignCC != "" && foreignCC != "IR"
	cancelled := probeCtx.Err() != nil || isCancelledProbe(irRes) || isCancelledProbe(foreignRes)

	coverage := DualVantageCoverage{
		IRCountry:        irCC,
		ForeignCountry:   foreignCC,
		IRObserved:       irObserved,
		ForeignObserved:  foreignObserved,
		IRCompleted:      irCompleted,
		ForeignCompleted: foreignCompleted,
		GeographyClear:   geographyClear,
		Cancelled:        cancelled,
		Partial:          !irCompleted || !foreignCompleted || !geographyClear || cancelled,
	}

	status, reason := s.classifyDualVantage(irRes, foreignRes)
	if cancelled || !irCompleted || !foreignCompleted {
		status, reason = "inconclusive", "Missing, stale or incomplete probe observation"
	} else if !geographyClear {
		status = "inconclusive"
		reason = unclearVantageGeographyReason(irNode, foreignNode, irCC, foreignCC)
	}
	confidence := dualVantageConfidence(status, irRes, foreignRes, coverage)
	recommendation := dualVantageRecommendation(status, irRes, foreignRes, coverage)

	out := DualVantageProbeResult{
		Domain:         host,
		RootDomain:     discoveryRootDomain(host),
		Status:         status,
		Reason:         reason,
		Confidence:     confidence,
		Coverage:       coverage,
		Recommendation: recommendation,
		IRNodeID:       irNode.ID,
		IRNodeName:     irNode.Name,
		ForeignNodeID:  foreignNode.ID,
		ForeignName:    foreignNode.Name,
		IRResult:       irRes,
		ForeignResult:  foreignRes,
		CheckedAt:      now.UnixMilli(),
	}

	if save && p.DB != nil {
		if err := ctx.Err(); err != nil {
			return out, false, err
		}
		nextCheck := now.Add(24 * time.Hour)
		if status == "open" {
			nextCheck = now.Add(7 * 24 * time.Hour)
		}
		existing, err := p.DB.GetDomainProbe(ctx, host)
		if err != nil {
			return out, false, fmt.Errorf("read domain probe: %w", err)
		}
		if existing != nil {
			if existing.State == "ignored" {
				return out, false, nil
			}
			if hits24h == 0 && existing.Hits24h > 0 {
				hits24h = existing.Hits24h
			}
			if bytes24h == 0 && existing.Bytes24h > 0 {
				bytes24h = existing.Bytes24h
			}
			if source == "manual" && existing.Source != "" {
				source = existing.Source
			}
		}
		irJSON, _ := json.Marshal(irRes)
		foreignJSON, _ := json.Marshal(foreignRes)
		persisted, err := p.DB.UpsertDomainProbeIfNotIgnored(ctx, store.DomainProbe{
			Domain:        host,
			RootDomain:    out.RootDomain,
			Status:        status,
			IRResult:      irJSON,
			ForeignResult: foreignJSON,
			Hits24h:       hits24h,
			Bytes24h:      bytes24h,
			Source:        source,
			CheckedAt:     now.UnixMilli(),
			NextCheckAt:   nextCheck.UnixMilli(),
		})
		if err != nil {
			return out, false, fmt.Errorf("save domain probe: %w", err)
		}
		return out, persisted, nil
	}

	return out, false, nil
}

type discoveryFlaggedItem struct {
	Domain string
	Status string
	Hits   int64
}

// RunDiscoverySweep probes recent unrouted candidate domains using bounded concurrency and
// an hourly sliding-window rate limit. It never modifies DNS groups automatically.
func (p *Panel) RunDiscoverySweep(ctx context.Context, manual bool) (int, int, error) {
	if err := ctx.Err(); err != nil {
		return 0, 0, err
	}
	rt := discoveryStateFor(p)
	if !rt.running.CompareAndSwap(false, true) {
		if manual {
			return 0, 0, errors.New("a discovery sweep is already running")
		}
		return 0, 0, nil
	}
	defer rt.running.Store(false)

	s := defaultDiscoverySettings()
	revision, err := p.DB.GetVersionedJSON(discoverySettingsKey, &s)
	if err != nil {
		return 0, 0, fmt.Errorf("read discovery settings: %w", err)
	}
	s = s.normalized()
	if !manual && (!s.Enabled || time.Since(time.Unix(s.LastRun, 0)) < time.Duration(s.IntervalHours)*time.Hour) {
		return 0, 0, nil
	}
	budget := rt.limiter.remaining(s.MaxPerHour)
	if budget <= 0 {
		return 0, 0, nil
	}

	// Ensure both vantages are available before fetching/probing candidates.
	if _, _, err := p.selectVantageNodes(s); err != nil {
		return 0, 0, err
	}

	fetchLimit := min(max(budget*2, budget), 500)
	candidates, err := p.DB.ListDiscoveryCandidates(ctx, s.MinHits, fetchLimit)
	if err != nil {
		return 0, 0, fmt.Errorf("list discovery candidates: %w", err)
	}

	dnsCfg, err := config.ReadDNS(p.DB)
	if err != nil {
		return 0, 0, fmt.Errorf("read global bypass: %w", err)
	}
	groups, err := p.DB.Groups()
	if err != nil {
		return 0, 0, fmt.Errorf("read group exclusions: %w", err)
	}
	site := p.geoSite()
	bypass := match.Build([]match.Group{{ID: 1, Domains: dnsCfg.GlobalBypassDomains}}, site)
	exclusions := make(map[int64]*match.Matcher)
	for _, g := range groups {
		if g.Enabled {
			exclusions[g.ID] = match.Build([]match.Group{{ID: 1, Domains: g.ExcludeDomains}}, site)
		}
	}
	filtered := make([]store.DiscoveryCandidate, 0, len(candidates))
	for _, c := range candidates {
		if ShouldSkipDiscoveryDomain(c.Domain, nil) || bypass.Match(c.Domain) != 0 {
			continue
		}
		// A group exclusion only suppresses its own scope. Probe the domain once
		// if an independent direct or enabled, non-excluded scope remains.
		for _, id := range c.GroupIDs {
			ex, enabled := exclusions[id]
			if id == 0 || (enabled && ex.Match(c.Domain) == 0) {
				filtered = append(filtered, c)
				break
			}
		}
	}

	concurrency := max(1, min(discoveryMaxConcurrencyCap, s.Concurrency))
	sem := make(chan struct{}, concurrency)

	var (
		wg           sync.WaitGroup
		mu           sync.Mutex
		probed       int
		flaggedItems []discoveryFlaggedItem
		sweepErr     error
		probeErr     error
	)

loop:
	for _, cand := range filtered {
		if ctx.Err() != nil {
			break
		}
		host, ok := probe.Domain(cand.Domain)
		if !ok {
			continue
		}
		if existing, err := p.DB.GetDomainProbe(ctx, host); err != nil {
			sweepErr = fmt.Errorf("read discovery candidate: %w", err)
			break
		} else if existing != nil && existing.State == "ignored" {
			continue
		}
		if !rt.limiter.allow(s.MaxPerHour) {
			break
		}
		select {
		case <-ctx.Done():
			break loop
		case sem <- struct{}{}:
		}

		wg.Add(1)
		go func(c store.DiscoveryCandidate) {
			defer wg.Done()
			defer func() { <-sem }()

			res, persisted, err := p.probeDomainDualVantageWithMetaTracked(ctx, c.Domain, true, c.Hits24h, c.Bytes24h, c.Source)
			if err != nil {
				mu.Lock()
				if probeErr == nil {
					probeErr = fmt.Errorf("probe %s: %w", c.Domain, err)
				}
				mu.Unlock()
				if p.Log != nil {
					p.Log.Warn("discovery probe failed", "comp", "discovery", "domain", c.Domain, "err", err)
				}
				return
			}
			if !persisted {
				return
			}
			mu.Lock()
			probed++
			if res.Status == "filtered" || res.Status == "sanctioned" || res.Status == "degraded_direct" {
				flaggedItems = append(flaggedItems, discoveryFlaggedItem{
					Domain: res.Domain,
					Status: res.Status,
					Hits:   c.Hits24h,
				})
			}
			mu.Unlock()
		}(cand)
	}
	wg.Wait()

	if err := ctx.Err(); err != nil {
		return probed, len(flaggedItems), err
	}
	if sweepErr != nil || probeErr != nil {
		return probed, len(flaggedItems), errors.Join(sweepErr, probeErr)
	}
	s.LastRun = time.Now().Unix()
	// Do not restore settings that an operator changed during a slow sweep.
	if _, err := p.DB.PutVersionedJSON(discoverySettingsKey, s, revision); err != nil {
		return probed, len(flaggedItems), fmt.Errorf("record discovery sweep: %w", err)
	}

	if s.NotifyTelegram && len(flaggedItems) > 0 {
		p.notifyDiscoveryTelegram(flaggedItems)
	}

	return probed, len(flaggedItems), nil
}

func (p *Panel) notifyDiscoveryTelegram(items []discoveryFlaggedItem) {
	t := config.LoadTelegram(p.DB)
	if !t.Enabled || t.Token == "" || t.ChatID == "" {
		return
	}
	var b strings.Builder
	fmt.Fprintf(&b, "DNS-UI Domain Discovery: %d domain(s) flagged for review\n", len(items))
	limit := min(len(items), 15)
	for i := 0; i < limit; i++ {
		it := items[i]
		fmt.Fprintf(&b, "- %s [%s] (%d hits/24h)\n", it.Domain, it.Status, it.Hits)
	}
	if len(items) > limit {
		fmt.Fprintf(&b, "...and %d more in Discovery", len(items)-limit)
	}
	msg := b.String()
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := p.tgSend(ctx, t, msg); err != nil && p.Log != nil {
			p.Log.Warn("discovery telegram notification failed", "comp", "discovery", "err", err)
		}
	}()
}

func containsRuleFold(rules []string, target string) bool {
	for _, r := range rules {
		if strings.EqualFold(strings.TrimSpace(r), target) {
			return true
		}
	}
	return false
}

// ReviewDiscoveredDomain previews, validates, applies, retries, or rolls back an explicit
// operator policy review decision for a discovered domain.
func (p *Panel) ReviewDiscoveredDomain(ctx context.Context, actor string, req DiscoveryReviewRequest) (DiscoveryReviewResult, error) {
	return p.reviewDiscoveredDomain(ctx, actor, req)
}

// ---- HTTP handlers ----

func (w *webServer) discoveryList(rw http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit := 50
	if raw := q.Get("limit"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			limit = min(n, 200)
		}
	}
	offset := 0
	if raw := q.Get("offset"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n >= 0 {
			offset = n
		}
	}
	items, total, err := w.p.DB.ListDomainProbes(r.Context(), store.DomainProbeFilter{
		Status: strings.TrimSpace(q.Get("status")),
		State:  strings.TrimSpace(q.Get("state")),
		Source: strings.TrimSpace(q.Get("source")),
		Search: strings.TrimSpace(q.Get("q")),
		Limit:  limit,
		Offset: offset,
	})
	if err != nil {
		writeErr(rw, http.StatusInternalServerError, "could not list discovered domains")
		return
	}
	if items == nil {
		items = []store.DomainProbe{}
	}
	writeJSON(rw, map[string]any{
		"items":    items,
		"total":    total,
		"limit":    limit,
		"offset":   offset,
		"settings": w.p.assessDiscoveryList(items),
	})
}

func (w *webServer) discoveryProbe(rw http.ResponseWriter, r *http.Request) {
	var in struct {
		Domain string `json:"domain"`
		Save   bool   `json:"save"`
	}
	if err := readJSON(r, &in); err != nil {
		writeErr(rw, http.StatusBadRequest, err.Error())
		return
	}
	res, err := w.p.ProbeDomainDualVantage(r.Context(), in.Domain, in.Save)
	if err != nil {
		writeErr(rw, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(rw, res)
}

func (w *webServer) discoveryRun(rw http.ResponseWriter, r *http.Request) {
	probed, flagged, err := w.p.RunDiscoverySweep(r.Context(), true)
	if err != nil {
		writeErr(rw, http.StatusConflict, err.Error())
		return
	}
	writeJSON(rw, map[string]any{
		"ok":      true,
		"probed":  probed,
		"flagged": flagged,
	})
}

func (w *webServer) discoveryReview(rw http.ResponseWriter, r *http.Request) {
	var req DiscoveryReviewRequest
	if err := readJSON(r, &req); err != nil {
		writeErr(rw, http.StatusBadRequest, err.Error())
		return
	}
	w.respondPolicyReview(rw, r, req)
}

func (w *webServer) respondPolicyReview(rw http.ResponseWriter, r *http.Request, req DiscoveryReviewRequest) {
	actor := "admin"
	if a := reqAdmin(r); a != nil && a.Username != "" {
		actor = a.Username
	}
	res, err := w.p.ReviewDiscoveredDomain(r.Context(), actor, req)
	if err != nil {
		switch {
		case errors.Is(err, store.ErrSettingConflict):
			writeErr(rw, http.StatusConflict, err.Error())
		case errors.Is(err, store.ErrNotFound):
			writeErr(rw, http.StatusNotFound, err.Error())
		default:
			writeErr(rw, http.StatusBadRequest, err.Error())
		}
		return
	}
	writeJSON(rw, res)
}

func (w *webServer) discoverySettingsPut(rw http.ResponseWriter, r *http.Request) {
	cur := w.p.loadDiscoverySettings()
	lastRun := cur.LastRun
	if err := readJSON(r, &cur); err != nil {
		writeErr(rw, http.StatusBadRequest, err.Error())
		return
	}
	cur.LastRun = lastRun
	cur = cur.normalized()
	if err := w.p.DB.PutJSON(discoverySettingsKey, cur); err != nil {
		writeErr(rw, http.StatusInternalServerError, "could not save discovery settings")
		return
	}
	w.audit(r, "change", "Domain discovery settings updated",
		fmt.Sprintf("enabled=%v interval=%dh min_hits=%d max_per_hour=%d concurrency=%d", cur.Enabled, cur.IntervalHours, cur.MinHits, cur.MaxPerHour, cur.Concurrency), "ok")
	writeJSON(rw, cur)
}
