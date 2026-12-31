package panel

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/big"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/match"
	"github.com/Sir-MmD/dns-ui/internal/probe"
	"github.com/Sir-MmD/dns-ui/internal/store"
	"github.com/jackc/pgx/v5"
)

const (
	// DownloadEvidenceFreshTTL is the maximum age for bounded download evidence before it becomes stale.
	DownloadEvidenceFreshTTL = 6 * time.Hour

	downloadMinDownstreamShare    = 0.80
	downloadMinTotalDownBytes     = 20 * 1024 * 1024 // 20 MiB
	downloadMinMultiConnDownBytes = 10 * 1024 * 1024 // 10 MiB when >=2 large conns observed
	downloadMinAvgBytesPerConn    = 5 * 1024 * 1024  // 5 MiB
	recheckDegradedMinFailedConns = 3
	recheckDegradedFailureRatePct = 25.0
	maxAnalyticsBypassCandidates  = 10
)

// HealthObservationV1 is the internal PacketWay JSON v1 health observation contract
// owned by Phase A and consumed by Phase C.
type HealthObservationV1 struct {
	SchemaVersion  int     `json:"schema_version"`
	ObservedAt     string  `json:"observed_at"`
	ExpiresAt      string  `json:"expires_at"`
	VantageID      string  `json:"vantage_id"`
	ResolverID     int64   `json:"resolver_id"`
	GroupID        int64   `json:"group_id"`
	EdgeID         int64   `json:"edge_id"`
	Hostname       string  `json:"hostname"`
	Protocol       string  `json:"protocol"`
	Stage          string  `json:"stage"`
	Outcome        string  `json:"outcome"` // pass | fail | unknown
	LatencyMS      float64 `json:"latency_ms"`
	Synthetic      bool    `json:"synthetic"`
	PolicyRevision string  `json:"policy_revision"`
}

// Validate validates HealthObservationV1 against the JSON v1 schema contract and checks freshness at now.
func (h HealthObservationV1) Validate(now time.Time) (fresh bool, err error) {
	if h.SchemaVersion != 1 {
		return false, fmt.Errorf("unsupported health schema_version %d", h.SchemaVersion)
	}
	obs, err := parseUTCRFC3339(h.ObservedAt)
	if err != nil {
		return false, fmt.Errorf("invalid observed_at: %w", err)
	}
	exp, err := parseUTCRFC3339(h.ExpiresAt)
	if err != nil {
		return false, fmt.Errorf("invalid expires_at: %w", err)
	}
	if exp.Before(obs) {
		return false, errors.New("expires_at precedes observed_at")
	}
	if strings.TrimSpace(h.VantageID) == "" {
		return false, errors.New("vantage_id is required")
	}
	if _, ok := probe.Domain(h.Hostname); !ok {
		return false, fmt.Errorf("invalid hostname %q", h.Hostname)
	}
	switch strings.ToLower(strings.TrimSpace(h.Outcome)) {
	case "pass", "fail", "unknown":
	default:
		return false, fmt.Errorf("invalid outcome %q", h.Outcome)
	}
	if math.IsNaN(h.LatencyMS) || math.IsInf(h.LatencyMS, 0) || h.LatencyMS < 0 {
		return false, errors.New("latency_ms must be a non-negative finite number")
	}
	now = now.UTC()
	fresh = !exp.Before(now) && obs.Sub(now) <= 2*time.Minute
	return fresh, nil
}

// CostEstimateV1 is the internal PacketWay JSON v1 cost estimate contract
// owned by Phase B (B3) and consumed by Phase C (C1).
type CostEstimateV1 struct {
	SchemaVersion    int     `json:"schema_version"`
	GroupID          int64   `json:"group_id"`
	EdgeID           int64   `json:"edge_id"`
	Hostname         string  `json:"hostname"`
	PeriodStart      string  `json:"period_start"`
	PeriodEnd        string  `json:"period_end"`
	BillableBytes    int64   `json:"billable_bytes"`
	Currency         string  `json:"currency"`
	EstimatedSavings *string `json:"estimated_savings"` // decimal string or null
}

// Validate validates CostEstimateV1 against the JSON v1 schema contract.
func (c CostEstimateV1) Validate() (start, end time.Time, savings *big.Rat, scale int, err error) {
	if c.SchemaVersion != 1 {
		return time.Time{}, time.Time{}, nil, 0, fmt.Errorf("unsupported cost schema_version %d", c.SchemaVersion)
	}
	if _, ok := probe.Domain(c.Hostname); !ok {
		return time.Time{}, time.Time{}, nil, 0, fmt.Errorf("invalid hostname %q", c.Hostname)
	}
	start, err = parseUTCRFC3339(c.PeriodStart)
	if err != nil {
		return time.Time{}, time.Time{}, nil, 0, fmt.Errorf("invalid period_start: %w", err)
	}
	end, err = parseUTCRFC3339(c.PeriodEnd)
	if err != nil {
		return time.Time{}, time.Time{}, nil, 0, fmt.Errorf("invalid period_end: %w", err)
	}
	if end.Before(start) {
		return time.Time{}, time.Time{}, nil, 0, errors.New("period_end precedes period_start")
	}
	if c.BillableBytes < 0 {
		return time.Time{}, time.Time{}, nil, 0, errors.New("billable_bytes must be non-negative")
	}
	if c.EstimatedSavings != nil {
		savings, scale, err = parseNonNegativeDecimal(*c.EstimatedSavings)
		if err != nil {
			return time.Time{}, time.Time{}, nil, 0, fmt.Errorf("invalid estimated_savings: %w", err)
		}
		if strings.TrimSpace(c.Currency) == "" {
			return time.Time{}, time.Time{}, nil, 0, errors.New("currency is required when estimated_savings is non-null")
		}
	}
	return start, end, savings, scale, nil
}

// HealthObservationProvider supplies Phase A JSON v1 health observations.
// Returning available=false signals an explicit unavailable dependency state.
type HealthObservationProvider interface {
	HealthObservations(ctx context.Context, hosts []string, now time.Time) (items []HealthObservationV1, available bool, err error)
}

// CostEstimateProvider supplies Phase B (B3) JSON v1 avoidable cost estimates.
// Returning available=false signals an explicit unavailable dependency state.
type CostEstimateProvider interface {
	CostEstimates(ctx context.Context, hosts []string, from, to time.Time) (items []CostEstimateV1, available bool, err error)
}

// DownloadEvidenceProbeFunc runs a bounded download probe from a specific vantage node.
type DownloadEvidenceProbeFunc func(ctx context.Context, n *store.Node, spec probe.DownloadProbeSpec) (probe.DownloadProbeResult, error)

type downloadEvidenceRuntime struct {
	mu                sync.RWMutex
	healthProvider    HealthObservationProvider
	costProvider      CostEstimateProvider
	probeFn           DownloadEvidenceProbeFunc
	nowFn             func() time.Time
	approvedArtifacts map[string]map[string]bool
}

var downloadEvidenceStates sync.Map // *Panel -> *downloadEvidenceRuntime

func downloadEvidenceStateFor(p *Panel) *downloadEvidenceRuntime {
	if v, ok := downloadEvidenceStates.Load(p); ok {
		return v.(*downloadEvidenceRuntime)
	}
	rt := &downloadEvidenceRuntime{}
	actual, _ := downloadEvidenceStates.LoadOrStore(p, rt)
	return actual.(*downloadEvidenceRuntime)
}

// RegisterHealthObservationProvider attaches a Phase A health producer adapter to p.
func RegisterHealthObservationProvider(p *Panel, provider HealthObservationProvider) {
	if p == nil {
		return
	}
	rt := downloadEvidenceStateFor(p)
	rt.mu.Lock()
	rt.healthProvider = provider
	rt.mu.Unlock()
	p.NotifyStandbyHealth()
}

// RegisterCostEstimateProvider attaches a Phase B3 cost producer adapter to p.
func RegisterCostEstimateProvider(p *Panel, provider CostEstimateProvider) {
	if p == nil {
		return
	}
	rt := downloadEvidenceStateFor(p)
	rt.mu.Lock()
	rt.costProvider = provider
	rt.mu.Unlock()
}

// RegisterDownloadEvidenceProber attaches a bounded download prober (used by tests or node RPC binding).
func RegisterDownloadEvidenceProber(p *Panel, fn DownloadEvidenceProbeFunc) {
	if p == nil {
		return
	}
	rt := downloadEvidenceStateFor(p)
	rt.mu.Lock()
	rt.probeFn = fn
	rt.mu.Unlock()
}

// RegisterApprovedDownloadArtifacts installs trusted exact host and path pairs.
// This must be configured by a trusted server-side integration, never from a request.
func RegisterApprovedDownloadArtifacts(p *Panel, artifacts map[string][]string) {
	if p == nil {
		return
	}
	approved := make(map[string]map[string]bool)
	for host, paths := range artifacts {
		normalized, ok := probe.Domain(host)
		if !ok {
			continue
		}
		approved[normalized] = make(map[string]bool)
		for _, path := range paths {
			approved[normalized][path] = true
		}
	}
	rt := downloadEvidenceStateFor(p)
	rt.mu.Lock()
	rt.approvedArtifacts = approved
	rt.mu.Unlock()
}

func (p *Panel) approvedDownloadArtifact(host, path string) bool {
	normalized, ok := probe.Domain(host)
	if !ok {
		return false
	}
	v, ok := downloadEvidenceStates.Load(p)
	if !ok {
		return false
	}
	rt := v.(*downloadEvidenceRuntime)
	rt.mu.RLock()
	defer rt.mu.RUnlock()
	return rt.approvedArtifacts[normalized][path]
}

// RegisterDownloadClock overrides the clock used by C1 freshness and recheck evaluations in tests.
func RegisterDownloadClock(p *Panel, fn func() time.Time) {
	if p == nil {
		return
	}
	rt := downloadEvidenceStateFor(p)
	rt.mu.Lock()
	rt.nowFn = fn
	rt.mu.Unlock()
}

// ClearDownloadEvidenceHooks removes all registered C1 hooks for p.
func ClearDownloadEvidenceHooks(p *Panel) {
	if p == nil {
		return
	}
	downloadEvidenceStates.Delete(p)
}

func (p *Panel) downloadNow() time.Time {
	if p != nil {
		if v, ok := downloadEvidenceStates.Load(p); ok {
			rt := v.(*downloadEvidenceRuntime)
			rt.mu.RLock()
			fn := rt.nowFn
			rt.mu.RUnlock()
			if fn != nil {
				return fn().UTC()
			}
		}
	}
	return time.Now().UTC()
}

func (p *Panel) downloadHooks() (HealthObservationProvider, CostEstimateProvider, DownloadEvidenceProbeFunc) {
	if p == nil {
		return nil, nil, nil
	}
	v, ok := downloadEvidenceStates.Load(p)
	if !ok {
		return nil, nil, nil
	}
	rt := v.(*downloadEvidenceRuntime)
	rt.mu.RLock()
	defer rt.mu.RUnlock()
	return rt.healthProvider, rt.costProvider, rt.probeFn
}

// DownloadEvidenceRequest specifies an approved bounded HTTPS artifact verification request.
type DownloadEvidenceRequest struct {
	Domain              string   `json:"domain"`
	TargetPath          string   `json:"target_path"`
	ApprovedPaths       []string `json:"approved_paths,omitempty"`
	RangeEnd            int64    `json:"range_end,omitempty"`
	MinBytes            int64    `json:"min_bytes,omitempty"`
	MaxBytes            int64    `json:"max_bytes,omitempty"`
	AllowedContentTypes []string `json:"allowed_content_types,omitempty"`
	ExpectedSHA256      string   `json:"expected_sha256,omitempty"`
	ExpectedPrefix      []byte   `json:"expected_prefix,omitempty"`
	RequireRangeSupport bool     `json:"require_range_support,omitempty"`
	MixedAuth           bool     `json:"mixed_auth,omitempty"`
}

// DownloadEvidenceResult returns the bounded dual-vantage artifact check result and v1 observations.
type DownloadEvidenceResult struct {
	Record             store.DownloadEvidenceRecord   `json:"record"`
	Comparison         probe.DownloadComparisonResult `json:"comparison"`
	DirectResult       probe.DownloadProbeResult      `json:"-"`
	EdgeResult         probe.DownloadProbeResult      `json:"-"`
	HealthObservations []HealthObservationV1          `json:"-"`
}

// BypassRecheckRequest triggers a post-application bounded download recheck for a bypassed host.
type BypassRecheckRequest struct {
	Domain              string   `json:"domain"`
	OperationID         string   `json:"operation_id,omitempty"`
	TargetPath          string   `json:"target_path,omitempty"`
	ApprovedPaths       []string `json:"approved_paths,omitempty"`
	RangeEnd            int64    `json:"range_end,omitempty"`
	MinBytes            int64    `json:"min_bytes,omitempty"`
	MaxBytes            int64    `json:"max_bytes,omitempty"`
	AllowedContentTypes []string `json:"allowed_content_types,omitempty"`
	ExpectedSHA256      string   `json:"expected_sha256,omitempty"`
	ExpectedPrefix      []byte   `json:"expected_prefix,omitempty"`
	RequireRangeSupport bool     `json:"require_range_support,omitempty"`
}

// BypassRecheckResult captures post-application bounded verification, measured traffic changes,
// and an optional revision-guarded M5 rollback preview when access degrades.
type BypassRecheckResult struct {
	Domain           string                            `json:"domain"`
	OperationID      string                            `json:"operation_id,omitempty"`
	EffectiveRoute   EffectiveRoute                    `json:"effective_route"`
	Status           string                            `json:"status"` // healthy | degraded | unavailable
	Degraded         bool                              `json:"degraded"`
	RollbackOffered  bool                              `json:"rollback_offered"`
	RollbackOf       string                            `json:"rollback_of,omitempty"`
	ExpectedRevision string                            `json:"expected_revision,omitempty"`
	RollbackPreview  *DiscoveryReviewResult            `json:"rollback_preview,omitempty"`
	Reason           string                            `json:"reason"`
	Evidence         *probe.DownloadComparisonResult   `json:"evidence,omitempty"`
	MeasuredTraffic  *store.DomainMeasuredTrafficDelta `json:"measured_traffic,omitempty"`
	CheckedAt        int64                             `json:"checked_at"`
}

var mixedAuthHostLabels = map[string]bool{
	"auth":     true,
	"login":    true,
	"signin":   true,
	"sso":      true,
	"oauth":    true,
	"oauth2":   true,
	"oidc":     true,
	"id":       true,
	"identity": true,
	"account":  true,
	"accounts": true,
	"passport": true,
	"session":  true,
	"idp":      true,
	"checkout": true,
	"billing":  true,
	"pay":      true,
	"portal":   true,
	"console":  true,
	"admin":    true,
}

var mixedAuthCompoundHints = []string{
	"auth-", "-auth",
	"login-", "-login",
	"signin-", "-signin",
	"sign-in",
	"sso-", "-sso",
	"oauth-", "-oauth",
	"account-", "-account",
	"accounts-", "-accounts",
	"identity-", "-identity",
}

var knownMixedAuthApexHosts = map[string]bool{
	"github.com":             true,
	"gitlab.com":             true,
	"bitbucket.org":          true,
	"dropbox.com":            true,
	"drive.google.com":       true,
	"onedrive.live.com":      true,
	"store.steampowered.com": true,
	"play.google.com":        true,
	"appleid.apple.com":      true,
}

func isMixedAuthHost(host string) (bool, string) {
	norm := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if norm == "" {
		return false, ""
	}
	if knownMixedAuthApexHosts[norm] {
		return true, "shared authentication and download host (" + norm + ")"
	}
	labels := strings.Split(norm, ".")
	// Inspect host/subdomain labels before the TLD.
	for i := 0; i < len(labels)-1; i++ {
		lbl := labels[i]
		if mixedAuthHostLabels[lbl] {
			return true, "authentication/login host label (" + lbl + ")"
		}
		for _, hint := range mixedAuthCompoundHints {
			if strings.Contains(lbl, hint) {
				return true, "authentication/login host label (" + lbl + ")"
			}
		}
	}
	return false, ""
}

func parseUTCRFC3339(raw string) (time.Time, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}, errors.New("empty timestamp")
	}
	if !strings.HasSuffix(s, "Z") && !strings.HasSuffix(s, "+00:00") && !strings.HasSuffix(s, "-00:00") {
		return time.Time{}, errors.New("timestamp must be UTC RFC3339")
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}, err
	}
	_, offset := t.Zone()
	if offset != 0 {
		return time.Time{}, errors.New("timestamp offset must be UTC")
	}
	return t.UTC(), nil
}

func parseNonNegativeDecimal(raw string) (*big.Rat, int, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, 0, errors.New("empty decimal string")
	}
	dotIdx := -1
	digits := 0
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if ch >= '0' && ch <= '9' {
			digits++
			continue
		}
		if ch == '.' && dotIdx == -1 {
			dotIdx = i
			continue
		}
		return nil, 0, fmt.Errorf("invalid decimal character %q", ch)
	}
	if digits == 0 || dotIdx == 0 || dotIdx == len(s)-1 {
		return nil, 0, errors.New("malformed decimal string")
	}
	scale := 0
	if dotIdx >= 0 {
		scale = len(s) - dotIdx - 1
	}
	r, ok := new(big.Rat).SetString(s)
	if !ok || r.Sign() < 0 {
		return nil, 0, errors.New("unable to parse non-negative decimal")
	}
	return r, scale, nil
}

func formatRatDecimal(r *big.Rat, scale int) string {
	if r == nil {
		return ""
	}
	if scale < 0 {
		scale = 0
	}
	return r.FloatString(scale)
}

type aggregatedCost struct {
	savings       *string
	savingsFloat  float64
	currency      string
	status        string // available | unavailable | stale
	billableBytes int64
}

func aggregateCostEstimates(items []CostEstimateV1, from, to time.Time) (map[string]aggregatedCost, string) {
	type acc struct {
		sum           *big.Rat
		hasSavings    bool
		scale         int
		currency      string
		conflict      bool
		hasFresh      bool
		hasStale      bool
		billableBytes int64
	}
	byHost := make(map[string]*acc)
	anyFresh := false
	anyStale := false

	for _, item := range items {
		start, end, savings, scale, err := item.Validate()
		if err != nil {
			continue
		}
		host, _ := probe.Domain(item.Hostname)
		a := byHost[host]
		if a == nil {
			a = &acc{sum: new(big.Rat)}
			byHost[host] = a
		}
		// Stale when cost period ended before the requested window or too far before window end.
		stale := (!from.IsZero() && end.Before(from)) || (!to.IsZero() && start.After(to)) || (!to.IsZero() && to.Sub(end) > 24*time.Hour)
		if stale {
			a.hasStale = true
			anyStale = true
			continue
		}
		a.hasFresh = true
		anyFresh = true
		a.billableBytes += item.BillableBytes

		cur := strings.ToUpper(strings.TrimSpace(item.Currency))
		if savings != nil {
			if a.currency != "" && a.currency != cur {
				a.conflict = true
				continue
			}
			a.currency = cur
			a.sum.Add(a.sum, savings)
			a.hasSavings = true
			if scale > a.scale {
				a.scale = scale
			}
		} else if a.currency == "" && cur != "" {
			a.currency = cur
		}
	}

	out := make(map[string]aggregatedCost, len(byHost))
	for host, a := range byHost {
		switch {
		case a.conflict:
			out[host] = aggregatedCost{status: "unavailable"}
		case !a.hasFresh && a.hasStale:
			out[host] = aggregatedCost{status: "stale"}
		case !a.hasFresh:
			out[host] = aggregatedCost{status: "unavailable"}
		default:
			res := aggregatedCost{
				currency:      a.currency,
				status:        "available",
				billableBytes: a.billableBytes,
			}
			if a.hasSavings {
				formatted := formatRatDecimal(a.sum, a.scale)
				res.savings = &formatted
				f64, _ := a.sum.Float64()
				res.savingsFloat = f64
			}
			out[host] = res
		}
	}

	providerStatus := "available"
	if !anyFresh && anyStale {
		providerStatus = "stale"
	} else if !anyFresh && len(items) == 0 {
		providerStatus = "unavailable"
	}
	return out, providerStatus
}

type aggregatedHealth struct {
	hasFresh         bool
	hasStale         bool
	anyFail          bool
	failSummary      string
	directDownloadOK bool
	edgeDownloadOK   bool
	latestObservedMS int64
}

func isDownloadStage(stage string) bool {
	s := strings.ToLower(strings.TrimSpace(stage))
	return s == "download_range" || s == "download_artifact" || s == "download"
}

func isIranVantageID(vantageID string) bool {
	v := strings.ToLower(strings.TrimSpace(vantageID))
	return strings.HasPrefix(v, "ir") || strings.Contains(v, "iran") || strings.Contains(v, "direct_ir") || strings.Contains(v, "direct-ir")
}

func aggregateHealthObservations(items []HealthObservationV1, now time.Time) (map[string]aggregatedHealth, string) {
	byHost := make(map[string]*aggregatedHealth)
	anyFresh := false
	anyStale := false

	for _, item := range items {
		fresh, err := item.Validate(now)
		if err != nil {
			continue
		}
		host, _ := probe.Domain(item.Hostname)
		a := byHost[host]
		if a == nil {
			a = &aggregatedHealth{}
			byHost[host] = a
		}
		if !fresh {
			a.hasStale = true
			anyStale = true
			continue
		}
		a.hasFresh = true
		anyFresh = true
		if obs, err := parseUTCRFC3339(item.ObservedAt); err == nil {
			if ms := obs.UnixMilli(); ms > a.latestObservedMS {
				a.latestObservedMS = ms
			}
		}
		outcome := strings.ToLower(strings.TrimSpace(item.Outcome))
		if outcome == "fail" {
			a.anyFail = true
			if a.failSummary == "" {
				a.failSummary = fmt.Sprintf("health check failed at stage %s on vantage %s", cmp.Or(item.Stage, "unknown"), item.VantageID)
			}
		}
		if outcome == "pass" && isDownloadStage(item.Stage) {
			if isIranVantageID(item.VantageID) {
				a.directDownloadOK = true
			} else {
				a.edgeDownloadOK = true
			}
		}
	}

	out := make(map[string]aggregatedHealth, len(byHost))
	for host, a := range byHost {
		out[host] = *a
	}
	status := "available"
	if !anyFresh && anyStale {
		status = "stale"
	} else if !anyFresh {
		status = "unavailable"
	}
	return out, status
}

func hasRepeatedLargeTransfers(up, down int64, st store.DownloadTransferStat) (bool, float64, int64) {
	total := up + down
	if total <= 0 {
		return false, 0, 0
	}
	downShare := float64(down) / float64(total)
	largeTransfers := max(st.LargeConns, st.LargeBuckets)
	if largeTransfers == 0 && st.ClosedConns >= 2 && down >= downloadMinTotalDownBytes && float64(down)/float64(st.ClosedConns) >= downloadMinAvgBytesPerConn {
		largeTransfers = st.ClosedConns
	}
	if downShare < downloadMinDownstreamShare {
		return false, downShare, largeTransfers
	}
	if st.LargeConns >= 2 && down >= downloadMinMultiConnDownBytes {
		return true, downShare, largeTransfers
	}
	if st.LargeBuckets >= 2 && down >= downloadMinTotalDownBytes {
		return true, downShare, largeTransfers
	}
	if st.ClosedConns >= 2 && down >= downloadMinTotalDownBytes && float64(down)/float64(st.ClosedConns) >= downloadMinAvgBytesPerConn {
		return true, downShare, largeTransfers
	}
	return false, downShare, largeTransfers
}

func computeDownloadRankScore(down int64, downShare float64, largeTransfers int64, viaXray bool, expensiveBytes int64, b3Savings float64) float64 {
	downMiB := float64(down) / (1024 * 1024)
	if downMiB < 0 {
		downMiB = 0
	}
	transferWeight := 1.0 + math.Log2(1.0+float64(max(largeTransfers, 0)))
	volumeWeight := math.Log10(1.0 + downMiB)
	shareWeight := 0.25 + 0.75*max(0.0, min(1.0, downShare))
	expensiveWeight := 0.6
	if viaXray || expensiveBytes > 0 {
		expensiveWeight = 1.5
	}
	score := (transferWeight * (1.0 + volumeWeight) * shareWeight * expensiveWeight) * 10.0
	if b3Savings > 0 {
		score += 40.0 * math.Log10(1.0+b3Savings*10.0)
	}
	return math.Round(score*100) / 100
}

type hostAggregate struct {
	dest           string
	primaryNodeID  int64
	primaryGroupID int64
	primaryBytes   int64
	viaXray        bool
	up             int64
	down           int64
	total          int64
	impactedGroups []int64
}

func applyCostROITotals(roi *analyticsCostROI, cost []store.AnalyticsCost) {
	var total int64
	for _, v := range cost {
		total += v.Total
		transport := v.Transport
		if transport == "" {
			if v.Label == "WatTunnel" || strings.HasPrefix(v.Label, store.WatTunnelTagPrefix) {
				transport = store.TransportWatTunnel
			} else if v.ViaXray {
				transport = store.TransportXray
			} else {
				transport = store.TransportDirect
			}
		}
		switch {
		case transport == store.TransportWatTunnel:
			roi.WatTunnelBytes += v.Total
			roi.ExpensiveBytes += v.Total
		case transport == store.TransportXray || v.ViaXray || v.Label == "Iran Direct":
			roi.ExpensiveBytes += v.Total
		case v.Label == "Foreign Direct":
			roi.DirectForeignBytes += v.Total
		case v.Label == "Other Direct":
			roi.OtherDirectBytes += v.Total
		}
	}
	if total > 0 {
		roi.ExpensivePct = 100 * float64(roi.ExpensiveBytes) / float64(total)
	}
}

func (p *Panel) buildCostROI(ctx context.Context, f store.AnalyticsFilter, report store.AnalyticsReport, nodes []*store.Node) (analyticsCostROI, error) {
	now := p.downloadNow()
	roi := analyticsCostROI{
		BypassCandidates:     []analyticsBypassCandidate{},
		CostProviderStatus:   "unavailable",
		HealthProviderStatus: "unavailable",
	}

	applyCostROITotals(&roi, report.Cost)

	names := make(map[int64]string, len(nodes))
	for _, n := range nodes {
		names[n.ID] = nodeDisplayName(n)
	}
	groups, err := p.DB.Groups()
	if err != nil {
		return roi, err
	}
	groupNames := make(map[int64]string, len(groups))
	for _, g := range groups {
		groupNames[g.ID] = g.Name
	}

	cfg, err := config.ReadDNS(p.DB)
	if err != nil {
		return roi, err
	}
	discovery := p.loadDiscoverySettings()
	var bypassMatcher *match.Matcher
	if len(cfg.GlobalBypassDomains) > 0 {
		bypassMatcher = match.Build([]match.Group{{ID: 1, Domains: cfg.GlobalBypassDomains}}, p.geoSite())
	}

	aggMap := make(map[string]*hostAggregate)
	hosts := make([]string, 0, len(report.Domains))
	for _, d := range report.Domains {
		bypassed := d.Bypassed || (bypassMatcher != nil && bypassMatcher.Match(d.Dest) != 0)
		if bypassed {
			roi.BypassedDomainBytes += d.Total
			continue
		}
		host, ok := probe.Domain(d.Dest)
		if !ok {
			continue
		}
		a := aggMap[host]
		if a == nil {
			a = &hostAggregate{dest: host}
			aggMap[host] = a
			hosts = append(hosts, host)
		}
		a.up += d.Up
		a.down += d.Down
		a.total += d.Total
		if d.ViaXray {
			a.viaXray = true
		}
		if d.GroupID > 0 && !slices.Contains(a.impactedGroups, d.GroupID) {
			a.impactedGroups = append(a.impactedGroups, d.GroupID)
		}
		if d.Total > a.primaryBytes || a.primaryNodeID == 0 {
			a.primaryBytes = d.Total
			a.primaryNodeID = d.NodeID
			a.primaryGroupID = d.GroupID
		}
	}

	roi.EstimatedSavedBytes = roi.DirectForeignBytes + roi.BypassedDomainBytes
	roi.MeasuredBypassedBytes = roi.BypassedDomainBytes
	if report.Comparison.PrevTotalBytes > 0 || report.Comparison.PrevExpensiveBytes > 0 {
		delta := report.Comparison.ExpensiveBytes - report.Comparison.PrevExpensiveBytes
		roi.MeasuredExpensiveDeltaBytes = &delta
	}
	roi.MeasuredExpensiveDeltaPct = report.Comparison.ExpensiveDeltaPct

	if len(hosts) == 0 {
		return roi, nil
	}

	transferStats, err := p.DB.DownloadTransferStats(ctx, f, hosts)
	if err != nil {
		return roi, err
	}
	evidenceMap, err := p.DB.GetDownloadEvidenceMap(ctx, hosts)
	if err != nil {
		return roi, err
	}
	recheckMap, err := p.DB.GetBypassRecheckMap(ctx, hosts)
	if err != nil {
		return roi, err
	}
	probeMap, err := p.DB.GetDomainProbesMap(ctx, hosts)
	if err != nil {
		return roi, err
	}

	healthProvider, costProvider, _ := p.downloadHooks()

	costByHost := map[string]aggregatedCost{}
	if costProvider != nil {
		items, available, cerr := costProvider.CostEstimates(ctx, hosts, f.From, f.To)
		if cerr == nil && available {
			costByHost, roi.CostProviderStatus = aggregateCostEstimates(items, f.From, f.To)
		} else {
			roi.CostProviderStatus = "unavailable"
		}
	}

	healthByHost := map[string]aggregatedHealth{}
	if healthProvider != nil {
		items, available, herr := healthProvider.HealthObservations(ctx, hosts, now)
		if herr == nil && available {
			healthByHost, roi.HealthProviderStatus = aggregateHealthObservations(items, now)
		} else {
			roi.HealthProviderStatus = "unavailable"
		}
	} else if len(evidenceMap) > 0 {
		roi.HealthProviderStatus = "local_telemetry"
	}

	candidates := make([]analyticsBypassCandidate, 0, len(hosts))
	for _, host := range hosts {
		a := aggMap[host]
		st := transferStats[host]
		impacted := mergeInt64Sorted(a.impactedGroups, st.ImpactedGroups)
		if impacted == nil {
			impacted = []int64{}
		}

		up := a.up
		down := a.down
		totalBytes := a.total
		if st.Total > totalBytes {
			up, down, totalBytes = st.Up, st.Down, st.Total
		}

		repeatedLarge, downShare, largeTransfers := hasRepeatedLargeTransfers(up, down, st)
		suspect, _ := ClassifyDownloadCDN(host, up, down, max(st.ClosedConns, st.ActiveBuckets))
		dp, hasProbe := probeMap[host]
		probeStatus := ""
		if hasProbe {
			probeStatus = effectiveProbeStatus(dp, discovery)
		}

		costInfo, hasCost := costByHost[host]
		costStatus := roi.CostProviderStatus
		if hasCost {
			costStatus = costInfo.status
		}
		var estSavings *string
		var currency string
		var savingsFloat float64
		if hasCost && costInfo.status == "available" {
			estSavings = costInfo.savings
			currency = costInfo.currency
			savingsFloat = costInfo.savingsFloat
		}

		cand := analyticsBypassCandidate{
			AnalyticsDomain: store.AnalyticsDomain{
				Dest:     host,
				NodeID:   a.primaryNodeID,
				GroupID:  a.primaryGroupID,
				ViaXray:  a.viaXray,
				Bypassed: false,
				AnalyticsBytes: store.AnalyticsBytes{
					Up:    up,
					Down:  down,
					Total: totalBytes,
				},
			},
			NodeName:           names[a.primaryNodeID],
			GroupName:          groupNames[a.primaryGroupID],
			CDNSuspect:         suspect,
			ProbeStatus:        probeStatus,
			Confidence:         "none",
			Evidence:           "bounded download evidence unavailable",
			ImpactedGroups:     impacted,
			EstimatedSavings:   estSavings,
			Currency:           currency,
			Eligible:           false,
			TransferCount:      max(st.ClosedConns, st.ActiveBuckets),
			LargeTransfers:     largeTransfers,
			DownstreamSharePct: math.Round(downShare*10000) / 100,
			CostStatus:         costStatus,
			EvidenceStatus:     "unavailable",
		}

		if st.ClosedConns > 0 {
			cand.AvgBytesPerConn = st.ClosedDown / st.ClosedConns
		}
		if rc, hasRC := recheckMap[host]; hasRC {
			cand.RecheckStatus = rc.Status
			cand.RollbackRecommended = rc.RollbackRecommended
			cand.LastOperationID = rc.OperationID
		}

		evRec, hasEv := evidenceMap[host]
		if hasEv {
			cand.EvidenceCheckedAt = evRec.ObservedAt
		}
		hlth, hasHlth := healthByHost[host]

		// Determine eligibility, suppression reason, confidence, and evidence string.
		mixedAuth, mixedReason := isMixedAuthHost(host)
		if !mixedAuth && hasEv && (evRec.MixedAuth || evRec.Status == "auth_mixed") {
			mixedAuth = true
			mixedReason = cmp.Or(evRec.Summary, "authentication redirect or session cookie detected")
		}

		switch {
		case probeStatus == "degraded_direct" || (cfg.BypassGuardEnabled && (probeStatus == "filtered" || probeStatus == "sanctioned")):
			cand.SuppressionReason = probeStatus
			cand.EvidenceStatus = probeStatus
			cand.Evidence = "suppressed: Iran probe reports " + probeStatus
		case cfg.BypassGuardEnabled && !mixedAuth && protectedBypassHost(host):
			cand.SuppressionReason = "protected_host"
			cand.Evidence = "suppressed: protected storefront, API, community or authentication host"
		case mixedAuth:
			cand.Eligible = false
			cand.Confidence = "low"
			cand.SuppressionReason = "mixed_auth_host"
			cand.EvidenceStatus = "auth_mixed"
			cand.Evidence = "suppressed: " + mixedReason

		case hasHlth && hlth.anyFail:
			cand.Eligible = false
			cand.Confidence = "low"
			cand.SuppressionReason = "blocked_direct"
			cand.EvidenceStatus = "blocked_direct"
			cand.Evidence = "suppressed: " + hlth.failSummary

		case hasEv && (isEvidenceRecordStale(evRec, now) || !p.approvedDownloadArtifact(host, evRec.TargetPath)):
			cand.Eligible = false
			cand.Confidence = "none"
			cand.SuppressionReason = "stale_evidence"
			cand.EvidenceStatus = "stale"
			cand.Evidence = "suppressed: bounded download evidence is stale and requires refresh"

		case hasEv && evRec.Status != "verified_direct":
			cand.Eligible = false
			cand.EvidenceStatus = evRec.Status
			switch evRec.Status {
			case "blocked_direct":
				cand.Confidence = "low"
				cand.SuppressionReason = "blocked_direct"
			case "tls_failed":
				cand.Confidence = "low"
				cand.SuppressionReason = "tls_failed"
			case "content_mismatch":
				cand.Confidence = "low"
				cand.SuppressionReason = "content_mismatch"
			case "homepage_insufficient":
				cand.Confidence = "low"
				cand.SuppressionReason = "homepage_insufficient"
			case "stale":
				cand.Confidence = "none"
				cand.SuppressionReason = "stale_evidence"
			default:
				cand.Confidence = "none"
				cand.SuppressionReason = "evidence_unavailable"
			}
			cand.Evidence = "suppressed: " + cmp.Or(evRec.Summary, evRec.Status)

		case hasEv && evRec.Status == "verified_direct" && (!evRec.DirectOK || !evRec.EdgeOK || !evRec.ContentMatch || !evRec.TLSMatch || evRec.TargetPath == "" || evRec.TargetPath == "/"):
			cand.Eligible = false
			cand.Confidence = "low"
			cand.SuppressionReason = "homepage_insufficient"
			cand.EvidenceStatus = "homepage_insufficient"
			cand.Evidence = "suppressed: incomplete bounded artifact or TLS verification"

		case !hasEv && hasHlth && hlth.hasStale && !hlth.hasFresh:
			cand.Eligible = false
			cand.Confidence = "none"
			cand.SuppressionReason = "stale_evidence"
			cand.EvidenceStatus = "stale"
			cand.Evidence = "suppressed: health observations are stale"

		case !hasEv:
			cand.Eligible = false
			if hasProbe && probeStatus == "open" {
				cand.Confidence = "low"
				cand.SuppressionReason = "homepage_insufficient"
				cand.EvidenceStatus = "homepage_insufficient"
				cand.Evidence = "suppressed: reachable homepage probe alone is insufficient; bounded download artifact check required"
			} else if hasProbe && (probeStatus == "filtered" || probeStatus == "sanctioned") {
				cand.Confidence = "low"
				cand.SuppressionReason = "blocked_direct"
				cand.EvidenceStatus = "blocked_direct"
				cand.Evidence = fmt.Sprintf("suppressed: domain probe reports %s from Iran vantage", probeStatus)
			} else {
				cand.Confidence = "none"
				cand.SuppressionReason = "evidence_unavailable"
				cand.EvidenceStatus = "unavailable"
				cand.Evidence = "suppressed: bounded download evidence unavailable"
			}

		case evRec.EdgeNodeID != a.primaryNodeID:
			cand.SuppressionReason = "edge_changed"
			cand.Evidence = "observed edge differs from checked edge"
		case cfg.BypassGuardEnabled && !bypassDownloadProfile(st.ClosedUp, st.ClosedDown, st.ClosedConns):
			cand.SuppressionReason = "insufficient_download_profile"
			cand.EvidenceStatus = "verified_direct"
			cand.Evidence = fmt.Sprintf("suppressed: need ≥2 closed connections, ≥20 MiB downloaded, ≥5 MiB average and ≥80%% downstream (%d bytes/connection)", cand.AvgBytesPerConn)
		case !repeatedLarge:
			cand.Eligible = false
			cand.Confidence = "low"
			cand.SuppressionReason = "insufficient_transfers"
			cand.EvidenceStatus = "verified_direct"
			cand.Evidence = fmt.Sprintf("suppressed: insufficient repeated large downstream transfers (down %.1f%%, large=%d)", cand.DownstreamSharePct, largeTransfers)

		case cand.RecheckStatus == "degraded" && cand.RollbackRecommended:
			cand.Eligible = false
			cand.Confidence = "low"
			cand.SuppressionReason = "degraded_recheck"
			cand.EvidenceStatus = "blocked_direct"
			cand.Evidence = "suppressed: previous bypass recheck detected access degradation"

		default:
			cand.Eligible = true
			cand.EvidenceStatus = "verified_direct"
			if hasEv && evRec.Summary != "" {
				cand.Evidence = evRec.Summary
			} else {
				cand.Evidence = fmt.Sprintf("verified direct IR and edge bounded download (%d large transfers, %.1f%% downstream)", largeTransfers, cand.DownstreamSharePct)
			}
			if (largeTransfers >= 3 || suspect) && downShare >= 0.90 && (estSavings != nil || st.ExpensiveBytes > 0) {
				cand.Confidence = "high"
			} else {
				cand.Confidence = "medium"
			}
			if costStatus == "unavailable" {
				cand.Evidence += "; B3 cost estimate unavailable"
			} else if costStatus == "stale" {
				cand.Evidence += "; B3 cost estimate stale"
			}
		}

		cand.RankScore = computeDownloadRankScore(down, downShare, largeTransfers, a.viaXray, st.ExpensiveBytes, savingsFloat)
		candidates = append(candidates, cand)
	}

	slices.SortFunc(candidates, func(a, b analyticsBypassCandidate) int {
		if a.Eligible != b.Eligible {
			if a.Eligible {
				return -1
			}
			return 1
		}
		if a.RankScore != b.RankScore {
			if a.RankScore > b.RankScore {
				return -1
			}
			return 1
		}
		if a.Down != b.Down {
			if a.Down > b.Down {
				return -1
			}
			return 1
		}
		if a.Total != b.Total {
			if a.Total > b.Total {
				return -1
			}
			return 1
		}
		return strings.Compare(a.Dest, b.Dest)
	})

	if len(candidates) > maxAnalyticsBypassCandidates {
		candidates = candidates[:maxAnalyticsBypassCandidates]
	}

	forecastSum := new(big.Rat)
	forecastScale := 0
	forecastCurrency := ""
	forecastHasSavings := false
	forecastConflict := false

	for _, c := range candidates {
		if !c.Eligible {
			continue
		}
		roi.PotentialSavingsBytes += c.Total
		if c.EstimatedSavings != nil && c.Currency != "" {
			r, sc, err := parseNonNegativeDecimal(*c.EstimatedSavings)
			if err == nil {
				if forecastCurrency != "" && forecastCurrency != c.Currency {
					forecastConflict = true
				} else {
					forecastCurrency = c.Currency
					forecastSum.Add(forecastSum, r)
					if sc > forecastScale {
						forecastScale = sc
					}
					forecastHasSavings = true
				}
			}
		}
	}
	if forecastHasSavings && !forecastConflict {
		s := formatRatDecimal(forecastSum, forecastScale)
		roi.ForecastSavings = &s
		roi.ForecastCurrency = forecastCurrency
	}
	roi.BypassCandidates = candidates
	return roi, nil
}

func isEvidenceRecordStale(rec store.DownloadEvidenceRecord, now time.Time) bool {
	if rec.ObservedAt <= 0 {
		return true
	}
	now = now.UTC()
	obs := time.UnixMilli(rec.ObservedAt).UTC()
	if obs.After(now) {
		return true
	}
	if rec.ExpiresAt <= now.UnixMilli() {
		return true
	}
	return now.Sub(obs) > DownloadEvidenceFreshTTL
}

func mergeInt64Sorted(a, b []int64) []int64 {
	seen := make(map[int64]struct{}, len(a)+len(b))
	out := make([]int64, 0, len(a)+len(b))
	for _, id := range a {
		if id <= 0 {
			continue
		}
		if _, ok := seen[id]; !ok {
			seen[id] = struct{}{}
			out = append(out, id)
		}
	}
	for _, id := range b {
		if id <= 0 {
			continue
		}
		if _, ok := seen[id]; !ok {
			seen[id] = struct{}{}
			out = append(out, id)
		}
	}
	slices.Sort(out)
	return out
}

func (p *Panel) probeDownloadFromNode(ctx context.Context, n *store.Node, spec probe.DownloadProbeSpec) (probe.DownloadProbeResult, error) {
	_, _, customFn := p.downloadHooks()
	if customFn != nil {
		return customFn(ctx, n, spec)
	}
	return p.approvedArtifact(ctx, n, spec)
}

// EvaluateDownloadEvidence validates an approved bounded HTTPS target, probes direct Iranian
// and current edge vantages in parallel, verifies TLS and content parity, and persists evidence.
func (p *Panel) EvaluateDownloadEvidence(ctx context.Context, req DownloadEvidenceRequest) (DownloadEvidenceResult, error) {
	if p == nil || p.DB == nil {
		return DownloadEvidenceResult{}, errors.New("panel database unavailable")
	}
	if !p.approvedDownloadArtifact(req.Domain, req.TargetPath) {
		return DownloadEvidenceResult{}, errors.New("approved artifact unavailable")
	}
	spec := probe.DownloadProbeSpec{
		Host:                req.Domain,
		Path:                req.TargetPath,
		ApprovedPaths:       []string{req.TargetPath},
		RangeEnd:            req.RangeEnd,
		MinBytes:            req.MinBytes,
		MaxBytes:            req.MaxBytes,
		AllowedContentTypes: req.AllowedContentTypes,
		ExpectedSHA256:      req.ExpectedSHA256,
		ExpectedPrefix:      req.ExpectedPrefix,
		RequireRangeSupport: req.RequireRangeSupport,
	}
	target, err := probe.ValidateDownloadTarget(spec)
	if err != nil {
		return DownloadEvidenceResult{}, err
	}

	now := p.downloadNow()
	snap, err := p.DB.ReviewSnapshot(ctx, target.Host)
	if err != nil {
		return DownloadEvidenceResult{}, fmt.Errorf("read policy snapshot: %w", err)
	}

	s := p.loadDiscoverySettings()
	// A discovery fallback can be unrelated to this download. Use the actual
	// highest-volume edge observed for this exact host, including on recheck.
	var observedEdge int64
	err = p.DB.Pool.QueryRow(ctx, `SELECT node_id FROM roll_domain_traffic
 WHERE bucket >= $1 AND bucket < $2 AND lower(rtrim(dest,'.'))=$3 AND node_id>0
 GROUP BY node_id HAVING sum(down)>0 ORDER BY sum(down) DESC,node_id LIMIT 1`, now.Add(-24*time.Hour), now, target.Host).Scan(&observedEdge)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return DownloadEvidenceResult{}, err
	}
	if observedEdge == 0 {
		if last, readErr := p.DB.GetDownloadEvidence(ctx, target.Host); readErr == nil && last != nil && !isEvidenceRecordStale(*last, now) {
			observedEdge = last.EdgeNodeID
		}
	}
	s.ForeignNodeID = observedEdge
	irNode, edgeNode, verr := p.selectVantageNodes(s)
	if verr == nil && (observedEdge == 0 || irNode.ID == edgeNode.ID || (!edgeNode.L7 && !edgeNode.L4) || (s.IRNodeID == 0 && !strings.EqualFold(p.monitorCountry(irNode), "IR"))) {
		verr = errors.New("unverified download vantage")
	}
	if verr != nil {
		cmpRes := probe.DownloadComparisonResult{
			Status:     "unavailable",
			Confidence: "none",
			Summary:    "direct Iranian or edge vantage unavailable",
			Reasons:    []string{"vantage_unavailable"},
		}
		rec := store.DownloadEvidenceRecord{
			Domain:     target.Host,
			TargetPath: target.Path,
			Status:     cmpRes.Status,
			Confidence: cmpRes.Confidence,
			Summary:    cmpRes.Summary,
			MixedAuth:  req.MixedAuth,
			ObservedAt: now.UnixMilli(),
			ExpiresAt:  now.Add(DownloadEvidenceFreshTTL).UnixMilli(),
			PolicyRev:  snap.Revision,
		}
		if err := p.DB.SaveDownloadEvidence(ctx, rec); err != nil {
			return DownloadEvidenceResult{}, err
		}
		return DownloadEvidenceResult{Record: rec, Comparison: cmpRes}, nil
	}

	var (
		directRes, edgeRes probe.DownloadProbeResult
		directErr, edgeErr error
		wg                 sync.WaitGroup
	)
	wg.Add(2)
	go func() {
		defer wg.Done()
		directRes, directErr = p.probeDownloadFromNode(ctx, irNode, spec)
	}()
	go func() {
		defer wg.Done()
		edgeRes, edgeErr = p.probeDownloadFromNode(ctx, edgeNode, spec)
	}()
	wg.Wait()

	if directErr != nil {
		directRes.Outcome = "unknown"
		directRes.FailureReason = "direct_unavailable"
	}
	if edgeErr != nil {
		edgeRes.Outcome = "unknown"
		edgeRes.FailureReason = "edge_unavailable"
	}

	var cmpRes probe.DownloadComparisonResult
	if directRes.Outcome == "unknown" || edgeRes.Outcome == "unknown" {
		cmpRes = probe.DownloadComparisonResult{
			Status:     "unavailable",
			Confidence: "none",
			Summary:    fmt.Sprintf("bounded download probe unavailable (ir=%s, edge=%s)", cmp.Or(directRes.FailureReason, directRes.Outcome), cmp.Or(edgeRes.FailureReason, edgeRes.Outcome)),
			Reasons:    []string{"probe_unavailable"},
		}
	} else {
		cmpRes = probe.CompareDownloadEvidence(directRes, edgeRes, now, DownloadEvidenceFreshTTL)
	}

	if mixed, why := isMixedAuthHost(target.Host); req.MixedAuth || mixed {
		cmpRes.Status = "auth_mixed"
		cmpRes.Confidence = "low"
		if why != "" {
			cmpRes.Summary = "mixed authentication/download host: " + why
		} else if cmpRes.Summary == "" {
			cmpRes.Summary = "mixed authentication/download host suppressed"
		}
	}

	// Expose only the classification; network errors may include addresses or URLs.
	cmpRes.Summary = "bounded download comparison: " + cmpRes.Status
	cmpRes.Reasons = nil
	directJSON, _ := json.Marshal(directRes)
	edgeJSON, _ := json.Marshal(edgeRes)
	rec := store.DownloadEvidenceRecord{
		Domain:       target.Host,
		TargetPath:   target.Path,
		Status:       cmpRes.Status,
		Confidence:   cmpRes.Confidence,
		Summary:      cmpRes.Summary,
		MixedAuth:    req.MixedAuth || cmpRes.Status == "auth_mixed",
		DirectOK:     cmpRes.DirectOK,
		EdgeOK:       cmpRes.EdgeOK,
		ContentMatch: cmpRes.ContentMatch,
		TLSMatch:     cmpRes.TLSMatch,
		DirectNodeID: irNode.ID,
		EdgeNodeID:   edgeNode.ID,
		DirectResult: directJSON,
		EdgeResult:   edgeJSON,
		ObservedAt:   now.UnixMilli(),
		ExpiresAt:    now.Add(DownloadEvidenceFreshTTL).UnixMilli(),
		PolicyRev:    snap.Revision,
	}
	if err := p.DB.SaveDownloadEvidence(ctx, rec); err != nil {
		return DownloadEvidenceResult{}, fmt.Errorf("save download evidence: %w", err)
	}

	obs := []HealthObservationV1{
		{
			SchemaVersion:  1,
			ObservedAt:     now.UTC().Format(time.RFC3339),
			ExpiresAt:      now.Add(DownloadEvidenceFreshTTL).UTC().Format(time.RFC3339),
			VantageID:      fmt.Sprintf("direct_ir_node_%d", irNode.ID),
			ResolverID:     irNode.ID,
			EdgeID:         irNode.ID,
			Hostname:       target.Host,
			Protocol:       "https",
			Stage:          "download_range",
			Outcome:        cmp.Or(directRes.Outcome, "unknown"),
			LatencyMS:      float64(directRes.LatencyMS),
			Synthetic:      true,
			PolicyRevision: snap.Revision,
		},
		{
			SchemaVersion:  1,
			ObservedAt:     now.UTC().Format(time.RFC3339),
			ExpiresAt:      now.Add(DownloadEvidenceFreshTTL).UTC().Format(time.RFC3339),
			VantageID:      fmt.Sprintf("edge_node_%d", edgeNode.ID),
			ResolverID:     edgeNode.ID,
			EdgeID:         edgeNode.ID,
			Hostname:       target.Host,
			Protocol:       "https",
			Stage:          "download_range",
			Outcome:        cmp.Or(edgeRes.Outcome, "unknown"),
			LatencyMS:      float64(edgeRes.LatencyMS),
			Synthetic:      true,
			PolicyRevision: snap.Revision,
		},
	}

	return DownloadEvidenceResult{
		Record:             rec,
		Comparison:         cmpRes,
		DirectResult:       directRes,
		EdgeResult:         edgeRes,
		HealthObservations: obs,
	}, nil
}

// RecheckBypassDomain re-verifies a bypassed domain using an approved bounded HTTPS check
// and real post-bypass traffic telemetry, offering a revision-guarded M5 rollback preview
// if access degrades.
func (p *Panel) RecheckBypassDomain(ctx context.Context, actor string, req BypassRecheckRequest) (BypassRecheckResult, error) {
	if p == nil || p.DB == nil {
		return BypassRecheckResult{}, errors.New("panel database unavailable")
	}
	domain, ok := probe.Domain(req.Domain)
	if !ok {
		return BypassRecheckResult{}, errors.New("enter a valid DNS name")
	}
	actor = cmp.Or(strings.TrimSpace(actor), "admin")
	now := p.downloadNow()

	snap, err := p.DB.ReviewSnapshot(ctx, domain)
	if err != nil {
		return BypassRecheckResult{}, fmt.Errorf("read policy snapshot: %w", err)
	}
	eff := evaluateEffectiveRoute(snap.Groups, snap.Nodes, snap.Bypass, p.geoSite(), domain)

	// Locate the latest global_bypass operation to anchor measured traffic delta and rollback preview.
	var op *store.ReviewOperation
	if id := strings.TrimSpace(req.OperationID); id != "" {
		found, err := p.DB.ReviewOperation(ctx, id)
		if err != nil {
			return BypassRecheckResult{}, err
		}
		if !strings.EqualFold(found.Domain, domain) || found.Action != "global_bypass" {
			return BypassRecheckResult{}, store.ErrSettingConflict
		}
		op = &found
	} else if hist, err := p.DB.ReviewHistory(ctx, domain, 10, 0); err == nil {
		for i := range hist {
			if hist[i].Action == "global_bypass" {
				op = &hist[i]
				break
			}
		}
	}

	var iranNodeIDs []int64
	for _, n := range snap.Nodes {
		if strings.EqualFold(p.monitorCountry(n), "IR") {
			iranNodeIDs = append(iranNodeIDs, n.ID)
		}
	}

	var measured *store.DomainMeasuredTrafficDelta
	if op != nil && op.CreatedAt > 0 {
		delta, derr := p.DB.MeasureDomainTrafficDelta(ctx, domain, time.Unix(op.CreatedAt, 0).UTC(), now, iranNodeIDs)
		if derr == nil {
			measured = &delta
		}
	}

	targetPath := strings.TrimSpace(req.TargetPath)
	if targetPath == "" {
		if prev, err := p.DB.GetDownloadEvidence(ctx, domain); err == nil && prev != nil {
			targetPath = strings.TrimSpace(prev.TargetPath)
		}
	}

	if targetPath == "" {
		var approved map[string]probe.DownloadProbeSpec
		if err := p.DB.GetJSON("packetway.c.artifacts", &approved); err != nil {
			return BypassRecheckResult{}, err
		}
		targetPath = approved[domain].Path
	}
	res := BypassRecheckResult{
		Domain:          domain,
		EffectiveRoute:  eff,
		MeasuredTraffic: measured,
		CheckedAt:       now.UnixMilli(),
	}
	if op != nil {
		res.OperationID = op.ID
	}

	telemetryDegraded := measured != nil && measured.SufficientSample &&
		measured.PostFailedConns >= recheckDegradedMinFailedConns &&
		measured.PostFailureRatePct >= recheckDegradedFailureRatePct

	if targetPath == "" {
		if telemetryDegraded {
			res.Status = "degraded"
			res.Degraded = true
			res.RollbackOffered = op != nil
			res.Reason = fmt.Sprintf("post-bypass failure rate degraded to %.1f%% (%d failed connections)", measured.PostFailureRatePct, measured.PostFailedConns)
		} else {
			res.Status = "unavailable"
			res.Reason = "no approved controlled artifact path available for bounded download recheck"
		}
	} else {
		evRes, err := p.EvaluateDownloadEvidence(ctx, DownloadEvidenceRequest{
			Domain:              domain,
			TargetPath:          targetPath,
			ApprovedPaths:       req.ApprovedPaths,
			RangeEnd:            req.RangeEnd,
			MinBytes:            req.MinBytes,
			MaxBytes:            req.MaxBytes,
			AllowedContentTypes: req.AllowedContentTypes,
			ExpectedSHA256:      req.ExpectedSHA256,
			ExpectedPrefix:      req.ExpectedPrefix,
			RequireRangeSupport: req.RequireRangeSupport,
		})
		if err != nil {
			return BypassRecheckResult{}, err
		}
		cmpCopy := evRes.Comparison
		res.Evidence = &cmpCopy

		switch evRes.Comparison.Status {
		case "verified_direct":
			if telemetryDegraded {
				res.Status = "degraded"
				res.Degraded = true
				res.RollbackOffered = op != nil
				res.Reason = fmt.Sprintf("bounded download passed but post-bypass traffic failure rate degraded to %.1f%%", measured.PostFailureRatePct)
			} else {
				res.Status = "healthy"
				res.Degraded = false
				res.RollbackOffered = false
				res.Reason = evRes.Comparison.Summary
			}
		case "unavailable", "edge_failed":
			if telemetryDegraded {
				res.Status = "degraded"
				res.Degraded = true
				res.RollbackOffered = op != nil
				res.Reason = fmt.Sprintf("post-bypass failure rate degraded to %.1f%% (%s)", measured.PostFailureRatePct, evRes.Comparison.Summary)
			} else {
				res.Status = "unavailable"
				res.Reason = evRes.Comparison.Summary
			}
		default:
			res.Status = "degraded"
			res.Degraded = true
			res.RollbackOffered = op != nil
			res.Reason = evRes.Comparison.Summary
		}
	}

	if res.RollbackOffered && op != nil {
		preview, perr := p.ReviewDiscoveredDomain(ctx, actor, DiscoveryReviewRequest{
			Mode:       "preview",
			RollbackOf: op.ID,
		})
		if perr == nil && preview.OK {
			res.RollbackOf = op.ID
			res.ExpectedRevision = preview.Revision
			res.RollbackPreview = &preview
		} else {
			res.RollbackOffered = false
		}
	}

	if err := p.DB.SaveBypassRecheck(ctx, store.BypassRecheckRecord{
		Domain:              domain,
		OperationID:         res.OperationID,
		TargetPath:          targetPath,
		Status:              res.Status,
		Degraded:            res.Degraded,
		RollbackRecommended: res.RollbackOffered,
		Reason:              res.Reason,
		PolicyRevision:      snap.Revision,
		CheckedAt:           now.UnixMilli(),
		MeasuredTraffic:     measured,
	}); err != nil {
		return res, err
	}

	return res, nil
}

// analyticsBypassRecheck handles POST /api/v1/analytics/bypass/recheck (binding exposed for routes.go).
func (w *webServer) analyticsBypassRecheck(rw http.ResponseWriter, r *http.Request) {
	var req BypassRecheckRequest
	if err := readJSON(r, &req); err != nil {
		writeErr(rw, http.StatusBadRequest, err.Error())
		return
	}
	actor := "admin"
	if a := reqAdmin(r); a != nil && a.Username != "" {
		actor = a.Username
	}
	res, err := w.p.RecheckBypassDomain(r.Context(), actor, req)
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

// analyticsBypassEvidence handles POST /api/v1/analytics/bypass/evidence (binding exposed for routes.go).
func (w *webServer) analyticsBypassEvidence(rw http.ResponseWriter, r *http.Request) {
	var req DownloadEvidenceRequest
	if err := readJSON(r, &req); err != nil {
		writeErr(rw, http.StatusBadRequest, err.Error())
		return
	}
	res, err := w.p.EvaluateDownloadEvidence(r.Context(), req)
	if err != nil {
		writeErr(rw, http.StatusBadRequest, err.Error())
		return
	}
	res.Record.DirectResult = nil
	res.Record.EdgeResult = nil
	res.Record.Summary = res.Comparison.Status
	res.Comparison.Summary = res.Comparison.Status
	res.Comparison.Reasons = nil
	writeJSON(rw, res)
}
