package panel

import (
	"cmp"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/dnssrv"
	"github.com/Sir-MmD/dns-ui/internal/node"
	"github.com/Sir-MmD/dns-ui/internal/probe"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

const (
	maxStoredPathObservations = 2048
	maxStoredPathRecords      = 512
)

// PathPolicySnapshot captures the effective policy revision, eligible edge addresses,
// intended beta edges, and log-ingestion health used during a path verification cycle.
type PathPolicySnapshot struct {
	StandbyGroups        map[int64]*store.Group
	PolicyRevision       string
	EligibleEdgesByGroup map[int64]map[netip.Addr]int64
	AllEdgeIPs           map[netip.Addr]int64
	IntendedEdges        []int64
	VantageNodes         map[int64]*store.Node
	LogCoverage          *LogCoverageStatus
}

// PathProbeRecord is the correlated monitoring record for a single (vantage, resolver, protocol, target) check.
type PathProbeRecord struct {
	TestID                 string                    `json:"test_id"`
	VantageID              string                    `json:"vantage_id"`
	VantageNetwork         string                    `json:"vantage_network"`
	ResolverID             int64                     `json:"resolver_id"`
	ResolverAddr           string                    `json:"resolver_addr"`
	Protocol               string                    `json:"protocol"`
	TargetID               string                    `json:"target_id"`
	TargetKind             string                    `json:"target_kind"`
	GroupID                int64                     `json:"group_id"`
	EdgeID                 int64                     `json:"edge_id"`
	Hostname               string                    `json:"hostname"`
	ObservedAt             string                    `json:"observed_at"`
	ExpiresAt              string                    `json:"expires_at"`
	PolicyRevision         string                    `json:"policy_revision"`
	ObservedPolicyRevision string                    `json:"observed_policy_revision,omitempty"`
	ManagementHealthy      bool                      `json:"management_healthy"`
	Correlated             bool                      `json:"correlated"`
	CorrelationState       string                    `json:"correlation_state"` // confirmed | unconfirmed | intercepted | stale_logs | timestamp_mismatch | query_mismatch | unavailable | skipped
	StaleLogs              bool                      `json:"stale_logs,omitempty"`
	AnswerValid            bool                      `json:"answer_valid"`
	ResolvedIPs            []string                  `json:"resolved_ips,omitempty"`
	SelectedIP             string                    `json:"selected_ip,omitempty"`
	HTTPStatus             int                       `json:"http_status,omitempty"`
	ExitMarker             string                    `json:"exit_marker,omitempty"`
	DNSLatencyMS           float64                   `json:"dns_latency_ms"`
	ConnectLatencyMS       float64                   `json:"connect_latency_ms"`
	TLSLatencyMS           float64                   `json:"tls_latency_ms"`
	AppLatencyMS           float64                   `json:"app_latency_ms"`
	TotalLatencyMS         float64                   `json:"total_latency_ms"`
	Outcome                string                    `json:"outcome"` // pass | fail | unknown
	FailingStage           string                    `json:"failing_stage,omitempty"`
	Reason                 string                    `json:"reason,omitempty"`
	Observations           []probe.HealthObservation `json:"observations,omitempty"`
}

// PathCoverage describes vantage, network, resolver correlation, and log freshness coverage.
type PathCoverage struct {
	State              string   `json:"state"` // complete | partial | unknown | unavailable
	Unavailable        bool     `json:"unavailable"`
	SuppressAutomation bool     `json:"suppress_automation"`
	DistinctNetworks   int      `json:"distinct_networks"`
	RequiredNetworks   int      `json:"required_networks"`
	ActiveVantages     int      `json:"active_vantages"`
	ExpectedVantages   int      `json:"expected_vantages"`
	MissingVantages    []string `json:"missing_vantages,omitempty"`
	MissingNetworks    []string `json:"missing_networks,omitempty"`
	StaleResolvers     []int64  `json:"stale_resolvers,omitempty"`
	UnconfirmedQueries int      `json:"unconfirmed_queries,omitempty"`
	Gaps               []string `json:"gaps,omitempty"`
}

// BetaReadiness gates beta expansion on fresh end-to-end passing samples through
// every advertised resolver (UDP and TCP), every intended edge, a direct control,
// and at least the required independent Iranian networks.
type BetaReadiness struct {
	Ready              bool     `json:"ready"`
	RequiredResolvers  []int64  `json:"required_resolvers"`
	VerifiedResolvers  []int64  `json:"verified_resolvers"`
	MissingResolvers   []int64  `json:"missing_resolvers,omitempty"`
	RequiredEdges      []int64  `json:"required_edges"`
	VerifiedEdges      []int64  `json:"verified_edges"`
	MissingEdges       []int64  `json:"missing_edges,omitempty"`
	DistinctNetworksOK bool     `json:"distinct_networks_ok"`
	DirectControlOK    bool     `json:"direct_control_ok"`
	UDPAndTCPOK        bool     `json:"udp_and_tcp_ok"`
	BlockingReasons    []string `json:"blocking_reasons,omitempty"`
}

// PathHealthReport is the aggregated A3 path verification health state and v1 observation feed.
type PathHealthReport struct {
	Enabled            bool                      `json:"enabled"`
	EvaluatedAt        string                    `json:"evaluated_at"`
	PolicyRevision     string                    `json:"policy_revision,omitempty"`
	Status             string                    `json:"status"` // pass | fail | unknown | unavailable
	Unavailable        bool                      `json:"unavailable"`
	SuppressAutomation bool                      `json:"suppress_automation"`
	Coverage           PathCoverage              `json:"coverage"`
	BetaReadiness      BetaReadiness             `json:"beta_readiness"`
	Results            []PathProbeRecord         `json:"results"`
	Observations       []probe.HealthObservation `json:"observations"`
}

type panelPathState struct {
	mu        sync.RWMutex
	hasConfig bool
	cfg       probe.PathConfig

	report         PathHealthReport
	hasReport      bool
	records        []PathProbeRecord
	routingHistory []probe.HealthObservation
	lastSnapshot   PathPolicySnapshot
	scheduler      *PathScheduler
}

var panelPathStates sync.Map // *Panel -> *panelPathState

func (p *Panel) pathState() *panelPathState {
	if p == nil {
		return nil
	}
	if v, ok := panelPathStates.Load(p); ok {
		return v.(*panelPathState)
	}
	st := &panelPathState{}
	actual, _ := panelPathStates.LoadOrStore(p, st)
	return actual.(*panelPathState)
}

// ClosePathMonitor releases per-panel path monitor state (for shutdown or tests).
func (p *Panel) ClosePathMonitor() {
	if p == nil {
		return
	}
	panelPathStates.Delete(p)
}

// PathConfig loads the saved PacketWay A3 path verification configuration (default disabled).
func (p *Panel) PathConfig() (probe.PathConfig, error) {
	cfg := probe.DefaultPathConfig()
	if p == nil {
		return cfg, nil
	}
	if p.DB == nil {
		st := p.pathState()
		st.mu.RLock()
		defer st.mu.RUnlock()
		if st.hasConfig {
			return clonePathConfig(st.cfg), nil
		}
		return cfg, nil
	}
	settings, err := p.packetSettings()
	cfg = settings.Path
	if err != nil {
		return probe.PathConfig{}, err
	}
	cfg.Normalize()
	if cfg.Enabled {
		gen, err := config.ReadGeneral(p.DB)
		if err != nil {
			return cfg, err
		}
		d, err := config.ReadDNS(p.DB)
		if err != nil {
			return cfg, err
		}
		cfg = monitoredListeners(cfg, gen, d, p.localNodeID.Load())
		groups, err := p.DB.Groups()
		if err != nil {
			return cfg, err
		}
		cfg = withStandbyTargets(cfg, groups)
	}
	p.cachePathConfig(cfg)
	return cfg, nil
}

func (p *Panel) validatePathConfigAgainstStore(cfg probe.PathConfig, nodes []*store.Node, groups []*store.Group) error {
	nodeByID := make(map[int64]*store.Node, len(nodes))
	for _, n := range nodes {
		if n != nil {
			nodeByID[n.ID] = n
		}
	}
	groupByID := make(map[int64]*store.Group, len(groups))
	for _, g := range groups {
		if g != nil {
			groupByID[g.ID] = g
		}
	}
	seen := map[int64]bool{}
	for _, v := range cfg.Vantages {
		if !v.Enabled {
			continue
		}
		if v.NodeID <= 0 {
			return fmt.Errorf("vantage %q needs a remote node", v.ID)
		}
		if seen[v.NodeID] {
			return fmt.Errorf("duplicate vantage node")
		}
		seen[v.NodeID] = true
		n := nodeByID[v.NodeID]
		if n == nil || n.Local || !n.Enabled || !n.Joined {
			return fmt.Errorf("vantage %q references unknown or inactive node %d", v.ID, v.NodeID)
		}
		if cc := p.monitorCountry(n); !strings.EqualFold(cc, "IR") {
			return fmt.Errorf("vantage %q node %d must be located in IR (got %s)", v.ID, v.NodeID, cc)
		}
	}
	for _, r := range cfg.Resolvers {
		n := nodeByID[r.ID]
		if n == nil || !n.Enabled {
			return fmt.Errorf("resolver %d references unknown or disabled node", r.ID)
		}
		addr, err := netip.ParseAddrPort(r.Address)
		if err != nil || (addr.Addr().Unmap().String() != n.Addr && addr.Addr().String() != n.Addr6) {
			return fmt.Errorf("resolver %d address is not enrolled", r.ID)
		}
		if !n.Local && !n.DNS {
			return fmt.Errorf("resolver node %d does not have DNS enabled", r.ID)
		}
	}
	canaries := map[int64]bool{}
	for _, t := range cfg.Targets {
		if t.Kind == probe.PathTargetKindL4 {
			if canaries[t.GroupID] {
				return errors.New("only one L4 canary per group is allowed")
			}
			canaries[t.GroupID] = true
			if !validCanary(groupByID[t.GroupID], t) {
				return fmt.Errorf("L4 target %q needs a dedicated exact hostname, expected body and matching TCP bindings", t.ID)
			}
			for _, v := range cfg.Vantages {
				if v.Enabled {
					if ip, err := netip.ParseAddr(v.SourceIP); err != nil || !ip.Is4() || !probe.PublicIP(ip) || nodeByID[v.NodeID].Addr != v.SourceIP {
						return errors.New("L4 monitoring requires dedicated public IPv4 vantage addresses")
					}
				}
			}
			continue
		}
		if t.Kind != probe.PathTargetKindL7 {
			continue
		}
		g := groupByID[t.GroupID]
		if g == nil || !g.Enabled {
			return fmt.Errorf("l7 target %q references unknown or disabled group %d", t.ID, t.GroupID)
		}
		if g.Layer != "" && !strings.EqualFold(g.Layer, "L7") {
			return fmt.Errorf("l7 target %q references non-L7 group %d (%s)", t.ID, t.GroupID, g.Layer)
		}
	}
	return nil
}

func (p *Panel) cachePathConfig(cfg probe.PathConfig) {
	st := p.pathState()
	st.mu.Lock()
	defer st.mu.Unlock()
	st.hasConfig = true
	st.cfg = clonePathConfig(cfg)
}

// SyntheticProbeSecret derives a deterministic HMAC key for authenticating EDNS0 synthetic
// probe markers between the panel, vantage nodes, and resolver nodes.
func (p *Panel) SyntheticProbeSecret() string {
	if p == nil {
		return ""
	}
	key := p.relaySecret()
	if len(key) == 0 {
		return ""
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("packetway-path-synthetic-v1"))
	return hex.EncodeToString(mac.Sum(nil))
}

// SyntheticConfigForNode returns the dnssrv.SyntheticConfig to sync to local or remote DNS resolvers.
func (p *Panel) SyntheticConfigForNode(_ int64) dnssrv.SyntheticConfig {
	cfg, err := p.PathConfig()
	if err != nil || !cfg.Enabled {
		return dnssrv.SyntheticConfig{}
	}
	var sources []string
	seen := make(map[string]bool)
	addSource := func(raw string) {
		raw = strings.TrimSpace(raw)
		if raw == "" || seen[raw] {
			return
		}
		seen[raw] = true
		sources = append(sources, raw)
	}
	var nodes []*store.Node
	if p.DB != nil {
		nodes, _ = p.DB.Nodes()
	}
	nodeByID := make(map[int64]*store.Node, len(nodes))
	for _, n := range nodes {
		if n != nil {
			nodeByID[n.ID] = n
		}
	}
	for _, v := range cfg.Vantages {
		if !v.Enabled {
			continue
		}
		addSource(v.SourceIP)
		if n := nodeByID[v.NodeID]; n != nil {
			addSource(n.Addr)
			addSource(n.Addr6)
		}
	}
	rev := ""
	if ver := p.pathRevision(); ver > 0 {
		rev = strconv.FormatInt(ver, 10)
	}
	return dnssrv.SyntheticConfig{
		Enabled:        true,
		AllowedSources: sources,
		Secret:         p.SyntheticProbeSecret(),
		PolicyRevision: rev,
	}
}

// SetPathHealthReport stores a computed PathHealthReport on the panel (used by scheduler and tests).
func (p *Panel) SetPathHealthReport(report PathHealthReport) {
	if p == nil {
		return
	}
	st := p.pathState()
	st.mu.Lock()
	st.report = report
	st.hasReport = true
	st.mu.Unlock()
}

// PathHealthReport returns the current path health report evaluated at now, ensuring stale
// or missing observations always produce an explicit unavailable/unknown state.
func (p *Panel) PathHealthReport(now time.Time) PathHealthReport {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	now = now.UTC()
	if p == nil {
		return BuildPathHealthReport(probe.DefaultPathConfig(), PathPolicySnapshot{}, nil, now)
	}
	st := p.pathState()
	st.mu.RLock()
	cfg := st.cfg
	hasCfg := st.hasConfig
	records := append([]PathProbeRecord(nil), st.records...)
	snap := st.lastSnapshot
	cachedReport := st.report
	hasReport := st.hasReport
	st.mu.RUnlock()

	if rev := p.pathRevision(); rev > 0 && (snap.PolicyRevision != strconv.FormatInt(rev, 10) || hasReport && cachedReport.PolicyRevision != snap.PolicyRevision) {
		return BuildPathHealthReport(cfg, PathPolicySnapshot{}, nil, now)
	}
	if !hasCfg {
		if loaded, err := p.PathConfig(); err == nil {
			cfg = loaded
		} else {
			cfg = probe.DefaultPathConfig()
		}
		if !cfg.Enabled && hasReport && cachedReport.Enabled {
			cfg.Enabled = true
		}
	}
	if len(records) == 0 && hasReport {
		// Re-check expiration on a directly injected report (e.g. unit tests calling SetPathHealthReport).
		if !cachedReport.Enabled {
			return cachedReport
		}
		freshObs := filterFreshObservations(cachedReport.Observations, now)
		if len(freshObs) == len(cachedReport.Observations) && len(cachedReport.Results) > 0 {
			return cachedReport
		}
		return BuildPathHealthReport(cfg, snap, cachedReport.Results, now)
	}
	return BuildPathHealthReport(cfg, snap, records, now)
}

// PathHealthObservations returns the current internal v1 HealthObservation slice for Phases B/C
// and observability consumers. Expired observations are excluded and unavailable/missing coverage
// is explicitly represented.
func (p *Panel) PathHealthObservations(now time.Time) []probe.HealthObservation {
	rep := p.PathHealthReport(now)
	out := make([]probe.HealthObservation, len(rep.Observations))
	copy(out, rep.Observations)
	return out
}

// PathBetaReady returns the beta-expansion readiness gate evaluated at now.
func (p *Panel) PathBetaReady(now time.Time) BetaReadiness {
	return p.PathHealthReport(now).BetaReadiness
}

// PathShouldSuppressAutomation reports whether missing, stale, unknown, or failing path health
// should suppress automated routing/policy changes while preserving existing routing.
func (p *Panel) PathShouldSuppressAutomation(now time.Time) bool {
	return p.PathHealthReport(now).SuppressAutomation
}

// EvaluatePathProbeRecord correlates one vantage PathProbeResult with resolver synthetic
// observations, validates effective policy revision and eligible edge addresses, and emits
// v1 HealthObservation records with separate DNS, connect, TLS, and application timings.
func EvaluatePathProbeRecord(
	cfg probe.PathConfig,
	vantage probe.PathVantage,
	res probe.PathProbeResult,
	obsResp node.PathObservationsResponse,
	obsErr error,
	snap PathPolicySnapshot,
	now time.Time,
) PathProbeRecord {
	cfg.Normalize()
	now = now.UTC()
	observedAt := now
	if res.FinishedAtMS > 0 {
		observedAt = time.UnixMilli(res.FinishedAtMS).UTC()
	}
	ttl := time.Duration(cfg.ObservationTTLSeconds) * time.Second
	if ttl <= 0 {
		ttl = 15 * time.Minute
	}
	expiresAt := observedAt.Add(ttl)

	rec := PathProbeRecord{
		TestID:            res.TestID,
		VantageID:         vantage.ID,
		VantageNetwork:    vantage.Network,
		ResolverID:        res.ResolverID,
		ResolverAddr:      res.ResolverAddr,
		Protocol:          res.Protocol,
		TargetID:          res.TargetID,
		TargetKind:        res.TargetKind,
		GroupID:           res.GroupID,
		Hostname:          res.Hostname,
		ObservedAt:        observedAt.Format(time.RFC3339),
		ExpiresAt:         expiresAt.Format(time.RFC3339),
		PolicyRevision:    snap.PolicyRevision,
		ManagementHealthy: true,
		CorrelationState:  "skipped",
		ResolvedIPs:       append([]string(nil), res.ResolvedIPs...),
		SelectedIP:        res.SelectedIP,
		HTTPStatus:        res.HTTPStatus,
		ExitMarker:        res.ExitMarker,
		DNSLatencyMS:      res.DNSLatencyMS,
		ConnectLatencyMS:  res.ConnectLatencyMS,
		TLSLatencyMS:      res.TLSLatencyMS,
		AppLatencyMS:      res.AppLatencyMS,
		TotalLatencyMS:    res.TotalLatencyMS,
	}

	staleAfter := time.Duration(cfg.LogStaleAfterSeconds) * time.Second
	if staleAfter <= 0 {
		staleAfter = 2 * time.Minute
	}
	corrWindow := time.Duration(cfg.CorrelationWindowSec) * time.Second
	if corrWindow <= 0 {
		corrWindow = 15 * time.Second
	}

	// Check panel-level or resolver-level log staleness first.
	logsStale := false
	if snap.LogCoverage != nil {
		if snap.LogCoverage.State == "degraded" || snap.LogCoverage.State == "unknown" {
			logsStale = true
		} else if snap.LogCoverage.LastCommitAt > 0 && now.Sub(time.UnixMilli(snap.LogCoverage.LastCommitAt).UTC()) > staleAfter {
			logsStale = true
		}
	}
	if obsErr == nil {
		if obsResp.ServerTimeMS > 0 && now.Sub(time.UnixMilli(obsResp.ServerTimeMS).UTC()) > staleAfter {
			logsStale = true
		}
		if obsResp.LastUpdatedMS > 0 && now.Sub(time.UnixMilli(obsResp.LastUpdatedMS).UTC()) > staleAfter && len(obsResp.Observations) == 0 {
			logsStale = true
		}
	}

	// Step 1: DNS transport outcome.
	if !res.DNSOK {
		rec.Outcome = probe.HealthOutcomeFail
		rec.FailingStage = probe.PathStageDNS
		rec.Reason = res.Error
		if rec.Reason == "" {
			rec.Reason = "dns_query_failed"
		}
		rec.Observations = buildRecordObservations(rec, observedAt, expiresAt, res)
		return rec
	}

	// Step 2: Correlate test_id and timestamp against resolver observations.
	if obsErr != nil {
		rec.CorrelationState = "unavailable"
		rec.Outcome = probe.HealthOutcomeUnknown
		rec.FailingStage = probe.PathStageCorrelation
		rec.Reason = "resolver_observations_unavailable"
		rec.Observations = buildRecordObservations(rec, observedAt, expiresAt, res)
		return rec
	}
	if logsStale {
		rec.StaleLogs = true
		rec.CorrelationState = "stale_logs"
		rec.Outcome = probe.HealthOutcomeUnknown
		rec.FailingStage = probe.PathStageCorrelation
		rec.Reason = "stale_logs"
		rec.Observations = buildRecordObservations(rec, observedAt, expiresAt, res)
		return rec
	}

	var matched *dnssrv.SyntheticObservation
	for i := range obsResp.Observations {
		if obsResp.Observations[i].TestID == res.TestID {
			matched = &obsResp.Observations[i]
			break
		}
	}
	if matched == nil {
		rec.CorrelationState = "unconfirmed"
		rec.Outcome = probe.HealthOutcomeUnknown
		rec.FailingStage = probe.PathStageCorrelation
		rec.Reason = "intercepted_or_unconfirmed"
		rec.Observations = buildRecordObservations(rec, observedAt, expiresAt, res)
		return rec
	}

	// Verify timestamp proximity.
	if res.SentAtMS > 0 && matched.ObservedAtMS > 0 {
		delta := time.Duration(matched.ObservedAtMS-res.SentAtMS) * time.Millisecond
		if delta < 0 {
			delta = -delta
		}
		if delta > corrWindow {
			rec.CorrelationState = "timestamp_mismatch"
			rec.Outcome = probe.HealthOutcomeUnknown
			rec.FailingStage = probe.PathStageCorrelation
			rec.Reason = "timestamp_mismatch"
			rec.Observations = buildRecordObservations(rec, observedAt, expiresAt, res)
			return rec
		}
	}

	// Verify hostname and protocol match what the resolver actually received.
	transport := res.Protocol
	if transport == "doh_get" || transport == "doh_post" {
		transport = "doh"
	}
	if !strings.EqualFold(matched.Hostname, res.Hostname) || !strings.EqualFold(matched.Protocol, transport) {
		rec.CorrelationState = "query_mismatch"
		rec.Outcome = probe.HealthOutcomeUnknown
		rec.FailingStage = probe.PathStageCorrelation
		rec.Reason = "query_mismatch"
		rec.Observations = buildRecordObservations(rec, observedAt, expiresAt, res)
		return rec
	}

	// Verify the DNS reply was not rewritten in transit between resolver and vantage.
	if res.TargetKind == probe.PathTargetKindL4 && (matched.GroupID != res.GroupID || matched.VantageIP != vantage.SourceIP) {
		rec.Outcome = probe.HealthOutcomeUnknown
		rec.FailingStage = probe.PathStageCorrelation
		rec.Reason = "unconfirmed_canary_source"
		rec.Observations = buildRecordObservations(rec, observedAt, expiresAt, res)
		return rec
	}
	if !stringSetEqual(matched.Answers, res.ResolvedIPs) {
		rec.CorrelationState = "intercepted"
		rec.Outcome = probe.HealthOutcomeUnknown
		rec.FailingStage = probe.PathStageCorrelation
		rec.Reason = "answer_intercepted"
		rec.Observations = buildRecordObservations(rec, observedAt, expiresAt, res)
		return rec
	}

	rec.Correlated = true
	rec.CorrelationState = "confirmed"
	rec.ObservedPolicyRevision = matched.PolicyRevision
	if rec.PolicyRevision == "" {
		rec.PolicyRevision = matched.PolicyRevision
	}
	if matched.EdgeID > 0 {
		rec.EdgeID = matched.EdgeID
	}

	// Step 3: Compare policy revision and returned answer against eligible edges / direct control.
	if snap.PolicyRevision == "" || matched.PolicyRevision != snap.PolicyRevision {
		rec.AnswerValid = false
		rec.Outcome = probe.HealthOutcomeFail
		rec.FailingStage = probe.PathStageAnswer
		rec.Reason = "policy_revision_mismatch"
		rec.Observations = buildRecordObservations(rec, observedAt, expiresAt, res)
		return rec
	}

	if res.DNSPoisoned {
		rec.AnswerValid = false
		rec.Outcome = probe.HealthOutcomeFail
		rec.FailingStage = probe.PathStageAnswer
		rec.Reason = "dns_poisoned_answer"
		rec.Observations = buildRecordObservations(rec, observedAt, expiresAt, res)
		return rec
	}

	selectedAddr, parseErr := netip.ParseAddr(strings.TrimSpace(res.SelectedIP))
	if parseErr != nil {
		rec.AnswerValid = false
		rec.Outcome = probe.HealthOutcomeFail
		rec.FailingStage = probe.PathStageAnswer
		rec.Reason = "invalid_resolved_ip"
		rec.Observations = buildRecordObservations(rec, observedAt, expiresAt, res)
		return rec
	}
	selectedAddr = selectedAddr.Unmap()

	if res.TargetKind == probe.PathTargetKindL7 || res.TargetKind == probe.PathTargetKindL4 {
		eligible := snap.EligibleEdgesByGroup[res.GroupID]
		edgeID, ok := eligible[selectedAddr]
		if !ok {
			rec.AnswerValid = false
			rec.Outcome = probe.HealthOutcomeFail
			rec.FailingStage = probe.PathStageAnswer
			rec.Reason = "wrong_edge_answer"
			rec.Observations = buildRecordObservations(rec, observedAt, expiresAt, res)
			return rec
		}
		rec.EdgeID = edgeID
		rec.AnswerValid = true
	} else {
		// Direct control must NOT resolve to a proxy edge IP.
		if edgeID, isEdge := snap.AllEdgeIPs[selectedAddr]; isEdge {
			rec.EdgeID = edgeID
			rec.AnswerValid = false
			rec.Outcome = probe.HealthOutcomeFail
			rec.FailingStage = probe.PathStageAnswer
			rec.Reason = "direct_control_routed_to_edge"
			rec.Observations = buildRecordObservations(rec, observedAt, expiresAt, res)
			return rec
		}
		rec.EdgeID = 0
		rec.AnswerValid = true
	}

	// Step 4: Data path stages (connect -> tls -> app).
	if !res.ConnectOK {
		rec.Outcome = probe.HealthOutcomeFail
		rec.FailingStage = probe.PathStageConnect
		rec.Reason = res.Error
		if rec.Reason == "" {
			rec.Reason = "tcp_connect_failed"
		}
		rec.Observations = buildRecordObservations(rec, observedAt, expiresAt, res)
		return rec
	}
	if !res.TLSOK {
		rec.Outcome = probe.HealthOutcomeFail
		rec.FailingStage = probe.PathStageTLS
		rec.Reason = res.Error
		if rec.Reason == "" {
			rec.Reason = "tls_handshake_failed"
		}
		rec.Observations = buildRecordObservations(rec, observedAt, expiresAt, res)
		return rec
	}
	if !res.AppOK {
		rec.Outcome = probe.HealthOutcomeFail
		rec.FailingStage = probe.PathStageApp
		rec.Reason = res.Error
		if rec.Reason == "" {
			rec.Reason = "app_response_failed"
		}
		rec.Observations = buildRecordObservations(rec, observedAt, expiresAt, res)
		return rec
	}

	rec.Outcome = probe.HealthOutcomePass
	rec.FailingStage = ""
	rec.Reason = ""
	rec.Observations = buildRecordObservations(rec, observedAt, expiresAt, res)
	return rec
}

func buildRecordObservations(rec PathProbeRecord, observedAt, expiresAt time.Time, res probe.PathProbeResult) []probe.HealthObservation {
	base := probe.HealthObservation{
		VantageID:      rec.VantageID,
		ResolverID:     rec.ResolverID,
		GroupID:        rec.GroupID,
		EdgeID:         rec.EdgeID,
		Hostname:       rec.Hostname,
		Synthetic:      true,
		PolicyRevision: rec.PolicyRevision,
	}
	makeObs := func(proto, stage, outcome string, latency float64) probe.HealthObservation {
		o := base
		o.Protocol = proto
		o.Stage = stage
		o.Outcome = outcome
		o.LatencyMS = latency
		return probe.NewHealthObservation(observedAt, expiresAt, o)
	}

	var out []probe.HealthObservation
	dnsOutcome := probe.HealthOutcomeFail
	if res.DNSOK {
		dnsOutcome = probe.HealthOutcomePass
	}
	out = append(out, makeObs(rec.Protocol, probe.PathStageDNS, dnsOutcome, res.DNSLatencyMS))

	if res.DNSOK {
		corrOutcome := probe.HealthOutcomeUnknown
		if rec.Correlated {
			corrOutcome = probe.HealthOutcomePass
		}
		out = append(out, makeObs(rec.Protocol, probe.PathStageCorrelation, corrOutcome, 0))
	}
	if rec.Correlated {
		ansOutcome := probe.HealthOutcomeFail
		if rec.AnswerValid {
			ansOutcome = probe.HealthOutcomePass
		}
		out = append(out, makeObs(rec.Protocol, probe.PathStageAnswer, ansOutcome, 0))
	}
	if rec.Correlated && rec.AnswerValid {
		connOutcome := probe.HealthOutcomeFail
		if res.ConnectOK {
			connOutcome = probe.HealthOutcomePass
		}
		out = append(out, makeObs("tcp", probe.PathStageConnect, connOutcome, res.ConnectLatencyMS))
		if res.ConnectOK {
			tlsOutcome := probe.HealthOutcomeFail
			if res.TLSOK {
				tlsOutcome = probe.HealthOutcomePass
			}
			out = append(out, makeObs("tls", probe.PathStageTLS, tlsOutcome, res.TLSLatencyMS))
			if res.TLSOK {
				appOutcome := probe.HealthOutcomeFail
				if res.AppOK {
					appOutcome = probe.HealthOutcomePass
				}
				out = append(out, makeObs("https", probe.PathStageApp, appOutcome, res.AppLatencyMS))
			}
		}
	}

	out = append(out, makeObs(rec.Protocol, probe.PathStageComplete, rec.Outcome, res.TotalLatencyMS))
	return out
}

// BuildPathHealthReport aggregates fresh PathProbeRecords into coverage, beta-readiness gate,
// automation suppression signal, and validated v1 HealthObservations.
func BuildPathHealthReport(cfg probe.PathConfig, snap PathPolicySnapshot, records []PathProbeRecord, now time.Time) PathHealthReport {
	cfg.Normalize()
	now = now.UTC()
	reqNetworks := cfg.RequireDistinctNetworks
	if reqNetworks < 2 {
		reqNetworks = 2
	}

	rep := PathHealthReport{
		Enabled:        cfg.Enabled,
		EvaluatedAt:    now.Format(time.RFC3339),
		PolicyRevision: snap.PolicyRevision,
		Results:        []PathProbeRecord{},
		Observations:   []probe.HealthObservation{},
		Coverage: PathCoverage{
			State:            "unavailable",
			Unavailable:      true,
			RequiredNetworks: reqNetworks,
		},
		BetaReadiness: BetaReadiness{
			RequiredResolvers: []int64{},
			VerifiedResolvers: []int64{},
			RequiredEdges:     []int64{},
			VerifiedEdges:     []int64{},
		},
	}

	if !cfg.Enabled {
		rep.Status = "unavailable"
		rep.Unavailable = true
		rep.SuppressAutomation = false
		rep.Coverage.SuppressAutomation = false
		rep.BetaReadiness.BlockingReasons = []string{"path verification is disabled"}
		return rep
	}

	// Collect expected enabled vantages, networks, resolvers, and intended edges.
	expectedVantages := make(map[string]probe.PathVantage)
	expectedNetworks := make(map[string]string) // lowercase -> display name
	for _, v := range cfg.Vantages {
		if !v.Enabled {
			continue
		}
		expectedVantages[v.ID] = v
		if nk := strings.ToLower(strings.TrimSpace(v.Network)); nk != "" {
			expectedNetworks[nk] = v.Network
		}
	}
	rep.Coverage.ExpectedVantages = len(expectedVantages)

	requiredResolvers := make(map[int64]bool)
	for _, r := range cfg.Resolvers {
		if r.Enabled {
			requiredResolvers[r.ID] = true
			rep.BetaReadiness.RequiredResolvers = append(rep.BetaReadiness.RequiredResolvers, r.ID)
		}
	}
	slices.Sort(rep.BetaReadiness.RequiredResolvers)

	requiredEdgeSet := make(map[int64]bool)
	for _, id := range snap.IntendedEdges {
		if id > 0 {
			requiredEdgeSet[id] = true
		}
	}
	if len(requiredEdgeSet) == 0 {
		for _, byIP := range snap.EligibleEdgesByGroup {
			for _, id := range byIP {
				if id > 0 {
					requiredEdgeSet[id] = true
				}
			}
		}
	}
	for id := range requiredEdgeSet {
		rep.BetaReadiness.RequiredEdges = append(rep.BetaReadiness.RequiredEdges, id)
	}
	slices.Sort(rep.BetaReadiness.RequiredEdges)

	// Filter records to non-expired entries.
	freshRecords := make([]PathProbeRecord, 0, len(records))
	for _, r := range records {
		if isRecordExpired(r, now) {
			continue
		}
		freshRecords = append(freshRecords, r)
	}
	slices.SortFunc(freshRecords, func(a, b PathProbeRecord) int {
		if a.VantageID != b.VantageID {
			return cmp.Compare(a.VantageID, b.VantageID)
		}
		if a.ResolverID != b.ResolverID {
			return cmp.Compare(a.ResolverID, b.ResolverID)
		}
		if a.TargetID != b.TargetID {
			return cmp.Compare(a.TargetID, b.TargetID)
		}
		return cmp.Compare(a.Protocol, b.Protocol)
	})
	rep.Results = freshRecords

	// Track active vantages, networks, stale resolvers, unconfirmed queries, and beta passes.
	activeVantages := make(map[string]bool)
	activeNetworks := make(map[string]bool)
	passingNetworks := make(map[string]bool)
	staleResolverSet := make(map[int64]bool)

	type resProtoKey struct {
		resolverID int64
		proto      string
	}
	resolverProtoPass := make(map[resProtoKey]bool)
	resolverProtoFail := make(map[resProtoKey]bool)
	verifiedEdgeSet := make(map[int64]bool)
	failedEdgeSet := make(map[int64]bool)
	directControlPass := false
	anyFail := false
	anyUnknown := false

	for _, r := range freshRecords {
		if r.ManagementHealthy && r.FailingStage != probe.PathStageCoverage {
			activeVantages[r.VantageID] = true
			if nk := strings.ToLower(strings.TrimSpace(r.VantageNetwork)); nk != "" {
				activeNetworks[nk] = true
			}
		}
		if r.StaleLogs {
			staleResolverSet[r.ResolverID] = true
		}
		if r.CorrelationState == "unconfirmed" || r.CorrelationState == "intercepted" {
			rep.Coverage.UnconfirmedQueries++
		}
		switch r.Outcome {
		case probe.HealthOutcomeFail:
			anyFail = true
			resolverProtoFail[resProtoKey{r.ResolverID, r.Protocol}] = true
			if r.EdgeID > 0 {
				failedEdgeSet[r.EdgeID] = true
			}
		case probe.HealthOutcomeUnknown:
			anyUnknown = true
		case probe.HealthOutcomePass:
			if nk := strings.ToLower(strings.TrimSpace(r.VantageNetwork)); nk != "" {
				passingNetworks[nk] = true
			}
			resolverProtoPass[resProtoKey{r.ResolverID, r.Protocol}] = true
			if r.TargetKind == probe.PathTargetKindDirectControl {
				directControlPass = true
			}
			if r.TargetKind == probe.PathTargetKindL7 && r.EdgeID > 0 {
				verifiedEdgeSet[r.EdgeID] = true
			}
		}
		for _, obs := range r.Observations {
			if !obs.IsExpired(now) {
				rep.Observations = append(rep.Observations, obs)
			}
		}
	}

	rep.Coverage.ActiveVantages = len(activeVantages)
	rep.Coverage.DistinctNetworks = len(activeNetworks)

	for id := range expectedVantages {
		if !activeVantages[id] {
			rep.Coverage.MissingVantages = append(rep.Coverage.MissingVantages, id)
		}
	}
	slices.Sort(rep.Coverage.MissingVantages)

	for nk, display := range expectedNetworks {
		if !activeNetworks[nk] {
			rep.Coverage.MissingNetworks = append(rep.Coverage.MissingNetworks, display)
		}
	}
	slices.Sort(rep.Coverage.MissingNetworks)

	for rid := range staleResolverSet {
		rep.Coverage.StaleResolvers = append(rep.Coverage.StaleResolvers, rid)
	}
	slices.Sort(rep.Coverage.StaleResolvers)

	// Build explicit coverage gaps & coverage observations.
	if len(freshRecords) == 0 {
		rep.Coverage.Gaps = append(rep.Coverage.Gaps, "no fresh path verification observations")
	}
	if len(rep.Coverage.MissingVantages) > 0 {
		rep.Coverage.Gaps = append(rep.Coverage.Gaps, fmt.Sprintf("missing vantages: %s", strings.Join(rep.Coverage.MissingVantages, ", ")))
	}
	if rep.Coverage.DistinctNetworks < reqNetworks {
		rep.Coverage.Gaps = append(rep.Coverage.Gaps, fmt.Sprintf("only %d/%d independent Iranian networks reported", rep.Coverage.DistinctNetworks, reqNetworks))
	}
	if len(rep.Coverage.StaleResolvers) > 0 {
		rep.Coverage.Gaps = append(rep.Coverage.Gaps, fmt.Sprintf("stale resolver observation logs on %d resolver(s)", len(rep.Coverage.StaleResolvers)))
	}
	if rep.Coverage.UnconfirmedQueries > 0 {
		rep.Coverage.Gaps = append(rep.Coverage.Gaps, fmt.Sprintf("%d intercepted or unconfirmed DNS path queries", rep.Coverage.UnconfirmedQueries))
	}

	ttl := time.Duration(cfg.ObservationTTLSeconds) * time.Second
	if ttl <= 0 {
		ttl = 15 * time.Minute
	}
	for _, missingID := range rep.Coverage.MissingVantages {
		rep.Observations = append(rep.Observations, probe.NewHealthObservation(now, now.Add(ttl), probe.HealthObservation{
			VantageID:      missingID,
			ResolverID:     0,
			GroupID:        0,
			EdgeID:         0,
			Hostname:       "",
			Protocol:       "all",
			Stage:          probe.PathStageCoverage,
			Outcome:        probe.HealthOutcomeUnknown,
			LatencyMS:      0,
			Synthetic:      true,
			PolicyRevision: snap.PolicyRevision,
		}))
	}

	if len(freshRecords) == 0 {
		rep.Coverage.State = "unavailable"
		rep.Coverage.Unavailable = true
		rep.Coverage.SuppressAutomation = true
	} else if len(rep.Coverage.Gaps) > 0 || anyUnknown {
		rep.Coverage.State = "unknown"
		rep.Coverage.Unavailable = true
		rep.Coverage.SuppressAutomation = true
	} else {
		rep.Coverage.State = "complete"
		rep.Coverage.Unavailable = false
		rep.Coverage.SuppressAutomation = false
	}

	// Evaluate Beta Expansion Gate.
	udpAndTCPOK := len(rep.BetaReadiness.RequiredResolvers) > 0
	for _, rid := range rep.BetaReadiness.RequiredResolvers {
		udpOK := resolverProtoPass[resProtoKey{rid, "udp"}] && !resolverProtoFail[resProtoKey{rid, "udp"}]
		tcpOK := resolverProtoPass[resProtoKey{rid, "tcp"}] && !resolverProtoFail[resProtoKey{rid, "tcp"}]
		if udpOK && tcpOK {
			rep.BetaReadiness.VerifiedResolvers = append(rep.BetaReadiness.VerifiedResolvers, rid)
		} else {
			udpAndTCPOK = false
			rep.BetaReadiness.MissingResolvers = append(rep.BetaReadiness.MissingResolvers, rid)
		}
	}
	for _, eid := range rep.BetaReadiness.RequiredEdges {
		if verifiedEdgeSet[eid] && !failedEdgeSet[eid] {
			rep.BetaReadiness.VerifiedEdges = append(rep.BetaReadiness.VerifiedEdges, eid)
		} else {
			rep.BetaReadiness.MissingEdges = append(rep.BetaReadiness.MissingEdges, eid)
		}
	}
	rep.BetaReadiness.DistinctNetworksOK = len(passingNetworks) >= reqNetworks
	rep.BetaReadiness.DirectControlOK = directControlPass
	rep.BetaReadiness.UDPAndTCPOK = udpAndTCPOK

	if rep.Coverage.State != "complete" {
		rep.BetaReadiness.BlockingReasons = append(rep.BetaReadiness.BlockingReasons, "incomplete or unknown path verification coverage")
	}
	if !rep.BetaReadiness.DistinctNetworksOK {
		rep.BetaReadiness.BlockingReasons = append(rep.BetaReadiness.BlockingReasons, fmt.Sprintf("fewer than %d independent Iranian networks passing", reqNetworks))
	}
	if len(rep.BetaReadiness.MissingResolvers) > 0 || len(rep.BetaReadiness.RequiredResolvers) == 0 {
		rep.BetaReadiness.BlockingReasons = append(rep.BetaReadiness.BlockingReasons, "not all advertised resolvers passed end-to-end over UDP and TCP")
	}
	if len(rep.BetaReadiness.MissingEdges) > 0 || len(rep.BetaReadiness.RequiredEdges) == 0 {
		rep.BetaReadiness.BlockingReasons = append(rep.BetaReadiness.BlockingReasons, "not all intended edges passed end-to-end verification")
	}
	if !rep.BetaReadiness.DirectControlOK {
		rep.BetaReadiness.BlockingReasons = append(rep.BetaReadiness.BlockingReasons, "direct control target has no fresh passing sample")
	}
	if anyFail {
		rep.BetaReadiness.BlockingReasons = append(rep.BetaReadiness.BlockingReasons, "one or more path verification checks failed")
	}
	rep.BetaReadiness.Ready = len(rep.BetaReadiness.BlockingReasons) == 0

	// Overall report status & automation suppression.
	switch {
	case len(freshRecords) == 0:
		rep.Status = "unavailable"
		rep.Unavailable = true
		rep.SuppressAutomation = true
	case anyFail:
		rep.Status = probe.HealthOutcomeFail
		rep.Unavailable = rep.Coverage.Unavailable
		rep.SuppressAutomation = true
	case rep.Coverage.State != "complete" || anyUnknown:
		rep.Status = probe.HealthOutcomeUnknown
		rep.Unavailable = true
		rep.SuppressAutomation = true
	default:
		rep.Status = probe.HealthOutcomePass
		rep.Unavailable = false
		rep.SuppressAutomation = false
	}

	if len(rep.Observations) > maxStoredPathObservations {
		rep.Observations = rep.Observations[len(rep.Observations)-maxStoredPathObservations:]
	}
	return rep
}

func isRecordExpired(r PathProbeRecord, now time.Time) bool {
	exp, err := time.Parse(time.RFC3339, strings.TrimSpace(r.ExpiresAt))
	if err != nil {
		return true
	}
	return !now.UTC().Before(exp.UTC())
}

func filterFreshObservations(obs []probe.HealthObservation, now time.Time) []probe.HealthObservation {
	out := make([]probe.HealthObservation, 0, len(obs))
	for _, o := range obs {
		if !o.IsExpired(now) {
			out = append(out, o)
		}
	}
	return out
}

func stringSetEqual(a, b []string) bool {
	if len(a) == 0 && len(b) == 0 {
		return true
	}
	setA := make(map[string]struct{}, len(a))
	for _, s := range a {
		if trimmed := strings.TrimSpace(s); trimmed != "" {
			setA[trimmed] = struct{}{}
		}
	}
	setB := make(map[string]struct{}, len(b))
	for _, s := range b {
		if trimmed := strings.TrimSpace(s); trimmed != "" {
			setB[trimmed] = struct{}{}
		}
	}
	if len(setA) != len(setB) {
		return false
	}
	for k := range setA {
		if _, ok := setB[k]; !ok {
			return false
		}
	}
	return true
}

func clonePathConfig(cfg probe.PathConfig) probe.PathConfig {
	cp := cfg
	cp.Vantages = append([]probe.PathVantage(nil), cfg.Vantages...)
	cp.Resolvers = make([]probe.PathResolver, len(cfg.Resolvers))
	for i, r := range cfg.Resolvers {
		r.Protocols = append([]string(nil), r.Protocols...)
		cp.Resolvers[i] = r
	}
	cp.Targets = make([]probe.PathTarget, len(cfg.Targets))
	for i, t := range cfg.Targets {
		t.ExpectedStatus = append([]int(nil), t.ExpectedStatus...)
		cp.Targets[i] = t
	}
	return cp
}

// ValidateApprovedPathTarget ensures only operator-configured targets can ever be probed.
func ValidateApprovedPathTarget(cfg probe.PathConfig, rawHostname string) (probe.PathTarget, error) {
	host, ok := probe.Domain(rawHostname)
	if !ok {
		return probe.PathTarget{}, errors.New("hostname is not a valid public DNS name")
	}
	for _, t := range cfg.Targets {
		if !t.Enabled {
			continue
		}
		if th, ok := probe.Domain(t.Hostname); ok && th == host {
			return t, nil
		}
	}
	return probe.PathTarget{}, fmt.Errorf("hostname %q is not an operator-approved path target", host)
}

// Derive destinations from active settings, never from user-supplied probe overrides.
func monitoredListeners(cfg probe.PathConfig, gen config.General, d config.DNS, local int64) probe.PathConfig {
	cfg = clonePathConfig(cfg)
	for i := range cfg.Resolvers {
		r := &cfg.Resolvers[i]
		r.Encrypted = nil
		if !cfg.Enabled || !r.Enabled || d.Stopped || gen.Domain == "" {
			continue
		}
		r.Encrypted = map[string]probe.EncryptedPath{}
		for _, l := range d.Listeners {
			if !l.Enabled {
				continue
			}
			e := probe.EncryptedPath{Host: gen.Domain, Port: encryptedPort(l, r.ID == local, gen)}
			switch l.Proto {
			case "dot":
				r.Encrypted["dot"] = e
			case "doh":
				e.Path = dohPath(&l)
				r.Encrypted["doh_get"] = e
				r.Encrypted["doh_post"] = e
			}
		}
	}
	return cfg
}
