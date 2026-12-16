package panel

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/engine"
	"github.com/Sir-MmD/dns-ui/internal/logs"
	"github.com/Sir-MmD/dns-ui/internal/probe"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

const (
	// Diagnostic categories shared across client diagnostics and monitor evidence.
	DiagCatL7OK           = "l7_ok"
	DiagCatL7Active       = "l7_active"
	DiagCatL7Failed       = "l7_failed"
	DiagCatL7NoConn       = "l7_no_conn"
	DiagCatL4             = "l4"
	DiagCatDirect         = "direct"
	DiagCatIncompleteData = "incomplete_data"
	DiagCatInconclusive   = "inconclusive"

	// Confidence levels for classified evidence.
	ConfidenceHigh   = "high"
	ConfidenceMedium = "medium"
	ConfidenceLow    = "low"

	// Evidence collection defaults.
	defaultEvidenceSettlingGrace = 15 * time.Second
	activeL7FanoutConcurrency    = 8
	activeL7MaxRemoteNodes       = 32
	activeL7PerNodeTimeout       = 3 * time.Second
	defaultProbeFreshTTL         = 6 * time.Hour
)

const usableDNSAnswerSQL = store.UsableDNSAnswerSQL

// EvidenceKey uniquely identifies a scoped observation tuple.
// Client identifies the observed client even in fleet-wide monitor analysis.
type EvidenceKey struct {
	Client  string `json:"client,omitempty"`
	Domain  string `json:"domain"`
	GroupID int64  `json:"group_id,omitempty"`
	NodeID  int64  `json:"node_id,omitempty"`
	Layer   int    `json:"layer"`
}

// EvidenceTimestamps keeps all observation and telemetry timestamps explicit and separate.
type EvidenceTimestamps struct {
	WindowStart     int64 `json:"window_start,omitempty"`
	WindowEnd       int64 `json:"window_end,omitempty"`
	FirstDNSTS      int64 `json:"first_dns_ts,omitempty"`
	LastDNSTS       int64 `json:"last_dns_ts,omitempty"`
	FirstConnTS     int64 `json:"first_conn_ts,omitempty"`
	LastConnTS      int64 `json:"last_conn_ts,omitempty"`
	ActiveSampledAt int64 `json:"active_sampled_at,omitempty"`
	ActiveOldestTS  int64 `json:"active_oldest_ts,omitempty"`
	LastNodePollAt  int64 `json:"last_node_poll_at,omitempty"`
	LastLogCommitAt int64 `json:"last_log_commit_at,omitempty"`
	ProbeCheckedAt  int64 `json:"probe_checked_at,omitempty"`
}

// EvidenceCoverage describes telemetry completeness for a single scoped evidence item.
type EvidenceCoverage struct {
	ActiveL7      string   `json:"active_l7"`      // complete | failed | unavailable | skipped | not_applicable
	LogIngestion  string   `json:"log_ingestion"`  // complete | degraded | unknown
	NodeTelemetry string   `json:"node_telemetry"` // local | complete | stale | failed | unknown | not_applicable
	Settled       bool     `json:"settled"`
	Gaps          []string `json:"gaps,omitempty"`
}

// EvidenceRecommendation keeps operator-facing suggestions separate from observed facts.
type EvidenceRecommendation struct {
	Action          string `json:"action"` // none | observe | inspect_node | inspect_logs | inspect_l7_failure | investigate_protocol | review_cdn_bypass
	Reason          string `json:"reason,omitempty"`
	FoldedPattern   string `json:"folded_pattern,omitempty"`
	TargetGroupID   int64  `json:"target_group_id,omitempty"`
	ObservationOnly bool   `json:"observation_only"`
}

// NodeCoverageStatus summarizes active-L7 and event-poll coverage for one node.
type NodeCoverageStatus struct {
	NodeID          int64  `json:"node_id"`
	NodeName        string `json:"node_name"`
	Local           bool   `json:"local,omitempty"`
	ActiveL7Status  string `json:"active_l7_status"` // complete | failed | unavailable | skipped
	ActiveSampledAt int64  `json:"active_sampled_at,omitempty"`
	ActiveError     string `json:"active_error,omitempty"`
	PollStatus      string `json:"poll_status,omitempty"` // local | ok | stale | failed | unknown
	LastPollAt      int64  `json:"last_poll_at,omitempty"`
	PollError       string `json:"poll_error,omitempty"`
}

// LogCoverageStatus summarizes the panel's log-ingestion health.
type LogCoverageStatus struct {
	State        string `json:"state"` // complete | degraded | unknown
	Dropped      int64  `json:"dropped,omitempty"`
	DroppedQueue int64  `json:"dropped_queue,omitempty"`
	DroppedWrite int64  `json:"dropped_write,omitempty"`
	QueueLen     int    `json:"queue_len,omitempty"`
	QueueCap     int    `json:"queue_cap,omitempty"`
	LastCommitAt int64  `json:"last_commit_at,omitempty"`
	LastDropAt   int64  `json:"last_drop_at,omitempty"`
}

// ReportCoverage summarizes report-wide telemetry completeness and gaps.
type ReportCoverage struct {
	Complete       bool                 `json:"complete"`
	NodesQueried   int                  `json:"nodes_queried"`
	NodesSucceeded int                  `json:"nodes_succeeded"`
	NodesFailed    int                  `json:"nodes_failed"`
	NodesSkipped   int                  `json:"nodes_skipped,omitempty"`
	LogIngestion   LogCoverageStatus    `json:"log_ingestion"`
	Nodes          []NodeCoverageStatus `json:"nodes,omitempty"`
	Gaps           []string             `json:"gaps,omitempty"`
}

// ProbeEvidence is a normalized, challenge-aware view of a cached domain probe result.
type ProbeEvidence struct {
	Domain         string
	Status         string // open | degraded_direct | filtered | sanctioned | inconclusive
	State          string // pending | approved | ignored
	CheckedAt      int64  // unix ms
	Fresh          bool
	Challenge      bool
	TCPUnreachable bool
	KnownTCP       bool
	TCP443OK       bool
	TCP80OK        bool
	DNSPoisoned    bool
	DNSErr         string
}

func normalizeEvidenceDomain(raw string) string {
	return strings.TrimRight(strings.ToLower(strings.TrimSpace(raw)), ".")
}

func normalizeEvidenceClient(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if addr, err := netip.ParseAddr(s); err == nil && addr.IsValid() {
		return addr.Unmap().String()
	}
	return s
}

func normalizeEvidenceKey(k EvidenceKey) EvidenceKey {
	k.Client = normalizeEvidenceClient(k.Client)
	k.Domain = normalizeEvidenceDomain(k.Domain)
	return k
}

// isUsableDNSAnswer reports whether a DNS log row advertised a usable IPv4 (A) or IPv6 (AAAA) address.
func isUsableDNSAnswer(qtype uint16, rcode int, answer string) bool {
	if rcode != 0 {
		return false
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(answer))
	if err != nil || !addr.IsValid() || addr.IsUnspecified() {
		return false
	}
	switch qtype {
	case 1: // A
		return addr.Is4()
	case 28: // AAAA
		return addr.Is6()
	default:
		return false
	}
}

type diagnosticPolicy struct {
	discovery DiscoverySettings
	guard     bool
}

func (p *Panel) diagnosticPolicy() diagnosticPolicy {
	dns, err := config.ReadDNS(p.DB)
	return diagnosticPolicy{discovery: p.loadDiscoverySettings(), guard: err != nil || dns.BypassGuardEnabled}
}

func (policy diagnosticPolicy) suggestBypass(e ClassifiedEvidence) bool {
	if !e.CDNSuspect || e.ProbeStatus == "degraded_direct" || (policy.guard && (e.ProbeStatus == "filtered" || e.ProbeStatus == "sanctioned")) {
		return false
	}
	if policy.discovery.DirectQualityEnabled && (e.ProbeStatus != "open" || e.Probe == nil || !e.Probe.Fresh) {
		return false
	}
	return !policy.guard || (!protectedBypassHost(e.Key.Domain) && bypassDownloadProfile(e.BytesUp, e.BytesDown, e.L7Conns))
}

func (policy diagnosticPolicy) probeEvidenceFromStore(dp store.DomainProbe, now time.Time, freshTTL time.Duration) ProbeEvidence {
	ev := ProbeEvidence{
		Domain:    normalizeEvidenceDomain(dp.Domain),
		Status:    strings.TrimSpace(dp.Status),
		State:     strings.TrimSpace(dp.State),
		CheckedAt: dp.CheckedAt,
	}
	if dp.CheckedAt > 0 {
		if freshTTL <= 0 {
			ev.Fresh = true
		} else {
			age := now.Sub(time.UnixMilli(dp.CheckedAt))
			ev.Fresh = age >= -time.Minute && age < freshTTL
		}
	}

	// Expiration removes positive evidence. It cannot establish that a
	// formerly slow direct path recovered, even for an older saved open result.
	if !ev.Fresh && effectiveProbeStatus(dp, policy.discovery) == "degraded_direct" {
		ev.Status = "degraded_direct"
		return ev
	}

	// A legacy classification, missing vantage, or expired observation cannot
	// establish protocol or geography. Keep the check time for display.
	if !ev.Fresh || ev.Status == "non_http" {
		ev.Status = "inconclusive"
	}
	var ir, foreign probe.DomainProbeResult
	if json.Unmarshal(dp.IRResult, &ir) != nil || json.Unmarshal(dp.ForeignResult, &foreign) != nil {
		ev.Status = "inconclusive"
		return ev
	}
	if ev.Status == "open" && policy.discovery.DirectQualityEnabled {
		ev.Status, _ = policy.discovery.classifyDualVantage(ir, foreign)
	}
	ev.Challenge = ir.Challenge || foreign.Challenge
	ev.TCP443OK = ir.TCP443OK || foreign.TCP443OK
	ev.TCP80OK = ir.TCP80OK || foreign.TCP80OK
	ev.DNSPoisoned = ir.DNSPoisoned || foreign.DNSPoisoned
	ev.DNSErr = cmp.Or(ir.DNSErr, foreign.DNSErr)
	ev.KnownTCP = hasProbeObservation(ir) && hasProbeObservation(foreign) &&
		!ev.Challenge && !ev.DNSPoisoned && ev.DNSErr == "" && ir.Err == "" && foreign.Err == ""
	if ev.Challenge || !hasProbeObservation(ir) || !hasProbeObservation(foreign) ||
		ir.Err != "" || foreign.Err != "" || ev.DNSErr != "" {
		ev.Status = "inconclusive"
	}
	ev.TCPUnreachable = ev.Fresh && ev.KnownTCP && !ev.TCP443OK && !ev.TCP80OK &&
		len(ir.DNSIPs) > 0 && len(foreign.DNSIPs) > 0
	if ev.TCPUnreachable {
		ev.Status = "inconclusive"
	}
	return ev
}

func probeEvidenceFromTCPResult(res probe.DomainProbeResult, checkedAt time.Time) ProbeEvidence {
	ts := res.ProbedAt
	if ts <= 0 && !checkedAt.IsZero() {
		ts = checkedAt.UTC().UnixMilli()
	}
	// A panel TCP check says nothing about application protocol or whether
	// a domain is reachable from the selected client's network.
	known := !res.Challenge && !res.DNSPoisoned && res.DNSErr == "" && res.Err == "" &&
		(len(res.DNSIPs) > 0 || res.TCP443OK || res.TCP80OK)
	return ProbeEvidence{
		Domain:         normalizeEvidenceDomain(res.Domain),
		Status:         "inconclusive",
		CheckedAt:      ts,
		Fresh:          true,
		Challenge:      res.Challenge,
		KnownTCP:       known,
		TCP443OK:       res.TCP443OK,
		TCP80OK:        res.TCP80OK,
		DNSPoisoned:    res.DNSPoisoned,
		DNSErr:         res.DNSErr,
		TCPUnreachable: known && !res.TCP443OK && !res.TCP80OK,
	}
}

type scopedDNSRow struct {
	Key        EvidenceKey
	Queries    int64
	Clients    int64
	FirstDNSTS int64
	LastDNSTS  int64
}

type scopedConnRow struct {
	Key         EvidenceKey
	L7Conns     int64
	L7Failed    int64
	L7Unknown   int64
	L4Conns     int64
	BytesUp     int64
	BytesDown   int64
	FirstConnTS int64
	LastConnTS  int64
}

type domainNodeKey struct {
	Client string
	Domain string
	NodeID int64
	Layer  int
}

type activeL7Summary struct {
	Count         int
	OldestStarted int64
}

type ActiveL7Collection struct {
	ByKey                map[EvidenceKey]activeL7Summary
	UnscopedByDomainNode map[domainNodeKey]activeL7Summary
	NodeStatus           map[int64]NodeCoverageStatus
	NodesQueried         int
	NodesSucceeded       int
	NodesFailed          int
	NodesSkipped         int
}

type activeL7Fetcher func(ctx context.Context, n *store.Node, clientIP string) ([]engine.ActiveL7Conn, error)

type activeL7FanoutOptions struct {
	PreserveClient bool
	Concurrency    int
	MaxRemoteNodes int
	PerNodeTimeout time.Duration
	PriorityNodes  map[int64]bool
	FetchRemote    activeL7Fetcher
	FetchLocal     func(clientIP string) ([]engine.ActiveL7Conn, bool)
	Now            func() time.Time
}

func sanitizeActiveL7Error(err error) string {
	if err == nil {
		return ""
	}
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "active L7 check timed out"
	case errors.Is(err, context.Canceled):
		return "active L7 check canceled"
	default:
		msg := strings.TrimSpace(err.Error())
		if msg == "" {
			return "active L7 check failed"
		}
		if len(msg) > 120 {
			return msg[:120]
		}
		return msg
	}
}

func addActiveSummary(m map[EvidenceKey]activeL7Summary, k EvidenceKey, cnt int, started int64) {
	cur := m[k]
	cur.Count += cnt
	if started > 0 && (cur.OldestStarted == 0 || started < cur.OldestStarted) {
		cur.OldestStarted = started
	}
	m[k] = cur
}

func addUnscopedActiveSummary(m map[domainNodeKey]activeL7Summary, k domainNodeKey, cnt int, started int64) {
	cur := m[k]
	cur.Count += cnt
	if started > 0 && (cur.OldestStarted == 0 || started < cur.OldestStarted) {
		cur.OldestStarted = started
	}
	m[k] = cur
}

// collectScopedActiveL7 collects live Layer 7 connections from the local engine and
// enabled remote L7 nodes with bounded concurrency, bounded fanout, and per-node status
// distinguishing complete empty snapshots from failed, stale, unavailable, or skipped nodes.
func (p *Panel) collectScopedActiveL7(ctx context.Context, nodes []*store.Node, clientIP string, opts activeL7FanoutOptions) ActiveL7Collection {
	out := ActiveL7Collection{
		ByKey:                make(map[EvidenceKey]activeL7Summary),
		UnscopedByDomainNode: make(map[domainNodeKey]activeL7Summary),
		NodeStatus:           make(map[int64]NodeCoverageStatus),
	}

	concurrency := opts.Concurrency
	if concurrency <= 0 {
		concurrency = activeL7FanoutConcurrency
	}
	maxRemote := opts.MaxRemoteNodes
	if maxRemote <= 0 {
		maxRemote = activeL7MaxRemoteNodes
	}
	perNodeTimeout := opts.PerNodeTimeout
	if perNodeTimeout <= 0 {
		perNodeTimeout = activeL7PerNodeTimeout
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	fetchLocal := opts.FetchLocal
	if fetchLocal == nil {
		fetchLocal = func(filter string) ([]engine.ActiveL7Conn, bool) {
			if p == nil || p.Engine == nil {
				return nil, false
			}
			return p.Engine.ActiveL7Snapshot(filter), true
		}
	}
	fetchRemote := func(c context.Context, n *store.Node, filter string) ([]engine.ActiveL7Conn, int64, error) {
		if opts.FetchRemote != nil {
			conns, err := opts.FetchRemote(c, n, filter)
			return conns, nowFn().UnixMilli(), err
		}
		if p == nil || p.nodes == nil {
			return nil, 0, errors.New("node manager unavailable")
		}
		cl, err := p.nodes.clientFor(n.ID)
		if err != nil {
			return nil, 0, err
		}
		snapshot, err := cl.ActiveL7Snapshot(c, filter)
		return snapshot.Connections, snapshot.SampledAt, err
	}

	normClientFilter := normalizeEvidenceClient(clientIP)
	recordConns := func(nodeID int64, conns []engine.ActiveL7Conn) {
		for _, c := range conns {
			dom := normalizeEvidenceDomain(c.Host)
			if dom == "" {
				continue
			}
			connClient := normalizeEvidenceClient(c.Client)
			keyClient := ""
			if normClientFilter != "" && connClient != normClientFilter {
				continue
			}
			if opts.PreserveClient || normClientFilter != "" {
				keyClient = connClient
			}
			cnt := c.Count
			if cnt <= 0 {
				cnt = 1
			}
			key := EvidenceKey{
				Client:  keyClient,
				Domain:  dom,
				GroupID: c.GroupID,
				NodeID:  nodeID,
				Layer:   logs.L7,
			}
			addActiveSummary(out.ByKey, key, cnt, c.Started)
			if c.GroupID == 0 {
				addUnscopedActiveSummary(out.UnscopedByDomainNode, domainNodeKey{
					Client: keyClient,
					Domain: dom,
					NodeID: nodeID,
					Layer:  logs.L7,
				}, cnt, c.Started)
			}
		}
	}

	var localNode *store.Node
	var remoteCandidates []*store.Node
	for _, n := range nodes {
		if n == nil || !n.Enabled || !n.L7 {
			continue
		}
		if n.Local {
			localNode = n
			continue
		}
		if !n.Joined {
			out.NodeStatus[n.ID] = NodeCoverageStatus{
				NodeID:         n.ID,
				NodeName:       nodeDisplayName(n),
				ActiveL7Status: "unavailable",
				ActiveError:    "node not joined",
			}
			out.NodesFailed++
			continue
		}
		remoteCandidates = append(remoteCandidates, n)
	}

	if localNode != nil {
		out.NodesQueried++
		conns, available := fetchLocal(normClientFilter)
		if !available {
			out.NodeStatus[localNode.ID] = NodeCoverageStatus{
				NodeID:         localNode.ID,
				NodeName:       nodeDisplayName(localNode),
				Local:          true,
				ActiveL7Status: "unavailable",
				ActiveError:    "local engine unavailable",
			}
			out.NodesFailed++
		} else {
			recordConns(localNode.ID, conns)
			out.NodeStatus[localNode.ID] = NodeCoverageStatus{
				NodeID:          localNode.ID,
				NodeName:        nodeDisplayName(localNode),
				Local:           true,
				ActiveL7Status:  "complete",
				ActiveSampledAt: nowFn().UTC().UnixMilli(),
			}
			out.NodesSucceeded++
		}
	}

	if len(remoteCandidates) == 0 {
		return out
	}

	// Prioritize nodes referenced by observed DNS/connection rows before enforcing the fanout cap.
	slices.SortFunc(remoteCandidates, func(a, b *store.Node) int {
		pa := opts.PriorityNodes[a.ID]
		pb := opts.PriorityNodes[b.ID]
		if pa != pb {
			if pa {
				return -1
			}
			return 1
		}
		return cmp.Compare(a.ID, b.ID)
	})

	var toQuery []*store.Node
	if len(remoteCandidates) > maxRemote {
		toQuery = remoteCandidates[:maxRemote]
		for _, skipped := range remoteCandidates[maxRemote:] {
			out.NodeStatus[skipped.ID] = NodeCoverageStatus{
				NodeID:         skipped.ID,
				NodeName:       nodeDisplayName(skipped),
				ActiveL7Status: "skipped",
				ActiveError:    "active L7 fanout limit reached",
			}
			out.NodesSkipped++
		}
	} else {
		toQuery = remoteCandidates
	}

	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, concurrency)

	for _, n := range toQuery {
		n := n
		out.NodesQueried++
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			mu.Lock()
			out.NodeStatus[n.ID] = NodeCoverageStatus{
				NodeID:         n.ID,
				NodeName:       nodeDisplayName(n),
				ActiveL7Status: "failed",
				ActiveError:    sanitizeActiveL7Error(ctx.Err()),
			}
			out.NodesFailed++
			mu.Unlock()
			continue
		}

		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-sem }()

			nctx, cancel := context.WithTimeout(ctx, perNodeTimeout)
			defer cancel()
			conns, sampledAt, err := fetchRemote(nctx, n, normClientFilter)

			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				out.NodeStatus[n.ID] = NodeCoverageStatus{
					NodeID:         n.ID,
					NodeName:       nodeDisplayName(n),
					ActiveL7Status: "failed",
					ActiveError:    sanitizeActiveL7Error(err),
				}
				out.NodesFailed++
				return
			}
			recordConns(n.ID, conns)
			out.NodeStatus[n.ID] = NodeCoverageStatus{
				NodeID:          n.ID,
				NodeName:        nodeDisplayName(n),
				ActiveL7Status:  "complete",
				ActiveSampledAt: sampledAt,
			}
			out.NodesSucceeded++
		}()
	}
	wg.Wait()
	return out
}

type nodeEvidenceMeta struct {
	ID         int64
	Name       string
	Local      bool
	Enabled    bool
	L7         bool
	Joined     bool
	PollStatus string // local | ok | stale | failed | unknown
	LastPollAt int64  // unix ms
	PollError  string
}

func (p *Panel) collectLogCoverage(now time.Time) LogCoverageStatus {
	if p == nil || p.Logs == nil {
		return LogCoverageStatus{State: "unknown"}
	}
	st := p.Logs.Stats()
	cov := LogCoverageStatus{
		State:        "complete",
		Dropped:      st.Dropped,
		DroppedQueue: st.DroppedQueue,
		DroppedWrite: st.DroppedWrite,
		QueueLen:     st.QueueLen,
		QueueCap:     st.QueueCap,
	}
	if st.LastCommitUnix > 0 {
		cov.LastCommitAt = st.LastCommitUnix * 1000
	}
	cov.LastDropAt = st.LastDropUnix * 1000
	if st.QueueLen > 0 {
		if st.QueueCap > 0 && st.QueueLen >= st.QueueCap/2 {
			cov.State = "degraded"
			return cov
		}
		if st.LastCommitUnix > 0 && now.Sub(time.Unix(st.LastCommitUnix, 0)) > 15*time.Second {
			cov.State = "degraded"
			return cov
		}
	}
	return cov
}

func (p *Panel) collectNodeEvidenceMeta(nodes []*store.Node, now time.Time) map[int64]nodeEvidenceMeta {
	meta := make(map[int64]nodeEvidenceMeta, len(nodes))
	for _, n := range nodes {
		if n == nil {
			continue
		}
		m := nodeEvidenceMeta{
			ID:      n.ID,
			Name:    nodeDisplayName(n),
			Local:   n.Local,
			Enabled: n.Enabled,
			L7:      n.L7,
			Joined:  n.Joined,
		}
		if n.Local {
			m.PollStatus = "local"
			meta[n.ID] = m
			continue
		}
		if !n.Enabled || !n.Joined {
			m.PollStatus = "failed"
			if !n.Enabled {
				m.PollError = "node disabled"
			} else {
				m.PollError = "node not joined"
			}
			meta[n.ID] = m
			continue
		}
		if p == nil || p.nodes == nil {
			m.PollStatus = "unknown"
			m.PollError = "node manager unavailable"
			meta[n.ID] = m
			continue
		}
		lv := p.nodes.live(n)
		if lv.LastPollOK > 0 {
			m.LastPollAt = lv.LastPollOK * 1000
		}
		m.PollError = cmp.Or(lv.PollError, lv.HealthError)
		pollInterval := time.Duration(n.EffectiveMgmtSettings().PollIntervalSec) * time.Second
		pollStale := max(30*time.Second, 2*pollInterval)
		switch {
		case lv.Status == "down" || lv.Status == "off" || lv.Status == "pending" || !lv.Reachable || !lv.AuthOK:
			m.PollStatus = "failed"
		case lv.PollError != "":
			m.PollStatus = "failed"
		case lv.LastPollOK == 0:
			m.PollStatus = "unknown"
		case now.Sub(time.Unix(lv.LastPollOK, 0)) > pollStale:
			m.PollStatus = "stale"
		default:
			m.PollStatus = "ok"
		}
		meta[n.ID] = m
	}
	return meta
}

type ClassifiedEvidence struct {
	Key            EvidenceKey
	LayerName      string
	Category       string
	GroupName      string
	NodeName       string
	DNSQueries     int64
	DNSClients     int64
	L7Conns        int64
	L7Failed       int64
	L7ActiveConns  int
	L4Conns        int64
	BytesUp        int64
	BytesDown      int64
	CDNSuspect     bool
	CDNReasons     []string
	ProbeStatus    string
	Probe          *ProbeEvidence
	FoldedPattern  string
	Confidence     string
	Coverage       EvidenceCoverage
	Timestamps     EvidenceTimestamps
	Recommendation EvidenceRecommendation
	Note           string
}

type scopedEvidenceInput struct {
	Policy                diagnosticPolicy
	Now                   time.Time
	WindowStart           time.Time
	SettlingGrace         time.Duration
	IncludeConnOnlyScopes bool
	KeepUnattributed      bool // Show group-zero observations alongside matching known groups in domain detail.
	DNSRows               []scopedDNSRow
	ConnRows              []scopedConnRow
	UnscopedConnByDomNode map[domainNodeKey]int64
	ActiveL7              ActiveL7Collection
	LogCoverage           LogCoverageStatus
	NodeMeta              map[int64]nodeEvidenceMeta
	GroupNames            map[int64]string
	Probes                map[string]ProbeEvidence
}

func appendUniqueString(slice []string, val string) []string {
	if val == "" || slices.Contains(slice, val) {
		return slice
	}
	return append(slice, val)
}

func diagCategoryPriority(cat string) int {
	switch cat {
	case DiagCatL7NoConn:
		return 0
	case DiagCatL7Failed:
		return 1
	case DiagCatIncompleteData:
		return 2
	case DiagCatInconclusive:
		return 3
	case DiagCatL7Active:
		return 4
	case DiagCatL7OK:
		return 5
	case DiagCatL4:
		return 6
	case DiagCatDirect:
		return 7
	default:
		return 8
	}
}

// classifyScopedEvidence is the single shared classification engine for both per-client
// diagnostics and fleet-wide monitoring evidence.
func classifyScopedEvidence(in scopedEvidenceInput) ([]ClassifiedEvidence, ClientDiagnosticsSummary, ReportCoverage, []string) {
	now := in.Now.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowMS := now.UnixMilli()
	windowStartMS := int64(0)
	if !in.WindowStart.IsZero() {
		windowStartMS = in.WindowStart.UTC().UnixMilli()
	}
	grace := in.SettlingGrace
	if grace <= 0 {
		grace = defaultEvidenceSettlingGrace
	}

	type scopeAgg struct {
		key           EvidenceKey
		dnsQueries    int64
		dnsClients    int64
		firstDNSTS    int64
		lastDNSTS     int64
		l7Conns       int64
		l7Failed      int64
		l7Unknown     int64
		l4Conns       int64
		bytesUp       int64
		bytesDown     int64
		firstConnTS   int64
		lastConnTS    int64
		l7ActiveConns int
		activeOldest  int64
		unscopedConn  bool
	}

	byKey := make(map[EvidenceKey]*scopeAgg, len(in.DNSRows))
	getOrCreate := func(k EvidenceKey) *scopeAgg {
		k = normalizeEvidenceKey(k)
		if agg, ok := byKey[k]; ok {
			return agg
		}
		agg := &scopeAgg{key: k}
		byKey[k] = agg
		return agg
	}

	for _, r := range in.DNSRows {
		k := normalizeEvidenceKey(r.Key)
		if k.Domain == "" {
			continue
		}
		agg := getOrCreate(k)
		agg.dnsQueries += r.Queries
		if r.Clients > agg.dnsClients {
			agg.dnsClients = r.Clients
		}
		firstTS := r.FirstDNSTS
		if firstTS == 0 {
			firstTS = r.LastDNSTS
		}
		if firstTS > 0 && (agg.firstDNSTS == 0 || firstTS < agg.firstDNSTS) {
			agg.firstDNSTS = firstTS
		}
		if r.LastDNSTS > agg.lastDNSTS {
			agg.lastDNSTS = r.LastDNSTS
		}
	}

	// Track unscoped (group_id == 0) connections by (client, domain, node, layer) to avoid
	// false negative evidence when legacy/unscoped connection logs exist on the same node.
	unscopedConns := make(map[domainNodeKey]int64, len(in.UnscopedConnByDomNode))
	for k, n := range in.UnscopedConnByDomNode {
		if n > 0 {
			k.Client = normalizeEvidenceClient(k.Client)
			k.Domain = normalizeEvidenceDomain(k.Domain)
			unscopedConns[k] += n
		}
	}

	// Merge closed connection rows by exact scoped key.
	var unscopedConnRows []scopedConnRow
	for _, c := range in.ConnRows {
		k := normalizeEvidenceKey(c.Key)
		if k.Domain == "" {
			continue
		}
		agg, exists := byKey[k]
		if !exists {
			if k.GroupID == 0 {
				unscopedConnRows = append(unscopedConnRows, scopedConnRow{
					Key:         k,
					L7Conns:     c.L7Conns,
					L7Failed:    c.L7Failed,
					L7Unknown:   c.L7Unknown,
					L4Conns:     c.L4Conns,
					BytesUp:     c.BytesUp,
					BytesDown:   c.BytesDown,
					FirstConnTS: c.FirstConnTS,
					LastConnTS:  c.LastConnTS,
				})
				unscopedConns[domainNodeKey{Client: k.Client, Domain: k.Domain, NodeID: k.NodeID, Layer: k.Layer}] += c.L7Conns + c.L7Failed + c.L7Unknown + c.L4Conns
				continue
			}
			if !in.IncludeConnOnlyScopes {
				continue
			}
			agg = getOrCreate(k)
		}
		agg.l7Conns += c.L7Conns
		agg.l7Failed += c.L7Failed
		agg.l7Unknown += c.L7Unknown
		agg.l4Conns += c.L4Conns
		agg.bytesUp += c.BytesUp
		agg.bytesDown += c.BytesDown
		if c.FirstConnTS > 0 && (agg.firstConnTS == 0 || c.FirstConnTS < agg.firstConnTS) {
			agg.firstConnTS = c.FirstConnTS
		}
		if c.LastConnTS > agg.lastConnTS {
			agg.lastConnTS = c.LastConnTS
		}
	}

	// For unscoped conn rows (group_id == 0): if no scoped DNS row exists for the same
	// (client, domain, node, layer) and conn-only scopes are enabled, include them directly.
	if len(unscopedConnRows) > 0 {
		scopedPresent := make(map[domainNodeKey]bool)
		for k := range byKey {
			if k.GroupID != 0 {
				scopedPresent[domainNodeKey{Client: k.Client, Domain: k.Domain, NodeID: k.NodeID, Layer: k.Layer}] = true
			}
		}
		for _, c := range unscopedConnRows {
			dnk := domainNodeKey{Client: c.Key.Client, Domain: c.Key.Domain, NodeID: c.Key.NodeID, Layer: c.Key.Layer}
			if scopedPresent[dnk] && !in.KeepUnattributed {
				continue
			}
			if !in.IncludeConnOnlyScopes {
				continue
			}
			agg := getOrCreate(c.Key)
			agg.l7Conns += c.L7Conns
			agg.l7Failed += c.L7Failed
			agg.l7Unknown += c.L7Unknown
			agg.l4Conns += c.L4Conns
			agg.bytesUp += c.BytesUp
			agg.bytesDown += c.BytesDown
			if c.FirstConnTS > 0 && (agg.firstConnTS == 0 || c.FirstConnTS < agg.firstConnTS) {
				agg.firstConnTS = c.FirstConnTS
			}
			if c.LastConnTS > agg.lastConnTS {
				agg.lastConnTS = c.LastConnTS
			}
		}
	}

	// Merge active L7 connections by exact scoped key.
	for rawKey, act := range in.ActiveL7.ByKey {
		k := normalizeEvidenceKey(rawKey)
		if k.Domain == "" || act.Count <= 0 {
			continue
		}
		agg, exists := byKey[k]
		if !exists {
			if k.GroupID == 0 && !in.KeepUnattributed {
				dnk := domainNodeKey{Client: k.Client, Domain: k.Domain, NodeID: k.NodeID, Layer: logs.L7}
				unscopedConns[dnk] += int64(act.Count)
				if !in.IncludeConnOnlyScopes {
					continue
				}
				// Skip creating an orphan group=0 active entry if a scoped group entry exists on same node.
				hasScoped := false
				for existing := range byKey {
					if existing.Client == k.Client && existing.Domain == k.Domain && existing.NodeID == k.NodeID && existing.Layer == logs.L7 && existing.GroupID != 0 {
						hasScoped = true
						break
					}
				}
				if hasScoped {
					continue
				}
			}
			if !in.IncludeConnOnlyScopes {
				continue
			}
			agg = getOrCreate(k)
		}
		agg.l7ActiveConns += act.Count
		if act.OldestStarted > 0 && (agg.activeOldest == 0 || act.OldestStarted < agg.activeOldest) {
			agg.activeOldest = act.OldestStarted
		}
	}

	// Mark scoped items that have unscoped (group_id == 0) connection evidence on the same node/layer.
	for k, agg := range byKey {
		if k.GroupID != 0 {
			dnk := domainNodeKey{Client: k.Client, Domain: k.Domain, NodeID: k.NodeID, Layer: k.Layer}
			if unscopedConns[dnk] > 0 {
				agg.unscopedConn = true
			}
			if act, ok := in.ActiveL7.UnscopedByDomainNode[dnk]; ok && act.Count > 0 {
				agg.unscopedConn = true
			}
		}
	}

	// Counters are cumulative. Only a loss inside the report window (or
	// one with no timestamp) weakens negative evidence in this report.
	dropInWindow := in.LogCoverage.Dropped > 0 && (in.LogCoverage.LastDropAt == 0 || in.LogCoverage.LastDropAt+999 >= windowStartMS)
	if dropInWindow {
		in.LogCoverage.State = "degraded"
	}
	logState := in.LogCoverage.State
	if logState == "" {
		logState = "unknown"
	}

	incompleteNodeSet := make(map[string]struct{})
	reportGaps := []string{}
	if logState == "unknown" {
		reportGaps = appendUniqueString(reportGaps, "log_telemetry_unknown")
	} else if logState == "degraded" {
		if dropInWindow {
			reportGaps = appendUniqueString(reportGaps, "log_events_dropped")
		} else {
			reportGaps = appendUniqueString(reportGaps, "log_ingestion_degraded")
		}
	}

	out := make([]ClassifiedEvidence, 0, len(byKey))
	var summary ClientDiagnosticsSummary

	for _, agg := range byKey {
		k := agg.key
		item := ClassifiedEvidence{
			Key:           k,
			LayerName:     logs.LayerName(k.Layer),
			DNSQueries:    agg.dnsQueries,
			DNSClients:    agg.dnsClients,
			L7Conns:       agg.l7Conns,
			L7Failed:      agg.l7Failed,
			L7ActiveConns: agg.l7ActiveConns,
			L4Conns:       agg.l4Conns,
			BytesUp:       agg.bytesUp,
			BytesDown:     agg.bytesDown,
			Timestamps: EvidenceTimestamps{
				WindowStart:     windowStartMS,
				WindowEnd:       nowMS,
				FirstDNSTS:      agg.firstDNSTS,
				LastDNSTS:       agg.lastDNSTS,
				FirstConnTS:     agg.firstConnTS,
				LastConnTS:      agg.lastConnTS,
				ActiveOldestTS:  agg.activeOldest,
				LastLogCommitAt: in.LogCoverage.LastCommitAt,
			},
			Coverage: EvidenceCoverage{
				LogIngestion: logState,
				Settled:      true,
			},
			Recommendation: EvidenceRecommendation{
				Action:          "none",
				ObservationOnly: true,
			},
		}
		if k.GroupID > 0 {
			item.GroupName = in.GroupNames[k.GroupID]
		}
		nm, hasNodeMeta := in.NodeMeta[k.NodeID]
		if hasNodeMeta {
			item.NodeName = nm.Name
		} else if st, ok := in.ActiveL7.NodeStatus[k.NodeID]; ok && st.NodeName != "" {
			item.NodeName = st.NodeName
		} else if k.NodeID > 0 {
			item.NodeName = fmt.Sprintf("node-%d", k.NodeID)
		}

		if pe, ok := in.Probes[k.Domain]; ok {
			peCopy := pe
			item.Probe = &peCopy
			item.ProbeStatus = pe.Status
			item.Timestamps.ProbeCheckedAt = pe.CheckedAt
		}

		if suspect, reasons := ClassifyDownloadCDN(k.Domain, item.BytesUp, item.BytesDown, item.L7Conns+item.L4Conns); suspect {
			item.CDNSuspect = true
			item.CDNReasons = reasons
		}

		// Record log-level gaps on item coverage.
		if logState == "unknown" {
			item.Coverage.Gaps = appendUniqueString(item.Coverage.Gaps, "log_telemetry_unknown")
		} else if logState == "degraded" {
			if dropInWindow {
				item.Coverage.Gaps = appendUniqueString(item.Coverage.Gaps, "log_events_dropped")
			}
			if in.LogCoverage.QueueLen > 0 {
				item.Coverage.Gaps = appendUniqueString(item.Coverage.Gaps, "log_flush_backlog")
			}
			if len(item.Coverage.Gaps) == 0 {
				item.Coverage.Gaps = appendUniqueString(item.Coverage.Gaps, "log_ingestion_degraded")
			}
		}

		switch k.Layer {
		case logs.L4:
			item.Coverage.ActiveL7 = "not_applicable"
			item.Coverage.NodeTelemetry = nodeTelemetryLabel(hasNodeMeta, nm)
			item.Timestamps.LastNodePollAt = nm.LastPollAt
			item.Category = DiagCatL4
			item.Confidence = ConfidenceHigh
			if item.DNSQueries == 0 {
				item.Confidence = ConfidenceMedium
				item.Note = "L4 connection observed without DNS query in window (cached DNS or long-lived flow)"
			}
			summary.L4++

		case logs.L7:
			// 1. Evaluate active L7 snapshot coverage for the selected node.
			var failedNodeLabel string
			if k.NodeID <= 0 {
				item.Coverage.ActiveL7 = "unavailable"
				item.Coverage.Gaps = appendUniqueString(item.Coverage.Gaps, "unknown_node_id")
			} else if st, ok := in.ActiveL7.NodeStatus[k.NodeID]; ok {
				item.Coverage.ActiveL7 = st.ActiveL7Status
				item.Timestamps.ActiveSampledAt = st.ActiveSampledAt
				if st.ActiveL7Status != "complete" {
					item.Coverage.Gaps = appendUniqueString(item.Coverage.Gaps, "active_l7_"+st.ActiveL7Status)
					failedNodeLabel = cmp.Or(st.NodeName, item.NodeName)
					if failedNodeLabel != "" {
						incompleteNodeSet[failedNodeLabel] = struct{}{}
					}
				}
			} else {
				item.Coverage.ActiveL7 = "unavailable"
				item.Coverage.Gaps = appendUniqueString(item.Coverage.Gaps, "active_l7_missing")
				if item.NodeName != "" {
					failedNodeLabel = item.NodeName
					incompleteNodeSet[item.NodeName] = struct{}{}
				}
			}

			// 2. Evaluate node event-poll telemetry.
			if k.NodeID <= 0 {
				item.Coverage.NodeTelemetry = "unknown"
				item.Coverage.Gaps = appendUniqueString(item.Coverage.Gaps, "node_telemetry_unknown")
			} else if !hasNodeMeta {
				item.Coverage.NodeTelemetry = "unknown"
				item.Coverage.Gaps = appendUniqueString(item.Coverage.Gaps, "node_unknown")
			} else if nm.Local {
				item.Coverage.NodeTelemetry = "local"
			} else {
				item.Timestamps.LastNodePollAt = nm.LastPollAt
				switch nm.PollStatus {
				case "ok":
					item.Coverage.NodeTelemetry = "complete"
				case "stale":
					item.Coverage.NodeTelemetry = "stale"
					item.Coverage.Gaps = appendUniqueString(item.Coverage.Gaps, "remote_poll_stale")
					if nm.Name != "" {
						incompleteNodeSet[nm.Name] = struct{}{}
					}
				case "failed":
					item.Coverage.NodeTelemetry = "failed"
					item.Coverage.Gaps = appendUniqueString(item.Coverage.Gaps, "remote_poll_failed")
					if nm.Name != "" {
						incompleteNodeSet[nm.Name] = struct{}{}
					}
				default:
					item.Coverage.NodeTelemetry = "unknown"
					item.Coverage.Gaps = appendUniqueString(item.Coverage.Gaps, "remote_poll_unknown")
					if nm.Name != "" {
						incompleteNodeSet[nm.Name] = struct{}{}
					}
				}
			}

			// 3. Evaluate settling lag for delayed events.
			if agg.lastDNSTS > 0 {
				if nowMS-agg.lastDNSTS < grace.Milliseconds() {
					item.Coverage.Settled = false
					item.Coverage.Gaps = appendUniqueString(item.Coverage.Gaps, "dns_unsettled")
				}
				if hasNodeMeta && !nm.Local && nm.PollStatus == "ok" && nm.LastPollAt > 0 && nm.LastPollAt < agg.lastDNSTS {
					item.Coverage.Settled = false
					item.Coverage.Gaps = appendUniqueString(item.Coverage.Gaps, "awaiting_remote_poll")
				}
				if logState == "complete" && in.LogCoverage.QueueLen > 0 && in.LogCoverage.LastCommitAt < agg.lastDNSTS {
					item.Coverage.Settled = false
					item.Coverage.Gaps = appendUniqueString(item.Coverage.Gaps, "awaiting_log_commit")
				}
			}
			if agg.unscopedConn {
				item.Coverage.Gaps = appendUniqueString(item.Coverage.Gaps, "unscoped_conn_ambiguity")
			}

			hasHardGap := item.Coverage.ActiveL7 != "complete" ||
				(item.Coverage.NodeTelemetry != "local" && item.Coverage.NodeTelemetry != "complete") ||
				item.Coverage.LogIngestion != "complete"

			switch {
			case item.L7ActiveConns > 0:
				item.Category = DiagCatL7Active
				item.Confidence = ConfidenceHigh
				if item.DNSQueries == 0 {
					item.Confidence = ConfidenceMedium
					item.Note = fmt.Sprintf("%d active L7 connection(s) open (without DNS query in window; long-lived or cached DNS)", item.L7ActiveConns)
				} else if item.L7Failed > 0 {
					item.Note = fmt.Sprintf("%d active L7 connection(s) open (%d earlier failed/refused)", item.L7ActiveConns, item.L7Failed)
				} else {
					item.Note = fmt.Sprintf("%d active L7 connection(s) open", item.L7ActiveConns)
				}
				summary.L7Active++

			case item.L7Conns > 0:
				item.Category = DiagCatL7OK
				item.Confidence = ConfidenceHigh
				if item.DNSQueries == 0 {
					item.Confidence = ConfidenceMedium
					item.Note = "closed L7 connection observed without DNS query in window (cached DNS or long-lived stream)"
				} else if item.L7Failed > 0 {
					item.Note = fmt.Sprintf("%d completed and %d failed/refused L7 connection(s)", item.L7Conns, item.L7Failed)
				}
				if in.Policy.suggestBypass(item) {
					item.Recommendation = EvidenceRecommendation{
						Action:          "review_cdn_bypass",
						Reason:          "high download transfer profile observed (" + strings.Join(item.CDNReasons, ", ") + "); review whether global bypass is appropriate",
						TargetGroupID:   k.GroupID,
						ObservationOnly: true,
					}
				}
				summary.L7OK++

			case item.L7Failed > 0:
				item.Category = DiagCatL7Failed
				if item.Coverage.ActiveL7 == "complete" {
					item.Confidence = ConfidenceHigh
				} else {
					item.Confidence = ConfidenceMedium
				}
				item.Note = fmt.Sprintf("%d failed/refused L7 connection(s) observed with no completed L7 transfer", item.L7Failed)
				item.Recommendation = EvidenceRecommendation{
					Action:          "inspect_l7_failure",
					Reason:          "L7 connections reached the edge node but failed or were refused; inspect upstream reachability, Xray outbound, or client/group entitlement",
					TargetGroupID:   k.GroupID,
					ObservationOnly: true,
				}
				summary.L7Failed++

			case hasHardGap:
				item.Category = DiagCatIncompleteData
				item.Confidence = ConfidenceLow
				item.Note = incompleteDataNote(failedNodeLabel, item.NodeName, item.Coverage)
				if item.Coverage.LogIngestion != "complete" && item.Coverage.ActiveL7 == "complete" && (item.Coverage.NodeTelemetry == "local" || item.Coverage.NodeTelemetry == "complete") {
					item.Recommendation = EvidenceRecommendation{
						Action:          "inspect_logs",
						Reason:          "log ingestion telemetry is unknown or degraded; negative L7 evidence cannot be trusted",
						TargetGroupID:   k.GroupID,
						ObservationOnly: true,
					}
				} else {
					item.Recommendation = EvidenceRecommendation{
						Action:          "inspect_node",
						Reason:          "edge node live active-L7 or poll telemetry is incomplete; negative L7 evidence cannot be trusted",
						TargetGroupID:   k.GroupID,
						ObservationOnly: true,
					}
				}
				summary.IncompleteData++

			case agg.l7Unknown > 0:
				item.Category = DiagCatInconclusive
				item.Confidence = ConfidenceLow
				item.Note = "L7 connection recorded without a known transfer outcome"
				item.Coverage.Gaps = appendUniqueString(item.Coverage.Gaps, "unknown_l7_outcome")
				item.Recommendation.Action = "inspect_logs"
				summary.Inconclusive++
			case !item.Coverage.Settled || agg.unscopedConn:
				item.Category = DiagCatInconclusive
				item.Confidence = ConfidenceLow
				if agg.unscopedConn {
					item.Note = "connection observed on the same edge node without matching group scope; classification is inconclusive"
				} else if slices.Contains(item.Coverage.Gaps, "awaiting_remote_poll") {
					item.Note = "usable L7 DNS answer is newer than the edge node's last event poll; waiting for next poll"
				} else if slices.Contains(item.Coverage.Gaps, "awaiting_log_commit") {
					item.Note = "usable L7 DNS answer is newer than the last committed log batch; waiting for flush"
				} else {
					item.Note = "recent usable L7 DNS answer has not yet aged past the settling window"
				}
				item.Recommendation = EvidenceRecommendation{
					Action:          "observe",
					Reason:          "wait for delayed connection logs or telemetry to settle before taking action",
					TargetGroupID:   k.GroupID,
					ObservationOnly: true,
				}
				summary.Inconclusive++

			default:
				item.Category = DiagCatL7NoConn
				item.FoldedPattern = FoldWildcardDomain(k.Domain)
				switch {
				case item.DNSQueries >= 2:
					item.Confidence = ConfidenceMedium
				default:
					item.Confidence = ConfidenceLow
				}
				if item.Probe != nil && item.Probe.Challenge {
					item.Note = "usable L7 DNS answer observed with no L7 connection seen; cached probe saw a bot/WAF challenge (inconclusive)"
				} else if item.Probe != nil && item.Probe.TCPUnreachable {
					item.Note = "usable L7 DNS answer observed with no L7 connection seen; cached probe reported TCP 80/443 unreachable"
				} else {
					item.Note = "usable L7 DNS answer observed with no L7 connection seen in window"
				}
				item.Recommendation = EvidenceRecommendation{
					Action:          "investigate_protocol",
					Reason:          "verify the application protocol and client traffic before changing routing",
					FoldedPattern:   item.FoldedPattern,
					TargetGroupID:   k.GroupID,
					ObservationOnly: true,
				}
				summary.L7NoConn++
			}

		default:
			item.Coverage.ActiveL7 = "not_applicable"
			item.Coverage.NodeTelemetry = "not_applicable"
			item.Category = DiagCatDirect
			item.Confidence = ConfidenceHigh
			if item.Probe != nil && item.Probe.Challenge {
				item.Note = "cached probe encountered a bot/WAF challenge (inconclusive)"
			}
			summary.Direct++
		}

		for _, gap := range item.Coverage.Gaps {
			reportGaps = appendUniqueString(reportGaps, gap)
		}
		summary.Total++
		out = append(out, item)
	}

	slices.SortFunc(out, func(a, b ClassifiedEvidence) int {
		if c := cmp.Compare(diagCategoryPriority(a.Category), diagCategoryPriority(b.Category)); c != 0 {
			return c
		}
		if c := cmp.Compare(b.DNSQueries, a.DNSQueries); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Key.Domain, b.Key.Domain); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Key.GroupID, b.Key.GroupID); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Key.NodeID, b.Key.NodeID); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Key.Layer, b.Key.Layer); c != 0 {
			return c
		}
		return cmp.Compare(a.Key.Client, b.Key.Client)
	})

	var incompleteNodes []string
	if len(incompleteNodeSet) > 0 {
		incompleteNodes = make([]string, 0, len(incompleteNodeSet))
		for name := range incompleteNodeSet {
			incompleteNodes = append(incompleteNodes, name)
		}
		slices.Sort(incompleteNodes)
	}

	nodeStatuses := make([]NodeCoverageStatus, 0, len(in.ActiveL7.NodeStatus))
	for nid, st := range in.ActiveL7.NodeStatus {
		if nm, ok := in.NodeMeta[nid]; ok {
			st.PollStatus = nm.PollStatus
			st.LastPollAt = nm.LastPollAt
			if st.PollError == "" {
				st.PollError = nm.PollError
			}
		}
		if st.ActiveL7Status != "complete" {
			reportGaps = appendUniqueString(reportGaps, "active_l7_"+st.ActiveL7Status)
		}
		if st.PollStatus != "" && st.PollStatus != "local" && st.PollStatus != "ok" {
			reportGaps = appendUniqueString(reportGaps, "remote_poll_"+st.PollStatus)
		}
		nodeStatuses = append(nodeStatuses, st)
	}
	slices.SortFunc(nodeStatuses, func(a, b NodeCoverageStatus) int {
		return cmp.Compare(a.NodeID, b.NodeID)
	})

	slices.Sort(reportGaps)
	reportCov := ReportCoverage{
		Complete:       len(reportGaps) == 0 && len(incompleteNodes) == 0 && in.ActiveL7.NodesFailed == 0 && in.ActiveL7.NodesSkipped == 0 && logState == "complete",
		NodesQueried:   in.ActiveL7.NodesQueried,
		NodesSucceeded: in.ActiveL7.NodesSucceeded,
		NodesFailed:    in.ActiveL7.NodesFailed,
		NodesSkipped:   in.ActiveL7.NodesSkipped,
		LogIngestion:   in.LogCoverage,
		Nodes:          nodeStatuses,
		Gaps:           reportGaps,
	}

	return out, summary, reportCov, incompleteNodes
}

func nodeTelemetryLabel(hasMeta bool, nm nodeEvidenceMeta) string {
	if !hasMeta {
		return "unknown"
	}
	if nm.Local {
		return "local"
	}
	if nm.PollStatus == "ok" {
		return "complete"
	}
	if nm.PollStatus == "" {
		return "unknown"
	}
	return nm.PollStatus
}

func incompleteDataNote(failedNodeLabel, nodeName string, cov EvidenceCoverage) string {
	target := cmp.Or(failedNodeLabel, nodeName)
	switch {
	case cov.ActiveL7 == "skipped":
		if target != "" {
			return fmt.Sprintf("active L7 fanout cap skipped edge node %s", target)
		}
		return "active L7 fanout cap skipped edge node"
	case cov.ActiveL7 != "complete" && cov.ActiveL7 != "not_applicable":
		if target != "" {
			return fmt.Sprintf("edge node %s active L7 telemetry is %s", target, cov.ActiveL7)
		}
		return fmt.Sprintf("edge node active L7 telemetry is %s", cov.ActiveL7)
	case cov.NodeTelemetry != "local" && cov.NodeTelemetry != "complete" && cov.NodeTelemetry != "not_applicable":
		if target != "" {
			return fmt.Sprintf("edge node %s event poll telemetry is %s", target, cov.NodeTelemetry)
		}
		return fmt.Sprintf("edge node event poll telemetry is %s", cov.NodeTelemetry)
	case cov.LogIngestion == "degraded":
		return "panel log ingestion is degraded (dropped or backlogged events)"
	case cov.LogIngestion == "unknown":
		return "panel log ingestion telemetry is unavailable"
	default:
		return "telemetry incomplete for negative L7 evidence"
	}
}
