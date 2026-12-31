package panel

import (
	"context"
	"database/sql"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/geo"
	"github.com/Sir-MmD/dns-ui/internal/logs"
	"github.com/Sir-MmD/dns-ui/internal/match"
	"github.com/Sir-MmD/dns-ui/internal/probe"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

const (
	monitorProbeCacheMaxEntries  = 512
	monitorProbeCacheTTL         = 6 * time.Hour
	monitorAsyncProbeQueueCap    = 16
	monitorAsyncProbeWorkers     = 4
	monitorAsyncProbeTimeout     = 3 * time.Second
	monitorAsyncMaxEnqueuePerRun = 8
	monitorDismissWindowDays     = 30
)

// MonitorEvidenceFinding is a structured, observation-only monitoring finding produced
// by the shared scoped evidence classifier.
type MonitorEvidenceFinding struct {
	Scope          EvidenceKey            `json:"scope"`
	Domain         string                 `json:"domain"`
	FoldedPattern  string                 `json:"folded_pattern,omitempty"`
	GroupID        int64                  `json:"group_id,omitempty"`
	GroupName      string                 `json:"group_name,omitempty"`
	NodeID         int64                  `json:"node_id,omitempty"`
	NodeName       string                 `json:"node_name,omitempty"`
	Category       string                 `json:"category"`
	Queries        int64                  `json:"queries"`
	Clients        int64                  `json:"clients"`
	L7Conns        int64                  `json:"l7_conns"`
	L7Failed       int64                  `json:"l7_failed"`
	L7ActiveConns  int                    `json:"l7_active_conns"`
	ProbeStatus        string                 `json:"probe_status,omitempty"`
	TCPUnreachable     bool                   `json:"tcp_unreachable,omitempty"`
	SuggestedWildcard  string                 `json:"suggested_wildcard,omitempty"`
	FallthroughGroups  []string               `json:"fallthrough_groups,omitempty"`
	RecommendedActions []string               `json:"recommended_actions,omitempty"`
	Confidence         string                 `json:"confidence"`
	Coverage       EvidenceCoverage       `json:"coverage"`
	Timestamps     EvidenceTimestamps     `json:"timestamps"`
	Recommendation EvidenceRecommendation `json:"recommendation"`
	Note           string                 `json:"note,omitempty"`
}

// Limit the DNS side first. A stream that predates the first answer still
// counts when it overlapped the observed DNS window, regardless of its age.
const monitorL7EvidenceSQL = `
WITH l7_dns AS (
    SELECT client, LOWER(RTRIM(TRIM(domain), '.')) AS domain, group_id, node_id,
           COUNT(*) AS queries, MIN(ts) AS first_dns_ts, MAX(ts) AS last_dns_ts
    FROM dns_logs
    WHERE ts >= $1::timestamptz - INTERVAL '60 minutes'
      AND ts <= $1::timestamptz
      AND layer = 1 AND group_id > 0 AND client <> '' AND domain <> ''
      AND ` + usableDNSAnswerSQL + `
    GROUP BY client, LOWER(RTRIM(TRIM(domain), '.')), group_id, node_id
    HAVING COUNT(*) >= 2
    ORDER BY queries DESC, domain, group_id, node_id, client
    LIMIT 100
)
SELECT d.client, d.domain, d.group_id, d.node_id, d.queries,
       d.first_dns_ts, d.last_dns_ts,
       COUNT(*) FILTER (WHERE c.group_id = d.group_id AND c.result = 'closed' AND (c.up > 0 OR c.down > 0)),
       COUNT(*) FILTER (WHERE c.group_id = d.group_id AND c.result IN ('failed', 'refused')),
       COUNT(*) FILTER (WHERE c.group_id = d.group_id AND c.result NOT IN ('failed', 'refused')
                        AND NOT (c.result = 'closed' AND (c.up > 0 OR c.down > 0))),
       COALESCE(SUM(GREATEST(c.up, 0)) FILTER (WHERE c.group_id = d.group_id), 0),
       COALESCE(SUM(GREATEST(c.down, 0)) FILTER (WHERE c.group_id = d.group_id), 0),
       MIN(c.ts) FILTER (WHERE c.group_id = d.group_id),
       MAX(COALESCE(c.end_ts, c.ts)) FILTER (WHERE c.group_id = d.group_id),
       COUNT(*) FILTER (WHERE c.group_id = 0)
FROM l7_dns d
LEFT JOIN conn_logs c ON c.client = d.client AND c.node_id = d.node_id AND c.layer = 1
       AND c.group_id IN (d.group_id, 0)
       AND LOWER(RTRIM(TRIM(c.dest), '.')) = d.domain
       AND c.ts <= $1::timestamptz
       AND COALESCE(c.end_ts, c.ts) >= $1::timestamptz - INTERVAL '60 minutes'
       AND COALESCE(c.end_ts, c.ts) >= d.first_dns_ts
GROUP BY d.client, d.domain, d.group_id, d.node_id, d.queries, d.first_dns_ts, d.last_dns_ts
ORDER BY d.queries DESC, d.domain, d.group_id, d.node_id, d.client`

type monitorL7SQLRow struct {
	Domain        string
	GroupID       int64
	NodeID        int64
	Queries       int64
	Client        string
	FirstDNSTS    int64
	LastDNSTS     int64
	L7Conns       int64
	L7Failed      int64
	L7Unknown     int64
	BytesUp       int64
	BytesDown     int64
	FirstConnTS   int64
	LastConnTS    int64
	UnscopedConns int64
}

func (p *Panel) queryMonitorL7EvidenceRows(ctx context.Context, now time.Time) ([]monitorL7SQLRow, error) {
	rows, err := p.DB.Pool.Query(ctx, monitorL7EvidenceSQL, now.UTC())
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []monitorL7SQLRow
	for rows.Next() {
		var (
			r           monitorL7SQLRow
			firstDNS    time.Time
			lastDNS     time.Time
			firstConnNS sql.NullTime
			lastConnNS  sql.NullTime
		)
		if err := rows.Scan(
			&r.Client, &r.Domain, &r.GroupID, &r.NodeID, &r.Queries,
			&firstDNS, &lastDNS,
			&r.L7Conns, &r.L7Failed, &r.L7Unknown, &r.BytesUp, &r.BytesDown,
			&firstConnNS, &lastConnNS, &r.UnscopedConns,
		); err != nil {
			return nil, err
		}
		r.Domain = normalizeEvidenceDomain(r.Domain)
		if r.Domain == "" {
			continue
		}
		r.FirstDNSTS = firstDNS.UTC().UnixMilli()
		r.LastDNSTS = lastDNS.UTC().UnixMilli()
		if firstConnNS.Valid {
			r.FirstConnTS = firstConnNS.Time.UTC().UnixMilli()
		}
		if lastConnNS.Valid {
			r.LastConnTS = lastConnNS.Time.UTC().UnixMilli()
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// Each panel owns one cache exclusively for direct TCP 80/443 checks. Other
// vantages and protocols never write here, so the normalized host is sufficient.
type boundedProbeCache struct {
	mu         sync.Mutex
	maxEntries int
	ttl        time.Duration
	entries    map[string]boundedProbeCacheEntry
}

type boundedProbeCacheEntry struct {
	checkedAt time.Time
	evidence  ProbeEvidence
}

func newBoundedProbeCache(maxEntries int, ttl time.Duration) *boundedProbeCache {
	if maxEntries <= 0 {
		maxEntries = monitorProbeCacheMaxEntries
	}
	if ttl <= 0 {
		ttl = monitorProbeCacheTTL
	}
	return &boundedProbeCache{
		maxEntries: maxEntries,
		ttl:        ttl,
		entries:    make(map[string]boundedProbeCacheEntry),
	}
}

func (c *boundedProbeCache) Get(domain string, now time.Time) (ProbeEvidence, bool) {
	if c == nil {
		return ProbeEvidence{}, false
	}
	key := normalizeEvidenceDomain(domain)
	if key == "" {
		return ProbeEvidence{}, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.entries[key]
	if !ok {
		return ProbeEvidence{}, false
	}
	if now.Before(e.checkedAt) || now.Sub(e.checkedAt) >= c.ttl {
		delete(c.entries, key)
		return ProbeEvidence{}, false
	}
	ev := e.evidence
	ev.Fresh = true
	return ev, true
}

func (c *boundedProbeCache) Set(domain string, now time.Time, ev ProbeEvidence) {
	if c == nil {
		return
	}
	key := normalizeEvidenceDomain(domain)
	if key == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries == nil {
		c.entries = make(map[string]boundedProbeCacheEntry)
	}
	if _, exists := c.entries[key]; !exists && len(c.entries) >= c.maxEntries {
		// Evict expired entries first.
		for k, v := range c.entries {
			if now.Sub(v.checkedAt) >= c.ttl {
				delete(c.entries, k)
			}
		}
		// If still at capacity, evict the oldest entry deterministically.
		for len(c.entries) >= c.maxEntries {
			var oldestKey string
			var oldestAt time.Time
			for k, v := range c.entries {
				if oldestKey == "" || v.checkedAt.Before(oldestAt) || (v.checkedAt.Equal(oldestAt) && k < oldestKey) {
					oldestKey = k
					oldestAt = v.checkedAt
				}
			}
			if oldestKey == "" {
				break
			}
			delete(c.entries, oldestKey)
		}
	}
	ev.Domain = key
	ev.Fresh = true
	if ev.CheckedAt <= 0 {
		ev.CheckedAt = now.UTC().UnixMilli()
	}
	c.entries[key] = boundedProbeCacheEntry{checkedAt: now.UTC(), evidence: ev}
}

func (c *boundedProbeCache) Len() int {
	if c == nil {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.entries)
}

// boundedAsyncProber executes bounded, deduplicated, cancellable background TCP-only
// probes without ever blocking callers.
type boundedAsyncProber struct {
	cache   *boundedProbeCache
	queue   chan string
	timeout time.Duration
	probeFn func(ctx context.Context, domain string) probe.DomainProbeResult
	nowFn   func() time.Time

	mu       sync.Mutex
	inFlight map[string]struct{}
	closed   bool

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

type asyncProberConfig struct {
	Cache    *boundedProbeCache
	QueueCap int
	Workers  int
	Timeout  time.Duration
	ProbeFn  func(ctx context.Context, domain string) probe.DomainProbeResult
	NowFn    func() time.Time
}

func newBoundedAsyncProber(parent context.Context, cfg asyncProberConfig) *boundedAsyncProber {
	if parent == nil {
		parent = context.Background()
	}
	queueCap := cfg.QueueCap
	if queueCap <= 0 {
		queueCap = monitorAsyncProbeQueueCap
	}
	workers := cfg.Workers
	if workers <= 0 {
		workers = monitorAsyncProbeWorkers
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = monitorAsyncProbeTimeout
	}
	cache := cfg.Cache
	if cache == nil {
		cache = newBoundedProbeCache(monitorProbeCacheMaxEntries, monitorProbeCacheTTL)
	}
	nowFn := cfg.NowFn
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	probeFn := cfg.ProbeFn
	if probeFn == nil {
		probeFn = func(ctx context.Context, domain string) probe.DomainProbeResult {
			return probe.ProbeDomain(ctx, domain, probe.DomainProbeOptions{
				Timeout: timeout,
				TCPOnly: true,
			})
		}
	}

	ctx, cancel := context.WithCancel(parent)
	bp := &boundedAsyncProber{
		cache:    cache,
		queue:    make(chan string, queueCap),
		timeout:  timeout,
		probeFn:  probeFn,
		nowFn:    nowFn,
		inFlight: make(map[string]struct{}),
		ctx:      ctx,
		cancel:   cancel,
	}
	for i := 0; i < workers; i++ {
		bp.wg.Add(1)
		go bp.worker()
	}
	return bp
}

func (b *boundedAsyncProber) worker() {
	defer b.wg.Done()
	for {
		select {
		case <-b.ctx.Done():
			return
		case dom := <-b.queue:
			func() {
				defer func() {
					b.mu.Lock()
					delete(b.inFlight, dom)
					b.mu.Unlock()
				}()
				if b.ctx.Err() != nil {
					return
				}
				pctx, cancel := context.WithTimeout(b.ctx, b.timeout)
				res := b.probeFn(pctx, dom)
				err := pctx.Err()
				cancel()
				if err != nil || res.Err != "" || res.DNSErr != "" || b.ctx.Err() != nil {
					return
				}
				now := b.nowFn().UTC()
				b.cache.Set(dom, now, probeEvidenceFromTCPResult(res, now))
			}()
		}
	}
}

// Enqueue attempts to schedule domain for background probing without blocking.
// Returns true if queued, false if already cached, in flight, closed, or queue is full.
func (b *boundedAsyncProber) Enqueue(domain string) bool {
	if b == nil {
		return false
	}
	dom := normalizeEvidenceDomain(domain)
	if dom == "" {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed || b.ctx.Err() != nil {
		return false
	}
	if _, dup := b.inFlight[dom]; dup {
		return false
	}
	if _, ok := b.cache.Get(dom, b.nowFn().UTC()); ok {
		return false
	}
	select {
	case b.queue <- dom:
		b.inFlight[dom] = struct{}{}
		return true
	default:
		return false
	}
}

func (b *boundedAsyncProber) Close() {
	if b == nil {
		return
	}
	b.mu.Lock()
	b.closed = true
	b.mu.Unlock()
	b.cancel()
	b.wg.Wait()
}

func (p *Panel) ensureMonitorProbeCache() *boundedProbeCache {
	p.monitor.mu.Lock()
	defer p.monitor.mu.Unlock()
	if p.monitor.probeCache == nil {
		p.monitor.probeCache = newBoundedProbeCache(monitorProbeCacheMaxEntries, monitorProbeCacheTTL)
	}
	return p.monitor.probeCache
}

func (p *Panel) ensureMonitorProber(ctx context.Context) *boundedAsyncProber {
	cache := p.ensureMonitorProbeCache()
	p.monitor.mu.Lock()
	defer p.monitor.mu.Unlock()
	if p.monitor.blackholeProber == nil {
		parent := p.ctx
		if parent == nil {
			parent = ctx
		}
		p.monitor.blackholeProber = newBoundedAsyncProber(parent, asyncProberConfig{
			Cache:    cache,
			QueueCap: monitorAsyncProbeQueueCap,
			Workers:  monitorAsyncProbeWorkers,
			Timeout:  monitorAsyncProbeTimeout,
		})
	}
	return p.monitor.blackholeProber
}

func (p *Panel) stopMonitorProber() {
	p.monitor.mu.Lock()
	pr := p.monitor.blackholeProber
	p.monitor.blackholeProber = nil
	p.monitor.mu.Unlock()
	if pr != nil {
		pr.Close()
	}
}

type monitorSuppressionSet struct {
	globalBypass   *match.Matcher
	policyMatcher  *match.Matcher
	groupByID      map[int64]*store.Group
	groupExcludes  map[int64]*match.Matcher
	ignoredDomains map[string]bool
	dismissed      map[string]int64
	dismissCutoff  int64
}

func (p *Panel) buildMonitorSuppression(
	now time.Time,
	groups []*store.Group,
	dbProbes map[string]store.DomainProbe,
) (*monitorSuppressionSet, error) {
	s := &monitorSuppressionSet{
		groupByID:      make(map[int64]*store.Group, len(groups)),
		groupExcludes:  make(map[int64]*match.Matcher, len(groups)),
		ignoredDomains: make(map[string]bool),
		dismissCutoff:  now.AddDate(0, 0, -monitorDismissWindowDays).Unix(),
	}
	site := p.geoSite()

	var globalBypassList []string
	if p.DB != nil {
		cfg, err := config.ReadDNS(p.DB)
		if err != nil {
			return nil, err
		}
		globalBypassList = cfg.GlobalBypassDomains
		if len(globalBypassList) > 0 {
			s.globalBypass = match.Build([]match.Group{{ID: 1, Domains: globalBypassList}}, site)
		}
		data, err := p.monitoringData()
		if err != nil {
			return nil, err
		}
		s.dismissed = data.Dismissed
	}

	// The running matcher already incorporates target eligibility and geosite.
	// Still apply the saved exclusions above and below during reconciliation.
	if p.DNS != nil {
		if pol := p.DNS.Policy(); pol != nil {
			s.policyMatcher = pol.Matcher
		}
	}
	mg := make([]match.Group, 0, len(groups))
	for _, g := range groups {
		if g == nil {
			continue
		}
		s.groupByID[g.ID] = g
		if len(g.ExcludeDomains) > 0 {
			s.groupExcludes[g.ID] = match.Build([]match.Group{{ID: 1, Domains: g.ExcludeDomains}}, site)
		}
		if s.policyMatcher == nil && g.Enabled {
			mg = append(mg, match.Group{
				ID:             g.ID,
				Domains:        g.Domains,
				ExcludeDomains: g.ExcludeDomains,
				Geosite:        g.Geosite,
			})
		}
	}
	if len(mg) > 0 {
		s.policyMatcher = match.BuildWithGlobalBypass(mg, globalBypassList, site)
	}

	for dom, dp := range dbProbes {
		if strings.EqualFold(strings.TrimSpace(dp.State), "ignored") {
			if nd := normalizeEvidenceDomain(dom); nd != "" {
				s.ignoredDomains[nd] = true
			}
			if nd := normalizeEvidenceDomain(dp.Domain); nd != "" {
				s.ignoredDomains[nd] = true
			}
		}
	}
	return s, nil
}

func (s *monitorSuppressionSet) suppressed(groupID int64, domain string) (bool, string) {
	if s == nil {
		return false, ""
	}
	dom := normalizeEvidenceDomain(domain)
	if dom == "" {
		return true, "empty_domain"
	}
	folded := FoldWildcardDomain(dom)

	// 1. Global bypass wins unconditionally.
	if s.globalBypass != nil && s.globalBypass.Match(dom) != 0 {
		return true, "global_bypass"
	}

	// 2. Ignored domain in domain_probes (exact or folded pattern).
	if s.ignoredDomains[dom] || (folded != "" && s.ignoredDomains[folded]) {
		return true, "ignored"
	}

	// 3. Dismissed in monitor state within 30-day window.
	if len(s.dismissed) > 0 && groupID > 0 {
		if s.dismissed[monitorKeyFor(groupID, dom)] >= s.dismissCutoff {
			return true, "dismissed"
		}
		if folded != "" && s.dismissed[monitorKeyFor(groupID, folded)] >= s.dismissCutoff {
			return true, "dismissed"
		}
	}

	// 4. Group must exist, be enabled, and still be an L7 group.
	g := s.groupByID[groupID]
	if groupID > 0 {
		if g == nil || !g.Enabled {
			return true, "group_disabled"
		}
		if !strings.EqualFold(g.Layer, "L7") && g.Layer != "" {
			return true, "group_not_l7"
		}
		// 5. Group-level exclusion suppresses findings for this group.
		if ex := s.groupExcludes[groupID]; ex != nil && ex.Match(dom) != 0 {
			return true, "group_excluded"
		}
		// 6. Ordered policy matcher: if policy moved the domain to another group, L4, or direct, suppress.
		if s.policyMatcher != nil && s.policyMatcher.Match(dom) != groupID {
			return true, "policy_reassigned"
		}
	}

	return false, ""
}

type monitorEvidenceOptions struct {
	AllowBackgroundProbe bool
	MaxEnqueue           int
	SettlingGrace        time.Duration
	Fanout               activeL7FanoutOptions
	Cache                *boundedProbeCache
	Prober               *boundedAsyncProber
}

// evaluateMonitorL7Evidence runs the scoped L7 monitoring analysis using the shared
// evidence engine, applying full suppression (global bypass, group exclusions, policy
// reassignment, ignored domain_probes, dismissed suggestions), reusing fresh DB/cached
// probes to eliminate redundant probes, and optionally enqueueing uncached candidates
// on a nonblocking bounded background prober.
func (p *Panel) evaluateMonitorL7Evidence(
	ctx context.Context,
	now time.Time,
	groups []*store.Group,
	opts monitorEvidenceOptions,
) ([]MonitorEvidenceFinding, ReportCoverage, error) {
	now = now.UTC()
	rawRows, err := p.queryMonitorL7EvidenceRows(ctx, now)
	if err != nil {
		return nil, ReportCoverage{}, err
	}

	nodes, err := p.DB.Nodes()
	if err != nil {
		return nil, ReportCoverage{}, err
	}
	groupNames := make(map[int64]string, len(groups))
	for _, g := range groups {
		if g != nil {
			groupNames[g.ID] = g.Name
		}
	}

	// Collect all candidate domains + folded patterns for a single batch DB probe lookup.
	lookupSet := make(map[string]struct{}, len(rawRows)*2)
	lookupList := make([]string, 0, len(rawRows)*2)
	addLookup := func(d string) {
		if d == "" {
			return
		}
		if _, ok := lookupSet[d]; !ok {
			lookupSet[d] = struct{}{}
			lookupList = append(lookupList, d)
		}
	}
	for _, r := range rawRows {
		addLookup(r.Domain)
		if folded := FoldWildcardDomain(r.Domain); folded != "" {
			addLookup(folded)
		}
	}

	dbProbes, err := p.DB.GetDomainProbesMap(ctx, lookupList)
	if err != nil {
		return nil, ReportCoverage{}, err
	}
	suppression, err := p.buildMonitorSuppression(now, groups, dbProbes)
	if err != nil {
		return nil, ReportCoverage{}, err
	}

	var (
		dnsRows       []scopedDNSRow
		connRows      []scopedConnRow
		unscopedConns = make(map[domainNodeKey]int64)
		priorityNodes = make(map[int64]bool)
		activeDomains = make(map[string]struct{})
	)
	for _, r := range rawRows {
		if suppressed, _ := suppression.suppressed(r.GroupID, r.Domain); suppressed {
			continue
		}
		k := EvidenceKey{
			Client:  r.Client,
			Domain:  r.Domain,
			GroupID: r.GroupID,
			NodeID:  r.NodeID,
			Layer:   logs.L7,
		}
		dnsRows = append(dnsRows, scopedDNSRow{
			Key:        k,
			Queries:    r.Queries,
			Clients:    1,
			FirstDNSTS: r.FirstDNSTS,
			LastDNSTS:  r.LastDNSTS,
		})
		if r.L7Conns > 0 || r.L7Failed > 0 || r.L7Unknown > 0 || r.BytesUp > 0 || r.BytesDown > 0 {
			connRows = append(connRows, scopedConnRow{
				Key:         k,
				L7Conns:     r.L7Conns,
				L7Failed:    r.L7Failed,
				L7Unknown:   r.L7Unknown,
				BytesUp:     r.BytesUp,
				BytesDown:   r.BytesDown,
				FirstConnTS: r.FirstConnTS,
				LastConnTS:  r.LastConnTS,
			})
		}
		if r.UnscopedConns > 0 {
			unscopedConns[domainNodeKey{Client: r.Client, Domain: r.Domain, NodeID: r.NodeID, Layer: logs.L7}] += r.UnscopedConns
		}
		if r.NodeID > 0 {
			priorityNodes[r.NodeID] = true
		}
		activeDomains[r.Domain] = struct{}{}
	}

	logCov := p.collectLogCoverage(now)

	if len(dnsRows) == 0 {
		return nil, ReportCoverage{
			Complete:     logCov.State == "complete",
			LogIngestion: logCov,
		}, nil
	}

	// Collect active L7 snapshots from edges with candidate routes plus all eligible L7 target
	// edges of candidate groups so group-wide active streams on sibling edges are never missed.
	nodeByID := make(map[int64]*store.Node, len(nodes))
	var allL7 []int64
	for _, n := range nodes {
		if n == nil {
			continue
		}
		nodeByID[n.ID] = n
		if n.Enabled && n.L7 {
			allL7 = append(allL7, n.ID)
		}
	}
	candidateGroups := make(map[int64]bool)
	for _, row := range dnsRows {
		if row.Key.GroupID > 0 {
			candidateGroups[row.Key.GroupID] = true
		}
	}
	collectNodeIDs := make(map[int64]bool, len(priorityNodes))
	for id := range priorityNodes {
		collectNodeIDs[id] = true
	}
	for _, g := range groups {
		if g == nil || !candidateGroups[g.ID] {
			continue
		}
		for _, id := range eligiblePolicyTargets(g, allL7, nodeByID) {
			collectNodeIDs[id] = true
		}
	}
	relevantNodes := make([]*store.Node, 0, len(collectNodeIDs))
	for _, n := range nodes {
		if n != nil && collectNodeIDs[n.ID] {
			relevantNodes = append(relevantNodes, n)
		}
	}
	nodeMeta := p.collectNodeEvidenceMeta(relevantNodes, now)
	fanout := opts.Fanout
	fanout.PreserveClient = true
	if fanout.PriorityNodes == nil {
		fanout.PriorityNodes = priorityNodes
	}
	if fanout.Now == nil {
		fanout.Now = func() time.Time { return now }
	}
	activeL7 := p.collectScopedActiveL7(ctx, relevantNodes, "", fanout)
	if err := ctx.Err(); err != nil {
		return nil, ReportCoverage{}, err
	}

	// Assemble probe evidence: reuse fresh DB domain_probes first, then bounded in-memory cache.
	cache := opts.Cache
	if cache == nil {
		cache = p.ensureMonitorProbeCache()
	}
	policy := p.diagnosticPolicy()
	probes := make(map[string]ProbeEvidence, len(activeDomains))
	for dom := range activeDomains {
		if dp, ok := dbProbes[dom]; ok {
			pe := policy.probeEvidenceFromStore(dp, now, monitorProbeCacheTTL)
			if pe.Fresh || pe.Status == "degraded_direct" {
				probes[dom] = pe
				continue
			}
		}
		if cached, ok := cache.Get(dom, now); ok {
			probes[dom] = cached
		}
	}

	grace := opts.SettlingGrace
	if grace <= 0 {
		grace = defaultEvidenceSettlingGrace
	}

	classified, _, reportCov, _ := classifyScopedEvidence(scopedEvidenceInput{Policy: policy,
		Now:                   now,
		WindowStart:           now.Add(-60 * time.Minute),
		SettlingGrace:         grace,
		IncludeConnOnlyScopes: false,
		DNSRows:               dnsRows,
		ConnRows:              connRows,
		UnscopedConnByDomNode: unscopedConns,
		ActiveL7:              activeL7,
		LogCoverage:           logCov,
		NodeMeta:              nodeMeta,
		GroupNames:            groupNames,
		Probes:                probes,
	})

	maxEnqueue := opts.MaxEnqueue
	if maxEnqueue <= 0 {
		maxEnqueue = monitorAsyncMaxEnqueuePerRun
	}
	var prober *boundedAsyncProber
	if opts.AllowBackgroundProbe {
		prober = opts.Prober
		if prober == nil {
			prober = p.ensureMonitorProber(ctx)
		}
	}

	enqueued := 0
	enqueuedDomains := make(map[string]bool)
	findings := make([]MonitorEvidenceFinding, 0, len(classified))
	for _, item := range classified {
		f := monitorEvidenceFindingFromClassified(item)
		if item.Category == DiagCatL7NoConn && (item.Probe == nil || !item.Probe.Fresh) {
			if opts.AllowBackgroundProbe && prober != nil && enqueued < maxEnqueue && !enqueuedDomains[item.Key.Domain] {
				if prober.Enqueue(item.Key.Domain) {
					enqueued++
					enqueuedDomains[item.Key.Domain] = true
				}
				if f.ProbeStatus == "" {
					f.ProbeStatus = "pending"
				}
			}
		}
		findings = append(findings, f)
	}
	enrichMonitorBlackholeFindings(findings, groups, nodes, activeL7, p.geoSite())

	if pathRep := p.PathHealthReport(now); pathRep.Enabled {
		mergePathCoverageIntoReport(&reportCov, pathRep)
	}

	return findings, reportCov, nil
}

// PathEvidenceFinding surfaces a failing stage or unknown coverage gap from PacketWay A3
// user-path verification inside monitoring evidence without probing arbitrary report text.
type PathEvidenceFinding struct {
	VantageID        string   `json:"vantage_id"`
	VantageNetwork   string   `json:"vantage_network,omitempty"`
	ResolverID       int64    `json:"resolver_id"`
	GroupID          int64    `json:"group_id"`
	EdgeID           int64    `json:"edge_id"`
	Hostname         string   `json:"hostname,omitempty"`
	Protocol         string   `json:"protocol"`
	Outcome          string   `json:"outcome"`
	FailingStage     string   `json:"failing_stage"`
	CorrelationState string   `json:"correlation_state,omitempty"`
	Reason           string   `json:"reason,omitempty"`
	DNSLatencyMS     float64  `json:"dns_latency_ms"`
	ConnectLatencyMS float64  `json:"connect_latency_ms"`
	TLSLatencyMS     float64  `json:"tls_latency_ms"`
	AppLatencyMS     float64  `json:"app_latency_ms"`
	Gaps             []string `json:"gaps,omitempty"`
}

// PathEvidenceSummary provides a monitoring-evidence view of A3 path health, failing stages,
// unknown coverage gaps, and beta readiness.
type PathEvidenceSummary struct {
	Enabled            bool                  `json:"enabled"`
	Status             string                `json:"status"`
	Unavailable        bool                  `json:"unavailable"`
	SuppressAutomation bool                  `json:"suppress_automation"`
	Coverage           PathCoverage          `json:"coverage"`
	BetaReadiness      BetaReadiness         `json:"beta_readiness"`
	Issues             []PathEvidenceFinding `json:"issues"`
}

// MonitorPathEvidence summarizes active A3 path-verification issues and unknown coverage
// for the monitoring evidence surface.
func (p *Panel) MonitorPathEvidence(now time.Time) PathEvidenceSummary {
	rep := p.PathHealthReport(now)
	out := PathEvidenceSummary{
		Enabled:            rep.Enabled,
		Status:             rep.Status,
		Unavailable:        rep.Unavailable,
		SuppressAutomation: rep.SuppressAutomation,
		Coverage:           rep.Coverage,
		BetaReadiness:      rep.BetaReadiness,
		Issues:             []PathEvidenceFinding{},
	}
	if !rep.Enabled {
		return out
	}
	for _, r := range rep.Results {
		if r.Outcome == probe.HealthOutcomePass {
			continue
		}
		stage := r.FailingStage
		if stage == "" {
			stage = probe.PathStageCoverage
		}
		out.Issues = append(out.Issues, PathEvidenceFinding{
			VantageID:        r.VantageID,
			VantageNetwork:   r.VantageNetwork,
			ResolverID:       r.ResolverID,
			GroupID:          r.GroupID,
			EdgeID:           r.EdgeID,
			Hostname:         r.Hostname,
			Protocol:         r.Protocol,
			Outcome:          r.Outcome,
			FailingStage:     stage,
			CorrelationState: r.CorrelationState,
			Reason:           r.Reason,
			DNSLatencyMS:     r.DNSLatencyMS,
			ConnectLatencyMS: r.ConnectLatencyMS,
			TLSLatencyMS:     r.TLSLatencyMS,
			AppLatencyMS:     r.AppLatencyMS,
		})
	}
	for _, missing := range rep.Coverage.MissingVantages {
		out.Issues = append(out.Issues, PathEvidenceFinding{
			VantageID:    missing,
			Protocol:     "all",
			Outcome:      probe.HealthOutcomeUnknown,
			FailingStage: probe.PathStageCoverage,
			Reason:       "missing_vantage",
			Gaps:         append([]string(nil), rep.Coverage.Gaps...),
		})
	}
	return out
}

func mergePathCoverageIntoReport(cov *ReportCoverage, rep PathHealthReport) {
	if cov == nil || !rep.Enabled {
		return
	}
	if rep.Coverage.State != "complete" || rep.Unavailable {
		cov.Complete = false
	}
	for _, gap := range rep.Coverage.Gaps {
		cov.Gaps = append(cov.Gaps, "path_verify: "+gap)
	}
}

type groupMatcherEntry struct {
	id      int64
	name    string
	matcher *match.Matcher
}

func isFallthroughGroupEligible(g *store.Group, hasNodeInventory bool, allL7 []int64, nodeByID map[int64]*store.Node) bool {
	if g == nil || !g.Enabled {
		return false
	}
	if hasNodeInventory {
		return len(eligiblePolicyTargets(g, allL7, nodeByID)) > 0
	}
	if g.Layer == "L4" {
		if g.NodeID <= 0 {
			return false
		}
		ip, err := netip.ParseAddr(strings.TrimSpace(g.PoolIP))
		return err == nil && ip.IsValid()
	}
	if g.AllNodes || g.NodeID > 0 {
		return true
	}
	for _, id := range g.NodeIDs {
		if id > 0 {
			return true
		}
	}
	return false
}

// buildFallthroughIndex compiles a per-group matcher (including group exclusions and
// geosite categories) only for groups eligible for runtime routing (enabled, valid target
// configuration, and at least one valid matching rule) so M5 fallthrough checks stay O(groups)
// per confirmed blackhole finding.
func buildFallthroughIndex(groups []*store.Group, nodes []*store.Node, site *geo.Site) []groupMatcherEntry {
	var (
		hasNodeInventory = nodes != nil
		nodeByID         map[int64]*store.Node
		allL7            []int64
	)
	if hasNodeInventory {
		nodeByID = make(map[int64]*store.Node, len(nodes))
		for _, n := range nodes {
			if n == nil {
				continue
			}
			nodeByID[n.ID] = n
			if n.Enabled && n.L7 {
				allL7 = append(allL7, n.ID)
			}
		}
	}

	out := make([]groupMatcherEntry, 0, len(groups))
	for _, g := range groups {
		if !isFallthroughGroupEligible(g, hasNodeInventory, allL7, nodeByID) {
			continue
		}
		m := match.Build([]match.Group{{
			ID:             g.ID,
			Domains:        g.Domains,
			ExcludeDomains: g.ExcludeDomains,
			Geosite:        g.Geosite,
		}}, site)
		if m == nil || m.Rules == 0 {
			continue
		}
		name := strings.TrimSpace(g.Name)
		if name == "" {
			name = fmt.Sprintf("group:%d", g.ID)
		}
		out = append(out, groupMatcherEntry{
			id:      g.ID,
			name:    name,
			matcher: m,
		})
	}
	return out
}

// findFallthroughGroups reports all other enabled groups that would still match domain
// if it were excluded from excludedGroupID.
func findFallthroughGroups(domain string, excludedGroupID int64, index []groupMatcherEntry) []string {
	dom := normalizeEvidenceDomain(domain)
	if dom == "" || len(index) == 0 {
		return nil
	}
	var matches []string
	for _, entry := range index {
		if entry.id == excludedGroupID || entry.matcher == nil {
			continue
		}
		if entry.matcher.Match(dom) != 0 {
			matches = append(matches, entry.name)
		}
	}
	return matches
}

func monitorEvidenceFindingFromClassified(item ClassifiedEvidence) MonitorEvidenceFinding {
	f := MonitorEvidenceFinding{
		Scope:          item.Key,
		Domain:         item.Key.Domain,
		FoldedPattern:  item.FoldedPattern,
		GroupID:        item.Key.GroupID,
		GroupName:      item.GroupName,
		NodeID:         item.Key.NodeID,
		NodeName:       item.NodeName,
		Category:       item.Category,
		Queries:        item.DNSQueries,
		Clients:        item.DNSClients,
		L7Conns:        item.L7Conns,
		L7Failed:       item.L7Failed,
		L7ActiveConns:  item.L7ActiveConns,
		ProbeStatus:    item.ProbeStatus,
		Confidence:     item.Confidence,
		Coverage:       item.Coverage,
		Timestamps:     item.Timestamps,
		Recommendation: item.Recommendation,
		Note:           item.Note,
	}
	if item.Category == DiagCatL7NoConn && item.Probe != nil && item.Probe.Fresh {
		f.TCPUnreachable = item.Probe.TCPUnreachable && !item.Probe.Challenge
	}
	return f
}

type groupDomainKey struct {
	GroupID int64
	Domain  string
}

func activeL7GroupDomainIndex(activeL7 ActiveL7Collection, findings []MonitorEvidenceFinding) (map[groupDomainKey]bool, map[string]bool) {
	byGroupDomain := make(map[groupDomainKey]bool)
	unscopedByDomain := make(map[string]bool)
	for k, sum := range activeL7.ByKey {
		if sum.Count <= 0 {
			continue
		}
		if k.Layer != 0 && k.Layer != logs.L7 {
			continue
		}
		dom := normalizeEvidenceDomain(k.Domain)
		if dom == "" {
			continue
		}
		if k.GroupID > 0 {
			byGroupDomain[groupDomainKey{GroupID: k.GroupID, Domain: dom}] = true
		} else {
			unscopedByDomain[dom] = true
		}
	}
	for k, sum := range activeL7.UnscopedByDomainNode {
		if sum.Count <= 0 {
			continue
		}
		if k.Layer != 0 && k.Layer != logs.L7 {
			continue
		}
		if dom := normalizeEvidenceDomain(k.Domain); dom != "" {
			unscopedByDomain[dom] = true
		}
	}
	for _, f := range findings {
		if f.L7ActiveConns <= 0 {
			continue
		}
		dom := normalizeEvidenceDomain(f.Domain)
		if dom == "" {
			continue
		}
		if f.GroupID > 0 {
			byGroupDomain[groupDomainKey{GroupID: f.GroupID, Domain: dom}] = true
		} else {
			unscopedByDomain[dom] = true
		}
	}
	return byGroupDomain, unscopedByDomain
}

// enrichMonitorBlackholeFindings populates wildcard folding, M5 fallthrough-group warnings,
// and recommended operator actions on confirmed TCP-unreachable L7 blackhole findings while
// preserving active long-lived L7 streams (e.g. gRPC/WebSocket) across ALL clients and edges
// in the same group from dangerous group-wide mutation recommendations.
func enrichMonitorBlackholeFindings(findings []MonitorEvidenceFinding, groups []*store.Group, nodes []*store.Node, activeL7 ActiveL7Collection, site *geo.Site) {
	var (
		built bool
		idx   []groupMatcherEntry
	)
	activeGroupDomains, activeUnscopedDomains := activeL7GroupDomainIndex(activeL7, findings)
	for i := range findings {
		f := &findings[i]
		if f.Category != DiagCatL7NoConn || !f.TCPUnreachable || f.L7ActiveConns > 0 {
			continue
		}
		dom := normalizeEvidenceDomain(f.Domain)
		if (f.GroupID > 0 && activeGroupDomains[groupDomainKey{GroupID: f.GroupID, Domain: dom}]) || activeUnscopedDomains[dom] {
			// An active L7 stream exists somewhere in this group for this domain across
			// another client or edge; do not emit group-wide exclude_l7 or move_l4 actions.
			f.RecommendedActions = []string{"dismiss"}
			continue
		}
		if !built {
			idx = buildFallthroughIndex(groups, nodes, site)
			built = true
		}
		f.SuggestedWildcard = FoldWildcardDomain(f.Domain)
		f.FallthroughGroups = findFallthroughGroups(f.Domain, f.GroupID, idx)
		f.RecommendedActions = []string{"exclude_l7", "move_l4", "dismiss"}
	}
}
