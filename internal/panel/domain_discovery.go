package panel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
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
	Enabled        bool  `json:"enabled"`
	IntervalHours  int   `json:"interval_hours"`  // default 6, clamped [1, 24]
	MinHits        int   `json:"min_hits"`        // default 5, clamped [1, 1000]
	MaxPerHour     int   `json:"max_per_hour"`    // default 100, clamped [1, 100]
	Concurrency    int   `json:"concurrency"`     // default 4, clamped [1, 4]
	IRNodeID       int64 `json:"ir_node_id"`      // 0 = auto-select Iran node (or local if IR)
	ForeignNodeID  int64 `json:"foreign_node_id"` // 0 = auto-select non-IR online node
	NotifyTelegram bool  `json:"notify_telegram"`
	LastRun        int64 `json:"last_run,omitempty"`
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

// DualVantageProbeResult captures the parallel Iran vs Foreign probe outcomes and classification.
type DualVantageProbeResult struct {
	Domain        string                  `json:"domain"`
	RootDomain    string                  `json:"root_domain"`
	Status        string                  `json:"status"` // open | filtered | sanctioned | non_http | inconclusive
	Reason        string                  `json:"reason"`
	IRNodeID      int64                   `json:"ir_node_id,omitempty"`
	IRNodeName    string                  `json:"ir_node_name,omitempty"`
	ForeignNodeID int64                   `json:"foreign_node_id,omitempty"`
	ForeignName   string                  `json:"foreign_node_name,omitempty"`
	IRResult      probe.DomainProbeResult `json:"ir_result"`
	ForeignResult probe.DomainProbeResult `json:"foreign_result"`
	CheckedAt     int64                   `json:"checked_at"`
}

// DiscoveryReviewRequest is the input for approving, bypassing, or ignoring a discovered domain.
type DiscoveryReviewRequest struct {
	Domain  string `json:"domain"`
	Action  string `json:"action"`   // add_to_group | exclude_from_group | global_bypass | ignore
	GroupID int64  `json:"group_id"` // required for add_to_group and exclude_from_group
	Pattern string `json:"pattern"`  // optional; defaults to domain
}

// DiscoveryReviewResponse summarizes an applied discovery review action.
type DiscoveryReviewResponse struct {
	OK           bool   `json:"ok"`
	Domain       string `json:"domain"`
	Pattern      string `json:"pattern,omitempty"`
	Action       string `json:"action"`
	GroupID      int64  `json:"group_id,omitempty"`
	GroupName    string `json:"group_name,omitempty"`
	State        string `json:"state"`
	Changed      bool   `json:"changed"`
	RollbackHint string `json:"rollback_hint,omitempty"`
}

// ClassifyDualVantage compares Iran and Foreign probe results to classify domain reachability.
func ClassifyDualVantage(ir, foreign probe.DomainProbeResult) (status, reason string) {
	if !ir.TCP443OK && !ir.TCP80OK && !foreign.TCP443OK && !foreign.TCP80OK &&
		!ir.DNSPoisoned && ir.DNSErr == "" && foreign.DNSErr == "" {
		return "non_http", "Neither TCP 443 nor 80 accepts connections from Iran or Foreign"
	}

	foreignOK := foreign.TLSOK || (foreign.HTTPStatus >= 200 && foreign.HTTPStatus < 400) || foreign.HTTPStatus == 404

	if foreignOK && (ir.DNSPoisoned || (!ir.TCP443OK && !ir.TCP80OK) || (!ir.TLSOK && foreign.TLSOK)) {
		switch {
		case ir.DNSPoisoned:
			return "filtered", "Iran DNS returned poisoned sinkhole IP while Foreign is reachable"
		case !ir.TCP443OK && !ir.TCP80OK:
			return "filtered", "TCP 443 and 80 unreachable from Iran while Foreign is reachable"
		default:
			return "filtered", "TLS handshake failed from Iran while Foreign TLS succeeded"
		}
	}

	if foreignOK && ir.TLSOK && (ir.GeoBlocked ||
		(!ir.Challenge && (ir.HTTPStatus == 403 || ir.HTTPStatus == 451 || ir.HTTPStatus == 406) &&
			foreign.HTTPStatus >= 200 && foreign.HTTPStatus < 400 && !foreign.GeoBlocked)) {
		if ir.GeoBlocked {
			if ir.GeoHint != "" {
				return "sanctioned", fmt.Sprintf("Iran received geo-block response (%s) while Foreign is reachable", ir.GeoHint)
			}
			return "sanctioned", "Iran received geo-block response while Foreign is reachable"
		}
		return "sanctioned", fmt.Sprintf("Iran returned HTTP %d while Foreign returned HTTP %d", ir.HTTPStatus, foreign.HTTPStatus)
	}

	if ir.Challenge || foreign.Challenge {
		return "inconclusive", "Bot/WAF challenge detected on one or both vantages"
	}

	if ir.HTTPStatus > 0 && ir.HTTPStatus == foreign.HTTPStatus &&
		(ir.HTTPStatus == 401 || ir.HTTPStatus == 403 || ir.HTTPStatus == 404) {
		return "inconclusive", fmt.Sprintf("Both Iran and Foreign returned HTTP %d", ir.HTTPStatus)
	}

	if ir.TLSOK && foreign.TLSOK &&
		ir.HTTPStatus >= 200 && ir.HTTPStatus < 400 &&
		foreign.HTTPStatus >= 200 && foreign.HTTPStatus < 400 &&
		!ir.GeoBlocked {
		return "open", "Reachable from both Iran and Foreign"
	}

	if foreign.DNSErr != "" || !foreignOK {
		return "inconclusive", "Foreign vantage could not reach the domain"
	}
	return "inconclusive", "Insufficient signal to classify"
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
	limiter *discoveryRateLimiter
	running atomic.Bool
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
		if n.Local {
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

	// Select Foreign node: configured ForeignNodeID -> online non-IR node.
	if s.ForeignNodeID > 0 {
		if n := byID[s.ForeignNodeID]; n != nil && n.Enabled && (n.Local || n.Joined) {
			foreignNode = n
		} else {
			return nil, nil, fmt.Errorf("configured Foreign vantage node %d is unavailable", s.ForeignNodeID)
		}
	} else {
		var fallbackForeign *store.Node
		for _, n := range nodes {
			if !n.Enabled || n.ID == irNode.ID {
				continue
			}
			if !n.Local && !n.Joined {
				continue
			}
			if strings.EqualFold(p.monitorCountry(n), "IR") {
				continue
			}
			if p.isNodeOnline(n) {
				foreignNode = n
				break
			}
			if fallbackForeign == nil {
				fallbackForeign = n
			}
		}
		if foreignNode == nil {
			foreignNode = fallbackForeign
		}
	}
	if foreignNode == nil {
		return nil, nil, errors.New("no online Foreign node available for dual-vantage probe")
	}

	return irNode, foreignNode, nil
}

func (p *Panel) probeFromNode(ctx context.Context, n *store.Node, domain string) (probe.DomainProbeResult, error) {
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
	return p.probeDomainDualVantageWithMeta(ctx, rawDomain, save, 0, 0, "manual")
}

func (p *Panel) probeDomainDualVantageWithMeta(ctx context.Context, rawDomain string, save bool, hits24h, bytes24h int64, source string) (DualVantageProbeResult, error) {
	host, ok := probe.Domain(rawDomain)
	if !ok {
		return DualVantageProbeResult{}, errors.New("invalid domain name")
	}
	s := p.loadDiscoverySettings()
	irNode, foreignNode, err := p.selectVantageNodes(s)
	if err != nil {
		return DualVantageProbeResult{}, err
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

	status, reason := ClassifyDualVantage(irRes, foreignRes)
	now := time.Now().UTC()
	out := DualVantageProbeResult{
		Domain:        host,
		RootDomain:    discoveryRootDomain(host),
		Status:        status,
		Reason:        reason,
		IRNodeID:      irNode.ID,
		IRNodeName:    irNode.Name,
		ForeignNodeID: foreignNode.ID,
		ForeignName:   foreignNode.Name,
		IRResult:      irRes,
		ForeignResult: foreignRes,
		CheckedAt:     now.UnixMilli(),
	}

	if save && p.DB != nil {
		nextCheck := now.Add(24 * time.Hour)
		if status == "open" {
			nextCheck = now.Add(7 * 24 * time.Hour)
		}
		if existing, err := p.DB.GetDomainProbe(ctx, host); err == nil && existing != nil {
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
		if err := p.DB.UpsertDomainProbe(ctx, store.DomainProbe{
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
		}); err != nil {
			return out, fmt.Errorf("save domain probe: %w", err)
		}
	}

	return out, nil
}

type discoveryFlaggedItem struct {
	Domain string
	Status string
	Hits   int64
}

// RunDiscoverySweep probes recent unrouted candidate domains using bounded concurrency and
// an hourly sliding-window rate limit. It never modifies DNS groups automatically.
func (p *Panel) RunDiscoverySweep(ctx context.Context, manual bool) (int, int, error) {
	rt := discoveryStateFor(p)
	if !rt.running.CompareAndSwap(false, true) {
		if manual {
			return 0, 0, errors.New("a discovery sweep is already running")
		}
		return 0, 0, nil
	}
	defer rt.running.Store(false)

	s := p.loadDiscoverySettings()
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

	dnsCfg := config.LoadDNS(p.DB)
	var bypassMatcher *match.Matcher
	if len(dnsCfg.GlobalBypassDomains) > 0 {
		bypassMatcher = match.Build([]match.Group{{ID: 1, Domains: dnsCfg.GlobalBypassDomains}}, nil)
	}

	filtered := make([]store.DiscoveryCandidate, 0, len(candidates))
	for _, c := range candidates {
		if ShouldSkipDiscoveryDomain(c.Domain, nil) {
			continue
		}
		if bypassMatcher != nil && bypassMatcher.Match(c.Domain) != 0 {
			continue
		}
		filtered = append(filtered, c)
	}

	concurrency := max(1, min(discoveryMaxConcurrencyCap, s.Concurrency))
	sem := make(chan struct{}, concurrency)

	var (
		wg           sync.WaitGroup
		mu           sync.Mutex
		probed       int
		flaggedItems []discoveryFlaggedItem
	)

loop:
	for _, cand := range filtered {
		if ctx.Err() != nil {
			break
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

			res, err := p.probeDomainDualVantageWithMeta(ctx, c.Domain, true, c.Hits24h, c.Bytes24h, c.Source)
			if err != nil {
				if p.Log != nil {
					p.Log.Warn("discovery probe failed", "comp", "discovery", "domain", c.Domain, "err", err)
				}
				return
			}
			mu.Lock()
			probed++
			if res.Status == "filtered" || res.Status == "sanctioned" || res.Status == "non_http" {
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

	s.LastRun = time.Now().Unix()
	_ = p.DB.PutJSON(discoverySettingsKey, s)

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

// ReviewDiscoveredDomain applies an explicit operator decision to a discovered domain,
// updates routing/state, rebuilds policy when routing changed, and records an audit entry.
func (p *Panel) ReviewDiscoveredDomain(ctx context.Context, actor string, req DiscoveryReviewRequest) (DiscoveryReviewResponse, error) {
	domain, ok := probe.Domain(req.Domain)
	if !ok {
		return DiscoveryReviewResponse{}, errors.New("invalid domain")
	}
	if actor == "" {
		actor = "admin"
	}
	action := strings.ToLower(strings.TrimSpace(req.Action))
	pattern := strings.TrimSpace(req.Pattern)
	if pattern == "" {
		pattern = domain
	}

	resp := DiscoveryReviewResponse{
		OK:     true,
		Domain: domain,
		Action: action,
	}

	switch action {
	case "add_to_group", "exclude_from_group":
		if req.GroupID <= 0 {
			return DiscoveryReviewResponse{}, errors.New("group_id is required")
		}
		if valid, why := match.Valid(pattern); !valid {
			return DiscoveryReviewResponse{}, fmt.Errorf("invalid pattern: %s", why)
		}
		g, err := p.DB.Group(req.GroupID)
		if err != nil {
			return DiscoveryReviewResponse{}, fmt.Errorf("DNS group %d not found", req.GroupID)
		}
		resp.Pattern = pattern
		resp.GroupID = g.ID
		resp.GroupName = g.Name
		resp.State = "approved"

		var changed bool
		if action == "add_to_group" {
			if !containsRuleFold(g.Domains, pattern) {
				g.Domains = append(slices.Clone(g.Domains), pattern)
				changed = true
			}
			resp.RollbackHint = fmt.Sprintf("remove %q from group %d (%s) domains", pattern, g.ID, g.Name)
		} else {
			if !containsRuleFold(g.ExcludeDomains, pattern) {
				g.ExcludeDomains = append(slices.Clone(g.ExcludeDomains), pattern)
				changed = true
			}
			resp.RollbackHint = fmt.Sprintf("remove %q from group %d (%s) exclude_domains", pattern, g.ID, g.Name)
		}
		if changed {
			if err := p.DB.SaveGroup(g); err != nil {
				return DiscoveryReviewResponse{}, fmt.Errorf("save group: %w", err)
			}
			if err := p.rebuild(); err != nil {
				return DiscoveryReviewResponse{}, fmt.Errorf("rebuild policy: %w", err)
			}
		}
		resp.Changed = changed
		if err := p.DB.SetDomainProbeState(ctx, domain, "approved"); err != nil && !errors.Is(err, store.ErrNotFound) {
			return DiscoveryReviewResponse{}, fmt.Errorf("update probe state: %w", err)
		}
		p.DB.Audit(store.AuditEntry{
			Kind:    "change",
			Event:   "Discovery review: " + action,
			Details: fmt.Sprintf("actor=%s domain=%s pattern=%s scope=group:%d(%s) changed=%v rollback=%s", actor, domain, pattern, g.ID, g.Name, changed, resp.RollbackHint),
			Result:  "ok",
		})
		return resp, nil

	case "global_bypass":
		if valid, why := match.Valid(pattern); !valid {
			return DiscoveryReviewResponse{}, fmt.Errorf("invalid pattern: %s", why)
		}
		changed, err := p.DB.AppendDomainBypass(ctx, config.KeyDNS, pattern)
		if err != nil {
			return DiscoveryReviewResponse{}, fmt.Errorf("save global bypass: %w", err)
		}
		if changed {
			if err := p.rebuild(); err != nil {
				return DiscoveryReviewResponse{}, fmt.Errorf("rebuild policy: %w", err)
			}
		}
		resp.Pattern = pattern
		resp.State = "approved"
		resp.Changed = changed
		resp.RollbackHint = fmt.Sprintf("remove %q from global_bypass_domains", pattern)
		if err := p.DB.SetDomainProbeState(ctx, domain, "approved"); err != nil && !errors.Is(err, store.ErrNotFound) {
			return DiscoveryReviewResponse{}, fmt.Errorf("update probe state: %w", err)
		}
		p.DB.Audit(store.AuditEntry{
			Kind:    "change",
			Event:   "Discovery review: global_bypass",
			Details: fmt.Sprintf("actor=%s domain=%s pattern=%s scope=global_bypass changed=%v rollback=%s", actor, domain, pattern, changed, resp.RollbackHint),
			Result:  "ok",
		})
		return resp, nil

	case "ignore":
		err := p.DB.SetDomainProbeState(ctx, domain, "ignored")
		if errors.Is(err, store.ErrNotFound) {
			now := time.Now().UTC().UnixMilli()
			err = p.DB.UpsertDomainProbe(ctx, store.DomainProbe{
				Domain:      domain,
				RootDomain:  discoveryRootDomain(domain),
				Status:      "inconclusive",
				Source:      "manual",
				CheckedAt:   now,
				NextCheckAt: now,
				State:       "ignored",
			})
		}
		if err != nil {
			return DiscoveryReviewResponse{}, fmt.Errorf("ignore domain: %w", err)
		}
		resp.State = "ignored"
		resp.Changed = true
		resp.RollbackHint = fmt.Sprintf("set domain_probes state for %q back to pending", domain)
		p.DB.Audit(store.AuditEntry{
			Kind:    "change",
			Event:   "Discovery review: ignore",
			Details: fmt.Sprintf("actor=%s domain=%s scope=discovery rollback=%s", actor, domain, resp.RollbackHint),
			Result:  "ok",
		})
		return resp, nil

	default:
		return DiscoveryReviewResponse{}, errors.New("action must be add_to_group, exclude_from_group, global_bypass, or ignore")
	}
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
		"settings": w.p.loadDiscoverySettings(),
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
	actor := "admin"
	if a := reqAdmin(r); a != nil && a.Username != "" {
		actor = a.Username
	}
	res, err := w.p.ReviewDiscoveredDomain(r.Context(), actor, req)
	if err != nil {
		writeErr(rw, http.StatusBadRequest, err.Error())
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
