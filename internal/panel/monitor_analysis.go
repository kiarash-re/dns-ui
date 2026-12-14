package panel

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/match"
	"github.com/Sir-MmD/dns-ui/internal/probe"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

type monitorSuggestion struct {
	GroupID int64  `json:"group_id"`
	Domain  string `json:"domain"`
	Clients int64  `json:"clients"`
	Hits    int64  `json:"hits"`
}

// Probe decisions use a limited recent sample and the existing dns_logs (client, ts)
// index. The latest proxied event in the 2–5 second window gets the attribution.
const driftSQL = `
WITH recent_direct AS MATERIALIZED (
    SELECT ts, client, domain FROM dns_logs
    WHERE ts >= $1::timestamptz - INTERVAL '30 minutes' AND ts < $1::timestamptz - INTERVAL '5 seconds'
      AND layer = 0 AND rcode = 0 AND client <> '' AND domain <> ''
    ORDER BY ts DESC LIMIT 20000
)
SELECT previous.group_id, d.domain, count(DISTINCT d.client), count(*)
FROM recent_direct d
JOIN LATERAL (
    SELECT p.group_id FROM dns_logs p
    WHERE p.client = d.client AND p.ts >= d.ts - INTERVAL '5 seconds' AND p.ts <= d.ts - INTERVAL '2 seconds'
      AND p.layer IN (1, 2) AND p.rcode = 0 AND p.group_id > 0
    ORDER BY p.ts DESC LIMIT 1
) previous ON true
GROUP BY previous.group_id, d.domain
HAVING count(DISTINCT d.client) >= 3 AND count(*) >= 5
ORDER BY count(DISTINCT d.client) DESC, count(*) DESC, previous.group_id, d.domain LIMIT 80`

func (p *Panel) drift(ctx context.Context, now time.Time, groups []*store.Group) ([]monitorSuggestion, error) {
	filters, err := p.subscriptionFilters(groups)
	if err != nil {
		return nil, err
	}
	rows, err := p.DB.Pool.Query(ctx, driftSQL, now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	byID := make(map[int64]*store.Group, len(groups))
	for _, g := range groups {
		byID[g.ID] = g
	}
	out := []monitorSuggestion{}
	for rows.Next() {
		var s monitorSuggestion
		if err := rows.Scan(&s.GroupID, &s.Domain, &s.Clients, &s.Hits); err != nil {
			return nil, err
		}
		g := byID[s.GroupID]
		name, ok := probe.Domain(s.Domain)
		if !ok || g == nil || !g.Enabled || filters[s.GroupID].Match(name) != 0 {
			continue
		}
		s.Domain = name
		out = append(out, s)
	}
	return out, rows.Err()
}

const cdnLeakSQL = `
SELECT node_id, dest, sum(up::numeric + down)::double precision AS bytes
FROM roll_domain_traffic
WHERE bucket >= $1::timestamptz - INTERVAL '1 hour' AND bucket < $1::timestamptz
  AND dest <> '' AND (via_xray OR node_id = ANY($2::bigint[]))
GROUP BY node_id, dest
HAVING sum(up::numeric + down) > $3::double precision
ORDER BY bytes DESC LIMIT 12`

type monitorLeak struct {
	nodeID int64
	domain string
	bytes  float64
}

func (p *Panel) cdnLeaks(ctx context.Context, now time.Time, iran []int64, threshold float64) ([]monitorLeak, error) {
	rows, err := p.DB.Pool.Query(ctx, cdnLeakSQL, now.Truncate(time.Minute).Add(time.Minute), iran, threshold*1e9)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []monitorLeak
	for rows.Next() {
		var r monitorLeak
		if err := rows.Scan(&r.nodeID, &r.domain, &r.bytes); err != nil {
			return nil, err
		}
		if name, ok := probe.Domain(r.domain); ok {
			r.domain = name
			out = append(out, r)
		}
	}
	return out, rows.Err()
}

func (p *Panel) errorAnomalies(ctx context.Context, now time.Time, edges []int64) (map[int64]float64, error) {
	rows, err := p.DB.Pool.Query(ctx, `
SELECT node_id, count(*) FILTER (WHERE result IN ('failed', 'refused'))::float8 / count(*) AS ratio
FROM conn_logs WHERE ts >= $1::timestamptz - INTERVAL '15 minutes' AND ts < $1::timestamptz
  AND node_id = ANY($2::bigint[]) AND result IN ('failed','refused','closed')
GROUP BY node_id HAVING count(*) FILTER (WHERE result IN ('failed', 'refused'))::float8 / count(*) > 0.1`, now, edges)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[int64]float64)
	for rows.Next() {
		var id int64
		var ratio float64
		if err := rows.Scan(&id, &ratio); err != nil {
			return nil, err
		}
		out[id] = ratio
	}
	return out, rows.Err()
}

func (p *Panel) groupAnomalies(ctx context.Context, now time.Time) (map[int64]float64, error) {
	rows, err := p.DB.Pool.Query(ctx, `
WITH totals AS (
    SELECT group_id,
        COALESCE(sum(up::numeric + down) FILTER (WHERE bucket >= $1::timestamptz - INTERVAL '1 hour'), 0) AS recent,
        COALESCE(sum(up::numeric + down) FILTER (WHERE bucket < $1::timestamptz - INTERVAL '1 hour'), 0) / 168 AS baseline,
        min(bucket) AS oldest
    FROM roll_domain_traffic
    WHERE bucket >= $1::timestamptz - INTERVAL '169 hours' AND bucket < $1::timestamptz AND group_id > 0
    GROUP BY group_id
)
SELECT group_id, (1 - recent / NULLIF(baseline, 0))::float8 FROM totals
WHERE oldest < $1::timestamptz - INTERVAL '7 days' AND baseline > 0 AND recent < baseline * 0.4`, now.Truncate(time.Minute).Add(time.Minute))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[int64]float64)
	for rows.Next() {
		var id int64
		var ratio float64
		if err := rows.Scan(&id, &ratio); err != nil {
			return nil, err
		}
		out[id] = ratio
	}
	return out, rows.Err()
}

func (p *Panel) analyzeMonitoring(ctx context.Context, s monitorSettings) {
	now := time.Now()
	nodes, err := p.DB.Nodes()
	if err != nil {
		return
	}
	groups, err := p.DB.Groups()
	if err != nil {
		return
	}
	var iran, edges []int64
	names := make(map[int64]string, len(nodes))
	for _, n := range nodes {
		names[n.ID] = n.Name
		if n.Enabled && (n.L7 || n.L4 || n.Xray) {
			edges = append(edges, n.ID)
			if p.monitorCountry(n) == "IR" || p.monitorCountry(n) == "ir" {
				iran = append(iran, n.ID)
			}
		}
	}
	checks := []func(context.Context) error{
		func(c context.Context) error {
			leaks, err := p.cdnLeaks(c, now, iran, s.CDNGBPerHour)
			for _, r := range leaks {
				name := names[r.nodeID]
				if name == "" {
					name = fmt.Sprintf("node %d", r.nodeID)
				}
				p.monitorAlert(ctx, fmt.Sprintf("cdn/%d/%s", r.nodeID, r.domain), fmt.Sprintf("CDN leak: %s used %.2f GB in one hour on %s", r.domain, r.bytes/1e9, name))
			}
			return err
		},
		func(c context.Context) error {
			results, err := p.errorAnomalies(c, now, edges)
			for id, ratio := range results {
				p.monitorAlert(ctx, fmt.Sprintf("connection/%d", id), fmt.Sprintf("%.1f%% failed or refused connections on %s in 15 minutes", ratio*100, names[id]))
			}
			return err
		},
		func(c context.Context) error {
			results, err := p.groupAnomalies(c, now)
			for _, g := range groups {
				if ratio, ok := results[g.ID]; ok && g.Enabled {
					p.monitorAlert(ctx, fmt.Sprintf("volume/%d", g.ID), fmt.Sprintf("Traffic for %s fell %.1f%% below its 7-day hourly average", g.Name, ratio*100))
				}
			}
			return err
		},
		func(c context.Context) error {
			suggestions, err := p.drift(c, now, groups)
			if err == nil {
				p.monitor.mu.Lock()
				if s.Revision == p.monitor.revision {
					p.monitor.suggestions = suggestions
				}
				p.monitor.mu.Unlock()
			}
			return err
		},
		func(c context.Context) error {
			findings, err := p.l7Blackholes(c, now, groups)
			seen := make(map[string]bool, len(findings))
			for _, f := range findings {
				key := f.FoldedPattern
				if key == "" {
					key = f.Domain
				}
				if seen[key] {
					continue
				}
				seen[key] = true
				p.monitorAlert(ctx, "l7-blackhole/"+key, fmt.Sprintf("Possible L7 blackhole: %s (%d DNS queries, 0 L7 connections, ports 80/443 unreachable; consider excluding or routing via L4)", key, f.Queries))
			}
			return err
		},
	}
	for _, check := range checks {
		c, cancel := context.WithTimeout(ctx, 10*time.Second)
		err := check(c)
		cancel()
		if err != nil && ctx.Err() == nil {
			p.Log.Warn("monitor analysis failed", "comp", "probe", "err", err)
		}
	}
}

func (p *Panel) monitorAlert(ctx context.Context, key, message string) {
	if ctx.Err() != nil {
		return
	}
	telegram := config.LoadTelegram(p.DB)
	if !telegram.Enabled || !p.reserveMonitorAlert(key, time.Now()) {
		return
	}
	go func() {
		c, cancel := context.WithTimeout(ctx, 25*time.Second)
		defer cancel()
		if err := p.tgSend(c, telegram, "DNS-UI: "+message); err != nil {
			// Telegram errors can contain the bot URL and token.
			p.Log.Warn("monitor Telegram alert failed", "comp", "probe")
		}
	}()
}

func (p *Panel) reserveMonitorAlert(key string, now time.Time) bool {
	p.monitor.mu.Lock()
	defer p.monitor.mu.Unlock()
	if p.monitor.alerts == nil {
		p.monitor.alerts = make(map[string]time.Time)
	}
	if now.Sub(p.monitor.alertBudget) >= time.Hour {
		p.monitor.alertBudget = now
		p.monitor.alertCount = 0
	}
	for key, at := range p.monitor.alerts {
		if now.Sub(at) >= 2*time.Hour {
			delete(p.monitor.alerts, key)
		}
	}
	if at, ok := p.monitor.alerts[key]; ok && now.Sub(at) < 2*time.Hour || p.monitor.alertCount >= 8 {
		return false
	}
	p.monitor.alerts[key] = now
	p.monitor.alertCount++
	return true
}

var twoPartPublicSuffixes = map[string]bool{
	"co.uk": true, "org.uk": true, "ac.uk": true, "gov.uk": true,
	"com.au": true, "net.au": true, "org.au": true,
	"com.br": true, "net.br": true, "org.br": true,
	"co.jp": true, "ne.jp": true, "or.jp": true,
	"com.tr": true, "co.ir": true, "ac.ir": true, "org.ir": true,
	"com.cn": true, "net.cn": true, "org.cn": true,
	"co.nz": true, "co.kr": true, "co.in": true, "com.mx": true,
	"com.tw": true, "com.sg": true, "com.hk": true, "com.ua": true,
	"com.ar": true, "com.sa": true, "com.eg": true, "co.za": true,
}

// FoldWildcardDomain collapses rotating IP-like or numeric-prefix/suffix subdomains
// (e.g., ext-3-40-128-89.blaze.ea.com -> *.blaze.ea.com, s123.cdn.example.com -> *.cdn.example.com)
// while never folding bare eTLD+1 domains (ea.com -> "").
func FoldWildcardDomain(domain string) string {
	d := strings.TrimRight(strings.ToLower(strings.TrimSpace(domain)), ".")
	if d == "" {
		return ""
	}
	labels := strings.Split(d, ".")
	if len(labels) < 3 {
		return ""
	}
	suffix := labels[len(labels)-2] + "." + labels[len(labels)-1]
	if len(labels) == 3 && twoPartPublicSuffixes[suffix] {
		return ""
	}
	if !isRotatingSubdomainLabel(labels[0], len(labels)) {
		return ""
	}
	return "*." + strings.Join(labels[1:], ".")
}

func isRotatingSubdomainLabel(label string, totalLabels int) bool {
	if label == "" {
		return false
	}
	var digits, letters, numGroups int
	inDigit := false
	for i := 0; i < len(label); i++ {
		c := label[i]
		if c >= '0' && c <= '9' {
			digits++
			if !inDigit {
				numGroups++
				inDigit = true
			}
		} else {
			inDigit = false
			if c >= 'a' && c <= 'z' {
				letters++
			}
		}
	}
	if digits == 0 {
		return false
	}
	// Purely numeric label (e.g. 1234.example.com)
	if letters == 0 {
		return true
	}
	// IP-like or multi-numeric-segment label (e.g. ext-3-40-128-89, 10-0-0-1, us-east-1-2)
	if numGroups >= 2 {
		return true
	}
	// Long random/hash-like alphanumeric token (e.g. a1b2c3d4e5f6)
	if len(label) >= 12 {
		return true
	}
	// Starts with digits (e.g. 01-edge, 123abc)
	if label[0] >= '0' && label[0] <= '9' {
		if digits >= 2 || strings.ContainsAny(label, "-_") || totalLabels >= 4 {
			return true
		}
		return false
	}
	// Ends with digits (e.g. s123, edge01, node-12, s1.cdn.example.com)
	if label[len(label)-1] >= '0' && label[len(label)-1] <= '9' {
		if digits >= 2 || totalLabels >= 4 {
			return true
		}
	}
	return false
}

var downloadCDNHostnameHints = []string{
	"cdn",
	"dl.",
	"download",
	"assets",
	"akamai",
	"fastly",
	"steamcontent",
	"patch",
	"cache",
	"edgecast",
	"cloudfront",
	"gvt1",
	"gvt2",
	"epicgames.download",
}

// ClassifyDownloadCDN flags high-volume download CDNs using transfer ratios,
// average bytes per connection, and hostname hints.
func ClassifyDownloadCDN(domain string, up, down, conns int64) (bool, []string) {
	var reasons []string
	const (
		minRatioDownBytes = 50 * 1024 * 1024 // 50 MiB
		minAvgConnBytes   = 5 * 1024 * 1024  // 5 MiB
		minHintDownBytes  = 10 * 1024 * 1024 // 10 MiB
	)
	if down >= minRatioDownBytes && (up <= 0 || float64(down)/float64(up) > 50) {
		reasons = append(reasons, "down/up > 50")
	}
	if conns > 0 && float64(down)/float64(conns) >= minAvgConnBytes {
		reasons = append(reasons, "high avg bytes/conn")
	}
	if down >= minHintDownBytes {
		d := strings.ToLower(strings.TrimSpace(domain))
		for _, kw := range downloadCDNHostnameHints {
			if strings.Contains(d, kw) {
				reasons = append(reasons, "hostname hint: "+kw)
				break
			}
		}
	}
	return len(reasons) > 0, reasons
}

type l7BlackholeFinding struct {
	Domain        string
	FoldedPattern string
	GroupID       int64
	Queries       int64
	Clients       int64
}

type blackholeProbeCacheEntry struct {
	checkedAt time.Time
	result    probe.DomainProbeResult
}

var (
	blackholeProbeCacheMu sync.Mutex
	blackholeProbeCache   = map[string]blackholeProbeCacheEntry{}
)

const blackholeProbeCacheTTL = 6 * time.Hour

func getCachedBlackholeProbe(domain string, now time.Time) (probe.DomainProbeResult, bool) {
	blackholeProbeCacheMu.Lock()
	defer blackholeProbeCacheMu.Unlock()
	e, ok := blackholeProbeCache[domain]
	if !ok || now.Sub(e.checkedAt) >= blackholeProbeCacheTTL {
		return probe.DomainProbeResult{}, false
	}
	return e.result, true
}

func setCachedBlackholeProbe(domain string, now time.Time, res probe.DomainProbeResult) {
	blackholeProbeCacheMu.Lock()
	defer blackholeProbeCacheMu.Unlock()
	if len(blackholeProbeCache) > 2000 {
		for k, v := range blackholeProbeCache {
			if now.Sub(v.checkedAt) >= blackholeProbeCacheTTL {
				delete(blackholeProbeCache, k)
			}
		}
	}
	blackholeProbeCache[domain] = blackholeProbeCacheEntry{checkedAt: now, result: res}
}

const l7BlackholeSQL = `
WITH l7_dns AS (
    SELECT LOWER(domain) AS domain,
           MAX(group_id) AS group_id,
           COUNT(*) AS queries,
           COUNT(DISTINCT client) AS clients
    FROM dns_logs
    WHERE ts >= $1::timestamptz - INTERVAL '60 minutes' AND ts <= $1::timestamptz
      AND layer = 1 AND rcode = 0 AND domain <> ''
    GROUP BY LOWER(domain)
    HAVING COUNT(*) >= 2
    ORDER BY COUNT(*) DESC
    LIMIT 60
),
recent_conn AS (
    SELECT DISTINCT LOWER(dest) AS dest
    FROM conn_logs
    WHERE ts >= $1::timestamptz - INTERVAL '65 minutes'
      AND COALESCE(end_ts, ts) >= $1::timestamptz - INTERVAL '60 minutes'
      AND dest <> ''
)
SELECT d.domain, d.group_id, d.queries, d.clients
FROM l7_dns d
LEFT JOIN recent_conn c ON c.dest = d.domain
WHERE c.dest IS NULL
ORDER BY d.queries DESC
LIMIT 20`

func (p *Panel) l7Blackholes(ctx context.Context, now time.Time, groups []*store.Group) ([]l7BlackholeFinding, error) {
	rows, err := p.DB.Pool.Query(ctx, l7BlackholeSQL, now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	type candidate struct {
		domain  string
		groupID int64
		queries int64
		clients int64
	}
	var candidates []candidate
	for rows.Next() {
		var c candidate
		if err := rows.Scan(&c.domain, &c.groupID, &c.queries, &c.clients); err != nil {
			return nil, err
		}
		name := strings.TrimRight(strings.ToLower(strings.TrimSpace(c.domain)), ".")
		if name == "" {
			continue
		}
		c.domain = name
		candidates = append(candidates, c)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(candidates) == 0 {
		return nil, nil
	}

	// Exclude already-bypassed domains.
	var bypass *match.Matcher
	if cfg := config.LoadDNS(p.DB); len(cfg.GlobalBypassDomains) > 0 {
		bypass = match.Build([]match.Group{{ID: 1, Domains: cfg.GlobalBypassDomains}}, p.geoSite())
	}

	// Exclude domains with currently active L7 connections on local or remote L7 nodes.
	nodes, _ := p.DB.Nodes()
	activeByDomain, _ := p.collectActiveL7(ctx, nodes, "")

	var filtered []candidate
	for _, c := range candidates {
		if bypass != nil && bypass.Match(c.domain) != 0 {
			continue
		}
		if activeByDomain[c.domain] > 0 {
			continue
		}
		filtered = append(filtered, c)
	}
	if len(filtered) == 0 {
		return nil, nil
	}

	// Bounded concurrent TCP-only probing with 6h in-memory cache.
	results := make([]probe.DomainProbeResult, len(filtered))
	probed := make([]bool, len(filtered))
	var uncached []int
	for i, c := range filtered {
		if cached, ok := getCachedBlackholeProbe(c.domain, now); ok {
			results[i] = cached
			probed[i] = true
		} else if len(uncached) < 8 {
			uncached = append(uncached, i)
		}
	}

	if len(uncached) > 0 {
		sem := make(chan struct{}, 4)
		var wg sync.WaitGroup
		for _, idx := range uncached {
			idx := idx
			dom := filtered[idx].domain
			wg.Add(1)
			go func() {
				defer wg.Done()
				select {
				case sem <- struct{}{}:
					defer func() { <-sem }()
				case <-ctx.Done():
					return
				}
				pctx, cancel := context.WithTimeout(ctx, 3*time.Second)
				defer cancel()
				res := probe.ProbeDomain(pctx, dom, probe.DomainProbeOptions{
					Timeout: 3 * time.Second,
					TCPOnly: true,
				})
				setCachedBlackholeProbe(dom, now, res)
				results[idx] = res
				probed[idx] = true
			}()
		}
		wg.Wait()
	}

	var findings []l7BlackholeFinding
	for i, c := range filtered {
		if !probed[i] {
			continue
		}
		res := results[i]
		if !res.TCP443OK && !res.TCP80OK && !res.DNSPoisoned && res.DNSErr == "" {
			pattern := FoldWildcardDomain(c.domain)
			if pattern == "" {
				pattern = c.domain
			}
			findings = append(findings, l7BlackholeFinding{
				Domain:        c.domain,
				FoldedPattern: pattern,
				GroupID:       c.groupID,
				Queries:       c.queries,
				Clients:       c.clients,
			})
		}
	}
	return findings, nil
}
