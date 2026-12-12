package panel

import (
	"context"
	"fmt"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/config"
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
