package panel

import (
	"fmt"
	"math"
	"net/netip"
	"slices"
	"strconv"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/store"
)

type edgeQualityConfig struct {
	Mode        string `json:"mode"`
	P95         int    `json:"p95_ms"`
	Jitter      int    `json:"jitter_ms"`
	Error       int    `json:"error_percent"`
	MinSamples  int    `json:"min_samples"`
	BadWindows  int    `json:"bad_windows"`
	GoodWindows int    `json:"good_windows"`
	Cooldown    int    `json:"cooldown_seconds"`
	Failback    int    `json:"failback_seconds"`
}

func defaultEdgeQuality() edgeQualityConfig {
	return edgeQualityConfig{Mode: "off", P95: 400, Jitter: 150, Error: 20, MinSamples: 2, BadWindows: 3, GoodWindows: 5, Cooldown: 600, Failback: 900}
}

func (c edgeQualityConfig) valid() bool {
	return (c.Mode == "off" || c.Mode == "observe" || c.Mode == "auto") &&
		c.P95 >= 1 && c.P95 <= 60000 && c.Jitter >= 1 && c.Jitter <= 60000 && c.Error >= 1 && c.Error <= 100 &&
		c.MinSamples >= 2 && c.MinSamples <= 3 && c.BadWindows >= 2 && c.BadWindows <= 60 && c.GoodWindows >= 2 && c.GoodWindows <= 60 &&
		c.Cooldown >= 60 && c.Cooldown <= 86400 && c.Failback >= 60 && c.Failback <= 86400
}

type edgeQualityMetric struct {
	ID        int64   `json:"edge_id"`
	Name      string  `json:"edge_name"`
	State     string  `json:"state"`
	Eligible  bool    `json:"eligible"`
	Samples   int     `json:"samples"`
	P95       float64 `json:"p95_ms"`
	Jitter    float64 `json:"jitter_ms"`
	Error     float64 `json:"error_percent"`
	Bad       int     `json:"bad_windows"`
	Good      int     `json:"good_windows"`
	goodSince int64
	history   [][]float64 // bounded, immutable batches; -1 is a failed exchange
}

type resolverQuality struct {
	ID            int64               `json:"resolver_id"`
	Name          string              `json:"resolver_name"`
	Preferred     int64               `json:"preferred_edge_id"`
	Original      int64               `json:"original_edge_id"`
	Proposed      int64               `json:"proposed_edge_id"`
	Reason        string              `json:"reason"`
	CooldownUntil int64               `json:"cooldown_until"`
	LastSwitch    int64               `json:"last_switch"`
	Edges         []edgeQualityMetric `json:"edges"`
}

type edgeQualityStatus struct {
	Config    edgeQualityConfig `json:"config"`
	Revision  string            `json:"revision"`
	Resolvers []resolverQuality `json:"resolvers"`
	Observed  int64             `json:"observed_at"`
	policy    int64
	window    int64
	switched  bool
}

func qualitySamples(rows []packetwayHealthObservation, start, now time.Time, revision int64) map[monitorKeyPair][]packetwayHealthObservation {
	out := make(map[monitorKeyPair][]packetwayHealthObservation)
	seen := make(map[packetwayHealthObservation]bool)
	for _, o := range rows {
		if o.SchemaVersion != 1 || o.PolicyRevision != strconv.FormatInt(revision, 10) || o.ResolverID <= 0 || o.EdgeID <= 0 ||
			o.VantageID != strconv.FormatInt(o.ResolverID, 10) || o.Protocol != "tls" || o.Stage != "application" || o.ObservedAt.Before(start) || o.ObservedAt.After(now) ||
			!o.ExpiresAt.After(now) || (o.Outcome != "pass" && o.Outcome != "fail") || o.LatencyMS < 0 || math.IsInf(o.LatencyMS, 0) || math.IsNaN(o.LatencyMS) || seen[o] {
			continue
		}
		seen[o] = true
		key := monitorKeyPair{o.ResolverID, o.EdgeID}
		out[key] = append(out[key], o)
	}
	return out
}

// Aggregate the successful timings separately from failed exchanges so a
// timeout can never improve latency. Use nearest-rank p95 and lower median.
func (m *edgeQualityMetric) summarize(batches [][]float64) {
	var ms []float64
	m.Samples, m.Error, m.P95, m.Jitter = 0, 0, 0, 0
	for _, batch := range batches {
		m.Samples += len(batch)
		for _, x := range batch {
			if x >= 0 {
				ms = append(ms, x)
			}
		}
	}
	if m.Samples > 0 {
		m.Error = 100 * float64(m.Samples-len(ms)) / float64(m.Samples)
	}
	if n := len(ms); n > 0 {
		slices.Sort(ms)
		m.P95 = ms[(95*n+99)/100-1]
		m.Jitter = m.P95 - ms[(n-1)/2]
	}
}

// Evaluate each minute independently, so one spike cannot trigger several
// bad windows. Display and rank the rolling aggregate over the trigger period.
func measureQuality(cfg edgeQualityConfig, prev edgeQualityMetric, rows []packetwayHealthObservation, now int64) edgeQualityMetric {
	m := edgeQualityMetric{State: "unknown"}
	batch := make([]float64, len(rows))
	for i, o := range rows {
		batch[i] = -1
		if o.Outcome == "pass" {
			batch[i] = o.LatencyMS
		}
	}
	m.summarize([][]float64{batch})
	if m.Samples < cfg.MinSamples {
		return m
	}
	m.State = "watch"
	switch {
	case m.P95 >= float64(cfg.P95) || m.Jitter >= float64(cfg.Jitter) || m.Error >= float64(cfg.Error):
		m.Bad = prev.Bad + 1
	case m.P95 <= .75*float64(cfg.P95) && m.Jitter <= .75*float64(cfg.Jitter) && m.Error <= .75*float64(cfg.Error):
		m.Good = prev.Good + 1
		m.goodSince = prev.goodSince
		if m.goodSince == 0 {
			m.goodSince = now
		}
	}
	switch {
	case m.Bad >= cfg.BadWindows || (prev.State == "degraded" && m.Good < cfg.GoodWindows):
		m.State = "degraded"
	case m.Good >= cfg.BadWindows || m.Good >= cfg.GoodWindows && (prev.State == "degraded" || prev.State == "healthy"):
		m.State = "healthy"
	}
	start := max(0, len(prev.history)-cfg.BadWindows+1)
	m.history = append(slices.Clone(prev.history[start:]), batch)
	m.summarize(m.history)
	return m
}

// Global affinity may affect multiple L7 groups. Never strand a group which
// used the current preference, or touch explicit group overrides.
func (p *Panel) qualityTargets(s *snapshot, dns *store.Node, original int64, nodes map[int64]*store.Node, all []int64, now time.Time) map[int64]bool {
	targets := p.qualityCoverage(s, dns, dns.PreferredEdgeID, nodes, all, now)
	// Returning the operator preference need only cover the groups which
	// accepted it. A standby-only group could otherwise prevent failback.
	if original > 0 && original != dns.PreferredEdgeID {
		if p.qualityCoverage(s, dns, original, nodes, all, now)[original] {
			if targets == nil {
				targets = map[int64]bool{}
			}
			targets[original] = true
		} else {
			delete(targets, original)
		}
	}
	return targets
}

func (p *Panel) qualityCoverage(s *snapshot, dns *store.Node, anchor int64, nodes map[int64]*store.Node, all []int64, now time.Time) map[int64]bool {
	var eligible map[int64]bool
	for _, g := range s.groups {
		if !g.Enabled || g.Layer == "L4" || dns.EdgeOverrides[g.ID] > 0 {
			continue
		}
		ids := eligiblePolicyTargets(g, all, nodes)
		if !slices.Contains(ids, anchor) {
			continue
		}
		ids = p.monitorTargetsAt(s.monitoring, dns.ID, g.ID, ids, nodes, now)
		if eligible == nil {
			eligible = map[int64]bool{}
			for _, id := range ids {
				eligible[id] = true
			}
		} else {
			for id := range eligible {
				if !slices.Contains(ids, id) {
					delete(eligible, id)
				}
			}
		}
	}
	for id := range eligible {
		if addr, err := netip.ParseAddr(nodes[id].Addr); err != nil || !addr.Is4() || !p.nodes.isUp(nodes[id]) {
			delete(eligible, id)
		}
	}
	return eligible
}

func (r resolverQuality) metric(id int64) edgeQualityMetric {
	for _, e := range r.Edges {
		if e.ID == id {
			return e
		}
	}
	return edgeQualityMetric{State: "unknown"}
}

func betterQuality(a, b edgeQualityMetric) bool {
	if b.ID == 0 {
		return true
	}
	if a.Error != b.Error {
		return a.Error < b.Error
	}
	if a.P95 != b.P95 {
		return a.P95 < b.P95
	}
	if a.Jitter != b.Jitter {
		return a.Jitter < b.Jitter
	}
	return a.ID < b.ID
}

func (r *resolverQuality) decide(cfg edgeQualityConfig, now int64, online bool) {
	current := r.metric(r.Preferred)
	original := r.metric(r.Original)
	recovered := original.Eligible && original.State == "healthy" && original.Good >= cfg.GoodWindows &&
		original.goodSince > 0 && now-original.goodSince >= int64(cfg.Failback)
	switch {
	case !online:
		r.Reason = "resolver_offline"
	case r.Preferred == 0:
		r.Reason = "no_preference"
	case current.State == "offline":
		r.Reason = "offline"
	case current.State == "unknown":
		r.Reason = "insufficient_evidence"
	case now < r.CooldownUntil:
		r.Reason = "cooldown"
	case r.Original != 0 && recovered:
		r.Reason, r.Proposed = "failback", original.ID
	case current.State == "degraded" && current.Good == 0 && current.Bad >= cfg.BadWindows:
		var best edgeQualityMetric
		for _, e := range r.Edges {
			if e.Eligible && e.ID != r.Preferred && e.ID != r.Original && e.State == "healthy" && betterQuality(e, best) {
				best = e
			}
		}
		r.Reason = "no_healthy_alternative"
		if best.ID > 0 {
			r.Reason, r.Proposed = "failover", best.ID
		}
	case r.Original != 0 || current.State == "degraded":
		r.Reason = "recovering"
	case current.State == "healthy":
		r.Reason = "healthy"
	default:
		r.Reason = "monitoring"
	}
}

func (r resolverQuality) notice() string {
	from, to := r.metric(r.Preferred), r.metric(r.Proposed)
	return fmt.Sprintf("DNS %s %s: %s → %s\np95 %.0f → %.0f ms, jitter %.0f → %.0f ms, errors %.1f%% → %.1f%%", r.Name, r.Reason, from.Name, to.Name, from.P95, to.P95, from.Jitter, to.Jitter, from.Error, to.Error)
}
