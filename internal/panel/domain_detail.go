package panel

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/logs"
	"github.com/Sir-MmD/dns-ui/internal/probe"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

type DomainDetailQuery struct {
	Domain  string `json:"domain"`
	Kind    string `json:"kind"`
	GroupID int64  `json:"group_id"`
	NodeID  int64  `json:"node_id"`
	Limit   int    `json:"limit"`
	Offset  int    `json:"offset"`
}
type DomainDetailResult struct {
	Domain      string                   `json:"domain"`
	CheckedAt   int64                    `json:"checked_at"`
	Partial     bool                     `json:"partial"`
	Stale       bool                     `json:"stale"`
	Warnings    []string                 `json:"warnings"`
	Limit       int                      `json:"limit"`
	Offset      int                      `json:"offset"`
	HasMore     bool                     `json:"has_more"`
	Events      []store.DomainEvent      `json:"events"`
	Traffic     []store.DomainTrafficRow `json:"traffic"`
	Diagnostics []ClientDomainDiagnostic `json:"diagnostics"`
	Route       *EffectiveRoute          `json:"route"`
}

func validateDomainDetail(q DomainDetailQuery) (DomainDetailQuery, error) {
	d, ok := probe.Domain(q.Domain)
	if !ok {
		return q, errors.New("invalid domain")
	}
	q.Domain = d
	q.Kind = strings.ToLower(strings.TrimSpace(q.Kind))
	switch q.Kind {
	case "", "all", "dns", "connection", "probe", "decision":
	default:
		return q, errors.New("invalid event kind")
	}
	if q.GroupID < 0 || q.NodeID < 0 {
		return q, errors.New("invalid scope ID")
	}
	if q.Limit < 0 || q.Limit > 100 || q.Offset < 0 {
		return q, errors.New("invalid pagination")
	}
	if q.Limit == 0 {
		q.Limit = 25
	}
	return q, nil
}

func (p *Panel) DomainDetail(ctx context.Context, q DomainDetailQuery) (DomainDetailResult, error) {
	return p.domainDetailAt(ctx, q, time.Now().UTC(), activeL7FanoutOptions{})
}
func (p *Panel) domainDetailAt(ctx context.Context, q DomainDetailQuery, now time.Time, opts activeL7FanoutOptions) (DomainDetailResult, error) {
	q, err := validateDomainDetail(q)
	if err != nil {
		return DomainDetailResult{}, err
	}
	now = now.UTC()
	since := now.Add(-7 * 24 * time.Hour)
	out := DomainDetailResult{Domain: q.Domain, CheckedAt: now.UnixMilli(), Limit: q.Limit, Offset: q.Offset, Warnings: []string{}}
	warn := func(s string) { out.Partial = true; out.Warnings = append(out.Warnings, s) }
	if p == nil || p.DB == nil {
		return out, errors.New("database unavailable")
	}
	out.Events, out.HasMore, err = p.DB.DomainEvents(ctx, q.Domain, q.Kind, q.GroupID, q.NodeID, since, now, q.Limit, q.Offset)
	if err != nil {
		warn("Timeline unavailable")
	}
	if q.GroupID == 0 && q.NodeID == 0 && (q.Kind == "" || q.Kind == "all" || q.Kind == "probe") {
		var count int
		e := p.DB.Pool.QueryRow(ctx, `SELECT count(*) FROM (SELECT 1 FROM domain_probe_history WHERE domain=$1 AND checked_at >= $2 AND checked_at <= $3 LIMIT 100) retained`, q.Domain, since, now).Scan(&count)
		if e != nil {
			warn("Probe history availability unknown")
		} else if count == 100 {
			warn("Probe history reached the 100-observation retention limit and may be incomplete")
		}
	}
	traffic, e := p.domainTraffic(ctx, store.DomainTrafficFilter{From: since, To: now, Exact: q.Domain, GroupID: q.GroupID, NodeID: q.NodeID, Limit: 500})
	if e != nil {
		warn("Traffic unavailable")
	} else {
		out.Traffic = traffic.Items
		if traffic.Total > len(traffic.Items) {
			warn("Traffic truncated")
		}
	}
	snap, e := p.DB.ReviewSnapshot(ctx, q.Domain)
	if e != nil {
		warn("Current route unavailable")
	} else {
		route := evaluateEffectiveRoute(snap.Groups, snap.Nodes, snap.Bypass, p.geoSite(), q.Domain)
		out.Route = &route
	}
	rows, truncated, e := p.DB.DomainEvidence(ctx, q.Domain, q.GroupID, q.NodeID, since, now)
	if e != nil {
		warn("Diagnostic evidence unavailable")
	} else {
		if truncated {
			warn("Diagnostic evidence truncated")
		}
		nodes, ne := p.DB.Nodes()
		if ne != nil {
			warn("Node telemetry unavailable")
		}
		groups, ge := p.DB.Groups()
		if ge != nil {
			warn("Group names unavailable")
		}
		names := map[int64]string{}
		for _, g := range groups {
			names[g.ID] = g.Name
		}
		var dns []scopedDNSRow
		var conns []scopedConnRow
		unscoped := map[domainNodeKey]int64{}
		priority := map[int64]bool{}
		for _, r := range rows {
			k := EvidenceKey{Client: normalizeEvidenceClient(r.Client), Domain: q.Domain, GroupID: r.GroupID, NodeID: r.NodeID, Layer: r.Layer}
			if k.NodeID > 0 {
				priority[k.NodeID] = true
			}
			if r.Queries > 0 && (q.GroupID == 0 || r.GroupID == q.GroupID) {
				dns = append(dns, scopedDNSRow{Key: k, Queries: r.Queries, FirstDNSTS: r.FirstDNS, LastDNSTS: r.LastDNS})
			}
			// Group zero is evidence in its own right on an unfiltered view.
			// It also weakens negative findings for matching known groups.
			if r.GroupID == 0 && r.Layer == logs.L7 {
				unscoped[domainNodeKey{Client: k.Client, Domain: k.Domain, NodeID: k.NodeID, Layer: k.Layer}] += r.L7Conns + r.L7Failed + r.L7Unknown
			}
			if q.GroupID != 0 && r.GroupID != q.GroupID {
				continue
			}
			if r.FirstConn != 0 || r.LastConn != 0 {
				conns = append(conns, scopedConnRow{Key: k, L7Conns: r.L7Conns, L7Failed: r.L7Failed, L7Unknown: r.L7Unknown, L4Conns: r.L4Conns, BytesUp: r.BytesUp, BytesDown: r.BytesDown, FirstConnTS: r.FirstConn, LastConnTS: r.LastConn})
			}
		}
		opts.PreserveClient = true
		opts.PriorityNodes = priority
		if opts.Now == nil {
			opts.Now = func() time.Time { return now }
		}
		active := p.collectScopedActiveL7(ctx, nodes, "", opts)
		for k := range active.ByKey {
			if k.Domain != q.Domain || k.Client == "" || (q.GroupID != 0 && k.GroupID != q.GroupID) || (q.NodeID != 0 && k.NodeID != q.NodeID) {
				delete(active.ByKey, k)
			}
		}
		for k := range active.UnscopedByDomainNode {
			if k.Domain != q.Domain || k.Client == "" || (q.NodeID != 0 && k.NodeID != q.NodeID) {
				delete(active.UnscopedByDomainNode, k)
			}
		}
		logCov := p.collectLogCoverage(now)
		if truncated || ne != nil {
			logCov.State = "degraded"
		}
		policy := p.diagnosticPolicy()
		probes := map[string]ProbeEvidence{}
		cached, pe := p.DB.GetDomainProbesMap(ctx, []string{q.Domain})
		if pe != nil {
			warn("Probe observations unavailable")
		} else {
			for _, v := range cached {
				item := policy.probeEvidenceFromStore(v, now, defaultProbeFreshTTL)
				probes[item.Domain] = item
				if !item.Fresh {
					out.Stale = true
					warn("Probe observation stale")
				}
			}
		}
		classified, _, coverage, _ := classifyScopedEvidence(scopedEvidenceInput{Policy: policy, Now: now, WindowStart: since, SettlingGrace: defaultEvidenceSettlingGrace, IncludeConnOnlyScopes: true, KeepUnattributed: q.GroupID == 0, DNSRows: dns, ConnRows: conns, UnscopedConnByDomNode: unscoped, ActiveL7: active, LogCoverage: logCov, NodeMeta: p.collectNodeEvidenceMeta(nodes, now), GroupNames: names, Probes: probes})
		out.Diagnostics = toClientDomainDiagnostics(classified)
		if !coverage.Complete {
			warn("Diagnostic telemetry incomplete")
		}
		for _, n := range coverage.Nodes {
			if n.PollStatus == "stale" {
				out.Stale = true
			}
		}
	}
	if err := ctx.Err(); err != nil {
		return DomainDetailResult{}, err
	}
	return out, nil
}

func (w *webServer) domainDetail(rw http.ResponseWriter, r *http.Request) {
	vals := r.URL.Query()
	q := DomainDetailQuery{Domain: vals.Get("domain"), Kind: vals.Get("kind")}
	parse := func(name string) (int64, error) {
		if !vals.Has(name) {
			return 0, nil
		}
		v := vals.Get(name)
		n, e := strconv.ParseInt(v, 10, 64)
		if e != nil || n < 0 {
			return 0, fmt.Errorf("invalid %s", name)
		}
		return n, nil
	}
	var err error
	if q.GroupID, err = parse("group_id"); err != nil {
		writeErr(rw, 400, err.Error())
		return
	}
	if q.NodeID, err = parse("node_id"); err != nil {
		writeErr(rw, 400, err.Error())
		return
	}
	l, e := parse("limit")
	if e != nil || l > 100 {
		writeErr(rw, 400, "invalid limit")
		return
	}
	q.Limit = int(l)
	o, e := parse("offset")
	if e != nil || int64(int(o)) != o {
		writeErr(rw, 400, "invalid offset")
		return
	}
	q.Offset = int(o)
	if _, err = validateDomainDetail(q); err != nil {
		writeErr(rw, 400, err.Error())
		return
	}
	result, err := w.p.DomainDetail(r.Context(), q)
	if err != nil {
		writeErr(rw, 500, err.Error())
		return
	}
	writeJSON(rw, result)
}
