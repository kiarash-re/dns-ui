package panel

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/logs"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

var errAutomationIncomplete = errors.New("incomplete automation evidence")
var errAutomationSuccess = errors.New("successful L7 traffic contradicts exclusion")

// automationEvidence uses M4's classifier and bounded M6 evidence query. The
// end is exclusive, so adjacent windows cannot share an event at a boundary.
func (p *Panel) automationEvidence(ctx context.Context, domain string, start, end, now time.Time) ([]ClassifiedEvidence, error) {
	// DomainEvidence deliberately omits empty clients; those rows cannot safely
	// be attributed to an affected scope, so their presence blocks decisions.
	var unattributed bool
	err := p.DB.Pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM dns_logs WHERE lower(rtrim(trim(domain),'.'))=$1 AND ts >= $2 AND ts < $3 AND (client='' OR group_id=0 OR node_id=0) UNION ALL SELECT 1 FROM conn_logs WHERE lower(rtrim(trim(dest),'.'))=$1 AND ts <= $3 AND coalesce(end_ts,ts) >= $2 AND coalesce(end_ts,ts) < $3 AND (client='' OR group_id=0 OR node_id=0))`, domain, start, end).Scan(&unattributed)
	if err != nil {
		return nil, err
	}
	// Include successes before the first DNS row and inside the ingestion
	// grace interval. Neither may be used to establish a negative observation.
	var success bool
	if err = p.DB.Pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM conn_logs WHERE lower(rtrim(trim(dest),'.'))=$1 AND layer=1 AND result='closed' AND (up>0 OR down>0) AND coalesce(end_ts,ts) BETWEEN $2 AND $3)`, domain, start, now).Scan(&success); err != nil {
		return nil, err
	}
	if success {
		return nil, errAutomationSuccess
	}
	if unattributed {
		return nil, errAutomationIncomplete
	}
	rows, truncated, err := p.DB.DomainEvidence(ctx, domain, 0, 0, start, end.Add(-time.Millisecond))
	if err != nil {
		return nil, err
	}
	if truncated {
		return nil, errAutomationIncomplete
	}
	nodes, err := p.DB.Nodes()
	if err != nil {
		return nil, err
	}
	probes, err := p.DB.GetDomainProbesMap(ctx, []string{domain})
	if err != nil {
		return nil, err
	}
	var dns []scopedDNSRow
	var conns []scopedConnRow
	unscoped := map[domainNodeKey]int64{}
	priority := map[int64]bool{}
	for _, r := range rows {
		k := EvidenceKey{Client: normalizeEvidenceClient(r.Client), Domain: domain, GroupID: r.GroupID, NodeID: r.NodeID, Layer: r.Layer}
		if k.NodeID > 0 {
			priority[k.NodeID] = true
		}
		if r.Queries > 0 {
			dns = append(dns, scopedDNSRow{Key: k, Queries: r.Queries, FirstDNSTS: r.FirstDNS, LastDNSTS: r.LastDNS})
		}
		if r.GroupID == 0 && r.Layer == logs.L7 {
			unscoped[domainNodeKey{Client: k.Client, Domain: domain, NodeID: k.NodeID, Layer: k.Layer}] += r.L7Conns + r.L7Failed + r.L7Unknown
		}
		if r.FirstConn != 0 || r.LastConn != 0 {
			conns = append(conns, scopedConnRow{Key: k, L7Conns: r.L7Conns, L7Failed: r.L7Failed, L7Unknown: r.L7Unknown, L4Conns: r.L4Conns, BytesUp: r.BytesUp, BytesDown: r.BytesDown, FirstConnTS: r.FirstConn, LastConnTS: r.LastConn})
		}
	}
	active := p.collectScopedActiveL7(ctx, nodes, "", activeL7FanoutOptions{PreserveClient: true, PriorityNodes: priority})
	for k := range active.ByKey {
		if k.Domain != domain {
			delete(active.ByKey, k)
		}
	}
	for k := range active.UnscopedByDomainNode {
		if k.Domain != domain {
			delete(active.UnscopedByDomainNode, k)
		}
	}
	policy := p.diagnosticPolicy()
	pe := map[string]ProbeEvidence{}
	for _, v := range probes {
		x := policy.probeEvidenceFromStore(v, now, defaultProbeFreshTTL)
		pe[x.Domain] = x
	}
	classified, _, coverage, _ := classifyScopedEvidence(scopedEvidenceInput{Policy: policy, Now: now, WindowStart: start, SettlingGrace: defaultEvidenceSettlingGrace, IncludeConnOnlyScopes: true, KeepUnattributed: true, DNSRows: dns, ConnRows: conns, UnscopedConnByDomNode: unscoped, ActiveL7: active, LogCoverage: p.collectLogCoverage(now), NodeMeta: p.collectNodeEvidenceMeta(nodes, now), Probes: pe})
	if !coverage.Complete {
		return nil, errAutomationIncomplete
	}
	return classified, ctx.Err()
}

func automationObservation(key []byte, e ClassifiedEvidence, revision string, start, end time.Time) store.AutomationObservation {
	client := automationIdentity(key, "client", normalizeEvidenceClient(e.Key.Client))
	o := store.AutomationObservation{Domain: e.Key.Domain, GroupID: e.Key.GroupID, NodeID: e.Key.NodeID, Layer: e.Key.Layer, ClientHash: client, Revision: revision, Start: start.UnixMilli(), End: end.UnixMilli(), Category: e.Category, Reason: e.Note, DNS: e.DNSQueries, Failed: e.L7Failed, Completed: e.L7Conns, Active: int64(e.L7ActiveConns), Usable: e.DNSQueries > 0, Complete: e.Coverage.ActiveL7 == "complete" && e.Coverage.LogIngestion == "complete" && (e.Coverage.NodeTelemetry == "local" || e.Coverage.NodeTelemetry == "complete") && e.Coverage.Settled && len(e.Coverage.Gaps) == 0, Contradiction: e.L7Conns > 0 || e.L7ActiveConns > 0}
	o.Evidence, _ = json.Marshal(struct {
		Coverage    EvidenceCoverage   `json:"coverage"`
		Timestamps  EvidenceTimestamps `json:"timestamps"`
		ProbeStatus string             `json:"probe_status"`
		CDN         bool               `json:"cdn_suspect"`
	}{e.Coverage, e.Timestamps, e.ProbeStatus, e.CDNSuspect})
	o.ID = automationIdentity(key, "window", o.Domain, o.GroupID, o.NodeID, o.ClientHash, o.Layer, o.Revision, o.Start, o.End)
	return o
}
