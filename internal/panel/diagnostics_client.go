package panel

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/store"
)

var errClientForbidden = errors.New("forbidden: client is not owned by this admin")

// ClientDomainDiagnostic describes the scoped DNS-to-connection correlation for one
// (client, domain, group, node, layer) observation within a diagnostic window.
type ClientDomainDiagnostic struct {
	Domain         string                 `json:"domain"`
	Layer          string                 `json:"layer,omitempty"`
	Scope          EvidenceKey            `json:"scope"`
	FoldedPattern  string                 `json:"folded_pattern,omitempty"`
	Category       string                 `json:"category"` // l7_ok | l7_active | l7_failed | l7_no_conn | l4 | direct | incomplete_data | inconclusive
	GroupID        int64                  `json:"group_id,omitempty"`
	GroupName      string                 `json:"group_name,omitempty"`
	NodeID         int64                  `json:"node_id,omitempty"`
	NodeName       string                 `json:"node_name,omitempty"`
	DNSQueries     int64                  `json:"dns_queries"`
	LastDNSTS      int64                  `json:"last_dns_ts"`
	L7Conns        int64                  `json:"l7_conns"`
	L7Failed       int64                  `json:"l7_failed"`
	L7ActiveConns  int                    `json:"l7_active_conns"`
	L4Conns        int64                  `json:"l4_conns"`
	BytesUp        int64                  `json:"bytes_up"`
	BytesDown      int64                  `json:"bytes_down"`
	CDNSuspect     bool                   `json:"cdn_suspect"`
	ProbeStatus    string                 `json:"probe_status,omitempty"`
	Confidence     string                 `json:"confidence"`
	Coverage       EvidenceCoverage       `json:"coverage"`
	Timestamps     EvidenceTimestamps     `json:"timestamps"`
	Recommendation EvidenceRecommendation `json:"recommendation"`
	Note           string                 `json:"note,omitempty"`
}

// ClientDiagnosticsSummary aggregates counts per diagnostic category.
type ClientDiagnosticsSummary struct {
	Total          int `json:"total"`
	L7OK           int `json:"l7_ok"`
	L7Active       int `json:"l7_active"`
	L7Failed       int `json:"l7_failed"`
	L7NoConn       int `json:"l7_no_conn"`
	L4             int `json:"l4"`
	Direct         int `json:"direct"`
	IncompleteData int `json:"incomplete_data"`
	Inconclusive   int `json:"inconclusive"`
}

// ClientDiagnosticsReport is the observation-only output of the Client Troubleshooter.
type ClientDiagnosticsReport struct {
	Client          string                   `json:"client"`
	ClientName      string                   `json:"client_name,omitempty"`
	WindowMinutes   int                      `json:"window_minutes"`
	Since           int64                    `json:"since"`
	CheckedAt       int64                    `json:"checked_at"`
	ObservationOnly bool                     `json:"observation_only"`
	IncompleteNodes []string                 `json:"incomplete_nodes,omitempty"`
	Coverage        ReportCoverage           `json:"coverage"`
	Summary         ClientDiagnosticsSummary `json:"summary"`
	Domains         []ClientDomainDiagnostic `json:"domains"`
}

func normalizeDiagDomain(raw string) string {
	return normalizeEvidenceDomain(raw)
}

func clientMatchesAddr(c *store.Client, addr netip.Addr) bool {
	if c == nil || !addr.IsValid() {
		return false
	}
	target := addr.Unmap()
	for _, entry := range c.IPs {
		s := strings.TrimSpace(entry)
		if s == "" {
			continue
		}
		if strings.Contains(s, "/") {
			if pfx, err := netip.ParsePrefix(s); err == nil && pfx.Contains(target) {
				return true
			}
			continue
		}
		if ip, err := netip.ParseAddr(s); err == nil && ip.Unmap() == target {
			return true
		}
	}
	if authIP := strings.TrimSpace(c.AuthIP); authIP != "" {
		if ip, err := netip.ParseAddr(authIP); err == nil && ip.Unmap() == target {
			return true
		}
	}
	return false
}

func nodeDisplayName(n *store.Node) string {
	if n == nil {
		return ""
	}
	if s := strings.TrimSpace(n.Name); s != "" {
		return s
	}
	return fmt.Sprintf("node-%d", n.ID)
}

// One statement keeps DNS and closed events on the same MVCC snapshot.
// Ignore events that ended before the first answer for that scope. Retain
// connection-only scopes for cached DNS and very long-lived transfers.
const clientDiagnosticSQL = `WITH dns AS (
SELECT LOWER(RTRIM(TRIM(domain), '.')) AS domain,
       layer,
       group_id,
       node_id,
       COUNT(*) AS queries,
       MIN(ts) AS first_ts,
       MAX(ts) AS last_ts
FROM dns_logs
WHERE client = $1
  AND ts >= $2
  AND ts <= $3
  AND domain <> ''
  AND ` + usableDNSAnswerSQL + `
GROUP BY LOWER(RTRIM(TRIM(domain), '.')), layer, group_id, node_id
), events AS (
    SELECT LOWER(RTRIM(TRIM(dest), '.')) AS domain, layer, group_id, node_id,
           ts, COALESCE(end_ts, ts) AS finished, result, up, down
    FROM conn_logs
    WHERE client = $1 AND ts <= $3 AND COALESCE(end_ts, ts) >= $2 AND dest <> ''
), conns AS (
    SELECT domain, layer, group_id, node_id,
           COUNT(*) FILTER (WHERE layer = 1 AND result = 'closed' AND (up > 0 OR down > 0)) AS l7_conns,
           COUNT(*) FILTER (WHERE layer = 1 AND result NOT IN ('failed', 'refused')
               AND NOT (result = 'closed' AND (up > 0 OR down > 0))) AS l7_unknown,
           COUNT(*) FILTER (WHERE layer = 1 AND result IN ('failed', 'refused')) AS l7_failed,
           COUNT(*) FILTER (WHERE layer = 2) AS l4_conns,
           SUM(GREATEST(up, 0)) AS bytes_up, SUM(GREATEST(down, 0)) AS bytes_down,
           MIN(ts) AS first_conn_ts, MAX(finished) AS last_conn_ts
    FROM events LEFT JOIN dns USING(domain, layer, group_id, node_id)
    WHERE first_ts IS NULL OR finished >= first_ts
    GROUP BY domain, layer, group_id, node_id
)
SELECT domain, layer, group_id, node_id, COALESCE(queries, 0), first_ts, last_ts,
       COALESCE(l7_conns, 0), COALESCE(l7_unknown, 0), COALESCE(l7_failed, 0),
       COALESCE(l4_conns, 0), COALESCE(bytes_up, 0), COALESCE(bytes_down, 0),
       first_conn_ts, last_conn_ts
FROM dns FULL JOIN conns USING(domain, layer, group_id, node_id)`

// DiagnoseClientDomains correlates a client's recent usable DNS answers with closed and live
// L7/L4 connections in an observation-only report. It never triggers live network probes.
func (p *Panel) DiagnoseClientDomains(ctx context.Context, admin *store.Admin, clientIP string, windowMinutes int, sinceMS int64) (ClientDiagnosticsReport, error) {
	return p.diagnoseClientDomainsAt(ctx, admin, clientIP, windowMinutes, sinceMS, time.Now().UTC(), activeL7FanoutOptions{})
}

func (p *Panel) diagnoseClientDomainsAt(
	ctx context.Context,
	admin *store.Admin,
	clientIP string,
	windowMinutes int,
	sinceMS int64,
	now time.Time,
	fanoutOpts activeL7FanoutOptions,
) (ClientDiagnosticsReport, error) {
	addr, err := netip.ParseAddr(strings.TrimSpace(clientIP))
	if err != nil {
		return ClientDiagnosticsReport{}, fmt.Errorf("invalid client IP: %q", clientIP)
	}
	addr = addr.Unmap()
	ipStr := addr.String()

	// Strict RBAC/reseller scoping: non-superadmins may only diagnose clients they own.
	var clientName string
	if admin != nil && !isSuperadmin(admin) {
		ownerID := admin.ID
		clients, _, err := p.DB.SearchClients(ctx, store.ClientSearch{OwnerID: &ownerID})
		if err != nil {
			return ClientDiagnosticsReport{}, fmt.Errorf("check client ownership: %w", err)
		}
		owned := false
		for _, c := range clients {
			if clientMatchesAddr(c, addr) {
				owned = true
				clientName = c.Name
				break
			}
		}
		if !owned {
			return ClientDiagnosticsReport{}, errClientForbidden
		}
	} else {
		if clients, _, err := p.DB.SearchClients(ctx, store.ClientSearch{Query: ipStr, Page: 1, Limit: 20}); err == nil {
			for _, c := range clients {
				if clientMatchesAddr(c, addr) {
					clientName = c.Name
					break
				}
			}
		}
	}

	// Clamp windowMinutes to [1, 120] (default 10).
	if windowMinutes <= 0 {
		windowMinutes = 10
	}
	if windowMinutes > 120 {
		windowMinutes = 120
	}
	now = now.UTC()
	since := now.Add(-time.Duration(windowMinutes) * time.Minute)
	if sinceMS > 0 {
		since = time.UnixMilli(sinceMS).UTC()
		minSince := now.Add(-120 * time.Minute)
		if since.Before(minSince) {
			since = minSince
		}
		if since.After(now) {
			since = now.Add(-time.Minute)
		}
		windowMinutes = max(1, min(120, int(math.Ceil(now.Sub(since).Minutes()))))
	}

	dnsRows, connRows, err := p.queryClientEvidence(ctx, ipStr, since, now)
	if err != nil {
		return ClientDiagnosticsReport{}, fmt.Errorf("query client evidence: %w", err)
	}

	nodes, err := p.DB.Nodes()
	if err != nil {
		return ClientDiagnosticsReport{}, fmt.Errorf("load diagnostic nodes: %w", err)
	}
	groups, err := p.DB.Groups()
	if err != nil {
		return ClientDiagnosticsReport{}, fmt.Errorf("load diagnostic groups: %w", err)
	}
	groupNames := make(map[int64]string, len(groups))
	for _, g := range groups {
		groupNames[g.ID] = g.Name
	}

	// Prioritize observed scopes before applying the active-snapshot fanout cap.
	priorityNodes := make(map[int64]bool)
	domainSet := make(map[string]bool)
	observe := func(key EvidenceKey) {
		if key.NodeID > 0 {
			priorityNodes[key.NodeID] = true
		}
		if key.Domain != "" {
			domainSet[key.Domain] = true
		}
	}
	for _, r := range dnsRows {
		observe(r.Key)
	}
	for _, r := range connRows {
		observe(r.Key)
	}
	if fanoutOpts.PriorityNodes == nil {
		fanoutOpts.PriorityNodes = priorityNodes
	}
	activeL7 := p.collectScopedActiveL7(ctx, nodes, ipStr, fanoutOpts)
	logCov := p.collectLogCoverage(now)
	nodeMeta := p.collectNodeEvidenceMeta(nodes, now)
	for key := range activeL7.ByKey {
		observe(key)
	}

	// Load observations only. Client diagnostics cannot initiate probes.
	policy := p.diagnosticPolicy()
	probes := make(map[string]ProbeEvidence)
	if len(domainSet) > 0 {
		domains := make([]string, 0, len(domainSet))
		for domain := range domainSet {
			domains = append(domains, domain)
		}
		if cached, err := p.DB.GetDomainProbesMap(ctx, domains); err == nil {
			for _, v := range cached {
				pe := policy.probeEvidenceFromStore(v, now, defaultProbeFreshTTL)
				probes[pe.Domain] = pe
			}
		}
	}

	classified, summary, reportCov, incompleteNodes := classifyScopedEvidence(scopedEvidenceInput{Policy: policy,
		Now:                   now,
		WindowStart:           since,
		SettlingGrace:         defaultEvidenceSettlingGrace,
		IncludeConnOnlyScopes: true,
		DNSRows:               dnsRows,
		ConnRows:              connRows,
		ActiveL7:              activeL7,
		LogCoverage:           logCov,
		NodeMeta:              nodeMeta,
		GroupNames:            groupNames,
		Probes:                probes,
	})

	// Owned-client access does not grant access to fleet health, management
	// paths, unrelated node names or global log writer statistics.
	if admin != nil && !isSuperadmin(admin) {
		reportCov = clientOnlyCoverage(classified, reportCov.LogIngestion.State)
	}
	return ClientDiagnosticsReport{
		Client:          ipStr,
		ClientName:      clientName,
		WindowMinutes:   windowMinutes,
		Since:           since.UnixMilli(),
		CheckedAt:       now.UnixMilli(),
		ObservationOnly: true,
		IncompleteNodes: incompleteNodes,
		Coverage:        reportCov,
		Summary:         summary,
		Domains:         toClientDomainDiagnostics(classified),
	}, nil
}

func clientOnlyCoverage(items []ClassifiedEvidence, logState string) ReportCoverage {
	cov := ReportCoverage{Complete: logState == "complete", LogIngestion: LogCoverageStatus{State: logState}}
	for _, item := range items {
		for _, gap := range item.Coverage.Gaps {
			cov.Gaps = appendUniqueString(cov.Gaps, gap)
		}
	}
	cov.Complete = cov.Complete && len(cov.Gaps) == 0
	slices.Sort(cov.Gaps)
	return cov
}

func toClientDomainDiagnostics(items []ClassifiedEvidence) []ClientDomainDiagnostic {
	out := make([]ClientDomainDiagnostic, 0, len(items))
	for _, it := range items {
		out = append(out, ClientDomainDiagnostic{
			Domain:         it.Key.Domain,
			Layer:          it.LayerName,
			Scope:          it.Key,
			FoldedPattern:  it.FoldedPattern,
			Category:       it.Category,
			GroupID:        it.Key.GroupID,
			GroupName:      it.GroupName,
			NodeID:         it.Key.NodeID,
			NodeName:       it.NodeName,
			DNSQueries:     it.DNSQueries,
			LastDNSTS:      it.Timestamps.LastDNSTS,
			L7Conns:        it.L7Conns,
			L7Failed:       it.L7Failed,
			L7ActiveConns:  it.L7ActiveConns,
			L4Conns:        it.L4Conns,
			BytesUp:        it.BytesUp,
			BytesDown:      it.BytesDown,
			CDNSuspect:     it.CDNSuspect,
			ProbeStatus:    it.ProbeStatus,
			Confidence:     it.Confidence,
			Coverage:       it.Coverage,
			Timestamps:     it.Timestamps,
			Recommendation: it.Recommendation,
			Note:           it.Note,
		})
	}
	return out
}

func (p *Panel) queryClientEvidence(ctx context.Context, clientIP string, since, until time.Time) ([]scopedDNSRow, []scopedConnRow, error) {
	rows, err := p.DB.Pool.Query(ctx, clientDiagnosticSQL, clientIP, since, until)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()

	var dns []scopedDNSRow
	var conns []scopedConnRow
	for rows.Next() {
		key := EvidenceKey{Client: clientIP}
		var d scopedDNSRow
		var c scopedConnRow
		var firstDNS, lastDNS, firstConn, lastConn *time.Time
		if err := rows.Scan(&key.Domain, &key.Layer, &key.GroupID, &key.NodeID,
			&d.Queries, &firstDNS, &lastDNS, &c.L7Conns, &c.L7Unknown, &c.L7Failed,
			&c.L4Conns, &c.BytesUp, &c.BytesDown, &firstConn, &lastConn); err != nil {
			return nil, nil, err
		}
		if firstDNS != nil && lastDNS != nil {
			d.Key, d.Clients = key, 1
			d.FirstDNSTS, d.LastDNSTS = firstDNS.UnixMilli(), lastDNS.UnixMilli()
			dns = append(dns, d)
		}
		if firstConn != nil && lastConn != nil {
			c.Key = key
			c.FirstConnTS, c.LastConnTS = firstConn.UnixMilli(), lastConn.UnixMilli()
			conns = append(conns, c)
		}
	}
	return dns, conns, rows.Err()
}
