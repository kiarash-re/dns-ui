package panel

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/store"
)

var errClientForbidden = errors.New("forbidden: client is not owned by this admin")

// ClientDomainDiagnostic describes the DNS-to-connection correlation for one domain
// queried by a client within a diagnostic window.
type ClientDomainDiagnostic struct {
	Domain        string `json:"domain"`
	FoldedPattern string `json:"folded_pattern,omitempty"`
	Category      string `json:"category"` // l7_ok | l7_active | l7_no_conn | l4 | direct | incomplete_data
	GroupID       int64  `json:"group_id,omitempty"`
	GroupName     string `json:"group_name,omitempty"`
	NodeID        int64  `json:"node_id,omitempty"`
	NodeName      string `json:"node_name,omitempty"`
	DNSQueries    int64  `json:"dns_queries"`
	LastDNSTS     int64  `json:"last_dns_ts"`
	L7Conns       int64  `json:"l7_conns"`
	L7Failed      int64  `json:"l7_failed"`
	L7ActiveConns int    `json:"l7_active_conns"`
	L4Conns       int64  `json:"l4_conns"`
	BytesUp       int64  `json:"bytes_up"`
	BytesDown     int64  `json:"bytes_down"`
	CDNSuspect    bool   `json:"cdn_suspect,omitempty"`
	ProbeStatus   string `json:"probe_status,omitempty"`
	Note          string `json:"note,omitempty"`
}

// ClientDiagnosticsSummary aggregates counts per diagnostic category.
type ClientDiagnosticsSummary struct {
	Total          int `json:"total"`
	L7OK           int `json:"l7_ok"`
	L7Active       int `json:"l7_active"`
	L7NoConn       int `json:"l7_no_conn"`
	L4             int `json:"l4"`
	Direct         int `json:"direct"`
	IncompleteData int `json:"incomplete_data"`
}

// ClientDiagnosticsReport is the output of the 60-Second Client Troubleshooter.
type ClientDiagnosticsReport struct {
	Client          string                   `json:"client"`
	ClientName      string                   `json:"client_name,omitempty"`
	WindowMinutes   int                      `json:"window_minutes"`
	Since           int64                    `json:"since"`
	CheckedAt       int64                    `json:"checked_at"`
	IncompleteNodes []string                 `json:"incomplete_nodes,omitempty"`
	Summary         ClientDiagnosticsSummary `json:"summary"`
	Domains         []ClientDomainDiagnostic `json:"domains"`
}

type clientDNSRow struct {
	Domain    string
	Layer     int
	GroupID   int64
	NodeID    int64
	Queries   int64
	LastDNSTS int64
}

type clientConnRow struct {
	Dest     string
	Layer    int
	NodeID   int64
	L7Conns  int64
	L7Failed int64
	L4Conns  int64
	Up       int64
	Down     int64
}

func normalizeDiagDomain(raw string) string {
	return strings.TrimRight(strings.ToLower(strings.TrimSpace(raw)), ".")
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

// collectActiveL7 gathers active Layer 7 connections from the local engine and
// all enabled remote L7 nodes. It returns active connection counts per normalized
// domain and a map of node_id -> node_name for remote L7 nodes that failed.
func (p *Panel) collectActiveL7(ctx context.Context, nodes []*store.Node, clientIP string) (map[string]int, map[int64]string) {
	active := make(map[string]int)
	failed := make(map[int64]string)

	if p.Engine != nil {
		for _, c := range p.Engine.ActiveL7Snapshot(clientIP) {
			dom := normalizeDiagDomain(c.Host)
			if dom == "" {
				continue
			}
			cnt := c.Count
			if cnt <= 0 {
				cnt = 1
			}
			active[dom] += cnt
		}
	}

	var remoteL7 []*store.Node
	for _, n := range nodes {
		if n == nil || n.Local || !n.Enabled || !n.L7 {
			continue
		}
		remoteL7 = append(remoteL7, n)
	}
	if len(remoteL7) == 0 {
		return active, failed
	}

	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, n := range remoteL7 {
		n := n
		if p.nodes == nil {
			mu.Lock()
			failed[n.ID] = nodeDisplayName(n)
			mu.Unlock()
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			cl, err := p.nodes.clientFor(n.ID)
			if err != nil {
				mu.Lock()
				failed[n.ID] = nodeDisplayName(n)
				mu.Unlock()
				return
			}
			nctx, cancel := context.WithTimeout(ctx, 3*time.Second)
			defer cancel()
			conns, err := cl.ActiveL7(nctx, clientIP)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				failed[n.ID] = nodeDisplayName(n)
				return
			}
			for _, c := range conns {
				dom := normalizeDiagDomain(c.Host)
				if dom == "" {
					continue
				}
				cnt := c.Count
				if cnt <= 0 {
					cnt = 1
				}
				active[dom] += cnt
			}
		}()
	}
	wg.Wait()
	return active, failed
}

const clientDiagDNSSQL = `
SELECT LOWER(domain), layer, group_id, node_id, COUNT(*), MAX(ts)
FROM dns_logs
WHERE client = $1 AND ts >= $2 AND domain <> ''
GROUP BY LOWER(domain), layer, group_id, node_id`

const clientDiagConnSQL = `
SELECT LOWER(dest), layer, node_id,
       COUNT(*) FILTER (WHERE layer = 1 AND result NOT IN ('failed', 'refused')) AS l7_conns,
       COUNT(*) FILTER (WHERE layer = 1 AND result IN ('failed', 'refused')) AS l7_failed,
       COUNT(*) FILTER (WHERE layer = 2) AS l4_conns,
       COALESCE(SUM(up), 0) AS bytes_up,
       COALESCE(SUM(down), 0) AS bytes_down
FROM conn_logs
WHERE client = $1 AND COALESCE(end_ts, ts) >= $2 AND dest <> ''
GROUP BY LOWER(dest), layer, node_id`

// DiagnoseClientDomains correlates a client's recent DNS queries with closed and active
// L7/L4 connections to diagnose routing issues in under a minute.
func (p *Panel) DiagnoseClientDomains(ctx context.Context, admin *store.Admin, clientIP string, windowMinutes int, sinceMS int64) (ClientDiagnosticsReport, error) {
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
	now := time.Now().UTC()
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

	// Query dns_logs.
	dnsRows, err := p.queryClientDNSRows(ctx, ipStr, since)
	if err != nil {
		return ClientDiagnosticsReport{}, fmt.Errorf("query dns logs: %w", err)
	}

	// Query conn_logs.
	connRows, err := p.queryClientConnRows(ctx, ipStr, since)
	if err != nil {
		return ClientDiagnosticsReport{}, fmt.Errorf("query conn logs: %w", err)
	}

	nodes, _ := p.DB.Nodes()
	groups, _ := p.DB.Groups()
	nodeNames := make(map[int64]string, len(nodes))
	for _, n := range nodes {
		nodeNames[n.ID] = nodeDisplayName(n)
	}
	groupNames := make(map[int64]string, len(groups))
	for _, g := range groups {
		groupNames[g.ID] = g.Name
	}

	// Collect active L7 connections from local engine and enabled remote L7 nodes.
	activeL7, failedNodes := p.collectActiveL7(ctx, nodes, ipStr)

	// Best-effort probe status lookup for all queried domains.
	domainSet := make(map[string]struct{}, len(dnsRows))
	domainList := make([]string, 0, len(dnsRows))
	for _, r := range dnsRows {
		d := normalizeDiagDomain(r.Domain)
		if d == "" {
			continue
		}
		if _, ok := domainSet[d]; !ok {
			domainSet[d] = struct{}{}
			domainList = append(domainList, d)
		}
	}
	probeStatus := make(map[string]string)
	if len(domainList) > 0 {
		if probes, err := p.DB.GetDomainProbesMap(ctx, domainList); err == nil {
			for k, v := range probes {
				if v.Status != "" {
					probeStatus[normalizeDiagDomain(k)] = v.Status
				}
			}
		}
	}

	domains, summary, incompleteNodes := classifyClientDiagnostics(
		dnsRows, connRows, activeL7, failedNodes, nodeNames, groupNames, probeStatus,
	)

	return ClientDiagnosticsReport{
		Client:          ipStr,
		ClientName:      clientName,
		WindowMinutes:   windowMinutes,
		Since:           since.UnixMilli(),
		CheckedAt:       now.UnixMilli(),
		IncompleteNodes: incompleteNodes,
		Summary:         summary,
		Domains:         domains,
	}, nil
}

func (p *Panel) queryClientDNSRows(ctx context.Context, clientIP string, since time.Time) ([]clientDNSRow, error) {
	rows, err := p.DB.Pool.Query(ctx, clientDiagDNSSQL, clientIP, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []clientDNSRow
	for rows.Next() {
		var r clientDNSRow
		var lastTS time.Time
		if err := rows.Scan(&r.Domain, &r.Layer, &r.GroupID, &r.NodeID, &r.Queries, &lastTS); err != nil {
			return nil, err
		}
		r.LastDNSTS = lastTS.UnixMilli()
		out = append(out, r)
	}
	return out, rows.Err()
}

func (p *Panel) queryClientConnRows(ctx context.Context, clientIP string, since time.Time) ([]clientConnRow, error) {
	rows, err := p.DB.Pool.Query(ctx, clientDiagConnSQL, clientIP, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []clientConnRow
	for rows.Next() {
		var r clientConnRow
		if err := rows.Scan(&r.Dest, &r.Layer, &r.NodeID, &r.L7Conns, &r.L7Failed, &r.L4Conns, &r.Up, &r.Down); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func diagCategoryPriority(cat string) int {
	switch cat {
	case "l7_no_conn":
		return 0
	case "incomplete_data":
		return 1
	case "l7_active":
		return 2
	case "l7_ok":
		return 3
	case "l4":
		return 4
	case "direct":
		return 5
	default:
		return 6
	}
}

func dnsLayerPriority(layer int) int {
	switch layer {
	case 1: // L7
		return 2
	case 2: // L4
		return 1
	default: // Direct
		return 0
	}
}

// classifyClientDiagnostics merges DNS, closed-connection, and live L7 connection data
// into sorted per-domain diagnostics, summary counts, and affected incomplete nodes.
func classifyClientDiagnostics(
	dnsRows []clientDNSRow,
	connRows []clientConnRow,
	activeL7 map[string]int,
	failedNodes map[int64]string,
	nodeNames map[int64]string,
	groupNames map[int64]string,
	probeStatus map[string]string,
) ([]ClientDomainDiagnostic, ClientDiagnosticsSummary, []string) {
	type domainAgg struct {
		diag         ClientDomainDiagnostic
		layer        int
		layerPrio    int
		layerLastTS  int64
		l7NodeIDs    map[int64]struct{}
	}

	byDomain := make(map[string]*domainAgg, len(dnsRows))
	for _, r := range dnsRows {
		dom := normalizeDiagDomain(r.Domain)
		if dom == "" {
			continue
		}
		agg, ok := byDomain[dom]
		if !ok {
			agg = &domainAgg{
				diag: ClientDomainDiagnostic{
					Domain: dom,
				},
				layer:       r.Layer,
				layerPrio:   dnsLayerPriority(r.Layer),
				layerLastTS: r.LastDNSTS,
			}
			agg.diag.GroupID = r.GroupID
			agg.diag.NodeID = r.NodeID
			byDomain[dom] = agg
		}
		agg.diag.DNSQueries += r.Queries
		if r.LastDNSTS > agg.diag.LastDNSTS {
			agg.diag.LastDNSTS = r.LastDNSTS
		}
		prio := dnsLayerPriority(r.Layer)
		if prio > agg.layerPrio || (prio == agg.layerPrio && r.LastDNSTS >= agg.layerLastTS) {
			agg.layer = r.Layer
			agg.layerPrio = prio
			agg.layerLastTS = r.LastDNSTS
			agg.diag.GroupID = r.GroupID
			agg.diag.NodeID = r.NodeID
		}
		if r.Layer == 1 && r.NodeID > 0 {
			if agg.l7NodeIDs == nil {
				agg.l7NodeIDs = make(map[int64]struct{})
			}
			agg.l7NodeIDs[r.NodeID] = struct{}{}
		}
	}

	// Merge closed connection stats by normalized destination domain.
	for _, c := range connRows {
		dom := normalizeDiagDomain(c.Dest)
		if dom == "" {
			continue
		}
		agg, ok := byDomain[dom]
		if !ok {
			continue
		}
		agg.diag.L7Conns += c.L7Conns
		agg.diag.L7Failed += c.L7Failed
		agg.diag.L4Conns += c.L4Conns
		agg.diag.BytesUp += c.Up
		agg.diag.BytesDown += c.Down
	}

	incompleteNodeSet := make(map[string]struct{})
	out := make([]ClientDomainDiagnostic, 0, len(byDomain))
	var summary ClientDiagnosticsSummary

	for dom, agg := range byDomain {
		d := agg.diag
		if d.GroupID > 0 {
			d.GroupName = groupNames[d.GroupID]
		}
		if d.NodeID > 0 {
			d.NodeName = nodeNames[d.NodeID]
		}
		d.L7ActiveConns = activeL7[dom]

		// Determine if any L7 node serving this domain failed active-L7 collection.
		var failedNodeName string
		if agg.layer == 1 {
			for nid := range agg.l7NodeIDs {
				if name, failed := failedNodes[nid]; failed {
					incompleteNodeSet[name] = struct{}{}
					if failedNodeName == "" {
						failedNodeName = name
					}
				}
			}
		}

		switch agg.layer {
		case 2:
			d.Category = "l4"
			summary.L4++
		case 1:
			switch {
			case d.L7ActiveConns > 0:
				d.Category = "l7_active"
				d.Note = fmt.Sprintf("%d active L7 connection(s) open", d.L7ActiveConns)
				summary.L7Active++
			case d.L7Conns > 0:
				d.Category = "l7_ok"
				summary.L7OK++
			case failedNodeName != "":
				d.Category = "incomplete_data"
				d.Note = fmt.Sprintf("edge node %s unreachable for live L7 connection check", failedNodeName)
				summary.IncompleteData++
			default:
				d.Category = "l7_no_conn"
				d.FoldedPattern = FoldWildcardDomain(dom)
				if d.L7Failed > 0 {
					d.Note = fmt.Sprintf("%d failed/refused L7 connection(s)", d.L7Failed)
				} else {
					d.Note = "DNS resolved to L7 but no L7 connection seen; may use non-HTTP/HTTPS port or UDP"
				}
				summary.L7NoConn++
			}
		default:
			d.Category = "direct"
			summary.Direct++
		}

		if st := probeStatus[dom]; st != "" {
			d.ProbeStatus = st
		}
		if suspect, _ := ClassifyDownloadCDN(dom, d.BytesUp, d.BytesDown, d.L7Conns+d.L4Conns); suspect {
			d.CDNSuspect = true
		}

		summary.Total++
		out = append(out, d)
	}

	slices.SortFunc(out, func(a, b ClientDomainDiagnostic) int {
		if c := cmp.Compare(diagCategoryPriority(a.Category), diagCategoryPriority(b.Category)); c != 0 {
			return c
		}
		if c := cmp.Compare(b.DNSQueries, a.DNSQueries); c != 0 {
			return c
		}
		return cmp.Compare(a.Domain, b.Domain)
	})

	var incompleteNodes []string
	if len(incompleteNodeSet) > 0 {
		incompleteNodes = make([]string, 0, len(incompleteNodeSet))
		for name := range incompleteNodeSet {
			incompleteNodes = append(incompleteNodes, name)
		}
		slices.Sort(incompleteNodes)
	}

	return out, summary, incompleteNodes
}
