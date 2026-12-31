package panel

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/match"
	"github.com/Sir-MmD/dns-ui/internal/node"
	"github.com/Sir-MmD/dns-ui/internal/probe"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

var analyticsRanges = map[string]time.Duration{
	"1h": time.Hour, "2h": 2 * time.Hour, "4h": 4 * time.Hour, "6h": 6 * time.Hour,
	"12h": 12 * time.Hour, "24h": 24 * time.Hour, "2d": 48 * time.Hour, "3d": 72 * time.Hour,
	"5d": 120 * time.Hour, "1w": 168 * time.Hour, "2w": 336 * time.Hour, "1m": 720 * time.Hour,
}

type analyticsNode struct {
	ID    int64  `json:"id"`
	Name  string `json:"name"`
	Local bool   `json:"local"`
}

type analyticsSystem struct {
	CPUs      int    `json:"cpus"`
	MemUsed   uint64 `json:"mem_used"`
	MemTotal  uint64 `json:"mem_total"`
	DiskUsed  uint64 `json:"disk_used"`
	DiskTotal uint64 `json:"disk_total"`
	store.NodeSystemSample
	Uptime int64   `json:"uptime"`
	RxBPS  float64 `json:"rx_bps"`
	TxBPS  float64 `json:"tx_bps"`
}

type analyticsDatabase struct {
	TimescaleDB bool  `json:"timescaledb"`
	PgBouncer   bool  `json:"pgbouncer"`
	Dropped     int64 `json:"dropped"`
}

type analyticsHardwareTotals struct {
	CPUs           int    `json:"cpus"`
	MemUsed        uint64 `json:"mem_used"`
	MemTotal       uint64 `json:"mem_total"`
	DiskUsed       uint64 `json:"disk_used"`
	DiskTotal      uint64 `json:"disk_total"`
	NodesReporting int    `json:"nodes_reporting"`
}

type analyticsLiveData struct {
	HardwareTotals analyticsHardwareTotals `json:"hardware_totals"`
	System         []analyticsSystem       `json:"system"`
	Database       analyticsDatabase       `json:"database"`
}

type analyticsBypassCandidate struct {
	store.AnalyticsDomain
	NodeName            string  `json:"node_name"`
	GroupName           string  `json:"group_name"`
	CDNSuspect          bool    `json:"cdn_suspect"`
	ProbeStatus         string  `json:"probe_status"`
	Confidence          string  `json:"confidence"`
	Evidence            string  `json:"evidence"`
	ImpactedGroups      []int64 `json:"impacted_groups"`
	EstimatedSavings    *string `json:"estimated_savings"`
	Currency            string  `json:"currency"`
	Eligible            bool    `json:"eligible"`
	TransferCount       int64   `json:"transfer_count"`
	LargeTransfers      int64   `json:"large_transfers"`
	AvgBytesPerConn     int64   `json:"avg_bytes_per_conn,omitempty"`
	DownstreamSharePct  float64 `json:"downstream_share_pct"`
	CostStatus          string  `json:"cost_status"`
	EvidenceStatus      string  `json:"evidence_status"`
	EvidenceCheckedAt   int64   `json:"evidence_checked_at"`
	SuppressionReason   string  `json:"suppression_reason,omitempty"`
	RecheckStatus       string  `json:"recheck_status,omitempty"`
	RollbackRecommended bool    `json:"rollback_recommended"`
	LastOperationID     string  `json:"last_operation_id,omitempty"`
	RankScore           float64 `json:"rank_score"`
}
type analyticsCostROI struct {
	ExpensiveBytes              int64                      `json:"expensive_bytes"`
	WatTunnelBytes              int64                      `json:"wattunnel_bytes"`
	DirectForeignBytes          int64                      `json:"direct_foreign_bytes"`
	OtherDirectBytes            int64                      `json:"other_direct_bytes"`
	ExpensivePct                float64                    `json:"expensive_pct"`
	BypassedDomainBytes         int64                      `json:"bypassed_domain_bytes"`
	EstimatedSavedBytes         int64                      `json:"estimated_saved_bytes"`
	PotentialSavingsBytes       int64                      `json:"potential_savings_bytes"`
	BypassCandidates            []analyticsBypassCandidate `json:"bypass_candidates"`
	CostProviderStatus          string                     `json:"cost_provider_status"`
	HealthProviderStatus        string                     `json:"health_provider_status"`
	MeasuredBypassedBytes       int64                      `json:"measured_bypassed_bytes"`
	MeasuredExpensiveDeltaBytes *int64                     `json:"measured_expensive_delta_bytes"`
	MeasuredExpensiveDeltaPct   *float64                   `json:"measured_expensive_delta_pct"`
	ForecastSavings             *string                    `json:"forecast_savings"`
	ForecastCurrency            string                     `json:"forecast_currency"`
}
type analyticsOutput struct {
	PacketWayActive    *int                               `json:"packetway_active,omitempty"`
	CostROI            analyticsCostROI                   `json:"cost_roi"`
	DomainReachability map[string]probe.DualVantageResult `json:"domain_reachability,omitempty"`
	store.AnalyticsReport
	analyticsLiveData
	From   int64           `json:"from"`
	To     int64           `json:"to"`
	Period string          `json:"period"`
	Nodes  []analyticsNode `json:"nodes"`
}

func analyticsNodeID(raw string) (int64, error) {
	if raw == "" || raw == "0" {
		return 0, nil
	}
	id, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || id < 1 {
		return 0, fmt.Errorf("invalid node_id")
	}
	return id, nil
}

func analyticsTime(s string) (time.Time, error) {
	if n, err := strconv.ParseInt(s, 10, 64); err == nil {
		return time.UnixMilli(n).UTC(), nil
	}
	return time.Parse(time.RFC3339, s)
}

func analyticsParameters(q url.Values, now time.Time) (store.AnalyticsFilter, string, error) {
	f := store.AnalyticsFilter{To: now.UTC()}
	var err error
	if f.NodeID, err = analyticsNodeID(q.Get("node_id")); err != nil {
		return f, "", err
	}
	if from, to := q.Get("from"), q.Get("to"); from != "" || to != "" {
		if f.From, err = analyticsTime(from); err != nil {
			return f, "", fmt.Errorf("invalid from")
		}
		if f.To, err = analyticsTime(to); err != nil {
			return f, "", fmt.Errorf("invalid to")
		}
		if !f.From.Before(f.To) || f.From.Year() < 1 || f.To.Year() > 9999 {
			return f, "", fmt.Errorf("invalid analytics time range")
		}
	} else {
		name := q.Get("range")
		if name == "" {
			name = "24h"
		}
		if name != "all" {
			d, ok := analyticsRanges[name]
			if !ok {
				return f, "", fmt.Errorf("invalid range")
			}
			f.From = f.To.Add(-d)
		}
	}
	period := q.Get("period")
	switch period {
	case "", "auto":
		return f, "auto", nil
	case "5m":
		f.Period = 5 * time.Minute
	case "1h":
		f.Period = time.Hour
	case "1d":
		f.Period = 24 * time.Hour
	default:
		return f, "", fmt.Errorf("invalid period")
	}
	return f, period, nil
}

func analyticsAutoPeriod(span time.Duration) (time.Duration, string) {
	switch {
	case span <= 24*time.Hour:
		return 5 * time.Minute, "5m"
	case span <= 14*24*time.Hour:
		return time.Hour, "1h"
	default:
		return 24 * time.Hour, "1d"
	}
}

func analyticsPercent(used, total uint64) float64 {
	if total == 0 {
		return 0
	}
	return min(100, 100*float64(used)/float64(total))
}

func (p *Panel) analyticsSystems(nodes []*store.Node, id int64, now time.Time) []analyticsSystem {
	out := []analyticsSystem{}
	if p.nodes == nil {
		return out
	}
	for _, n := range nodes {
		if !n.Enabled || (id > 0 && n.ID != id) {
			continue
		}
		lv := p.nodes.live(n)
		if lv.Status != "ok" || lv.Sys == nil {
			continue
		}
		sys := lv.Sys
		uptime := sys.Uptime
		if uptime == 0 && lv.Started > 0 {
			uptime = max(0, now.Unix()-lv.Started)
		}
		out = append(out, analyticsSystem{
			NodeSystemSample: store.NodeSystemSample{
				TS: now.UnixMilli(), NodeID: n.ID, CPUPct: sys.CPUPct,
				MemPct: analyticsPercent(sys.MemUsed, sys.MemTotal), DiskPct: analyticsPercent(sys.DiskUsed, sys.DiskTotal), Load1: sys.Load1,
			},
			Uptime: uptime, RxBPS: sys.RxBPS, TxBPS: sys.TxBPS, CPUs: sys.CPUs, MemUsed: sys.MemUsed, MemTotal: sys.MemTotal, DiskUsed: sys.DiskUsed, DiskTotal: sys.DiskTotal,
		})
	}
	return out
}

func (p *Panel) analyticsLiveData(nodes []*store.Node, id int64, now time.Time) analyticsLiveData {
	data := analyticsLiveData{
		System:   p.analyticsSystems(nodes, id, now),
		Database: analyticsDatabase{TimescaleDB: p.DB.HasTimescaleDB(), PgBouncer: p.DB.Config.PgBouncer},
	}
	for _, sys := range data.System {
		t := &data.HardwareTotals
		t.CPUs += sys.CPUs
		t.MemUsed += sys.MemUsed
		t.MemTotal += sys.MemTotal
		t.DiskUsed += sys.DiskUsed
		t.DiskTotal += sys.DiskTotal
		t.NodesReporting++
	}
	if p.Logs != nil {
		data.Database.Dropped = p.Logs.Dropped()
	}
	return data
}

func (p *Panel) sampleAnalyticsSystems(ctx context.Context) {
	nodes, err := p.DB.Nodes()
	if err == nil {
		systems := p.analyticsSystems(nodes, 0, time.Now())
		samples := make([]store.NodeSystemSample, 0, len(systems))
		for _, x := range systems {
			samples = append(samples, x.NodeSystemSample)
		}
		ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		err = p.DB.AddNodeSystemSamples(ctx, samples)
		if err == nil {
			var status store.AnalyticsClientStatus
			status, err = p.DB.CurrentClientStatus(ctx, 0)
			if err == nil {
				err = p.DB.AddClientStatusSample(ctx, time.Now(), 0, status)
			}
		}
	}
	if err != nil {
		p.Log.Warn("sample node resources", "comp", "analytics", "err", err)
	}
}

func (w *webServer) analyticsLive(rw http.ResponseWriter, r *http.Request) {
	id, err := analyticsNodeID(r.URL.Query().Get("node_id"))
	if err != nil {
		writeErr(rw, http.StatusBadRequest, err.Error())
		return
	}
	nodes, err := w.p.DB.Nodes()
	if err != nil {
		writeErr(rw, http.StatusInternalServerError, "could not load nodes")
		return
	}
	writeJSON(rw, w.p.analyticsLiveData(nodes, id, time.Now()))
}

func (w *webServer) analytics(rw http.ResponseWriter, r *http.Request) {
	now := time.Now()
	f, period, err := analyticsParameters(r.URL.Query(), now)
	if err != nil {
		writeErr(rw, http.StatusBadRequest, err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	if f.From.IsZero() {
		f.From, err = w.p.DB.AnalyticsStart(ctx, f.NodeID)
		if err != nil {
			w.p.Log.Warn("analytics time range", "comp", "analytics", "err", err)
			writeErr(rw, http.StatusInternalServerError, "could not load analytics")
			return
		}
		if f.From.IsZero() || !f.From.Before(f.To) {
			f.From = f.To.Add(-24 * time.Hour)
		}
	}
	if period == "auto" {
		f.Period, period = analyticsAutoPeriod(f.To.Sub(f.From))
	}
	nodes, err := w.p.DB.Nodes()
	if err != nil {
		writeErr(rw, http.StatusInternalServerError, "could not load nodes")
		return
	}

	for _, n := range nodes {
		country := strings.ToUpper(n.Info.CC)
		if country == "" {
			for _, host := range []string{n.Addr, n.Addr6} {
				if addr, err := netip.ParseAddr(host); err == nil {
					if country = strings.ToUpper(w.p.Country(addr)); country != "" {
						break
					}
				}
			}
		}
		if country == "IR" {
			f.IranNodeIDs = append(f.IranNodeIDs, n.ID)
		} else if !n.Local && (n.L7 || n.L4) && country != "" {
			f.ForeignNodeIDs = append(f.ForeignNodeIDs, n.ID)
		}
	}
	report, err := w.p.DB.Analytics(ctx, f)
	if err != nil {
		w.p.Log.Warn("read analytics", "comp", "analytics", "err", err)
		writeErr(rw, http.StatusInternalServerError, "could not load analytics")
		return
	}

	var out = analyticsOutput{
		AnalyticsReport: report, analyticsLiveData: w.p.analyticsLiveData(nodes, f.NodeID, now),
		From: f.From.UnixMilli(), To: f.To.UnixMilli(), Period: period, Nodes: []analyticsNode{},
	}
	// Only fleet-wide views can include the current temporary overlay.
	if f.NodeID == 0 {
		if actions, err := w.p.activeActions(); err == nil {
			n := len(actions)
			out.PacketWayActive = &n
		}
	}
	for _, n := range nodes {
		out.Nodes = append(out.Nodes, analyticsNode{ID: n.ID, Name: n.Name, Local: n.Local})
		for i := range out.EdgeQoE {
			if out.EdgeQoE[i].NodeID == n.ID && out.EdgeQoE[i].NodeName == "" {
				out.EdgeQoE[i].NodeName = nodeDisplayName(n)
			}
		}
		for i := range out.DNSNodeQoE {
			if out.DNSNodeQoE[i].NodeID == n.ID && out.DNSNodeQoE[i].NodeName == "" {
				out.DNSNodeQoE[i].NodeName = nodeDisplayName(n)
			}
		}
	}
	cfg := config.LoadDNS(w.p.DB)
	if len(out.Domains) != 0 && len(cfg.GlobalBypassDomains) != 0 {
		bypass := match.Build([]match.Group{{ID: 1, Domains: cfg.GlobalBypassDomains}}, w.p.geoSite())
		for i := range out.Domains {
			out.Domains[i].Bypassed = bypass.Match(out.Domains[i].Dest) != 0
		}
	}
	attachAnalyticsReachability(w.p, &out, now)
	if out.CostROI, err = w.p.buildCostROI(ctx, f, out.AnalyticsReport, nodes); err != nil {
		w.p.Log.Warn("analytics cost ROI", "comp", "analytics", "err", err)
		writeErr(rw, http.StatusInternalServerError, "could not load analytics")
		return
	}
	writeJSON(rw, out)
}

func attachAnalyticsReachability(p *Panel, out *analyticsOutput, now time.Time) {
	if p == nil || out == nil || len(out.Domains) == 0 {
		return
	}
	doms := make([]string, 0, len(out.Domains))
	for _, d := range out.Domains {
		doms = append(doms, d.Dest)
	}
	if reach := p.CachedDualVantageFor(doms, now); len(reach) > 0 {
		out.DomainReachability = reach
	}
}

func (w *webServer) analyticsBypass(rw http.ResponseWriter, r *http.Request) {
	var req struct {
		Domain            string `json:"domain"`
		ConfirmBypassRisk bool   `json:"confirm_bypass_risk"`
		ConfirmGlobal     bool   `json:"confirm_global"`
		ExpectedRevision  string `json:"expected_revision"`
		OperationID       string `json:"operation_id"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(rw, http.StatusBadRequest, err.Error())
		return
	}
	name := match.Normalize(req.Domain)
	if _, err := netip.ParseAddr(name); err == nil {
		writeErr(rw, http.StatusBadRequest, "a DNS name is needed to bypass a domain")
		return
	}
	if _, ok := dns.IsDomainName(name); !ok || !strings.Contains(name, ".") || strings.ContainsAny(name, "*_:") {
		writeErr(rw, http.StatusBadRequest, "enter a valid DNS name")
		return
	}
	if ok, why := match.Valid(name); !ok {
		writeErr(rw, http.StatusBadRequest, why)
		return
	}
	w.respondPolicyReview(rw, r, DiscoveryReviewRequest{
		Domain: name, Action: "global_bypass", ConfirmGlobal: req.ConfirmGlobal, ConfirmBypassRisk: req.ConfirmBypassRisk,
		ExpectedRevision: req.ExpectedRevision, OperationID: req.OperationID,
	})
}

type analyticsDomainTrafficItem struct {
	store.DomainTrafficRow
	NodeName   string   `json:"node_name,omitempty"`
	CDNSuspect bool     `json:"cdn_suspect,omitempty"`
	CDNReasons []string `json:"cdn_reasons,omitempty"`
}

type analyticsDomainTrafficResponse struct {
	Items              []analyticsDomainTrafficItem       `json:"items"`
	DomainReachability map[string]probe.DualVantageResult `json:"domain_reachability,omitempty"`
	Total              int                                `json:"total"`
	Limit              int                                `json:"limit"`
	Offset             int                                `json:"offset"`
	From               int64                              `json:"from"`
	To                 int64                              `json:"to"`
}

func attachAnalyticsDomainsReachability(p *Panel, out *analyticsDomainTrafficResponse, now time.Time) {
	if p == nil || out == nil || len(out.Items) == 0 {
		return
	}
	doms := make([]string, 0, len(out.Items))
	for _, item := range out.Items {
		doms = append(doms, item.Dest)
	}
	if reach := p.CachedDualVantageFor(doms, now); len(reach) > 0 {
		out.DomainReachability = reach
	}
}

func analyticsDomainRangeDuration(name string) (time.Duration, bool) {
	if d, ok := analyticsRanges[name]; ok {
		return d, true
	}
	switch name {
	case "7d":
		return 7 * 24 * time.Hour, true
	case "30d":
		return 30 * 24 * time.Hour, true
	default:
		return 0, false
	}
}

func (w *webServer) analyticsDomains(rw http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	now := time.Now().UTC()
	f := store.DomainTrafficFilter{
		To:     now,
		Layer:  strings.ToLower(strings.TrimSpace(q.Get("layer"))),
		Search: strings.TrimSpace(q.Get("q")),
	}
	var err error
	if f.NodeID, err = analyticsNodeID(q.Get("node_id")); err != nil {
		writeErr(rw, http.StatusBadRequest, err.Error())
		return
	}
	if raw := strings.TrimSpace(q.Get("group_id")); raw != "" && raw != "0" {
		id, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || id < 1 {
			writeErr(rw, http.StatusBadRequest, "invalid group_id")
			return
		}
		f.GroupID = id
	}
	if raw := strings.TrimSpace(q.Get("limit")); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v < 1 {
			writeErr(rw, http.StatusBadRequest, "invalid limit")
			return
		}
		f.Limit = v
	}
	if raw := strings.TrimSpace(q.Get("offset")); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v < 0 {
			writeErr(rw, http.StatusBadRequest, "invalid offset")
			return
		}
		f.Offset = v
	}
	switch f.Layer {
	case "", "l7", "l4", "xray", "direct":
	default:
		writeErr(rw, http.StatusBadRequest, "invalid layer")
		return
	}

	if from, to := q.Get("from"), q.Get("to"); from != "" || to != "" {
		if f.From, err = analyticsTime(from); err != nil {
			writeErr(rw, http.StatusBadRequest, "invalid from")
			return
		}
		if f.To, err = analyticsTime(to); err != nil {
			writeErr(rw, http.StatusBadRequest, "invalid to")
			return
		}
		if !f.From.Before(f.To) || f.From.Year() < 1 || f.To.Year() > 9999 {
			writeErr(rw, http.StatusBadRequest, "invalid analytics time range")
			return
		}
	} else {
		name := q.Get("range")
		if name == "" {
			name = "24h"
		}
		if name != "all" {
			d, ok := analyticsDomainRangeDuration(name)
			if !ok {
				writeErr(rw, http.StatusBadRequest, "invalid range")
				return
			}
			f.From = f.To.Add(-d)
		}
	}

	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	if f.From.IsZero() {
		f.From, err = w.p.DB.AnalyticsStart(ctx, f.NodeID)
		if err != nil {
			w.p.Log.Warn("analytics domains time range", "comp", "analytics", "err", err)
			writeErr(rw, http.StatusInternalServerError, "could not load domain analytics")
			return
		}
		if f.From.IsZero() || !f.From.Before(f.To) {
			f.From = f.To.Add(-24 * time.Hour)
		}
	}

	page, err := w.p.domainTraffic(ctx, f)
	if err != nil {
		w.p.Log.Warn("read domain analytics", "comp", "analytics", "err", err)
		writeErr(rw, http.StatusInternalServerError, "could not load domain analytics")
		return
	}

	nodes, _ := w.p.DB.Nodes()
	nodeNames := make(map[int64]string, len(nodes))
	for _, n := range nodes {
		nodeNames[n.ID] = nodeDisplayName(n)
	}

	var bypass *match.Matcher
	if cfg := config.LoadDNS(w.p.DB); len(cfg.GlobalBypassDomains) != 0 {
		bypass = match.Build([]match.Group{{ID: 1, Domains: cfg.GlobalBypassDomains}}, w.p.geoSite())
	}

	items := make([]analyticsDomainTrafficItem, 0, len(page.Items))
	for _, row := range page.Items {
		if bypass != nil {
			row.Bypassed = bypass.Match(row.Dest) != 0
		}
		suspect, reasons := ClassifyDownloadCDN(row.Dest, row.Up, row.Down, row.Conns)
		items = append(items, analyticsDomainTrafficItem{
			DomainTrafficRow: row,
			NodeName:         nodeNames[row.NodeID],
			CDNSuspect:       suspect,
			CDNReasons:       reasons,
		})
	}

	resp := analyticsDomainTrafficResponse{
		Items:  items,
		Total:  page.Total,
		Limit:  page.Limit,
		Offset: page.Offset,
		From:   f.From.UnixMilli(),
		To:     f.To.UnixMilli(),
	}
	attachAnalyticsDomainsReachability(w.p, &resp, now)
	writeJSON(rw, resp)
}

func (w *webServer) clientDiagnostics(rw http.ResponseWriter, r *http.Request) {
	admin := reqAdmin(r)
	q := r.URL.Query()

	client := strings.TrimSpace(q.Get("client"))
	if client == "" {
		if ip := clientIP(r); ip.IsValid() {
			client = ip.Unmap().String()
		}
	}
	if client == "" {
		writeErr(rw, http.StatusBadRequest, "client IP is required")
		return
	}

	minutes := 10
	if raw := strings.TrimSpace(q.Get("minutes")); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v < 1 {
			writeErr(rw, http.StatusBadRequest, "invalid minutes")
			return
		}
		minutes = v
	}

	var sinceMS int64
	if raw := strings.TrimSpace(q.Get("since")); raw != "" {
		v, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || v < 0 {
			writeErr(rw, http.StatusBadRequest, "invalid since")
			return
		}
		sinceMS = v
	}

	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()

	report, err := w.p.DiagnoseClientDomains(ctx, admin, client, minutes, sinceMS)
	if err != nil {
		if errors.Is(err, errClientForbidden) {
			writeErr(rw, http.StatusForbidden, "access denied for this client")
			return
		}
		if strings.Contains(err.Error(), "invalid client IP") {
			writeErr(rw, http.StatusBadRequest, err.Error())
			return
		}
		w.p.Log.Warn("client diagnostics failed", "comp", "diagnostics", "client", client, "err", err)
		writeErr(rw, http.StatusInternalServerError, "could not run client diagnostics")
		return
	}
	writeJSON(rw, report)
}

func (w *webServer) diagnosticsProbe(rw http.ResponseWriter, r *http.Request) {
	var req struct {
		Domain    string `json:"domain"`
		NodeID    *int64 `json:"node_id"`
		TimeoutMS int    `json:"timeout_ms"`
		TCPOnly   bool   `json:"tcp_only"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(rw, http.StatusBadRequest, err.Error())
		return
	}
	domain := strings.TrimSpace(req.Domain)
	if domain == "" {
		writeErr(rw, http.StatusBadRequest, "domain is required")
		return
	}

	if req.TimeoutMS == 0 {
		req.TimeoutMS = 5000
	}
	if req.TimeoutMS < 100 || req.TimeoutMS > 30000 {
		writeErr(rw, http.StatusBadRequest, "timeout_ms must be between 100 and 30000")
		return
	}
	if req.NodeID != nil && *req.NodeID < 0 {
		writeErr(rw, http.StatusBadRequest, "invalid node_id")
		return
	}
	timeout := time.Duration(req.TimeoutMS) * time.Millisecond

	// Only an untargeted full probe uses Discovery's two vantage points.
	if req.NodeID == nil && !req.TCPOnly {
		ctx, cancel := context.WithTimeout(r.Context(), timeout)
		defer cancel()
		res, err := w.p.ProbeDomainDualVantage(ctx, domain, false)
		if err != nil {
			writeErr(rw, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(rw, res)
		return
	}

	// Keep the panel's public ID of zero even if it has a different database ID.
	target := &store.Node{Local: true}
	if req.NodeID != nil && *req.NodeID > 0 {
		n, err := w.p.DB.Node(*req.NodeID)
		if errors.Is(err, store.ErrNotFound) {
			writeErr(rw, http.StatusNotFound, "node not found")
			return
		}
		if err != nil {
			writeErr(rw, http.StatusInternalServerError, "could not load node")
			return
		}
		target = n
	} else if w.p != nil && w.p.DB != nil {
		if local, err := w.p.DB.LocalNode(); err == nil {
			target.Name = local.Name
		}
	}

	var res probe.DomainProbeResult
	if target.Local {
		res = probe.ProbeDomain(r.Context(), domain, probe.DomainProbeOptions{Timeout: timeout, TCPOnly: req.TCPOnly})
		res.ExecutionOrigin = "local_panel"
	} else {
		var client *node.Client
		if w.p.isNodeOnline(target) {
			client, _ = w.p.nodes.clientFor(target.ID)
		}
		offline := fmt.Sprintf("node %q (id=%d) is offline or unreachable", target.Name, target.ID)
		if client == nil {
			writeErr(rw, http.StatusServiceUnavailable, offline)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), timeout+5*time.Second)
		defer cancel()
		var err error
		res, err = client.ProbeDomain(ctx, node.DomainProbeRequest{
			Domain: domain, TimeoutMS: req.TimeoutMS, TCPOnly: req.TCPOnly,
		})
		if node.IsConnErr(err) {
			writeErr(rw, http.StatusBadGateway, offline)
			return
		}
		if err != nil {
			writeErr(rw, http.StatusBadGateway, fmt.Sprintf("probe failed on node %q (id=%d)", target.Name, target.ID))
			return
		}
		res.ExecutionOrigin = "remote_node"
		res.ResolverType = "system" // Older nodes omit this field.
	}
	res.NodeID = &target.ID
	res.NodeName = target.Name
	writeJSON(rw, res)
}

func (w *webServer) analyticsDigestSend(rw http.ResponseWriter, r *http.Request) {
	var req struct {
		Period string `json:"period"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil && err != io.EOF {
		writeErr(rw, http.StatusBadRequest, "invalid request")
		return
	}
	if req.Period == "" {
		req.Period = "daily"
	}
	if req.Period != "daily" && req.Period != "weekly" {
		writeErr(rw, http.StatusBadRequest, "invalid period")
		return
	}
	if err := w.p.sendAnalyticsDigest(r.Context(), req.Period); err != nil {
		w.p.Log.Warn("analytics digest failed", "comp", "telegram", "err", err)
		writeErr(rw, http.StatusBadGateway, "could not send digest")
		return
	}
	writeJSON(rw, map[string]bool{"ok": true, "sent": true})
}

type analyticsCapture struct {
	header http.Header
	body   bytes.Buffer
	status int
}

func (c *analyticsCapture) Header() http.Header         { return c.header }
func (c *analyticsCapture) WriteHeader(n int)           { c.status = n }
func (c *analyticsCapture) Write(b []byte) (int, error) { return c.body.Write(b) }
func (w *webServer) analyticsExport(rw http.ResponseWriter, r *http.Request) {
	table := r.URL.Query().Get("table")
	headers := map[string][]string{
		"domains":  {"dest", "node_id", "node_name", "group_id", "group_name", "up", "down", "total", "conns", "via_xray", "bypassed", "cdn_suspect", "probe_status"},
		"services": {"group_id", "name", "up", "down", "total", "conns", "failed_conns", "reset_conns", "timeout_conns", "tls_fail_conns", "failure_rate_pct", "dns_queries", "servfail_count", "servfail_rate_pct"},
		"clients":  {"client_id", "name", "up", "down", "total", "queries"},
		"edge_qoe": {"node_id", "node_name", "total_conns", "closed_conns", "failed_conns", "refused_conns", "reset_conns", "timeout_conns", "tls_fail_conns", "failure_rate_pct"},
		"dns_qoe":  {"node_id", "node_name", "queries", "hits", "cache_hit_pct", "servfail", "servfail_rate_pct", "p50", "p95", "p99"},
		"abuse":    {"kind", "client_id", "client_name", "distinct_ips", "max_devices", "sample_ips", "total_bytes", "entity_id", "label", "current_value", "previous_value", "ratio", "unit"},
	}
	cols, ok := headers[table]
	if !ok {
		writeErr(rw, http.StatusBadRequest, "invalid table")
		return
	}
	var items []map[string]any
	query := r.URL.Query()
	query.Del("table")
	if table == "domains" {
		query.Set("limit", "200")
	}
	for offset := 0; ; {
		if table == "domains" {
			query.Set("offset", strconv.Itoa(offset))
		}
		req := r.Clone(r.Context())
		u := *r.URL
		u.RawQuery = query.Encode()
		req.URL = &u
		c := &analyticsCapture{header: make(http.Header)}
		if table == "domains" {
			w.analyticsDomains(c, req)
		} else {
			w.analytics(c, req)
		}
		if c.status >= 400 {
			writeErr(rw, c.status, "could not export analytics")
			return
		}
		var data map[string]json.RawMessage
		if err := json.Unmarshal(c.body.Bytes(), &data); err != nil {
			writeErr(rw, http.StatusInternalServerError, "could not export analytics")
			return
		}
		key := table
		if table == "domains" {
			key = "items"
		}
		if table == "dns_qoe" {
			key = "dns_node_qoe"
		}
		if table == "abuse" {
			var a struct {
				IPHopping []map[string]any `json:"ip_hopping"`
				Spikes    []map[string]any `json:"spikes"`
			}
			decoder := json.NewDecoder(bytes.NewReader(data["abuse"]))
			decoder.UseNumber()
			if err := decoder.Decode(&a); err != nil {
				writeErr(rw, http.StatusInternalServerError, "could not export analytics")
				return
			}
			for _, v := range a.IPHopping {
				v["kind"] = "ip_hopping"
				items = append(items, v)
			}
			items = append(items, a.Spikes...)
			break
		}
		var page []map[string]any
		decoder := json.NewDecoder(bytes.NewReader(data[key]))
		decoder.UseNumber()
		if err := decoder.Decode(&page); err != nil {
			writeErr(rw, http.StatusInternalServerError, "could not export analytics")
			return
		}
		items = append(items, page...)
		if table != "domains" || len(page) < 200 || offset+len(page) >= 10000 {
			break
		}
		// Keep the window stable while fetching subsequent pages.
		if offset == 0 {
			var from, to int64
			if json.Unmarshal(data["from"], &from) != nil || json.Unmarshal(data["to"], &to) != nil {
				writeErr(rw, http.StatusInternalServerError, "could not export analytics")
				return
			}
			query.Set("from", strconv.FormatInt(from, 10))
			query.Set("to", strconv.FormatInt(to, 10))
			query.Del("range")
		}
		offset += len(page)
	}
	rw.Header().Set("Content-Type", "text/csv; charset=utf-8")
	rw.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"dns-ui-analytics-%s.csv\"", table))
	out := csv.NewWriter(rw)
	out.Write(cols)
	for _, item := range items {
		row := make([]string, len(cols))
		for i, col := range cols {
			if v, ok := item[col]; ok && v != nil {
				switch x := v.(type) {
				case string:
					row[i] = x
				case []any:
					b, _ := json.Marshal(x)
					row[i] = string(b)
				default:
					row[i] = fmt.Sprint(v)
				}
				trimmed := strings.TrimLeft(row[i], " ")
				if len(row[i]) > 0 && (strings.ContainsRune("=+-@\t\r", rune(row[i][0])) || (len(trimmed) > 0 && strings.ContainsRune("=+-@\t\r", rune(trimmed[0])))) {
					row[i] = "'" + row[i]
				}
			}
		}
		out.Write(row)
	}
	out.Flush()
}
