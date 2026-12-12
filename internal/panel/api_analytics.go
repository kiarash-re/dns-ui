package panel

import (
	"context"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/match"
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

type analyticsLiveData struct {
	System   []analyticsSystem `json:"system"`
	Database analyticsDatabase `json:"database"`
}

type analyticsOutput struct {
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
			Uptime: uptime, RxBPS: sys.RxBPS, TxBPS: sys.TxBPS,
		})
	}
	return out
}

func (p *Panel) analyticsLiveData(nodes []*store.Node, id int64, now time.Time) analyticsLiveData {
	data := analyticsLiveData{
		System:   p.analyticsSystems(nodes, id, now),
		Database: analyticsDatabase{TimescaleDB: p.DB.HasTimescaleDB(), PgBouncer: p.DB.Config.PgBouncer},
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
	for _, n := range nodes {
		out.Nodes = append(out.Nodes, analyticsNode{ID: n.ID, Name: n.Name, Local: n.Local})
	}
	cfg := config.LoadDNS(w.p.DB)
	if len(out.Domains) != 0 && len(cfg.GlobalBypassDomains) != 0 {
		bypass := match.Build([]match.Group{{ID: 1, Domains: cfg.GlobalBypassDomains}}, w.p.geoSite())
		for i := range out.Domains {
			out.Domains[i].Bypassed = bypass.Match(out.Domains[i].Dest) != 0
		}
	}
	writeJSON(rw, out)
}

func (w *webServer) analyticsBypass(rw http.ResponseWriter, r *http.Request) {
	var req struct {
		Domain string `json:"domain"`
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
	changed, err := w.p.DB.AppendDomainBypass(r.Context(), config.KeyDNS, name)
	if err != nil {
		writeErr(rw, http.StatusInternalServerError, "could not save the domain bypass")
		return
	}
	if changed {
		w.p.Rebuild()
		w.audit(r, "change", "Analytics domain bypass added", name, "saved")
	}
	writeJSON(rw, map[string]any{"ok": true, "domain": name, "changed": changed})
}
