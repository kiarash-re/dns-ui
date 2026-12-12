package panel

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/logs"
)

func promEsc(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)
	return r.Replace(s)
}

func layerLabel(l int) string {
	switch l {
	case logs.L7:
		return "L7"
	case logs.L4:
		return "L4"
	default:
		return "DIRECT"
	}
}

func rcodeLabel(rc int) string {
	if s, ok := dns.RcodeToString[rc]; ok {
		return s
	}
	return fmt.Sprintf("RCODE_%d", rc)
}

// prometheusMetrics serves GET /metrics in Prometheus text exposition format 0.0.4.
// Requires api.enabled && api.metrics_enabled and a valid superadmin Bearer API token.
func (w *webServer) prometheusMetrics(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		rw.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	apiCfg := config.LoadAPI(w.p.DB)
	if !apiCfg.Enabled || !apiCfg.MetricsEnabled {
		writeErr(rw, http.StatusForbidden, "Prometheus metrics are turned off in Settings > API")
		return
	}
	auth := r.Header.Get("Authorization")
	if !strings.HasPrefix(auth, "Bearer ") {
		writeErr(rw, http.StatusUnauthorized, "Authorization: Bearer <API token> required")
		return
	}
	admin, err := w.p.DB.ResolveToken(strings.TrimSpace(strings.TrimPrefix(auth, "Bearer ")))
	if err != nil {
		writeErr(rw, http.StatusUnauthorized, "invalid token")
		return
	}
	if !isSuperadmin(admin) {
		writeErr(rw, http.StatusForbidden, "superadmin token required for /metrics")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()

	var buf bytes.Buffer
	line := func(format string, args ...any) { fmt.Fprintf(&buf, format+"\n", args...) }

	// 1. DNS queries counter
	localName := "This server"
	nodes, _ := w.p.DB.Nodes()
	nodeNames := map[int64]string{}
	for _, n := range nodes {
		nodeNames[n.ID] = n.Name
		if n.Local && n.Name != "" {
			localName = n.Name
		}
	}

	line("# HELP dnsui_dns_queries_total Total DNS queries handled by the local DNS server.")
	line("# TYPE dnsui_dns_queries_total counter")
	if w.p.DNS != nil {
		counters := w.p.DNS.QueryCounters()
		type qRow struct {
			layer, proto, rcode string
			val                 int64
		}
		rows := make([]qRow, 0, len(counters))
		for k, v := range counters {
			rows = append(rows, qRow{layer: layerLabel(k.Layer), proto: k.Proto, rcode: rcodeLabel(k.Rcode), val: v})
		}
		sort.Slice(rows, func(i, j int) bool {
			if rows[i].layer != rows[j].layer {
				return rows[i].layer < rows[j].layer
			}
			if rows[i].proto != rows[j].proto {
				return rows[i].proto < rows[j].proto
			}
			return rows[i].rcode < rows[j].rcode
		})
		for _, qr := range rows {
			line(`dnsui_dns_queries_total{node="%s",layer="%s",proto="%s",rcode="%s"} %d`,
				promEsc(localName), promEsc(qr.layer), promEsc(qr.proto), promEsc(qr.rcode), qr.val)
		}
	}

	// 2. DNS latency & cache hit ratio (from in-memory query buffer, zero DB cost)
	var p50, p95 float64
	if w.p.Logs != nil {
		qs := w.p.Logs.LastQueries(5000)
		cut := time.Now().Add(-5 * time.Minute).UnixMilli()
		up := make([]int, 0, 256)
		for _, q := range qs {
			if q.TS < cut {
				break
			}
			if q.Layer == logs.Direct && !q.Cache && q.Rcode != dns.RcodeRefused {
				up = append(up, q.MS)
			}
		}
		if len(up) > 0 {
			sort.Ints(up)
			idx := func(f float64) int {
				i := int(float64(len(up)-1) * f)
				if i < 0 {
					i = 0
				}
				return up[i]
			}
			p50 = float64(idx(0.50))
			p95 = float64(idx(0.95))
		}
	}
	line("# HELP dnsui_dns_latency_ms Recent DNS query response latency in milliseconds.")
	line("# TYPE dnsui_dns_latency_ms gauge")
	line(`dnsui_dns_latency_ms{quantile="0.5"} %.3f`, p50)
	line(`dnsui_dns_latency_ms{quantile="0.95"} %.3f`, p95)

	cacheRatio := 0.0
	if w.p.DNS != nil {
		cacheRatio = w.p.DNS.CacheHitRatio()
	}
	line("# HELP dnsui_dns_cache_hit_ratio Upstream DNS cache hit ratio (0 to 1).")
	line("# TYPE dnsui_dns_cache_hit_ratio gauge")
	line("dnsui_dns_cache_hit_ratio %.4f", cacheRatio)

	// 3. Dropped logs counter
	var dropped int64
	if w.p.Logs != nil {
		dropped = w.p.Logs.Dropped()
	}
	line("# HELP dnsui_logs_dropped_total Total log entries dropped due to DB backpressure.")
	line("# TYPE dnsui_logs_dropped_total counter")
	line("dnsui_logs_dropped_total %d", dropped)

	// 4. pgxpool stats
	if w.p.DB != nil && w.p.DB.Pool != nil {
		st := w.p.DB.Pool.Stat()
		line("# HELP dnsui_pgxpool_total_conns Total connections currently in pgxpool.")
		line("# TYPE dnsui_pgxpool_total_conns gauge")
		line("dnsui_pgxpool_total_conns %d", st.TotalConns())
		line("# HELP dnsui_pgxpool_acquired_conns Currently acquired connections in pgxpool.")
		line("# TYPE dnsui_pgxpool_acquired_conns gauge")
		line("dnsui_pgxpool_acquired_conns %d", st.AcquiredConns())
		line("# HELP dnsui_pgxpool_idle_conns Currently idle connections in pgxpool.")
		line("# TYPE dnsui_pgxpool_idle_conns gauge")
		line("dnsui_pgxpool_idle_conns %d", st.IdleConns())
		line("# HELP dnsui_pgxpool_max_conns Maximum configured connections in pgxpool.")
		line("# TYPE dnsui_pgxpool_max_conns gauge")
		line("dnsui_pgxpool_max_conns %d", st.MaxConns())
	}

	// 5. Node health, CPU, RAM, Disk & Xray metrics
	line("# HELP dnsui_node_up Whether the node is healthy (1) or down (0).")
	line("# TYPE dnsui_node_up gauge")
	var cpuLines, ramLines, diskLines, xrayUpLines, xrayDelayLines []string
	xrayCfg := config.LoadXray(w.p.DB)
	delayByTag := map[string]int{}
	for _, o := range xrayCfg.Outbounds {
		if o.DelayMS > 0 {
			delayByTag[o.Tag] = o.DelayMS
		}
	}
	for _, n := range nodes {
		if !n.Enabled {
			continue
		}
		var lv Live
		if w.p.nodes != nil {
			lv = w.p.nodes.live(n)
		}
		up := 0
		if lv.Status == "ok" {
			up = 1
		}
		nm := promEsc(n.Name)
		line(`dnsui_node_up{node="%s"} %d`, nm, up)
		if lv.Sys != nil {
			cpuLines = append(cpuLines, fmt.Sprintf(`dnsui_node_cpu_percent{node="%s"} %.2f`, nm, lv.Sys.CPUPct))
			ramPct := 0.0
			if lv.Sys.MemTotal > 0 {
				ramPct = 100 * float64(lv.Sys.MemUsed) / float64(lv.Sys.MemTotal)
			}
			ramLines = append(ramLines, fmt.Sprintf(`dnsui_node_ram_percent{node="%s"} %.2f`, nm, ramPct))
			diskPct := 0.0
			if lv.Sys.DiskTotal > 0 {
				diskPct = 100 * float64(lv.Sys.DiskUsed) / float64(lv.Sys.DiskTotal)
			}
			diskLines = append(diskLines, fmt.Sprintf(`dnsui_node_disk_percent{node="%s"} %.2f`, nm, diskPct))
		}
		if n.Xray {
			xup := 0
			activeTag := ""
			if lv.Xray != nil && lv.Xray.Running {
				xup = 1
				activeTag = lv.Xray.ActiveTag
			}
			xrayUpLines = append(xrayUpLines, fmt.Sprintf(`dnsui_xray_up{node="%s"} %d`, nm, xup))
			if activeTag != "" {
				xrayDelayLines = append(xrayDelayLines, fmt.Sprintf(`dnsui_xray_active_outbound_delay_ms{node="%s",tag="%s"} %d`, nm, promEsc(activeTag), delayByTag[activeTag]))
			}
		}
	}
	line("# HELP dnsui_node_cpu_percent Node CPU usage percentage.")
	line("# TYPE dnsui_node_cpu_percent gauge")
	for _, s := range cpuLines {
		line("%s", s)
	}
	line("# HELP dnsui_node_ram_percent Node RAM usage percentage.")
	line("# TYPE dnsui_node_ram_percent gauge")
	for _, s := range ramLines {
		line("%s", s)
	}
	line("# HELP dnsui_node_disk_percent Node disk usage percentage.")
	line("# TYPE dnsui_node_disk_percent gauge")
	for _, s := range diskLines {
		line("%s", s)
	}
	line("# HELP dnsui_xray_up Whether Xray-core is running on the node (1) or not (0).")
	line("# TYPE dnsui_xray_up gauge")
	for _, s := range xrayUpLines {
		line("%s", s)
	}
	line("# HELP dnsui_xray_active_outbound_delay_ms Last measured delay of the active Xray outbound in ms.")
	line("# TYPE dnsui_xray_active_outbound_delay_ms gauge")
	for _, s := range xrayDelayLines {
		line("%s", s)
	}

	// 6. Node traffic bytes (direct vs xray) from roll_outbound_traffic
	line("# HELP dnsui_node_traffic_bytes_total Cumulative traffic bytes by node, direction, and route_type (direct vs xray).")
	line("# TYPE dnsui_node_traffic_bytes_total counter")
	if w.p.DB != nil && w.p.DB.Pool != nil {
		rows, err := w.p.DB.Pool.Query(ctx, `SELECT node_id, via_xray, COALESCE(SUM(up),0)::bigint, COALESCE(SUM(down),0)::bigint
			FROM roll_outbound_traffic GROUP BY node_id, via_xray ORDER BY node_id, via_xray`)
		if err == nil {
			for rows.Next() {
				var nid, upB, downB int64
				var viaXray bool
				if rows.Scan(&nid, &viaXray, &upB, &downB) == nil {
					nm := nodeNames[nid]
					if nm == "" {
						nm = fmt.Sprintf("node-%d", nid)
					}
					rt := "direct"
					if viaXray {
						rt = "xray"
					}
					line(`dnsui_node_traffic_bytes_total{node="%s",direction="up",route_type="%s"} %d`, promEsc(nm), rt, upB)
					line(`dnsui_node_traffic_bytes_total{node="%s",direction="down",route_type="%s"} %d`, promEsc(nm), rt, downB)
				}
			}
			rows.Close()
		}
	}

	// 7. Client lifecycle status counts
	counts := map[string]int{"active": 0, "on_hold": 0, "disabled": 0, "expired": 0, "limited": 0}
	if cs, err := w.p.DB.Clients(); err == nil {
		now := time.Now()
		for _, c := range cs {
			counts[c.EffectiveStatus(now)]++
		}
	}
	line("# HELP dnsui_clients_total Number of clients by lifecycle status.")
	line("# TYPE dnsui_clients_total gauge")
	for _, st := range []string{"active", "on_hold", "disabled", "expired", "limited"} {
		line(`dnsui_clients_total{status="%s"} %d`, st, counts[st])
	}

	rw.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	rw.Header().Set("Cache-Control", "no-store")
	if r.Method == http.MethodHead {
		rw.WriteHeader(http.StatusOK)
		return
	}
	_, _ = rw.Write(buf.Bytes())
}
