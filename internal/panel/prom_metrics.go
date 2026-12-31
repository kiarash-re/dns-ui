package panel

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/logs"
	"github.com/Sir-MmD/dns-ui/internal/store"
	"github.com/Sir-MmD/dns-ui/internal/wattunnel"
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
	if w.p.DB == nil || w.p.DB.Pool == nil {
		writeErr(rw, http.StatusServiceUnavailable, "metrics unavailable")
		return
	}
	apiCfg := config.LoadAPI(w.p.DB)
	if !apiCfg.Enabled || !apiCfg.MetricsEnabled {
		writeErr(rw, http.StatusNotFound, "not found")
		return
	}
	tkey := "metrics:" + tryKey(clientIP(r))
	attempt, ok := w.try(tkey)
	if !ok {
		writeErr(rw, http.StatusTooManyRequests, "too many failed attempts, try again later")
		return
	}
	auth := r.Header.Get("Authorization")
	if !strings.HasPrefix(auth, "Bearer ") {
		w.tryFailed(tkey, attempt)
		w.audit(r, "auth", "Metrics scrape failed", "missing bearer token", "fail")
		writeErr(rw, http.StatusUnauthorized, "Authorization: Bearer <API token> required")
		return
	}
	admin, err := w.p.DB.ResolveToken(strings.TrimSpace(strings.TrimPrefix(auth, "Bearer ")))
	if err != nil {
		w.tryFailed(tkey, attempt)
		w.audit(r, "auth", "Metrics scrape failed", "invalid token", "fail")
		writeErr(rw, http.StatusUnauthorized, "invalid token")
		return
	}
	w.tryOK(tkey)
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

	// 3. Dropped logs counter, drop causes, queue depth, and last commit timestamp
	var logStats logs.LogStats
	if w.p.Logs != nil {
		logStats = w.p.Logs.Stats()
	}
	writeLogHealthMetrics(&buf, logStats)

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
	nodeDelays := w.snapshotXrayDelays()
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
				delay := delayByTag[activeTag]
				if perNode, ok := nodeDelays[n.ID]; ok {
					if res, ok := perNode[activeTag]; ok && res.DelayMS > 0 {
						delay = res.DelayMS
					}
				}
				xrayDelayLines = append(xrayDelayLines, fmt.Sprintf(`dnsui_xray_active_outbound_delay_ms{node="%s",tag="%s"} %d`, nm, promEsc(activeTag), delay))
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

	// 6. Node traffic bytes (direct vs xray) from persistent cumulative node_traffic_totals
	var trafficTotals []store.NodeTrafficTotal
	if w.p.DB != nil && w.p.DB.Pool != nil {
		if rows, err := w.p.DB.NodeTrafficTotals(ctx); err == nil {
			trafficTotals = rows
		}
	}
	writeNodeTrafficMetrics(&buf, trafficTotals, nodeNames)

	// 7. Client lifecycle status counts (single SQL GROUP BY query)
	counts := map[string]int{"active": 0, "on_hold": 0, "disabled": 0, "expired": 0, "limited": 0}
	if w.p.DB != nil && w.p.DB.Pool != nil {
		if c, err := w.p.DB.ClientStatusCounts(ctx, time.Now()); err == nil {
			counts = c
		}
	}
	line("# HELP dnsui_clients_total Number of clients by lifecycle status.")
	line("# TYPE dnsui_clients_total gauge")
	for _, st := range []string{"active", "on_hold", "disabled", "expired", "limited"} {
		line(`dnsui_clients_total{status="%s"} %d`, st, counts[st])
	}

	if tunnels, err := w.p.DB.ListWatTunnels(ctx); err == nil {
		writeWatTunnelMetrics(&buf, tunnels)
	}

	rw.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	rw.Header().Set("Cache-Control", "no-store")
	if r.Method == http.MethodHead {
		rw.WriteHeader(http.StatusOK)
		return
	}
	_, _ = rw.Write(buf.Bytes())
}

// Keep missing measurements distinct from measured zeroes. The watchdog's
// end-to-end health takes precedence over the entry-side session status.
type wtSnapshot struct {
	connected *bool
	rtt, loss *float64
	age       *int64
}

func readWTSnapshot(t *store.WatTunnel) wtSnapshot {
	var s wtSnapshot
	var health struct {
		Connected *bool  `json:"connected"`
		Age       *int64 `json:"wg_handshake_age_sec"`
	}
	if json.Unmarshal(t.HealthState, &health) == nil {
		s.connected = health.Connected
		if t.Purpose == wattunnel.PurposeEdgeTraffic && health.Age != nil && *health.Age >= 0 {
			s.age = health.Age
		}
	}
	var stats struct {
		Alive      *bool    `json:"alive"`
		SessionsUp int      `json:"sessions_up"`
		RTT        *float64 `json:"srtt_ms"`
		Loss       *float64 `json:"loss_pct"`
	}
	if json.Unmarshal(t.StatsSnapshot, &stats) == nil {
		if s.connected == nil {
			s.connected = stats.Alive
			if stats.SessionsUp > 0 {
				s.connected = new(true)
			}
		}
		if stats.RTT != nil && *stats.RTT > 0 {
			s.rtt = stats.RTT
		}
		// LiveStats serializes both RTT and loss as zero for an idle session.
		if stats.Loss != nil && *stats.Loss >= 0 && *stats.Loss <= 100 &&
			(*stats.Loss > 0 || stats.RTT == nil || *stats.RTT > 0) {
			s.loss = stats.Loss
		}
	}
	return s
}

func writeWatTunnelMetrics(buf *bytes.Buffer, tunnels []store.WatTunnel) {
	sort.Slice(tunnels, func(i, j int) bool { return tunnels[i].ID < tunnels[j].ID })
	var up, rtt, loss, age bytes.Buffer
	for i := range tunnels {
		t := &tunnels[i]
		if !t.Enabled {
			continue
		}
		labels := fmt.Sprintf(`{tunnel_id="%d",tunnel="%s",carrier="%s",purpose="%s"}`,
			t.ID, promEsc(wtSafeLabel(t.Name, t.PSK)), promEsc(t.Carrier), promEsc(string(t.Purpose)))
		s := readWTSnapshot(t)
		if s.connected != nil {
			connected := 0
			if *s.connected {
				connected = 1
			}
			fmt.Fprintf(&up, "dnsui_wattunnel_up%s %d\n", labels, connected)
		}
		if s.rtt != nil {
			fmt.Fprintf(&rtt, "dnsui_wattunnel_rtt_ms%s %g\n", labels, *s.rtt)
		}
		if s.loss != nil {
			fmt.Fprintf(&loss, "dnsui_wattunnel_loss_pct%s %g\n", labels, *s.loss)
		}
		if s.age != nil {
			fmt.Fprintf(&age, "dnsui_wattunnel_wg_handshake_age_sec%s %d\n", labels, *s.age)
		}
	}
	gauge := func(name, help string, samples *bytes.Buffer) {
		fmt.Fprintf(buf, "# HELP dnsui_wattunnel_%s %s\n# TYPE dnsui_wattunnel_%s gauge\n", name, help, name)
		buf.Write(samples.Bytes())
	}
	gauge("up", "Whether the enabled tunnel is connected.", &up)
	gauge("rtt_ms", "Measured tunnel round-trip time in milliseconds.", &rtt)
	gauge("loss_pct", "Measured tunnel packet loss in percent.", &loss)
	gauge("wg_handshake_age_sec", "Age of the last WireGuard handshake in seconds at the last refresh.", &age)
}

func writeLogHealthMetrics(buf *bytes.Buffer, st logs.LogStats) {
	fmt.Fprintf(buf, "# HELP dnsui_logs_dropped_total Total log entries dropped due to DB backpressure.\n")
	fmt.Fprintf(buf, "# TYPE dnsui_logs_dropped_total counter\n")
	fmt.Fprintf(buf, "dnsui_logs_dropped_total %d\n", st.Dropped)
	fmt.Fprintf(buf, "# HELP dnsui_logs_dropped_by_cause_total Total log entries dropped by cause.\n")
	fmt.Fprintf(buf, "# TYPE dnsui_logs_dropped_by_cause_total counter\n")
	fmt.Fprintf(buf, "dnsui_logs_dropped_by_cause_total{cause=\"queue_full\"} %d\n", st.DroppedQueue)
	fmt.Fprintf(buf, "dnsui_logs_dropped_by_cause_total{cause=\"write_error\"} %d\n", st.DroppedWrite)
	fmt.Fprintf(buf, "# HELP dnsui_logs_queue_length Current number of buffered log events waiting for DB commit.\n")
	fmt.Fprintf(buf, "# TYPE dnsui_logs_queue_length gauge\n")
	fmt.Fprintf(buf, "dnsui_logs_queue_length %d\n", st.QueueLen)
	fmt.Fprintf(buf, "# HELP dnsui_logs_last_commit_timestamp_seconds Unix timestamp of the last successful log batch commit.\n")
	fmt.Fprintf(buf, "# TYPE dnsui_logs_last_commit_timestamp_seconds gauge\n")
	fmt.Fprintf(buf, "dnsui_logs_last_commit_timestamp_seconds %d\n", st.LastCommitUnix)
}

func writeNodeTrafficMetrics(buf *bytes.Buffer, totals []store.NodeTrafficTotal, nodeNames map[int64]string) {
	fmt.Fprintf(buf, "# HELP dnsui_node_traffic_bytes_total Cumulative traffic bytes by node, direction, and route_type (direct vs xray).\n")
	fmt.Fprintf(buf, "# TYPE dnsui_node_traffic_bytes_total counter\n")
	for _, t := range totals {
		nm := nodeNames[t.NodeID]
		if nm == "" {
			nm = fmt.Sprintf("node-%d", t.NodeID)
		}
		rt := "direct"
		if t.ViaXray {
			rt = "xray"
		}
		fmt.Fprintf(buf, "dnsui_node_traffic_bytes_total{node=\"%s\",direction=\"up\",route_type=\"%s\"} %d\n", promEsc(nm), rt, t.Up)
		fmt.Fprintf(buf, "dnsui_node_traffic_bytes_total{node=\"%s\",direction=\"down\",route_type=\"%s\"} %d\n", promEsc(nm), rt, t.Down)
	}
}
