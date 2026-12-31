package store

import (
	"context"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

const analyticsClientStatusSQL = `WITH recent AS (
		SELECT DISTINCT client_id FROM conn_logs WHERE ts >= NOW()-INTERVAL '5 minutes'
			AND ($1::bigint=0 OR node_id=$1) AND client_id<>0 AND result IN ('closed','traffic')
	), states AS (
		SELECT id, enabled, status,
			expires<>'' AND left(expires,10)<to_char(NOW() AT TIME ZONE 'UTC','YYYY-MM-DD') expired,
			limit_gb>0 AND used_bytes>=limit_gb*1000000000 limited FROM clients
	)
	SELECT COUNT(*) FILTER (WHERE r.client_id IS NOT NULL AND enabled AND status<>'disabled' AND status<>'on_hold' AND NOT expired),
		COUNT(*) FILTER (WHERE enabled AND status<>'disabled' AND status<>'on_hold' AND NOT expired AND NOT limited),
		COUNT(*) FILTER (WHERE enabled AND status<>'disabled' AND status<>'on_hold' AND NOT expired AND limited),
		COUNT(*) FILTER (WHERE enabled AND status<>'disabled' AND status<>'on_hold' AND expired)
	FROM states s LEFT JOIN recent r ON r.client_id=s.id`

type AnalyticsFilter struct {
	From, To                    time.Time
	NodeID                      int64
	Period                      time.Duration
	ForeignNodeIDs, IranNodeIDs []int64
}

type AnalyticsBytes struct {
	Up    int64 `json:"up"`
	Down  int64 `json:"down"`
	Total int64 `json:"total"`
}

type AnalyticsTraffic struct {
	TS     int64 `json:"ts"`
	NodeID int64 `json:"node_id"`
	AnalyticsBytes
}

const (
	TransportDirect    = "direct"
	TransportXray      = "xray"
	TransportWatTunnel = "wattunnel"
	WatTunnelTagPrefix = "wt:"
)

// ClassifyTransport classifies outbound traffic into "wattunnel", "xray", or "direct".
// Any outbound tag prefixed with "wt:" is always classified as "wattunnel" regardless of viaXray.
func ClassifyTransport(outboundTag string, viaXray bool) string {
	if strings.HasPrefix(outboundTag, WatTunnelTagPrefix) {
		return TransportWatTunnel
	}
	if viaXray {
		return TransportXray
	}
	return TransportDirect
}

// SQLTransportCase returns a SQL CASE expression matching ClassifyTransport.
func SQLTransportCase(tagCol, viaXrayCol string) string {
	return fmt.Sprintf("CASE WHEN %s LIKE 'wt:%%' THEN '%s' WHEN %s THEN '%s' ELSE '%s' END",
		tagCol, TransportWatTunnel, viaXrayCol, TransportXray, TransportDirect)
}

type AnalyticsTransportSummary struct {
	DirectBytes    int64 `json:"direct_bytes"`
	XrayBytes      int64 `json:"xray_bytes"`
	WatTunnelBytes int64 `json:"wattunnel_bytes"`
	DirectConns    int64 `json:"direct_conns"`
	XrayConns      int64 `json:"xray_conns"`
	WatTunnelConns int64 `json:"wattunnel_conns"`
	DirectUp       int64 `json:"direct_up"`
	DirectDown     int64 `json:"direct_down"`
	XrayUp         int64 `json:"xray_up"`
	XrayDown       int64 `json:"xray_down"`
	WatTunnelUp    int64 `json:"wattunnel_up"`
	WatTunnelDown  int64 `json:"wattunnel_down"`
}

type AnalyticsCost struct {
	Label     string `json:"label"`
	ViaXray   bool   `json:"via_xray"`
	Transport string `json:"transport,omitempty"`
	AnalyticsBytes
}

type AnalyticsDomain struct {
	Dest     string `json:"dest"`
	NodeID   int64  `json:"node_id"`
	GroupID  int64  `json:"group_id"`
	ViaXray  bool   `json:"via_xray"`
	Bypassed bool   `json:"bypassed"`
	AnalyticsBytes
}

type AnalyticsDNS struct {
	TS          int64   `json:"ts"`
	QPS         float64 `json:"qps"`
	P50         int     `json:"p50"`
	P95         int     `json:"p95"`
	P99         int     `json:"p99"`
	Servfail    int64   `json:"servfail"`
	ServfailPct float64 `json:"servfail_pct"`
	Hits        int64   `json:"hits"`
	Misses      int64   `json:"misses"`
	Direct      int64   `json:"direct"`
	L7          int64   `json:"l7"`
	L4          int64   `json:"l4"`
	UDP         int64   `json:"udp"`
	TCP         int64   `json:"tcp"`
	DoT         int64   `json:"dot"`
	DoH         int64   `json:"doh"`
}

type AnalyticsGroup struct {
	ID   int64  `json:"group_id"`
	Name string `json:"name"`
	AnalyticsBytes
}

type AnalyticsClient struct {
	ID      int64  `json:"client_id"`
	Name    string `json:"name"`
	Queries int64  `json:"queries"`
	AnalyticsBytes
}

type AnalyticsClientStatus struct {
	Online  int64 `json:"online"`
	Active  int64 `json:"active"`
	Limited int64 `json:"limited"`
	Expired int64 `json:"expired"`
}

type NodeSystemSample struct {
	TS      int64   `json:"ts"`
	NodeID  int64   `json:"node_id"`
	CPUPct  float64 `json:"cpu_pct"`
	MemPct  float64 `json:"mem_pct"`
	DiskPct float64 `json:"disk_pct"`
	Load1   float64 `json:"load1"`
}

type AnalyticsReport struct {
	TransportSummary    AnalyticsTransportSummary    `json:"transport_summary"`
	EdgeQoE             []AnalyticsEdgeQoE           `json:"edge_qoe"`
	DNSNodeQoE          []AnalyticsDNSNodeQoE        `json:"dns_node_qoe"`
	OutboundSeries      []AnalyticsOutboundPoint     `json:"outbound_series"`
	DomainBreakdown     []AnalyticsDomainShare       `json:"domain_breakdown"`
	Traffic             []AnalyticsTraffic           `json:"traffic"`
	Cost                []AnalyticsCost              `json:"cost"`
	Domains             []AnalyticsDomain            `json:"domains"`
	DNS                 []AnalyticsDNS               `json:"dns"`
	Groups              []AnalyticsGroup             `json:"groups"`
	Clients             []AnalyticsClient            `json:"clients"`
	ClientsByDNS        []AnalyticsClient            `json:"clients_by_dns"`
	Services            []AnalyticsServiceQoE        `json:"services"`
	Abuse               AnalyticsAbuseReport         `json:"abuse"`
	Comparison          AnalyticsComparison          `json:"comparison"`
	ClientStatus        AnalyticsClientStatus        `json:"client_status"`
	ClientStatusHistory []AnalyticsClientStatusPoint `json:"client_status_history"`
	History             []NodeSystemSample           `json:"history"`
}

// AnalyticsStart returns the first retained analytics sample at the selected node.
func (d *DB) AnalyticsStart(ctx context.Context, nodeID int64) (time.Time, error) {
	var start *time.Time
	err := d.Pool.QueryRow(ctx, `SELECT LEAST(
		(SELECT MIN(bucket) FROM roll_dns WHERE ($1=0 OR node_id=$1)),
		(SELECT MIN(bucket) FROM roll_traffic WHERE ($1=0 OR node_id=$1)),
		(SELECT MIN(bucket) FROM roll_domain_traffic WHERE ($1=0 OR node_id=$1)),
		(SELECT MIN(ts) FROM node_sys_stats WHERE ($1=0 OR node_id=$1)))`, nodeID).Scan(&start)
	if err != nil || start == nil {
		return time.Time{}, err
	}
	return start.UTC(), nil
}

// AddNodeSystemSamples updates the latest telemetry for each node's minute.
func (d *DB) AddNodeSystemSamples(ctx context.Context, samples []NodeSystemSample) error {
	if len(samples) == 0 {
		return nil
	}
	ts := make([]time.Time, 0, len(samples))
	ids := make([]int64, 0, len(samples))
	cpu, mem, disk, load := make([]float32, 0, len(samples)), make([]float32, 0, len(samples)), make([]float32, 0, len(samples)), make([]float32, 0, len(samples))
	for _, s := range samples {
		ts = append(ts, time.UnixMilli(s.TS).UTC().Truncate(time.Minute))
		ids = append(ids, s.NodeID)
		cpu, mem, disk, load = append(cpu, float32(s.CPUPct)), append(mem, float32(s.MemPct)), append(disk, float32(s.DiskPct)), append(load, float32(s.Load1))
	}
	return d.WithWritePermit(ctx, func(ctx context.Context) error {
		_, err := d.Pool.Exec(ctx, `INSERT INTO node_sys_stats(ts,node_id,cpu_pct,mem_pct,disk_pct,load1)
			SELECT * FROM UNNEST($1::timestamptz[],$2::bigint[],$3::real[],$4::real[],$5::real[],$6::real[])
			ON CONFLICT (ts,node_id) DO UPDATE SET cpu_pct=EXCLUDED.cpu_pct,mem_pct=EXCLUDED.mem_pct,
				disk_pct=EXCLUDED.disk_pct,load1=EXCLUDED.load1`, ts, ids, cpu, mem, disk, load)
		return err
	})
}

func analyticsBucket(column string, period time.Duration) string {
	switch period {
	case time.Hour:
		return fmt.Sprintf("date_trunc('hour', %s, 'UTC')", column)
	case 24 * time.Hour:
		return fmt.Sprintf("date_trunc('day', %s, 'UTC')", column)
	default:
		return fmt.Sprintf("date_bin(INTERVAL '5 minutes', %s, TIMESTAMPTZ '1970-01-01 00:00:00+00')", column)
	}
}

// analyticsSource uses the continuous aggregate for complete hours/days and the
// minute hypertable for partial buckets on either side. Real-time views include
// recent rows even while their refresh policies are still filling history.
func (d *DB) analyticsSource(table, columns string, f AnalyticsFilter) (string, []any) {
	from := f.From.UTC().Truncate(time.Minute)
	to := f.To.UTC()
	args := []any{from, to, f.NodeID}
	where := "bucket >= $1 AND bucket < $2 AND ($3::bigint=0 OR node_id=$3)"
	raw := "SELECT " + columns + " FROM " + table + " WHERE " + where
	if !d.TimescaleDB || f.Period < time.Hour {
		return raw, args
	}
	start := from.Truncate(f.Period)
	if start.Before(from) {
		start = start.Add(f.Period)
	}
	end := to.Truncate(f.Period)
	if !start.Before(end) {
		return raw, args
	}
	suffix := "_hour"
	if f.Period == 24*time.Hour {
		suffix = "_day"
	}
	return raw + " AND (bucket < $4 OR bucket >= $5) UNION ALL SELECT " + columns + " FROM " +
		table + suffix + " WHERE bucket >= $4 AND bucket < $5 AND ($3::bigint=0 OR node_id=$3)", append(args, start, end)
}

func histogramPercentile(histogram []int64, fraction float64) int {
	var total int64
	for _, n := range histogram {
		total += n
	}
	if total == 0 {
		return 0
	}
	rank := int64(math.Ceil(float64(total) * fraction))
	for i, n := range histogram {
		rank -= n
		if rank <= 0 && i < len(DNSLatencyBounds) {
			return DNSLatencyBounds[i]
		}
	}
	return 0
}

func setAnalyticsTotal(bytes *AnalyticsBytes) { bytes.Total = bytes.Up + bytes.Down }

func analyticsRows[T any](batch pgx.BatchResults, decode func(pgx.Rows) (T, error)) ([]T, error) {
	rows, err := batch.Query()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	values := []T{}
	for rows.Next() {
		v, err := decode(rows)
		if err != nil {
			return nil, err
		}
		values = append(values, v)
	}
	return values, rows.Err()
}

func (d *DB) Analytics(ctx context.Context, f AnalyticsFilter) (AnalyticsReport, error) {
	var queries pgx.Batch
	traffic, args := d.analyticsSource("roll_traffic", "bucket,node_id,up,down", f)
	queries.Queue(`SELECT `+analyticsBucket("bucket", f.Period)+`,node_id,SUM(up)::bigint,SUM(down)::bigint
		FROM (`+traffic+`) t GROUP BY 1,2 ORDER BY 1,2`, args...)

	outbound, args := d.analyticsSource("roll_outbound_traffic", "bucket,node_id,outbound_tag,via_xray,up,down", f)
	foreignArg, iranArg := len(args)+1, len(args)+2
	directClass := fmt.Sprintf("CASE WHEN node_id=ANY($%d::bigint[]) THEN 'Foreign Direct' WHEN node_id=ANY($%d::bigint[]) THEN 'Iran Direct' ELSE 'Other Direct' END", foreignArg, iranArg)
	transportExpr := SQLTransportCase("outbound_tag", "via_xray")
	queries.Queue(`WITH measured AS (
			SELECT COALESCE(NULLIF(outbound_tag,''),'Xray') tag,
				CASE WHEN outbound_tag='wt:' THEN 'WatTunnel' ELSE outbound_tag END wt_tag,
				`+directClass+` direct_class,`+transportExpr+` transport,up,down
			FROM (`+outbound+`) o
		), ranked_xray AS (
			SELECT tag,SUM(up)::bigint up,SUM(down)::bigint down,
				row_number() OVER (ORDER BY SUM(up)+SUM(down) DESC,tag) AS rank
			FROM measured WHERE transport='xray' GROUP BY tag
		), ranked_wt AS (
			SELECT wt_tag,SUM(up)::bigint up,SUM(down)::bigint down,
				row_number() OVER (ORDER BY SUM(up)+SUM(down) DESC,wt_tag) AS rank
			FROM measured WHERE transport='wattunnel' GROUP BY wt_tag
		), cost AS (
			SELECT 0 sort_rank, direct_class label,FALSE via_xray,'direct' transport,SUM(up)::bigint up,SUM(down)::bigint down
			FROM measured WHERE transport='direct' GROUP BY direct_class
			UNION ALL SELECT rank,tag,TRUE,'xray',up,down FROM ranked_xray WHERE rank <= 8
			UNION ALL SELECT 9,'Other',TRUE,'xray',SUM(up)::bigint,SUM(down)::bigint FROM ranked_xray WHERE rank > 8 HAVING COUNT(*)>0
			UNION ALL SELECT 10+rank,wt_tag,FALSE,'wattunnel',up,down FROM ranked_wt WHERE rank <= 8
			UNION ALL SELECT 19,'WatTunnel',FALSE,'wattunnel',SUM(up)::bigint,SUM(down)::bigint FROM ranked_wt WHERE rank > 8 HAVING COUNT(*)>0
		) SELECT label,via_xray,transport,SUM(up)::bigint,SUM(down)::bigint
		FROM cost GROUP BY label,via_xray,transport ORDER BY MIN(sort_rank),label`, append(args, f.ForeignNodeIDs, f.IranNodeIDs)...)

	outboundSummary, outboundSummaryArgs := d.analyticsSource("roll_outbound_traffic", "bucket,node_id,outbound_tag,via_xray,up,down,conns", f)
	queries.Queue(`SELECT
		COALESCE(SUM(up) FILTER (WHERE transport='direct'),0)::bigint,
		COALESCE(SUM(down) FILTER (WHERE transport='direct'),0)::bigint,
		COALESCE(SUM(conns) FILTER (WHERE transport='direct'),0)::bigint,
		COALESCE(SUM(up) FILTER (WHERE transport='xray'),0)::bigint,
		COALESCE(SUM(down) FILTER (WHERE transport='xray'),0)::bigint,
		COALESCE(SUM(conns) FILTER (WHERE transport='xray'),0)::bigint,
		COALESCE(SUM(up) FILTER (WHERE transport='wattunnel'),0)::bigint,
		COALESCE(SUM(down) FILTER (WHERE transport='wattunnel'),0)::bigint,
		COALESCE(SUM(conns) FILTER (WHERE transport='wattunnel'),0)::bigint
	FROM (SELECT `+transportExpr+` AS transport,up,down,conns FROM (`+outboundSummary+`) o) t`, outboundSummaryArgs...)

	domain, domainArgs := d.analyticsSource("roll_domain_traffic", "bucket,node_id,group_id,dest,via_xray,up,down", f)
	queries.Queue(`SELECT dest,node_id,group_id,via_xray,SUM(up)::bigint,SUM(down)::bigint
		FROM (`+domain+`) d WHERE dest<>'' GROUP BY 1,2,3,4
		HAVING SUM(up)+SUM(down)>0 ORDER BY SUM(up)+SUM(down) DESC,dest,node_id,group_id,via_xray LIMIT 200`, domainArgs...)

	dns, args := d.analyticsSource("roll_dns", "bucket,node_id,layer,n,hits,udp,tcp,dot,doh,latency", f)
	queries.Queue(`SELECT `+analyticsBucket("bucket", f.Period)+`,SUM(n)::bigint,SUM(hits)::bigint,
		COALESCE(SUM(n) FILTER (WHERE layer=0),0)::bigint,
		COALESCE(SUM(n) FILTER (WHERE layer=1),0)::bigint,
		COALESCE(SUM(n) FILTER (WHERE layer=2),0)::bigint,
		SUM(udp)::bigint,SUM(tcp)::bigint,SUM(dot)::bigint,SUM(doh)::bigint,`+sqlLatencyTotals("latency")+
		` FROM (`+dns+`) d GROUP BY 1 ORDER BY 1`, args...)

	queries.Queue(`WITH ranked AS (
		SELECT group_id,SUM(up)::bigint up,SUM(down)::bigint down
		FROM (`+domain+`) d WHERE group_id<>0 GROUP BY group_id
		ORDER BY SUM(up)+SUM(down) DESC,group_id LIMIT 20
	) SELECT r.group_id,COALESCE(g.name,''),r.up,r.down
	FROM ranked r LEFT JOIN groups g ON g.id=r.group_id ORDER BY r.up+r.down DESC,r.group_id`, domainArgs...)

	// The range includes connections that finished during it. A raw start-time bound lets
	// Timescale exclude chunks for normal proxy sessions while retaining long open sessions.
	queries.Queue(`WITH ranked AS (
		SELECT client_id,CASE WHEN client_id=0 THEN client ELSE '' END AS ip,
			SUM(up)::bigint up,SUM(down)::bigint down
		FROM conn_logs WHERE ts < $2 AND COALESCE(end_ts,ts) >= $1 AND COALESCE(end_ts,ts) < $2
			AND ($3::bigint=0 OR node_id=$3) AND (up>0 OR down>0)
		GROUP BY 1,2 ORDER BY SUM(up)+SUM(down) DESC,client_id,ip LIMIT 10
	) SELECT r.client_id,COALESCE(c.name,NULLIF(r.ip,''),r.client_id::text),r.up,r.down
	FROM ranked r LEFT JOIN clients c ON c.id=r.client_id ORDER BY r.up+r.down DESC,r.client_id,r.ip`,
		f.From.UTC(), f.To.UTC(), f.NodeID)

	queries.Queue(analyticsClientStatusSQL, f.NodeID)

	queries.Queue(`SELECT `+analyticsBucket("ts", f.Period)+`,node_id,AVG(cpu_pct),AVG(mem_pct),AVG(disk_pct),AVG(load1)
		FROM node_sys_stats WHERE ts >= $1 AND ts < $2 AND ($3::bigint=0 OR node_id=$3)
		GROUP BY 1,2 ORDER BY 1,2`, f.From.UTC(), f.To.UTC(), f.NodeID)

	batch := d.Pool.SendBatch(ctx, &queries)
	defer batch.Close()
	var report AnalyticsReport
	var err error
	report.Traffic, err = analyticsRows(batch, func(rows pgx.Rows) (AnalyticsTraffic, error) {
		var v AnalyticsTraffic
		var ts time.Time
		err := rows.Scan(&ts, &v.NodeID, &v.Up, &v.Down)
		v.TS = ts.UnixMilli()
		setAnalyticsTotal(&v.AnalyticsBytes)
		return v, err
	})
	if err != nil {
		return report, fmt.Errorf("traffic: %w", err)
	}
	report.Cost, err = analyticsRows(batch, func(rows pgx.Rows) (AnalyticsCost, error) {
		var v AnalyticsCost
		err := rows.Scan(&v.Label, &v.ViaXray, &v.Transport, &v.Up, &v.Down)
		setAnalyticsTotal(&v.AnalyticsBytes)
		return v, err
	})
	if err != nil {
		return report, fmt.Errorf("cost: %w", err)
	}
	ts := &report.TransportSummary
	if err := batch.QueryRow().Scan(
		&ts.DirectUp, &ts.DirectDown, &ts.DirectConns,
		&ts.XrayUp, &ts.XrayDown, &ts.XrayConns,
		&ts.WatTunnelUp, &ts.WatTunnelDown, &ts.WatTunnelConns,
	); err != nil {
		return report, fmt.Errorf("transport summary: %w", err)
	}
	ts.DirectBytes = ts.DirectUp + ts.DirectDown
	ts.XrayBytes = ts.XrayUp + ts.XrayDown
	ts.WatTunnelBytes = ts.WatTunnelUp + ts.WatTunnelDown
	report.Domains, err = analyticsRows(batch, func(rows pgx.Rows) (AnalyticsDomain, error) {
		var v AnalyticsDomain
		err := rows.Scan(&v.Dest, &v.NodeID, &v.GroupID, &v.ViaXray, &v.Up, &v.Down)
		setAnalyticsTotal(&v.AnalyticsBytes)
		return v, err
	})
	if err != nil {
		return report, fmt.Errorf("domains: %w", err)
	}
	report.DNS, err = analyticsRows(batch, func(rows pgx.Rows) (AnalyticsDNS, error) {
		var v AnalyticsDNS
		var ts time.Time
		var total int64
		var histogram []int64
		err := rows.Scan(&ts, &total, &v.Hits, &v.Direct, &v.L7, &v.L4, &v.UDP, &v.TCP, &v.DoT, &v.DoH, &histogram)
		v.TS, v.Misses = ts.UnixMilli(), total-v.Hits
		v.P50, v.P95, v.P99 = histogramPercentile(histogram, .50), histogramPercentile(histogram, .95), histogramPercentile(histogram, .99)
		begin, end := ts, ts.Add(f.Period)
		if from := f.From.UTC().Truncate(time.Minute); from.After(begin) {
			begin = from
		}
		if f.To.Before(end) {
			end = f.To
		}
		span := end.Sub(begin).Seconds()
		if span > 0 {
			v.QPS = float64(total) / span
		}
		return v, err
	})
	if err != nil {
		return report, fmt.Errorf("DNS: %w", err)
	}
	report.Groups, err = analyticsRows(batch, func(rows pgx.Rows) (AnalyticsGroup, error) {
		var v AnalyticsGroup
		err := rows.Scan(&v.ID, &v.Name, &v.Up, &v.Down)
		setAnalyticsTotal(&v.AnalyticsBytes)
		return v, err
	})
	if err != nil {
		return report, fmt.Errorf("groups: %w", err)
	}
	report.Clients, err = analyticsRows(batch, func(rows pgx.Rows) (AnalyticsClient, error) {
		var v AnalyticsClient
		err := rows.Scan(&v.ID, &v.Name, &v.Up, &v.Down)
		setAnalyticsTotal(&v.AnalyticsBytes)
		return v, err
	})
	if err != nil {
		return report, fmt.Errorf("clients: %w", err)
	}
	cs := &report.ClientStatus
	if err := batch.QueryRow().Scan(&cs.Online, &cs.Active, &cs.Limited, &cs.Expired); err != nil {
		return report, fmt.Errorf("client status: %w", err)
	}
	report.History, err = analyticsRows(batch, func(rows pgx.Rows) (NodeSystemSample, error) {
		var v NodeSystemSample
		var ts time.Time
		err := rows.Scan(&ts, &v.NodeID, &v.CPUPct, &v.MemPct, &v.DiskPct, &v.Load1)
		v.TS = ts.UnixMilli()
		return v, err
	})
	if err != nil {
		return report, fmt.Errorf("system history: %w", err)
	}
	if err := batch.Close(); err != nil {
		return report, err
	}
	if err := d.analyticsQoE(ctx, f, &report); err != nil {
		return report, err
	}
	if err := d.analyticsDetails(ctx, f, &report); err != nil {
		return report, err
	}
	return report, nil
}

type DomainTrafficFilter struct {
	From, To time.Time
	NodeID   int64
	GroupID  int64
	Layer    string // "", "l7", "l4", "xray", "direct"
	Search   string
	Exact    string
	Limit    int // default 50, max 500
	Offset   int
}

type DomainTrafficRow struct {
	Dest            string   `json:"dest"`
	NodeID          int64    `json:"node_id"`
	GroupID         int64    `json:"group_id"`
	GroupName       string   `json:"group_name,omitempty"`
	ViaXray         bool     `json:"via_xray"`
	Bypassed        bool     `json:"bypassed"`
	Up              int64    `json:"up"`
	Down            int64    `json:"down"`
	Total           int64    `json:"total"`
	Conns           int64    `json:"conns"`
	L4Samples       int64    `json:"l4_samples"`
	AvgBytesPerConn *float64 `json:"avg_bytes_per_conn"`
	ProbeStatus     string   `json:"probe_status,omitempty"`
	ProbeCheckedAt  int64    `json:"probe_checked_at,omitempty"`
}

type DomainTrafficPage struct {
	Items  []DomainTrafficRow `json:"items"`
	Total  int                `json:"total"`
	Limit  int                `json:"limit"`
	Offset int                `json:"offset"`
}

func normalizeDomainTrafficFilter(f DomainTrafficFilter) (int, int, string) {
	limit := f.Limit
	if limit <= 0 {
		limit = 50
	}
	if limit > 500 {
		limit = 500
	}
	offset := f.Offset
	if offset < 0 {
		offset = 0
	}
	layer := strings.ToLower(strings.TrimSpace(f.Layer))
	return limit, offset, layer
}

func computeAvgBytesPerConn(total, conns int64) *float64 {
	if conns <= 0 {
		return nil
	}
	v := float64(total) / float64(conns)
	return &v
}

// DomainTraffic returns paginated per-domain traffic enriched with group names,
// separate closed L7 connection and L4 sample counts, and domain probe status.
func (d *DB) DomainTraffic(ctx context.Context, f DomainTrafficFilter) (DomainTrafficPage, error) {
	limit, offset, layer := normalizeDomainTrafficFilter(f)
	page := DomainTrafficPage{
		Items:  []DomainTrafficRow{},
		Limit:  limit,
		Offset: offset,
	}

	to := f.To.UTC()
	if to.IsZero() {
		to = time.Now().UTC()
	}
	from := f.From.UTC()
	if from.IsZero() {
		from = to.Add(-24 * time.Hour)
	}

	period := 5 * time.Minute
	span := to.Sub(from)
	if span >= 7*24*time.Hour {
		period = 24 * time.Hour
	} else if span >= 6*time.Hour {
		period = time.Hour
	}

	domainSrc, args := d.analyticsSource("roll_domain_traffic", "bucket,node_id,group_id,dest,via_xray,up,down", AnalyticsFilter{
		From:   from,
		To:     to,
		NodeID: f.NodeID,
		Period: period,
	})
	bind := func(v any) string {
		args = append(args, v)
		return fmt.Sprintf("$%d", len(args))
	}

	aggConds := []string{"dest <> ''"}
	connConds := []string{
		"dest <> ''",
		"($3::bigint = 0 OR node_id = $3)",
	}
	connFromPH := bind(from)
	connToPH := bind(to)
	connConds = append(connConds,
		fmt.Sprintf("ts < %s", connToPH),
		fmt.Sprintf("COALESCE(end_ts, ts) >= %s", connFromPH),
		fmt.Sprintf("COALESCE(end_ts, ts) < %s", connToPH),
	)

	if f.GroupID > 0 {
		groupPH := bind(f.GroupID)
		aggConds = append(aggConds, "group_id = "+groupPH)
		connConds = append(connConds, "group_id = "+groupPH)
	}
	if s := normalizeProbeDomain(f.Exact); s != "" {
		ph := bind(s)
		aggConds = append(aggConds, "lower(rtrim(trim(dest), '.')) = "+ph)
		connConds = append(connConds, "lower(rtrim(trim(dest), '.')) = "+ph)
	}
	if s := strings.TrimSpace(f.Search); s != "" {
		searchPH := bind("%" + escapeLikePattern(s) + "%")
		aggConds = append(aggConds, fmt.Sprintf(`dest ILIKE %s ESCAPE '\'`, searchPH))
		connConds = append(connConds, fmt.Sprintf(`dest ILIKE %s ESCAPE '\'`, searchPH))
	}
	switch layer {
	case "xray":
		aggConds = append(aggConds, "via_xray = TRUE")
		connConds = append(connConds, "via_xray = TRUE")
	case "direct":
		aggConds = append(aggConds, "via_xray = FALSE")
		connConds = append(connConds, "via_xray = FALSE")
	}

	layerWhere := ""
	switch layer {
	case "l7":
		layerWhere = " WHERE (COALESCE(cs.conns, 0) > 0 OR (COALESCE(cs.l4_samples, 0) = 0 AND UPPER(COALESCE(g.layer, '')) <> 'L4'))"
	case "l4":
		layerWhere = " WHERE (COALESCE(cs.l4_samples, 0) > 0 OR UPPER(COALESCE(g.layer, '')) = 'L4')"
	}

	cte := `WITH raw_domain AS (` + domainSrc + `),
		agg AS (
			SELECT
				lower(rtrim(trim(dest), '.')) AS dest,
				node_id,
				group_id,
				via_xray,
				SUM(up)::bigint AS up,
				SUM(down)::bigint AS down
			FROM raw_domain
			WHERE ` + strings.Join(aggConds, " AND ") + `
			GROUP BY 1, 2, 3, 4
			HAVING SUM(up) + SUM(down) > 0
		),
		conn_stats AS (
			SELECT
				lower(rtrim(trim(dest), '.')) AS dest,
				node_id,
				group_id,
				via_xray,
				COUNT(*) FILTER (WHERE layer = 1 AND result = 'closed')::bigint AS conns,
				COUNT(*) FILTER (WHERE layer = 2 AND result = 'traffic')::bigint AS l4_samples
			FROM conn_logs
			WHERE ` + strings.Join(connConds, " AND ") + `
			GROUP BY 1, 2, 3, 4
		),
		enriched AS (
			SELECT
				a.dest,
				a.node_id,
				a.group_id,
				COALESCE(g.name, '') AS group_name,
				a.via_xray,
				a.up,
				a.down,
				(a.up + a.down)::bigint AS total,
				COALESCE(cs.conns, 0)::bigint AS conns,
				COALESCE(cs.l4_samples, 0)::bigint AS l4_samples,
				COALESCE(dp.status, '') AS probe_status,
				dp.checked_at AS probe_checked_at
			FROM agg a
			LEFT JOIN groups g ON g.id = a.group_id
			LEFT JOIN conn_stats cs
				ON cs.dest = a.dest
				AND cs.node_id = a.node_id
				AND cs.group_id = a.group_id
				AND cs.via_xray = a.via_xray
			LEFT JOIN domain_probes dp
				ON dp.domain = LOWER(RTRIM(TRIM(a.dest), '.'))` + layerWhere + `
		)`

	countArgs := append([]any(nil), args...)
	limitPH := fmt.Sprintf("$%d", len(args)+1)
	offsetPH := fmt.Sprintf("$%d", len(args)+2)
	pageArgs := append(append([]any(nil), args...), limit, offset)

	var queries pgx.Batch
	queries.Queue(cte+` SELECT COUNT(*)::int FROM enriched`, countArgs...)
	queries.Queue(cte+` SELECT dest, node_id, group_id, group_name, via_xray, up, down, total, conns, l4_samples, probe_status, probe_checked_at
		FROM enriched
		ORDER BY total DESC, dest ASC, node_id ASC, group_id ASC, via_xray ASC
		LIMIT `+limitPH+` OFFSET `+offsetPH, pageArgs...)

	batch := d.Pool.SendBatch(ctx, &queries)
	defer batch.Close()

	if err := batch.QueryRow().Scan(&page.Total); err != nil {
		return page, fmt.Errorf("domain traffic count: %w", err)
	}
	rows, err := analyticsRows(batch, func(rows pgx.Rows) (DomainTrafficRow, error) {
		var (
			r         DomainTrafficRow
			checkedAt *time.Time
		)
		err := rows.Scan(
			&r.Dest,
			&r.NodeID,
			&r.GroupID,
			&r.GroupName,
			&r.ViaXray,
			&r.Up,
			&r.Down,
			&r.Total,
			&r.Conns,
			&r.L4Samples,
			&r.ProbeStatus,
			&checkedAt,
		)
		if err != nil {
			return r, err
		}
		r.AvgBytesPerConn = computeAvgBytesPerConn(r.Total, r.Conns)
		if checkedAt != nil {
			r.ProbeCheckedAt = checkedAt.UTC().UnixMilli()
		}
		return r, nil
	})
	if err != nil {
		return page, fmt.Errorf("domain traffic rows: %w", err)
	}
	page.Items = rows
	return page, batch.Close()
}
