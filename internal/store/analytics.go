package store

import (
	"context"
	"fmt"
	"math"
	"time"

	"github.com/jackc/pgx/v5"
)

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

type AnalyticsCost struct {
	Label   string `json:"label"`
	ViaXray bool   `json:"via_xray"`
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
	TS     int64   `json:"ts"`
	QPS    float64 `json:"qps"`
	P50    int     `json:"p50"`
	P95    int     `json:"p95"`
	Hits   int64   `json:"hits"`
	Misses int64   `json:"misses"`
	Direct int64   `json:"direct"`
	L7     int64   `json:"l7"`
	L4     int64   `json:"l4"`
	UDP    int64   `json:"udp"`
	TCP    int64   `json:"tcp"`
	DoT    int64   `json:"dot"`
	DoH    int64   `json:"doh"`
}

type AnalyticsGroup struct {
	ID   int64  `json:"group_id"`
	Name string `json:"name"`
	AnalyticsBytes
}

type AnalyticsClient struct {
	ID   int64  `json:"client_id"`
	Name string `json:"name"`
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
	Traffic      []AnalyticsTraffic    `json:"traffic"`
	Cost         []AnalyticsCost       `json:"cost"`
	Domains      []AnalyticsDomain     `json:"domains"`
	DNS          []AnalyticsDNS        `json:"dns"`
	Groups       []AnalyticsGroup      `json:"groups"`
	Clients      []AnalyticsClient     `json:"clients"`
	ClientStatus AnalyticsClientStatus `json:"client_status"`
	History      []NodeSystemSample    `json:"history"`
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

// AppendDomainBypass updates only the bypass list and deduplicates concurrent insertions.
func (d *DB) AppendDomainBypass(ctx context.Context, key, domain string) (bool, error) {
	tag, err := d.Pool.Exec(ctx, `INSERT INTO settings (key,value)
		VALUES ($1,jsonb_build_object('global_bypass_domains',jsonb_build_array($2::text)))
		ON CONFLICT (key) DO UPDATE SET value=jsonb_set(settings.value,'{global_bypass_domains}',
			COALESCE(NULLIF(settings.value->'global_bypass_domains','null'::jsonb),'[]'::jsonb) || to_jsonb($2::text))
		WHERE NOT COALESCE(settings.value->'global_bypass_domains','[]'::jsonb) ? $2::text`, key, domain)
	return tag.RowsAffected() != 0, err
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
	queries.Queue(`WITH measured AS (
			SELECT COALESCE(NULLIF(outbound_tag,''),'Xray') tag,`+directClass+` direct_class,via_xray,up,down FROM (`+outbound+`) o
		), ranked AS (
			SELECT tag,SUM(up)::bigint up,SUM(down)::bigint down,
				row_number() OVER (ORDER BY SUM(up)+SUM(down) DESC,tag) AS rank
			FROM measured WHERE via_xray GROUP BY tag
		), cost AS (
			SELECT 0 sort_rank, direct_class label,FALSE via_xray,SUM(up)::bigint up,SUM(down)::bigint down
			FROM measured WHERE NOT via_xray GROUP BY direct_class
			UNION ALL SELECT rank,tag,TRUE,up,down FROM ranked WHERE rank <= 8
			UNION ALL SELECT 9,'Other',TRUE,SUM(up)::bigint,SUM(down)::bigint FROM ranked WHERE rank > 8 HAVING COUNT(*)>0
		) SELECT label,via_xray,up,down FROM cost ORDER BY sort_rank,label`, append(args, f.ForeignNodeIDs, f.IranNodeIDs)...)

	domain, domainArgs := d.analyticsSource("roll_domain_traffic", "bucket,node_id,group_id,dest,via_xray,up,down", f)
	queries.Queue(`SELECT dest,node_id,group_id,via_xray,SUM(up)::bigint,SUM(down)::bigint
		FROM (`+domain+`) d WHERE dest<>'' GROUP BY 1,2,3,4
		HAVING SUM(up)+SUM(down)>0 ORDER BY SUM(up)+SUM(down) DESC,dest,node_id,group_id,via_xray LIMIT 50`, domainArgs...)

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

	queries.Queue(`WITH recent AS (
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
	FROM states s LEFT JOIN recent r ON r.client_id=s.id`, f.NodeID)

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
		err := rows.Scan(&v.Label, &v.ViaXray, &v.Up, &v.Down)
		setAnalyticsTotal(&v.AnalyticsBytes)
		return v, err
	})
	if err != nil {
		return report, fmt.Errorf("cost: %w", err)
	}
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
		v.P50, v.P95 = histogramPercentile(histogram, .50), histogramPercentile(histogram, .95)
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
	return report, batch.Close()
}
