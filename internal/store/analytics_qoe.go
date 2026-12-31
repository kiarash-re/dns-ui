package store

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

type AnalyticsOutboundPoint struct {
	TS        int64  `json:"ts"`
	Label     string `json:"label"`
	ViaXray   bool   `json:"via_xray"`
	Transport string `json:"transport,omitempty"`
	Direct    int64  `json:"direct"`
	Xray      int64  `json:"xray"`
	WatTunnel int64  `json:"wattunnel"`
	AnalyticsBytes
}
type AnalyticsDomainShare struct {
	Label   string `json:"label"`
	IsOther bool   `json:"is_other"`
	AnalyticsBytes
}
type AnalyticsClientStatusPoint struct {
	TS int64 `json:"ts"`
	AnalyticsClientStatus
}

type AnalyticsEdgeQoE struct {
	NodeID         int64   `json:"node_id"`
	NodeName       string  `json:"node_name"`
	TotalConns     int64   `json:"total_conns"`
	ClosedConns    int64   `json:"closed_conns"`
	FailedConns    int64   `json:"failed_conns"`
	RefusedConns   int64   `json:"refused_conns"`
	ResetConns     int64   `json:"reset_conns"`
	TimeoutConns   int64   `json:"timeout_conns"`
	TLSFailConns   int64   `json:"tls_fail_conns"`
	FailureRatePct float64 `json:"failure_rate_pct"`
}
type AnalyticsDNSNodeQoE struct {
	NodeID          int64   `json:"node_id"`
	NodeName        string  `json:"node_name"`
	Queries         int64   `json:"queries"`
	Hits            int64   `json:"hits"`
	CacheHitPct     float64 `json:"cache_hit_pct"`
	Servfail        int64   `json:"servfail"`
	ServfailRatePct float64 `json:"servfail_rate_pct"`
	P50             int     `json:"p50"`
	P95             int     `json:"p95"`
	P99             int     `json:"p99"`
}

func (d *DB) AddClientStatusSample(ctx context.Context, ts time.Time, nodeID int64, st AnalyticsClientStatus) error {
	return d.WithWritePermit(ctx, func(ctx context.Context) error {
		_, err := d.Pool.Exec(ctx, `INSERT INTO client_status_stats(ts,node_id,online,active,limited,expired) VALUES ($1,$2,$3,$4,$5,$6) ON CONFLICT (ts,node_id) DO UPDATE SET online=EXCLUDED.online,active=EXCLUDED.active,limited=EXCLUDED.limited,expired=EXCLUDED.expired`, ts.UTC().Truncate(time.Minute), nodeID, st.Online, st.Active, st.Limited, st.Expired)
		return err
	})
}
func (d *DB) CurrentClientStatus(ctx context.Context, nodeID int64) (AnalyticsClientStatus, error) {
	var st AnalyticsClientStatus
	err := d.Pool.QueryRow(ctx, analyticsClientStatusSQL, nodeID).Scan(&st.Online, &st.Active, &st.Limited, &st.Expired)
	return st, err
}

func (d *DB) analyticsQoE(ctx context.Context, f AnalyticsFilter, report *AnalyticsReport) error {
	var q pgx.Batch
	outbound, args := d.analyticsSource("roll_outbound_traffic", "bucket,node_id,outbound_tag,via_xray,up,down", f)
	fc, ic := len(args)+1, len(args)+2
	class := fmt.Sprintf("CASE WHEN node_id=ANY($%d::bigint[]) THEN 'Foreign Direct' WHEN node_id=ANY($%d::bigint[]) THEN 'Iran Direct' ELSE 'Other Direct' END", fc, ic)
	transportExpr := SQLTransportCase("outbound_tag", "via_xray")
	q.Queue(`WITH measured AS (
			SELECT bucket,COALESCE(NULLIF(outbound_tag,''),'Xray') tag,
				CASE WHEN outbound_tag='wt:' THEN 'WatTunnel' ELSE outbound_tag END wt_tag,
				`+class+` direct_class,`+transportExpr+` transport,up,down
			FROM (`+outbound+`) s
		), ranked_xray AS (
			SELECT tag,row_number() OVER (ORDER BY SUM(up)+SUM(down) DESC,tag) rank
			FROM measured WHERE transport='xray' GROUP BY tag
		), ranked_wt AS (
			SELECT wt_tag,row_number() OVER (ORDER BY SUM(up)+SUM(down) DESC,wt_tag) rank
			FROM measured WHERE transport='wattunnel' GROUP BY wt_tag
		)
		SELECT `+analyticsBucket("m.bucket", f.Period)+`,
			CASE
				WHEN m.transport='direct' THEN m.direct_class
				WHEN m.transport='wattunnel' THEN CASE WHEN rw.rank<=8 THEN m.wt_tag ELSE 'WatTunnel' END
				WHEN rx.rank<=8 THEN m.tag
				ELSE 'Other'
			END label,
			(m.transport='xray') AS via_xray,
			m.transport,
			SUM(m.up)::bigint,
			SUM(m.down)::bigint
		FROM measured m
		LEFT JOIN ranked_xray rx ON m.transport='xray' AND rx.tag=m.tag
		LEFT JOIN ranked_wt rw ON m.transport='wattunnel' AND rw.wt_tag=m.wt_tag
		GROUP BY 1,2,3,4 ORDER BY 1,2,3,4`, append(args, f.ForeignNodeIDs, f.IranNodeIDs)...)
	domain, args := d.analyticsSource("roll_domain_traffic", "bucket,node_id,group_id,dest,via_xray,up,down", f)
	q.Queue(`WITH totals AS (SELECT lower(rtrim(trim(dest),'.')) label,SUM(up)::bigint up,SUM(down)::bigint down FROM (`+domain+`) d WHERE trim(dest)<>'' GROUP BY 1), ranked AS (SELECT *,row_number() OVER (ORDER BY up+down DESC,label) rank FROM totals) SELECT CASE WHEN rank<=8 THEN label ELSE 'Other' END,rank>8,SUM(up)::bigint,SUM(down)::bigint FROM ranked GROUP BY 1,2 ORDER BY SUM(up)+SUM(down) DESC,1`, args...)
	// Samples are currently fleet-wide only; a node filter must not silently return fleet data.
	q.Queue(`SELECT `+analyticsBucket("ts", f.Period)+`,AVG(online)::bigint,AVG(active)::bigint,AVG(limited)::bigint,AVG(expired)::bigint FROM client_status_stats WHERE ts >= $1 AND ts < $2 AND node_id=$3 GROUP BY 1 ORDER BY 1`, f.From, f.To, f.NodeID)
	q.Queue(`SELECT `+analyticsBucket("bucket", f.Period)+`,COALESCE(SUM(n) FILTER (WHERE rcode=2),0)::bigint FROM roll_dns WHERE bucket >= $1 AND bucket < $2 AND ($3::bigint=0 OR node_id=$3) GROUP BY 1`, f.From, f.To, f.NodeID)
	q.Queue(`SELECT c.node_id,COALESCE(n.name,''),COUNT(*)::bigint,COUNT(*) FILTER (WHERE result='closed')::bigint,COUNT(*) FILTER (WHERE result='failed')::bigint,COUNT(*) FILTER (WHERE result='refused')::bigint,COUNT(*) FILTER (WHERE result ILIKE '%reset%')::bigint,COUNT(*) FILTER (WHERE result ILIKE '%timeout%')::bigint,COUNT(*) FILTER (WHERE result ILIKE '%tls%')::bigint,COUNT(*) FILTER (WHERE result IN ('failed','refused') OR result ILIKE '%reset%' OR result ILIKE '%timeout%' OR result ILIKE '%tls%')::bigint FROM conn_logs c LEFT JOIN nodes n ON n.id=c.node_id WHERE c.ts >= $1 AND c.ts < $2 AND ($3::bigint=0 OR c.node_id=$3) AND c.layer=1 GROUP BY c.node_id,n.name ORDER BY c.node_id`, f.From, f.To, f.NodeID)
	q.Queue(`SELECT d.node_id,COALESCE(n.name,''),SUM(d.n)::bigint,SUM(d.hits)::bigint,COALESCE(SUM(d.n) FILTER (WHERE d.rcode=2),0)::bigint,`+sqlLatencyTotals("d.latency")+` FROM roll_dns d LEFT JOIN nodes n ON n.id=d.node_id WHERE d.bucket >= $1 AND d.bucket < $2 AND ($3::bigint=0 OR d.node_id=$3) GROUP BY d.node_id,n.name ORDER BY d.node_id`, f.From, f.To, f.NodeID)
	batch := d.Pool.SendBatch(ctx, &q)
	defer batch.Close()
	var err error
	report.OutboundSeries, err = analyticsRows(batch, func(rows pgx.Rows) (AnalyticsOutboundPoint, error) {
		var v AnalyticsOutboundPoint
		var ts time.Time
		e := rows.Scan(&ts, &v.Label, &v.ViaXray, &v.Transport, &v.Up, &v.Down)
		v.TS = ts.UnixMilli()
		setAnalyticsTotal(&v.AnalyticsBytes)
		switch v.Transport {
		case TransportWatTunnel:
			v.WatTunnel = v.Total
		case TransportXray:
			v.Xray = v.Total
		default:
			v.Direct = v.Total
		}
		return v, e
	})
	if err != nil {
		return fmt.Errorf("outbound series: %w", err)
	}
	report.DomainBreakdown, err = analyticsRows(batch, func(rows pgx.Rows) (AnalyticsDomainShare, error) {
		var v AnalyticsDomainShare
		e := rows.Scan(&v.Label, &v.IsOther, &v.Up, &v.Down)
		setAnalyticsTotal(&v.AnalyticsBytes)
		return v, e
	})
	if err != nil {
		return fmt.Errorf("domain breakdown: %w", err)
	}
	report.ClientStatusHistory, err = analyticsRows(batch, func(rows pgx.Rows) (AnalyticsClientStatusPoint, error) {
		var v AnalyticsClientStatusPoint
		var ts time.Time
		e := rows.Scan(&ts, &v.Online, &v.Active, &v.Limited, &v.Expired)
		v.TS = ts.UnixMilli()
		return v, e
	})
	if err != nil {
		return fmt.Errorf("status history: %w", err)
	}
	rows, err := batch.Query()
	if err != nil {
		return fmt.Errorf("dns failures: %w", err)
	}
	failures := map[int64]int64{}
	for rows.Next() {
		var ts time.Time
		var n int64
		if err = rows.Scan(&ts, &n); err != nil {
			rows.Close()
			return err
		}
		failures[ts.UnixMilli()] = n
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	for i := range report.DNS {
		v := &report.DNS[i]
		v.Servfail = failures[v.TS]
		if total := v.Hits + v.Misses; total > 0 {
			v.ServfailPct = 100 * float64(v.Servfail) / float64(total)
		}
	}
	report.EdgeQoE, err = analyticsRows(batch, func(rows pgx.Rows) (AnalyticsEdgeQoE, error) {
		var v AnalyticsEdgeQoE
		var anyFail int64
		e := rows.Scan(&v.NodeID, &v.NodeName, &v.TotalConns, &v.ClosedConns, &v.FailedConns, &v.RefusedConns, &v.ResetConns, &v.TimeoutConns, &v.TLSFailConns, &anyFail)
		if v.TotalConns > 0 {
			v.FailureRatePct = min(100, 100*float64(anyFail)/float64(v.TotalConns))
		}
		return v, e
	})
	if err != nil {
		return fmt.Errorf("edge qoe: %w", err)
	}
	report.DNSNodeQoE, err = analyticsRows(batch, func(rows pgx.Rows) (AnalyticsDNSNodeQoE, error) {
		var v AnalyticsDNSNodeQoE
		var h []int64
		e := rows.Scan(&v.NodeID, &v.NodeName, &v.Queries, &v.Hits, &v.Servfail, &h)
		if v.Queries > 0 {
			v.CacheHitPct = 100 * float64(v.Hits) / float64(v.Queries)
			v.ServfailRatePct = 100 * float64(v.Servfail) / float64(v.Queries)
		}
		v.P50 = histogramPercentile(h, .5)
		v.P95 = histogramPercentile(h, .95)
		v.P99 = histogramPercentile(h, .99)
		return v, e
	})
	if err != nil {
		return fmt.Errorf("dns node qoe: %w", err)
	}
	return batch.Close()
}

type AnalyticsServiceQoE struct {
	GroupID int64  `json:"group_id"`
	Name    string `json:"name"`
	AnalyticsBytes
	Conns           int64   `json:"conns"`
	FailedConns     int64   `json:"failed_conns"`
	ResetConns      int64   `json:"reset_conns"`
	TimeoutConns    int64   `json:"timeout_conns"`
	TLSFailConns    int64   `json:"tls_fail_conns"`
	FailureRatePct  float64 `json:"failure_rate_pct"`
	DNSQueries      int64   `json:"dns_queries"`
	ServfailCount   int64   `json:"servfail_count"`
	ServfailRatePct float64 `json:"servfail_rate_pct"`
}
type AnalyticsIPHopper struct {
	ClientID    int64    `json:"client_id"`
	ClientName  string   `json:"client_name"`
	DistinctIPs int64    `json:"distinct_ips"`
	MaxDevices  int      `json:"max_devices"`
	SampleIPs   []string `json:"sample_ips"`
	TotalBytes  int64    `json:"total_bytes"`
}
type AnalyticsSpike struct {
	Kind          string  `json:"kind"`
	EntityID      int64   `json:"entity_id"`
	Label         string  `json:"label"`
	CurrentValue  int64   `json:"current_value"`
	PreviousValue int64   `json:"previous_value"`
	Ratio         float64 `json:"ratio"`
	Unit          string  `json:"unit"`
}
type AnalyticsAbuseReport struct {
	IPHopping []AnalyticsIPHopper `json:"ip_hopping"`
	Spikes    []AnalyticsSpike    `json:"spikes"`
}

func (d *DB) analyticsDetails(ctx context.Context, f AnalyticsFilter, report *AnalyticsReport) error {
	var q pgx.Batch
	q.Queue(`WITH raw_dns AS (SELECT client, COUNT(*)::bigint n FROM dns_logs WHERE ts >= $1 AND ts < $2 AND ($3::bigint=0 OR node_id=$3) GROUP BY client), dns AS (SELECT COALESCE(c.id,0) id, CASE WHEN c.id IS NULL THEN r.client ELSE '' END ip, COALESCE(c.name,r.client) name, SUM(r.n)::bigint n FROM raw_dns r LEFT JOIN LATERAL (SELECT id,name FROM clients WHERE (auth_ip<>'' AND auth_ip=r.client) OR ips ? r.client ORDER BY id LIMIT 1) c ON true GROUP BY 1,2,3), traffic AS (SELECT client_id,CASE WHEN client_id=0 THEN client ELSE '' END ip,SUM(up)::bigint up,SUM(down)::bigint down FROM conn_logs WHERE ts >= $1 AND ts < $2 AND ($3::bigint=0 OR node_id=$3) GROUP BY 1,2) SELECT d.id,d.name,d.n,COALESCE(t.up,0),COALESCE(t.down,0) FROM dns d LEFT JOIN traffic t ON t.client_id=d.id AND t.ip=d.ip ORDER BY d.n DESC,d.name`, f.From, f.To, f.NodeID)
	q.Queue(`WITH traffic AS (SELECT group_id,SUM(up)::bigint up,SUM(down)::bigint down FROM roll_domain_traffic WHERE bucket >= $1 AND bucket < $2 AND ($3::bigint=0 OR node_id=$3) AND group_id<>0 GROUP BY group_id), conns AS (SELECT group_id,COUNT(*)::bigint n,COUNT(*) FILTER (WHERE result IN ('failed','refused'))::bigint failed,COUNT(*) FILTER (WHERE result ILIKE '%reset%')::bigint reset,COUNT(*) FILTER (WHERE result ILIKE '%timeout%')::bigint timeout,COUNT(*) FILTER (WHERE result ILIKE '%tls%')::bigint tls,COUNT(*) FILTER (WHERE result IN ('failed','refused') OR result ILIKE '%reset%' OR result ILIKE '%timeout%' OR result ILIKE '%tls%')::bigint any_fail FROM conn_logs WHERE ts >= $1 AND ts < $2 AND ($3::bigint=0 OR node_id=$3) AND group_id<>0 GROUP BY group_id), dns AS (SELECT group_id,SUM(n)::bigint n,COALESCE(SUM(n) FILTER (WHERE rcode=2),0)::bigint servfail FROM roll_dns WHERE bucket >= $1 AND bucket < $2 AND ($3::bigint=0 OR node_id=$3) AND group_id<>0 GROUP BY group_id), ids AS (SELECT group_id FROM traffic UNION SELECT group_id FROM conns UNION SELECT group_id FROM dns) SELECT ids.group_id,COALESCE(g.name,''),COALESCE(t.up,0),COALESCE(t.down,0),COALESCE(c.n,0),COALESCE(c.failed,0),COALESCE(c.reset,0),COALESCE(c.timeout,0),COALESCE(c.tls,0),COALESCE(c.any_fail,0),COALESCE(d.n,0),COALESCE(d.servfail,0) FROM ids LEFT JOIN groups g ON g.id=ids.group_id LEFT JOIN traffic t USING(group_id) LEFT JOIN conns c USING(group_id) LEFT JOIN dns d USING(group_id) ORDER BY COALESCE(t.up,0)+COALESCE(t.down,0) DESC,ids.group_id`, f.From, f.To, f.NodeID)
	q.Queue(`SELECT c.id,c.name,COUNT(DISTINCT l.client)::bigint,c.max_devices,(ARRAY_AGG(DISTINCT l.client))[1:5],COALESCE(SUM(l.up+l.down),0)::bigint FROM conn_logs l JOIN clients c ON c.id=l.client_id WHERE l.ts >= $1 AND l.ts < $2 AND ($3::bigint=0 OR l.node_id=$3) AND l.client_id>0 AND l.client<>'' GROUP BY c.id,c.name,c.max_devices HAVING COUNT(DISTINCT l.client)>GREATEST(COALESCE(c.max_devices,3),3) ORDER BY COUNT(DISTINCT l.client) DESC,c.id LIMIT 20`, f.From, f.To, f.NodeID)
	b := d.Pool.SendBatch(ctx, &q)
	defer b.Close()
	all, err := analyticsRows(b, func(rows pgx.Rows) (AnalyticsClient, error) {
		var v AnalyticsClient
		e := rows.Scan(&v.ID, &v.Name, &v.Queries, &v.Up, &v.Down)
		setAnalyticsTotal(&v.AnalyticsBytes)
		return v, e
	})
	if err != nil {
		return fmt.Errorf("client DNS: %w", err)
	}
	report.ClientsByDNS = make([]AnalyticsClient, 0, 10)
	for _, v := range all {
		if len(report.ClientsByDNS) < 10 {
			report.ClientsByDNS = append(report.ClientsByDNS, v)
		}
		for i := range report.Clients {
			if (v.ID > 0 && report.Clients[i].ID == v.ID) || (v.ID == 0 && report.Clients[i].ID == 0 && report.Clients[i].Name == v.Name) {
				report.Clients[i].Queries = v.Queries
			}
		}
	}
	report.Services, err = analyticsRows(b, func(rows pgx.Rows) (AnalyticsServiceQoE, error) {
		var v AnalyticsServiceQoE
		var anyFail int64
		e := rows.Scan(&v.GroupID, &v.Name, &v.Up, &v.Down, &v.Conns, &v.FailedConns, &v.ResetConns, &v.TimeoutConns, &v.TLSFailConns, &anyFail, &v.DNSQueries, &v.ServfailCount)
		setAnalyticsTotal(&v.AnalyticsBytes)
		if v.Conns > 0 {
			v.FailureRatePct = min(100, 100*float64(anyFail)/float64(v.Conns))
		}
		if v.DNSQueries > 0 {
			v.ServfailRatePct = min(100, 100*float64(v.ServfailCount)/float64(v.DNSQueries))
		}
		return v, e
	})
	if err != nil {
		return fmt.Errorf("services: %w", err)
	}
	report.Abuse.IPHopping, err = analyticsRows(b, func(rows pgx.Rows) (AnalyticsIPHopper, error) {
		var v AnalyticsIPHopper
		e := rows.Scan(&v.ClientID, &v.ClientName, &v.DistinctIPs, &v.MaxDevices, &v.SampleIPs, &v.TotalBytes)
		return v, e
	})
	if err != nil {
		return fmt.Errorf("IP hopping: %w", err)
	}
	if err := b.Close(); err != nil {
		return err
	}
	if err := d.analyticsSpikes(ctx, f, report); err != nil {
		return err
	}
	return d.analyticsComparison(ctx, f, report)
}

func (d *DB) analyticsSpikes(ctx context.Context, f AnalyticsFilter, report *AnalyticsReport) error {
	span := f.To.Sub(f.From)
	if span > 30*24*time.Hour {
		span = 30 * 24 * time.Hour
	}
	previous := f.From.Add(-span)
	var batch pgx.Batch
	batch.Queue(`WITH vals AS (SELECT client_id id,CASE WHEN client_id=0 THEN client ELSE '' END ip,COALESCE(SUM(up+down) FILTER (WHERE ts >= $2),0)::bigint cur,COALESCE(SUM(up+down) FILTER (WHERE ts < $2),0)::bigint prev FROM conn_logs WHERE ts >= $1 AND ts < $3 AND ($4::bigint=0 OR node_id=$4) GROUP BY 1,2) SELECT v.id,COALESCE(c.name,NULLIF(v.ip,''),v.id::text),v.cur,v.prev FROM vals v LEFT JOIN clients c ON c.id=v.id WHERE v.cur>=52428800 AND v.prev>0 AND v.cur::numeric/v.prev>=3 ORDER BY v.cur::numeric/v.prev DESC,v.cur DESC LIMIT 10`, previous, f.From, f.To, f.NodeID)
	batch.Queue(`WITH vals AS (SELECT dest,COALESCE(SUM(up+down) FILTER (WHERE bucket >= $2),0)::bigint cur,COALESCE(SUM(up+down) FILTER (WHERE bucket < $2),0)::bigint prev FROM roll_domain_traffic WHERE bucket >= $1 AND bucket < $3 AND ($4::bigint=0 OR node_id=$4) AND dest<>'' GROUP BY dest) SELECT 0::bigint,dest,cur,prev FROM vals WHERE cur>=104857600 AND prev>0 AND cur::numeric/prev>=3 ORDER BY cur::numeric/prev DESC,cur DESC LIMIT 10`, previous, f.From, f.To, f.NodeID)
	batch.Queue(`WITH raw_dns AS (SELECT client,COUNT(*) FILTER (WHERE ts >= $2)::bigint cur,COUNT(*) FILTER (WHERE ts < $2)::bigint prev FROM dns_logs WHERE ts >= $1 AND ts < $3 AND ($4::bigint=0 OR node_id=$4) GROUP BY client), vals AS (SELECT COALESCE(c.id,0) id,COALESCE(c.name,r.client) label,SUM(r.cur)::bigint cur,SUM(r.prev)::bigint prev FROM raw_dns r LEFT JOIN LATERAL (SELECT id,name FROM clients WHERE (auth_ip<>'' AND auth_ip=r.client) OR ips ? r.client ORDER BY id LIMIT 1) c ON true GROUP BY 1,2) SELECT id,label,cur,prev FROM vals WHERE cur>=500 AND prev>0 AND cur::numeric/prev>=3 ORDER BY cur::numeric/prev DESC,cur DESC LIMIT 10`, previous, f.From, f.To, f.NodeID)
	b := d.Pool.SendBatch(ctx, &batch)
	defer b.Close()
	report.Abuse.Spikes = []AnalyticsSpike{}
	for _, spec := range []struct{ kind, unit string }{{"client_traffic", "bytes"}, {"domain_traffic", "bytes"}, {"client_dns", "queries"}} {
		rows, err := analyticsRows(b, func(rows pgx.Rows) (AnalyticsSpike, error) {
			v := AnalyticsSpike{Kind: spec.kind, Unit: spec.unit}
			e := rows.Scan(&v.EntityID, &v.Label, &v.CurrentValue, &v.PreviousValue)
			if v.PreviousValue > 0 {
				v.Ratio = float64(v.CurrentValue) / float64(v.PreviousValue)
			}
			return v, e
		})
		if err != nil {
			return fmt.Errorf("%s spikes: %w", spec.kind, err)
		}
		report.Abuse.Spikes = append(report.Abuse.Spikes, rows...)
	}
	return b.Close()
}

type AnalyticsComparison struct {
	PrevFrom              int64    `json:"prev_from"`
	PrevTo                int64    `json:"prev_to"`
	TotalBytes            int64    `json:"total_bytes"`
	PrevTotalBytes        int64    `json:"prev_total_bytes"`
	TotalBytesDeltaPct    *float64 `json:"total_bytes_delta_pct"`
	ExpensiveBytes        int64    `json:"expensive_bytes"`
	PrevExpensiveBytes    int64    `json:"prev_expensive_bytes"`
	ExpensiveDeltaPct     *float64 `json:"expensive_delta_pct"`
	DNSQueries            int64    `json:"dns_queries"`
	PrevDNSQueries        int64    `json:"prev_dns_queries"`
	DNSQueriesDeltaPct    *float64 `json:"dns_queries_delta_pct"`
	CacheHitPct           float64  `json:"cache_hit_pct"`
	PrevCacheHitPct       float64  `json:"prev_cache_hit_pct"`
	CacheHitDeltaPct      *float64 `json:"cache_hit_delta_pct"`
	ServfailPct           float64  `json:"servfail_pct"`
	PrevServfailPct       float64  `json:"prev_servfail_pct"`
	ServfailDeltaPct      *float64 `json:"servfail_delta_pct"`
	L7FailurePct          float64  `json:"l7_failure_pct"`
	PrevL7FailurePct      float64  `json:"prev_l7_failure_pct"`
	L7FailureDeltaPct     *float64 `json:"l7_failure_delta_pct"`
	ActiveClients         int64    `json:"active_clients"`
	PrevActiveClients     int64    `json:"prev_active_clients"`
	ActiveClientsDeltaPct *float64 `json:"active_clients_delta_pct"`
}
type comparisonWindow struct{ total, expensive, dns, hits, servfail, conns, failed, clients int64 }

func (d *DB) analyticsComparison(ctx context.Context, f AnalyticsFilter, report *AnalyticsReport) error {
	span := f.To.Sub(f.From)
	if span > 30*24*time.Hour {
		span = 30 * 24 * time.Hour
	}
	// Match analyticsSource's inclusive first minute without counting it in both windows.
	prev := f.From.Add(-span).UTC().Truncate(time.Minute)
	f.From = f.From.UTC().Truncate(time.Minute)
	query := `SELECT (SELECT COALESCE(SUM(up+down),0)::bigint FROM roll_traffic WHERE bucket >= $1 AND bucket < $2 AND ($3::bigint=0 OR node_id=$3)), (SELECT COALESCE(SUM(up+down),0)::bigint FROM roll_outbound_traffic WHERE bucket >= $1 AND bucket < $2 AND ($3::bigint=0 OR node_id=$3) AND (outbound_tag LIKE 'wt:%' OR via_xray OR node_id=ANY($4::bigint[]))), (SELECT COALESCE(SUM(n),0)::bigint FROM roll_dns WHERE bucket >= $1 AND bucket < $2 AND ($3::bigint=0 OR node_id=$3)), (SELECT COALESCE(SUM(hits),0)::bigint FROM roll_dns WHERE bucket >= $1 AND bucket < $2 AND ($3::bigint=0 OR node_id=$3)), (SELECT COALESCE(SUM(n),0)::bigint FROM roll_dns WHERE bucket >= $1 AND bucket < $2 AND ($3::bigint=0 OR node_id=$3) AND rcode=2), (SELECT COUNT(*) FROM conn_logs WHERE ts >= $1 AND ts < $2 AND ($3::bigint=0 OR node_id=$3) AND layer=1), (SELECT COUNT(*) FROM conn_logs WHERE ts >= $1 AND ts < $2 AND ($3::bigint=0 OR node_id=$3) AND layer=1 AND (result IN ('failed','refused') OR result ILIKE '%reset%' OR result ILIKE '%timeout%' OR result ILIKE '%tls%')), (SELECT COUNT(DISTINCT CASE WHEN client_id>0 THEN 'id:'||client_id::text ELSE 'ip:'||client END) FROM conn_logs WHERE ts >= $1 AND ts < $2 AND ($3::bigint=0 OR node_id=$3) AND (client_id>0 OR client<>''))`
	var b pgx.Batch
	b.Queue(query, f.From, f.To, f.NodeID, f.IranNodeIDs)
	b.Queue(query, prev, f.From, f.NodeID, f.IranNodeIDs)
	br := d.Pool.SendBatch(ctx, &b)
	defer br.Close()
	var cur, old comparisonWindow
	for _, v := range []*comparisonWindow{&cur, &old} {
		if err := br.QueryRow().Scan(&v.total, &v.expensive, &v.dns, &v.hits, &v.servfail, &v.conns, &v.failed, &v.clients); err != nil {
			return fmt.Errorf("comparison: %w", err)
		}
	}
	rate := func(n, d int64) float64 {
		if d == 0 {
			return 0
		}
		return 100 * float64(n) / float64(d)
	}
	delta := func(a, b int64) *float64 {
		if b == 0 {
			return nil
		}
		v := 100 * float64(a-b) / float64(b)
		return &v
	}
	rateDelta := func(a, b float64, den int64) *float64 {
		if den == 0 {
			return nil
		}
		v := a - b
		return &v
	}
	c := &report.Comparison
	c.PrevFrom = prev.UnixMilli()
	c.PrevTo = f.From.UnixMilli()
	c.TotalBytes = cur.total
	c.PrevTotalBytes = old.total
	c.TotalBytesDeltaPct = delta(cur.total, old.total)
	c.ExpensiveBytes = cur.expensive
	c.PrevExpensiveBytes = old.expensive
	c.ExpensiveDeltaPct = delta(cur.expensive, old.expensive)
	c.DNSQueries = cur.dns
	c.PrevDNSQueries = old.dns
	c.DNSQueriesDeltaPct = delta(cur.dns, old.dns)
	c.CacheHitPct = rate(cur.hits, cur.dns)
	c.PrevCacheHitPct = rate(old.hits, old.dns)
	c.CacheHitDeltaPct = rateDelta(c.CacheHitPct, c.PrevCacheHitPct, old.dns)
	c.ServfailPct = rate(cur.servfail, cur.dns)
	c.PrevServfailPct = rate(old.servfail, old.dns)
	c.ServfailDeltaPct = rateDelta(c.ServfailPct, c.PrevServfailPct, old.dns)
	c.L7FailurePct = rate(cur.failed, cur.conns)
	c.PrevL7FailurePct = rate(old.failed, old.conns)
	c.L7FailureDeltaPct = rateDelta(c.L7FailurePct, c.PrevL7FailurePct, old.conns)
	c.ActiveClients = cur.clients
	c.PrevActiveClients = old.clients
	c.ActiveClientsDeltaPct = delta(cur.clients, old.clients)
	return br.Close()
}
