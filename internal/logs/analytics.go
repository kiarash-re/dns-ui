package logs

import (
	"context"
	"strings"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/store"
	"github.com/jackc/pgx/v5"
)

const (
	TransportDirect    = store.TransportDirect
	TransportXray      = store.TransportXray
	TransportWatTunnel = store.TransportWatTunnel
	WatTunnelTagPrefix = store.WatTunnelTagPrefix
)

// ClassifyTransport classifies a connection into "wattunnel", "xray", or "direct".
// Any outboundTag prefixed with "wt:" is always classified as "wattunnel", even when viaXray is false.
func ClassifyTransport(outboundTag string, viaXray bool) string {
	return store.ClassifyTransport(outboundTag, viaXray)
}

// SummarizeTransports aggregates connections into a 3-way transport summary
// using the same rollup eligibility rules as writeConnRollups.
func SummarizeTransports(conns []Conn) store.AnalyticsTransportSummary {
	var s store.AnalyticsTransportSummary
	for _, c := range conns {
		if c.Result != "closed" && c.Up == 0 && c.Down == 0 {
			continue
		}
		var count int64
		if c.Result == "closed" {
			count = 1
		}
		total := c.Up + c.Down
		switch ClassifyTransport(c.OutboundTag, c.ViaXray) {
		case TransportWatTunnel:
			s.WatTunnelUp += c.Up
			s.WatTunnelDown += c.Down
			s.WatTunnelBytes += total
			s.WatTunnelConns += count
		case TransportXray:
			s.XrayUp += c.Up
			s.XrayDown += c.Down
			s.XrayBytes += total
			s.XrayConns += count
		default:
			s.DirectUp += c.Up
			s.DirectDown += c.Down
			s.DirectBytes += total
			s.DirectConns += count
		}
	}
	return s
}

// writeConnRollups records completed L7 traffic and sampled L4 forwarding deltas in
// the same transaction as the raw event. Long L7 connections account at completion.
func writeConnRollups(ctx context.Context, tx pgx.Tx, conns []Conn) error {
	var buckets []time.Time
	var nodes, groups, up, down, counts []int64
	var tags, dests []string
	var viaXray []bool
	for _, c := range conns {
		if c.Result != "closed" && c.Up == 0 && c.Down == 0 {
			continue
		}
		ms := c.End
		if ms == 0 {
			ms = c.TS
		}
		buckets = append(buckets, time.UnixMilli(ms).UTC().Truncate(time.Minute))
		nodes = append(nodes, c.NodeID)
		groups = append(groups, c.GroupID)
		tags = append(tags, c.OutboundTag)
		dests = append(dests, strings.TrimSuffix(strings.ToLower(c.Dest), "."))
		viaXray = append(viaXray, c.ViaXray)
		up, down = append(up, c.Up), append(down, c.Down)
		var count int64
		if c.Result == "closed" {
			count = 1
		}
		counts = append(counts, count)
	}
	if len(buckets) == 0 {
		return nil
	}
	_, err := tx.Exec(ctx, `
		WITH samples AS (
			SELECT * FROM UNNEST($1::timestamptz[], $2::bigint[], $3::bigint[], $4::text[],
				$5::text[], $6::boolean[], $7::bigint[], $8::bigint[], $9::bigint[])
			AS r(bucket,node_id,group_id,outbound_tag,dest,via_xray,up,down,conns)
		), outbounds AS (
			INSERT INTO roll_outbound_traffic (bucket,node_id,outbound_tag,via_xray,up,down,conns)
			SELECT bucket,node_id,outbound_tag,via_xray,SUM(up),SUM(down),SUM(conns)
			FROM samples GROUP BY bucket,node_id,outbound_tag,via_xray
			ON CONFLICT (bucket,node_id,outbound_tag,via_xray) DO UPDATE SET
				up=roll_outbound_traffic.up+EXCLUDED.up,down=roll_outbound_traffic.down+EXCLUDED.down,
				conns=roll_outbound_traffic.conns+EXCLUDED.conns
		), totals AS (
			INSERT INTO node_traffic_totals (node_id,via_xray,up,down)
			SELECT node_id,via_xray,SUM(GREATEST(up,0)),SUM(GREATEST(down,0))
			FROM samples GROUP BY node_id,via_xray
			ON CONFLICT (node_id,via_xray) DO UPDATE SET
				up=node_traffic_totals.up+EXCLUDED.up,down=node_traffic_totals.down+EXCLUDED.down
		)
		INSERT INTO roll_domain_traffic (bucket,node_id,group_id,dest,via_xray,up,down,conns)
		SELECT bucket,node_id,group_id,dest,via_xray,SUM(up),SUM(down),SUM(conns)
		FROM samples GROUP BY bucket,node_id,group_id,dest,via_xray
		ON CONFLICT (bucket,node_id,group_id,dest,via_xray) DO UPDATE SET
			up=roll_domain_traffic.up+EXCLUDED.up,down=roll_domain_traffic.down+EXCLUDED.down,
			conns=roll_domain_traffic.conns+EXCLUDED.conns
	`, buckets, nodes, groups, tags, dests, viaXray, up, down, counts)
	return err
}
