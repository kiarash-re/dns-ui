package store

import (
	"context"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"
)

var analyticsMigration = []string{
	`ALTER TABLE conn_logs ADD COLUMN IF NOT EXISTS outbound_tag TEXT NOT NULL DEFAULT '',
		ADD COLUMN IF NOT EXISTS via_xray BOOLEAN NOT NULL DEFAULT FALSE,
		ADD COLUMN IF NOT EXISTS client_id BIGINT NOT NULL DEFAULT 0`,
	`ALTER TABLE roll_dns ADD COLUMN IF NOT EXISTS udp BIGINT NOT NULL DEFAULT 0,
		ADD COLUMN IF NOT EXISTS tcp BIGINT NOT NULL DEFAULT 0,
		ADD COLUMN IF NOT EXISTS dot BIGINT NOT NULL DEFAULT 0,
		ADD COLUMN IF NOT EXISTS doh BIGINT NOT NULL DEFAULT 0,
		ADD COLUMN IF NOT EXISTS latency BIGINT[] NOT NULL DEFAULT '{}'`,
	`CREATE TABLE IF NOT EXISTS roll_outbound_traffic (
		bucket TIMESTAMPTZ NOT NULL,
		node_id BIGINT NOT NULL,
		outbound_tag TEXT NOT NULL,
		via_xray BOOLEAN NOT NULL,
		up BIGINT NOT NULL,
		down BIGINT NOT NULL,
		conns BIGINT NOT NULL,
		PRIMARY KEY (bucket, node_id, outbound_tag, via_xray)
	)`,
	`CREATE TABLE IF NOT EXISTS roll_domain_traffic (
		bucket TIMESTAMPTZ NOT NULL,
		node_id BIGINT NOT NULL,
		group_id BIGINT NOT NULL,
		dest TEXT NOT NULL,
		via_xray BOOLEAN NOT NULL,
		up BIGINT NOT NULL,
		down BIGINT NOT NULL,
		conns BIGINT NOT NULL,
		PRIMARY KEY (bucket, node_id, group_id, dest, via_xray)
	)`,
	`CREATE TABLE IF NOT EXISTS node_sys_stats (
		ts TIMESTAMPTZ NOT NULL,
		node_id BIGINT NOT NULL,
		cpu_pct REAL NOT NULL,
		mem_pct REAL NOT NULL,
		disk_pct REAL NOT NULL,
		load1 REAL NOT NULL,
		PRIMARY KEY (ts, node_id)
	)`,
}

type aggregateSource struct {
	table, dimensions, totals string
}

var analyticsAggregateSources = []aggregateSource{
	{"roll_dns", "node_id, layer", "n, hits, udp, tcp, dot, doh"},
	{"roll_traffic", "node_id, layer", "up, down, conns"},
	{"roll_outbound_traffic", "node_id, outbound_tag, via_xray", "up, down, conns"},
	{"roll_domain_traffic", "node_id, group_id, dest, via_xray", "up, down, conns"},
}

// DNSLatencyBounds defines the upper bounds in milliseconds for the mergeable DNS histogram.
var DNSLatencyBounds = [...]int{0, 1, 2, 4, 8, 12, 16, 24, 32, 48, 64, 96, 128, 192, 256, 384, 512, 768, 1000, 1500, 2000, 3000, 5000, 10000, 30000, 60000}

func sqlLatencyTotals(column string) string {
	sums := make([]string, len(DNSLatencyBounds))
	for i := range sums {
		sums[i] = fmt.Sprintf("COALESCE(SUM(%s[%d]), 0)::bigint", column, i+1)
	}
	return "ARRAY[" + strings.Join(sums, ",") + "]"
}

func (d *DB) setupAnalyticsAggregates(ctx context.Context) error {
	return RetryTx(ctx, d.Pool, 3, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('dns_ui_analytics'))`); err != nil {
			return err
		}
		for _, source := range analyticsAggregateSources {
			for _, spec := range []struct{ suffix, bucket, schedule string }{
				{"hour", "1 hour", "5 minutes"},
				{"day", "1 day", "30 minutes"},
			} {
				name := source.table + "_" + spec.suffix
				sums := make([]string, 0, 7)
				for _, col := range strings.Split(source.totals, ", ") {
					sums = append(sums, fmt.Sprintf("SUM(%s)::bigint AS %s", col, col))
				}
				if source.table == "roll_dns" {
					sums = append(sums, sqlLatencyTotals("latency")+" AS latency")
				}
				query := fmt.Sprintf(`CREATE MATERIALIZED VIEW IF NOT EXISTS %s
					WITH (timescaledb.continuous, timescaledb.materialized_only = false) AS
					SELECT time_bucket(INTERVAL '%s', bucket) AS bucket, %s, %s
					FROM %s GROUP BY 1, %s WITH NO DATA`,
					name, spec.bucket, source.dimensions, strings.Join(sums, ", "), source.table, source.dimensions)
				if _, err := tx.Exec(ctx, query); err != nil {
					return fmt.Errorf("create continuous aggregate %s: %w", name, err)
				}
				// Start at retained history so existing installations fill their charts after upgrading.
				// Real-time aggregates also expose the unmaterialized tail.
				if _, err := tx.Exec(ctx, `SELECT add_continuous_aggregate_policy($1::regclass,
					start_offset => NULL::interval, end_offset => $2::interval, schedule_interval => $3::interval,
					if_not_exists => TRUE)`, name, spec.bucket, spec.schedule); err != nil {
					return fmt.Errorf("refresh policy for %s: %w", name, err)
				}
			}
		}
		return nil
	})
}
