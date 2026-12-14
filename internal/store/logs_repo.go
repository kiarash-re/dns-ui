package store

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// AddPublicUsage increments public-mode traffic usage per IP for the given period in a single UNNEST round-trip.
func (d *DB) AddPublicUsage(ctx context.Context, period string, byIP map[string]int64) error {
	if len(byIP) == 0 {
		return nil
	}
	ips := make([]string, 0, len(byIP))
	bytes := make([]int64, 0, len(byIP))
	for ip, b := range byIP {
		if b == 0 {
			continue
		}
		ips = append(ips, ip)
		bytes = append(bytes, b)
	}
	if len(ips) == 0 {
		return nil
	}

	return d.WithWritePermit(ctx, func(ctx context.Context) error {
		return RetryTx(ctx, d.Pool, 3, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `INSERT INTO public_usage (ip, period, bytes)
				SELECT u.ip, $1, u.bytes
				FROM UNNEST($2::text[], $3::bigint[]) AS u(ip, bytes)
				ON CONFLICT (ip, period) DO UPDATE
				SET bytes = public_usage.bytes + EXCLUDED.bytes`, period, ips, bytes)
			return err
		})
	})
}

// PublicUsageOverLimit returns all IPs whose usage in period is >= minBytes.
func (d *DB) PublicUsageOverLimit(ctx context.Context, period string, minBytes int64) ([]string, error) {
	rows, err := d.Pool.Query(ctx, `SELECT ip FROM public_usage WHERE period = $1 AND bytes >= $2`, period, minBytes)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []string
	for rows.Next() {
		var ip string
		if err := rows.Scan(&ip); err != nil {
			return nil, err
		}
		out = append(out, ip)
	}
	return out, rows.Err()
}

// PrunePublicUsage deletes public_usage records strictly older than beforePeriod.
func (d *DB) PrunePublicUsage(ctx context.Context, beforePeriod string) error {
	_, err := d.Pool.Exec(ctx, `DELETE FROM public_usage WHERE period < $1`, beforePeriod)
	return err
}

// InsertSyslogBatch bulk-inserts system log lines via PostgreSQL COPY.
func (d *DB) InsertSyslogBatch(ctx context.Context, entries []SysEntry) error {
	if len(entries) == 0 {
		return nil
	}
	return d.WithWritePermit(ctx, func(ctx context.Context) error {
		_, err := d.Pool.CopyFrom(
			ctx,
			pgx.Identifier{"syslog"},
			[]string{"ts", "level", "comp", "msg"},
			pgx.CopyFromSlice(len(entries), func(i int) ([]any, error) {
				e := entries[i]
				var ts time.Time
				if e.TS > 0 {
					ts = time.UnixMilli(e.TS).UTC()
				} else {
					ts = time.Now().UTC()
				}
				return []any{ts, e.Level, e.Comp, e.Msg}, nil
			}),
		)
		return err
	})
}

// AuditCount returns the total number of audit entries.
func (d *DB) AuditCount(ctx context.Context) (int, error) {
	var n int
	if err := d.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM audit`).Scan(&n); err != nil {
		return 0, err
	}
	return n, nil
}

// ListAudit returns paginated audit log entries, the next cursor ID (0 if none), and per-kind counts.
func (d *DB) ListAudit(ctx context.Context, before int64, kind, q string, limit int) ([]AuditEntry, int64, map[string]int, error) {
	if limit <= 0 || limit > 5000 {
		limit = 50
	}

	where := []string{"TRUE"}
	args := make([]any, 0, 4)
	argIdx := 1

	if before > 0 {
		where = append(where, fmt.Sprintf("id < $%d", argIdx))
		args = append(args, before)
		argIdx++
	}
	if kind != "" {
		where = append(where, fmt.Sprintf("kind = $%d", argIdx))
		args = append(args, kind)
		argIdx++
	}
	if s := strings.TrimSpace(q); s != "" {
		where = append(where, fmt.Sprintf(`(event ILIKE $%d ESCAPE '\' OR details ILIKE $%d ESCAPE '\' OR ip ILIKE $%d ESCAPE '\')`, argIdx, argIdx, argIdx))
		args = append(args, "%"+escapeLike(s)+"%")
		argIdx++
	}

	args = append(args, limit+1)
	query := fmt.Sprintf(
		`SELECT id, ts, kind, event, details, ip, cc, result FROM audit WHERE %s ORDER BY id DESC LIMIT $%d`,
		strings.Join(where, " AND "), argIdx,
	)

	rows, err := d.Pool.Query(ctx, query, args...)
	if err != nil {
		return nil, 0, nil, err
	}
	defer rows.Close()

	out := []AuditEntry{}
	for rows.Next() {
		var e AuditEntry
		var ts time.Time
		if err := rows.Scan(&e.ID, &ts, &e.Kind, &e.Event, &e.Details, &e.IP, &e.CC, &e.Result); err != nil {
			return nil, 0, nil, err
		}
		e.TS = ts.Unix()
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, nil, err
	}

	var next int64
	if len(out) > limit {
		out = out[:limit]
		next = out[limit-1].ID
	}

	counts := map[string]int{}
	cr, err := d.Pool.Query(ctx, `SELECT kind, COUNT(*) FROM audit GROUP BY kind`)
	if err != nil {
		return out, next, counts, err
	}
	defer cr.Close()
	for cr.Next() {
		var k string
		var n int
		if err := cr.Scan(&k, &n); err != nil {
			return out, next, counts, err
		}
		counts[k] = n
	}
	return out, next, counts, cr.Err()
}

// SyslogWarnCountSince returns the count of warn/error system log lines after since.
func (d *DB) SyslogWarnCountSince(ctx context.Context, since time.Time) (int, error) {
	var n int
	if err := d.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM syslog WHERE level IN ('warn', 'error') AND ts > $1`, since.UTC()).Scan(&n); err != nil {
		return 0, err
	}
	return n, nil
}

// ListSyslog returns paginated system log entries, the next cursor ID, per-level counts, and distinct components.
func (d *DB) ListSyslog(ctx context.Context, before int64, level, comp, q string, limit int) ([]SysEntry, int64, map[string]int, []string, error) {
	if limit <= 0 || limit > 5000 {
		limit = 50
	}

	where := []string{"TRUE"}
	args := make([]any, 0, 5)
	argIdx := 1

	if before > 0 {
		where = append(where, fmt.Sprintf("id < $%d", argIdx))
		args = append(args, before)
		argIdx++
	}
	if level != "" {
		where = append(where, fmt.Sprintf("level = $%d", argIdx))
		args = append(args, level)
		argIdx++
	}
	if comp != "" {
		where = append(where, fmt.Sprintf("comp = $%d", argIdx))
		args = append(args, comp)
		argIdx++
	}
	if s := strings.TrimSpace(q); s != "" {
		where = append(where, fmt.Sprintf(`msg ILIKE $%d ESCAPE '\'`, argIdx))
		args = append(args, "%"+escapeLike(s)+"%")
		argIdx++
	}

	args = append(args, limit+1)
	query := fmt.Sprintf(
		`SELECT id, ts, level, comp, msg FROM syslog WHERE %s ORDER BY id DESC LIMIT $%d`,
		strings.Join(where, " AND "), argIdx,
	)

	rows, err := d.Pool.Query(ctx, query, args...)
	if err != nil {
		return nil, 0, nil, nil, err
	}
	defer rows.Close()

	out := []SysEntry{}
	for rows.Next() {
		var e SysEntry
		var ts time.Time
		if err := rows.Scan(&e.ID, &ts, &e.Level, &e.Comp, &e.Msg); err != nil {
			return nil, 0, nil, nil, err
		}
		e.TS = ts.UnixMilli()
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, nil, nil, err
	}

	var next int64
	if len(out) > limit {
		out = out[:limit]
		next = out[limit-1].ID
	}

	counts := map[string]int{}
	cr, err := d.Pool.Query(ctx, `SELECT level, COUNT(*) FROM syslog GROUP BY level`)
	if err != nil {
		return out, next, counts, []string{}, err
	}
	for cr.Next() {
		var lvl string
		var n int
		if err := cr.Scan(&lvl, &n); err != nil {
			cr.Close()
			return out, next, counts, []string{}, err
		}
		counts[lvl] = n
	}
	cr.Close()
	if err := cr.Err(); err != nil {
		return out, next, counts, []string{}, err
	}

	comps := []string{}
	dr, err := d.Pool.Query(ctx, `SELECT DISTINCT comp FROM syslog ORDER BY comp`)
	if err != nil {
		return out, next, counts, comps, err
	}
	defer dr.Close()
	for dr.Next() {
		var c string
		if err := dr.Scan(&c); err != nil {
			return out, next, counts, comps, err
		}
		comps = append(comps, c)
	}
	return out, next, counts, comps, dr.Err()
}

// Traffic24h returns total up+down bytes per node_id since the given timestamp.
func (d *DB) Traffic24h(ctx context.Context, since time.Time) (map[int64]int64, error) {
	rows, err := d.Pool.Query(ctx, `SELECT node_id, COALESCE(SUM(up + down), 0) FROM roll_traffic WHERE bucket >= $1 GROUP BY node_id`, since.UTC())
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make(map[int64]int64)
	for rows.Next() {
		var nodeID, total int64
		if err := rows.Scan(&nodeID, &total); err != nil {
			return nil, err
		}
		out[nodeID] = total
	}
	return out, rows.Err()
}

// NodeTrafficTotal holds cumulative monotonic traffic counters for one node and route type.
type NodeTrafficTotal struct {
	NodeID  int64
	ViaXray bool
	Up      int64
	Down    int64
}

// NodeTrafficTotals returns cumulative monotonic traffic counters per (node_id, via_xray)
// maintained independently of time-series log retention and pruning.
func (d *DB) NodeTrafficTotals(ctx context.Context) ([]NodeTrafficTotal, error) {
	rows, err := d.Pool.Query(ctx, `SELECT node_id, via_xray, up, down FROM node_traffic_totals ORDER BY node_id, via_xray`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []NodeTrafficTotal
	for rows.Next() {
		var t NodeTrafficTotal
		if err := rows.Scan(&t.NodeID, &t.ViaXray, &t.Up, &t.Down); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// GroupDNS24h returns total DNS query counts per non-zero group_id since the given timestamp.
func (d *DB) GroupDNS24h(ctx context.Context, since time.Time) (map[int64]int64, error) {
	rows, err := d.Pool.Query(ctx, `SELECT group_id, COALESCE(SUM(n), 0) FROM roll_dns WHERE bucket >= $1 AND group_id <> 0 GROUP BY group_id`, since.UTC())
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make(map[int64]int64)
	for rows.Next() {
		var groupID, total int64
		if err := rows.Scan(&groupID, &total); err != nil {
			return nil, err
		}
		out[groupID] = total
	}
	return out, rows.Err()
}

// SingleGroupDNS24h returns total DNS query count for one group_id since the given timestamp.
func (d *DB) SingleGroupDNS24h(ctx context.Context, since time.Time, groupID int64) (int64, error) {
	var total int64
	if err := d.Pool.QueryRow(ctx, `SELECT COALESCE(SUM(n), 0) FROM roll_dns WHERE bucket >= $1 AND group_id = $2`, since.UTC(), groupID).Scan(&total); err != nil {
		return 0, err
	}
	return total, nil
}

var allowedDeleteTables = map[string]bool{
	"roll_outbound_traffic": true,
	"roll_domain_traffic":   true,
	"node_sys_stats":        true,
	"client_status_stats":   true,
	"dns_logs":              true,
	"conn_logs":             true,
	"roll_dns":              true,
	"roll_traffic":          true,
	"syslog":                true,
	"audit":                 true,
}

var allowedDeleteCols = map[string]bool{
	"ts":     true,
	"bucket": true,
}

// BatchedDeleteBefore deletes rows older than cutoff in bounded ctid batches (for plain-PG retention fallback and audit pruning).
func (d *DB) BatchedDeleteBefore(ctx context.Context, table, timeCol string, cutoff time.Time, batchSize, maxBatches int) (int64, error) {
	if !allowedDeleteTables[table] {
		return 0, fmt.Errorf("table %q is not allowed for batched delete", table)
	}
	if !allowedDeleteCols[timeCol] {
		return 0, fmt.Errorf("column %q is not allowed for batched delete", timeCol)
	}
	if batchSize <= 0 {
		batchSize = 5000
	}
	if maxBatches <= 0 {
		maxBatches = 100
	}

	sqlStmt := fmt.Sprintf(
		`WITH b AS (SELECT ctid FROM %s WHERE %s < $1 LIMIT $2) DELETE FROM %s WHERE ctid IN (SELECT ctid FROM b)`,
		table, timeCol, table,
	)

	var total int64
	cutoffUTC := cutoff.UTC()
	for i := 0; i < maxBatches; i++ {
		var deleted int64
		err := d.WithWritePermit(ctx, func(ctx context.Context) error {
			tag, err := d.Pool.Exec(ctx, sqlStmt, cutoffUTC, batchSize)
			if err != nil {
				return err
			}
			deleted = tag.RowsAffected()
			return nil
		})
		if err != nil {
			return total, err
		}
		total += deleted
		if deleted < int64(batchSize) {
			break
		}
	}
	return total, nil
}

func escapeLike(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return r.Replace(s)
}
