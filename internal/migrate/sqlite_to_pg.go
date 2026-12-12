// Package migrate imports a legacy SQLite dns-ui.db file into PostgreSQL / TimescaleDB.
package migrate

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/store"
	"github.com/jackc/pgx/v5"
	_ "modernc.org/sqlite"
)

// Options controls SQLite-to-PostgreSQL migration behavior.
type Options struct {
	SQLitePath    string
	DSN           string // optional if passing existing *store.DB
	IncludeLogs   bool   // default true
	LogsDays      int    // default 31 (0 = all days)
	BatchSize     int    // default 5000
	DryRun        bool
	TruncateFirst bool // used by legacy backup restore
}

// TableCount records row counts for a single migrated table.
type TableCount struct {
	Table    string
	Source   int64
	Dest     int64
	Inserted int64
}

// Report summarizes the outcome of a migration run.
type Report struct {
	Tables []TableCount
}

var (
	dayTableDNSRe  = regexp.MustCompile(`^dns_[0-9]{8}$`)
	dayTableConnRe = regexp.MustCompile(`^conn_[0-9]{8}$`)
)

func sqliteRODSN(path string) string {
	q := url.Values{}
	q.Add("_pragma", "query_only(ON)")
	q.Add("_pragma", "busy_timeout(8000)")
	return "file:" + path + "?" + q.Encode()
}

func openSQLiteRO(path string) (*sql.DB, error) {
	if path == "" {
		return nil, errors.New("migrate: empty sqlite path")
	}
	fi, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("migrate: stat sqlite db: %w", err)
	}
	if fi.IsDir() {
		return nil, fmt.Errorf("migrate: %s is a directory, not a sqlite database", path)
	}
	db, err := sql.Open("sqlite", sqliteRODSN(path))
	if err != nil {
		return nil, fmt.Errorf("migrate: open sqlite db: %w", err)
	}
	db.SetMaxOpenConns(1)
	if err := db.Ping(); err != nil {
		db.Close()
		return nil, fmt.Errorf("migrate: ping sqlite db: %w", err)
	}
	return db, nil
}

// ValidateSQLite checks that path is a readable DNS-UI SQLite database and returns its admin count.
func ValidateSQLite(path string) (adminCount int, err error) {
	db, err := openSQLiteRO(path)
	if err != nil {
		return 0, err
	}
	defer db.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	for _, required := range []string{"settings", "admins"} {
		ok, err := sqliteTableExists(ctx, db, required)
		if err != nil {
			return 0, fmt.Errorf("migrate: inspect sqlite schema: %w", err)
		}
		if !ok {
			return 0, fmt.Errorf("migrate: sqlite db missing required table %q", required)
		}
	}

	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM admins`).Scan(&adminCount); err != nil {
		return 0, fmt.Errorf("migrate: count admins: %w", err)
	}
	return adminCount, nil
}

// Run opens the destination PostgreSQL database using opts.DSN and migrates opts.SQLitePath into it.
func Run(ctx context.Context, opts Options) (*Report, error) {
	if opts.SQLitePath == "" {
		return nil, errors.New("migrate: SQLitePath is required")
	}
	if opts.DSN == "" {
		return nil, errors.New("migrate: DSN is required")
	}
	dst, err := store.Open(ctx, store.DefaultConfig(opts.DSN), slog.Default())
	if err != nil {
		return nil, fmt.Errorf("migrate: open postgres: %w", err)
	}
	defer dst.Close()

	return ImportSQLiteIntoPG(ctx, opts.SQLitePath, dst, opts)
}

// ImportSQLiteIntoPG migrates data from a SQLite dns-ui.db file into an already-open PostgreSQL store.DB.
// The operation is idempotent: re-running it against the same destination produces no duplicates and no errors.
func ImportSQLiteIntoPG(ctx context.Context, sqlitePath string, dst *store.DB, opts Options) (*Report, error) {
	if dst == nil || dst.Pool == nil {
		return nil, errors.New("migrate: destination store.DB is nil")
	}
	if opts.BatchSize <= 0 {
		opts.BatchSize = 5000
	}
	if opts.LogsDays < 0 {
		opts.LogsDays = 31
	}

	src, err := openSQLiteRO(sqlitePath)
	if err != nil {
		return nil, err
	}
	defer src.Close()

	if opts.TruncateFirst && !opts.DryRun {
		if err := truncateDest(ctx, dst, opts.IncludeLogs); err != nil {
			return nil, fmt.Errorf("migrate: truncate destination: %w", err)
		}
	}

	report := &Report{}

	// 1. Relational tables (ordered to satisfy foreign-key dependencies).
	relationalSteps := []struct {
		name string
		fn   func(context.Context, *sql.DB, *store.DB, bool) (TableCount, error)
	}{
		{"settings", migrateSettings},
		{"admins", migrateAdmins},
		{"sessions", migrateSessions},
		{"api_tokens", migrateAPITokens},
		{"nodes", migrateNodes},
		{"groups", migrateGroups},
		{"clients", migrateClients},
		{"public_usage", migratePublicUsage},
		{"audit", migrateAudit},
	}

	for _, step := range relationalSteps {
		tc, err := step.fn(ctx, src, dst, opts.DryRun)
		if err != nil {
			return nil, fmt.Errorf("migrate %s: %w", step.name, err)
		}
		report.Tables = append(report.Tables, tc)
	}

	// 2. Time-series / log tables (batched temp-table COPY + ON CONFLICT DO NOTHING).
	if opts.IncludeLogs {
		tc, err := migrateSyslog(ctx, src, dst, opts)
		if err != nil {
			return nil, fmt.Errorf("migrate syslog: %w", err)
		}
		report.Tables = append(report.Tables, tc)

		tc, err = migrateRollDNS(ctx, src, dst, opts)
		if err != nil {
			return nil, fmt.Errorf("migrate roll_dns: %w", err)
		}
		report.Tables = append(report.Tables, tc)

		tc, err = migrateRollTraffic(ctx, src, dst, opts)
		if err != nil {
			return nil, fmt.Errorf("migrate roll_traffic: %w", err)
		}
		report.Tables = append(report.Tables, tc)

		tc, err = migrateDNSLogs(ctx, src, dst, opts)
		if err != nil {
			return nil, fmt.Errorf("migrate dns_logs: %w", err)
		}
		report.Tables = append(report.Tables, tc)

		tc, err = migrateConnLogs(ctx, src, dst, opts)
		if err != nil {
			return nil, fmt.Errorf("migrate conn_logs: %w", err)
		}
		report.Tables = append(report.Tables, tc)
	}

	if opts.DryRun {
		return report, nil
	}

	// 3. Reset identity sequences so subsequent inserts do not collide with migrated IDs.
	seqTables := []string{"admins", "api_tokens", "nodes", "groups", "clients", "audit"}
	if opts.IncludeLogs {
		seqTables = append(seqTables, "syslog")
	}
	if err := resetIdentitySequences(ctx, dst, seqTables); err != nil {
		return nil, fmt.Errorf("migrate: reset sequences: %w", err)
	}

	// 4. Post-migration row count verification: dest >= source for every migrated table.
	for i := range report.Tables {
		tbl := report.Tables[i].Table
		var destCount int64
		if err := dst.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM `+tbl).Scan(&destCount); err != nil {
			return nil, fmt.Errorf("migrate: verify count for %s: %w", tbl, err)
		}
		report.Tables[i].Dest = destCount
		if destCount < report.Tables[i].Source {
			return report, fmt.Errorf("migrate: verification failed for %s: dest count %d < source count %d",
				tbl, destCount, report.Tables[i].Source)
		}
	}

	return report, nil
}

func truncateDest(ctx context.Context, dst *store.DB, includeLogs bool) error {
	tables := []string{"sessions", "api_tokens", "groups", "clients", "nodes", "admins", "settings", "public_usage", "audit"}
	if includeLogs {
		tables = append(tables, "syslog", "dns_logs", "conn_logs", "roll_dns", "roll_traffic", "roll_outbound_traffic", "roll_domain_traffic", "node_sys_stats")
	}
	_, err := dst.Pool.Exec(ctx, `TRUNCATE TABLE `+strings.Join(tables, ", ")+` RESTART IDENTITY CASCADE`)
	return err
}

func resetIdentitySequences(ctx context.Context, dst *store.DB, tables []string) error {
	for _, tbl := range tables {
		q := fmt.Sprintf(
			`SELECT setval(pg_get_serial_sequence($1, 'id'), COALESCE((SELECT MAX(id) FROM %s), 1), (SELECT COUNT(*) > 0 FROM %s))`,
			tbl, tbl,
		)
		var ignored sql.NullInt64
		if err := dst.Pool.QueryRow(ctx, q, tbl).Scan(&ignored); err != nil {
			return fmt.Errorf("sequence %s: %w", tbl, err)
		}
	}
	return nil
}

// ---- SQLite schema inspection & conversion helpers ----

func sqliteTableExists(ctx context.Context, db *sql.DB, table string) (bool, error) {
	var name string
	err := db.QueryRowContext(ctx, `SELECT name FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

func sqliteColumns(ctx context.Context, db *sql.DB, table string) (map[string]bool, error) {
	rows, err := db.QueryContext(ctx, `PRAGMA table_info(`+table+`)`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	cols := make(map[string]bool)
	for rows.Next() {
		var (
			cid     int
			name    string
			typ     string
			notnull int
			dflt    sql.NullString
			pk      int
		)
		if err := rows.Scan(&cid, &name, &typ, &notnull, &dflt, &pk); err != nil {
			return nil, err
		}
		cols[name] = true
	}
	return cols, rows.Err()
}

func colExpr(cols map[string]bool, name, fallback string) string {
	if cols[name] {
		return name
	}
	return fallback
}

func unixSec(sec int64) time.Time {
	return time.Unix(sec, 0).UTC()
}

func unixSecNull(sec int64) any {
	if sec == 0 {
		return nil
	}
	return time.Unix(sec, 0).UTC()
}

func unixMs(ms int64) time.Time {
	return time.UnixMilli(ms).UTC()
}

func unixMsNull(ms int64) any {
	if ms == 0 {
		return nil
	}
	return time.UnixMilli(ms).UTC()
}

func normalizeJSON(raw, fallback string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return fallback
	}
	if json.Valid([]byte(s)) {
		return s
	}
	b, err := json.Marshal(s)
	if err != nil {
		return fallback
	}
	return string(b)
}

// ---- Relational table migrators ----

func migrateSettings(ctx context.Context, src *sql.DB, dst *store.DB, dryRun bool) (TableCount, error) {
	tc := TableCount{Table: "settings"}
	exists, err := sqliteTableExists(ctx, src, "settings")
	if err != nil || !exists {
		return tc, err
	}
	rows, err := src.QueryContext(ctx, `SELECT key, value FROM settings`)
	if err != nil {
		return tc, err
	}
	defer rows.Close()

	var tx pgx.Tx
	if !dryRun {
		tx, err = dst.Pool.Begin(ctx)
		if err != nil {
			return tc, err
		}
		defer tx.Rollback(ctx)
	}

	for rows.Next() {
		var key, val string
		if err := rows.Scan(&key, &val); err != nil {
			return tc, err
		}
		tc.Source++
		if dryRun {
			continue
		}
		tag, err := tx.Exec(ctx,
			`INSERT INTO settings (key, value) VALUES ($1, $2::jsonb)
			 ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value`,
			key, normalizeJSON(val, "{}"),
		)
		if err != nil {
			return tc, err
		}
		tc.Inserted += tag.RowsAffected()
	}
	if err := rows.Err(); err != nil {
		return tc, err
	}
	if !dryRun {
		if err := tx.Commit(ctx); err != nil {
			return tc, err
		}
	}
	return tc, nil
}

func migrateAdmins(ctx context.Context, src *sql.DB, dst *store.DB, dryRun bool) (TableCount, error) {
	tc := TableCount{Table: "admins"}
	exists, err := sqliteTableExists(ctx, src, "admins")
	if err != nil || !exists {
		return tc, err
	}
	cols, err := sqliteColumns(ctx, src, "admins")
	if err != nil {
		return tc, err
	}
	q := fmt.Sprintf(`SELECT id, username, pass_hash, %s, %s, created FROM admins ORDER BY id`,
		colExpr(cols, "totp_secret", "''"),
		colExpr(cols, "theme", "''"),
	)
	rows, err := src.QueryContext(ctx, q)
	if err != nil {
		return tc, err
	}
	defer rows.Close()

	var tx pgx.Tx
	if !dryRun {
		tx, err = dst.Pool.Begin(ctx)
		if err != nil {
			return tc, err
		}
		defer tx.Rollback(ctx)
	}

	for rows.Next() {
		var (
			id, created                           int64
			username, passHash, totpSecret, theme string
		)
		if err := rows.Scan(&id, &username, &passHash, &totpSecret, &theme, &created); err != nil {
			return tc, err
		}
		tc.Source++
		if dryRun {
			continue
		}
		tag, err := tx.Exec(ctx,
			`INSERT INTO admins (id, username, pass_hash, totp_secret, theme, created)
			 OVERRIDING SYSTEM VALUE
			 VALUES ($1, $2, $3, $4, $5, $6)
			 ON CONFLICT (id) DO NOTHING`,
			id, username, passHash, totpSecret, theme, unixSec(created),
		)
		if err != nil {
			return tc, err
		}
		tc.Inserted += tag.RowsAffected()
	}
	if err := rows.Err(); err != nil {
		return tc, err
	}
	if !dryRun {
		if err := tx.Commit(ctx); err != nil {
			return tc, err
		}
	}
	return tc, nil
}

func migrateSessions(ctx context.Context, src *sql.DB, dst *store.DB, dryRun bool) (TableCount, error) {
	tc := TableCount{Table: "sessions"}
	exists, err := sqliteTableExists(ctx, src, "sessions")
	if err != nil || !exists {
		return tc, err
	}
	rows, err := src.QueryContext(ctx, `SELECT token_hash, admin_id, created, expires, ip FROM sessions`)
	if err != nil {
		return tc, err
	}
	defer rows.Close()

	var tx pgx.Tx
	if !dryRun {
		tx, err = dst.Pool.Begin(ctx)
		if err != nil {
			return tc, err
		}
		defer tx.Rollback(ctx)
	}

	for rows.Next() {
		var (
			tokenHash, ip             string
			adminID, created, expires int64
		)
		if err := rows.Scan(&tokenHash, &adminID, &created, &expires, &ip); err != nil {
			return tc, err
		}
		tc.Source++
		if dryRun {
			continue
		}
		tag, err := tx.Exec(ctx,
			`INSERT INTO sessions (token_hash, admin_id, created, expires_at, ip)
			 VALUES ($1, $2, $3, $4, $5)
			 ON CONFLICT (token_hash) DO NOTHING`,
			tokenHash, adminID, unixSec(created), unixSec(expires), ip,
		)
		if err != nil {
			return tc, err
		}
		tc.Inserted += tag.RowsAffected()
	}
	if err := rows.Err(); err != nil {
		return tc, err
	}
	if !dryRun {
		if err := tx.Commit(ctx); err != nil {
			return tc, err
		}
	}
	return tc, nil
}

func migrateAPITokens(ctx context.Context, src *sql.DB, dst *store.DB, dryRun bool) (TableCount, error) {
	tc := TableCount{Table: "api_tokens"}
	exists, err := sqliteTableExists(ctx, src, "api_tokens")
	if err != nil || !exists {
		return tc, err
	}
	rows, err := src.QueryContext(ctx,
		`SELECT id, name, token_hash, last4, created, last_used, expires FROM api_tokens ORDER BY id`)
	if err != nil {
		return tc, err
	}
	defer rows.Close()

	var tx pgx.Tx
	if !dryRun {
		tx, err = dst.Pool.Begin(ctx)
		if err != nil {
			return tc, err
		}
		defer tx.Rollback(ctx)
	}

	for rows.Next() {
		var (
			id, created, lastUsed, expires int64
			name, tokenHash, last4         string
		)
		if err := rows.Scan(&id, &name, &tokenHash, &last4, &created, &lastUsed, &expires); err != nil {
			return tc, err
		}
		tc.Source++
		if dryRun {
			continue
		}
		tag, err := tx.Exec(ctx,
			`INSERT INTO api_tokens (id, name, token_hash, last4, created, last_used, expires_at)
			 OVERRIDING SYSTEM VALUE
			 VALUES ($1, $2, $3, $4, $5, $6, $7)
			 ON CONFLICT (id) DO NOTHING`,
			id, name, tokenHash, last4, unixSec(created), unixSecNull(lastUsed), unixSecNull(expires),
		)
		if err != nil {
			return tc, err
		}
		tc.Inserted += tag.RowsAffected()
	}
	if err := rows.Err(); err != nil {
		return tc, err
	}
	if !dryRun {
		if err := tx.Commit(ctx); err != nil {
			return tc, err
		}
	}
	return tc, nil
}

func migrateNodes(ctx context.Context, src *sql.DB, dst *store.DB, dryRun bool) (TableCount, error) {
	tc := TableCount{Table: "nodes"}
	exists, err := sqliteTableExists(ctx, src, "nodes")
	if err != nil || !exists {
		return tc, err
	}
	cols, err := sqliteColumns(ctx, src, "nodes")
	if err != nil {
		return tc, err
	}
	q := fmt.Sprintf(
		`SELECT id, name, local, enabled, addr, addr6, api_port, l7, l4, %s, %s, %s,
		        pool, cert_serial, cert_expires, join_hash, join_expires, joined, info, created
		 FROM nodes ORDER BY id`,
		colExpr(cols, "dns", "0"),
		colExpr(cols, "xray", "local"),
		colExpr(cols, "drain", "0"),
	)
	rows, err := src.QueryContext(ctx, q)
	if err != nil {
		return tc, err
	}
	defer rows.Close()

	var tx pgx.Tx
	if !dryRun {
		tx, err = dst.Pool.Begin(ctx)
		if err != nil {
			return tc, err
		}
		defer tx.Rollback(ctx)
	}

	for rows.Next() {
		var (
			id, certExpires, joinExpires, created int64
			local, enabled, l7, l4, dnsF, xrayF   int
			drainF, joined, apiPort               int
			name, addr, addr6, pool               string
			certSerial, joinHash, info            string
		)
		if err := rows.Scan(
			&id, &name, &local, &enabled, &addr, &addr6, &apiPort, &l7, &l4, &dnsF, &xrayF, &drainF,
			&pool, &certSerial, &certExpires, &joinHash, &joinExpires, &joined, &info, &created,
		); err != nil {
			return tc, err
		}
		tc.Source++
		if dryRun {
			continue
		}
		tag, err := tx.Exec(ctx,
			`INSERT INTO nodes (
				id, name, local, enabled, addr, addr6, api_port, l7, l4, dns, xray, drain,
				pool, cert_serial, cert_expires, join_hash, join_expires, joined, info, created
			) OVERRIDING SYSTEM VALUE
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13::jsonb,$14,$15,$16,$17,$18,$19::jsonb,$20)
			ON CONFLICT (id) DO NOTHING`,
			id, name, local != 0, enabled != 0, addr, addr6, apiPort,
			l7 != 0, l4 != 0, dnsF != 0, xrayF != 0, drainF != 0,
			normalizeJSON(pool, "[]"), certSerial, unixSecNull(certExpires),
			joinHash, unixSecNull(joinExpires), joined != 0,
			normalizeJSON(info, "{}"), unixSec(created),
		)
		if err != nil {
			return tc, err
		}
		tc.Inserted += tag.RowsAffected()
	}
	if err := rows.Err(); err != nil {
		return tc, err
	}
	if !dryRun {
		if err := tx.Commit(ctx); err != nil {
			return tc, err
		}
	}
	return tc, nil
}

func migrateGroups(ctx context.Context, src *sql.DB, dst *store.DB, dryRun bool) (TableCount, error) {
	tc := TableCount{Table: "groups"}
	exists, err := sqliteTableExists(ctx, src, "groups")
	if err != nil || !exists {
		return tc, err
	}
	cols, err := sqliteColumns(ctx, src, "groups")
	if err != nil {
		return tc, err
	}
	q := fmt.Sprintf(
		`SELECT id, name, enabled, position, domains, geosite, layer, node_id, %s, %s,
		        pool_ip, pool_auto, ports, %s, created, updated
		 FROM groups ORDER BY id`,
		colExpr(cols, "node_ids", "'[]'"),
		colExpr(cols, "all_nodes", "0"),
		colExpr(cols, "xray_outbound", "''"),
	)
	rows, err := src.QueryContext(ctx, q)
	if err != nil {
		return tc, err
	}
	defer rows.Close()

	var tx pgx.Tx
	if !dryRun {
		tx, err = dst.Pool.Begin(ctx)
		if err != nil {
			return tc, err
		}
		defer tx.Rollback(ctx)
	}

	for rows.Next() {
		var (
			id, nodeID, created, updated           int64
			enabled, position, allNodes, poolAuto  int
			name, domains, geosite, layer, nodeIDs string
			poolIP, ports, xrayOutbound            string
		)
		if err := rows.Scan(
			&id, &name, &enabled, &position, &domains, &geosite, &layer, &nodeID,
			&nodeIDs, &allNodes, &poolIP, &poolAuto, &ports, &xrayOutbound, &created, &updated,
		); err != nil {
			return tc, err
		}
		tc.Source++
		if dryRun {
			continue
		}
		tag, err := tx.Exec(ctx,
			`INSERT INTO groups (
				id, name, enabled, position, domains, geosite, layer, node_id, node_ids,
				all_nodes, pool_ip, pool_auto, ports, xray_outbound, created, updated
			) OVERRIDING SYSTEM VALUE
			VALUES ($1,$2,$3,$4,$5::jsonb,$6::jsonb,$7,$8,$9::jsonb,$10,$11,$12,$13::jsonb,$14,$15,$16)
			ON CONFLICT (id) DO NOTHING`,
			id, name, enabled != 0, position,
			normalizeJSON(domains, "[]"), normalizeJSON(geosite, "[]"),
			layer, nodeID, normalizeJSON(nodeIDs, "[]"), allNodes != 0,
			poolIP, poolAuto != 0, normalizeJSON(ports, "[]"),
			xrayOutbound, unixSec(created), unixSec(updated),
		)
		if err != nil {
			return tc, err
		}
		tc.Inserted += tag.RowsAffected()
	}
	if err := rows.Err(); err != nil {
		return tc, err
	}
	if !dryRun {
		if err := tx.Commit(ctx); err != nil {
			return tc, err
		}
	}
	return tc, nil
}

func migrateClients(ctx context.Context, src *sql.DB, dst *store.DB, dryRun bool) (TableCount, error) {
	tc := TableCount{Table: "clients"}
	exists, err := sqliteTableExists(ctx, src, "clients")
	if err != nil || !exists {
		return tc, err
	}
	cols, err := sqliteColumns(ctx, src, "clients")
	if err != nil {
		return tc, err
	}
	q := fmt.Sprintf(
		`SELECT id, name, enabled, ips, all_groups, group_ids, limit_gb, speed_mbps,
		        reset, expires, used_bytes, period_start, %s, %s, created
		 FROM clients ORDER BY id`,
		colExpr(cols, "auth_key", "''"),
		colExpr(cols, "auth_ip", "''"),
	)
	rows, err := src.QueryContext(ctx, q)
	if err != nil {
		return tc, err
	}
	defer rows.Close()

	var tx pgx.Tx
	if !dryRun {
		tx, err = dst.Pool.Begin(ctx)
		if err != nil {
			return tc, err
		}
		defer tx.Rollback(ctx)
	}

	for rows.Next() {
		var (
			id, usedBytes, periodStart, created int64
			enabled, allGroups                  int
			limitGB, speedMbps                  float64
			name, ips, groupIDs, reset, expires string
			authKey, authIP                     string
		)
		if err := rows.Scan(
			&id, &name, &enabled, &ips, &allGroups, &groupIDs, &limitGB, &speedMbps,
			&reset, &expires, &usedBytes, &periodStart, &authKey, &authIP, &created,
		); err != nil {
			return tc, err
		}
		tc.Source++
		if dryRun {
			continue
		}
		tag, err := tx.Exec(ctx,
			`INSERT INTO clients (
				id, name, enabled, ips, all_groups, group_ids, limit_gb, speed_mbps,
				reset, expires, used_bytes, period_start, auth_key, auth_ip, created
			) OVERRIDING SYSTEM VALUE
			VALUES ($1,$2,$3,$4::jsonb,$5,$6::jsonb,$7,$8,$9,$10,$11,$12,$13,$14,$15)
			ON CONFLICT (id) DO NOTHING`,
			id, name, enabled != 0, normalizeJSON(ips, "[]"), allGroups != 0,
			normalizeJSON(groupIDs, "[]"), limitGB, speedMbps, reset, expires,
			usedBytes, unixSecNull(periodStart), authKey, authIP, unixSec(created),
		)
		if err != nil {
			return tc, err
		}
		tc.Inserted += tag.RowsAffected()
	}
	if err := rows.Err(); err != nil {
		return tc, err
	}
	if !dryRun {
		if err := tx.Commit(ctx); err != nil {
			return tc, err
		}
	}
	return tc, nil
}

func migratePublicUsage(ctx context.Context, src *sql.DB, dst *store.DB, dryRun bool) (TableCount, error) {
	tc := TableCount{Table: "public_usage"}
	exists, err := sqliteTableExists(ctx, src, "public_usage")
	if err != nil || !exists {
		return tc, err
	}
	rows, err := src.QueryContext(ctx, `SELECT ip, period, bytes FROM public_usage`)
	if err != nil {
		return tc, err
	}
	defer rows.Close()

	var tx pgx.Tx
	if !dryRun {
		tx, err = dst.Pool.Begin(ctx)
		if err != nil {
			return tc, err
		}
		defer tx.Rollback(ctx)
	}

	for rows.Next() {
		var (
			ip, period string
			bytes      int64
		)
		if err := rows.Scan(&ip, &period, &bytes); err != nil {
			return tc, err
		}
		tc.Source++
		if dryRun {
			continue
		}
		tag, err := tx.Exec(ctx,
			`INSERT INTO public_usage (ip, period, bytes)
			 VALUES ($1, $2, $3)
			 ON CONFLICT (ip, period) DO NOTHING`,
			ip, period, bytes,
		)
		if err != nil {
			return tc, err
		}
		tc.Inserted += tag.RowsAffected()
	}
	if err := rows.Err(); err != nil {
		return tc, err
	}
	if !dryRun {
		if err := tx.Commit(ctx); err != nil {
			return tc, err
		}
	}
	return tc, nil
}

func migrateAudit(ctx context.Context, src *sql.DB, dst *store.DB, dryRun bool) (TableCount, error) {
	tc := TableCount{Table: "audit"}
	exists, err := sqliteTableExists(ctx, src, "audit")
	if err != nil || !exists {
		return tc, err
	}
	rows, err := src.QueryContext(ctx,
		`SELECT id, ts, kind, event, details, ip, cc, result FROM audit ORDER BY id`)
	if err != nil {
		return tc, err
	}
	defer rows.Close()

	var tx pgx.Tx
	if !dryRun {
		tx, err = dst.Pool.Begin(ctx)
		if err != nil {
			return tc, err
		}
		defer tx.Rollback(ctx)
	}

	for rows.Next() {
		var (
			id, ts                               int64
			kind, event, details, ip, cc, result string
		)
		if err := rows.Scan(&id, &ts, &kind, &event, &details, &ip, &cc, &result); err != nil {
			return tc, err
		}
		tc.Source++
		if dryRun {
			continue
		}
		tag, err := tx.Exec(ctx,
			`INSERT INTO audit (id, ts, kind, event, details, ip, cc, result)
			 OVERRIDING SYSTEM VALUE
			 VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
			 ON CONFLICT (id) DO NOTHING`,
			id, unixSec(ts), kind, event, details, ip, cc, result,
		)
		if err != nil {
			return tc, err
		}
		tc.Inserted += tag.RowsAffected()
	}
	if err := rows.Err(); err != nil {
		return tc, err
	}
	if !dryRun {
		if err := tx.Commit(ctx); err != nil {
			return tc, err
		}
	}
	return tc, nil
}

// ---- Batched temp-table COPY helper for time-series tables ----

func flushCopyBatch(
	ctx context.Context,
	dst *store.DB,
	targetTable string,
	cols []string,
	conflictCols string,
	overridingSystem bool,
	batch [][]any,
) (int64, error) {
	if len(batch) == 0 {
		return 0, nil
	}
	tx, err := dst.Pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(ctx)

	tmpName := "tmp_" + targetTable
	if _, err := tx.Exec(ctx, fmt.Sprintf(`CREATE TEMP TABLE %s (LIKE %s INCLUDING DEFAULTS) ON COMMIT DROP`, tmpName, targetTable)); err != nil {
		return 0, err
	}
	if _, err := tx.CopyFrom(ctx, pgx.Identifier{tmpName}, cols, pgx.CopyFromRows(batch)); err != nil {
		return 0, err
	}

	colList := strings.Join(cols, ", ")
	overrideClause := ""
	if overridingSystem {
		overrideClause = " OVERRIDING SYSTEM VALUE"
	}
	mergeSQL := fmt.Sprintf(
		`INSERT INTO %s (%s)%s SELECT %s FROM %s ON CONFLICT (%s) DO NOTHING`,
		targetTable, colList, overrideClause, colList, tmpName, conflictCols,
	)
	tag, err := tx.Exec(ctx, mergeSQL)
	if err != nil {
		return 0, err
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

// ---- Time-series / log table migrators ----

func migrateSyslog(ctx context.Context, src *sql.DB, dst *store.DB, opts Options) (TableCount, error) {
	tc := TableCount{Table: "syslog"}
	exists, err := sqliteTableExists(ctx, src, "syslog")
	if err != nil || !exists {
		return tc, err
	}

	q := `SELECT id, ts, level, comp, msg FROM syslog`
	var args []any
	if opts.LogsDays > 0 {
		cutMS := time.Now().UTC().AddDate(0, 0, -opts.LogsDays).UnixMilli()
		q += ` WHERE ts >= ?`
		args = append(args, cutMS)
	}
	q += ` ORDER BY id`

	rows, err := src.QueryContext(ctx, q, args...)
	if err != nil {
		return tc, err
	}
	defer rows.Close()

	cols := []string{"id", "ts", "level", "comp", "msg"}
	batch := make([][]any, 0, opts.BatchSize)

	for rows.Next() {
		var (
			id, ts           int64
			level, comp, msg string
		)
		if err := rows.Scan(&id, &ts, &level, &comp, &msg); err != nil {
			return tc, err
		}
		tc.Source++
		if opts.DryRun {
			continue
		}
		batch = append(batch, []any{id, unixMs(ts), level, comp, msg})
		if len(batch) >= opts.BatchSize {
			n, err := flushCopyBatch(ctx, dst, "syslog", cols, "ts, id", true, batch)
			if err != nil {
				return tc, err
			}
			tc.Inserted += n
			batch = batch[:0]
		}
	}
	if err := rows.Err(); err != nil {
		return tc, err
	}
	if !opts.DryRun && len(batch) > 0 {
		n, err := flushCopyBatch(ctx, dst, "syslog", cols, "ts, id", true, batch)
		if err != nil {
			return tc, err
		}
		tc.Inserted += n
	}
	return tc, nil
}

func migrateRollDNS(ctx context.Context, src *sql.DB, dst *store.DB, opts Options) (TableCount, error) {
	tc := TableCount{Table: "roll_dns"}
	exists, err := sqliteTableExists(ctx, src, "roll_dns")
	if err != nil || !exists {
		return tc, err
	}

	q := `SELECT minute, node_id, group_id, layer, cc, rcode, n, ms, hits, slow FROM roll_dns`
	var args []any
	if opts.LogsDays > 0 {
		cutSec := time.Now().UTC().AddDate(0, 0, -opts.LogsDays).Unix()
		q += ` WHERE minute >= ?`
		args = append(args, cutSec)
	}

	rows, err := src.QueryContext(ctx, q, args...)
	if err != nil {
		return tc, err
	}
	defer rows.Close()

	cols := []string{"bucket", "node_id", "group_id", "layer", "cc", "rcode", "n", "ms", "hits", "slow"}
	batch := make([][]any, 0, opts.BatchSize)

	for rows.Next() {
		var (
			minute, nodeID, groupID, n, ms, hits, slow int64
			layer, rcode                               int
			cc                                         string
		)
		if err := rows.Scan(&minute, &nodeID, &groupID, &layer, &cc, &rcode, &n, &ms, &hits, &slow); err != nil {
			return tc, err
		}
		tc.Source++
		if opts.DryRun {
			continue
		}
		batch = append(batch, []any{unixSec(minute), nodeID, groupID, int16(layer), cc, int16(rcode), n, ms, hits, slow})
		if len(batch) >= opts.BatchSize {
			ins, err := flushCopyBatch(ctx, dst, "roll_dns", cols, "bucket, node_id, group_id, layer, cc, rcode", false, batch)
			if err != nil {
				return tc, err
			}
			tc.Inserted += ins
			batch = batch[:0]
		}
	}
	if err := rows.Err(); err != nil {
		return tc, err
	}
	if !opts.DryRun && len(batch) > 0 {
		ins, err := flushCopyBatch(ctx, dst, "roll_dns", cols, "bucket, node_id, group_id, layer, cc, rcode", false, batch)
		if err != nil {
			return tc, err
		}
		tc.Inserted += ins
	}
	return tc, nil
}

func migrateRollTraffic(ctx context.Context, src *sql.DB, dst *store.DB, opts Options) (TableCount, error) {
	tc := TableCount{Table: "roll_traffic"}
	exists, err := sqliteTableExists(ctx, src, "roll_traffic")
	if err != nil || !exists {
		return tc, err
	}

	q := `SELECT minute, node_id, layer, up, down, conns FROM roll_traffic`
	var args []any
	if opts.LogsDays > 0 {
		cutSec := time.Now().UTC().AddDate(0, 0, -opts.LogsDays).Unix()
		q += ` WHERE minute >= ?`
		args = append(args, cutSec)
	}

	rows, err := src.QueryContext(ctx, q, args...)
	if err != nil {
		return tc, err
	}
	defer rows.Close()

	cols := []string{"bucket", "node_id", "layer", "up", "down", "conns"}
	batch := make([][]any, 0, opts.BatchSize)

	for rows.Next() {
		var (
			minute, nodeID, up, down, conns int64
			layer                           int
		)
		if err := rows.Scan(&minute, &nodeID, &layer, &up, &down, &conns); err != nil {
			return tc, err
		}
		tc.Source++
		if opts.DryRun {
			continue
		}
		batch = append(batch, []any{unixSec(minute), nodeID, int16(layer), up, down, conns})
		if len(batch) >= opts.BatchSize {
			ins, err := flushCopyBatch(ctx, dst, "roll_traffic", cols, "bucket, node_id, layer", false, batch)
			if err != nil {
				return tc, err
			}
			tc.Inserted += ins
			batch = batch[:0]
		}
	}
	if err := rows.Err(); err != nil {
		return tc, err
	}
	if !opts.DryRun && len(batch) > 0 {
		ins, err := flushCopyBatch(ctx, dst, "roll_traffic", cols, "bucket, node_id, layer", false, batch)
		if err != nil {
			return tc, err
		}
		tc.Inserted += ins
	}
	return tc, nil
}

func listDayTables(ctx context.Context, src *sql.DB, prefix string, re *regexp.Regexp, logsDays int) ([]string, error) {
	rows, err := src.QueryContext(ctx,
		`SELECT name FROM sqlite_master WHERE type='table' AND name LIKE ? ORDER BY name ASC`,
		prefix+"_2%",
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	cutDay := ""
	if logsDays > 0 {
		cutDay = time.Now().UTC().AddDate(0, 0, -logsDays).Format("20060102")
	}

	var out []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		if !re.MatchString(name) {
			continue
		}
		if cutDay != "" {
			_, day, _ := strings.Cut(name, "_")
			if day < cutDay {
				continue
			}
		}
		out = append(out, name)
	}
	return out, rows.Err()
}

func migrateDNSLogs(ctx context.Context, src *sql.DB, dst *store.DB, opts Options) (TableCount, error) {
	tc := TableCount{Table: "dns_logs"}
	tables, err := listDayTables(ctx, src, "dns", dayTableDNSRe, opts.LogsDays)
	if err != nil || len(tables) == 0 {
		return tc, err
	}

	hasClientDict, err := sqliteTableExists(ctx, src, "dict_client")
	if err != nil {
		return tc, err
	}
	hasDomainDict, err := sqliteTableExists(ctx, src, "dict_domain")
	if err != nil {
		return tc, err
	}

	cols := []string{"id", "ts", "client", "cc", "domain", "qtype", "group_id", "node_id", "layer", "rcode", "cache", "answer", "ms", "proto"}
	batch := make([][]any, 0, opts.BatchSize)

	for _, tbl := range tables {
		clientExpr, clientJoin := "''", ""
		if hasClientDict {
			clientExpr = "COALESCE(c.ip, '')"
			clientJoin = " LEFT JOIN dict_client c ON d.client_id = c.id"
		}
		domainExpr, domainJoin := "''", ""
		if hasDomainDict {
			domainExpr = "COALESCE(dom.name, '')"
			domainJoin = " LEFT JOIN dict_domain dom ON d.domain_id = dom.id"
		}

		q := fmt.Sprintf(
			`SELECT d.id, d.ts, %s, d.cc, %s, d.qtype, d.group_id, d.node_id, d.layer, d.rcode, d.cache, d.answer, d.ms, d.proto
			 FROM %s d%s%s`,
			clientExpr, domainExpr, tbl, clientJoin, domainJoin,
		)
		rows, err := src.QueryContext(ctx, q)
		if err != nil {
			return tc, fmt.Errorf("query %s: %w", tbl, err)
		}

		for rows.Next() {
			var (
				id, ts, groupID, nodeID           int64
				qtype, layer, rcode, cache, ms    int
				client, cc, domain, answer, proto string
			)
			if err := rows.Scan(
				&id, &ts, &client, &cc, &domain, &qtype, &groupID, &nodeID,
				&layer, &rcode, &cache, &answer, &ms, &proto,
			); err != nil {
				rows.Close()
				return tc, err
			}
			tc.Source++
			if opts.DryRun {
				continue
			}
			batch = append(batch, []any{
				id, unixMs(ts), client, cc, domain, int32(qtype), groupID, nodeID,
				int16(layer), int16(rcode), cache != 0, answer, int32(ms), proto,
			})
			if len(batch) >= opts.BatchSize {
				ins, err := flushCopyBatch(ctx, dst, "dns_logs", cols, "ts, id", false, batch)
				if err != nil {
					rows.Close()
					return tc, err
				}
				tc.Inserted += ins
				batch = batch[:0]
			}
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return tc, err
		}
		rows.Close()
	}

	if !opts.DryRun && len(batch) > 0 {
		ins, err := flushCopyBatch(ctx, dst, "dns_logs", cols, "ts, id", false, batch)
		if err != nil {
			return tc, err
		}
		tc.Inserted += ins
	}
	return tc, nil
}

func migrateConnLogs(ctx context.Context, src *sql.DB, dst *store.DB, opts Options) (TableCount, error) {
	tc := TableCount{Table: "conn_logs"}
	tables, err := listDayTables(ctx, src, "conn", dayTableConnRe, opts.LogsDays)
	if err != nil || len(tables) == 0 {
		return tc, err
	}

	hasClientDict, err := sqliteTableExists(ctx, src, "dict_client")
	if err != nil {
		return tc, err
	}

	cols := []string{"id", "ts", "end_ts", "layer", "client", "cc", "dest", "port", "proto", "node_id", "group_id", "pool", "up", "down", "result"}
	batch := make([][]any, 0, opts.BatchSize)

	for _, tbl := range tables {
		clientExpr, clientJoin := "''", ""
		if hasClientDict {
			clientExpr = "COALESCE(c.ip, '')"
			clientJoin = " LEFT JOIN dict_client c ON t.client_id = c.id"
		}

		q := fmt.Sprintf(
			`SELECT t.id, t.ts, t.end, t.layer, %s, t.cc, t.dest, t.port, t.proto, t.node_id, t.group_id, t.pool, t.up, t.down, t.result
			 FROM %s t%s`,
			clientExpr, tbl, clientJoin,
		)
		rows, err := src.QueryContext(ctx, q)
		if err != nil {
			return tc, fmt.Errorf("query %s: %w", tbl, err)
		}

		for rows.Next() {
			var (
				id, ts, endMS, nodeID, groupID, up, down int64
				layer, port                              int
				client, cc, dest, proto, pool, result    string
			)
			if err := rows.Scan(
				&id, &ts, &endMS, &layer, &client, &cc, &dest, &port,
				&proto, &nodeID, &groupID, &pool, &up, &down, &result,
			); err != nil {
				rows.Close()
				return tc, err
			}
			tc.Source++
			if opts.DryRun {
				continue
			}
			batch = append(batch, []any{
				id, unixMs(ts), unixMsNull(endMS), int16(layer), client, cc, dest, int32(port),
				proto, nodeID, groupID, pool, up, down, result,
			})
			if len(batch) >= opts.BatchSize {
				ins, err := flushCopyBatch(ctx, dst, "conn_logs", cols, "ts, id", false, batch)
				if err != nil {
					rows.Close()
					return tc, err
				}
				tc.Inserted += ins
				batch = batch[:0]
			}
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return tc, err
		}
		rows.Close()
	}

	if !opts.DryRun && len(batch) > 0 {
		ins, err := flushCopyBatch(ctx, dst, "conn_logs", cols, "ts, id", false, batch)
		if err != nil {
			return tc, err
		}
		tc.Inserted += ins
	}
	return tc, nil
}
