// Package store manages PostgreSQL / TimescaleDB persistence for settings, admins,
// sessions, API tokens, nodes, DNS groups, clients, audit/system logs, and rollups.
package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// DB wraps a pgx connection pool with write concurrency control, migrations, and
// batched API token usage tracking.
type DB struct {
	Pool        *pgxpool.Pool
	Config      Config
	TimescaleDB bool
	writeSem    chan struct{}
	log         *slog.Logger

	tokMu     sync.Mutex
	tokUsed   map[int64]time.Time
	tokStop   chan struct{}
	tokDone   chan struct{}
	closeOnce sync.Once
}

var ErrNotFound = errors.New("not found")

// Open connects to PostgreSQL, detects TimescaleDB, runs idempotent migrations, and
// starts background maintenance loops.
func Open(ctx context.Context, cfg Config, log *slog.Logger) (*DB, error) {
	if cfg.URL == "" {
		return nil, errors.New("database URL is empty")
	}
	if !cfg.PgBouncer && isPgBouncerURL(cfg.URL) {
		cfg.PgBouncer = true
	}
	cfg = cfg.withDefaults()
	if log == nil {
		log = slog.Default()
	}

	poolCfg, err := pgxpool.ParseConfig(cfg.URL)
	if err != nil {
		return nil, fmt.Errorf("parse database url: %w", err)
	}
	poolCfg.MaxConns = cfg.MaxConns
	poolCfg.MinConns = cfg.MinConns
	poolCfg.MaxConnLifetime = cfg.MaxConnLifetime
	poolCfg.MaxConnIdleTime = cfg.MaxConnIdleTime
	poolCfg.HealthCheckPeriod = cfg.HealthCheckPeriod
	poolCfg.ConnConfig.ConnectTimeout = cfg.ConnectTimeout
	poolCfg.ConnConfig.DefaultQueryExecMode = cfg.QueryExecMode()

	pool, err := pgxpool.NewWithConfig(ctx, poolCfg)
	if err != nil {
		return nil, fmt.Errorf("open database pool: %w", err)
	}

	pingCtx, cancel := context.WithTimeout(ctx, cfg.ConnectTimeout)
	err = pool.Ping(pingCtx)
	cancel()
	if err != nil {
		pool.Close()
		return nil, fmt.Errorf("ping database: %w", err)
	}

	d := &DB{
		Pool:     pool,
		Config:   cfg,
		writeSem: make(chan struct{}, cfg.MaxWriteConcurrency),
		log:      log,
		tokUsed:  make(map[int64]time.Time),
		tokStop:  make(chan struct{}),
		tokDone:  make(chan struct{}),
	}

	if !cfg.DisableTimescale {
		d.TimescaleDB = d.detectTimescaleDB(ctx)
	}

	if err := d.migrate(ctx); err != nil {
		pool.Close()
		return nil, err
	}

	go d.tokenFlushLoop()
	return d, nil
}

// OpenEnv loads Config from environment variables (or <dataDir>/database.env) and opens the DB.
func OpenEnv(ctx context.Context, dataDir string, log *slog.Logger) (*DB, error) {
	cfg, err := ConfigFromEnv(dataDir)
	if err != nil {
		return nil, err
	}
	return Open(ctx, cfg, log)
}

func (d *DB) detectTimescaleDB(ctx context.Context) bool {
	var exists bool
	if err := d.Pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'timescaledb')`).Scan(&exists); err == nil && exists {
		return true
	}
	if _, err := d.Pool.Exec(ctx, `CREATE EXTENSION IF NOT EXISTS timescaledb`); err != nil {
		d.log.Debug("timescaledb extension unavailable; falling back to plain PostgreSQL", "err", err)
		return false
	}
	if err := d.Pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'timescaledb')`).Scan(&exists); err != nil {
		return false
	}
	return exists
}

// Close flushes pending token usage updates and closes the connection pool.
// It is safe to call Close multiple times.
func (d *DB) Close() error {
	d.closeOnce.Do(func() {
		close(d.tokStop)
		<-d.tokDone

		flushCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		d.flushTokenUses(flushCtx)
		cancel()

		d.Pool.Close()
	})
	return nil
}

// HasTimescaleDB reports whether TimescaleDB hypertables and policies are active.
func (d *DB) HasTimescaleDB() bool {
	return d.TimescaleDB
}

// WithWritePermit bounds concurrent heavy write operations using the configured semaphore.
func (d *DB) WithWritePermit(ctx context.Context, fn func(context.Context) error) error {
	select {
	case d.writeSem <- struct{}{}:
		defer func() { <-d.writeSem }()
	case <-ctx.Done():
		return ctx.Err()
	}
	return fn(ctx)
}

// RetryTx executes fn inside a PostgreSQL transaction, retrying transient serialization,
// deadlock, and lock-timeout errors (SQLSTATE 40P01, 40001, 55P03) with jittered backoff.
func RetryTx(ctx context.Context, pool *pgxpool.Pool, maxAttempts int, fn func(pgx.Tx) error) error {
	if maxAttempts <= 0 {
		maxAttempts = 3
	}
	var lastErr error
	for attempt := 0; attempt < maxAttempts; attempt++ {
		tx, err := pool.Begin(ctx)
		if err != nil {
			lastErr = err
			if !isRetryablePGError(err) || attempt == maxAttempts-1 {
				return err
			}
			if err := sleepBackoff(ctx, attempt); err != nil {
				return err
			}
			continue
		}

		err = fn(tx)
		if err == nil {
			err = tx.Commit(ctx)
		} else {
			_ = tx.Rollback(ctx)
		}
		if err == nil {
			return nil
		}
		lastErr = err
		if !isRetryablePGError(err) || attempt == maxAttempts-1 {
			return err
		}
		if err := sleepBackoff(ctx, attempt); err != nil {
			return err
		}
	}
	return lastErr
}

func isRetryablePGError(err error) bool {
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) {
		return false
	}
	switch pgErr.Code {
	case "40P01", "40001", "55P03":
		return true
	default:
		return false
	}
}

func sleepBackoff(ctx context.Context, attempt int) error {
	base := 25 * time.Millisecond << attempt
	jitter := time.Duration(rand.Int64N(int64(base/2) + 1))
	t := time.NewTimer(base + jitter)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (d *DB) queryCtx() (context.Context, context.CancelFunc) {
	timeout := d.Config.QueryTimeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	return context.WithTimeout(context.Background(), timeout)
}

// ---- settings: one JSON value per section ----

// GetJSON reads a settings section into v. A missing key leaves v unchanged (defaults).
func (d *DB) GetJSON(key string, v any) error {
	ctx, cancel := d.queryCtx()
	defer cancel()

	var raw []byte
	err := d.Pool.QueryRow(ctx, `SELECT value FROM settings WHERE key = $1`, key).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, v)
}

// PutJSON stores a settings section as JSONB.
func (d *DB) PutJSON(key string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	ctx, cancel := d.queryCtx()
	defer cancel()

	_, err = d.Pool.Exec(ctx, `INSERT INTO settings(key, value) VALUES($1, $2::jsonb) ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value`, key, string(b))
	return err
}

// DeleteSetting removes a settings key if it exists.
func (d *DB) DeleteSetting(key string) error {
	ctx, cancel := d.queryCtx()
	defer cancel()

	_, err := d.Pool.Exec(ctx, `DELETE FROM settings WHERE key = $1`, key)
	return err
}

// DBStats summarizes database engine, pooling, hypertable, and compression metadata.
type DBStats struct {
	Engine                 string `json:"db_engine"`
	PgBouncer              bool   `json:"pgbouncer"`
	Hypertables            int    `json:"hypertables"`
	Chunks                 int    `json:"chunks"`
	CompressionBeforeBytes int64  `json:"compression_before_bytes"`
	CompressionAfterBytes  int64  `json:"compression_after_bytes"`
}

// Stats returns database engine, pooling, hypertable, and compression metadata.
func (d *DB) Stats(ctx context.Context) DBStats {
	st := DBStats{
		Engine:    "postgresql",
		PgBouncer: d.Config.PgBouncer,
	}
	if !d.TimescaleDB {
		return st
	}
	st.Engine = "timescaledb"
	_ = d.Pool.QueryRow(ctx,
		`SELECT COUNT(*) FROM timescaledb_information.hypertables WHERE hypertable_schema = current_schema()`,
	).Scan(&st.Hypertables)
	_ = d.Pool.QueryRow(ctx,
		`SELECT COUNT(*) FROM timescaledb_information.chunks WHERE hypertable_schema = current_schema()`,
	).Scan(&st.Chunks)
	_ = d.Pool.QueryRow(ctx, `
		SELECT
			COALESCE(SUM(s.before_compression_total_bytes), 0)::bigint,
			COALESCE(SUM(s.after_compression_total_bytes), 0)::bigint
		FROM timescaledb_information.hypertables h
		CROSS JOIN LATERAL hypertable_compression_stats(format('%I.%I', h.hypertable_schema, h.hypertable_name)::regclass) s
		WHERE h.hypertable_schema = current_schema() AND h.compression_enabled
	`).Scan(&st.CompressionBeforeBytes, &st.CompressionAfterBytes)
	return st
}

// DatabaseSize returns the current PostgreSQL database size in bytes.
func (d *DB) DatabaseSize(ctx context.Context) (int64, error) {
	var size int64
	if err := d.Pool.QueryRow(ctx, `SELECT pg_database_size(current_database())`).Scan(&size); err != nil {
		return 0, err
	}
	return size, nil
}

// LogSpanDays returns the number of days covered by dns_logs (at least 1).
func (d *DB) LogSpanDays(ctx context.Context) (int, error) {
	var days int
	if err := d.Pool.QueryRow(ctx, `SELECT GREATEST(1, COALESCE(EXTRACT(DAY FROM NOW() - MIN(ts))::int + 1, 1)) FROM dns_logs`).Scan(&days); err != nil {
		return 1, err
	}
	return days, nil
}

// ---- helpers ----

func now() int64 { return time.Now().Unix() }

func unixToTime(sec int64) time.Time {
	return time.Unix(sec, 0).UTC()
}

func unixToNullTime(sec int64) *time.Time {
	if sec == 0 {
		return nil
	}
	t := time.Unix(sec, 0).UTC()
	return &t
}

func nullTimeToUnix(t *time.Time) int64 {
	if t == nil {
		return 0
	}
	return t.Unix()
}

func marshalJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func unmarshalJSON(raw []byte, v any) {
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, v)
	}
}
