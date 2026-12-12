package store

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

var clientIndexes = []string{
	`CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_clients_name_order ON clients (lower(name),id)`,
	`CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_clients_status ON clients (enabled,expires,id)`,
	`CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_clients_usage_order ON clients (used_bytes DESC,id)`,
	`CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_clients_created_order ON clients (created DESC,id)`,
}

var clientSearchIndexes = []string{
	`CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_clients_name_trgm ON clients USING gin (lower(name) %s)`,
	`CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_clients_ips_trgm ON clients USING gin (lower(ips::text) %s)`,
}

func (d *DB) setupClientIndexes(ctx context.Context) error {
	for _, stmt := range clientIndexes {
		if _, err := d.Pool.Exec(ctx, stmt); err != nil {
			return fmt.Errorf("create client index: %w", err)
		}
	}
	var schema string
	if err := RetryTx(ctx, d.Pool, 3, func(tx pgx.Tx) error {
		// The extension is shared by every schema in the database. Explicitly installing
		// it in public keeps an ephemeral schema from owning it through its search_path.
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('dns_ui_pg_trgm'))`); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `CREATE EXTENSION IF NOT EXISTS pg_trgm WITH SCHEMA public`); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `SELECT n.nspname FROM pg_extension e JOIN pg_namespace n ON n.oid=e.extnamespace
			WHERE e.extname='pg_trgm' AND has_schema_privilege(n.oid, 'USAGE')`).Scan(&schema)
	}); err != nil {
		var pgErr *pgconn.PgError
		if errors.Is(err, pgx.ErrNoRows) || (errors.As(err, &pgErr) && (pgErr.Code == "42501" || pgErr.Code == "0A000" || pgErr.Code == "58P01" || pgErr.Code == "3F000")) {
			return nil // core pagination works without the optional extension
		}
		return fmt.Errorf("enable client substring search indexes: %w", err)
	}
	opClass := pgx.Identifier{schema, "gin_trgm_ops"}.Sanitize()
	for _, stmt := range clientSearchIndexes {
		if _, err := d.Pool.Exec(ctx, fmt.Sprintf(stmt, opClass)); err != nil {
			return fmt.Errorf("create client substring search index: %w", err)
		}
	}
	return nil
}
