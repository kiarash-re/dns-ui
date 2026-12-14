package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
)

// A revision is an opaque token for optimistic writes. PostgreSQL changes xmin
// on every replacement, including updates from legacy writers and restores.
// "0" describes a missing row and only permits insertion.
var ErrSettingConflict = errors.New("settings changed, reload and review before saving")

func (d *DB) GetVersionedJSON(key string, v any) (string, error) {
	ctx, cancel := d.queryCtx()
	defer cancel()
	var raw []byte
	var revision string
	err := d.Pool.QueryRow(ctx, "SELECT value,xmin::text FROM settings WHERE key=$1", key).Scan(&raw, &revision)
	if errors.Is(err, pgx.ErrNoRows) {
		return "0", nil
	}
	if err != nil {
		return "", err
	}
	return revision, decodeSection(key, raw, v)
}

func decodeSection(key string, raw []byte, v any) error {
	// JSON null decoded into a struct silently leaves the defaults in place.
	if len(raw) == 0 || raw[0] != '{' {
		return fmt.Errorf("invalid %s settings object", key)
	}
	if err := json.Unmarshal(raw, v); err != nil {
		return fmt.Errorf("read %s settings: %w", key, err)
	}
	return nil
}

func (d *DB) PutVersionedJSON(key string, v any, expected string) (string, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	ctx, cancel := d.queryCtx()
	defer cancel()
	return writeRevision(ctx, d.Pool, key, b, expected)
}

// SaveGeneral commits a retention change together with every native policy.
// A failed policy update rolls back the setting as well.
func (d *DB) SaveGeneral(ctx context.Context, v any, expected string, retentionChanged, enabled bool) (string, error) {
	if !d.TimescaleDB || !retentionChanged {
		return d.PutVersionedJSON("general", v, expected)
	}
	b, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	var revision string
	err = pgx.BeginFunc(ctx, d.Pool, func(tx pgx.Tx) error {
		if err := lockRetention(ctx, tx); err != nil {
			return err
		}
		var err error
		revision, err = writeRevision(ctx, tx, "general", b, expected)
		if err != nil {
			return err
		}
		return syncRetention(ctx, tx, enabled, d.Config.RetentionDays)
	})
	return revision, err
}

func writeRevision(ctx context.Context, q interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}, key string, b []byte, expected string) (string, error) {
	var rev string
	var err error
	if expected == "0" {
		err = q.QueryRow(ctx, "INSERT INTO settings (key,value) VALUES ($1,$2::jsonb) ON CONFLICT DO NOTHING RETURNING xmin::text", key, string(b)).Scan(&rev)
	} else {
		err = q.QueryRow(ctx, "UPDATE settings SET value=$2::jsonb WHERE key=$1 AND xmin::text=$3 RETURNING xmin::text", key, string(b), expected).Scan(&rev)
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrSettingConflict
	}
	return rev, err
}

type PolicyRows struct {
	Groups  []*Group
	Nodes   []*Node
	Clients []*Client
}

// ReadPolicy reads routing inputs at a single MVCC snapshot. The caller supplies
// fresh default-filled section pointers and must discard them on any failure.
func (d *DB) ReadPolicy(sections map[string]any) (PolicyRows, error) {
	ctx, cancel := d.queryCtx()
	defer cancel()
	var policy PolicyRows
	err := pgx.BeginTxFunc(ctx, d.Pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		keys := make([]string, 0, len(sections))
		for key := range sections {
			keys = append(keys, key)
		}
		rows, err := tx.Query(ctx, "SELECT key,value FROM settings WHERE key=ANY($1::text[])", keys)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var key string
			var raw []byte
			if err := rows.Scan(&key, &raw); err != nil {
				return err
			}
			if err := decodeSection(key, raw, sections[key]); err != nil {
				return err
			}
		}
		if err := rows.Err(); err != nil {
			return err
		}
		policy.Groups, err = policyRows(ctx, tx, "SELECT "+groupCols+" FROM groups ORDER BY position, id", scanGroup)
		if err != nil {
			return err
		}
		policy.Nodes, err = policyRows(ctx, tx, "SELECT "+nodeCols+" FROM nodes ORDER BY local DESC, id", scanNode)
		if err != nil {
			return err
		}
		policy.Clients, err = policyRows(ctx, tx, "SELECT "+clientCols+" FROM clients ORDER BY id", scanClient)
		return err
	})
	return policy, err
}

func policyRows[T any](ctx context.Context, tx pgx.Tx, query string, scan func(interface{ Scan(...any) error }) (*T, error)) ([]*T, error) {
	rows, err := tx.Query(ctx, query)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (*T, error) { return scan(row) })
}
