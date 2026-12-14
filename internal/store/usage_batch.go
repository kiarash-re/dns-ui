package store

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
)

const (
	UsageModeClient = "client"
	UsageModePublic = "public"
)

// ErrUsageRestoreGenerationMismatch reports that a usage batch was captured under a
// different restore_generation and must not be applied to the current database state.
var ErrUsageRestoreGenerationMismatch = errors.New("usage batch restore generation mismatch")

// UsageBatch is an immutable, idempotent accounting batch with frozen mode,
// identity, period, capture timestamp, and restore generation.
type UsageBatch struct {
	ID                string           `json:"id"`
	Mode              string           `json:"mode"`
	RestoreGeneration string           `json:"restore_generation"`
	CapturedAt        time.Time        `json:"captured_at"`
	Period            string           `json:"period,omitempty"`
	Clients           map[int64]int64  `json:"clients,omitempty"`
	Public            map[string]int64 `json:"public,omitempty"`
}

// UsageBatchResult summarizes the outcome of ApplyUsageBatch.
type UsageBatchResult struct {
	Applied        bool
	AlreadyApplied bool
	RowsAffected   int64
}

// RestoreGeneration returns the current restore_generation settings value, or "" if unset.
func (d *DB) RestoreGeneration(ctx context.Context) (string, error) {
	if ctx == nil {
		var cancel context.CancelFunc
		ctx, cancel = d.queryCtx()
		defer cancel()
	}
	var gen string
	err := d.Pool.QueryRow(ctx, `SELECT COALESCE((SELECT value #>> '{}' FROM settings WHERE key = 'restore_generation'), '')`).Scan(&gen)
	return gen, err
}

// ApplyUsageBatch atomically verifies restore_generation, records the batch receipt in
// usage_receipts, and applies the frozen client or public byte increments in one transaction.
//
// Replaying an already-committed batch ID returns AlreadyApplied=true with nil error and
// does not double-count bytes. Client increments are fenced against resets whose
// period_start is newer than batch.CapturedAt.
func (d *DB) ApplyUsageBatch(ctx context.Context, batch UsageBatch) (UsageBatchResult, error) {
	if batch.ID == "" {
		return UsageBatchResult{}, errors.New("usage batch id is required")
	}

	var (
		clientIDs []int64
		publicIPs []string
		deltas    []int64
	)

	switch batch.Mode {
	case UsageModeClient:
		clientIDs = make([]int64, 0, len(batch.Clients))
		for id, delta := range batch.Clients {
			if delta < 0 {
				return UsageBatchResult{}, fmt.Errorf("negative client usage delta for client %d", id)
			}
			if delta == 0 {
				continue
			}
			clientIDs = append(clientIDs, id)
		}
		if len(clientIDs) == 0 {
			return UsageBatchResult{}, nil
		}
		slices.Sort(clientIDs)
		deltas = make([]int64, len(clientIDs))
		for i, id := range clientIDs {
			deltas[i] = batch.Clients[id]
		}
	case UsageModePublic:
		if batch.Period == "" {
			return UsageBatchResult{}, errors.New("usage batch period is required")
		}
		publicIPs = make([]string, 0, len(batch.Public))
		for ip, delta := range batch.Public {
			if delta < 0 {
				return UsageBatchResult{}, fmt.Errorf("negative public usage delta for ip %q", ip)
			}
			if delta == 0 {
				continue
			}
			publicIPs = append(publicIPs, ip)
		}
		if len(publicIPs) == 0 {
			return UsageBatchResult{}, nil
		}
		slices.Sort(publicIPs)
		deltas = make([]int64, len(publicIPs))
		for i, ip := range publicIPs {
			deltas[i] = batch.Public[ip]
		}
	default:
		return UsageBatchResult{}, fmt.Errorf("unknown usage batch mode %q", batch.Mode)
	}

	if ctx == nil {
		var cancel context.CancelFunc
		ctx, cancel = d.queryCtx()
		defer cancel()
	}

	var res UsageBatchResult
	err := d.WithWritePermit(ctx, func(ctx context.Context) error {
		return RetryTx(ctx, d.Pool, 3, func(tx pgx.Tx) error {
			res = UsageBatchResult{}

			var currentGen string
			err := tx.QueryRow(ctx, `SELECT COALESCE(value #>> '{}', '') FROM settings WHERE key = 'restore_generation' FOR SHARE`).Scan(&currentGen)
			if errors.Is(err, pgx.ErrNoRows) {
				currentGen = ""
			} else if err != nil {
				return err
			}
			if currentGen != batch.RestoreGeneration {
				return ErrUsageRestoreGenerationMismatch
			}

			rtag, err := tx.Exec(ctx, `INSERT INTO usage_receipts (batch_id) VALUES ($1) ON CONFLICT (batch_id) DO NOTHING`, batch.ID)
			if err != nil {
				return err
			}
			if rtag.RowsAffected() == 0 {
				res = UsageBatchResult{AlreadyApplied: true}
				return nil
			}

			if batch.Mode == UsageModeClient {
				var capturedAt *time.Time
				if !batch.CapturedAt.IsZero() {
					t := batch.CapturedAt.UTC()
					capturedAt = &t
				}
				utag, err := tx.Exec(ctx, `UPDATE clients AS c
					SET used_bytes = c.used_bytes + u.delta
					FROM UNNEST($1::bigint[], $2::bigint[]) AS u(id, delta)
					WHERE c.id = u.id
					  AND ($3::timestamptz IS NULL OR c.period_start IS NULL OR c.period_start <= $3)`,
					clientIDs, deltas, capturedAt)
				if err != nil {
					return err
				}
				res = UsageBatchResult{Applied: true, RowsAffected: utag.RowsAffected()}
				return nil
			}

			utag, err := tx.Exec(ctx, `INSERT INTO public_usage (ip, period, bytes)
				SELECT u.ip, $1, u.bytes
				FROM UNNEST($2::text[], $3::bigint[]) AS u(ip, bytes)
				ON CONFLICT (ip, period) DO UPDATE
				SET bytes = public_usage.bytes + EXCLUDED.bytes`,
				batch.Period, publicIPs, deltas)
			if err != nil {
				return err
			}
			res = UsageBatchResult{Applied: true, RowsAffected: utag.RowsAffected()}
			return nil
		})
	})
	return res, err
}

// HasUsageReceipt reports whether batchID has already been recorded in usage_receipts.
func (d *DB) HasUsageReceipt(ctx context.Context, batchID string) (bool, error) {
	if ctx == nil {
		var cancel context.CancelFunc
		ctx, cancel = d.queryCtx()
		defer cancel()
	}
	var exists bool
	err := d.Pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM usage_receipts WHERE batch_id = $1)`, batchID).Scan(&exists)
	return exists, err
}

// PruneUsageBatchReceipts deletes usage_receipts entries older than before.
func (d *DB) PruneUsageBatchReceipts(ctx context.Context, before time.Time) (int64, error) {
	if ctx == nil {
		var cancel context.CancelFunc
		ctx, cancel = d.queryCtx()
		defer cancel()
	}
	var deleted int64
	err := d.WithWritePermit(ctx, func(ctx context.Context) error {
		tag, err := d.Pool.Exec(ctx, `DELETE FROM usage_receipts WHERE applied_at < $1`, before.UTC())
		if err != nil {
			return err
		}
		deleted = tag.RowsAffected()
		return nil
	})
	return deleted, err
}
