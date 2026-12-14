package store

import (
	"context"
	"encoding/json"
	"time"
)

// ClaimAutomationDelivery leases a single transition without touching policy intent.
func (d *DB) ClaimAutomationDelivery(ctx context.Context, now int64) (int64, AutomationRecord, error) {
	var seq int64
	var raw []byte
	var r AutomationRecord
	err := d.Pool.QueryRow(ctx, `WITH due AS (
 SELECT seq FROM automation_audit WHERE (data->>'notify_at')::bigint BETWEEN 1 AND $1
 AND (data->>'notify_attempts')::int<3
 AND (data->>'state'<>'pending_approval' OR EXISTS(SELECT 1 FROM automation_records r WHERE r.id=automation_audit.record_id AND r.data->>'state'='pending_approval'))
 ORDER BY seq LIMIT 1 FOR UPDATE SKIP LOCKED)
 UPDATE automation_audit a SET data=a.data || jsonb_build_object('notify_attempts',(a.data->>'notify_attempts')::int+1,'notify_at',$1::bigint+120000)
 FROM due WHERE a.seq=due.seq RETURNING a.seq,a.data`, now).Scan(&seq, &raw)
	if err == nil {
		err = json.Unmarshal(raw, &r)
	}
	return seq, r, err
}

func (d *DB) FinishAutomationDelivery(ctx context.Context, seq int64, attempt int, next, sent int64) error {
	_, err := d.Pool.Exec(ctx, `UPDATE automation_audit SET data=data || jsonb_build_object('notify_at',$2::bigint,'notified_at',$3::bigint) WHERE seq=$1 AND (data->>'notify_attempts')::int=$4`, seq, next, sent, attempt)
	return err
}

// PruneAutomation bounds each maintenance transaction. Retain active work,
// operator suppression and any history still needed for a configured cooldown.
func (d *DB) PruneAutomation(ctx context.Context, now time.Time) error {
	for _, q := range []string{
		`DELETE FROM automation_observations WHERE id IN (SELECT id FROM automation_observations WHERE end_ms<$1-2592000000 LIMIT 2000)`,
		`DELETE FROM automation_audit WHERE seq IN (SELECT seq FROM automation_audit WHERE at_ms<$1-31622400000 ORDER BY seq LIMIT 1000)`,
		`DELETE FROM automation_records WHERE id IN (SELECT id FROM automation_records WHERE (data->>'updated_at')::bigint<$1-31622400000 AND data->>'state' IN ('expired','rolled_back','insufficient_evidence','recommended','dry_run','pending_approval') LIMIT 500)`,
	} {
		if _, err := d.Pool.Exec(ctx, q, now.UnixMilli()); err != nil {
			return err
		}
	}
	return nil
}
