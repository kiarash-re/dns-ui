package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func DefaultAutomationConfig() AutomationConfig {
	return AutomationConfig{GlobalHourlyLimit: 10, ScanMinutes: 5, Default: AutomationGroup{Mode: "observe", MinObservations: 3, IntervalMinutes: 5, WindowMinutes: 30, ValidMinutes: 60, CooldownMinutes: 1440, TemporaryMinutes: 360, HourlyLimit: 3, ActiveLimit: 10, PostCheckMinutes: 30}, Groups: map[string]AutomationGroup{}}
}
func automationModeRank(s string) int {
	switch s {
	case "off":
		return 0
	case "observe":
		return 1
	case "dry_run":
		return 2
	case "manual":
		return 3
	case "auto":
		return 4
	}
	return -1
}
func (c AutomationConfig) Effective(id int64) AutomationGroup {
	g, ok := c.Groups[strconv.FormatInt(id, 10)]
	if !ok {
		g = c.Default
		if automationModeRank(g.Mode) > 3 {
			g.Mode = "manual"
		}
	}
	if automationModeRank(c.Default.Mode) < automationModeRank(g.Mode) {
		g.Mode = c.Default.Mode
	}
	if c.Emergency {
		g.Mode = "off"
	}
	return g
}
func ValidateAutomationConfig(c AutomationConfig) error {
	if c.GlobalHourlyLimit < 1 || c.GlobalHourlyLimit > 1000 || c.ScanMinutes < 1 || c.ScanMinutes > 1440 {
		return fmt.Errorf("invalid global automation limits")
	}
	validate := func(g AutomationGroup) error {
		if automationModeRank(g.Mode) < 0 || g.MinObservations < 3 || g.MinObservations > 100 || g.IntervalMinutes < 5 || g.IntervalMinutes > 1440 || g.WindowMinutes < 30 || g.WindowMinutes > 10080 || g.ValidMinutes < 1 || g.ValidMinutes > 10080 || g.CooldownMinutes < 1 || g.CooldownMinutes > 525600 || g.TemporaryMinutes < 1 || g.TemporaryMinutes > 10080 || g.HourlyLimit < 1 || g.HourlyLimit > 1000 || g.ActiveLimit < 1 || g.ActiveLimit > 1000 || g.PostCheckMinutes < 1 || g.PostCheckMinutes > 10080 {
			return fmt.Errorf("invalid automation group configuration")
		}
		return nil
	}
	if err := validate(c.Default); err != nil {
		return err
	}
	for k, g := range c.Groups {
		id, err := strconv.ParseInt(k, 10, 64)
		if err != nil || id <= 0 || strconv.FormatInt(id, 10) != k {
			return fmt.Errorf("invalid group id %q", k)
		}
		if err := validate(g); err != nil {
			return err
		}
	}
	return nil
}
func automationLock(ctx context.Context, tx pgx.Tx) error {
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('dns_ui_automation'))`)
	return err
}
func readAutomationConfig(ctx context.Context, tx pgx.Tx) (AutomationConfig, error) {
	var raw []byte
	var v int64
	err := tx.QueryRow(ctx, `SELECT version,data FROM automation_config WHERE id=true`).Scan(&v, &raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return DefaultAutomationConfig(), nil
	}
	if err != nil {
		return AutomationConfig{}, err
	}
	var c AutomationConfig
	err = json.Unmarshal(raw, &c)
	c.Version = v
	return c, err
}
func (d *DB) AutomationConfig(ctx context.Context) (AutomationConfig, error) {
	var c AutomationConfig
	err := pgx.BeginFunc(ctx, d.Pool, func(tx pgx.Tx) error { var err error; c, err = readAutomationConfig(ctx, tx); return err })
	return c, err
}
func (d *DB) SaveAutomationConfig(ctx context.Context, c AutomationConfig, actor string) (AutomationConfig, error) {
	if err := ValidateAutomationConfig(c); err != nil {
		return AutomationConfig{}, err
	}
	err := pgx.BeginFunc(ctx, d.Pool, func(tx pgx.Tx) error {
		if err := automationLock(ctx, tx); err != nil {
			return err
		}
		old, err := readAutomationConfig(ctx, tx)
		if err != nil {
			return err
		}
		if c.Version != old.Version {
			return ErrSettingConflict
		}
		c.Version++
		raw, err := json.Marshal(c)
		if err != nil {
			return err
		}
		// In PgBouncer exec mode pgx encodes []byte as bytea. Pass JSON as text.
		_, err = tx.Exec(ctx, `INSERT INTO automation_config(id,version,data) VALUES(true,$1,$2) ON CONFLICT(id) DO UPDATE SET version=EXCLUDED.version,data=EXCLUDED.data`, c.Version, string(raw))
		if err != nil {
			return err
		}
		now := time.Now().UnixMilli()
		event := AutomationRecord{Actor: actor, State: "configured", Action: "configure", UpdatedAt: now, Version: c.Version, Result: raw}
		if c.Emergency && !old.Emergency {
			event.State = "disabled"
			event.Action = "disable"
			if c.Default.Notify {
				event.NotifyAt = now
			}
		}
		payload, err := json.Marshal(event)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO automation_audit(record_id,at_ms,actor,data) VALUES('', $1,$2,$3)`, now, actor, string(payload))
		return err
	})
	return c, err
}
func (d *DB) GetAutomation(ctx context.Context, id string) (AutomationRecord, error) {
	var raw []byte
	err := d.Pool.QueryRow(ctx, `SELECT data FROM automation_records WHERE id=$1`, id).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return AutomationRecord{}, ErrNotFound
	}
	var r AutomationRecord
	if err == nil {
		err = json.Unmarshal(raw, &r)
	}
	return r, err
}
func (d *DB) SaveAutomation(ctx context.Context, r AutomationRecord, actor string) (AutomationRecord, error) {
	if strings.TrimSpace(r.ID) == "" || r.GroupID <= 0 || normalizeProbeDomain(r.Domain) == "" {
		return AutomationRecord{}, fmt.Errorf("invalid automation record")
	}
	r.Domain = normalizeProbeDomain(r.Domain)
	err := pgx.BeginFunc(ctx, d.Pool, func(tx pgx.Tx) error {
		if err := automationLock(ctx, tx); err != nil {
			return err
		}
		var raw []byte
		var v int64
		err := tx.QueryRow(ctx, `SELECT version,data FROM automation_records WHERE id=$1 FOR UPDATE`, r.ID).Scan(&v, &raw)
		var old AutomationRecord
		if errors.Is(err, pgx.ErrNoRows) {
			if r.Version != 0 {
				return ErrSettingConflict
			}
		} else if err != nil {
			return err
		} else {
			if err = json.Unmarshal(raw, &old); err != nil {
				return err
			}
			if v != r.Version {
				return ErrSettingConflict
			}
		}
		now := time.Now().UnixMilli()
		if r.State == "pending_approval" || r.State == "recommended" || r.State == "dry_run" || (r.State == "insufficient_evidence" && old.State != "rejected" && old.State != "dismissed") {
			current, e := readAutomationConfig(ctx, tx)
			if e != nil {
				return e
			}
			if current.Version != r.ConfigVersion || current.Effective(r.GroupID).Mode == "off" {
				return ErrSettingConflict
			}
		}
		if (r.State == "applying" && old.State == "pending_approval") || (r.State == "rollback_pending" && old.RollbackID == "") {
			id := r.OperationID
			if r.State == "rollback_pending" {
				id = r.RollbackID
			}
			var used bool
			if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM policy_reviews WHERE id=$1 UNION ALL SELECT 1 FROM automation_records WHERE data->>'operation_id'=$1 OR data->>'rollback_id'=$1)`, id).Scan(&used); err != nil {
				return err
			}
			if used || id == "" {
				return ErrSettingConflict
			}
		}
		if (old.State == "rollback_pending" && old.RollbackID != "" && r.RollbackID == "") || (old.State == "applying" && r.State == "failed") {
			id := old.OperationID
			if old.RollbackID != "" {
				id = old.RollbackID
			}
			var committed bool
			if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM policy_reviews WHERE id=$1)`, id).Scan(&committed); err != nil {
				return err
			}
			if committed {
				return ErrSettingConflict
			}
		}
		if r.State == "applying" && old.State != "applying" {
			cfg, err := readAutomationConfig(ctx, tx)
			if err != nil {
				return err
			}
			g := cfg.Effective(r.GroupID)
			if cfg.Version != r.ConfigVersion || cfg.Emergency || (g.Mode != "manual" && g.Mode != "auto") || r.OperationID == "" || old.State != "pending_approval" || old.Domain != r.Domain || old.GroupID != r.GroupID || old.NodeID != r.NodeID || old.TargetGroupID != r.TargetGroupID || old.Action != r.Action || old.Revision != r.Revision || old.ConfigVersion != r.ConfigVersion || old.ValidUntil != r.ValidUntil || r.ValidUntil <= now || (r.Action == "exclude_from_group" && !g.AllowExclude) || (r.Action == "add_to_group" && !g.AllowAdd) || (r.Action == "move_to_l4" && !g.AllowMove) || (r.Action != "exclude_from_group" && r.Action != "add_to_group" && r.Action != "move_to_l4") || (actor == "automation" && (!r.AutoEligible || g.Mode != "auto" || r.Action != "exclude_from_group")) {
				return ErrSettingConflict
			}
			var n int
			err = tx.QueryRow(ctx, `SELECT count(*) FROM automation_records WHERE id<>$1 AND ((data->>'group_id')::bigint=$2 AND data->>'domain'=$3 AND (data->>'state' IN ('applying','applied','partial','rollback_pending','failed','conflict') OR COALESCE((data->>'applied_at')::bigint,0)>$4))`, r.ID, r.GroupID, r.Domain, now-int64(g.CooldownMinutes)*60000).Scan(&n)
			if err != nil {
				return err
			}
			if n > 0 {
				return ErrSettingConflict
			}
			// Count durable admissions, including failed attempts and previous
			// lifecycles of the same recommendation. Admission is serialized.
			var global, group int
			err = tx.QueryRow(ctx, `SELECT count(DISTINCT data->>'operation_id'),count(DISTINCT data->>'operation_id') FILTER (WHERE (data->>'group_id')::bigint=$1) FROM automation_audit WHERE at_ms>$2 AND data->>'state'='applying'`, r.GroupID, now-3600000).Scan(&global, &group)
			if err != nil {
				return err
			}
			if global >= cfg.GlobalHourlyLimit || group >= g.HourlyLimit {
				return ErrSettingConflict
			}
			err = tx.QueryRow(ctx, `SELECT count(*) FROM automation_records WHERE id<>$1 AND (data->>'group_id')::bigint=$2 AND data->>'state' IN ('applying','applied','partial','rollback_pending')`, r.ID, r.GroupID).Scan(&n)
			if err != nil {
				return err
			}
			if n >= g.ActiveLimit {
				return ErrSettingConflict
			}
		}
		// Delivery lives on the immutable transition, independent of the record CAS.
		r.NotifyAt, r.NotifyAttempts, r.NotifiedAt = 0, 0, 0
		r.Version++
		r.Actor = actor
		if r.CreatedAt == 0 {
			r.CreatedAt = now
		}
		r.UpdatedAt = now
		b, err := json.Marshal(r)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO automation_records(id,version,data,group_generation,target_generation) VALUES($1,$2,$3,COALESCE((SELECT generation FROM automation_group_generations WHERE group_id=$4),0),COALESCE((SELECT generation FROM automation_group_generations WHERE group_id=$5),0)) ON CONFLICT(id) DO UPDATE SET version=EXCLUDED.version,data=EXCLUDED.data,group_generation=CASE WHEN automation_records.data->>'state'<> 'applying' AND EXCLUDED.data->>'state'='applying' THEN EXCLUDED.group_generation ELSE automation_records.group_generation END,target_generation=CASE WHEN automation_records.data->>'state'<>'applying' AND EXCLUDED.data->>'state'='applying' THEN EXCLUDED.target_generation ELSE automation_records.target_generation END`, r.ID, r.Version, string(b), r.GroupID, r.TargetGroupID)
		if err != nil {
			return err
		}
		if old.State != r.State {
			switch r.State {
			case "pending_approval", "partial", "applied", "expired", "rolled_back", "conflict", "failed":
				c, e := readAutomationConfig(ctx, tx)
				if e != nil {
					return e
				}
				if c.Effective(r.GroupID).Notify {
					event := r
					event.NotifyAt = now
					b, e = json.Marshal(event)
					if e != nil {
						return e
					}
				}
			}
		}
		_, err = tx.Exec(ctx, `INSERT INTO automation_audit(record_id,at_ms,actor,data) VALUES($1,$2,$3,$4)`, r.ID, now, actor, string(b))
		return err
	})
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		return AutomationRecord{}, ErrSettingConflict
	}
	return r, err
}
func (d *DB) ListAutomation(ctx context.Context, q AutomationQuery) ([]AutomationRecord, int, error) {
	limit := q.Limit
	if limit <= 0 {
		limit = 25
	}
	if limit > 100 {
		limit = 100
	}
	if q.Offset < 0 {
		q.Offset = 0
	}
	now := time.Now().UnixMilli()
	where := ` WHERE ($1='' OR data->>'domain' ILIKE '%'||$1||'%') AND ($2='' OR data->>'state'=$2) AND ($3::bigint=0 OR (data->>'group_id')::bigint=$3) AND ($4::bigint=0 OR (data->>'node_id')::bigint=$4)`
	source := "automation_records"
	order := "(data->>'updated_at')::bigint DESC,id"
	switch q.Kind {
	case "":
	case "history":
		source = "automation_audit"
		order = "seq DESC"

	case "recommendations":
		where += ` AND data->>'state' IN ('insufficient_evidence','recommended','dry_run','pending_approval','rejected','dismissed')`
	case "active":
		where += ` AND data->>'state' IN ('applying','applied','partial','rollback_pending')`
	case "due":
		where += ` AND group_generation>=0 AND (
          (data->>'state' IN ('applying','rollback_pending','partial') AND (data->>'attempts')::int<3 AND (data->>'retry_at')::bigint BETWEEN 0 AND $5)
          OR (data->>'state' IN ('applied','partial') AND data->>'rollback_id'='' AND data->>'owned'='true' AND data->>'action'='exclude_from_group' AND (data->>'expires_at')::bigint BETWEEN 1 AND $5)
          OR (data->>'state'='applied' AND (data->>'checked_at')::bigint=0 AND (data->>'post_check_at')::bigint BETWEEN 1 AND $5))`
		order = "id"
		if q.AfterID != "" {
			where += " AND id > $6"
		}
	default:
		return nil, 0, fmt.Errorf("invalid automation list kind")
	}
	args := []any{q.Domain, q.State, q.GroupID, q.NodeID, now}
	if q.Kind == "due" && q.AfterID != "" {
		args = append(args, q.AfterID)
	}
	page := fmt.Sprintf(" LIMIT $%d OFFSET $%d", len(args)+1, len(args)+2)
	var count int
	if err := d.Pool.QueryRow(ctx, `SELECT count(*) FROM `+source+where+` AND $5::bigint>=0`, args...).Scan(&count); err != nil {
		return nil, 0, err
	}
	args = append(args, limit, q.Offset)
	rows, err := d.Pool.Query(ctx, `SELECT data FROM `+source+where+` AND $5::bigint>=0 ORDER BY `+order+page, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []AutomationRecord{}
	for rows.Next() {
		var b []byte
		var r AutomationRecord
		if err = rows.Scan(&b); err != nil {
			return nil, 0, err
		}
		if err = json.Unmarshal(b, &r); err != nil {
			return nil, 0, err
		}
		out = append(out, r)
	}
	return out, count, rows.Err()
}
func (d *DB) ObserveAutomation(ctx context.Context, o AutomationObservation, cfg AutomationConfig) ([]AutomationObservation, error) {
	o.Domain = normalizeProbeDomain(o.Domain)
	if o.ID == "" || o.Domain == "" || o.GroupID <= 0 || o.Start <= 0 || o.End <= o.Start {
		return nil, fmt.Errorf("invalid automation observation")
	}
	var out []AutomationObservation
	err := pgx.BeginFunc(ctx, d.Pool, func(tx pgx.Tx) error {
		if err := automationLock(ctx, tx); err != nil {
			return err
		}
		current, err := readAutomationConfig(ctx, tx)
		if err != nil {
			return err
		}
		if current.Version != cfg.Version || current.Effective(o.GroupID).Mode == "off" {
			return ErrSettingConflict
		}
		b, err := json.Marshal(o)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO automation_observations(id,domain,group_id,node_id,client_hash,layer,revision,start_ms,end_ms,data) SELECT $1,$2,$3,$4,$5,$6,$7,$8,$9,$10 WHERE NOT EXISTS (SELECT 1 FROM automation_observations WHERE domain=$2 AND group_id=$3 AND node_id=$4 AND client_hash=$5 AND layer=$6 AND revision=$7 AND ((start_ms<$9 AND end_ms>$8) OR end_ms>$9)) ON CONFLICT DO NOTHING`, o.ID, o.Domain, o.GroupID, o.NodeID, o.ClientHash, o.Layer, o.Revision, o.Start, o.End, string(b))
		if err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT data FROM automation_observations WHERE domain=$1 AND group_id=$2 AND node_id=$3 AND client_hash=$4 AND layer=$5 AND revision=$6 AND end_ms<=$7 ORDER BY start_ms DESC LIMIT 100`, o.Domain, o.GroupID, o.NodeID, o.ClientHash, o.Layer, o.Revision, o.End)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var b []byte
			var item AutomationObservation
			if err = rows.Scan(&b); err != nil {
				return err
			}
			if err = json.Unmarshal(b, &item); err != nil {
				return err
			}
			out = append(out, item)
		}
		if err = rows.Err(); err != nil {
			return err
		}
		for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
			out[i], out[j] = out[j], out[i]
		}
		return nil
	})
	return out, err
}
func (d *DB) RecordAutomationRun(ctx context.Context, at int64, evaluated int, failed bool) error {
	_, err := d.Pool.Exec(ctx, `INSERT INTO automation_runs(id,last_evaluation,evaluations,failed) VALUES(true,$1,1,$2) ON CONFLICT(id) DO UPDATE SET last_evaluation=EXCLUDED.last_evaluation,evaluations=automation_runs.evaluations+1,failed=EXCLUDED.failed`, at, failed)
	return err
}
func (d *DB) AutomationStats(ctx context.Context) (AutomationStatus, error) {
	var s AutomationStatus
	err := d.Pool.QueryRow(ctx, `SELECT COALESCE((SELECT last_evaluation FROM automation_runs WHERE id),0),COALESCE((SELECT evaluations FROM automation_runs WHERE id),0),NOT COALESCE((SELECT failed FROM automation_runs WHERE id),false),count(*) FILTER(WHERE data->>'state' IN ('recommended','pending_approval')),count(*) FILTER(WHERE data->>'state'='insufficient_evidence'),count(*) FILTER(WHERE data->>'state'='rejected'),count(*) FILTER(WHERE data->>'state'='pending_approval'),count(*) FILTER(WHERE data->>'state' IN ('applied','partial','rollback_pending')),count(*) FILTER(WHERE data->>'state'='applied'),count(*) FILTER(WHERE data->>'state'='partial'),count(*) FILTER(WHERE data->>'state'='failed'),count(*) FILTER(WHERE data->>'state'='rolled_back'),count(*) FILTER(WHERE data->>'state'='expired'),COALESCE(sum((data->>'attempts')::int),0) FROM automation_records`).Scan(&s.LastEvaluation, &s.Evaluations, &s.Healthy, &s.Recommendations, &s.Suppressed, &s.Rejected, &s.Pending, &s.Active, &s.Applied, &s.Partial, &s.Failed, &s.Rollbacks, &s.Expired, &s.Retries)
	return s, err
}
