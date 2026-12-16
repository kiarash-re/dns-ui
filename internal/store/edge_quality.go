package store

import (
	"context"
	"encoding/json"
	"maps"
	"reflect"

	"github.com/jackc/pgx/v5"
)

const (
	EdgeQualitySetting  = "packetway_edge_quality"
	EdgeQualityStateKey = "packetway_edge_quality_state"
)

// Only durable routing ownership and cooldown survive restart. Fresh probe
// windows always have to be collected again.
type EdgeQualityState struct {
	Original int64 `json:"original"`
	Current  int64 `json:"current"`
	Switched int64 `json:"switched"`
}

type EdgeQualityChange struct {
	Resolver, From, To *Node
	Details            string
}

// CommitEdgeQuality atomically fences operator edits and persists the new
// preferences, failback ownership and corresponding audit trail.
func (d *DB) CommitEdgeQuality(ctx context.Context, configRev, stateRev string, monitorRev int64, groups []*Group, states map[int64]EdgeQualityState, changes []EdgeQualityChange) error {
	b, err := json.Marshal(states)
	if err != nil {
		return err
	}
	return pgx.BeginFunc(ctx, d.Pool, func(tx pgx.Tx) error {
		var rev, mode string
		if err := tx.QueryRow(ctx, `SELECT xmin::text,value->>'mode' FROM settings WHERE key=$1 FOR SHARE`, EdgeQualitySetting).Scan(&rev, &mode); err != nil {
			return err
		}
		if rev != configRev || mode != "auto" {
			return ErrSettingConflict
		}
		var monitoring bool
		var revision int64
		if err := tx.QueryRow(ctx, `SELECT (value->>'enabled')::boolean,(value->>'revision')::bigint FROM settings WHERE key='probe_monitor' FOR SHARE`).Scan(&monitoring, &revision); err != nil {
			return err
		}
		if !monitoring || revision != monitorRev {
			return ErrSettingConflict
		}
		if len(changes) > 0 {
			current, err := policyRows(ctx, tx, "SELECT "+groupCols+" FROM groups ORDER BY position,id FOR SHARE", scanGroup)
			if err != nil {
				return err
			}
			if !reflect.DeepEqual(current, groups) {
				return ErrSettingConflict
			}
		}
		if _, err := writeRevision(ctx, tx, EdgeQualityStateKey, b, stateRev); err != nil {
			return err
		}
		for _, c := range changes {
			for _, n := range []*Node{c.Resolver, c.From, c.To} {
				live, err := scanNode(tx.QueryRow(ctx, "SELECT "+nodeCols+" FROM nodes WHERE id=$1 FOR UPDATE", n.ID))
				if err != nil {
					return err
				}
				if !live.Enabled || live.Drain || !live.Joined || live.Addr != n.Addr || live.CertSerial != n.CertSerial || live.APIPort != n.APIPort ||
					(n == c.Resolver && (!live.DNS || !maps.Equal(live.EdgeOverrides, n.EdgeOverrides))) || (n != c.Resolver && !live.L7) {
					return ErrSettingConflict
				}
			}
			tag, err := tx.Exec(ctx, `UPDATE nodes SET preferred_edge_id=$1 WHERE id=$2 AND preferred_edge_id=$3`, c.To.ID, c.Resolver.ID, c.From.ID)
			if err != nil {
				return err
			}
			if tag.RowsAffected() != 1 {
				return ErrSettingConflict
			}
			if _, err := tx.Exec(ctx, `INSERT INTO audit(ts,kind,event,details,ip,cc,result) VALUES(now(),'node','edge_quality_switch',$1,'','','ok')`, c.Details); err != nil {
				return err
			}
		}
		return nil
	})
}
