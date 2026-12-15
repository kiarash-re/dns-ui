package store

import (
	"context"
	"time"
)

// NodeAvailability counts only observed minutes. Missing samples (including
// panel downtime) reduce coverage, never the measured success rate.
type NodeAvailability map[string]AvailabilityWindow

type AvailabilityWindow struct {
	Percent  float64 `json:"percent"`
	Samples  int     `json:"samples"`
	Expected int     `json:"expected"`
}

const availabilityRetention = 30 * 24 * time.Hour

// RecordAvailability stores at most one observation per node per UTC minute.
// Recheck membership in SQL so a concurrent node deletion cannot spoil the batch.
func (d *DB) RecordAvailability(ctx context.Context, at time.Time, samples map[int64]bool) error {
	at = at.Truncate(time.Minute)
	ids := make([]int64, 0, len(samples))
	up := make([]bool, 0, len(samples))
	for id, ok := range samples {
		ids = append(ids, id)
		up = append(up, ok)
	}
	_, err := d.Pool.Exec(ctx, `
		WITH expired AS (DELETE FROM node_availability WHERE ts <= $1)
		INSERT INTO node_availability (ts, node_id, available)
		SELECT $2, n.id, s.available
		FROM unnest($3::bigint[], $4::boolean[]) AS s(id, available)
		JOIN nodes n ON n.id = s.id
		WHERE n.enabled AND (n.local OR n.joined)
		ON CONFLICT (ts, node_id) DO NOTHING`, at.Add(-availabilityRetention), at, ids, up)
	return err
}

func (d *DB) NodeAvailability(ctx context.Context, at time.Time) (map[int64]NodeAvailability, error) {
	at = at.Truncate(time.Minute)
	rows, err := d.Pool.Query(ctx, `
		SELECT node_id,
			count(*) FILTER (WHERE ts > $1), count(*) FILTER (WHERE ts > $1 AND available),
			count(*) FILTER (WHERE ts > $2), count(*) FILTER (WHERE ts > $2 AND available),
			count(*), count(*) FILTER (WHERE available)
		FROM node_availability WHERE ts > $3 AND ts <= $4 GROUP BY node_id`,
		at.Add(-24*time.Hour), at.Add(-7*24*time.Hour), at.Add(-availabilityRetention), at)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make(map[int64]NodeAvailability)
	for rows.Next() {
		var id int64
		var day, dayUp, week, weekUp, month, monthUp int
		if err := rows.Scan(&id, &day, &dayUp, &week, &weekUp, &month, &monthUp); err != nil {
			return nil, err
		}
		result[id] = NodeAvailability{
			"24h": availabilityWindow(1, day, dayUp),
			"7d":  availabilityWindow(7, week, weekUp),
			"30d": availabilityWindow(30, month, monthUp),
		}
	}
	return result, rows.Err()
}

func availabilityWindow(days, samples, successes int) AvailabilityWindow {
	w := AvailabilityWindow{Samples: samples, Expected: days * 24 * 60}
	if samples > 0 {
		w.Percent = 100 * float64(successes) / float64(samples)
	}
	return w
}
