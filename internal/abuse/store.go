package abuse

import (
	"context"
	"errors"
	"net/netip"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// Store persists decisions independently of client quotas and operator limits.
type Store struct{ Pool *pgxpool.Pool }

func (s Store) Insert(ctx context.Context, a Action) (bool, error) {
	if s.Pool == nil {
		return false, errors.New("abuse database unavailable")
	}
	if a.ID == "" || a.IncidentID == "" || a.Subject == "" || !a.Address.IsValid() || a.Reason == "" || a.Issuer == "" || !a.WindowStart.Before(a.WindowEnd) || !a.IssuedAt.Before(a.ExpiresAt) || (a.Action != "report" && a.Action != "throttle" && a.Action != "block") || (a.Action == "block" && !a.Identified) {
		return false, errors.New("invalid abuse action")
	}
	tag, err := s.Pool.Exec(ctx, `INSERT INTO abuse_actions (id,incident_id,subject,address,identified,reason,window_start,window_end,action,issuer,issued_at,expires_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12) ON CONFLICT (incident_id) DO NOTHING`, a.ID, a.IncidentID, a.Subject, a.Address.Unmap().String(), a.Identified, a.Reason, a.WindowStart, a.WindowEnd, a.Action, a.Issuer, a.IssuedAt, a.ExpiresAt)
	return err == nil && tag.RowsAffected() == 1, err
}
func (s Store) Release(ctx context.Context, id string, now time.Time) (bool, error) {
	if s.Pool == nil {
		return false, errors.New("abuse database unavailable")
	}
	tag, err := s.Pool.Exec(ctx, `UPDATE abuse_actions SET released_at=$2 WHERE id=$1 AND released_at IS NULL`, id, now)
	return err == nil && tag.RowsAffected() == 1, err
}

// List returns bounded newest-first review records, including expired and released records.
func (s Store) List(ctx context.Context, limit int) ([]Action, error) {
	if s.Pool == nil {
		return nil, errors.New("abuse database unavailable")
	}
	if limit < 1 || limit > 1000 {
		return nil, errors.New("invalid limit")
	}
	return s.query(ctx, `SELECT id,incident_id,subject,address,identified,reason,window_start,window_end,action,issuer,issued_at,expires_at,released_at FROM abuse_actions ORDER BY issued_at DESC,id DESC LIMIT $1`, limit)
}
func (s Store) Active(ctx context.Context) ([]Action, error) {
	return s.query(ctx, `SELECT id,incident_id,subject,address,identified,reason,window_start,window_end,action,issuer,issued_at,expires_at,released_at FROM abuse_actions WHERE released_at IS NULL AND expires_at>now() AND action!='report' ORDER BY issued_at ASC`)
}
func (s Store) query(ctx context.Context, q string, args ...any) ([]Action, error) {
	rows, err := s.Pool.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]Action, 0)
	for rows.Next() {
		var a Action
		var ip string
		if err = rows.Scan(&a.ID, &a.IncidentID, &a.Subject, &ip, &a.Identified, &a.Reason, &a.WindowStart, &a.WindowEnd, &a.Action, &a.Issuer, &a.IssuedAt, &a.ExpiresAt, &a.ReleasedAt); err != nil {
			return nil, err
		}
		a.Address, err = netip.ParseAddr(ip)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}
