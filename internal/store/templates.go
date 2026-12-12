package store

import (
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// Template is a reusable commercial plan for creating or renewing clients.
type Template struct {
	ID            int64   `json:"id"`
	Name          string  `json:"name"`
	LimitGB       float64 `json:"limit_gb"`
	SpeedMbps     float64 `json:"speed_mbps"`
	DurationDays  int     `json:"duration_days"`
	Reset         string  `json:"reset"`
	AllGroups     bool    `json:"all_groups"`
	Groups        []int64 `json:"group_ids"`
	MaxDevices    int     `json:"max_devices"`
	OnHoldDefault bool    `json:"on_hold_default"`
	Created       int64   `json:"created"`
	Updated       int64   `json:"updated"`
}

const templateCols = `id,name,limit_gb,speed_mbps,duration_days,reset,all_groups,group_ids,max_devices,on_hold_default,created,updated`

func scanTemplate(sc interface{ Scan(...any) error }) (*Template, error) {
	var t Template
	var grp []byte
	var created, updated time.Time
	if err := sc.Scan(
		&t.ID, &t.Name, &t.LimitGB, &t.SpeedMbps, &t.DurationDays,
		&t.Reset, &t.AllGroups, &grp, &t.MaxDevices, &t.OnHoldDefault, &created, &updated,
	); err != nil {
		return nil, err
	}
	t.Created = created.Unix()
	t.Updated = updated.Unix()
	unmarshalJSON(grp, &t.Groups)
	if t.Groups == nil {
		t.Groups = []int64{}
	}
	if t.MaxDevices <= 0 {
		t.MaxDevices = 3
	}
	return &t, nil
}

func (d *DB) Templates() ([]*Template, error) {
	ctx, cancel := d.queryCtx()
	defer cancel()

	rows, err := d.Pool.Query(ctx, `SELECT `+templateCols+` FROM templates ORDER BY lower(name), id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Template{}
	for rows.Next() {
		t, err := scanTemplate(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (d *DB) Template(id int64) (*Template, error) {
	ctx, cancel := d.queryCtx()
	defer cancel()

	t, err := scanTemplate(d.Pool.QueryRow(ctx, `SELECT `+templateCols+` FROM templates WHERE id = $1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return t, err
}

func (d *DB) SaveTemplate(t *Template) error {
	if t.Groups == nil {
		t.Groups = []int64{}
	}
	if t.MaxDevices <= 0 {
		t.MaxDevices = 3
	}
	switch t.Reset {
	case "never", "month", "week", "day":
	default:
		t.Reset = "month"
	}
	t.Updated = now()

	ctx, cancel := d.queryCtx()
	defer cancel()

	if t.ID == 0 {
		t.Created = t.Updated
		err := d.Pool.QueryRow(ctx, `INSERT INTO templates(
			name,limit_gb,speed_mbps,duration_days,reset,all_groups,group_ids,max_devices,on_hold_default,created,updated
		) VALUES($1,$2,$3,$4,$5,$6,$7::jsonb,$8,$9,$10,$11) RETURNING id`,
			t.Name, t.LimitGB, t.SpeedMbps, t.DurationDays, t.Reset, t.AllGroups,
			marshalJSON(t.Groups), t.MaxDevices, t.OnHoldDefault, unixToTime(t.Created), unixToTime(t.Updated),
		).Scan(&t.ID)
		return uniq(err, "a template with this name exists")
	}

	_, err := d.Pool.Exec(ctx, `UPDATE templates SET
		name=$1,limit_gb=$2,speed_mbps=$3,duration_days=$4,reset=$5,all_groups=$6,
		group_ids=$7::jsonb,max_devices=$8,on_hold_default=$9,updated=$10
		WHERE id=$11`,
		t.Name, t.LimitGB, t.SpeedMbps, t.DurationDays, t.Reset, t.AllGroups,
		marshalJSON(t.Groups), t.MaxDevices, t.OnHoldDefault, unixToTime(t.Updated), t.ID,
	)
	return uniq(err, "a template with this name exists")
}

func (d *DB) DeleteTemplate(id int64) error {
	ctx, cancel := d.queryCtx()
	defer cancel()

	_, err := d.Pool.Exec(ctx, `DELETE FROM templates WHERE id = $1`, id)
	return err
}
