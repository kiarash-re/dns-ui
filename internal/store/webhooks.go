package store

import (
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// Webhook is an outbound signed HTTP webhook target.
type Webhook struct {
	ID      int64    `json:"id"`
	Name    string   `json:"name"`
	URL     string   `json:"url"`
	Secret  string   `json:"-"`
	Enabled bool     `json:"enabled"`
	Events  []string `json:"events"`
	Created int64    `json:"created"`
}

const webhookCols = `id,name,url,secret,enabled,events,created`

func scanWebhook(sc interface{ Scan(...any) error }) (*Webhook, error) {
	var h Webhook
	var ev []byte
	var created time.Time
	if err := sc.Scan(&h.ID, &h.Name, &h.URL, &h.Secret, &h.Enabled, &ev, &created); err != nil {
		return nil, err
	}
	h.Created = created.Unix()
	unmarshalJSON(ev, &h.Events)
	if h.Events == nil {
		h.Events = []string{}
	}
	return &h, nil
}

func (d *DB) Webhooks() ([]*Webhook, error) {
	ctx, cancel := d.queryCtx()
	defer cancel()

	rows, err := d.Pool.Query(ctx, `SELECT `+webhookCols+` FROM webhooks ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Webhook{}
	for rows.Next() {
		h, err := scanWebhook(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

func (d *DB) Webhook(id int64) (*Webhook, error) {
	ctx, cancel := d.queryCtx()
	defer cancel()

	h, err := scanWebhook(d.Pool.QueryRow(ctx, `SELECT `+webhookCols+` FROM webhooks WHERE id = $1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return h, err
}

func (d *DB) EnabledWebhooksForEvent(event string) ([]*Webhook, error) {
	all, err := d.Webhooks()
	if err != nil {
		return nil, err
	}
	var out []*Webhook
	for _, h := range all {
		if !h.Enabled {
			continue
		}
		if len(h.Events) == 0 {
			out = append(out, h)
			continue
		}
		for _, ev := range h.Events {
			if ev == "*" || ev == event {
				out = append(out, h)
				break
			}
		}
	}
	return out, nil
}

func (d *DB) SaveWebhook(h *Webhook) error {
	if h.Events == nil {
		h.Events = []string{}
	}
	ctx, cancel := d.queryCtx()
	defer cancel()

	if h.ID == 0 {
		h.Created = now()
		return d.Pool.QueryRow(ctx, `INSERT INTO webhooks(name,url,secret,enabled,events,created)
			VALUES($1,$2,$3,$4,$5::jsonb,$6) RETURNING id`,
			h.Name, h.URL, h.Secret, h.Enabled, marshalJSON(h.Events), unixToTime(h.Created),
		).Scan(&h.ID)
	}

	_, err := d.Pool.Exec(ctx, `UPDATE webhooks SET name=$1,url=$2,secret=$3,enabled=$4,events=$5::jsonb WHERE id=$6`,
		h.Name, h.URL, h.Secret, h.Enabled, marshalJSON(h.Events), h.ID,
	)
	return err
}

func (d *DB) DeleteWebhook(id int64) error {
	ctx, cancel := d.queryCtx()
	defer cancel()

	_, err := d.Pool.Exec(ctx, `DELETE FROM webhooks WHERE id = $1`, id)
	return err
}
