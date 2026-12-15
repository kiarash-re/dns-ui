package panel

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/jackc/pgx/v5"
)

type packetwayBackup struct {
	Incidents json.RawMessage `json:"incidents"`
	Reports   json.RawMessage `json:"reports"`
}

func exportPacketway(ctx context.Context, tx pgx.Tx, b *packetwayBackup) error {
	return tx.QueryRow(ctx, `SELECT
 (SELECT coalesce(jsonb_agg(i ORDER BY id),'[]') FROM packetway_public_incidents i),
 (SELECT coalesce(jsonb_agg(r ORDER BY id),'[]') FROM packetway_public_reports r WHERE expires_at>now())`).Scan(&b.Incidents, &b.Reports)
}

func restorePacketway(ctx context.Context, tx pgx.Tx, b packetwayBackup) error {
	var ready bool
	if err := tx.QueryRow(ctx, "SELECT to_regclass('packetway_public_reports') IS NOT NULL").Scan(&ready); err != nil {
		return err
	}
	if !ready {
		if len(b.Incidents) > 2 || len(b.Reports) > 2 {
			return errors.New("restoring PacketWay reports requires migration 18")
		}
		return nil
	}
	if _, err := tx.Exec(ctx, "TRUNCATE packetway_public_reports,packetway_public_incidents RESTART IDENTITY"); err != nil {
		return err
	}
	for _, item := range []struct {
		name   string
		rows   json.RawMessage
		filter string
	}{
		{"packetway_public_incidents", b.Incidents, ""},
		{"packetway_public_reports", b.Reports, " WHERE expires_at>now()"},
	} {
		if len(item.rows) == 0 {
			continue
		}
		if _, err := tx.Exec(ctx, "INSERT INTO "+item.name+" SELECT * FROM jsonb_populate_recordset(NULL::"+item.name+",$1::jsonb)"+item.filter, string(item.rows)); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "SELECT setval(pg_get_serial_sequence('"+item.name+"','id'),coalesce(max(id),1),count(*)>0) FROM "+item.name); err != nil {
			return err
		}
	}
	return nil
}
