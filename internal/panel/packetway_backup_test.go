package panel

import (
	"encoding/json"
	"testing"
)

func TestPacketwayBackupStandbyAndLegacySnapshot(t *testing.T) {
	src := seedBackupPanel(t)
	ctx := t.Context()
	if _, err := src.DB.Pool.Exec(ctx, `UPDATE groups SET standby_node_id=42, standby_pool_ip='192.0.2.42', standby_ports='[{"proto":"tcp","from":443}]'::jsonb`); err != nil {
		t.Fatal(err)
	}
	snap, err := src.exportSnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	dst, _ := openTestPanel(t)
	if err := dst.importSnapshot(ctx, snap); err != nil {
		t.Fatal(err)
	}
	var id int64
	var ip string
	var ports json.RawMessage
	if err := dst.DB.Pool.QueryRow(ctx, `SELECT standby_node_id, standby_pool_ip, standby_ports FROM groups`).Scan(&id, &ip, &ports); err != nil || id != 42 || ip != "192.0.2.42" || string(ports) == "[]" {
		t.Fatalf("standby: %d %q %s: %v", id, ip, ports, err)
	}
	// Older snapshots have no PacketWay or standby fields.
	snap.Packetway = packetwayBackup{}
	for i := range snap.Groups {
		snap.Groups[i].StandbyNodeID = 0
		snap.Groups[i].StandbyPoolIP = ""
		snap.Groups[i].StandbyPorts = nil
	}
	if err := dst.importSnapshot(ctx, snap); err != nil {
		t.Fatal(err)
	}
	if err := dst.DB.Pool.QueryRow(ctx, `SELECT standby_node_id, standby_pool_ip, standby_ports FROM groups`).Scan(&id, &ip, &ports); err != nil || id != 0 || ip != "" || string(ports) != "[]" {
		t.Fatalf("legacy standby: %d %q %s: %v", id, ip, ports, err)
	}
}

func TestPacketwayRestoreHonorsDeadline(t *testing.T) {
	p := seedBackupPanel(t)
	ctx := t.Context()
	if _, err := p.DB.Pool.Exec(ctx, `INSERT INTO packetway_public_incidents(title,created_at,updated_at) VALUES('private',now(),now());
 INSERT INTO packetway_public_reports(receipt,dedup_key,symptom,occurred_at,bucket_start,created_at,updated_at,last_reported_at,expires_at,incident_id)
 SELECT i::text,'test','slow',now(),now(),now(),now(),now(),now()+i*interval '1 hour',1 FROM unnest(ARRAY[-1,1]) i`); err != nil {
		t.Fatal(err)
	}
	b, err := p.exportSnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	dst, _ := openTestPanel(t)
	if err := dst.importSnapshot(ctx, b); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := dst.DB.Pool.QueryRow(ctx, "SELECT count(*) FROM packetway_public_reports WHERE incident_id=1").Scan(&count); err != nil || count != 1 {
		t.Fatalf("%d %v", count, err)
	}
	b.Packetway = packetwayBackup{}
	if err := dst.importSnapshot(ctx, b); err != nil {
		t.Fatal(err)
	}
	if err := dst.DB.Pool.QueryRow(ctx, "SELECT count(*) FROM packetway_public_reports").Scan(&count); err != nil || count != 0 {
		t.Fatalf("%d %v", count, err)
	}
}
