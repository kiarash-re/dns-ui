package store

import "testing"

func TestPacketWayUpgrade16(t *testing.T) {
	db := OpenTestDB(t)
	ctx := t.Context()
	n := &Node{Name: "legacy", Enabled: true, L4: true, Addr: "192.0.2.7"}
	if err := db.SaveNode(n); err != nil {
		t.Fatal(err)
	}
	g := &Group{Name: "legacy", Layer: "L4", NodeID: n.ID, PoolIP: "192.0.2.7", Ports: []Port{{Proto: "tcp", From: 5223}}}
	if err := db.SaveGroup(g); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{"ALTER TABLE groups DROP COLUMN standby_node_id,DROP COLUMN standby_pool_ip,DROP COLUMN standby_ports", "DELETE FROM schema_migrations WHERE version=19"} {
		if _, err := db.Pool.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 2; i++ {
		if err := db.migrate(ctx); err != nil {
			t.Fatal(err)
		}
	}
	got, err := db.Group(g.ID)
	if err != nil || got.StandbyNodeID != 0 || got.StandbyPoolIP != "" || len(got.StandbyPorts) != 0 || got.PoolIP != g.PoolIP || got.NodeID != n.ID || len(got.Ports) != 1 {
		t.Fatalf("%+v %v", got, err)
	}
}
