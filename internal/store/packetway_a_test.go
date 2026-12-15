package store

import "testing"

func TestPacketWayUpgradeFrom16(t *testing.T) {
	db := OpenTestDB(t)
	ctx := t.Context()
	if _, err := db.Pool.Exec(ctx, "DROP TABLE abuse_actions; DELETE FROM schema_migrations WHERE version=17"); err != nil {
		t.Fatal(err)
	}
	var v int
	if err := db.Pool.QueryRow(ctx, "SELECT count(*) FROM schema_migrations WHERE version=17").Scan(&v); err != nil || v != 0 {
		t.Fatal(v, err)
	}
	for range 2 {
		if err := db.migrate(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.Pool.QueryRow(ctx, "SELECT count(*) FROM abuse_actions").Scan(&v); err != nil || v != 0 {
		t.Fatal(v, err)
	}
}
