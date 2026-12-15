package store

import (
	"github.com/jackc/pgx/v5"
	"testing"
)

func TestPacketwayUpgradeFrom16(t *testing.T) {
	cfg, cleanup := TestDBConfig(t)
	defer cleanup()
	ctx := t.Context()
	conn, err := pgx.Connect(ctx, cfg.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := conn.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec("CREATE TABLE schema_migrations(version integer PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())")
	for _, m := range schemaMigrations {
		if m.version > 16 {
			break
		}
		for _, stmt := range m.stmts {
			exec(stmt)
		}
		exec("INSERT INTO schema_migrations(version) VALUES($1)", m.version)
	}
	exec(`INSERT INTO settings VALUES ('legacy','{"kept":true}')`)
	for range 2 {
		db, err := Open(ctx, cfg, nil)
		if err != nil {
			t.Fatal(err)
		}
		var ok bool
		err = db.Pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM schema_migrations WHERE version=18) AND to_regclass('packetway_public_reports') IS NOT NULL AND EXISTS(SELECT 1 FROM settings WHERE key='legacy' AND value->>'kept'='true')`).Scan(&ok)
		db.Close()
		if err != nil || !ok {
			t.Fatalf("upgrade %v %v", ok, err)
		}
	}
}
