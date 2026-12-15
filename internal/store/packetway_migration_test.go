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
	exec(`INSERT INTO clients(name, ips, auth_key, created) VALUES ('legacy client', '["192.0.2.10"]', 'legacy-key', now())`)
	exec(`INSERT INTO nodes(id, name, created) VALUES (1, 'legacy node', now())`)
	exec(`INSERT INTO groups(name, node_id, pool_ip, created, updated) VALUES ('legacy group', 1, '192.0.2.11', now(), now())`)
	for range 2 {
		db, err := Open(ctx, cfg, nil)
		if err != nil {
			t.Fatal(err)
		}
		var ok bool
		err = db.Pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM schema_migrations WHERE version IN (17,18,19)) = 3
			AND to_regclass('abuse_actions') IS NOT NULL AND to_regclass('packetway_public_reports') IS NOT NULL
			AND EXISTS(SELECT 1 FROM settings WHERE key='legacy' AND value->>'kept'='true')
			AND EXISTS(SELECT 1 FROM clients WHERE name='legacy client' AND auth_key='legacy-key' AND ips='["192.0.2.10"]'::jsonb)
			AND EXISTS(SELECT 1 FROM groups WHERE name='legacy group' AND pool_ip='192.0.2.11' AND standby_node_id=0 AND standby_pool_ip='' AND standby_ports='[]'::jsonb)`).Scan(&ok)
		db.Close()
		if err != nil || !ok {
			t.Fatalf("upgrade %v %v", ok, err)
		}
	}
}
