package store

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestAnalyticsMigrationFromV2(t *testing.T) {
	cfg, cleanup := TestDBConfig(t, func(c *Config) { c.PgBouncer, c.ExecMode = true, "exec" })
	defer cleanup()
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, cfg.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	mustExec := func(sql string, args ...any) {
		t.Helper()
		if _, err := conn.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	mustExec(`CREATE TABLE schema_migrations(version integer PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())`)
	for _, m := range schemaMigrations[:2] {
		for _, sql := range m.stmts {
			mustExec(sql)
		}
		mustExec(`INSERT INTO schema_migrations(version) VALUES ($1)`, m.version)
	}
	var timescale bool
	if err := conn.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_extension WHERE extname='timescaledb')`).Scan(&timescale); err != nil {
		t.Fatal(err)
	}
	if timescale {
		for _, ht := range hypertables[:5] {
			mustExec(`SELECT create_hypertable($1::regclass, $2, chunk_time_interval => $3::interval)`, ht.table, ht.timeCol, ht.chunkInterval)
			mustExec(fmt.Sprintf(`ALTER TABLE %s SET (timescaledb.compress, timescaledb.compress_segmentby = '%s', timescaledb.compress_orderby = '%s')`, ht.table, ht.segmentBy, ht.orderBy))
		}
	}
	at := time.Now().UTC().Truncate(time.Minute).Add(-72 * time.Hour)
	mustExec(`INSERT INTO conn_logs(id,ts,client,up,down) VALUES(1,$1,'192.0.2.1',10,20)`, at)
	mustExec(`INSERT INTO roll_dns(bucket,node_id,group_id,layer,cc,rcode,n,ms,hits,slow) VALUES($1,1,1,1,'',0,10,90,8,2)`, at)
	if timescale {
		for _, table := range []string{"conn_logs", "roll_dns"} {
			mustExec(`SELECT compress_chunk(c) FROM show_chunks($1::regclass) c`, table)
		}
	}
	if err := conn.Close(ctx); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		db, err := Open(ctx, cfg, nil)
		if err != nil {
			t.Fatalf("open attempt %d: %v", i, err)
		}
		defer db.Close()
		var version, up, down, hits, udp int
		var tag string
		var via bool
		if err := db.Pool.QueryRow(ctx, `SELECT MAX(version) FROM schema_migrations`).Scan(&version); err != nil || version != schemaMigrations[len(schemaMigrations)-1].version {
			t.Fatalf("version=%d, want=%d, error=%v", version, schemaMigrations[len(schemaMigrations)-1].version, err)
		}
		if err := db.Pool.QueryRow(ctx, `SELECT up,down,outbound_tag,via_xray FROM conn_logs WHERE id=1`).Scan(&up, &down, &tag, &via); err != nil || up != 10 || down != 20 || tag != "" || via {
			t.Fatalf("legacy connection changed: up=%d down=%d tag=%q via=%t error=%v", up, down, tag, via, err)
		}
		if err := db.Pool.QueryRow(ctx, `SELECT hits,udp FROM roll_dns WHERE bucket=$1`, at).Scan(&hits, &udp); err != nil || hits != 8 || udp != 0 {
			t.Fatalf("legacy DNS rollup changed: hits=%d udp=%d error=%v", hits, udp, err)
		}
		db.Close()
	}
}
