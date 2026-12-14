package migrate

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/store"
	_ "modernc.org/sqlite"
)

// buildTestSQLite creates a realistic v7 SQLite dns-ui.db populated with rows in every table.
func buildTestSQLite(t *testing.T) (string, map[string]int64) {
	t.Helper()

	dbPath := filepath.Join(t.TempDir(), "dns-ui.db")
	db, err := sql.Open("sqlite", "file:"+dbPath+"?_pragma=foreign_keys(ON)")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer db.Close()

	now := time.Now().UTC()
	nowSec := now.Unix()
	nowMS := now.UnixMilli()
	minBucket := (nowSec / 60) * 60
	day := now.Format("20060102")
	dnsTable := "dns_" + day
	connTable := "conn_" + day

	schema := `
	CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
	CREATE TABLE admins (id INTEGER PRIMARY KEY, username TEXT NOT NULL UNIQUE, pass_hash TEXT NOT NULL,
		totp_secret TEXT NOT NULL DEFAULT '', theme TEXT NOT NULL DEFAULT '', created INTEGER NOT NULL);
	CREATE TABLE sessions (token_hash TEXT PRIMARY KEY, admin_id INTEGER NOT NULL REFERENCES admins(id) ON DELETE CASCADE,
		created INTEGER NOT NULL, expires INTEGER NOT NULL, ip TEXT NOT NULL DEFAULT '');
	CREATE TABLE api_tokens (id INTEGER PRIMARY KEY, name TEXT NOT NULL, token_hash TEXT NOT NULL UNIQUE, last4 TEXT NOT NULL,
		created INTEGER NOT NULL, last_used INTEGER NOT NULL DEFAULT 0, expires INTEGER NOT NULL DEFAULT 0);
	CREATE TABLE nodes (id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE, local INTEGER NOT NULL DEFAULT 0,
		enabled INTEGER NOT NULL DEFAULT 1, addr TEXT NOT NULL DEFAULT '', addr6 TEXT NOT NULL DEFAULT '',
		api_port INTEGER NOT NULL DEFAULT 0, l7 INTEGER NOT NULL DEFAULT 1, l4 INTEGER NOT NULL DEFAULT 0,
		dns INTEGER NOT NULL DEFAULT 0, xray INTEGER NOT NULL DEFAULT 0, drain INTEGER NOT NULL DEFAULT 0,
		pool TEXT NOT NULL DEFAULT '[]', cert_serial TEXT NOT NULL DEFAULT '', cert_expires INTEGER NOT NULL DEFAULT 0,
		join_hash TEXT NOT NULL DEFAULT '', join_expires INTEGER NOT NULL DEFAULT 0, joined INTEGER NOT NULL DEFAULT 0,
		info TEXT NOT NULL DEFAULT '{}', created INTEGER NOT NULL);
	CREATE TABLE groups (id INTEGER PRIMARY KEY, name TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1,
		position INTEGER NOT NULL DEFAULT 0, domains TEXT NOT NULL DEFAULT '[]', geosite TEXT NOT NULL DEFAULT '[]',
		layer TEXT NOT NULL DEFAULT 'L7', node_id INTEGER NOT NULL REFERENCES nodes(id),
		node_ids TEXT NOT NULL DEFAULT '[]', all_nodes INTEGER NOT NULL DEFAULT 0,
		pool_ip TEXT NOT NULL DEFAULT '', pool_auto INTEGER NOT NULL DEFAULT 1,
		ports TEXT NOT NULL DEFAULT '[]', xray_outbound TEXT NOT NULL DEFAULT '',
		created INTEGER NOT NULL, updated INTEGER NOT NULL);
	CREATE TABLE clients (id INTEGER PRIMARY KEY, name TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1,
		ips TEXT NOT NULL DEFAULT '[]', all_groups INTEGER NOT NULL DEFAULT 1, group_ids TEXT NOT NULL DEFAULT '[]',
		limit_gb REAL NOT NULL DEFAULT 0, speed_mbps REAL NOT NULL DEFAULT 0, reset TEXT NOT NULL DEFAULT 'month',
		expires TEXT NOT NULL DEFAULT '', used_bytes INTEGER NOT NULL DEFAULT 0, period_start INTEGER NOT NULL DEFAULT 0,
		auth_key TEXT NOT NULL DEFAULT '', auth_ip TEXT NOT NULL DEFAULT '', created INTEGER NOT NULL);
	CREATE TABLE public_usage (ip TEXT NOT NULL, period TEXT NOT NULL, bytes INTEGER NOT NULL, PRIMARY KEY(ip, period)) WITHOUT ROWID;
	CREATE TABLE audit (id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, kind TEXT NOT NULL, event TEXT NOT NULL,
		details TEXT NOT NULL DEFAULT '', ip TEXT NOT NULL DEFAULT '', cc TEXT NOT NULL DEFAULT '', result TEXT NOT NULL DEFAULT 'ok');
	CREATE TABLE syslog (id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, level TEXT NOT NULL, comp TEXT NOT NULL, msg TEXT NOT NULL);
	CREATE TABLE dict_domain (id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE);
	CREATE TABLE dict_client (id INTEGER PRIMARY KEY, ip TEXT NOT NULL UNIQUE);
	CREATE TABLE roll_dns (minute INTEGER NOT NULL, node_id INTEGER NOT NULL, group_id INTEGER NOT NULL, layer INTEGER NOT NULL,
		cc TEXT NOT NULL, rcode INTEGER NOT NULL, n INTEGER NOT NULL, ms INTEGER NOT NULL, hits INTEGER NOT NULL, slow INTEGER NOT NULL,
		PRIMARY KEY(minute, node_id, group_id, layer, cc, rcode)) WITHOUT ROWID;
	CREATE TABLE roll_traffic (minute INTEGER NOT NULL, node_id INTEGER NOT NULL, layer INTEGER NOT NULL,
		up INTEGER NOT NULL, down INTEGER NOT NULL, conns INTEGER NOT NULL,
		PRIMARY KEY(minute, node_id, layer)) WITHOUT ROWID;
	CREATE TABLE ` + dnsTable + ` (id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, client_id INTEGER NOT NULL,
		domain_id INTEGER NOT NULL, cc TEXT NOT NULL, qtype INTEGER NOT NULL, group_id INTEGER NOT NULL, node_id INTEGER NOT NULL,
		layer INTEGER NOT NULL, rcode INTEGER NOT NULL, cache INTEGER NOT NULL, answer TEXT NOT NULL, ms INTEGER NOT NULL, proto TEXT NOT NULL);
	CREATE TABLE ` + connTable + ` (id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, end INTEGER NOT NULL, layer INTEGER NOT NULL,
		client_id INTEGER NOT NULL, cc TEXT NOT NULL, dest TEXT NOT NULL, port INTEGER NOT NULL, proto TEXT NOT NULL,
		node_id INTEGER NOT NULL, group_id INTEGER NOT NULL, pool TEXT NOT NULL, up INTEGER NOT NULL, down INTEGER NOT NULL, result TEXT NOT NULL);
	`
	if _, err := db.Exec(schema); err != nil {
		t.Fatalf("create sqlite schema: %v", err)
	}

	mustExec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.Exec(q, args...); err != nil {
			t.Fatalf("exec %q: %v", q, err)
		}
	}

	// settings (2 rows)
	mustExec(`INSERT INTO settings(key, value) VALUES (?, ?), (?, ?)`,
		"dns", `{"upstream":["1.1.1.1:53"],"cache":true}`,
		"panel", `{"port":2053,"path":"/panel"}`,
	)

	// admins (2 rows, non-contiguous IDs to test sequence reset)
	mustExec(`INSERT INTO admins(id, username, pass_hash, totp_secret, theme, created) VALUES (1,'admin','$2a$10$hash1','','dark',?), (5,'ops','$2a$10$hash2','BASE32SECRET','light',?)`,
		nowSec-3600, nowSec-1800,
	)

	// sessions (2 rows)
	mustExec(`INSERT INTO sessions(token_hash, admin_id, created, expires, ip) VALUES ('tokhash1', 1, ?, ?, '198.51.100.1'), ('tokhash2', 5, ?, ?, '198.51.100.2')`,
		nowSec-600, nowSec+3600, nowSec-300, nowSec+7200,
	)

	// api_tokens (2 rows, one with 0 last_used/expires -> NULL)
	mustExec(`INSERT INTO api_tokens(id, name, token_hash, last4, created, last_used, expires) VALUES (1,'ci','apihash1','abcd',?,0,0), (4,'bot','apihash2','ef12',?,?,?)`,
		nowSec-7200, nowSec-3600, nowSec-60, nowSec+86400,
	)

	// nodes (2 rows)
	mustExec(`INSERT INTO nodes(id, name, local, enabled, addr, addr6, api_port, l7, l4, dns, xray, drain, pool, cert_serial, cert_expires, join_hash, join_expires, joined, info, created)
		VALUES
		(1,'This server',1,1,'198.51.100.10','',2097,1,1,1,1,0,'["203.0.113.10"]','serial1',?,'',0,1,'{"version":"1.0.0"}',?),
		(3,'eu-node-1',0,1,'198.51.100.20','2001:db8::20',2097,1,0,0,0,0,'','serial2',0,'jhash',?,1,'',?)`,
		nowSec+86400*30, nowSec-86400, nowSec+1800, nowSec-43200,
	)

	// groups (2 rows)
	mustExec(`INSERT INTO groups(id, name, enabled, position, domains, geosite, layer, node_id, node_ids, all_nodes, pool_ip, pool_auto, ports, xray_outbound, created, updated)
		VALUES
		(1,'Streaming',1,1,'["spotify.com","*.scdn.co"]','["spotify"]','L7',1,'[1,3]',0,'',1,'[]','',?,?),
		(7,'Gaming',1,2,'["match.example.com"]','[]','L4',1,'[]',0,'203.0.113.10',0,'[{"proto":"udp","from":17500,"to":17510}]','direct',?,?)`,
		nowSec-5000, nowSec-100, nowSec-4000, nowSec-50,
	)

	// clients (2 rows, one with period_start=0 -> NULL)
	mustExec(`INSERT INTO clients(id, name, enabled, ips, all_groups, group_ids, limit_gb, speed_mbps, reset, expires, used_bytes, period_start, auth_key, auth_ip, created)
		VALUES
		(1,'Alice',1,'["198.51.100.5"]',1,'[]',100.5,50.0,'month','2027-01-01',1048576,?,'key-alice','198.51.100.5',?),
		(9,'Bob',1,'["198.51.100.6"]',0,'[1,7]',0,0,'never','',0,0,'','',?)`,
		nowSec-86400, nowSec-86400*10, nowSec-86400*5,
	)

	// public_usage (2 rows)
	mustExec(`INSERT INTO public_usage(ip, period, bytes) VALUES ('198.51.100.50', '2026-12', 4096), ('198.51.100.51', '2026-12', 8192)`)

	// audit (2 rows)
	mustExec(`INSERT INTO audit(id, ts, kind, event, details, ip, cc, result) VALUES
		(1,?,'auth','login','admin logged in','198.51.100.1','US','ok'),
		(6,?,'config','group_save','saved Streaming','198.51.100.1','US','ok')`,
		nowSec-120, nowSec-60,
	)

	// syslog (2 rows, unix ms)
	mustExec(`INSERT INTO syslog(id, ts, level, comp, msg) VALUES
		(1,?,'info','dns','server started'),
		(8,?,'warn','node','reconnected eu-node-1')`,
		nowMS-5000, nowMS-1000,
	)

	// dictionaries
	mustExec(`INSERT INTO dict_client(id, ip) VALUES (1,'198.51.100.5'), (2,'198.51.100.6')`)
	mustExec(`INSERT INTO dict_domain(id, name) VALUES (1,'open.spotify.com'), (2,'match.example.com')`)

	// roll_dns (2 rows)
	mustExec(`INSERT INTO roll_dns(minute, node_id, group_id, layer, cc, rcode, n, ms, hits, slow) VALUES
		(?,1,1,1,'US',0,42,840,30,1),
		(?,1,7,2,'DE',0,15,450,5,0)`,
		minBucket-60, minBucket,
	)

	// roll_traffic (2 rows)
	mustExec(`INSERT INTO roll_traffic(minute, node_id, layer, up, down, conns) VALUES
		(?,1,1,10000,250000,12),
		(?,3,1,5000,125000,6)`,
		minBucket-60, minBucket,
	)

	// dns_YYYYMMDD (3 rows)
	mustExec(`INSERT INTO `+dnsTable+`(id, ts, client_id, domain_id, cc, qtype, group_id, node_id, layer, rcode, cache, answer, ms, proto) VALUES
		(?, ?, 1, 1, 'US', 1, 1, 1, 1, 0, 1, '198.51.100.10', 3, 'udp'),
		(?, ?, 2, 2, 'DE', 28, 7, 1, 2, 0, 0, '203.0.113.10', 22, 'doh'),
		(?, ?, 1, 2, 'US', 1, 0, 0, 0, 3, 0, '', 140, 'tcp')`,
		(nowMS-3000)*1000+1, nowMS-3000,
		(nowMS-2000)*1000+2, nowMS-2000,
		(nowMS-1000)*1000+3, nowMS-1000,
	)

	// conn_YYYYMMDD (2 rows: one closed with end>0, one open with end=0 -> NULL)
	mustExec(`INSERT INTO `+connTable+`(id, ts, end, layer, client_id, cc, dest, port, proto, node_id, group_id, pool, up, down, result) VALUES
		(?, ?, ?, 1, 1, 'US', 'open.spotify.com', 443, 'tcp', 1, 1, '', 1200, 98000, 'closed'),
		(?, ?, 0, 2, 2, 'DE', '192.0.2.55', 17500, 'udp', 1, 7, '203.0.113.10', 512, 1024, 'open')`,
		(nowMS-4000)*1000+1, nowMS-4000, nowMS-1500,
		(nowMS-500)*1000+2, nowMS-500,
	)

	expected := map[string]int64{
		"settings":     2,
		"admins":       2,
		"sessions":     2,
		"api_tokens":   2,
		"nodes":        2,
		"groups":       2,
		"clients":      2,
		"public_usage": 2,
		"audit":        2,
		"syslog":       2,
		"roll_dns":     2,
		"roll_traffic": 2,
		"dns_logs":     3,
		"conn_logs":    2,
	}
	return dbPath, expected
}

func TestValidateSQLite(t *testing.T) {
	dbPath, _ := buildTestSQLite(t)

	admins, err := ValidateSQLite(dbPath)
	if err != nil {
		t.Fatalf("ValidateSQLite failed: %v", err)
	}
	if admins != 2 {
		t.Fatalf("ValidateSQLite adminCount = %d, want 2", admins)
	}
}

func TestImportSQLiteIntoPG_IdempotentAndSequences(t *testing.T) {
	dbPath, expected := buildTestSQLite(t)
	dst := store.OpenTestDB(t)

	ctx := context.Background()

	// 0. DryRun should report source counts without writing anything.
	dryRep, err := ImportSQLiteIntoPG(ctx, dbPath, dst, Options{
		IncludeLogs: true,
		LogsDays:    31,
		BatchSize:   2,
		DryRun:      true,
	})
	if err != nil {
		t.Fatalf("dry run failed: %v", err)
	}
	for _, tc := range dryRep.Tables {
		if want := expected[tc.Table]; tc.Source != want {
			t.Errorf("dry run table %s: source=%d, want %d", tc.Table, tc.Source, want)
		}
		if tc.Inserted != 0 {
			t.Errorf("dry run table %s: inserted=%d, want 0", tc.Table, tc.Inserted)
		}
	}

	// 1. First real import (use small BatchSize=2 to exercise multi-batch COPY).
	rep1, err := ImportSQLiteIntoPG(ctx, dbPath, dst, Options{
		IncludeLogs: true,
		LogsDays:    31,
		BatchSize:   2,
	})
	if err != nil {
		t.Fatalf("first import failed: %v", err)
	}
	if len(rep1.Tables) != len(expected) {
		t.Fatalf("report has %d tables, want %d", len(rep1.Tables), len(expected))
	}
	for _, tc := range rep1.Tables {
		want := expected[tc.Table]
		if tc.Source != want || tc.Dest != want || tc.Inserted != want {
			t.Errorf("first import table %s: got source=%d dest=%d inserted=%d, want all %d",
				tc.Table, tc.Source, tc.Dest, tc.Inserted, want)
		}
	}

	// Verify dictionary resolution in dns_logs and nullable end_ts in conn_logs.
	var resolvedClient, resolvedDomain string
	if err := dst.Pool.QueryRow(ctx, `SELECT client, domain FROM dns_logs WHERE domain = 'open.spotify.com' LIMIT 1`).
		Scan(&resolvedClient, &resolvedDomain); err != nil {
		t.Fatalf("query migrated dns_logs: %v", err)
	}
	if resolvedClient != "198.51.100.5" || resolvedDomain != "open.spotify.com" {
		t.Errorf("unexpected dns_logs row: client=%q domain=%q", resolvedClient, resolvedDomain)
	}

	var openConns int64
	if err := dst.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM conn_logs WHERE end_ts IS NULL`).Scan(&openConns); err != nil {
		t.Fatalf("query migrated conn_logs: %v", err)
	}
	if openConns != 1 {
		t.Errorf("conn_logs with NULL end_ts = %d, want 1", openConns)
	}

	// 2. Re-run import immediately to verify 100% idempotency (zero errors, zero duplicates).
	rep2, err := ImportSQLiteIntoPG(ctx, dbPath, dst, Options{
		IncludeLogs: true,
		LogsDays:    31,
		BatchSize:   2,
	})
	if err != nil {
		t.Fatalf("second (idempotent) import failed: %v", err)
	}
	for _, tc := range rep2.Tables {
		want := expected[tc.Table]
		if tc.Source != want || tc.Dest != want {
			t.Errorf("second import table %s: source=%d dest=%d, want %d", tc.Table, tc.Source, tc.Dest, want)
		}
		// settings uses ON CONFLICT DO UPDATE so RowsAffected is count; all others use DO NOTHING -> 0.
		if tc.Table != "settings" && tc.Inserted != 0 {
			t.Errorf("second import table %s: inserted=%d, want 0 (duplicate)", tc.Table, tc.Inserted)
		}
	}

	// 3. Verify identity sequences were advanced past max migrated IDs:
	// subsequent SaveNode, SaveGroup, SaveClient must succeed without PK collision.
	newNode := &store.Node{
		Name:    "post-migrate-node",
		Enabled: true,
		Addr:    "198.51.100.99",
		L7:      true,
	}
	if err := dst.SaveNode(newNode); err != nil {
		t.Fatalf("SaveNode after migration failed: %v", err)
	}
	if newNode.ID <= 3 {
		t.Errorf("SaveNode assigned ID=%d, want > 3", newNode.ID)
	}

	newGroup := &store.Group{
		Name:    "PostMigrateGroup",
		Enabled: true,
		Layer:   "L7",
		NodeID:  newNode.ID,
		Domains: []string{"example.org"},
	}
	if err := dst.SaveGroup(newGroup); err != nil {
		t.Fatalf("SaveGroup after migration failed: %v", err)
	}
	if newGroup.ID <= 7 {
		t.Errorf("SaveGroup assigned ID=%d, want > 7", newGroup.ID)
	}

	newClient := &store.Client{
		Name:      "PostMigrateClient",
		Enabled:   true,
		IPs:       []string{"198.51.100.123"},
		AllGroups: true,
		Reset:     "month",
	}
	if err := dst.SaveClient(newClient); err != nil {
		t.Fatalf("SaveClient after migration failed: %v", err)
	}
	if newClient.ID <= 9 {
		t.Errorf("SaveClient assigned ID=%d, want > 9", newClient.ID)
	}

	// Verify admins, audit, and syslog sequences also advanced past migrated max IDs.
	var newAdminID int64
	if err := dst.Pool.QueryRow(ctx,
		`INSERT INTO admins(username, pass_hash, created) VALUES ('post-admin', '$2a$10$hash3', now()) RETURNING id`,
	).Scan(&newAdminID); err != nil {
		t.Fatalf("insert admin after migration failed: %v", err)
	}
	if newAdminID <= 5 {
		t.Errorf("new admin ID=%d, want > 5", newAdminID)
	}

	var newAuditID int64
	if err := dst.Pool.QueryRow(ctx,
		`INSERT INTO audit(ts, kind, event, details, result) VALUES (now(), 'system', 'post', 'seq check', 'ok') RETURNING id`,
	).Scan(&newAuditID); err != nil {
		t.Fatalf("insert audit after migration failed: %v", err)
	}
	if newAuditID <= 6 {
		t.Errorf("new audit ID=%d, want > 6", newAuditID)
	}

	var newSyslogID int64
	if err := dst.Pool.QueryRow(ctx,
		`INSERT INTO syslog(ts, level, comp, msg) VALUES (now(), 'info', 'test', 'seq check') RETURNING id`,
	).Scan(&newSyslogID); err != nil {
		t.Fatalf("insert syslog after migration failed: %v", err)
	}
	if newSyslogID <= 8 {
		t.Errorf("new syslog ID=%d, want > 8", newSyslogID)
	}
}

func TestImportSQLiteIntoPG_FailureMidImportLeavesLiveIntact(t *testing.T) {
	ctx := context.Background()

	seedLive := func(t *testing.T, dst *store.DB) {
		t.Helper()
		if err := dst.SetAdmin("liveadmin", "livepassword123"); err != nil {
			t.Fatalf("SetAdmin: %v", err)
		}
		n := &store.Node{Name: "live-node", Local: true, Enabled: true, Addr: "198.51.100.1", L7: true}
		if err := dst.SaveNode(n); err != nil {
			t.Fatalf("SaveNode: %v", err)
		}
		c := &store.Client{Name: "LiveClient", Enabled: true, IPs: []string{"198.51.100.2"}, AllGroups: true, Reset: "month"}
		if err := dst.SaveClient(c); err != nil {
			t.Fatalf("SaveClient: %v", err)
		}
	}

	assertLiveIntact := func(t *testing.T, dst *store.DB) {
		t.Helper()
		if got := dst.AdminCount(); got != 1 {
			t.Fatalf("expected 1 live admin intact, got %d", got)
		}
		a, err := dst.FirstAdmin()
		if err != nil || a.Username != "liveadmin" {
			t.Fatalf("expected liveadmin intact, got %+v err=%v", a, err)
		}
		cs, err := dst.Clients()
		if err != nil || len(cs) != 1 || cs[0].Name != "LiveClient" {
			t.Fatalf("expected LiveClient intact, got %+v err=%v", cs, err)
		}
	}

	t.Run("staging_failure_in_merge_mode", func(t *testing.T) {
		dst := store.OpenTestDB(t)
		seedLive(t, dst)

		// Build a SQLite DB where admins and nodes are valid, but groups is malformed (missing required columns).
		dbPath := filepath.Join(t.TempDir(), "broken-stage.db")
		db, err := sql.Open("sqlite", "file:"+dbPath)
		if err != nil {
			t.Fatal(err)
		}
		nowSec := time.Now().UTC().Unix()
		_, err = db.Exec(`
			CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
			CREATE TABLE admins (id INTEGER PRIMARY KEY, username TEXT NOT NULL, pass_hash TEXT NOT NULL, created INTEGER NOT NULL);
			CREATE TABLE nodes (id INTEGER PRIMARY KEY, name TEXT NOT NULL, local INTEGER, enabled INTEGER, addr TEXT, addr6 TEXT,
				api_port INTEGER, l7 INTEGER, l4 INTEGER, pool TEXT, cert_serial TEXT, cert_expires INTEGER,
				join_hash TEXT, join_expires INTEGER, joined INTEGER, info TEXT, created INTEGER);
			CREATE TABLE groups (id INTEGER PRIMARY KEY, bad_col TEXT);
			INSERT INTO admins VALUES (99, 'sqliteadmin', '$2a$10$hash', ?);
			INSERT INTO nodes VALUES (99, 'sqlite-node', 0, 1, '198.51.100.88', '', 2097, 1, 0, '[]', '', 0, '', 0, 1, '{}', ?);
		`, nowSec, nowSec)
		db.Close()
		if err != nil {
			t.Fatal(err)
		}

		if _, err := ImportSQLiteIntoPG(ctx, dbPath, dst, Options{IncludeLogs: false, TruncateFirst: false}); err == nil {
			t.Fatalf("expected error on malformed groups table during staging")
		}
		assertLiveIntact(t, dst)
	})

	t.Run("publish_fk_failure_in_replace_mode", func(t *testing.T) {
		dst := store.OpenTestDB(t)
		seedLive(t, dst)

		// Valid staging, but groups.node_id=999 violates FK during publish after TRUNCATE.
		dbPath := filepath.Join(t.TempDir(), "broken-fk.db")
		db, err := sql.Open("sqlite", "file:"+dbPath)
		if err != nil {
			t.Fatal(err)
		}
		nowSec := time.Now().UTC().Unix()
		_, err = db.Exec(`
			CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
			CREATE TABLE admins (id INTEGER PRIMARY KEY, username TEXT NOT NULL, pass_hash TEXT NOT NULL, created INTEGER NOT NULL);
			CREATE TABLE nodes (id INTEGER PRIMARY KEY, name TEXT NOT NULL, local INTEGER, enabled INTEGER, addr TEXT, addr6 TEXT,
				api_port INTEGER, l7 INTEGER, l4 INTEGER, pool TEXT, cert_serial TEXT, cert_expires INTEGER,
				join_hash TEXT, join_expires INTEGER, joined INTEGER, info TEXT, created INTEGER);
			CREATE TABLE groups (id INTEGER PRIMARY KEY, name TEXT, enabled INTEGER, position INTEGER, domains TEXT, geosite TEXT,
				layer TEXT, node_id INTEGER, pool_ip TEXT, pool_auto INTEGER, ports TEXT, created INTEGER, updated INTEGER);
			INSERT INTO admins VALUES (1, 'sqliteadmin', '$2a$10$hash', ?);
			INSERT INTO nodes VALUES (1, 'sqlite-node', 1, 1, '198.51.100.88', '', 2097, 1, 0, '[]', '', 0, '', 0, 1, '{}', ?);
			INSERT INTO groups VALUES (1, 'BadFK', 1, 1, '[]', '[]', 'L7', 999, '', 1, '[]', ?, ?);
		`, nowSec, nowSec, nowSec, nowSec)
		db.Close()
		if err != nil {
			t.Fatal(err)
		}

		if _, err := ImportSQLiteIntoPG(ctx, dbPath, dst, Options{IncludeLogs: false, TruncateFirst: true}); err == nil {
			t.Fatalf("expected FK error during publish")
		}
		// Because TRUNCATE + publish run in one transaction, live data must remain completely intact.
		assertLiveIntact(t, dst)
	})
}

func TestImportSQLiteIntoPG_MergeConflictReported(t *testing.T) {
	ctx := context.Background()
	dbPath, _ := buildTestSQLite(t)
	dst := store.OpenTestDB(t)

	// First import succeeds.
	if _, err := ImportSQLiteIntoPG(ctx, dbPath, dst, Options{IncludeLogs: true, LogsDays: 31}); err != nil {
		t.Fatalf("initial import: %v", err)
	}

	// Mutate an existing client row in PG so ID=1 now has different content from SQLite.
	if _, err := dst.Pool.Exec(ctx, `UPDATE clients SET name = 'DifferentAlice' WHERE id = 1`); err != nil {
		t.Fatalf("mutate client: %v", err)
	}

	// Also add a brand-new client (id=42) to the SQLite source to verify rollback leaves no partial rows.
	srcDB, err := sql.Open("sqlite", "file:"+dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := srcDB.Exec(`INSERT INTO clients(id, name, enabled, ips, all_groups, group_ids, limit_gb, speed_mbps, reset, expires, used_bytes, period_start, auth_key, auth_ip, created)
		VALUES (42, 'NewClient', 1, '["198.51.100.42"]', 1, '[]', 0, 0, 'month', '', 0, 0, '', '', ?)`, time.Now().UTC().Unix()); err != nil {
		srcDB.Close()
		t.Fatal(err)
	}
	srcDB.Close()

	// Merge mode must detect the conflicting row on clients and roll back the entire import.
	_, err = ImportSQLiteIntoPG(ctx, dbPath, dst, Options{IncludeLogs: true, LogsDays: 31, TruncateFirst: false})
	if err == nil || !strings.Contains(err.Error(), "conflicting rows in clients") {
		t.Fatalf("expected conflicting rows error in clients, got: %v", err)
	}

	// Verify id=42 was rolled back and id=1 kept its destination value.
	var count int
	if err := dst.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM clients WHERE id = 42`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("expected conflicting merge to roll back id=42, count=%d err=%v", count, err)
	}
	var name string
	if err := dst.Pool.QueryRow(ctx, `SELECT name FROM clients WHERE id = 1`).Scan(&name); err != nil || name != "DifferentAlice" {
		t.Fatalf("expected id=1 to remain 'DifferentAlice', got %q err=%v", name, err)
	}
}

func TestImportSQLiteIntoPG_InterruptedBeforeCommitAndRetry(t *testing.T) {
	ctx := context.Background()
	dbPath, expected := buildTestSQLite(t)
	dst := store.OpenTestDB(t)

	// Seed pre-existing live data.
	if err := dst.SetAdmin("before", "beforepass123"); err != nil {
		t.Fatal(err)
	}

	if _, err := dst.Pool.Exec(ctx, `INSERT INTO domain_probes(domain) VALUES ('old.example');
INSERT INTO policy_reviews(id,domain,action,fingerprint,before_revision) VALUES ('old','old.example','ignore','x','y');
INSERT INTO domain_probe_history(domain,checked_at,status,ir_result,foreign_result) VALUES ('old.example',now(),'open','{}','{}')`); err != nil {
		t.Fatal(err)
	}
	checkHistory := func(want int) {
		t.Helper()
		for _, table := range []string{"domain_probes", "policy_reviews", "domain_probe_history"} {
			var n int
			if err := dst.Pool.QueryRow(ctx, "SELECT COUNT(*) FROM "+table).Scan(&n); err != nil || n != want {
				t.Fatalf("%s count=%d want=%d err=%v", table, n, want, err)
			}
		}
	}
	// Start import in a transaction and abort (rollback) before commit.
	tx, err := dst.Pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ImportSQLiteTx(ctx, dbPath, tx, Options{IncludeLogs: true, LogsDays: 31, TruncateFirst: true}); err != nil {
		tx.Rollback(ctx)
		t.Fatalf("ImportSQLiteTx before simulated crash: %v", err)
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatalf("rollback: %v", err)
	}

	checkHistory(1)
	// Live DB must still contain only the pre-existing admin.
	a, err := dst.FirstAdmin()
	if err != nil || a.Username != "before" || dst.AdminCount() != 1 {
		t.Fatalf("expected pre-existing live data unchanged after rollback, got admin=%+v count=%d err=%v", a, dst.AdminCount(), err)
	}

	// Retry the full import and commit: must succeed cleanly with exact expected counts.
	rep, err := ImportSQLiteIntoPG(ctx, dbPath, dst, Options{IncludeLogs: true, LogsDays: 31, TruncateFirst: true})
	if err != nil {
		t.Fatalf("retry import failed: %v", err)
	}
	checkHistory(0)
	for _, tc := range rep.Tables {
		want := expected[tc.Table]
		if tc.Source != want || tc.Dest != want || tc.Inserted != want {
			t.Errorf("retry table %s: source=%d dest=%d inserted=%d, want %d", tc.Table, tc.Source, tc.Dest, tc.Inserted, want)
		}
	}
}

func TestImportSQLiteReplaceClearsClientStatus(t *testing.T) {
	ctx := context.Background()
	for _, includeLogs := range []bool{false, true} {
		t.Run(fmt.Sprintf("include_logs_%t", includeLogs), func(t *testing.T) {
			path, _ := buildTestSQLite(t)
			dst := store.OpenTestDB(t)
			if _, err := dst.Pool.Exec(ctx, `INSERT INTO client_status_stats VALUES(now(), 1, 7, 6, 5, 4)`); err != nil {
				t.Fatal(err)
			}
			if _, err := ImportSQLiteIntoPG(ctx, path, dst, Options{IncludeLogs: includeLogs, LogsDays: 31, TruncateFirst: true}); err != nil {
				t.Fatal(err)
			}
			var count int
			if err := dst.Pool.QueryRow(ctx, `SELECT count(*) FROM client_status_stats`).Scan(&count); err != nil {
				t.Fatal(err)
			}
			want := 1
			if includeLogs {
				want = 0
			}
			if count != want {
				t.Fatalf("client status count=%d, want %d", count, want)
			}
		})
	}
}
