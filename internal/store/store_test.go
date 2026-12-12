package store

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestDefaultConfigAndQueryExecMode(t *testing.T) {
	cfg := DefaultConfig("postgres://user:pass@localhost:5432/dnsui")
	if cfg.MaxConns != 25 || cfg.MinConns != 4 || cfg.RetentionDays != 31 {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}
	if cfg.PgBouncer {
		t.Fatalf("expected PgBouncer=false for port 5432")
	}
	if got := cfg.QueryExecMode(); got != pgx.QueryExecModeCacheStatement {
		t.Fatalf("QueryExecMode() = %v, want CacheStatement", got)
	}

	pgb := DefaultConfig("postgres://user:pass@localhost:6432/dnsui")
	if !pgb.PgBouncer {
		t.Fatalf("expected PgBouncer=true for port 6432")
	}
	if got := pgb.QueryExecMode(); got != pgx.QueryExecModeExec {
		t.Fatalf("QueryExecMode() for PgBouncer = %v, want Exec", got)
	}

	cases := map[string]pgx.QueryExecMode{
		"simple":          pgx.QueryExecModeSimpleProtocol,
		"exec":            pgx.QueryExecModeExec,
		"cache_describe":  pgx.QueryExecModeCacheDescribe,
		"cache_statement": pgx.QueryExecModeCacheStatement,
	}
	for mode, want := range cases {
		c := DefaultConfig("postgres://user:pass@localhost:5432/dnsui")
		c.ExecMode = mode
		if got := c.QueryExecMode(); got != want {
			t.Errorf("ExecMode=%q -> %v, want %v", mode, got, want)
		}
	}
}

func TestConfigFromEnvFallbackFile(t *testing.T) {
	t.Setenv("DNS_UI_DATABASE_URL", "")
	t.Setenv("DATABASE_URL", "")
	t.Setenv("DNS_UI_DB_MAX_CONNS", "")
	t.Setenv("DNS_UI_DB_PGBOUNCER", "")
	t.Setenv("DNS_UI_DB_EXEC_MODE", "")

	dir := t.TempDir()
	envContent := `
# comment line
DNS_UI_DATABASE_URL="postgres://u:p@127.0.0.1:6432/db"
DNS_UI_DB_MAX_CONNS=12
DNS_UI_DB_EXEC_MODE='simple'
DNS_UI_RETENTION_DAYS=14
`
	if err := os.WriteFile(filepath.Join(dir, "database.env"), []byte(envContent), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := ConfigFromEnv(dir)
	if err != nil {
		t.Fatalf("ConfigFromEnv: %v", err)
	}
	if cfg.URL != "postgres://u:p@127.0.0.1:6432/db" {
		t.Fatalf("URL = %q", cfg.URL)
	}
	if cfg.MaxConns != 12 || !cfg.PgBouncer || cfg.ExecMode != "simple" || cfg.RetentionDays != 14 {
		t.Fatalf("unexpected parsed config: %+v", cfg)
	}

	// Real env var must take precedence over database.env.
	t.Setenv("DNS_UI_DATABASE_URL", "postgres://override@127.0.0.1:5432/other")
	cfg2, err := ConfigFromEnv(dir)
	if err != nil {
		t.Fatalf("ConfigFromEnv override: %v", err)
	}
	if cfg2.URL != "postgres://override@127.0.0.1:5432/other" {
		t.Fatalf("URL override failed: %q", cfg2.URL)
	}
	if cfg2.PgBouncer {
		t.Fatalf("expected PgBouncer=false for port 5432 override")
	}

	// Missing URL returns error.
	t.Setenv("DNS_UI_DATABASE_URL", "")
	if _, err := ConfigFromEnv(t.TempDir()); err == nil {
		t.Fatalf("expected error when no database URL is configured")
	}
}

func TestMigrationsIdempotentDoubleOpen(t *testing.T) {
	cfg, _ := TestDBConfig(t)
	ctx := context.Background()

	db1, err := Open(ctx, cfg, nil)
	if err != nil {
		t.Fatalf("first Open: %v", err)
	}
	if err := db1.Close(); err != nil {
		t.Fatalf("first Close: %v", err)
	}

	db2, err := Open(ctx, cfg, nil)
	if err != nil {
		t.Fatalf("second Open (idempotent): %v", err)
	}
	defer db2.Close()

	var count int
	if err := db2.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM schema_migrations`).Scan(&count); err != nil {
		t.Fatalf("query schema_migrations: %v", err)
	}
	if count != len(schemaMigrations) {
		t.Fatalf("schema_migrations count = %d, want %d", count, len(schemaMigrations))
	}
}

func TestTimescaleHypertablesCompressionAndRetention(t *testing.T) {
	db := OpenTestDB(t)
	if !db.HasTimescaleDB() {
		t.Skip("TimescaleDB extension not available on test PostgreSQL instance")
	}
	ctx := context.Background()

	expected := []string{"dns_logs", "conn_logs", "roll_dns", "roll_traffic", "syslog", "roll_outbound_traffic", "roll_domain_traffic", "node_sys_stats"}
	for _, tbl := range expected {
		var compressed bool
		err := db.Pool.QueryRow(ctx,
			`SELECT compression_enabled FROM timescaledb_information.hypertables
			 WHERE hypertable_schema = current_schema() AND hypertable_name = $1`, tbl,
		).Scan(&compressed)
		if err != nil {
			t.Fatalf("hypertable %s missing: %v", tbl, err)
		}
		if !compressed {
			t.Errorf("hypertable %s has compression_enabled=false", tbl)
		}

		var settingsCount int
		err = db.Pool.QueryRow(ctx,
			`SELECT COUNT(*) FROM timescaledb_information.compression_settings
			 WHERE hypertable_schema = current_schema() AND hypertable_name = $1`, tbl,
		).Scan(&settingsCount)
		if err != nil || settingsCount == 0 {
			t.Errorf("compression_settings for %s: count=%d err=%v", tbl, settingsCount, err)
		}
	}

	var compJobs int
	if err := db.Pool.QueryRow(ctx,
		`SELECT COUNT(*) FROM timescaledb_information.jobs
		 WHERE hypertable_schema = current_schema() AND proc_name = 'policy_compression'`,
	).Scan(&compJobs); err != nil {
		t.Fatalf("query compression jobs: %v", err)
	}
	if compJobs != len(expected) {
		t.Errorf("compression jobs = %d, want %d", compJobs, len(expected))
	}

	countRetentionJobs := func() int {
		var n int
		if err := db.Pool.QueryRow(ctx,
			`SELECT COUNT(*) FROM timescaledb_information.jobs
			 WHERE hypertable_schema = current_schema() AND proc_name = 'policy_retention'`,
		).Scan(&n); err != nil {
			t.Fatalf("query retention jobs: %v", err)
		}
		return n
	}

	if got := countRetentionJobs(); got != len(expected) {
		t.Errorf("initial retention jobs = %d, want %d", got, len(expected))
	}

	checkSystemRetention := func() {
		t.Helper()
		var fixed bool
		if err := db.Pool.QueryRow(ctx, `SELECT (config->>'drop_after')::interval = interval '30 days'
			FROM timescaledb_information.jobs WHERE hypertable_schema = current_schema()
			AND proc_name = 'policy_retention' AND hypertable_name = 'node_sys_stats'`).Scan(&fixed); err != nil || !fixed {
			t.Errorf("fixed system history retention: %t, error: %v", fixed, err)
		}
	}
	checkSystemRetention()
	if err := db.SyncRetentionPolicy(ctx, false, 31); err != nil {
		t.Fatalf("disable retention: %v", err)
	}
	if got := countRetentionJobs(); got != 1 {
		t.Errorf("after disable retention jobs = %d, want the fixed system history job", got)
	}

	checkSystemRetention()
	if err := db.SyncRetentionPolicy(ctx, true, 14); err != nil {
		t.Fatalf("re-enable retention: %v", err)
	}
	if got := countRetentionJobs(); got != len(expected) {
		t.Errorf("after re-enable retention jobs = %d, want %d", got, len(expected))
	}
	checkSystemRetention()
}

func TestPgBouncerExecModes(t *testing.T) {
	for _, mode := range []string{"exec", "simple"} {
		t.Run(mode, func(t *testing.T) {
			db := OpenTestDB(t, func(c *Config) {
				c.PgBouncer = true
				c.ExecMode = mode
			})
			ctx := context.Background()

			// Settings CRUD
			if err := db.PutJSON("test_key", map[string]string{"mode": mode}); err != nil {
				t.Fatalf("PutJSON: %v", err)
			}
			var got map[string]string
			if err := db.GetJSON("test_key", &got); err != nil {
				t.Fatalf("GetJSON: %v", err)
			}
			if got["mode"] != mode {
				t.Fatalf("GetJSON = %v, want %q", got, mode)
			}

			// Node + Groups + ReorderGroups (UNNEST)
			n := &Node{Name: "node-" + mode, Local: true, Enabled: true, L7: true}
			if err := db.SaveNode(n); err != nil {
				t.Fatalf("SaveNode: %v", err)
			}
			g1 := &Group{Name: "g1", Enabled: true, Layer: "L7", NodeID: n.ID}
			g2 := &Group{Name: "g2", Enabled: true, Layer: "L7", NodeID: n.ID}
			if err := db.SaveGroup(g1); err != nil || db.SaveGroup(g2) != nil {
				t.Fatalf("SaveGroup failed: %v", err)
			}
			if err := db.ReorderGroups([]int64{g2.ID, g1.ID}); err != nil {
				t.Fatalf("ReorderGroups: %v", err)
			}
			groups, err := db.Groups()
			if err != nil || len(groups) != 2 || groups[0].ID != g2.ID {
				t.Fatalf("Groups after reorder: %v, err=%v", groups, err)
			}

			// Client + AddClientUsage (UNNEST)
			c := &Client{Name: "c1", Enabled: true, AllGroups: true, Reset: "month"}
			if err := db.SaveClient(c); err != nil {
				t.Fatalf("SaveClient: %v", err)
			}
			if err := db.AddClientUsage(map[int64]int64{c.ID: 4096}); err != nil {
				t.Fatalf("AddClientUsage: %v", err)
			}
			gotC, err := db.Client(c.ID)
			if err != nil || gotC.UsedBytes != 4096 {
				t.Fatalf("Client after usage: %+v, err=%v", gotC, err)
			}

			// PublicUsage (UNNEST)
			if err := db.AddPublicUsage(ctx, "2026-12", map[string]int64{"1.2.3.4": 5000}); err != nil {
				t.Fatalf("AddPublicUsage: %v", err)
			}
			over, err := db.PublicUsageOverLimit(ctx, "2026-12", 4000)
			if err != nil || len(over) != 1 || over[0] != "1.2.3.4" {
				t.Fatalf("PublicUsageOverLimit: %v, err=%v", over, err)
			}

			// CopyFrom (InsertSyslogBatch)
			nowMS := time.Now().UnixMilli()
			if err := db.InsertSyslogBatch(ctx, []SysEntry{
				{TS: nowMS, Level: "info", Comp: "dns", Msg: "hello " + mode},
				{TS: nowMS + 1, Level: "warn", Comp: "proxy", Msg: "slow upstream"},
			}); err != nil {
				t.Fatalf("InsertSyslogBatch: %v", err)
			}
			entries, _, _, _, err := db.ListSyslog(ctx, 0, "", "", "hello", 10)
			if err != nil || len(entries) != 1 {
				t.Fatalf("ListSyslog: %v, err=%v", entries, err)
			}
		})
	}
}

func TestStoreCRUD(t *testing.T) {
	cfg, _ := TestDBConfig(t)
	ctx := context.Background()

	db, err := Open(ctx, cfg, nil)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer db.Close()

	// Settings
	type sampleCfg struct {
		A int    `json:"a"`
		B string `json:"b"`
	}
	s := sampleCfg{A: 7, B: "default"}
	if err := db.GetJSON("missing", &s); err != nil {
		t.Fatalf("GetJSON missing: %v", err)
	}
	if s.A != 7 || s.B != "default" {
		t.Fatalf("missing GetJSON modified target: %+v", s)
	}
	if err := db.PutJSON("k1", sampleCfg{A: 42, B: "ok"}); err != nil {
		t.Fatalf("PutJSON: %v", err)
	}
	if err := db.GetJSON("k1", &s); err != nil || s.A != 42 || s.B != "ok" {
		t.Fatalf("GetJSON k1: %+v err=%v", s, err)
	}
	if err := db.DeleteSetting("k1"); err != nil {
		t.Fatalf("DeleteSetting: %v", err)
	}

	// Admins & Sessions
	if db.AdminCount() != 0 {
		t.Fatalf("AdminCount = %d, want 0", db.AdminCount())
	}
	if err := db.SetAdmin("admin", "password123"); err != nil {
		t.Fatalf("SetAdmin: %v", err)
	}
	if db.AdminCount() != 1 {
		t.Fatalf("AdminCount = %d, want 1", db.AdminCount())
	}
	a, err := db.AdminByName("admin")
	if err != nil || !CheckPassword(a.PassHash, "password123") {
		t.Fatalf("AdminByName/CheckPassword failed: %+v err=%v", a, err)
	}
	a.Theme = "dark"
	if err := db.UpdateAdmin(a); err != nil {
		t.Fatalf("UpdateAdmin: %v", err)
	}
	// Duplicate username check (23505)
	if _, err := db.Pool.Exec(ctx, `INSERT INTO admins(username,pass_hash,created) VALUES('admin2','h',NOW())`); err != nil {
		t.Fatalf("insert second admin: %v", err)
	}
	a2, err := db.AdminByName("admin2")
	if err != nil {
		t.Fatalf("AdminByName admin2: %v", err)
	}
	a2.Username = "admin"
	if err := db.UpdateAdmin(a2); err == nil || !strings.Contains(err.Error(), "this username is taken") {
		t.Fatalf("expected duplicate username error, got %v", err)
	}

	sess1, err := db.NewSession(a.ID, "127.0.0.1", 3600)
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	sess2, err := db.NewSession(a.ID, "127.0.0.1", 3600)
	if err != nil {
		t.Fatalf("NewSession 2: %v", err)
	}
	if gotID, err := db.Session(sess1); err != nil || gotID != a.ID {
		t.Fatalf("Session(sess1) = %d, %v", gotID, err)
	}
	db.DeleteOtherSessions(a.ID, sess1)
	if _, err := db.Session(sess2); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected sess2 deleted, got %v", err)
	}
	db.DeleteSession(sess1)
	if _, err := db.Session(sess1); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected sess1 deleted, got %v", err)
	}

	// API Tokens + Close flush of last_used
	tok, secret, err := db.NewToken("ci", 0)
	if err != nil {
		t.Fatalf("NewToken: %v", err)
	}
	if !db.CheckToken(secret) {
		t.Fatalf("CheckToken(valid) = false")
	}
	if db.CheckToken("invalid") {
		t.Fatalf("CheckToken(invalid) = true")
	}
	db.flushTokenUses(ctx)
	toks, err := db.Tokens()
	if err != nil || len(toks) != 1 || toks[0].LastUsed == 0 {
		t.Fatalf("Tokens after flush: %+v, err=%v", toks, err)
	}
	if err := db.DeleteToken(tok.ID); err != nil {
		t.Fatalf("DeleteToken: %v", err)
	}

	// Nodes & duplicate name (23505)
	local := &Node{Name: "local-panel", Local: true, Enabled: true, L7: true, Xray: true}
	if err := db.SaveNode(local); err != nil {
		t.Fatalf("SaveNode local: %v", err)
	}
	gotLocal, err := db.LocalNode()
	if err != nil || gotLocal.ID != local.ID || gotLocal.Pool == nil {
		t.Fatalf("LocalNode: %+v err=%v", gotLocal, err)
	}
	remote := &Node{Name: "eu-1", Enabled: true, Addr: "10.0.0.2", APIPort: 8443, L7: true, L4: true, Pool: []string{"10.0.0.2"}}
	if err := db.SaveNode(remote); err != nil {
		t.Fatalf("SaveNode remote: %v", err)
	}
	dup := &Node{Name: "eu-1", Enabled: true}
	if err := db.SaveNode(dup); err == nil || !strings.Contains(err.Error(), "a node with this name exists") {
		t.Fatalf("expected duplicate node error, got %v", err)
	}
	if err := db.SetNodeCert(remote.ID, "abc123", now()+86400); err != nil {
		t.Fatalf("SetNodeCert: %v", err)
	}
	if err := db.SetNodeInfo(remote.ID, NodeInfo{Version: "1.0.0", CC: "DE"}); err != nil {
		t.Fatalf("SetNodeInfo: %v", err)
	}
	gotRemote, err := db.Node(remote.ID)
	if err != nil || gotRemote.CertSerial != "abc123" || gotRemote.Info.CC != "DE" {
		t.Fatalf("Node after cert/info update: %+v err=%v", gotRemote, err)
	}

	// Groups
	grp := &Group{Name: "streaming", Enabled: true, Domains: []string{"example.com"}, Layer: "L7", NodeID: remote.ID, PoolAuto: true}
	if err := db.SaveGroup(grp); err != nil {
		t.Fatalf("SaveGroup: %v", err)
	}
	// Deleting node referenced by group must fail
	if err := db.DeleteNode(remote.ID); err == nil {
		t.Fatalf("expected DeleteNode to fail while referenced by group")
	}
	if err := db.DeleteGroup(grp.ID); err != nil {
		t.Fatalf("DeleteGroup: %v", err)
	}
	if err := db.DeleteNode(remote.ID); err != nil {
		t.Fatalf("DeleteNode after group delete: %v", err)
	}

	// Clients
	cl := &Client{Name: "alice", Enabled: true, IPs: []string{"192.0.2.1"}, AllGroups: true, Reset: "month"}
	if err := db.SaveClient(cl); err != nil {
		t.Fatalf("SaveClient: %v", err)
	}
	if err := db.SetClientAuthKey(cl.ID, "secret-key-1"); err != nil {
		t.Fatalf("SetClientAuthKey: %v", err)
	}
	byKey, err := db.ClientByAuthKey("secret-key-1")
	if err != nil || byKey.ID != cl.ID {
		t.Fatalf("ClientByAuthKey: %+v err=%v", byKey, err)
	}
	if err := db.SetClientAuthIP(cl.ID, []string{"192.0.2.1", "192.0.2.2"}, "192.0.2.2"); err != nil {
		t.Fatalf("SetClientAuthIP: %v", err)
	}
	if err := db.AddClientUsage(map[int64]int64{cl.ID: 12345}); err != nil {
		t.Fatalf("AddClientUsage: %v", err)
	}
	if err := db.ResetClientUsage(cl.ID); err != nil {
		t.Fatalf("ResetClientUsage: %v", err)
	}
	gotCl, err := db.Client(cl.ID)
	if err != nil || gotCl.UsedBytes != 0 || gotCl.AuthIP != "192.0.2.2" {
		t.Fatalf("Client after reset: %+v err=%v", gotCl, err)
	}
	if err := db.DeleteClient(cl.ID); err != nil {
		t.Fatalf("DeleteClient: %v", err)
	}

	// Audit & Syslog
	db.Audit(AuditEntry{Kind: "login", Event: "admin login", Details: "from WebUI", IP: "198.51.100.1", CC: "US"})
	db.Audit(AuditEntry{Kind: "change", Event: "saved group", Details: "100% done", IP: "198.51.100.2", CC: "US"})
	if n, err := db.AuditCount(ctx); err != nil || n != 2 {
		t.Fatalf("AuditCount = %d, err=%v", n, err)
	}
	auditRows, _, auditCounts, err := db.ListAudit(ctx, 0, "", "100%", 10)
	if err != nil || len(auditRows) != 1 || auditCounts["login"] != 1 || auditCounts["change"] != 1 {
		t.Fatalf("ListAudit: rows=%d counts=%v err=%v", len(auditRows), auditCounts, err)
	}

	t0 := time.Now().UTC()
	if err := db.InsertSyslogBatch(ctx, []SysEntry{
		{TS: t0.UnixMilli(), Level: "warn", Comp: "dnssrv", Msg: "Upstream timeout"},
		{TS: t0.Add(time.Millisecond).UnixMilli(), Level: "error", Comp: "xray", Msg: "Dial failed"},
	}); err != nil {
		t.Fatalf("InsertSyslogBatch: %v", err)
	}
	if warns, err := db.SyslogWarnCountSince(ctx, t0.Add(-time.Minute)); err != nil || warns != 2 {
		t.Fatalf("SyslogWarnCountSince = %d, err=%v", warns, err)
	}
	sysRows, _, sysCounts, comps, err := db.ListSyslog(ctx, 0, "", "", "UPSTREAM", 10)
	if err != nil || len(sysRows) != 1 || sysCounts["warn"] != 1 || len(comps) != 2 {
		t.Fatalf("ListSyslog: rows=%d counts=%v comps=%v err=%v", len(sysRows), sysCounts, comps, err)
	}

	// Rollups (Traffic24h, GroupDNS24h, SingleGroupDNS24h)
	bucket := time.Now().UTC().Truncate(time.Minute)
	if _, err := db.Pool.Exec(ctx,
		`INSERT INTO roll_traffic(bucket,node_id,layer,up,down,conns) VALUES($1,10,1,100,250,3)`,
		bucket,
	); err != nil {
		t.Fatalf("insert roll_traffic: %v", err)
	}
	if _, err := db.Pool.Exec(ctx,
		`INSERT INTO roll_dns(bucket,node_id,group_id,layer,cc,rcode,n,ms,hits,slow) VALUES($1,10,77,1,'US',0,42,100,10,0)`,
		bucket,
	); err != nil {
		t.Fatalf("insert roll_dns: %v", err)
	}
	tr, err := db.Traffic24h(ctx, bucket.Add(-time.Hour))
	if err != nil || tr[10] != 350 {
		t.Fatalf("Traffic24h: %v err=%v", tr, err)
	}
	gd, err := db.GroupDNS24h(ctx, bucket.Add(-time.Hour))
	if err != nil || gd[77] != 42 {
		t.Fatalf("GroupDNS24h: %v err=%v", gd, err)
	}
	single, err := db.SingleGroupDNS24h(ctx, bucket.Add(-time.Hour), 77)
	if err != nil || single != 42 {
		t.Fatalf("SingleGroupDNS24h: %d err=%v", single, err)
	}

	// DatabaseSize & LogSpanDays
	if sz, err := db.DatabaseSize(ctx); err != nil || sz <= 0 {
		t.Fatalf("DatabaseSize: %d err=%v", sz, err)
	}
	if days, err := db.LogSpanDays(ctx); err != nil || days < 1 {
		t.Fatalf("LogSpanDays: %d err=%v", days, err)
	}
}

func TestPlainPGFallbackAndBatchedDelete(t *testing.T) {
	db := OpenTestDB(t, func(c *Config) {
		c.DisableTimescale = true
	})
	if db.HasTimescaleDB() {
		t.Fatalf("expected HasTimescaleDB()=false when DisableTimescale=true")
	}

	ctx := context.Background()
	oldTS := time.Now().UTC().Add(-40 * 24 * time.Hour)
	newTS := time.Now().UTC().Add(-1 * time.Hour)
	cutoff := time.Now().UTC().Add(-30 * 24 * time.Hour)

	const oldRows = 12000
	const newRows = 50
	total := oldRows + newRows

	_, err := db.Pool.CopyFrom(
		ctx,
		pgx.Identifier{"dns_logs"},
		[]string{"id", "ts", "client", "domain", "qtype"},
		pgx.CopyFromSlice(total, func(i int) ([]any, error) {
			ts := oldTS.Add(time.Duration(i) * time.Millisecond)
			if i >= oldRows {
				ts = newTS.Add(time.Duration(i-oldRows) * time.Millisecond)
			}
			return []any{int64(i + 1), ts, "192.0.2.10", "example.com", 1}, nil
		}),
	)
	if err != nil {
		t.Fatalf("CopyFrom dns_logs: %v", err)
	}

	deleted, err := db.BatchedDeleteBefore(ctx, "dns_logs", "ts", cutoff, 2500, 10)
	if err != nil {
		t.Fatalf("BatchedDeleteBefore: %v", err)
	}
	if deleted != oldRows {
		t.Fatalf("BatchedDeleteBefore deleted = %d, want %d", deleted, oldRows)
	}

	var remaining int
	if err := db.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM dns_logs`).Scan(&remaining); err != nil {
		t.Fatalf("count remaining dns_logs: %v", err)
	}
	if remaining != newRows {
		t.Fatalf("remaining dns_logs = %d, want %d", remaining, newRows)
	}

	// Reject disallowed table/column
	if _, err := db.BatchedDeleteBefore(ctx, "admins", "ts", cutoff, 100, 1); err == nil {
		t.Fatalf("expected error for disallowed table")
	}
	if _, err := db.BatchedDeleteBefore(ctx, "dns_logs", "id", cutoff, 100, 1); err == nil {
		t.Fatalf("expected error for disallowed column")
	}
}

func TestDBStats(t *testing.T) {
	ctx := context.Background()

	t.Run("timescaledb", func(t *testing.T) {
		db := OpenTestDB(t)
		if !db.HasTimescaleDB() {
			t.Skip("TimescaleDB extension not available on test PostgreSQL instance")
		}
		st := db.Stats(ctx)
		if st.Engine != "timescaledb" {
			t.Fatalf("Engine = %q, want %q", st.Engine, "timescaledb")
		}
		if st.Hypertables != 8 {
			t.Fatalf("Hypertables = %d, want 8", st.Hypertables)
		}
		if st.Chunks < 0 {
			t.Fatalf("Chunks = %d, want >= 0", st.Chunks)
		}
		if st.CompressionBeforeBytes < 0 || st.CompressionAfterBytes < 0 {
			t.Fatalf("negative compression stats: before=%d after=%d", st.CompressionBeforeBytes, st.CompressionAfterBytes)
		}
	})

	t.Run("plain_pg_fallback", func(t *testing.T) {
		db := OpenTestDB(t, func(c *Config) {
			c.DisableTimescale = true
			c.PgBouncer = true
		})
		st := db.Stats(ctx)
		if st.Engine != "postgresql" {
			t.Fatalf("Engine = %q, want %q", st.Engine, "postgresql")
		}
		if !st.PgBouncer {
			t.Fatalf("PgBouncer = false, want true")
		}
		if st.Hypertables != 0 || st.Chunks != 0 || st.CompressionBeforeBytes != 0 || st.CompressionAfterBytes != 0 {
			t.Fatalf("unexpected non-zero timescale stats in plain PG mode: %+v", st)
		}
	})
}
