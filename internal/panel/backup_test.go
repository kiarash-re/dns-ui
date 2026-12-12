package panel

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

func seedBackupPanel(t *testing.T) *Panel {
	t.Helper()
	dir := t.TempDir()
	cfg, cleanup := store.TestDBConfig(t)
	t.Cleanup(cleanup)
	p, err := OpenWithConfig(dir, cfg)
	if err != nil {
		t.Fatalf("OpenWithConfig: %v", err)
	}
	t.Cleanup(func() { p.Close() })

	if err := p.DB.SetAdmin("admin", "secretpass123"); err != nil {
		t.Fatalf("SetAdmin: %v", err)
	}
	gen := config.LoadGeneral(p.DB)
	gen.Domain = "panel.example.com"
	gen.Path = "/secret-panel/"
	if err := p.DB.PutJSON(config.KeyGeneral, gen); err != nil {
		t.Fatalf("PutJSON: %v", err)
	}
	n := &store.Node{
		Name:    "This server",
		Local:   true,
		Enabled: true,
		Addr:    "203.0.113.1",
		L7:      true,
		L4:      true,
		Joined:  true,
		Pool:    []string{"203.0.113.1"},
	}
	if err := p.DB.SaveNode(n); err != nil {
		t.Fatalf("SaveNode: %v", err)
	}
	g := &store.Group{
		Name:     "Streaming",
		Enabled:  true,
		Position: 1,
		Domains:  []string{"example.com"},
		Geosite:  []string{},
		Layer:    "L7",
		NodeID:   n.ID,
		NodeIDs:  []int64{n.ID},
		Ports:    []store.Port{},
	}
	if err := p.DB.SaveGroup(g); err != nil {
		t.Fatalf("SaveGroup: %v", err)
	}
	c := &store.Client{
		Name:      "Alice",
		Enabled:   true,
		IPs:       []string{"198.51.100.1"},
		AllGroups: true,
		Groups:    []int64{},
		Reset:     "month",
		AuthKey:   "alice-backup-key",
	}
	if err := p.DB.SaveClient(c); err != nil {
		t.Fatalf("SaveClient: %v", err)
	}
	ctx := context.Background()
	for _, sql := range []string{
		`INSERT INTO roll_dns(bucket,node_id,group_id,layer,cc,rcode,n,ms,hits,slow,doh,latency) VALUES(now(),1,1,1,'',0,8,90,6,2,8,ARRAY[8]::bigint[])`,
		`INSERT INTO roll_outbound_traffic VALUES(now(),1,'backup-outbound',true,1,2,3)`,
		`INSERT INTO roll_domain_traffic VALUES(now(),1,1,'backup.example.org',true,4,5,6)`,
		`INSERT INTO node_sys_stats VALUES(now(),1,10,20,30,1)`,
	} {
		if _, err := p.DB.Pool.Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	p.DB.Audit(store.AuditEntry{Kind: "system", Event: "seed", Details: "backup test", Result: "ok"})

	if err := os.MkdirAll(filepath.Join(dir, "pki"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "pki", "ca.crt"), []byte("FAKE-CA-CERT"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "ssl"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ssl", "cert.pem"), []byte("FAKE-SSL-CERT"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func assertRestoredPanel(t *testing.T, dst *Panel) {
	t.Helper()
	if err := ApplyStagedRestore(dst.Dir); err != nil {
		t.Fatalf("ApplyStagedRestore: %v", err)
	}
	if got := dst.DB.AdminCount(); got != 1 {
		t.Fatalf("expected 1 admin after restore, got %d", got)
	}
	a, err := dst.DB.FirstAdmin()
	if err != nil || a.Username != "admin" {
		t.Fatalf("expected admin username 'admin', got %+v err=%v", a, err)
	}
	gen := config.LoadGeneral(dst.DB)
	if gen.Domain != "panel.example.com" || gen.Path != "/secret-panel/" {
		t.Fatalf("unexpected general settings after restore: %+v", gen)
	}
	gs, err := dst.DB.Groups()
	if err != nil || len(gs) != 1 || gs[0].Name != "Streaming" {
		t.Fatalf("unexpected groups after restore: %+v err=%v", gs, err)
	}
	cs, err := dst.DB.Clients()
	if err != nil || len(cs) != 1 || cs[0].Name != "Alice" || cs[0].AuthKey != "alice-backup-key" {
		t.Fatalf("unexpected clients after restore: %+v err=%v", cs, err)
	}
	// Ensure identity sequence was reset properly by inserting a new client.
	c2 := &store.Client{Name: "Bob", Enabled: true, IPs: []string{"198.51.100.2"}, AllGroups: true, Reset: "month"}
	if err := dst.DB.SaveClient(c2); err != nil {
		t.Fatalf("SaveClient after restore (sequence check): %v", err)
	}
	if c2.ID <= cs[0].ID {
		t.Fatalf("expected new client ID > %d, got %d", cs[0].ID, c2.ID)
	}

	ctx := context.Background()
	for _, table := range []string{"roll_outbound_traffic", "roll_domain_traffic", "node_sys_stats"} {
		var count int
		if err := dst.DB.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM `+table).Scan(&count); err != nil || count != 1 {
			t.Fatalf("analytics backup %s count=%d, error=%v", table, count, err)
		}
	}
	var doh, bucket int
	if err := dst.DB.Pool.QueryRow(ctx, `SELECT doh,latency[1] FROM roll_dns`).Scan(&doh, &bucket); err != nil || doh != 8 || bucket != 8 {
		t.Fatalf("DNS analytics backup doh=%d, latency bucket=%d, error=%v", doh, bucket, err)
	}
	caBytes, err := os.ReadFile(filepath.Join(dst.Dir, "pki", "ca.crt"))
	if err != nil || string(caBytes) != "FAKE-CA-CERT" {
		t.Fatalf("expected restored pki/ca.crt, got %q err=%v", string(caBytes), err)
	}
	sslBytes, err := os.ReadFile(filepath.Join(dst.Dir, "ssl", "cert.pem"))
	if err != nil || string(sslBytes) != "FAKE-SSL-CERT" {
		t.Fatalf("expected restored ssl/cert.pem, got %q err=%v", string(sslBytes), err)
	}
}

func TestBackupRestorePlainAndEncrypted(t *testing.T) {
	src := seedBackupPanel(t)

	for _, tc := range []struct {
		name     string
		password string
	}{
		{name: "plain", password: ""},
		{name: "encrypted", password: "backup-strong-password-42"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			if err := src.WriteBackup(&buf, tc.password); err != nil {
				t.Fatalf("WriteBackup(%s): %v", tc.name, err)
			}

			dstDir := t.TempDir()
			dstCfg, cleanup := store.TestDBConfig(t)
			t.Cleanup(cleanup)
			dst, err := OpenWithConfig(dstDir, dstCfg)
			if err != nil {
				t.Fatalf("OpenWithConfig dst: %v", err)
			}
			t.Cleanup(func() { dst.Close() })

			if tc.password != "" {
				// Wrong password must fail cleanly.
				if err := dst.Restore(bytes.NewReader(buf.Bytes()), "wrong-password"); err == nil {
					t.Fatalf("expected error on wrong password")
				}
			}

			if err := dst.Restore(bytes.NewReader(buf.Bytes()), tc.password); err != nil {
				t.Fatalf("Restore(%s): %v", tc.name, err)
			}
			select {
			case <-dst.RestartRequested():
			default:
				t.Fatalf("expected RestartRequested to be signalled after Restore")
			}

			assertRestoredPanel(t, dst)
		})
	}
}
