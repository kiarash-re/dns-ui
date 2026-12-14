package panel

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/node"
	"github.com/Sir-MmD/dns-ui/internal/pki"
	"github.com/Sir-MmD/dns-ui/internal/store"
	"github.com/klauspost/compress/zstd"
)

func writeSelfSignedTLS(t *testing.T, dir string) ([]byte, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "panel.example.com"},
		DNSNames:     []string{"panel.example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("MarshalECPrivateKey: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	sslDir := filepath.Join(dir, "ssl")
	if err := os.MkdirAll(sslDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sslDir, "fullchain.pem"), certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sslDir, "privkey.pem"), keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	return certPEM, keyPEM
}

func writeDatabaseEnv(t *testing.T, dir, dsn string) {
	t.Helper()
	content := "DNS_UI_DATABASE_URL=" + dsn + "\n"
	if err := os.WriteFile(filepath.Join(dir, "database.env"), []byte(content), 0o600); err != nil {
		t.Fatalf("write database.env: %v", err)
	}
}

func caFingerprint(t *testing.T, dir string) [32]byte {
	t.Helper()
	ca, err := pki.LoadCA(filepath.Join(dir, "pki"))
	if err != nil {
		t.Fatalf("LoadCA(%s): %v", dir, err)
	}
	return sha256.Sum256(ca.Cert.Raw)
}

func openTestPanel(t *testing.T) (*Panel, store.Config) {
	t.Helper()
	dir := t.TempDir()
	cfg, cleanup := store.TestDBConfig(t)
	t.Cleanup(cleanup)
	writeDatabaseEnv(t, dir, cfg.URL)
	p, err := OpenWithConfig(dir, cfg)
	if err != nil {
		t.Fatalf("OpenWithConfig: %v", err)
	}
	t.Cleanup(func() { p.Close() })
	return p, cfg
}

func seedBackupPanel(t *testing.T) *Panel {
	t.Helper()
	p, _ := openTestPanel(t)
	dir := p.Dir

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
		`INSERT INTO client_status_stats VALUES(now(),1,7,6,5,4)`,
	} {
		if _, err := p.DB.Pool.Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	p.DB.Audit(store.AuditEntry{Kind: "system", Event: "seed", Details: "backup test", Result: "ok"})

	if _, err := pki.LoadOrCreateCA(filepath.Join(dir, "pki")); err != nil {
		t.Fatalf("LoadOrCreateCA: %v", err)
	}
	writeSelfSignedTLS(t, dir)
	return p
}

func assertRestoredPanel(t *testing.T, dst *Panel, wantCAFP [32]byte, wantTLS bool) {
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
	if !store.CheckPassword(a.PassHash, "secretpass123") {
		t.Fatalf("CheckPassword after restore failed")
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
	for _, table := range []string{"roll_outbound_traffic", "roll_domain_traffic", "node_sys_stats", "client_status_stats"} {
		var count int
		if err := dst.DB.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM `+table).Scan(&count); err != nil || count != 1 {
			t.Fatalf("analytics backup %s count=%d, error=%v", table, count, err)
		}
	}
	var online, active, limited, expired int
	if err := dst.DB.Pool.QueryRow(ctx, `SELECT online,active,limited,expired FROM client_status_stats`).Scan(&online, &active, &limited, &expired); err != nil || online != 7 || active != 6 || limited != 5 || expired != 4 {
		t.Fatalf("client status backup values=%d,%d,%d,%d error=%v", online, active, limited, expired, err)
	}
	var doh, bucket int
	if err := dst.DB.Pool.QueryRow(ctx, `SELECT doh,latency[1] FROM roll_dns`).Scan(&doh, &bucket); err != nil || doh != 8 || bucket != 8 {
		t.Fatalf("DNS analytics backup doh=%d, latency bucket=%d, error=%v", doh, bucket, err)
	}
	gotFP := caFingerprint(t, dst.Dir)
	if gotFP != wantCAFP {
		t.Fatalf("CA fingerprint mismatch after restore: got %x want %x", gotFP, wantCAFP)
	}
	if wantTLS {
		if _, err := tls.LoadX509KeyPair(
			filepath.Join(dst.Dir, "ssl", "fullchain.pem"),
			filepath.Join(dst.Dir, "ssl", "privkey.pem"),
		); err != nil {
			t.Fatalf("expected valid restored TLS keypair: %v", err)
		}
	}
	var genID string
	if err := dst.DB.GetJSON("restore_generation", &genID); err != nil || len(genID) != 32 {
		t.Fatalf("expected 32-char restore_generation in DB, got %q err=%v", genID, err)
	}
	// Second startup pass must be a clean no-op and preserve generation & CA fingerprint.
	if err := ApplyStagedRestore(dst.Dir); err != nil {
		t.Fatalf("second ApplyStagedRestore: %v", err)
	}
	var genID2 string
	if err := dst.DB.GetJSON("restore_generation", &genID2); err != nil || genID2 != genID {
		t.Fatalf("restore_generation changed on second startup: %q vs %q err=%v", genID2, genID, err)
	}
	if gotFP2 := caFingerprint(t, dst.Dir); gotFP2 != wantCAFP {
		t.Fatalf("CA fingerprint changed on second startup: %x vs %x", gotFP2, wantCAFP)
	}
}

func buildRawArchive(t *testing.T, entries map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw, err := zstd.NewWriter(&buf)
	if err != nil {
		t.Fatal(err)
	}
	tw := tar.NewWriter(zw)
	for name, data := range entries {
		if err := tw.WriteHeader(&tar.Header{
			Name:    name,
			Mode:    0o600,
			Size:    int64(len(data)),
			ModTime: time.Now().UTC(),
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestBackupRestorePlainAndEncrypted(t *testing.T) {
	src := seedBackupPanel(t)
	wantCAFP := caFingerprint(t, src.Dir)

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

			dst, _ := openTestPanel(t)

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

			assertRestoredPanel(t, dst, wantCAFP, true)
		})
	}
}

func TestBackupWriteValidation(t *testing.T) {
	t.Run("missing_ssl_allowed", func(t *testing.T) {
		src := seedBackupPanel(t)
		if err := os.RemoveAll(filepath.Join(src.Dir, "ssl")); err != nil {
			t.Fatal(err)
		}
		var buf bytes.Buffer
		if err := src.WriteBackup(&buf, ""); err != nil {
			t.Fatalf("expected WriteBackup to succeed without ssl/: %v", err)
		}
	})

	t.Run("missing_ca_key_rejected", func(t *testing.T) {
		src := seedBackupPanel(t)
		if err := os.Remove(filepath.Join(src.Dir, "pki", "ca.key")); err != nil {
			t.Fatal(err)
		}
		var buf bytes.Buffer
		if err := src.WriteBackup(&buf, ""); err == nil {
			t.Fatalf("expected error when pki/ca.key is missing")
		}
	})

	t.Run("invalid_tls_keypair_rejected", func(t *testing.T) {
		src := seedBackupPanel(t)
		// Replace privkey.pem with garbage so TLS pair fails validation.
		if err := os.WriteFile(filepath.Join(src.Dir, "ssl", "privkey.pem"), []byte("NOT-A-KEY"), 0o600); err != nil {
			t.Fatal(err)
		}
		var buf bytes.Buffer
		if err := src.WriteBackup(&buf, ""); err == nil {
			t.Fatalf("expected error on invalid TLS keypair")
		}
	})

	t.Run("unreadable_ssl_dir_rejected", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root bypasses directory permission checks")
		}
		src := seedBackupPanel(t)
		sslDir := filepath.Join(src.Dir, "ssl")
		if err := os.Chmod(sslDir, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(sslDir, 0o700) })

		var buf bytes.Buffer
		if err := src.WriteBackup(&buf, ""); err == nil {
			t.Fatalf("expected permission error on unreadable ssl/ directory")
		}
	})

	t.Run("unreadable_pki_dir_rejected", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root bypasses directory permission checks")
		}
		src := seedBackupPanel(t)
		pkiDir := filepath.Join(src.Dir, "pki")
		if err := os.Chmod(pkiDir, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(pkiDir, 0o700) })

		var buf bytes.Buffer
		if err := src.WriteBackup(&buf, ""); err == nil {
			t.Fatalf("expected permission error on unreadable pki/ directory")
		}
	})
}

func TestRestoreLegacyArchiveWithoutManifest(t *testing.T) {
	src := seedBackupPanel(t)
	wantCAFP := caFingerprint(t, src.Dir)

	snap, err := src.exportSnapshot(context.Background())
	if err != nil {
		t.Fatalf("exportSnapshot: %v", err)
	}
	snapBytes, err := json.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	caCrt, err := os.ReadFile(filepath.Join(src.Dir, "pki", "ca.crt"))
	if err != nil {
		t.Fatal(err)
	}
	caKey, err := os.ReadFile(filepath.Join(src.Dir, "pki", "ca.key"))
	if err != nil {
		t.Fatal(err)
	}

	// Legacy archive: no manifest.json, no ssl/ directory.
	legacyArchive := buildRawArchive(t, map[string][]byte{
		"backup.json": snapBytes,
		"pki/ca.crt":  caCrt,
		"pki/ca.key":  caKey,
	})

	dst, _ := openTestPanel(t)
	// Pre-populate ssl/ on destination to verify a backup without TLS clears previous managed TLS.
	writeSelfSignedTLS(t, dst.Dir)

	if err := dst.Restore(bytes.NewReader(legacyArchive), ""); err != nil {
		t.Fatalf("Restore(legacy): %v", err)
	}
	assertRestoredPanel(t, dst, wantCAFP, false)

	if _, err := os.Stat(filepath.Join(dst.Dir, "ssl", "fullchain.pem")); !os.IsNotExist(err) {
		t.Fatalf("expected previous ssl/fullchain.pem to be cleared by legacy archive without TLS, err=%v", err)
	}
}

func TestRestoreRejectsInvalidCredentialsAndTamperedManifest(t *testing.T) {
	src := seedBackupPanel(t)
	snap, err := src.exportSnapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	snapBytes, err := json.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	caCrt, _ := os.ReadFile(filepath.Join(src.Dir, "pki", "ca.crt"))
	caKey, _ := os.ReadFile(filepath.Join(src.Dir, "pki", "ca.key"))

	// Create a second independent CA to produce a mismatched cert/key pair.
	otherDir := t.TempDir()
	if _, err := pki.LoadOrCreateCA(filepath.Join(otherDir, "pki")); err != nil {
		t.Fatal(err)
	}
	otherCAKey, _ := os.ReadFile(filepath.Join(otherDir, "pki", "ca.key"))
	tlsCert1, _ := writeSelfSignedTLS(t, t.TempDir())
	_, tlsKey2 := writeSelfSignedTLS(t, t.TempDir())

	t.Run("mismatched_ca_keypair", func(t *testing.T) {
		dst, _ := openTestPanel(t)
		archive := buildRawArchive(t, map[string][]byte{
			"backup.json": snapBytes,
			"pki/ca.crt":  caCrt,
			"pki/ca.key":  otherCAKey,
		})
		if err := dst.Restore(bytes.NewReader(archive), ""); err == nil {
			t.Fatalf("expected Restore to reject mismatched CA keypair")
		}
	})

	t.Run("missing_ca_key", func(t *testing.T) {
		dst, _ := openTestPanel(t)
		archive := buildRawArchive(t, map[string][]byte{
			"backup.json": snapBytes,
			"pki/ca.crt":  caCrt,
		})
		if err := dst.Restore(bytes.NewReader(archive), ""); err == nil {
			t.Fatalf("expected Restore to reject archive missing pki/ca.key")
		}
	})

	t.Run("mismatched_tls_keypair", func(t *testing.T) {
		dst, _ := openTestPanel(t)
		archive := buildRawArchive(t, map[string][]byte{
			"backup.json":       snapBytes,
			"pki/ca.crt":        caCrt,
			"pki/ca.key":        caKey,
			"ssl/fullchain.pem": tlsCert1,
			"ssl/privkey.pem":   tlsKey2,
		})
		if err := dst.Restore(bytes.NewReader(archive), ""); err == nil {
			t.Fatalf("expected Restore to reject mismatched TLS keypair")
		}
	})

	t.Run("tampered_manifest", func(t *testing.T) {
		dst, _ := openTestPanel(t)
		badManifest, _ := json.Marshal(map[string][32]byte{
			"backup.json": sha256.Sum256([]byte("wrong-content")),
			"pki/ca.crt":  sha256.Sum256(caCrt),
			"pki/ca.key":  sha256.Sum256(caKey),
		})
		archive := buildRawArchive(t, map[string][]byte{
			"backup.json":   snapBytes,
			"pki/ca.crt":    caCrt,
			"pki/ca.key":    caKey,
			"manifest.json": badManifest,
		})
		err := dst.Restore(bytes.NewReader(archive), "")
		if err == nil || !strings.Contains(err.Error(), "manifest") {
			t.Fatalf("expected manifest mismatch error, got %v", err)
		}
	})
}

func TestRestoreInterruptedBeforeAndAfterDBCommit(t *testing.T) {
	src := seedBackupPanel(t)
	wantCAFP := caFingerprint(t, src.Dir)

	var backupBuf bytes.Buffer
	if err := src.WriteBackup(&backupBuf, ""); err != nil {
		t.Fatalf("WriteBackup: %v", err)
	}

	t.Run("interrupted_before_db_commit", func(t *testing.T) {
		dst, _ := openTestPanel(t)
		if err := dst.DB.SetAdmin("oldadmin", "oldpassword123"); err != nil {
			t.Fatal(err)
		}
		if _, err := pki.LoadOrCreateCA(filepath.Join(dst.Dir, "pki")); err != nil {
			t.Fatal(err)
		}
		oldCAFP := caFingerprint(t, dst.Dir)

		// Stage restore (simulates process exiting before startup ApplyStagedRestore runs).
		if err := dst.Restore(bytes.NewReader(backupBuf.Bytes()), ""); err != nil {
			t.Fatalf("Restore: %v", err)
		}

		// Before DB commit: live DB and live PKI must still be the old generation.
		a, err := dst.DB.FirstAdmin()
		if err != nil || a.Username != "oldadmin" {
			t.Fatalf("expected oldadmin intact before ApplyStagedRestore, got %+v err=%v", a, err)
		}
		if gotFP := caFingerprint(t, dst.Dir); gotFP != oldCAFP {
			t.Fatalf("expected old CA intact before ApplyStagedRestore")
		}

		// Now startup recovery applies the staged restore cleanly.
		assertRestoredPanel(t, dst, wantCAFP, true)
	})

	t.Run("interrupted_after_db_commit_before_file_swap", func(t *testing.T) {
		dst, _ := openTestPanel(t)
		if err := dst.DB.SetAdmin("oldadmin", "oldpassword123"); err != nil {
			t.Fatal(err)
		}
		if _, err := pki.LoadOrCreateCA(filepath.Join(dst.Dir, "pki")); err != nil {
			t.Fatal(err)
		}
		oldCAFP := caFingerprint(t, dst.Dir)

		if err := dst.Restore(bytes.NewReader(backupBuf.Bytes()), ""); err != nil {
			t.Fatalf("Restore: %v", err)
		}

		// Simulate crash immediately after DB transaction committed restore_generation,
		// before finishRestore swapped pki/ and ssl/.
		stage := filepath.Join(dst.Dir, "restore")
		jb, err := os.ReadFile(filepath.Join(stage, "journal.json"))
		if err != nil {
			t.Fatalf("read journal: %v", err)
		}
		var j restoreJournal
		if err := json.Unmarshal(jb, &j); err != nil {
			t.Fatalf("unmarshal journal: %v", err)
		}
		snap, err := readSnapshot(filepath.Join(stage, "backup.json"))
		if err != nil {
			t.Fatalf("readSnapshot: %v", err)
		}
		ctx := context.Background()
		tx, err := dst.DB.Pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err := importSnapshotTx(ctx, tx, snap); err != nil {
			tx.Rollback(ctx)
			t.Fatalf("importSnapshotTx: %v", err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO settings (key,value) VALUES ('restore_generation',to_jsonb($1::text)) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, j.Generation); err != nil {
			tx.Rollback(ctx)
			t.Fatalf("set restore_generation: %v", err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatalf("commit: %v", err)
		}

		// Confirm we are in the mid-crash state: DB has new generation, disk still has old CA.
		if gotFP := caFingerprint(t, dst.Dir); gotFP != oldCAFP {
			t.Fatalf("expected old CA still on disk before recovery")
		}

		// Startup recovery sees DB == j.Generation and completes file swap without re-importing DB.
		assertRestoredPanel(t, dst, wantCAFP, true)

		// Previous credentials should be archived under .restore-previous-<gen>.
		prevDir := filepath.Join(dst.Dir, ".restore-previous-"+j.Generation)
		if _, err := os.Stat(filepath.Join(prevDir, "previous-pki", "ca.crt")); err != nil {
			t.Fatalf("expected previous CA archived in %s: %v", prevDir, err)
		}
		if _, err := os.Stat(filepath.Join(prevDir, "backup.json")); !os.IsNotExist(err) {
			t.Fatalf("expected backup.json unlinked from archived stage dir")
		}
	})

	t.Run("ambiguous_destination_generation_blocks_startup", func(t *testing.T) {
		dst, _ := openTestPanel(t)
		if err := dst.Restore(bytes.NewReader(backupBuf.Bytes()), ""); err != nil {
			t.Fatalf("Restore: %v", err)
		}
		// Mutate restore_generation to an unexpected value to simulate an ambiguous state.
		if err := dst.DB.PutJSON("restore_generation", "unexpected-other-generation-0000"); err != nil {
			t.Fatal(err)
		}
		err := ApplyStagedRestore(dst.Dir)
		if err == nil || !strings.Contains(err.Error(), "generation changed") {
			t.Fatalf("expected destination generation changed error, got %v", err)
		}
	})
}

func TestBackupRestorePolicyReviewsAndLiveCacheInvalidation(t *testing.T) {
	ctx := context.Background()
	src := seedBackupPanel(t)
	groups, err := src.DB.Groups()
	if err != nil || len(groups) == 0 {
		t.Fatalf("Groups: %v", err)
	}

	// Commit a policy review on src so policy_reviews has data to roundtrip.
	res, err := src.ReviewDiscoveredDomain(ctx, "operator", DiscoveryReviewRequest{
		Domain:      "backup-review.example.org",
		Action:      "add_to_group",
		GroupID:     groups[0].ID,
		OperationID: "op-backup-1",
	})
	if err != nil || !res.Persisted {
		t.Fatalf("ReviewDiscoveredDomain: %+v err=%v", res, err)
	}

	if err := src.DB.SetReviewResult(ctx, res.OperationID, json.RawMessage(`{"ok":true,"persisted":true,"applied":true,"scope":"exact","nodes":[{"node_id":1,"status":"applied"}]}`)); err != nil {
		t.Fatal(err)
	}

	var backupBuf bytes.Buffer
	if err := src.WriteBackup(&backupBuf, ""); err != nil {
		t.Fatalf("WriteBackup: %v", err)
	}

	// 1. Roundtrip restore preserves policy_reviews AND resets policy_reviews.seq sequence.
	dst, _ := openTestPanel(t)
	if err := dst.Restore(bytes.NewReader(backupBuf.Bytes()), ""); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	if err := ApplyStagedRestore(dst.Dir); err != nil {
		t.Fatalf("ApplyStagedRestore: %v", err)
	}

	restoredOp, err := dst.DB.ReviewOperation(ctx, "op-backup-1")
	if err != nil {
		t.Fatalf("ReviewOperation after restore: %v", err)
	}
	if restoredOp.Domain != "backup-review.example.org" || restoredOp.Actor != "operator" {
		t.Fatalf("unexpected restored ReviewOperation: %+v", restoredOp)
	}

	var restoredResult DiscoveryReviewResult
	if err := json.Unmarshal(restoredOp.Result, &restoredResult); err != nil {
		t.Fatal(err)
	}
	if restoredResult.OK || restoredResult.Applied || !restoredResult.Partial || len(restoredResult.Nodes) != 0 ||
		!restoredResult.Persisted || restoredResult.Scope != "exact" || restoredResult.ReconcileError == "" {
		t.Fatalf("restore failed to invalidate source runtime status: %+v", restoredResult)
	}

	// Verify seq identity sequence was reset cleanly by committing a new review after restore.
	res2, err := dst.ReviewDiscoveredDomain(ctx, "operator", DiscoveryReviewRequest{
		Domain:      "post-restore.example.org",
		Action:      "add_to_group",
		GroupID:     groups[0].ID,
		OperationID: "op-backup-2",
	})
	if err != nil || !res2.Persisted {
		t.Fatalf("post-restore ReviewDiscoveredDomain (seq reset check): %+v err=%v", res2, err)
	}
	hist, err := dst.ListPolicyReviews(ctx, "", 10, 0)
	if err != nil || len(hist) != 2 {
		t.Fatalf("expected 2 policy_reviews after post-restore commit, got %d err=%v", len(hist), err)
	}

	// 2. Legacy backup without policy_reviews field clears pre-existing policy_reviews cleanly
	// and invalidates cached live node status.
	snap, err := src.exportSnapshot(ctx)
	if err != nil {
		t.Fatalf("exportSnapshot: %v", err)
	}
	snap.PolicyReviews = nil // simulate legacy backup JSON without policy_reviews

	dst.nodes = newNodeManager(dst)
	remote := &store.Node{ID: 99, Name: "Stale Remote", Enabled: true, Joined: true, Addr: "198.51.100.99"}
	rn := newRemoteNode(remote.ID)
	rn.seenOnce = true
	rn.reachable = true
	rn.apiResponsive = true
	rn.authOK = true
	rn.lastSeen = time.Now()
	rn.hello = node.Hello{
		ConfigStatus: &node.ConfigStatus{
			Applied: node.ConfigRevision{Version: 999999999},
		},
	}
	dst.nodes.mu.Lock()
	dst.nodes.remote[remote.ID] = rn
	dst.nodes.mu.Unlock()

	if liveBefore := dst.nodes.live(remote); liveBefore.AppliedConfig == nil || liveBefore.AppliedConfig.Version != 999999999 {
		t.Fatalf("expected stale cached AppliedConfig before restore, got %+v", liveBefore.AppliedConfig)
	}

	if err := dst.importSnapshot(ctx, snap); err != nil {
		t.Fatalf("importSnapshot(legacy): %v", err)
	}

	// Legacy restore must have truncated policy_reviews.
	legacyHist, err := dst.ListPolicyReviews(ctx, "", 10, 0)
	if err != nil || len(legacyHist) != 0 {
		t.Fatalf("expected 0 policy_reviews after legacy restore, got %d err=%v", len(legacyHist), err)
	}

	// Live node cache must be invalidated so stale pre-restore AppliedConfig is gone.
	if liveAfter := dst.nodes.live(remote); liveAfter.AppliedConfig != nil {
		t.Fatalf("expected cached live AppliedConfig to be invalidated after restore, got %+v", liveAfter.AppliedConfig)
	}
}

func TestRestoreBeforePolicyReviewMigration(t *testing.T) {
	ctx := context.Background()
	p := seedBackupPanel(t)
	snap, err := p.exportSnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	snap.PolicyReviews = nil
	tx, err := p.DB.Pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	// Simulate the last schema without the review journal at startup.
	if _, err := tx.Exec(ctx, `ALTER TABLE policy_reviews RENAME TO hidden_policy_reviews`); err != nil {
		t.Fatal(err)
	}
	if err := importSnapshotTx(ctx, tx, snap); err != nil {
		t.Fatal(err)
	}
	snap.PolicyReviews = json.RawMessage(`[{"id":"new-review"}]`)
	if err := importSnapshotTx(ctx, tx, snap); err == nil || !strings.Contains(err.Error(), "migration 10") {
		t.Fatalf("new journal must not be dropped on a legacy schema: %v", err)
	}
}

func TestBackupProbeHistoryAndLegacyRestore(t *testing.T) {
	ctx := context.Background()
	src := seedBackupPanel(t)
	now := time.Now().UTC()
	if err := src.DB.UpsertDomainProbe(ctx, store.DomainProbe{Domain: "history.example", Status: "open", CheckedAt: now.UnixMilli()}); err != nil {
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
	events, _, err := dst.DB.DomainEvents(ctx, "history.example", "probe", 0, 0, now.Add(-time.Hour), now.Add(time.Hour), 25, 0)
	if err != nil || len(events) != 1 {
		t.Fatalf("history roundtrip %+v %v", events, err)
	}
	if err := dst.DB.UpsertDomainProbe(ctx, store.DomainProbe{Domain: "history.example", Status: "filtered"}); err != nil {
		t.Fatal(err)
	}
	snap.ProbeHistory = nil
	if err := dst.importSnapshot(ctx, snap); err != nil {
		t.Fatal(err)
	}
	events, _, err = dst.DB.DomainEvents(ctx, "history.example", "probe", 0, 0, now.Add(-time.Hour), now.Add(time.Hour), 25, 0)
	if err != nil || len(events) != 0 {
		t.Fatalf("legacy restore fabricated or retained history %+v %v", events, err)
	}
	tx, err := dst.DB.Pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err = tx.Exec(ctx, `ALTER TABLE domain_probe_history RENAME TO hidden_probe_history`); err != nil {
		t.Fatal(err)
	}
	if err = importSnapshotTx(ctx, tx, snap); err != nil {
		t.Fatalf("legacy schema restore: %v", err)
	}
	snap.ProbeHistory = json.RawMessage(`[{"id":1}]`)
	if err = importSnapshotTx(ctx, tx, snap); err == nil || !strings.Contains(err.Error(), "migration 11") {
		t.Fatalf("expected migration error: %v", err)
	}
}

func TestBackupAutomationRestoreFreezesOwnership(t *testing.T) {
	ctx := context.Background()
	src := seedBackupPanel(t)
	cfg, err := src.DB.AutomationConfig(ctx)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Default.Mode = "auto"
	if _, err = src.DB.SaveAutomationConfig(ctx, cfg, "admin:test"); err != nil {
		t.Fatal(err)
	}
	_, err = src.DB.Pool.Exec(ctx, `INSERT INTO automation_records(id,version,data,group_generation) VALUES('owned',1,'{"id":"owned","version":1,"state":"applied","owned":true}',42)`)
	if err != nil {
		t.Fatal(err)
	}
	snap, err := src.exportSnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	dst, _ := openTestPanel(t)
	if err = dst.importSnapshot(ctx, snap); err != nil {
		t.Fatal(err)
	}
	cfg, err = dst.DB.AutomationConfig(ctx)
	if err != nil || !cfg.Emergency {
		t.Fatalf("config not frozen: %+v %v", cfg, err)
	}
	var generation int64
	var owned bool
	err = dst.DB.Pool.QueryRow(ctx, `SELECT group_generation, (data->>'owned')::boolean FROM automation_records WHERE id='owned'`).Scan(&generation, &owned)
	if err != nil || generation != -1 || !owned {
		t.Fatalf("ownership restore: %d %v %v", generation, owned, err)
	}
}

func TestLegacyBackupClearsClientStatus(t *testing.T) {
	ctx := context.Background()
	p := seedBackupPanel(t)
	snap, err := p.exportSnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	snap.ClientStatus = nil
	if err := p.importSnapshot(ctx, snap); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := p.DB.Pool.QueryRow(ctx, `SELECT count(*) FROM client_status_stats`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("legacy restore client status count=%d error=%v", count, err)
	}
}

func TestRestoreBeforeAffinityAndClientStatusMigrations(t *testing.T) {
	ctx := context.Background()
	p := seedBackupPanel(t)
	snap, err := p.exportSnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := p.DB.Pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `ALTER TABLE client_status_stats RENAME TO hidden_client_status_stats; ALTER TABLE nodes DROP COLUMN preferred_edge_id, DROP COLUMN edge_overrides`); err != nil {
		t.Fatal(err)
	}
	if err := importSnapshotTx(ctx, tx, snap); err == nil || !strings.Contains(err.Error(), "migration 14") {
		t.Fatalf("expected migration 14 error, got %v", err)
	}
	snap.ClientStatus = nil
	snap.Nodes[0].PreferredEdgeID = 42
	if err := importSnapshotTx(ctx, tx, snap); err == nil || !strings.Contains(err.Error(), "migration 13") {
		t.Fatalf("expected migration 13 error, got %v", err)
	}
	snap.Nodes[0].PreferredEdgeID = 0
	snap.Nodes[0].EdgeOverrides = json.RawMessage(`{"a":1}`)
	if err := importSnapshotTx(ctx, tx, snap); err == nil || !strings.Contains(err.Error(), "migration 13") {
		t.Fatalf("expected overrides migration error, got %v", err)
	}
	snap.Nodes[0].EdgeOverrides = nil
	if err := importSnapshotTx(ctx, tx, snap); err != nil {
		t.Fatalf("legacy restore: %v", err)
	}
}
