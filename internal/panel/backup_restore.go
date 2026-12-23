package panel

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/migrate"
	"github.com/Sir-MmD/dns-ui/internal/pki"
	"github.com/Sir-MmD/dns-ui/internal/store"
	"github.com/jackc/pgx/v5/pgxpool"
)

// The journal is published by a single directory rename. It stays in place
// through database commit and both directory swaps, so startup can resume
// after any interrupted step without accepting traffic on a mixed generation.
type restoreJournal struct {
	Generation string
	Previous   string
	Files      map[string][32]byte
}

func validateCredentials(root string) error {
	if _, err := pki.LoadCA(filepath.Join(root, "pki")); err != nil {
		return fmt.Errorf("backup CA: %w", err)
	}
	crt, key := filepath.Join(root, "ssl", "fullchain.pem"), filepath.Join(root, "ssl", "privkey.pem")
	_, cErr := os.Stat(crt)
	_, kErr := os.Stat(key)
	if errors.Is(cErr, os.ErrNotExist) && errors.Is(kErr, os.ErrNotExist) {
		return nil
	}
	if _, err := tls.LoadX509KeyPair(crt, key); err != nil {
		return fmt.Errorf("backup TLS: %w", err)
	}
	return nil
}

func syncDirectory(path string) error {
	d, err := os.Open(path)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// Legacy snapshots omit the upstream fields. Use the migration 20 defaults
// for absent or null data, validating typed structure before commit.
func restoreDNSUpstreamConfigJSON(raw json.RawMessage) (string, error) {
	s := strings.TrimSpace(string(raw))
	if s == "" || s == "null" || s == `""` || s == "{}" {
		return "{}", nil
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal([]byte(s), &obj); err != nil || obj == nil {
		return "", fmt.Errorf("invalid dns_upstreams JSON object")
	}
	var cfg store.NodeDNSUpstreamsConfig
	if err := json.Unmarshal([]byte(s), &cfg); err != nil {
		return "", fmt.Errorf("invalid dns_upstreams structure: %w", err)
	}
	if !cfg.IsZero() {
		if _, err := store.ValidateNodeDNSUpstreams(cfg); err != nil {
			return "", fmt.Errorf("invalid dns_upstreams: %w", err)
		}
	}
	return s, nil
}

func restoreDNSUpstreamHealthJSON(raw json.RawMessage) (string, error) {
	s := strings.TrimSpace(string(raw))
	if s == "" || s == "null" || s == `""` || s == "{}" {
		return "{}", nil
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal([]byte(s), &obj); err != nil || obj == nil {
		return "", fmt.Errorf("invalid dns_upstreams_health JSON object")
	}
	var h store.NodeDNSUpstreamHealth
	if err := json.Unmarshal([]byte(s), &h); err != nil {
		return "", fmt.Errorf("invalid dns_upstreams_health structure: %w", err)
	}
	return s, nil
}

func restoreDNSUpstreamJSON(raw json.RawMessage) string {
	s := strings.TrimSpace(string(raw))
	if s == "" || s == "null" || s == `""` {
		return "{}"
	}
	return s
}

func readSnapshot(path string) (*backupSnapshot, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var snap backupSnapshot
	if err := json.Unmarshal(b, &snap); err != nil {
		return nil, fmt.Errorf("invalid backup snapshot: %w", err)
	}
	if snap.Version != 2 {
		return nil, fmt.Errorf("unsupported backup version %d", snap.Version)
	}
	for _, a := range snap.Admins {
		if (a.Role == "" || a.Role == "superadmin") && (a.Enabled == nil || *a.Enabled) && a.Username != "" && a.PassHash != "" {
			return &snap, nil
		}
	}
	return nil, errors.New("backup has no enabled superadmin")
}

func (p *Panel) stageRestore(tmp string, files map[string][32]byte) error {
	if _, ok := files["manifest.json"]; ok {
		data, err := os.ReadFile(filepath.Join(tmp, "manifest.json"))
		if err != nil {
			return err
		}
		delete(files, "manifest.json")
		var want map[string][32]byte
		if err := json.Unmarshal(data, &want); err != nil || !maps.Equal(files, want) {
			return errors.New("backup manifest does not match contents")
		}
	}
	if err := validateCredentials(tmp); err != nil {
		return err
	}
	if _, ok := files["backup.json"]; ok {
		if _, err := readSnapshot(filepath.Join(tmp, "backup.json")); err != nil {
			return err
		}
	} else {
		n, err := migrate.ValidateSQLite(filepath.Join(tmp, "dns-ui.db"))
		if err != nil {
			return err
		}
		if n == 0 {
			return errors.New("the backup has no admin account")
		}
	}
	j := restoreJournal{Generation: store.RandomString(24), Files: files}
	if err := p.DB.GetJSON("restore_generation", &j.Previous); err != nil {
		return err
	}
	data, err := json.Marshal(j)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(filepath.Join(tmp, "journal.json"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
		return err
	}
	// An archive with no TLS files must clear any previous managed TLS pair.
	if err := os.MkdirAll(filepath.Join(tmp, "ssl"), 0700); err != nil {
		return err
	}
	for _, d := range []string{"pki", "ssl", ""} {
		if err := syncDirectory(filepath.Join(tmp, d)); err != nil {
			return err
		}
	}
	if err := os.Rename(tmp, filepath.Join(p.Dir, "restore")); err != nil {
		return fmt.Errorf("publish restore (another may be pending): %w", err)
	}
	return syncDirectory(p.Dir)
}

// ApplyStagedRestore runs before normal database initialization, admin
// bootstrap, credential generation or starting any panel writers.
func ApplyStagedRestore(dir string) error {
	if _, err := os.Stat(filepath.Join(dir, "restore")); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	cfg, err := store.ConfigFromEnv(dir)
	if err != nil {
		return err
	}
	pc, err := pgxpool.ParseConfig(cfg.URL)
	if err != nil {
		return err
	}
	pc.ConnConfig.DefaultQueryExecMode = cfg.QueryExecMode()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	pool, err := pgxpool.NewWithConfig(ctx, pc)
	if err != nil {
		return err
	}
	defer pool.Close()
	return applyRestore(ctx, dir, pool)
}

func applyRestore(ctx context.Context, dir string, pool *pgxpool.Pool) error {
	stage := filepath.Join(dir, "restore")
	b, err := os.ReadFile(filepath.Join(stage, "journal.json"))
	if err != nil {
		return fmt.Errorf("cannot safely activate restore without journal: %w", err)
	}
	var j restoreJournal
	if err := json.Unmarshal(b, &j); err != nil || len(j.Generation) != 32 || strings.ContainsAny(j.Generation, "/\\") {
		return errors.New("invalid restore journal")
	}
	tx, err := pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(context.Background())
	var current string
	if err := tx.QueryRow(ctx, `SELECT COALESCE((SELECT value #>> '{}' FROM settings WHERE key='restore_generation'),'')`).Scan(&current); err != nil {
		return err
	}
	if current != j.Generation {
		if current != j.Previous {
			return errors.New("restore destination generation changed")
		}
		if err := verifyRestoredFiles(stage, j.Files, false); err != nil {
			return err
		}
		if _, ok := j.Files["backup.json"]; ok {
			snap, err := readSnapshot(filepath.Join(stage, "backup.json"))
			if err != nil {
				return err
			}
			if err := importSnapshotTx(ctx, tx, snap); err != nil {
				return err
			}
		} else {
			if _, err := migrate.ImportSQLiteTx(ctx, filepath.Join(stage, "dns-ui.db"), tx, migrate.Options{TruncateFirst: true, IncludeLogs: true}); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `INSERT INTO settings (key,value) VALUES ('restore_generation',to_jsonb($1::text)) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, j.Generation); err != nil {
			return err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	return finishRestore(dir, j)
}

func verifyRestoredFiles(root string, files map[string][32]byte, credentialsOnly bool) error {
	if err := validateCredentials(root); err != nil {
		return err
	}
	for name, want := range files {
		if !filepath.IsLocal(name) {
			return errors.New("invalid restore file path")
		}
		if credentialsOnly && !strings.HasPrefix(name, "pki/") && !strings.HasPrefix(name, "ssl/") {
			continue
		}
		f, err := os.Open(filepath.Join(root, name))
		if err != nil {
			return err
		}
		h := sha256.New()
		_, err = io.Copy(h, f)
		if err = errors.Join(err, f.Close()); err != nil {
			return err
		}
		if [32]byte(h.Sum(nil)) != want {
			return fmt.Errorf("restore file changed: %s", name)
		}
	}
	return nil
}

func finishRestore(dir string, j restoreJournal) error {
	stage := filepath.Join(dir, "restore")
	for _, d := range []string{"pki", "ssl"} {
		src, dst := filepath.Join(stage, d), filepath.Join(dir, d)
		if _, err := os.Stat(src); errors.Is(err, os.ErrNotExist) {
			continue
		} else if err != nil {
			return err
		}
		if err := os.Rename(dst, filepath.Join(stage, "previous-"+d)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err := errors.Join(syncDirectory(dir), syncDirectory(stage)); err != nil {
			return err
		}
		if err := os.Rename(src, dst); err != nil {
			return err
		}
		if err := errors.Join(syncDirectory(dir), syncDirectory(stage)); err != nil {
			return err
		}
	}
	if err := verifyRestoredFiles(dir, j.Files, true); err != nil {
		return err
	}
	// Keep the previous credentials for recovery, not an extra unencrypted
	// copy of the imported database. A retry after unlink uses the DB marker.
	for _, name := range []string{"backup.json", "dns-ui.db", "dns-ui.db-wal", "dns-ui.db-shm"} {
		if err := os.Remove(filepath.Join(stage, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	if err := os.Rename(stage, filepath.Join(dir, ".restore-previous-"+j.Generation)); err != nil {
		return err
	}
	return syncDirectory(dir)
}
