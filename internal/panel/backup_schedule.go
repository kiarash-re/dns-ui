package panel

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/probe"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

const (
	backupArchivePrefix = "dns-ui-backup-"
	backupArchiveSuffix = ".tar.zst.enc"

	maxS3ListPages     = 50
	maxS3XMLBytes      = 2 << 20 // 2 MiB bounded XML response read
	maxS3ErrorBytes    = 4 << 10 // 4 KiB bounded error body read
	s3DefaultRegion    = "us-east-1"
	s3EmptyPayloadHash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
)

var backupArchiveNameRe = regexp.MustCompile(`^dns-ui-backup-[0-9]{8}-[0-9]{4}(?:[0-9]{2})?\.tar\.zst\.enc$`)

// BackupDestinationResult summarizes one off-site destination upload or connectivity check.
type BackupDestinationResult struct {
	OK          bool     `json:"ok"`
	Error       string   `json:"error,omitempty"`
	Pruned      int      `json:"pruned,omitempty"`
	DeletedKeys []string `json:"deleted_keys,omitempty"`
}

// BackupRunResult is returned by POST /api/v1/backup/schedule/run and RunBackupScheduleNow.
type BackupRunResult struct {
	OK           bool                               `json:"ok"`
	Status       string                             `json:"status"`
	ArchiveName  string                             `json:"archive_name,omitempty"`
	SizeBytes    int64                              `json:"size_bytes,omitempty"`
	Destinations map[string]BackupDestinationResult `json:"destinations,omitempty"`
	Error        string                             `json:"error,omitempty"`
}

// BackupTestResult is returned by POST /api/v1/backup/schedule/test.
type BackupTestResult struct {
	OK           bool                               `json:"ok"`
	Destinations map[string]BackupDestinationResult `json:"destinations,omitempty"`
	Error        string                             `json:"error,omitempty"`
}

type backupScheduleRuntime struct {
	runMu         sync.Mutex
	cfgMu         sync.Mutex
	allowLoopback bool
	now           func() time.Time
}

var backupScheduleStates sync.Map // *Panel -> *backupScheduleRuntime

func backupScheduleStateFor(p *Panel) *backupScheduleRuntime {
	if v, ok := backupScheduleStates.Load(p); ok {
		return v.(*backupScheduleRuntime)
	}
	rt := &backupScheduleRuntime{}
	actual, _ := backupScheduleStates.LoadOrStore(p, rt)
	return actual.(*backupScheduleRuntime)
}

func (rt *backupScheduleRuntime) currentTime() time.Time {
	if rt != nil && rt.now != nil {
		return rt.now()
	}
	return time.Now()
}

// backupScheduleRoutes exposes superadmin-only REST routes for scheduled encrypted off-site backups.
func (w *webServer) backupScheduleRoutes() []route {
	return []route{
		{
			Method: "GET", Path: "/backup/schedule", Group: "Backup", Title: "Get scheduled off-site backup settings", Auth: "admin",
			Desc:    "Superadmin only. Returns scheduled off-site backup configuration and last-run status with all secrets redacted.",
			Returns: `{"enabled":false,"cadence":"daily","retention":7,"has_passphrase":false,"s3":{"enabled":false,"has_access_key":false,"has_secret_key":false},"telegram":{"enabled":false,"chat_id":""}}`,
			h:       w.getBackupSchedule,
		},
		{
			Method: "PUT", Path: "/backup/schedule", Group: "Backup", Title: "Update scheduled off-site backup settings", Auth: "admin",
			Desc:    "Superadmin only. Empty passphrase, access_key, or secret_key preserves existing stored secrets; non-empty replaces them.",
			Body:    `{"enabled":true,"cadence":"daily","retention":7,"passphrase":"strong-passphrase","s3":{"enabled":true,"endpoint":"https://s3.example.com","region":"us-east-1","bucket":"dns-ui-backups","prefix":"prod/","path_style":true,"access_key":"AKIA...","secret_key":"..."},"telegram":{"enabled":false,"chat_id":""}}`,
			Returns: `{"enabled":true,"cadence":"daily","retention":7,"has_passphrase":true,"s3":{"enabled":true,"has_access_key":true,"has_secret_key":true},"telegram":{"enabled":false,"chat_id":""}}`,
			h:       w.putBackupSchedule,
		},
		{
			Method: "POST", Path: "/backup/schedule/run", Group: "Backup", Title: "Run an encrypted off-site backup now", Auth: "admin",
			Desc:    "Superadmin only. Builds a DNSUIENC1-encrypted archive and uploads it to all enabled off-site destinations, pruning old S3 backups per retention.",
			Returns: `{"ok":true,"status":"ok","archive_name":"dns-ui-backup-20260105-010000.tar.zst.enc","size_bytes":12345,"destinations":{"s3":{"ok":true,"pruned":0}}}`,
			h:       w.runBackupSchedule,
		},
		{
			Method: "POST", Path: "/backup/schedule/test", Group: "Backup", Title: "Test off-site backup destinations", Auth: "admin",
			Desc:    "Superadmin only. Verifies configured S3 (signed ListObjectsV2) and/or Telegram destinations without uploading a full backup.",
			Returns: `{"ok":true,"destinations":{"s3":{"ok":true}}}`,
			h:       w.testBackupSchedule,
		},
	}
}

type backupSchedulePutInput struct {
	Enabled    bool                        `json:"enabled"`
	Cadence    string                      `json:"cadence"`
	Retention  int                         `json:"retention"`
	Passphrase string                      `json:"passphrase"`
	S3         config.BackupS3Config       `json:"s3"`
	Telegram   config.BackupTelegramConfig `json:"telegram"`
}

func mergeBackupScheduleUpdate(old config.BackupSchedule, in backupSchedulePutInput) config.BackupSchedule {
	next := config.BackupSchedule{
		Enabled:    in.Enabled,
		Cadence:    strings.TrimSpace(in.Cadence),
		Retention:  in.Retention,
		Passphrase: preserveBackupSecret(in.Passphrase, old.Passphrase),
		S3: config.BackupS3Config{
			Enabled:   in.S3.Enabled,
			Endpoint:  strings.TrimSpace(in.S3.Endpoint),
			Region:    strings.TrimSpace(in.S3.Region),
			Bucket:    strings.TrimSpace(in.S3.Bucket),
			Prefix:    strings.TrimSpace(in.S3.Prefix),
			PathStyle: in.S3.PathStyle,
			AccessKey: preserveBackupSecret(in.S3.AccessKey, old.S3.AccessKey),
			SecretKey: preserveBackupSecret(in.S3.SecretKey, old.S3.SecretKey),
		},
		Telegram: config.BackupTelegramConfig{
			Enabled: in.Telegram.Enabled,
			ChatID:  strings.TrimSpace(in.Telegram.ChatID),
		},
		LastRunAt:       old.LastRunAt,
		LastStatus:      old.LastStatus,
		LastError:       old.LastError,
		LastSizeBytes:   old.LastSizeBytes,
		LastArchiveName: old.LastArchiveName,
	}
	return next
}

func preserveBackupSecret(in, old string) string {
	if in == "" || in == secretMask {
		return old
	}
	return in
}

func (w *webServer) getBackupSchedule(rw http.ResponseWriter, r *http.Request) {
	cfg, err := config.ReadBackupSchedule(w.p.DB)
	if err != nil {
		writeErr(rw, http.StatusInternalServerError, "could not read backup schedule settings")
		return
	}
	writeJSON(rw, cfg.Public())
}

func (w *webServer) putBackupSchedule(rw http.ResponseWriter, r *http.Request) {
	var in backupSchedulePutInput
	if err := readJSON(r, &in); err != nil {
		writeErr(rw, http.StatusBadRequest, err.Error())
		return
	}
	rt := backupScheduleStateFor(w.p)
	var validationErr error
	next, err := w.p.updateBackupScheduleLocked(func(old config.BackupSchedule) (config.BackupSchedule, error) {
		candidate := mergeBackupScheduleUpdate(old, in)
		if verr := candidate.ValidateWithOptions(rt.allowLoopback); verr != nil {
			validationErr = errors.New(redactBackupSecrets(verr.Error(), candidate.Passphrase, candidate.S3.AccessKey, candidate.S3.SecretKey))
			return config.BackupSchedule{}, validationErr
		}
		return candidate, nil
	})
	if validationErr != nil {
		writeErr(rw, http.StatusBadRequest, validationErr.Error())
		return
	}
	if err != nil {
		if errors.Is(err, errBackupScheduleRead) {
			writeErr(rw, http.StatusInternalServerError, "could not read backup schedule settings")
			return
		}
		writeErr(rw, http.StatusInternalServerError, "could not save backup schedule settings")
		return
	}
	details := fmt.Sprintf("enabled=%t cadence=%s retention=%d s3=%t telegram=%t",
		next.Enabled, next.Cadence, next.Retention, next.S3.Enabled, next.Telegram.Enabled)
	w.audit(r, "change", "Backup schedule updated", details, "saved")
	writeJSON(rw, next.Public())
}

func (w *webServer) runBackupSchedule(rw http.ResponseWriter, r *http.Request) {
	res := w.p.RunBackupScheduleNow(r.Context(), false)
	if !res.OK {
		code := http.StatusBadGateway
		lower := strings.ToLower(res.Error)
		switch {
		case strings.Contains(lower, "already in progress"):
			code = http.StatusConflict
		case strings.Contains(lower, "passphrase") || strings.Contains(lower, "destination") || strings.Contains(lower, "invalid"):
			code = http.StatusBadRequest
		}
		rw.Header().Set("Content-Type", "application/json")
		rw.Header().Set("Cache-Control", "no-store")
		rw.WriteHeader(code)
		_ = json.NewEncoder(rw).Encode(res)
		return
	}
	writeJSON(rw, res)
}

func (w *webServer) testBackupSchedule(rw http.ResponseWriter, r *http.Request) {
	cfg, err := config.ReadBackupSchedule(w.p.DB)
	if err != nil {
		writeErr(rw, http.StatusInternalServerError, "could not read backup schedule settings")
		return
	}
	// Optionally accept candidate config in body to test before saving.
	if r.Body != nil {
		raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if err != nil {
			writeErr(rw, http.StatusBadRequest, "bad request")
			return
		}
		trimmed := bytes.TrimSpace(raw)
		if len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("{}")) {
			var in backupSchedulePutInput
			if err := json.Unmarshal(trimmed, &in); err != nil {
				writeErr(rw, http.StatusBadRequest, "bad request: "+err.Error())
				return
			}
			cfg = mergeBackupScheduleUpdate(cfg, in)
		}
	}

	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	res := w.p.TestBackupSchedule(ctx, cfg)
	if !res.OK {
		code := http.StatusBadGateway
		if len(res.Destinations) == 0 {
			code = http.StatusBadRequest
		}
		rw.Header().Set("Content-Type", "application/json")
		rw.Header().Set("Cache-Control", "no-store")
		rw.WriteHeader(code)
		_ = json.NewEncoder(rw).Encode(res)
		return
	}
	w.audit(r, "backup", "Backup destinations tested", fmt.Sprintf("s3=%t telegram=%t", cfg.S3.Enabled, cfg.Telegram.Enabled), "ok")
	writeJSON(rw, res)
}

// ---- Scheduler ----

// startBackupScheduler runs a lightweight hourly loop that checks whether a scheduled
// encrypted off-site backup is due based on LastRunAt and Cadence (24h daily, 7d weekly).
func (p *Panel) startBackupScheduler(ctx context.Context) {
	ticker := time.NewTicker(time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			p.checkScheduledBackup(ctx)
		}
	}
}

func backupCadenceInterval(cadence string) time.Duration {
	if cadence == config.BackupCadenceWeekly {
		return 7 * 24 * time.Hour
	}
	return 24 * time.Hour
}

func isBackupDue(cfg config.BackupSchedule, now time.Time) bool {
	if !cfg.Enabled {
		return false
	}
	if cfg.LastRunAt <= 0 {
		return true
	}
	return now.Sub(time.Unix(cfg.LastRunAt, 0)) >= backupCadenceInterval(cfg.Cadence)
}

func (p *Panel) checkScheduledBackup(ctx context.Context) {
	if ctx.Err() != nil {
		return
	}
	cfg, err := config.ReadBackupSchedule(p.DB)
	if err != nil {
		if p.Log != nil {
			p.Log.Warn("read backup schedule failed", "comp", "backup", "err", err)
		}
		return
	}
	now := backupScheduleStateFor(p).currentTime()
	if !isBackupDue(cfg, now) {
		return
	}
	res := p.RunBackupScheduleNow(ctx, true)
	if !res.OK && p.Log != nil {
		p.Log.Warn("scheduled encrypted backup failed", "comp", "backup", "err", res.Error)
	}
}

// ---- Execution & Testing Pipeline ----

func backupScheduleArchiveName(now time.Time) string {
	return backupArchivePrefix + now.UTC().Format("20060102-150405") + backupArchiveSuffix
}

func (p *Panel) backupSecrets(cfg config.BackupSchedule) []string {
	var tgToken string
	if p != nil && p.DB != nil {
		tgToken = config.LoadTelegram(p.DB).Token
	}
	return []string{cfg.Passphrase, cfg.S3.AccessKey, cfg.S3.SecretKey, tgToken}
}

func redactBackupSecrets(msg string, secrets ...string) string {
	if msg == "" {
		return ""
	}
	filtered := make([]string, 0, len(secrets))
	for _, s := range secrets {
		if s != "" {
			filtered = append(filtered, s)
		}
	}
	// Replace longest secrets first so partial overlaps cannot leak suffixes.
	sort.Slice(filtered, func(i, j int) bool { return len(filtered[i]) > len(filtered[j]) })
	out := msg
	for _, s := range filtered {
		out = strings.ReplaceAll(out, s, "[REDACTED]")
		if esc := url.QueryEscape(s); esc != s && esc != "" {
			out = strings.ReplaceAll(out, esc, "[REDACTED]")
		}
		if esc := url.PathEscape(s); esc != s && esc != "" {
			out = strings.ReplaceAll(out, esc, "[REDACTED]")
		}
	}
	return out
}

// TestBackupSchedule verifies configured off-site destinations without uploading a full backup.
func (p *Panel) TestBackupSchedule(ctx context.Context, cfg config.BackupSchedule) BackupTestResult {
	rt := backupScheduleStateFor(p)
	secrets := p.backupSecrets(cfg)

	if !cfg.S3.Enabled && !cfg.Telegram.Enabled {
		return BackupTestResult{OK: false, Error: "enable at least one off-site backup destination (S3 or Telegram)"}
	}
	dests := map[string]BackupDestinationResult{}
	var errs []string
	allOK := true

	if cfg.S3.Enabled {
		if err := validateS3ConfigOnly(cfg.S3, rt.allowLoopback); err != nil {
			msg := redactBackupSecrets(err.Error(), secrets...)
			dests["s3"] = BackupDestinationResult{OK: false, Error: msg}
			errs = append(errs, "s3: "+msg)
			allOK = false
		} else {
			client := s3HTTPClient(rt.allowLoopback)
			prefix := config.NormalizeS3Prefix(cfg.S3.Prefix) + backupArchivePrefix
			if _, err := s3ListBackupKeys(ctx, client, cfg.S3, rt.allowLoopback, rt.currentTime(), prefix, 1); err != nil {
				msg := redactBackupSecrets(err.Error(), secrets...)
				dests["s3"] = BackupDestinationResult{OK: false, Error: msg}
				errs = append(errs, "s3: "+msg)
				allOK = false
			} else {
				dests["s3"] = BackupDestinationResult{OK: true}
			}
		}
	}

	if cfg.Telegram.Enabled {
		if err := p.testBackupTelegram(ctx, cfg); err != nil {
			msg := redactBackupSecrets(err.Error(), secrets...)
			dests["telegram"] = BackupDestinationResult{OK: false, Error: msg}
			errs = append(errs, "telegram: "+msg)
			allOK = false
		} else {
			dests["telegram"] = BackupDestinationResult{OK: true}
		}
	}

	return BackupTestResult{
		OK:           allOK,
		Destinations: dests,
		Error:        strings.Join(errs, "; "),
	}
}

func validateS3ConfigOnly(s3cfg config.BackupS3Config, allowLoopback bool) error {
	probeCfg := config.DefaultBackupSchedule()
	probeCfg.Enabled = true
	probeCfg.Passphrase = "validation-placeholder"
	probeCfg.S3 = s3cfg
	probeCfg.S3.Enabled = true
	return probeCfg.ValidateWithOptions(allowLoopback)
}

// RunBackupScheduleNow executes an encrypted off-site backup immediately with single-flight protection.
func (p *Panel) RunBackupScheduleNow(ctx context.Context, scheduled bool) BackupRunResult {
	rt := backupScheduleStateFor(p)
	if !rt.runMu.TryLock() {
		return BackupRunResult{OK: false, Status: "error", Error: "backup already in progress"}
	}
	defer rt.runMu.Unlock()

	cfg, err := config.ReadBackupSchedule(p.DB)
	if err != nil {
		return BackupRunResult{OK: false, Status: "error", Error: "could not read backup schedule settings"}
	}
	secrets := p.backupSecrets(cfg)

	// Off-site backups MUST always be DNSUIENC1-encrypted and target at least one destination.
	valCfg := cfg
	valCfg.Enabled = true
	if err := valCfg.ValidateWithOptions(rt.allowLoopback); err != nil {
		msg := redactBackupSecrets(err.Error(), secrets...)
		return BackupRunResult{OK: false, Status: "error", Error: msg}
	}

	now := rt.currentTime()
	archiveName := backupScheduleArchiveName(now)
	var buf bytes.Buffer
	if err := p.WriteBackup(&buf, cfg.Passphrase); err != nil {
		msg := redactBackupSecrets("build encrypted backup: "+err.Error(), secrets...)
		p.persistBackupScheduleRunStatus(now, "error", msg, 0, archiveName)
		p.auditBackupRun(scheduled, archiveName, 0, false, msg)
		if scheduled {
			p.sendBackupFailureAlert(ctx, cfg, msg)
		}
		return BackupRunResult{OK: false, Status: "error", ArchiveName: archiveName, Error: msg}
	}
	archive := buf.Bytes()
	if !bytes.HasPrefix(archive, []byte(encMagic)) {
		msg := "refusing to upload unencrypted backup archive"
		p.persistBackupScheduleRunStatus(now, "error", msg, int64(len(archive)), archiveName)
		p.auditBackupRun(scheduled, archiveName, int64(len(archive)), false, msg)
		if scheduled {
			p.sendBackupFailureAlert(ctx, cfg, msg)
		}
		return BackupRunResult{OK: false, Status: "error", ArchiveName: archiveName, SizeBytes: int64(len(archive)), Error: msg}
	}

	dests := map[string]BackupDestinationResult{}
	var errs []string
	allOK := true

	if cfg.S3.Enabled {
		deleted, err := uploadAndPruneBackupS3(ctx, cfg.S3, cfg.Retention, archiveName, archive, rt.allowLoopback, now, secrets)
		if err != nil {
			msg := redactBackupSecrets(err.Error(), secrets...)
			dests["s3"] = BackupDestinationResult{OK: false, Error: msg}
			errs = append(errs, "s3: "+msg)
			allOK = false
		} else {
			dests["s3"] = BackupDestinationResult{OK: true, Pruned: len(deleted), DeletedKeys: deleted}
		}
	}

	if cfg.Telegram.Enabled {
		if err := p.uploadBackupTelegram(ctx, cfg, archiveName, archive); err != nil {
			msg := redactBackupSecrets(err.Error(), secrets...)
			dests["telegram"] = BackupDestinationResult{OK: false, Error: msg}
			errs = append(errs, "telegram: "+msg)
			allOK = false
		} else {
			dests["telegram"] = BackupDestinationResult{OK: true}
		}
	}

	status := "ok"
	errSummary := ""
	if !allOK {
		status = "error"
		errSummary = redactBackupSecrets(strings.Join(errs, "; "), secrets...)
	}

	sizeBytes := int64(len(archive))
	p.persistBackupScheduleRunStatus(now, status, errSummary, sizeBytes, archiveName)
	p.auditBackupRun(scheduled, archiveName, sizeBytes, allOK, errSummary)
	if !allOK && scheduled {
		p.sendBackupFailureAlert(ctx, cfg, errSummary)
	}

	return BackupRunResult{
		OK:           allOK,
		Status:       status,
		ArchiveName:  archiveName,
		SizeBytes:    sizeBytes,
		Destinations: dests,
		Error:        errSummary,
	}
}

var errBackupScheduleRead = errors.New("read backup schedule failed")

func (rt *backupScheduleRuntime) updateBackupSchedule(
	read func() (config.BackupSchedule, error),
	write func(config.BackupSchedule) error,
	fn func(cur config.BackupSchedule) (config.BackupSchedule, error),
) (config.BackupSchedule, error) {
	rt.cfgMu.Lock()
	defer rt.cfgMu.Unlock()
	cur, err := read()
	if err != nil {
		return config.BackupSchedule{}, fmt.Errorf("%w: %v", errBackupScheduleRead, err)
	}
	next, err := fn(cur)
	if err != nil {
		return config.BackupSchedule{}, err
	}
	if err := write(next); err != nil {
		return config.BackupSchedule{}, err
	}
	return next, nil
}

func (p *Panel) updateBackupScheduleLocked(fn func(cur config.BackupSchedule) (config.BackupSchedule, error)) (config.BackupSchedule, error) {
	return backupScheduleStateFor(p).updateBackupSchedule(
		func() (config.BackupSchedule, error) { return config.ReadBackupSchedule(p.DB) },
		func(next config.BackupSchedule) error { return p.DB.PutJSON(config.KeyBackupSchedule, next) },
		fn,
	)
}

func applyBackupScheduleRunStatus(cur config.BackupSchedule, now time.Time, status, errMsg string, sizeBytes int64, archiveName string) config.BackupSchedule {
	cur.LastRunAt = now.UTC().Unix()
	cur.LastStatus = status
	cur.LastError = errMsg
	cur.LastSizeBytes = sizeBytes
	cur.LastArchiveName = archiveName
	return cur
}

func (p *Panel) persistBackupScheduleRunStatus(now time.Time, status, errMsg string, sizeBytes int64, archiveName string) {
	_, _ = p.updateBackupScheduleLocked(func(latest config.BackupSchedule) (config.BackupSchedule, error) {
		return applyBackupScheduleRunStatus(latest, now, status, errMsg, sizeBytes, archiveName), nil
	})
}

func (p *Panel) auditBackupRun(scheduled bool, archiveName string, sizeBytes int64, ok bool, errMsg string) {
	trigger := "manual"
	if scheduled {
		trigger = "scheduled"
	}
	result := "ok"
	details := fmt.Sprintf("%s encrypted backup %s (%s)", trigger, archiveName, humanBytes(sizeBytes))
	if !ok {
		result = "failed"
		details = fmt.Sprintf("%s encrypted backup failed: %s", trigger, errMsg)
	}
	p.DB.Audit(store.AuditEntry{
		Kind:    "backup",
		Event:   "Off-site backup",
		Details: details,
		Result:  result,
	})
}

// ---- Telegram Upload, Test & Failure Alert ----

func (p *Panel) resolveBackupTelegram(cfg config.BackupSchedule) (config.Telegram, error) {
	tg := config.LoadTelegram(p.DB)
	chatID := strings.TrimSpace(cfg.Telegram.ChatID)
	if chatID == "" {
		chatID = strings.TrimSpace(tg.ChatID)
	}
	if strings.TrimSpace(tg.Token) == "" || chatID == "" {
		return config.Telegram{}, errors.New("Telegram bot token and chat ID must be configured")
	}
	tg.ChatID = chatID
	return tg, nil
}

func (p *Panel) uploadBackupTelegram(ctx context.Context, cfg config.BackupSchedule, archiveName string, archive []byte) error {
	secrets := p.backupSecrets(cfg)
	if int64(len(archive)) > tgPart {
		return fmt.Errorf("encrypted backup archive (%s) exceeds Telegram 49 MiB upload limit (%d bytes)", humanBytes(int64(len(archive))), tgPart)
	}
	tg, err := p.resolveBackupTelegram(cfg)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(archive)
	caption := fmt.Sprintf("DNS-UI encrypted backup %s (%s, SHA-256 %s)", archiveName, humanBytes(int64(len(archive))), hex.EncodeToString(sum[:8]))
	if err := p.tgDocument(ctx, tg, archiveName, bytes.NewReader(archive), caption); err != nil {
		return errors.New(redactBackupSecrets(err.Error(), secrets...))
	}
	return nil
}

func (p *Panel) testBackupTelegram(ctx context.Context, cfg config.BackupSchedule) error {
	secrets := p.backupSecrets(cfg)
	tg, err := p.resolveBackupTelegram(cfg)
	if err != nil {
		return err
	}
	payload, _ := json.Marshal(map[string]any{"chat_id": tg.ChatID})
	if err := p.tgCall(ctx, tg, "getChat", bytes.NewReader(payload), "application/json"); err != nil {
		return errors.New(redactBackupSecrets(err.Error(), secrets...))
	}
	return nil
}

func (p *Panel) sendBackupFailureAlert(ctx context.Context, cfg config.BackupSchedule, redactedErr string) {
	tg := config.LoadTelegram(p.DB)
	chatID := strings.TrimSpace(cfg.Telegram.ChatID)
	if chatID == "" {
		chatID = strings.TrimSpace(tg.ChatID)
	}
	if strings.TrimSpace(tg.Token) == "" || chatID == "" || (!tg.Enabled && !cfg.Telegram.Enabled) {
		return
	}
	tg.ChatID = chatID
	alertCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	msg := "DNS-UI: Scheduled encrypted backup failed: " + redactBackupSecrets(redactedErr, p.backupSecrets(cfg)...)
	if err := p.tgSend(alertCtx, tg, msg); err != nil && p.Log != nil {
		p.Log.Warn("backup failure Telegram alert failed", "comp", "backup", "err", redactBackupSecrets(err.Error(), p.backupSecrets(cfg)...))
	}
}

// ---- Pure Go Stdlib S3 SigV4 Client & Retention Pruning ----

func s3HTTPClient(allowLoopback bool) *http.Client {
	transport := &http.Transport{
		DialContext:            probe.PublicDialContext(allowLoopback),
		TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:    15 * time.Second,
		ResponseHeaderTimeout:  30 * time.Second,
		DisableKeepAlives:      true,
		MaxResponseHeaderBytes: 32 << 10,
	}
	return &http.Client{
		Timeout:   10 * time.Minute,
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func uploadAndPruneBackupS3(
	ctx context.Context,
	s3cfg config.BackupS3Config,
	retention int,
	archiveName string,
	archive []byte,
	allowLoopback bool,
	now time.Time,
	secrets []string,
) ([]string, error) {
	client := s3HTTPClient(allowLoopback)
	prefix := config.NormalizeS3Prefix(s3cfg.Prefix)
	uploadedKey := prefix + archiveName

	if err := s3PutObject(ctx, client, s3cfg, allowLoopback, now, uploadedKey, archive); err != nil {
		return nil, errors.New(redactBackupSecrets(err.Error(), secrets...))
	}

	listPrefix := prefix + backupArchivePrefix
	keys, err := s3ListBackupKeys(ctx, client, s3cfg, allowLoopback, now, listPrefix, 0)
	if err != nil {
		return nil, errors.New(redactBackupSecrets("retention list failed: "+err.Error(), secrets...))
	}

	toDelete := selectS3KeysToPrune(prefix, keys, uploadedKey, retention)
	if len(toDelete) == 0 {
		return nil, nil
	}

	deleted := make([]string, 0, len(toDelete))
	for _, oldKey := range toDelete {
		if err := s3DeleteObject(ctx, client, s3cfg, allowLoopback, now, oldKey); err != nil {
			return deleted, errors.New(redactBackupSecrets(fmt.Sprintf("retention delete %s: %v", oldKey, err), secrets...))
		}
		deleted = append(deleted, oldKey)
	}
	return deleted, nil
}

func isPrunableBackupKey(prefix, key string) bool {
	if !strings.HasPrefix(key, prefix) {
		return false
	}
	base := strings.TrimPrefix(key, prefix)
	if base == "" || base == "." || base == ".." || strings.ContainsAny(base, "/\\") || strings.Contains(base, "..") {
		return false
	}
	for _, seg := range strings.Split(key, "/") {
		if seg == "." || seg == ".." {
			return false
		}
	}
	return backupArchiveNameRe.MatchString(base)
}

func selectS3KeysToPrune(prefix string, keys []string, uploadedKey string, retention int) []string {
	matched := make([]string, 0, len(keys))
	seen := make(map[string]bool, len(keys))
	for _, k := range keys {
		if isPrunableBackupKey(prefix, k) && !seen[k] {
			seen[k] = true
			matched = append(matched, k)
		}
	}
	slices.Sort(matched)

	if retention < config.BackupRetentionMin {
		retention = config.BackupRetentionDefault
	}
	if len(matched) <= retention {
		return nil
	}

	excess := matched[:len(matched)-retention]
	toDelete := make([]string, 0, len(excess))
	for _, oldKey := range excess {
		if oldKey == uploadedKey {
			continue
		}
		toDelete = append(toDelete, oldKey)
	}
	if len(toDelete) == 0 {
		return nil
	}
	return toDelete
}

func s3PutObject(ctx context.Context, client *http.Client, s3cfg config.BackupS3Config, allowLoopback bool, now time.Time, key string, data []byte) error {
	target, err := s3ObjectURL(s3cfg, allowLoopback, key, nil)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(data)
	payloadHash := hex.EncodeToString(sum[:])

	req, err := http.NewRequestWithContext(ctx, http.MethodPut, target.String(), bytes.NewReader(data))
	if err != nil {
		return err
	}
	req.URL = target
	req.ContentLength = int64(len(data))
	req.Header.Set("Content-Type", "application/octet-stream")
	signS3Request(req, payloadHash, s3cfg.AccessKey, s3cfg.SecretKey, s3Region(s3cfg.Region), now)

	resp, err := client.Do(req)
	if err != nil {
		return s3TransportErr("PUT", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return s3HTTPStatusErr("PUT", resp)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxS3ErrorBytes))
	return nil
}

type s3ListBucketResult struct {
	Contents              []struct{ Key string `xml:"Key"` } `xml:"Contents"`
	IsTruncated           bool   `xml:"IsTruncated"`
	NextContinuationToken string `xml:"NextContinuationToken"`
}

func s3ListBackupKeys(ctx context.Context, client *http.Client, s3cfg config.BackupS3Config, allowLoopback bool, now time.Time, prefix string, maxKeys int) ([]string, error) {
	var all []string
	token := ""
	for page := 0; page < maxS3ListPages; page++ {
		q := url.Values{}
		q.Set("list-type", "2")
		if prefix != "" {
			q.Set("prefix", prefix)
		}
		if maxKeys > 0 {
			q.Set("max-keys", strconv.Itoa(maxKeys))
		}
		if token != "" {
			q.Set("continuation-token", token)
		}
		target, err := s3ObjectURL(s3cfg, allowLoopback, "", q)
		if err != nil {
			return nil, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
		if err != nil {
			return nil, err
		}
		req.URL = target
		signS3Request(req, s3EmptyPayloadHash, s3cfg.AccessKey, s3cfg.SecretKey, s3Region(s3cfg.Region), now)

		resp, err := client.Do(req)
		if err != nil {
			return nil, s3TransportErr("ListObjectsV2", err)
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			statusErr := s3HTTPStatusErr("ListObjectsV2", resp)
			resp.Body.Close()
			return nil, statusErr
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxS3XMLBytes+1))
		resp.Body.Close()
		if readErr != nil {
			return nil, errors.New("S3 ListObjectsV2 failed: response read error")
		}
		if len(body) > maxS3XMLBytes {
			return nil, errors.New("S3 ListObjectsV2 response exceeded maximum allowed size")
		}
		var parsed s3ListBucketResult
		if err := xml.Unmarshal(body, &parsed); err != nil {
			return nil, errors.New("S3 ListObjectsV2 failed: invalid XML response")
		}
		for _, item := range parsed.Contents {
			if item.Key != "" {
				all = append(all, item.Key)
			}
		}
		if maxKeys > 0 || !parsed.IsTruncated {
			return all, nil
		}
		if parsed.NextContinuationToken == "" || parsed.NextContinuationToken == token {
			return nil, errors.New("S3 ListObjectsV2 listing truncated: missing or repeating continuation token")
		}
		token = parsed.NextContinuationToken
	}
	return nil, errors.New("S3 ListObjectsV2 listing truncated: pagination limit exceeded")
}

func s3DeleteObject(ctx context.Context, client *http.Client, s3cfg config.BackupS3Config, allowLoopback bool, now time.Time, key string) error {
	target, err := s3ObjectURL(s3cfg, allowLoopback, key, nil)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, target.String(), nil)
	if err != nil {
		return err
	}
	req.URL = target
	signS3Request(req, s3EmptyPayloadHash, s3cfg.AccessKey, s3cfg.SecretKey, s3Region(s3cfg.Region), now)

	resp, err := client.Do(req)
	if err != nil {
		return s3TransportErr("DELETE", err)
	}
	defer resp.Body.Close()
	if (resp.StatusCode < 200 || resp.StatusCode >= 300) && resp.StatusCode != http.StatusNotFound {
		return s3HTTPStatusErr("DELETE", resp)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxS3ErrorBytes))
	return nil
}

func s3Region(region string) string {
	r := strings.TrimSpace(region)
	if r == "" {
		return s3DefaultRegion
	}
	return r
}

func s3ObjectURL(s3cfg config.BackupS3Config, allowLoopback bool, key string, query url.Values) (*url.URL, error) {
	base, err := config.ValidateS3Endpoint(s3cfg.Endpoint, allowLoopback)
	if err != nil {
		return nil, err
	}
	if err := config.ValidateS3Bucket(s3cfg.Bucket); err != nil {
		return nil, err
	}
	u := *base
	hostName := u.Hostname()
	_, isIP := netip.ParseAddr(hostName)
	usePathStyle := s3cfg.PathStyle || isIP == nil

	var rawSegs []string
	var decSegs []string
	appendSeg := func(s string) {
		if s == "" {
			return
		}
		decSegs = append(decSegs, s)
		rawSegs = append(rawSegs, awsURIEncode(s))
	}

	if bp := strings.Trim(u.Path, "/"); bp != "" {
		for _, seg := range strings.Split(bp, "/") {
			appendSeg(seg)
		}
	}
	if usePathStyle {
		appendSeg(s3cfg.Bucket)
	} else {
		newHost := s3cfg.Bucket + "." + hostName
		if port := u.Port(); port != "" {
			newHost += ":" + port
		}
		u.Host = newHost
	}
	if trimmedKey := strings.TrimLeft(key, "/"); trimmedKey != "" {
		for _, seg := range strings.Split(trimmedKey, "/") {
			appendSeg(seg)
		}
	}
	if len(decSegs) == 0 {
		u.Path = "/"
		u.RawPath = "/"
	} else {
		u.Path = "/" + strings.Join(decSegs, "/")
		u.RawPath = "/" + strings.Join(rawSegs, "/")
	}
	u.RawQuery = canonicalS3Query(query)
	return &u, nil
}

// signS3Request signs an HTTP request with AWS Signature Version 4 (AWS4-HMAC-SHA256).
func signS3Request(req *http.Request, payloadHash, accessKey, secretKey, region string, now time.Time) {
	utc := now.UTC()
	amzDate := utc.Format("20060102T150405Z")
	dateStamp := utc.Format("20060102")

	host := req.Host
	if host == "" {
		host = req.URL.Host
	}
	req.Header.Set("X-Amz-Date", amzDate)
	req.Header.Set("X-Amz-Content-Sha256", payloadHash)

	canonicalURI := req.URL.RawPath
	if canonicalURI == "" {
		canonicalURI = req.URL.EscapedPath()
	}
	if canonicalURI == "" {
		canonicalURI = "/"
	}
	canonicalQuery := canonicalS3Query(req.URL.Query())
	req.URL.RawQuery = canonicalQuery

	const signedHeaders = "host;x-amz-content-sha256;x-amz-date"
	canonicalHeaders := fmt.Sprintf("host:%s\nx-amz-content-sha256:%s\nx-amz-date:%s\n", host, payloadHash, amzDate)
	canonicalRequest := strings.Join([]string{
		req.Method,
		canonicalURI,
		canonicalQuery,
		canonicalHeaders,
		signedHeaders,
		payloadHash,
	}, "\n")

	crSum := sha256.Sum256([]byte(canonicalRequest))
	scope := fmt.Sprintf("%s/%s/s3/aws4_request", dateStamp, region)
	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256",
		amzDate,
		scope,
		hex.EncodeToString(crSum[:]),
	}, "\n")

	kDate := hmacSHA256([]byte("AWS4"+secretKey), dateStamp)
	kRegion := hmacSHA256(kDate, region)
	kService := hmacSHA256(kRegion, "s3")
	kSigning := hmacSHA256(kService, "aws4_request")
	signature := hex.EncodeToString(hmacSHA256(kSigning, stringToSign))

	req.Header.Set("Authorization", fmt.Sprintf(
		"AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		accessKey, scope, signedHeaders, signature,
	))
}

func hmacSHA256(key []byte, data string) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(data))
	return mac.Sum(nil)
}

func canonicalS3Query(q url.Values) string {
	if len(q) == 0 {
		return ""
	}
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var parts []string
	for _, k := range keys {
		ek := awsURIEncode(k)
		vals := append([]string(nil), q[k]...)
		sort.Strings(vals)
		for _, v := range vals {
			parts = append(parts, ek+"="+awsURIEncode(v))
		}
	}
	return strings.Join(parts, "&")
}

// awsURIEncode encodes a string per AWS SigV4 RFC 3986 unreserved character rules.
func awsURIEncode(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '~' {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

func s3TransportErr(op string, err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return fmt.Errorf("S3 %s request failed: %w", op, ue.Err)
	}
	return fmt.Errorf("S3 %s request failed: %w", op, err)
}

func s3HTTPStatusCategory(statusCode int) string {
	switch statusCode {
	case http.StatusBadRequest:
		return "bad request"
	case http.StatusUnauthorized:
		return "unauthorized"
	case http.StatusForbidden:
		return "access denied"
	case http.StatusNotFound:
		return "not found"
	case http.StatusTooManyRequests:
		return "rate limited"
	default:
		switch {
		case statusCode >= 300 && statusCode < 400:
			return "redirect not allowed"
		case statusCode >= 400 && statusCode < 500:
			return "client error"
		case statusCode >= 500 && statusCode < 600:
			return "server error"
		default:
			return "unexpected status"
		}
	}
}

func s3HTTPStatusErr(op string, resp *http.Response) error {
	if resp != nil && resp.Body != nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxS3ErrorBytes))
	}
	return fmt.Errorf("S3 %s failed: HTTP %d (%s)", op, resp.StatusCode, s3HTTPStatusCategory(resp.StatusCode))
}
