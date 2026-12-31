package node

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/version"
)

const (
	pendingFile  = "update-pending.json"
	rollbackFile = "update-rollback.json"
)

type pendingUpdate struct {
	From     string `json:"from_version"`
	To       string `json:"to_version"`
	Prev     string `json:"prev_path"`
	Started  int64  `json:"started_at"`
	Attempts int    `json:"attempts"`
}

type rollbackStatus struct {
	RolledBack         bool   `json:"rolled_back"`
	LastRollbackReason string `json:"last_rollback_reason"`
	RolledBackAt       int64  `json:"rolled_back_at"`
}

func syncParent(path string) error {
	d, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// Publish only complete, flushed files. The temporary file is private even
// when replacing an older marker or copying a world-readable executable.
func publishUpdateFile(path string, src io.Reader, mode os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".update-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = io.Copy(f, src)
	if err == nil {
		err = f.Chmod(mode)
	}
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err = os.Rename(f.Name(), path); err != nil {
		return err
	}
	return syncParent(path)
}

func writeUpdateJSON(path string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return publishUpdateFile(path, bytes.NewReader(b), 0600)
}

func checkExecutable(path string) (os.FileInfo, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, errors.New("unsafe executable path")
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0 {
		return nil, fmt.Errorf("%s is not a regular executable", path)
	}
	return info, nil
}

// Stage beside the executable so a rename is atomic and an interrupted
// download cannot reserve the next update's filename.
func applySelfUpdate(ctx context.Context, dir, exe string, body io.Reader, want []byte) error {
	current, err := checkExecutable(exe)
	if err != nil {
		return err
	}
	prev := exe + ".prev"
	marker := filepath.Join(dir, pendingFile)
	if _, err := os.Lstat(marker); !os.IsNotExist(err) {
		return errors.New("an update is already pending")
	}
	if info, err := os.Lstat(prev); err == nil && !info.Mode().IsRegular() {
		return errors.New("unsafe previous binary")
	}
	f, err := os.CreateTemp(filepath.Dir(exe), ".dns-ui-update-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	defer f.Close()
	if _, err = io.Copy(f, body); err != nil {
		return err
	}
	if err = f.Chmod(0755); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if _, err = f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	h := sha256.New()
	if _, err = io.Copy(h, f); err != nil {
		return err
	}
	if !bytes.Equal(h.Sum(nil), want) {
		return errors.New("the download does not match the SHA-256 the panel sent")
	}
	staged, err := f.Stat()
	if err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	verify := func() error {
		info, err := checkExecutable(tmp)
		if err != nil || info.Mode() != 0755 || !os.SameFile(info, staged) {
			return errors.New("unsafe staged binary")
		}
		return nil
	}
	if err = verify(); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, tmp, "version").Output()
	fields := strings.Fields(string(out))
	if err != nil || len(fields) < 2 || fields[0] != "dns-ui" {
		return errors.New("the new binary does not report a dns-ui version")
	}
	old, err := os.Open(exe)
	if err != nil {
		return err
	}
	defer old.Close()
	if info, err := old.Stat(); err != nil || !os.SameFile(info, current) {
		return errors.New("current binary changed during update")
	}
	if err = publishUpdateFile(prev, old, current.Mode().Perm()); err != nil {
		return err
	}
	pending := pendingUpdate{From: version.Version, To: fields[1], Prev: prev, Started: time.Now().Unix()}
	if err = writeUpdateJSON(marker, pending); err != nil {
		return err
	}
	if err = verify(); err != nil {
		os.Remove(marker)
		return err
	}
	return swapUpdate(tmp, exe, marker, syncParent)
}

func swapUpdate(tmp, exe, marker string, syncDir func(string) error) error {
	if err := os.Rename(tmp, exe); err != nil {
		os.Remove(marker)
		return err
	}
	// The candidate is already installed. Keep the pending marker and let
	// the caller restart even if directory durability cannot be confirmed.
	if err := syncDir(exe); err != nil {
		slog.Warn("node update installed but directory sync failed", "exe", exe, "err", err)
	}
	return nil
}

// The watchdog starts before loading configuration or opening listeners.
// Only the mTLS hello and poll handlers can commit a pending update.
type updateGate struct {
	dir, exe, running string
	window            time.Duration
	restart           func()
	status            rollbackStatus
	mu                sync.Mutex
	timer             *time.Timer
}

func (g *updateGate) start() error {
	path := filepath.Join(g.dir, pendingFile)
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		if data, err := os.ReadFile(filepath.Join(g.dir, rollbackFile)); err == nil {
			_ = json.Unmarshal(data, &g.status)
		}
		return nil
	}
	if err != nil {
		return err
	}
	var pending pendingUpdate
	var reason string
	switch {
	case json.Unmarshal(b, &pending) != nil || pending.Prev != g.exe+".prev" || pending.To == "" || pending.Attempts < 0:
		reason = "invalid pending update"
	case g.running == pending.From && pending.From != pending.To:
		reason = "previous version already running"
	case g.running != pending.To:
		reason = "pending update does not match the running version"
	case pending.Attempts >= 2:
		if g.restore("startup_attempts_exhausted") {
			g.restart()
		}
		return nil
	}
	if reason != "" {
		g.status = rollbackStatus{LastRollbackReason: reason}
		return g.finish(g.status)
	}
	pending.Attempts++
	if err = writeUpdateJSON(path, pending); err != nil {
		return err
	}
	if g.window <= 0 {
		g.window = time.Minute
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.timer = time.AfterFunc(g.window, func() {
		if g.fail("startup health check timed out") {
			g.restart()
		}
	})
	return nil
}

func (g *updateGate) finish(status rollbackStatus) error {
	path := filepath.Join(g.dir, pendingFile)
	err := writeUpdateJSON(filepath.Join(g.dir, rollbackFile), status)
	return errors.Join(err, os.Remove(path), syncParent(path))
}

func (g *updateGate) confirm(h Hello) error {
	if g == nil || h.Version != g.running || h.Errors != "" || h.RolledBack || h.ConfigStatus != nil && h.ConfigStatus.Degraded {
		return nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.timer == nil {
		if g.status.RolledBack && !h.RolledBack {
			return errors.New("rollback in progress")
		}
		return nil
	}
	if err := os.Remove(filepath.Join(g.dir, rollbackFile)); err != nil && !os.IsNotExist(err) {
		return err
	}
	path := filepath.Join(g.dir, pendingFile)
	if err := os.Remove(path); err != nil {
		return err
	}
	g.timer.Stop()
	g.timer = nil
	return syncParent(path)
}

// fail returns true only for the caller that actually restored the binary.
// A consumed or invalid backup must never result in another forced restart.
func (g *updateGate) fail(reason string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.timer == nil {
		return false
	}
	g.timer.Stop()
	g.timer = nil
	return g.restore(reason)
}

// Called before startup publishes the gate, or with g.mu held.
func (g *updateGate) restore(reason string) bool {
	prev := g.exe + ".prev"
	_, err := checkExecutable(prev)
	if err == nil {
		err = os.Rename(prev, g.exe)
	}
	status := rollbackStatus{LastRollbackReason: reason}
	if err != nil {
		status.LastRollbackReason += ": rollback failed: " + err.Error()
	} else {
		status.RolledBack, status.RolledBackAt = true, time.Now().Unix()
		_ = syncParent(g.exe)
	}
	g.status = status
	if err := g.finish(status); err != nil {
		g.status.LastRollbackReason += ": recording rollback: " + err.Error()
	}
	return status.RolledBack
}
