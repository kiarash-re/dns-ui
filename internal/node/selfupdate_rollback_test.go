package node

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/version"
)

const candidate = "#!/bin/sh\necho 'dns-ui v2 (build)'\n"

func testUpdate(t *testing.T) (string, string, []byte) {
	t.Helper()
	dir := t.TempDir()
	exe := filepath.Join(dir, "dns-ui")
	if err := os.WriteFile(exe, []byte("known good"), 0755); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(candidate))
	return dir, exe, sum[:]
}

func checkBinary(t *testing.T, path, want string) {
	t.Helper()
	got, err := os.ReadFile(path)
	if err != nil || string(got) != want {
		t.Fatalf("%s = %q, %v", path, got, err)
	}
}

func installCandidate(t *testing.T) (string, string) {
	t.Helper()
	dir, exe, sum := testUpdate(t)
	if err := applySelfUpdate(context.Background(), dir, exe, strings.NewReader(candidate), sum); err != nil {
		t.Fatal(err)
	}
	return dir, exe
}

func TestSelfUpdatePreservesPrevious(t *testing.T) {
	dir, exe := installCandidate(t)
	checkBinary(t, exe, candidate)
	checkBinary(t, exe+".prev", "known good")
	path := filepath.Join(dir, "update-pending.json")
	for file, mode := range map[string]os.FileMode{exe: 0755, path: 0600} {
		info, err := os.Lstat(file)
		if err != nil || info.Mode() != mode {
			t.Fatalf("unexpected permissions %s: %v %v", file, info, err)
		}
	}
	data, err := os.ReadFile(path)
	var marker map[string]any
	if err != nil || json.Unmarshal(data, &marker) != nil || marker["from_version"] != version.Version || marker["to_version"] != "v2" || marker["prev_path"] != exe+".prev" || marker["started_at"] == nil || marker["attempts"] != float64(0) {
		t.Fatalf("pending: %s %v", data, err)
	}
	if err := applySelfUpdate(t.Context(), dir, exe, strings.NewReader(candidate), sha256Bytes(candidate)); err == nil {
		t.Fatal("second update replaced pending backup")
	}
	checkBinary(t, exe+".prev", "known good")
}

func sha256Bytes(s string) []byte { sum := sha256.Sum256([]byte(s)); return sum[:] }

func TestSelfUpdateIgnoresInterruptedStaging(t *testing.T) {
	dir, exe, sum := testUpdate(t)
	for _, path := range []string{exe + ".new", filepath.Join(dir, ".dns-ui-update-interrupted")} {
		if err := os.WriteFile(path, []byte("partial"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := applySelfUpdate(t.Context(), dir, exe, strings.NewReader(candidate), sum); err != nil {
		t.Fatal(err)
	}
	checkBinary(t, exe, candidate)
	checkBinary(t, exe+".prev", "known good")
	checkBinary(t, exe+".new", "partial")
	checkBinary(t, filepath.Join(dir, ".dns-ui-update-interrupted"), "partial")
}

func TestSelfUpdateSyncFailureAfterSwap(t *testing.T) {
	dir, exe, _ := testUpdate(t)
	tmp, marker := filepath.Join(dir, "staged"), filepath.Join(dir, "update-pending.json")
	if err := os.WriteFile(tmp, []byte(candidate), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(marker, []byte("pending"), 0600); err != nil {
		t.Fatal(err)
	}
	synced := false
	err := swapUpdate(tmp, exe, marker, func(path string) error {
		checkBinary(t, path, candidate)
		synced = true
		return os.ErrPermission
	})
	if err != nil || !synced {
		t.Fatalf("completed swap must still trigger restart: synced=%v err=%v", synced, err)
	}
	checkBinary(t, exe, candidate)
	checkBinary(t, marker, "pending")
}

func TestSelfUpdateRejectsUnsafeStaging(t *testing.T) {
	for _, kind := range []string{"checksum", "symlink", "prev link", "traversal", "cannot run"} {
		t.Run(kind, func(t *testing.T) {
			dir, exe, sum := testUpdate(t)
			path, body := exe, candidate
			switch kind {
			case "checksum":
				sum[0] ^= 1
			case "symlink", "prev link":
				link := exe + ".prev"
				if kind == "symlink" {
					link = exe + ".link"
					path = link
				}
				if err := os.Symlink(exe, link); err != nil {
					t.Fatal(err)
				}
			case "traversal":
				path = dir + "/../" + filepath.Base(dir) + "/dns-ui"
			case "cannot run":
				body = "invalid"
				sum = sha256Bytes(body)
			}
			if err := applySelfUpdate(t.Context(), dir, path, strings.NewReader(body), sum); err == nil {
				t.Fatal("accepted unsafe update")
			}
			checkBinary(t, exe, "known good")
			if _, err := os.Stat(filepath.Join(dir, "update-pending.json")); !os.IsNotExist(err) {
				t.Fatal("left pending marker")
			}
		})
	}
}

func TestRollbackHealthGate(t *testing.T) {
	for _, kind := range []string{"healthy", "timeout", "startup failure", "attempt limit", "already restored", "unsafe prev", "non-executable", "wrong path"} {
		t.Run(kind, func(t *testing.T) {
			dir, exe := installCandidate(t)
			path := filepath.Join(dir, "update-pending.json")
			restart := make(chan struct{}, 1)
			g := &updateGate{dir: dir, exe: exe, running: "v2", window: time.Minute, restart: func() { restart <- struct{}{} }}
			switch kind {
			case "timeout":
				g.window = 15 * time.Millisecond
			case "attempt limit", "wrong path":
				b, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				var marker map[string]any
				if err := json.Unmarshal(b, &marker); err != nil {
					t.Fatal(err)
				}
				if kind == "attempt limit" {
					marker["attempts"] = 2
				} else {
					marker["prev_path"] = dir + "/../elsewhere"
				}
				b, _ = json.Marshal(marker)
				if err := os.WriteFile(path, b, 0600); err != nil {
					t.Fatal(err)
				}
			case "already restored":
				g.running = version.Version
			case "unsafe prev":
				if err := os.Remove(exe + ".prev"); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(exe, exe+".prev"); err != nil {
					t.Fatal(err)
				}
			case "non-executable":
				if err := os.Chmod(exe+".prev", 0600); err != nil {
					t.Fatal(err)
				}
			}
			if err := g.start(); err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "healthy":
				g.confirm(Hello{Version: "v2", Errors: "failed to apply"})
				if _, err := os.Stat(path); err != nil {
					t.Fatal("unhealthy hello committed update")
				}
				g.confirm(Hello{Version: "v2"})
				g.fail("late failure")
			case "attempt limit":
				checkBinary(t, exe, "known good")
				select {
				case <-restart:
				default:
					t.Fatal("startup continued after restoring the previous binary")
				}
			case "timeout":
				select {
				case <-restart:
				case <-time.After(2 * time.Second):
					t.Fatal("no restart after timeout")
				}
			default:
				g.fail("TLS listener failed")
			}
			if _, err := os.Stat(path); !os.IsNotExist(err) {
				t.Fatal("marker survived")
			}
			select {
			case <-restart:
				t.Fatal("unexpected restart loop")
			default:
			}
			again := &updateGate{dir: dir, exe: exe, running: version.Version}
			if err := again.start(); err != nil {
				t.Fatal(err)
			}
			hello := (&Server{updateGate: again}).hello()
			if kind == "healthy" {
				if hello.RolledBack || hello.LastRollbackReason != "" {
					t.Fatalf("unexpected rollback: %+v", hello)
				}
				checkBinary(t, exe, candidate)
				return
			}
			if hello.LastRollbackReason == "" {
				t.Fatal("no rollback reason")
			}
			if kind == "timeout" || kind == "startup failure" || kind == "attempt limit" {
				checkBinary(t, exe, "known good")
				if !hello.RolledBack || hello.RolledBackAt == 0 {
					t.Fatalf("missing rollback: %+v", hello)
				}
				if kind == "startup failure" && hello.LastRollbackReason != "TLS listener failed" {
					t.Fatal(hello.LastRollbackReason)
				}
				if kind == "attempt limit" && hello.LastRollbackReason != "startup_attempts_exhausted" {
					t.Fatal(hello.LastRollbackReason)
				}
			} else {
				checkBinary(t, exe, candidate)
			}
		})
	}
}

func TestRollbackExhaustedAttemptsInvalidPrevious(t *testing.T) {
	for _, kind := range []string{"missing", "symlink", "non-executable"} {
		t.Run(kind, func(t *testing.T) {
			dir, exe := installCandidate(t)
			prev := exe + ".prev"
			if err := os.Remove(prev); err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "symlink":
				if err := os.Symlink(exe, prev); err != nil {
					t.Fatal(err)
				}
			case "non-executable":
				if err := os.WriteFile(prev, []byte("broken"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			path := filepath.Join(dir, "update-pending.json")
			if err := writeUpdateJSON(path, pendingUpdate{From: "old", To: "v2", Prev: prev, Attempts: 3}); err != nil {
				t.Fatal(err)
			}
			for range 2 {
				g := &updateGate{dir: dir, exe: exe, running: "v2", restart: func() { t.Error("unexpected restart") }}
				if err := g.start(); err != nil {
					t.Fatal(err)
				}
				if _, err := os.Stat(path); !os.IsNotExist(err) {
					t.Fatal("pending update was not cleared")
				}
				if g.status.RolledBack || !strings.Contains(g.status.LastRollbackReason, "startup_attempts_exhausted: rollback failed") {
					t.Fatalf("restore failure missing: %+v", g.status)
				}
				checkBinary(t, exe, candidate)
			}
		})
	}
}

func TestRollbackRejectsUnexpectedVersion(t *testing.T) {
	dir, exe := installCandidate(t)
	g := &updateGate{dir: dir, exe: exe, running: "v3", window: time.Minute}
	if err := g.start(); err != nil {
		t.Fatal(err)
	}
	g.confirm(Hello{Version: "v3"})
	g.fail("startup stopped")
	checkBinary(t, exe, candidate)
	if _, err := os.Stat(filepath.Join(dir, "update-rollback.json")); err != nil {
		t.Fatal("unrelated binary committed pending update")
	}
}

func TestRollbackFailedRestoreVisibleWithoutRestart(t *testing.T) {
	dir, exe := installCandidate(t)
	g := &updateGate{dir: dir, exe: exe, running: "v2", window: time.Minute}
	if err := g.start(); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(exe + ".prev"); err != nil {
		t.Fatal(err)
	}
	if g.fail("no health check") {
		t.Fatal("cannot restart with missing backup")
	}
	h := (&Server{updateGate: g}).hello()
	if h.RolledBack || !strings.Contains(h.LastRollbackReason, "rollback failed") {
		t.Fatalf("missing restore error: %+v", h)
	}
}

func TestRollbackCannotCommitMarker(t *testing.T) {
	dir, exe := installCandidate(t)
	g := &updateGate{dir: dir, exe: exe, running: "v2", window: time.Minute}
	if err := g.start(); err != nil {
		t.Fatal(err)
	}
	defer g.fail("cleanup")
	path := filepath.Join(dir, "update-pending.json")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(path, "blocked"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := g.confirm(Hello{Version: "v2"}); err == nil {
		t.Fatal("panel would advance despite uncommitted update")
	}
}
