package wattunnel

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func testManager(t *testing.T) *Manager {
	t.Helper()
	m := NewManager(t.TempDir())
	t.Cleanup(func() {
		if err := m.StopAll(); err != nil {
			t.Error(err)
		}
	})
	return m
}

func supervisedManager(t *testing.T) *Manager {
	t.Helper()
	m := testManager(t)
	m.execCommand = func(bin string, args ...string) *exec.Cmd {
		if bin != m.BinPath() || len(args) != 2 || args[0] != "-config" || !strings.HasSuffix(args[1], ".yml") {
			t.Errorf("unexpected launch %s %q", bin, args)
		}
		return exec.Command("/bin/sh", "-c", `
while read -r field value; do
  if [ "$field" = key: ]; then printf 'credential %s\n' "$value" >&2; fi
done < "$1"
echo ready
exec sleep 300`, "wattun", args[1])
	}
	return m
}

func waitTunnel(t *testing.T, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(4 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for tunnel")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func mustEnsure(t *testing.T, m *Manager, c TunnelConfig) TunnelRuntimeStatus {
	t.Helper()
	if err := m.EnsureTunnel(t.Context(), c); err != nil {
		t.Fatal(err)
	}
	st, ok := m.TunnelStatus(c.Name)
	if !ok || !st.Running || st.PID <= 0 {
		t.Fatal(st)
	}
	return st
}

func TestTunnelLifecycle(t *testing.T) {
	m := supervisedManager(t)
	cfg := tunnelFixture()
	first := mustEnsure(t, m, cfg)
	waitTunnel(t, func() bool { return len(m.Logs(cfg.Name, 0)) == 2 })
	for _, dir := range []string{"", "bin", "tunnels", "state"} {
		checkMode(t, filepath.Join(m.Dir(), dir), 0700)
	}
	path := m.configPath(cfg.Name)
	checkMode(t, path, 0600)
	b, err := os.ReadFile(path)
	if err != nil || first.ConfigHash != configDigest(string(b)) {
		t.Fatal("config hash", err)
	}
	if st := mustEnsure(t, m, cfg); st.PID != first.PID {
		t.Error("identical config restarted")
	}
	logs := m.Logs(cfg.Name, 0)
	if logs[0].Line != "credential [redacted]" || logs[1].Line != "ready" {
		t.Fatal("unexpected log redaction or ordering")
	}
	data, err := json.Marshal([]any{first, m.CoreStatus(), logs})
	if err != nil || strings.Contains(string(data), cfg.Key) {
		t.Fatal("key in runtime state")
	}
	bad := cfg
	bad.Name = "../escape"
	if m.EnsureTunnel(t.Context(), bad) == nil || m.RemoveTunnel(bad.Name) == nil {
		t.Fatal("unsafe name")
	}
	cfg.Key = "rotated"
	changed := mustEnsure(t, m, cfg)
	if changed.PID == first.PID || changed.ConfigHash == first.ConfigHash {
		t.Fatal("change did not restart")
	}
	if err := m.RestartTunnel(t.Context(), cfg.Name); err != nil {
		t.Fatal(err)
	}
	if st, _ := m.TunnelStatus(cfg.Name); st.PID == changed.PID {
		t.Fatal("restart did not replace process")
	}
	if err := m.StopTunnel(cfg.Name); err != nil {
		t.Fatal(err)
	}
	if st, ok := m.TunnelStatus(cfg.Name); !ok || st.Running || st.State != "stopped" || st.PID != 0 {
		t.Error(st)
	}
	if err := m.RemoveTunnel(cfg.Name); err != nil {
		t.Fatal(err)
	}
	if _, ok := m.TunnelStatus(cfg.Name); ok {
		t.Fatal("removed tunnel retained")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("config retained")
	}
}

func TestCrashRecoveryAndCancel(t *testing.T) {
	for i, s := range []int{2, 5, 15, 30, 30} {
		if restartDelay(i) != time.Duration(s)*time.Second {
			t.Fatal(i)
		}
	}
	m := supervisedManager(t)
	m.retryDelay = func(int) time.Duration { return 100 * time.Millisecond }
	cfg := tunnelFixture()
	first := mustEnsure(t, m, cfg)
	kill := func(pid int) {
		p, err := os.FindProcess(pid)
		if err != nil {
			t.Fatal(err)
		}
		defer p.Release()
		if err := p.Kill(); err != nil {
			t.Fatal(err)
		}
	}
	kill(first.PID)
	waitTunnel(t, func() bool {
		st, _ := m.TunnelStatus(cfg.Name)
		return st.Running && st.Restarts == 1 && st.PID != first.PID
	})
	st, _ := m.TunnelStatus(cfg.Name)
	kill(st.PID)
	waitTunnel(t, func() bool { st, _ := m.TunnelStatus(cfg.Name); return st.State == "recovering" && st.LastError != "" })
	if err := m.StopAll(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	if st, _ := m.TunnelStatus(cfg.Name); st.Running || st.Restarts != 1 || st.State != "stopped" {
		t.Fatal(st)
	}
}

func TestLogRing(t *testing.T) {
	m := testManager(t)
	tun := &managedTunnel{name: "ring", key: "test-secret"}
	m.tunnels[tun.name] = tun
	w := &logWriter{manager: m, tunnel: tun, key: tun.key}
	for i := range 505 {
		fmt.Fprintln(w, i)
	}
	logs := m.Logs("ring", 0)
	if len(logs) != 500 || logs[0].Line != "5" || logs[499].Line != "504" {
		t.Fatal("incorrect ring wrap")
	}
	fmt.Fprint(w, "test-")
	fmt.Fprintln(w, "secret")
	fmt.Fprintln(w, strings.Repeat("x", 17000))
	logs = m.Logs("ring", 2)
	if logs[0].Line != "[redacted]" || logs[1].Line != "[oversized log line omitted]" {
		t.Fatal("incorrect log handling")
	}
	logs[0].Line = "modified"
	if m.Logs("ring", 2)[0].Line == "modified" {
		t.Fatal("mutable log alias")
	}
}

func TestMetricsAndSpeedTest(t *testing.T) {
	m := supervisedManager(t)
	var redirect atomic.Bool
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if redirect.Load() {
			http.Redirect(w, r, "/offsite", http.StatusFound)
			return
		}
		switch r.URL.RequestURI() {
		case "/stats":
			fmt.Fprint(w, `{"alive":true,"last_rx_age_ms":17,"srtt_ms":1.5,"bytes_in_total":12345678901234,"filter_profile":{"mode":"rst","probed":true},"version":"5.0.2"}`)
		case "/speedtest?dir=down&mb=10":
			fmt.Fprint(w, `{"mbit_per_s":2.5}`)
		default:
			t.Errorf("unexpected request %s", r.URL)
		}
	}))
	defer srv.Close()
	cfg := tunnelFixture()
	cfg.MetricsAddr = srv.Listener.Addr().String()
	mustEnsure(t, m, cfg)
	st, err := m.ScrapeStats(t.Context(), cfg.Name)
	if err != nil || !st.Alive || st.SRTTMs != 1.5 || !st.FilterProfile.Probed || st.BytesInTotal != 12345678901234 {
		t.Fatal(st, err)
	}
	st.Alive = false
	status, _ := m.TunnelStatus(cfg.Name)
	if status.Stats == nil || !status.Stats.Alive {
		t.Fatal("stats alias or missing")
	}
	result, err := m.SpeedTest(t.Context(), cfg.Name, "down", 10)
	if err != nil || result["mbit_per_s"] != 2.5 {
		t.Fatal(result, err)
	}
	if _, err = m.SpeedTest(t.Context(), cfg.Name, "down&foo=1", 10); err == nil {
		t.Fatal("accepted direction injection")
	}
	redirect.Store(true)
	if _, err = m.ScrapeStats(t.Context(), cfg.Name); err == nil || requests.Load() != 3 {
		t.Fatal("followed redirect")
	}
	m.mu.Lock()
	m.tunnels[cfg.Name].metrics = "127.0.0.1:123@host.test:80"
	m.mu.Unlock()
	if _, err = m.ScrapeStats(t.Context(), cfg.Name); err == nil || requests.Load() != 3 {
		t.Fatal("invalid scrape destination")
	}
}

func TestConcurrentTunnelUpdates(t *testing.T) {
	m := supervisedManager(t)
	cfg := tunnelFixture()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := m.EnsureTunnel(ctx, cfg); err == nil {
		t.Fatal("ignored cancellation")
	}
	var wg sync.WaitGroup
	for i := range 4 {
		wg.Go(func() {
			c := cfg
			c.Name = fmt.Sprintf("t%d", i)
			c.MetricsAddr = fmt.Sprintf("127.0.0.1:%d", 19000+i)
			for range 3 {
				if err := m.EnsureTunnel(t.Context(), c); err != nil {
					t.Error(err)
					return
				}
				m.AllTunnelStatuses()
				m.Logs(c.Name, 10)
				m.CoreStatus()
				if err := m.StopTunnel(c.Name); err != nil {
					t.Error(err)
				}
			}
		})
	}
	wg.Wait()
	if st := m.CoreStatus(); st.RunningTunnels != 0 || st.TotalTunnels != 4 {
		t.Fatal(st)
	}
}

func TestRestartChecksConfigAndMetricsOwnership(t *testing.T) {
	m := supervisedManager(t)
	a := tunnelFixture()
	mustEnsure(t, m, a)
	if err := m.StopTunnel(a.Name); err != nil {
		t.Fatal(err)
	}
	b := a
	b.Name = "other"
	mustEnsure(t, m, b)
	if m.RestartTunnel(t.Context(), a.Name) == nil {
		t.Fatal("restart allowed duplicate metrics address")
	}
	if err := m.StopTunnel(b.Name); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(m.configPath(a.Name), []byte("pairing: true\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if m.RestartTunnel(t.Context(), a.Name) == nil {
		t.Fatal("restart used unvalidated config")
	}
	mustEnsure(t, m, a)
}
