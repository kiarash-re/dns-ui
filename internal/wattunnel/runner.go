package wattunnel

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const maxLogLines = 500

var carrierIDPattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_:-]{0,63}$`)

// ValidateCarrierID strictly validates a WatTunnel carrier or bonded leg identifier.
func ValidateCarrierID(carrier string) error {
	if !carrierIDPattern.MatchString(carrier) {
		return errors.New("invalid WatTunnel carrier identifier")
	}
	return nil
}

// Manager serializes lifecycle changes, including binary replacement. mu
// protects snapshots and process exits and is never held while waiting.
type Manager struct {
	dir         string
	lifecycleMu sync.Mutex
	mu          sync.Mutex
	tunnels     map[string]*managedTunnel
	client      *http.Client
	lastErr     string
	// During activation the old metadata stays committed until startup succeeds.
	pendingDigest string
	// Test seams, set before first use.
	execCommand     func(string, ...string) *exec.Cmd
	allowTestScript bool
	retryDelay      func(int) time.Duration
}

type managedTunnel struct {
	name, metrics, key, hash string
	cmd                      *exec.Cmd
	done                     chan struct{}
	cancel                   context.CancelFunc
	started                  time.Time
	restarts                 int
	lastErr                  string
	stats                    *LiveStats
	logs                     [maxLogLines]LogLine
	head, count              int
}

func NewManager(dataDir string) *Manager {
	dir := filepath.Join(dataDir, "wattunnel")
	if abs, err := filepath.Abs(dir); err == nil {
		dir = abs
	}
	m := &Manager{dir: dir, tunnels: make(map[string]*managedTunnel), retryDelay: restartDelay,
		client: &http.Client{
			Transport:     &http.Transport{DisableKeepAlives: true},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
	if err := m.ensureDirs(); err != nil {
		m.lastErr = err.Error()
	}
	return m
}

func (m *Manager) Dir() string                   { return m.dir }
func (m *Manager) BinPath() string               { return filepath.Join(m.dir, "bin", "wattun") }
func (m *Manager) configPath(name string) string { return filepath.Join(m.dir, "tunnels", name+".yml") }

func (m *Manager) ensureDirs() error {
	for _, sub := range []string{"", "bin", "tunnels", "state"} {
		path := filepath.Join(m.dir, sub)
		if err := os.MkdirAll(path, 0700); err != nil {
			return err
		}
		fi, err := os.Lstat(path)
		if err != nil {
			return err
		}
		if !fi.IsDir() {
			return fmt.Errorf("invalid WatTunnel directory %s", path)
		}
		if fi.Mode().Perm() != 0700 {
			if err := os.Chmod(path, 0700); err != nil {
				return err
			}
		}
	}
	return nil
}

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(data); err == nil {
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
	return os.Rename(f.Name(), path)
}

func (m *Manager) lookup(name string) *managedTunnel {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.tunnels[name]
}

// Caller holds lifecycleMu. A stopped tunnel may have lost its port to a
// different tunnel since its last start.
func (m *Manager) checkMetricsPort(t *managedTunnel, addr string) error {
	for _, other := range m.tunnels {
		if other != t && other.cancel != nil && other.metrics == addr {
			return errors.New("metrics port already assigned to another tunnel")
		}
	}
	return nil
}

func (m *Manager) EnsureTunnel(ctx context.Context, cfg TunnelConfig) error {
	data, err := RenderConfig(cfg)
	if err != nil {
		return err
	}
	hash := configDigest(data)
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := m.ensureDirs(); err != nil {
		return err
	}
	m.mu.Lock()
	t := m.tunnels[cfg.Name]
	if t != nil && t.cmd != nil && t.hash == hash {
		m.mu.Unlock()
		return nil
	}
	m.mu.Unlock()
	if err := m.checkMetricsPort(t, cfg.MetricsAddr); err != nil {
		return err
	}
	if t == nil {
		t = &managedTunnel{name: cfg.Name}
	}
	// The engine watches its config. Stop before publishing a changed port list.
	active := t.cancel != nil
	if err := m.stopLocked(t); err != nil {
		return err
	}
	if err := writeFileAtomic(m.configPath(cfg.Name), []byte(data), 0600); err != nil {
		if active {
			return errors.Join(err, m.startLocked(t))
		}
		return err
	}
	m.mu.Lock()
	t.metrics, t.key, t.hash = cfg.MetricsAddr, cfg.Key, hash
	m.tunnels[t.name] = t
	m.mu.Unlock()
	return m.startLocked(t)
}

func (m *Manager) startLocked(t *managedTunnel) error {
	ctx, cancel := context.WithCancel(context.Background())
	m.mu.Lock()
	t.cancel = cancel
	m.mu.Unlock()
	if err := m.spawnLocked(ctx, t, 0); err != nil {
		cancel()
		m.mu.Lock()
		t.cancel = nil
		m.mu.Unlock()
		return err
	}
	return nil
}

// spawnLocked owns a single Wait call. Supervisors from older generations
// check their context again after acquiring lifecycleMu.
func (m *Manager) spawnLocked(ctx context.Context, t *managedTunnel, attempt int) (startErr error) {
	defer func() {
		if startErr != nil {
			m.mu.Lock()
			t.lastErr = strings.ReplaceAll(startErr.Error(), t.key, "[redacted]")
			m.mu.Unlock()
		}
	}()
	path := m.configPath(t.name)
	if sum, err := fileDigest(path); err != nil || sum != t.hash {
		return errors.New("managed WatTunnel config is missing or changed")
	}
	command := m.execCommand
	if command == nil {
		want := m.pendingDigest
		if want == "" {
			want = m.readMeta().Digest
		}
		if sum, err := fileDigest(m.BinPath()); err != nil || sum != want {
			return errors.New("managed WatTunnel binary is missing or changed")
		}
		command = exec.Command
	}
	cmd := command(m.BinPath(), "-config", path)
	cmd.Dir = m.dir
	cmd.WaitDelay = time.Second
	logs := &logWriter{manager: m, tunnel: t, key: t.key}
	cmd.Stdout, cmd.Stderr = logs, logs
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start wattun: %w", err)
	}
	done := make(chan struct{})
	started := time.Now()
	m.mu.Lock()
	if !t.started.IsZero() {
		t.restarts++
	}
	t.started, t.cmd, t.done, t.lastErr, t.stats = started, cmd, done, "", nil
	m.mu.Unlock()
	go func() {
		err := cmd.Wait()
		logs.flush()
		m.mu.Lock()
		t.cmd, t.stats = nil, nil
		if ctx.Err() == nil {
			t.lastErr = "wattun exited unexpectedly"
			if err != nil {
				t.lastErr = "wattun exited: " + err.Error()
			}
		}
		m.mu.Unlock()
		close(done)
		if time.Since(started) >= time.Minute {
			attempt = 0
		}
		for ctx.Err() == nil {
			select {
			case <-ctx.Done():
				return
			case <-time.After(m.retryDelay(attempt)):
			}
			m.lifecycleMu.Lock()
			if ctx.Err() != nil {
				m.lifecycleMu.Unlock()
				return
			}
			attempt++
			err = m.spawnLocked(ctx, t, attempt)
			m.lifecycleMu.Unlock()
			if err == nil {
				return
			}
		}
	}()
	return nil
}

func restartDelay(attempt int) time.Duration {
	return [...]time.Duration{2, 5, 15, 30}[min(attempt, 3)] * time.Second
}

func (m *Manager) stopLocked(t *managedTunnel) error {
	m.mu.Lock()
	if t.cancel != nil {
		t.cancel()
		t.cancel = nil
	}
	cmd, done := t.cmd, t.done
	m.mu.Unlock()
	if cmd == nil {
		return nil
	}
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil && !errors.Is(err, os.ErrProcessDone) {
		return err
	}
	select {
	case <-done:
		return nil
	case <-time.After(5 * time.Second):
		if err := cmd.Process.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
			return err
		}
		<-done
		return nil
	}
}

func (m *Manager) StopTunnel(name string) error {
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()
	if t := m.lookup(name); t != nil {
		return m.stopLocked(t)
	}
	return nil
}

func (m *Manager) RestartTunnel(ctx context.Context, name string) error {
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	t := m.lookup(name)
	if t == nil {
		return errors.New("unknown tunnel")
	}
	if err := m.checkMetricsPort(t, t.metrics); err != nil {
		return err
	}
	if err := m.stopLocked(t); err != nil {
		return err
	}
	return m.startLocked(t)
}

func (m *Manager) RemoveTunnel(name string) error {
	if !tunnelName.MatchString(name) {
		return errors.New("invalid tunnel name")
	}
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()
	if err := m.ensureDirs(); err != nil {
		return err
	}
	if t := m.lookup(name); t != nil {
		if err := m.stopLocked(t); err != nil {
			return err
		}
	}
	if err := os.Remove(m.configPath(name)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	for _, suffix := range []string{".quota.json", ".totals.json"} {
		path := filepath.Join(m.dir, "state", name+".yml"+suffix)
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	m.mu.Lock()
	delete(m.tunnels, name)
	m.mu.Unlock()
	return nil
}

// Include tunnels waiting for a retry, but leave manually stopped ones alone.
func (m *Manager) stopAllLocked() ([]*managedTunnel, error) {
	var active []*managedTunnel
	var errs []error
	for _, t := range m.tunnels {
		if t.cancel != nil {
			active = append(active, t)
		}
		if err := m.stopLocked(t); err != nil {
			errs = append(errs, err)
		}
	}
	return active, errors.Join(errs...)
}

func (m *Manager) StopAll() error {
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()
	_, err := m.stopAllLocked()
	return err
}

// os/exec serializes writes when Stdout and Stderr have the same writer.
// Drop oversized lines in full, so a key split across writes isn't exposed.
type logWriter struct {
	manager *Manager
	tunnel  *managedTunnel
	key     string
	line    []byte
	discard bool
}

func (w *logWriter) Write(data []byte) (int, error) {
	n := len(data)
	for len(data) > 0 {
		b, rest, found := bytes.Cut(data, []byte{'\n'})
		if len(w.line)+len(b) > 16<<10 {
			w.discard = true
		}
		if !w.discard {
			w.line = append(w.line, b...)
		}
		if found {
			w.flush()
		}
		data = rest
	}
	return n, nil
}

func (w *logWriter) flush() {
	line := strings.TrimSpace(string(w.line))
	if w.discard {
		line = "[oversized log line omitted]"
	}
	w.line, w.discard = w.line[:0], false
	if line == "" {
		return
	}
	line = strings.ReplaceAll(line, w.key, "[redacted]")
	w.manager.mu.Lock()
	defer w.manager.mu.Unlock()
	t := w.tunnel
	t.logs[t.head] = LogLine{TS: time.Now().UnixMilli(), Tunnel: t.name, Line: line}
	t.head = (t.head + 1) % maxLogLines
	t.count = min(t.count+1, maxLogLines)
}

func (m *Manager) Logs(name string, limit int) []LogLine {
	m.mu.Lock()
	defer m.mu.Unlock()
	t := m.tunnels[name]
	if t == nil {
		return nil
	}
	if limit <= 0 || limit > t.count {
		limit = t.count
	}
	out := make([]LogLine, limit)
	for i := range out {
		out[i] = t.logs[(t.head+maxLogLines-limit+i)%maxLogLines]
	}
	return out
}

func (m *Manager) CoreStatus() CoreStatus {
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()
	bin := m.BinPath()
	meta := m.readMeta()
	st := CoreStatus{Arch: runtime.GOARCH, BinaryPath: bin}
	if fi, err := os.Lstat(bin); err == nil && fi.Mode().IsRegular() {
		st.Installed, st.Version = true, meta.Version
	}
	if fi, err := os.Lstat(bin + ".prev"); err == nil && fi.Mode().IsRegular() {
		st.HasRollback, st.RollbackVersion = true, meta.RollbackVersion
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	st.TotalTunnels, st.LastError = len(m.tunnels), m.lastErr
	for _, t := range m.tunnels {
		if t.cmd != nil {
			st.RunningTunnels++
		}
	}
	return st
}

func (m *Manager) TunnelStatus(name string) (TunnelRuntimeStatus, bool) {
	m.mu.Lock()
	t := m.tunnels[name]
	if t == nil {
		m.mu.Unlock()
		return TunnelRuntimeStatus{}, false
	}
	st := TunnelRuntimeStatus{Name: t.name, State: "stopped", Restarts: t.restarts, LastError: t.lastErr, MetricsAddr: t.metrics, ConfigHash: t.hash}
	if t.cmd != nil {
		st.State, st.Running, st.PID = "running", true, t.cmd.Process.Pid
		st.StartedAt, st.UptimeSec = t.started.Unix(), int64(time.Since(t.started).Seconds())
		if t.stats != nil {
			copy := *t.stats
			copy.MutedCarriers = slices.Clone(t.stats.MutedCarriers)
			st.Stats = &copy
		}
	} else if t.cancel != nil {
		st.State = "recovering"
	}
	elapsed := time.Since(t.started)
	m.mu.Unlock()
	if st.Running && runtime.GOOS == "linux" {
		st.RSSBytes, st.CPUPercent = processUsage(st.PID, elapsed)
	}
	return st, true
}

// Linux schedstat reports cumulative CPU time in ns, statm uses pages.
func processUsage(pid int, elapsed time.Duration) (rss uint64, cpu float64) {
	base := "/proc/" + strconv.Itoa(pid) + "/"
	if b, err := os.ReadFile(base + "statm"); err == nil {
		var pages uint64
		if _, err := fmt.Sscan(string(b), &pages, &rss); err == nil {
			rss *= uint64(os.Getpagesize())
		}
	}
	if b, err := os.ReadFile(base + "schedstat"); err == nil && elapsed > 0 {
		var ns uint64
		if _, err := fmt.Sscan(string(b), &ns); err == nil {
			cpu = 100 * float64(ns) / float64(elapsed)
		}
	}
	return
}

func (m *Manager) AllTunnelStatuses() []TunnelRuntimeStatus {
	m.mu.Lock()
	names := make([]string, 0, len(m.tunnels))
	for name := range m.tunnels {
		names = append(names, name)
	}
	m.mu.Unlock()
	slices.Sort(names)
	out := make([]TunnelRuntimeStatus, 0, len(names))
	for _, name := range names {
		if st, ok := m.TunnelStatus(name); ok {
			out = append(out, st)
		}
	}
	return out
}

func (m *Manager) fetchMetrics(ctx context.Context, name, path string, dst any) error {
	m.mu.Lock()
	t := m.tunnels[name]
	if t == nil || t.cmd == nil || !validMetrics(t.metrics) {
		m.mu.Unlock()
		return errors.New("no running tunnel with loopback metrics")
	}
	addr, cmd, key := t.metrics, t.cmd, t.key
	m.mu.Unlock()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+addr+path, nil)
	if err != nil {
		return err
	}
	res, err := m.client.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("wattun metrics returned HTTP %d", res.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, (4<<20)+1))
	if err != nil {
		return err
	}
	var live struct {
		*LiveStats
		Carriers []struct {
			Name  string `json:"name"`
			Muted bool   `json:"muted"`
		} `json:"carriers"`
	}
	if stats, ok := dst.(*LiveStats); ok {
		live.LiveStats = stats
		dst = &live
	}
	if len(data) > 4<<20 || !bytes.HasPrefix(bytes.TrimSpace(data), []byte("{")) || json.Unmarshal(data, dst) != nil {
		return errors.New("invalid wattun metrics response")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if t.cmd != cmd {
		return errors.New("tunnel changed while reading metrics")
	}
	if stats := live.LiveStats; stats != nil {
		stats.MutedCarriers = nil
		for _, leg := range live.Carriers {
			id, dir, suffix := strings.Cut(leg.Name, ":")
			if leg.Muted && (!suffix || dir == "up" || dir == "down") && !strings.Contains(id, "+") && ValidateCarrierExpr(id, false) == nil {
				stats.MutedCarriers = append(stats.MutedCarriers, leg.Name)
			}
		}
		for _, s := range []*string{&stats.Version, &stats.FilterProfile.Mode, &stats.FilterProfile.Verdict} {
			*s = strings.ReplaceAll(*s, key, "[redacted]")
		}
		copy := *stats
		copy.MutedCarriers = slices.Clone(stats.MutedCarriers)
		t.stats = &copy
	}
	return nil
}

func (m *Manager) ScrapeStats(ctx context.Context, name string) (*LiveStats, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	var stats LiveStats
	if err := m.fetchMetrics(ctx, name, "/stats", &stats); err != nil {
		return nil, err
	}
	return &stats, nil
}

func (m *Manager) SpeedTest(ctx context.Context, name, dir string, mb int) (map[string]any, error) {
	if dir != "up" && dir != "down" || mb < 1 || mb > 256 {
		return nil, errors.New("speed test needs up or down and 1..256 MiB")
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	var result map[string]any
	if err := m.fetchMetrics(ctx, name, fmt.Sprintf("/speedtest?dir=%s&mb=%d", dir, mb), &result); err != nil {
		return nil, err
	}
	return result, nil
}

func decodeHistoryPayload(data []byte) ([]HistorySample, error) {
	trimmed := bytes.TrimSpace(data)
	switch {
	case bytes.HasPrefix(trimmed, []byte("[")):
		var samples []HistorySample
		if err := json.Unmarshal(trimmed, &samples); err != nil {
			return nil, errors.New("invalid wattunnel history response")
		}
		if samples == nil {
			return []HistorySample{}, nil
		}
		return samples, nil
	case bytes.HasPrefix(trimmed, []byte("{")):
		var wrapped struct {
			Samples *json.RawMessage `json:"samples"`
			History *json.RawMessage `json:"history"`
		}
		if err := json.Unmarshal(trimmed, &wrapped); err != nil {
			return nil, errors.New("invalid wattunnel history response")
		}
		raw := wrapped.Samples
		if raw == nil {
			raw = wrapped.History
		}
		if raw == nil {
			return nil, errors.New("invalid wattunnel history response")
		}
		rawBytes := bytes.TrimSpace(*raw)
		if bytes.Equal(rawBytes, []byte("null")) {
			return []HistorySample{}, nil
		}
		if !bytes.HasPrefix(rawBytes, []byte("[")) {
			return nil, errors.New("invalid wattunnel history response")
		}
		var samples []HistorySample
		if err := json.Unmarshal(rawBytes, &samples); err != nil {
			return nil, errors.New("invalid wattunnel history response")
		}
		if samples == nil {
			return []HistorySample{}, nil
		}
		return samples, nil
	default:
		return nil, errors.New("invalid wattunnel history response")
	}
}

func (m *Manager) ScrapeHistory(ctx context.Context, name string) ([]HistorySample, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	m.mu.Lock()
	t := m.tunnels[name]
	if t == nil || t.cmd == nil || !validMetrics(t.metrics) {
		m.mu.Unlock()
		return nil, errors.New("no running tunnel with loopback metrics")
	}
	addr, cmd := t.metrics, t.cmd
	m.mu.Unlock()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+addr+"/stats/history", nil)
	if err != nil {
		return nil, errors.New("wattunnel history request failed")
	}
	res, err := m.client.Do(req)
	if err != nil {
		return nil, errors.New("wattunnel history request failed")
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("wattunnel history returned HTTP %d", res.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, (4<<20)+1))
	if err != nil {
		return nil, errors.New("wattunnel history request failed")
	}
	if len(data) > 4<<20 {
		return nil, errors.New("invalid wattunnel history response")
	}
	samples, err := decodeHistoryPayload(data)
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	changed := t.cmd != cmd
	m.mu.Unlock()
	if changed {
		return nil, errors.New("tunnel changed while reading metrics")
	}
	return samples, nil
}

func (m *Manager) ToggleCarrier(ctx context.Context, name, carrier string) (CarrierToggleResult, error) {
	if err := ValidateCarrierID(carrier); err != nil {
		return CarrierToggleResult{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	m.mu.Lock()
	t := m.tunnels[name]
	if t == nil || t.cmd == nil || !validMetrics(t.metrics) {
		m.mu.Unlock()
		return CarrierToggleResult{}, errors.New("no running tunnel with loopback metrics")
	}
	addr, cmd := t.metrics, t.cmd
	m.mu.Unlock()
	endpoint := "http://" + addr + "/carrier/toggle?carrier=" + url.QueryEscape(carrier)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, nil)
	if err != nil {
		return CarrierToggleResult{}, errors.New("wattunnel carrier toggle request failed")
	}
	res, err := m.client.Do(req)
	if err != nil {
		return CarrierToggleResult{}, errors.New("wattunnel carrier toggle request failed")
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return CarrierToggleResult{}, fmt.Errorf("wattunnel carrier toggle returned HTTP %d", res.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, (1<<20)+1))
	if err != nil {
		return CarrierToggleResult{}, errors.New("wattunnel carrier toggle request failed")
	}
	if len(data) > 1<<20 {
		return CarrierToggleResult{}, errToggleResponse
	}
	m.mu.Lock()
	changed := t.cmd != cmd
	m.mu.Unlock()
	if changed {
		return CarrierToggleResult{}, errors.New("tunnel changed while toggling carrier")
	}
	return ParseCarrierToggle(carrier, data)
}

var errToggleResponse = errors.New("invalid wattunnel carrier toggle response")

// ParseCarrierToggle accepts only explicit, consistent outcomes from the engine
// or a remote node. Never forward their carrier, free-form status or extensions.
func ParseCarrierToggle(carrier string, data []byte) (CarrierToggleResult, error) {
	if err := ValidateCarrierID(carrier); err != nil {
		return CarrierToggleResult{}, err
	}
	// Decode fields individually so duplicate keys cannot hide a contradictory
	// state behind encoding/json's normal last-value-wins behavior.
	dec := json.NewDecoder(bytes.NewReader(data))
	if start, err := dec.Token(); err != nil || start != json.Delim('{') {
		return CarrierToggleResult{}, errToggleResponse
	}
	var muted, active bool
	for dec.More() {
		field, err := dec.Token()
		var value json.RawMessage
		if err != nil || dec.Decode(&value) != nil {
			return CarrierToggleResult{}, errToggleResponse
		}
		switch field {
		case "muted", "disabled", "active", "enabled":
			var flag *bool
			if json.Unmarshal(value, &flag) != nil {
				return CarrierToggleResult{}, errToggleResponse
			}
			if flag == nil {
				continue
			}
			isMuted := *flag == (field == "muted" || field == "disabled")
			muted, active = muted || isMuted, active || !isMuted
		case "status", "state":
			var status string
			if json.Unmarshal(value, &status) != nil {
				return CarrierToggleResult{}, errToggleResponse
			}
			switch strings.ToLower(status) {
			case "muted", "disabled":
				muted = true
			case "active", "enabled":
				active = true
			}
		}
	}
	if end, err := dec.Token(); err != nil || end != json.Delim('}') || len(bytes.TrimSpace(data[dec.InputOffset():])) != 0 {
		return CarrierToggleResult{}, errToggleResponse
	}
	if muted == active {
		return CarrierToggleResult{}, errToggleResponse
	}
	out := CarrierToggleResult{Carrier: carrier, Muted: muted, Status: "active"}
	if muted {
		out.Status = "muted"
	}
	return out, nil
}
