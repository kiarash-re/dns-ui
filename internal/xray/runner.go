package xray

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	maxLogLines         = 500
	defaultReadyTimeout = 5 * time.Second
	defaultStopDelay    = 150 * time.Millisecond
	maxDegradedRetries  = 3
)

// Manager supervises the Xray-core subprocess, TUN policy routing, live logs and auto-failover.
type Manager struct {
	dir             string
	geoDir          string
	log             *slog.Logger
	onSave          func(Settings)                                   // legacy callback when failover switches active tag or tests update delays
	onSaveDelays    func(results []TestResult, checkedAt int64) error // optional targeted persistence for delay probe updates
	onSaveActiveTag func(from, to string) error                      // optional targeted persistence for failover active_tag switches
	onFailover      func(from, to string, delayMS int)               // optional callback when failover switches outbound
	pass            string                                           // internal password for local SOCKS5 inbound

	// Optional hooks for deterministic testing (nil in production).
	execCommand      func(name string, args ...string) *exec.Cmd
	installedCheck   func() (string, bool)
	probeFunc        func(ctx context.Context, tag string) TestResult
	readinessCheck   func(ctx context.Context, activeTag string, cfg Settings) error
	stopDelay        time.Duration

	lifecycleMu              sync.Mutex
	mu                       sync.Mutex
	cfg                      Settings
	cmd                      *exec.Cmd
	cmdDone                  chan struct{}
	cancelRun                context.CancelFunc
	running                  bool
	recovering               bool
	degraded                 bool
	degradedRetries          int
	settingsRev              uint64
	started                  time.Time
	activeTag                string
	failoverTag              string
	lastErr                  string
	restarts                 int
	stopping                 bool
	installedChecked         bool
	installedVer             string
	installedOK              bool
	workingValid             bool
	workingCfg               Settings
	workingFailoverTag       string
	workingActiveTag         string
	workingConfigBytes       []byte
	readyTimeout             time.Duration
	failoverIntervalOverride time.Duration

	logMu    sync.Mutex
	logLines []LogLine
}

// NewManager creates an Xray manager storing its binary and generated config under dir/xray.
func NewManager(dataDir, geoDir string, log *slog.Logger, onSave func(Settings)) *Manager {
	var b [16]byte
	rand.Read(b[:])
	return &Manager{
		dir:    filepath.Join(dataDir, "xray"),
		geoDir: geoDir,
		log:    log,
		onSave: onSave,
		pass:   hex.EncodeToString(b[:]),
		cfg:    DefaultSettings(),
	}
}

func (m *Manager) Dir() string        { return m.dir }
func (m *Manager) BinPath() string    { return filepath.Join(m.dir, "xray") }
func (m *Manager) ConfigPath() string { return filepath.Join(m.dir, "config.json") }

// SetOnFailover registers a callback invoked whenever automatic failover switches outbounds.
func (m *Manager) SetOnFailover(fn func(from, to string, delayMS int)) {
	m.mu.Lock()
	m.onFailover = fn
	m.mu.Unlock()
}

// SetOnSaveDelays registers a targeted persistence callback for delay test updates.
// When set, TestAll uses it instead of the full-settings onSave callback.
func (m *Manager) SetOnSaveDelays(fn func(results []TestResult, checkedAt int64) error) {
	m.mu.Lock()
	m.onSaveDelays = fn
	m.mu.Unlock()
}

// SetOnSaveActiveTag registers a targeted persistence callback for failover active_tag switches.
// When set, failover uses it instead of the full-settings onSave callback.
func (m *Manager) SetOnSaveActiveTag(fn func(from, to string) error) {
	m.mu.Lock()
	m.onSaveActiveTag = fn
	m.mu.Unlock()
}

func cloneSettings(s Settings) Settings {
	cp := s
	cp.Outbounds = append([]Outbound(nil), s.Outbounds...)
	cp.Subscriptions = append([]Subscription(nil), s.Subscriptions...)
	return cp
}

func (m *Manager) effectiveReadyTimeout() time.Duration {
	m.mu.Lock()
	d := m.readyTimeout
	m.mu.Unlock()
	if d > 0 {
		return d
	}
	return defaultReadyTimeout
}

func (m *Manager) isStopping() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.stopping
}

// EffectiveConfigHash returns a deterministic SHA-256 hash of cfg with volatile fields
// (DelayMS, LastCheck, LastError, Subscriptions, MirrorURL) stripped so remote nodes do not
// restart Xray when delay tests or subscription syncs update metadata.
func EffectiveConfigHash(cfg Settings) string {
	cfg.Normalize()
	cfg.MirrorURL = ""
	cfg.Subscriptions = nil
	obs := make([]Outbound, len(cfg.Outbounds))
	for i, o := range cfg.Outbounds {
		o.DelayMS = 0
		o.LastCheck = 0
		o.LastError = ""
		obs[i] = o
	}
	cfg.Outbounds = obs
	b, _ := json.Marshal(cfg)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// Apply stores new settings and starts, stops or restarts Xray accordingly.
// Candidate settings are validated before stopping an active process; if startup
// or readiness verification fails, the previous working configuration is restored
// or explicit recovery mode is entered.
func (m *Manager) Apply(cfg Settings) error {
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()
	cfg.Normalize()
	cfg = cloneSettings(cfg)

	m.mu.Lock()
	oldTUN := m.cfg.TUNName
	prevRunning := m.running
	prevWorkingValid := m.workingValid
	prevWorkingCfg := cloneSettings(m.workingCfg)
	prevWorkingFailoverTag := m.workingFailoverTag
	prevWorkingActiveTag := m.workingActiveTag
	prevWorkingBytes := append([]byte(nil), m.workingConfigBytes...)
	m.mu.Unlock()

	if !cfg.Enabled {
		if oldTUN != "" && oldTUN != cfg.TUNName {
			CleanupTUNRoute(oldTUN)
		}
		m.stopLocked()
		m.mu.Lock()
		m.cfg = cfg
		m.failoverTag = ""
		m.activeTag = ""
		m.recovering = false
		m.lastErr = ""
		m.mu.Unlock()
		return nil
	}

	// Validate candidate BEFORE stopping a running process or replacing config.json.
	data, activeTag, err := m.buildAndValidateCandidate(cfg, "")
	if err != nil {
		m.mu.Lock()
		if !prevRunning && !prevWorkingValid {
			m.cfg = cfg
			m.failoverTag = ""
			m.stopping = false
			m.recovering = true
		}
		m.lastErr = err.Error()
		m.mu.Unlock()
		return err
	}

	if oldTUN != "" && oldTUN != cfg.TUNName {
		CleanupTUNRoute(oldTUN)
	}
	m.stopLocked()

	if err := m.startCandidateLocked(cfg, "", data, activeTag); err != nil {
		if prevWorkingValid {
			if cfg.TUNName != "" && cfg.TUNName != prevWorkingCfg.TUNName {
				CleanupTUNRoute(cfg.TUNName)
			}
			return m.rollbackToWorkingLocked(prevWorkingCfg, prevWorkingFailoverTag, prevWorkingActiveTag, prevWorkingBytes, err)
		}
		m.mu.Lock()
		m.cfg = cfg
		m.failoverTag = ""
		m.running = false
		m.stopping = false
		m.recovering = true
		m.lastErr = err.Error()
		m.mu.Unlock()
		return err
	}
	return nil
}

// Settings returns a deep copy of the current settings.
func (m *Manager) Settings() Settings {
	m.mu.Lock()
	defer m.mu.Unlock()
	return cloneSettings(m.cfg)
}

func (m *Manager) buildForStart(cfg Settings, failoverTag string) ([]byte, string, error) {
	cfg.Normalize()
	buildCfg := cloneSettings(cfg)
	if (buildCfg.ActiveTag == "" || buildCfg.ActiveTag == "auto") && failoverTag != "" {
		for _, o := range buildCfg.Outbounds {
			if o.Enabled && o.Tag == failoverTag && len(o.RawJSON) > 0 {
				buildCfg.ActiveTag = failoverTag
				break
			}
		}
	}
	return BuildConfig(buildCfg, m.pass)
}

func (m *Manager) validateConfigBytes(data []byte) error {
	if _, ok := m.InstalledVersion(); !ok {
		return errors.New("Xray-core binary is not installed yet (install a version from the Xray page)")
	}
	if err := os.MkdirAll(m.dir, 0o700); err != nil {
		return err
	}
	tf, err := os.CreateTemp(m.dir, "config.test.*.json")
	if err != nil {
		return err
	}
	tmp := tf.Name()
	defer os.Remove(tmp)
	if err := tf.Chmod(0o600); err != nil {
		_ = tf.Close()
		return err
	}
	if _, err := tf.Write(prepareConfigForTest(data)); err != nil {
		_ = tf.Close()
		return err
	}
	if err := tf.Close(); err != nil {
		return err
	}
	cmd := exec.Command(m.BinPath(), "run", "-test", "-c", tmp)
	cmd.Env = append(os.Environ(), "XRAY_LOCATION_ASSET="+m.geoDir)
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			msg = err.Error()
		}
		return fmt.Errorf("xray config test failed: %s", msg)
	}
	return nil
}

// prepareConfigForTest neutralizes kernel TUN interface collisions when running
// `xray run -test` alongside a live Xray instance (e.g. during failover checks or reloads).
func prepareConfigForTest(data []byte) []byte {
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		return data
	}
	changed := false
	if inbounds, ok := doc["inbounds"].([]any); ok {
		for i, raw := range inbounds {
			inb, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			if proto, _ := inb["protocol"].(string); strings.EqualFold(proto, "tun") {
				if settings, ok := inb["settings"].(map[string]any); ok {
					settings["name"] = fmt.Sprintf("xrt%d_%d", os.Getpid()%10000, i)
					changed = true
				}
			}
		}
	}
	if outbounds, ok := doc["outbounds"].([]any); ok {
		for _, raw := range outbounds {
			outb, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			if proto, _ := outb["protocol"].(string); strings.EqualFold(proto, "wireguard") {
				if settings, ok := outb["settings"].(map[string]any); ok {
					settings["kernelMode"] = false
					changed = true
				}
			}
		}
	}
	if !changed {
		return data
	}
	out, err := json.Marshal(doc)
	if err != nil {
		return data
	}
	return out
}

func (m *Manager) buildAndValidateCandidate(cfg Settings, failoverTag string) ([]byte, string, error) {
	if _, ok := m.InstalledVersion(); !ok {
		return nil, "", errors.New("Xray-core binary is not installed yet (install a version from the Xray page)")
	}
	data, activeTag, err := m.buildForStart(cfg, failoverTag)
	if err != nil {
		return nil, "", err
	}
	if err := m.validateConfigBytes(data); err != nil {
		return nil, "", err
	}
	return data, activeTag, nil
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tf, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmp := tf.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmp)
		}
	}()
	if err := tf.Chmod(perm); err != nil {
		_ = tf.Close()
		return err
	}
	if _, err := tf.Write(data); err != nil {
		_ = tf.Close()
		return err
	}
	if err := tf.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// ValidateConfig checks cfg with `xray run -test` without touching the running process.
func (m *Manager) ValidateConfig(cfg Settings) error {
	data, _, err := BuildConfig(cfg, m.pass)
	if err != nil {
		return err
	}
	if _, ok := m.InstalledVersion(); !ok {
		// Binary not installed yet; JSON structure is already validated by BuildConfig.
		return nil
	}
	return m.validateConfigBytes(data)
}

// Start launches the Xray-core subprocess, verifies SOCKS5 readiness and sets up TUN policy routing.
func (m *Manager) Start() error {
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()
	return m.startLocked()
}

func (m *Manager) startLocked() error {
	m.mu.Lock()
	if m.running {
		m.mu.Unlock()
		return nil
	}
	cfg := cloneSettings(m.cfg)
	failoverTag := m.failoverTag
	prevWorkingValid := m.workingValid
	prevWorkingCfg := cloneSettings(m.workingCfg)
	prevWorkingFailoverTag := m.workingFailoverTag
	prevWorkingActiveTag := m.workingActiveTag
	prevWorkingBytes := append([]byte(nil), m.workingConfigBytes...)
	m.mu.Unlock()

	data, activeTag, err := m.buildAndValidateCandidate(cfg, failoverTag)
	if err != nil {
		m.mu.Lock()
		m.lastErr = err.Error()
		if cfg.Enabled {
			m.stopping = false
			m.recovering = true
		}
		m.mu.Unlock()
		return err
	}
	if err := m.startCandidateLocked(cfg, failoverTag, data, activeTag); err != nil {
		if prevWorkingValid && (failoverTag != prevWorkingFailoverTag || EffectiveConfigHash(cfg) != EffectiveConfigHash(prevWorkingCfg)) {
			return m.rollbackToWorkingLocked(prevWorkingCfg, prevWorkingFailoverTag, prevWorkingActiveTag, prevWorkingBytes, err)
		}
		m.mu.Lock()
		m.running = false
		m.stopping = false
		if cfg.Enabled {
			m.recovering = true
		}
		m.lastErr = err.Error()
		m.mu.Unlock()
		return err
	}
	return nil
}

// startCandidateLocked writes data to ConfigPath, spawns Xray, verifies readiness,
// commits working state, and starts the crash supervisor. Caller holds lifecycleMu.
func (m *Manager) startCandidateLocked(cfg Settings, failoverTag string, data []byte, activeTag string) error {
	if err := writeFileAtomic(m.ConfigPath(), data, 0o600); err != nil {
		return err
	}

	ctx, cancel := context.WithCancel(context.Background())
	m.mu.Lock()
	prevCancel := m.cancelRun
	m.cancelRun = cancel
	m.stopping = false
	m.mu.Unlock()
	if prevCancel != nil {
		prevCancel()
	}

	cmd, doneCh, err := m.spawnOnce(ctx, cfg)
	if err != nil {
		cancel()
		m.mu.Lock()
		if m.cancelRun != nil {
			m.cancelRun = nil
		}
		m.mu.Unlock()
		return err
	}

	if err := m.waitReady(ctx, cmd, doneCh, cfg, activeTag); err != nil {
		m.stopLocked()
		m.mu.Lock()
		m.stopping = false
		m.mu.Unlock()
		return err
	}

	m.mu.Lock()
	if m.cmd != cmd || m.stopping {
		m.mu.Unlock()
		cancel()
		return errors.New("xray stopped during startup")
	}
	m.cfg = cloneSettings(cfg)
	m.failoverTag = failoverTag
	m.activeTag = activeTag
	m.running = true
	m.recovering = false
	m.lastErr = ""
	m.workingValid = true
	m.workingCfg = cloneSettings(cfg)
	m.workingFailoverTag = failoverTag
	m.workingActiveTag = activeTag
	m.workingConfigBytes = append([]byte(nil), data...)
	m.mu.Unlock()

	go m.supervise(ctx)
	return nil
}

// rollbackToWorkingLocked restores the previous working config after a failed start/switch.
// If rollback also fails, it retains the working config on disk and enters explicit recovery mode.
// Caller holds lifecycleMu.
func (m *Manager) rollbackToWorkingLocked(prevCfg Settings, prevFailoverTag, prevActiveTag string, prevBytes []byte, cause error) error {
	data := prevBytes
	activeTag := prevActiveTag
	if len(data) == 0 {
		var err error
		data, activeTag, err = m.buildForStart(prevCfg, prevFailoverTag)
		if err != nil {
			m.mu.Lock()
			m.cfg = cloneSettings(prevCfg)
			m.failoverTag = prevFailoverTag
			m.activeTag = prevActiveTag
			m.running = false
			m.stopping = false
			m.recovering = true
			m.lastErr = fmt.Sprintf("%v; rollback config rebuild failed: %v", cause, err)
			m.mu.Unlock()
			return fmt.Errorf("%w; rollback failed: %v", cause, err)
		}
	}
	if err := m.startCandidateLocked(prevCfg, prevFailoverTag, data, activeTag); err != nil {
		_ = writeFileAtomic(m.ConfigPath(), data, 0o600)
		m.mu.Lock()
		m.cfg = cloneSettings(prevCfg)
		m.failoverTag = prevFailoverTag
		m.activeTag = activeTag
		m.running = false
		m.stopping = false
		m.recovering = true
		m.lastErr = fmt.Sprintf("%v; rollback to %s failed: %v", cause, activeTag, err)
		m.mu.Unlock()
		m.appendLog(fmt.Sprintf("[dns-ui] xray rollback to %s failed; entering recovery mode: %v", activeTag, err))
		return fmt.Errorf("%w; rollback to %s failed: %v", cause, activeTag, err)
	}
	msg := fmt.Sprintf("%v (restored previous working config %s)", cause, activeTag)
	m.setErr(msg)
	m.appendLog("[dns-ui] " + msg)
	return fmt.Errorf("%w (restored previous working config %s)", cause, activeTag)
}

func (m *Manager) spawnOnce(ctx context.Context, cfg Settings) (*exec.Cmd, <-chan struct{}, error) {
	cmd := exec.Command(m.BinPath(), "run", "-c", m.ConfigPath())
	cmd.Env = append(os.Environ(), "XRAY_LOCATION_ASSET="+m.geoDir)
	pr, pw := io.Pipe()
	cmd.Stdout = pw
	cmd.Stderr = pw
	if err := cmd.Start(); err != nil {
		pw.Close()
		pr.Close()
		return nil, nil, fmt.Errorf("start xray: %w", err)
	}

	done := make(chan struct{})
	m.mu.Lock()
	m.cmd = cmd
	m.cmdDone = done
	m.started = time.Now()
	m.mu.Unlock()

	go func() {
		defer pr.Close()
		sc := bufio.NewScanner(pr)
		sc.Buffer(make([]byte, 0, 64*1024), 512*1024)
		for sc.Scan() {
			m.appendLog(sc.Text())
		}
	}()

	// Configure TUN policy routing in background once the device comes up.
	go func() {
		if err := SetupTUNRouteContext(ctx, cfg.TUNName, cfg.TUNAddr); err != nil {
			if ctx.Err() != nil {
				return
			}
			m.appendLog("[dns-ui] TUN setup warning: " + err.Error())
			if m.log != nil {
				m.log.Warn("xray TUN setup", "comp", "xray", "err", err)
			}
		} else {
			m.appendLog(fmt.Sprintf("[dns-ui] TUN %s ready (%s), policy table %d active", cfg.TUNName, cfg.TUNAddr, RouteTable))
		}
	}()

	go func() {
		err := cmd.Wait()
		pw.Close()
		var unexpected bool
		m.mu.Lock()
		if m.cmd == cmd {
			unexpected = !m.stopping
			m.running = false
			m.cmd = nil
			m.cmdDone = nil
			if unexpected {
				if err != nil {
					m.lastErr = "xray exited: " + err.Error()
				} else {
					m.lastErr = "xray exited unexpectedly"
				}
			}
		}
		m.mu.Unlock()
		close(done)
		if unexpected {
			m.appendLog(fmt.Sprintf("[dns-ui] xray process exited: %v", err))
		}
	}()

	return cmd, done, nil
}

func (m *Manager) waitReady(ctx context.Context, cmd *exec.Cmd, doneCh <-chan struct{}, cfg Settings, activeTag string) error {
	timeout := m.effectiveReadyTimeout()
	deadline := time.Now().Add(timeout)
	proxyAddr := fmt.Sprintf("127.0.0.1:%d", cfg.SocksPort)
	user := activeTag
	if user == "" {
		user = "__active__"
	}
	var lastProbeErr error
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-doneCh:
			m.mu.Lock()
			errMsg := m.lastErr
			m.mu.Unlock()
			if errMsg != "" {
				return fmt.Errorf("xray exited before ready: %s", errMsg)
			}
			return errors.New("xray exited before becoming ready")
		default:
		}

		remaining := time.Until(deadline)
		if remaining <= 0 {
			if lastProbeErr != nil {
				return fmt.Errorf("xray not ready on %s within %s: %w", proxyAddr, timeout, lastProbeErr)
			}
			return fmt.Errorf("xray not ready on %s within %s", proxyAddr, timeout)
		}

		probeTimeout := 250 * time.Millisecond
		if remaining < probeTimeout {
			probeTimeout = remaining
		}
		pctx, pcancel := context.WithTimeout(ctx, probeTimeout)
		err := probeSOCKS5Ready(pctx, proxyAddr, user, m.pass)
		pcancel()
		if err == nil {
			// Ensure process is still alive after answering the readiness probe.
			select {
			case <-doneCh:
				return errors.New("xray exited immediately after readiness check")
			default:
				return nil
			}
		}
		lastProbeErr = err

		wait := 50 * time.Millisecond
		if rem := time.Until(deadline); rem < wait {
			wait = rem
		}
		if wait <= 0 {
			continue
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-doneCh:
			continue
		case <-time.After(wait):
		}
	}
}

func probeSOCKS5Ready(ctx context.Context, proxyAddr, user, pass string) error {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(500 * time.Millisecond))
	}
	// 1. Greeting: version 5, 1 method: username/password (0x02)
	if _, err := conn.Write([]byte{0x05, 0x01, 0x02}); err != nil {
		return err
	}
	var resp [2]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		return err
	}
	if resp[0] != 0x05 || resp[1] != 0x02 {
		return errors.New("socks5 auth negotiation failed")
	}
	// 2. RFC 1929 Username/Password auth
	auth := make([]byte, 0, 3+len(user)+len(pass))
	auth = append(auth, 0x01, byte(len(user)))
	auth = append(auth, user...)
	auth = append(auth, byte(len(pass)))
	auth = append(auth, pass...)
	if _, err := conn.Write(auth); err != nil {
		return err
	}
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		return err
	}
	if resp[1] != 0x00 {
		return errors.New("socks5 authentication failed")
	}
	return nil
}

// supervise restarts Xray automatically with backoff if it crashes unexpectedly.
func (m *Manager) supervise(ctx context.Context) {
	backoff := 2 * time.Second
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			m.mu.Lock()
			running := m.running
			stopping := m.stopping
			enabled := m.cfg.Enabled
			m.mu.Unlock()
			if stopping || !enabled || running {
				if running {
					backoff = 2 * time.Second
				}
				continue
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
			}

			m.lifecycleMu.Lock()
			if ctx.Err() != nil {
				m.lifecycleMu.Unlock()
				return
			}
			m.mu.Lock()
			if m.stopping || m.running || !m.cfg.Enabled {
				m.mu.Unlock()
				m.lifecycleMu.Unlock()
				continue
			}
			m.restarts++
			cfg := cloneSettings(m.cfg)
			activeTag := m.activeTag
			if m.workingValid && len(m.workingConfigBytes) > 0 {
				cfg = cloneSettings(m.workingCfg)
				activeTag = m.workingActiveTag
				_ = writeFileAtomic(m.ConfigPath(), m.workingConfigBytes, 0o600)
			}
			m.mu.Unlock()

			m.appendLog(fmt.Sprintf("[dns-ui] auto-restarting xray (backoff %s)...", backoff))
			cmd, doneCh, err := m.spawnOnce(ctx, cfg)
			if err == nil {
				err = m.waitReady(ctx, cmd, doneCh, cfg, activeTag)
				if err != nil {
					m.killCmdAndWait(cmd, doneCh)
				}
			}
			if err != nil {
				m.mu.Lock()
				m.running = false
				m.recovering = true
				m.lastErr = err.Error()
				m.mu.Unlock()
				if backoff < 30*time.Second {
					backoff *= 2
				}
			} else {
				m.mu.Lock()
				if m.cmd == cmd && !m.stopping {
					m.running = true
					m.recovering = false
					m.lastErr = ""
				}
				m.mu.Unlock()
				backoff = 2 * time.Second
			}
			m.lifecycleMu.Unlock()
		}
	}
}

func (m *Manager) killCmdAndWait(cmd *exec.Cmd, doneCh <-chan struct{}) {
	m.mu.Lock()
	if m.cmd == cmd {
		m.running = false
		m.cmd = nil
		m.cmdDone = nil
	}
	m.mu.Unlock()
	if cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Kill()
	}
	if doneCh != nil {
		select {
		case <-doneCh:
		case <-time.After(2 * time.Second):
		}
	}
}

// Stop shuts down Xray-core and cleans up TUN policy routing.
func (m *Manager) Stop() {
	// Cancel any active supervision/readiness wait before acquiring lifecycleMu.
	m.mu.Lock()
	cancel := m.cancelRun
	m.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()
	m.stopLocked()
}

func (m *Manager) stopLocked() {
	m.mu.Lock()
	m.stopping = true
	m.recovering = false
	cancel := m.cancelRun
	cmd := m.cmd
	doneCh := m.cmdDone
	tunName := m.cfg.TUNName
	m.cancelRun = nil
	m.running = false
	m.cmd = nil
	m.cmdDone = nil
	m.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Kill()
	}
	if doneCh != nil {
		select {
		case <-doneCh:
		case <-time.After(2 * time.Second):
		}
	}
	CleanupTUNRoute(tunName)
}

// Restart validates, stops and starts Xray-core with the latest settings.
// Validation runs before stopping the active process; startup/readiness failures
// restore the previous working configuration or enter explicit recovery mode.
func (m *Manager) Restart() error {
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()

	m.mu.Lock()
	cfg := cloneSettings(m.cfg)
	failoverTag := m.failoverTag
	prevWorkingValid := m.workingValid
	prevWorkingCfg := cloneSettings(m.workingCfg)
	prevWorkingFailoverTag := m.workingFailoverTag
	prevWorkingActiveTag := m.workingActiveTag
	prevWorkingBytes := append([]byte(nil), m.workingConfigBytes...)
	m.mu.Unlock()

	data, activeTag, err := m.buildAndValidateCandidate(cfg, failoverTag)
	if err != nil {
		m.setErr(err.Error())
		return err
	}

	m.stopLocked()

	if err := m.startCandidateLocked(cfg, failoverTag, data, activeTag); err != nil {
		if prevWorkingValid {
			return m.rollbackToWorkingLocked(prevWorkingCfg, prevWorkingFailoverTag, prevWorkingActiveTag, prevWorkingBytes, err)
		}
		m.mu.Lock()
		m.running = false
		m.stopping = false
		if cfg.Enabled {
			m.recovering = true
		}
		m.lastErr = err.Error()
		m.mu.Unlock()
		return err
	}
	return nil
}

// ActiveTag reports the outbound currently selected for the TUN inbound.
func (m *Manager) ActiveTag() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.activeTag
}

// Status returns the current runtime state of Xray-core.
func (m *Manager) Status() Status {
	ver, installed := m.InstalledVersion()
	m.mu.Lock()
	defer m.mu.Unlock()
	st := Status{
		Installed:  installed,
		Version:    ver,
		Running:    m.running,
		Recovering: m.recovering,
		ActiveTag:  m.activeTag,
		Error:      m.lastErr,
		TUNName:    m.cfg.TUNName,
		TUNUp:      IsTUNUp(m.cfg.TUNName),
		SocksAddr:  fmt.Sprintf("127.0.0.1:%d", m.cfg.SocksPort),
		Restarts:   m.restarts,
	}
	if m.running && m.cmd != nil && m.cmd.Process != nil {
		st.PID = m.cmd.Process.Pid
		st.Started = m.started.Unix()
	}
	return st
}

// Logs returns the last n captured Xray log lines.
func (m *Manager) Logs(n int) []LogLine {
	m.logMu.Lock()
	defer m.logMu.Unlock()
	if n <= 0 || n > len(m.logLines) {
		n = len(m.logLines)
	}
	out := make([]LogLine, n)
	copy(out, m.logLines[len(m.logLines)-n:])
	return out
}

func (m *Manager) appendLog(line string) {
	line = strings.TrimSpace(line)
	if line == "" {
		return
	}
	m.logMu.Lock()
	m.logLines = append(m.logLines, LogLine{TS: time.Now().UnixMilli(), Line: line})
	if len(m.logLines) > maxLogLines {
		m.logLines = m.logLines[len(m.logLines)-maxLogLines:]
	}
	m.logMu.Unlock()
}

func (m *Manager) setErr(s string) {
	m.mu.Lock()
	m.lastErr = s
	m.mu.Unlock()
}

// Dial connects to targetAddr through the specified Xray outbound.
func (m *Manager) Dial(ctx context.Context, tag, targetAddr string) (net.Conn, error) {
	conn, _, err := m.DialWithOutbound(ctx, tag, targetAddr)
	return conn, err
}

// DialWithOutbound also returns the concrete outbound used for accounting.
func (m *Manager) DialWithOutbound(ctx context.Context, tag, targetAddr string) (net.Conn, string, error) {
	m.mu.Lock()
	running, socksPort, pass, active := m.running, m.cfg.SocksPort, m.pass, m.activeTag
	m.mu.Unlock()
	if !running {
		return nil, "", errors.New("xray is not running")
	}
	if tag == "" || tag == "auto" || tag == "__active__" {
		tag = active
	}
	user := tag
	if user == "" {
		user = "__active__"
	}
	conn, err := dialSOCKS5(ctx, fmt.Sprintf("127.0.0.1:%d", socksPort), user, pass, targetAddr)
	if err != nil {
		return nil, "", err
	}
	return conn, tag, nil
}

// dialSOCKS5 is a minimal RFC 1928 + RFC 1929 SOCKS5 TCP client using only the Go stdlib.
func dialSOCKS5(ctx context.Context, proxyAddr, user, pass, targetAddr string) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(targetAddr)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return nil, fmt.Errorf("invalid port %q", portStr)
	}

	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, err
	}
	if dl, ok := ctx.Deadline(); ok {
		conn.SetDeadline(dl)
	} else {
		conn.SetDeadline(time.Now().Add(10 * time.Second))
	}

	// 1. Greeting: version 5, 1 method: username/password (0x02)
	if _, err := conn.Write([]byte{0x05, 0x01, 0x02}); err != nil {
		conn.Close()
		return nil, err
	}
	var resp [2]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil || resp[0] != 0x05 || resp[1] != 0x02 {
		conn.Close()
		return nil, errors.New("socks5 auth negotiation failed")
	}

	// 2. RFC 1929 Username/Password auth
	auth := make([]byte, 0, 3+len(user)+len(pass))
	auth = append(auth, 0x01, byte(len(user)))
	auth = append(auth, user...)
	auth = append(auth, byte(len(pass)))
	auth = append(auth, pass...)
	if _, err := conn.Write(auth); err != nil {
		conn.Close()
		return nil, err
	}
	if _, err := io.ReadFull(conn, resp[:]); err != nil || resp[1] != 0x00 {
		conn.Close()
		return nil, errors.New("socks5 authentication failed")
	}

	// 3. CONNECT request
	req := []byte{0x05, 0x01, 0x00}
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			req = append(req, 0x01)
			req = append(req, ip4...)
		} else {
			req = append(req, 0x04)
			req = append(req, ip.To16()...)
		}
	} else {
		if len(host) > 255 {
			conn.Close()
			return nil, errors.New("hostname too long")
		}
		req = append(req, 0x03, byte(len(host)))
		req = append(req, host...)
	}
	var pb [2]byte
	binary.BigEndian.PutUint16(pb[:], uint16(port))
	req = append(req, pb[:]...)
	if _, err := conn.Write(req); err != nil {
		conn.Close()
		return nil, err
	}

	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		conn.Close()
		return nil, err
	}
	if hdr[0] != 0x05 || hdr[1] != 0x00 {
		conn.Close()
		return nil, fmt.Errorf("socks5 connect error code 0x%02x", hdr[1])
	}
	// Drain bound address.
	switch hdr[3] {
	case 0x01:
		_, err = io.ReadFull(conn, make([]byte, 4+2))
	case 0x04:
		_, err = io.ReadFull(conn, make([]byte, 16+2))
	case 0x03:
		var l [1]byte
		if _, err = io.ReadFull(conn, l[:]); err == nil {
			_, err = io.ReadFull(conn, make([]byte, int(l[0])+2))
		}
	}
	if err != nil {
		conn.Close()
		return nil, err
	}
	conn.SetDeadline(time.Time{})
	return conn, nil
}
