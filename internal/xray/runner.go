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

const maxLogLines = 500

// Manager supervises the Xray-core subprocess, TUN policy routing, live logs and auto-failover.
type Manager struct {
	dir        string
	geoDir     string
	log        *slog.Logger
	onSave     func(Settings)                     // optional callback when failover switches active tag or tests update delays
	onFailover func(from, to string, delayMS int) // optional callback when failover switches outbound
	pass       string                             // internal password for local SOCKS5 inbound

	lifecycleMu      sync.Mutex
	mu               sync.Mutex
	cfg              Settings
	cmd              *exec.Cmd
	cancelRun        context.CancelFunc
	running          bool
	started          time.Time
	activeTag        string
	failoverTag      string
	lastErr          string
	restarts         int
	stopping         bool
	installedChecked bool
	installedVer     string
	installedOK      bool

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
func (m *Manager) Apply(cfg Settings) error {
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()
	cfg.Normalize()
	cfg.Outbounds = append([]Outbound(nil), cfg.Outbounds...)
	cfg.Subscriptions = append([]Subscription(nil), cfg.Subscriptions...)
	m.mu.Lock()
	oldTUN := m.cfg.TUNName
	m.cfg = cfg
	m.failoverTag = ""
	m.mu.Unlock()
	if oldTUN != "" && oldTUN != cfg.TUNName {
		CleanupTUNRoute(oldTUN)
	}
	if !cfg.Enabled {
		m.stopLocked()
		return nil
	}
	m.stopLocked()
	time.Sleep(150 * time.Millisecond)
	return m.startLocked()
}

// Settings returns a deep copy of the current settings.
func (m *Manager) Settings() Settings {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := m.cfg
	cp.Outbounds = append([]Outbound(nil), m.cfg.Outbounds...)
	cp.Subscriptions = append([]Subscription(nil), m.cfg.Subscriptions...)
	return cp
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
	if _, err := tf.Write(data); err != nil {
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

// Start launches the Xray-core subprocess and sets up TUN policy routing.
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
	cfg := m.cfg
	cfg.Outbounds = append([]Outbound(nil), m.cfg.Outbounds...)
	cfg.Subscriptions = append([]Subscription(nil), m.cfg.Subscriptions...)
	failoverTag := m.failoverTag
	m.mu.Unlock()

	if _, ok := m.InstalledVersion(); !ok {
		err := errors.New("Xray-core binary is not installed yet (install a version from the Xray page)")
		m.setErr(err.Error())
		return err
	}
	buildCfg := cfg
	if (buildCfg.ActiveTag == "" || buildCfg.ActiveTag == "auto") && failoverTag != "" {
		for _, o := range buildCfg.Outbounds {
			if o.Enabled && o.Tag == failoverTag && len(o.RawJSON) > 0 {
				buildCfg.ActiveTag = failoverTag
				break
			}
		}
	}
	data, activeTag, err := BuildConfig(buildCfg, m.pass)
	if err != nil {
		m.setErr(err.Error())
		return err
	}
	if err := os.MkdirAll(m.dir, 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(m.ConfigPath(), data, 0o600); err != nil {
		return err
	}

	ctx, cancel := context.WithCancel(context.Background())
	m.mu.Lock()
	m.cancelRun = cancel
	m.activeTag = activeTag
	m.stopping = false
	m.lastErr = ""
	m.mu.Unlock()

	if err := m.spawnOnce(ctx, cfg); err != nil {
		cancel()
		m.setErr(err.Error())
		return err
	}
	go m.supervise(ctx)
	return nil
}

func (m *Manager) spawnOnce(ctx context.Context, cfg Settings) error {
	cmd := exec.Command(m.BinPath(), "run", "-c", m.ConfigPath())
	cmd.Env = append(os.Environ(), "XRAY_LOCATION_ASSET="+m.geoDir)
	pr, pw := io.Pipe()
	cmd.Stdout = pw
	cmd.Stderr = pw
	if err := cmd.Start(); err != nil {
		pw.Close()
		pr.Close()
		return fmt.Errorf("start xray: %w", err)
	}

	m.mu.Lock()
	m.cmd = cmd
	m.running = true
	m.started = time.Now()
	m.lastErr = ""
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
		m.mu.Lock()
		wasStopping := m.stopping
		if m.cmd == cmd {
			m.running = false
			m.cmd = nil
			if !wasStopping && err != nil {
				m.lastErr = "xray exited: " + err.Error()
			}
		}
		m.mu.Unlock()
		if !wasStopping {
			m.appendLog(fmt.Sprintf("[dns-ui] xray process exited: %v", err))
		}
	}()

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
			cfg := m.cfg
			m.mu.Unlock()
			if stopping || !cfg.Enabled || running {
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
			m.mu.Lock()
			if m.stopping || m.running || !m.cfg.Enabled {
				m.mu.Unlock()
				continue
			}
			m.restarts++
			cfg = m.cfg
			m.mu.Unlock()
			m.appendLog(fmt.Sprintf("[dns-ui] auto-restarting xray (backoff %s)...", backoff))
			if err := m.spawnOnce(ctx, cfg); err != nil {
				m.setErr(err.Error())
				if backoff < 30*time.Second {
					backoff *= 2
				}
			}
		}
	}
}

// Stop shuts down Xray-core and cleans up TUN policy routing.
func (m *Manager) Stop() {
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()
	m.stopLocked()
}

func (m *Manager) stopLocked() {
	m.mu.Lock()
	m.stopping = true
	cancel := m.cancelRun
	cmd := m.cmd
	tunName := m.cfg.TUNName
	m.cancelRun = nil
	m.running = false
	m.cmd = nil
	m.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Kill()
	}
	CleanupTUNRoute(tunName)
}

// Restart stops and starts Xray-core with the latest settings.
func (m *Manager) Restart() error {
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()
	m.stopLocked()
	time.Sleep(150 * time.Millisecond)
	return m.startLocked()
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
		Installed: installed,
		Version:   ver,
		Running:   m.running,
		ActiveTag: m.activeTag,
		Error:     m.lastErr,
		TUNName:   m.cfg.TUNName,
		TUNUp:     IsTUNUp(m.cfg.TUNName),
		SocksAddr: fmt.Sprintf("127.0.0.1:%d", m.cfg.SocksPort),
		Restarts:  m.restarts,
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
