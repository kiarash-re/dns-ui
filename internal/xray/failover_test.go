package xray

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type fakeXrayControl struct {
	FailTestTags    []string `json:"fail_test_tags"`
	FailStartTags   []string `json:"fail_start_tags"`
	HangStartTags   []string `json:"hang_start_tags"`
	FailConnectTags []string `json:"fail_connect_tags"`
}

func writeFakeControl(t *testing.T, path string, ctrl fakeXrayControl) {
	t.Helper()
	b, err := json.Marshal(ctrl)
	if err != nil {
		t.Fatalf("marshal control: %v", err)
	}
	if err := writeFileAtomic(path, b, 0o600); err != nil {
		t.Fatalf("write control: %v", err)
	}
}

func readFakeControl(path string) fakeXrayControl {
	b, err := os.ReadFile(path)
	if err != nil {
		return fakeXrayControl{}
	}
	var c fakeXrayControl
	_ = json.Unmarshal(b, &c)
	return c
}

// TestFakeXrayHelper is invoked as a subprocess by tests via a thin shell wrapper
// installed at Manager.BinPath(). It never runs during normal `go test` unless
// FAKE_XRAY_CTRL is set.
func TestFakeXrayHelper(t *testing.T) {
	ctrlPath := os.Getenv("FAKE_XRAY_CTRL")
	if ctrlPath == "" {
		return
	}
	args := os.Args
	sep := -1
	for i, a := range args {
		if a == "--" {
			sep = i
			break
		}
	}
	if sep < 0 || sep+1 >= len(args) {
		os.Exit(2)
	}
	xargs := args[sep+1:]
	if xargs[0] == "version" {
		fmt.Println("Xray 25.3.6 (FakeTest) Custom (go1.24.0)")
		os.Exit(0)
	}
	if xargs[0] != "run" {
		os.Exit(2)
	}

	var testOnly bool
	var cfgPath string
	for i := 1; i < len(xargs); i++ {
		switch xargs[i] {
		case "-test":
			testOnly = true
		case "-c":
			if i+1 < len(xargs) {
				cfgPath = xargs[i+1]
				i++
			}
		}
	}
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "read config: %v\n", err)
		os.Exit(1)
	}
	var doc struct {
		Inbounds []struct {
			Tag      string `json:"tag"`
			Port     int    `json:"port"`
			Protocol string `json:"protocol"`
			Settings struct {
				Accounts []struct {
					User string `json:"user"`
					Pass string `json:"pass"`
				} `json:"accounts"`
			} `json:"settings"`
		} `json:"inbounds"`
		Outbounds []struct {
			Tag      string `json:"tag"`
			Protocol string `json:"protocol"`
		} `json:"outbounds"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		fmt.Fprintf(os.Stderr, "invalid json: %v\n", err)
		os.Exit(1)
	}
	var activeTag string
	if len(doc.Outbounds) > 0 {
		activeTag = doc.Outbounds[0].Tag
	}
	var socksPort int
	accounts := map[string]string{}
	for _, inb := range doc.Inbounds {
		if inb.Protocol == "socks" {
			socksPort = inb.Port
			for _, a := range inb.Settings.Accounts {
				accounts[a.User] = a.Pass
			}
		}
	}

	ctrl := readFakeControl(ctrlPath)
	if testOnly {
		if slices.Contains(ctrl.FailTestTags, activeTag) {
			fmt.Fprintf(os.Stderr, "fake config test rejected active tag %s\n", activeTag)
			os.Exit(1)
		}
		os.Exit(0)
	}

	if slices.Contains(ctrl.FailStartTags, activeTag) {
		fmt.Fprintf(os.Stderr, "fake runtime startup failed for %s\n", activeTag)
		os.Exit(1)
	}
	if slices.Contains(ctrl.HangStartTags, activeTag) {
		// Stay alive without listening on SOCKS5 so readiness check must time out.
		select {}
	}

	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", socksPort))
	if err != nil {
		fmt.Fprintf(os.Stderr, "listen socks: %v\n", err)
		os.Exit(1)
	}
	defer ln.Close()
	for {
		c, err := ln.Accept()
		if err != nil {
			os.Exit(0)
		}
		go serveFakeSOCKS5(c, accounts, activeTag, ctrlPath)
	}
}

func serveFakeSOCKS5(conn net.Conn, accounts map[string]string, activeTag, ctrlPath string) {
	defer conn.Close()
	var hdr [2]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil || hdr[0] != 0x05 {
		return
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(conn, methods); err != nil {
		return
	}
	_, _ = conn.Write([]byte{0x05, 0x02})

	var authHdr [2]byte
	if _, err := io.ReadFull(conn, authHdr[:]); err != nil {
		return
	}
	uBytes := make([]byte, int(authHdr[1]))
	if _, err := io.ReadFull(conn, uBytes); err != nil {
		return
	}
	var pLen [1]byte
	if _, err := io.ReadFull(conn, pLen[:]); err != nil {
		return
	}
	pBytes := make([]byte, int(pLen[0]))
	if _, err := io.ReadFull(conn, pBytes); err != nil {
		return
	}
	user, pass := string(uBytes), string(pBytes)
	if want, ok := accounts[user]; !ok || want != pass {
		_, _ = conn.Write([]byte{0x01, 0x01})
		return
	}
	_, _ = conn.Write([]byte{0x01, 0x00})

	// Read optional CONNECT request (readiness probes close right after auth).
	var req [4]byte
	if _, err := io.ReadFull(conn, req[:]); err != nil {
		return
	}
	var host string
	switch req[3] {
	case 0x01:
		var ip [4]byte
		if _, err := io.ReadFull(conn, ip[:]); err != nil {
			return
		}
		host = net.IP(ip[:]).String()
	case 0x04:
		var ip [16]byte
		if _, err := io.ReadFull(conn, ip[:]); err != nil {
			return
		}
		host = net.IP(ip[:]).String()
	case 0x03:
		var l [1]byte
		if _, err := io.ReadFull(conn, l[:]); err != nil {
			return
		}
		hb := make([]byte, int(l[0]))
		if _, err := io.ReadFull(conn, hb); err != nil {
			return
		}
		host = string(hb)
	default:
		return
	}
	var pb [2]byte
	if _, err := io.ReadFull(conn, pb[:]); err != nil {
		return
	}
	port := int(binary.BigEndian.Uint16(pb[:]))

	effectiveTag := user
	if effectiveTag == "__active__" {
		effectiveTag = activeTag
	}
	ctrl := readFakeControl(ctrlPath)
	if slices.Contains(ctrl.FailConnectTags, effectiveTag) {
		_, _ = conn.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	target, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(port)), 2*time.Second)
	if err != nil {
		_, _ = conn.Write([]byte{0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer target.Close()
	_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0})
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(target, conn); done <- struct{}{} }()
	go func() { _, _ = io.Copy(conn, target); done <- struct{}{} }()
	<-done
}

func freeTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("allocate port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func newTestManagerWithFakeXray(t *testing.T) (*Manager, string, string) {
	t.Helper()
	dir := t.TempDir()
	ctrlPath := filepath.Join(dir, "fake_ctrl.json")
	writeFakeControl(t, ctrlPath, fakeXrayControl{})

	m := NewManager(dir, filepath.Join(dir, "geo"), nil, nil)
	m.readyTimeout = 800 * time.Millisecond
	m.failoverIntervalOverride = 25 * time.Millisecond

	if err := os.MkdirAll(m.Dir(), 0o700); err != nil {
		t.Fatalf("mkdir xray dir: %v", err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	script := fmt.Sprintf("#!/bin/sh\nexport FAKE_XRAY_CTRL=%q\nexec %q -test.run=^TestFakeXrayHelper$ -- \"$@\"\n", ctrlPath, exe)
	if err := os.WriteFile(m.BinPath(), []byte(script), 0o755); err != nil {
		t.Fatalf("write fake xray wrapper: %v", err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(func() {
		m.Stop()
		srv.Close()
	})
	return m, ctrlPath, srv.URL
}

func mustOutbound(t *testing.T, id, tag string, prio int) Outbound {
	t.Helper()
	raw := fmt.Sprintf(`{"tag":%q,"protocol":"freedom","settings":{}}`, tag)
	return Outbound{
		ID:       id,
		Tag:      tag,
		Name:     tag,
		Enabled:  true,
		Priority: prio,
		Source:   "json",
		RawJSON:  json.RawMessage(raw),
		Protocol: "freedom",
	}
}

func TestApplyValidatesBeforeStopAndRetainsWorkingConfig(t *testing.T) {
	m, ctrlPath, testURL := newTestManagerWithFakeXray(t)
	port := freeTCPPort(t)

	good := DefaultSettings()
	good.Enabled = true
	good.SocksPort = port
	good.FailoverTestURL = testURL
	good.ActiveTag = "primary"
	good.Outbounds = []Outbound{
		mustOutbound(t, "ob1", "primary", 1),
		mustOutbound(t, "ob2", "broken", 2),
	}
	if err := m.Apply(good); err != nil {
		t.Fatalf("initial Apply: %v", err)
	}
	st1 := m.Status()
	if !st1.Running || st1.ActiveTag != "primary" || st1.PID == 0 {
		t.Fatalf("expected running primary, got %+v", st1)
	}
	origConfig, err := os.ReadFile(m.ConfigPath())
	if err != nil {
		t.Fatalf("read config: %v", err)
	}

	// 1. Validation failure must NOT stop the running process or overwrite config.json.
	writeFakeControl(t, ctrlPath, fakeXrayControl{FailTestTags: []string{"broken"}})
	bad := good
	bad.ActiveTag = "broken"
	if err := m.Apply(bad); err == nil {
		t.Fatal("expected Apply to fail validation for broken tag")
	}
	st2 := m.Status()
	if !st2.Running || st2.PID != st1.PID || st2.ActiveTag != "primary" {
		t.Fatalf("validation failure disturbed running process: before=%+v after=%+v", st1, st2)
	}
	afterConfig, _ := os.ReadFile(m.ConfigPath())
	if string(afterConfig) != string(origConfig) {
		t.Fatal("validation failure overwrote config.json")
	}

	// 2. Runtime startup failure (passes -test, fails startup) must roll back to primary.
	writeFakeControl(t, ctrlPath, fakeXrayControl{FailStartTags: []string{"broken"}})
	if err := m.Apply(bad); err == nil {
		t.Fatal("expected Apply to fail when replacement crashes on start")
	}
	st3 := m.Status()
	if !st3.Running || st3.ActiveTag != "primary" || st3.Recovering {
		t.Fatalf("expected rollback to running primary, got %+v", st3)
	}
	if !strings.Contains(st3.Error, "restored previous working config") {
		t.Fatalf("expected rollback error message, got %q", st3.Error)
	}
	if got := m.Settings().ActiveTag; got != "primary" {
		t.Fatalf("expected retained settings ActiveTag=primary, got %q", got)
	}

	// 3. Readiness timeout (process hangs without opening SOCKS5) must roll back to primary.
	writeFakeControl(t, ctrlPath, fakeXrayControl{HangStartTags: []string{"broken"}})
	if err := m.Apply(bad); err == nil {
		t.Fatal("expected Apply to fail on readiness timeout")
	}
	st4 := m.Status()
	if !st4.Running || st4.ActiveTag != "primary" || st4.Recovering {
		t.Fatalf("expected rollback after readiness timeout, got %+v", st4)
	}
}

func TestFailoverNoFalseSuccessAndRollbackOnFailure(t *testing.T) {
	m, ctrlPath, testURL := newTestManagerWithFakeXray(t)
	port := freeTCPPort(t)

	var failoverCalls atomic.Int32
	var saveActiveCalls atomic.Int32
	m.SetOnFailover(func(from, to string, delayMS int) {
		failoverCalls.Add(1)
	})
	m.SetOnSaveActiveTag(func(from, to string) error {
		saveActiveCalls.Add(1)
		return nil
	})

	cfg := DefaultSettings()
	cfg.Enabled = true
	cfg.Failover = true
	cfg.SocksPort = port
	cfg.FailoverTestURL = testURL
	cfg.ActiveTag = "primary"
	cfg.Outbounds = []Outbound{
		mustOutbound(t, "ob1", "primary", 1),
		mustOutbound(t, "ob2", "backup", 2),
	}
	if err := m.Apply(cfg); err != nil {
		t.Fatalf("Apply: %v", err)
	}

	// Primary fails health checks; backup passes probe, but fails startup on switch.
	writeFakeControl(t, ctrlPath, fakeXrayControl{
		FailConnectTags: []string{"primary"},
		FailStartTags:   []string{"backup"},
	})

	fails := 0
	m.runFailoverTick(t.Context(), &fails)
	if fails != 1 {
		t.Fatalf("expected fails=1 after first failure, got %d", fails)
	}
	m.runFailoverTick(t.Context(), &fails)

	// Give any stray goroutine a moment to prove callbacks were NOT invoked.
	time.Sleep(50 * time.Millisecond)
	if failoverCalls.Load() != 0 {
		t.Fatalf("onFailover must not fire on failed failover, got %d calls", failoverCalls.Load())
	}
	if saveActiveCalls.Load() != 0 {
		t.Fatalf("onSaveActiveTag must not persist failed failover, got %d calls", saveActiveCalls.Load())
	}
	st := m.Status()
	if !st.Running || st.ActiveTag != "primary" || st.Recovering {
		t.Fatalf("expected rollback to running primary, got %+v", st)
	}
	if m.Settings().ActiveTag != "primary" {
		t.Fatalf("expected retained settings ActiveTag=primary, got %q", m.Settings().ActiveTag)
	}
}

func TestFailoverEntersExplicitRecoveryAndRecoversWhenHealthy(t *testing.T) {
	m, ctrlPath, testURL := newTestManagerWithFakeXray(t)
	port := freeTCPPort(t)

	var failoverCalls atomic.Int32
	var saveActiveCalls atomic.Int32
	m.SetOnFailover(func(from, to string, delayMS int) {
		failoverCalls.Add(1)
	})
	m.SetOnSaveActiveTag(func(from, to string) error {
		saveActiveCalls.Add(1)
		return nil
	})

	cfg := DefaultSettings()
	cfg.Enabled = true
	cfg.Failover = true
	cfg.SocksPort = port
	cfg.FailoverTestURL = testURL
	cfg.ActiveTag = "primary"
	cfg.Outbounds = []Outbound{
		mustOutbound(t, "ob1", "primary", 1),
		mustOutbound(t, "ob2", "backup", 2),
	}
	if err := m.Apply(cfg); err != nil {
		t.Fatalf("Apply: %v", err)
	}

	// Both backup switch AND primary rollback fail startup -> explicit recovery mode.
	writeFakeControl(t, ctrlPath, fakeXrayControl{
		FailConnectTags: []string{"primary"},
		FailStartTags:   []string{"backup", "primary"},
	})

	fails := 0
	m.runFailoverTick(t.Context(), &fails)
	m.runFailoverTick(t.Context(), &fails)
	time.Sleep(50 * time.Millisecond)

	if failoverCalls.Load() != 0 {
		t.Fatalf("onFailover must not fire when stopped/recovering, got %d", failoverCalls.Load())
	}
	if saveActiveCalls.Load() != 0 {
		t.Fatalf("onSaveActiveTag must not fire when stopped/recovering, got %d", saveActiveCalls.Load())
	}
	st := m.Status()
	if st.Running || !st.Recovering || st.Error == "" {
		t.Fatalf("expected stopped explicit recovery state, got %+v", st)
	}
	// Previous working config (primary) must remain retained in settings and on disk.
	if m.Settings().ActiveTag != "primary" {
		t.Fatalf("expected retained primary in settings, got %q", m.Settings().ActiveTag)
	}
	diskCfg, err := os.ReadFile(m.ConfigPath())
	if err != nil {
		t.Fatalf("read config.json: %v", err)
	}
	if !strings.Contains(string(diskCfg), `"outboundTag": "primary"`) {
		t.Fatalf("expected primary retained on disk, got:\n%s", string(diskCfg))
	}

	// Clear startup fault: next failover loop tick must NOT skip the stopped process — it must recover!
	writeFakeControl(t, ctrlPath, fakeXrayControl{})
	m.runFailoverTick(t.Context(), &fails)
	stRec := m.Status()
	if !stRec.Running || stRec.Recovering || stRec.ActiveTag != "primary" || stRec.Error != "" {
		t.Fatalf("expected explicit recovery to restore running primary, got %+v", stRec)
	}
}

func TestFailoverSwitchesAfterVerifiedReadiness(t *testing.T) {
	m, ctrlPath, testURL := newTestManagerWithFakeXray(t)
	port := freeTCPPort(t)

	var mu sync.Mutex
	var events []string
	var callbackSawRunning bool
	var callbackActive string
	done := make(chan struct{}, 1)

	m.SetOnSaveActiveTag(func(from, to string) error {
		st := m.Status()
		mu.Lock()
		events = append(events, fmt.Sprintf("save:%s->%s:running=%v", from, to, st.Running))
		mu.Unlock()
		return nil
	})
	m.SetOnFailover(func(from, to string, delayMS int) {
		st := m.Status()
		mu.Lock()
		callbackSawRunning = st.Running
		callbackActive = st.ActiveTag
		events = append(events, fmt.Sprintf("notify:%s->%s:delay=%d", from, to, delayMS))
		mu.Unlock()
		select {
		case done <- struct{}{}:
		default:
		}
	})

	cfg := DefaultSettings()
	cfg.Enabled = true
	cfg.Failover = true
	cfg.SocksPort = port
	cfg.FailoverTestURL = testURL
	cfg.ActiveTag = "primary"
	cfg.Outbounds = []Outbound{
		mustOutbound(t, "ob1", "primary", 1),
		mustOutbound(t, "ob2", "backup", 2),
	}
	if err := m.Apply(cfg); err != nil {
		t.Fatalf("Apply: %v", err)
	}

	writeFakeControl(t, ctrlPath, fakeXrayControl{
		FailConnectTags: []string{"primary"},
	})

	fails := 0
	m.runFailoverTick(t.Context(), &fails)
	m.runFailoverTick(t.Context(), &fails)

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for failover notification")
	}

	mu.Lock()
	defer mu.Unlock()
	if !callbackSawRunning || callbackActive != "backup" {
		t.Fatalf("expected running backup inside onFailover callback, got running=%v active=%q", callbackSawRunning, callbackActive)
	}
	if len(events) != 2 || !strings.HasPrefix(events[0], "save:primary->backup:running=true") || !strings.HasPrefix(events[1], "notify:primary->backup:") {
		t.Fatalf("unexpected callback ordering/events: %v", events)
	}
	st := m.Status()
	if !st.Running || st.ActiveTag != "backup" || st.Recovering {
		t.Fatalf("expected running backup after failover, got %+v", st)
	}
}

func TestRestartValidatesBeforeStopping(t *testing.T) {
	m, ctrlPath, testURL := newTestManagerWithFakeXray(t)
	port := freeTCPPort(t)

	cfg := DefaultSettings()
	cfg.Enabled = true
	cfg.SocksPort = port
	cfg.FailoverTestURL = testURL
	cfg.ActiveTag = "primary"
	cfg.Outbounds = []Outbound{mustOutbound(t, "ob1", "primary", 1)}
	if err := m.Apply(cfg); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	st1 := m.Status()

	writeFakeControl(t, ctrlPath, fakeXrayControl{FailTestTags: []string{"primary"}})
	if err := m.Restart(); err == nil {
		t.Fatal("expected Restart to fail when config validation fails")
	}
	st2 := m.Status()
	if !st2.Running || st2.PID != st1.PID {
		t.Fatalf("Restart must not stop running process when validation fails: before=%+v after=%+v", st1, st2)
	}
}

func TestTestAllUsesTargetedDelayCallback(t *testing.T) {
	m, _, testURL := newTestManagerWithFakeXray(t)
	port := freeTCPPort(t)

	var legacyCalled atomic.Int32
	m.onSave = func(Settings) { legacyCalled.Add(1) }

	var gotResults []TestResult
	var gotTS int64
	m.SetOnSaveDelays(func(results []TestResult, checkedAt int64) error {
		gotResults = append([]TestResult(nil), results...)
		gotTS = checkedAt
		return nil
	})

	cfg := DefaultSettings()
	cfg.Enabled = true
	cfg.SocksPort = port
	cfg.FailoverTestURL = testURL
	cfg.Outbounds = []Outbound{
		mustOutbound(t, "ob1", "primary", 1),
		mustOutbound(t, "ob2", "backup", 2),
	}
	if err := m.Apply(cfg); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	res := m.TestAll(t.Context())
	if len(res) != 2 || !res[0].OK || !res[1].OK {
		t.Fatalf("unexpected TestAll results: %+v", res)
	}
	if legacyCalled.Load() != 0 {
		t.Fatalf("expected targeted onSaveDelays to supersede legacy onSave")
	}
	if len(gotResults) != 2 || gotTS == 0 {
		t.Fatalf("expected targeted delay callback with 2 results and timestamp, got %+v ts=%d", gotResults, gotTS)
	}
}
