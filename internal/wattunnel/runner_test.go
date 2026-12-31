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

func TestScrapeHistory(t *testing.T) {
	m := supervisedManager(t)
	var mode atomic.Int32
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Method != http.MethodGet || r.URL.RequestURI() != "/stats/history" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.RequestURI())
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		switch mode.Load() {
		case 0: // bare JSON array
			fmt.Fprint(w, `[
				{"ts":1700000000,"alive":true,"srtt_ms":12.5,"min_rtt_ms":9.1,"rate_bps":1048576,"loss_pct":0.25,"retrans":3,"bytes_in":1000,"bytes_out":2000,"sessions_up":2},
				{"ts":1700000005,"alive":true,"srtt_ms":14.0,"min_rtt_ms":9.1,"rate_bps":2097152,"loss_pct":0.0,"retrans":3,"bytes_in":3000,"bytes_out":4000,"sessions_up":2}
			]`)
		case 1: // wrapped {"samples":[...]} with "timestamp" alias
			fmt.Fprint(w, `{"samples":[{"timestamp":1700000010,"alive":false,"srtt_ms":45.2,"min_rtt_ms":11.0,"rate_bps":0,"loss_pct":5.5,"retrans":12,"bytes_in":500,"bytes_out":600,"sessions_up":0}]}`)
		case 2: // wrapped {"history":[...]}
			fmt.Fprint(w, `{"history":[{"ts":1700000015,"alive":true,"srtt_ms":8.4,"min_rtt_ms":7.2,"rate_bps":512000,"loss_pct":0.1,"retrans":1,"bytes_in":700,"bytes_out":800,"sessions_up":1}]}`)
		case 3: // empty array
			fmt.Fprint(w, `[]`)
		case 4: // empty wrapped object
			fmt.Fprint(w, `{"samples":[]}`)
		case 5: // HTTP 503 error
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
		case 6: // invalid JSON
			fmt.Fprint(w, `{not-json`)
		case 7: // unrelated JSON object without samples/history
			fmt.Fprint(w, `{"ok":true}`)
		case 8: // redirect
			http.Redirect(w, r, "/offsite", http.StatusFound)
		}
	}))
	defer srv.Close()

	cfg := tunnelFixture()
	cfg.MetricsAddr = srv.Listener.Addr().String()
	mustEnsure(t, m, cfg)

	// 0: bare array
	samples, err := m.ScrapeHistory(t.Context(), cfg.Name)
	if err != nil || len(samples) != 2 {
		t.Fatalf("array decode failed: samples=%v err=%v", samples, err)
	}
	if samples[0].TS != 1700000000 || !samples[0].Alive || samples[0].SRTTMs != 12.5 || samples[0].MinRTTMs == nil || *samples[0].MinRTTMs != 9.1 ||
		samples[0].RateBps != 1048576 || samples[0].LossPct == nil || *samples[0].LossPct != 0.25 || samples[0].Retrans != 3 ||
		samples[0].BytesIn != 1000 || samples[0].BytesOut != 2000 || samples[0].SessionsUp != 2 {
		t.Fatalf("unexpected sample[0]: %+v", samples[0])
	}
	if samples[1].TS != 1700000005 || samples[1].RateBps != 2097152 {
		t.Fatalf("unexpected sample[1]: %+v", samples[1])
	}

	// 1: wrapped {"samples":[...]} with timestamp field
	mode.Store(1)
	samples, err = m.ScrapeHistory(t.Context(), cfg.Name)
	if err != nil || len(samples) != 1 || samples[0].TS != 1700000010 || samples[0].Alive || samples[0].LossPct == nil || *samples[0].LossPct != 5.5 {
		t.Fatalf("wrapped samples decode failed: samples=%+v err=%v", samples, err)
	}

	// 2: wrapped {"history":[...]}
	mode.Store(2)
	samples, err = m.ScrapeHistory(t.Context(), cfg.Name)
	if err != nil || len(samples) != 1 || samples[0].TS != 1700000015 || samples[0].SRTTMs != 8.4 {
		t.Fatalf("wrapped history decode failed: samples=%+v err=%v", samples, err)
	}

	// 3 & 4: empty responses return empty slice without fabricating points
	for _, mVal := range []int32{3, 4} {
		mode.Store(mVal)
		samples, err = m.ScrapeHistory(t.Context(), cfg.Name)
		if err != nil || len(samples) != 0 {
			t.Fatalf("mode %d expected empty slice: samples=%+v err=%v", mVal, samples, err)
		}
	}

	// 5, 6, 7, 8: HTTP error, malformed JSON, unrelated object, redirect
	for _, mVal := range []int32{5, 6, 7, 8} {
		mode.Store(mVal)
		samples, err = m.ScrapeHistory(t.Context(), cfg.Name)
		if err == nil || len(samples) != 0 {
			t.Fatalf("mode %d expected error and no fabricated points: samples=%+v err=%v", mVal, samples, err)
		}
	}

	// Unknown tunnel
	if _, err := m.ScrapeHistory(t.Context(), "missing"); err == nil {
		t.Fatal("accepted unknown tunnel")
	}

	// Strict loopback rejection (must not issue HTTP requests)
	beforeReqs := requests.Load()
	for _, badAddr := range []string{
		"10.0.0.1:19801",
		"192.168.1.5:19801",
		"localhost:19801",
		"example.com:80",
		"127.0.0.1:123@host.test:80",
		"[::1]:19801",
		"",
	} {
		m.mu.Lock()
		m.tunnels[cfg.Name].metrics = badAddr
		m.mu.Unlock()
		if _, err := m.ScrapeHistory(t.Context(), cfg.Name); err == nil {
			t.Fatalf("accepted non-loopback metrics addr %q", badAddr)
		}
	}
	if requests.Load() != beforeReqs {
		t.Fatalf("non-loopback metrics addr triggered outbound request: before=%d after=%d", beforeReqs, requests.Load())
	}
}

func TestToggleCarrier(t *testing.T) {
	m := supervisedManager(t)
	var mode atomic.Int32
	var requests atomic.Int32
	var lastMethod, lastPath, lastCarrier atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		lastMethod.Store(r.Method)
		lastPath.Store(r.URL.Path)
		lastCarrier.Store(r.URL.Query().Get("carrier"))
		switch mode.Load() {
		case 0:
			fmt.Fprint(w, `{"carrier":"tcp","muted":true,"status":"muted"}`)
		case 1:
			// Alternative fields: enabled=false, carrier omitted
			fmt.Fprint(w, `{"enabled":false,"state":"muted"}`)
		case 2:
			// Upstream accidentally echoes secret key
			fmt.Fprintf(w, `{"carrier":"tls-rev","muted":false,"status":"active %s"}`, "super-secret-psk")
		case 3:
			http.Error(w, "unknown carrier", http.StatusNotFound)
		case 4:
			http.Redirect(w, r, "/offsite", http.StatusFound)
		case 5:
			fmt.Fprint(w, `not-json`)
		}
	}))
	defer srv.Close()

	cfg := tunnelFixture()
	cfg.Key = "super-secret-psk"
	cfg.MetricsAddr = srv.Listener.Addr().String()
	mustEnsure(t, m, cfg)

	// 0: standard toggle
	res, err := m.ToggleCarrier(t.Context(), cfg.Name, "tcp")
	if err != nil {
		t.Fatalf("ToggleCarrier failed: %v", err)
	}
	if lastMethod.Load() != http.MethodPost || lastPath.Load() != "/carrier/toggle" || lastCarrier.Load() != "tcp" {
		t.Fatalf("unexpected upstream request: method=%v path=%v carrier=%v", lastMethod.Load(), lastPath.Load(), lastCarrier.Load())
	}
	if res.Carrier != "tcp" || !res.Muted || res.Status != "muted" {
		t.Fatalf("unexpected toggle result: %+v", res)
	}

	// 1: leg identifier with colon + alternative JSON schema
	mode.Store(1)
	res, err = m.ToggleCarrier(t.Context(), cfg.Name, "udp:up")
	if err != nil {
		t.Fatalf("ToggleCarrier udp:up failed: %v", err)
	}
	if lastCarrier.Load() != "udp:up" || res.Carrier != "udp:up" || !res.Muted || res.Status != "muted" {
		t.Fatalf("unexpected toggle result for udp:up: %+v", res)
	}

	// 2: secret redaction in result
	mode.Store(2)
	res, err = m.ToggleCarrier(t.Context(), cfg.Name, "tls-rev")
	if err != nil {
		t.Fatalf("ToggleCarrier tls-rev failed: %v", err)
	}
	encoded, _ := json.Marshal(res)
	if strings.Contains(string(encoded), cfg.Key) || res.Muted {
		t.Fatalf("secret leaked or wrong mute state: %s", encoded)
	}

	// 3, 4, 5: HTTP error, redirect, malformed JSON
	for _, mVal := range []int32{3, 4, 5} {
		mode.Store(mVal)
		if _, err := m.ToggleCarrier(t.Context(), cfg.Name, "tcp"); err == nil {
			t.Fatalf("mode %d expected error", mVal)
		}
	}

	// Strict carrier validation (must not hit upstream)
	beforeReqs := requests.Load()
	for _, badCarrier := range []string{
		"",
		"tcp&foo=1",
		"tcp?foo=1",
		"tcp/evil",
		"../tcp",
		"tcp foo",
		"tcp\n",
		"tcp\x00",
		"-tcp",
		":tcp",
		strings.Repeat("a", 65),
	} {
		if _, err := m.ToggleCarrier(t.Context(), cfg.Name, badCarrier); err == nil {
			t.Fatalf("accepted invalid carrier %q", badCarrier)
		}
	}
	if requests.Load() != beforeReqs {
		t.Fatalf("invalid carrier triggered outbound request: before=%d after=%d", beforeReqs, requests.Load())
	}

	// Strict loopback rejection (must not hit upstream)
	for _, badAddr := range []string{"10.0.0.1:19801", "localhost:19801", "127.0.0.1:123@evil.test:80"} {
		m.mu.Lock()
		m.tunnels[cfg.Name].metrics = badAddr
		m.mu.Unlock()
		if _, err := m.ToggleCarrier(t.Context(), cfg.Name, "tcp"); err == nil {
			t.Fatalf("accepted non-loopback metrics addr %q", badAddr)
		}
	}
	if requests.Load() != beforeReqs {
		t.Fatalf("non-loopback addr triggered outbound request")
	}
}

func TestToggleCarrierExplicitOutcome(t *testing.T) {
	m := supervisedManager(t)
	var response atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, response.Load())
	}))
	defer srv.Close()
	cfg := tunnelFixture()
	cfg.MetricsAddr = srv.Listener.Addr().String()
	mustEnsure(t, m, cfg)
	for _, body := range []string{`{}`, `{"ok":true}`, `{"muted":null}`, `{"state":"unknown"}`, `{"muted":true,"muted":false}`, `{"muted":true,"active":true}`, `{"disabled":true,"status":"enabled"}`} {
		response.Store(body)
		if _, err := m.ToggleCarrier(t.Context(), cfg.Name, "tls"); err == nil {
			t.Errorf("accepted ambiguous outcome %s", body)
		}
	}
	for body, muted := range map[string]bool{
		`{"carrier":"credential","status":"token=other-secret","muted":false,"key":"abc%2F123"}`: false,
		`{"active":false}`: true, `{"enabled":true}`: false, `{"disabled":true}`: true,
		`{"status":"disabled"}`: true, `{"state":"enabled"}`: false, `{"status":"muted"}`: true, `{"status":"active"}`: false,
	} {
		response.Store(body)
		got, err := m.ToggleCarrier(t.Context(), cfg.Name, "tls")
		wire, _ := json.Marshal(got)
		status := "active"
		if muted {
			status = "muted"
		}
		if err != nil || got.Carrier != "tls" || got.Muted != muted || got.Status != status || strings.Contains(string(wire), `"raw"`) {
			t.Errorf("unexpected toggle response %s err=%v", wire, err)
		}
	}
}

func TestScrapeHistoryAndToggleSafeErrors(t *testing.T) {
	m := supervisedManager(t)
	cfg := tunnelFixture()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "unrelated-secret", 500)
	}))
	defer srv.Close()
	cfg.MetricsAddr = srv.Listener.Addr().String()
	mustEnsure(t, m, cfg)
	for _, transportFailure := range []bool{false, true} {
		if transportFailure {
			m.client.Transport = releaseTransport(func(*http.Request) (*http.Response, error) {
				return nil, fmt.Errorf("unrelated-secret abc%%2F123")
			})
		}
		_, hist := m.ScrapeHistory(t.Context(), cfg.Name)
		_, toggle := m.ToggleCarrier(t.Context(), cfg.Name, "tcp")
		for _, err := range []error{hist, toggle} {
			if err == nil || strings.Contains(err.Error(), "unrelated-secret") || strings.Contains(err.Error(), "abc%2F123") || !transportFailure && !strings.Contains(err.Error(), "500") {
				t.Errorf("unsafe or missing error: %v", err)
			}
		}
	}
}

func TestScrapeHistoryOptionalMeasurements(t *testing.T) {
	samples, err := decodeHistoryPayload([]byte(`[{"t":1},{"t":2,"min_rtt_ms":0,"loss_pct":0,"pkts_out":27}]`))
	if err != nil || len(samples) != 2 {
		t.Fatalf("decode: %v", err)
	}
	wire, _ := json.Marshal(samples)
	var rows []map[string]any
	if err := json.Unmarshal(wire, &rows); err != nil {
		t.Fatal(err)
	}
	if rows[0]["min_rtt_ms"] != nil || rows[0]["loss_pct"] != nil || rows[0]["pkts_out"] != nil ||
		rows[1]["min_rtt_ms"] != 0.0 || rows[1]["loss_pct"] != 0.0 || rows[1]["pkts_out"] != 27.0 {
		t.Fatalf("missing and zero measurements conflated: %s", wire)
	}
}

func TestWatTunnelStatsMutedCarriers(t *testing.T) {
	m := supervisedManager(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"carriers":[{"name":"tcp","muted":true,"token":"other-secret"},{"name":"tls","muted":false},{"name":"token=other-secret","muted":true}]}`)
	}))
	defer srv.Close()
	cfg := tunnelFixture()
	cfg.MetricsAddr = srv.Listener.Addr().String()
	mustEnsure(t, m, cfg)
	stats, err := m.ScrapeStats(t.Context(), cfg.Name)
	wire, _ := json.Marshal(stats)
	if err != nil || !strings.Contains(string(wire), `"muted_carriers":["tcp"]`) || strings.Contains(string(wire), "other-secret") {
		t.Fatalf("bad carrier state %s: %v", wire, err)
	}
}
