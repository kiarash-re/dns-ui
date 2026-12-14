package node

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/dnssrv"
	"github.com/Sir-MmD/dns-ui/internal/engine"
)

func newTestConfigServer(t *testing.T, dir string) *Server {
	t.Helper()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	eng := engine.New(engine.Options{Log: log})
	t.Cleanup(func() { _ = eng.Close() })
	dns := dnssrv.New(log, nil, nil, nil, nil)
	t.Cleanup(dns.Stop)
	return &Server{
		dir: dir,
		log: log,
		eng: eng,
		dns: dns,
	}
}

func doPutConfig(t *testing.T, s *Server, cfg engine.Config) (int, configResult) {
	t.Helper()
	body, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPut, "/v1/config", bytes.NewReader(body))
	s.putConfig(rec, req)
	var res configResult
	_ = json.Unmarshal(rec.Body.Bytes(), &res)
	return rec.Code, res
}

func doClientDelta(t *testing.T, s *Server, delta engine.ClientDelta) *httptest.ResponseRecorder {
	t.Helper()
	body, err := json.Marshal(delta)
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v1/clients/delta", bytes.NewReader(body))
	s.clientDelta(rec, req)
	return rec
}

func readDiskConfig(t *testing.T, dir string) engine.Config {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, "config.json"))
	if err != nil {
		t.Fatalf("read config.json: %v", err)
	}
	var cfg engine.Config
	if err := json.Unmarshal(b, &cfg); err != nil {
		t.Fatalf("unmarshal config.json: %v", err)
	}
	return cfg
}

func TestPutConfigValidationRejectsBeforeApplyAndPreservesBoot(t *testing.T) {
	dir := t.TempDir()
	s := newTestConfigServer(t, dir)
	var applyCalls int
	s.applyXrayFn = func(engine.Config) error { applyCalls++; return nil }
	s.applyDNSFn = func(engine.Config) error { return nil }

	v1 := engine.Config{Version: 1, NodeID: 7, Whitelist: true}
	if code, res := doPutConfig(t, s, v1); code != 200 || !res.OK {
		t.Fatalf("v1 putConfig failed: code=%d res=%+v", code, res)
	}
	applyCalls = 0

	badCases := []struct {
		name string
		cfg  engine.Config
	}{
		{"zero version", engine.Config{Version: 0}},
		{"invalid dns port", engine.Config{Version: 2, DNS: &engine.DNSConfig{
			Enabled:   true,
			Listeners: []config.Listener{{Proto: "udp", IP: "127.0.0.1", Port: 70000, Enabled: true}},
		}}},
		{"invalid dns ip", engine.Config{Version: 2, DNS: &engine.DNSConfig{
			Enabled:   true,
			Listeners: []config.Listener{{Proto: "udp", IP: "not-an-ip", Port: 53, Enabled: true}},
		}}},
		{"invalid dns proto", engine.Config{Version: 2, DNS: &engine.DNSConfig{
			Enabled:   true,
			Listeners: []config.Listener{{Proto: "bogus", IP: "127.0.0.1", Port: 53, Enabled: true}},
		}}},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			if code, _ := doPutConfig(t, s, tc.cfg); code != http.StatusBadRequest {
				t.Fatalf("expected 400, got %d", code)
			}
		})
	}
	if applyCalls != 0 {
		t.Fatalf("invalid candidates should not reach subsystem apply, got %d calls", applyCalls)
	}
	if disk := readDiskConfig(t, dir); disk.Version != 1 {
		t.Fatalf("boot config changed: %+v", disk)
	}
	h := s.hello()
	if h.Config != 1 || h.Errors != "" || h.ConfigStatus == nil ||
		h.ConfigStatus.Desired.Version != 1 || h.ConfigStatus.Applied.Version != 1 || h.ConfigStatus.Durable.Version != 1 {
		t.Fatalf("unexpected hello after rejected candidates: %+v %+v", h, h.ConfigStatus)
	}
}

func TestPutConfigSubsystemFailureRollsBackAndPreservesBootAndRestart(t *testing.T) {
	for _, failSubsystem := range []string{"xray", "engine", "dns"} {
		t.Run(failSubsystem, func(t *testing.T) {
			dir := t.TempDir()
			s := newTestConfigServer(t, dir)

			var xrayApplied, dnsApplied int64
			failV2 := true

			s.applyXrayFn = func(cfg engine.Config) error {
				if failSubsystem == "xray" && failV2 && cfg.Version == 2 {
					return errors.New("xray start failed")
				}
				xrayApplied = cfg.Version
				return nil
			}
			s.applyEngineFn = func(cfg engine.Config) error {
				// Simulate real engine.Apply storing cfg before failing later.
				if err := s.eng.Apply(cfg); err != nil {
					return err
				}
				if failSubsystem == "engine" && failV2 && cfg.Version == 2 {
					return errors.New("engine listener bind failed")
				}
				return nil
			}
			s.applyDNSFn = func(cfg engine.Config) error {
				if failSubsystem == "dns" && failV2 && cfg.Version == 2 {
					return errors.New("dns port in use")
				}
				dnsApplied = cfg.Version
				return nil
			}

			v1 := engine.Config{
				Version:        1,
				ClientRevision: 4,
				Whitelist:      true,
				Clients:        []engine.ClientConf{{ID: 1, IPs: []string{"198.51.100.1"}}},
			}
			if code, res := doPutConfig(t, s, v1); code != 200 || !res.OK {
				t.Fatalf("v1 putConfig failed: code=%d res=%+v", code, res)
			}

			v2 := engine.Config{
				Version:        2,
				ClientRevision: 0,
				Whitelist:      true,
				Clients:        []engine.ClientConf{{ID: 2, IPs: []string{"198.51.100.2"}}},
			}
			code, res := doPutConfig(t, s, v2)
			if code != 200 || res.OK || res.Error == "" {
				t.Fatalf("expected failed v2 putConfig, got code=%d res=%+v", code, res)
			}

			// All subsystems must have rolled back to V1.
			if xrayApplied != 1 {
				t.Fatalf("xray not rolled back to v1: got %d", xrayApplied)
			}
			if got := s.eng.Config(); got.Version != 1 || got.ClientRevision != 4 {
				t.Fatalf("engine generation not preserved on rollback: got %+v", got)
			}
			if dnsApplied != 1 {
				t.Fatalf("dns not rolled back to v1: got %d", dnsApplied)
			}

			// Boot file on disk must STILL be V1.
			if disk := readDiskConfig(t, dir); disk.Version != 1 || disk.ClientRevision != 4 {
				t.Fatalf("failed v2 replaced boot config: %+v", disk)
			}

			// Hello must report desired=v2, applied=v1, durable=v1, not degraded, with apply error.
			h := s.hello()
			if h.Config != 1 || h.ClientRevision != 4 {
				t.Fatalf("hello reported wrong running generation: config=%d client_rev=%d", h.Config, h.ClientRevision)
			}
			if h.Errors == "" || h.ConfigStatus == nil {
				t.Fatalf("hello missing error/status: %+v", h)
			}
			cs := h.ConfigStatus
			if cs.Desired != (ConfigRevision{Version: 2, ClientRevision: 0}) ||
				cs.Applied != (ConfigRevision{Version: 1, ClientRevision: 4}) ||
				cs.Durable != (ConfigRevision{Version: 1, ClientRevision: 4}) ||
				cs.Degraded || cs.ApplyErr == "" || cs.SaveErr != "" {
				t.Fatalf("unexpected config status: %+v", cs)
			}

			// Simulated restart must boot the intact V1 from config.json.
			restarted := newTestConfigServer(t, dir)
			restarted.applyXrayFn = func(engine.Config) error { return nil }
			restarted.applyDNSFn = func(engine.Config) error { return nil }
			if err := restarted.loadBootConfig(); err != nil {
				t.Fatalf("restart loadBootConfig: %v", err)
			}
			rh := restarted.hello()
			if rh.Config != 1 || rh.ClientRevision != 4 || rh.Errors != "" ||
				rh.ConfigStatus.Applied != (ConfigRevision{Version: 1, ClientRevision: 4}) ||
				rh.ConfigStatus.Durable != (ConfigRevision{Version: 1, ClientRevision: 4}) {
				t.Fatalf("restarted node booted wrong config: %+v %+v", rh, rh.ConfigStatus)
			}

			// Once the fault clears, retrying V2 on the running node must succeed (not rejected as stale).
			failV2 = false
			if code, res := doPutConfig(t, s, v2); code != 200 || !res.OK {
				t.Fatalf("retry v2 failed: code=%d res=%+v", code, res)
			}
			h2 := s.hello()
			if h2.Config != 2 || h2.Errors != "" ||
				h2.ConfigStatus.Applied != (ConfigRevision{Version: 2}) ||
				h2.ConfigStatus.Durable != (ConfigRevision{Version: 2}) {
				t.Fatalf("unexpected hello after recovery: %+v %+v", h2, h2.ConfigStatus)
			}
			if disk := readDiskConfig(t, dir); disk.Version != 2 {
				t.Fatalf("boot config not updated after v2 recovery: %+v", disk)
			}
		})
	}
}

func TestPutConfigRollbackFailureAndFreshFailureMarkDegradedAndPreserveGeneration(t *testing.T) {
	t.Run("rollback failure marks degraded and preserves boot", func(t *testing.T) {
		dir := t.TempDir()
		s := newTestConfigServer(t, dir)
		s.applyXrayFn = func(engine.Config) error { return nil }
		failRollback := false
		s.applyEngineFn = func(cfg engine.Config) error {
			if failRollback && cfg.Version == 1 {
				return errors.New("rollback engine failed")
			}
			return s.eng.Apply(cfg)
		}
		failV2DNS := true
		s.applyDNSFn = func(cfg engine.Config) error {
			if failV2DNS && cfg.Version == 2 {
				return errors.New("dns v2 failed")
			}
			return nil
		}

		v1 := engine.Config{Version: 1, ClientRevision: 2}
		if code, res := doPutConfig(t, s, v1); code != 200 || !res.OK {
			t.Fatalf("v1 failed: %d %+v", code, res)
		}

		failRollback = true
		code, res := doPutConfig(t, s, engine.Config{Version: 2})
		if code != 200 || res.OK || !strings.Contains(res.Error, "rollback failed") {
			t.Fatalf("expected rollback failure error, got code=%d res=%+v", code, res)
		}

		// Boot file on disk must still be V1.
		if disk := readDiskConfig(t, dir); disk.Version != 1 || disk.ClientRevision != 2 {
			t.Fatalf("boot config overwritten on rollback failure: %+v", disk)
		}

		// Hello must stay at Applied=V1 (not V2!) and mark Degraded=true.
		h := s.hello()
		if h.Config != 1 || h.ClientRevision != 2 || h.ConfigStatus == nil || !h.ConfigStatus.Degraded ||
			h.ConfigStatus.Desired != (ConfigRevision{Version: 2}) ||
			h.ConfigStatus.Applied != (ConfigRevision{Version: 1, ClientRevision: 2}) ||
			h.ConfigStatus.Durable != (ConfigRevision{Version: 1, ClientRevision: 2}) {
			t.Fatalf("unexpected degraded hello: %+v %+v", h, h.ConfigStatus)
		}

		// Client delta while degraded must return ok=false to force full config resync.
		rec := doClientDelta(t, s, engine.ClientDelta{Version: 1, BaseRevision: 2, Revision: 3})
		var deltaRes struct{ OK bool }
		if err := json.Unmarshal(rec.Body.Bytes(), &deltaRes); rec.Code != 200 || err != nil || deltaRes.OK {
			t.Fatalf("expected degraded clientDelta to request full resync (ok=false), got %d %q", rec.Code, rec.Body.String())
		}

		// Restart boots intact V1.
		restarted := newTestConfigServer(t, dir)
		restarted.applyXrayFn = func(engine.Config) error { return nil }
		restarted.applyDNSFn = func(engine.Config) error { return nil }
		if err := restarted.loadBootConfig(); err != nil {
			t.Fatalf("restart failed: %v", err)
		}
		if rh := restarted.hello(); rh.Config != 1 || rh.ClientRevision != 2 || rh.ConfigStatus.Degraded {
			t.Fatalf("restarted state wrong: %+v %+v", rh, rh.ConfigStatus)
		}
	})

	t.Run("fresh node apply failure marks degraded and preserves zero generation", func(t *testing.T) {
		dir := t.TempDir()
		s := newTestConfigServer(t, dir)
		s.applyXrayFn = func(engine.Config) error { return nil }
		s.applyDNSFn = func(engine.Config) error { return nil }
		failEng := true
		s.applyEngineFn = func(cfg engine.Config) error {
			if err := s.eng.Apply(cfg); err != nil {
				return err
			}
			if failEng && cfg.Version == 1 {
				return errors.New("initial engine bind failed")
			}
			return nil
		}

		code, res := doPutConfig(t, s, engine.Config{Version: 1})
		if code != 200 || res.OK {
			t.Fatalf("expected initial apply failure, got %d %+v", code, res)
		}
		if _, err := os.Stat(filepath.Join(dir, "config.json")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("config.json should not be created on failed initial apply, stat err=%v", err)
		}
		h := s.hello()
		if h.Config != 0 || h.ConfigStatus == nil || !h.ConfigStatus.Degraded ||
			h.ConfigStatus.Desired != (ConfigRevision{Version: 1}) ||
			h.ConfigStatus.Applied != (ConfigRevision{}) ||
			h.ConfigStatus.Durable != (ConfigRevision{}) ||
			h.Errors == "" {
			t.Fatalf("unexpected fresh degraded hello: %+v %+v", h, h.ConfigStatus)
		}

		// Retry same V1 once healthy must succeed and clear degraded.
		failEng = false
		if code, res := doPutConfig(t, s, engine.Config{Version: 1}); code != 200 || !res.OK {
			t.Fatalf("retry v1 failed: %d %+v", code, res)
		}
		h2 := s.hello()
		if h2.Config != 1 || h2.ConfigStatus.Degraded || h2.Errors != "" ||
			h2.ConfigStatus.Durable != (ConfigRevision{Version: 1}) {
			t.Fatalf("recovery hello wrong: %+v %+v", h2, h2.ConfigStatus)
		}
	})
}

func TestPutConfigSaveFailureReportedInHelloAndPreservesBootAndRecovers(t *testing.T) {
	dir := t.TempDir()
	s := newTestConfigServer(t, dir)
	s.applyXrayFn = func(engine.Config) error { return nil }
	s.applyDNSFn = func(engine.Config) error { return nil }

	v1 := engine.Config{Version: 1, ClientRevision: 1}
	if code, res := doPutConfig(t, s, v1); code != 200 || !res.OK {
		t.Fatalf("v1 failed: %d %+v", code, res)
	}

	failSave := true
	s.saveConfigFn = func(cfg engine.Config) error {
		if failSave {
			return errors.New("no space left on device")
		}
		return s.saveConfig(cfg)
	}

	v2 := engine.Config{Version: 2, ClientRevision: 0}
	code, res := doPutConfig(t, s, v2)
	if code != 200 || res.OK || !strings.Contains(res.Error, "no space left on device") {
		t.Fatalf("expected save failure response, got %d %+v", code, res)
	}

	// Running state is V2, boot file on disk is still V1, and Hello reports the save failure!
	if disk := readDiskConfig(t, dir); disk.Version != 1 || disk.ClientRevision != 1 {
		t.Fatalf("disk config should remain v1 on save failure: %+v", disk)
	}
	h := s.hello()
	if h.Config != 2 || !strings.Contains(h.Errors, "no space left on device") || h.ConfigStatus == nil ||
		h.ConfigStatus.Desired != (ConfigRevision{Version: 2}) ||
		h.ConfigStatus.Applied != (ConfigRevision{Version: 2}) ||
		h.ConfigStatus.Durable != (ConfigRevision{Version: 1, ClientRevision: 1}) ||
		!strings.Contains(h.ConfigStatus.SaveErr, "no space left on device") ||
		h.ConfigStatus.Degraded {
		t.Fatalf("unexpected hello on save failure: %+v %+v", h, h.ConfigStatus)
	}

	// Restart before disk recovers boots V1 cleanly.
	restarted := newTestConfigServer(t, dir)
	restarted.applyXrayFn = func(engine.Config) error { return nil }
	restarted.applyDNSFn = func(engine.Config) error { return nil }
	if err := restarted.loadBootConfig(); err != nil {
		t.Fatalf("restart after save failure: %v", err)
	}
	if rh := restarted.hello(); rh.Config != 1 || rh.ClientRevision != 1 || rh.Errors != "" {
		t.Fatalf("restarted node should boot v1 cleanly: %+v", rh)
	}

	// Retry V2 once disk recovers -> saves V2 and clears Hello save error.
	failSave = false
	if code, res := doPutConfig(t, s, v2); code != 200 || !res.OK {
		t.Fatalf("retry v2 after disk recovery failed: %d %+v", code, res)
	}
	if disk := readDiskConfig(t, dir); disk.Version != 2 {
		t.Fatalf("disk config not updated after retry: %+v", disk)
	}
	h2 := s.hello()
	if h2.Errors != "" || h2.ConfigStatus.SaveErr != "" || h2.ConfigStatus.Durable != (ConfigRevision{Version: 2}) {
		t.Fatalf("save error did not clear after retry: %+v %+v", h2, h2.ConfigStatus)
	}
}

func TestSaveConfigRealFailureCleansTempAndReportsInHello(t *testing.T) {
	dir := t.TempDir()
	// Placing a directory at config.json causes os.Rename(tmpFile, config.json) to fail reliably
	// without requiring chmod or non-root privileges.
	blocker := filepath.Join(dir, "config.json")
	if err := os.Mkdir(blocker, 0o700); err != nil {
		t.Fatal(err)
	}
	s := newTestConfigServer(t, dir)
	s.applyXrayFn = func(engine.Config) error { return nil }
	s.applyDNSFn = func(engine.Config) error { return nil }

	code, res := doPutConfig(t, s, engine.Config{Version: 3})
	if code != 200 || res.OK || !strings.Contains(res.Error, "save config:") {
		t.Fatalf("expected real save error, got code=%d res=%+v", code, res)
	}
	h := s.hello()
	if h.Config != 3 || h.ConfigStatus == nil || h.ConfigStatus.Applied.Version != 3 ||
		h.ConfigStatus.Durable.Version != 0 || h.ConfigStatus.SaveErr == "" || h.Errors == "" {
		t.Fatalf("unexpected hello after real save failure: %+v %+v", h, h.ConfigStatus)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".config-") {
			t.Fatalf("leftover temp file after failed save: %s", e.Name())
		}
	}
	if err := os.Remove(blocker); err != nil {
		t.Fatal(err)
	}
	if code, res := doPutConfig(t, s, engine.Config{Version: 3}); code != 200 || !res.OK {
		t.Fatalf("retry after removing blocker failed: %d %+v", code, res)
	}
	if disk := readDiskConfig(t, dir); disk.Version != 3 {
		t.Fatalf("expected version 3 on disk after retry: %+v", disk)
	}
}

func TestClientDeltaFailureAndSaveFailurePreserveGenerationAndBoot(t *testing.T) {
	dir := t.TempDir()
	s := newTestConfigServer(t, dir)
	s.applyXrayFn = func(engine.Config) error { return nil }
	s.applyDNSFn = func(engine.Config) error { return nil }

	a := netip.MustParseAddr("198.51.100.1")
	b := netip.MustParseAddr("198.51.100.2")
	c := netip.MustParseAddr("198.51.100.3")
	v10 := engine.Config{
		Version:   10,
		Whitelist: true,
		Clients:   []engine.ClientConf{{ID: 1, IPs: []string{a.String()}}},
	}
	if code, res := doPutConfig(t, s, v10); code != 200 || !res.OK {
		t.Fatalf("v10 putConfig failed: %d %+v", code, res)
	}
	pol := s.dns.Policy()
	pol.Whitelist = true
	pol.AddClient(&dnssrv.ClientRule{ID: 1}, []string{a.String()})

	// Delta 1 succeeds and becomes durable.
	d1 := engine.ClientDelta{
		Version: 10, BaseRevision: 0, Revision: 1,
		Upsert: map[int64]engine.ClientConf{2: {ID: 2, IPs: []string{b.String()}}},
	}
	if rec := doClientDelta(t, s, d1); rec.Code != 200 {
		t.Fatalf("d1 failed: %d %s", rec.Code, rec.Body.String())
	}
	if disk := readDiskConfig(t, dir); disk.Version != 10 || disk.ClientRevision != 1 {
		t.Fatalf("d1 not saved: %+v", disk)
	}

	// Delta 2 fails in engine apply: generation must remain (10, 1), DNS and boot file untouched.
	failDelta := true
	s.applyDeltaFn = func(d engine.ClientDelta) (engine.Config, error) {
		if failDelta {
			return s.eng.Config(), errors.New("l4 revoke failed")
		}
		return s.eng.ApplyClientDelta(d)
	}
	d2 := engine.ClientDelta{
		Version: 10, BaseRevision: 1, Revision: 2,
		Upsert: map[int64]engine.ClientConf{3: {ID: 3, IPs: []string{c.String()}}},
	}
	if rec := doClientDelta(t, s, d2); rec.Code != http.StatusBadGateway {
		t.Fatalf("expected 502 on delta apply failure, got %d", rec.Code)
	}
	if got := s.eng.Config(); got.Version != 10 || got.ClientRevision != 1 {
		t.Fatalf("delta failure mutated engine generation: %+v", got)
	}
	if _, ok := pol.Client(c); ok {
		t.Fatal("failed delta updated DNS policy")
	}
	if disk := readDiskConfig(t, dir); disk.ClientRevision != 1 {
		t.Fatalf("failed delta overwrote boot config: %+v", disk)
	}
	h := s.hello()
	if h.Config != 10 || h.ClientRevision != 1 || !strings.Contains(h.Errors, "l4 revoke failed") ||
		h.ConfigStatus.Desired != (ConfigRevision{Version: 10, ClientRevision: 2}) ||
		h.ConfigStatus.Applied != (ConfigRevision{Version: 10, ClientRevision: 1}) ||
		h.ConfigStatus.Durable != (ConfigRevision{Version: 10, ClientRevision: 1}) {
		t.Fatalf("unexpected hello after delta apply error: %+v %+v", h, h.ConfigStatus)
	}

	// Retrying Delta 2 once fixed succeeds and clears error.
	failDelta = false
	if rec := doClientDelta(t, s, d2); rec.Code != 200 {
		t.Fatalf("retry d2 failed: %d %s", rec.Code, rec.Body.String())
	}
	if h := s.hello(); h.Errors != "" || h.ClientRevision != 2 || h.ConfigStatus.Durable != (ConfigRevision{Version: 10, ClientRevision: 2}) {
		t.Fatalf("unexpected hello after d2 retry: %+v %+v", h, h.ConfigStatus)
	}

	// Delta 3 applies in memory, but disk save fails: boot config stays at rev 2 and Hello surfaces save failure.
	failSave := true
	s.saveConfigFn = func(cfg engine.Config) error {
		if failSave {
			return errors.New("read-only filesystem")
		}
		return s.saveConfig(cfg)
	}
	d3 := engine.ClientDelta{
		Version: 10, BaseRevision: 2, Revision: 3,
		Remove: map[int64]bool{1: true},
	}
	if rec := doClientDelta(t, s, d3); rec.Code != http.StatusBadGateway {
		t.Fatalf("expected 502 on delta save failure, got %d", rec.Code)
	}
	if disk := readDiskConfig(t, dir); disk.ClientRevision != 2 {
		t.Fatalf("delta save failure corrupted disk config: %+v", disk)
	}
	h = s.hello()
	if h.Config != 10 || h.ClientRevision != 3 ||
		!strings.Contains(h.Errors, "read-only filesystem") ||
		!strings.Contains(h.ConfigStatus.SaveErr, "read-only filesystem") ||
		h.ConfigStatus.Applied != (ConfigRevision{Version: 10, ClientRevision: 3}) ||
		h.ConfigStatus.Durable != (ConfigRevision{Version: 10, ClientRevision: 2}) {
		t.Fatalf("unexpected hello after delta save failure: %+v %+v", h, h.ConfigStatus)
	}

	// Retrying Delta 3 once disk recovers persists rev 3 and clears SaveErr.
	failSave = false
	if rec := doClientDelta(t, s, d3); rec.Code != 200 {
		t.Fatalf("retry d3 after disk recovery failed: %d %s", rec.Code, rec.Body.String())
	}
	if disk := readDiskConfig(t, dir); disk.ClientRevision != 3 {
		t.Fatalf("disk did not heal to rev 3: %+v", disk)
	}
	if h := s.hello(); h.Errors != "" || h.ConfigStatus.SaveErr != "" || h.ConfigStatus.Durable != (ConfigRevision{Version: 10, ClientRevision: 3}) {
		t.Fatalf("hello did not clear after d3 retry: %+v %+v", h, h.ConfigStatus)
	}

	// A failed V11 full config push must roll back to (V10, rev 3) — preserving the applied deltas!
	s.applyDNSFn = func(cfg engine.Config) error {
		if cfg.Version == 11 {
			return errors.New("v11 dns failure")
		}
		return nil
	}
	if code, res := doPutConfig(t, s, engine.Config{Version: 11}); code != 200 || res.OK {
		t.Fatalf("expected v11 failure, got %d %+v", code, res)
	}
	if got := s.eng.Config(); got.Version != 10 || got.ClientRevision != 3 {
		t.Fatalf("rollback lost client delta revision: got %+v", got)
	}
	if disk := readDiskConfig(t, dir); disk.Version != 10 || disk.ClientRevision != 3 {
		t.Fatalf("disk config lost rev 3 after failed v11: %+v", disk)
	}
}

func TestBootConfigCorruptOrApplyFailureMarksDegraded(t *testing.T) {
	t.Run("corrupt boot config json", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte("{corrupt"), 0o600); err != nil {
			t.Fatal(err)
		}
		s := newTestConfigServer(t, dir)
		if err := s.loadBootConfig(); err == nil {
			t.Fatal("expected error for corrupt boot config")
		}
		h := s.hello()
		if h.Config != 0 || h.Errors == "" || h.ConfigStatus == nil || !h.ConfigStatus.Degraded {
			t.Fatalf("expected degraded hello for corrupt boot config: %+v %+v", h, h.ConfigStatus)
		}
	})

	t.Run("boot apply failure allows same version repair", func(t *testing.T) {
		dir := t.TempDir()
		raw, _ := json.Marshal(engine.Config{Version: 5, ClientRevision: 2})
		if err := os.WriteFile(filepath.Join(dir, "config.json"), raw, 0o600); err != nil {
			t.Fatal(err)
		}
		s := newTestConfigServer(t, dir)
		s.applyXrayFn = func(engine.Config) error { return nil }
		failDNS := true
		s.applyDNSFn = func(engine.Config) error {
			if failDNS {
				return errors.New("boot dns failure")
			}
			return nil
		}
		if err := s.loadBootConfig(); err == nil {
			t.Fatal("expected error when boot DNS fails")
		}
		h := s.hello()
		if h.Config != 0 || h.ConfigStatus == nil || !h.ConfigStatus.Degraded ||
			h.ConfigStatus.Desired != (ConfigRevision{Version: 5, ClientRevision: 2}) ||
			h.ConfigStatus.Applied != (ConfigRevision{}) ||
			h.ConfigStatus.Durable != (ConfigRevision{Version: 5, ClientRevision: 2}) {
			t.Fatalf("unexpected boot failure hello: %+v %+v", h, h.ConfigStatus)
		}

		// Pushing V5 again after fixing DNS must NOT be treated as stale and must heal the node.
		failDNS = false
		if code, res := doPutConfig(t, s, engine.Config{Version: 5, ClientRevision: 2}); code != 200 || !res.OK {
			t.Fatalf("repair v5 failed: %d %+v", code, res)
		}
		h2 := s.hello()
		if h2.Config != 5 || h2.ClientRevision != 2 || h2.ConfigStatus.Degraded || h2.Errors != "" {
			t.Fatalf("node did not recover from boot failure: %+v %+v", h2, h2.ConfigStatus)
		}
	})
}
