package node

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/pki"
	"github.com/Sir-MmD/dns-ui/internal/wattunnel"
)

// Exercise the actual supervisor, config files, log redaction and restart
// behavior without installing a release or touching host network devices.
func wtFixture(t *testing.T) (*watTunnelService, *wtRunner) {
	t.Helper()
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "node"), 0700); err != nil {
		t.Fatal(err)
	}
	runner := &wtRunner{links: map[string]bool{}}
	s := newWatTunnelService(dir, 17443, slog.Default(), runner)
	t.Cleanup(s.close)
	program := []byte("#!/bin/sh\nwhile read -r k v; do if [ \"$k\" = key: ]; then echo \"key $v\"; fi; done < \"$2\"\nexec sleep 300\n")
	if err := os.WriteFile(s.core.BinPath(), program, 0700); err != nil {
		t.Fatal(err)
	}
	meta := map[string]string{"version": "v5.0.2", "sha256": fmt.Sprintf("%x", sha256.Sum256(program))}
	if err := saveWatTunnel(filepath.Join(s.core.Dir(), "bin", "meta.json"), meta); err != nil {
		t.Fatal(err)
	}
	return s, runner
}

func wtClient(t *testing.T, s *watTunnelService) *Client {
	t.Helper()
	ca, err := pki.LoadOrCreateCA(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	key, csr, err := pki.NewNodeKey()
	if err != nil {
		t.Fatal(err)
	}
	cert, _, _, err := ca.SignNode(csr, 2, []string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	pair, err := tls.X509KeyPair(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	s.register(mux)
	srv := httptest.NewUnstartedServer(gzipMiddleware(mux))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{pair}, ClientCAs: ca.Pool(), ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS13}
	srv.EnableHTTP2 = true
	srv.StartTLS()
	t.Cleanup(srv.Close)
	addr := srv.Listener.Addr().(*net.TCPAddr)
	c := NewClient(2, addr.IP.String(), addr.Port, ca, nil)
	t.Cleanup(c.Close)
	return c
}

func wtMgmtSpec() MgmtWatTunnelApplyRequest {
	return MgmtWatTunnelApplyRequest{Config: wattunnel.TunnelConfig{
		Name: "control", Mode: wattunnel.ModeClient, Carrier: "tcp", Listen: ":4443", Bind: "0.0.0.0", Ports: []string{"53/udp"}, MetricsAddr: "127.0.0.1:19801",
	}, Key: "private-control-secret", Staged: true}
}

func wtEventually(t *testing.T, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(4 * time.Second)
	for !condition() {
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for WatTunnel state")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestWatTunnelMgmtMTLSCommitBootAndDelete(t *testing.T) {
	s, runner := wtFixture(t)
	c := wtClient(t, s)
	ctx := t.Context()
	req := wtMgmtSpec()
	st, err := c.PutMgmtWatTunnel(ctx, req)
	if err != nil || st.Staged == nil || st.Committed != nil || st.RuntimeStatus == nil || !st.RuntimeStatus.Running {
		t.Fatal(st, err)
	}
	if st.Staged.Mode != wattunnel.ModeServer || st.Staged.Bind != "127.0.0.1" || !slices.Equal(st.Staged.Ports, []string{"17443/tcp"}) {
		t.Fatal("unsafe management target")
	}
	if delta := st.StagedExpiresAt - time.Now().Unix(); delta < 43 || delta > 45 {
		t.Fatal("unexpected stage deadline", delta)
	}
	if _, err := os.Stat(s.mgmt.filePath); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("stage persisted", err)
	}
	if _, err := c.EnsureWatTunnel(ctx, "control", WatTunnelEnsureRequest{Config: *st.Staged, Key: "traffic"}); err == nil {
		t.Fatal("overwrote the management tunnel")
	}
	if err := c.DeleteWatTunnel(ctx, "control", false); err == nil {
		t.Fatal("deleted management via traffic endpoint")
	}
	st, err = c.CommitMgmtWatTunnel(ctx)
	if err != nil || st.Staged != nil || st.Committed == nil || !s.hello().MgmtActive {
		t.Fatal(st, err)
	}
	info, err := os.Stat(s.mgmt.filePath)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("management state permissions", err)
	}
	if _, err := c.CommitMgmtWatTunnel(ctx); err == nil {
		t.Fatal("accepted duplicate commit")
	}
	if err := s.core.StopAll(); err != nil {
		t.Fatal(err)
	}
	reloaded := newWatTunnelService(filepath.Dir(s.core.Dir()), 17443, slog.Default(), runner)
	t.Cleanup(reloaded.close)
	if err := reloaded.LoadAndEnsure(ctx); err != nil {
		t.Fatal(err)
	}
	rc := wtClient(t, reloaded)
	loaded, err := rc.GetMgmtWatTunnel(ctx)
	if err != nil || loaded.RuntimeStatus == nil || !loaded.RuntimeStatus.Running || loaded.RuntimeStatus.ConfigHash != st.RuntimeStatus.ConfigHash {
		t.Fatal(loaded, err)
	}
	if err := reloaded.core.StopTunnel("control"); err != nil {
		t.Fatal(err)
	}
	if err := reloaded.reconcile(ctx); err != nil || !reloaded.hello().MgmtActive {
		t.Fatal("management watchdog", err)
	}
	deleted, err := rc.DeleteMgmtWatTunnel(ctx)
	if err != nil || deleted.Configured || reloaded.hello().MgmtActive {
		t.Fatal(deleted, err)
	}
	if _, err := os.Stat(s.mgmt.filePath); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("state left after deletion", err)
	}
}

func TestWatTunnelMgmtRollback(t *testing.T) {
	for _, mode := range []string{"explicit", "timeout", "failed-commit", "failed-immediate"} {
		t.Run(mode, func(t *testing.T) {
			s, _ := wtFixture(t)
			ctx := t.Context()
			original := wtMgmtSpec()
			original.Staged = false
			before, err := s.mgmt.Apply(ctx, original)
			if err != nil {
				t.Fatal(err)
			}
			s.mgmt.testCommitTimeout = 250 * time.Millisecond
			next := wtMgmtSpec()
			next.Key = "rotated-management-key"
			next.Config.Listen = ":4444"
			if mode == "failed-commit" || mode == "failed-immediate" {
				s.mgmt.filePath = filepath.Dir(s.mgmt.filePath) // rename onto an existing directory fails
			}
			if mode == "failed-immediate" {
				next.Staged = false
			}
			c := wtClient(t, s)
			st, err := c.PutMgmtWatTunnel(ctx, next)
			if mode == "failed-immediate" {
				if err == nil {
					t.Fatal("immediate persistence unexpectedly succeeded")
				}
			} else {
				if err != nil || st.Staged == nil || st.Committed == nil || st.RuntimeStatus.ConfigHash == before.RuntimeStatus.ConfigHash {
					t.Fatal(st, err)
				}
				if err := s.reconcile(ctx); err != nil || s.mgmt.Status().RuntimeStatus.ConfigHash != st.RuntimeStatus.ConfigHash {
					t.Fatal("watchdog overwrote stage", err)
				}
				switch mode {
				case "explicit":
					if _, err := c.RollbackMgmtWatTunnel(ctx); err != nil {
						t.Fatal(err)
					}
				case "failed-commit":
					if _, err := c.CommitMgmtWatTunnel(ctx); err == nil {
						t.Fatal("commit succeeded without persistence")
					}
					s.mgmt.mu.Lock()
					armed := s.mgmt.timer != nil && s.mgmt.staged != nil
					s.mgmt.mu.Unlock()
					if !armed {
						t.Fatal("failed commit disarmed rollback")
					}
				}
			}
			wtEventually(t, func() bool { return s.mgmt.Status().Staged == nil })
			after := s.mgmt.Status()
			if after.RuntimeStatus == nil || !after.RuntimeStatus.Running || after.RuntimeStatus.ConfigHash != before.RuntimeStatus.ConfigHash || after.Committed.Listen != original.Config.Listen {
				t.Fatal("previous management config was not restored")
			}
		})
	}
}

func TestWatTunnelStageExpiryAndReplacement(t *testing.T) {
	s, _ := wtFixture(t)
	ctx := t.Context()
	req := wtMgmtSpec()
	s.mgmt.testCommitTimeout = 60 * time.Millisecond
	if _, err := s.mgmt.Apply(ctx, req); err != nil {
		t.Fatal(err)
	}
	wtEventually(t, func() bool { return !s.mgmt.Status().Configured })
	if s.core.CoreStatus().TotalTunnels != 0 {
		t.Fatal("uncommitted process left behind")
	}
	if _, err := s.mgmt.Apply(ctx, req); err != nil {
		t.Fatal(err)
	}
	req.Config.Name = "replacement"
	s.mgmt.testCommitTimeout = 2 * time.Second
	if _, err := s.mgmt.Apply(ctx, req); err != nil {
		t.Fatal(err)
	}
	time.Sleep(90 * time.Millisecond)
	if st := s.mgmt.Status(); st.Staged == nil || st.Staged.Name != "replacement" || s.core.CoreStatus().TotalTunnels != 1 {
		t.Fatal("stale timer affected replacement")
	}
	if _, err := s.mgmt.Commit(); err != nil {
		t.Fatal(err)
	}
}

func TestWatTunnelWGKeyAndSecretRejection(t *testing.T) {
	s, _ := wtFixture(t)
	c := wtClient(t, s)
	ctx := t.Context()
	key, err := c.EnsureWGKey(ctx, "dnswt1")
	if err != nil || wattunnel.ValidateWGKey(key) != nil {
		t.Fatal("invalid public key", err)
	}
	raw, err := os.ReadFile(filepath.Join(s.core.Dir(), "wg", "dnswt1.key"))
	if err != nil {
		t.Fatal(err)
	}
	priv := strings.TrimSpace(string(raw))
	want, err := wattunnel.PublicKeyFromPrivate(priv)
	if err != nil || key != want || key == priv {
		t.Fatal("wrong public identity")
	}
	var out map[string]any
	if err := c.do(ctx, "POST", "/v1/wattunnel/wg/keygen", WGKeyRequest{Interface: "dnswt1"}, &out); err != nil || len(out) != 1 || out["public_key"] != key {
		t.Fatal("unexpected keygen fields", err)
	}
	if _, err := c.EnsureWGKey(ctx, "eth0"); err == nil {
		t.Fatal("accepted unmanaged device")
	}
	for _, body := range []string{
		"{\"wg_config\":{\"private_key\":\"rejected-secret\"}}",
		"{\"wg_config\":{\"peers\":[{\"preshared_key\":\"rejected-secret\"}]}}",
		"{} {\"private_key\":\"rejected-secret\"}",
	} {
		err := c.do(ctx, "PUT", "/v1/wattunnel/tunnels/test", rawBody{data: []byte(body)}, nil)
		if err == nil || !strings.Contains(err.Error(), "unknown WatTunnel") || strings.Contains(err.Error(), "rejected-secret") {
			t.Fatal("expected secret-safe decoder rejection", err)
		}
	}
}

// No host commands are executed. Fixture rows include both secret columns
// of wg show dump so we can detect leaks on the wire, before client decoding.
type wtRunner struct {
	mu            sync.Mutex
	links         map[string]bool
	commands      []string
	fail          string
	route6Default string
	outputs       map[string]string
}

func (r *wtRunner) LookPath(name string) (string, error) { return name, nil }
func (r *wtRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	return r.RunStdin(ctx, "", name, args...)
}
func (r *wtRunner) RunStdin(ctx context.Context, input, name string, args ...string) ([]byte, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	cmd := name + " " + strings.Join(args, " ")
	r.commands = append(r.commands, cmd)
	if name == "nft" && input != "" {
		r.commands = append(r.commands, input)
	}
	if cmd == r.fail {
		return nil, errors.New("simulated network failure")
	}
	switch {
	case strings.HasPrefix(cmd, "ip -o -d link show dev "):
		iface := args[len(args)-1]
		if !r.links[iface] {
			return []byte("device does not exist"), errors.New("no link")
		}
		return []byte("5: " + iface + ": <POINTOPOINT,UP> mtu 1360 link/none \\ wireguard"), nil
	case strings.HasPrefix(cmd, "ip link add dev "):
		r.links[args[3]] = true
	case strings.HasPrefix(cmd, "ip link del dev "):
		delete(r.links, args[3])
	case strings.HasPrefix(cmd, "wg show ") && strings.HasSuffix(cmd, " dump"):
		return []byte("dump-private\tpublic\t51820\toff\npeer-public\tdump-psk\t(none)\t0.0.0.0/0\t123\t12\t34\t25\n"), nil
	case cmd == "ip -6 route show default":
		if r.route6Default != "" {
			return []byte(r.route6Default), nil
		}
		return nil, nil
	case cmd == "sysctl -n net.ipv4.ip_forward":
		return []byte("1"), nil
	case cmd == "nft list table inet dns_ui_wt_exit":
		return []byte("table inet dns_ui_wt_exit"), nil
	}
	if out, ok := r.outputs[cmd]; ok {
		return []byte(out), nil
	}
	return nil, nil
}

func wtTrafficSpec(t *testing.T) WatTunnelEnsureRequest {
	t.Helper()
	_, pub, err := wattunnel.GenerateWGKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	return WatTunnelEnsureRequest{
		Config:      wattunnel.TunnelConfig{Name: "edge", Mode: wattunnel.ModeClient, Key: "traffic-secret", Carrier: "tcp", Peer: "example.org:443", MetricsAddr: "127.0.0.1:19802", Ports: []string{"51821:51820/udp"}},
		WGConfig:    &wattunnel.WGSpec{Interface: "dnswt1", Role: "entry", LocalIP: "10.214.0.6", PeerIP: "10.214.0.5", PrefixLen: 30, ListenPort: 51820, Peers: []wattunnel.WGPeerSpec{{PublicKey: pub, AllowedIPs: []string{"0.0.0.0/0"}, Endpoint: "127.0.0.1:51821"}}},
		EdgeRouting: &WatTunnelEdgeRouting{Slot: 1, ExitWGIP: "10.214.0.5"},
	}
}

func TestWatTunnelTrafficMTLSStatusAndRecovery(t *testing.T) {
	s, runner := wtFixture(t)
	c := wtClient(t, s)
	ctx := t.Context()
	req := wtTrafficSpec(t)
	key, err := c.EnsureWGKey(ctx, "dnswt1")
	if err != nil {
		t.Fatal(err)
	}
	first, err := c.EnsureWatTunnel(ctx, "edge", req)
	if err != nil || !first.OK || first.WGPublicKey != key || !first.RuntimeStatus.Running || first.WGStatus == nil || !first.WGStatus.Up {
		t.Fatal(first, err)
	}
	again, err := c.EnsureWatTunnel(ctx, "edge", req)
	if err != nil || again.RuntimeStatus.PID != first.RuntimeStatus.PID || again.WGPublicKey != key {
		t.Fatal("non-idempotent apply", err)
	}
	if !slices.Contains(runner.commands, "ip route replace default dev dnswt1 table 261 proto 147") {
		t.Fatal("missing policy routing")
	}
	if st, err := c.RestartWatTunnel(ctx, "edge"); err != nil || !st.Running || st.Restarts != 1 {
		t.Fatal(st, err)
	}
	wtEventually(t, func() bool { return len(s.core.Logs("edge", 0)) > 0 })
	lines, err := c.WatTunnelLogs(ctx, "edge", 1)
	if err != nil || len(lines) != 1 || lines[0].Line != "key [redacted]" {
		t.Fatal("log redaction failed", err)
	}
	if _, err := c.PutMgmtWatTunnel(ctx, wtMgmtSpec()); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/v1/wattunnel/status", "/v1/mgmt/wattunnel", "/v1/wattunnel/tunnels/edge/logs"} {
		var raw json.RawMessage
		if err := c.do(ctx, "GET", path, nil, &raw); err != nil {
			t.Fatal(err)
		}
		for _, secret := range []string{"dump-private", "dump-psk", req.Config.Key, wtMgmtSpec().Key} {
			if strings.Contains(string(raw), secret) {
				t.Fatalf("secret exposed by %s", path)
			}
		}
	}
	st, err := c.GetWatTunnelStatus(ctx)
	if err != nil || st.Core.RunningTunnels != 2 || len(st.Tunnels) != 2 || len(st.WGInterfaces) != 1 || len(st.WGInterfaces[0].Peers) != 1 || st.WGInterfaces[0].Peers[0].RxBytes != 12 {
		t.Fatal(st, err)
	}
	if h := s.hello(); !h.Supported || !h.CoreInstalled || !h.MgmtActive || h.RunningTunnels != 2 || h.TotalTunnels != 2 {
		t.Fatal(h)
	}
	diag, err := c.DiagWatTunnelExitIP(ctx, WatTunnelExitIPRequest{Interface: "dnswt1", Slot: 1})
	if err == nil || diag.Routing == nil || diag.Routing.OK || diag.ExitIP != "" || diag.LatencyMS != nil || diag.WGStatus == nil {
		t.Fatal("reported success without route", diag, err)
	}
	if err := s.core.StopAll(); err != nil {
		t.Fatal(err)
	}
	reloaded := newWatTunnelService(filepath.Dir(s.core.Dir()), 17443, slog.Default(), runner)
	t.Cleanup(reloaded.close)
	runner.links = map[string]bool{}
	runner.commands = nil
	if err := reloaded.LoadAndEnsure(ctx); err != nil {
		t.Fatal(err)
	}
	if !runner.links["dnswt1"] || !slices.Contains(runner.commands, "ip route replace default dev dnswt1 table 261 proto 147") || reloaded.hello().RunningTunnels != 1 || reloaded.hello().MgmtActive {
		t.Fatal("boot did not restore only committed state")
	}
	if err := reloaded.core.StopTunnel("edge"); err != nil {
		t.Fatal(err)
	}
	delete(runner.links, "dnswt1")
	if err := reloaded.reconcile(ctx); err != nil || !runner.links["dnswt1"] || reloaded.hello().RunningTunnels != 1 {
		t.Fatal("traffic watchdog", err)
	}
	rc := wtClient(t, reloaded)
	if err := os.Remove(filepath.Join(reloaded.core.Dir(), "wg-state.json")); err != nil {
		t.Fatal(err)
	}
	if err := reloaded.reconcile(ctx); err != nil {
		t.Fatal("recover lost WireGuard index", err)
	}
	if specs, err := reloaded.wgSpecs(); err != nil || specs["dnswt1"].Role != "entry" {
		t.Fatal("WireGuard index missing after recovery", err)
	}
	if recovered, err := rc.EnsureWGKey(ctx, "dnswt1"); err != nil || recovered != key {
		t.Fatal("WireGuard recovery changed the node identity", err)
	}
	if err := rc.DeleteWatTunnel(ctx, "edge", true); err != nil {
		t.Fatal(err)
	}
	if runner.links["dnswt1"] || reloaded.hello().RunningTunnels != 0 {
		t.Fatal("teardown incomplete")
	}
	for _, p := range []string{"wg/dnswt1.key", "tunnels/edge.yml"} {
		if _, err := os.Stat(filepath.Join(s.core.Dir(), p)); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("file left behind", p)
		}
	}
}

func TestWatTunnelExitCleanupAndFailure(t *testing.T) {
	s, runner := wtFixture(t)
	c := wtClient(t, s)
	ctx := t.Context()
	req := wtTrafficSpec(t)
	req.EdgeRouting = nil
	req.WGConfig.Role = "exit"
	req.WGConfig.Peers[0].AllowedIPs = []string{"10.214.0.5/32"}
	req.ExitNetworking = &WatTunnelExitNetworking{Enabled: true, EdgeInnerIPs: []string{"10.214.0.5"}}
	out, err := c.EnsureWatTunnel(ctx, "edge", req)
	if err != nil {
		t.Fatal(err)
	}
	diag, err := c.DiagWatTunnelExitIP(ctx, WatTunnelExitIPRequest{Interface: "dnswt1"})
	if err == nil || diag.Firewall == nil || !diag.Firewall.OK || diag.ExitIP != "" {
		t.Fatal(diag, err)
	}
	req.Config.Name = "second"
	req.Config.MetricsAddr = "127.0.0.1:19803"
	req.WGConfig.Interface = "dnswt2"
	if _, err := c.EnsureWatTunnel(ctx, "second", req); err != nil {
		t.Fatal(err)
	}
	const removeTable = "table inet dns_ui_wt_exit\ndelete table inet dns_ui_wt_exit\n"
	if err := c.DeleteWatTunnel(ctx, "edge", false); err != nil {
		t.Fatal(err)
	}
	if slices.Contains(runner.commands, removeTable) {
		t.Fatal("removed shared firewall prematurely")
	}
	if key, err := c.EnsureWGKey(ctx, "dnswt1"); err != nil || key != out.WGPublicKey {
		t.Fatal("identity not retained", err)
	}
	if err := c.DeleteWatTunnel(ctx, "second", false); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(runner.commands, removeTable) {
		t.Fatal("left exit rules behind")
	}
	runner.fail = "ip route replace default dev dnswt1 table 261 proto 147"
	if _, err := c.EnsureWatTunnel(ctx, "edge", wtTrafficSpec(t)); err == nil {
		t.Fatal("routing failure ignored")
	}
	if len(runner.links) != 0 || s.core.CoreStatus().TotalTunnels != 0 {
		t.Fatal("failed apply leaked resources")
	}
}

func TestWatTunnelBinaryAndSpeedtestRPC(t *testing.T) {
	s, _ := wtFixture(t)
	c := wtClient(t, s)
	ctx := t.Context()
	if _, err := c.UploadWatTunnelCore(ctx, strings.NewReader("bad"), strings.Repeat("0", 64)); err == nil || !strings.Contains(err.Error(), "SHA-256 mismatch") {
		t.Fatal("upload did not verify header", err)
	}
	if _, err := c.InstallWatTunnelCore(ctx, WatTunnelInstallRequest{URL: "https://example.invalid/binary"}); err == nil || !strings.Contains(err.Error(), "SHA-256") {
		t.Fatal("accepted unchecked URL", err)
	}
	if _, err := c.RollbackWatTunnelCore(ctx); err == nil {
		t.Fatal("missing rollback unexpectedly succeeded")
	}
	metrics := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RequestURI() != "/speedtest?dir=down&mb=3" {
			t.Error("unexpected metrics request", r.URL)
		}
		writeJSON(w, map[string]int{"bytes": 12345})
	}))
	defer metrics.Close()
	req := wtTrafficSpec(t)
	req.WGConfig, req.EdgeRouting = nil, nil
	req.Config.MetricsAddr = metrics.Listener.Addr().String()
	if _, err := c.EnsureWatTunnel(ctx, "edge", req); err != nil {
		t.Fatal(err)
	}
	res, err := c.DiagWatTunnelSpeedtest(ctx, WatTunnelSpeedtestRequest{Name: "edge", Dir: "down", MB: 3})
	if err != nil || res["bytes"] != float64(12345) {
		t.Fatal(res, err)
	}
	if st, err := c.UninstallWatTunnelCore(ctx); err != nil || st.RunningTunnels != 0 || st.Installed {
		t.Fatal(st, err)
	}
}

func TestWatTunnelRenamedManagementReusesListener(t *testing.T) {
	s, _ := wtFixture(t)
	ctx := t.Context()
	req := wtMgmtSpec()
	req.Staged = false
	before, err := s.mgmt.Apply(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	req.Config.Name = "new-control"
	req.Staged = true
	if _, err := s.mgmt.Apply(ctx, req); err != nil {
		t.Fatal(err)
	}
	if st, err := s.mgmt.Rollback(); err != nil || st.RuntimeStatus == nil || !st.RuntimeStatus.Running || st.RuntimeStatus.ConfigHash != before.RuntimeStatus.ConfigHash {
		t.Fatal("renamed rollback lost control path", err)
	}
	if _, err := s.mgmt.Apply(ctx, req); err != nil {
		t.Fatal(err)
	}
	if st, err := s.mgmt.Commit(); err != nil || st.Committed == nil || st.Committed.Name != req.Config.Name || s.core.CoreStatus().TotalTunnels != 1 {
		t.Fatal("renamed commit failed", err)
	}
}

func TestWatTunnelHistoryAndCarrierToggleMTLS(t *testing.T) {
	s, _ := wtFixture(t)
	c := wtClient(t, s)
	ctx := t.Context()

	var emptyHistory bool
	var mu sync.Mutex
	var toggleCalls int
	metrics := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/stats/history":
			mu.Lock()
			empty := emptyHistory
			mu.Unlock()
			if empty {
				fmt.Fprint(w, `[]`)
				return
			}
			fmt.Fprint(w, `[{"ts":1700000100,"alive":true,"srtt_ms":15.5,"min_rtt_ms":10.2,"rate_bps":500000,"loss_pct":0.5,"retrans":2,"bytes_in":1234,"bytes_out":5678,"sessions_up":3}]`)
		case r.Method == http.MethodPost && r.URL.Path == "/carrier/toggle":
			mu.Lock()
			toggleCalls++
			mu.Unlock()
			carrier := r.URL.Query().Get("carrier")
			fmt.Fprintf(w, `{"carrier":%q,"muted":true,"status":"muted","password":"other-secret"}`, carrier)
		default:
			http.Error(w, "unexpected", http.StatusNotFound)
		}
	}))
	defer metrics.Close()

	req := wtTrafficSpec(t)
	req.WGConfig, req.EdgeRouting = nil, nil
	req.Config.MetricsAddr = metrics.Listener.Addr().String()
	if _, err := c.EnsureWatTunnel(ctx, "edge", req); err != nil {
		t.Fatal(err)
	}

	// History over mTLS via Client
	samples, err := c.WatTunnelHistory(ctx, "edge")
	if err != nil || len(samples) != 1 {
		t.Fatalf("WatTunnelHistory failed: samples=%+v err=%v", samples, err)
	}
	if samples[0].TS != 1700000100 || !samples[0].Alive || samples[0].SRTTMs != 15.5 || samples[0].MinRTTMs == nil || *samples[0].MinRTTMs != 10.2 ||
		samples[0].RateBps != 500000 || samples[0].LossPct == nil || *samples[0].LossPct != 0.5 || samples[0].Retrans != 2 ||
		samples[0].BytesIn != 1234 || samples[0].BytesOut != 5678 || samples[0].SessionsUp != 3 {
		t.Fatalf("unexpected history sample: %+v", samples[0])
	}

	// Empty history returns JSON {"samples":[]}
	mu.Lock()
	emptyHistory = true
	mu.Unlock()
	var rawHistory json.RawMessage
	if err := c.do(ctx, http.MethodGet, "/v1/wattunnel/tunnels/edge/history", nil, &rawHistory); err != nil {
		t.Fatalf("raw history request failed: %v", err)
	}
	if strings.TrimSpace(string(rawHistory)) != `{"samples":[]}` {
		t.Fatalf("expected empty samples JSON array, got %s", rawHistory)
	}
	emptySamples, err := c.WatTunnelHistory(ctx, "edge")
	if err != nil || emptySamples == nil || len(emptySamples) != 0 {
		t.Fatalf("expected non-nil empty slice, got %#v err=%v", emptySamples, err)
	}

	// Carrier toggle over mTLS via Client
	res, err := c.ToggleWatTunnelCarrier(ctx, "edge", "tls-rev")
	if err != nil {
		t.Fatalf("ToggleWatTunnelCarrier failed: %v", err)
	}
	if res.Carrier != "tls-rev" || !res.Muted || res.Status != "muted" {
		t.Fatalf("unexpected toggle result: %+v", res)
	}

	var wire json.RawMessage
	if err := c.do(ctx, http.MethodPost, "/v1/wattunnel/tunnels/edge/carrier-toggle", WatTunnelCarrierToggleRequest{Carrier: "tcp"}, &wire); err != nil || strings.Contains(string(wire), `"raw"`) || strings.Contains(string(wire), "other-secret") {
		t.Fatalf("unsafe toggle mTLS response %s: %v", wire, err)
	}

	// Invalid carriers rejected before touching metrics endpoint
	mu.Lock()
	callsBefore := toggleCalls
	mu.Unlock()
	for _, bad := range []string{"", "tcp&foo=1", "tcp/bar", "bad carrier"} {
		if _, err := c.ToggleWatTunnelCarrier(ctx, "edge", bad); err == nil {
			t.Fatalf("accepted invalid carrier %q", bad)
		}
	}
	// Unknown JSON fields rejected by wtRead
	if err := c.do(ctx, http.MethodPost, "/v1/wattunnel/tunnels/edge/carrier-toggle", rawBody{data: []byte(`{"carrier":"tcp","extra":true}`)}, nil); err == nil {
		t.Fatal("accepted unknown JSON field in carrier-toggle")
	}
	mu.Lock()
	callsAfter := toggleCalls
	mu.Unlock()
	if callsAfter != callsBefore {
		t.Fatalf("invalid toggle requests reached metrics server: before=%d after=%d", callsBefore, callsAfter)
	}

	// Unknown tunnel returns error on both endpoints
	if _, err := c.WatTunnelHistory(ctx, "nonexistent"); err == nil {
		t.Fatal("history succeeded for unknown tunnel")
	}
	if _, err := c.ToggleWatTunnelCarrier(ctx, "nonexistent", "tcp"); err == nil {
		t.Fatal("carrier toggle succeeded for unknown tunnel")
	}
}

func TestWatTunnelDualStackIPv6EdgeExitAndRollback(t *testing.T) {
	ctx := t.Context()

	t.Run("dual-stack edge apply, downgrade to IPv4, and delete cleanup", func(t *testing.T) {
		s, runner := wtFixture(t)
		c := wtClient(t, s)
		req := wtTrafficSpec(t)
		req.WGConfig.LocalIP6 = "fd14:214:1::2"
		req.WGConfig.PeerIP6 = "fd14:214:1::1"
		req.WGConfig.PrefixLen6 = 126
		req.WGConfig.Peers[0].AllowedIPs = []string{"0.0.0.0/0", "::/0"}

		out, err := c.EnsureWatTunnel(ctx, "edge", req)
		if err != nil || !out.OK {
			t.Fatalf("dual-stack edge ensure failed: %+v err=%v", out, err)
		}
		for _, want := range []string{
			"ip -6 addr replace fd14:214:1::2/126 dev dnswt1",
			"ip -6 route replace unreachable default metric 4294967295 table 261 proto 147",
			"ip -6 rule add fwmark 0x0d610000/0xffff0000 lookup 261 pref 1101",
			"ip -6 route replace default dev dnswt1 table 261 proto 147",
		} {
			if !slices.Contains(runner.commands, want) {
				t.Fatalf("missing expected command %q in %v", want, runner.commands)
			}
		}
		hasEdge6NFT := false
		for _, cmd := range runner.commands {
			if strings.Contains(cmd, "table ip6 dns_ui_wt_edge6") &&
				strings.Contains(cmd, `meta mark & 0xffff0000 == 0x0d610000 oifname != "dnswt1" drop`) {
				hasEdge6NFT = true
				break
			}
		}
		if !hasEdge6NFT {
			t.Fatalf("missing ip6 dns_ui_wt_edge6 kill-switch in %v", runner.commands)
		}

		// Downgrade to IPv4-only removes IPv6 address and IPv6 edge routing while keeping IPv4 intact.
		runner.commands = nil
		req.WGConfig.LocalIP6 = ""
		req.WGConfig.PeerIP6 = ""
		req.WGConfig.PrefixLen6 = 0
		req.WGConfig.Peers[0].AllowedIPs = []string{"0.0.0.0/0"}
		if _, err := c.EnsureWatTunnel(ctx, "edge", req); err != nil {
			t.Fatalf("downgrade to IPv4-only failed: %v", err)
		}
		if !slices.Contains(runner.commands, "ip -6 addr del fd14:214:1::2/126 dev dnswt1") {
			t.Fatalf("did not remove old IPv6 address on downgrade: %v", runner.commands)
		}
		if !slices.Contains(runner.commands, "table ip6 dns_ui_wt_edge6\ndelete table ip6 dns_ui_wt_edge6\n") {
			t.Fatalf("did not clean up dns_ui_wt_edge6 on downgrade: %v", runner.commands)
		}

		// Re-enable dual-stack and verify delete cleans up IPv6 edge routing cleanly.
		req.WGConfig.LocalIP6 = "fd14:214:1::2"
		req.WGConfig.PeerIP6 = "fd14:214:1::1"
		req.WGConfig.PrefixLen6 = 126
		req.WGConfig.Peers[0].AllowedIPs = []string{"0.0.0.0/0", "::/0"}
		if _, err := c.EnsureWatTunnel(ctx, "edge", req); err != nil {
			t.Fatalf("re-enable dual-stack failed: %v", err)
		}
		runner.commands = nil
		if err := c.DeleteWatTunnel(ctx, "edge", false); err != nil {
			t.Fatalf("delete dual-stack edge failed: %v", err)
		}
		if !slices.Contains(runner.commands, "table ip6 dns_ui_wt_edge6\ndelete table ip6 dns_ui_wt_edge6\n") {
			t.Fatalf("did not clean up dns_ui_wt_edge6 on delete: %v", runner.commands)
		}
	})

	t.Run("dual-stack edge failure rolls back IPv4 and IPv6 resources", func(t *testing.T) {
		s, runner := wtFixture(t)
		c := wtClient(t, s)
		req := wtTrafficSpec(t)
		req.WGConfig.LocalIP6 = "fd14:214:1::2"
		req.WGConfig.PeerIP6 = "fd14:214:1::1"
		req.WGConfig.PrefixLen6 = 126
		req.WGConfig.Peers[0].AllowedIPs = []string{"0.0.0.0/0", "::/0"}
		runner.fail = "ip -6 route replace default dev dnswt1 table 261 proto 147"

		if _, err := c.EnsureWatTunnel(ctx, "edge", req); err == nil {
			t.Fatal("expected error when IPv6 edge route fails")
		}
		if len(runner.links) != 0 || s.core.CoreStatus().TotalTunnels != 0 {
			t.Fatalf("failed dual-stack edge apply leaked resources: links=%v tunnels=%d", runner.links, s.core.CoreStatus().TotalTunnels)
		}
	})

	t.Run("dual-stack exit applies RA-safe forwarding, NAT66, and cleans up", func(t *testing.T) {
		s, runner := wtFixture(t)
		runner.route6Default = "default via fe80::1 dev eth0 proto ra metric 1024 pref medium\n"
		c := wtClient(t, s)
		req := wtTrafficSpec(t)
		req.Config.Name = "exit1"
		req.EdgeRouting = nil
		req.WGConfig.Role = "exit"
		req.WGConfig.LocalIP6 = "fd14:214:1::1"
		req.WGConfig.PeerIP6 = "fd14:214:1::2"
		req.WGConfig.PrefixLen6 = 126
		req.WGConfig.Peers[0].AllowedIPs = []string{"10.214.0.5/32", "fd14:214:1::2/128"}
		req.ExitNetworking = &WatTunnelExitNetworking{Enabled: true, EdgeInnerIPs: []string{"10.214.0.5"}}

		out, err := c.EnsureWatTunnel(ctx, "exit1", req)
		if err != nil || !out.OK {
			t.Fatalf("dual-stack exit ensure failed: %+v err=%v", out, err)
		}

		idxRA := slices.Index(runner.commands, "sysctl -w net.ipv6.conf.eth0.accept_ra=2")
		idxDefRA := slices.Index(runner.commands, "sysctl -w net.ipv6.conf.default.accept_ra=2")
		idxFwd := slices.Index(runner.commands, "sysctl -w net.ipv6.conf.all.forwarding=1")
		if idxRA < 0 || idxDefRA < 0 || idxFwd < 0 || !(idxRA < idxDefRA && idxDefRA < idxFwd) {
			t.Fatalf("wrong RA/forwarding ordering: ra=%d def=%d fwd=%d cmds=%v", idxRA, idxDefRA, idxFwd, runner.commands)
		}
		hasExit6NFT := false
		for _, cmd := range runner.commands {
			if strings.Contains(cmd, "table ip6 dns_ui_wt_exit6") &&
				strings.Contains(cmd, `iifname "dnswt1" oifname != "dnswt*" ip6 saddr fd14:214:1::/126 masquerade`) {
				hasExit6NFT = true
				break
			}
		}
		if !hasExit6NFT {
			t.Fatalf("missing dns_ui_wt_exit6 NAT66 rules in %v", runner.commands)
		}

		// Delete cleans up dns_ui_wt_exit6 cleanly.
		runner.commands = nil
		if err := c.DeleteWatTunnel(ctx, "exit1", false); err != nil {
			t.Fatalf("delete dual-stack exit failed: %v", err)
		}
		if !slices.Contains(runner.commands, "table ip6 dns_ui_wt_exit6\ndelete table ip6 dns_ui_wt_exit6\n") {
			t.Fatalf("did not clean up dns_ui_wt_exit6 on delete: %v", runner.commands)
		}
	})

	t.Run("dual-stack exit accept_ra=2 failure aborts forwarding and rolls back", func(t *testing.T) {
		s, runner := wtFixture(t)
		runner.route6Default = "default via fe80::1 dev eth0 proto ra metric 1024 pref medium\n"
		runner.fail = "sysctl -w net.ipv6.conf.eth0.accept_ra=2"
		c := wtClient(t, s)
		req := wtTrafficSpec(t)
		req.Config.Name = "exit1"
		req.EdgeRouting = nil
		req.WGConfig.Role = "exit"
		req.WGConfig.LocalIP6 = "fd14:214:1::1"
		req.WGConfig.PeerIP6 = "fd14:214:1::2"
		req.WGConfig.PrefixLen6 = 126
		req.WGConfig.Peers[0].AllowedIPs = []string{"10.214.0.5/32", "fd14:214:1::2/128"}
		req.ExitNetworking = &WatTunnelExitNetworking{Enabled: true, EdgeInnerIPs: []string{"10.214.0.5"}}

		_, err := c.EnsureWatTunnel(ctx, "exit1", req)
		if err == nil || !strings.Contains(err.Error(), "accept_ra=2") {
			t.Fatalf("expected accept_ra=2 error, got %v", err)
		}
		for _, cmd := range runner.commands {
			if strings.Contains(cmd, "net.ipv6.conf.all.forwarding=1") {
				t.Fatalf("CRITICAL: enabled IPv6 forwarding after accept_ra=2 failure: %v", runner.commands)
			}
		}
		if len(runner.links) != 0 || s.core.CoreStatus().TotalTunnels != 0 {
			t.Fatalf("failed exit apply leaked resources: links=%v tunnels=%d", runner.links, s.core.CoreStatus().TotalTunnels)
		}
	})

	t.Run("IPv4-only tunnel never invokes any IPv6 commands", func(t *testing.T) {
		s, runner := wtFixture(t)
		c := wtClient(t, s)
		req := wtTrafficSpec(t)
		if _, err := c.EnsureWatTunnel(ctx, "edge", req); err != nil {
			t.Fatal(err)
		}
		if err := c.DeleteWatTunnel(ctx, "edge", false); err != nil {
			t.Fatal(err)
		}
		for _, cmd := range runner.commands {
			if strings.Contains(cmd, "ip -6") || strings.Contains(cmd, "dns_ui_wt_edge6") || strings.Contains(cmd, "dns_ui_wt_exit6") || strings.Contains(cmd, "net.ipv6.") {
				t.Fatalf("IPv4-only lifecycle executed IPv6 command: %s", cmd)
			}
		}
	})

	t.Run("restart reconciliation preserves multi-slot dns_ui_wt_edge6 rules across fresh RoutingManager", func(t *testing.T) {
		s, runner := wtFixture(t)
		c := wtClient(t, s)

		req1 := wtTrafficSpec(t)
		req1.Config.Name = "edge1"
		req1.Config.MetricsAddr = "127.0.0.1:19811"
		req1.WGConfig.Interface = "dnswt1"
		req1.WGConfig.LocalIP6 = "fd14:214:1::2"
		req1.WGConfig.PeerIP6 = "fd14:214:1::1"
		req1.WGConfig.PrefixLen6 = 126
		req1.WGConfig.Peers[0].AllowedIPs = []string{"0.0.0.0/0", "::/0"}
		req1.EdgeRouting = &WatTunnelEdgeRouting{Slot: 1, ExitWGIP: "10.214.0.5"}
		if _, err := c.EnsureWatTunnel(ctx, "edge1", req1); err != nil {
			t.Fatalf("ensure edge1 failed: %v", err)
		}

		req2 := wtTrafficSpec(t)
		req2.Config.Name = "edge2"
		req2.Config.MetricsAddr = "127.0.0.1:19812"
		req2.WGConfig.Interface = "dnswt2"
		req2.WGConfig.LocalIP = "10.214.0.10"
		req2.WGConfig.PeerIP = "10.214.0.9"
		req2.WGConfig.LocalIP6 = "fd14:214:2::2"
		req2.WGConfig.PeerIP6 = "fd14:214:2::1"
		req2.WGConfig.PrefixLen6 = 126
		req2.WGConfig.Peers[0].AllowedIPs = []string{"0.0.0.0/0", "::/0"}
		req2.EdgeRouting = &WatTunnelEdgeRouting{Slot: 2, ExitWGIP: "10.214.0.9"}
		if _, err := c.EnsureWatTunnel(ctx, "edge2", req2); err != nil {
			t.Fatalf("ensure edge2 failed: %v", err)
		}

		if err := s.core.StopAll(); err != nil {
			t.Fatal(err)
		}

		// Simulate node daemon restart with a fresh watTunnelService & RoutingManager.
		// Kernel already has healthy IPv4+IPv6 state for edge1 (slot 1), while edge2 (slot 2)
		// needs IPv6 edge routing re-applied. Applying slot 2 MUST preserve slot 1 in dns_ui_wt_edge6.
		runner.commands = nil
		runner.outputs = map[string]string{
			"ip rule list":                "1101: from all fwmark 0xd610000/0xffff0000 lookup 261\n",
			"ip route show table 261":     "default dev dnswt1 proto 147 scope link\nunreachable default proto 147 metric 4294967295\n",
			"nft list table inet dns_ui_wt_edge": "table inet dns_ui_wt_edge {\n\tchain guard_forward {\n\t\tmeta mark & 0xfff00000 == 0x0d600000 oifname != \"dnswt*\" drop\n\t}\n\tchain guard_output {\n\t\tmeta mark & 0xfff00000 == 0x0d600000 oifname != \"dnswt*\" drop\n\t}\n\tchain postrouting {\n\t\toifname \"dnswt*\" masquerade\n\t}\n}\n",
			"ip -6 rule list":             "1101: from all fwmark 0xd610000/0xffff0000 lookup 261\n",
			"ip -6 route show table 261":  "default dev dnswt1 proto 147 metric 1024 pref medium\nunreachable default dev lo proto 147 metric 4294967295 pref medium\n",
			"nft list table ip6 dns_ui_wt_edge6": `table ip6 dns_ui_wt_edge6 {
	chain guard_forward {
		type filter hook forward priority 0; policy accept;
		meta mark & 0xffff0000 == 0x0d610000 oifname != "dnswt1" drop
		meta mark & 0xfff00000 == 0x0d600000 oifname != "dnswt*" drop
	}
	chain guard_output {
		type filter hook output priority 0; policy accept;
		meta mark & 0xffff0000 == 0x0d610000 oifname != "dnswt1" drop
		meta mark & 0xfff00000 == 0x0d600000 oifname != "dnswt*" drop
	}
	chain postrouting {
		type nat hook postrouting priority srcnat; policy accept;
		oifname "dnswt1" masquerade
	}
}
`,
		}

		reloaded := newWatTunnelService(filepath.Dir(s.core.Dir()), 17443, slog.Default(), runner)
		t.Cleanup(reloaded.close)
		if err := reloaded.LoadAndEnsure(ctx); err != nil {
			t.Fatalf("reloaded LoadAndEnsure failed: %v", err)
		}

		var lastEdge6NFT string
		for _, cmd := range runner.commands {
			if strings.Contains(cmd, "table ip6 dns_ui_wt_edge6 {") {
				lastEdge6NFT = cmd
			}
		}
		if lastEdge6NFT == "" {
			t.Fatalf("expected dns_ui_wt_edge6 rebuild during reconciliation, cmds=%v", runner.commands)
		}
		for _, want := range []string{
			`meta mark & 0xffff0000 == 0x0d610000 oifname != "dnswt1" drop`,
			`meta mark & 0xffff0000 == 0x0d620000 oifname != "dnswt2" drop`,
			`oifname "dnswt1" masquerade`,
			`oifname "dnswt2" masquerade`,
		} {
			if !strings.Contains(lastEdge6NFT, want) {
				t.Fatalf("reconciliation dropped multi-slot rule %q from dns_ui_wt_edge6:\n%s", want, lastEdge6NFT)
			}
		}

		// Adding a 3rd dual-stack edge tunnel after restart must still preserve slots 1 and 2.
		runner.commands = nil
		rc := wtClient(t, reloaded)
		req3 := wtTrafficSpec(t)
		req3.Config.Name = "edge3"
		req3.Config.MetricsAddr = "127.0.0.1:19813"
		req3.WGConfig.Interface = "dnswt3"
		req3.WGConfig.LocalIP = "10.214.0.14"
		req3.WGConfig.PeerIP = "10.214.0.13"
		req3.WGConfig.LocalIP6 = "fd14:214:3::2"
		req3.WGConfig.PeerIP6 = "fd14:214:3::1"
		req3.WGConfig.PrefixLen6 = 126
		req3.WGConfig.Peers[0].AllowedIPs = []string{"0.0.0.0/0", "::/0"}
		req3.EdgeRouting = &WatTunnelEdgeRouting{Slot: 3, ExitWGIP: "10.214.0.13"}
		if _, err := rc.EnsureWatTunnel(ctx, "edge3", req3); err != nil {
			t.Fatalf("ensure edge3 after restart failed: %v", err)
		}
		lastEdge6NFT = ""
		for _, cmd := range runner.commands {
			if strings.Contains(cmd, "table ip6 dns_ui_wt_edge6 {") {
				lastEdge6NFT = cmd
			}
		}
		for _, want := range []string{
			`meta mark & 0xffff0000 == 0x0d610000 oifname != "dnswt1" drop`,
			`meta mark & 0xffff0000 == 0x0d620000 oifname != "dnswt2" drop`,
			`meta mark & 0xffff0000 == 0x0d630000 oifname != "dnswt3" drop`,
		} {
			if !strings.Contains(lastEdge6NFT, want) {
				t.Fatalf("post-restart ensure dropped rule %q from dns_ui_wt_edge6:\n%s", want, lastEdge6NFT)
			}
		}

		// Reconciliation must detect empty guard_forward/guard_output chains and re-apply rules.
		runner.commands = nil
		runner.outputs["ip -6 rule list"] = "1101: from all fwmark 0xd610000/0xffff0000 lookup 261\n1102: from all fwmark 0xd620000/0xffff0000 lookup 262\n1103: from all fwmark 0xd630000/0xffff0000 lookup 263\n"
		runner.outputs["ip -6 route show table 262"] = "default dev dnswt2 proto 147 metric 1024 pref medium\nunreachable default dev lo proto 147 metric 4294967295 pref medium\n"
		runner.outputs["ip -6 route show table 263"] = "default dev dnswt3 proto 147 metric 1024 pref medium\nunreachable default dev lo proto 147 metric 4294967295 pref medium\n"
		runner.outputs["nft list table ip6 dns_ui_wt_edge6"] = `table ip6 dns_ui_wt_edge6 {
	chain guard_forward {
		type filter hook forward priority 0; policy accept;
	}
	chain guard_output {
		type filter hook output priority 0; policy accept;
	}
}
`
		if err := reloaded.reconcile(ctx); err != nil {
			t.Fatalf("reconcile after emptied guard chains failed: %v", err)
		}
		healedNFT := ""
		for _, cmd := range runner.commands {
			if strings.Contains(cmd, "table ip6 dns_ui_wt_edge6 {") {
				healedNFT = cmd
			}
		}
		if healedNFT == "" || !strings.Contains(healedNFT, `meta mark & 0xffff0000 == 0x0d610000 oifname != "dnswt1" drop`) {
			t.Fatalf("reconcile failed to heal empty guard chains: %s", healedNFT)
		}
	})
}
