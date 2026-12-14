package node

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/gre"
	"github.com/Sir-MmD/dns-ui/internal/pki"
)

type fakeIface struct {
	name  string
	typ   string
	local string
	rem   string
	mtu   int
	up    bool
	addrs []string
}

type fakeGRERunner struct {
	mu     sync.Mutex
	ifaces map[string]*fakeIface
	cmds   []string
}

func newFakeGRERunner() *fakeGRERunner {
	return &fakeGRERunner{ifaces: map[string]*fakeIface{}}
}

func (f *fakeGRERunner) GOOS() string { return "linux" }

func (f *fakeGRERunner) LookPath(file string) (string, error) {
	if file == "ip" || file == "modprobe" {
		return "/sbin/" + file, nil
	}
	return "", errors.New("not found")
}

func (f *fakeGRERunner) ReadFile(path string) ([]byte, error) {
	switch path {
	case "/sys/module/ip_gre/initstate", "/sys/module/ip6_gre/initstate":
		return []byte("live\n"), nil
	case "/proc/sys/net/ipv6/conf/all/disable_ipv6":
		return []byte("0\n"), nil
	default:
		return nil, os.ErrNotExist
	}
}

func (f *fakeGRERunner) WriteFile(path string, data []byte, perm os.FileMode) error {
	return nil
}

func (f *fakeGRERunner) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cmds = append(f.cmds, name+" "+strings.Join(args, " "))
	if name == "modprobe" {
		return nil, nil
	}
	if name != "ip" || len(args) < 2 {
		return nil, nil
	}
	// ip -o link show [dev <name>]
	if args[0] == "-o" && args[1] == "link" && args[2] == "show" {
		if len(args) == 5 && args[3] == "dev" {
			ifa, ok := f.ifaces[args[4]]
			if !ok {
				return []byte("Device \"" + args[4] + "\" does not exist."), errors.New("exit status 1")
			}
			flags := "POINTOPOINT,NOARP"
			state := "DOWN"
			if ifa.up {
				flags += ",UP,LOWER_UP"
				state = "UNKNOWN"
			}
			return []byte(fmt.Sprintf("5: %s@NONE: <%s> mtu %d qdisc noqueue state %s mode DEFAULT\n", ifa.name, flags, ifa.mtu, state)), nil
		}
		return []byte("1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 state UNKNOWN\n"), nil
	}
	// ip -o addr show dev <name>
	if args[0] == "-o" && args[1] == "addr" && args[2] == "show" && len(args) == 5 && args[3] == "dev" {
		ifa, ok := f.ifaces[args[4]]
		if !ok {
			return []byte("Device \"" + args[4] + "\" does not exist."), errors.New("exit status 1")
		}
		var sb strings.Builder
		for _, a := range ifa.addrs {
			fam := "inet"
			if strings.Contains(a, ":") {
				fam = "inet6"
			}
			fmt.Fprintf(&sb, "5: %s    %s %s scope global %s\n", ifa.name, fam, a, ifa.name)
		}
		return []byte(sb.String()), nil
	}
	// ip link del dev <name>
	if args[0] == "link" && args[1] == "del" && len(args) == 4 && args[2] == "dev" {
		if _, ok := f.ifaces[args[3]]; !ok {
			return []byte("Cannot find device \"" + args[3] + "\""), errors.New("exit status 1")
		}
		delete(f.ifaces, args[3])
		return nil, nil
	}
	// ip link add <name> type <gre|ip6gre> local <ip> remote <ip> ...
	if args[0] == "link" && args[1] == "add" && len(args) >= 8 {
		ifa := &fakeIface{name: args[2], mtu: 1476}
		for i := 3; i+1 < len(args); i++ {
			switch args[i] {
			case "type":
				ifa.typ = args[i+1]
			case "local":
				ifa.local = args[i+1]
			case "remote":
				ifa.rem = args[i+1]
			}
		}
		f.ifaces[ifa.name] = ifa
		return nil, nil
	}
	// ip link set dev <name> mtu <n> up
	if args[0] == "link" && args[1] == "set" && len(args) >= 4 && args[2] == "dev" {
		ifa, ok := f.ifaces[args[3]]
		if !ok {
			return []byte("Cannot find device \"" + args[3] + "\""), errors.New("exit status 1")
		}
		for i := 4; i < len(args); i++ {
			if args[i] == "mtu" && i+1 < len(args) {
				ifa.mtu, _ = strconv.Atoi(args[i+1])
				i++
			} else if args[i] == "up" {
				ifa.up = true
			}
		}
		return nil, nil
	}
	// ip addr replace <cidr> dev <name>
	if args[0] == "addr" && args[1] == "replace" && len(args) == 5 && args[3] == "dev" {
		ifa, ok := f.ifaces[args[4]]
		if !ok {
			return []byte("Cannot find device \"" + args[4] + "\""), errors.New("exit status 1")
		}
		ifa.addrs = []string{args[2]}
		return nil, nil
	}
	return nil, nil
}

func (f *fakeGRERunner) hasIface(name string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	_, ok := f.ifaces[name]
	return ok
}

func (f *fakeGRERunner) ifaceSnapshot(name string) (fakeIface, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	ifa, ok := f.ifaces[name]
	if !ok {
		return fakeIface{}, false
	}
	cp := *ifa
	cp.addrs = append([]string(nil), ifa.addrs...)
	return cp, true
}

func startNodeGRETestServer(t *testing.T, srv *Server) (*Client, *httptest.Server) {
	t.Helper()
	ca, err := pki.LoadOrCreateCA(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	key, csr, err := pki.NewNodeKey()
	if err != nil {
		t.Fatal(err)
	}
	certPEM, _, _, err := ca.SignNode(csr, 2, []string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	pair, err := tls.X509KeyPair(certPEM, key)
	if err != nil {
		t.Fatal(err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/mgmt/gre", srv.getMgmtGRE)
	mux.HandleFunc("PUT /v1/mgmt/gre", srv.putMgmtGRE)
	mux.HandleFunc("POST /v1/mgmt/gre/commit", srv.commitMgmtGRE)
	mux.HandleFunc("POST /v1/mgmt/gre/rollback", srv.rollbackMgmtGRE)
	mux.HandleFunc("DELETE /v1/mgmt/gre", srv.deleteMgmtGRE)

	ts := httptest.NewUnstartedServer(mux)
	ts.TLS = &tls.Config{
		Certificates: []tls.Certificate{pair},
		ClientCAs:    ca.Pool(),
		ClientAuth:   tls.RequireAndVerifyClientCert,
		MinVersion:   tls.VersionTLS13,
	}
	ts.EnableHTTP2 = true
	ts.StartTLS()
	t.Cleanup(ts.Close)

	addr := ts.Listener.Addr().(*net.TCPAddr)
	c := NewClient(2, addr.IP.String(), addr.Port, ca, nil)
	t.Cleanup(c.Close)
	return c, ts
}

func sampleNodeGRESpec(iface, localInner, peerInner string) gre.Spec {
	return gre.Spec{
		Mode:          gre.ModeGRE4,
		Interface:     iface,
		LocalOuterIP:  "198.51.100.2",
		RemoteOuterIP: "203.0.113.1",
		LocalInnerIP:  localInner,
		PeerInnerIP:   peerInner,
		PrefixLen:     30,
		MTU:           1400,
		TTL:           64,
	}
}

func TestNodeGREStagedCommitAndPersist(t *testing.T) {
	dir := t.TempDir()
	grePath := filepath.Join(dir, "gre.json")
	runner := newFakeGRERunner()
	ctrl := newGREController(grePath, gre.NewManager(runner), slog.Default())
	ctrl.testCommitTimeout = 200 * time.Millisecond

	srv := &Server{dir: dir, gre: ctrl, log: slog.Default()}
	c, _ := startNodeGRETestServer(t, srv)

	spec := sampleNodeGRESpec("dnsgre2", "10.250.2.2", "10.250.2.1")
	st, err := c.PutMgmtGRE(context.Background(), GREApplyRequest{Spec: spec, Staged: true, CommitTimeoutSec: 30})
	if err != nil {
		t.Fatalf("PutMgmtGRE staged failed: %v", err)
	}
	if !st.Configured || st.Staged == nil || st.Committed != nil {
		t.Fatalf("expected staged only, got %+v", st)
	}
	if !runner.hasIface("dnsgre2") {
		t.Fatal("expected dnsgre2 interface to exist after staged apply")
	}
	if _, err := os.Stat(grePath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("gre.json should not be persisted before commit, stat err = %v", err)
	}

	// Commit before dead-man's-switch expires.
	st, err = c.CommitMgmtGRE(context.Background())
	if err != nil {
		t.Fatalf("CommitMgmtGRE failed: %v", err)
	}
	if st.Staged != nil || st.Committed == nil || st.Committed.Interface != "dnsgre2" {
		t.Fatalf("expected committed spec after commit, got %+v", st)
	}
	if _, err := os.Stat(grePath); err != nil {
		t.Fatalf("expected gre.json to be persisted after commit: %v", err)
	}

	// Wait past the original timeout to confirm dead-man's-switch timer was cancelled.
	time.Sleep(300 * time.Millisecond)
	if !runner.hasIface("dnsgre2") {
		t.Fatal("dnsgre2 was unexpectedly deleted after commit")
	}
}

func TestNodeGREDeadMansSwitchAutoRollback(t *testing.T) {
	dir := t.TempDir()
	grePath := filepath.Join(dir, "gre.json")
	runner := newFakeGRERunner()
	ctrl := newGREController(grePath, gre.NewManager(runner), slog.Default())
	ctrl.testCommitTimeout = 80 * time.Millisecond

	srv := &Server{dir: dir, gre: ctrl, log: slog.Default()}
	c, _ := startNodeGRETestServer(t, srv)

	// First commit a baseline tunnel.
	oldSpec := sampleNodeGRESpec("dnsgre2", "10.250.2.2", "10.250.2.1")
	if _, err := c.PutMgmtGRE(context.Background(), GREApplyRequest{Spec: oldSpec, Staged: false}); err != nil {
		t.Fatalf("initial non-staged apply failed: %v", err)
	}

	// Now stage a new tunnel with a different interface name and DO NOT commit.
	newSpec := sampleNodeGRESpec("dnsgre2new", "10.250.3.2", "10.250.3.1")
	if _, err := c.PutMgmtGRE(context.Background(), GREApplyRequest{Spec: newSpec, Staged: true}); err != nil {
		t.Fatalf("staged apply failed: %v", err)
	}
	if !runner.hasIface("dnsgre2new") {
		t.Fatal("expected staged interface dnsgre2new to exist")
	}

	// Wait for dead-man's-switch auto-rollback.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		st, err := c.GetMgmtGRE(context.Background())
		if err == nil && st.Staged == nil && !runner.hasIface("dnsgre2new") {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	if runner.hasIface("dnsgre2new") {
		t.Fatal("dead-man's-switch did not delete staged interface dnsgre2new")
	}
	ifa, ok := runner.ifaceSnapshot("dnsgre2")
	if !ok || !ifa.up || len(ifa.addrs) == 0 || ifa.addrs[0] != "10.250.2.2/30" {
		t.Fatalf("previous committed interface dnsgre2 was not restored: ok=%v ifa=%+v", ok, ifa)
	}
}

func TestNodeGREExplicitRollbackAndDelete(t *testing.T) {
	dir := t.TempDir()
	grePath := filepath.Join(dir, "gre.json")
	runner := newFakeGRERunner()
	ctrl := newGREController(grePath, gre.NewManager(runner), slog.Default())
	srv := &Server{dir: dir, gre: ctrl, log: slog.Default()}
	c, _ := startNodeGRETestServer(t, srv)

	spec := sampleNodeGRESpec("dnsgre5", "10.250.5.2", "10.250.5.1")
	if _, err := c.PutMgmtGRE(context.Background(), GREApplyRequest{Spec: spec, Staged: true}); err != nil {
		t.Fatalf("staged apply failed: %v", err)
	}
	if !runner.hasIface("dnsgre5") {
		t.Fatal("expected dnsgre5 after staged apply")
	}

	// Explicit rollback removes staged interface.
	st, err := c.RollbackMgmtGRE(context.Background())
	if err != nil {
		t.Fatalf("RollbackMgmtGRE failed: %v", err)
	}
	if st.Configured || st.Staged != nil || runner.hasIface("dnsgre5") {
		t.Fatalf("expected clean state after rollback, st=%+v hasIface=%v", st, runner.hasIface("dnsgre5"))
	}

	// Apply + commit, then delete removes interface and gre.json.
	if _, err := c.PutMgmtGRE(context.Background(), GREApplyRequest{Spec: spec, Staged: false}); err != nil {
		t.Fatalf("apply failed: %v", err)
	}
	if _, err := os.Stat(grePath); err != nil {
		t.Fatalf("expected gre.json to exist: %v", err)
	}
	st, err = c.DeleteMgmtGRE(context.Background())
	if err != nil {
		t.Fatalf("DeleteMgmtGRE failed: %v", err)
	}
	if st.Configured || runner.hasIface("dnsgre5") {
		t.Fatalf("expected interface removed after delete, st=%+v", st)
	}
	if _, err := os.Stat(grePath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected gre.json removed after delete, stat err=%v", err)
	}
}

func TestNodeGRELoadAndEnsureOnBoot(t *testing.T) {
	dir := t.TempDir()
	grePath := filepath.Join(dir, "gre.json")

	// First controller persists gre.json.
	r1 := newFakeGRERunner()
	c1 := newGREController(grePath, gre.NewManager(r1), slog.Default())
	spec := sampleNodeGRESpec("dnsgre9", "10.250.9.2", "10.250.9.1")
	if _, err := c1.Apply(context.Background(), GREApplyRequest{Spec: spec, Staged: false}); err != nil {
		t.Fatalf("initial apply failed: %v", err)
	}

	// Simulate reboot: fresh runner (no interfaces) + fresh controller calling LoadAndEnsure.
	r2 := newFakeGRERunner()
	c2 := newGREController(grePath, gre.NewManager(r2), slog.Default())
	if err := c2.LoadAndEnsure(context.Background()); err != nil {
		t.Fatalf("LoadAndEnsure failed: %v", err)
	}
	ifa, ok := r2.ifaceSnapshot("dnsgre9")
	if !ok || !ifa.up || len(ifa.addrs) == 0 || ifa.addrs[0] != "10.250.9.2/30" {
		t.Fatalf("LoadAndEnsure did not restore dnsgre9: ok=%v ifa=%+v", ok, ifa)
	}
}

func TestNodeGREClient404ReturnsErrUnsupported(t *testing.T) {
	ca, err := pki.LoadOrCreateCA(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	key, csr, err := pki.NewNodeKey()
	if err != nil {
		t.Fatal(err)
	}
	certPEM, _, _, err := ca.SignNode(csr, 3, []string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	pair, err := tls.X509KeyPair(certPEM, key)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewUnstartedServer(http.NotFoundHandler())
	ts.TLS = &tls.Config{
		Certificates: []tls.Certificate{pair},
		ClientCAs:    ca.Pool(),
		ClientAuth:   tls.RequireAndVerifyClientCert,
		MinVersion:   tls.VersionTLS13,
	}
	ts.StartTLS()
	defer ts.Close()

	addr := ts.Listener.Addr().(*net.TCPAddr)
	c := NewClient(3, addr.IP.String(), addr.Port, ca, nil)
	defer c.Close()

	ctx := context.Background()
	if _, err := c.GetMgmtGRE(ctx); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("GetMgmtGRE 404 = %v, want ErrUnsupported", err)
	}
	if _, err := c.PutMgmtGRE(ctx, GREApplyRequest{Spec: sampleNodeGRESpec("dnsgre3", "10.250.3.2", "10.250.3.1")}); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("PutMgmtGRE 404 = %v, want ErrUnsupported", err)
	}
	if _, err := c.CommitMgmtGRE(ctx); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("CommitMgmtGRE 404 = %v, want ErrUnsupported", err)
	}
	if _, err := c.RollbackMgmtGRE(ctx); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("RollbackMgmtGRE 404 = %v, want ErrUnsupported", err)
	}
	if _, err := c.DeleteMgmtGRE(ctx); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("DeleteMgmtGRE 404 = %v, want ErrUnsupported", err)
	}
}
