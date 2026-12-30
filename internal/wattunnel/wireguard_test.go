package wattunnel

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

const wgLinkCommand = "ip -o -d link show dev dnswt1"
const wgTestLink = "5: dnswt1: <POINTOPOINT,NOARP,UP,LOWER_UP> mtu 1360 qdisc noqueue state UNKNOWN link/none \\    wireguard addrgenmode none"

type wgTestRunner struct {
	commands []string
	inputs   map[string]string
	output   map[string]string
	failures map[string]error
}

func newWGTestRunner() *wgTestRunner {
	return &wgTestRunner{inputs: map[string]string{}, output: map[string]string{wgLinkCommand: wgTestLink}, failures: map[string]error{}}
}
func (r *wgTestRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	return r.RunStdin(ctx, "", name, args...)
}
func (r *wgTestRunner) RunStdin(ctx context.Context, stdin, name string, args ...string) ([]byte, error) {
	cmd := strings.Join(append([]string{name}, args...), " ")
	r.commands = append(r.commands, cmd)
	r.inputs[cmd] = stdin
	return []byte(r.output[cmd]), r.failures[cmd]
}
func (*wgTestRunner) LookPath(file string) (string, error) { return "/usr/bin/" + file, nil }

func (r *wgTestRunner) ordered(t *testing.T, cmds ...string) {
	t.Helper()
	rest := r.commands
	for _, cmd := range cmds {
		i := slices.Index(rest, cmd)
		if i < 0 {
			t.Fatalf("missing or out-of-order %q in %v", cmd, r.commands)
		}
		rest = rest[i+1:]
	}
}

func wgTestPublic(t *testing.T) string {
	t.Helper()
	_, pub, err := GenerateWGKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	return pub
}

func wgTestEntry(t *testing.T) WGSpec {
	return WGSpec{Interface: "dnswt1", Role: "entry", LocalIP: "10.214.0.6", PeerIP: "10.214.0.5", PrefixLen: 30, ListenPort: 51820,
		Peers: []WGPeerSpec{{PublicKey: wgTestPublic(t), AllowedIPs: []string{"0.0.0.0/0"}, Endpoint: "127.0.0.1:51821", PersistentKeepalive: 25}}}
}

func wgTestExit(t *testing.T) WGSpec {
	return WGSpec{Interface: "dnswt1", Role: "exit", LocalIP: "10.214.0.1", PrefixLen: 29, ListenPort: 51820,
		Peers: []WGPeerSpec{{PublicKey: wgTestPublic(t), AllowedIPs: []string{"10.214.0.2/32"}}, {PublicKey: wgTestPublic(t), AllowedIPs: []string{"10.214.0.3/32"}}}}
}

func TestWGKeyPair(t *testing.T) {
	// RFC 7748 section 6.1, Alice's X25519 public key.
	priv, _ := hex.DecodeString("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
	pub, _ := hex.DecodeString("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
	got, err := PublicKeyFromPrivate(base64.StdEncoding.EncodeToString(priv))
	if err != nil || got != base64.StdEncoding.EncodeToString(pub) {
		t.Fatalf("RFC 7748 public key mismatch: %v", err)
	}
	key, public, err := GenerateWGKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := base64.StdEncoding.DecodeString(key)
	if err != nil || len(raw) != 32 || raw[0]&7 != 0 || raw[31]&192 != 64 {
		t.Fatal("invalid clamping")
	}
	if derived, err := PublicKeyFromPrivate(key); err != nil || derived != public || public == key {
		t.Fatal("public key derivation failed")
	}
	for _, bad := range []string{"", key + "\n", key[:43] + "!", base64.StdEncoding.EncodeToString(make([]byte, 31)), base64.StdEncoding.EncodeToString(make([]byte, 33))} {
		if ValidateWGKey(bad) == nil {
			t.Fatal("accepted malformed key")
		}
		if _, err := PublicKeyFromPrivate(bad); err == nil {
			t.Fatal("derived from malformed key")
		}
	}
}

func TestWGKeyPersistence(t *testing.T) {
	dir := t.TempDir()
	m := NewWGManager(dir, nil)
	const workers = 12
	var wg sync.WaitGroup
	keys := make([]string, workers)
	for i := range keys {
		wg.Go(func() {
			key, err := NewWGManager(dir, nil).EnsureKeyPair("dnswt1")
			if err != nil {
				t.Error(err)
			}
			keys[i] = key
		})
	}
	wg.Wait()
	for _, key := range keys {
		if key != keys[0] || key == "" {
			t.Fatal("concurrent generation changed identity")
		}
	}
	path := filepath.Join(dir, "wattunnel", "wg", "dnswt1.key")
	for file, want := range map[string]os.FileMode{path: 0600, filepath.Dir(path): 0700} {
		info, err := os.Stat(file)
		if err != nil || info.Mode().Perm() != want {
			t.Fatalf("wrong permissions on %s: %v", file, err)
		}
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if pub, err := PublicKeyFromPrivate(strings.TrimSpace(string(raw))); err != nil || pub != keys[0] {
		t.Fatal("wrong stored key")
	}
	if err := os.WriteFile(path, []byte("corrupt"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := m.EnsureKeyPair("dnswt1"); err == nil {
		t.Fatal("silently replaced corrupt key")
	}
	if err := os.Symlink(path, m.keyPath("dnswt2")); err != nil {
		t.Fatal(err)
	}
	if _, err := m.EnsureKeyPair("dnswt2"); err == nil {
		t.Fatal("followed symlink")
	}
	if err := os.WriteFile(path, []byte(wgZeroKey), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := m.EnsureKeyPair("dnswt1"); err == nil {
		t.Fatal("accepted a key that would clear the device identity")
	}
	other := t.TempDir()
	if err := os.Symlink(dir, filepath.Join(other, "wattunnel")); err != nil {
		t.Fatal(err)
	}
	if _, err := NewWGManager(other, nil).EnsureKeyPair("dnswt3"); err == nil {
		t.Fatal("followed a symlink outside the data directory")
	}
}

func TestWGApplyRestoreRemove(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	r := newWGTestRunner()
	r.failures[wgLinkCommand] = errors.New("Device dnswt1 does not exist")
	r.failures["ethtool -K dnswt1 gso off gro off tso off"] = errors.New("unsupported")
	m := NewWGManager(dir, r)
	spec := wgTestEntry(t)
	if err := m.ApplyWG(ctx, spec); err != nil {
		t.Fatal(err)
	}
	const set = "wg set dnswt1 private-key /dev/stdin listen-port 51820"
	r.ordered(t, wgLinkCommand, "ip link add dev dnswt1 type wireguard", "ip link set dev dnswt1 mtu 1360", set,
		"wg set dnswt1 peer "+spec.Peers[0].PublicKey+" allowed-ips 0.0.0.0/0 persistent-keepalive 25 endpoint 127.0.0.1:51821",
		"ip addr replace 10.214.0.6/30 dev dnswt1", "ip link set dev dnswt1 up", "ethtool -K dnswt1 gso off gro off tso off")
	priv := strings.TrimSpace(r.inputs[set])
	if ValidateWGKey(priv) != nil || strings.Contains(strings.Join(r.commands, " "), priv) {
		t.Fatal("private key absent on stdin or leaked to argv")
	}
	statePath := filepath.Join(dir, "wattunnel", "wg-state.json")
	data, err := os.ReadFile(statePath)
	if err != nil || strings.Contains(string(data), priv) || !strings.Contains(string(data), spec.Peers[0].PublicKey) {
		t.Fatal("invalid saved state")
	}
	r = newWGTestRunner()
	stale := wgTestPublic(t)
	r.output["wg show dnswt1 peers"] = stale + "\n" + spec.Peers[0].PublicKey + "\n"
	m = NewWGManager(dir, r)
	if err := m.LoadAndEnsureAll(ctx); err != nil {
		t.Fatal(err)
	}
	r.ordered(t, "wg show dnswt1 peers", "wg set dnswt1 peer "+stale+" remove")
	if strings.TrimSpace(r.inputs[set]) != priv || slices.Contains(r.commands, "ip link add dev dnswt1 type wireguard") {
		t.Fatal("restore replaced link or identity")
	}
	if err = m.RemoveWG(ctx, "dnswt1"); err != nil {
		t.Fatal(err)
	}
	r.ordered(t, "ip link del dev dnswt1")
	if data, err = os.ReadFile(statePath); err != nil || string(data) != "{}" {
		t.Fatal("state not removed")
	}
	if _, err = os.Stat(m.keyPath("dnswt1")); err != nil {
		t.Fatal("lost retained identity")
	}
}

func TestWGOwnershipAndValidation(t *testing.T) {
	r := newWGTestRunner()
	m := NewWGManager(t.TempDir(), r)
	ctx := t.Context()
	for _, bad := range []string{"", "eth0", "wg0", "dnswt", "dnswt0", "dnswt1;rm", "dnswt12345678901", "dnswt../x", "dnswt-1"} {
		s := wgTestEntry(t)
		s.Interface = bad
		if m.ApplyWG(ctx, s) == nil || m.RemoveWG(ctx, bad) == nil {
			t.Errorf("accepted %q", bad)
		}
		if _, err := m.EnsureKeyPair(bad); err == nil {
			t.Errorf("key path accepted %q", bad)
		}
	}
	if ValidateWGIfaceName("dnswt1234567890") != nil {
		t.Fatal("rejected 15-byte interface")
	}
	for _, change := range []func(*WGSpec){
		func(s *WGSpec) { s.MTU = 1279 }, func(s *WGSpec) { s.MTU = 1421 }, func(s *WGSpec) { s.Role = "bad" },
		func(s *WGSpec) { s.Peers[1].AllowedIPs = s.Peers[0].AllowedIPs }, func(s *WGSpec) { s.Peers[0].AllowedIPs = []string{"0.0.0.0/0"} },
		func(s *WGSpec) { s.Peers[0].AllowedIPs = []string{"10.214.0.1/32"} }, func(s *WGSpec) { s.Peers[0].Endpoint = "invalid" },
		func(s *WGSpec) { s.Peers[0].PublicKey = s.Peers[1].PublicKey }, func(s *WGSpec) { s.ListenPort = 65536 },
	} {
		s := wgTestExit(t)
		change(&s)
		if m.ApplyWG(ctx, s) == nil {
			t.Error("accepted invalid spec")
		}
	}
	if len(r.commands) > 0 {
		t.Fatal("ran commands before validation")
	}
	r.output[wgLinkCommand] = "5: dnswt1: <UP> mtu 1500 link/ether alias wireguard"
	for _, failure := range []error{nil, errors.New("permission denied")} {
		r.failures[wgLinkCommand] = failure
		if m.ApplyWG(ctx, wgTestEntry(t)) == nil || m.RemoveWG(ctx, "dnswt1") == nil {
			t.Fatal("accepted foreign or uninspectable interface")
		}
	}
	for _, cmd := range r.commands {
		if cmd != wgLinkCommand {
			t.Fatal("operation on foreign link", cmd)
		}
	}
}

func TestWGSetupFailure(t *testing.T) {
	r := newWGTestRunner()
	m := NewWGManager(t.TempDir(), r)
	r.failures[wgLinkCommand] = errors.New("cannot find device")
	const set = "wg set dnswt1 private-key /dev/stdin listen-port 51820"
	r.output[set] = "secret diagnostics"
	r.failures[set] = errors.New("secret key")
	err := m.ApplyWG(t.Context(), wgTestEntry(t))
	if err == nil || strings.Contains(err.Error(), "secret") {
		t.Fatal("missing or unsafe error")
	}
	r.ordered(t, "ip link add dev dnswt1 type wireguard", set, "ip link del dev dnswt1")
	if state, err := m.loadState(); err != nil || len(state) > 0 {
		t.Fatal("saved failed apply")
	}
}

func TestWGStatus(t *testing.T) {
	r := newWGTestRunner()
	m := NewWGManager(t.TempDir(), r)
	const dump = "wg show dnswt1 dump"
	now := time.Now().Unix()
	r.output[dump] = fmt.Sprintf("secret\tlocal\t51820\toff\npeer\tsecretPSK\t[::1]:2345\t0.0.0.0/0,::/0\t%d\t456\t789\t25\nother\t(none)\t(none)\t(none)\t0\t0\t0\toff\n", now-30)
	st, err := m.GetWGStatus(t.Context(), "dnswt1")
	if err != nil || !st.Up || st.MTU != 1360 || st.PublicKey != "local" || st.ListenPort != 51820 || len(st.Peers) != 2 {
		t.Fatalf("status %+v: %v", st, err)
	}
	p := st.Peers[0]
	if p.PublicKey != "peer" || p.Endpoint != "[::1]:2345" || !slices.Equal(p.AllowedIPs, []string{"0.0.0.0/0", "::/0"}) || p.LatestHandshakeUnix != now-30 || p.HandshakeAgeSec < 30 || p.HandshakeAgeSec > 32 || p.RxBytes != 456 || p.TxBytes != 789 || p.PersistentKeepalive != 25 {
		t.Fatalf("bad peer %+v", p)
	}
	if st.Peers[1].Endpoint != "" || st.Peers[1].HandshakeAgeSec != 0 {
		t.Fatal("missing handshake or endpoint mishandled")
	}
	if data, _ := json.Marshal(st); strings.Contains(string(data), "secret") {
		t.Fatal("dump leaked keys")
	}
	r.output[dump] = "secret\tlocal\tbad\toff"
	if _, err = m.GetWGStatus(t.Context(), "dnswt1"); err == nil || strings.Contains(err.Error(), "secret") {
		t.Fatal("dump error leaked key")
	}
}

func TestWGNonLinuxSafety(t *testing.T) {
	if runtime.GOOS != "linux" {
		if WGPreflight(t.Context()).OK || ControlMark(WatTunnelMarkClass)("tcp", "", nil) == nil {
			t.Fatal("non-Linux routing succeeded")
		}
	}
}
