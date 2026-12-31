package wattunnel

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/curve25519"
)

// CmdRunner runs executables directly. Stdin and wg dump output may contain secrets.
type CmdRunner interface {
	Run(ctx context.Context, name string, args ...string) ([]byte, error)
	RunStdin(ctx context.Context, stdin string, name string, args ...string) ([]byte, error)
	LookPath(file string) (string, error)
}

type OSCmdRunner struct{}

func (r OSCmdRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	return r.RunStdin(ctx, "", name, args...)
}
func (OSCmdRunner) RunStdin(ctx context.Context, stdin string, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdin = strings.NewReader(stdin)
	cmd.Env = append(cmd.Environ(), "LC_ALL=C")
	return cmd.CombinedOutput()
}
func (OSCmdRunner) LookPath(file string) (string, error) { return exec.LookPath(file) }

func GenerateWGKeyPair() (privBase64, pubBase64 string, err error) {
	var key [curve25519.ScalarSize]byte
	if _, err = rand.Read(key[:]); err != nil {
		return "", "", err
	}
	key[0] &= 248
	key[31] &= 127
	key[31] |= 64
	privBase64 = base64.StdEncoding.EncodeToString(key[:])
	pubBase64, err = PublicKeyFromPrivate(privBase64)
	return
}

func decodeWGKey(key string) ([]byte, error) {
	if len(key) == base64.StdEncoding.EncodedLen(curve25519.ScalarSize) {
		if raw, err := base64.StdEncoding.Strict().DecodeString(key); err == nil && len(raw) == curve25519.ScalarSize {
			return raw, nil
		}
	}
	return nil, errors.New("expected a base64-encoded 32-byte WireGuard key")
}

func ValidateWGKey(keyBase64 string) error {
	_, err := decodeWGKey(keyBase64)
	return err
}

// WireGuard treats an all-zero private key as a request to clear the identity.
var wgZeroKey = base64.StdEncoding.EncodeToString(make([]byte, curve25519.ScalarSize))

func PublicKeyFromPrivate(privBase64 string) (string, error) {
	key, err := decodeWGKey(privBase64)
	if err != nil {
		return "", err
	}
	pub, err := curve25519.X25519(key, curve25519.Basepoint)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(pub), nil
}

type WGSpec struct {
	Interface  string       `json:"interface"`
	Role       string       `json:"role"`
	LocalIP    string       `json:"local_ip"`
	PeerIP     string       `json:"peer_ip,omitempty"`
	PrefixLen  int          `json:"prefix_len"`
	LocalIP6   string       `json:"local_ip6,omitempty"`
	PeerIP6    string       `json:"peer_ip6,omitempty"`
	PrefixLen6 int          `json:"prefix_len6,omitempty"`
	ListenPort int          `json:"listen_port"`
	MTU        int          `json:"mtu"`
	Peers      []WGPeerSpec `json:"peers"`
}
type WGPeerSpec struct {
	PublicKey           string   `json:"public_key"`
	Endpoint            string   `json:"endpoint,omitempty"`
	AllowedIPs          []string `json:"allowed_ips"`
	PersistentKeepalive int      `json:"persistent_keepalive,omitempty"`
}

func (s WGSpec) Validate() error {
	if err := ValidateWGIfaceName(s.Interface); err != nil {
		return err
	}
	if s.Role != "entry" && s.Role != "exit" {
		return errors.New("WireGuard role must be entry or exit")
	}
	if s.MTU != 0 && (s.MTU < 1280 || s.MTU > 1420) {
		return errors.New("WireGuard MTU must be 1280..1420")
	}
	if s.ListenPort < 0 || s.ListenPort > 65535 {
		return errors.New("invalid WireGuard listen port")
	}
	local, err := netip.ParseAddr(s.LocalIP)
	prefix := netip.PrefixFrom(local, s.PrefixLen).Masked()
	if err != nil || !wgHost(prefix, local) {
		return errors.New("invalid WireGuard local IP or prefix")
	}
	if s.PeerIP != "" || s.Role == "entry" {
		if err := ValidateTunnelSubnet(prefix.String(), s.LocalIP, s.PeerIP); err != nil {
			return err
		}
	}
	var (
		hasV6   = s.LocalIP6 != ""
		local6  netip.Addr
		prefix6 netip.Prefix
	)
	if hasV6 {
		var err6 error
		local6, err6 = netip.ParseAddr(s.LocalIP6)
		if err6 != nil || s.PrefixLen6 < 112 || s.PrefixLen6 > 126 {
			return errors.New("invalid WireGuard local IPv6 or prefix")
		}
		prefix6 = netip.PrefixFrom(local6, s.PrefixLen6).Masked()
		if !wgHost6(prefix6, local6) {
			return errors.New("invalid WireGuard local IPv6 or prefix")
		}
		if s.PeerIP6 != "" {
			if err := ValidateIPv6TunnelSubnet(prefix6.String(), s.LocalIP6, s.PeerIP6); err != nil {
				return err
			}
		}
	} else if s.PeerIP6 != "" || s.PrefixLen6 != 0 {
		return errors.New("WireGuard IPv6 peer or prefix requires local_ip6")
	}
	if len(s.Peers) == 0 {
		return errors.New("at least one WireGuard peer is required")
	}
	keys, ips := map[string]bool{}, map[string]bool{}
	for _, p := range s.Peers {
		if err := ValidateWGKey(p.PublicKey); err != nil {
			return err
		}
		if keys[p.PublicKey] || p.PublicKey == wgZeroKey {
			return errors.New("duplicate or zero WireGuard public key")
		}
		keys[p.PublicKey] = true
		if p.PersistentKeepalive < 0 || p.PersistentKeepalive > 65535 {
			return errors.New("invalid WireGuard keepalive")
		}
		if p.Endpoint != "" {
			host, port, err := net.SplitHostPort(p.Endpoint)
			n, e := strconv.ParseUint(port, 10, 16)
			if err != nil || host == "" || strings.ContainsAny(host, " \t\r\n/\x00") || e != nil || n == 0 {
				return errors.New("invalid WireGuard endpoint")
			}
		}
		if len(p.AllowedIPs) == 0 {
			return errors.New("invalid WireGuard peer allowed IP count")
		}
		if s.Role == "exit" {
			maxAllowed := 1
			if hasV6 {
				maxAllowed = 2
			}
			if len(p.AllowedIPs) > maxAllowed {
				return errors.New("invalid WireGuard peer allowed IP count")
			}
		}
		var v4Count, v6Count int
		for _, cidr := range p.AllowedIPs {
			allowed, err := netip.ParsePrefix(cidr)
			if err != nil || allowed.Masked() != allowed || allowed.Addr().Zone() != "" || allowed.Addr().Is4In6() || ips[allowed.String()] {
				return errors.New("invalid or duplicate WireGuard allowed IP")
			}
			if s.Role == "exit" {
				if allowed.Addr().Is4() {
					if allowed.Bits() != 32 || !wgHost(prefix, allowed.Addr()) || allowed.Addr() == local {
						return errors.New("each exit peer requires a distinct inner IPv4 /32")
					}
					v4Count++
				} else if hasV6 && allowed.Addr().Is6() {
					if allowed.Bits() != 128 || !wgHost6(prefix6, allowed.Addr()) || allowed.Addr() == local6 {
						return errors.New("each dual-stack exit peer requires a distinct inner IPv6 /128")
					}
					v6Count++
				} else {
					return errors.New("each exit peer requires a distinct inner IPv4 /32")
				}
			}
			ips[allowed.String()] = true
		}
		if s.Role == "exit" && (v4Count != 1 || v6Count > 1) {
			return errors.New("each exit peer requires one inner IPv4 /32 and at most one inner IPv6 /128")
		}
	}
	if s.Role == "exit" && s.PeerIP != "" && !ips[s.PeerIP+"/32"] {
		return errors.New("WireGuard peer IP is not authorized")
	}
	if s.Role == "exit" && s.PeerIP6 != "" {
		p6, _ := netip.ParseAddr(s.PeerIP6)
		if !ips[p6.String()+"/128"] {
			return errors.New("WireGuard peer IPv6 is not authorized")
		}
	}
	return nil
}

type WGPreflightResult struct {
	OK              bool     `json:"ok"`
	OS              string   `json:"os"`
	HasIP           bool     `json:"has_ip"`
	HasWG           bool     `json:"has_wg"`
	HasNFT          bool     `json:"has_nft"`
	HasEthtool      bool     `json:"has_ethtool"`
	KernelWireGuard bool     `json:"kernel_wireguard"`
	HasNetAdmin     bool     `json:"has_net_admin"`
	Errors          []string `json:"errors,omitempty"`
	Warnings        []string `json:"warnings,omitempty"`
}

func WGPreflight(ctx context.Context) WGPreflightResult {
	return NewWGManager("", nil).WGPreflight(ctx)
}
func (m *WGManager) WGPreflight(ctx context.Context) WGPreflightResult {
	res := WGPreflightResult{OS: runtime.GOOS}
	if res.OS != "linux" {
		res.Errors = append(res.Errors, "WireGuard networking requires Linux")
		return res
	}
	for _, check := range []struct {
		name  string
		found *bool
	}{{"ip", &res.HasIP}, {"wg", &res.HasWG}, {"nft", &res.HasNFT}, {"ethtool", &res.HasEthtool}} {
		_, err := m.runner.LookPath(check.name)
		*check.found = err == nil
		if err != nil {
			if check.name == "ethtool" {
				res.Warnings = append(res.Warnings, "ethtool unavailable; cannot disable offloads")
			} else {
				res.Errors = append(res.Errors, check.name+" unavailable")
			}
		}
	}
	res.HasNetAdmin = wgHasNetAdmin()
	if !res.HasNetAdmin {
		res.Errors = append(res.Errors, "CAP_NET_ADMIN required")
	}
	if _, err := os.Stat("/sys/module/wireguard"); err == nil {
		res.KernelWireGuard = true
	} else if _, err := m.runner.Run(ctx, "genl", "ctrl", "get", "name", "wireguard"); err == nil {
		res.KernelWireGuard = true
	} else if _, err := m.runner.Run(ctx, "modprobe", "-n", "wireguard"); err == nil {
		res.Warnings = append(res.Warnings, "WireGuard module is available but not loaded")
	} else {
		res.Errors = append(res.Errors, "WireGuard kernel support not detected")
	}
	res.OK = len(res.Errors) == 0
	return res
}

// WGManager manages one node's keys and recoverable non-secret configuration.
type WGManager struct {
	*RoutingManager
	dir string
}

func NewWGManager(dataDir string, runner CmdRunner) *WGManager {
	return &WGManager{RoutingManager: NewRoutingManager(runner), dir: filepath.Join(dataDir, "wattunnel")}
}

func (m *WGManager) keyPath(iface string) string { return filepath.Join(m.dir, "wg", iface+".key") }

func ensureWGDirectory(dir string) error {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("invalid WireGuard directory %s", dir)
	}
	if info.Mode().Perm() != 0700 {
		return os.Chmod(dir, 0700)
	}
	return nil
}

func (m *WGManager) EnsureKeyPair(iface string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	priv, err := m.privateKey(iface)
	if err != nil {
		return "", err
	}
	return PublicKeyFromPrivate(priv)
}

// Publish completed key files with link, never overwriting a concurrent creator.
func (m *WGManager) privateKey(iface string) (string, error) {
	if err := ValidateWGIfaceName(iface); err != nil {
		return "", err
	}
	path := m.keyPath(iface)
	if err := ensureWGDirectory(m.dir); err != nil {
		return "", err
	}
	if err := ensureWGDirectory(filepath.Dir(path)); err != nil {
		return "", err
	}
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		key, _, keyErr := GenerateWGKeyPair()
		if keyErr != nil {
			return "", keyErr
		}
		if err := writeWGFile(path, []byte(key+"\n"), os.Link); err == nil {
			return key, nil
		} else if !errors.Is(err, os.ErrExist) {
			return "", err
		}
		info, err = os.Lstat(path)
	}
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", errors.New("invalid WireGuard key file")
	}
	if err := os.Chmod(path, 0600); err != nil {
		return "", err
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	key := strings.TrimSpace(string(raw))
	if err := ValidateWGKey(key); err != nil {
		return "", err
	}
	if key == wgZeroKey {
		return "", errors.New("invalid zero WireGuard identity")
	}
	return key, nil
}

func writeWGFile(path string, data []byte, publish func(string, string) error) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".wg-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return publish(f.Name(), path)
}

func (m *WGManager) loadState() (map[string]WGSpec, error) {
	if err := ensureWGDirectory(m.dir); err != nil {
		return nil, err
	}
	specs := map[string]WGSpec{}
	raw, err := os.ReadFile(filepath.Join(m.dir, "wg-state.json"))
	if errors.Is(err, os.ErrNotExist) {
		return specs, nil
	}
	if err != nil {
		return nil, err
	}
	if err = json.Unmarshal(raw, &specs); err != nil || specs == nil {
		return nil, errors.New("invalid WireGuard state")
	}
	for name, spec := range specs {
		if name != spec.Interface || spec.Validate() != nil {
			return nil, fmt.Errorf("invalid stored WireGuard interface %q", name)
		}
	}
	return specs, nil
}

func (m *WGManager) saveState(specs map[string]WGSpec) error {
	raw, err := json.Marshal(specs)
	if err != nil {
		return err
	}
	return writeWGFile(filepath.Join(m.dir, "wg-state.json"), raw, os.Rename)
}

// inspectWG refuses unknown link types and treats only a confirmed absence as missing.
func inspectWG(ctx context.Context, r CmdRunner, iface string) (*WGStatus, error) {
	if err := ValidateWGIfaceName(iface); err != nil {
		return nil, err
	}
	out, err := r.Run(ctx, "ip", "-o", "-d", "link", "show", "dev", iface)
	if err != nil {
		if wgMissing(out, err, "does not exist", "cannot find device") {
			return nil, nil
		}
		return nil, fmt.Errorf("inspect link %s: %w", iface, err)
	}
	// ip -o replaces line breaks with backslashes. Check the link kind at
	// the start of the details line, not arbitrary text such as an alias.
	fields := strings.Fields(strings.ReplaceAll(string(out), "\\", " \\ "))
	kind := slices.Index(fields, "wireguard")
	if len(fields) < 3 || fields[1] != iface+":" || kind < 1 ||
		(fields[kind-1] != "\\" && fields[kind-1] != "link/none") || !slices.Contains(fields, "link/none") {
		return nil, fmt.Errorf("refusing to manage %s: not a WireGuard link", iface)
	}
	status := &WGStatus{Interface: iface}
	status.Up = slices.Contains(strings.Split(strings.Trim(fields[2], "<>"), ","), "UP")
	if i := slices.Index(fields, "mtu"); i >= 0 && i+1 < len(fields) {
		status.MTU, _ = strconv.Atoi(fields[i+1])
	}
	return status, nil
}

func (m *WGManager) ApplyWG(ctx context.Context, spec WGSpec) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if spec.MTU == 0 {
		spec.MTU = 1360
	}
	if err := spec.Validate(); err != nil {
		return err
	}
	state, err := m.loadState()
	if err != nil {
		return err
	}
	return m.applyWG(ctx, spec, state)
}

func (m *WGManager) applyWG(ctx context.Context, s WGSpec, state map[string]WGSpec) (err error) {
	iface := s.Interface
	link, err := inspectWG(ctx, m.runner, iface)
	if err != nil {
		return err
	}
	old, managed := state[iface]
	if managed {
		if _, err := os.Lstat(m.keyPath(iface)); err != nil {
			return fmt.Errorf("existing WireGuard identity unavailable: %w", err)
		}
	}
	key, err := m.privateKey(iface)
	if err != nil {
		return err
	}
	pub, err := PublicKeyFromPrivate(key)
	if err != nil {
		return err
	}
	wanted := make(map[string]bool, len(s.Peers))
	for _, p := range s.Peers {
		if p.PublicKey == pub {
			return errors.New("WireGuard peer matches local public key")
		}
		wanted[p.PublicKey] = true
	}
	var stale []string
	if link == nil {
		if err = m.command(ctx, "ip", "link", "add", "dev", iface, "type", "wireguard"); err != nil {
			return err
		}
		defer func() {
			if err != nil {
				cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
				defer cancel()
				err = errors.Join(err, m.command(cleanup, "ip", "link", "del", "dev", iface))
			}
		}()
	} else {
		out, e := m.runner.Run(ctx, "wg", "show", iface, "peers")
		if e != nil {
			return fmt.Errorf("list WireGuard peers: %w", e)
		}
		for _, p := range strings.Fields(string(out)) {
			if err := ValidateWGKey(p); err != nil {
				return err
			}
			if !wanted[p] {
				stale = append(stale, p)
			}
		}
	}
	// Install isolation before adding peers, including on an already-up link.
	state[iface] = s
	if s.Role == "exit" || old.Role == "exit" {
		if err = m.installExitFilter(ctx, state); err != nil {
			return err
		}
	}
	if err = m.command(ctx, "ip", "link", "set", "dev", iface, "mtu", strconv.Itoa(s.MTU)); err != nil {
		return err
	}
	if _, err = m.runner.RunStdin(ctx, key+"\n", "wg", "set", iface, "private-key", "/dev/stdin", "listen-port", strconv.Itoa(s.ListenPort)); err != nil {
		// wg diagnostics can echo a rejected key. Never propagate them.
		return fmt.Errorf("configure WireGuard identity on %s failed", iface)
	}
	for _, p := range stale {
		if err = m.command(ctx, "wg", "set", iface, "peer", p, "remove"); err != nil {
			return err
		}
	}
	for _, p := range s.Peers {
		args := []string{"set", iface, "peer", p.PublicKey, "allowed-ips", strings.Join(p.AllowedIPs, ","), "persistent-keepalive", strconv.Itoa(p.PersistentKeepalive)}
		if p.Endpoint != "" {
			args = append(args, "endpoint", p.Endpoint)
		}
		if err = m.command(ctx, "wg", args...); err != nil {
			return err
		}
	}
	if link != nil && managed && (old.LocalIP != s.LocalIP || old.PrefixLen != s.PrefixLen) {
		out, e := m.runner.Run(ctx, "ip", "addr", "del", fmt.Sprintf("%s/%d", old.LocalIP, old.PrefixLen), "dev", iface)
		if e != nil && !wgMissing(out, e, "cannot assign requested address") {
			return fmt.Errorf("remove old WireGuard address: %w", e)
		}
	}
	if err = m.command(ctx, "ip", "addr", "replace", fmt.Sprintf("%s/%d", s.LocalIP, s.PrefixLen), "dev", iface); err != nil {
		return err
	}
	if link != nil && managed && old.LocalIP6 != "" && (old.LocalIP6 != s.LocalIP6 || old.PrefixLen6 != s.PrefixLen6) {
		oldAddr6, _ := netip.ParseAddr(old.LocalIP6)
		out, e := m.runner.Run(ctx, "ip", "-6", "addr", "del", fmt.Sprintf("%s/%d", oldAddr6.String(), old.PrefixLen6), "dev", iface)
		if e != nil && !wgMissing(out, e, "cannot assign requested address") {
			return fmt.Errorf("remove old WireGuard IPv6 address: %w", e)
		}
	}
	if s.LocalIP6 != "" {
		addr6, _ := netip.ParseAddr(s.LocalIP6)
		if err = m.command(ctx, "ip", "-6", "addr", "replace", fmt.Sprintf("%s/%d", addr6.String(), s.PrefixLen6), "dev", iface); err != nil {
			return err
		}
	}
	if err = m.command(ctx, "ip", "link", "set", "dev", iface, "up"); err != nil {
		return err
	}
	if _, e := m.runner.LookPath("ethtool"); e == nil {
		_, _ = m.runner.Run(ctx, "ethtool", "-K", iface, "gso", "off", "gro", "off", "tso", "off")
	}
	return m.saveState(state)
}

// LoadAndEnsureAll restores each saved link independently, reporting all failures.
func (m *WGManager) LoadAndEnsureAll(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	specs, err := m.loadState()
	if err != nil {
		return err
	}
	var errs []error
	for name, spec := range specs {
		if e := m.applyWG(ctx, spec, specs); e != nil {
			errs = append(errs, fmt.Errorf("restore %s: %w", name, e))
		}
	}
	return errors.Join(errs...)
}

// RemoveWG retains the key so the same public identity can be reused.
func (m *WGManager) RemoveWG(ctx context.Context, iface string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	link, err := inspectWG(ctx, m.runner, iface)
	if err != nil {
		return err
	}
	specs, err := m.loadState()
	if err != nil {
		return err
	}
	if link != nil {
		if err = m.command(ctx, "ip", "link", "del", "dev", iface); err != nil {
			return err
		}
	}
	old, ok := specs[iface]
	if !ok {
		return nil
	}
	delete(specs, iface)
	if err := m.saveState(specs); err != nil {
		return err
	}
	if old.Role == "exit" {
		return m.installExitFilter(ctx, specs)
	}
	return nil
}

type WGStatus struct {
	Interface  string         `json:"interface"`
	Up         bool           `json:"up"`
	PublicKey  string         `json:"public_key"`
	ListenPort int            `json:"listen_port"`
	MTU        int            `json:"mtu"`
	Peers      []WGPeerStatus `json:"peers"`
}
type WGPeerStatus struct {
	PublicKey           string   `json:"public_key"`
	Endpoint            string   `json:"endpoint,omitempty"`
	AllowedIPs          []string `json:"allowed_ips"`
	LatestHandshakeUnix int64    `json:"latest_handshake_unix"`
	HandshakeAgeSec     int64    `json:"handshake_age_sec"`
	RxBytes             uint64   `json:"rx_bytes"`
	TxBytes             uint64   `json:"tx_bytes"`
	PersistentKeepalive int      `json:"persistent_keepalive"`
}

func (m *WGManager) GetWGStatus(ctx context.Context, iface string) (*WGStatus, error) {
	status, err := inspectWG(ctx, m.runner, iface)
	if err != nil {
		return nil, err
	}
	if status == nil {
		return &WGStatus{Interface: iface}, nil
	}
	dump, err := m.runner.Run(ctx, "wg", "show", iface, "dump")
	if err != nil {
		return nil, fmt.Errorf("read WireGuard status for %s failed", iface)
	}
	if err = parseWGDump(status, dump, time.Now().Unix()); err != nil {
		return nil, err
	}
	return status, nil
}

// The first column of the device row and second column of every peer row
// contain secret keys. Never include a raw row in status or diagnostics.
func parseWGDump(status *WGStatus, dump []byte, now int64) error {
	invalid := errors.New("invalid WireGuard status dump")
	lines := strings.Split(strings.TrimSuffix(string(dump), "\n"), "\n")
	head := strings.Split(lines[0], "\t")
	if len(head) != 4 {
		return invalid
	}
	port, err := strconv.ParseUint(head[2], 10, 16)
	if err != nil {
		return invalid
	}
	status.ListenPort = int(port)
	if head[1] != "(none)" {
		status.PublicKey = head[1]
	}
	for _, line := range lines[1:] {
		f := strings.Split(line, "\t")
		if len(f) != 8 {
			return invalid
		}
		p := WGPeerStatus{PublicKey: f[0]}
		if f[2] != "(none)" {
			p.Endpoint = f[2]
		}
		if f[3] != "(none)" {
			p.AllowedIPs = strings.Split(f[3], ",")
		}
		if p.LatestHandshakeUnix, err = strconv.ParseInt(f[4], 10, 64); err != nil || p.LatestHandshakeUnix < 0 {
			return invalid
		}
		if p.LatestHandshakeUnix > 0 {
			p.HandshakeAgeSec = max(0, now-p.LatestHandshakeUnix)
		}
		if p.RxBytes, err = strconv.ParseUint(f[5], 10, 64); err != nil {
			return invalid
		}
		if p.TxBytes, err = strconv.ParseUint(f[6], 10, 64); err != nil {
			return invalid
		}
		if f[7] != "off" {
			n, err := strconv.ParseUint(f[7], 10, 16)
			if err != nil {
				return invalid
			}
			p.PersistentKeepalive = int(n)
		}
		status.Peers = append(status.Peers, p)
	}
	return nil
}
