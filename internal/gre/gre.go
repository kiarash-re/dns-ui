package gre

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
	"strings"
)

const (
	ModeGRE4 = "gre4"
	ModeGRE6 = "gre6"
)

var (
	ifacePattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,14}$`)
	reservedIfs  = map[string]struct{}{
		"lo":      {},
		"eth0":    {},
		"xray0":   {},
		"docker0": {},
		"all":     {},
		"default": {},
	}
	errNonLinux = errors.New("GRE tunnels require Linux with iproute2")
)

// Spec describes one endpoint (panel or node) of a GRE4 or GRE6 tunnel.
type Spec struct {
	Mode          string `json:"mode"`
	Interface     string `json:"interface"`
	LocalOuterIP  string `json:"local_outer_ip"`
	RemoteOuterIP string `json:"remote_outer_ip"`
	LocalInnerIP  string `json:"local_inner_ip"`
	PeerInnerIP   string `json:"peer_inner_ip,omitempty"`
	PrefixLen     int    `json:"prefix_len"`
	MTU           int    `json:"mtu"`
	TTL           int    `json:"ttl"`
	Key           uint32 `json:"key,omitempty"`
	MSS           int    `json:"mss,omitempty"`
}

// ValidateInterfaceName strictly validates a Linux GRE interface name.
func ValidateInterfaceName(name string) error {
	if !ifacePattern.MatchString(name) {
		return fmt.Errorf("invalid GRE interface name %q: must be 1-15 alphanumeric, '_' or '-' characters starting with alphanumeric", name)
	}
	if _, reserved := reservedIfs[strings.ToLower(name)]; reserved {
		return fmt.Errorf("GRE interface name %q is reserved", name)
	}
	return nil
}

// Validate strictly validates all Spec fields before any OS command is invoked.
func (s Spec) Validate() error {
	_, err := s.parseAndValidate()
	return err
}

type validatedSpec struct {
	mode        string
	iface       string
	localOuter  netip.Addr
	remoteOuter netip.Addr
	localInner  netip.Addr
	peerInner   netip.Addr
	hasPeer     bool
	innerCIDR   netip.Prefix
	prefixLen   int
	mtu         int
	ttl         int
	key         uint32
	mss         int
}

func (s Spec) parseAndValidate() (validatedSpec, error) {
	var out validatedSpec

	mode := strings.ToLower(strings.TrimSpace(s.Mode))
	if mode != ModeGRE4 && mode != ModeGRE6 {
		return out, fmt.Errorf("invalid GRE mode %q: must be %q or %q", s.Mode, ModeGRE4, ModeGRE6)
	}
	if err := ValidateInterfaceName(s.Interface); err != nil {
		return out, err
	}

	localOuter, err := parseStrictAddr(s.LocalOuterIP)
	if err != nil {
		return out, fmt.Errorf("invalid local_outer_ip: %w", err)
	}
	remoteOuter, err := parseStrictAddr(s.RemoteOuterIP)
	if err != nil {
		return out, fmt.Errorf("invalid remote_outer_ip: %w", err)
	}
	if err := validateOuterAddr("local_outer_ip", localOuter, mode); err != nil {
		return out, err
	}
	if err := validateOuterAddr("remote_outer_ip", remoteOuter, mode); err != nil {
		return out, err
	}
	if localOuter == remoteOuter {
		return out, errors.New("local_outer_ip and remote_outer_ip must be distinct")
	}

	localInner, err := parseStrictAddr(s.LocalInnerIP)
	if err != nil {
		return out, fmt.Errorf("invalid local_inner_ip: %w", err)
	}
	if err := validateInnerAddr("local_inner_ip", localInner); err != nil {
		return out, err
	}

	if localInner.Is4() {
		if s.PrefixLen < 1 || s.PrefixLen > 31 {
			return out, fmt.Errorf("IPv4 prefix_len must be between 1 and 31 (got %d)", s.PrefixLen)
		}
	} else {
		if s.PrefixLen < 1 || s.PrefixLen > 127 {
			return out, fmt.Errorf("IPv6 prefix_len must be between 1 and 127 (got %d)", s.PrefixLen)
		}
	}
	innerCIDR := netip.PrefixFrom(localInner, s.PrefixLen).Masked()

	if localInner.Is4() && s.PrefixLen <= 30 {
		netAddr := innerCIDR.Addr()
		bcastAddr := ipv4Broadcast(innerCIDR)
		if localInner == netAddr || localInner == bcastAddr {
			return out, fmt.Errorf("local_inner_ip (%s) cannot be the network or broadcast address of %s", localInner, innerCIDR)
		}
	}

	var peerInner netip.Addr
	hasPeer := strings.TrimSpace(s.PeerInnerIP) != ""
	if hasPeer {
		peerInner, err = parseStrictAddr(s.PeerInnerIP)
		if err != nil {
			return out, fmt.Errorf("invalid peer_inner_ip: %w", err)
		}
		if peerInner.Is4() != localInner.Is4() {
			return out, errors.New("local_inner_ip and peer_inner_ip must use the same IP family")
		}
		if err := validateInnerAddr("peer_inner_ip", peerInner); err != nil {
			return out, err
		}
		if peerInner == localInner {
			return out, errors.New("local_inner_ip and peer_inner_ip must be distinct")
		}
		if !innerCIDR.Contains(peerInner) {
			return out, fmt.Errorf("peer_inner_ip (%s) is not in inner subnet %s", peerInner, innerCIDR)
		}
		if peerInner.Is4() && s.PrefixLen <= 30 {
			netAddr := innerCIDR.Addr()
			bcastAddr := ipv4Broadcast(innerCIDR)
			if peerInner == netAddr || peerInner == bcastAddr {
				return out, fmt.Errorf("peer_inner_ip (%s) cannot be the network or broadcast address of %s", peerInner, innerCIDR)
			}
		}
	}

	if innerCIDR.Contains(localOuter) {
		return out, fmt.Errorf("routing loop detected: local_outer_ip (%s) is inside inner subnet %s", localOuter, innerCIDR)
	}
	if innerCIDR.Contains(remoteOuter) {
		return out, fmt.Errorf("routing loop detected: remote_outer_ip (%s) is inside inner subnet %s", remoteOuter, innerCIDR)
	}

	minMTU := 576
	if localInner.Is6() {
		minMTU = 1280
	}
	maxMTU := 1476
	if mode == ModeGRE6 {
		maxMTU = 1448
	}
	if s.MTU < minMTU || s.MTU > maxMTU {
		return out, fmt.Errorf("mtu must be between %d and %d (got %d)", minMTU, maxMTU, s.MTU)
	}
	if s.TTL < 1 || s.TTL > 255 {
		return out, fmt.Errorf("ttl must be between 1 and 255 (got %d)", s.TTL)
	}
	if s.MSS < 0 {
		return out, fmt.Errorf("mss cannot be negative (got %d)", s.MSS)
	}
	if s.MSS > 0 {
		minMSS, maxMSS := 500, s.MTU-40
		if localInner.Is6() {
			minMSS, maxMSS = 1220, s.MTU-60
		}
		if s.MSS < minMSS || s.MSS > maxMSS {
			return out, fmt.Errorf("mss must be between %d and %d for MTU %d (got %d)", minMSS, maxMSS, s.MTU, s.MSS)
		}
	}

	out = validatedSpec{
		mode:        mode,
		iface:       s.Interface,
		localOuter:  localOuter,
		remoteOuter: remoteOuter,
		localInner:  localInner,
		peerInner:   peerInner,
		hasPeer:     hasPeer,
		innerCIDR:   innerCIDR,
		prefixLen:   s.PrefixLen,
		mtu:         s.MTU,
		ttl:         s.TTL,
		key:         s.Key,
		mss:         s.MSS,
	}
	return out, nil
}

// Runner abstracts OS command execution and sysfs/procfs access for testing.
type Runner interface {
	Run(ctx context.Context, name string, args ...string) ([]byte, error)
	LookPath(file string) (string, error)
	ReadFile(path string) ([]byte, error)
	WriteFile(path string, data []byte, perm os.FileMode) error
	GOOS() string
}

// OSRunner is the default Runner backed by os/exec and os file operations.
type OSRunner struct{}

func (OSRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	return exec.CommandContext(ctx, name, args...).CombinedOutput()
}

func (OSRunner) LookPath(file string) (string, error) {
	return exec.LookPath(file)
}

func (OSRunner) ReadFile(path string) ([]byte, error) {
	return os.ReadFile(path)
}

func (OSRunner) WriteFile(path string, data []byte, perm os.FileMode) error {
	return os.WriteFile(path, data, perm)
}

func (OSRunner) GOOS() string {
	return runtime.GOOS
}

// PreflightResult summarizes host readiness for creating GRE4/GRE6 tunnels.
type PreflightResult struct {
	OK                 bool     `json:"ok"`
	OS                 string   `json:"os"`
	Mode               string   `json:"mode"`
	HasIPBinary        bool     `json:"has_ip_binary"`
	HasModprobe        bool     `json:"has_modprobe"`
	KernelModuleLoaded bool     `json:"kernel_module_loaded"`
	IPv6Enabled        bool     `json:"ipv6_enabled"`
	CanManageLinks     bool     `json:"can_manage_links"`
	Warnings           []string `json:"warnings,omitempty"`
	Errors             []string `json:"errors,omitempty"`
}

// InterfaceStatus captures runtime state and traffic counters of a GRE interface.
type InterfaceStatus struct {
	Interface string   `json:"interface"`
	Exists    bool     `json:"exists"`
	Up        bool     `json:"up"`
	OperState string   `json:"oper_state,omitempty"`
	MTU       int      `json:"mtu,omitempty"`
	Addrs     []string `json:"addrs,omitempty"`
	RxBytes   uint64   `json:"rx_bytes,omitempty"`
	TxBytes   uint64   `json:"tx_bytes,omitempty"`
	RxPackets uint64   `json:"rx_packets,omitempty"`
	TxPackets uint64   `json:"tx_packets,omitempty"`
	Error     string   `json:"error,omitempty"`
}

// Manager manages Linux GRE4/GRE6 tunnel interfaces via iproute2.
type Manager struct {
	runner Runner
}

// NewManager creates a Manager using runner (or OSRunner if runner is nil).
func NewManager(runner Runner) *Manager {
	if runner == nil {
		runner = OSRunner{}
	}
	return &Manager{runner: runner}
}

// Preflight checks OS support, iproute2 availability, kernel module presence, IPv6 status, and link access.
func (m *Manager) Preflight(ctx context.Context, mode string) PreflightResult {
	normMode := strings.ToLower(strings.TrimSpace(mode))
	if normMode == "" {
		normMode = ModeGRE4
	}
	res := PreflightResult{
		OS:   m.runner.GOOS(),
		Mode: normMode,
	}

	if normMode != ModeGRE4 && normMode != ModeGRE6 {
		res.Errors = append(res.Errors, fmt.Sprintf("invalid GRE mode %q: must be %q or %q", mode, ModeGRE4, ModeGRE6))
		return res
	}

	if res.OS != "linux" {
		res.Errors = append(res.Errors, errNonLinux.Error())
		return res
	}

	if _, err := m.runner.LookPath("ip"); err == nil {
		res.HasIPBinary = true
	} else {
		res.Errors = append(res.Errors, "iproute2 'ip' binary not found in PATH")
	}

	if _, err := m.runner.LookPath("modprobe"); err == nil {
		res.HasModprobe = true
	}

	modName := "ip_gre"
	if normMode == ModeGRE6 {
		modName = "ip6_gre"
	}
	if m.isKernelModulePresent(modName) {
		res.KernelModuleLoaded = true
	} else if res.HasModprobe {
		res.Warnings = append(res.Warnings, fmt.Sprintf("kernel module %s is not currently loaded (will attempt modprobe during apply)", modName))
	} else {
		res.Warnings = append(res.Warnings, fmt.Sprintf("kernel module %s not detected in /sys/module and modprobe is unavailable", modName))
	}

	if data, err := m.runner.ReadFile("/proc/sys/net/ipv6/conf/all/disable_ipv6"); err == nil {
		val := strings.TrimSpace(string(data))
		res.IPv6Enabled = val == "0"
		if normMode == ModeGRE6 && !res.IPv6Enabled {
			res.Errors = append(res.Errors, "IPv6 is disabled on this host (/proc/sys/net/ipv6/conf/all/disable_ipv6 != 0)")
		}
	} else if normMode == ModeGRE6 {
		res.Warnings = append(res.Warnings, "unable to verify IPv6 sysctl (/proc/sys/net/ipv6/conf/all/disable_ipv6)")
	}

	if res.HasIPBinary {
		if out, err := m.runner.Run(ctx, "ip", "-o", "link", "show"); err != nil {
			res.Errors = append(res.Errors, fmt.Sprintf("ip link check failed: %s", formatCmdErr(out, err)))
		} else {
			res.CanManageLinks = true
		}
	}

	res.OK = len(res.Errors) == 0
	return res
}

// Apply creates or recreates the GRE tunnel interface defined by spec.
// If any step after interface creation fails, the half-configured interface is deleted immediately.
func (m *Manager) Apply(ctx context.Context, spec Spec) error {
	vs, err := spec.parseAndValidate()
	if err != nil {
		return err
	}
	if m.runner.GOOS() != "linux" {
		return errNonLinux
	}

	if err := m.CheckHostConflicts(ctx, spec); err != nil {
		return err
	}

	modName := "ip_gre"
	if vs.mode == ModeGRE6 {
		modName = "ip6_gre"
	}
	if _, err := m.runner.LookPath("modprobe"); err == nil {
		_, _ = m.runner.Run(ctx, "modprobe", modName)
	}

	// Check if an interface with this name already exists and refuse to delete non-GRE interfaces
	// (e.g. ens3, wg0, tailscale0, virbr0).
	if inspectOut, inspectErr := m.runner.Run(ctx, "ip", "-d", "-o", "link", "show", "dev", vs.iface); inspectErr == nil {
		trimmed := strings.TrimSpace(string(inspectOut))
		if trimmed != "" && !isGRELinkOutput(trimmed) {
			return fmt.Errorf("interface %s already exists and is not a GRE tunnel; refusing to overwrite", vs.iface)
		}
		if out, err := m.runner.Run(ctx, "ip", "link", "del", "dev", vs.iface); err != nil && !isDeviceNotFound(out, err) {
			return fmt.Errorf("remove existing GRE interface %s: %s", vs.iface, formatCmdErr(out, err))
		}
	} else if !isDeviceNotFound(inspectOut, inspectErr) {
		// Fall back to idempotent delete only when inspection itself is unavailable.
		if out, err := m.runner.Run(ctx, "ip", "link", "del", "dev", vs.iface); err != nil && !isDeviceNotFound(out, err) {
			return fmt.Errorf("remove existing GRE interface %s: %s", vs.iface, formatCmdErr(out, err))
		}
	}

	var addArgs []string
	if vs.mode == ModeGRE4 {
		addArgs = []string{
			"link", "add", vs.iface,
			"type", "gre",
			"local", vs.localOuter.String(),
			"remote", vs.remoteOuter.String(),
			"ttl", strconv.Itoa(vs.ttl),
		}
	} else {
		addArgs = []string{
			"link", "add", vs.iface,
			"type", "ip6gre",
			"local", vs.localOuter.String(),
			"remote", vs.remoteOuter.String(),
			"hoplimit", strconv.Itoa(vs.ttl),
		}
	}
	if vs.key > 0 {
		addArgs = append(addArgs, "key", strconv.FormatUint(uint64(vs.key), 10))
	}

	if out, err := m.runner.Run(ctx, "ip", addArgs...); err != nil {
		return fmt.Errorf("create GRE interface %s: %s", vs.iface, formatCmdErr(out, err))
	}

	cleanup := func(step string, out []byte, stepErr error) error {
		_, _ = m.runner.Run(ctx, "ip", "link", "del", "dev", vs.iface)
		return fmt.Errorf("%s on %s: %s", step, vs.iface, formatCmdErr(out, stepErr))
	}

	if out, err := m.runner.Run(ctx, "ip", "link", "set", "dev", vs.iface, "mtu", strconv.Itoa(vs.mtu), "up"); err != nil {
		return cleanup("set MTU and bring link up", out, err)
	}

	if vs.localInner.Is4() {
		_ = m.runner.WriteFile("/proc/sys/net/ipv4/conf/"+vs.iface+"/rp_filter", []byte("0\n"), 0o644)
	}
	if vs.localInner.Is6() || vs.mode == ModeGRE6 {
		_ = m.runner.WriteFile("/proc/sys/net/ipv6/conf/"+vs.iface+"/disable_ipv6", []byte("0\n"), 0o644)
	}

	localCIDR := fmt.Sprintf("%s/%d", vs.localInner.String(), vs.prefixLen)
	if out, err := m.runner.Run(ctx, "ip", "addr", "replace", localCIDR, "dev", vs.iface); err != nil {
		return cleanup("assign inner address", out, err)
	}

	if vs.mss > 0 {
		if out, err := m.runner.Run(ctx, "ip", "route", "replace", vs.innerCIDR.String(), "dev", vs.iface, "advmss", strconv.Itoa(vs.mss)); err != nil {
			return cleanup("configure TCP MSS route", out, err)
		}
	}

	return nil
}

// Delete removes the GRE interface if it exists. Missing interfaces are treated as success.
func (m *Manager) Delete(ctx context.Context, iface string) error {
	if err := ValidateInterfaceName(iface); err != nil {
		return err
	}
	if m.runner.GOOS() != "linux" {
		return errNonLinux
	}
	out, err := m.runner.Run(ctx, "ip", "link", "del", "dev", iface)
	if err != nil {
		if isDeviceNotFound(out, err) {
			return nil
		}
		return fmt.Errorf("delete GRE interface %s: %s", iface, formatCmdErr(out, err))
	}
	return nil
}

// Status inspects the current runtime state, addresses, and counters of a GRE interface.
func (m *Manager) Status(ctx context.Context, iface string) InterfaceStatus {
	st := InterfaceStatus{Interface: iface}
	if err := ValidateInterfaceName(iface); err != nil {
		st.Error = err.Error()
		return st
	}
	if m.runner.GOOS() != "linux" {
		st.Error = errNonLinux.Error()
		return st
	}

	linkOut, err := m.runner.Run(ctx, "ip", "-o", "link", "show", "dev", iface)
	if err != nil {
		if isDeviceNotFound(linkOut, err) {
			return st
		}
		st.Error = fmt.Sprintf("ip link show %s: %s", iface, formatCmdErr(linkOut, err))
		return st
	}
	st.Exists = true
	parseLinkLine(string(linkOut), &st)

	addrOut, err := m.runner.Run(ctx, "ip", "-o", "addr", "show", "dev", iface)
	if err == nil {
		st.Addrs = parseAddrLines(string(addrOut))
	}

	st.RxBytes = m.readStatCounter(iface, "rx_bytes")
	st.TxBytes = m.readStatCounter(iface, "tx_bytes")
	st.RxPackets = m.readStatCounter(iface, "rx_packets")
	st.TxPackets = m.readStatCounter(iface, "tx_packets")
	return st
}

// Ensure verifies that the GRE interface matches spec and recreates it if missing, down, or misconfigured.
func (m *Manager) Ensure(ctx context.Context, spec Spec) (bool, error) {
	vs, err := spec.parseAndValidate()
	if err != nil {
		return false, err
	}
	if m.runner.GOOS() != "linux" {
		return false, errNonLinux
	}

	st := m.Status(ctx, vs.iface)
	expectedAddr := netip.PrefixFrom(vs.localInner, vs.prefixLen)
	if st.Error == "" && st.Exists && st.Up && st.MTU == vs.mtu && hasExpectedPrefix(st.Addrs, expectedAddr) {
		return false, nil
	}
	return true, m.Apply(ctx, spec)
}

func (m *Manager) isKernelModulePresent(modName string) bool {
	for _, suffix := range []string{"initstate", "refcnt", "uevent"} {
		if _, err := m.runner.ReadFile("/sys/module/" + modName + "/" + suffix); err == nil {
			return true
		}
	}
	return false
}

func (m *Manager) readStatCounter(iface, name string) uint64 {
	b, err := m.runner.ReadFile("/sys/class/net/" + iface + "/statistics/" + name)
	if err != nil {
		return 0
	}
	v, err := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
	if err != nil {
		return 0
	}
	return v
}

func parseLinkLine(out string, st *InterfaceStatus) {
	line := strings.TrimSpace(out)
	if idx := strings.IndexByte(line, '<'); idx >= 0 {
		if end := strings.IndexByte(line[idx+1:], '>'); end >= 0 {
			flags := strings.Split(line[idx+1:idx+1+end], ",")
			for _, f := range flags {
				if f == "UP" {
					st.Up = true
					break
				}
			}
		}
	}
	fields := strings.Fields(line)
	for i := 0; i+1 < len(fields); i++ {
		switch fields[i] {
		case "mtu":
			if v, err := strconv.Atoi(fields[i+1]); err == nil {
				st.MTU = v
			}
		case "state":
			st.OperState = fields[i+1]
		}
	}
}

func parseAddrLines(out string) []string {
	var addrs []string
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		for i := 0; i+1 < len(fields); i++ {
			if fields[i] == "inet" || fields[i] == "inet6" {
				addrs = append(addrs, fields[i+1])
				break
			}
		}
	}
	return addrs
}

func hasExpectedPrefix(addrs []string, want netip.Prefix) bool {
	for _, raw := range addrs {
		p, err := netip.ParsePrefix(raw)
		if err != nil {
			continue
		}
		if p.Addr() == want.Addr() && p.Bits() == want.Bits() {
			return true
		}
	}
	return false
}

func isDeviceNotFound(out []byte, err error) bool {
	combined := strings.ToLower(string(out))
	if err != nil {
		combined += " " + strings.ToLower(err.Error())
	}
	return strings.Contains(combined, "cannot find device") ||
		strings.Contains(combined, "does not exist")
}

func formatCmdErr(out []byte, err error) string {
	msg := strings.TrimSpace(string(out))
	if msg != "" {
		return msg
	}
	if err != nil {
		return err.Error()
	}
	return "unknown error"
}

func parseStrictAddr(raw string) (netip.Addr, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return netip.Addr{}, errors.New("address is required")
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("%q is not a valid IP address", raw)
	}
	if addr.Zone() != "" {
		return netip.Addr{}, fmt.Errorf("%q must not include an IPv6 zone", raw)
	}
	if addr.Is4In6() {
		return netip.Addr{}, fmt.Errorf("%q must not be an IPv4-mapped IPv6 address", raw)
	}
	return addr, nil
}

func validateOuterAddr(field string, addr netip.Addr, mode string) error {
	if mode == ModeGRE4 && !addr.Is4() {
		return fmt.Errorf("%s (%s) must be an IPv4 address for gre4", field, addr)
	}
	if mode == ModeGRE6 && !addr.Is6() {
		return fmt.Errorf("%s (%s) must be an IPv6 address for gre6", field, addr)
	}
	if addr.IsUnspecified() {
		return fmt.Errorf("%s cannot be an unspecified address", field)
	}
	if addr.IsLoopback() {
		return fmt.Errorf("%s cannot be a loopback address", field)
	}
	if addr.IsMulticast() {
		return fmt.Errorf("%s cannot be a multicast address", field)
	}
	if addr.Is6() && (addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast()) {
		return fmt.Errorf("%s cannot be a link-local IPv6 address", field)
	}
	return nil
}

func validateInnerAddr(field string, addr netip.Addr) error {
	if addr.IsUnspecified() {
		return fmt.Errorf("%s cannot be an unspecified address", field)
	}
	if addr.IsLoopback() {
		return fmt.Errorf("%s cannot be a loopback address", field)
	}
	if addr.IsMulticast() {
		return fmt.Errorf("%s cannot be a multicast address", field)
	}
	return nil
}

func ipv4Broadcast(prefix netip.Prefix) netip.Addr {
	net4 := prefix.Addr().As4()
	hostBits := uint(32 - prefix.Bits())
	mask := ^uint32(0) << hostBits
	bcastU32 := binary.BigEndian.Uint32(net4[:]) | ^mask
	var bcast [4]byte
	binary.BigEndian.PutUint32(bcast[:], bcastU32)
	return netip.AddrFrom4(bcast)
}

// isGRELinkOutput returns true if `ip -d -o link show dev <iface>` output indicates a GRE/IP6GRE tunnel.
func isGRELinkOutput(out string) bool {
	fields := strings.Fields(strings.ToLower(out))
	for _, f := range fields {
		if f == "gre" || f == "ip6gre" || f == "link/gre" || f == "link/gre6" {
			return true
		}
	}
	return false
}

// HostUsedPrefixes returns all IPv4/IPv6 prefixes currently assigned on host interfaces
// other than excludeIface (best-effort; returns nil on non-Linux or command error).
func (m *Manager) HostUsedPrefixes(ctx context.Context, excludeIface string) []netip.Prefix {
	if m.runner.GOOS() != "linux" {
		return nil
	}
	out, err := m.runner.Run(ctx, "ip", "-o", "addr", "show")
	if err != nil {
		return nil
	}
	excl := strings.ToLower(strings.TrimSpace(excludeIface))
	var prefixes []netip.Prefix
	for _, line := range strings.Split(string(out), "\n") {
		ifname, pfx, ok := parseIPAddrShowLine(line)
		if !ok {
			continue
		}
		if excl != "" && strings.ToLower(ifname) == excl {
			continue
		}
		prefixes = append(prefixes, pfx)
	}
	return prefixes
}

// CheckHostConflicts verifies that spec does not collide with any existing host interface
// (excluding spec.Interface itself):
//  1. Inner subnet must not overlap any IPv4/IPv6 prefix already assigned on another host interface.
//  2. Outer (local, remote, key) tuple must not collide with an existing GRE/IP6GRE tunnel on the host.
func (m *Manager) CheckHostConflicts(ctx context.Context, spec Spec) error {
	vs, err := spec.parseAndValidate()
	if err != nil {
		return err
	}
	if m.runner.GOOS() != "linux" {
		return nil
	}
	selfLower := strings.ToLower(vs.iface)

	// 1. Check inner subnet overlap against all host interface addresses.
	if out, err := m.runner.Run(ctx, "ip", "-o", "addr", "show"); err == nil {
		for _, line := range strings.Split(string(out), "\n") {
			ifname, pfx, ok := parseIPAddrShowLine(line)
			if !ok || strings.ToLower(ifname) == selfLower {
				continue
			}
			if pfx.Overlaps(vs.innerCIDR) {
				return fmt.Errorf("inner subnet %s overlaps with existing address %s on host interface %s", vs.innerCIDR, pfx, ifname)
			}
		}
	}

	// 2. Check outer (local, remote, key) tuple against all host GRE/IP6GRE tunnels.
	if out, err := m.runner.Run(ctx, "ip", "-d", "-o", "link", "show"); err == nil {
		wantType := "gre"
		if vs.mode == ModeGRE6 {
			wantType = "ip6gre"
		}
		for _, line := range strings.Split(string(out), "\n") {
			ifname, linkType, localAddr, remoteAddr, key, ok := parseGRELinkDetailLine(line)
			if !ok || strings.ToLower(ifname) == selfLower {
				continue
			}
			if linkType != wantType {
				continue
			}
			if localAddr == vs.localOuter && remoteAddr == vs.remoteOuter && key == vs.key {
				return fmt.Errorf("outer endpoints %s <-> %s (key=%d) already in use by host GRE interface %s; set a unique GRE key to coexist", vs.localOuter, vs.remoteOuter, vs.key, ifname)
			}
		}
	}
	return nil
}

// parseIPAddrShowLine parses a single line of `ip -o addr show`.
// Example: "4: gre3    inet 10.247.203.2/30 scope global gre3\       valid_lft forever preferred_lft forever"
func parseIPAddrShowLine(line string) (ifname string, pfx netip.Prefix, ok bool) {
	fields := strings.Fields(line)
	if len(fields) < 4 {
		return "", netip.Prefix{}, false
	}
	ifname = cleanIfaceToken(fields[1])
	if ifname == "" {
		return "", netip.Prefix{}, false
	}
	for i := 2; i < len(fields)-1; i++ {
		if fields[i] == "inet" || fields[i] == "inet6" {
			raw := fields[i+1]
			// Handle point-to-point "10.0.0.1" + "peer" + "10.0.0.2/30" or plain "10.0.0.1/30".
			if p, err := netip.ParsePrefix(raw); err == nil {
				return ifname, p, true
			}
			if a, err := netip.ParseAddr(raw); err == nil {
				bits := 32
				if a.Is6() {
					bits = 128
				}
				return ifname, netip.PrefixFrom(a, bits), true
			}
		}
	}
	return "", netip.Prefix{}, false
}

// parseGRELinkDetailLine parses a single line of `ip -d -o link show` for GRE/IP6GRE interfaces.
// Example: "4: gre3@NONE: <POINTOPOINT,NOARP,UP> ... link/gre 193.228.168.148 peer 89.58.25.226 ... gre remote 89.58.25.226 local 193.228.168.148 ttl 64 ikey 0.0.81.238 okey 0.0.81.238"
func parseGRELinkDetailLine(line string) (ifname, linkType string, localAddr, remoteAddr netip.Addr, key uint32, ok bool) {
	fields := strings.Fields(line)
	if len(fields) < 5 {
		return "", "", netip.Addr{}, netip.Addr{}, 0, false
	}
	ifname = cleanIfaceToken(fields[1])
	if ifname == "" {
		return "", "", netip.Addr{}, netip.Addr{}, 0, false
	}
	for i := 2; i < len(fields); i++ {
		tok := strings.ToLower(fields[i])
		if tok == "gre" || tok == "ip6gre" {
			linkType = tok
			// Parse key-value pairs following linkType.
			for j := i + 1; j < len(fields)-1; j++ {
				k := strings.ToLower(fields[j])
				v := fields[j+1]
				switch k {
				case "local":
					if a, err := netip.ParseAddr(v); err == nil {
						localAddr = a
					}
				case "remote":
					if a, err := netip.ParseAddr(v); err == nil {
						remoteAddr = a
					}
				case "key", "ikey", "okey":
					if parsed, valid := parseGREKeyToken(v); valid && key == 0 {
						key = parsed
					}
				}
			}
			break
		}
	}
	if linkType == "" || !localAddr.IsValid() || !remoteAddr.IsValid() {
		return "", "", netip.Addr{}, netip.Addr{}, 0, false
	}
	return ifname, linkType, localAddr, remoteAddr, key, true
}

func cleanIfaceToken(tok string) string {
	s := strings.TrimSuffix(strings.TrimSpace(tok), ":")
	if at := strings.IndexByte(s, '@'); at >= 0 {
		s = s[:at]
	}
	return s
}

func parseGREKeyToken(raw string) (uint32, bool) {
	if n, err := strconv.ParseUint(raw, 10, 32); err == nil {
		return uint32(n), true
	}
	if a, err := netip.ParseAddr(raw); err == nil && a.Is4() {
		b := a.As4()
		return binary.BigEndian.Uint32(b[:]), true
	}
	return 0, false
}
