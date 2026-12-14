package store

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
)

const (
	MgmtModeDirect = "direct"
	MgmtModeXray   = "xray"
	MgmtModeGRE4   = "gre4"
	MgmtModeGRE6   = "gre6"
)

var (
	greIfacePattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,14}$`)
	greReservedIfs  = map[string]struct{}{
		"lo":      {},
		"eth0":    {},
		"xray0":   {},
		"docker0": {},
		"all":     {},
		"default": {},
	}
)

// NodeGREConfig stores the desired GRE4/GRE6 management tunnel configuration for a node.
type NodeGREConfig struct {
	Mode         string `json:"mode,omitempty"`
	Interface    string `json:"interface,omitempty"`
	PanelOuterIP string `json:"panel_outer_ip,omitempty"`
	NodeOuterIP  string `json:"node_outer_ip,omitempty"`
	PanelInnerIP string `json:"panel_inner_ip,omitempty"`
	NodeInnerIP  string `json:"node_inner_ip,omitempty"`
	PrefixLen    int    `json:"prefix_len,omitempty"`
	MTU          int    `json:"mtu,omitempty"`
	TTL          int    `json:"ttl,omitempty"`
	Key          uint32 `json:"key,omitempty"`
	MSS          int    `json:"mss,omitempty"`
	FallbackMode string `json:"fallback_mode,omitempty"`
}

// GREStageResult records the outcome of one provisioning or verification stage.
type GREStageResult struct {
	Stage      string `json:"stage"`
	Label      string `json:"label"`
	Status     string `json:"status"` // "ok", "failed", "skipped", "rolled_back"
	DurationMS int64  `json:"duration_ms,omitempty"`
	Message    string `json:"message,omitempty"`
	Error      string `json:"error,omitempty"`
}

// NodeGREState records the last observed runtime/provisioning state of a node's GRE tunnel.
type NodeGREState struct {
	Status        string           `json:"status,omitempty"` // "unconfigured", "provisioning", "active", "degraded", "disconnected", "failed", "rolled_back"
	LastAction    string           `json:"last_action,omitempty"` // "apply", "reconnect", "disconnect", "delete", "restore"
	LastAttemptAt int64            `json:"last_attempt_at,omitempty"`
	LastSuccessAt int64            `json:"last_success_at,omitempty"`
	LastError     string           `json:"last_error,omitempty"`
	Hint          string           `json:"hint,omitempty"`
	LatencyMS     float64          `json:"latency_ms,omitempty"`
	MTUVerified   bool             `json:"mtu_verified,omitempty"`
	Stages        []GREStageResult `json:"stages,omitempty"`
}

// DefaultNodeGREConfig returns a NodeGREConfig populated with sensible defaults for the given node and mode.
func DefaultNodeGREConfig(nodeID int64, mode string) NodeGREConfig {
	m := strings.ToLower(strings.TrimSpace(mode))
	mtu := 1400
	if m == MgmtModeGRE6 {
		mtu = 1380
	} else {
		m = MgmtModeGRE4
	}
	id := nodeID
	if id < 0 {
		id = 0
	}
	return NodeGREConfig{
		Mode:         m,
		Interface:    fmt.Sprintf("dnsgre%d", id),
		PrefixLen:    30,
		MTU:          mtu,
		TTL:          64,
		FallbackMode: MgmtModeDirect,
	}
}

// Normalize trims whitespace, canonicalizes IP representations, and fills in missing defaults.
func (c NodeGREConfig) Normalize(nodeID int64) NodeGREConfig {
	c.Mode = strings.ToLower(strings.TrimSpace(c.Mode))
	c.Interface = strings.TrimSpace(c.Interface)
	c.PanelOuterIP = normalizeIPString(c.PanelOuterIP)
	c.NodeOuterIP = normalizeIPString(c.NodeOuterIP)
	c.PanelInnerIP = normalizeIPString(c.PanelInnerIP)
	c.NodeInnerIP = normalizeIPString(c.NodeInnerIP)
	c.FallbackMode = strings.ToLower(strings.TrimSpace(c.FallbackMode))

	if c.Interface == "" && nodeID > 0 {
		c.Interface = fmt.Sprintf("dnsgre%d", nodeID)
	}
	if c.PrefixLen == 0 {
		if c.InnerFamily() == "ipv6" {
			c.PrefixLen = 126
		} else {
			c.PrefixLen = 30
		}
	}
	if c.MTU == 0 {
		if c.Mode == MgmtModeGRE6 {
			c.MTU = 1380
		} else {
			c.MTU = 1400
		}
	}
	if c.TTL == 0 {
		c.TTL = 64
	}
	if c.FallbackMode == "" {
		c.FallbackMode = MgmtModeDirect
	}
	return c
}

// InnerFamily returns "ipv4", "ipv6", or "" if neither inner IP parses.
func (c NodeGREConfig) InnerFamily() string {
	for _, raw := range []string{c.PanelInnerIP, c.NodeInnerIP} {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		addr, err := netip.ParseAddr(s)
		if err != nil || addr.Is4In6() {
			continue
		}
		if addr.Is4() {
			return "ipv4"
		}
		if addr.Is6() {
			return "ipv6"
		}
	}
	return ""
}

// InnerCIDR returns the masked inner tunnel subnet CIDR derived from PanelInnerIP and PrefixLen.
func (c NodeGREConfig) InnerCIDR() (netip.Prefix, error) {
	ip, err := parseStrictAddr(c.PanelInnerIP)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("invalid panel inner IP: %w", err)
	}
	if ip.Is4() {
		if c.PrefixLen < 1 || c.PrefixLen > 31 {
			return netip.Prefix{}, fmt.Errorf("IPv4 prefix_len must be between 1 and 31 (got %d)", c.PrefixLen)
		}
	} else {
		if c.PrefixLen < 1 || c.PrefixLen > 127 {
			return netip.Prefix{}, fmt.Errorf("IPv6 prefix_len must be between 1 and 127 (got %d)", c.PrefixLen)
		}
	}
	return netip.PrefixFrom(ip, c.PrefixLen).Masked(), nil
}

// IsConfigured reports whether any core GRE tunnel fields have been populated.
func (c NodeGREConfig) IsConfigured() bool {
	return strings.TrimSpace(c.Mode) != "" ||
		strings.TrimSpace(c.PanelOuterIP) != "" ||
		strings.TrimSpace(c.NodeOuterIP) != "" ||
		strings.TrimSpace(c.PanelInnerIP) != "" ||
		strings.TrimSpace(c.NodeInnerIP) != ""
}

// ValidateGREInterfaceName validates a Linux GRE interface name.
func ValidateGREInterfaceName(name string) error {
	if !greIfacePattern.MatchString(name) {
		return fmt.Errorf("invalid GRE interface name %q: must be 1-15 alphanumeric, '_' or '-' characters starting with alphanumeric", name)
	}
	if _, reserved := greReservedIfs[strings.ToLower(name)]; reserved {
		return fmt.Errorf("GRE interface name %q is reserved", name)
	}
	return nil
}

// Validate performs thorough validation of the GRE tunnel configuration.
func (c NodeGREConfig) Validate() error {
	mode := strings.ToLower(strings.TrimSpace(c.Mode))
	if mode != MgmtModeGRE4 && mode != MgmtModeGRE6 {
		return fmt.Errorf("invalid GRE mode %q: must be %q or %q", c.Mode, MgmtModeGRE4, MgmtModeGRE6)
	}

	if err := ValidateGREInterfaceName(c.Interface); err != nil {
		return err
	}

	panelOuter, err := parseStrictAddr(c.PanelOuterIP)
	if err != nil {
		return fmt.Errorf("invalid panel_outer_ip: %w", err)
	}
	nodeOuter, err := parseStrictAddr(c.NodeOuterIP)
	if err != nil {
		return fmt.Errorf("invalid node_outer_ip: %w", err)
	}

	if err := validateOuterAddr("panel_outer_ip", panelOuter, mode); err != nil {
		return err
	}
	if err := validateOuterAddr("node_outer_ip", nodeOuter, mode); err != nil {
		return err
	}
	if panelOuter == nodeOuter {
		return errors.New("panel_outer_ip and node_outer_ip must be distinct")
	}

	panelInner, err := parseStrictAddr(c.PanelInnerIP)
	if err != nil {
		return fmt.Errorf("invalid panel_inner_ip: %w", err)
	}
	nodeInner, err := parseStrictAddr(c.NodeInnerIP)
	if err != nil {
		return fmt.Errorf("invalid node_inner_ip: %w", err)
	}

	if panelInner.Is4() != nodeInner.Is4() {
		return errors.New("panel_inner_ip and node_inner_ip must use the same IP family")
	}
	if err := validateInnerAddr("panel_inner_ip", panelInner); err != nil {
		return err
	}
	if err := validateInnerAddr("node_inner_ip", nodeInner); err != nil {
		return err
	}
	if panelInner == nodeInner {
		return errors.New("panel_inner_ip and node_inner_ip must be distinct")
	}

	prefix, err := c.InnerCIDR()
	if err != nil {
		return err
	}
	if !prefix.Contains(nodeInner) {
		return fmt.Errorf("node_inner_ip (%s) is not in the same /%d subnet as panel_inner_ip (%s)", nodeInner, c.PrefixLen, prefix)
	}

	if panelInner.Is4() && c.PrefixLen <= 30 {
		netAddr := prefix.Addr()
		bcastAddr := ipv4Broadcast(prefix)
		if panelInner == netAddr || panelInner == bcastAddr {
			return fmt.Errorf("panel_inner_ip (%s) cannot be the network or broadcast address of %s", panelInner, prefix)
		}
		if nodeInner == netAddr || nodeInner == bcastAddr {
			return fmt.Errorf("node_inner_ip (%s) cannot be the network or broadcast address of %s", nodeInner, prefix)
		}
	}

	// Routing loop check: outer endpoints must not fall inside the inner tunnel subnet.
	if prefix.Contains(panelOuter) {
		return fmt.Errorf("routing loop detected: panel_outer_ip (%s) is inside inner subnet %s", panelOuter, prefix)
	}
	if prefix.Contains(nodeOuter) {
		return fmt.Errorf("routing loop detected: node_outer_ip (%s) is inside inner subnet %s", nodeOuter, prefix)
	}

	// MTU bounds depend on outer mode and inner IP family.
	minMTU := 576
	if panelInner.Is6() {
		minMTU = 1280
	}
	maxMTU := 1476
	if mode == MgmtModeGRE6 {
		maxMTU = 1448
	}
	if c.MTU < minMTU || c.MTU > maxMTU {
		return fmt.Errorf("mtu must be between %d and %d for %s with %s inner addresses (got %d)", minMTU, maxMTU, mode, c.InnerFamily(), c.MTU)
	}

	if c.TTL < 1 || c.TTL > 255 {
		return fmt.Errorf("ttl must be between 1 and 255 (got %d)", c.TTL)
	}

	if c.MSS < 0 {
		return fmt.Errorf("mss cannot be negative (got %d)", c.MSS)
	}
	if c.MSS > 0 {
		minMSS, maxMSS := 500, c.MTU-40
		if panelInner.Is6() {
			minMSS, maxMSS = 1220, c.MTU-60
		}
		if c.MSS < minMSS || c.MSS > maxMSS {
			return fmt.Errorf("mss must be between %d and %d for MTU %d (got %d)", minMSS, maxMSS, c.MTU, c.MSS)
		}
	}

	fb := strings.ToLower(strings.TrimSpace(c.FallbackMode))
	if fb != "" && fb != MgmtModeDirect && fb != MgmtModeXray {
		return fmt.Errorf("invalid fallback_mode %q: must be %q or %q", c.FallbackMode, MgmtModeDirect, MgmtModeXray)
	}

	return nil
}

func normalizeIPString(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	addr, err := netip.ParseAddr(s)
	if err != nil || addr.Is4In6() {
		return s
	}
	return addr.String()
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
	if mode == MgmtModeGRE4 && !addr.Is4() {
		return fmt.Errorf("%s (%s) must be an IPv4 address for gre4", field, addr)
	}
	if mode == MgmtModeGRE6 && !addr.Is6() {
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
