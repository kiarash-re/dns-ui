package wattunnel

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
)

const (
	WatTunnelIfacePrefix   = "dnswt"
	WatTunnelMarkClass     = uint32(0x0d600000)
	WatTunnelMarkClassMask = uint32(0xfff00000)
	WatTunnelMarkSlotMask  = uint32(0xffff0000)
	MaxTunnelSlots         = 15
	wgEdgeTable            = "dns_ui_wt_edge"
	wgEdgeTable6           = "dns_ui_wt_edge6"
	wgExitTable            = "dns_ui_wt_exit"
	wgExitTable6           = "dns_ui_wt_exit6"
	wgUnreachableMetric    = "4294967295"
)

func ValidateWGIfaceName(name string) error {
	id, ok := strings.CutPrefix(name, WatTunnelIfacePrefix)
	if !ok || len(name) > 15 || id == "" || id[0] == '0' || strings.Trim(id, "0123456789") != "" {
		return fmt.Errorf("invalid WatTunnel interface %q: expected dnswt followed by a positive tunnel ID (maximum 15 characters)", name)
	}
	return nil
}

func TunnelMarkForSlot(slot int) (uint32, error) {
	if slot < 1 || slot > MaxTunnelSlots {
		return 0, fmt.Errorf("WatTunnel slot must be 1..%d", MaxTunnelSlots)
	}
	return WatTunnelMarkClass | uint32(slot)<<16, nil
}
func RouteTableForSlot(slot int) (int, error) {
	if _, err := TunnelMarkForSlot(slot); err != nil {
		return 0, err
	}
	return 260 + slot, nil
}
func RulePrefForSlot(slot int) (int, error) {
	if _, err := TunnelMarkForSlot(slot); err != nil {
		return 0, err
	}
	return 1100 + slot, nil
}

// AllocateTunnelSubnet reserves subnet zero and never wraps an ID onto a live subnet.
func AllocateTunnelSubnet(tunnelID int64) (cidr, entryIP, exitIP string, err error) {
	if tunnelID < 1 || tunnelID > 16383 {
		return "", "", "", errors.New("WatTunnel tunnel ID must be 1..16383 for automatic addressing")
	}
	base := netip.AddrFrom4([4]byte{10, 214, byte(tunnelID >> 6), byte(tunnelID << 2)})
	return netip.PrefixFrom(base, 30).String(), base.Next().Next().String(), base.Next().String(), nil
}

func wgIPv4(ip netip.Addr) bool {
	return ip.Is4() && ip.IsGlobalUnicast() && ip.As4()[0] != 0 && ip.As4()[0] < 224
}

func wgHost(p netip.Prefix, addr netip.Addr) bool {
	if !wgIPv4(addr) || p.Bits() < 1 || p.Bits() > 31 || !p.Contains(addr) {
		return false
	}
	if p.Bits() == 31 {
		return true
	}
	raw := addr.As4()
	hostMask := ^uint32(0) >> p.Bits()
	host := binary.BigEndian.Uint32(raw[:]) & hostMask
	return host != 0 && host != hostMask
}

func ValidateTunnelSubnet(cidr, entryIP, exitIP string) error {
	p, err := netip.ParsePrefix(cidr)
	entry, e1 := netip.ParseAddr(entryIP)
	exit, e2 := netip.ParseAddr(exitIP)
	if err != nil || p != p.Masked() || e1 != nil || e2 != nil || entry == exit || !wgHost(p, entry) || !wgHost(p, exit) {
		return errors.New("tunnel endpoints must be distinct IPv4 host addresses within the specified subnet")
	}
	return nil
}

// AllocateIPv6TunnelSubnet deterministically allocates a ULA /126 under
// fd14:214:<tunnelID-hex>::/126 with exit=::1 and entry=::2.
func AllocateIPv6TunnelSubnet(tunnelID int64) (cidr, entryIP, exitIP string, err error) {
	if tunnelID < 1 || tunnelID > 16383 {
		return "", "", "", errors.New("WatTunnel tunnel ID must be 1..16383 for automatic IPv6 addressing")
	}
	base := netip.AddrFrom16([16]byte{0xfd, 0x14, 0x02, 0x14, byte(tunnelID >> 8), byte(tunnelID)})
	return netip.PrefixFrom(base, 126).String(), base.Next().Next().String(), base.Next().String(), nil
}

func wgIPv6ULA(ip netip.Addr) bool {
	if !ip.Is6() || ip.Is4In6() || ip.Zone() != "" {
		return false
	}
	raw := ip.As16()
	return raw[0]&0xfe == 0xfc
}

func wgHost6(p netip.Prefix, addr netip.Addr) bool {
	if !p.IsValid() || p.Bits() < 112 || p.Bits() > 126 {
		return false
	}
	if !wgIPv6ULA(p.Addr()) || !wgIPv6ULA(addr) || !p.Contains(addr) {
		return false
	}
	// Exclude the subnet-router anycast (all-zeros host) address.
	return addr != p.Masked().Addr()
}

func ValidateIPv6TunnelSubnet(cidr, entryIP, exitIP string) error {
	p, err := netip.ParsePrefix(cidr)
	entry, e1 := netip.ParseAddr(entryIP)
	exit, e2 := netip.ParseAddr(exitIP)
	if err != nil || p != p.Masked() || e1 != nil || e2 != nil || entry == exit || !wgHost6(p, entry) || !wgHost6(p, exit) {
		return errors.New("IPv6 tunnel endpoints must be distinct ULA host addresses within a canonical /112../126 subnet")
	}
	return nil
}

func validateUplinkIfaceName(name string) error {
	if len(name) == 0 || len(name) > 15 || name == "all" || name == "default" {
		return fmt.Errorf("invalid IPv6 uplink interface %q", name)
	}
	if strings.Contains(name, "..") || strings.HasSuffix(name, ".") {
		return fmt.Errorf("invalid IPv6 uplink interface %q", name)
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if i == 0 && !isAlphaNum {
			return fmt.Errorf("invalid IPv6 uplink interface %q", name)
		}
		if !isAlphaNum && c != '-' && c != '_' && c != '.' {
			return fmt.Errorf("invalid IPv6 uplink interface %q", name)
		}
	}
	return nil
}

func parseIPv6DefaultIfaces(out string) ([]string, error) {
	var ifaces []string
	seen := make(map[string]bool)
	for line := range strings.SplitSeq(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		for i := 0; i < len(fields); i++ {
			if fields[i] != "dev" {
				continue
			}
			if i+1 >= len(fields) {
				return nil, errors.New("malformed ip -6 route output: missing device name")
			}
			iface := fields[i+1]
			if err := validateUplinkIfaceName(iface); err != nil {
				return nil, err
			}
			if !seen[iface] {
				seen[iface] = true
				ifaces = append(ifaces, iface)
			}
			break
		}
	}
	return ifaces, nil
}

// EnsureIPv6ForwardingSafe enables IPv6 forwarding ONLY after configuring
// accept_ra=2 on the detected default IPv6 uplink (and conf.default) so VPS
// hosts using SLAAC/RA (e.g. Hetzner/Gcore) never lose their default route.
func EnsureIPv6ForwardingSafe(ctx context.Context, runner CmdRunner) error {
	if runner == nil {
		runner = OSCmdRunner{}
	}
	out, err := runner.Run(ctx, "ip", "-6", "route", "show", "default")
	if err != nil {
		return fmt.Errorf("detect IPv6 default uplink: %w: %s", err, strings.TrimSpace(string(out)))
	}
	ifaces, err := parseIPv6DefaultIfaces(string(out))
	if err != nil {
		return err
	}
	var uplinks []string
	for _, iface := range ifaces {
		if strings.HasPrefix(iface, WatTunnelIfacePrefix) || iface == "lo" {
			continue
		}
		uplinks = append(uplinks, iface)
	}
	if len(uplinks) == 0 {
		return errors.New("cannot safely enable IPv6 forwarding: no default IPv6 uplink interface detected for accept_ra=2 guard")
	}
	for _, iface := range uplinks {
		// In procps sysctl, '/' within a dot-separated key maps to '.' in /proc/sys.
		key := fmt.Sprintf("net.ipv6.conf.%s.accept_ra=2", strings.ReplaceAll(iface, ".", "/"))
		if out, err := runner.Run(ctx, "sysctl", "-w", key); err != nil {
			return fmt.Errorf("set %s: %w: %s", key, err, strings.TrimSpace(string(out)))
		}
	}
	if out, err := runner.Run(ctx, "sysctl", "-w", "net.ipv6.conf.default.accept_ra=2"); err != nil {
		return fmt.Errorf("set net.ipv6.conf.default.accept_ra=2: %w: %s", err, strings.TrimSpace(string(out)))
	}
	if out, err := runner.Run(ctx, "sysctl", "-w", "net.ipv6.conf.all.forwarding=1"); err != nil {
		return fmt.Errorf("set net.ipv6.conf.all.forwarding=1: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

type RoutingManager struct {
	runner        CmdRunner
	mu            sync.Mutex
	edgeV6Slots   map[int]string
	exitV6Subnets map[string]string
}

func NewRoutingManager(runner CmdRunner) *RoutingManager {
	if runner == nil {
		runner = OSCmdRunner{}
	}
	return &RoutingManager{
		runner:        runner,
		edgeV6Slots:   make(map[int]string),
		exitV6Subnets: make(map[string]string),
	}
}

func wgMissing(out []byte, err error, phrases ...string) bool {
	msg := strings.ToLower(string(out) + " " + err.Error())
	for _, phrase := range phrases {
		if strings.Contains(msg, phrase) {
			return true
		}
	}
	return false
}

func (m *RoutingManager) command(ctx context.Context, name string, args ...string) error {
	out, err := m.runner.Run(ctx, name, args...)
	if err != nil {
		return fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

type wgPolicy struct {
	iface, mark, table, pref string
}

func edgePolicy(slot int, iface string) (wgPolicy, error) {
	if err := ValidateWGIfaceName(iface); err != nil {
		return wgPolicy{}, err
	}
	mark, err := TunnelMarkForSlot(slot)
	if err != nil {
		return wgPolicy{}, err
	}
	table, _ := RouteTableForSlot(slot)
	pref, _ := RulePrefForSlot(slot)
	return wgPolicy{iface, fmt.Sprintf("0x%08x/0x%08x", mark, WatTunnelMarkSlotMask), strconv.Itoa(table), strconv.Itoa(pref)}, nil
}

func (p wgPolicy) rule(op string) []string {
	return []string{"rule", op, "fwmark", p.mark, "lookup", p.table, "pref", p.pref}
}
func (p wgPolicy) route(op string, unreachable bool) []string {
	args := []string{"route", op}
	if unreachable {
		args = append(args, "unreachable", "default", "metric", wgUnreachableMetric)
	} else {
		args = append(args, "default", "dev", p.iface)
	}
	return append(args, "table", p.table, "proto", "147")
}
func (p wgPolicy) rule6(op string) []string {
	return []string{"-6", "rule", op, "fwmark", p.mark, "lookup", p.table, "pref", p.pref}
}
func (p wgPolicy) route6(op string, unreachable bool) []string {
	args := []string{"-6", "route", op}
	if unreachable {
		args = append(args, "unreachable", "default", "metric", wgUnreachableMetric)
	} else {
		args = append(args, "default", "dev", p.iface)
	}
	return append(args, "table", p.table, "proto", "147")
}

func hasTokenPair(fields []string, key, val string) bool {
	for i := 0; i+1 < len(fields); i++ {
		if fields[i] == key && fields[i+1] == val {
			return true
		}
	}
	return false
}

// iproute2 prints hex numbers without leading zeroes. A rule with other
// selectors is not ours, even if its priority matches.
func (p wgPolicy) ruleCount(rules string) (int, error) {
	n := 0
	for line := range strings.SplitSeq(rules, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 || f[0] != p.pref+":" {
			if i := slices.Index(f, "lookup"); i >= 0 && i+1 < len(f) && f[i+1] == p.table {
				return 0, fmt.Errorf("foreign policy rule references WatTunnel table %s", p.table)
			}
			continue
		}
		if len(f) != 7 || f[1] != "from" || f[2] != "all" || f[3] != "fwmark" ||
			f[5] != "lookup" || f[6] != p.table || (f[4] != p.mark && f[4] != strings.Replace(p.mark, "0x0", "0x", 1)) {
			return 0, fmt.Errorf("foreign policy rule at priority %s", p.pref)
		}
		n++
	}
	return n, nil
}

type RoutingVerification struct {
	OK          bool `json:"ok"`
	RulePresent bool `json:"rule_present"`
	TunnelRoute bool `json:"tunnel_route"`
	LinkDown    bool `json:"link_down"`
	KillSwitch  bool `json:"kill_switch"`
}

func (m *RoutingManager) inspectPolicy(ctx context.Context, p wgPolicy) (*RoutingVerification, int, error) {
	rules, err := m.runner.Run(ctx, "ip", "rule", "list")
	if err != nil {
		return nil, 0, fmt.Errorf("list policy rules: %w", err)
	}
	count, err := p.ruleCount(string(rules))
	if err != nil {
		return nil, 0, err
	}
	result := &RoutingVerification{RulePresent: count > 0}
	out, err := m.runner.Run(ctx, "ip", "route", "show", "table", p.table)
	if err != nil {
		if wgMissing(out, err, "fib table does not exist") {
			return result, count, nil
		}
		return nil, 0, fmt.Errorf("inspect routing table %s: %w", p.table, err)
	}
	for line := range strings.SplitSeq(string(out), "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		switch {
		case len(f) >= 5 && f[0] == "default" && f[1] == "dev" && f[2] == p.iface && f[3] == "proto" && f[4] == "147" && !slices.Contains(f, "metric") && !slices.Contains(f, "via"):
			result.TunnelRoute = true
			result.LinkDown = slices.Contains(f, "linkdown")
		case len(f) >= 6 && f[0] == "unreachable" && f[1] == "default" && f[2] == "proto" && f[3] == "147" && f[4] == "metric" && f[5] == wgUnreachableMetric:
			result.KillSwitch = true
		default:
			return nil, 0, fmt.Errorf("foreign or conflicting route in WatTunnel table %s", p.table)
		}
	}
	result.OK = result.RulePresent && result.TunnelRoute && !result.LinkDown && result.KillSwitch
	return result, count, nil
}

func (m *RoutingManager) VerifyEdgeRouting(ctx context.Context, slot int, iface string) (*RoutingVerification, error) {
	p, err := edgePolicy(slot, iface)
	if err != nil {
		return nil, err
	}
	res, _, err := m.inspectPolicy(ctx, p)
	return res, err
}

func (m *RoutingManager) ApplyEdgeRouting(ctx context.Context, slot int, iface, exitWGIP string) error {
	p, err := edgePolicy(slot, iface)
	if err != nil {
		return err
	}
	if addr, err := netip.ParseAddr(exitWGIP); err != nil || !wgIPv4(addr) {
		return errors.New("invalid WireGuard exit IPv4 address")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	_, count, err := m.inspectPolicy(ctx, p)
	if err != nil {
		return err
	}
	// Keep the fallback in place throughout updates, including failures.
	if err = m.command(ctx, "ip", p.route("replace", true)...); err != nil {
		return err
	}
	if count == 0 {
		if err = m.command(ctx, "ip", p.rule("add")...); err != nil {
			return err
		}
	}
	for ; count > 1; count-- {
		if err = m.command(ctx, "ip", p.rule("del")...); err != nil {
			return err
		}
	}
	if err = m.applyNFT(ctx, wgEdgeTable, wgEdgeRules); err != nil {
		return err
	}
	link, err := inspectWG(ctx, m.runner, iface)
	if err != nil {
		return err
	}
	if link == nil || !link.Up {
		return fmt.Errorf("WireGuard interface %s is not up", iface)
	}
	return m.command(ctx, "ip", p.route("replace", false)...)
}

// RemoveEdgeRouting is for intentional decommissioning, after callers stop
// marking flows. Link failure alone must never trigger this cleanup.
func (m *RoutingManager) RemoveEdgeRouting(ctx context.Context, slot int, iface string) error {
	p, err := edgePolicy(slot, iface)
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	res, count, err := m.inspectPolicy(ctx, p)
	if err != nil {
		return err
	}
	for ; count > 0; count-- {
		if err = m.command(ctx, "ip", p.rule("del")...); err != nil {
			return err
		}
	}
	if res.TunnelRoute {
		if err = m.command(ctx, "ip", p.route("del", false)...); err != nil {
			return err
		}
	}
	if res.KillSwitch {
		if err = m.command(ctx, "ip", p.route("del", true)...); err != nil {
			return err
		}
	}
	// MSS and masquerading are shared across all slots.
	rules, err := m.runner.Run(ctx, "ip", "rule", "list")
	if err != nil {
		return err
	}
	for i := 1; i <= MaxTunnelSlots; i++ {
		other, _ := edgePolicy(i, iface)
		if n, err := other.ruleCount(string(rules)); n > 0 || err != nil {
			return nil
		}
	}
	return m.applyNFT(ctx, wgEdgeTable, "")
}

const wgMSSRules = `
 chain mss {
  type filter hook forward priority -150; policy accept;
  iifname "dnswt*" tcp flags syn tcp option maxseg size set rt mtu
  oifname "dnswt*" tcp flags syn tcp option maxseg size set rt mtu
 }
`

// Guard both local and forwarded marked packets, including IPv6 for which
// no tunnel policy route is installed. Outer UDP sockets remain unmarked.
const wgEdgeRules = wgMSSRules + `
 chain guard_forward {
  type filter hook forward priority 0; policy accept;
  meta mark & 0xfff00000 == 0x0d600000 oifname != "dnswt*" drop
 }
 chain guard_output {
  type filter hook output priority 0; policy accept;
  meta mark & 0xfff00000 == 0x0d600000 oifname != "dnswt*" drop
 }
 chain postrouting {
  type nat hook postrouting priority srcnat; policy accept;
  oifname "dnswt*" masquerade
 }
`

func (m *RoutingManager) applyNFT(ctx context.Context, table, body string) error {
	return m.applyNFTFamily(ctx, "inet", table, body)
}

func (m *RoutingManager) applyNFT6(ctx context.Context, table, body string) error {
	return m.applyNFTFamily(ctx, "ip6", table, body)
}

func (m *RoutingManager) applyNFTFamily(ctx context.Context, family, table, body string) error {
	// Create-if-absent, delete and (unless removing) rebuild in one transaction.
	script := fmt.Sprintf("table %s %s\ndelete table %s %s\n", family, table, family, table)
	if body != "" {
		script += fmt.Sprintf("table %s %s {\n%s}\n", family, table, body)
	}
	out, err := m.runner.RunStdin(ctx, script, "nft", "-f", "-")
	if err != nil {
		return fmt.Errorf("apply nft %s table %s: %w: %s", family, table, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (m *RoutingManager) inspectPolicyV6(ctx context.Context, p wgPolicy) (*RoutingVerification, int, error) {
	rules, err := m.runner.Run(ctx, "ip", "-6", "rule", "list")
	if err != nil {
		return nil, 0, fmt.Errorf("list IPv6 policy rules: %w", err)
	}
	count, err := p.ruleCount(string(rules))
	if err != nil {
		return nil, 0, err
	}
	result := &RoutingVerification{RulePresent: count > 0}
	out, err := m.runner.Run(ctx, "ip", "-6", "route", "show", "table", p.table)
	if err != nil {
		if wgMissing(out, err, "fib table does not exist", "no such file or directory") {
			return result, count, nil
		}
		return nil, 0, fmt.Errorf("inspect IPv6 routing table %s: %w", p.table, err)
	}
	for line := range strings.SplitSeq(string(out), "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		switch {
		case len(f) >= 5 && f[0] == "default" && f[1] == "dev" && f[2] == p.iface && f[3] == "proto" && f[4] == "147" && !slices.Contains(f, "via") && !hasTokenPair(f, "metric", wgUnreachableMetric):
			result.TunnelRoute = true
			result.LinkDown = slices.Contains(f, "linkdown")
		case len(f) >= 6 && f[0] == "unreachable" && f[1] == "default" && !slices.Contains(f, "via") && (!slices.Contains(f, "dev") || hasTokenPair(f, "dev", "lo")) && hasTokenPair(f, "proto", "147") && hasTokenPair(f, "metric", wgUnreachableMetric):
			result.KillSwitch = true
		default:
			return nil, 0, fmt.Errorf("foreign or conflicting IPv6 route in WatTunnel table %s", p.table)
		}
	}
	result.OK = result.RulePresent && result.TunnelRoute && !result.LinkDown && result.KillSwitch
	return result, count, nil
}

func matchesEdgeV6SlotDropRule(line string, mark uint32, iface string) bool {
	if idx := strings.IndexByte(line, '#'); idx >= 0 {
		line = line[:idx]
	}
	if strings.Contains(line, ";") {
		return false
	}
	fields := strings.Fields(line)
	wantMarkPad := fmt.Sprintf("0x%08x", mark)
	wantMarkShort := fmt.Sprintf("0x%x", mark)
	wantMask := fmt.Sprintf("0x%08x", WatTunnelMarkSlotMask)
	wantIface := fmt.Sprintf("%q", iface)

	var hasMark, hasOif, hasDrop bool
	for i := 0; i < len(fields); {
		switch {
		case !hasMark && i+5 < len(fields) &&
			fields[i] == "meta" && fields[i+1] == "mark" && fields[i+2] == "&" &&
			strings.EqualFold(fields[i+3], wantMask) && fields[i+4] == "==" &&
			(strings.EqualFold(fields[i+5], wantMarkPad) || strings.EqualFold(fields[i+5], wantMarkShort)):
			hasMark = true
			i += 6
		case !hasOif && i+2 < len(fields) &&
			fields[i] == "oifname" && fields[i+1] == "!=" && fields[i+2] == wantIface:
			hasOif = true
			i += 3
		case i+4 < len(fields) && fields[i] == "counter" && fields[i+1] == "packets" && fields[i+3] == "bytes":
			i += 5
		case i == len(fields)-1 && fields[i] == "drop":
			hasDrop = true
			i++
		default:
			return false
		}
	}
	return hasMark && hasOif && hasDrop
}

func hasEdgeV6KillSwitchRules(nftOutput string, slot int, iface string) bool {
	mark, err := TunnelMarkForSlot(slot)
	if err != nil {
		return false
	}
	inTable := false
	currentChain := ""
	braceDepth := 0
	var hasForward, hasOutput bool

	for rawLine := range strings.SplitSeq(nftOutput, "\n") {
		line := rawLine
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = line[:idx]
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		fields := strings.Fields(trimmed)
		if !inTable {
			if braceDepth == 0 && len(fields) >= 3 && fields[0] == "table" && fields[1] == "ip6" && strings.TrimSuffix(fields[2], "{") == wgEdgeTable6 {
				inTable = true
			}
		} else if braceDepth == 1 && currentChain == "" && len(fields) >= 2 && fields[0] == "chain" {
			chainName := strings.TrimSuffix(fields[1], "{")
			if chainName == "guard_forward" || chainName == "guard_output" {
				currentChain = chainName
			}
		} else if braceDepth == 2 && currentChain != "" {
			if matchesEdgeV6SlotDropRule(trimmed, mark, iface) {
				if currentChain == "guard_forward" {
					hasForward = true
				} else if currentChain == "guard_output" {
					hasOutput = true
				}
			}
		}

		braceDepth += strings.Count(trimmed, "{") - strings.Count(trimmed, "}")
		if braceDepth < 0 {
			braceDepth = 0
		}
		if braceDepth < 2 {
			currentChain = ""
		}
		if braceDepth == 0 {
			inTable = false
		}
	}
	return hasForward && hasOutput
}

// RegisterEdgeV6Slot records a persisted dual-stack edge tunnel's (slot, iface)
// mapping in the in-memory IPv6 slot registry so subsequent ApplyEdgeRoutingV6
// or CleanupEdgeRoutingV6 table rebuilds never discard its kill-switch rules.
func (m *RoutingManager) RegisterEdgeV6Slot(slot int, iface string) error {
	if _, err := edgePolicy(slot, iface); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.edgeV6Slots == nil {
		m.edgeV6Slots = make(map[int]string)
	}
	m.edgeV6Slots[slot] = iface
	return nil
}

// RegisterExitV6Subnet records a persisted dual-stack exit tunnel's
// (iface, subnet6) mapping in the in-memory IPv6 exit registry so subsequent
// ApplyExitNATV6 or CleanupExitNATV6 table rebuilds preserve existing exits.
func (m *RoutingManager) RegisterExitV6Subnet(iface, subnet6 string) error {
	if err := ValidateWGIfaceName(iface); err != nil {
		return err
	}
	pfx, err := netip.ParsePrefix(subnet6)
	if err != nil || pfx != pfx.Masked() || !wgIPv6ULA(pfx.Addr()) || pfx.Bits() < 112 || pfx.Bits() > 126 {
		return errors.New("invalid IPv6 ULA tunnel subnet")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.exitV6Subnets == nil {
		m.exitV6Subnets = make(map[string]string)
	}
	m.exitV6Subnets[iface] = pfx.String()
	return nil
}

func (m *RoutingManager) VerifyEdgeRoutingV6(ctx context.Context, slot int, iface string) (*RoutingVerification, error) {
	p, err := edgePolicy(slot, iface)
	if err != nil {
		return nil, err
	}
	res, _, err := m.inspectPolicyV6(ctx, p)
	if err != nil {
		return nil, err
	}
	out, err := m.runner.Run(ctx, "nft", "list", "table", "ip6", wgEdgeTable6)
	if err != nil {
		if wgMissing(out, err, "no such file or directory") {
			res.KillSwitch = false
			res.OK = false
			return res, nil
		}
		return nil, fmt.Errorf("read IPv6 Edge firewall: %w", err)
	}
	nftOK := hasEdgeV6KillSwitchRules(string(out), slot, iface)
	res.KillSwitch = res.KillSwitch && nftOK
	res.OK = res.RulePresent && res.TunnelRoute && !res.LinkDown && res.KillSwitch
	return res, nil
}

func renderEdgeRulesV6(slots map[int]string) string {
	var ordered []int
	for slot := range slots {
		ordered = append(ordered, slot)
	}
	slices.Sort(ordered)
	var guard, nat strings.Builder
	for _, slot := range ordered {
		iface := slots[slot]
		mark, err := TunnelMarkForSlot(slot)
		if err != nil {
			continue
		}
		fmt.Fprintf(&guard, "  meta mark & 0x%08x == 0x%08x oifname != %q drop\n", WatTunnelMarkSlotMask, mark, iface)
		fmt.Fprintf(&nat, "  oifname %q masquerade\n", iface)
	}
	return wgMSSRules +
		" chain guard_forward {\n  type filter hook forward priority 0; policy accept;\n" +
		guard.String() +
		"  meta mark & 0xfff00000 == 0x0d600000 oifname != \"dnswt*\" drop\n }\n" +
		" chain guard_output {\n  type filter hook output priority 0; policy accept;\n" +
		guard.String() +
		"  meta mark & 0xfff00000 == 0x0d600000 oifname != \"dnswt*\" drop\n }\n" +
		" chain postrouting {\n  type nat hook postrouting priority srcnat; policy accept;\n" +
		nat.String() +
		" }\n"
}

func (m *RoutingManager) ApplyEdgeRoutingV6(ctx context.Context, slot int, iface, peerIP6 string) error {
	p, err := edgePolicy(slot, iface)
	if err != nil {
		return err
	}
	if addr, err := netip.ParseAddr(peerIP6); err != nil || !wgIPv6ULA(addr) {
		return errors.New("invalid WireGuard exit IPv6 ULA address")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.edgeV6Slots == nil {
		m.edgeV6Slots = make(map[int]string)
	}
	_, count, err := m.inspectPolicyV6(ctx, p)
	if err != nil {
		return err
	}
	// Keep the fail-closed unreachable fallback in place throughout updates.
	if err = m.command(ctx, "ip", p.route6("replace", true)...); err != nil {
		return err
	}
	if count == 0 {
		if err = m.command(ctx, "ip", p.rule6("add")...); err != nil {
			return err
		}
	}
	for ; count > 1; count-- {
		if err = m.command(ctx, "ip", p.rule6("del")...); err != nil {
			return err
		}
	}
	prev, hadPrev := m.edgeV6Slots[slot]
	m.edgeV6Slots[slot] = iface
	if err = m.applyNFT6(ctx, wgEdgeTable6, renderEdgeRulesV6(m.edgeV6Slots)); err != nil {
		if hadPrev {
			m.edgeV6Slots[slot] = prev
		} else {
			delete(m.edgeV6Slots, slot)
		}
		return err
	}
	link, err := inspectWG(ctx, m.runner, iface)
	if err != nil {
		return err
	}
	if link == nil || !link.Up {
		return fmt.Errorf("WireGuard interface %s is not up", iface)
	}
	return m.command(ctx, "ip", p.route6("replace", false)...)
}

// CleanupEdgeRoutingV6 removes IPv6 policy routing and updates or removes
// the dns_ui_wt_edge6 kill-switch table idempotently.
func (m *RoutingManager) CleanupEdgeRoutingV6(ctx context.Context, slot int, iface string) error {
	p, err := edgePolicy(slot, iface)
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	res, count, err := m.inspectPolicyV6(ctx, p)
	if err != nil {
		return err
	}
	for ; count > 0; count-- {
		if err = m.command(ctx, "ip", p.rule6("del")...); err != nil {
			return err
		}
	}
	if res.TunnelRoute {
		if err = m.command(ctx, "ip", p.route6("del", false)...); err != nil {
			return err
		}
	}
	if res.KillSwitch {
		if err = m.command(ctx, "ip", p.route6("del", true)...); err != nil {
			return err
		}
	}
	delete(m.edgeV6Slots, slot)
	if len(m.edgeV6Slots) > 0 {
		return m.applyNFT6(ctx, wgEdgeTable6, renderEdgeRulesV6(m.edgeV6Slots))
	}
	rules, err := m.runner.Run(ctx, "ip", "-6", "rule", "list")
	if err != nil {
		return err
	}
	for i := 1; i <= MaxTunnelSlots; i++ {
		other, _ := edgePolicy(i, iface)
		if n, err := other.ruleCount(string(rules)); n > 0 || err != nil {
			return nil
		}
	}
	return m.applyNFT6(ctx, wgEdgeTable6, "")
}

func renderExitRulesV6(subnets map[string]string) string {
	var ifaces []string
	for iface := range subnets {
		ifaces = append(ifaces, iface)
	}
	slices.Sort(ifaces)
	var fwd, nat strings.Builder
	for _, iface := range ifaces {
		subnet6 := subnets[iface]
		fmt.Fprintf(&fwd, "  iifname %q oifname != \"dnswt*\" ip6 saddr %s accept\n", iface, subnet6)
		fmt.Fprintf(&nat, "  iifname %q oifname != \"dnswt*\" ip6 saddr %s masquerade\n", iface, subnet6)
	}
	return wgMSSRules +
		" chain forward {\n" +
		"  type filter hook forward priority 0; policy accept;\n" +
		"  iifname \"dnswt*\" oifname \"dnswt*\" drop\n" +
		"  iifname \"dnswt*\" ip6 daddr { ::1, fc00::/7, fe80::/10, ff00::/8 } drop\n" +
		"  iifname != \"dnswt*\" oifname \"dnswt*\" ct state established,related accept\n" +
		"  iifname != \"dnswt*\" oifname \"dnswt*\" drop\n" +
		fwd.String() +
		" }\n" +
		" chain postrouting {\n" +
		"  type nat hook postrouting priority srcnat; policy accept;\n" +
		nat.String() +
		" }\n"
}

// ApplyExitNATV6 safely enables IPv6 forwarding (preserving SLAAC/RA via accept_ra=2
// first) and installs ip6 nftables forward/masquerade rules in dns_ui_wt_exit6.
func (m *RoutingManager) ApplyExitNATV6(ctx context.Context, iface, subnet6 string) error {
	if err := ValidateWGIfaceName(iface); err != nil {
		return err
	}
	pfx, err := netip.ParsePrefix(subnet6)
	if err != nil || pfx != pfx.Masked() || !wgIPv6ULA(pfx.Addr()) || pfx.Bits() < 112 || pfx.Bits() > 126 {
		return errors.New("invalid IPv6 ULA tunnel subnet")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.exitV6Subnets == nil {
		m.exitV6Subnets = make(map[string]string)
	}
	if err := EnsureIPv6ForwardingSafe(ctx, m.runner); err != nil {
		return err
	}
	prev, hadPrev := m.exitV6Subnets[iface]
	m.exitV6Subnets[iface] = pfx.String()
	if err := m.applyNFT6(ctx, wgExitTable6, renderExitRulesV6(m.exitV6Subnets)); err != nil {
		if hadPrev {
			m.exitV6Subnets[iface] = prev
		} else {
			delete(m.exitV6Subnets, iface)
		}
		return err
	}
	return nil
}

// CleanupExitNATV6 idempotently removes iface from dns_ui_wt_exit6 (or deletes
// the table when no IPv6 exits remain). Host-wide forwarding is left untouched.
func (m *RoutingManager) CleanupExitNATV6(ctx context.Context, iface string) error {
	if err := ValidateWGIfaceName(iface); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.exitV6Subnets, iface)
	if len(m.exitV6Subnets) > 0 {
		return m.applyNFT6(ctx, wgExitTable6, renderExitRulesV6(m.exitV6Subnets))
	}
	return m.applyNFT6(ctx, wgExitTable6, "")
}

func (m *RoutingManager) VerifyExitNATV6(ctx context.Context, iface string) (bool, error) {
	if err := ValidateWGIfaceName(iface); err != nil {
		return false, err
	}
	m.mu.Lock()
	_, tracked := m.exitV6Subnets[iface]
	m.mu.Unlock()
	if !tracked {
		return false, nil
	}
	out, err := m.runner.Run(ctx, "sysctl", "-n", "net.ipv6.conf.all.forwarding")
	if err != nil {
		return false, fmt.Errorf("read IPv6 forwarding: %w", err)
	}
	if strings.TrimSpace(string(out)) != "1" {
		return false, nil
	}
	out, err = m.runner.Run(ctx, "nft", "list", "table", "ip6", wgExitTable6)
	if err != nil {
		if wgMissing(out, err, "no such file or directory") {
			return false, nil
		}
		return false, fmt.Errorf("read IPv6 Exit firewall: %w", err)
	}
	body := string(out)
	return strings.Contains(body, "table ip6 "+wgExitTable6) && strings.Contains(body, fmt.Sprintf("%q", iface)), nil
}

const wgExitRules = wgMSSRules + `
 chain forward {
  type filter hook forward priority 0; policy accept;
  iifname "dnswt*" oifname "dnswt*" drop
  iifname "dnswt*" ip daddr { 127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 100.64.0.0/10, 0.0.0.0/8, 224.0.0.0/4, 240.0.0.0/4 } drop
  iifname "dnswt*" ip6 daddr { ::1, fc00::/7, fe80::/10, ff00::/8 } drop
  iifname != "dnswt*" oifname "dnswt*" ct state established,related accept
  iifname != "dnswt*" oifname "dnswt*" ct state new drop
  iifname != "dnswt*" oifname "dnswt*" drop
  iifname "dnswt*" oifname != "dnswt*" accept
 }
 chain postrouting {
  type nat hook postrouting priority srcnat; policy accept;
  iifname "dnswt*" oifname != "dnswt*" masquerade
 }
 chain input {
  type filter hook input priority 0; policy accept;
  iifname "dnswt*" ct state established,related accept
`

func (m *WGManager) installExitFilter(ctx context.Context, specs map[string]WGSpec) error {
	var ping []string
	for _, s := range specs {
		if s.Role != "exit" {
			continue
		}
		// Only validated /32s (and /128s for dual-stack) from the matching link can ping this host.
		for _, p := range s.Peers {
			for _, cidr := range p.AllowedIPs {
				pfx, err := netip.ParsePrefix(cidr)
				if err != nil {
					continue
				}
				if pfx.Addr().Is4() {
					ping = append(ping, fmt.Sprintf("  iifname %q ip saddr %s icmp type echo-request accept\n", s.Interface, pfx.String()))
				} else if pfx.Addr().Is6() {
					ping = append(ping, fmt.Sprintf("  iifname %q ip6 saddr %s icmpv6 type echo-request accept\n", s.Interface, pfx.String()))
				}
			}
		}
	}
	slices.Sort(ping)
	return m.applyNFT(ctx, wgExitTable, wgExitRules+strings.Join(ping, "")+"  iifname \"dnswt*\" drop\n }\n")
}

// ApplyExitNetworking installs isolation before enabling IPv4 forwarding.
// IPv6 forwarding is deliberately untouched (would require WAN accept_ra=2 first).
func (m *WGManager) ApplyExitNetworking(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	state, err := m.loadState()
	if err != nil {
		return err
	}
	if err = m.installExitFilter(ctx, state); err != nil {
		return err
	}
	out, err := m.runner.Run(ctx, "sysctl", "-n", "net.ipv4.ip_forward")
	if err == nil && strings.TrimSpace(string(out)) == "1" {
		return nil
	}
	return m.command(ctx, "sysctl", "-w", "net.ipv4.ip_forward=1")
}

// RemoveExitNetworking leaves host-wide forwarding alone. It may also be
// required by Docker, DNS-UI Layer 4, or another routing service.
func (m *WGManager) RemoveExitNetworking(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	state, err := m.loadState()
	if err != nil {
		return err
	}
	for _, s := range state {
		if s.Role == "exit" {
			return errors.New("remove all WireGuard exits before removing their firewall")
		}
	}
	return m.applyNFT(ctx, wgExitTable, "")
}

type ExitNetVerification struct {
	OK         bool            `json:"ok"`
	IPForward  bool            `json:"ip_forward"`
	NFTTable   bool            `json:"nft_table"`
	Interfaces map[string]bool `json:"interfaces"`
}

func (m *RoutingManager) VerifyExitNetworking(ctx context.Context, ifaces []string) (*ExitNetVerification, error) {
	res := &ExitNetVerification{Interfaces: make(map[string]bool)}
	for _, iface := range ifaces {
		if err := ValidateWGIfaceName(iface); err != nil {
			return nil, err
		}
	}
	out, err := m.runner.Run(ctx, "sysctl", "-n", "net.ipv4.ip_forward")
	if err != nil {
		return nil, fmt.Errorf("read IPv4 forwarding: %w", err)
	}
	res.IPForward = strings.TrimSpace(string(out)) == "1"
	out, err = m.runner.Run(ctx, "nft", "list", "table", "inet", wgExitTable)
	if err != nil && !wgMissing(out, err, "no such file or directory") {
		return nil, fmt.Errorf("read Exit firewall: %w", err)
	}
	res.NFTTable = err == nil && strings.Contains(string(out), "table inet "+wgExitTable)
	res.OK = res.IPForward && res.NFTTable
	for _, iface := range ifaces {
		link, err := inspectWG(ctx, m.runner, iface)
		if err != nil {
			return nil, err
		}
		res.Interfaces[iface] = link != nil && link.Up
		res.OK = res.OK && res.Interfaces[iface]
	}
	return res, nil
}
