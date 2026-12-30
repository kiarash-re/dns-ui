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
	wgExitTable            = "dns_ui_wt_exit"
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

type RoutingManager struct {
	runner CmdRunner
	mu     sync.Mutex
}

func NewRoutingManager(runner CmdRunner) *RoutingManager {
	if runner == nil {
		runner = OSCmdRunner{}
	}
	return &RoutingManager{runner: runner}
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
	// Create-if-absent, delete and (unless removing) rebuild in one transaction.
	script := "table inet " + table + "\ndelete table inet " + table + "\n"
	if body != "" {
		script += "table inet " + table + " {\n" + body + "}\n"
	}
	out, err := m.runner.RunStdin(ctx, script, "nft", "-f", "-")
	if err != nil {
		return fmt.Errorf("apply nft table %s: %w: %s", table, err, strings.TrimSpace(string(out)))
	}
	return nil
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
		// Only validated /32s from the matching link can ping this host.
		for _, p := range s.Peers {
			ping = append(ping, fmt.Sprintf("  iifname %q ip saddr %s icmp type echo-request accept\n", s.Interface, p.AllowedIPs[0]))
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
