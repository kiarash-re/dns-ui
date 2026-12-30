package wattunnel

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
)

func TestWatTunnelAllocation(t *testing.T) {
	for _, slot := range []int{-1, 0, 16, 65536} {
		_, a := TunnelMarkForSlot(slot)
		_, b := RouteTableForSlot(slot)
		_, c := RulePrefForSlot(slot)
		if a == nil || b == nil || c == nil {
			t.Errorf("accepted slot %d", slot)
		}
	}
	for slot := 1; slot <= 15; slot++ {
		mark, a := TunnelMarkForSlot(slot)
		table, b := RouteTableForSlot(slot)
		pref, c := RulePrefForSlot(slot)
		if a != nil || b != nil || c != nil || mark != 0x0d600000+uint32(slot)<<16 || table != 260+slot || pref != 1100+slot {
			t.Fatalf("slot %d: %#x %d %d", slot, mark, table, pref)
		}
		if mark&0xfffe0000 == 0x0d5e0000 || mark&WatTunnelMarkClassMask != WatTunnelMarkClass || (mark|0xabcd)&WatTunnelMarkSlotMask != mark || table == 250 || table == 254 || pref == 1000 {
			t.Fatal("overlap with Direct, Xray, main or group ID")
		}
	}
}

func TestWatTunnelSubnets(t *testing.T) {
	seen := map[string]bool{}
	for id := int64(1); id <= 16383; id++ {
		subnet, entry, exit, err := AllocateTunnelSubnet(id)
		if err != nil || !strings.HasPrefix(subnet, "10.214.") || !strings.HasSuffix(subnet, "/30") || seen[subnet] || ValidateTunnelSubnet(subnet, entry, exit) != nil {
			t.Fatalf("ID %d: %s %s %s %v", id, subnet, entry, exit, err)
		}
		seen[subnet] = true
	}
	if p, entry, exit, _ := AllocateTunnelSubnet(16383); p != "10.214.255.252/30" || entry != "10.214.255.254" || exit != "10.214.255.253" {
		t.Fatalf("last subnet %s %s %s", p, entry, exit)
	}
	for _, id := range []int64{-1, 0, 16384, 1 << 40} {
		if _, _, _, err := AllocateTunnelSubnet(id); err == nil {
			t.Fatalf("accepted ID %d", id)
		}
	}
	for _, pair := range [][3]string{
		{"127.0.0.0/30", "127.0.0.1", "127.0.0.2"}, {"224.0.0.0/30", "224.0.0.1", "224.0.0.2"},
		{"0.0.0.0/31", "0.0.0.0", "0.0.0.1"}, {"::/64", "::1", "::2"}, {"10.0.0.0/30", "10.0.0.2", "10.0.0.2"},
		{"10.0.0.0/30", "10.0.0.1", "10.0.0.3"}, {"10.0.0.0/30", "10.0.0.0", "10.0.0.1"},
		{"10.0.0.0/30", "10.0.0.1", "10.0.0.5"}, {"garbage", "10.0.0.1", "10.0.0.2"},
	} {
		if ValidateTunnelSubnet(pair[0], pair[1], pair[2]) == nil {
			t.Errorf("accepted %v", pair)
		}
	}
}

const (
	wgRule1     = "1101: from all fwmark 0xd610000/0xffff0000 lookup 261\n"
	wgRoute1    = "default dev dnswt1 proto 147 scope link\n"
	wgFallback  = "unreachable default proto 147 metric 4294967295\n"
	wgShowTable = "ip route show table 261"
	wgRuleList  = "ip rule list"
	wgRuleAdd   = "ip rule add fwmark 0x0d610000/0xffff0000 lookup 261 pref 1101"
	wgGuardAdd  = "ip route replace unreachable default metric 4294967295 table 261 proto 147"
	wgRouteAdd  = "ip route replace default dev dnswt1 table 261 proto 147"
)

func checkWGScript(t *testing.T, script, table string, fragments ...string) {
	t.Helper()
	prefix := fmt.Sprintf("table inet %s\ndelete table inet %s\ntable inet %s {", table, table, table)
	if !strings.HasPrefix(script, prefix) || strings.Count(script, "table ") != 3 || strings.Contains(script, "flush") || strings.Contains(script, "dns-ui") {
		t.Fatalf("unsafe nft batch: %s", script)
	}
	for _, s := range append(fragments, "type filter hook forward priority -150;", `iifname "dnswt*" tcp flags syn tcp option maxseg size set rt mtu`, `oifname "dnswt*" tcp flags syn tcp option maxseg size set rt mtu`) {
		if !strings.Contains(script, s) {
			t.Fatalf("missing %q in %s", s, script)
		}
	}
}

func TestWGEdgeRouting(t *testing.T) {
	ctx := t.Context()
	r := newWGTestRunner()
	m := NewRoutingManager(r)
	r.failures[wgShowTable] = errors.New("Error: ipv4: FIB table does not exist.")
	if err := m.ApplyEdgeRouting(ctx, 1, "dnswt1", "10.214.0.5"); err != nil {
		t.Fatal(err)
	}
	r.ordered(t, wgGuardAdd, wgRuleAdd, "nft -f -", wgRouteAdd)
	checkWGScript(t, r.inputs["nft -f -"], "dns_ui_wt_edge", `oifname "dnswt*" masquerade`, `meta mark & 0xfff00000 == 0x0d600000 oifname != "dnswt*" drop`)
	delete(r.failures, wgShowTable)
	r.output[wgRuleList] = "1000: from all fwmark 0xd5f0000/0xffff0000 lookup 250\n" + wgRule1
	r.output[wgShowTable] = wgRoute1 + wgFallback
	r.commands = nil
	if err := m.ApplyEdgeRouting(ctx, 1, "dnswt1", "10.214.0.5"); err != nil {
		t.Fatal(err)
	}
	for _, cmd := range r.commands {
		if strings.HasPrefix(cmd, "ip rule ") && cmd != wgRuleList {
			t.Fatalf("churned rule: %s", cmd)
		}
	}
	v, err := m.VerifyEdgeRouting(ctx, 1, "dnswt1")
	if err != nil || !v.OK || !v.RulePresent || !v.TunnelRoute || !v.KillSwitch {
		t.Fatalf("verification %+v %v", v, err)
	}
	r.output[wgShowTable] = wgFallback
	v, err = m.VerifyEdgeRouting(ctx, 1, "dnswt1")
	if err != nil || v.OK || !v.KillSwitch || v.TunnelRoute {
		t.Fatalf("link loss %+v %v", v, err)
	}
	r.output[wgShowTable] = wgRoute1
	v, err = m.VerifyEdgeRouting(ctx, 1, "dnswt1")
	if err != nil || v.OK || v.KillSwitch {
		t.Fatalf("missing fallback %+v %v", v, err)
	}
	r.output[wgShowTable] = strings.TrimSpace(wgRoute1) + " linkdown\n" + wgFallback
	v, err = m.VerifyEdgeRouting(ctx, 1, "dnswt1")
	if err != nil || v.OK || !v.LinkDown || !v.TunnelRoute || !v.KillSwitch {
		t.Fatalf("linkdown should be unhealthy but still removable: %+v %v", v, err)
	}
}

func TestWGEdgeRoutingFailures(t *testing.T) {
	ctx := t.Context()
	for _, failure := range []string{wgGuardAdd, wgRuleAdd, "nft -f -", wgLinkCommand, wgRouteAdd} {
		r := newWGTestRunner()
		r.failures[failure] = errors.New("failed")
		if NewRoutingManager(r).ApplyEdgeRouting(ctx, 1, "dnswt1", "10.214.0.5") == nil {
			t.Fatal("ignored failure", failure)
		}
		if r.commands[len(r.commands)-1] != failure {
			t.Fatalf("continued after %s or removed fallback: %v", failure, r.commands)
		}
	}
	for _, foreign := range []struct{ rules, routes string }{
		{"900: from all lookup 261", ""},
		{"1101: from all fwmark 0xd5f0000/0xffff0000 lookup 250", ""},
		{"1101: from all fwmark 0xd610000/0xffff0000 iif eth0 lookup 261", ""},
		{"", "default via 192.0.2.1 dev eth0 proto static"}, {"", "default dev dnswt10 proto 147"},
		{"", "unreachable default proto 99 metric 4294967295"},
	} {
		r := newWGTestRunner()
		r.output[wgRuleList] = foreign.rules
		r.output[wgShowTable] = foreign.routes
		m := NewRoutingManager(r)
		if m.ApplyEdgeRouting(ctx, 1, "dnswt1", "10.214.0.5") == nil || m.RemoveEdgeRouting(ctx, 1, "dnswt1") == nil {
			t.Fatalf("accepted foreign policy %+v", foreign)
		}
		for _, cmd := range r.commands {
			if cmd != wgRuleList && cmd != wgShowTable {
				t.Fatal("changed foreign routing", cmd)
			}
		}
	}
	r := newWGTestRunner()
	m := NewRoutingManager(r)
	if m.ApplyEdgeRouting(ctx, 0, "dnswt1", "10.214.0.5") == nil || m.ApplyEdgeRouting(ctx, 1, "eth0", "10.214.0.5") == nil || m.ApplyEdgeRouting(ctx, 1, "dnswt1", "127.0.0.1") == nil || len(r.commands) > 0 {
		t.Fatal("validation before routing failed")
	}
}

func TestWGEdgeCleanup(t *testing.T) {
	ctx := t.Context()
	r := newWGTestRunner()
	m := NewRoutingManager(r)
	r.output[wgRuleList] = wgRule1 + "1102: from all fwmark 0xd620000/0xffff0000 lookup 262\n"
	r.output[wgShowTable] = wgRoute1 + wgFallback
	if err := m.RemoveEdgeRouting(ctx, 1, "dnswt1"); err != nil {
		t.Fatal(err)
	}
	r.ordered(t, "ip rule del fwmark 0x0d610000/0xffff0000 lookup 261 pref 1101",
		"ip route del default dev dnswt1 table 261 proto 147", "ip route del unreachable default metric 4294967295 table 261 proto 147")
	for _, cmd := range r.commands {
		if strings.Contains(cmd, "flush") || strings.Contains(cmd, "main") || strings.Contains(cmd, "262") || strings.Contains(cmd, "nft") {
			t.Fatal("overbroad cleanup", cmd)
		}
	}
	r.output[wgRuleList] = ""
	r.output[wgShowTable] = ""
	if err := m.RemoveEdgeRouting(ctx, 1, "dnswt1"); err != nil {
		t.Fatal(err)
	}
	if r.inputs["nft -f -"] != "table inet dns_ui_wt_edge\ndelete table inet dns_ui_wt_edge\n" {
		t.Fatal("last slot cleanup failed")
	}
}

func TestWGExitIsolation(t *testing.T) {
	ctx := t.Context()
	r := newWGTestRunner()
	m := NewWGManager(t.TempDir(), r)
	s := wgTestExit(t)
	if err := m.ApplyWG(ctx, s); err != nil {
		t.Fatal(err)
	}
	r.ordered(t, "nft -f -", "wg set dnswt1 peer "+s.Peers[0].PublicKey+" allowed-ips 10.214.0.2/32 persistent-keepalive 0", "ip link set dev dnswt1 up")
	r.commands = nil
	if err := m.ApplyExitNetworking(ctx); err != nil {
		t.Fatal(err)
	}
	r.ordered(t, "nft -f -", "sysctl -w net.ipv4.ip_forward=1")
	script := r.inputs["nft -f -"]
	checkWGScript(t, script, "dns_ui_wt_exit",
		`iifname "dnswt*" oifname "dnswt*" drop`,
		"127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "100.64.0.0/10", "0.0.0.0/8", "224.0.0.0/4", "240.0.0.0/4",
		"ip6 daddr { ::1, fc00::/7, fe80::/10, ff00::/8 } drop",
		`iifname != "dnswt*" oifname "dnswt*" ct state established,related accept`,
		`iifname != "dnswt*" oifname "dnswt*" ct state new drop`,
		`iifname "dnswt*" oifname != "dnswt*" accept`,
		`iifname "dnswt*" oifname != "dnswt*" masquerade`,
		`iifname "dnswt*" ct state established,related accept`,
		`iifname "dnswt1" ip saddr 10.214.0.2/32 icmp type echo-request accept`,
		`iifname "dnswt1" ip saddr 10.214.0.3/32 icmp type echo-request accept`,
		`iifname "dnswt*" drop`)
	if strings.Index(script, "169.254.") > strings.Index(script, `oifname != "dnswt*" accept`) || strings.Count(script, "echo-request") != 2 {
		t.Fatal("incorrect egress ordering or authorization")
	}
	if m.RemoveExitNetworking(ctx) == nil {
		t.Fatal("removed active exit protection")
	}
	r.output["sysctl -n net.ipv4.ip_forward"] = "1\n"
	r.output["nft list table inet dns_ui_wt_exit"] = "table inet dns_ui_wt_exit { ... }"
	v, err := m.VerifyExitNetworking(ctx, []string{"dnswt1"})
	if err != nil || !v.OK || !v.Interfaces["dnswt1"] {
		t.Fatalf("verification %+v %v", v, err)
	}
	r.output[wgLinkCommand] = strings.Replace(wgTestLink, ",UP,", ",", 1)
	if v, err = m.VerifyExitNetworking(ctx, []string{"dnswt1"}); err != nil || v.OK {
		t.Fatal("down link reported healthy")
	}
	if err = m.RemoveWG(ctx, "dnswt1"); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(r.inputs["nft -f -"], "echo-request") {
		t.Fatal("removed exit retained a ping exception")
	}
	if err = m.RemoveExitNetworking(ctx); err != nil {
		t.Fatal(err)
	}
	if r.inputs["nft -f -"] != "table inet dns_ui_wt_exit\ndelete table inet dns_ui_wt_exit\n" || slices.Contains(r.commands, "sysctl -w net.ipv4.ip_forward=0") {
		t.Fatal("unsafe exit cleanup")
	}
}

func TestWGExitNFTFailure(t *testing.T) {
	r := newWGTestRunner()
	r.failures["nft -f -"] = errors.New("nft unavailable")
	m := NewWGManager(t.TempDir(), r)
	if m.ApplyExitNetworking(t.Context()) == nil || !slices.Equal(r.commands, []string{"nft -f -"}) {
		t.Fatal("forwarding enabled before firewall")
	}
}
