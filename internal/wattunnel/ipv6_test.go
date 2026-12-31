package wattunnel

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
)

func TestAllocateAndValidateIPv6TunnelSubnet(t *testing.T) {
	seen := make(map[string]bool, 16383)
	for id := int64(1); id <= 16383; id++ {
		cidr, entryIP, exitIP, err := AllocateIPv6TunnelSubnet(id)
		if err != nil {
			t.Fatalf("ID %d: unexpected error: %v", id, err)
		}
		wantCIDR := fmt.Sprintf("fd14:214:%x::/126", id)
		wantExit := fmt.Sprintf("fd14:214:%x::1", id)
		wantEntry := fmt.Sprintf("fd14:214:%x::2", id)
		if cidr != wantCIDR || entryIP != wantEntry || exitIP != wantExit {
			t.Fatalf("ID %d: got (%s, %s, %s), want (%s, %s, %s)", id, cidr, entryIP, exitIP, wantCIDR, wantEntry, wantExit)
		}
		if seen[cidr] {
			t.Fatalf("ID %d: duplicate CIDR %s", id, cidr)
		}
		seen[cidr] = true
		if err := ValidateIPv6TunnelSubnet(cidr, entryIP, exitIP); err != nil {
			t.Fatalf("ID %d: allocated subnet failed validation: %v", id, err)
		}
	}

	// Out-of-range tunnel IDs must be rejected.
	for _, badID := range []int64{-100, -1, 0, 16384, 65535, 1 << 40} {
		if _, _, _, err := AllocateIPv6TunnelSubnet(badID); err == nil {
			t.Errorf("AllocateIPv6TunnelSubnet accepted invalid ID %d", badID)
		}
	}

	// Valid ULA prefixes in /112../126 range (both fd00::/8 and fc00::/7).
	for _, valid := range [][3]string{
		{"fd14:214:1::/126", "fd14:214:1::2", "fd14:214:1::1"},
		{"fd14:214:1::/112", "fd14:214:1::10", "fd14:214:1::1"},
		{"fc00:1234:5678::/120", "fc00:1234:5678::2", "fc00:1234:5678::1"},
		{"fd00::/126", "fd00::2", "fd00::1"},
	} {
		if err := ValidateIPv6TunnelSubnet(valid[0], valid[1], valid[2]); err != nil {
			t.Errorf("ValidateIPv6TunnelSubnet rejected valid %v: %v", valid, err)
		}
	}

	// Invalid / non-ULA / unmasked / out-of-range / injection inputs must be rejected.
	for _, bad := range [][3]string{
		// Unspecified, loopback, link-local, global unicast, multicast, IPv4, IPv4-mapped
		{"::/126", "::2", "::1"},
		{"::/64", "::2", "::1"},
		{"fe80::/126", "fe80::2", "fe80::1"},
		{"2001:db8:1::/126", "2001:db8:1::2", "2001:db8:1::1"},
		{"2606:4700::/126", "2606:4700::2", "2606:4700::1"},
		{"ff02::/126", "ff02::2", "ff02::1"},
		{"10.214.0.0/30", "10.214.0.2", "10.214.0.1"},
		{"::ffff:10.214.0.0/126", "::ffff:10.214.0.2", "::ffff:10.214.0.1"},
		// Prefix length outside /112../126
		{"fd14:214:1::/64", "fd14:214:1::2", "fd14:214:1::1"},
		{"fd14:214:1::/111", "fd14:214:1::2", "fd14:214:1::1"},
		{"fd14:214:1::/127", "fd14:214:1::1", "fd14:214:1::0"},
		{"fd14:214:1::/128", "fd14:214:1::", "fd14:214:1::"},
		// Non-canonical / unmasked CIDR
		{"fd14:214:1::1/126", "fd14:214:1::2", "fd14:214:1::1"},
		{"fd14:214:1::2/126", "fd14:214:1::2", "fd14:214:1::1"},
		// Duplicate entry/exit, network-address (::0), outside prefix
		{"fd14:214:1::/126", "fd14:214:1::1", "fd14:214:1::1"},
		{"fd14:214:1::/126", "fd14:214:1::", "fd14:214:1::1"},
		{"fd14:214:1::/126", "fd14:214:1::2", "fd14:214:1::"},
		{"fd14:214:1::/126", "fd14:214:1::5", "fd14:214:1::1"},
		{"fd14:214:1::/126", "fd14:214:2::2", "fd14:214:1::1"},
		// Zone IDs & shell/command injection attempts
		{"fd14:214:1::/126", "fd14:214:1::2%eth0", "fd14:214:1::1"},
		{"fd14:214:1::/126", "fd14:214:1::2%eth0;rm", "fd14:214:1::1"},
		{"fd14:214:1::/126;rm -rf /", "fd14:214:1::2", "fd14:214:1::1"},
		{"fd14:214:1::/126\n", "fd14:214:1::2", "fd14:214:1::1"},
		{"fd14:214:1::/126", "fd14:214:1::2 $(id)", "fd14:214:1::1"},
		{"fd14:214:1::/126", "fd14:214:1::2", "fd14:214:1::1`id`"},
		{"", "fd14:214:1::2", "fd14:214:1::1"},
		{"garbage", "fd14:214:1::2", "fd14:214:1::1"},
	} {
		if err := ValidateIPv6TunnelSubnet(bad[0], bad[1], bad[2]); err == nil {
			t.Errorf("ValidateIPv6TunnelSubnet accepted invalid %v", bad)
		}
	}
}

func TestEnsureIPv6ForwardingSafeOrderingAndAbort(t *testing.T) {
	ctx := t.Context()

	t.Run("accept_ra=2 precedes forwarding=1 on SLAAC uplink", func(t *testing.T) {
		r := newWGTestRunner()
		r.output["ip -6 route show default"] = "default via fe80::1 dev enp1s0 proto ra metric 1024 expires 1798sec hoplimit 64 pref medium\n"
		if err := EnsureIPv6ForwardingSafe(ctx, r); err != nil {
			t.Fatalf("EnsureIPv6ForwardingSafe failed: %v", err)
		}
		r.ordered(t,
			"ip -6 route show default",
			"sysctl -w net.ipv6.conf.enp1s0.accept_ra=2",
			"sysctl -w net.ipv6.conf.default.accept_ra=2",
			"sysctl -w net.ipv6.conf.all.forwarding=1",
		)
	})

	t.Run("VLAN interface with dot escapes dot safely for sysctl", func(t *testing.T) {
		r := newWGTestRunner()
		r.output["ip -6 route show default"] = "default via fe80::1 dev eth0.100 proto ra metric 100 pref medium\n"
		if err := EnsureIPv6ForwardingSafe(ctx, r); err != nil {
			t.Fatalf("EnsureIPv6ForwardingSafe failed on VLAN iface: %v", err)
		}
		r.ordered(t,
			"ip -6 route show default",
			"sysctl -w net.ipv6.conf.eth0/100.accept_ra=2",
			"sysctl -w net.ipv6.conf.default.accept_ra=2",
			"sysctl -w net.ipv6.conf.all.forwarding=1",
		)
	})

	t.Run("multipath default IPv6 routes set accept_ra=2 on every uplink before forwarding", func(t *testing.T) {
		r := newWGTestRunner()
		r.output["ip -6 route show default"] = "default metric 1024\n\tnexthop via fe80::1 dev eth0 weight 1\n\tnexthop via fe80::2 dev eth1 weight 1\n"
		if err := EnsureIPv6ForwardingSafe(ctx, r); err != nil {
			t.Fatalf("EnsureIPv6ForwardingSafe multipath failed: %v", err)
		}
		r.ordered(t,
			"ip -6 route show default",
			"sysctl -w net.ipv6.conf.eth0.accept_ra=2",
			"sysctl -w net.ipv6.conf.eth1.accept_ra=2",
			"sysctl -w net.ipv6.conf.default.accept_ra=2",
			"sysctl -w net.ipv6.conf.all.forwarding=1",
		)
	})

	t.Run("failure of uplink accept_ra=2 aborts BEFORE forwarding=1", func(t *testing.T) {
		r := newWGTestRunner()
		r.output["ip -6 route show default"] = "default via fe80::1 dev eth0 proto ra metric 1024 pref medium\n"
		r.failures["sysctl -w net.ipv6.conf.eth0.accept_ra=2"] = errors.New("permission denied")
		if err := EnsureIPv6ForwardingSafe(ctx, r); err == nil {
			t.Fatal("expected error when uplink accept_ra=2 fails")
		}
		for _, cmd := range r.commands {
			if strings.Contains(cmd, "forwarding=1") {
				t.Fatalf("CRITICAL: enabled forwarding after accept_ra=2 failed: %v", r.commands)
			}
		}
	})

	t.Run("failure of default accept_ra=2 aborts BEFORE forwarding=1", func(t *testing.T) {
		r := newWGTestRunner()
		r.output["ip -6 route show default"] = "default via fe80::1 dev eth0 proto ra metric 1024 pref medium\n"
		r.failures["sysctl -w net.ipv6.conf.default.accept_ra=2"] = errors.New("read-only fs")
		if err := EnsureIPv6ForwardingSafe(ctx, r); err == nil {
			t.Fatal("expected error when default accept_ra=2 fails")
		}
		for _, cmd := range r.commands {
			if strings.Contains(cmd, "forwarding=1") {
				t.Fatalf("CRITICAL: enabled forwarding after default accept_ra=2 failed: %v", r.commands)
			}
		}
	})

	t.Run("route lookup failure aborts BEFORE any sysctl", func(t *testing.T) {
		r := newWGTestRunner()
		r.failures["ip -6 route show default"] = errors.New("ip unavailable")
		if err := EnsureIPv6ForwardingSafe(ctx, r); err == nil {
			t.Fatal("expected error when ip -6 route show default fails")
		}
		if len(r.commands) != 1 {
			t.Fatalf("ran extra commands after route failure: %v", r.commands)
		}
	})

	t.Run("malformed or injection uplink interface rejected BEFORE any sysctl", func(t *testing.T) {
		for _, badRoute := range []string{
			"default via fe80::1 dev eth0;rm proto ra\n",
			"default via fe80::1 dev ../all proto ra\n",
			"default via fe80::1 dev eth0..1 proto ra\n",
			"default via fe80::1 dev .eth0 proto ra\n",
			"default via fe80::1 dev eth0. proto ra\n",
			"default via fe80::1 dev -eth0 proto ra\n",
			"default via fe80::1 dev all proto ra\n",
			"default via fe80::1 dev default proto ra\n",
			"default via fe80::1 dev eth0/all proto ra\n",
			"default via fe80::1 dev eth0=1 proto ra\n",
			"default via fe80::1 dev a234567890123456 proto ra\n", // 16 chars > 15
			"default via fe80::1 dev\n",
		} {
			r := newWGTestRunner()
			r.output["ip -6 route show default"] = badRoute
			if err := EnsureIPv6ForwardingSafe(ctx, r); err == nil {
				t.Errorf("accepted malformed route output %q", badRoute)
			}
			for _, cmd := range r.commands {
				if strings.HasPrefix(cmd, "sysctl") {
					t.Fatalf("ran sysctl %q for malformed route %q", cmd, badRoute)
				}
			}
		}
	})

	t.Run("empty or unusable default route aborts BEFORE any sysctl", func(t *testing.T) {
		for _, emptyOrUnusable := range []string{
			"",
			"\n   \n",
			"default metric 1024\n",
			"unreachable default metric 4294967295\n",
			"default dev dnswt1 proto 147 metric 1024\n",
			"unreachable default dev lo proto 147 metric 4294967295\n",
		} {
			r := newWGTestRunner()
			r.output["ip -6 route show default"] = emptyOrUnusable
			err := EnsureIPv6ForwardingSafe(ctx, r)
			if err == nil {
				t.Errorf("expected error for empty/unusable route output %q", emptyOrUnusable)
			}
			for _, cmd := range r.commands {
				if strings.HasPrefix(cmd, "sysctl") {
					t.Fatalf("CRITICAL: ran sysctl %q despite empty/unusable route %q", cmd, emptyOrUnusable)
				}
			}
		}
	})
}

const (
	wgRule6List  = "ip -6 rule list"
	wgShow6Table = "ip -6 route show table 261"
	wgRule6Add   = "ip -6 rule add fwmark 0x0d610000/0xffff0000 lookup 261 pref 1101"
	wgRule6Del   = "ip -6 rule del fwmark 0x0d610000/0xffff0000 lookup 261 pref 1101"
	wgGuard6Add  = "ip -6 route replace unreachable default metric 4294967295 table 261 proto 147"
	wgGuard6Del  = "ip -6 route del unreachable default metric 4294967295 table 261 proto 147"
	wgRoute6Add  = "ip -6 route replace default dev dnswt1 table 261 proto 147"
	wgRoute6Del  = "ip -6 route del default dev dnswt1 table 261 proto 147"
	wgRoute6Line = "default dev dnswt1 proto 147 metric 1024 pref medium\n"
	wgGuard6Line = "unreachable default dev lo proto 147 metric 4294967295 pref medium\n"
	wgNFT6List   = "nft list table ip6 dns_ui_wt_edge6"
	wgNFT6Slot1  = `table ip6 dns_ui_wt_edge6 {
	chain mss {
		type filter hook forward priority -150; policy accept;
		iifname "dnswt*" tcp flags syn tcp option maxseg size set rt mtu
		oifname "dnswt*" tcp flags syn tcp option maxseg size set rt mtu
	}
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
`
)

func checkWGScript6(t *testing.T, script, table string, fragments ...string) {
	t.Helper()
	prefix := fmt.Sprintf("table ip6 %s\ndelete table ip6 %s\ntable ip6 %s {", table, table, table)
	if !strings.HasPrefix(script, prefix) || strings.Count(script, "table ") != 3 || strings.Contains(script, "flush") {
		t.Fatalf("unsafe ip6 nft batch: %s", script)
	}
	for _, s := range fragments {
		if !strings.Contains(script, s) {
			t.Fatalf("missing %q in %s", s, script)
		}
	}
}

func TestWGEdgeRoutingV6ApplyVerifyCleanup(t *testing.T) {
	ctx := t.Context()
	r := newWGTestRunner()
	m := NewRoutingManager(r)
	r.failures[wgShow6Table] = errors.New("Error: ipv6: FIB table does not exist.")

	if err := m.ApplyEdgeRoutingV6(ctx, 1, "dnswt1", "fd14:214:1::1"); err != nil {
		t.Fatalf("ApplyEdgeRoutingV6 failed: %v", err)
	}
	r.ordered(t, wgGuard6Add, wgRule6Add, "nft -f -", wgLinkCommand, wgRoute6Add)
	checkWGScript6(t, r.inputs["nft -f -"], "dns_ui_wt_edge6",
		"chain guard_forward",
		"chain guard_output",
		`meta mark & 0xffff0000 == 0x0d610000 oifname != "dnswt1" drop`,
		`oifname "dnswt1" masquerade`,
	)

	// Re-apply when rule and routes already exist must be idempotent without rule churn.
	delete(r.failures, wgShow6Table)
	r.output[wgRule6List] = "1101: from all fwmark 0xd610000/0xffff0000 lookup 261\n"
	r.output[wgShow6Table] = wgRoute6Line + wgGuard6Line
	r.commands = nil
	if err := m.ApplyEdgeRoutingV6(ctx, 1, "dnswt1", "fd14:214:1::1"); err != nil {
		t.Fatalf("idempotent ApplyEdgeRoutingV6 failed: %v", err)
	}
	for _, cmd := range r.commands {
		if strings.HasPrefix(cmd, "ip -6 rule ") && cmd != wgRule6List {
			t.Fatalf("churned IPv6 rule: %s", cmd)
		}
	}

	r.output[wgNFT6List] = wgNFT6Slot1
	v, err := m.VerifyEdgeRoutingV6(ctx, 1, "dnswt1")
	if err != nil || !v.OK || !v.RulePresent || !v.TunnelRoute || !v.KillSwitch || v.LinkDown {
		t.Fatalf("VerifyEdgeRoutingV6 unexpected: %+v err=%v", v, err)
	}

	// Cleanup removes rule, active route, unreachable fallback, and ip6 kill-switch table when last slot.
	r.commands = nil
	r.inputs = map[string]string{}
	r.output[wgRule6List] = "1101: from all fwmark 0xd610000/0xffff0000 lookup 261\n"
	r.output[wgShow6Table] = wgRoute6Line + wgGuard6Line
	// After deleting the rule, subsequent list sees empty rules (simulated via custom wrapper or second call).
	// First check cleanup with another active slot present: must NOT delete dns_ui_wt_edge6.
	r.output[wgRule6List] = "1101: from all fwmark 0xd610000/0xffff0000 lookup 261\n1102: from all fwmark 0xd620000/0xffff0000 lookup 262\n"
	if err := m.CleanupEdgeRoutingV6(ctx, 1, "dnswt1"); err != nil {
		t.Fatalf("CleanupEdgeRoutingV6 with remaining slot failed: %v", err)
	}
	r.ordered(t, wgRule6Del, wgRoute6Del, wgGuard6Del)
	if strings.Contains(r.inputs["nft -f -"], "delete table ip6 dns_ui_wt_edge6") {
		t.Fatalf("deleted shared ip6 edge table while slot 2 still active: %s", r.inputs["nft -f -"])
	}

	// Cleanup when no slots remain removes dns_ui_wt_edge6 cleanly and is idempotent.
	r.commands = nil
	r.inputs = map[string]string{}
	r.output[wgRule6List] = ""
	r.output[wgShow6Table] = ""
	if err := m.CleanupEdgeRoutingV6(ctx, 1, "dnswt1"); err != nil {
		t.Fatalf("idempotent CleanupEdgeRoutingV6 failed: %v", err)
	}
	if r.inputs["nft -f -"] != "table ip6 dns_ui_wt_edge6\ndelete table ip6 dns_ui_wt_edge6\n" {
		t.Fatalf("expected ip6 edge table removal, got %q", r.inputs["nft -f -"])
	}

	// Multi-slot ApplyEdgeRoutingV6 maintains per-slot kill-switch rules and rebuilds on partial cleanup.
	r2 := newWGTestRunner()
	r2.output["ip -o -d link show dev dnswt2"] = strings.ReplaceAll(wgTestLink, "dnswt1", "dnswt2")
	m2 := NewRoutingManager(r2)
	if err := m2.ApplyEdgeRoutingV6(ctx, 1, "dnswt1", "fd14:214:1::1"); err != nil {
		t.Fatal(err)
	}
	if err := m2.ApplyEdgeRoutingV6(ctx, 2, "dnswt2", "fd14:214:2::1"); err != nil {
		t.Fatal(err)
	}
	checkWGScript6(t, r2.inputs["nft -f -"], "dns_ui_wt_edge6",
		`meta mark & 0xffff0000 == 0x0d610000 oifname != "dnswt1" drop`,
		`meta mark & 0xffff0000 == 0x0d620000 oifname != "dnswt2" drop`,
	)
	if err := m2.CleanupEdgeRoutingV6(ctx, 1, "dnswt1"); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(r2.inputs["nft -f -"], `"dnswt1"`) || !strings.Contains(r2.inputs["nft -f -"], `"dnswt2"`) {
		t.Fatalf("partial multi-slot cleanup produced wrong script: %s", r2.inputs["nft -f -"])
	}
}

func TestVerifyEdgeRoutingV6KillSwitchRuleVerification(t *testing.T) {
	ctx := t.Context()

	setupHealthy := func() *wgTestRunner {
		r := newWGTestRunner()
		r.output[wgRule6List] = "1101: from all fwmark 0xd610000/0xffff0000 lookup 261\n"
		r.output[wgShow6Table] = wgRoute6Line + wgGuard6Line
		r.output[wgNFT6List] = wgNFT6Slot1
		return r
	}

	t.Run("accepts exact per-slot drop rules in both guard_forward and guard_output", func(t *testing.T) {
		r := setupHealthy()
		v, err := NewRoutingManager(r).VerifyEdgeRoutingV6(ctx, 1, "dnswt1")
		if err != nil || !v.OK || !v.KillSwitch || !v.RulePresent || !v.TunnelRoute {
			t.Fatalf("expected healthy verification, got %+v err=%v", v, err)
		}
	})

	t.Run("accepts unpadded hex mark output from nft", func(t *testing.T) {
		r := setupHealthy()
		r.output[wgNFT6List] = strings.ReplaceAll(wgNFT6Slot1, "0x0d610000", "0xd610000")
		v, err := NewRoutingManager(r).VerifyEdgeRoutingV6(ctx, 1, "dnswt1")
		if err != nil || !v.OK || !v.KillSwitch {
			t.Fatalf("expected healthy verification for unpadded mark, got %+v err=%v", v, err)
		}
	})

	t.Run("rejects missing nft table", func(t *testing.T) {
		r := setupHealthy()
		delete(r.output, wgNFT6List)
		r.failures[wgNFT6List] = errors.New("Error: No such file or directory")
		v, err := NewRoutingManager(r).VerifyEdgeRoutingV6(ctx, 1, "dnswt1")
		if err != nil || v.OK || v.KillSwitch {
			t.Fatalf("expected KillSwitch=false when nft table missing, got %+v err=%v", v, err)
		}
	})

	t.Run("rejects empty guard chains or missing per-slot drop rules", func(t *testing.T) {
		badTables := map[string]string{
			"empty_chains": `table ip6 dns_ui_wt_edge6 {
	chain guard_forward {
		type filter hook forward priority 0; policy accept;
	}
	chain guard_output {
		type filter hook output priority 0; policy accept;
	}
}`,
			"missing_guard_output_rule": `table ip6 dns_ui_wt_edge6 {
	chain guard_forward {
		type filter hook forward priority 0; policy accept;
		meta mark & 0xffff0000 == 0x0d610000 oifname != "dnswt1" drop
	}
	chain guard_output {
		type filter hook output priority 0; policy accept;
	}
}`,
			"missing_guard_forward_rule": `table ip6 dns_ui_wt_edge6 {
	chain guard_forward {
		type filter hook forward priority 0; policy accept;
	}
	chain guard_output {
		type filter hook output priority 0; policy accept;
		meta mark & 0xffff0000 == 0x0d610000 oifname != "dnswt1" drop
	}
}`,
			"broad_class_rule_only_missing_slot": `table ip6 dns_ui_wt_edge6 {
	chain guard_forward {
		type filter hook forward priority 0; policy accept;
		meta mark & 0xfff00000 == 0x0d600000 oifname != "dnswt*" drop
	}
	chain guard_output {
		type filter hook output priority 0; policy accept;
		meta mark & 0xfff00000 == 0x0d600000 oifname != "dnswt*" drop
	}
}`,
			"wrong_slot_mark": `table ip6 dns_ui_wt_edge6 {
	chain guard_forward {
		type filter hook forward priority 0; policy accept;
		meta mark & 0xffff0000 == 0x0d620000 oifname != "dnswt1" drop
	}
	chain guard_output {
		type filter hook output priority 0; policy accept;
		meta mark & 0xffff0000 == 0x0d620000 oifname != "dnswt1" drop
	}
}`,
			"wrong_iface": `table ip6 dns_ui_wt_edge6 {
	chain guard_forward {
		type filter hook forward priority 0; policy accept;
		meta mark & 0xffff0000 == 0x0d610000 oifname != "dnswt2" drop
	}
	chain guard_output {
		type filter hook output priority 0; policy accept;
		meta mark & 0xffff0000 == 0x0d610000 oifname != "dnswt2" drop
	}
}`,
			"accept_instead_of_drop": `table ip6 dns_ui_wt_edge6 {
	chain guard_forward {
		type filter hook forward priority 0; policy accept;
		meta mark & 0xffff0000 == 0x0d610000 oifname != "dnswt1" accept # drop
	}
	chain guard_output {
		type filter hook output priority 0; policy accept;
		meta mark & 0xffff0000 == 0x0d610000 oifname != "dnswt1" accept # drop
	}
}`,
			"wrong_chain": `table ip6 dns_ui_wt_edge6 {
	chain guard_forward {
		type filter hook forward priority 0; policy accept;
	}
	chain guard_output {
		type filter hook output priority 0; policy accept;
	}
	chain postrouting {
		type nat hook postrouting priority srcnat; policy accept;
		meta mark & 0xffff0000 == 0x0d610000 oifname != "dnswt1" drop
	}
}`,
		}
		for name, tbl := range badTables {
			t.Run(name, func(t *testing.T) {
				r := setupHealthy()
				r.output[wgNFT6List] = tbl
				v, err := NewRoutingManager(r).VerifyEdgeRoutingV6(ctx, 1, "dnswt1")
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				if v.OK || v.KillSwitch {
					t.Fatalf("%s: expected OK=false and KillSwitch=false, got %+v", name, v)
				}
			})
		}
	})

	t.Run("rejects missing unreachable fallback route even when nft rules exist", func(t *testing.T) {
		r := setupHealthy()
		r.output[wgShow6Table] = wgRoute6Line
		v, err := NewRoutingManager(r).VerifyEdgeRoutingV6(ctx, 1, "dnswt1")
		if err != nil || v.OK || v.KillSwitch {
			t.Fatalf("expected OK=false and KillSwitch=false without unreachable route, got %+v err=%v", v, err)
		}
	})

	t.Run("rejects missing ip -6 rule even when routes and nft rules exist", func(t *testing.T) {
		r := setupHealthy()
		r.output[wgRule6List] = ""
		v, err := NewRoutingManager(r).VerifyEdgeRoutingV6(ctx, 1, "dnswt1")
		if err != nil || v.OK || v.RulePresent {
			t.Fatalf("expected OK=false and RulePresent=false without ip -6 rule, got %+v err=%v", v, err)
		}
	})
}

func TestEdgeRoutingV6RestartSlotRegistryPreservation(t *testing.T) {
	ctx := t.Context()
	r := newWGTestRunner()
	r.output["ip -o -d link show dev dnswt2"] = strings.ReplaceAll(wgTestLink, "dnswt1", "dnswt2")
	fresh := NewRoutingManager(r)

	if err := fresh.RegisterEdgeV6Slot(0, "dnswt1"); err == nil {
		t.Fatal("RegisterEdgeV6Slot accepted invalid slot 0")
	}
	if err := fresh.RegisterEdgeV6Slot(1, "eth0"); err == nil {
		t.Fatal("RegisterEdgeV6Slot accepted invalid iface eth0")
	}
	// Pre-register persisted slot 1 on a fresh RoutingManager before applying slot 2.
	if err := fresh.RegisterEdgeV6Slot(1, "dnswt1"); err != nil {
		t.Fatalf("RegisterEdgeV6Slot failed: %v", err)
	}
	if err := fresh.ApplyEdgeRoutingV6(ctx, 2, "dnswt2", "fd14:214:2::1"); err != nil {
		t.Fatalf("ApplyEdgeRoutingV6 slot 2 failed: %v", err)
	}
	checkWGScript6(t, r.inputs["nft -f -"], "dns_ui_wt_edge6",
		`meta mark & 0xffff0000 == 0x0d610000 oifname != "dnswt1" drop`,
		`meta mark & 0xffff0000 == 0x0d620000 oifname != "dnswt2" drop`,
		`oifname "dnswt1" masquerade`,
		`oifname "dnswt2" masquerade`,
	)
}

func TestWGEdgeRoutingV6ValidationAndFailures(t *testing.T) {
	ctx := t.Context()
	r := newWGTestRunner()
	m := NewRoutingManager(r)

	// Invalid inputs rejected before running any commands.
	for _, tc := range []struct {
		slot  int
		iface string
		peer  string
	}{
		{0, "dnswt1", "fd14:214:1::1"},
		{16, "dnswt1", "fd14:214:1::1"},
		{1, "eth0", "fd14:214:1::1"},
		{1, "dnswt1", "10.214.0.1"},
		{1, "dnswt1", "2001:db8::1"},
		{1, "dnswt1", "fe80::1"},
		{1, "dnswt1", "::1"},
		{1, "dnswt1", "fd14:214:1::1%eth0"},
		{1, "dnswt1", ""},
	} {
		if err := m.ApplyEdgeRoutingV6(ctx, tc.slot, tc.iface, tc.peer); err == nil {
			t.Errorf("accepted invalid edge routing v6 args %+v", tc)
		}
	}
	if len(r.commands) > 0 {
		t.Fatalf("ran commands despite validation failures: %v", r.commands)
	}

	// Failure at each stage stops immediately without installing later steps.
	for _, failCmd := range []string{wgGuard6Add, wgRule6Add, "nft -f -", wgLinkCommand, wgRoute6Add} {
		fr := newWGTestRunner()
		fr.failures[failCmd] = errors.New("boom")
		if err := NewRoutingManager(fr).ApplyEdgeRoutingV6(ctx, 1, "dnswt1", "fd14:214:1::1"); err == nil {
			t.Fatalf("ignored failure at %s", failCmd)
		}
		if fr.commands[len(fr.commands)-1] != failCmd {
			t.Fatalf("continued after %s: %v", failCmd, fr.commands)
		}
	}

	// Foreign IPv6 rules or routes must never be overwritten or deleted.
	for _, foreign := range []struct{ rules, routes string }{
		{"900: from all lookup 261", ""},
		{"1101: from all fwmark 0xd5f0000/0xffff0000 lookup 250", ""},
		{"", "default via fe80::1 dev eth0 proto static metric 100"},
		{"", "default dev dnswt10 proto 147 metric 1024"},
		{"", "unreachable default dev lo proto 99 metric 4294967295"},
	} {
		fr := newWGTestRunner()
		fr.output[wgRule6List] = foreign.rules
		fr.output[wgShow6Table] = foreign.routes
		fm := NewRoutingManager(fr)
		if fm.ApplyEdgeRoutingV6(ctx, 1, "dnswt1", "fd14:214:1::1") == nil || fm.CleanupEdgeRoutingV6(ctx, 1, "dnswt1") == nil {
			t.Fatalf("accepted foreign IPv6 policy %+v", foreign)
		}
		for _, cmd := range fr.commands {
			if cmd != wgRule6List && cmd != wgShow6Table {
				t.Fatalf("mutated foreign IPv6 routing with %q", cmd)
			}
		}
	}
}

func TestWGExitNATV6ApplyAndCleanup(t *testing.T) {
	ctx := t.Context()
	r := newWGTestRunner()
	r.output["ip -6 route show default"] = "default via fe80::1 dev eth0 proto ra metric 1024 pref medium\n"
	m := NewRoutingManager(r)

	// Invalid inputs rejected before any commands.
	for _, tc := range []struct {
		iface, subnet string
	}{
		{"eth0", "fd14:214:1::/126"},
		{"dnswt1", "2001:db8::/126"},
		{"dnswt1", "fe80::/126"},
		{"dnswt1", "fd14:214:1::/64"},
		{"dnswt1", "fd14:214:1::1/126"},
		{"dnswt1", "fd14:214:1::/126;rm"},
	} {
		if err := m.ApplyExitNATV6(ctx, tc.iface, tc.subnet); err == nil {
			t.Errorf("ApplyExitNATV6 accepted invalid %+v", tc)
		}
	}
	if len(r.commands) > 0 {
		t.Fatalf("ran commands before validation: %v", r.commands)
	}

	// Apply runs EnsureIPv6ForwardingSafe FIRST, then installs dns_ui_wt_exit6.
	if err := m.ApplyExitNATV6(ctx, "dnswt1", "fd14:214:1::/126"); err != nil {
		t.Fatalf("ApplyExitNATV6 failed: %v", err)
	}
	r.ordered(t,
		"ip -6 route show default",
		"sysctl -w net.ipv6.conf.eth0.accept_ra=2",
		"sysctl -w net.ipv6.conf.default.accept_ra=2",
		"sysctl -w net.ipv6.conf.all.forwarding=1",
		"nft -f -",
	)
	checkWGScript6(t, r.inputs["nft -f -"], "dns_ui_wt_exit6",
		`iifname "dnswt*" oifname "dnswt*" drop`,
		`iifname "dnswt1" oifname != "dnswt*" ip6 saddr fd14:214:1::/126 accept`,
		`iifname "dnswt1" oifname != "dnswt*" ip6 saddr fd14:214:1::/126 masquerade`,
	)

	// Adding a second exit keeps both in dns_ui_wt_exit6.
	if err := m.ApplyExitNATV6(ctx, "dnswt2", "fd14:214:2::/126"); err != nil {
		t.Fatalf("second ApplyExitNATV6 failed: %v", err)
	}
	checkWGScript6(t, r.inputs["nft -f -"], "dns_ui_wt_exit6",
		`iifname "dnswt1" oifname != "dnswt*" ip6 saddr fd14:214:1::/126 masquerade`,
		`iifname "dnswt2" oifname != "dnswt*" ip6 saddr fd14:214:2::/126 masquerade`,
	)

	// Removing dnswt1 retains dnswt2.
	if err := m.CleanupExitNATV6(ctx, "dnswt1"); err != nil {
		t.Fatalf("CleanupExitNATV6 dnswt1 failed: %v", err)
	}
	if strings.Contains(r.inputs["nft -f -"], "dnswt1") || !strings.Contains(r.inputs["nft -f -"], "dnswt2") {
		t.Fatalf("partial cleanup produced wrong rules: %s", r.inputs["nft -f -"])
	}

	// Removing last exit deletes table ip6 dns_ui_wt_exit6 cleanly and does NOT disable forwarding.
	r.commands = nil
	if err := m.CleanupExitNATV6(ctx, "dnswt2"); err != nil {
		t.Fatalf("CleanupExitNATV6 dnswt2 failed: %v", err)
	}
	if r.inputs["nft -f -"] != "table ip6 dns_ui_wt_exit6\ndelete table ip6 dns_ui_wt_exit6\n" {
		t.Fatalf("expected table deletion, got %q", r.inputs["nft -f -"])
	}
	if slices.Contains(r.commands, "sysctl -w net.ipv6.conf.all.forwarding=0") {
		t.Fatal("cleanup must not disable host-wide IPv6 forwarding")
	}

	// Calling CleanupExitNATV6 again is idempotent.
	if err := m.CleanupExitNATV6(ctx, "dnswt2"); err != nil {
		t.Fatalf("second CleanupExitNATV6 failed: %v", err)
	}

	// If accept_ra=2 fails inside ApplyExitNATV6, abort before forwarding=1 and before nft!
	rFail := newWGTestRunner()
	rFail.output["ip -6 route show default"] = "default via fe80::1 dev eth0 proto ra metric 1024 pref medium\n"
	rFail.failures["sysctl -w net.ipv6.conf.eth0.accept_ra=2"] = errors.New("denied")
	if err := NewRoutingManager(rFail).ApplyExitNATV6(ctx, "dnswt1", "fd14:214:1::/126"); err == nil {
		t.Fatal("ApplyExitNATV6 ignored accept_ra=2 failure")
	}
	for _, cmd := range rFail.commands {
		if strings.Contains(cmd, "forwarding=1") || strings.HasPrefix(cmd, "nft") {
			t.Fatalf("continued after accept_ra=2 failure: %v", rFail.commands)
		}
	}
}

func TestWGDualStackValidationAndApply(t *testing.T) {
	ctx := t.Context()

	t.Run("entry dual-stack apply configures ip -6 addr and ::/0 allowed-ips", func(t *testing.T) {
		r := newWGTestRunner()
		r.failures[wgLinkCommand] = errors.New("Device dnswt1 does not exist")
		m := NewWGManager(t.TempDir(), r)
		spec := wgTestEntry(t)
		spec.LocalIP6 = "fd14:214:1::2"
		spec.PeerIP6 = "fd14:214:1::1"
		spec.PrefixLen6 = 126
		spec.Peers[0].AllowedIPs = []string{"0.0.0.0/0", "::/0"}

		if err := m.ApplyWG(ctx, spec); err != nil {
			t.Fatalf("dual-stack entry ApplyWG failed: %v", err)
		}
		r.ordered(t,
			"ip link add dev dnswt1 type wireguard",
			"wg set dnswt1 peer "+spec.Peers[0].PublicKey+" allowed-ips 0.0.0.0/0,::/0 persistent-keepalive 25 endpoint 127.0.0.1:51821",
			"ip addr replace 10.214.0.6/30 dev dnswt1",
			"ip -6 addr replace fd14:214:1::2/126 dev dnswt1",
			"ip link set dev dnswt1 up",
		)

		// Updating IPv6 address removes old IPv6 address cleanly.
		delete(r.failures, wgLinkCommand)
		r.output["wg show dnswt1 peers"] = spec.Peers[0].PublicKey + "\n"
		r.commands = nil
		spec.LocalIP6 = "fd14:214:2::2"
		spec.PeerIP6 = "fd14:214:2::1"
		if err := m.ApplyWG(ctx, spec); err != nil {
			t.Fatalf("dual-stack update failed: %v", err)
		}
		r.ordered(t,
			"ip -6 addr del fd14:214:1::2/126 dev dnswt1",
			"ip -6 addr replace fd14:214:2::2/126 dev dnswt1",
		)

		// Clean teardown deletes interface cleanly.
		r.commands = nil
		if err := m.RemoveWG(ctx, "dnswt1"); err != nil {
			t.Fatalf("RemoveWG failed: %v", err)
		}
		r.ordered(t, "ip link del dev dnswt1")
	})

	t.Run("exit dual-stack apply configures ip -6 addr and /32+/128 allowed-ips", func(t *testing.T) {
		r := newWGTestRunner()
		r.failures[wgLinkCommand] = errors.New("Device dnswt1 does not exist")
		m := NewWGManager(t.TempDir(), r)
		spec := wgTestExit(t)
		spec.LocalIP6 = "fd14:214:1::1"
		spec.PrefixLen6 = 126
		spec.Peers[0].AllowedIPs = []string{"10.214.0.2/32", "fd14:214:1::2/128"}
		spec.Peers[1].AllowedIPs = []string{"10.214.0.3/32", "fd14:214:1::3/128"}

		if err := m.ApplyWG(ctx, spec); err != nil {
			t.Fatalf("dual-stack exit ApplyWG failed: %v", err)
		}
		r.ordered(t,
			"wg set dnswt1 peer "+spec.Peers[0].PublicKey+" allowed-ips 10.214.0.2/32,fd14:214:1::2/128 persistent-keepalive 0",
			"ip addr replace 10.214.0.1/29 dev dnswt1",
			"ip -6 addr replace fd14:214:1::1/126 dev dnswt1",
			"ip link set dev dnswt1 up",
		)
	})

	t.Run("IPv4-only spec executes zero ip -6 commands", func(t *testing.T) {
		r := newWGTestRunner()
		r.failures[wgLinkCommand] = errors.New("Device dnswt1 does not exist")
		m := NewWGManager(t.TempDir(), r)
		if err := m.ApplyWG(ctx, wgTestEntry(t)); err != nil {
			t.Fatalf("IPv4-only ApplyWG failed: %v", err)
		}
		for _, cmd := range r.commands {
			if strings.Contains(cmd, "ip -6") {
				t.Fatalf("IPv4-only ApplyWG ran IPv6 command: %s", cmd)
			}
		}
	})

	t.Run("invalid dual-stack specs rejected", func(t *testing.T) {
		for name, mutate := range map[string]func(*WGSpec){
			"peer_ip6_without_local_ip6": func(s *WGSpec) { s.PeerIP6 = "fd14:214:1::1" },
			"prefix_len6_without_local":  func(s *WGSpec) { s.PrefixLen6 = 126 },
			"non_ula_local_ip6":          func(s *WGSpec) { s.LocalIP6 = "2001:db8::2"; s.PeerIP6 = "2001:db8::1"; s.PrefixLen6 = 126 },
			"prefix_len6_too_small":      func(s *WGSpec) { s.LocalIP6 = "fd14:214:1::2"; s.PeerIP6 = "fd14:214:1::1"; s.PrefixLen6 = 64 },
			"prefix_len6_too_large":      func(s *WGSpec) { s.LocalIP6 = "fd14:214:1::2"; s.PeerIP6 = "fd14:214:1::1"; s.PrefixLen6 = 127 },
			"peer_ip6_equals_local_ip6":  func(s *WGSpec) { s.LocalIP6 = "fd14:214:1::2"; s.PeerIP6 = "fd14:214:1::2"; s.PrefixLen6 = 126 },
			"peer_ip6_outside_subnet":    func(s *WGSpec) { s.LocalIP6 = "fd14:214:1::2"; s.PeerIP6 = "fd14:214:2::1"; s.PrefixLen6 = 126 },
			"local_ip6_zone_injection":   func(s *WGSpec) { s.LocalIP6 = "fd14:214:1::2%eth0"; s.PrefixLen6 = 126 },
		} {
			s := wgTestEntry(t)
			mutate(&s)
			if err := s.Validate(); err == nil {
				t.Errorf("%s: expected validation error", name)
			}
		}

		// Exit-specific IPv6 peer allowed-ip validation failures
		for name, mutate := range map[string]func(*WGSpec){
			"exit_ipv6_allowed_without_local_ip6": func(s *WGSpec) {
				s.Peers[0].AllowedIPs = []string{"10.214.0.2/32", "fd14:214:1::2/128"}
			},
			"exit_ipv6_default_route_rejected": func(s *WGSpec) {
				s.LocalIP6 = "fd14:214:1::1"
				s.PrefixLen6 = 126
				s.Peers[0].AllowedIPs = []string{"10.214.0.2/32", "::/0"}
			},
			"exit_ipv6_matches_local_ip6": func(s *WGSpec) {
				s.LocalIP6 = "fd14:214:1::1"
				s.PrefixLen6 = 126
				s.Peers[0].AllowedIPs = []string{"10.214.0.2/32", "fd14:214:1::1/128"}
			},
			"exit_ipv6_outside_prefix": func(s *WGSpec) {
				s.LocalIP6 = "fd14:214:1::1"
				s.PrefixLen6 = 126
				s.Peers[0].AllowedIPs = []string{"10.214.0.2/32", "fd14:214:9::2/128"}
			},
			"exit_ipv6_duplicate_peer_ip": func(s *WGSpec) {
				s.LocalIP6 = "fd14:214:1::1"
				s.PrefixLen6 = 126
				s.Peers[0].AllowedIPs = []string{"10.214.0.2/32", "fd14:214:1::2/128"}
				s.Peers[1].AllowedIPs = []string{"10.214.0.3/32", "fd14:214:1::2/128"}
			},
			"exit_ipv6_only_missing_ipv4": func(s *WGSpec) {
				s.LocalIP6 = "fd14:214:1::1"
				s.PrefixLen6 = 126
				s.Peers[0].AllowedIPs = []string{"fd14:214:1::2/128"}
			},
			"exit_peer_ip6_unauthorized": func(s *WGSpec) {
				s.LocalIP6 = "fd14:214:1::1"
				s.PeerIP6 = "fd14:214:1::2"
				s.PrefixLen6 = 126
				s.Peers[0].AllowedIPs = []string{"10.214.0.2/32", "fd14:214:1::3/128"}
			},
		} {
			s := wgTestExit(t)
			mutate(&s)
			if err := s.Validate(); err == nil {
				t.Errorf("%s: expected validation error", name)
			}
		}
	})
}
