package store

import (
	"strings"
	"testing"
)

func validGRE4Config() NodeGREConfig {
	return NodeGREConfig{
		Mode:         MgmtModeGRE4,
		Interface:    "dnsgre2",
		PanelOuterIP: "203.0.113.10",
		NodeOuterIP:  "198.51.100.20",
		PanelInnerIP: "10.250.2.1",
		NodeInnerIP:  "10.250.2.2",
		PrefixLen:    30,
		MTU:          1400,
		TTL:          64,
		Key:          1002,
		MSS:          1360,
		FallbackMode: MgmtModeDirect,
	}
}

func validGRE6Config() NodeGREConfig {
	return NodeGREConfig{
		Mode:         MgmtModeGRE6,
		Interface:    "dnsgre3",
		PanelOuterIP: "2001:db8:1::1",
		NodeOuterIP:  "2001:db8:2::2",
		PanelInnerIP: "fd00:250:3::1",
		NodeInnerIP:  "fd00:250:3::2",
		PrefixLen:    126,
		MTU:          1380,
		TTL:          64,
		Key:          0,
		MSS:          1320,
		FallbackMode: MgmtModeXray,
	}
}

func TestDefaultNodeGREConfigAndNormalize(t *testing.T) {
	def4 := DefaultNodeGREConfig(7, "GRE4")
	if def4.Mode != MgmtModeGRE4 || def4.Interface != "dnsgre7" || def4.MTU != 1400 || def4.TTL != 64 || def4.PrefixLen != 30 || def4.FallbackMode != MgmtModeDirect {
		t.Fatalf("unexpected GRE4 defaults: %+v", def4)
	}

	def6 := DefaultNodeGREConfig(9, "gre6")
	if def6.Mode != MgmtModeGRE6 || def6.Interface != "dnsgre9" || def6.MTU != 1380 || def6.TTL != 64 || def6.FallbackMode != MgmtModeDirect {
		t.Fatalf("unexpected GRE6 defaults: %+v", def6)
	}

	raw := NodeGREConfig{
		Mode:         " GRE6 ",
		PanelOuterIP: " 2001:0db8:0001::0001 ",
		NodeOuterIP:  " 2001:0db8:0002::0002 ",
		PanelInnerIP: " fd00:0000:0001::0001 ",
		NodeInnerIP:  " fd00:0000:0001::0002 ",
	}
	norm := raw.Normalize(5)
	if norm.Mode != MgmtModeGRE6 || norm.Interface != "dnsgre5" || norm.PrefixLen != 126 || norm.MTU != 1380 || norm.TTL != 64 || norm.FallbackMode != MgmtModeDirect {
		t.Fatalf("unexpected normalized config: %+v", norm)
	}
	if norm.PanelOuterIP != "2001:db8:1::1" || norm.PanelInnerIP != "fd00:0:1::1" {
		t.Fatalf("expected canonicalized IPs, got %+v", norm)
	}
	if err := norm.Validate(); err != nil {
		t.Fatalf("normalized config should validate: %v", err)
	}
	if !norm.IsConfigured() {
		t.Fatal("expected IsConfigured() == true")
	}
	if (NodeGREConfig{}).IsConfigured() {
		t.Fatal("expected zero NodeGREConfig IsConfigured() == false")
	}
}

func TestNodeGREConfigValidateValidCombinations(t *testing.T) {
	cases := []struct {
		name string
		cfg  NodeGREConfig
		cidr string
		fam  string
	}{
		{
			name: "gre4_inner_v4",
			cfg:  validGRE4Config(),
			cidr: "10.250.2.0/30",
			fam:  "ipv4",
		},
		{
			name: "gre4_inner_v4_slash31",
			cfg: func() NodeGREConfig {
				c := validGRE4Config()
				c.PanelInnerIP = "10.250.2.0"
				c.NodeInnerIP = "10.250.2.1"
				c.PrefixLen = 31
				return c
			}(),
			cidr: "10.250.2.0/31",
			fam:  "ipv4",
		},
		{
			name: "gre4_inner_v6",
			cfg: func() NodeGREConfig {
				c := validGRE4Config()
				c.PanelInnerIP = "fd00:10::1"
				c.NodeInnerIP = "fd00:10::2"
				c.PrefixLen = 126
				c.MTU = 1400
				c.MSS = 1340
				return c
			}(),
			cidr: "fd00:10::/126",
			fam:  "ipv6",
		},
		{
			name: "gre6_inner_v6",
			cfg:  validGRE6Config(),
			cidr: "fd00:250:3::/126",
			fam:  "ipv6",
		},
		{
			name: "gre6_inner_v4",
			cfg: func() NodeGREConfig {
				c := validGRE6Config()
				c.PanelInnerIP = "10.250.3.1"
				c.NodeInnerIP = "10.250.3.2"
				c.PrefixLen = 30
				c.MTU = 1380
				c.MSS = 1340
				return c
			}(),
			cidr: "10.250.3.0/30",
			fam:  "ipv4",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.cfg.Validate(); err != nil {
				t.Fatalf("expected valid config, got error: %v", err)
			}
			if got := tc.cfg.InnerFamily(); got != tc.fam {
				t.Fatalf("InnerFamily() = %q, want %q", got, tc.fam)
			}
			p, err := tc.cfg.InnerCIDR()
			if err != nil {
				t.Fatalf("InnerCIDR() error: %v", err)
			}
			if p.String() != tc.cidr {
				t.Fatalf("InnerCIDR() = %q, want %q", p.String(), tc.cidr)
			}
		})
	}
}

func TestNodeGREConfigValidateErrors(t *testing.T) {
	mutate := func(base NodeGREConfig, fn func(*NodeGREConfig)) NodeGREConfig {
		fn(&base)
		return base
	}

	cases := []struct {
		name    string
		cfg     NodeGREConfig
		wantSub string
	}{
		{
			name:    "invalid_mode",
			cfg:     mutate(validGRE4Config(), func(c *NodeGREConfig) { c.Mode = "wireguard" }),
			wantSub: "invalid GRE mode",
		},
		{
			name:    "reserved_iface_lo",
			cfg:     mutate(validGRE4Config(), func(c *NodeGREConfig) { c.Interface = "lo" }),
			wantSub: "reserved",
		},
		{
			name:    "reserved_iface_eth0",
			cfg:     mutate(validGRE4Config(), func(c *NodeGREConfig) { c.Interface = "eth0" }),
			wantSub: "reserved",
		},
		{
			name:    "reserved_iface_xray0",
			cfg:     mutate(validGRE4Config(), func(c *NodeGREConfig) { c.Interface = "xray0" }),
			wantSub: "reserved",
		},
		{
			name:    "reserved_iface_docker0",
			cfg:     mutate(validGRE4Config(), func(c *NodeGREConfig) { c.Interface = "docker0" }),
			wantSub: "reserved",
		},
		{
			name:    "iface_too_long",
			cfg:     mutate(validGRE4Config(), func(c *NodeGREConfig) { c.Interface = "dnsgre1234567890" }),
			wantSub: "invalid GRE interface name",
		},
		{
			name:    "iface_shell_chars",
			cfg:     mutate(validGRE4Config(), func(c *NodeGREConfig) { c.Interface = "gre1;id" }),
			wantSub: "invalid GRE interface name",
		},
		{
			name:    "gre4_with_ipv6_outer",
			cfg:     mutate(validGRE4Config(), func(c *NodeGREConfig) { c.PanelOuterIP = "2001:db8::1" }),
			wantSub: "must be an IPv4 address",
		},
		{
			name:    "gre6_with_ipv4_outer",
			cfg:     mutate(validGRE6Config(), func(c *NodeGREConfig) { c.NodeOuterIP = "198.51.100.1" }),
			wantSub: "must be an IPv6 address",
		},
		{
			name:    "gre6_with_v4mapped_v6_outer",
			cfg:     mutate(validGRE6Config(), func(c *NodeGREConfig) { c.PanelOuterIP = "::ffff:203.0.113.1" }),
			wantSub: "IPv4-mapped",
		},
		{
			name:    "outer_loopback",
			cfg:     mutate(validGRE4Config(), func(c *NodeGREConfig) { c.PanelOuterIP = "127.0.0.1" }),
			wantSub: "loopback",
		},
		{
			name:    "outer_unspecified",
			cfg:     mutate(validGRE4Config(), func(c *NodeGREConfig) { c.NodeOuterIP = "0.0.0.0" }),
			wantSub: "unspecified",
		},
		{
			name:    "outer_multicast",
			cfg:     mutate(validGRE4Config(), func(c *NodeGREConfig) { c.NodeOuterIP = "224.0.0.1" }),
			wantSub: "multicast",
		},
		{
			name:    "outer_v6_link_local",
			cfg:     mutate(validGRE6Config(), func(c *NodeGREConfig) { c.PanelOuterIP = "fe80::1" }),
			wantSub: "link-local",
		},
		{
			name:    "outer_equal",
			cfg:     mutate(validGRE4Config(), func(c *NodeGREConfig) { c.NodeOuterIP = c.PanelOuterIP }),
			wantSub: "distinct",
		},
		{
			name:    "inner_family_mismatch",
			cfg:     mutate(validGRE4Config(), func(c *NodeGREConfig) { c.NodeInnerIP = "fd00::2" }),
			wantSub: "same IP family",
		},
		{
			name:    "inner_equal",
			cfg:     mutate(validGRE4Config(), func(c *NodeGREConfig) { c.NodeInnerIP = c.PanelInnerIP }),
			wantSub: "distinct",
		},
		{
			name:    "inner_different_subnet",
			cfg:     mutate(validGRE4Config(), func(c *NodeGREConfig) { c.NodeInnerIP = "10.250.2.5" }),
			wantSub: "same /30 subnet",
		},
		{
			name:    "inner_network_addr",
			cfg:     mutate(validGRE4Config(), func(c *NodeGREConfig) { c.PanelInnerIP = "10.250.2.0" }),
			wantSub: "network or broadcast",
		},
		{
			name:    "inner_broadcast_addr",
			cfg:     mutate(validGRE4Config(), func(c *NodeGREConfig) { c.NodeInnerIP = "10.250.2.3" }),
			wantSub: "network or broadcast",
		},
		{
			name: "routing_loop_panel_outer_in_inner_v4",
			cfg: mutate(validGRE4Config(), func(c *NodeGREConfig) {
				c.PanelInnerIP = "203.0.113.1"
				c.NodeInnerIP = "203.0.113.2"
				c.PrefixLen = 24
			}),
			wantSub: "routing loop",
		},
		{
			name: "routing_loop_node_outer_in_inner_v6",
			cfg: mutate(validGRE6Config(), func(c *NodeGREConfig) {
				c.PanelInnerIP = "2001:db8:2::1"
				c.NodeInnerIP = "2001:db8:2::3"
				c.PrefixLen = 64
			}),
			wantSub: "routing loop",
		},
		{
			name:    "mtu_too_low_gre4_v4",
			cfg:     mutate(validGRE4Config(), func(c *NodeGREConfig) { c.MTU = 575; c.MSS = 0 }),
			wantSub: "mtu must be between 576 and 1476",
		},
		{
			name:    "mtu_too_high_gre4_v4",
			cfg:     mutate(validGRE4Config(), func(c *NodeGREConfig) { c.MTU = 1477 }),
			wantSub: "mtu must be between 576 and 1476",
		},
		{
			name: "mtu_too_low_gre4_v6",
			cfg: mutate(validGRE4Config(), func(c *NodeGREConfig) {
				c.PanelInnerIP = "fd00::1"
				c.NodeInnerIP = "fd00::2"
				c.PrefixLen = 126
				c.MTU = 1279
				c.MSS = 0
			}),
			wantSub: "mtu must be between 1280 and 1476",
		},
		{
			name:    "mtu_too_high_gre6_v6",
			cfg:     mutate(validGRE6Config(), func(c *NodeGREConfig) { c.MTU = 1449 }),
			wantSub: "mtu must be between 1280 and 1448",
		},
		{
			name:    "ttl_zero",
			cfg:     mutate(validGRE4Config(), func(c *NodeGREConfig) { c.TTL = 0 }),
			wantSub: "ttl must be between 1 and 255",
		},
		{
			name:    "ttl_too_high",
			cfg:     mutate(validGRE4Config(), func(c *NodeGREConfig) { c.TTL = 256 }),
			wantSub: "ttl must be between 1 and 255",
		},
		{
			name:    "mss_too_high_v4",
			cfg:     mutate(validGRE4Config(), func(c *NodeGREConfig) { c.MTU = 1400; c.MSS = 1361 }),
			wantSub: "mss must be between 500 and 1360",
		},
		{
			name:    "mss_too_low_v6",
			cfg:     mutate(validGRE6Config(), func(c *NodeGREConfig) { c.MTU = 1380; c.MSS = 1219 }),
			wantSub: "mss must be between 1220 and 1320",
		},
		{
			name:    "invalid_fallback_mode",
			cfg:     mutate(validGRE4Config(), func(c *NodeGREConfig) { c.FallbackMode = "gre6" }),
			wantSub: "invalid fallback_mode",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.cfg.Validate()
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantSub)
			}
			if !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("error = %q, want substring %q", err.Error(), tc.wantSub)
			}
		})
	}
}

func TestNodeEffectiveMgmtModeAndAddr(t *testing.T) {
	n := Node{
		Addr:     "203.0.113.2",
		MgmtAddr: "203.0.113.99",
		MgmtMode: " GRE4 ",
		MgmtGRE: NodeGREConfig{
			NodeInnerIP: "10.250.2.2",
		},
	}
	if got := n.EffectiveMgmtMode(); got != MgmtModeGRE4 {
		t.Fatalf("EffectiveMgmtMode() = %q, want %q", got, MgmtModeGRE4)
	}
	if got := n.EffectiveMgmtAddr(); got != "10.250.2.2" {
		t.Fatalf("EffectiveMgmtAddr() = %q, want 10.250.2.2", got)
	}

	n.MgmtMode = "gre6"
	n.MgmtGRE.NodeInnerIP = "fd00:250::2"
	if got := n.EffectiveMgmtMode(); got != MgmtModeGRE6 {
		t.Fatalf("EffectiveMgmtMode() = %q, want %q", got, MgmtModeGRE6)
	}
	if got := n.EffectiveMgmtAddr(); got != "fd00:250::2" {
		t.Fatalf("EffectiveMgmtAddr() = %q, want fd00:250::2", got)
	}

	// Falls back to MgmtAddr when GRE inner IP is empty.
	n.MgmtGRE.NodeInnerIP = ""
	if got := n.EffectiveMgmtAddr(); got != "203.0.113.99" {
		t.Fatalf("EffectiveMgmtAddr() fallback = %q, want 203.0.113.99", got)
	}

	n.MgmtMode = "xray"
	if got := n.EffectiveMgmtMode(); got != MgmtModeXray {
		t.Fatalf("EffectiveMgmtMode() = %q, want xray", got)
	}

	n.MgmtMode = "unknown"
	n.MgmtAddr = ""
	if got := n.EffectiveMgmtMode(); got != MgmtModeDirect {
		t.Fatalf("EffectiveMgmtMode() = %q, want direct", got)
	}
	if got := n.EffectiveMgmtAddr(); got != "203.0.113.2" {
		t.Fatalf("EffectiveMgmtAddr() = %q, want 203.0.113.2", got)
	}
}
