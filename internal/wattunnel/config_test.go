package wattunnel

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
)

func tunnelFixture() TunnelConfig {
	return TunnelConfig{Name: "edge_1", Mode: ModeClient, Key: "sensitive-tunnel-key==", Carrier: "tls", Peer: "example.org:443", MetricsAddr: "127.0.0.1:19212", Ports: []string{"8000:80", "51820/udp"}}
}

func TestParsePortSpec(t *testing.T) {
	for _, s := range []string{"1", "65535/tcp", "53/udp", "80:8080/both", "1-10:11-20/tcp+udp", "9/UDP+TCP", "2/tcpudp", "100-200/udptcp"} {
		if err := ParsePortSpec(s); err != nil {
			t.Errorf("%q: %v", s, err)
		}
	}
	for _, s := range []string{"", "0", "65536", "+1", "-1", "4-2", "2-4:5", "4:5-7", "1:2:3", "9/", "80@host", "8/icmp", "8//tcp", "8:0", "1-2:3-65536", "1\nkey: foo", "80 #comment", " 80", "80\r", "80\t", "80,443", "80:udp"} {
		if ParsePortSpec(s) == nil {
			t.Errorf("accepted %q", s)
		}
	}
}

func TestRenderConfig(t *testing.T) {
	cfg := tunnelFixture()
	cfg.Carrier = "tls+tls-rev+udp"
	cfg.PerLegPeers = map[string]string{"tls": "host.test:123", "udp": "[::1]:234"}
	cfg.PerLegListens = map[string]string{"tls-rev": ":567"}
	cfg.PerLegSrcIPs = map[string]string{"tls": "192.0.2.2", "udp": "::1"}
	cfg.Preset = "rst-fast"
	cfg.Fingerprint = "chrome"
	cfg.BondMode = "adaptive"
	rendered, err := RenderConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{"pairing: false", "latch-port: 0", "metrics: 127.0.0.1:19212", "udp-idle: 180s", "ports:\n  - 8000:80\n  - 51820/udp", "key: " + cfg.Key, "fp: chrome", "fake-mode: rst", "listen-tls-rev: :567", "src-ip-udp: ::1", "peer-tls: host.test:123"} {
		if !strings.Contains(rendered, v+"\n") {
			t.Errorf("missing %q", v)
		}
	}
	var keys []string
	for line := range strings.SplitSeq(rendered, "\n") {
		if line != "" && line[0] != ' ' {
			k, _, _ := strings.Cut(line, ":")
			keys = append(keys, k)
		}
	}
	if !slices.IsSorted(keys) || slices.Contains(keys, "preset") || slices.Contains(keys, "sessions") || slices.Contains(keys, "panel") {
		t.Error(keys)
	}
	want := fmt.Sprintf("%x", sha256.Sum256([]byte(rendered)))
	for range 20 {
		if got, err := ConfigHash(cfg); err != nil || got != want {
			t.Fatal(got, err)
		}
	}
	b, err := json.Marshal(cfg)
	if err != nil || strings.Contains(string(b), cfg.Key) {
		t.Fatal("secret in JSON")
	}
	cfg.Key = "different"
	if got, _ := ConfigHash(cfg); got == want {
		t.Error("rotation did not change hash")
	}
}

func TestValidateTunnelConfig(t *testing.T) {
	bad := []func(*TunnelConfig){
		func(c *TunnelConfig) { c.Name = "../a" }, func(c *TunnelConfig) { c.Name = "_start" }, func(c *TunnelConfig) { c.Name = strings.Repeat("x", 49) },
		func(c *TunnelConfig) { c.Mode = "panel" }, func(c *TunnelConfig) { c.Key = "" }, func(c *TunnelConfig) { c.Key += "\npairing: true" },
		func(c *TunnelConfig) { c.Carrier = "tcp+bad" }, func(c *TunnelConfig) { c.MTU = 255 }, func(c *TunnelConfig) { c.MTU = 16385 },
		func(c *TunnelConfig) { c.Carrier = "vxlan"; c.MTU = 1393 }, func(c *TunnelConfig) { c.BondMode = "balance" },
		func(c *TunnelConfig) { c.Peer = "" }, func(c *TunnelConfig) { c.Peer = "host:65536" }, func(c *TunnelConfig) { c.Peer = "host:123\nkey: z" },
		func(c *TunnelConfig) { c.Listen = ":0" }, func(c *TunnelConfig) { c.Bind = "127.0.0.1:80" }, func(c *TunnelConfig) { c.SrcIP = "1.2.3.400" },
		func(c *TunnelConfig) { c.MetricsAddr = "localhost:6000" }, func(c *TunnelConfig) { c.MetricsAddr = "127.0.0.1:0" },
		func(c *TunnelConfig) { c.MetricsAddr = "0.0.0.0:80" }, func(c *TunnelConfig) { c.MetricsAddr = "127.0.0.1:1@host:80" },
		func(c *TunnelConfig) { c.Reverse = true; c.Listen = ":20"; c.Sessions = 0 }, func(c *TunnelConfig) { c.Reverse = true; c.Listen = ":20"; c.Sessions = 2 },
		func(c *TunnelConfig) { c.UDPIdle = "200ms" }, func(c *TunnelConfig) { c.Ports = []string{"1-3/both", "2/udp"} },
		func(c *TunnelConfig) { c.Ports = []string{"443\nlatch-port: 222"} }, func(c *TunnelConfig) { c.Path = "/foo\u2028pairing:true" },
		func(c *TunnelConfig) { c.PerLegPeers = map[string]string{"tcp": "example.org:44"} }, func(c *TunnelConfig) { c.PerLegListens = map[string]string{"tls\npanel": ":80"} },
		func(c *TunnelConfig) { c.PerLegSrcIPs = map[string]string{"tls": "127.0.0.1\nconfig:x"} },
		func(c *TunnelConfig) { c.Preset = "invalid" }, func(c *TunnelConfig) { c.AllowClients = []string{"10.0.0.1/99"} },
		func(c *TunnelConfig) { c.SNI = "x\x00" }, func(c *TunnelConfig) { c.Host = "host #comment" }, func(c *TunnelConfig) { c.FakeMode = "bogus" },
	}
	for i, mutate := range bad {
		c := tunnelFixture()
		mutate(&c)
		if data, err := RenderConfig(c); err == nil || data != "" || strings.Contains(err.Error(), "sensitive-tunnel-key") {
			t.Errorf("invalid case %d was accepted or leaked the key", i)
		}
	}
}

func TestServerAndReverseConfig(t *testing.T) {
	cfg := tunnelFixture()
	cfg.Mode = ModeServer
	cfg.Peer = ""
	cfg.Listen = ":443"
	cfg.AllowClients = []string{"192.0.2.0/24", "2001:db8::1"}
	cfg.Ports = nil
	b, err := RenderConfig(cfg)
	if err != nil || !strings.Contains(b, "ports:\n") || !strings.Contains(b, "allow-clients: 192.0.2.0/24,2001:db8::1\n") {
		t.Fatal("server allowlist", err)
	}
	cfg.AllowClients = nil
	cfg.Reverse = true
	cfg.Sessions = 1
	cfg.Peer = "[::1]:443"
	cfg.Listen = ""
	cfg.Preset = "rst-fast"
	if b, err := RenderConfig(cfg); err != nil || !strings.Contains(b, "sessions: 1\n") {
		t.Fatal("reverse preset", err)
	}
	cfg.Carrier = "icmp"
	cfg.Peer = "192.0.2.2"
	if err := ValidateTunnelConfig(cfg); err != nil {
		t.Fatal(err)
	}
}

func TestReverseICMPPeer(t *testing.T) {
	c := tunnelFixture()
	c.Carrier = "icmp"
	c.Reverse = true
	c.Sessions = 1
	c.Peer = ""
	if ValidateTunnelConfig(c) == nil {
		t.Fatal("missing ICMP reply destination accepted")
	}
	c.Peer = "192.0.2.1"
	if err := ValidateTunnelConfig(c); err != nil {
		t.Fatal(err)
	}
}
