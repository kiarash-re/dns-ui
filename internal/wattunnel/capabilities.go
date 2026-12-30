package wattunnel

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

type Carrier struct {
	Name            string `json:"name"`
	Category        string `json:"category"`
	DefaultMTU      int    `json:"default_mtu"`
	MaxMTU          int    `json:"max_mtu"`
	NeedsRawCap     bool   `json:"needs_raw_cap"`
	SupportsReverse bool   `json:"supports_reverse"`
	SupportsBond    bool   `json:"supports_bond"`
	Stability       string `json:"stability"`
	DefaultPort     int    `json:"default_port"`
	Description     string `json:"description"`
}

// v5.0.2 cmd/wattun/main.go and wat/{rawshape,udpshape}.go. DefaultPort
// is the engine listen default, or zero for carriers without a listener.
var carriers = []Carrier{
	{"icmp", "core", 640, 1400, true, true, true, "stable", 0, "ICMP requests and replies"},
	{"udp", "core", 1400, 1400, false, true, true, "stable", 4443, "UDP datagrams"},
	{"tcp", "core", 4096, 16384, false, true, true, "stable", 4443, "TCP connection pool"},
	{"tls", "core", 4096, 16384, false, true, true, "stable", 4443, "TLS 1.3 connection pool"},
	{"ws", "core", 4096, 16384, false, true, true, "stable", 4443, "WebSocket over HTTP"},
	{"wss", "core", 4096, 16384, false, true, true, "stable", 4443, "WebSocket over TLS"},
	{"h2", "core", 4096, 16384, false, true, true, "stable", 4443, "HTTP/2 over TLS"},
	{"h2c", "core", 4096, 16384, false, true, true, "stable", 4443, "Cleartext HTTP/2"},
	{"grpc", "core", 4096, 16384, false, true, true, "stable", 4443, "gRPC stream pool"},
	{"gre", "core", 1364, 1364, true, false, true, "stable", 0, "Raw GRE, IP protocol 47"},
	{"ipip", "core", 1372, 1372, true, false, true, "stable", 0, "IP encapsulation, IP protocol 4"},
	{"gre-tcp", "core", 4096, 16384, true, false, false, "experimental", 0, "TCP over a Linux GRE device, requires NET_ADMIN"},
	{"ipip-tcp", "core", 4096, 16384, true, false, false, "experimental", 0, "TCP over a Linux IPIP device, requires NET_ADMIN"},
	{"ptcp", "hop", 1340, 1340, true, false, false, "field_tested", 443, "Raw TCP with source port rotation"},
	{"spray", "hop", 1372, 1372, true, false, false, "field_tested", 41000, "Raw UDP with source and destination port rotation"},
	{"sit", "shaped_raw", 1360, 1360, true, false, false, "experimental", 0, "SIT framing"},
	{"6to4", "shaped_raw", 1360, 1360, true, false, false, "experimental", 0, "6to4 framing"},
	{"xfrm-ipsec", "shaped_raw", 1392, 1392, true, false, false, "experimental", 0, "ESP framing"},
	{"etherip", "shaped_raw", 1384, 1384, true, false, false, "experimental", 0, "EtherIP and Ethernet framing"},
	{"l2tpv3", "shaped_raw", 1396, 1396, true, false, false, "experimental", 0, "L2TPv3 session framing"},
	{"fou-gre", "shaped_udp", 1392, 1392, false, false, false, "experimental", 5555, "GRE over UDP framing"},
	{"gue-ipip", "shaped_udp", 1392, 1392, false, false, false, "experimental", 6080, "GUE over UDP framing"},
	{"vxlan", "shaped_udp", 1392, 1392, false, false, false, "experimental", 4789, "VXLAN framing"},
	{"geneve", "shaped_udp", 1392, 1392, false, false, false, "experimental", 6081, "Geneve framing"},
	{"dnscrypt-udp", "shaped_udp", 1326, 1326, false, false, false, "experimental", 443, "Padded DNSCrypt framing"},
	{"ntp-direct", "shaped_udp", 1336, 1336, false, false, false, "experimental", 123, "NTPv4 framing"},
	{"openvpn-dco", "shaped_udp", 1396, 1396, false, false, false, "experimental", 1194, "OpenVPN data framing"},
	{"srtp-direct", "shaped_udp", 1388, 1388, false, false, false, "experimental", 5004, "RTP framing"},
}

func Carriers() []Carrier { return slices.Clone(carriers) }

type CapabilityEntry struct {
	Feature           string `json:"feature"`
	UpstreamSupported bool   `json:"upstream_supported"`
	DNSUIStatus       string `json:"dns_ui_status"`
	Notes             string `json:"notes"`
}

func CapabilityMatrix() []CapabilityEntry {
	return []CapabilityEntry{
		{"carriers", true, "supported", "28 wire carriers, including Linux-only raw and kernel transports."},
		{"reverse", true, "supported", "ICMP, UDP and seven pool carriers, with one session."},
		{"tcp_forwarding", true, "supported", "Single ports, ranges and remapping."},
		{"udp_forwarding", true, "supported", "UDP and dual-protocol mappings with a 180s idle default."},
		{"bonding", true, "supported", "Balanced, active-backup, replicate and adaptive modes."},
		{"auto_test", true, "deferred", "Automatic carrier selection belongs to the upstream manager."},
		{"reconnection", true, "supported", "Engine session recovery and supervised process restarts."},
		{"hardware_profiles", true, "supported", "Engine tunes connections and sessions when left automatic."},
		{"health_metrics", true, "supported", "Loopback stats and speed tests."},
		{"scepter", true, "disabled", "Deferred. Pairing is explicitly disabled."},
		{"latch", true, "disabled", "Latch port is always zero."},
		{"web_panel", true, "disabled", "DNS-UI never starts the embedded web panel."},
	}
}

// Presets are config patches in wat/scepter.go, not engine flags.
var presetDefaults = map[string]map[string]string{
	"rst-fast":  {"fake-sni": "www.cloudflare.com", "fake-mode": "rst", "pool-rotate": "30m", "sessions": "4", "conns": "4"},
	"cf":        {"fake-sni": "www.cloudflare.com", "fake-mode": "rst"},
	"mci":       {"fake-sni": "mci.ir", "fake-mode": "rst", "pool-rotate": "30m", "pool-rotate-bytes": "500MB", "ech": "ladder", "governor": "true"},
	"irancell":  {"fake-sni": "irancell.ir", "fake-mode": "seq", "pool-rotate": "20m", "pool-rotate-bytes": "300MB", "ech": "ladder", "governor": "true"},
	"blackout":  {"fake-sni": "mci.ir", "fake-mode": "rst", "pool-rotate": "90s", "pool-rotate-bytes": "100MB", "ech": "ladder", "governor": "true"},
	"low-churn": {"fake-sni": "mci.ir", "fake-mode": "seq", "pool-rotate": "4h", "pool-rotate-bytes": "4GB", "ech": "auto", "governor": "true"},
	"stealth":   {"shape-data": "8", "noise": "med"},
	"plain":     {},
}

func Presets() []string {
	return []string{"rst-fast", "cf", "mci", "irancell", "blackout", "low-churn", "stealth", "plain"}
}
func ValidatePreset(name string) bool { _, ok := presetDefaults[name]; return ok }

type carrierLeg struct {
	Carrier
	id      string
	reverse bool
}

func (c Carrier) pool() bool { return c.SupportsReverse && c.Name != "udp" && c.Name != "icmp" }

func ValidateCarrierExpr(expr string, reverse bool) error {
	_, err := parseLegs(expr, reverse)
	return err
}

func parseLegs(expr string, reverse bool) ([]carrierLeg, error) {
	if expr == "fortress" {
		expr = "icmp+tcp+tls+wss+udp"
	}
	parts := strings.Split(expr, "+")
	seen := make(map[string]bool)
	var legs []carrierLeg
	var up, down bool
	for _, part := range parts {
		id, dir, suffix := strings.Cut(part, ":")
		base, rev := strings.CutSuffix(id, "-rev")
		i := slices.IndexFunc(carriers, func(c Carrier) bool { return c.Name == base })
		if i < 0 || seen[id] || (rev && !carriers[i].pool()) {
			return nil, errors.New("unknown or duplicate carrier")
		}
		c := carriers[i]
		seen[id] = true
		if reverse && !c.SupportsReverse {
			return nil, fmt.Errorf("%s does not support reverse mode", base)
		}
		if len(parts) > 1 && !c.SupportsBond {
			return nil, fmt.Errorf("%s cannot be bonded", base)
		}
		if suffix && (dir != "up" && (dir != "down" || id != "udp")) {
			return nil, errors.New("invalid bond direction")
		}
		up = up || dir != "down"
		down = down || dir != "up"
		legs = append(legs, carrierLeg{c, id, reverse || rev})
	}
	if !up || !down {
		return nil, errors.New("carrier expression must support both directions")
	}
	return legs, nil
}
