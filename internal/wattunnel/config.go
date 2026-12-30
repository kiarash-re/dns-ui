package wattunnel

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"maps"
	"math"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

var (
	tunnelName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$`)
	hostLabel  = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)
	byteCount  = regexp.MustCompile(`(?i)^[0-9]+([.][0-9]+)?[kmg]?b?$`)
)

// SanitizeScalar rejects values the engine could reinterpret as comments,
// quoting, whitespace or additional keys. Never echo a rejected value.
func SanitizeScalar(val string) error {
	for _, r := range val {
		if r < '!' || r > '~' || strings.ContainsRune("#'\"\\", r) {
			return errors.New("unsafe WatTunnel scalar")
		}
	}
	return nil
}

func portNumber(s string) int {
	if len(s) == 0 || len(s) > 5 {
		return 0
	}
	p, err := strconv.ParseUint(s, 10, 16)
	if err != nil {
		return 0
	}
	return int(p)
}

func portRange(s string) (int, int) {
	a, b, ranged := strings.Cut(s, "-")
	lo := portNumber(a)
	if !ranged {
		return lo, lo
	}
	hi := portNumber(b)
	if hi < lo {
		return 0, 0
	}
	return lo, hi
}

const (
	forwardTCP = 1
	forwardUDP = 2
)

func portSpec(s string) (lo, hi, proto int, err error) {
	ports, suffix, hasSuffix := strings.Cut(s, "/")
	proto = forwardTCP
	if hasSuffix {
		switch strings.ToLower(suffix) {
		case "tcp":
		case "udp":
			proto = forwardUDP
		case "both", "tcp+udp", "udp+tcp", "tcpudp", "udptcp":
			proto = forwardTCP | forwardUDP
		default:
			return 0, 0, 0, errors.New("invalid forwarding protocol")
		}
	}
	listen, target, mapped := strings.Cut(ports, ":")
	lo, hi = portRange(listen)
	if lo == 0 {
		return 0, 0, 0, errors.New("invalid listen port range")
	}
	if mapped {
		a, b := portRange(target)
		if a == 0 || b-a != hi-lo {
			return 0, 0, 0, errors.New("invalid or mismatched target port range")
		}
	}
	return lo, hi, proto, nil
}

func ParsePortSpec(spec string) error {
	_, _, _, err := portSpec(spec)
	return err
}

func validMetrics(addr string) bool {
	port, ok := strings.CutPrefix(addr, "127.0.0.1:")
	return ok && portNumber(port) > 0 && port[0] != '0'
}

func validHost(host string) bool {
	if net.ParseIP(host) != nil {
		return true
	}
	if len(host) > 253 || strings.Trim(host, ".0123456789") == "" {
		return false
	}
	for _, s := range strings.Split(strings.TrimSuffix(host, "."), ".") {
		if !hostLabel.MatchString(s) {
			return false
		}
	}
	return true
}

func validEndpoint(addr string, listen, spray bool) bool {
	host, port, err := net.SplitHostPort(addr)
	if err != nil || !(listen && host == "" || validHost(host)) {
		return false
	}
	if spray {
		lo, _ := portRange(port)
		return lo != 0
	}
	return portNumber(port) != 0
}

func validPeer(leg carrierLeg, addr string) bool {
	if leg.DefaultPort == 0 {
		return net.ParseIP(addr).To4() != nil
	}
	if (leg.Category == "shaped_udp" || leg.Category == "hop") && validHost(addr) {
		return true
	}
	if !leg.pool() && strings.Contains(addr, ",") {
		return false
	}
	for _, a := range strings.Split(addr, ",") {
		if !validEndpoint(a, false, leg.Name == "spray") {
			return false
		}
	}
	return true
}

func validateLegs(cfg TunnelConfig, legs []carrierLeg) error {
	ids := make(map[string]bool)
	for _, leg := range legs {
		ids[leg.id] = true
	}
	for _, overrides := range []map[string]string{cfg.PerLegPeers, cfg.PerLegListens, cfg.PerLegSrcIPs} {
		for id, value := range overrides {
			if !ids[id] || value == "" || SanitizeScalar(value) != nil {
				return errors.New("invalid per-leg override")
			}
		}
	}
	if cfg.Peer != "" && !slices.ContainsFunc(legs, func(l carrierLeg) bool { return validPeer(l, cfg.Peer) }) {
		return errors.New("invalid peer")
	}
	if cfg.Listen != "" && !validEndpoint(cfg.Listen, true, cfg.Carrier == "spray") {
		return errors.New("invalid listen address")
	}
	for _, leg := range legs {
		if cfg.MTU != 0 && (cfg.MTU < 256 || cfg.MTU > leg.MaxMTU) {
			return fmt.Errorf("MTU outside 256..%d for %s", leg.MaxMTU, leg.Name)
		}
		if cfg.Sessions > 1 && (leg.reverse || len(legs) > 1 || !(leg.pool() || leg.Name == "udp" || strings.HasSuffix(leg.Name, "-tcp"))) {
			return errors.New("carrier requires a single session")
		}
		if len(cfg.AllowClients) > 0 && (cfg.Mode != ModeServer || leg.reverse || cfg.SNI != "" || leg.pool() && leg.Name != "tcp" && leg.Name != "tls") {
			return errors.New("allow-clients needs a direct non-CDN server")
		}
		if leg.reverse && (cfg.FakeMode == "sum" || cfg.FakeMode == "seqsum") {
			return errors.New("invalid reverse fake mode")
		}
		src := cfg.PerLegSrcIPs[leg.id]
		if src == "" {
			src = cfg.SrcIP
		}
		if src != "" && (net.ParseIP(src) == nil || leg.NeedsRawCap && net.ParseIP(src).To4() == nil) {
			return errors.New("invalid per-leg source IP")
		}
		dial := (cfg.Mode == ModeClient) != leg.reverse
		// The ICMP client always needs the destination of its replies.
		needsPeer := dial || leg.Name == "icmp" && cfg.Mode == ModeClient
		peer := cfg.PerLegPeers[leg.id]
		if peer == "" && needsPeer {
			peer = cfg.Peer
		}
		if (peer != "" || needsPeer) && !validPeer(leg, peer) {
			return fmt.Errorf("missing or invalid peer for %s", leg.id)
		}
		lis := cfg.PerLegListens[leg.id]
		if leg.DefaultPort == 0 {
			if lis != "" || len(legs) == 1 && cfg.Listen != "" {
				return fmt.Errorf("%s has no listener address", leg.id)
			}
			continue
		}
		if lis != "" && !validEndpoint(lis, true, leg.Name == "spray") {
			return errors.New("invalid per-leg listen address")
		}
		if !dial && lis == "" && cfg.Listen == "" && cfg.Carrier != "fortress" && leg.Category != "shaped_udp" {
			return fmt.Errorf("missing listen address for %s", leg.id)
		}
	}
	return nil
}

func ValidateTunnelConfig(cfg TunnelConfig) error {
	if !tunnelName.MatchString(cfg.Name) {
		return errors.New("invalid tunnel name")
	}
	if cfg.Mode != ModeClient && cfg.Mode != ModeServer {
		return errors.New("invalid tunnel mode")
	}
	if cfg.Key == "" || SanitizeScalar(cfg.Key) != nil {
		return errors.New("missing or invalid tunnel key")
	}
	if !validMetrics(cfg.MetricsAddr) {
		return errors.New("metrics must be 127.0.0.1:<port>")
	}
	if cfg.Preset != "" && !ValidatePreset(cfg.Preset) {
		return errors.New("unknown preset")
	}
	if cfg.Reverse && cfg.Sessions != 1 {
		return errors.New("reverse requires sessions=1")
	}
	if cfg.Sessions < 0 || cfg.Sessions > 16 || cfg.Conns < 0 || cfg.Lanes < 0 || cfg.MaxMbps < 0 || math.IsNaN(cfg.MaxMbps) || math.IsInf(cfg.MaxMbps, 0) {
		return errors.New("invalid session, connection, lane or bandwidth setting")
	}
	if cfg.Bind != "" && net.ParseIP(cfg.Bind) == nil || cfg.SrcIP != "" && net.ParseIP(cfg.SrcIP) == nil {
		return errors.New("invalid bind or source IP")
	}
	for _, a := range cfg.AllowClients {
		if _, err := netip.ParsePrefix(a); err != nil && net.ParseIP(a) == nil {
			return errors.New("invalid allowed client IP or prefix")
		}
	}
	legs, err := parseLegs(cfg.Carrier, cfg.Reverse)
	if err != nil {
		return err
	}
	if err := validateLegs(cfg, legs); err != nil {
		return err
	}
	for _, v := range []string{cfg.Peer, cfg.Listen, cfg.SNI, cfg.Host, cfg.Path, cfg.ECH, cfg.FakeSNI, cfg.PoolRotate, cfg.PoolRotateBytes, cfg.UDPIdle, cfg.Decoy} {
		if err := SanitizeScalar(v); err != nil {
			return err
		}
	}
	for _, option := range []struct{ name, value, choices string }{
		{"bond mode", cfg.BondMode, "balanced active-backup replicate adaptive"},
		{"fingerprint", cfg.Fingerprint, "go chrome firefox safari edge random"},
		{"fake mode", cfg.FakeMode, "seq ttl sum seqsum rst split hlen0 fakeip synrst paws all ff auto"},
		{"fec", cfg.FEC, "off auto"}, {"noise", cfg.Noise, "off low med custom"}, {"tcp-cc", cfg.TCPCC, "bbr system"},
	} {
		if option.value != "" && !slices.Contains(strings.Fields(option.choices), option.value) {
			return fmt.Errorf("invalid %s", option.name)
		}
	}
	if cfg.UDPIdle != "" {
		if d, e := time.ParseDuration(cfg.UDPIdle); e != nil || d < time.Second {
			return errors.New("udp-idle must be at least one second")
		}
	}
	if cfg.PoolRotate != "" {
		d, e := time.ParseDuration(cfg.PoolRotate)
		_, secondsErr := strconv.ParseUint(cfg.PoolRotate, 10, 32)
		if e != nil && secondsErr != nil || d < 0 {
			return errors.New("invalid pool rotation duration")
		}
	}
	if cfg.PoolRotateBytes != "" && !byteCount.MatchString(cfg.PoolRotateBytes) {
		return errors.New("invalid pool rotation size")
	}
	if cfg.Decoy != "" {
		u, e := url.Parse(cfg.Decoy)
		if e != nil || (u.Scheme != "http" && u.Scheme != "https") || !validHost(u.Hostname()) || u.User != nil {
			return errors.New("invalid decoy URL")
		}
	}
	if cfg.Path != "" && !strings.HasPrefix(cfg.Path, "/") {
		return errors.New("path must start with /")
	}
	if cfg.SNI != "" && !validHost(cfg.SNI) || cfg.FakeSNI != "" && !validHost(cfg.FakeSNI) || cfg.Host != "" && !validHost(cfg.Host) && !validEndpoint(cfg.Host, false, false) {
		return errors.New("invalid host or SNI")
	}
	switch cfg.ECH {
	case "", "off", "auto", "ladder":
	default:
		if _, err := base64.StdEncoding.DecodeString(cfg.ECH); err != nil {
			return errors.New("invalid ECH setting")
		}
	}
	var used [65536]byte
	for _, s := range cfg.Ports {
		lo, hi, proto, err := portSpec(s)
		if err != nil {
			return err
		}
		for p := lo; p <= hi; p++ {
			if used[p]&byte(proto) != 0 {
				return errors.New("duplicate listen port and protocol")
			}
			used[p] |= byte(proto)
		}
	}
	return nil
}

// RenderConfig returns secret-bearing engine input. The manager runs with
// its private directory as cwd so state-dir stays independent of dataDir.
func RenderConfig(cfg TunnelConfig) (string, error) {
	if err := ValidateTunnelConfig(cfg); err != nil {
		return "", err
	}
	values := map[string]string{
		"mode": string(cfg.Mode), "key": cfg.Key, "carrier": cfg.Carrier,
		"peer": cfg.Peer, "listen": cfg.Listen, "bind": cfg.Bind, "src-ip": cfg.SrcIP,
		"bond-mode": cfg.BondMode, "udp-idle": cfg.UDPIdle, "metrics": cfg.MetricsAddr,
		"pairing": "false", "latch-port": "0", "state-dir": "state",
		"sni": cfg.SNI, "host": cfg.Host, "path": cfg.Path, "fp": cfg.Fingerprint, "ech": cfg.ECH,
		"fake-sni": cfg.FakeSNI, "fake-mode": cfg.FakeMode, "pool-rotate": cfg.PoolRotate,
		"pool-rotate-bytes": cfg.PoolRotateBytes, "fec": cfg.FEC, "noise": cfg.Noise,
		"shape": strconv.FormatBool(cfg.Shape), "decoy": cfg.Decoy, "tcp-cc": cfg.TCPCC,
		"allow-clients": strings.Join(cfg.AllowClients, ","), "ports": "",
	}
	for k, v := range map[string]bool{"reverse": cfg.Reverse, "repair": cfg.Repair, "mtu-adapt": cfg.MTUAdapt, "probe-guard": cfg.ProbeGuard} {
		if v {
			values[k] = "true"
		}
	}
	for k, v := range map[string]int{"mtu": cfg.MTU, "lanes": cfg.Lanes, "conns": cfg.Conns, "sessions": cfg.Sessions} {
		if v > 0 {
			values[k] = strconv.Itoa(v)
		}
	}
	if cfg.MaxMbps > 0 {
		values["max-mbps"] = strconv.FormatFloat(cfg.MaxMbps, 'f', -1, 64)
	}
	for k, v := range presetDefaults[cfg.Preset] {
		if k == "sessions" && (cfg.Mode != ModeClient || cfg.Reverse || !slices.Contains([]string{"udp", "tcp", "tls", "ws", "wss", "grpc", "h2", "h2c"}, cfg.Carrier)) {
			continue
		}
		if values[k] == "" {
			values[k] = v
		}
	}
	for prefix, overrides := range map[string]map[string]string{"peer-": cfg.PerLegPeers, "listen-": cfg.PerLegListens, "src-ip-": cfg.PerLegSrcIPs} {
		for id, v := range overrides {
			values[prefix+id] = v
		}
	}
	for _, s := range cfg.Ports {
		_, _, proto, _ := portSpec(s)
		if proto&forwardUDP != 0 && cfg.UDPIdle == "" {
			values["udp-idle"] = "180s"
			break
		}
	}
	var b strings.Builder
	for _, k := range slices.Sorted(maps.Keys(values)) {
		if k == "ports" {
			// Omitting ports entirely would allow every server target port.
			b.WriteString("ports:\n")
			for _, p := range cfg.Ports {
				fmt.Fprintf(&b, "  - %s\n", p)
			}
		} else if v := values[k]; v != "" {
			fmt.Fprintf(&b, "%s: %s\n", k, v)
		}
	}
	return b.String(), nil
}

func ConfigHash(cfg TunnelConfig) (string, error) {
	data, err := RenderConfig(cfg)
	if err != nil {
		return "", err
	}
	return configDigest(data), nil
}

func configDigest(data string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(data))) }
