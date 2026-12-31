package panel

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/node"
	"github.com/Sir-MmD/dns-ui/internal/store"
	"github.com/Sir-MmD/dns-ui/internal/wattunnel"
)

const (
	maxWat1URILen              = 8192
	externalExitPSKPlaceholder = "<YOUR_WATTUNNEL_PSK>"
)

// ParsedWat1 holds the validated fields extracted from a wat1: provisioning URI.
// PSK is intentionally omitted from JSON serialization so GET/POST parse endpoints
// never expose the raw secret.
type ParsedWat1 struct {
	Endpoint    string `json:"endpoint"`
	Carrier     string `json:"carrier,omitempty"`
	PSK         string `json:"-"`
	HasPSK      bool   `json:"has_psk"`
	Reverse     bool   `json:"reverse,omitempty"`
	SNI         string `json:"sni,omitempty"`
	Host        string `json:"host,omitempty"`
	Path        string `json:"path,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"`
	WGPub       string `json:"wg_pub,omitempty"`
}

// ExternalExitSnippet provides copyable server-side WatTunnel and WireGuard
// configuration for an operator-managed external exit. Raw PSKs are never
// included; <YOUR_WATTUNNEL_PSK> is always rendered as a placeholder.
type ExternalExitSnippet struct {
	TunnelID         int64    `json:"tunnel_id"`
	TunnelName       string   `json:"tunnel_name"`
	Endpoint         string   `json:"endpoint"`
	Carrier          string   `json:"carrier"`
	WGIface          string   `json:"wg_iface"`
	WGListenPort     int      `json:"wg_listen_port"`
	IPv6Enabled      bool     `json:"ipv6_enabled"`
	WatTunnelConfig  string   `json:"wattunnel_config"`
	WatTunnelCommand string   `json:"wattunnel_command"`
	WireGuardConfig  string   `json:"wireguard_config"`
	FirewallCommands string   `json:"firewall_commands"`
	Notes            []string `json:"notes"`
}

// ParseWat1URI parses and strictly validates a wat1: URI in either base64/URL-safe
// JSON form or query-style form (wat1://host:port?... or wat1:endpoint=...&...).
// It never includes the raw URI or PSK in returned errors.
func ParseWat1URI(uri string) (*ParsedWat1, error) {
	for _, r := range uri {
		if r < 0x20 || r == 0x7f {
			return nil, errors.New("wat1 URI contains control characters")
		}
	}
	raw := strings.TrimSpace(uri)
	if raw == "" {
		return nil, errors.New("wat1 URI is required")
	}
	if len(raw) > maxWat1URILen {
		return nil, errors.New("wat1 URI exceeds maximum allowed length")
	}
	for _, r := range raw {
		if r < '!' || r > '~' {
			return nil, errors.New("wat1 URI contains whitespace or unsafe characters")
		}
	}
	if len(raw) < 5 || !strings.EqualFold(raw[:5], "wat1:") {
		return nil, errors.New("URI must use the wat1: scheme")
	}
	body := raw[5:]
	if body == "" {
		return nil, errors.New("wat1 URI payload is empty")
	}

	var parsed *ParsedWat1
	var err error
	switch {
	case strings.HasPrefix(body, "//"):
		u, parseErr := url.Parse("wat1:" + body)
		if parseErr != nil {
			return nil, errors.New("malformed wat1 URL")
		}
		parsed, err = parseWat1Query(u.Host, u.RawQuery)
	case strings.HasPrefix(body, "?"):
		parsed, err = parseWat1Query("", body[1:])
	case strings.Contains(body, "?"):
		hostPart, qPart, _ := strings.Cut(body, "?")
		parsed, err = parseWat1Query(hostPart, qPart)
	case looksLikeWat1Query(body):
		parsed, err = parseWat1Query("", body)
	default:
		decoded, decErr := decodeWat1Base64(body)
		if decErr != nil {
			return nil, errors.New("invalid wat1 base64 payload")
		}
		trimmed := strings.TrimSpace(string(decoded))
		if strings.HasPrefix(trimmed, "{") {
			parsed, err = parseWat1JSON([]byte(trimmed))
		} else if strings.Contains(trimmed, "=") {
			parsed, err = parseWat1Query("", trimmed)
		} else {
			return nil, errors.New("unsupported wat1 payload format")
		}
	}
	if err != nil {
		return nil, err
	}
	if err := parsed.validate(); err != nil {
		return nil, err
	}
	return parsed, nil
}

func looksLikeWat1Query(s string) bool {
	if strings.Contains(s, "&") {
		return true
	}
	lower := strings.ToLower(s)
	for _, prefix := range []string{"endpoint=", "peer=", "addr=", "server=", "carrier=", "psk=", "key=", "wg_pub="} {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	return false
}

func decodeWat1Base64(s string) ([]byte, error) {
	for _, enc := range []*base64.Encoding{
		base64.RawURLEncoding,
		base64.URLEncoding,
		base64.RawStdEncoding,
		base64.StdEncoding,
	} {
		b, err := enc.DecodeString(s)
		if err == nil && len(b) > 0 && len(b) <= maxWat1URILen {
			return b, nil
		}
	}
	return nil, errors.New("base64 decode failed")
}

func parseWat1JSON(data []byte) (*ParsedWat1, error) {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil || raw == nil {
		return nil, errors.New("invalid wat1 JSON payload")
	}
	getStr := func(keys ...string) (string, error) {
		for _, k := range keys {
			v, ok := raw[k]
			if !ok {
				continue
			}
			if string(v) == "null" {
				continue
			}
			var s string
			if err := json.Unmarshal(v, &s); err != nil {
				return "", fmt.Errorf("invalid wat1 field %s", k)
			}
			if s != "" {
				return strings.TrimSpace(s), nil
			}
		}
		return "", nil
	}
	getBool := func(keys ...string) (bool, error) {
		for _, k := range keys {
			v, ok := raw[k]
			if !ok || string(v) == "null" {
				continue
			}
			var b bool
			if err := json.Unmarshal(v, &b); err == nil {
				return b, nil
			}
			var s string
			if err := json.Unmarshal(v, &s); err == nil {
				parsed, err := strconv.ParseBool(strings.TrimSpace(s))
				if err == nil {
					return parsed, nil
				}
			}
			return false, fmt.Errorf("invalid wat1 boolean field %s", k)
		}
		return false, nil
	}

	out := &ParsedWat1{}
	var err error
	if out.Endpoint, err = getStr("endpoint", "peer", "addr", "server"); err != nil {
		return nil, err
	}
	if out.Carrier, err = getStr("carrier", "c"); err != nil {
		return nil, err
	}
	if out.PSK, err = getStr("psk", "key", "k"); err != nil {
		return nil, err
	}
	if out.Reverse, err = getBool("reverse", "rev"); err != nil {
		return nil, err
	}
	if out.SNI, err = getStr("sni"); err != nil {
		return nil, err
	}
	if out.Host, err = getStr("host"); err != nil {
		return nil, err
	}
	if out.Path, err = getStr("path"); err != nil {
		return nil, err
	}
	if out.Fingerprint, err = getStr("fingerprint", "fp"); err != nil {
		return nil, err
	}
	if out.WGPub, err = getStr("wg_pub", "wg_public_key", "wg_exit_pub"); err != nil {
		return nil, err
	}
	out.HasPSK = out.PSK != ""
	return out, nil
}

func parseWat1Query(hostEndpoint, rawQuery string) (*ParsedWat1, error) {
	vals, err := url.ParseQuery(rawQuery)
	if err != nil {
		return nil, errors.New("malformed wat1 query parameters")
	}
	first := func(keys ...string) string {
		for _, k := range keys {
			if v := strings.TrimSpace(vals.Get(k)); v != "" {
				return v
			}
		}
		return ""
	}
	out := &ParsedWat1{
		Endpoint:    strings.TrimSpace(hostEndpoint),
		Carrier:     first("carrier", "c"),
		PSK:         first("psk", "key", "k"),
		SNI:         first("sni"),
		Host:        first("host"),
		Path:        first("path"),
		Fingerprint: first("fingerprint", "fp"),
		WGPub:       first("wg_pub", "wg_public_key", "wg_exit_pub"),
	}
	if ep := first("endpoint", "peer", "addr", "server"); ep != "" {
		out.Endpoint = ep
	}
	if rev := first("reverse", "rev"); rev != "" {
		b, err := strconv.ParseBool(rev)
		if err != nil {
			return nil, errors.New("invalid wat1 reverse value")
		}
		out.Reverse = b
	}
	out.HasPSK = out.PSK != ""
	return out, nil
}

var validWat1Fingerprints = []string{"go", "chrome", "firefox", "safari", "edge", "random"}

func (p *ParsedWat1) validate() error {
	if err := store.ValidateExternalEndpoint(p.Endpoint); err != nil {
		return err
	}
	if p.Carrier != "" && p.Carrier != "auto" {
		if err := wattunnel.ValidateCarrierExpr(p.Carrier, p.Reverse); err != nil {
			return err
		}
	}
	if p.PSK != "" {
		if len(p.PSK) > 512 || wattunnel.SanitizeScalar(p.PSK) != nil {
			return errors.New("wat1 PSK is invalid")
		}
		p.HasPSK = true
	}
	for _, field := range []struct{ name, val string }{
		{"sni", p.SNI},
		{"host", p.Host},
		{"path", p.Path},
		{"fingerprint", p.Fingerprint},
	} {
		if field.val != "" && wattunnel.SanitizeScalar(field.val) != nil {
			return fmt.Errorf("wat1 %s contains unsafe characters", field.name)
		}
	}
	if p.Path != "" && !strings.HasPrefix(p.Path, "/") {
		return errors.New("wat1 path must start with /")
	}
	if p.Fingerprint != "" && !slices.Contains(validWat1Fingerprints, p.Fingerprint) {
		return errors.New("wat1 fingerprint is unsupported")
	}
	if p.SNI != "" {
		if err := store.ValidateExternalEndpoint(net.JoinHostPort(p.SNI, "443")); err != nil {
			return errors.New("wat1 sni is invalid")
		}
	}
	if p.Host != "" {
		if _, _, err := net.SplitHostPort(p.Host); err == nil {
			if err := store.ValidateExternalEndpoint(p.Host); err != nil {
				return errors.New("wat1 host is invalid")
			}
		} else if err := store.ValidateExternalEndpoint(net.JoinHostPort(p.Host, "443")); err != nil {
			return errors.New("wat1 host is invalid")
		}
	}
	if p.WGPub != "" {
		if err := wattunnel.ValidateWGKey(p.WGPub); err != nil {
			return errors.New("wat1 wg_pub must be a valid WireGuard public key")
		}
	}
	return nil
}

func wtMergeWat1Advanced(existing json.RawMessage, parsed *ParsedWat1) (json.RawMessage, error) {
	if parsed == nil || (parsed.SNI == "" && parsed.Host == "" && parsed.Path == "" && parsed.Fingerprint == "") {
		return existing, nil
	}
	obj := map[string]any{}
	trimmed := strings.TrimSpace(string(existing))
	if trimmed != "" && trimmed != "null" && trimmed != "{}" {
		if err := json.Unmarshal(existing, &obj); err != nil {
			return nil, errors.New("WatTunnel advanced options must be a JSON object")
		}
	}
	setIfEmpty := func(key, val string) {
		if val == "" {
			return
		}
		if cur, ok := obj[key]; !ok || cur == "" || cur == nil {
			obj[key] = val
		}
	}
	setIfEmpty("sni", parsed.SNI)
	setIfEmpty("host", parsed.Host)
	setIfEmpty("path", parsed.Path)
	setIfEmpty("fingerprint", parsed.Fingerprint)
	raw, err := json.Marshal(obj)
	if err != nil {
		return nil, err
	}
	return raw, nil
}

// shellQuote returns a strictly POSIX-safe single-quoted shell argument.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// BuildExternalExitSnippet generates copyable server-side WatTunnel and WireGuard
// configuration for an operator-managed external exit. Raw PSKs are never exposed.
func BuildExternalExitSnippet(t *store.WatTunnel, entryNode *store.Node) ExternalExitSnippet {
	if t == nil {
		return ExternalExitSnippet{}
	}
	carrier := t.Carrier
	if carrier == "" || carrier == "auto" {
		carrier = "udp"
	}
	iface := t.WGIface
	if wattunnel.ValidateWGIfaceName(iface) != nil {
		if t.ID > 0 {
			iface = fmt.Sprintf("dnswt%d", t.ID)
		} else {
			iface = "dnswt0"
		}
	}
	wgPort := t.WGListenPort
	if wgPort == 0 {
		wgPort = 51820
	}
	wgMTU := t.WGMTU
	if wgMTU == 0 {
		wgMTU = 1360
	}
	listenPort := "443"
	if _, port, err := net.SplitHostPort(t.ExternalEndpoint); err == nil && port != "" {
		listenPort = port
	}

	opts, _ := wtOptions(t.Advanced)

	// Build server-side WatTunnel YAML config (never containing real PSK).
	var wtYAML strings.Builder
	wtYAML.WriteString("mode: server\n")
	fmt.Fprintf(&wtYAML, "carrier: %s\n", carrier)
	fmt.Fprintf(&wtYAML, "key: %s\n", externalExitPSKPlaceholder)
	fmt.Fprintf(&wtYAML, "listen: :%s\n", listenPort)
	wtYAML.WriteString("bind: 127.0.0.1\n")
	if t.ReverseMode {
		wtYAML.WriteString("reverse: true\n")
		wtYAML.WriteString("sessions: 1\n")
	}
	if t.BondMode != "" {
		fmt.Fprintf(&wtYAML, "bond-mode: %s\n", t.BondMode)
	}
	if opts.SNI != "" {
		fmt.Fprintf(&wtYAML, "sni: %s\n", opts.SNI)
	}
	if opts.Host != "" {
		fmt.Fprintf(&wtYAML, "host: %s\n", opts.Host)
	}
	if opts.Path != "" {
		fmt.Fprintf(&wtYAML, "path: %s\n", opts.Path)
	}
	if opts.Fingerprint != "" {
		fmt.Fprintf(&wtYAML, "fp: %s\n", opts.Fingerprint)
	}
	wtYAML.WriteString("ports:\n")
	fmt.Fprintf(&wtYAML, "  - %d/udp\n", wgPort)

	// Prefer the validated YAML config file invocation; provide a strictly
	// POSIX single-quoted CLI alternative (never containing real PSK).
	configPath := fmt.Sprintf("/etc/wattunnel/%s.yaml", iface)
	cmdParts := []string{
		"wattunnel",
		"--mode", "server",
		"--carrier", shellQuote(carrier),
		"--listen", shellQuote(":" + listenPort),
		"--bind", "127.0.0.1",
		"--ports", shellQuote(fmt.Sprintf("%d/udp", wgPort)),
		"--key", shellQuote(externalExitPSKPlaceholder),
	}
	if t.ReverseMode {
		cmdParts = append(cmdParts, "--reverse", "--sessions", "1")
	}
	if opts.SNI != "" {
		cmdParts = append(cmdParts, "--sni", shellQuote(opts.SNI))
	}
	if opts.Host != "" {
		cmdParts = append(cmdParts, "--host", shellQuote(opts.Host))
	}
	if opts.Path != "" {
		cmdParts = append(cmdParts, "--path", shellQuote(opts.Path))
	}
	if opts.Fingerprint != "" {
		cmdParts = append(cmdParts, "--fp", shellQuote(opts.Fingerprint))
	}
	wtCommand := fmt.Sprintf("# Recommended (save YAML config to %s first):\nwattunnel -config %s\n# Direct CLI alternative:\n%s",
		configPath, configPath, strings.Join(cmdParts, " "))

	// Build WireGuard [Interface] / [Peer] config.
	wgExitIP := t.WGExitIP
	wgEntryIP := t.WGEntryIP
	if (wgExitIP == "" || wgEntryIP == "") && t.ID > 0 {
		if _, en, ex, err := wattunnel.AllocateTunnelSubnet(t.ID); err == nil {
			if wgEntryIP == "" {
				wgEntryIP = en
			}
			if wgExitIP == "" {
				wgExitIP = ex
			}
		}
	}
	if wgExitIP == "" {
		wgExitIP = "10.214.0.1"
	}
	if wgEntryIP == "" {
		wgEntryIP = "10.214.0.2"
	}

	ifaceAddr := wgExitIP + "/30"
	peerAllowed := wgEntryIP + "/32"
	if t.IPv6Enabled {
		exitIP6, entryIP6 := t.WGExitIP6, t.WGEntryIP6
		prefixBits := 126
		if t.IPv6Subnet != "" {
			if p, err := netip.ParsePrefix(t.IPv6Subnet); err == nil && p.Addr().Is6() {
				prefixBits = p.Bits()
			}
		}
		if (exitIP6 == "" || entryIP6 == "") && t.ID > 0 {
			if _, en6, ex6, err := store.AllocateTunnelSubnetIPv6(t.ID); err == nil {
				if entryIP6 == "" {
					entryIP6 = en6
				}
				if exitIP6 == "" {
					exitIP6 = ex6
				}
			}
		}
		if exitIP6 != "" {
			ifaceAddr = fmt.Sprintf("%s, %s/%d", ifaceAddr, exitIP6, prefixBits)
		}
		if entryIP6 != "" {
			peerAllowed = fmt.Sprintf("%s, %s/128", peerAllowed, entryIP6)
		}
	}

	entryPub := t.WGEntryPub
	if entryPub == "" {
		entryPub = "<ENTRY_WG_PUBLIC_KEY>"
	}
	entryLabel := fmt.Sprintf("node-%d", t.EntryNodeID)
	if entryNode != nil && strings.TrimSpace(entryNode.Name) != "" {
		entryLabel = wtSafeLabel(entryNode.Name, t.PSK)
	}

	var wgCfg strings.Builder
	wgCfg.WriteString("[Interface]\n")
	wgCfg.WriteString("PrivateKey = <YOUR_EXIT_WG_PRIVATE_KEY>\n")
	fmt.Fprintf(&wgCfg, "Address = %s\n", ifaceAddr)
	fmt.Fprintf(&wgCfg, "ListenPort = %d\n", wgPort)
	fmt.Fprintf(&wgCfg, "MTU = %d\n\n", wgMTU)
	wgCfg.WriteString("[Peer]\n")
	fmt.Fprintf(&wgCfg, "# Entry Node: %s\n", entryLabel)
	fmt.Fprintf(&wgCfg, "PublicKey = %s\n", entryPub)
	fmt.Fprintf(&wgCfg, "AllowedIPs = %s\n", peerAllowed)

	// Build forwarding / NAT commands.
	var fw strings.Builder
	fw.WriteString("set -e\n")
	fw.WriteString("sysctl -w net.ipv4.ip_forward=1\n")
	if t.IPv6Enabled {
		fw.WriteString("UPLINK=$(ip -6 route show default | awk '{for(i=1;i<=NF;i++) if($i==\"dev\"){print $(i+1); exit}}' | tr '.' '/')\n")
		fw.WriteString("if [ -z \"$UPLINK\" ]; then\n")
		fw.WriteString("  echo \"ERROR: no default IPv6 uplink route found; aborting before enabling IPv6 forwarding\" >&2\n")
		fw.WriteString("  exit 1\n")
		fw.WriteString("fi\n")
		fw.WriteString("sysctl -w net.ipv6.conf.\"$UPLINK\".accept_ra=2\n")
		fw.WriteString("sysctl -w net.ipv6.conf.default.accept_ra=2\n")
		fw.WriteString("sysctl -w net.ipv6.conf.all.forwarding=1\n")
	}
	fmt.Fprintf(&fw, "nft add table inet dns_ui_ext_exit\n")
	fmt.Fprintf(&fw, "nft add chain inet dns_ui_ext_exit postrouting '{ type nat hook postrouting priority srcnat; policy accept; }'\n")
	fmt.Fprintf(&fw, "nft add rule inet dns_ui_ext_exit postrouting iifname %q oifname != %q masquerade\n", iface, iface)

	notes := []string{
		fmt.Sprintf("Replace %s with the shared WatTunnel PSK configured when creating this tunnel; DNS-UI never returns raw PSKs over GET APIs.", externalExitPSKPlaceholder),
		"Replace <YOUR_EXIT_WG_PRIVATE_KEY> with the WireGuard private key corresponding to external_wg_pub.",
		fmt.Sprintf("Allow inbound traffic on %s for the selected WatTunnel carrier (%s).", t.ExternalEndpoint, carrier),
		"DNS-UI manages only the Entry node side for external exits; exit daemon lifecycle, forwarding, and firewall rules remain operator-managed.",
	}
	if t.IPv6Enabled {
		notes = append(notes, "Dual-stack IPv6 is enabled: ensure net.ipv6.conf.all.forwarding=1 is active (and set accept_ra=2 on SLAAC WAN interfaces before enabling forwarding).")
	}

	return ExternalExitSnippet{
		TunnelID:         t.ID,
		TunnelName:       wtSafeLabel(t.Name, t.PSK),
		Endpoint:         t.ExternalEndpoint,
		Carrier:          carrier,
		WGIface:          iface,
		WGListenPort:     wgPort,
		IPv6Enabled:      t.IPv6Enabled,
		WatTunnelConfig:  wtRedact(wtYAML.String(), t.PSK),
		WatTunnelCommand: wtRedact(wtCommand, t.PSK),
		WireGuardConfig:  wtRedact(wgCfg.String(), t.PSK),
		FirewallCommands: wtRedact(fw.String(), t.PSK),
		Notes:            notes,
	}
}

// wtProbeEntryOnly runs the Entry-side probe (routing, edge kill-switch, local WG handshake,
// and marked egress exit IP) without attempting any remote Exit mTLS orchestration.
func wtProbeEntryOnly(ctx context.Context, t *store.WatTunnel, entry wtHost) (wtHealth, error) {
	obs, err := entry.entryProbe(ctx, t)
	health := wtHealth{
		LatencyMS:  obs.LatencyMS,
		RoutingOK:  obs.Routing != nil && obs.Routing.OK,
		FirewallOK: obs.EdgeFirewallOK != nil && *obs.EdgeFirewallOK,
	}
	if obs.WGStatus != nil {
		health.Handshake = wtHandshake(node.WatTunnelStatusResponse{WGInterfaces: []wattunnel.WGStatus{*obs.WGStatus}}, t)
	}
	if !health.FirewallOK {
		err = errors.Join(err, errors.New("edge kill-switch firewall verification failed"))
	}
	if !health.RoutingOK {
		err = errors.Join(err, errors.New("policy routing verification failed"))
	}
	if !health.Handshake {
		err = errors.Join(err, errors.New("WireGuard peer has no recent handshake"))
	}
	ip, parseErr := netip.ParseAddr(obs.ExitIP)
	if parseErr != nil || !ip.IsGlobalUnicast() || ip.IsPrivate() {
		err = errors.Join(err, errors.New("no public exit IP"))
	}
	if err == nil {
		health.ExitIP = ip.String()
		health.Connected = true
	} else {
		health.Error = wtRedact(err.Error(), t.PSK)
	}
	return health, err
}

func (p *Panel) wtInspectExternal(ctx context.Context, t *store.WatTunnel) (map[string]any, error) {
	byTunnel, err := p.wtGroupsByTunnel()
	if err != nil {
		return nil, err
	}
	groups := byTunnel[t.ID]
	if groups == nil {
		groups = []map[string]any{}
	}
	public := *t
	public.PSK = ""
	public.LastError = wtDiagnosticText(t.LastError, t)
	if len(t.HealthState) > 0 {
		public.HealthState = json.RawMessage(wtDiagnosticText(string(t.HealthState), t))
	}
	public.DeployStages = slices.Clone(t.DeployStages)
	for i, stage := range public.DeployStages {
		public.DeployStages[i].Message = wtDiagnosticText(stage.Message, t)
	}
	out := map[string]any{
		"tunnel":            &public,
		"groups":            groups,
		"exit_mode":         store.WTExitModeExternal,
		"external_endpoint": t.ExternalEndpoint,
		"exit_node":         nil,
		"exit_runtime":      nil,
		"exit_wg":           nil,
		"entry_runtime":     nil,
		"entry_wg":          nil,
	}

	var entryNode *store.Node
	if t.EntryNodeID == 0 {
		entryNode, err = p.DB.LocalNode()
	} else {
		entryNode, err = p.DB.Node(t.EntryNodeID)
	}
	if err != nil {
		out["entry_error"] = wtDiagnosticText(err.Error(), t)
		entryNode = &store.Node{ID: t.EntryNodeID, Local: t.EntryNodeID == 0}
	}
	out["entry_node"] = map[string]any{"id": t.EntryNodeID, "name": entryNode.Name, "addr": entryNode.Addr, "cc": entryNode.Info.CC}
	if err == nil || entryNode.Local {
		h := wtHost{p: p, n: entryNode}
		if !entryNode.Local {
			h.client, err = p.nodes.clientFor(t.EntryNodeID)
		}
		if err != nil {
			out["entry_error"] = wtDiagnosticText(err.Error(), t)
		} else if st, stErr := h.status(ctx); stErr != nil {
			out["entry_error"] = wtDiagnosticText(stErr.Error(), t)
		} else {
			if rt, _ := wtRuntime(st, t); rt.Name != "" {
				rt.LastError = wtDiagnosticText(rt.LastError, t)
				out["entry_runtime"] = &rt
			}
			for _, wg := range st.WGInterfaces {
				if wg.Interface == t.WGIface {
					out["entry_wg"] = &wg
					break
				}
			}
		}
	}

	entryCfg, cfgErr := wtRedactedConfig(t, true, "", t.WGListenPort)
	out["entry_config_redacted"] = entryCfg
	if cfgErr != nil {
		out["entry_config_error"] = wtDiagnosticText(cfgErr.Error(), t)
	}
	out["external_snippet"] = BuildExternalExitSnippet(t, entryNode)
	return out, nil
}

func (p *Panel) wtFullCheckExternal(ctx context.Context, t *store.WatTunnel) wtCheckReport {
	start := time.Now()
	report := wtCheckReport{OK: true}
	check := func(name, summary string, run func() (any, error)) {
		begin := time.Now()
		detail, err := run()
		if err != nil {
			report.OK = false
			summary = wtDiagnosticText(err.Error(), t)
		}
		report.Checks = append(report.Checks, wtCheck{name, err == nil, time.Since(begin).Milliseconds(), summary, detail})
	}

	var a wtHost
	var entry node.WatTunnelStatusResponse
	check("core_entry", "WatTunnel core installed", func() (any, error) {
		var err error
		a, err = p.wtHost(t.EntryNodeID)
		if err != nil {
			return nil, err
		}
		entry, err = a.status(ctx)
		if err != nil {
			return nil, err
		}
		detail := map[string]any{"installed": entry.Core.Installed, "version": entry.Core.Version}
		if !entry.Core.Installed {
			return detail, errors.New("WatTunnel core not installed")
		}
		return detail, nil
	})
	check("connectivity", "Entry WatTunnel client is running", func() (any, error) {
		if !t.Enabled {
			return nil, errors.New("WatTunnel is disabled")
		}
		_, e1 := wtRuntime(entry, t)
		return map[string]any{"entry": e1 == nil, "exit_mode": store.WTExitModeExternal, "carrier": t.Carrier}, e1
	})
	check("wg_handshake", "Recent WireGuard handshake with external Exit", func() (any, error) {
		if !t.Enabled || !wtHandshake(entry, t) {
			return nil, errors.New("no recent WireGuard handshake with the configured external Exit")
		}
		return map[string]any{"interface": t.WGIface}, nil
	})
	var probe node.WatTunnelExitIPResponse
	var probeErr error
	check("routing_killswitch", "Entry policy routing and kill switch verified", func() (any, error) {
		if !t.Enabled || a.n == nil {
			probeErr = errors.New("Entry tunnel unavailable")
			return nil, probeErr
		}
		probe, probeErr = a.entryProbe(ctx, t)
		detail := map[string]any{"routing": probe.Routing, "edge_firewall_ok": probe.EdgeFirewallOK}
		if probe.Routing == nil || !probe.Routing.OK || probe.EdgeFirewallOK == nil || !*probe.EdgeFirewallOK {
			return detail, errors.Join(errors.New("Entry routing or kill switch verification failed"), probeErr)
		}
		return detail, nil
	})
	check("exit_external", "External exit is operator-managed", func() (any, error) {
		return map[string]any{"exit_mode": store.WTExitModeExternal, "external_endpoint": t.ExternalEndpoint, "skipped": true}, nil
	})
	check("exit_ip", "Public exit IP observed", func() (any, error) {
		detail := map[string]any{"exit_ip": probe.ExitIP, "latency_ms": probe.LatencyMS}
		if probeErr != nil {
			return detail, probeErr
		}
		ip, err := netip.ParseAddr(probe.ExitIP)
		if err != nil || !ip.IsGlobalUnicast() || ip.IsPrivate() {
			return detail, errors.New("no public exit IP")
		}
		return detail, nil
	})
	report.TotalMS = time.Since(start).Milliseconds()
	return report
}

func (p *Panel) diagnoseExternalWT(ctx context.Context, t *store.WatTunnel, q wtDiagnostic) (any, error) {
	if !t.Enabled {
		return nil, errors.New("WatTunnel is disabled")
	}
	a, err := p.wtHost(t.EntryNodeID)
	if err != nil {
		return nil, err
	}
	switch q.Type {
	case "speed", "speedtest":
		if q.Dir == "" {
			q.Dir = "down"
		}
		if q.MB == 0 {
			q.MB = 8
		}
		return a.wtSpeedtest(ctx, wtName(t), q.Dir, q.MB)
	case "wg_handshake":
		err = a.handshake(ctx, t)
		return map[string]bool{"wg_handshake": err == nil}, err
	case "connectivity", "carrier":
		if err = wtConnectivity(ctx, t, a); err != nil {
			return nil, err
		}
		return map[string]any{"ok": true, "carrier": t.Carrier, "exit_mode": store.WTExitModeExternal}, nil
	case "mtu":
		st, e := a.status(ctx)
		if e != nil {
			return nil, e
		}
		for _, wg := range st.WGInterfaces {
			if wg.Interface == t.WGIface && wg.Up && wg.MTU == t.WGMTU {
				return map[string]any{"ok": true, "wg_mtu": t.WGMTU}, nil
			}
		}
		return nil, fmt.Errorf("node %d WireGuard MTU does not match %d", a.n.ID, t.WGMTU)
	case "routing", "exit_ip", "firewall", "test":
		if q.Type == "test" {
			if err = wtConnectivity(ctx, t, a); err != nil {
				return nil, err
			}
		}
		health, e := wtProbeEntryOnly(ctx, t, a)
		switch q.Type {
		case "routing":
			return map[string]bool{"ok": health.RoutingOK}, e
		case "firewall":
			return map[string]bool{"ok": health.FirewallOK}, e
		}
		return health, e
	default:
		return nil, errors.New("unknown WatTunnel diagnostic")
	}
}
