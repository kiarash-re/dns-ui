package probe

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
)

const (
	// SyntheticEDNSOptionCode is an RFC 6891 private/experimental EDNS0 option code
	// carrying PacketWay synthetic path-probe correlation tags.
	SyntheticEDNSOptionCode uint16 = 65001

	syntheticEDNSPrefix = "pw1:"

	PathTargetKindL4            = "l4"
	PathTargetKindL7            = "l7"
	PathTargetKindDirectControl = "direct_control"

	defaultPathIntervalSec      = 300
	minPathIntervalSec          = 30
	maxPathIntervalSec          = 3600
	defaultPathJitterPercent    = 20
	maxPathJitterPercent        = 50
	defaultPathTimeoutMS        = 5000
	minPathTimeoutMS            = 1000
	maxPathTimeoutMS            = 15000
	defaultPathConcurrency      = 4
	maxPathConcurrency          = 16
	defaultPathRetries          = 1
	maxPathRetries              = 3
	defaultObservationTTLSec    = 900
	minObservationTTLSec        = 60
	maxObservationTTLSec        = 7200
	defaultCorrelationWindowSec = 15
	minCorrelationWindowSec     = 2
	maxCorrelationWindowSec     = 120
	defaultLogStaleAfterSec     = 120
	minLogStaleAfterSec         = 15
	maxLogStaleAfterSec         = 1800
	defaultRequiredNetworks     = 2
	maxPathVantages             = 16
	maxPathResolvers            = 16
	maxPathTargets              = 32
	maxPathBodyBytes            = 16 << 10
)

var (
	pathIDRe     = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	pathHTTPRe   = regexp.MustCompile(`^/[A-Za-z0-9._~/%-]*$`)
	headerNameRe = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)
)

// PathVantage describes one enrolled Iranian network vantage point for path verification.
type PathVantage struct {
	ID         string `json:"id"`
	NodeID     int64  `json:"node_id"`
	Network    string `json:"network"`
	ResolverID int64  `json:"resolver_id,omitempty"`
	SourceIP   string `json:"source_ip,omitempty"`
	Enabled    bool   `json:"enabled"`
}

// PathResolver describes one advertised DNS resolver tested explicitly over UDP and TCP.
type PathResolver struct {
	Encrypted map[string]EncryptedPath `json:"encrypted,omitempty"`
	ID        int64                    `json:"id"`
	Name      string                   `json:"name,omitempty"`
	Address   string                   `json:"address"`
	Protocols []string                 `json:"protocols,omitempty"`
	Enabled   bool                     `json:"enabled"`
}

// PathTarget describes one operator-approved L7 or direct-control verification target.
// Arbitrary report text is never accepted.
type PathTarget struct {
	PrimaryPool      string `json:"primary_pool,omitempty"`
	StandbyPool      string `json:"standby_pool,omitempty"`
	ID               string `json:"id"`
	Kind             string `json:"kind"` // "l7" or "direct_control"
	GroupID          int64  `json:"group_id,omitempty"`
	Hostname         string `json:"hostname"`
	Port             int    `json:"port,omitempty"`
	Path             string `json:"path,omitempty"`
	ExpectedStatus   []int  `json:"expected_status,omitempty"`
	ExpectedBody     string `json:"expected_body,omitempty"`
	ExitMarkerHeader string `json:"exit_marker_header,omitempty"`
	ExitMarkerValue  string `json:"exit_marker_value,omitempty"`
	Enabled          bool   `json:"enabled"`
}

// PathConfig configures PacketWay A3 Iranian user-path verification.
// Zero value is disabled and preserves existing behavior.
type PathConfig struct {
	Enabled                 bool           `json:"enabled"`
	IntervalSeconds         int            `json:"interval_seconds"`
	JitterPercent           int            `json:"jitter_percent"`
	TimeoutMS               int            `json:"timeout_ms"`
	MaxConcurrency          int            `json:"max_concurrency"`
	MaxRetries              int            `json:"max_retries"`
	ObservationTTLSeconds   int            `json:"observation_ttl_seconds"`
	CorrelationWindowSec    int            `json:"correlation_window_sec"`
	LogStaleAfterSeconds    int            `json:"log_stale_after_seconds"`
	RequireDistinctNetworks int            `json:"require_distinct_networks"`
	Vantages                []PathVantage  `json:"vantages"`
	Resolvers               []PathResolver `json:"resolvers"`
	Targets                 []PathTarget   `json:"targets"`
}

// PathValidationOptions allows isolated simulated tests to permit loopback addresses
// and non-443 ephemeral test ports while keeping production Validate() strictly public.
type PathValidationOptions struct {
	AllowLoopback bool
}

// DefaultPathConfig returns a disabled PathConfig populated with safe bounded defaults.
func DefaultPathConfig() PathConfig {
	return PathConfig{
		Enabled:                 false,
		IntervalSeconds:         defaultPathIntervalSec,
		JitterPercent:           defaultPathJitterPercent,
		TimeoutMS:               defaultPathTimeoutMS,
		MaxConcurrency:          defaultPathConcurrency,
		MaxRetries:              defaultPathRetries,
		ObservationTTLSeconds:   defaultObservationTTLSec,
		CorrelationWindowSec:    defaultCorrelationWindowSec,
		LogStaleAfterSeconds:    defaultLogStaleAfterSec,
		RequireDistinctNetworks: defaultRequiredNetworks,
		Vantages:                []PathVantage{},
		Resolvers:               []PathResolver{},
		Targets:                 []PathTarget{},
	}
}

// Normalize fills unset defaults, canonicalizes hostnames/protocols, and avoids nil slices.
func (c *PathConfig) Normalize() {
	if c.IntervalSeconds == 0 {
		c.IntervalSeconds = defaultPathIntervalSec
	}
	if c.JitterPercent == 0 {
		c.JitterPercent = defaultPathJitterPercent
	}
	if c.TimeoutMS == 0 {
		c.TimeoutMS = defaultPathTimeoutMS
	}
	if c.MaxConcurrency == 0 {
		c.MaxConcurrency = defaultPathConcurrency
	}
	if c.ObservationTTLSeconds == 0 {
		c.ObservationTTLSeconds = defaultObservationTTLSec
	}
	if c.CorrelationWindowSec == 0 {
		c.CorrelationWindowSec = defaultCorrelationWindowSec
	}
	if c.LogStaleAfterSeconds == 0 {
		c.LogStaleAfterSeconds = defaultLogStaleAfterSec
	}
	if c.RequireDistinctNetworks == 0 {
		c.RequireDistinctNetworks = defaultRequiredNetworks
	}
	if c.Vantages == nil {
		c.Vantages = []PathVantage{}
	}
	if c.Resolvers == nil {
		c.Resolvers = []PathResolver{}
	}
	if c.Targets == nil {
		c.Targets = []PathTarget{}
	}
	for i := range c.Vantages {
		c.Vantages[i].ID = strings.TrimSpace(c.Vantages[i].ID)
		c.Vantages[i].Network = strings.TrimSpace(c.Vantages[i].Network)
		c.Vantages[i].SourceIP = strings.TrimSpace(c.Vantages[i].SourceIP)
	}
	for i := range c.Resolvers {
		c.Resolvers[i].Name = strings.TrimSpace(c.Resolvers[i].Name)
		c.Resolvers[i].Address = normalizeResolverAddr(c.Resolvers[i].Address)
		c.Resolvers[i].Protocols = normalizeResolverProtocols(c.Resolvers[i].Protocols)
	}
	for i := range c.Targets {
		c.Targets[i].ID = strings.TrimSpace(c.Targets[i].ID)
		c.Targets[i].Kind = strings.ToLower(strings.TrimSpace(c.Targets[i].Kind))
		if host, ok := Domain(c.Targets[i].Hostname); ok {
			c.Targets[i].Hostname = host
		} else {
			c.Targets[i].Hostname = strings.TrimSpace(c.Targets[i].Hostname)
		}
		if c.Targets[i].Port == 0 {
			c.Targets[i].Port = 443
		}
		c.Targets[i].Path = strings.TrimSpace(c.Targets[i].Path)
		if c.Targets[i].Path == "" {
			c.Targets[i].Path = "/"
		}
		c.Targets[i].ExitMarkerHeader = strings.TrimSpace(c.Targets[i].ExitMarkerHeader)
		c.Targets[i].ExitMarkerValue = strings.TrimSpace(c.Targets[i].ExitMarkerValue)
	}
}

// Validate checks PathConfig with strict public-network and operator-approved target rules.
func (c PathConfig) Validate() error {
	return c.ValidateWithOptions(PathValidationOptions{})
}

// ValidateWithOptions checks PathConfig, optionally permitting loopback addresses/ports in simulated tests.
func (c PathConfig) ValidateWithOptions(opts PathValidationOptions) error {
	if c.IntervalSeconds < 0 || (c.IntervalSeconds > 0 && (c.IntervalSeconds < minPathIntervalSec || c.IntervalSeconds > maxPathIntervalSec)) {
		return fmt.Errorf("interval_seconds must be between %d and %d", minPathIntervalSec, maxPathIntervalSec)
	}
	if c.JitterPercent < 0 || c.JitterPercent > maxPathJitterPercent {
		return fmt.Errorf("jitter_percent must be between 0 and %d", maxPathJitterPercent)
	}
	if c.TimeoutMS < 0 || (c.TimeoutMS > 0 && (c.TimeoutMS < minPathTimeoutMS || c.TimeoutMS > maxPathTimeoutMS)) {
		return fmt.Errorf("timeout_ms must be between %d and %d", minPathTimeoutMS, maxPathTimeoutMS)
	}
	if c.MaxConcurrency < 0 || c.MaxConcurrency > maxPathConcurrency {
		return fmt.Errorf("max_concurrency must be between 1 and %d", maxPathConcurrency)
	}
	if c.MaxRetries < 0 || c.MaxRetries > maxPathRetries {
		return fmt.Errorf("max_retries must be between 0 and %d", maxPathRetries)
	}
	if c.ObservationTTLSeconds < 0 || (c.ObservationTTLSeconds > 0 && (c.ObservationTTLSeconds < minObservationTTLSec || c.ObservationTTLSeconds > maxObservationTTLSec)) {
		return fmt.Errorf("observation_ttl_seconds must be between %d and %d", minObservationTTLSec, maxObservationTTLSec)
	}
	if c.CorrelationWindowSec < 0 || (c.CorrelationWindowSec > 0 && (c.CorrelationWindowSec < minCorrelationWindowSec || c.CorrelationWindowSec > maxCorrelationWindowSec)) {
		return fmt.Errorf("correlation_window_sec must be between %d and %d", minCorrelationWindowSec, maxCorrelationWindowSec)
	}
	if c.LogStaleAfterSeconds < 0 || (c.LogStaleAfterSeconds > 0 && (c.LogStaleAfterSeconds < minLogStaleAfterSec || c.LogStaleAfterSeconds > maxLogStaleAfterSec)) {
		return fmt.Errorf("log_stale_after_seconds must be between %d and %d", minLogStaleAfterSec, maxLogStaleAfterSec)
	}
	if c.RequireDistinctNetworks < 0 || (c.RequireDistinctNetworks > 0 && (c.RequireDistinctNetworks < 2 || c.RequireDistinctNetworks > maxPathVantages)) {
		return fmt.Errorf("require_distinct_networks must be between 2 and %d", maxPathVantages)
	}
	if len(c.Vantages) > maxPathVantages {
		return fmt.Errorf("at most %d path vantages are supported", maxPathVantages)
	}
	if len(c.Resolvers) > maxPathResolvers {
		return fmt.Errorf("at most %d path resolvers are supported", maxPathResolvers)
	}
	if len(c.Targets) > maxPathTargets {
		return fmt.Errorf("at most %d path targets are supported", maxPathTargets)
	}

	seenVantages := make(map[string]bool, len(c.Vantages))
	enabledNetworks := make(map[string]bool)
	enabledVantages := 0
	for i, v := range c.Vantages {
		id := strings.TrimSpace(v.ID)
		if !pathIDRe.MatchString(id) {
			return fmt.Errorf("vantage[%d]: invalid id %q", i, v.ID)
		}
		if seenVantages[id] {
			return fmt.Errorf("vantage[%d]: duplicate id %q", i, id)
		}
		seenVantages[id] = true
		if v.NodeID < 0 {
			return fmt.Errorf("vantage %q: node_id must be non-negative", id)
		}
		netName := strings.ToLower(strings.TrimSpace(v.Network))
		if netName == "" || len(netName) > 64 {
			return fmt.Errorf("vantage %q: network name is required", id)
		}
		if v.SourceIP != "" {
			if err := validateSourceIPOrPrefix(v.SourceIP, opts.AllowLoopback); err != nil {
				return fmt.Errorf("vantage %q: %w", id, err)
			}
		}
		if v.Enabled {
			enabledVantages++
			enabledNetworks[netName] = true
		}
	}

	seenResolvers := make(map[int64]bool, len(c.Resolvers))
	enabledResolvers := 0
	for i, r := range c.Resolvers {
		if r.ID <= 0 {
			return fmt.Errorf("resolver[%d]: id must be positive", i)
		}
		if seenResolvers[r.ID] {
			return fmt.Errorf("resolver[%d]: duplicate id %d", i, r.ID)
		}
		seenResolvers[r.ID] = true
		if err := validateResolverAddr(r.Address, opts.AllowLoopback); err != nil {
			return fmt.Errorf("resolver %d: %w", r.ID, err)
		}
		protos := r.Protocols
		if len(protos) == 0 {
			protos = []string{"udp", "tcp"}
		}
		hasUDP, hasTCP := false, false
		for _, p := range protos {
			switch strings.ToLower(strings.TrimSpace(p)) {
			case "udp":
				hasUDP = true
			case "tcp":
				hasTCP = true
			default:
				return fmt.Errorf("resolver %d: unsupported protocol %q (only udp and tcp are allowed)", r.ID, p)
			}
		}
		if r.Enabled && (!hasUDP || !hasTCP) {
			return fmt.Errorf("resolver %d: enabled resolvers must verify both udp and tcp", r.ID)
		}
		if r.Enabled {
			enabledResolvers++
		}
	}

	seenTargets := make(map[string]bool, len(c.Targets))
	enabledL7 := 0
	enabledControl := 0
	for i, t := range c.Targets {
		if err := t.ValidateWithOptions(opts); err != nil {
			return fmt.Errorf("target[%d]: %w", i, err)
		}
		id := strings.TrimSpace(t.ID)
		if seenTargets[id] {
			return fmt.Errorf("target[%d]: duplicate id %q", i, id)
		}
		seenTargets[id] = true
		if t.Enabled {
			if strings.EqualFold(strings.TrimSpace(t.Kind), PathTargetKindL7) {
				enabledL7++
			} else if t.Kind == PathTargetKindDirectControl {
				enabledControl++
			}
		}
	}

	if !c.Enabled {
		return nil
	}

	reqNetworks := c.RequireDistinctNetworks
	if reqNetworks == 0 {
		reqNetworks = defaultRequiredNetworks
	}
	if enabledVantages < reqNetworks || len(enabledNetworks) < reqNetworks {
		return fmt.Errorf("enabled path verification requires at least %d enabled vantages across %d independent networks", reqNetworks, reqNetworks)
	}
	if enabledResolvers == 0 {
		return errors.New("enabled path verification requires at least one enabled advertised resolver")
	}
	if enabledL7 == 0 {
		return errors.New("enabled path verification requires at least one enabled L7 target")
	}
	if enabledControl == 0 {
		return errors.New("enabled path verification requires at least one enabled direct_control target")
	}
	return nil
}

// Validate checks a single PathTarget with strict public rules.
func (t PathTarget) Validate() error {
	return t.ValidateWithOptions(PathValidationOptions{})
}

// ValidateWithOptions checks a single PathTarget, never allowing arbitrary report text.
func (t PathTarget) ValidateWithOptions(opts PathValidationOptions) error {
	id := strings.TrimSpace(t.ID)
	if !pathIDRe.MatchString(id) {
		return fmt.Errorf("invalid target id %q", t.ID)
	}
	kind := strings.ToLower(strings.TrimSpace(t.Kind))
	switch kind {
	case PathTargetKindL7, PathTargetKindL4:
		if t.GroupID <= 0 {
			return fmt.Errorf("l7 target %q requires a positive group_id", id)
		}
	case PathTargetKindDirectControl:
		if t.GroupID != 0 {
			return fmt.Errorf("direct_control target %q must have group_id 0", id)
		}
	default:
		return fmt.Errorf("target %q has unsupported kind %q", id, t.Kind)
	}
	rawHost := strings.TrimSpace(t.Hostname)
	host, ok := Domain(rawHost)
	if !ok || rawHost != host && strings.ToLower(strings.TrimSuffix(rawHost, ".")) != host {
		return fmt.Errorf("target %q hostname must be an exact operator-approved DNS hostname", id)
	}
	if isRejectedProbeDomain(host) {
		return fmt.Errorf("target %q hostname %q is not a public DNS hostname", id, host)
	}
	port := t.Port
	if port == 0 {
		port = 443
	}
	if port < 1 || port > 65535 || (!opts.AllowLoopback && kind != PathTargetKindL4 && port != 443) {
		return fmt.Errorf("target %q port %d is not allowed", id, port)
	}
	p := strings.TrimSpace(t.Path)
	if p == "" {
		p = "/"
	}
	if len(p) > 256 || !pathHTTPRe.MatchString(p) || strings.Contains(p, "..") {
		return fmt.Errorf("target %q has invalid HTTP path %q", id, t.Path)
	}
	if len(t.ExpectedStatus) > 8 {
		return fmt.Errorf("target %q has too many expected_status codes", id)
	}
	for _, code := range t.ExpectedStatus {
		if code < 100 || code > 599 {
			return fmt.Errorf("target %q has invalid HTTP status code %d", id, code)
		}
	}
	if len(t.ExpectedBody) > 256 {
		return fmt.Errorf("target %q expected_body exceeds 256 bytes", id)
	}
	if h := strings.TrimSpace(t.ExitMarkerHeader); h != "" && !headerNameRe.MatchString(h) {
		return fmt.Errorf("target %q has invalid exit_marker_header %q", id, t.ExitMarkerHeader)
	}
	if len(t.ExitMarkerValue) > 128 {
		return fmt.Errorf("target %q exit_marker_value exceeds 128 bytes", id)
	}
	return nil
}

// TargetAllowed reports whether hostname is an enabled operator-approved target in cfg.
func (c PathConfig) TargetAllowed(hostname string) bool {
	host, ok := Domain(hostname)
	if !ok || isRejectedProbeDomain(host) {
		return false
	}
	for _, t := range c.Targets {
		if !t.Enabled {
			continue
		}
		if th, ok := Domain(t.Hostname); ok && th == host {
			return true
		}
	}
	return false
}

// ResolverAllowed reports whether resolverAddr matches an enabled configured resolver in cfg.
func (c PathConfig) ResolverAllowed(resolverAddr string) bool {
	want := normalizeResolverAddr(resolverAddr)
	if want == "" {
		return false
	}
	for _, r := range c.Resolvers {
		if !r.Enabled {
			continue
		}
		if normalizeResolverAddr(r.Address) == want {
			return true
		}
	}
	return false
}

func normalizeResolverAddr(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()).String()
	}
	if ip, err := netip.ParseAddr(s); err == nil {
		return netip.AddrPortFrom(ip.Unmap(), 53).String()
	}
	return s
}

func normalizeResolverProtocols(protos []string) []string {
	if len(protos) == 0 {
		return []string{"udp", "tcp"}
	}
	seen := make(map[string]bool, len(protos))
	out := make([]string, 0, len(protos))
	for _, p := range protos {
		p = strings.ToLower(strings.TrimSpace(p))
		if p != "" && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

func validateResolverAddr(raw string, allowLoopback bool) error {
	addr := normalizeResolverAddr(raw)
	ap, err := netip.ParseAddrPort(addr)
	if err != nil || ap.Port() == 0 {
		return fmt.Errorf("invalid resolver address %q (expected IP or IP:port)", raw)
	}
	ip := ap.Addr().Unmap()
	if !PublicIP(ip) && !(allowLoopback && ip.IsLoopback()) {
		return fmt.Errorf("resolver address %q must be a public IP", raw)
	}
	return nil
}

func validateSourceIPOrPrefix(raw string, allowLoopback bool) error {
	s := strings.TrimSpace(raw)
	if ip, err := netip.ParseAddr(s); err == nil {
		ip = ip.Unmap()
		if !PublicIP(ip) && !(allowLoopback && ip.IsLoopback()) {
			return fmt.Errorf("source_ip %q must be a public IP", raw)
		}
		return nil
	}
	pf, err := netip.ParsePrefix(s)
	if err != nil {
		return fmt.Errorf("invalid source_ip %q", raw)
	}
	ip := pf.Addr().Unmap()
	if !PublicIP(ip) && !(allowLoopback && ip.IsLoopback()) {
		return fmt.Errorf("source_ip %q must be a public prefix", raw)
	}
	return nil
}

// NewPathTestID generates a random 16-hex-character correlation identifier for a single probe.
func NewPathTestID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("%016x", time.Now().UnixNano())
	}
	return hex.EncodeToString(b[:])
}

// EncodeSyntheticTag formats the EDNS0 payload for a synthetic path probe.
// When secret is non-empty, an HMAC-SHA256 truncated tag authenticates the test ID.
func EncodeSyntheticTag(testID, secret string) string {
	id := strings.TrimSpace(testID)
	if secret == "" {
		return syntheticEDNSPrefix + id
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(syntheticEDNSPrefix + id))
	sig := hex.EncodeToString(mac.Sum(nil))[:16]
	return syntheticEDNSPrefix + id + "." + sig
}

// DecodeSyntheticTag validates and extracts the test ID from an EDNS0 payload.
func DecodeSyntheticTag(raw, secret string) (string, bool) {
	if !strings.HasPrefix(raw, syntheticEDNSPrefix) {
		return "", false
	}
	body := strings.TrimPrefix(raw, syntheticEDNSPrefix)
	if secret != "" {
		id, sig, ok := strings.Cut(body, ".")
		if !ok || !pathIDRe.MatchString(id) || len(sig) != 16 {
			return "", false
		}
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write([]byte(syntheticEDNSPrefix + id))
		want := hex.EncodeToString(mac.Sum(nil))[:16]
		if !hmac.Equal([]byte(sig), []byte(want)) {
			return "", false
		}
		return id, true
	}
	id, _, _ := strings.Cut(body, ".")
	if !pathIDRe.MatchString(id) {
		return "", false
	}
	return id, true
}

// AttachSyntheticEDNS adds the PacketWay synthetic correlation EDNS0 option to m.
func AttachSyntheticEDNS(m *dns.Msg, testID, secret string) {
	if m == nil || strings.TrimSpace(testID) == "" {
		return
	}
	opt := m.IsEdns0()
	if opt == nil {
		m.SetEdns0(1232, false)
		opt = m.IsEdns0()
	}
	opt.Option = append(opt.Option, &dns.EDNS0_LOCAL{
		Code: SyntheticEDNSOptionCode,
		Data: []byte(EncodeSyntheticTag(testID, secret)),
	})
}

// ExtractSyntheticEDNS returns the authenticated test ID from m's EDNS0 OPT record, if present.
func ExtractSyntheticEDNS(m *dns.Msg, secret string) (string, bool) {
	if m == nil {
		return "", false
	}
	opt := m.IsEdns0()
	if opt == nil {
		return "", false
	}
	for _, o := range opt.Option {
		local, ok := o.(*dns.EDNS0_LOCAL)
		if !ok || local.Code != SyntheticEDNSOptionCode {
			continue
		}
		if id, valid := DecodeSyntheticTag(string(local.Data), secret); valid {
			return id, true
		}
	}
	return "", false
}

// StripSyntheticEDNS clones m without the synthetic EDNS0 local option so upstream resolvers never see it.
func StripSyntheticEDNS(m *dns.Msg) *dns.Msg {
	if m == nil {
		return nil
	}
	cp := m.Copy()
	if opt := cp.IsEdns0(); opt != nil {
		kept := opt.Option[:0]
		for _, o := range opt.Option {
			if local, ok := o.(*dns.EDNS0_LOCAL); ok && local.Code == SyntheticEDNSOptionCode {
				continue
			}
			kept = append(kept, o)
		}
		opt.Option = kept
	}
	return cp
}

// PathProbeRequest instructs a vantage node to execute one bounded operator-approved path probe.
type PathProbeRequest struct {
	Endpoint        EncryptedPath `json:"endpoint,omitempty"`
	TestID          string        `json:"test_id"`
	VantageID       string        `json:"vantage_id"`
	ResolverID      int64         `json:"resolver_id"`
	ResolverAddr    string        `json:"resolver_addr"`
	Protocol        string        `json:"protocol"` // "udp" or "tcp"
	Target          PathTarget    `json:"target"`
	SyntheticSecret string        `json:"synthetic_secret,omitempty"`
	TimeoutMS       int           `json:"timeout_ms,omitempty"`
	MaxRetries      int           `json:"max_retries,omitempty"`
}

// Validate checks PathProbeRequest with strict public-network and operator-approved target rules.
func (r PathProbeRequest) Validate() error {
	return r.ValidateWithOptions(PathValidationOptions{})
}

// ValidateWithOptions checks PathProbeRequest, optionally permitting loopback in isolated tests.
func (r PathProbeRequest) ValidateWithOptions(opts PathValidationOptions) error {
	if !pathIDRe.MatchString(strings.TrimSpace(r.TestID)) {
		return errors.New("invalid test_id")
	}
	if !pathIDRe.MatchString(strings.TrimSpace(r.VantageID)) {
		return errors.New("invalid vantage_id")
	}
	if r.ResolverID <= 0 {
		return errors.New("resolver_id must be positive")
	}
	if err := validateResolverAddr(r.ResolverAddr, opts.AllowLoopback); err != nil {
		return err
	}
	proto := strings.ToLower(strings.TrimSpace(r.Protocol))
	if proto == "dot" || proto == "doh_get" || proto == "doh_post" {
		if _, ok := Domain(r.Endpoint.Host); !ok || r.Endpoint.Port < 1 || r.Endpoint.Port > 65535 || (proto != "dot" && !strings.HasPrefix(r.Endpoint.Path, "/")) {
			return errors.New("invalid encrypted resolver endpoint")
		}
	} else if proto != "udp" && proto != "tcp" {
		return fmt.Errorf("unsupported DNS protocol %q", r.Protocol)
	}
	if err := r.Target.ValidateWithOptions(opts); err != nil {
		return err
	}
	if r.TimeoutMS < 0 || r.TimeoutMS > maxPathTimeoutMS {
		return fmt.Errorf("timeout_ms must be between 0 and %d", maxPathTimeoutMS)
	}
	if r.MaxRetries < 0 || r.MaxRetries > maxPathRetries {
		return fmt.Errorf("max_retries must be between 0 and %d", maxPathRetries)
	}
	return nil
}

// PathProbeResult captures separate DNS, connect, TLS, and application stage timings and outcomes.
type PathProbeResult struct {
	PrimaryOutcome   string   `json:"primary_outcome,omitempty"`
	StandbyOutcome   string   `json:"standby_outcome,omitempty"`
	TestID           string   `json:"test_id"`
	VantageID        string   `json:"vantage_id"`
	ResolverID       int64    `json:"resolver_id"`
	ResolverAddr     string   `json:"resolver_addr"`
	Protocol         string   `json:"protocol"`
	TargetID         string   `json:"target_id"`
	TargetKind       string   `json:"target_kind"`
	GroupID          int64    `json:"group_id"`
	Hostname         string   `json:"hostname"`
	SentAtMS         int64    `json:"sent_at_ms"`
	FinishedAtMS     int64    `json:"finished_at_ms"`
	Attempts         int      `json:"attempts"`
	DNSRcode         int      `json:"dns_rcode"`
	ResolvedIPs      []string `json:"resolved_ips,omitempty"`
	SelectedIP       string   `json:"selected_ip,omitempty"`
	DNSPoisoned      bool     `json:"dns_poisoned,omitempty"`
	DNSOK            bool     `json:"dns_ok"`
	ConnectOK        bool     `json:"connect_ok"`
	TLSOK            bool     `json:"tls_ok"`
	AppOK            bool     `json:"app_ok"`
	HTTPStatus       int      `json:"http_status,omitempty"`
	ExitMarker       string   `json:"exit_marker,omitempty"`
	DNSLatencyMS     float64  `json:"dns_latency_ms"`
	ConnectLatencyMS float64  `json:"connect_latency_ms"`
	TLSLatencyMS     float64  `json:"tls_latency_ms"`
	AppLatencyMS     float64  `json:"app_latency_ms"`
	TotalLatencyMS   float64  `json:"total_latency_ms"`
	FailingStage     string   `json:"failing_stage,omitempty"`
	Error            string   `json:"error,omitempty"`
}

// PathProbeDeps allows isolated simulated tests to inject DNS, TCP, TLS, and clock dependencies.
type PathProbeDeps struct {
	AllowLoopback bool
	Now           func() time.Time
	ExchangeDNS   func(ctx context.Context, proto, addr string, msg *dns.Msg) (*dns.Msg, error)
	DialTCP       func(ctx context.Context, addr string) (net.Conn, error)
	RootCAs       *x509.CertPool
}

// RunPathProbe executes an explicit UDP/TCP DNS query against req.ResolverAddr and then
// verifies TCP connect, TLS SNI/certificate validation, and operator-approved HTTP response
// against the returned IP using the original hostname.
func RunPathProbe(ctx context.Context, req PathProbeRequest, deps PathProbeDeps) (res PathProbeResult) {
	nowFn := deps.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	startWall := time.Now()
	sentAt := nowFn().UTC()
	res = PathProbeResult{
		TestID:       strings.TrimSpace(req.TestID),
		VantageID:    strings.TrimSpace(req.VantageID),
		ResolverID:   req.ResolverID,
		ResolverAddr: normalizeResolverAddr(req.ResolverAddr),
		Protocol:     strings.ToLower(strings.TrimSpace(req.Protocol)),
		TargetID:     strings.TrimSpace(req.Target.ID),
		TargetKind:   strings.ToLower(strings.TrimSpace(req.Target.Kind)),
		GroupID:      req.Target.GroupID,
		Hostname:     strings.ToLower(strings.TrimSuffix(strings.TrimSpace(req.Target.Hostname), ".")),
		SentAtMS:     sentAt.UnixMilli(),
	}
	defer func() {
		res.FinishedAtMS = nowFn().UTC().UnixMilli()
		res.TotalLatencyMS = durationMS(time.Since(startWall))
	}()

	if err := req.ValidateWithOptions(PathValidationOptions{AllowLoopback: deps.AllowLoopback}); err != nil {
		res.FailingStage = PathStageDNS
		res.Error = err.Error()
		return res
	}
	host, _ := Domain(req.Target.Hostname)
	res.Hostname = host

	timeout := time.Duration(req.TimeoutMS) * time.Millisecond
	if timeout <= 0 {
		timeout = defaultPathTimeoutMS * time.Millisecond
	}
	if timeout < minPathTimeoutMS*time.Millisecond {
		timeout = minPathTimeoutMS * time.Millisecond
	}
	if timeout > maxPathTimeoutMS*time.Millisecond {
		timeout = maxPathTimeoutMS * time.Millisecond
	}
	maxRetries := req.MaxRetries
	if maxRetries < 0 {
		maxRetries = 0
	}
	if maxRetries > maxPathRetries {
		maxRetries = maxPathRetries
	}

	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// Stage 1: Explicit DNS query over UDP or TCP with synthetic EDNS0 test identifier.
	exchange := deps.ExchangeDNS
	if exchange == nil {
		exchange = func(dctx context.Context, proto, addr string, msg *dns.Msg) (*dns.Msg, error) {
			if proto == "dot" || proto == "doh_get" || proto == "doh_post" {
				return req.Endpoint.exchange(dctx, proto, addr, msg, timeout, &tls.Config{ServerName: req.Endpoint.Host, MinVersion: tls.VersionTLS12})
			}
			client := &dns.Client{Net: proto, Timeout: timeout}
			reply, _, err := client.ExchangeContext(dctx, msg, addr)
			return reply, err
		}
	}

	var dnsReply *dns.Msg
	var dnsErr error
	var dnsDur time.Duration
	for attempt := 0; attempt <= maxRetries; attempt++ {
		if probeCtx.Err() != nil {
			dnsErr = probeCtx.Err()
			break
		}
		res.Attempts++
		q := new(dns.Msg)
		q.SetQuestion(dns.Fqdn(host), dns.TypeA)
		q.RecursionDesired = true
		AttachSyntheticEDNS(q, res.TestID, req.SyntheticSecret)

		stepStart := time.Now()
		reply, err := exchange(probeCtx, res.Protocol, res.ResolverAddr, q)
		dnsDur = time.Since(stepStart)
		if err == nil && reply != nil {
			dnsReply = reply
			dnsErr = nil
			break
		}
		if err == nil {
			err = errors.New("empty DNS reply")
		}
		dnsErr = err
	}
	res.DNSLatencyMS = durationMS(dnsDur)
	if dnsErr != nil {
		res.FailingStage = PathStageDNS
		res.Error = "dns query failed: " + dnsErr.Error()
		return res
	}
	res.DNSRcode = dnsReply.Rcode
	if dnsReply.Rcode != dns.RcodeSuccess {
		res.FailingStage = PathStageDNS
		res.Error = fmt.Sprintf("dns rcode %s", dns.RcodeToString[dnsReply.Rcode])
		return res
	}

	seenIPs := make(map[netip.Addr]bool)
	var validIPs []netip.Addr
	for _, rr := range dnsReply.Answer {
		a, ok := rr.(*dns.A)
		if !ok {
			continue
		}
		ip, ok := netip.AddrFromSlice(a.A)
		if !ok {
			continue
		}
		ip = ip.Unmap()
		if seenIPs[ip] {
			continue
		}
		seenIPs[ip] = true
		res.ResolvedIPs = append(res.ResolvedIPs, ip.String())
		if IsPoisonedIranIP(ip) {
			res.DNSPoisoned = true
			continue
		}
		if PublicIP(ip) || (deps.AllowLoopback && ip.IsLoopback()) {
			validIPs = append(validIPs, ip)
		}
	}
	if len(res.ResolvedIPs) == 0 {
		res.FailingStage = PathStageDNS
		res.Error = "dns returned no A records"
		return res
	}
	res.DNSOK = true
	if res.DNSPoisoned {
		res.FailingStage = PathStageAnswer
		res.Error = "dns returned poisoned sinkhole address"
		return res
	}
	if len(validIPs) == 0 {
		res.FailingStage = PathStageAnswer
		res.Error = "dns returned only non-public addresses"
		return res
	}

	selected := validIPs[0]
	res.SelectedIP = selected.String()

	if req.Target.Kind == PathTargetKindL4 {
		// A dedicated canary compares both staged paths, independently of which DNS currently advertises.
		primary, err1 := netip.ParseAddr(req.Target.PrimaryPool)
		standby, err2 := netip.ParseAddr(req.Target.StandbyPool)
		if err1 != nil || err2 != nil || !PublicIP(primary) || !PublicIP(standby) || primary == standby || (selected != primary && selected != standby) {
			res.FailingStage = PathStageAnswer
			res.Error = "invalid staged pools"
			return res
		}
		check := func(ip netip.Addr) (PathProbeResult, string) {
			c, cancel := context.WithTimeout(probeCtx, timeout/3)
			defer cancel()
			result := checkPathApplication(c, req, deps, ip, host, timeout/3, res)
			if result.AppOK {
				return result, HealthOutcomePass
			}
			if probeCtx.Err() != nil {
				return result, HealthOutcomeUnknown
			}
			return result, HealthOutcomeFail
		}
		a, oa := check(primary)
		b, ob := check(standby)
		if selected == primary {
			res = a
		} else {
			res = b
		}
		res.PrimaryOutcome, res.StandbyOutcome = oa, ob
		return res
	}
	return checkPathApplication(probeCtx, req, deps, selected, host, timeout, res)
}

func checkPathApplication(probeCtx context.Context, req PathProbeRequest, deps PathProbeDeps, selected netip.Addr, host string, timeout time.Duration, res PathProbeResult) PathProbeResult {
	port := req.Target.Port
	if port == 0 {
		port = 443
	}
	targetAddr := net.JoinHostPort(selected.String(), strconv.Itoa(port))

	// Stage 2: TCP connect to the returned IP.
	dialTCP := deps.DialTCP
	if dialTCP == nil {
		dialer := &net.Dialer{Timeout: timeout}
		dialTCP = func(dctx context.Context, addr string) (net.Conn, error) {
			return dialer.DialContext(dctx, "tcp", addr)
		}
	}
	connStart := time.Now()
	rawConn, err := dialTCP(probeCtx, targetAddr)
	res.ConnectLatencyMS = durationMS(time.Since(connStart))
	if err != nil {
		res.FailingStage = PathStageConnect
		res.Error = "tcp connect failed: " + err.Error()
		return res
	}
	var handedToHTTP atomic.Bool
	defer func() {
		if !handedToHTTP.Load() && rawConn != nil {
			_ = rawConn.Close()
		}
	}()
	res.ConnectOK = true

	// Stage 3: TLS handshake with original hostname SNI and full certificate verification.
	tlsCfg := &tls.Config{
		ServerName: host,
		MinVersion: tls.VersionTLS12,
		RootCAs:    deps.RootCAs,
	}
	if req.SyntheticSecret != "" && req.Target.Kind == PathTargetKindL7 {
		tlsCfg.NextProtos = []string{"http/1.1", AccountingMarker(host, req.SyntheticSecret, time.Now())}
	}
	if deadline, ok := probeCtx.Deadline(); ok {
		_ = rawConn.SetDeadline(deadline)
	}
	tlsConn := tls.Client(rawConn, tlsCfg)
	tlsStart := time.Now()
	if err := tlsConn.HandshakeContext(probeCtx); err != nil {
		res.TLSLatencyMS = durationMS(time.Since(tlsStart))
		res.FailingStage = PathStageTLS
		res.Error = classifyPathTLSError(err)
		return res
	}
	res.TLSLatencyMS = durationMS(time.Since(tlsStart))
	res.TLSOK = true

	// Stage 4: Operator-approved HTTP request over the verified TLS connection.
	httpPath := strings.TrimSpace(req.Target.Path)
	if httpPath == "" {
		httpPath = "/"
	}
	tr := &http.Transport{
		DialTLSContext: func(_ context.Context, _, _ string) (net.Conn, error) {
			if !handedToHTTP.CompareAndSwap(false, true) {
				return nil, errors.New("unexpected secondary TLS dial")
			}
			return tlsConn, nil
		},
		DisableKeepAlives:      true,
		MaxResponseHeaderBytes: 32 << 10,
	}
	httpClient := &http.Client{
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	reqURL := "https://" + host + httpPath
	if port != 443 {
		reqURL = "https://" + net.JoinHostPort(host, strconv.Itoa(port)) + httpPath
	}
	httpReq, err := http.NewRequestWithContext(probeCtx, http.MethodGet, reqURL, nil)
	if err != nil {
		res.FailingStage = PathStageApp
		res.Error = err.Error()
		return res
	}
	httpReq.Host = host
	httpReq.Header.Set("User-Agent", "PacketWay-PathProbe/1")
	httpReq.Header.Set("Accept", "*/*")

	appStart := time.Now()
	resp, err := httpClient.Do(httpReq)
	if err != nil {
		res.AppLatencyMS = durationMS(time.Since(appStart))
		res.FailingStage = PathStageApp
		res.Error = "http request failed: " + err.Error()
		return res
	}
	defer resp.Body.Close()

	res.HTTPStatus = resp.StatusCode
	bodyBytes, readErr := io.ReadAll(io.LimitReader(resp.Body, maxPathBodyBytes))
	res.AppLatencyMS = durationMS(time.Since(appStart))
	if readErr != nil {
		res.FailingStage = PathStageApp
		res.Error = "http body read failed: " + readErr.Error()
		return res
	}
	if req.Target.ExitMarkerHeader != "" {
		res.ExitMarker = strings.TrimSpace(resp.Header.Get(req.Target.ExitMarkerHeader))
	}

	if !statusAllowed(resp.StatusCode, req.Target.ExpectedStatus) {
		res.FailingStage = PathStageApp
		res.Error = fmt.Sprintf("unexpected HTTP status %d", resp.StatusCode)
		return res
	}
	if req.Target.ExpectedBody != "" && !strings.Contains(string(bodyBytes), req.Target.ExpectedBody) {
		res.FailingStage = PathStageApp
		res.Error = "operator-approved response marker missing"
		return res
	}
	if req.Target.ExitMarkerValue != "" {
		if res.ExitMarker == "" {
			res.FailingStage = PathStageApp
			res.Error = "expected exit marker header missing"
			return res
		}
		if !strings.EqualFold(res.ExitMarker, strings.TrimSpace(req.Target.ExitMarkerValue)) {
			res.FailingStage = PathStageApp
			res.Error = fmt.Sprintf("exit marker mismatch: got %q", res.ExitMarker)
			return res
		}
	}

	res.AppOK = true
	return res
}

func statusAllowed(code int, allowed []int) bool {
	if len(allowed) == 0 {
		return code == http.StatusOK || code == http.StatusNoContent || code == http.StatusMovedPermanently || code == http.StatusFound
	}
	for _, want := range allowed {
		if code == want {
			return true
		}
	}
	return false
}

func classifyPathTLSError(err error) string {
	var hostErr x509.HostnameError
	if errors.As(err, &hostErr) {
		return "tls certificate hostname mismatch"
	}
	var unknownAuth x509.UnknownAuthorityError
	if errors.As(err, &unknownAuth) {
		return "tls untrusted certificate authority"
	}
	var certInvalid x509.CertificateInvalidError
	if errors.As(err, &certInvalid) {
		return "tls invalid or expired certificate"
	}
	return "tls handshake failed: " + err.Error()
}

func durationMS(d time.Duration) float64 {
	if d < 0 {
		return 0
	}
	return float64(d.Microseconds()) / 1000.0
}

// AccountingMarker binds a probe's extra ALPN offer to the hostname and a short
// time slot. It carries no credentials and never grants routing privileges.
func AccountingMarker(host, secret string, at time.Time) string {
	mac := hmac.New(sha256.New, []byte(secret))
	fmt.Fprintf(mac, "packetway-accounting/%s/%d", strings.ToLower(strings.TrimSuffix(host, ".")), at.Unix()/30)
	return "pw1-" + hex.EncodeToString(mac.Sum(nil)[:16])
}
