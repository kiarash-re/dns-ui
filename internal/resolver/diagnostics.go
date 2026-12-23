package resolver

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/miekg/dns"
	"golang.org/x/sync/errgroup"
)

// UpstreamInfo describes an endpoint without resolving it. Hostname endpoints
// require a bootstrap lookup by the system resolver when dialing.
type UpstreamInfo struct {
	Raw        string
	Normalized string
	Protocol   string
	Host       string
	Addr       string
	URL        string
	IsIP       bool
	IsHostname bool
}

var hostnameLabel = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)

func validHostname(name string) bool {
	if len(name) > 253 || strings.Trim(name, "0123456789.") == "" {
		return false
	}
	for label := range strings.SplitSeq(strings.TrimSuffix(name, "."), ".") {
		if !hostnameLabel.MatchString(label) {
			return false
		}
	}
	return true
}

// ValidateUpstream strictly validates new settings and diagnostics, leaving
// ParseUpstream's handling of existing configurations unchanged.
func ValidateUpstream(raw string) (UpstreamInfo, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.ContainsFunc(raw, unicode.IsSpace) || strings.ContainsFunc(raw, unicode.IsControl) {
		return UpstreamInfo{}, errors.New("expected an upstream without whitespace or control characters")
	}

	protocol, authority, explicit := strings.Cut(raw, "://")
	if !explicit {
		protocol, authority = "udp", raw
	}
	var endpoint *url.URL
	var defaultPort string
	switch protocol {
	case "udp", "tcp":
		defaultPort = "53"
	case "tls":
		defaultPort = "853"
	case "https":
		var err error
		endpoint, err = url.Parse(raw)
		if err != nil || endpoint.User != nil || endpoint.Host == "" || strings.Contains(raw, "#") {
			return UpstreamInfo{}, errors.New("expected an HTTPS URL with a host and no userinfo or fragment")
		}
		authority, defaultPort = endpoint.Host, "443"
		if strings.Count(authority, ":") > 1 && !strings.HasPrefix(authority, "[") {
			return UpstreamInfo{}, errors.New("an IPv6 address in an HTTPS URL must be bracketed")
		}
	default:
		return UpstreamInfo{}, errors.New("unsupported upstream protocol")
	}

	host, port, err := net.SplitHostPort(withPort(authority, defaultPort))
	if err != nil || host == "" {
		return UpstreamInfo{}, errors.New("invalid or missing upstream host")
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 {
		return UpstreamInfo{}, errors.New("upstream port must be between 1 and 65535")
	}
	port = strconv.Itoa(int(n))
	ip, err := netip.ParseAddr(host)
	if err == nil && ip.Zone() == "" {
		host = ip.String()
	} else if validHostname(host) {
		host = strings.ToLower(host)
	} else {
		return UpstreamInfo{}, errors.New("invalid upstream IP address or hostname")
	}
	if strings.HasPrefix(authority, "[") && !ip.Is6() {
		return UpstreamInfo{}, errors.New("brackets require an IPv6 address")
	}

	u := UpstreamInfo{
		Raw: raw, Protocol: protocol, Host: host, Addr: net.JoinHostPort(host, port),
		IsIP: ip.IsValid(), IsHostname: !ip.IsValid(),
	}
	u.Normalized = protocol + "://" + u.Addr
	if endpoint != nil {
		u.URL = raw
		endpoint.Host = u.Addr
		if port == defaultPort {
			endpoint.Host = strings.TrimSuffix(u.Addr, ":"+port)
		}
		if endpoint.Path == "" {
			endpoint.Path = "/"
		}
		u.Normalized = endpoint.String()
	}
	return u, nil
}

// ValidateUpstreams preserves the configured failover order.
func ValidateUpstreams(list []string) ([]UpstreamInfo, error) {
	if len(list) == 0 {
		return nil, errors.New("at least one upstream is required")
	}
	seen := make(map[string]int, len(list))
	out := make([]UpstreamInfo, len(list))
	for i, raw := range list {
		u, err := ValidateUpstream(raw)
		if err != nil {
			return nil, fmt.Errorf("upstream %d: %w", i+1, err)
		}
		if prev, ok := seen[u.Normalized]; ok {
			return nil, fmt.Errorf("upstream %d duplicates upstream %d", i+1, prev+1)
		}
		seen[u.Normalized] = i
		out[i] = u
	}
	return out, nil
}

// ProtocolOf returns the validated protocol, or an empty string on error.
func ProtocolOf(raw string) string {
	u, _ := ValidateUpstream(raw)
	return u.Protocol
}

const (
	HealthHealthy     = "healthy"
	HealthDegraded    = "degraded"
	HealthTimeout     = "timeout"
	HealthUnreachable = "unreachable"
	HealthDNSError    = "dns_error"
	HealthUnknown     = "unknown"
	HealthStale       = "stale"
	HealthUnsupported = "unsupported"

	DiagModeIndividual = "individual"
	DiagModeEffective  = "effective"
)

type DiagnosticRequest struct {
	Mode      string   `json:"mode"`
	Domain    string   `json:"domain"`
	QType     string   `json:"qtype"`
	Upstreams []string `json:"upstreams"`
	TimeoutMS int      `json:"timeout_ms"`
}

type UpstreamDiagnostic struct {
	Upstream       string   `json:"upstream"`
	Protocol       string   `json:"protocol"`
	Status         string   `json:"status"`
	LatencyMS      float64  `json:"latency_ms"`
	Timeout        bool     `json:"timeout,omitempty"`
	Rcode          string   `json:"rcode,omitempty"`
	ARecords       []string `json:"a_records,omitempty"`
	AAAARecords    []string `json:"aaaa_records,omitempty"`
	CNAMERecords   []string `json:"cname_records,omitempty"`
	TransportError string   `json:"transport_error,omitempty"`
	TLSError       string   `json:"tls_error,omitempty"`
	Truncated      bool     `json:"truncated,omitempty"`
	TCPRetry       bool     `json:"tcp_retry,omitempty"`
	AttemptOrder   int      `json:"attempt_order"`
	CacheBypassed  bool     `json:"cache_bypassed"`
	ErrorCategory  string   `json:"error_category,omitempty"`
}

type DiagnosticResult struct {
	Mode             string               `json:"mode"`
	Domain           string               `json:"domain"`
	QType            string               `json:"qtype"`
	Status           string               `json:"status"`
	SelectedUpstream string               `json:"selected_upstream,omitempty"`
	LatencyMS        float64              `json:"latency_ms"`
	Timestamp        int64                `json:"timestamp"`
	CacheBypassed    bool                 `json:"cache_bypassed"`
	Results          []UpstreamDiagnostic `json:"results"`
}

func diagnosticTimeout(ms int) time.Duration {
	if ms == 0 {
		ms = 3000
	}
	return time.Duration(max(500, min(ms, 10000))) * time.Millisecond
}

// RunDiagnostics probes fresh connections without consulting a Resolver, its
// cache or its failure counters. Transport failures are reported per attempt.
func RunDiagnostics(ctx context.Context, req DiagnosticRequest) (*DiagnosticResult, error) {
	return RunDiagnosticsWithTLSConfig(ctx, req, nil)
}

// RunDiagnosticsWithTLSConfig permits a custom trust store for DoT and DoH.
// A nil config uses normal system certificate and hostname verification.
func RunDiagnosticsWithTLSConfig(ctx context.Context, req DiagnosticRequest, tlsCfg *tls.Config) (*DiagnosticResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !validHostname(req.Domain) {
		return nil, errors.New("a valid DNS hostname of at most 253 characters is required")
	}
	if req.Mode == "" {
		req.Mode = DiagModeIndividual
	}
	if req.Mode != DiagModeIndividual && req.Mode != DiagModeEffective {
		return nil, errors.New("diagnostic mode must be individual or effective")
	}
	req.QType = strings.ToUpper(req.QType)
	if req.QType == "" {
		req.QType = "A"
	}
	if req.QType != "A" && req.QType != "AAAA" {
		return nil, errors.New("diagnostic query type must be A or AAAA")
	}
	if len(req.Upstreams) > 8 {
		return nil, errors.New("at most 8 upstreams can be tested at once")
	}
	ups, err := ValidateUpstreams(req.Upstreams)
	if err != nil {
		return nil, err
	}

	start := time.Now()
	out := &DiagnosticResult{
		Mode: req.Mode, Domain: req.Domain, QType: req.QType, Timestamp: start.Unix(),
		CacheBypassed: true, Results: make([]UpstreamDiagnostic, len(ups)),
	}
	timeout := diagnosticTimeout(req.TimeoutMS)
	probe := func(i int) {
		q := new(dns.Msg).SetQuestion(dns.Fqdn(req.Domain), dns.StringToType[req.QType])
		q.SetEdns0(1232, false)
		out.Results[i] = diagnoseUpstream(ctx, ups[i], q, timeout, tlsCfg)
		out.Results[i].AttemptOrder = i + 1
	}

	if req.Mode == DiagModeEffective {
		for i := range ups {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			probe(i)
			// Production falls back only on transport failures. Even a
			// SERVFAIL or REFUSED is a response from this upstream.
			d := out.Results[i]
			if d.Status == HealthHealthy || d.Status == HealthDNSError {
				out.SelectedUpstream = d.Upstream
				out.Results = out.Results[:i+1]
				break
			}
		}
	} else {
		var group errgroup.Group
		group.SetLimit(4)
		for i := range ups {
			group.Go(func() error {
				if err := ctx.Err(); err != nil {
					return err
				}
				probe(i)
				return nil
			})
		}
		if err := group.Wait(); err != nil {
			return nil, err
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	out.LatencyMS = float64(time.Since(start)) / float64(time.Millisecond)
	out.Status = diagnosticHealth(out.Results)
	return out, nil
}

// A healthy answer after a transport failure is degraded, as is a mix of healthy
// and failed individual probes. Report timeout only if every attempt expired.
func diagnosticHealth(results []UpstreamDiagnostic) string {
	healthy := 0
	failure := HealthTimeout
	for _, d := range results {
		switch d.Status {
		case HealthHealthy:
			healthy++
		case HealthDNSError:
			failure = HealthDNSError
		case HealthUnreachable:
			if failure == HealthTimeout {
				failure = HealthUnreachable
			}
		}
	}
	if healthy == len(results) {
		return HealthHealthy
	}
	if healthy > 0 {
		return HealthDegraded
	}
	return failure
}

func diagnoseUpstream(parent context.Context, u UpstreamInfo, q *dns.Msg, timeout time.Duration, tlsCfg *tls.Config) UpstreamDiagnostic {
	start := time.Now()
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	d := UpstreamDiagnostic{Upstream: u.Raw, Protocol: u.Protocol, CacheBypassed: true}

	var m *dns.Msg
	var err error
	if u.Protocol == "https" {
		m, err = diagnosticHTTPS(ctx, u.URL, q, tlsCfg)
	} else {
		m, err = diagnosticDNS(ctx, u.Protocol, u.Addr, q, timeout, tlsCfg)
		if err == nil && u.Protocol == "udp" && m.Truncated {
			d.Truncated, d.TCPRetry = true, true
			// Both exchanges share this upstream's single timeout budget.
			m, err = diagnosticDNS(ctx, "tcp", u.Addr, q, timeout, nil)
		}
	}
	d.LatencyMS = float64(time.Since(start)) / float64(time.Millisecond)
	if err == nil && !matchesDiagnosticQuery(q, m) {
		err = errors.New("DNS response does not match the query")
	}
	if err != nil {
		netErr, _ := errors.AsType[net.Error](err)
		tlsErr, isTLS := errors.AsType[diagnosticTLSError](err)
		switch {
		case errors.Is(ctx.Err(), context.DeadlineExceeded), errors.Is(err, context.DeadlineExceeded), netErr != nil && netErr.Timeout():
			d.Status, d.ErrorCategory, d.Timeout = HealthTimeout, "timeout", true
		case isTLS:
			d.Status, d.ErrorCategory, d.TLSError = HealthUnreachable, "tls", tlsErr.Error()
		default:
			d.Status, d.ErrorCategory, d.TransportError = HealthUnreachable, "transport", err.Error()
		}
		return d
	}

	d.Truncated = d.Truncated || m.Truncated
	d.Rcode = dns.RcodeToString[m.Rcode]
	if d.Rcode == "" {
		d.Rcode = strconv.Itoa(m.Rcode)
	}
	switch m.Rcode {
	case dns.RcodeSuccess, dns.RcodeNameError:
		d.Status = HealthHealthy
	default:
		d.Status, d.ErrorCategory = HealthDNSError, HealthDNSError
	}
	for _, rr := range m.Answer {
		switch a := rr.(type) {
		case *dns.A:
			d.ARecords = append(d.ARecords, a.A.String())
		case *dns.AAAA:
			d.AAAARecords = append(d.AAAARecords, a.AAAA.String())
		case *dns.CNAME:
			d.CNAMERecords = append(d.CNAMERecords, a.Target)
		}
	}
	return d
}

func matchesDiagnosticQuery(q, m *dns.Msg) bool {
	if !m.Response || m.Id != q.Id || m.Opcode != q.Opcode {
		return false
	}
	// A server unable to parse the question may return a header-only error.
	if len(m.Question) == 0 {
		return m.Rcode != dns.RcodeSuccess
	}
	want, got := q.Question[0], m.Question[0]
	return len(m.Question) == 1 && got.Qtype == want.Qtype && got.Qclass == want.Qclass &&
		strings.EqualFold(got.Name, want.Name)
}

// Tag handshake errors at their source. A TCP dial failure on a TLS endpoint
// is still a transport error, while a handshake failure can also be a timeout.
type diagnosticTLSError struct{ error }

func (e diagnosticTLSError) Unwrap() error { return e.error }

func diagnosticDialTLS(ctx context.Context, network, addr string, tlsCfg *tls.Config, https bool) (net.Conn, error) {
	conn, err := new(net.Dialer).DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	cfg := tlsCfg.Clone()
	if cfg == nil {
		cfg = &tls.Config{}
	}
	if cfg.ServerName == "" {
		cfg.ServerName, _, _ = net.SplitHostPort(addr)
	}
	if https && len(cfg.NextProtos) == 0 {
		cfg.NextProtos = []string{"h2", "http/1.1"}
	}
	secure := tls.Client(conn, cfg)
	if err := secure.HandshakeContext(ctx); err != nil {
		conn.Close()
		return nil, diagnosticTLSError{err}
	}
	return secure, nil
}

func diagnosticDNS(ctx context.Context, proto, addr string, q *dns.Msg, timeout time.Duration, tlsCfg *tls.Config) (*dns.Msg, error) {
	var conn net.Conn
	var err error
	if proto == "tls" {
		conn, err = diagnosticDialTLS(ctx, "tcp", addr, tlsCfg, false)
	} else {
		conn, err = new(net.Dialer).DialContext(ctx, proto, addr)
	}
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	// ExchangeWithConnContext sets deadlines but a caller can cancel a
	// blocked read well before its deadline.
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	client := dns.Client{Timeout: timeout}
	m, _, err := client.ExchangeWithConnContext(ctx, q, &dns.Conn{Conn: conn})
	return m, err
}

func diagnosticHTTPS(ctx context.Context, endpoint string, q *dns.Msg, tlsCfg *tls.Config) (*dns.Msg, error) {
	wire, err := q.Pack()
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(wire))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	client := &http.Client{
		Transport: &http.Transport{
			ForceAttemptHTTP2: true,
			DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return diagnosticDialTLS(ctx, network, addr, tlsCfg, true)
			},
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	defer client.CloseIdleConnections()
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("DoH returned HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, dns.MaxMsgSize+1))
	if err != nil {
		return nil, err
	}
	if len(body) > dns.MaxMsgSize {
		return nil, errors.New("oversized DoH response")
	}
	m := new(dns.Msg)
	if err := m.Unpack(body); err != nil {
		return nil, err
	}
	return m, nil
}
