package probe

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var iranPoisonedPrefix = netip.MustParsePrefix("10.10.34.0/24")

var rejectedDomainSuffixes = []string{
	".localhost",
	".local",
	".internal",
	".onion",
	".home.arpa",
	".arpa",
	".lan",
}

var strongGeoBlockHints = []string{
	"not available in your country",
	"error 1009",
	"unsupported_country",
	"restricted region",
	"country is not supported",
	"geo-blocked",
	"unavailable in your region",
}

var challengeBodyHints = []string{
	"just a moment",
	"attention required",
	"checking your browser",
	"/cdn-cgi/challenge-platform/",
	"cf-turnstile",
	"verify you are human",
	"enable javascript and cookies to continue",
	"ddos-guard",
}

// DomainProbeResult captures DNS, TCP, TLS, and HTTP reachability diagnostics for a single domain.
type DomainProbeResult struct {
	Domain      string   `json:"domain"`
	DNSIPs      []string `json:"dns_ips,omitempty"`
	DNSPoisoned bool     `json:"dns_poisoned,omitempty"`
	DNSErr      string   `json:"dns_err,omitempty"`
	TCP443OK    bool     `json:"tcp_443_ok"`
	TCP80OK     bool     `json:"tcp_80_ok"`
	TLSOK       bool     `json:"tls_ok"`
	TLSErr      string   `json:"tls_err,omitempty"`
	HTTPStatus  int      `json:"http_status,omitempty"`
	GeoBlocked  bool     `json:"geo_blocked,omitempty"`
	GeoHint     string   `json:"geo_hint,omitempty"`
	Challenge   bool     `json:"challenge,omitempty"`
	LatencyMS   int64    `json:"latency_ms"`
	Err         string   `json:"err,omitempty"`
	ProbedAt    int64    `json:"probed_at"`

	ExecutionOrigin string `json:"execution_origin,omitempty"`
	NodeID          *int64 `json:"node_id,omitempty"`
	NodeName        string `json:"node_name,omitempty"`
	ResolverType    string `json:"resolver_type,omitempty"`
}

// DomainProbeOptions controls timeout and depth of ProbeDomain.
type DomainProbeOptions struct {
	Timeout time.Duration // default 4s, clamped to [100ms, 30s]
	TCPOnly bool          // if true, only run DNS + TCP 443/80 checks
}

// IsPoisonedIranIP reports whether ip falls inside the known Iran DNS poisoning sinkhole 10.10.34.0/24.
func IsPoisonedIranIP(ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	return iranPoisonedPrefix.Contains(ip.Unmap())
}

type domainProbeDeps struct {
	resolve   resolveIP
	dial      dialIP
	tlsConfig func(host string) *tls.Config
}

func defaultDomainProbeDeps() domainProbeDeps {
	return domainProbeDeps{
		resolve: net.DefaultResolver.LookupNetIP,
		dial:    PublicDialContext(false),
		tlsConfig: func(host string) *tls.Config {
			return &tls.Config{
				ServerName: host,
				MinVersion: tls.VersionTLS12,
			}
		},
	}
}

func normalizeDomainProbeTimeout(d time.Duration) time.Duration {
	if d <= 0 {
		return 4 * time.Second
	}
	return min(max(d, 100*time.Millisecond), 30*time.Second)
}

func isRejectedProbeDomain(host string) bool {
	for _, suffix := range rejectedDomainSuffixes {
		if strings.HasSuffix(host, suffix) {
			return true
		}
	}
	return false
}

// ProbeDomain runs an SSRF-safe DNS, TCP (443 & 80), TLS, and HTTP reachability check against rawDomain.
func ProbeDomain(ctx context.Context, rawDomain string, opts DomainProbeOptions) DomainProbeResult {
	return probeDomainWithDeps(ctx, rawDomain, opts, defaultDomainProbeDeps())
}

func probeDomainWithDeps(ctx context.Context, rawDomain string, opts DomainProbeOptions, deps domainProbeDeps) (res DomainProbeResult) {
	start := time.Now()
	res = DomainProbeResult{
		Domain:       strings.TrimSpace(rawDomain),
		ProbedAt:     start.UnixMilli(),
		ResolverType: "system",
	}
	defer func() {
		res.LatencyMS = time.Since(start).Milliseconds()
	}()

	host, ok := Domain(rawDomain)
	if !ok || isRejectedProbeDomain(host) {
		res.Err = "invalid or non-public domain"
		return res
	}
	res.Domain = host

	parentCtx := ctx
	if err := parentCtx.Err(); err != nil {
		res.Err = err.Error()
		return res
	}
	if deps.resolve == nil {
		deps.resolve = net.DefaultResolver.LookupNetIP
	}
	if deps.dial == nil {
		deps.dial = PublicDialContext(false)
	}

	timeout := normalizeDomainProbeTimeout(opts.Timeout)
	ctx, cancel := context.WithTimeout(parentCtx, timeout)
	defer cancel()

	ips, err := deps.resolve(ctx, "ip", host+".")
	if err != nil {
		res.DNSErr = err.Error()
		res.Err = res.DNSErr
		return res
	}
	if err := parentCtx.Err(); err != nil {
		res.Err = err.Error()
		return res
	}
	if len(ips) == 0 {
		res.DNSErr = "no IP addresses returned"
		res.Err = res.DNSErr
		return res
	}

	seen := make(map[netip.Addr]bool, len(ips))
	publicIPs := make([]netip.Addr, 0, len(ips))
	var hasPoisoned, hasNonPublic bool
	for _, rawIP := range ips {
		uip := rawIP.Unmap()
		if !uip.IsValid() || seen[uip] {
			continue
		}
		seen[uip] = true
		res.DNSIPs = append(res.DNSIPs, uip.String())
		if IsPoisonedIranIP(uip) {
			hasPoisoned = true
			continue
		}
		if !PublicIP(uip) {
			hasNonPublic = true
			continue
		}
		publicIPs = append(publicIPs, uip)
	}
	if hasPoisoned {
		res.DNSPoisoned = true
		return res
	}
	if hasNonPublic || len(publicIPs) == 0 {
		res.Err = "hostname resolves to a non-public address"
		return res
	}

	dialFirst := func(port string) net.Conn {
		perAttempt := timeout / 2
		if perAttempt > 2*time.Second {
			perAttempt = 2 * time.Second
		}
		if perAttempt < 500*time.Millisecond {
			perAttempt = 500 * time.Millisecond
		}
		for _, ip := range publicIPs {
			if ctx.Err() != nil {
				return nil
			}
			attemptCtx, attemptCancel := context.WithTimeout(ctx, perAttempt)
			conn, derr := deps.dial(attemptCtx, "tcp", net.JoinHostPort(ip.String(), port))
			attemptCancel()
			if derr == nil {
				return conn
			}
		}
		return nil
	}

	var conn443, conn80 net.Conn
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		conn443 = dialFirst("443")
	}()
	go func() {
		defer wg.Done()
		conn80 = dialFirst("80")
	}()
	wg.Wait()

	var handed443, handed80 atomic.Bool
	defer func() {
		if conn443 != nil && !handed443.Load() {
			conn443.Close()
		}
		if conn80 != nil && !handed80.Load() {
			conn80.Close()
		}
	}()

	res.TCP443OK = conn443 != nil
	res.TCP80OK = conn80 != nil

	if err := parentCtx.Err(); err != nil {
		res.Err = err.Error()
		return res
	}

	if opts.TCPOnly {
		return res
	}

	var tlsConn *tls.Conn
	if res.TCP443OK {
		var tlsCfg *tls.Config
		if deps.tlsConfig != nil {
			tlsCfg = deps.tlsConfig(host)
		}
		if tlsCfg == nil {
			tlsCfg = &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}
		} else {
			tlsCfg = tlsCfg.Clone()
			if tlsCfg.ServerName == "" {
				tlsCfg.ServerName = host
			}
			if tlsCfg.MinVersion == 0 {
				tlsCfg.MinVersion = tls.VersionTLS12
			}
		}
		if deadline, ok := ctx.Deadline(); ok {
			_ = conn443.SetDeadline(deadline)
		}
		candidate := tls.Client(conn443, tlsCfg)
		if err := candidate.HandshakeContext(ctx); err != nil {
			res.TLSErr = err.Error()
			if perr := parentCtx.Err(); perr != nil {
				res.Err = perr.Error()
			}
			_ = candidate.Close()
			conn443 = nil
		} else {
			res.TLSOK = true
			tlsConn = candidate
		}
	}

	if err := parentCtx.Err(); err != nil {
		res.Err = err.Error()
		return res
	}

	var reqURL string
	var tr *http.Transport
	switch {
	case res.TLSOK && tlsConn != nil:
		reqURL = "https://" + host + "/"
		tr = &http.Transport{
			DialTLSContext: func(_ context.Context, _, _ string) (net.Conn, error) {
				if handed443.CompareAndSwap(false, true) {
					return tlsConn, nil
				}
				return nil, errors.New("unexpected secondary TLS dial")
			},
			DisableKeepAlives:      true,
			MaxResponseHeaderBytes: 32 << 10,
		}
	case res.TCP80OK && conn80 != nil:
		reqURL = "http://" + host + "/"
		tr = &http.Transport{
			DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
				if handed80.CompareAndSwap(false, true) {
					if deadline, ok := ctx.Deadline(); ok {
						_ = conn80.SetDeadline(deadline)
					}
					return conn80, nil
				}
				return nil, errors.New("unexpected secondary HTTP dial")
			},
			DisableKeepAlives:      true,
			MaxResponseHeaderBytes: 32 << 10,
		}
	default:
		return res
	}

	client := &http.Client{
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		res.Err = err.Error()
		return res
	}
	req.Header.Set("User-Agent", "Mozilla/5.0")
	req.Header.Set("Accept", "text/html,*/*")

	resp, err := client.Do(req)
	if err != nil {
		res.Err = err.Error()
		return res
	}
	defer resp.Body.Close()

	res.HTTPStatus = resp.StatusCode
	bodyBytes, readErr := io.ReadAll(io.LimitReader(resp.Body, 16<<10))
	if readErr != nil {
		res.Err = readErr.Error()
		return res
	}
	classifyDomainHTTP(&res, resp, string(bodyBytes))
	return res
}

func isHTTPChallenge(resp *http.Response, lowerBody string) bool {
	if strings.EqualFold(resp.Header.Get("Cf-Mitigated"), "challenge") {
		return true
	}
	if wafAction := strings.ToLower(strings.TrimSpace(resp.Header.Get("X-Amzn-Waf-Action"))); wafAction == "challenge" || wafAction == "captcha" {
		return true
	}
	for _, hint := range challengeBodyHints {
		if strings.Contains(lowerBody, hint) {
			return true
		}
	}
	return false
}

func classifyDomainHTTP(res *DomainProbeResult, resp *http.Response, rawBody string) {
	body := strings.ToLower(rawBody)

	if isHTTPChallenge(resp, body) {
		res.Challenge = true
		return
	}

	for _, hint := range strongGeoBlockHints {
		if strings.Contains(body, hint) {
			res.GeoBlocked = true
			res.GeoHint = hint
			return
		}
	}

	if resp.StatusCode == http.StatusUnavailableForLegalReasons {
		res.GeoBlocked = true
		res.GeoHint = "http 451"
		return
	}
}
