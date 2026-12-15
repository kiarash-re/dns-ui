package probe

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

const (
	// DefaultDownloadProbeMaxBytes is the default cap for bounded artifact download probes (64 KiB).
	DefaultDownloadProbeMaxBytes int64 = 64 << 10
	// MaxDownloadProbeBytes is the hard ceiling for bounded artifact download probes (256 KiB).
	MaxDownloadProbeBytes int64 = 256 << 10
	// DefaultDownloadProbeMinBytes is the minimum payload size required to verify artifact content.
	DefaultDownloadProbeMinBytes int64 = 64
	// DefaultDownloadProbeTimeout is the default network timeout for a bounded download probe.
	DefaultDownloadProbeTimeout = 5 * time.Second
	// MaxDownloadProbeTimeout is the hard timeout cap for a bounded download probe.
	MaxDownloadProbeTimeout = 8 * time.Second
)

// approvedArtifactPathPrefixes restricts bounded download probes to controlled artifact paths
// unless the caller supplies an explicit approved path allowlist.
var approvedArtifactPathPrefixes = []string{
	"/downloads/",
	"/download/",
	"/releases/",
	"/artifacts/",
	"/packages/",
	"/files/",
	"/assets/",
	"/dist/",
	"/pub/",
	"/pool/",
	"/cdn/",
	"/patches/",
	"/updates/",
	"/blobs/",
	"/mirror/",
	"/static/",
	"/media/",
	"/objects/",
}

var authPathHints = []string{
	"login",
	"signin",
	"sign-in",
	"auth",
	"oauth",
	"sso",
	"account",
	"accounts",
	"session",
	"passport",
	"idp",
	"callback",
	"authorize",
	"token",
}

var authCookieHints = []string{
	"session",
	"auth",
	"login",
	"signin",
	"sso",
	"oauth",
	"csrf",
	"xsrf",
	"token",
	"jwt",
	"sid=",
}

// DownloadProbeSpec configures an approved bounded HTTPS download or range request.
type DownloadProbeSpec struct {
	Host                string        `json:"host"`
	Path                string        `json:"path"`
	ApprovedPaths       []string      `json:"approved_paths,omitempty"`
	RangeEnd            int64         `json:"range_end,omitempty"`
	MinBytes            int64         `json:"min_bytes,omitempty"`
	MaxBytes            int64         `json:"max_bytes,omitempty"`
	AllowedContentTypes []string      `json:"allowed_content_types,omitempty"`
	ExpectedSHA256      string        `json:"expected_sha256,omitempty"`
	ExpectedPrefix      []byte        `json:"expected_prefix,omitempty"`
	RequireRangeSupport bool          `json:"require_range_support,omitempty"`
	Timeout             time.Duration `json:"timeout,omitempty"`
}

// NormalizedDownloadTarget is a validated, SSRF-safe HTTPS artifact target.
type NormalizedDownloadTarget struct {
	Host                string
	Path                string
	URL                 string
	RangeEnd            int64
	MinBytes            int64
	MaxBytes            int64
	AllowedContentTypes []string
	ExpectedSHA256      string
	ExpectedPrefix      []byte
	RequireRangeSupport bool
	Timeout             time.Duration
}

// DownloadProbeResult captures a single vantage's bounded HTTPS artifact verification.
type DownloadProbeResult struct {
	Domain          string   `json:"domain"`
	TargetPath      string   `json:"target_path"`
	DNSIPs          []string `json:"dns_ips,omitempty"`
	DNSPoisoned     bool     `json:"dns_poisoned,omitempty"`
	DNSErr          string   `json:"dns_err,omitempty"`
	TCP443OK        bool     `json:"tcp_443_ok"`
	TLSOK           bool     `json:"tls_ok"`
	TLSVersion      string   `json:"tls_version,omitempty"`
	TLSErr          string   `json:"tls_err,omitempty"`
	HTTPStatus      int      `json:"http_status,omitempty"`
	ContentType     string   `json:"content_type,omitempty"`
	ContentRange    string   `json:"content_range,omitempty"`
	BytesRead       int64    `json:"bytes_read"`
	ContentSHA256   string   `json:"content_sha256,omitempty"`
	ContentVerified bool     `json:"content_verified"`
	AuthRedirect    bool     `json:"auth_redirect,omitempty"`
	GeoBlocked      bool     `json:"geo_blocked,omitempty"`
	Challenge       bool     `json:"challenge,omitempty"`
	HomepageOnly    bool     `json:"homepage_only,omitempty"`
	Outcome         string   `json:"outcome"` // pass | fail | unknown
	FailureReason   string   `json:"failure_reason,omitempty"`
	LatencyMS       int64    `json:"latency_ms"`
	ProbedAt        int64    `json:"probed_at"`
}

// DownloadComparisonResult summarizes direct Iranian path vs current edge bounded download evidence.
type DownloadComparisonResult struct {
	Status       string   `json:"status"` // verified_direct | blocked_direct | auth_mixed | content_mismatch | tls_failed | homepage_insufficient | edge_failed | stale | unavailable
	DirectOK     bool     `json:"direct_ok"`
	EdgeOK       bool     `json:"edge_ok"`
	ContentMatch bool     `json:"content_match"`
	TLSMatch     bool     `json:"tls_match"`
	Confidence   string   `json:"confidence"` // high | medium | low | none
	Summary      string   `json:"summary"`
	Reasons      []string `json:"reasons,omitempty"`
}

type downloadProbeDeps struct {
	resolve   resolveIP
	dial      dialIP
	tlsConfig func(host string) *tls.Config
	now       func() time.Time
}

func defaultDownloadProbeDeps() downloadProbeDeps {
	return downloadProbeDeps{
		resolve: net.DefaultResolver.LookupNetIP,
		dial:    PublicDialContext(false),
		tlsConfig: func(host string) *tls.Config {
			return &tls.Config{
				ServerName: host,
				MinVersion: tls.VersionTLS12,
			}
		},
		now: time.Now,
	}
}

func normalizeDownloadProbeTimeout(d time.Duration) time.Duration {
	if d <= 0 {
		return DefaultDownloadProbeTimeout
	}
	if d < time.Second {
		return time.Second
	}
	if d > MaxDownloadProbeTimeout {
		return MaxDownloadProbeTimeout
	}
	return d
}

// ValidateDownloadTarget validates that spec targets an approved, bounded HTTPS artifact
// on a controlled non-homepage path without query parameters, credentials, or private hosts.
func ValidateDownloadTarget(spec DownloadProbeSpec) (NormalizedDownloadTarget, error) {
	host, ok := Domain(spec.Host)
	if !ok || isRejectedProbeDomain(host) {
		return NormalizedDownloadTarget{}, errors.New("invalid or non-public download hostname")
	}

	rawPath := strings.TrimSpace(spec.Path)
	if rawPath == "" || rawPath == "/" || strings.EqualFold(rawPath, "/index.html") || strings.EqualFold(rawPath, "/index.htm") {
		return NormalizedDownloadTarget{}, errors.New("controlled artifact path is required; homepage path is insufficient")
	}
	if !strings.HasPrefix(rawPath, "/") {
		return NormalizedDownloadTarget{}, errors.New("download path must start with '/'")
	}
	if len(rawPath) > 256 {
		return NormalizedDownloadTarget{}, errors.New("download path is too long")
	}
	if strings.ContainsAny(rawPath, "?#\\\r\n\t ") || strings.Contains(rawPath, "..") || strings.Contains(rawPath, "//") {
		return NormalizedDownloadTarget{}, errors.New("download path contains disallowed characters or traversal")
	}
	for _, r := range rawPath {
		if r < 0x21 || r > 0x7e {
			return NormalizedDownloadTarget{}, errors.New("download path must contain printable ASCII only")
		}
	}

	lowerPath := strings.ToLower(rawPath)
	for _, hint := range authPathHints {
		if strings.Contains(lowerPath, "/"+hint) || strings.HasSuffix(lowerPath, "/"+hint) {
			return NormalizedDownloadTarget{}, fmt.Errorf("download path %q appears to be an authentication endpoint", rawPath)
		}
	}

	if len(spec.ApprovedPaths) > 0 {
		matched := false
		for _, ap := range spec.ApprovedPaths {
			if strings.TrimSpace(ap) == rawPath {
				matched = true
				break
			}
		}
		if !matched {
			return NormalizedDownloadTarget{}, fmt.Errorf("download path %q is not in the approved path allowlist", rawPath)
		}
	} else {
		matchedPrefix := false
		for _, pfx := range approvedArtifactPathPrefixes {
			if strings.HasPrefix(lowerPath, pfx) && len(rawPath) > len(pfx) {
				matchedPrefix = true
				break
			}
		}
		if !matchedPrefix {
			return NormalizedDownloadTarget{}, fmt.Errorf("download path %q is outside controlled artifact prefixes", rawPath)
		}
	}

	rawURL := "https://" + host + rawPath
	parsed, err := HTTPSURL(rawURL)
	if err != nil {
		return NormalizedDownloadTarget{}, err
	}

	maxBytes := spec.MaxBytes
	if maxBytes <= 0 {
		maxBytes = DefaultDownloadProbeMaxBytes
	}
	if maxBytes > MaxDownloadProbeBytes {
		return NormalizedDownloadTarget{}, fmt.Errorf("max_bytes %d exceeds hard limit %d", maxBytes, MaxDownloadProbeBytes)
	}

	minBytes := spec.MinBytes
	if minBytes <= 0 {
		minBytes = DefaultDownloadProbeMinBytes
	}
	if minBytes > maxBytes {
		return NormalizedDownloadTarget{}, errors.New("min_bytes cannot exceed max_bytes")
	}

	rangeEnd := spec.RangeEnd
	if rangeEnd <= 0 {
		rangeEnd = maxBytes - 1
	}
	if rangeEnd >= MaxDownloadProbeBytes || rangeEnd+1 > maxBytes {
		return NormalizedDownloadTarget{}, fmt.Errorf("range_end %d exceeds max_bytes %d", rangeEnd, maxBytes)
	}

	expectedHash := strings.ToLower(strings.TrimSpace(spec.ExpectedSHA256))
	if expectedHash != "" {
		if len(expectedHash) != 64 {
			return NormalizedDownloadTarget{}, errors.New("expected_sha256 must be 64 hex characters")
		}
		if _, err := hex.DecodeString(expectedHash); err != nil {
			return NormalizedDownloadTarget{}, errors.New("expected_sha256 must be valid hexadecimal")
		}
	}

	allowedCT := make([]string, 0, len(spec.AllowedContentTypes))
	for _, ct := range spec.AllowedContentTypes {
		ct = strings.ToLower(strings.TrimSpace(ct))
		if ct != "" {
			allowedCT = append(allowedCT, ct)
		}
	}

	return NormalizedDownloadTarget{
		Host:                host,
		Path:                parsed.Path,
		URL:                 parsed.String(),
		RangeEnd:            rangeEnd,
		MinBytes:            minBytes,
		MaxBytes:            maxBytes,
		AllowedContentTypes: allowedCT,
		ExpectedSHA256:      expectedHash,
		ExpectedPrefix:      append([]byte(nil), spec.ExpectedPrefix...),
		RequireRangeSupport: spec.RequireRangeSupport,
		Timeout:             normalizeDownloadProbeTimeout(spec.Timeout),
	}, nil
}

// ProbeDownload runs a strictly bounded, SSRF-safe HTTPS range/artifact download check
// verifying TLS certificate chain/hostname and expected non-HTML content.
func ProbeDownload(ctx context.Context, spec DownloadProbeSpec) DownloadProbeResult {
	return probeDownloadWithDeps(ctx, spec, defaultDownloadProbeDeps())
}

func probeDownloadWithDeps(ctx context.Context, spec DownloadProbeSpec, deps downloadProbeDeps) (res DownloadProbeResult) {
	nowFn := deps.now
	if nowFn == nil {
		nowFn = time.Now
	}
	start := nowFn().UTC()
	res = DownloadProbeResult{
		Domain:     strings.TrimSpace(spec.Host),
		TargetPath: strings.TrimSpace(spec.Path),
		Outcome:    "fail",
		ProbedAt:   start.UnixMilli(),
	}
	defer func() {
		elapsed := nowFn().UTC().Sub(start).Milliseconds()
		if elapsed < 0 {
			elapsed = 0
		}
		res.LatencyMS = elapsed
	}()

	target, err := ValidateDownloadTarget(spec)
	if err != nil {
		if strings.Contains(err.Error(), "homepage") {
			res.HomepageOnly = true
		}
		if strings.Contains(err.Error(), "authentication") {
			res.AuthRedirect = true
		}
		res.FailureReason = err.Error()
		return res
	}
	res.Domain = target.Host
	res.TargetPath = target.Path

	if err := ctx.Err(); err != nil {
		res.Outcome = "unknown"
		res.FailureReason = err.Error()
		return res
	}
	if deps.resolve == nil {
		deps.resolve = net.DefaultResolver.LookupNetIP
	}
	if deps.dial == nil {
		deps.dial = PublicDialContext(false)
	}

	probeCtx, cancel := context.WithTimeout(ctx, target.Timeout)
	defer cancel()

	ips, err := deps.resolve(probeCtx, "ip", target.Host+".")
	if err != nil {
		res.DNSErr = err.Error()
		res.FailureReason = "dns_error: " + err.Error()
		return res
	}
	if len(ips) == 0 {
		res.DNSErr = "no IP addresses returned"
		res.FailureReason = "dns_empty"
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
		res.FailureReason = "dns_poisoned"
		return res
	}
	if hasNonPublic || len(publicIPs) == 0 {
		res.FailureReason = "hostname resolves to a non-public address"
		return res
	}

	perAttempt := target.Timeout / 2
	if perAttempt > 2*time.Second {
		perAttempt = 2 * time.Second
	}
	if perAttempt < 500*time.Millisecond {
		perAttempt = 500 * time.Millisecond
	}

	var conn443 net.Conn
	var dialErr error
	for _, ip := range publicIPs {
		if probeCtx.Err() != nil {
			break
		}
		attemptCtx, attemptCancel := context.WithTimeout(probeCtx, perAttempt)
		c, derr := deps.dial(attemptCtx, "tcp", net.JoinHostPort(ip.String(), "443"))
		attemptCancel()
		if derr == nil {
			conn443 = c
			break
		}
		dialErr = derr
	}
	if conn443 == nil {
		if probeCtx.Err() != nil {
			res.FailureReason = "tcp_443_timeout"
		} else if dialErr != nil {
			res.FailureReason = "tcp_443_failed: " + dialErr.Error()
		} else {
			res.FailureReason = "tcp_443_failed"
		}
		return res
	}
	res.TCP443OK = true

	var handed atomic.Bool
	defer func() {
		if conn443 != nil && !handed.Load() {
			_ = conn443.Close()
		}
	}()

	var tlsCfg *tls.Config
	if deps.tlsConfig != nil {
		tlsCfg = deps.tlsConfig(target.Host)
	}
	if tlsCfg == nil {
		tlsCfg = &tls.Config{ServerName: target.Host, MinVersion: tls.VersionTLS12}
	} else {
		tlsCfg = tlsCfg.Clone()
		if tlsCfg.ServerName == "" {
			tlsCfg.ServerName = target.Host
		}
		if tlsCfg.MinVersion == 0 {
			tlsCfg.MinVersion = tls.VersionTLS12
		}
	}
	if deadline, ok := probeCtx.Deadline(); ok {
		_ = conn443.SetDeadline(deadline)
	}

	tlsConn := tls.Client(conn443, tlsCfg)
	if err := tlsConn.HandshakeContext(probeCtx); err != nil {
		res.TLSErr = err.Error()
		res.FailureReason = "tls_handshake_failed"
		_ = tlsConn.Close()
		conn443 = nil
		return res
	}
	res.TLSOK = true
	res.TLSVersion = tlsVersionString(tlsConn.ConnectionState().Version)

	tr := &http.Transport{
		DialTLSContext: func(_ context.Context, _, _ string) (net.Conn, error) {
			if handed.CompareAndSwap(false, true) {
				return tlsConn, nil
			}
			return nil, errors.New("unexpected secondary TLS dial")
		},
		DisableKeepAlives:      true,
		MaxResponseHeaderBytes: 32 << 10,
	}
	client := &http.Client{
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	req, err := http.NewRequestWithContext(probeCtx, http.MethodGet, target.URL, nil)
	if err != nil {
		res.FailureReason = err.Error()
		return res
	}
	req.Header.Set("Range", fmt.Sprintf("bytes=0-%d", target.RangeEnd))
	req.Header.Set("Accept", "application/octet-stream, */*;q=0.1")
	req.Header.Set("User-Agent", "DNS-UI-DownloadProbe/1")

	resp, err := client.Do(req)
	if err != nil {
		res.FailureReason = "https_request_failed: " + err.Error()
		return res
	}
	defer resp.Body.Close()

	res.HTTPStatus = resp.StatusCode
	res.ContentRange = strings.TrimSpace(resp.Header.Get("Content-Range"))
	if rawCT := strings.TrimSpace(resp.Header.Get("Content-Type")); rawCT != "" {
		if mediaType, _, perr := mime.ParseMediaType(rawCT); perr == nil {
			res.ContentType = strings.ToLower(mediaType)
		} else {
			res.ContentType = strings.ToLower(rawCT)
		}
	}

	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		loc := strings.TrimSpace(resp.Header.Get("Location"))
		if looksLikeAuthRedirect(loc) {
			res.AuthRedirect = true
			res.FailureReason = "auth_redirect"
		} else {
			res.FailureReason = fmt.Sprintf("unexpected_redirect_%d", resp.StatusCode)
		}
		return res
	}

	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusProxyAuthRequired || strings.TrimSpace(resp.Header.Get("WWW-Authenticate")) != "" {
		res.AuthRedirect = true
		res.FailureReason = "auth_required"
		return res
	}

	body, readErr := io.ReadAll(io.LimitReader(resp.Body, target.MaxBytes+1))
	if readErr != nil {
		res.FailureReason = "body_read_failed: " + readErr.Error()
		return res
	}
	res.BytesRead = int64(len(body))

	lowerSample := strings.ToLower(string(body[:min(len(body), 4096)]))
	if isHTTPChallenge(resp, lowerSample) {
		res.Challenge = true
		res.FailureReason = "waf_or_bot_challenge"
		return res
	}
	if resp.StatusCode == http.StatusUnavailableForLegalReasons {
		res.GeoBlocked = true
		res.FailureReason = "geo_blocked_451"
		return res
	}
	for _, hint := range strongGeoBlockHints {
		if strings.Contains(lowerSample, hint) {
			res.GeoBlocked = true
			res.FailureReason = "geo_blocked: " + hint
			return res
		}
	}
	if resp.StatusCode == http.StatusForbidden {
		res.FailureReason = "http_403_blocked"
		return res
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusPartialContent {
		res.FailureReason = fmt.Sprintf("http_status_%d", resp.StatusCode)
		return res
	}
	if hasAuthSetCookie(resp.Header.Values("Set-Cookie")) {
		res.AuthRedirect = true
		res.FailureReason = "auth_session_cookie"
		return res
	}

	if isHTMLArtifactResponse(res.ContentType, body) {
		res.HomepageOnly = true
		res.FailureReason = "homepage_or_html_response"
		return res
	}

	if target.RequireRangeSupport && resp.StatusCode != http.StatusPartialContent {
		res.FailureReason = "range_not_supported"
		return res
	}
	if resp.StatusCode == http.StatusPartialContent && !validZeroContentRange(res.ContentRange, res.BytesRead) {
		res.FailureReason = "invalid_content_range"
		return res
	}

	if res.BytesRead > target.MaxBytes {
		res.FailureReason = "response_exceeds_bound"
		return res
	}
	if res.BytesRead < target.MinBytes {
		res.FailureReason = "response_too_small"
		return res
	}

	if len(target.AllowedContentTypes) > 0 && !matchesAllowedContentType(res.ContentType, target.AllowedContentTypes) {
		res.FailureReason = "unexpected_content_type: " + res.ContentType
		return res
	}
	if len(target.ExpectedPrefix) > 0 && !bytes.HasPrefix(body, target.ExpectedPrefix) {
		res.FailureReason = "content_prefix_mismatch"
		return res
	}

	sum := sha256.Sum256(body)
	res.ContentSHA256 = hex.EncodeToString(sum[:])
	if target.ExpectedSHA256 != "" && !strings.EqualFold(res.ContentSHA256, target.ExpectedSHA256) {
		res.FailureReason = "content_hash_mismatch"
		return res
	}

	res.ContentVerified = true
	res.Outcome = "pass"
	return res
}

// CompareDownloadEvidence evaluates bounded download probes from the direct Iranian path
// against the current edge path. A reachable homepage alone is never sufficient.
func CompareDownloadEvidence(directIR, edge DownloadProbeResult, now time.Time, maxAge time.Duration) DownloadComparisonResult {
	if maxAge <= 0 {
		maxAge = 6 * time.Hour
	}
	now = now.UTC()

	if directIR.ProbedAt <= 0 || edge.ProbedAt <= 0 {
		return DownloadComparisonResult{
			Status:     "unavailable",
			Confidence: "none",
			Summary:    "missing direct Iranian or edge bounded download probe",
			Reasons:    []string{"missing_vantage_observation"},
		}
	}

	directAge := now.Sub(time.UnixMilli(directIR.ProbedAt))
	edgeAge := now.Sub(time.UnixMilli(edge.ProbedAt))
	if directAge > maxAge || edgeAge > maxAge || directAge < -2*time.Minute || edgeAge < -2*time.Minute {
		return DownloadComparisonResult{
			Status:     "stale",
			Confidence: "none",
			Summary:    "bounded download comparison is stale and must be refreshed",
			Reasons:    []string{"stale_download_evidence"},
		}
	}

	if directIR.AuthRedirect || edge.AuthRedirect {
		return DownloadComparisonResult{
			Status:     "auth_mixed",
			Confidence: "low",
			Summary:    "artifact check triggered login/authentication redirect or session cookie",
			Reasons:    []string{"auth_redirect_or_session"},
		}
	}

	if directIR.HomepageOnly || edge.HomepageOnly || strings.TrimSpace(directIR.TargetPath) == "" || directIR.TargetPath == "/" || strings.TrimSpace(edge.TargetPath) == "" || edge.TargetPath == "/" {
		return DownloadComparisonResult{
			Status:     "homepage_insufficient",
			Confidence: "low",
			Summary:    "reachable homepage or HTML response is insufficient for download bypass verification",
			Reasons:    []string{"homepage_only_insufficient"},
		}
	}

	if directIR.TargetPath != edge.TargetPath {
		return DownloadComparisonResult{
			Status:     "content_mismatch",
			Confidence: "low",
			Summary:    "direct Iranian and edge checks probed different artifact paths",
			Reasons:    []string{"target_path_mismatch"},
		}
	}

	edgeOK := edge.Outcome == "pass" && edge.TLSOK && edge.ContentVerified && edge.ContentSHA256 != ""
	directOK := directIR.Outcome == "pass" && directIR.TLSOK && directIR.ContentVerified && directIR.ContentSHA256 != ""
	tlsMatch := directIR.TLSOK && edge.TLSOK

	if !edgeOK {
		reason := edge.FailureReason
		if reason == "" {
			reason = "edge_probe_failed"
		}
		return DownloadComparisonResult{
			Status:     "edge_failed",
			DirectOK:   directOK,
			EdgeOK:     false,
			TLSMatch:   tlsMatch,
			Confidence: "none",
			Summary:    fmt.Sprintf("current edge baseline check failed (%s); cannot verify direct parity", reason),
			Reasons:    []string{reason},
		}
	}

	if !directIR.TLSOK && directIR.TLSErr != "" {
		return DownloadComparisonResult{
			Status:     "tls_failed",
			DirectOK:   false,
			EdgeOK:     true,
			TLSMatch:   false,
			Confidence: "low",
			Summary:    fmt.Sprintf("direct Iranian TLS verification failed (%s) while edge succeeded", directIR.TLSErr),
			Reasons:    []string{"direct_tls_failed"},
		}
	}

	if !directOK {
		reason := directIR.FailureReason
		if reason == "" {
			reason = "direct_download_failed"
		}
		return DownloadComparisonResult{
			Status:     "blocked_direct",
			DirectOK:   false,
			EdgeOK:     true,
			TLSMatch:   tlsMatch,
			Confidence: "low",
			Summary:    fmt.Sprintf("direct Iranian bounded download failed (%s) while current edge passed", reason),
			Reasons:    []string{reason},
		}
	}

	if !strings.EqualFold(directIR.ContentSHA256, edge.ContentSHA256) || directIR.BytesRead != edge.BytesRead {
		return DownloadComparisonResult{
			Status:       "content_mismatch",
			DirectOK:     true,
			EdgeOK:       true,
			ContentMatch: false,
			TLSMatch:     tlsMatch,
			Confidence:   "low",
			Summary:      "direct Iranian artifact bytes did not match current edge SHA-256",
			Reasons:      []string{"sha256_mismatch"},
		}
	}

	summary := fmt.Sprintf("direct IR and edge matched %dB artifact on %s (TLS %s, HTTP %d, sha256:%s)",
		directIR.BytesRead, directIR.TargetPath, directIR.TLSVersion, directIR.HTTPStatus, directIR.ContentSHA256[:min(12, len(directIR.ContentSHA256))])
	return DownloadComparisonResult{
		Status:       "verified_direct",
		DirectOK:     true,
		EdgeOK:       true,
		ContentMatch: true,
		TLSMatch:     true,
		Confidence:   "high",
		Summary:      summary,
		Reasons:      []string{"direct_tls_verified", "artifact_sha256_matched"},
	}
}

func tlsVersionString(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLS 1.3"
	case tls.VersionTLS12:
		return "TLS 1.2"
	default:
		return "unknown"
	}
}

func looksLikeAuthRedirect(location string) bool {
	loc := strings.ToLower(strings.TrimSpace(location))
	if loc == "" {
		return false
	}
	if u, err := url.Parse(loc); err == nil {
		host := strings.ToLower(u.Hostname())
		pathAndQuery := strings.ToLower(u.Path + "?" + u.RawQuery)
		for _, hint := range authPathHints {
			if strings.Contains(host, hint) || strings.Contains(pathAndQuery, hint) {
				return true
			}
		}
		return false
	}
	for _, hint := range authPathHints {
		if strings.Contains(loc, hint) {
			return true
		}
	}
	return false
}

func hasAuthSetCookie(cookies []string) bool {
	for _, c := range cookies {
		low := strings.ToLower(c)
		for _, hint := range authCookieHints {
			if strings.Contains(low, hint) {
				return true
			}
		}
	}
	return false
}

func isHTMLArtifactResponse(contentType string, body []byte) bool {
	ct := strings.ToLower(strings.TrimSpace(contentType))
	if ct == "text/html" || ct == "application/xhtml+xml" {
		return true
	}
	trimmed := bytes.TrimSpace(body[:min(len(body), 512)])
	low := strings.ToLower(string(trimmed))
	return strings.HasPrefix(low, "<!doctype html") || strings.HasPrefix(low, "<html") || strings.HasPrefix(low, "<head")
}

func validZeroContentRange(header string, bytesRead int64) bool {
	// Expected format: "bytes 0-<end>/<total|*>"
	h := strings.TrimSpace(header)
	if !strings.HasPrefix(strings.ToLower(h), "bytes ") {
		return false
	}
	spec := strings.TrimSpace(h[len("bytes "):])
	rangePart, _, ok := strings.Cut(spec, "/")
	if !ok {
		return false
	}
	startStr, endStr, ok := strings.Cut(rangePart, "-")
	if !ok {
		return false
	}
	start, err1 := strconv.ParseInt(startStr, 10, 64)
	end, err2 := strconv.ParseInt(endStr, 10, 64)
	if err1 != nil || err2 != nil || start != 0 || end < 0 {
		return false
	}
	return bytesRead == end-start+1
}

func matchesAllowedContentType(actual string, allowed []string) bool {
	actual = strings.ToLower(strings.TrimSpace(actual))
	if actual == "" {
		return false
	}
	for _, item := range allowed {
		if item == actual {
			return true
		}
		if strings.HasSuffix(item, "/*") && strings.HasPrefix(actual, strings.TrimSuffix(item, "*")) {
			return true
		}
	}
	return false
}
