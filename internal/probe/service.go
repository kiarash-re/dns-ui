package probe

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptrace"
	"slices"
	"strings"
	"sync"
	"time"
)

// ServiceResult is a synthetic HTTPS response summary without response bodies or credentials.
type ServiceResult struct {
	Status  string `json:"status"`
	Code    int    `json:"code,omitempty"`
	MS      int64  `json:"ms"`
	TLSMS   int64  `json:"tls_ms,omitempty"`
	ReplyMS int64  `json:"reply_ms,omitempty"`
}

const (
	Healthy   = "ok"
	Forbidden = "forbidden"
	Blocked   = "blocked"
	Challenge = "challenge"
	TLSError  = "tls_error"
	Network   = "network_error"
	HTTPError = "http_error"
)

func (r ServiceResult) Banned() bool {
	return r.Status == Forbidden || r.Status == Blocked || r.Status == Challenge
}

type serviceTimings struct {
	mu        sync.Mutex
	tlsStart  time.Time
	tlsDone   time.Time
	wroteReq  time.Time
	firstByte time.Time
}

func (t *serviceTimings) trace() *httptrace.ClientTrace {
	return &httptrace.ClientTrace{
		TLSHandshakeStart: func() {
			t.mu.Lock()
			t.tlsStart = time.Now()
			t.mu.Unlock()
		},
		TLSHandshakeDone: func(_ tls.ConnectionState, _ error) {
			t.mu.Lock()
			t.tlsDone = time.Now()
			t.mu.Unlock()
		},
		WroteRequest: func(_ httptrace.WroteRequestInfo) {
			t.mu.Lock()
			t.wroteReq = time.Now()
			t.mu.Unlock()
		},
		GotFirstResponseByte: func() {
			t.mu.Lock()
			t.firstByte = time.Now()
			t.mu.Unlock()
		},
	}
}

func (t *serviceTimings) durations() (tlsMS, replyMS int64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.tlsStart.IsZero() && !t.tlsDone.IsZero() && !t.tlsDone.Before(t.tlsStart) {
		tlsMS = t.tlsDone.Sub(t.tlsStart).Milliseconds()
	}
	replyOrigin := t.wroteReq
	if replyOrigin.IsZero() {
		replyOrigin = t.tlsDone
	}
	if !replyOrigin.IsZero() && !t.firstByte.IsZero() && !t.firstByte.Before(replyOrigin) {
		replyMS = t.firstByte.Sub(replyOrigin).Milliseconds()
	}
	return tlsMS, replyMS
}

// Service retrieves a page from the node's actual HTTPS egress. Redirects are reported as
// successful reachability at the original domain, with no request to their destinations.
func Service(ctx context.Context, raw string) ServiceResult {
	var timings serviceTimings
	tracedCtx := httptrace.WithClientTrace(ctx, timings.trace())
	start := time.Now()
	resp, err := httpsRequest(tracedCtx, raw, "text/html,application/json;q=0.9,*/*;q=0.5", false)
	tlsMS, replyMS := timings.durations()
	r := ServiceResult{Status: Network, MS: time.Since(start).Milliseconds(), TLSMS: tlsMS, ReplyMS: replyMS}
	if err != nil {
		var certErr x509.CertificateInvalidError
		var unknown x509.UnknownAuthorityError
		var hostname x509.HostnameError
		if errors.As(err, &certErr) || errors.As(err, &unknown) || errors.As(err, &hostname) || strings.Contains(err.Error(), "tls:") || strings.Contains(err.Error(), "TLS handshake") {
			r.Status = TLSError
		}
		return r
	}
	defer resp.Body.Close()
	r.Code = resp.StatusCode
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<10))
	r.Status = status(resp, string(body))
	return r
}

func status(resp *http.Response, body string) string {
	body = strings.ToLower(body)
	switch {
	case strings.EqualFold(resp.Header.Get("Cf-Mitigated"), "challenge") || strings.Contains(body, "/cdn-cgi/challenge-platform/"):
		return Challenge
	case resp.StatusCode == http.StatusForbidden:
		return Forbidden
	case resp.StatusCode == http.StatusUnavailableForLegalReasons:
		return Blocked
	case resp.StatusCode >= 200 && resp.StatusCode < 400:
		return Healthy
	default:
		return HTTPError
	}
}

const MaxDomains = 5000
const maxListBytes = 1 << 20

// Subscription reads a plain-text list of exact domains, one per line. Blank lines and
// comments beginning with # are supported. Invalid lists are rejected as a unit.
func Subscription(ctx context.Context, raw string) ([]string, error) {
	resp, err := httpsRequest(ctx, raw, "text/plain", true)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("subscription server returned HTTP %d", resp.StatusCode)
	}
	limited := &io.LimitedReader{R: resp.Body, N: maxListBytes + 1}
	domains, err := ParseDomains(limited)
	if limited.N <= 0 {
		return nil, errors.New("subscription exceeds 1 MiB")
	}
	return domains, err
}

// ParseDomains validates and deduplicates a subscription body before any rules are changed.
func ParseDomains(r io.Reader) ([]string, error) {
	seen := make(map[string]bool)
	domains := make([]string, 0)
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 1024), 4096)
	line := 0
	for scanner.Scan() {
		line++
		raw, _, _ := strings.Cut(strings.TrimPrefix(scanner.Text(), "\uFEFF"), "#")
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		name, ok := Domain(strings.TrimPrefix(raw, "full:"))
		if !ok {
			return nil, fmt.Errorf("line %d is not an exact DNS hostname", line)
		}
		if !seen[name] {
			seen[name] = true
			domains = append(domains, name)
			if len(domains) > MaxDomains {
				return nil, fmt.Errorf("subscription exceeds %d domains", MaxDomains)
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, errors.New("subscription contains an unreadable or oversized line")
	}
	if len(domains) == 0 {
		return nil, errors.New("subscription contains no domains")
	}
	slices.Sort(domains)
	return domains, nil
}
