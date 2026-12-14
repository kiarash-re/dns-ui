package probe

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestServiceStatus(t *testing.T) {
	for _, tc := range []struct {
		name       string
		code       int
		mitigated  string
		body, want string
		banned     bool
	}{
		{name: "healthy", code: 200, want: Healthy},
		{name: "redirect", code: 302, want: Healthy},
		{name: "forbidden", code: 403, want: Forbidden, banned: true},
		{name: "legal block", code: 451, want: Blocked, banned: true},
		{name: "challenge header", code: 503, mitigated: "challenge", want: Challenge, banned: true},
		{name: "challenge body", code: 403, body: "src=/cdn-cgi/challenge-platform/script", want: Challenge, banned: true},
		{name: "server failure", code: 502, want: HTTPError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp := &http.Response{StatusCode: tc.code, Header: http.Header{"Cf-Mitigated": {tc.mitigated}}}
			result := ServiceResult{Status: status(resp, tc.body), Code: tc.code}
			if result.Status != tc.want || result.Banned() != tc.banned {
				t.Fatalf("status=%s banned=%v; want %s and %v", result.Status, result.Banned(), tc.want, tc.banned)
			}
		})
	}
}

func TestPublicProbeDestination(t *testing.T) {
	for _, raw := range []string{
		"http://example.org", "https://example.org:8443", "https://example.org?q=1",
		"https://name@example.org", "https://127.0.0.1", "https://[::1]",
		"https://host.home.arpa", "https://cache.internal",
	} {
		if _, err := HTTPSURL(raw); err == nil {
			t.Errorf("accepted an invalid probe URL %s", raw)
		}
	}
	u, err := HTTPSURL("https://EXAMPLE.ORG:443/health")
	if err != nil || u.String() != "https://example.org/health" {
		t.Fatalf("unexpected normalized URL %v: %v", u, err)
	}

	safe := netip.MustParseAddr("1.1.1.1")
	private := netip.MustParseAddr("::ffff:127.0.0.1")
	var dialed []string
	noConnection := errors.New("fake transport")
	resolved := []netip.Addr{safe, private}
	dial := publicDial(func(_ context.Context, network, host string) ([]netip.Addr, error) {
		if network != "ip" || host != "example.org." {
			t.Errorf("incorrect resolver input %s %s", network, host)
		}
		return resolved, nil
	}, func(_ context.Context, _, address string) (net.Conn, error) {
		dialed = append(dialed, address)
		return nil, noConnection
	})
	if _, err := dial(context.Background(), "tcp", "example.org:443"); err == nil || len(dialed) != 0 {
		t.Fatalf("mixed private/public result reached the dialer: %v", dialed)
	}
	resolved = []netip.Addr{safe}
	if _, err := dial(context.Background(), "tcp", "example.org:443"); !errors.Is(err, noConnection) {
		t.Fatal(err)
	}
	if !slices.Equal(dialed, []string{"1.1.1.1:443"}) {
		t.Fatalf("unexpected dial destinations %v", dialed)
	}
}

func TestParseSubscriptionDomains(t *testing.T) {
	in := "\uFEFF# comment\nEXAMPLE.com. # ignored\nfull:example.COM\napi.example.com\n"
	got, err := ParseDomains(strings.NewReader(in))
	if err != nil || !slices.Equal(got, []string{"api.example.com", "example.com"}) {
		t.Fatalf("parsed %v: %v", got, err)
	}
	for _, bad := range []string{"*.example.com", "https://example.com", "domain:example.com", "# empty"} {
		if _, err := ParseDomains(strings.NewReader(bad)); err == nil {
			t.Errorf("accepted invalid list %q", bad)
		}
	}
}

func TestServiceTimingsSeparatesTLSAndReply(t *testing.T) {
	const replyDelay = 120 * time.Millisecond
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(replyDelay)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	var timings serviceTimings
	req, err := http.NewRequestWithContext(httptrace.WithClientTrace(context.Background(), timings.trace()), http.MethodGet, srv.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	client := srv.Client()
	client.Transport.(*http.Transport).TLSClientConfig.MinVersion = tls.VersionTLS12
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	tlsMS, replyMS := timings.durations()
	if replyMS < 100 {
		t.Fatalf("expected replyMS >= 100ms for %v delayed handler, got tlsMS=%d replyMS=%d", replyDelay, tlsMS, replyMS)
	}
	if tlsMS >= 100 {
		t.Fatalf("expected tlsMS < 100ms (handshake only), got tlsMS=%d replyMS=%d", tlsMS, replyMS)
	}
}
