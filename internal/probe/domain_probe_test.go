package probe

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestIsPoisonedIranIP(t *testing.T) {
	for _, tc := range []struct {
		ip   string
		want bool
	}{
		{"10.10.34.34", true},
		{"10.10.34.35", true},
		{"10.10.34.36", true},
		{"::ffff:10.10.34.35", true},
		{"10.10.35.35", false},
		{"1.1.1.1", false},
		{"127.0.0.1", false},
	} {
		addr := netip.MustParseAddr(tc.ip)
		if got := IsPoisonedIranIP(addr); got != tc.want {
			t.Errorf("IsPoisonedIranIP(%s) = %v, want %v", tc.ip, got, tc.want)
		}
	}
}

func TestProbeDomainRejectsInvalidAndPrivateDomains(t *testing.T) {
	var resolveCalled atomic.Bool
	deps := domainProbeDeps{
		resolve: func(_ context.Context, _, _ string) ([]netip.Addr, error) {
			resolveCalled.Store(true)
			return nil, errors.New("should not resolve")
		},
		dial: func(_ context.Context, _, _ string) (net.Conn, error) {
			return nil, errors.New("should not dial")
		},
	}

	for _, bad := range []string{
		"",
		"localhost",
		"api.localhost",
		"printer.local",
		"db.internal",
		"hidden.onion",
		"router.home.arpa",
		"1.0.0.127.in-addr.arpa",
		"nas.lan",
		"127.0.0.1",
		"https://example.com",
	} {
		res := probeDomainWithDeps(context.Background(), bad, DomainProbeOptions{}, deps)
		if res.Err == "" {
			t.Errorf("expected error for invalid domain %q, got %+v", bad, res)
		}
	}
	if resolveCalled.Load() {
		t.Fatal("resolver should never be called for rejected domains")
	}
}

func TestProbeDomainPoisonedIranIP(t *testing.T) {
	var dialCalled atomic.Bool
	deps := domainProbeDeps{
		resolve: func(_ context.Context, network, host string) ([]netip.Addr, error) {
			if network != "ip" || host != "blocked.example.com." {
				t.Errorf("unexpected resolve args: %s %s", network, host)
			}
			return []netip.Addr{netip.MustParseAddr("10.10.34.35")}, nil
		},
		dial: func(_ context.Context, _, _ string) (net.Conn, error) {
			dialCalled.Store(true)
			return nil, errors.New("must not dial poisoned IP")
		},
	}

	res := probeDomainWithDeps(context.Background(), "blocked.example.com", DomainProbeOptions{}, deps)
	if !res.DNSPoisoned {
		t.Fatalf("expected DNSPoisoned=true, got %+v", res)
	}
	if !slices.Equal(res.DNSIPs, []string{"10.10.34.35"}) {
		t.Fatalf("unexpected DNSIPs: %v", res.DNSIPs)
	}
	if dialCalled.Load() {
		t.Fatal("dialer was invoked for poisoned IP")
	}
}

func TestProbeDomainSSRFPrivateIPRejection(t *testing.T) {
	for _, tc := range []struct {
		name string
		ips  []netip.Addr
	}{
		{"loopback", []netip.Addr{netip.MustParseAddr("127.0.0.1")}},
		{"rfc1918", []netip.Addr{netip.MustParseAddr("192.168.1.1")}},
		{"mixed_public_and_private", []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("192.168.1.1")}},
		{"ipv4_mapped_loopback", []netip.Addr{netip.MustParseAddr("::ffff:127.0.0.1")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var dialCalled atomic.Bool
			deps := domainProbeDeps{
				resolve: func(_ context.Context, _, _ string) ([]netip.Addr, error) {
					return tc.ips, nil
				},
				dial: func(_ context.Context, _, _ string) (net.Conn, error) {
					dialCalled.Store(true)
					return nil, errors.New("must not dial non-public IP")
				},
			}
			res := probeDomainWithDeps(context.Background(), "ssrf.example.com", DomainProbeOptions{}, deps)
			if res.Err != "hostname resolves to a non-public address" {
				t.Fatalf("expected non-public address error, got %+v", res)
			}
			if res.DNSPoisoned {
				t.Fatalf("did not expect DNSPoisoned for %s", tc.name)
			}
			if dialCalled.Load() {
				t.Fatal("dialer was invoked for non-public IP")
			}
		})
	}
}

func TestProbeDomainTCPBlackholeAndTCPOnly(t *testing.T) {
	t.Run("blackhole", func(t *testing.T) {
		deps := domainProbeDeps{
			resolve: func(_ context.Context, _, _ string) ([]netip.Addr, error) {
				return []netip.Addr{netip.MustParseAddr("1.1.1.1")}, nil
			},
			dial: func(_ context.Context, _, _ string) (net.Conn, error) {
				return nil, errors.New("connection refused")
			},
		}
		res := probeDomainWithDeps(context.Background(), "blackhole.example.com", DomainProbeOptions{TCPOnly: true}, deps)
		if res.TCP443OK || res.TCP80OK || res.TLSOK || res.HTTPStatus != 0 {
			t.Fatalf("expected blackhole result, got %+v", res)
		}
		if res.Err != "" || res.DNSPoisoned {
			t.Fatalf("unexpected DNS/top-level error on TCP blackhole: %+v", res)
		}
	})

	t.Run("tcp_only_skips_tls_and_http", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				c.Close()
			}
		}()

		deps := domainProbeDeps{
			resolve: func(_ context.Context, _, _ string) ([]netip.Addr, error) {
				return []netip.Addr{netip.MustParseAddr("1.1.1.1")}, nil
			},
			dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
				_, port, _ := net.SplitHostPort(addr)
				if port == "443" {
					return (&net.Dialer{}).DialContext(ctx, network, ln.Addr().String())
				}
				return nil, errors.New("port 80 closed")
			},
		}
		res := probeDomainWithDeps(context.Background(), "tcponly.example.com", DomainProbeOptions{TCPOnly: true}, deps)
		if !res.TCP443OK || res.TCP80OK {
			t.Fatalf("expected TCP443OK=true TCP80OK=false, got %+v", res)
		}
		if res.TLSOK || res.TLSErr != "" || res.HTTPStatus != 0 {
			t.Fatalf("expected TCPOnly to skip TLS/HTTP, got %+v", res)
		}
	})
}

func TestProbeDomainTLSReset(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			// Immediately drop the connection to simulate a TLS reset / DPI RST.
			c.Close()
		}
	}()

	deps := domainProbeDeps{
		resolve: func(_ context.Context, _, _ string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("1.1.1.1")}, nil
		},
		dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			_, port, _ := net.SplitHostPort(addr)
			if port == "443" {
				return (&net.Dialer{}).DialContext(ctx, network, ln.Addr().String())
			}
			return nil, errors.New("port 80 closed")
		},
		tlsConfig: func(host string) *tls.Config {
			return &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}
		},
	}

	res := probeDomainWithDeps(context.Background(), "reset.example.com", DomainProbeOptions{Timeout: 2 * time.Second}, deps)
	if !res.TCP443OK {
		t.Fatalf("expected TCP443OK=true, got %+v", res)
	}
	if res.TLSOK || res.TLSErr == "" {
		t.Fatalf("expected TLS failure with TLSErr, got %+v", res)
	}
	if res.HTTPStatus != 0 {
		t.Fatalf("expected no HTTP status when TLS failed and port 80 closed, got %+v", res)
	}
}

func TestProbeDomainHTTPSResponses(t *testing.T) {
	for _, tc := range []struct {
		name           string
		status         int
		headers        map[string]string
		body           string
		wantGeoBlocked bool
		wantGeoHint    string
		wantChallenge  bool
	}{
		{
			name:   "healthy_200",
			status: http.StatusOK,
			body:   "<html><body>Welcome</body></html>",
		},
		{
			name:           "geoblocked_403_error_1009",
			status:         http.StatusForbidden,
			body:           "<h1>Error 1009</h1><p>The owner of this website has banned the country or region.</p>",
			wantGeoBlocked: true,
			wantGeoHint:    "error 1009",
		},
		{
			name:           "geoblocked_403_country_hint",
			status:         http.StatusForbidden,
			body:           "Sorry, this service is not available in your country.",
			wantGeoBlocked: true,
			wantGeoHint:    "not available in your country",
		},
		{
			name:           "geoblocked_451_default_hint",
			status:         http.StatusUnavailableForLegalReasons,
			body:           "Unavailable",
			wantGeoBlocked: true,
			wantGeoHint:    "http 451",
		},
		{
			name:          "cloudflare_challenge_header",
			status:        http.StatusForbidden,
			headers:       map[string]string{"Cf-Mitigated": "challenge"},
			body:          "Access denied",
			wantChallenge: true,
		},
		{
			name:          "cloudflare_challenge_body",
			status:        http.StatusServiceUnavailable,
			body:          "<title>Just a moment...</title>",
			wantChallenge: true,
		},
		{
			name:          "generic_403_access_denied_not_geoblocked",
			status:        http.StatusForbidden,
			body:          "<h1>Access Denied</h1><p>You don't have permission to access this resource.</p>",
			wantChallenge: false,
		},
		{
			name:          "aws_waf_challenge_header",
			status:        http.StatusAccepted,
			headers:       map[string]string{"X-Amzn-Waf-Action": "challenge"},
			body:          "<html><body>Checking request</body></html>",
			wantChallenge: true,
		},
		{
			name:          "challenge_overrides_geo_text",
			status:        http.StatusForbidden,
			headers:       map[string]string{"Cf-Mitigated": "challenge"},
			body:          "Just a moment... not available in your country",
			wantChallenge: true,
		},
		{
			name:          "turnstile_verify_human_challenge",
			status:        http.StatusForbidden,
			body:          "<div class='cf-turnstile'>Verify you are human</div>",
			wantChallenge: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("User-Agent") != "Mozilla/5.0" {
					t.Errorf("unexpected User-Agent: %q", r.Header.Get("User-Agent"))
				}
				for k, v := range tc.headers {
					w.Header().Set(k, v)
				}
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()

			srvAddr := srv.Listener.Addr().String()
			rootCAs := srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs

			deps := domainProbeDeps{
				resolve: func(_ context.Context, _, _ string) ([]netip.Addr, error) {
					return []netip.Addr{netip.MustParseAddr("1.1.1.1")}, nil
				},
				dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
					_, port, _ := net.SplitHostPort(addr)
					if port == "443" {
						return (&net.Dialer{}).DialContext(ctx, network, srvAddr)
					}
					return nil, errors.New("port 80 closed")
				},
				tlsConfig: func(_ string) *tls.Config {
					return &tls.Config{
						ServerName: "example.com",
						RootCAs:    rootCAs,
						MinVersion: tls.VersionTLS12,
						// httptest TLS server cert is issued for 127.0.0.1 / example.com; allow matching against test server cert.
						InsecureSkipVerify: true,
					}
				},
			}

			res := probeDomainWithDeps(context.Background(), "example.com", DomainProbeOptions{Timeout: 3 * time.Second}, deps)
			if !res.TCP443OK || !res.TLSOK || res.TLSErr != "" {
				t.Fatalf("expected TCP443OK & TLSOK, got %+v", res)
			}
			if res.HTTPStatus != tc.status {
				t.Fatalf("HTTPStatus = %d, want %d (res=%+v)", res.HTTPStatus, tc.status, res)
			}
			if res.GeoBlocked != tc.wantGeoBlocked || res.GeoHint != tc.wantGeoHint {
				t.Fatalf("GeoBlocked=%v GeoHint=%q; want %v %q", res.GeoBlocked, res.GeoHint, tc.wantGeoBlocked, tc.wantGeoHint)
			}
			if res.Challenge != tc.wantChallenge {
				t.Fatalf("Challenge=%v; want %v (res=%+v)", res.Challenge, tc.wantChallenge, res)
			}
			if res.ProbedAt <= 0 {
				t.Fatalf("expected ProbedAt > 0, got %d", res.ProbedAt)
			}
			if !strings.EqualFold(res.Domain, "example.com") {
				t.Fatalf("unexpected domain %q", res.Domain)
			}
		})
	}
}

func TestProbeDomainContextCancellation(t *testing.T) {
	t.Run("cancelled_before_probe", func(t *testing.T) {
		var resolveCalled, dialCalled atomic.Bool
		deps := domainProbeDeps{
			resolve: func(_ context.Context, _, _ string) ([]netip.Addr, error) {
				resolveCalled.Store(true)
				return []netip.Addr{netip.MustParseAddr("1.1.1.1")}, nil
			},
			dial: func(_ context.Context, _, _ string) (net.Conn, error) {
				dialCalled.Store(true)
				return nil, errors.New("should not dial")
			},
		}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		res := probeDomainWithDeps(ctx, "example.com", DomainProbeOptions{}, deps)
		if !strings.Contains(res.Err, context.Canceled.Error()) {
			t.Fatalf("expected context canceled error, got %+v", res)
		}
		if resolveCalled.Load() || dialCalled.Load() {
			t.Fatal("resolver/dialer should not be invoked when context is already cancelled")
		}
	})

	t.Run("cancelled_during_tcp_dial", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		deps := domainProbeDeps{
			resolve: func(_ context.Context, _, _ string) ([]netip.Addr, error) {
				return []netip.Addr{netip.MustParseAddr("1.1.1.1")}, nil
			},
			dial: func(dctx context.Context, _, _ string) (net.Conn, error) {
				cancel()
				<-dctx.Done()
				return nil, dctx.Err()
			},
		}

		res := probeDomainWithDeps(ctx, "example.com", DomainProbeOptions{Timeout: 2 * time.Second}, deps)
		if !strings.Contains(res.Err, context.Canceled.Error()) {
			t.Fatalf("expected context canceled error on interrupted TCP dial, got %+v", res)
		}
		if res.TCP443OK || res.TCP80OK {
			t.Fatalf("expected no TCP success on cancelled dial, got %+v", res)
		}
	})
}

func TestDefaultDomainProbeDialerRejectsNonPublicIPs(t *testing.T) {
	deps := defaultDomainProbeDeps()
	for _, addr := range []string{
		"127.0.0.1:443",
		"10.0.0.1:443",
		"192.168.1.1:80",
		"169.254.169.254:80",
		"[::1]:443",
	} {
		conn, err := deps.dial(context.Background(), "tcp", addr)
		if conn != nil {
			conn.Close()
		}
		if err == nil || !strings.Contains(err.Error(), "non-public") {
			t.Fatalf("default dialer(%s) = (%v, %v), want non-public error", addr, conn, err)
		}
	}
}
