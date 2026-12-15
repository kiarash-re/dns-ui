package probe

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func newHostTLSServer(t *testing.T, dnsName string, handler http.Handler) (*httptest.Server, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{dnsName},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)

	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = &tls.Config{
		MinVersion: tls.VersionTLS12,
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{der},
			PrivateKey:  key,
			Leaf:        cert,
		}},
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv, pool
}

func localTLSProbeDeps(srv *httptest.Server, pool *x509.CertPool, resolvedIP string) downloadProbeDeps {
	return downloadProbeDeps{
		resolve: func(_ context.Context, _, _ string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr(resolvedIP)}, nil
		},
		dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
		},
		tlsConfig: func(host string) *tls.Config {
			return &tls.Config{
				ServerName: host,
				MinVersion: tls.VersionTLS12,
				RootCAs:    pool,
			}
		},
	}
}

func TestValidateDownloadTargetControls(t *testing.T) {
	valid, err := ValidateDownloadTarget(DownloadProbeSpec{
		Host: "cdn.example.org",
		Path: "/releases/app-1.0.tar.gz",
	})
	if err != nil {
		t.Fatalf("expected valid target, got %v", err)
	}
	if valid.URL != "https://cdn.example.org/releases/app-1.0.tar.gz" || valid.MaxBytes != DefaultDownloadProbeMaxBytes {
		t.Fatalf("unexpected normalized target: %+v", valid)
	}

	for _, tc := range []struct {
		name string
		spec DownloadProbeSpec
		want string
	}{
		{"homepage_root", DownloadProbeSpec{Host: "cdn.example.org", Path: "/"}, "homepage"},
		{"homepage_index", DownloadProbeSpec{Host: "cdn.example.org", Path: "/index.html"}, "homepage"},
		{"private_domain", DownloadProbeSpec{Host: "cdn.internal", Path: "/releases/pkg.bin"}, "non-public"},
		{"ip_literal", DownloadProbeSpec{Host: "198.51.100.1", Path: "/releases/pkg.bin"}, "non-public"},
		{"query_string", DownloadProbeSpec{Host: "cdn.example.org", Path: "/releases/pkg.bin?token=1"}, "disallowed"},
		{"traversal", DownloadProbeSpec{Host: "cdn.example.org", Path: "/releases/../secret"}, "disallowed"},
		{"auth_path", DownloadProbeSpec{Host: "cdn.example.org", Path: "/releases/login"}, "authentication"},
		{"uncontrolled_prefix", DownloadProbeSpec{Host: "cdn.example.org", Path: "/random/pkg.bin"}, "controlled artifact"},
		{"not_in_allowlist", DownloadProbeSpec{Host: "cdn.example.org", Path: "/releases/other.bin", ApprovedPaths: []string{"/releases/approved.bin"}}, "allowlist"},
		{"exceeds_hard_cap", DownloadProbeSpec{Host: "cdn.example.org", Path: "/releases/pkg.bin", MaxBytes: MaxDownloadProbeBytes + 1}, "hard limit"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ValidateDownloadTarget(tc.spec); err == nil || !strings.Contains(strings.ToLower(err.Error()), tc.want) {
				t.Fatalf("ValidateDownloadTarget(%s) err = %v, want substring %q", tc.name, err, tc.want)
			}
		})
	}
}

func TestProbeDownloadPublicCDNAndBlockedArtifact(t *testing.T) {
	payload := bytes.Repeat([]byte("PK\x03\x04packetway-artifact-"), 200)
	chunk := payload[:1024]
	sum := sha256.Sum256(chunk)
	wantHash := hex.EncodeToString(sum[:])

	cdnSrv, cdnPool := newHostTLSServer(t, "cdn.downloads.example.org", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/releases/client-v1.bin" {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("Range") != "bytes=0-1023" {
			http.Error(w, "missing range", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Range", fmt.Sprintf("bytes 0-1023/%d", len(payload)))
		w.WriteHeader(http.StatusPartialContent)
		_, _ = w.Write(chunk)
	}))

	spec := DownloadProbeSpec{
		Host:                "cdn.downloads.example.org",
		Path:                "/releases/client-v1.bin",
		RangeEnd:            1023,
		MaxBytes:            1024,
		AllowedContentTypes: []string{"application/octet-stream"},
		ExpectedSHA256:      wantHash,
		ExpectedPrefix:      []byte("PK\x03\x04"),
		RequireRangeSupport: true,
	}

	deps := localTLSProbeDeps(cdnSrv, cdnPool, "1.1.1.1")
	directRes := probeDownloadWithDeps(context.Background(), spec, deps)
	edgeRes := probeDownloadWithDeps(context.Background(), spec, deps)
	if directRes.Outcome != "pass" || !directRes.TLSOK || !directRes.ContentVerified || directRes.ContentSHA256 != wantHash {
		t.Fatalf("expected direct CDN download pass, got %+v", directRes)
	}

	cmp := CompareDownloadEvidence(directRes, edgeRes, time.Now().UTC(), 6*time.Hour)
	if cmp.Status != "verified_direct" || !cmp.DirectOK || !cmp.EdgeOK || !cmp.ContentMatch || !cmp.TLSMatch || cmp.Confidence != "high" {
		t.Fatalf("expected verified_direct comparison, got %+v", cmp)
	}

	// Blocked artifact on direct Iranian path (HTTP 403) while edge still succeeds.
	blockedSrv, blockedPool := newHostTLSServer(t, "cdn.downloads.example.org", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte("Access denied in restricted region"))
	}))
	blockedDirect := probeDownloadWithDeps(context.Background(), spec, localTLSProbeDeps(blockedSrv, blockedPool, "1.1.1.1"))
	if blockedDirect.Outcome != "fail" || !blockedDirect.GeoBlocked || blockedDirect.ContentVerified {
		t.Fatalf("expected geo-blocked failure, got %+v", blockedDirect)
	}
	blockedCmp := CompareDownloadEvidence(blockedDirect, edgeRes, time.Now().UTC(), 6*time.Hour)
	if blockedCmp.Status != "blocked_direct" || blockedCmp.DirectOK || !blockedCmp.EdgeOK {
		t.Fatalf("expected blocked_direct comparison, got %+v", blockedCmp)
	}
}

func TestProbeDownloadRejectsHomepageHTMLAuthRedirectTLSAndSSRF(t *testing.T) {
	t.Run("html_returned_on_artifact_path", func(t *testing.T) {
		srv, pool := newHostTLSServer(t, "html.example.org", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("<!DOCTYPE html><html><body>Welcome homepage</body></html>" + strings.Repeat(" ", 64)))
		}))
		res := probeDownloadWithDeps(context.Background(), DownloadProbeSpec{
			Host: "html.example.org",
			Path: "/releases/app.bin",
		}, localTLSProbeDeps(srv, pool, "1.1.1.1"))
		if res.Outcome != "fail" || !res.HomepageOnly || res.ContentVerified {
			t.Fatalf("expected homepage_only failure, got %+v", res)
		}
	})

	t.Run("auth_redirect_suppressed", func(t *testing.T) {
		srv, pool := newHostTLSServer(t, "portal.example.org", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Location", "https://auth.example.org/oauth/authorize")
			w.WriteHeader(http.StatusFound)
		}))
		res := probeDownloadWithDeps(context.Background(), DownloadProbeSpec{
			Host: "portal.example.org",
			Path: "/downloads/installer.zip",
		}, localTLSProbeDeps(srv, pool, "1.1.1.1"))
		if res.Outcome != "fail" || !res.AuthRedirect || res.FailureReason != "auth_redirect" {
			t.Fatalf("expected auth_redirect failure, got %+v", res)
		}
	})

	t.Run("tls_wrong_hostname_fails", func(t *testing.T) {
		srv, pool := newHostTLSServer(t, "other.example.org", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write(bytes.Repeat([]byte("A"), 256))
		}))
		res := probeDownloadWithDeps(context.Background(), DownloadProbeSpec{
			Host: "expected.example.org",
			Path: "/downloads/file.bin",
		}, localTLSProbeDeps(srv, pool, "1.1.1.1"))
		if res.Outcome != "fail" || res.TLSOK || res.TLSErr == "" {
			t.Fatalf("expected TLS verification failure, got %+v", res)
		}
	})

	t.Run("ssrf_and_poisoned_ip_never_dialed", func(t *testing.T) {
		for _, ip := range []string{"127.0.0.1", "10.0.0.5", "10.10.34.35"} {
			var dialed atomic.Bool
			res := probeDownloadWithDeps(context.Background(), DownloadProbeSpec{
				Host: "cdn.example.org",
				Path: "/downloads/pkg.bin",
			}, downloadProbeDeps{
				resolve: func(_ context.Context, _, _ string) ([]netip.Addr, error) {
					return []netip.Addr{netip.MustParseAddr(ip)}, nil
				},
				dial: func(_ context.Context, _, _ string) (net.Conn, error) {
					dialed.Store(true)
					return nil, errors.New("must not dial")
				},
			})
			if res.Outcome != "fail" || dialed.Load() {
				t.Fatalf("ip %s should fail without dialing, got %+v dialed=%v", ip, res, dialed.Load())
			}
			if ip == "10.10.34.35" && !res.DNSPoisoned {
				t.Fatalf("expected DNSPoisoned for %s, got %+v", ip, res)
			}
		}
	})

	t.Run("direct_edge_content_mismatch", func(t *testing.T) {
		now := time.Now().UTC()
		direct := DownloadProbeResult{
			Domain: "cdn.example.org", TargetPath: "/releases/a.bin",
			TLSOK: true, TLSVersion: "TLS 1.3", HTTPStatus: 206, BytesRead: 1024,
			ContentSHA256: strings.Repeat("a", 64), ContentVerified: true, Outcome: "pass", ProbedAt: now.UnixMilli(),
		}
		edge := DownloadProbeResult{
			Domain: "cdn.example.org", TargetPath: "/releases/a.bin",
			TLSOK: true, TLSVersion: "TLS 1.3", HTTPStatus: 206, BytesRead: 1024,
			ContentSHA256: strings.Repeat("b", 64), ContentVerified: true, Outcome: "pass", ProbedAt: now.UnixMilli(),
		}
		cmp := CompareDownloadEvidence(direct, edge, now, 6*time.Hour)
		if cmp.Status != "content_mismatch" || cmp.ContentMatch {
			t.Fatalf("expected content_mismatch, got %+v", cmp)
		}
	})

	t.Run("stale_comparison_suppressed", func(t *testing.T) {
		now := time.Now().UTC()
		old := now.Add(-7 * time.Hour).UnixMilli()
		r := DownloadProbeResult{
			Domain: "cdn.example.org", TargetPath: "/releases/a.bin",
			TLSOK: true, HTTPStatus: 206, BytesRead: 1024,
			ContentSHA256: strings.Repeat("a", 64), ContentVerified: true, Outcome: "pass", ProbedAt: old,
		}
		cmp := CompareDownloadEvidence(r, r, now, 6*time.Hour)
		if cmp.Status != "stale" {
			t.Fatalf("expected stale, got %+v", cmp)
		}
	})
}
