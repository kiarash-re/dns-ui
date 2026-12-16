package node

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/engine"
)

func TestEdgeProbeTLSSeparation(t *testing.T) {
	for _, supported := range []bool{false, true} {
		name := "legacy node"
		if supported {
			name = "node with probe protocol"
		}
		t.Run(name, func(t *testing.T) {
			var requests atomic.Int64
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
				requests.Add(1)
			}))
			srv.EnableHTTP2 = true
			srv.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert, NextProtos: []string{"h2"}}
			srv.Config.TLSConfig = srv.TLS
			if supported {
				srv.TLS.GetCertificate = func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return &srv.TLS.Certificates[0], nil }
				if err := configureEdgeProbe(srv.Config); err != nil {
					t.Fatal(err)
				}
			}
			srv.StartTLS()
			defer srv.Close()
			serverCert := srv.Certificate()
			pool := x509.NewCertPool()
			pool.AddCert(serverCert)
			cfg := &tls.Config{RootCAs: pool, ServerName: serverCert.DNSNames[0], NextProtos: []string{edgeProbeProtocol}, MinVersion: tls.VersionTLS13}
			sample := peerSample(context.Background(), strings.TrimPrefix(srv.URL, "https://"), cfg)
			if supported && (sample.err != nil || sample.unsupported || !sample.attempted) {
				t.Fatalf("probe protocol failed: %+v", sample)
			}
			if !supported && (sample.err == nil || !sample.unsupported || sample.attempted) {
				t.Fatalf("legacy target should be detected as unsupported without counting an attempt: %+v", sample)
			}
			resp, err := srv.Client().Get(srv.URL)
			if resp != nil {
				resp.Body.Close()
			}
			if err == nil || requests.Load() != 0 {
				t.Fatalf("normal HTTP accepted without a client certificate: requests=%d, err=%v", requests.Load(), err)
			}
		})
	}
}

func TestEdgeProbeInvalidAndUnsupportedZeroSent(t *testing.T) {
	caPool := x509.NewCertPool()
	srv := &Server{caPool: caPool}

	for _, tc := range []struct {
		name string
		srv  *Server
		peer engine.ProbePeer
	}{
		{name: "invalid address", srv: srv, peer: engine.ProbePeer{ID: 1, Address: "not-an-addr", Serial: "abc"}},
		{name: "private address", srv: srv, peer: engine.ProbePeer{ID: 1, Address: "127.0.0.1:443", Serial: "abc"}},
		{name: "zero port", srv: srv, peer: engine.ProbePeer{ID: 1, Address: "1.1.1.1:0", Serial: "abc"}},
		{name: "empty serial", srv: srv, peer: engine.ProbePeer{ID: 1, Address: "1.1.1.1:443", Serial: ""}},
		{name: "missing CA pool", srv: &Server{}, peer: engine.ProbePeer{ID: 1, Address: "1.1.1.1:443", Serial: "abc"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := tc.srv.probePeer(context.Background(), tc.peer)
			if got.Sent != 0 || got.Received != 0 || got.EnrollmentError == "" {
				t.Fatalf("expected Sent=0 Received=0 with enrollment error, got %+v", got)
			}
		})
	}

	// Legacy node without edge probe ALPN must return Unsupported=true and Sent=0.
	legacy := httptest.NewUnstartedServer(http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {}))
	legacy.EnableHTTP2 = true
	legacy.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert, NextProtos: []string{"h2"}}
	legacy.Config.TLSConfig = legacy.TLS
	legacy.StartTLS()
	defer legacy.Close()

	pool := x509.NewCertPool()
	pool.AddCert(legacy.Certificate())
	cfg := &tls.Config{
		RootCAs:    pool,
		ServerName: legacy.Certificate().DNSNames[0],
		NextProtos: []string{edgeProbeProtocol},
		MinVersion: tls.VersionTLS13,
	}
	got := runEdgeProbe(context.Background(), strings.TrimPrefix(legacy.URL, "https://"), cfg, peerSample)
	if !got.Unsupported || got.Sent != 0 || got.Received != 0 || got.EnrollmentError != "" {
		t.Fatalf("expected unsupported target with Sent=0, got %+v", got)
	}
}

func TestEdgeProbeAttemptCountsAndEnrollmentErrors(t *testing.T) {
	t.Run("partial retries and averages", func(t *testing.T) {
		var calls int
		got := runEdgeProbe(context.Background(), "unused", nil, func(_ context.Context, _ string, _ *tls.Config) peerSampleResult {
			calls++
			if calls == 2 {
				return peerSampleResult{attempted: true, err: errors.New("transient timeout")}
			}
			return peerSampleResult{tcpMS: 10, tlsMS: 20, replyMS: 30, attempted: true}
		})
		if !slices.Equal(got.SamplesMS, []int64{60, -1, 60}) || calls != 3 || got.Sent != 3 || got.Received != 2 || got.TCPMS != 10 || got.TLSMS != 20 || got.ReplyMS != 30 {
			t.Fatalf("unexpected retry accounting: calls=%d result=%+v", calls, got)
		}
	})

	t.Run("canceled context stops attempts", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		var calls int
		got := runEdgeProbe(ctx, "unused", nil, func(_ context.Context, _ string, _ *tls.Config) peerSampleResult {
			calls++
			cancel()
			return peerSampleResult{tcpMS: 5, tlsMS: 7, replyMS: 9, attempted: true}
		})
		if calls != 1 || got.Sent != 1 || got.Received != 1 {
			t.Fatalf("expected Sent=1 Received=1 after cancel, calls=%d result=%+v", calls, got)
		}
	})

	// Real TLS server for enrollment/certificate fault classification.
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {}))
	srv.EnableHTTP2 = true
	srv.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert, NextProtos: []string{"h2"}}
	srv.Config.TLSConfig = srv.TLS
	srv.TLS.GetCertificate = func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return &srv.TLS.Certificates[0], nil }
	if err := configureEdgeProbe(srv.Config); err != nil {
		t.Fatal(err)
	}
	srv.StartTLS()
	defer srv.Close()

	addr := strings.TrimPrefix(srv.URL, "https://")
	serverCert := srv.Certificate()
	pool := x509.NewCertPool()
	pool.AddCert(serverCert)

	t.Run("serial mismatch", func(t *testing.T) {
		cfg := &tls.Config{
			RootCAs:    pool,
			ServerName: serverCert.DNSNames[0],
			NextProtos: []string{edgeProbeProtocol},
			MinVersion: tls.VersionTLS13,
			VerifyConnection: func(state tls.ConnectionState) error {
				if len(state.PeerCertificates) == 0 || state.PeerCertificates[0].SerialNumber.Text(16) != "deadbeef" {
					return errPeerCertificate
				}
				return nil
			},
		}
		got := runEdgeProbe(context.Background(), addr, cfg, peerSample)
		if got.Sent != 1 || got.Received != 0 || got.Unsupported || got.EnrollmentError != "certificate serial mismatch" {
			t.Fatalf("expected serial mismatch enrollment error with Sent=1, got %+v", got)
		}
	})

	t.Run("untrusted CA", func(t *testing.T) {
		cfg := &tls.Config{
			RootCAs:    x509.NewCertPool(),
			ServerName: serverCert.DNSNames[0],
			NextProtos: []string{edgeProbeProtocol},
			MinVersion: tls.VersionTLS13,
		}
		got := runEdgeProbe(context.Background(), addr, cfg, peerSample)
		if got.Sent != 1 || got.Received != 0 || got.Unsupported || got.EnrollmentError != "untrusted peer certificate" {
			t.Fatalf("expected untrusted CA enrollment error with Sent=1, got %+v", got)
		}
	})
}

func TestEdgeProbeSeparatesTLSAndReplyLatency(t *testing.T) {
	const replyDelay = 120 * time.Millisecond

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {}))
	srv.EnableHTTP2 = true
	srv.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert, NextProtos: []string{"h2"}}
	srv.Config.TLSConfig = srv.TLS
	srv.TLS.GetCertificate = func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return &srv.TLS.Certificates[0], nil }
	if err := configureEdgeProbe(srv.Config); err != nil {
		t.Fatal(err)
	}
	srv.Config.TLSNextProto[edgeProbeProtocol] = func(_ *http.Server, conn *tls.Conn, _ http.Handler) {
		defer conn.Close()
		time.Sleep(replyDelay)
		_ = conn.SetWriteDeadline(time.Now().Add(time.Second))
		_, _ = conn.Write([]byte{1})
	}
	srv.StartTLS()
	defer srv.Close()

	serverCert := srv.Certificate()
	pool := x509.NewCertPool()
	pool.AddCert(serverCert)
	cfg := &tls.Config{
		RootCAs:    pool,
		ServerName: serverCert.DNSNames[0],
		NextProtos: []string{edgeProbeProtocol},
		MinVersion: tls.VersionTLS13,
	}

	got := runEdgeProbe(context.Background(), strings.TrimPrefix(srv.URL, "https://"), cfg, peerSample)
	if got.Sent != 3 || got.Received != 3 || got.Unsupported || got.EnrollmentError != "" {
		t.Fatalf("expected 3 successful samples, got %+v", got)
	}
	if got.ReplyMS < 100 {
		t.Fatalf("expected ReplyMS >= 100ms for %v delayed reply, got %+v", replyDelay, got)
	}
	if got.TLSMS >= 100 {
		t.Fatalf("TLSMS should measure handshake only and exclude %v reply delay, got %+v", replyDelay, got)
	}
}
