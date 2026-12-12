package node

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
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
			_, _, unsupported, err := peerSample(context.Background(), strings.TrimPrefix(srv.URL, "https://"), cfg)
			if supported && (err != nil || unsupported) {
				t.Fatalf("probe protocol failed: unsupported=%v, %v", unsupported, err)
			}
			if !supported && (err == nil || !unsupported) {
				t.Fatalf("legacy target should be detected as unsupported: unsupported=%v, %v", unsupported, err)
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
