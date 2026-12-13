package node

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestDiagnoseHello(t *testing.T) {
	ca, s := testNode(t, time.Now().Add(time.Hour))
	host, port := serve(t, s)
	got := NewClient(2, host, port, ca, nil).Diagnose(t.Context())
	if !got.OK || !got.MTLS || got.Stage != "done" || got.StatusCode != 200 || got.Protocol != "HTTP/1.1" || got.TLSVersion != "TLS 1.3" {
		t.Fatalf("unexpected hello result: %+v", got)
	}
	if got.ConnectMS == nil || got.TLSMS == nil || got.TTFBMS == nil || *got.TTFBMS > got.TotalMS || *got.ConnectMS+*got.TLSMS > *got.TTFBMS {
		t.Fatalf("missing or inconsistent timings: %+v", got)
	}

	got = NewClient(2, host, port, ca, func(string) bool { return false }).Diagnose(t.Context())
	if got.OK || got.MTLS || got.Stage != "tls" || got.ConnectMS == nil || got.TTFBMS != nil || !strings.Contains(got.Error, "revoked") {
		t.Fatalf("unexpected rejected certificate result: %+v", got)
	}

	got = NewClientWithDialer(2, host, port, ca, nil, func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("proxy offline")
	}).Diagnose(t.Context())
	if got.OK || got.Stage != "connect" || got.ConnectMS != nil || got.TLSMS != nil || !strings.Contains(got.Error, "proxy offline") {
		t.Fatalf("unexpected dial failure result: %+v", got)
	}
}

func TestDiagnoseHTTP2(t *testing.T) {
	ca, s := testNode(t, time.Now().Add(time.Hour))
	for _, tc := range []struct {
		name, stage string
		status      int
	}{
		{"success", "done", 200},
		{"redirect refused", "response", 302},
		{"cancelled before headers", "wait", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "GET" || r.URL.Path != "/v1/hello" {
					t.Errorf("unexpected request %s %s", r.Method, r.URL)
					w.WriteHeader(404)
					return
				}
				switch tc.status {
				case 0:
					cancel()
					<-r.Context().Done()
				case 302:
					http.Redirect(w, r, "/unexpected", 302)
				case 200:
					writeJSON(w, Hello{Version: "test"})
				}
			}))
			srv.EnableHTTP2 = true
			srv.TLS = &tls.Config{Certificates: []tls.Certificate{*s.cert.Load()}, ClientCAs: s.caPool, ClientAuth: tls.RequireAndVerifyClientCert}
			srv.StartTLS()
			defer srv.Close()
			addr := srv.Listener.Addr().(*net.TCPAddr)
			got := NewClient(2, addr.IP.String(), addr.Port, ca, nil).Diagnose(ctx)
			if got.Stage != tc.stage || got.StatusCode != tc.status || got.OK != (tc.status == 200) || got.MTLS != got.OK || got.Error == "" && !got.OK {
				t.Fatalf("unexpected result: %+v", got)
			}
			if tc.status != 0 && (got.Protocol != "HTTP/2.0" || got.TTFBMS == nil) {
				t.Fatalf("missing HTTP/2 details: %+v", got)
			}
		})
	}
}
