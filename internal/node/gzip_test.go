package node

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Sir-MmD/dns-ui/internal/engine"
	"github.com/Sir-MmD/dns-ui/internal/logs"
	"github.com/Sir-MmD/dns-ui/internal/pki"
)

func startTestMTLSServer(t *testing.T, ca *pki.CA, nodeID int64, handler http.Handler) (host string, port int, closeFn func()) {
	t.Helper()
	keyPEM, csrPEM, err := pki.NewNodeKey()
	if err != nil {
		t.Fatal(err)
	}
	certPEM, _, _, err := ca.SignNode(csrPEM, nodeID, []string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	tc := &tls.Config{
		Certificates: []tls.Certificate{pair},
		ClientCAs:    ca.Pool(),
		ClientAuth:   tls.RequireAndVerifyClientCert,
		MinVersion:   tls.VersionTLS13,
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: handler, TLSConfig: tc}
	go srv.ServeTLS(ln, "", "")
	h, pStr, _ := net.SplitHostPort(ln.Addr().String())
	p, _ := strconv.Atoi(pStr)
	return h, p, func() { _ = srv.Close() }
}

func TestGzipThresholdNegotiationAndMapBypass(t *testing.T) {
	ca, err := pki.LoadOrCreateCA(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	var sawGzipPutConfig atomic.Bool
	var sawGzipMapReq atomic.Bool
	var mapAcceptEnc atomic.Value

	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/hello", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, Hello{Version: "v1.1.0"})
	})
	mux.HandleFunc("GET /v1/poll", func(w http.ResponseWriter, r *http.Request) {
		events := make([]logs.Conn, 40)
		for i := range events {
			events[i] = logs.Conn{
				TS:     int64(1700000000 + i),
				Client: "198.51.100.10",
				Dest:   "very-long-service-domain-example.com",
				Port:   443,
				Proto:  "tcp",
				Result: "ok",
			}
		}
		writeJSON(w, Poll{Hello: Hello{Version: "v1.1.0"}, Events: events, Seq: 40})
	})
	mux.HandleFunc("PUT /v1/config", func(w http.ResponseWriter, r *http.Request) {
		var cfg engine.Config
		if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		writeJSON(w, map[string]any{"ok": true, "clients": len(cfg.Clients)})
	})
	mux.HandleFunc("POST /v1/map", func(w http.ResponseWriter, r *http.Request) {
		if strings.EqualFold(r.Header.Get("Content-Encoding"), "gzip") {
			sawGzipMapReq.Store(true)
		}
		mapAcceptEnc.Store(r.Header.Get("Accept-Encoding"))
		writeJSON(w, map[string]string{"real": "198.51.100.1"})
	})

	// Wrap with inspector before gzipMiddleware to verify wire-level Content-Encoding.
	wrapped := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/config" && strings.EqualFold(r.Header.Get("Content-Encoding"), "gzip") {
			sawGzipPutConfig.Store(true)
		}
		gzipMiddleware(mux).ServeHTTP(w, r)
	})

	host, port, stop := startTestMTLSServer(t, ca, 7, wrapped)
	defer stop()

	c := NewClient(7, host, port, ca, func(string) bool { return true })
	ctx := context.Background()

	// 1. Small Hello (< 1KB): learns peerGzip=true from X-DNS-UI-Gzip header.
	h, err := c.Hello(ctx)
	if err != nil || h.Version != "v1.1.0" {
		t.Fatalf("Hello failed: %+v %v", h, err)
	}
	if !c.peerGzip.Load() {
		t.Fatal("expected client to detect peer gzip capability")
	}

	// 2. Large Poll (> 1KB): compressed on wire and transparently decoded by Client.
	p, err := c.Poll(ctx, 0)
	if err != nil || len(p.Events) != 40 {
		t.Fatalf("Poll failed: len=%d err=%v", len(p.Events), err)
	}

	// 3. Large PutConfig (> 1KB): client compresses request body with Content-Encoding: gzip.
	largeCfg := engine.Config{Version: 42}
	for i := 0; i < 60; i++ {
		largeCfg.Clients = append(largeCfg.Clients, engine.ClientConf{
			ID:   int64(i + 1),
			Name: "client-" + strconv.Itoa(i+1),
			IPs:  []string{"198.51.100." + strconv.Itoa((i%200)+1)},
			All:  true,
		})
	}
	if err := c.PutConfig(ctx, largeCfg); err != nil {
		t.Fatalf("PutConfig failed: %v", err)
	}
	if !sawGzipPutConfig.Load() {
		t.Fatal("expected large PutConfig request to be gzip-compressed on the wire")
	}

	// 4. /v1/map must NOT use gzip compression.
	if err := c.Map(ctx, MapRequest{Group: 1, Client: "198.51.100.1", Name: "example.com"}); err != nil {
		t.Fatalf("Map failed: %v", err)
	}
	if sawGzipMapReq.Load() {
		t.Fatal("expected /v1/map request to stay uncompressed")
	}
	if got, _ := mapAcceptEnc.Load().(string); got != "" {
		t.Fatalf("expected /v1/map not to request gzip, got Accept-Encoding=%q", got)
	}
}

func TestGzipBackwardCompatWithLegacyNode(t *testing.T) {
	ca, err := pki.LoadOrCreateCA(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	// Legacy node: NO gzipMiddleware, rejects Content-Encoding: gzip requests.
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/hello", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, Hello{Version: "v1.0.2"})
	})
	mux.HandleFunc("PUT /v1/config", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Content-Encoding") != "" {
			http.Error(w, "legacy node does not support gzip", http.StatusBadRequest)
			return
		}
		var cfg engine.Config
		if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		writeJSON(w, map[string]any{"ok": true})
	})

	host, port, stop := startTestMTLSServer(t, ca, 9, mux)
	defer stop()

	c := NewClient(9, host, port, ca, func(string) bool { return true })
	ctx := context.Background()

	if _, err := c.Hello(ctx); err != nil {
		t.Fatalf("legacy Hello failed: %v", err)
	}
	if c.peerGzip.Load() {
		t.Fatal("expected peerGzip=false for legacy node")
	}

	largeCfg := engine.Config{Version: 1}
	for i := 0; i < 60; i++ {
		largeCfg.Clients = append(largeCfg.Clients, engine.ClientConf{
			ID:   int64(i + 1),
			Name: "legacy-client-" + strconv.Itoa(i+1),
			IPs:  []string{"203.0.113." + strconv.Itoa((i%200)+1)},
		})
	}
	if err := c.PutConfig(ctx, largeCfg); err != nil {
		t.Fatalf("large PutConfig to legacy node failed: %v", err)
	}
}

func TestGzipMiddlewareThresholdBehavior(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/small", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	})
	mux.HandleFunc("/large", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"pad":"`+strings.Repeat("a", 2048)+`"}`)
	})

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: gzipMiddleware(mux)}
	go srv.Serve(ln)
	defer srv.Close()

	hc := &http.Client{Transport: &http.Transport{DisableCompression: true}}

	// Small response with Accept-Encoding: gzip -> uncompressed.
	req, _ := http.NewRequest("GET", "http://"+ln.Addr().String()+"/small", nil)
	req.Header.Set("Accept-Encoding", "gzip")
	resp, err := hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if ce := resp.Header.Get("Content-Encoding"); ce != "" {
		t.Fatalf("expected small response uncompressed, got Content-Encoding=%q", ce)
	}

	// Large response with Accept-Encoding: gzip -> gzipped.
	req, _ = http.NewRequest("GET", "http://"+ln.Addr().String()+"/large", nil)
	req.Header.Set("Accept-Encoding", "gzip")
	resp, err = hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if ce := resp.Header.Get("Content-Encoding"); ce != "gzip" {
		t.Fatalf("expected large response gzipped, got Content-Encoding=%q", ce)
	}

	// Large response WITHOUT Accept-Encoding: gzip (old panel) -> uncompressed.
	req, _ = http.NewRequest("GET", "http://"+ln.Addr().String()+"/large", nil)
	resp, err = hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if ce := resp.Header.Get("Content-Encoding"); ce != "" {
		t.Fatalf("expected legacy panel request uncompressed, got Content-Encoding=%q", ce)
	}
}

func TestNewClientWithCustomDialerMTLS(t *testing.T) {
	ca, err := pki.LoadOrCreateCA(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/hello", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, Hello{Version: "v1.1.0"})
	})
	host, port, stop := startTestMTLSServer(t, ca, 12, gzipMiddleware(mux))
	defer stop()

	actualAddr := net.JoinHostPort(host, strconv.Itoa(port))
	var dialCalled atomic.Bool
	var dialedTarget atomic.Value

	// Client is pointed at an unroutable dummy address, while custom dialer routes to actualAddr
	// (just like dialing through panel Xray SOCKS5 while maintaining end-to-end TLS 1.3 mTLS).
	c := NewClientWithDialer(12, "10.255.255.1", 2097, ca, func(string) bool { return true }, func(ctx context.Context, network, addr string) (net.Conn, error) {
		dialCalled.Store(true)
		dialedTarget.Store(addr)
		var d net.Dialer
		return d.DialContext(ctx, "tcp4", actualAddr)
	})

	h, err := c.Hello(context.Background())
	if err != nil {
		t.Fatalf("Hello via custom dialer failed: %v", err)
	}
	if h.Version != "v1.1.0" {
		t.Fatalf("unexpected hello: %+v", h)
	}
	if !dialCalled.Load() {
		t.Fatal("expected custom dialer to be invoked")
	}
	if got, _ := dialedTarget.Load().(string); got != "10.255.255.1:2097" {
		t.Fatalf("expected dialed target 10.255.255.1:2097, got %q", got)
	}
}
