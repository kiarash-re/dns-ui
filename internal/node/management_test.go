package node

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/engine"
)

func TestManagementProtocolsAndTransfers(t *testing.T) {
	ca, s := testNode(t, time.Now().Add(time.Hour))
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/hello", func(w http.ResponseWriter, r *http.Request) {
		if len(r.Header.Get(requestIDHeader)) != 16 {
			t.Error("missing correlation ID")
		}
		writeJSON(w, Hello{Version: "test"})
	})
	mux.HandleFunc("/v1/diag/echo", diagEcho)
	mux.HandleFunc("/v1/diag/config-dryrun", diagConfig)
	s.eng = engine.New(engine.Options{Log: s.log})
	defer s.eng.Close()
	mux.HandleFunc("/v1/config", s.putConfig)
	host, port, stop := startTestMTLSServer(t, ca, 2, gzipMiddleware(mux))
	defer stop()
	c := NewClient(2, host, port, ca, nil)
	defer c.ResetConnections()
	ctx := t.Context()
	for p, tests := range c.DiagnoseProtocolCompare(ctx, 3) {
		want := map[string]string{"h2": "HTTP/2.0", "http1": "HTTP/1.1"}[p]
		for name, result := range tests {
			if result.SuccessRate != 100 || result.SuccessCount != 3 || result.MinMS > result.AvgMS || result.AvgMS > result.MaxMS {
				t.Fatalf("%s %s: %+v", p, name, result)
			}
			if (name == "persistent" && result.ReusedCount != 2) || (name == "repeated" && result.ReusedCount != 0) {
				t.Fatalf("incorrect reuse %+v", result)
			}
			for _, d := range result.Attempts {
				if d.Protocol != want || !d.MTLS {
					t.Fatalf("protocol %s: %+v", p, d)
				}
			}
		}
	}
	if _, err := c.Hello(ctx); err != nil {
		t.Fatal(err)
	}
	if err := c.PutConfig(ctx, engine.Config{Version: 8, Trusted: []string{strings.Repeat("x", 8192)}}); err != nil {
		t.Fatal(err)
	}
	tr := c.LastTrace()
	if !tr.CompressedReq || tr.ReqWireBytes >= tr.ReqBytes || tr.ServerTimings == nil || tr.ServerTimings.DecodeMS <= 0 {
		t.Fatalf("config trace %+v", tr)
	}
	s.configMu.Lock()
	dry := c.DiagnoseConfigDryRun(ctx, 5, 45)
	s.configMu.Unlock()
	if len(dry.Attempts) != 2 || s.eng.Config().Version != 8 {
		t.Fatalf("dry run %+v", dry)
	}
	data := c.DiagnosePayloads(ctx)
	if len(data.Attempts) != 16 {
		t.Fatalf("payload attempts %+v", data)
	}
	for _, a := range append(data.Attempts, dry.Attempts...) {
		if !a.OK || a.ServerTimings == nil || a.Compressed && a.Direction == "download" && a.RespWireBytes >= int64(a.Size) {
			t.Fatalf("transfer %+v", a)
		}
	}
	if len(c.RecentTraces()) != 20 {
		t.Fatal("diagnostics polluted isolated client history")
	}
}

func TestManagementLegacyAndTracePrivacy(t *testing.T) {
	ca, s := testNode(t, time.Now().Add(time.Hour))
	host, port := serve(t, s)
	c := NewClient(2, host, port, ca, nil)
	defer c.ResetConnections()
	if !c.DiagnosePayloads(t.Context()).Unsupported || !c.DiagnoseConfigDryRun(t.Context(), 2, 3).Unsupported || c.peerGzip.Load() {
		t.Fatal("legacy capabilities")
	}
	for range 32 {
		err := c.do(t.Context(), "POST", "/v1/unknown?token=private", map[string]string{"auth_key": "private"}, nil)
		if !errors.Is(err, ErrUnsupported) {
			t.Fatal(err)
		}
	}
	history := c.RecentTraces()
	b, _ := json.Marshal(history)
	if len(history) != 30 || strings.Contains(string(b), "private") || history[29].CorrelationID != c.LastTrace().CorrelationID {
		t.Fatalf("unsafe or incomplete trace history")
	}
	if _, err := NewClient(99, host, port, ca, nil).Hello(t.Context()); err == nil {
		t.Fatal("accepted wrong identity")
	}
}

func TestManagementDeadlines(t *testing.T) {
	ca, _ := testNode(t, time.Now().Add(time.Hour))
	dial := func(ctx context.Context, _, _ string) (net.Conn, error) { <-ctx.Done(); return nil, ctx.Err() }
	c := NewClientWithOptions(2, "localhost", 443, ca, nil, dial, ClientOptions{ConnectTimeout: 25 * time.Millisecond})
	if _, err := c.Hello(t.Context()); !errors.Is(err, context.DeadlineExceeded) || c.LastTrace().FailureStage != "connect" {
		t.Fatalf("dial %v %+v", err, c.LastTrace())
	}
	a, b := net.Pipe()
	defer b.Close()
	c = NewClientWithDialer(2, "localhost", 443, ca, nil, func(context.Context, string, string) (net.Conn, error) { return a, nil })
	c.tr.TLSHandshakeTimeout = 30 * time.Millisecond
	if _, err := c.Hello(t.Context()); err == nil || c.LastTrace().FailureStage != "tls" {
		t.Fatalf("handshake %v %+v", err, c.LastTrace())
	}
	var calls atomic.Int32
	host, port, stop := startTestMTLSServer(t, ca, 2, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		calls.Add(1)
		<-r.Context().Done()
	}))
	defer stop()
	c = NewClientWithOptions(2, host, port, ca, nil, nil, ClientOptions{RequestTimeout: 150 * time.Millisecond, ConfigSyncTimeout: 120 * time.Millisecond})
	if _, err := c.Hello(t.Context()); !errors.Is(err, context.DeadlineExceeded) || c.LastTrace().FailureStage != "wait" {
		t.Fatalf("headers %v %+v", err, c.LastTrace())
	}
	if err := c.PutConfig(t.Context(), engine.Config{Version: 1}); !errors.Is(err, context.DeadlineExceeded) || calls.Load() != 2 {
		t.Fatalf("config deadline %v calls %d", err, calls.Load())
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if got := c.DiagnoseRepeated(ctx, 10); len(got.Attempts) != 0 {
		t.Fatal("ignored cancellation")
	}
}

func TestManagementStaleAndInterruptedUpload(t *testing.T) {
	ca, _ := testNode(t, time.Now().Add(time.Hour))
	var calls, puts atomic.Int32
	host, port, stop := startTestMTLSServer(t, ca, 2, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "PUT" {
			puts.Add(1)
		} else if calls.Add(1) != 2 {
			writeJSON(w, Hello{Version: "ok"})
			return
		}
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		conn.Close()
	}))
	defer stop()
	c := NewClientWithOptions(2, host, port, ca, nil, nil, ClientOptions{Protocol: "http1"})
	defer c.ResetConnections()
	for range 2 {
		if _, err := c.Hello(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	if calls.Load() != 3 || c.LastTrace().ConnReused {
		t.Fatal("did not recover on fresh connection")
	}
	if err := c.PutConfig(t.Context(), engine.Config{Version: 1, Trusted: []string{strings.Repeat("x", 4<<20)}}); err == nil || puts.Load() != 1 {
		t.Fatalf("unexpected replay: %v, %d", err, puts.Load())
	}
}

func TestConfigBodyOutsideLockAndDiagnosticLimits(t *testing.T) {
	s := &Server{}
	reader, writer := io.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.putConfig(httptest.NewRecorder(), httptest.NewRequest("PUT", "/", reader))
	}()
	if _, err := writer.Write([]byte("{")); err != nil {
		t.Fatal(err)
	}
	locked := s.configMu.TryLock()
	writer.Close()
	if locked {
		s.configMu.Unlock()
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("upload did not exit")
	}
	if !locked {
		t.Fatal("config mutex held during read")
	}
	for _, size := range []int{1024, (2 << 20) + 1} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest("POST", "/v1/diag/echo?resp_bytes=3000000&compress=0", bytes.NewReader(make([]byte, size)))
		req.Header.Set("Accept-Encoding", "gzip")
		req.Header.Set(requestIDHeader, "0123456789abcdef")
		gzipMiddleware(http.HandlerFunc(diagEcho)).ServeHTTP(rec, req)
		if size > 2<<20 {
			if rec.Code != 413 {
				t.Fatal(rec.Code)
			}
		} else if rec.Body.Len() != 2<<20 || rec.Header().Get(requestIDHeader) != "0123456789abcdef" || isGzipEncoded(rec.Header()) {
			t.Fatal("invalid echo response")
		}
	}
}

func TestCloseCancelsActiveManagementRequest(t *testing.T) {
	ca, _ := testNode(t, time.Now().Add(time.Hour))
	started, finished := make(chan struct{}), make(chan struct{})
	host, port, stop := startTestMTLSServer(t, ca, 2, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-r.Context().Done()
		close(finished)
	}))
	defer stop()
	c := NewClient(2, host, port, ca, nil)
	done := make(chan error, 1)
	go func() { _, err := c.Hello(t.Context()); done <- err }()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("request did not start")
	}
	c.Close()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("client still running")
	}
	select {
	case <-finished:
	case <-time.After(time.Second):
		t.Fatal("request still running on server")
	}
}

func TestNoReplayAfterPartialResponse(t *testing.T) {
	ca, _ := testNode(t, time.Now().Add(time.Hour))
	var calls atomic.Int32
	host, port, stop := startTestMTLSServer(t, ca, 2, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			writeJSON(w, Hello{Version: "ok"})
			return
		}
		w.Header().Set("Content-Length", "100")
		_, _ = w.Write([]byte("{"))
		w.(http.Flusher).Flush()
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		conn.Close()
	}))
	defer stop()
	c := NewClientWithOptions(2, host, port, ca, nil, nil, ClientOptions{Protocol: "http1"})
	defer c.Close()
	if _, err := c.Hello(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Poll(t.Context(), 42); err == nil || calls.Load() != 2 || c.LastTrace().RespBytes != 1 {
		t.Fatalf("poll replay or incomplete trace %v %+v", err, c.LastTrace())
	}
	if err := c.Map(t.Context(), MapRequest{}); err == nil || calls.Load() != 3 {
		t.Fatalf("map replay %v", err)
	}
}
