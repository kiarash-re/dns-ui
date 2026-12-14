package node

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/engine"
)

func reserveTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func TestActiveL7MTLSValidEmptyAndLiveEngineStream(t *testing.T) {
	ca, s := testNode(t, time.Now().Add(time.Hour))
	fixedNow := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return fixedNow }

	httpPort := reserveTCPPort(t)
	httpsPort := reserveTCPPort(t)

	var upMu sync.Mutex
	var upstreams []net.Conn
	eng := engine.New(engine.Options{
		Log:       slog.New(slog.NewTextHandler(io.Discard, nil)),
		HTTPPort:  httpPort,
		HTTPSPort: httpsPort,
		XrayDial: func(_ context.Context, tag, _ string) (net.Conn, string, error) {
			proxySide, remoteSide := net.Pipe()
			upMu.Lock()
			upstreams = append(upstreams, remoteSide)
			upMu.Unlock()
			go func() {
				buf := make([]byte, 4096)
				for {
					if _, err := remoteSide.Read(buf); err != nil {
						return
					}
				}
			}()
			return proxySide, tag, nil
		},
	})
	defer eng.Close()

	if err := eng.Apply(engine.Config{
		Version:     1,
		L7:          true,
		XrayEnabled: true,
		Whitelist:   false,
		Groups: []engine.GroupConf{
			{
				ID:           10,
				Name:         "web",
				Layer:        "L7",
				Domains:      []string{"live.example.com"},
				XrayOutbound: "out-1",
			},
		},
	}); err != nil {
		t.Fatalf("engine Apply: %v", err)
	}
	s.eng = eng

	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/l7/active", s.activeL7)
	host, port, stop := startTestMTLSServer(t, ca, 2, gzipMiddleware(mux))
	defer stop()

	c := NewClient(2, host, port, ca, nil)
	defer c.Close()
	c.now = func() time.Time { return fixedNow.Add(250 * time.Millisecond) }

	// 1. Valid empty snapshot must succeed with non-nil empty slice and explicit metadata.
	conns, err := c.ActiveL7(t.Context(), "")
	if err != nil {
		t.Fatalf("ActiveL7 valid empty: %v", err)
	}
	if conns == nil || len(conns) != 0 {
		t.Fatalf("expected non-nil empty slice, got %#v", conns)
	}
	snap, err := c.ActiveL7Snapshot(t.Context(), "")
	if err != nil {
		t.Fatalf("ActiveL7Snapshot valid empty: %v", err)
	}
	if snap.SampledAt != fixedNow.UnixMilli() || snap.Available == nil || !*snap.Available || snap.Complete == nil || !*snap.Complete {
		t.Fatalf("unexpected valid empty metadata: %+v", snap)
	}

	// 2. Open a real L7 connection through the engine and verify unfiltered, filtered,
	// IPv4-mapped filtered, and non-matching client filter (valid empty) over mTLS.
	conn, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", httpPort), 2*time.Second)
	if err != nil {
		t.Fatalf("dial engine HTTP port: %v", err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("GET / HTTP/1.1\r\nHost: live.example.com\r\n\r\n")); err != nil {
		t.Fatalf("write HTTP request: %v", err)
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		conns, err = c.ActiveL7(t.Context(), "")
		if err != nil {
			t.Fatalf("ActiveL7 polling live conn: %v", err)
		}
		if len(conns) == 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if len(conns) != 1 || conns[0].Client != "127.0.0.1" || conns[0].Host != "live.example.com" || conns[0].Port != 80 || conns[0].GroupID != 10 || conns[0].Count != 1 {
		t.Fatalf("unexpected live active L7 snapshot: %+v", conns)
	}

	// IPv4-mapped filter normalizes to 127.0.0.1 and matches.
	filtered, err := c.ActiveL7(t.Context(), "::ffff:127.0.0.1")
	if err != nil {
		t.Fatalf("ActiveL7 IPv4-mapped filter: %v", err)
	}
	if len(filtered) != 1 || filtered[0].Host != "live.example.com" {
		t.Fatalf("unexpected IPv4-mapped filtered result: %+v", filtered)
	}

	// Unmatched client filter returns valid empty, not error.
	emptyClient, err := c.ActiveL7(t.Context(), "198.51.100.99")
	if err != nil {
		t.Fatalf("ActiveL7 unmatched client filter: %v", err)
	}
	if emptyClient == nil || len(emptyClient) != 0 {
		t.Fatalf("expected valid empty slice for unmatched client, got %#v", emptyClient)
	}

	// Invalid client filter returns error rather than empty.
	if got, err := c.ActiveL7(t.Context(), "not-an-ip"); err == nil || got != nil {
		t.Fatalf("expected error for invalid client filter, got conns=%+v err=%v", got, err)
	}

	// Close stream and confirm snapshot returns valid empty again.
	_ = conn.Close()
	upMu.Lock()
	for _, u := range upstreams {
		_ = u.Close()
	}
	upMu.Unlock()

	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		conns, err = c.ActiveL7(t.Context(), "")
		if err != nil {
			t.Fatalf("ActiveL7 after close: %v", err)
		}
		if len(conns) == 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if len(conns) != 0 {
		t.Fatalf("expected empty snapshot after stream close, got %+v", conns)
	}
}

func TestActiveL7ServerUnavailableAndDegraded(t *testing.T) {
	fixedNow := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)

	tests := []struct {
		name      string
		setup     func(s *Server)
		wantError string
	}{
		{
			name: "nil engine",
			setup: func(s *Server) {
				s.eng = nil
			},
			wantError: "l7 engine unavailable",
		},
		{
			name: "degraded node",
			setup: func(s *Server) {
				s.eng = engine.New(engine.Options{Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
				s.degraded = true
				s.applyErr = "bind 443 failed"
			},
			wantError: "node configuration degraded: bind 443 failed",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ca, s := testNode(t, time.Now().Add(time.Hour))
			s.now = func() time.Time { return fixedNow }
			tc.setup(s)
			if s.eng != nil {
				defer s.eng.Close()
			}

			// Verify raw HTTP handler emits 503 with timestamped available=false payload.
			rec := httptest.NewRecorder()
			s.activeL7(rec, httptest.NewRequest(http.MethodGet, "/v1/l7/active", nil))
			if rec.Code != http.StatusServiceUnavailable {
				t.Fatalf("status = %d, want 503", rec.Code)
			}
			var wire ActiveL7Response
			if err := json.Unmarshal(rec.Body.Bytes(), &wire); err != nil {
				t.Fatalf("unmarshal 503 body: %v (%s)", err, rec.Body.String())
			}
			if wire.SampledAt != fixedNow.UnixMilli() {
				t.Fatalf("sampled_at = %d, want %d", wire.SampledAt, fixedNow.UnixMilli())
			}
			if wire.Available == nil || *wire.Available {
				t.Fatalf("available = %v, want false", wire.Available)
			}
			if wire.Complete == nil || *wire.Complete {
				t.Fatalf("complete = %v, want false", wire.Complete)
			}
			if wire.Error != tc.wantError {
				t.Fatalf("error = %q, want %q", wire.Error, tc.wantError)
			}

			// Verify mTLS client rejects unavailable node as ErrActiveL7Unavailable rather than empty.
			mux := http.NewServeMux()
			mux.HandleFunc("GET /v1/l7/active", s.activeL7)
			host, port, stop := startTestMTLSServer(t, ca, 2, gzipMiddleware(mux))
			defer stop()

			c := NewClient(2, host, port, ca, nil)
			defer c.Close()
			c.now = func() time.Time { return fixedNow }

			conns, err := c.ActiveL7(t.Context(), "")
			if !errors.Is(err, ErrActiveL7Unavailable) || conns != nil {
				t.Fatalf("ActiveL7 = (%+v, %v), want (nil, ErrActiveL7Unavailable)", conns, err)
			}
		})
	}
}

func TestActiveL7TimestampBoundariesAndLongLivedStreams(t *testing.T) {
	ca, _ := testNode(t, time.Now().Add(time.Hour))
	clientNow := time.Date(2026, 12, 14, 15, 0, 0, 0, time.UTC)
	nowMS := clientNow.UnixMilli()

	var currentPayload string
	host, port, stop := startTestMTLSServer(t, ca, 2, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/l7/active" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, currentPayload)
	}))
	defer stop()

	c := NewClient(2, host, port, ca, nil)
	defer c.Close()
	c.now = func() time.Time { return clientNow }

	makePayload := func(sampledAt int64, conns []engine.ActiveL7Conn) string {
		b, err := json.Marshal(ActiveL7Response{
			Connections: conns,
			SampledAt:   sampledAt,
			Available:   boolPtr(true),
			Complete:    boolPtr(true),
		})
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}

	// Long-lived streams opened 6 hours and 30 days ago must be preserved
	// as long as the snapshot's sampled_at is within bounds.
	longLived := []engine.ActiveL7Conn{
		{
			Client:  "198.51.100.10",
			Host:    "ws.longlived.example.com",
			Port:    443,
			GroupID: 4,
			Started: clientNow.Add(-6 * time.Hour).UnixMilli(),
			Count:   2,
		},
		{
			Client:  "198.51.100.10",
			Host:    "tunnel.longlived.example.com",
			Port:    443,
			GroupID: 0,
			Started: clientNow.Add(-30 * 24 * time.Hour).UnixMilli(),
			Count:   1,
		},
	}

	accepted := []struct {
		name      string
		sampledAt int64
		conns     []engine.ActiveL7Conn
	}{
		{
			name:      "exact zero age valid empty",
			sampledAt: nowMS,
			conns:     []engine.ActiveL7Conn{},
		},
		{
			name:      "exact max age boundary accepted",
			sampledAt: nowMS - ActiveL7MaxAge.Milliseconds(),
			conns:     []engine.ActiveL7Conn{},
		},
		{
			name:      "exact max future skew boundary accepted",
			sampledAt: nowMS + ActiveL7MaxFutureSkew.Milliseconds(),
			conns:     []engine.ActiveL7Conn{},
		},
		{
			name:      "long-lived streams with fresh sampled_at preserved independent of start time",
			sampledAt: nowMS - 1000,
			conns:     longLived,
		},
		{
			name:      "long-lived streams at exact max age boundary preserved",
			sampledAt: nowMS - ActiveL7MaxAge.Milliseconds(),
			conns:     longLived,
		},
	}

	for _, tc := range accepted {
		t.Run(tc.name, func(t *testing.T) {
			currentPayload = makePayload(tc.sampledAt, tc.conns)
			got, err := c.ActiveL7(t.Context(), "")
			if err != nil {
				t.Fatalf("ActiveL7 failed: %v", err)
			}
			if got == nil || len(got) != len(tc.conns) {
				t.Fatalf("got %#v, want %#v", got, tc.conns)
			}
			for i := range tc.conns {
				if got[i] != tc.conns[i] {
					t.Fatalf("entry %d = %+v, want %+v", i, got[i], tc.conns[i])
				}
			}
		})
	}

	rejected := []struct {
		name      string
		sampledAt int64
		wantErr   error
	}{
		{
			name:      "1ms past max age rejected as stale",
			sampledAt: nowMS - ActiveL7MaxAge.Milliseconds() - 1,
			wantErr:   ErrActiveL7Stale,
		},
		{
			name:      "1 hour old rejected as stale",
			sampledAt: clientNow.Add(-time.Hour).UnixMilli(),
			wantErr:   ErrActiveL7Stale,
		},
		{
			name:      "epoch + 1ms rejected as stale",
			sampledAt: 1,
			wantErr:   ErrActiveL7Stale,
		},
		{
			name:      "1ms past max future skew rejected",
			sampledAt: nowMS + ActiveL7MaxFutureSkew.Milliseconds() + 1,
			wantErr:   ErrActiveL7FutureSkew,
		},
		{
			name:      "10 minutes in future rejected",
			sampledAt: clientNow.Add(10 * time.Minute).UnixMilli(),
			wantErr:   ErrActiveL7FutureSkew,
		},
		{
			name:      "max int64 timestamp rejected without overflow",
			sampledAt: math.MaxInt64,
			wantErr:   ErrActiveL7FutureSkew,
		},
		{
			name:      "negative timestamp rejected as malformed",
			sampledAt: -1,
			wantErr:   ErrActiveL7Malformed,
		},
	}

	for _, tc := range rejected {
		t.Run(tc.name, func(t *testing.T) {
			currentPayload = makePayload(tc.sampledAt, []engine.ActiveL7Conn{})
			got, err := c.ActiveL7(t.Context(), "")
			if !errors.Is(err, tc.wantErr) || got != nil {
				t.Fatalf("ActiveL7 = (%+v, %v), want (nil, %v)", got, err, tc.wantErr)
			}
		})
	}
}

func TestActiveL7RejectsLegacyUnavailableIncompleteMalformedAndAllowsAdditiveFields(t *testing.T) {
	ca, _ := testNode(t, time.Now().Add(time.Hour))
	clientNow := time.Date(2026, 12, 14, 15, 0, 0, 0, time.UTC)
	nowMS := clientNow.UnixMilli()
	oldStart := clientNow.Add(-12 * time.Hour).UnixMilli()

	var (
		statusCode int
		body       string
	)
	host, port, stop := startTestMTLSServer(t, ca, 2, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if statusCode == http.StatusNotFound {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(statusCode)
		_, _ = io.WriteString(w, body)
	}))
	defer stop()

	c := NewClient(2, host, port, ca, nil)
	defer c.Close()
	c.now = func() time.Time { return clientNow }

	// Forward-compatible additive wire fields must be accepted cleanly.
	t.Run("additive unknown wire fields accepted", func(t *testing.T) {
		statusCode = http.StatusOK
		body = fmt.Sprintf(`{"connections":[{"client":"198.51.100.10","host":"api.example.com","port":443,"group_id":3,"started":%d,"count":1}],"sampled_at":%d,"available":true,"schema_version":2,"node_id":2,"future_meta":{"ok":true}}`, oldStart, nowMS)
		got, err := c.ActiveL7(t.Context(), "198.51.100.10")
		if err != nil {
			t.Fatalf("unexpected error for additive fields: %v", err)
		}
		if len(got) != 1 || got[0].Host != "api.example.com" || got[0].Started != oldStart {
			t.Fatalf("unexpected connections: %+v", got)
		}
	})

	cases := []struct {
		name       string
		status     int
		clientIP   string
		payload    string
		wantErr    error
	}{
		// Missing / legacy payloads
		{
			name:    "legacy empty response without metadata",
			status:  http.StatusOK,
			payload: `{"connections":[]}`,
			wantErr: ErrActiveL7Legacy,
		},
		{
			name:    "legacy non-empty response without metadata",
			status:  http.StatusOK,
			payload: fmt.Sprintf(`{"connections":[{"client":"198.51.100.10","host":"example.com","port":443,"started":%d,"count":1}]}`, oldStart),
			wantErr: ErrActiveL7Legacy,
		},
		{
			name:    "missing available with valid timestamp",
			status:  http.StatusOK,
			payload: fmt.Sprintf(`{"connections":[],"sampled_at":%d}`, nowMS),
			wantErr: ErrActiveL7Legacy,
		},
		{
			name:    "null available with valid timestamp",
			status:  http.StatusOK,
			payload: fmt.Sprintf(`{"connections":[],"sampled_at":%d,"available":null}`, nowMS),
			wantErr: ErrActiveL7Legacy,
		},
		{
			name:    "missing sampled_at with available true",
			status:  http.StatusOK,
			payload: `{"connections":[],"available":true}`,
			wantErr: ErrActiveL7Legacy,
		},
		{
			name:    "zero sampled_at with available true",
			status:  http.StatusOK,
			payload: `{"connections":[],"available":true,"sampled_at":0}`,
			wantErr: ErrActiveL7Legacy,
		},
		{
			name:    "empty json object",
			status:  http.StatusOK,
			payload: `{}`,
			wantErr: ErrActiveL7Legacy,
		},
		{
			name:    "http 404 unsupported legacy node",
			status:  http.StatusNotFound,
			payload: ``,
			wantErr: ErrUnsupported,
		},

		// Unavailable payloads
		{
			name:    "http 200 explicitly unavailable",
			status:  http.StatusOK,
			payload: fmt.Sprintf(`{"connections":[],"sampled_at":%d,"available":false,"error":"engine stopped"}`, nowMS),
			wantErr: ErrActiveL7Unavailable,
		},
		{
			name:    "http 200 explicitly unavailable without error text",
			status:  http.StatusOK,
			payload: fmt.Sprintf(`{"connections":[],"sampled_at":%d,"available":false}`, nowMS),
			wantErr: ErrActiveL7Unavailable,
		},
		{
			name:    "http 503 unavailable",
			status:  http.StatusServiceUnavailable,
			payload: fmt.Sprintf(`{"connections":[],"sampled_at":%d,"available":false,"error":"l7 engine unavailable"}`, nowMS),
			wantErr: ErrActiveL7Unavailable,
		},

		// Incomplete payloads
		{
			name:    "complete false",
			status:  http.StatusOK,
			payload: fmt.Sprintf(`{"connections":[],"sampled_at":%d,"available":true,"complete":false}`, nowMS),
			wantErr: ErrActiveL7Incomplete,
		},
		{
			name:    "truncated true",
			status:  http.StatusOK,
			payload: fmt.Sprintf(`{"connections":[],"sampled_at":%d,"available":true,"truncated":true}`, nowMS),
			wantErr: ErrActiveL7Incomplete,
		},
		{
			name:    "available true with non-empty error",
			status:  http.StatusOK,
			payload: fmt.Sprintf(`{"connections":[],"sampled_at":%d,"available":true,"error":"partial read"}`, nowMS),
			wantErr: ErrActiveL7Incomplete,
		},
		{
			name:    "omitted connections array",
			status:  http.StatusOK,
			payload: fmt.Sprintf(`{"sampled_at":%d,"available":true}`, nowMS),
			wantErr: ErrActiveL7Incomplete,
		},
		{
			name:    "null connections array",
			status:  http.StatusOK,
			payload: fmt.Sprintf(`{"connections":null,"sampled_at":%d,"available":true}`, nowMS),
			wantErr: ErrActiveL7Incomplete,
		},

		// Malformed payloads
		{
			name:    "empty response body",
			status:  http.StatusOK,
			payload: ``,
			wantErr: ErrActiveL7Malformed,
		},
		{
			name:    "json null body",
			status:  http.StatusOK,
			payload: `null`,
			wantErr: ErrActiveL7Malformed,
		},
		{
			name:    "json array body",
			status:  http.StatusOK,
			payload: `[]`,
			wantErr: ErrActiveL7Malformed,
		},
		{
			name:    "truncated json body",
			status:  http.StatusOK,
			payload: `{"connections":[`,
			wantErr: ErrActiveL7Malformed,
		},
		{
			name:    "trailing garbage after json object",
			status:  http.StatusOK,
			payload: fmt.Sprintf(`{"connections":[],"sampled_at":%d,"available":true} {"extra":1}`, nowMS),
			wantErr: ErrActiveL7Malformed,
		},
		{
			name:    "wrong type for available",
			status:  http.StatusOK,
			payload: fmt.Sprintf(`{"connections":[],"sampled_at":%d,"available":"true"}`, nowMS),
			wantErr: ErrActiveL7Malformed,
		},
		{
			name:    "wrong type for sampled_at",
			status:  http.StatusOK,
			payload: `{"connections":[],"sampled_at":"now","available":true}`,
			wantErr: ErrActiveL7Malformed,
		},
		{
			name:    "null connection entry",
			status:  http.StatusOK,
			payload: fmt.Sprintf(`{"connections":[null],"sampled_at":%d,"available":true}`, nowMS),
			wantErr: ErrActiveL7Malformed,
		},
		{
			name:    "invalid client ip in entry",
			status:  http.StatusOK,
			payload: fmt.Sprintf(`{"connections":[{"client":"bad-ip","host":"example.com","port":443,"started":%d,"count":1}],"sampled_at":%d,"available":true}`, oldStart, nowMS),
			wantErr: ErrActiveL7Malformed,
		},
		{
			name:     "client filter mismatch in entry",
			status:   http.StatusOK,
			clientIP: "198.51.100.10",
			payload:  fmt.Sprintf(`{"connections":[{"client":"198.51.100.20","host":"example.com","port":443,"started":%d,"count":1}],"sampled_at":%d,"available":true}`, oldStart, nowMS),
			wantErr:  ErrActiveL7Malformed,
		},
		{
			name:    "empty host in entry",
			status:  http.StatusOK,
			payload: fmt.Sprintf(`{"connections":[{"client":"198.51.100.10","host":"","port":443,"started":%d,"count":1}],"sampled_at":%d,"available":true}`, oldStart, nowMS),
			wantErr: ErrActiveL7Malformed,
		},
		{
			name:    "zero port in entry",
			status:  http.StatusOK,
			payload: fmt.Sprintf(`{"connections":[{"client":"198.51.100.10","host":"example.com","port":0,"started":%d,"count":1}],"sampled_at":%d,"available":true}`, oldStart, nowMS),
			wantErr: ErrActiveL7Malformed,
		},
		{
			name:    "out-of-range port in entry",
			status:  http.StatusOK,
			payload: fmt.Sprintf(`{"connections":[{"client":"198.51.100.10","host":"example.com","port":65536,"started":%d,"count":1}],"sampled_at":%d,"available":true}`, oldStart, nowMS),
			wantErr: ErrActiveL7Malformed,
		},
		{
			name:    "negative group id in entry",
			status:  http.StatusOK,
			payload: fmt.Sprintf(`{"connections":[{"client":"198.51.100.10","host":"example.com","port":443,"group_id":-1,"started":%d,"count":1}],"sampled_at":%d,"available":true}`, oldStart, nowMS),
			wantErr: ErrActiveL7Malformed,
		},
		{
			name:    "zero count in entry",
			status:  http.StatusOK,
			payload: fmt.Sprintf(`{"connections":[{"client":"198.51.100.10","host":"example.com","port":443,"started":%d,"count":0}],"sampled_at":%d,"available":true}`, oldStart, nowMS),
			wantErr: ErrActiveL7Malformed,
		},
		{
			name:    "zero started timestamp in entry",
			status:  http.StatusOK,
			payload: fmt.Sprintf(`{"connections":[{"client":"198.51.100.10","host":"example.com","port":443,"started":0,"count":1}],"sampled_at":%d,"available":true}`, nowMS),
			wantErr: ErrActiveL7Malformed,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			statusCode = tc.status
			body = tc.payload
			got, err := c.ActiveL7(t.Context(), tc.clientIP)
			if !errors.Is(err, tc.wantErr) || got != nil {
				t.Fatalf("ActiveL7 = (%+v, %v), want (nil, %v)", got, err, tc.wantErr)
			}
		})
	}
}

func TestActiveL7TruncatedTransportAndCancellation(t *testing.T) {
	ca, _ := testNode(t, time.Now().Add(time.Hour))

	t.Run("truncated http body rejected as error", func(t *testing.T) {
		host, port, stop := startTestMTLSServer(t, ca, 2, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Content-Length", "200")
			_, _ = w.Write([]byte(`{"connections":[],"available":true`))
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			conn, _, err := w.(http.Hijacker).Hijack()
			if err == nil {
				_ = conn.Close()
			}
		}))
		defer stop()

		c := NewClientWithOptions(2, host, port, ca, nil, nil, ClientOptions{Protocol: "http1"})
		defer c.Close()

		got, err := c.ActiveL7(t.Context(), "")
		if err == nil || got != nil {
			t.Fatalf("expected transport error on truncated response, got (%+v, %v)", got, err)
		}
	})

	t.Run("canceled context rejected as error", func(t *testing.T) {
		host, port, stop := startTestMTLSServer(t, ca, 2, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			<-r.Context().Done()
		}))
		defer stop()

		c := NewClient(2, host, port, ca, nil)
		defer c.Close()

		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		got, err := c.ActiveL7(ctx, "")
		if !errors.Is(err, context.Canceled) || got != nil {
			t.Fatalf("expected context.Canceled, got (%+v, %v)", got, err)
		}
	})
}
