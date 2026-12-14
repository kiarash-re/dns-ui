package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func newTestServer() *Server {
	s := NewServer("dns-ui", "v0.2.0", nil)
	s.RegisterTool(Tool{
		Name:        "get_ping",
		Description: "read test",
		ReadOnly:    true,
		Annotations: ToolAnnotations{ReadOnlyHint: true, IdempotentHint: true},
		Handler: func(ctx context.Context, args json.RawMessage) (any, error) {
			return map[string]string{"pong": "ok"}, nil
		},
	})
	s.RegisterTool(Tool{
		Name:        "delete_thing",
		Description: "write test",
		ReadOnly:    false,
		Annotations: ToolAnnotations{DestructiveHint: true},
		Handler: func(ctx context.Context, args json.RawMessage) (any, error) {
			return map[string]bool{"deleted": true}, nil
		},
	})
	s.RegisterResource(Resource{
		URI:         "dns-ui://status",
		Name:        "Status",
		Description: "Panel status",
		Handler:     func(ctx context.Context) (any, error) { return map[string]bool{"ok": true}, nil },
	})
	s.RegisterPrompt(Prompt{
		Name:        "diagnose",
		Description: "Diagnose a domain",
		Arguments:   []PromptArg{{Name: "domain", Required: true}},
		Handler: func(args map[string]string) ([]PromptMessage, error) {
			return []PromptMessage{{Role: "user", Content: PromptContent{Type: "text", Text: "Check " + args["domain"]}}}, nil
		},
	})
	return s
}

func TestInitializeAndReadOnlyEnforcement(t *testing.T) {
	s := newTestServer()

	// initialize
	resp := s.Handle(context.Background(), &Request{JSONRPC: "2.0", ID: json.RawMessage("1"), Method: "initialize"}, true)
	if resp == nil || resp.Error != nil {
		t.Fatalf("initialize failed: %+v", resp)
	}

	// tools/list in read-only mode hides write tools
	resp = s.Handle(context.Background(), &Request{JSONRPC: "2.0", ID: json.RawMessage("2"), Method: "tools/list"}, true)
	b, _ := json.Marshal(resp.Result)
	if strings.Contains(string(b), "delete_thing") {
		t.Fatalf("write tool leaked in read-only tools/list: %s", b)
	}
	if !strings.Contains(string(b), "get_ping") {
		t.Fatalf("read tool missing from tools/list: %s", b)
	}

	// tools/call on write tool in read-only mode is forbidden
	resp = s.Handle(context.Background(), &Request{
		JSONRPC: "2.0", ID: json.RawMessage("3"), Method: "tools/call",
		Params: json.RawMessage(`{"name":"delete_thing","arguments":{}}`),
	}, true)
	if resp.Error == nil || resp.Error.Code != CodeForbidden {
		t.Fatalf("expected forbidden error, got %+v", resp)
	}

	// tools/call on write tool when readOnly=false succeeds
	resp = s.Handle(context.Background(), &Request{
		JSONRPC: "2.0", ID: json.RawMessage("4"), Method: "tools/call",
		Params: json.RawMessage(`{"name":"delete_thing","arguments":{}}`),
	}, false)
	if resp.Error != nil {
		t.Fatalf("write tool failed when readOnly=false: %+v", resp.Error)
	}
}

func TestResourcesAndPrompts(t *testing.T) {
	s := newTestServer()

	r := s.Handle(context.Background(), &Request{
		JSONRPC: "2.0", ID: json.RawMessage("1"), Method: "resources/read",
		Params: json.RawMessage(`{"uri":"dns-ui://status"}`),
	}, true)
	if r.Error != nil {
		t.Fatalf("resources/read failed: %+v", r.Error)
	}

	p := s.Handle(context.Background(), &Request{
		JSONRPC: "2.0", ID: json.RawMessage("2"), Method: "prompts/get",
		Params: json.RawMessage(`{"name":"diagnose","arguments":{"domain":"example.com"}}`),
	}, true)
	if p.Error != nil {
		t.Fatalf("prompts/get failed: %+v", p.Error)
	}
}

func TestHTTPGuardsAndStdioBridge(t *testing.T) {
	s := newTestServer()

	// Cross-origin rejected
	req := httptest.NewRequest(http.MethodPost, "http://panel.local/api/v1/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	req.Header.Set("Origin", "https://evil.example")
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req, true)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-origin, got %d", rec.Code)
	}

	// Oversized body rejected
	big := strings.Repeat("a", MaxBodyBytes+10)
	req2 := httptest.NewRequest(http.MethodPost, "http://panel.local/api/v1/mcp", strings.NewReader(big))
	rec2 := httptest.NewRecorder()
	s.ServeHTTP(rec2, req2, true)
	if rec2.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for oversized body, got %d", rec2.Code)
	}

	// Stdio bridge end-to-end
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok123" {
			http.Error(rw, "unauthorized", http.StatusUnauthorized)
			return
		}
		s.ServeHTTP(rw, r, true)
	}))
	defer srv.Close()

	in := strings.NewReader("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n")
	var out bytes.Buffer
	if err := RunStdioBridge(context.Background(), srv.URL+"/api/v1/mcp", "tok123", false, in, &out); err != nil {
		t.Fatalf("RunStdioBridge: %v", err)
	}
	if !strings.Contains(out.String(), `"id":1`) {
		t.Fatalf("unexpected stdio output: %q", out.String())
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type errReadCloser struct {
	prefix []byte
	err    error
}

func (e *errReadCloser) Read(p []byte) (int, error) {
	if len(e.prefix) > 0 {
		n := copy(p, e.prefix)
		e.prefix = e.prefix[n:]
		return n, nil
	}
	return 0, e.err
}

func (e *errReadCloser) Close() error { return nil }

func TestStdioBridgeEdgeCases(t *testing.T) {
	parseSingleResp := func(t *testing.T, raw string) Response {
		t.Helper()
		lines := strings.Split(strings.TrimSpace(raw), "\n")
		if len(lines) != 1 || lines[0] == "" {
			t.Fatalf("expected exactly 1 JSON-RPC response line, got %d: %q", len(lines), raw)
		}
		var resp Response
		if err := json.Unmarshal([]byte(lines[0]), &resp); err != nil {
			t.Fatalf("invalid JSON-RPC response %q: %v", lines[0], err)
		}
		return resp
	}

	t.Run("HTTP 500 empty error body returns JSON-RPC error with matching id", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
			rw.WriteHeader(http.StatusInternalServerError)
		}))
		defer srv.Close()

		var out bytes.Buffer
		in := strings.NewReader(`{"jsonrpc":"2.0","id":42,"method":"ping"}` + "\n")
		if err := RunStdioBridge(context.Background(), srv.URL, "tok", false, in, &out); err != nil {
			t.Fatalf("RunStdioBridge: %v", err)
		}
		resp := parseSingleResp(t, out.String())
		if string(resp.ID) != "42" {
			t.Fatalf("id = %s, want 42", string(resp.ID))
		}
		if resp.Error == nil || resp.Error.Code != CodeInternalError || !strings.Contains(resp.Error.Message, "HTTP 500") {
			t.Fatalf("unexpected error: %+v", resp.Error)
		}
	})

	t.Run("HTTP 200 empty body for request returns JSON-RPC error with matching id", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
			rw.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		var out bytes.Buffer
		in := strings.NewReader(`{"jsonrpc":"2.0","id":"req-empty","method":"ping"}` + "\n")
		if err := RunStdioBridge(context.Background(), srv.URL, "tok", false, in, &out); err != nil {
			t.Fatalf("RunStdioBridge: %v", err)
		}
		resp := parseSingleResp(t, out.String())
		if string(resp.ID) != `"req-empty"` {
			t.Fatalf("id = %s, want \"req-empty\"", string(resp.ID))
		}
		if resp.Error == nil || resp.Error.Code != CodeInternalError || !strings.Contains(resp.Error.Message, "empty") {
			t.Fatalf("unexpected error: %+v", resp.Error)
		}
	})

	t.Run("HTTP 200 invalid JSON returns JSON-RPC error with matching id", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
			rw.WriteHeader(http.StatusOK)
			_, _ = rw.Write([]byte(`{"jsonrpc":"2.0", truncated`))
		}))
		defer srv.Close()

		var out bytes.Buffer
		in := strings.NewReader(`{"jsonrpc":"2.0","id":7,"method":"ping"}` + "\n")
		if err := RunStdioBridge(context.Background(), srv.URL, "tok", false, in, &out); err != nil {
			t.Fatalf("RunStdioBridge: %v", err)
		}
		resp := parseSingleResp(t, out.String())
		if string(resp.ID) != "7" {
			t.Fatalf("id = %s, want 7", string(resp.ID))
		}
		if resp.Error == nil || resp.Error.Code != CodeInternalError {
			t.Fatalf("unexpected error: %+v", resp.Error)
		}
	})

	t.Run("read error returns JSON-RPC error with matching id", func(t *testing.T) {
		client := &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     make(http.Header),
					Body:       &errReadCloser{prefix: []byte(`{"jsonrpc":"2.0"`), err: errors.New("connection reset by peer")},
				}, nil
			}),
		}

		var out bytes.Buffer
		in := strings.NewReader(`{"jsonrpc":"2.0","id":99,"method":"ping"}` + "\n")
		if err := runStdioBridge(context.Background(), client, "http://example.invalid/api/v1/mcp", "tok", in, &out); err != nil {
			t.Fatalf("runStdioBridge: %v", err)
		}
		resp := parseSingleResp(t, out.String())
		if string(resp.ID) != "99" {
			t.Fatalf("id = %s, want 99", string(resp.ID))
		}
		if resp.Error == nil || resp.Error.Code != CodeInternalError || !strings.Contains(resp.Error.Message, "connection reset by peer") {
			t.Fatalf("unexpected error: %+v", resp.Error)
		}
	})

	t.Run("oversized response (>4 MiB) returns JSON-RPC error instead of truncated JSON", func(t *testing.T) {
		payload := `{"jsonrpc":"2.0","id":101,"result":{"blob":"` + strings.Repeat("x", maxBridgeRespBytes+16) + `"}}`
		srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
			rw.Header().Set("Content-Type", "application/json")
			rw.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(rw, payload)
		}))
		defer srv.Close()

		var out bytes.Buffer
		in := strings.NewReader(`{"jsonrpc":"2.0","id":101,"method":"tools/call"}` + "\n")
		if err := RunStdioBridge(context.Background(), srv.URL, "tok", false, in, &out); err != nil {
			t.Fatalf("RunStdioBridge: %v", err)
		}
		resp := parseSingleResp(t, out.String())
		if string(resp.ID) != "101" {
			t.Fatalf("id = %s, want 101", string(resp.ID))
		}
		if resp.Error == nil || resp.Error.Code != CodeInternalError || !strings.Contains(resp.Error.Message, "exceeded") {
			t.Fatalf("unexpected error: %+v", resp.Error)
		}
	})

	t.Run("notifications never emit a reply even on errors or overflow", func(t *testing.T) {
		calls := 0
		client := &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				calls++
				switch calls {
				case 1:
					return &http.Response{StatusCode: http.StatusAccepted, Body: io.NopCloser(strings.NewReader(""))}, nil
				case 2:
					return &http.Response{StatusCode: http.StatusInternalServerError, Body: io.NopCloser(strings.NewReader(""))}, nil
				case 3:
					return &http.Response{StatusCode: http.StatusOK, Body: &errReadCloser{err: errors.New("eof")}}, nil
				default:
					return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(strings.Repeat("a", maxBridgeRespBytes+10)))}, nil
				}
			}),
		}

		in := strings.NewReader(strings.Join([]string{
			`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
			`{"jsonrpc":"2.0","method":"notifications/cancelled"}`,
			`{"jsonrpc":"2.0","id":null,"method":"notifications/progress"}`,
			`{"jsonrpc":"2.0","method":"notifications/other"}`,
		}, "\n") + "\n")
		var out bytes.Buffer
		if err := runStdioBridge(context.Background(), client, "http://example.invalid/api/v1/mcp", "tok", in, &out); err != nil {
			t.Fatalf("runStdioBridge: %v", err)
		}
		if out.Len() != 0 {
			t.Fatalf("expected no output for notifications, got %q", out.String())
		}
	})
}
