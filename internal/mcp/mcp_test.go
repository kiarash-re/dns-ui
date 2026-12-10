package mcp

import (
	"bytes"
	"context"
	"encoding/json"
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
