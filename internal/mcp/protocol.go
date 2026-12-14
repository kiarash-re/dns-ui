// Package mcp implements a zero-dependency Model Context Protocol (MCP) server
// speaking JSON-RPC 2.0 over Streamable HTTP and an optional stdio bridge.
package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"sync"
)

// ProtocolVersion is the MCP protocol version advertised by this server.
const ProtocolVersion = "2025-03-26"

// JSON-RPC 2.0 standard error codes.
const (
	CodeParseError     = -32700
	CodeInvalidRequest = -32600
	CodeMethodNotFound = -32601
	CodeInvalidParams  = -32602
	CodeInternalError  = -32603
	CodeForbidden      = -32001
)

// Request is a JSON-RPC 2.0 request or notification.
type Request struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

// Response is a JSON-RPC 2.0 response.
type Response struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  any             `json:"result,omitempty"`
	Error   *RPCError       `json:"error,omitempty"`
}

// RPCError is a JSON-RPC 2.0 error object.
type RPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// ToolAnnotations communicates safety hints to MCP clients.
type ToolAnnotations struct {
	ReadOnlyHint    bool `json:"readOnlyHint"`
	DestructiveHint bool `json:"destructiveHint"`
	IdempotentHint  bool `json:"idempotentHint"`
}

// ToolHandler executes a tool with JSON arguments and returns either a JSON-serializable result or an error.
type ToolHandler func(ctx context.Context, args json.RawMessage) (any, error)

// Tool describes one callable MCP tool.
type Tool struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	InputSchema map[string]any  `json:"inputSchema"`
	Annotations ToolAnnotations `json:"annotations"`
	ReadOnly    bool            `json:"-"`
	// Writes identifies mutating variants of a tool that also permits reads.
	Writes  func(json.RawMessage) bool `json:"-"`
	Handler ToolHandler                `json:"-"`
}

// ResourceHandler returns the JSON or text payload for a resource URI.
type ResourceHandler func(ctx context.Context) (any, error)

// Resource describes one read-only MCP resource.
type Resource struct {
	URI         string          `json:"uri"`
	Name        string          `json:"name"`
	Description string          `json:"description"`
	MimeType    string          `json:"mimeType"`
	Handler     ResourceHandler `json:"-"`
}

// PromptArg describes one argument of an MCP prompt template.
type PromptArg struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Required    bool   `json:"required,omitempty"`
}

// PromptMessage is one message returned by prompts/get.
type PromptMessage struct {
	Role    string        `json:"role"`
	Content PromptContent `json:"content"`
}

// PromptContent is a text content block inside PromptMessage.
type PromptContent struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

// PromptHandler renders a prompt given string arguments.
type PromptHandler func(args map[string]string) ([]PromptMessage, error)

// Prompt describes one reusable MCP prompt template.
type Prompt struct {
	Name        string        `json:"name"`
	Description string        `json:"description"`
	Arguments   []PromptArg   `json:"arguments,omitempty"`
	Handler     PromptHandler `json:"-"`
}

// AuditFunc is optionally invoked after tool calls (for example to write to the panel audit log).
type AuditFunc func(tool string, readOnly bool, err error)

// Server dispatches MCP JSON-RPC requests to registered tools, resources, and prompts.
type Server struct {
	name    string
	version string
	audit   AuditFunc

	mu        sync.RWMutex
	tools     map[string]Tool
	resources map[string]Resource
	prompts   map[string]Prompt
}

// NewServer creates an MCP server with the given implementation name and version.
func NewServer(name, version string, audit AuditFunc) *Server {
	return &Server{
		name:      name,
		version:   version,
		audit:     audit,
		tools:     map[string]Tool{},
		resources: map[string]Resource{},
		prompts:   map[string]Prompt{},
	}
}

func (s *Server) RegisterTool(t Tool) {
	if t.InputSchema == nil {
		t.InputSchema = map[string]any{"type": "object", "properties": map[string]any{}}
	}
	s.mu.Lock()
	s.tools[t.Name] = t
	s.mu.Unlock()
}

func (s *Server) RegisterResource(r Resource) {
	if r.MimeType == "" {
		r.MimeType = "application/json"
	}
	s.mu.Lock()
	s.resources[r.URI] = r
	s.mu.Unlock()
}

func (s *Server) RegisterPrompt(p Prompt) {
	s.mu.Lock()
	s.prompts[p.Name] = p
	s.mu.Unlock()
}

func isNotification(id json.RawMessage) bool {
	return len(id) == 0 || string(id) == "null"
}

func okResp(id json.RawMessage, result any) *Response {
	return &Response{JSONRPC: "2.0", ID: id, Result: result}
}

func errResp(id json.RawMessage, code int, msg string) *Response {
	return &Response{JSONRPC: "2.0", ID: id, Error: &RPCError{Code: code, Message: msg}}
}

// Handle executes one JSON-RPC request. It returns nil for notifications.
func (s *Server) Handle(ctx context.Context, req *Request, readOnly bool) *Response {
	if req.JSONRPC != "2.0" || req.Method == "" {
		if isNotification(req.ID) {
			return nil
		}
		return errResp(req.ID, CodeInvalidRequest, "invalid JSON-RPC 2.0 request")
	}

	// Notifications do not receive a JSON-RPC response.
	if isNotification(req.ID) {
		return nil
	}

	switch req.Method {
	case "initialize":
		return okResp(req.ID, map[string]any{
			"protocolVersion": ProtocolVersion,
			"capabilities": map[string]any{
				"tools":     map[string]any{"listChanged": false},
				"resources": map[string]any{"subscribe": false, "listChanged": false},
				"prompts":   map[string]any{"listChanged": false},
			},
			"serverInfo": map[string]any{
				"name":    s.name,
				"version": s.version,
			},
		})

	case "ping":
		return okResp(req.ID, map[string]any{})

	case "tools/list":
		return okResp(req.ID, map[string]any{"tools": s.listTools(readOnly)})

	case "tools/call":
		return s.callTool(ctx, req.ID, req.Params, readOnly)

	case "resources/list":
		return okResp(req.ID, map[string]any{"resources": s.listResources()})

	case "resources/read":
		return s.readResource(ctx, req.ID, req.Params)

	case "prompts/list":
		return okResp(req.ID, map[string]any{"prompts": s.listPrompts()})

	case "prompts/get":
		return s.getPrompt(req.ID, req.Params)

	default:
		return errResp(req.ID, CodeMethodNotFound, "method not found: "+req.Method)
	}
}

func (s *Server) listTools(readOnly bool) []Tool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Tool, 0, len(s.tools))
	for _, t := range s.tools {
		if readOnly && !t.ReadOnly {
			continue
		}
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func (s *Server) callTool(ctx context.Context, id, params json.RawMessage, readOnly bool) (resp *Response) {
	var in struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if err := json.Unmarshal(params, &in); err != nil || in.Name == "" {
		return errResp(id, CodeInvalidParams, "tool name is required")
	}
	s.mu.RLock()
	tool, ok := s.tools[in.Name]
	s.mu.RUnlock()
	if !ok {
		return errResp(id, CodeInvalidParams, "unknown tool: "+in.Name)
	}
	callReadOnly := tool.ReadOnly && (tool.Writes == nil || !tool.Writes(in.Arguments))
	if readOnly && !callReadOnly {
		return errResp(id, CodeForbidden, "MCP server is in read-only mode; write tool "+in.Name+" is disabled")
	}
	if len(in.Arguments) == 0 {
		in.Arguments = json.RawMessage("{}")
	}

	defer func() {
		if r := recover(); r != nil {
			resp = errResp(id, CodeInternalError, fmt.Sprintf("tool panic: %v", r))
		}
	}()

	res, err := tool.Handler(ctx, in.Arguments)
	if s.audit != nil {
		s.audit(tool.Name, callReadOnly, err)
	}
	if err != nil {
		return okResp(id, map[string]any{
			"isError": true,
			"content": []map[string]any{{"type": "text", "text": err.Error()}},
		})
	}
	b, err := json.MarshalIndent(res, "", "  ")
	if err != nil {
		return errResp(id, CodeInternalError, err.Error())
	}
	return okResp(id, map[string]any{
		"content": []map[string]any{{"type": "text", "text": string(b)}},
	})
}

func (s *Server) listResources() []Resource {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Resource, 0, len(s.resources))
	for _, r := range s.resources {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].URI < out[j].URI })
	return out
}

func (s *Server) readResource(ctx context.Context, id, params json.RawMessage) *Response {
	var in struct {
		URI string `json:"uri"`
	}
	if err := json.Unmarshal(params, &in); err != nil || in.URI == "" {
		return errResp(id, CodeInvalidParams, "resource uri is required")
	}
	s.mu.RLock()
	res, ok := s.resources[in.URI]
	s.mu.RUnlock()
	if !ok {
		return errResp(id, CodeInvalidParams, "unknown resource: "+in.URI)
	}
	val, err := res.Handler(ctx)
	if err != nil {
		return errResp(id, CodeInternalError, err.Error())
	}
	b, err := json.MarshalIndent(val, "", "  ")
	if err != nil {
		return errResp(id, CodeInternalError, err.Error())
	}
	return okResp(id, map[string]any{
		"contents": []map[string]any{{
			"uri":      res.URI,
			"mimeType": res.MimeType,
			"text":     string(b),
		}},
	})
}

func (s *Server) listPrompts() []Prompt {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Prompt, 0, len(s.prompts))
	for _, p := range s.prompts {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func (s *Server) getPrompt(id, params json.RawMessage) *Response {
	var in struct {
		Name      string            `json:"name"`
		Arguments map[string]string `json:"arguments"`
	}
	if err := json.Unmarshal(params, &in); err != nil || in.Name == "" {
		return errResp(id, CodeInvalidParams, "prompt name is required")
	}
	s.mu.RLock()
	p, ok := s.prompts[in.Name]
	s.mu.RUnlock()
	if !ok {
		return errResp(id, CodeInvalidParams, "unknown prompt: "+in.Name)
	}
	msgs, err := p.Handler(in.Arguments)
	if err != nil {
		return errResp(id, CodeInvalidParams, err.Error())
	}
	return okResp(id, map[string]any{
		"description": p.Description,
		"messages":    msgs,
	})
}
