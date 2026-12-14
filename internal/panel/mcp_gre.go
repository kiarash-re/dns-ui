package panel

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"

	"github.com/Sir-MmD/dns-ui/internal/mcp"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

// mcpResponseRecorder captures JSON responses from internal HTTP handlers without
// duplicating GRE orchestration, locking, or audit logic.
type mcpResponseRecorder struct {
	header http.Header
	code   int
	buf    bytes.Buffer
}

func newMCPResponseRecorder() *mcpResponseRecorder {
	return &mcpResponseRecorder{
		header: make(http.Header),
		code:   http.StatusOK,
	}
}

func (r *mcpResponseRecorder) Header() http.Header         { return r.header }
func (r *mcpResponseRecorder) WriteHeader(statusCode int)  { r.code = statusCode }
func (r *mcpResponseRecorder) Write(p []byte) (int, error) { return r.buf.Write(p) }

func (w *webServer) callNodeGREHandler(ctx context.Context, method string, nodeID int64, body any, fn func(http.ResponseWriter, *http.Request)) (any, error) {
	if nodeID <= 0 {
		return nil, errors.New("invalid node_id")
	}
	var reader *bytes.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		reader = bytes.NewReader(b)
	} else {
		reader = bytes.NewReader(nil)
	}
	req, err := http.NewRequestWithContext(ctx, method, "/api/v1/nodes/"+strconv.FormatInt(nodeID, 10)+"/gre", reader)
	if err != nil {
		return nil, err
	}
	req.SetPathValue("id", strconv.FormatInt(nodeID, 10))
	req.RemoteAddr = "127.0.0.1:0"
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	rec := newMCPResponseRecorder()
	fn(rec, req)

	var out any
	if rec.buf.Len() > 0 {
		if err := json.Unmarshal(rec.buf.Bytes(), &out); err != nil {
			out = map[string]any{"raw": rec.buf.String()}
		}
	}

	// Preserve structured 422 stage/rollback reports as valid JSON results so MCP callers
	// can inspect every stage, error, and troubleshooting hint.
	if rec.code == http.StatusUnprocessableEntity && out != nil {
		return out, nil
	}
	if rec.code >= 400 {
		if m, ok := out.(map[string]any); ok {
			if msg, ok := m["error"].(string); ok && msg != "" {
				return nil, errors.New(msg)
			}
		}
		return nil, errors.New(http.StatusText(rec.code))
	}
	return out, nil
}

func (w *webServer) registerGREMCP(s *mcp.Server, admin *store.Admin) {
	if !isSuperadmin(admin) {
		return
	}
	ro := mcp.ToolAnnotations{ReadOnlyHint: true, DestructiveHint: false}
	wr := mcp.ToolAnnotations{ReadOnlyHint: false, DestructiveHint: false}
	ds := mcp.ToolAnnotations{ReadOnlyHint: false, DestructiveHint: true}

	s.RegisterTool(mcp.Tool{
		Name:        "get_node_gre",
		Description: "Inspect GRE4/GRE6 management tunnel configuration, live panel & node interface status, OS/kernel preflight checks, reachability, and suggested defaults for a remote node.",
		ReadOnly:    true,
		Annotations: ro,
		InputSchema: schema(map[string]any{
			"node_id": map[string]any{"type": "integer", "minimum": 1, "description": "Remote node ID"},
		}, "node_id"),
		Handler: func(ctx context.Context, raw json.RawMessage) (any, error) {
			var in struct {
				NodeID int64 `json:"node_id"`
			}
			if err := json.Unmarshal(raw, &in); err != nil {
				return nil, err
			}
			return w.callNodeGREHandler(ctx, http.MethodGet, in.NodeID, nil, w.getNodeGRE)
		},
	})

	s.RegisterTool(mcp.Tool{
		Name:        "apply_node_gre",
		Description: "Provision, verify (mTLS + 4KB MTU check), commit, and cut over a GRE4 or GRE6 management tunnel for a remote node using the lockout-proof 6-stage workflow with automatic rollback on failure.",
		ReadOnly:    false,
		Annotations: wr,
		InputSchema: schema(map[string]any{
			"node_id":        map[string]any{"type": "integer", "minimum": 1, "description": "Remote node ID"},
			"mode":           map[string]any{"type": "string", "enum": []string{"gre4", "gre6"}, "description": "GRE4 (IPv4 outer) or GRE6 (IPv6 outer)"},
			"interface":      map[string]any{"type": "string", "description": "Linux GRE interface name (default dnsgre<node_id>, max 15 chars)"},
			"panel_outer_ip": map[string]any{"type": "string", "description": "Panel public/outer IP (IPv4 for gre4, IPv6 for gre6)"},
			"node_outer_ip":  map[string]any{"type": "string", "description": "Node public/outer IP (IPv4 for gre4, IPv6 for gre6)"},
			"panel_inner_ip": map[string]any{"type": "string", "description": "Tunnel inner IP on panel (IPv4 or IPv6)"},
			"node_inner_ip":  map[string]any{"type": "string", "description": "Tunnel inner IP on node (same family as panel_inner_ip)"},
			"prefix_len":     map[string]any{"type": "integer", "minimum": 1, "maximum": 127, "description": "Inner subnet prefix length (default 30 for IPv4, 126 for IPv6)"},
			"mtu":            map[string]any{"type": "integer", "minimum": 576, "maximum": 1476, "description": "Interface MTU (default 1400 for gre4, 1380 for gre6)"},
			"ttl":            map[string]any{"type": "integer", "minimum": 1, "maximum": 255, "description": "Outer TTL / hop limit (default 64)"},
			"key":            map[string]any{"type": "integer", "minimum": 0, "description": "Optional 32-bit GRE key (0 = disabled)"},
			"mss":            map[string]any{"type": "integer", "minimum": 0, "description": "Optional TCP advmss on GRE subnet route (0 = auto)"},
			"fallback_mode":  map[string]any{"type": "string", "enum": []string{"direct", "xray"}, "description": "Fallback management mode on disconnect/delete (default direct)"},
		}, "node_id", "mode", "panel_outer_ip", "node_outer_ip", "panel_inner_ip", "node_inner_ip"),
		Handler: func(ctx context.Context, raw json.RawMessage) (any, error) {
			var in struct {
				NodeID int64 `json:"node_id"`
				store.NodeGREConfig
			}
			if err := json.Unmarshal(raw, &in); err != nil {
				return nil, err
			}
			return w.callNodeGREHandler(ctx, http.MethodPost, in.NodeID, in.NodeGREConfig, w.applyNodeGRE)
		},
	})

	s.RegisterTool(mcp.Tool{
		Name:        "reconnect_node_gre",
		Description: "Re-ensure panel GRE interface and verify/recover an existing GRE4/GRE6 management tunnel for a remote node.",
		ReadOnly:    false,
		Annotations: wr,
		InputSchema: schema(map[string]any{
			"node_id": map[string]any{"type": "integer", "minimum": 1, "description": "Remote node ID"},
		}, "node_id"),
		Handler: func(ctx context.Context, raw json.RawMessage) (any, error) {
			var in struct {
				NodeID int64 `json:"node_id"`
			}
			if err := json.Unmarshal(raw, &in); err != nil {
				return nil, err
			}
			return w.callNodeGREHandler(ctx, http.MethodPost, in.NodeID, nil, w.reconnectNodeGRE)
		},
	})

	s.RegisterTool(mcp.Tool{
		Name:        "disconnect_node_gre",
		Description: "Safely switch a remote node back to Direct or Xray management first, then tear down its GRE tunnel while preserving the saved GRE config for later reconnect.",
		ReadOnly:    false,
		Annotations: wr,
		InputSchema: schema(map[string]any{
			"node_id":       map[string]any{"type": "integer", "minimum": 1, "description": "Remote node ID"},
			"fallback_mode": map[string]any{"type": "string", "enum": []string{"direct", "xray"}, "description": "Management mode to switch to (defaults to saved fallback_mode or direct)"},
			"mgmt_xray_tag": map[string]any{"type": "string", "description": "Optional panel Xray outbound tag when fallback_mode is xray"},
		}, "node_id"),
		Handler: func(ctx context.Context, raw json.RawMessage) (any, error) {
			var in struct {
				NodeID int64 `json:"node_id"`
				greFallbackRequest
			}
			if err := json.Unmarshal(raw, &in); err != nil {
				return nil, err
			}
			return w.callNodeGREHandler(ctx, http.MethodPost, in.NodeID, in.greFallbackRequest, w.disconnectNodeGRE)
		},
	})

	s.RegisterTool(mcp.Tool{
		Name:        "delete_node_gre",
		Description: "Safely switch a remote node back to Direct or Xray management, remove the GRE tunnel on both panel and node, and clear its saved GRE configuration.",
		ReadOnly:    false,
		Annotations: ds,
		InputSchema: schema(map[string]any{
			"node_id":       map[string]any{"type": "integer", "minimum": 1, "description": "Remote node ID"},
			"fallback_mode": map[string]any{"type": "string", "enum": []string{"direct", "xray"}, "description": "Management mode to switch to (defaults to saved fallback_mode or direct)"},
			"mgmt_xray_tag": map[string]any{"type": "string", "description": "Optional panel Xray outbound tag when fallback_mode is xray"},
		}, "node_id"),
		Handler: func(ctx context.Context, raw json.RawMessage) (any, error) {
			var in struct {
				NodeID int64 `json:"node_id"`
				greFallbackRequest
			}
			if err := json.Unmarshal(raw, &in); err != nil {
				return nil, err
			}
			return w.callNodeGREHandler(ctx, http.MethodDelete, in.NodeID, in.greFallbackRequest, w.deleteNodeGRE)
		},
	})
}
