package panel

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/mcp"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

// Keep the handler's validation, audit, rate limit and response schema intact.
func callMCPJSONHandler(ctx context.Context, method, path string, nodeID int64, body json.RawMessage, handler http.HandlerFunc) (any, error) {
	id := strconv.FormatInt(nodeID, 10)
	req, err := http.NewRequestWithContext(ctx, method, "/api/v1"+strings.Replace(path, "{id}", id, 1), bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	if nodeID > 0 {
		req.SetPathValue("id", id)
	}
	req.RemoteAddr = "127.0.0.1:0"
	if len(body) != 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := newMCPResponseRecorder()
	handler(rec, req)
	if rec.code >= 400 {
		var failure struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(rec.buf.Bytes(), &failure) == nil && failure.Error != "" {
			return nil, errors.New(failure.Error)
		}
		return nil, errors.New(http.StatusText(rec.code))
	}
	return json.RawMessage(rec.buf.Bytes()), nil
}

func (w *webServer) registerNodeDNSMCP(s *mcp.Server, admin *store.Admin) {
	if !isSuperadmin(admin) {
		return
	}
	const path = "/nodes/{id}/dns-upstreams"
	nodeID := map[string]any{"type": "integer", "minimum": 1, "description": "Node ID from list_nodes, including the local panel"}
	nodeSchema := schema(map[string]any{"node_id": nodeID}, "node_id")
	mode := map[string]any{"type": "string", "enum": []string{"inherit", "custom"}}
	upstreams := map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Upstreams in failover order, required for custom mode"}
	saveSchema := schema(map[string]any{
		"node_id": nodeID, "mode": mode, "upstreams": upstreams,
		"engine": schema(map[string]any{"mode": mode, "upstreams": upstreams}, "mode"),
	}, "node_id", "mode")
	testSchema := schema(map[string]any{
		"node_id":     nodeID,
		"mode":        map[string]any{"type": "string", "enum": []string{"individual", "effective"}, "default": "individual"},
		"target":      map[string]any{"type": "string", "enum": []string{"candidate", "dns", "engine"}, "description": "Defaults to dns or candidate when upstreams are provided"},
		"upstreams":   map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "maxItems": 8, "description": "Ad-hoc candidate list"},
		"domain":      map[string]any{"type": "string", "default": "example.com"},
		"qtype":       map[string]any{"type": "string", "enum": []string{"A", "AAAA"}, "default": "A"},
		"timeout_ms":  map[string]any{"type": "integer", "minimum": 500, "maximum": 10000, "default": 3000},
		"save_health": map[string]any{"type": "boolean", "description": "Record the latest health snapshot. Defaults to false for candidates and true otherwise."},
	}, "node_id")

	for _, tool := range []struct {
		name, description, method, path string
		input                           map[string]any
		handler                         http.HandlerFunc
	}{
		{"get_node_dns_upstreams", "Read configured, effective and reported DNS and engine upstreams, sync status and latest health.", http.MethodGet, path, nodeSchema, w.getNodeDNSUpstreams},
		{"list_node_dns_upstreams", "List global upstreams, inheritance counts and DNS upstreams on every node.", http.MethodGet, "/dns/upstreams/overview", nil, w.nodeDNSOverview},
		{"save_node_dns_upstreams", "Replace a node's upstream settings. The engine inherits node DNS unless explicitly overridden.", http.MethodPut, path, saveSchema, w.changeNodeDNSUpstreams},
		{"reset_node_dns_upstreams", "Restore global DNS inheritance and clear the engine override.", http.MethodDelete, path, nodeSchema, w.changeNodeDNSUpstreams},
		{"test_node_dns_upstreams", "Run uncached individual or failover DNS diagnostics on the specified node. May refresh diagnostic health without changing configuration.", http.MethodPost, path + "/test", testSchema, w.testNodeDNSUpstreams},
		{"get_node_dns_health", "Read the last DNS diagnostic and whether it is older than 24 hours.", http.MethodGet, path + "/health", nodeSchema, w.getNodeDNSHealth},
	} {
		readOnly := tool.method == http.MethodGet || tool.method == http.MethodPost
		s.RegisterTool(mcp.Tool{
			Name: tool.name, Description: tool.description, InputSchema: tool.input, ReadOnly: readOnly,
			Annotations: mcp.ToolAnnotations{ReadOnlyHint: readOnly, DestructiveHint: false, IdempotentHint: tool.method == http.MethodGet},
			Handler: func(ctx context.Context, raw json.RawMessage) (any, error) {
				var in struct {
					NodeID int64 `json:"node_id"`
				}
				if strings.Contains(tool.path, "{id}") {
					if err := json.Unmarshal(raw, &in); err != nil {
						return nil, err
					}
					if in.NodeID <= 0 {
						return nil, errors.New("invalid node_id")
					}
				}
				if tool.method == http.MethodGet || tool.method == http.MethodDelete {
					raw = nil
				} else if tool.name == "test_node_dns_upstreams" && config.LoadAPI(w.p.DB).MCPReadOnly {
					var payload map[string]any
					if err := json.Unmarshal(raw, &payload); err == nil && payload != nil {
						payload["save_health"] = false
						if rewritten, err := json.Marshal(payload); err == nil {
							raw = rewritten
						}
					}
				}
				return callMCPJSONHandler(ctx, tool.method, tool.path, in.NodeID, raw, tool.handler)
			},
		})
	}
}
