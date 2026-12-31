package panel

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"github.com/Sir-MmD/dns-ui/internal/mcp"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

func (w *webServer) registerWatTunnelMCP(s *mcp.Server, admin *store.Admin) {
	if !isSuperadmin(admin) {
		return
	}
	id := map[string]any{"type": "integer", "minimum": 1}
	text := map[string]any{"type": "string"}
	boolean := map[string]any{"type": "boolean"}
	port := map[string]any{"type": "integer", "minimum": 0, "maximum": 65535, "description": "Zero selects automatic allocation"}
	carrier := map[string]any{"type": "string", "description": "Carrier or bond expression from wattunnel_capabilities"}
	advanced := map[string]any{"type": "object", "description": "Engine tuning options only, such as preset or mtu"}
	fallback := map[string]any{"type": "string", "enum": []string{"direct", "xray"}}
	tunnel := map[string]any{"id": id}
	node := map[string]any{"node_id": id}
	stop := map[string]any{"node_id": id, "fallback_mode": fallback, "mgmt_xray_tag": text}
	target := map[string]any{"type": "string", "enum": []string{"panel", "node"}, "description": "Defaults to panel unless node_id is supplied"}

	register := func(name, description, method, action string, props map[string]any, required ...string) {
		readOnly := method == http.MethodGet || action == "diagnostics" || action == "benchmark"
		input := schema(props, required...)
		input["additionalProperties"] = false
		s.RegisterTool(mcp.Tool{
			Name: name, Description: description, ReadOnly: readOnly, InputSchema: input,
			Annotations: mcp.ToolAnnotations{ReadOnlyHint: readOnly, IdempotentHint: method == http.MethodGet, DestructiveHint: method == http.MethodDelete},
			Handler: func(ctx context.Context, raw json.RawMessage) (any, error) {
				// MCP advertises schemas but does not enforce them. Reject unknown
				// arguments so a mistyped ID cannot redirect a write to the panel.
				var args map[string]json.RawMessage
				if json.Unmarshal(raw, &args) != nil || args == nil {
					return nil, errors.New("expected a WatTunnel arguments object")
				}
				for key, value := range args {
					if props[key] == nil || string(value) == "null" {
						return nil, errors.New("unknown or null WatTunnel argument")
					}
				}
				for _, key := range required {
					if args[key] == nil {
						return nil, fmt.Errorf("%s is required", key)
					}
				}
				return w.callWatTunnelMCP(ctx, method, action, raw, args)
			},
		})
	}

	registerWTDiagnosticsMCP(register)
	empty := map[string]any{}
	register("wattunnel_overview", "Read core status, tunnel counts, throughput, latency, loss and recent events.", "GET", "overview", empty)
	register("wattunnel_capabilities", "Read verified upstream carriers, presets and the DNS-UI capability matrix.", "GET", "capabilities", empty)
	register("list_wattunnel_tunnels", "List managed tunnels without provisioning secrets.", "GET", "list", empty)
	register("get_wattunnel_tunnel", "Read one managed tunnel and its deployment status.", "GET", "get", tunnel, "id")
	register("list_wattunnel_exits", "List managed Exits, connected Entries, health, exit IP, traffic and core versions.", "GET", "exits", empty)
	register("get_wattunnel_core_status", "Check core installation and versions on the panel and remote nodes.", "GET", "status", empty)
	register("get_node_wattunnel_mgmt", "Inspect management WatTunnel configuration and runtime on both endpoints.", "GET", "mgmt", node, "node_id")
	register("run_wattunnel_diagnostics", "Run one diagnostic on an enabled tunnel. Speed tests transfer traffic.", "POST", "diagnostics", map[string]any{
		"tunnel_id": id,
		"type":      map[string]any{"type": "string", "enum": []string{"connectivity", "carrier", "mtu", "wg_handshake", "routing", "exit_ip", "firewall", "speedtest"}},
		"dir":       map[string]any{"type": "string", "enum": []string{"up", "down"}, "default": "down"},
		"mb":        map[string]any{"type": "integer", "minimum": 1, "maximum": 256, "default": 8},
	}, "tunnel_id", "type")

	register("save_wattunnel_tunnel", "Create a tunnel with name and endpoints or update by id. Enabled tunnels provision automatically with rollback on failure.", "POST", "create", map[string]any{
		"id": id, "name": text, "enabled": boolean,
		"purpose":       map[string]any{"type": "string", "enum": []string{"mgmt", "edge_traffic"}, "default": "edge_traffic"},
		"entry_node_id": map[string]any{"type": "integer", "minimum": 0, "description": "Positive Entry ID for edge traffic, zero for panel management"},
		"exit_node_id":  id, "carrier": carrier, "reverse_mode": boolean, "bond_mode": text, "advanced": advanced,
		"transport_port": port, "local_bind_port": port, "metrics_port": port, "wg_listen_port": port,
		"wg_mtu":            map[string]any{"type": "integer", "minimum": 1280, "maximum": 1420},
		"auto_enable_roles": map[string]any{"type": "boolean", "description": "Allow enabling the required node roles"},
	})
	register("delete_wattunnel_tunnel", "Tear down and delete a tunnel unless a DNS group still references it.", "DELETE", "delete", tunnel, "id")
	register("toggle_wattunnel_tunnel", "Enable or disable a managed tunnel.", "POST", "toggle", map[string]any{"id": id, "enabled": boolean}, "id", "enabled")
	register("restart_wattunnel_tunnel", "Restart an enabled managed tunnel.", "POST", "restart", tunnel, "id")
	register("apply_node_wattunnel_mgmt", "Run the six-stage management cutover with verification and automatic rollback.", "POST", "apply", map[string]any{
		"node_id": id, "carrier": carrier, "reverse": boolean, "fallback_mode": fallback,
		"transport_port": port, "local_bind_port": port, "metrics_port": port, "advanced": advanced,
	}, "node_id")
	register("disconnect_node_wattunnel_mgmt", "Verify and switch to the specified fallback, then disconnect and retain the saved configuration.", "POST", "disconnect", stop, "node_id", "fallback_mode")
	register("delete_node_wattunnel_mgmt", "Switch to fallback and remove the management tunnel and saved configuration.", "DELETE", "remove", stop, "node_id")
	register("install_wattunnel_core", "Install a verified release on the panel or a node. Defaults to the pinned version.", "POST", "install", map[string]any{"target": target, "node_id": id, "version": text})
	register("rollback_wattunnel_core", "Restore the previous core binary on the panel or a node.", "POST", "rollback", map[string]any{"target": target, "node_id": id})
}

// Use the REST dispatcher directly. The MCP server audits the authenticated
// request once, including failures, without logging the argument body.
func (w *webServer) callWatTunnelMCP(ctx context.Context, method, action string, raw json.RawMessage, args map[string]json.RawMessage) (any, error) {
	var id int64
	for _, key := range []string{"id", "node_id", "tunnel_id"} {
		if value := args[key]; value != nil {
			if json.Unmarshal(value, &id) != nil || id <= 0 {
				return nil, fmt.Errorf("invalid %s", key)
			}
		}
	}
	if action == "create" && id > 0 {
		method, action = http.MethodPut, "edit"
	}
	if action == "disconnect" {
		var mode string
		if json.Unmarshal(args["fallback_mode"], &mode) != nil || (mode != "direct" && mode != "xray") {
			return nil, errors.New("fallback_mode must be direct or xray")
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, "/api/v1/wattunnel", bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	req.SetPathValue("id", strconv.FormatInt(id, 10))
	req.Header.Set("Content-Type", "application/json")
	out, err := w.wtAPI(newMCPResponseRecorder(), req, action)
	if err != nil {
		msg := err.Error()
		if t, ok := out.(*store.WatTunnel); ok && t != nil {
			msg = wtRedact(msg, t.PSK)
		}
		return nil, errors.New(wtMCPKey.ReplaceAllString(msg, "[redacted]"))
	}
	if out == nil {
		return map[string]bool{"ok": true}, nil
	}
	// Store and node types omit keys via JSON tags. Also scrub untyped
	// event details, runtime snapshots and speed test responses.
	data, err := json.Marshal(out)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var result any
	if err := dec.Decode(&result); err != nil {
		return nil, err
	}
	return redactWatTunnelMCP(result), nil
}

// WatTunnel PSKs and WireGuard keys are base64-encoded 32-byte values.
var wtMCPKey = regexp.MustCompile(`[A-Za-z0-9+/]{43}=`)

func redactWatTunnelMCP(v any) any {
	switch value := v.(type) {
	case map[string]any:
		for k, item := range value {
			field := strings.ToLower(strings.ReplaceAll(strings.ReplaceAll(k, "_", ""), "-", ""))
			if field == "key" || (strings.HasSuffix(field, "psk") && field != "haspsk") ||
				strings.HasSuffix(field, "privatekey") || strings.HasSuffix(field, "presharedkey") {
				delete(value, k)
				continue
			}
			if _, ok := item.(string); ok && (k == "wg_entry_pub" || k == "wg_exit_pub") {
				continue
			}
			value[k] = redactWatTunnelMCP(item)
		}
	case []any:
		for i, item := range value {
			value[i] = redactWatTunnelMCP(item)
		}
	case string:
		return wtMCPKey.ReplaceAllString(value, "[redacted]")
	}
	return v
}
