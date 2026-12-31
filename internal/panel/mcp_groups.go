package panel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/mcp"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

func (w *webServer) mcpGroupsForAdmin(admin *store.Admin) (any, error) {
	gs, err := w.p.DB.Groups()
	if err != nil {
		return nil, err
	}
	if isSuperadmin(admin) {
		return w.mcpGroups()
	}
	allowed := allowedGroupSet(admin)
	out := make([]*store.Group, 0, len(gs))
	for _, g := range gs {
		if allowed[g.ID] {
			out = append(out, g)
		}
	}
	return out, nil
}

func (w *webServer) mcpGroups() ([]groupOut, error) {
	gs, err := w.p.DB.Groups()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	counts, err := w.p.DB.GroupDNS24h(ctx, time.Now().Add(-24*time.Hour))
	if err != nil {
		counts = map[int64]int64{}
	}
	out := make([]groupOut, 0, len(gs))
	for _, g := range gs {
		out = append(out, w.p.groupOutput(g, counts[g.ID]))
	}
	return out, nil
}

func (w *webServer) registerGroupMCP(s *mcp.Server, admin *store.Admin) {
	ro := mcpAnnotReadOnly
	wr := mcpAnnotWrite
	ds := mcpAnnotDestructive
	super := isSuperadmin(admin)
	regSuper := func(t mcp.Tool) {
		registerSuperMCPTool(s, admin, t)
	}

	s.RegisterTool(mcp.Tool{
		Name: "list_groups", Description: "List all DNS groups in priority order (first match wins), with domains, geosite categories, layer (L7/L4), node_id, node_ids, all_nodes, xray_outbound and 24h query counts.",
		ReadOnly: true, Annotations: ro,
		Handler: func(ctx context.Context, _ json.RawMessage) (any, error) { return w.mcpGroupsForAdmin(admin) },
	})

	s.RegisterTool(mcp.Tool{
		Name: "list_templates", Description: "List reusable commercial plan templates available to this account.",
		ReadOnly: true, Annotations: ro,
		Handler: func(ctx context.Context, _ json.RawMessage) (any, error) {
			ts, err := w.p.DB.Templates()
			if err != nil {
				return nil, err
			}
			if super {
				return ts, nil
			}
			out := make([]*store.Template, 0, len(ts))
			for _, t := range ts {
				if templateAllowedForAdmin(admin, t) {
					out = append(out, t)
				}
			}
			return out, nil
		},
	})

	regSuper(mcp.Tool{
		Name: "search_geosite", Description: "Search available geosite.dat categories by substring.",
		ReadOnly: true, Annotations: ro,
		InputSchema: schema(map[string]any{
			"query": map[string]any{"type": "string", "description": "Substring to match (empty lists first 50 categories)"},
			"limit": map[string]any{"type": "integer", "description": "Maximum categories to return (default 50, max 200)"},
		}),
		Handler: func(ctx context.Context, raw json.RawMessage) (any, error) {
			var in struct {
				Query string `json:"query"`
				Limit int    `json:"limit"`
			}
			_ = json.Unmarshal(raw, &in)
			if in.Limit <= 0 || in.Limit > 200 {
				in.Limit = 50
			}
			q := strings.ToLower(strings.TrimSpace(in.Query))
			f := w.p.Geo.Get()
			if f == nil || f.Site == nil {
				return map[string]any{"version": "", "sites": []any{}}, nil
			}
			all := f.Site.Categories()
			var hits []any
			for _, c := range all {
				if q == "" || strings.Contains(strings.ToLower(c.Name), q) {
					hits = append(hits, c)
					if len(hits) >= in.Limit {
						break
					}
				}
			}
			return map[string]any{"version": f.Version, "total": len(all), "matches": hits}, nil
		},
	})

	regSuper(mcp.Tool{
		Name: "check_l4_ports", Description: "Check whether a Layer 4 group's ports collide on a target node's pool IPs before saving.",
		ReadOnly: true, Annotations: ro,
		InputSchema: schema(map[string]any{
			"node_id":   map[string]any{"type": "integer", "description": "Target node ID"},
			"ports":     map[string]any{"type": "array", "description": `Array of {"proto":"tcp|udp|both","from":port,"to":optional_end_port}`},
			"pool_auto": map[string]any{"type": "boolean", "description": "Auto-select a free pool IP (default true)"},
			"pool_ip":   map[string]any{"type": "string", "description": "Specific pool IP when pool_auto is false"},
			"group_id":  map[string]any{"type": "integer", "description": "Existing group ID when checking an edit"},
		}, "node_id", "ports"),
		Handler: func(ctx context.Context, raw json.RawMessage) (any, error) {
			var in struct {
				GroupID  int64        `json:"group_id"`
				NodeID   int64        `json:"node_id"`
				PoolAuto *bool        `json:"pool_auto"`
				PoolIP   string       `json:"pool_ip"`
				Ports    []store.Port `json:"ports"`
			}
			if err := json.Unmarshal(raw, &in); err != nil {
				return nil, err
			}
			auto := true
			if in.PoolAuto != nil {
				auto = *in.PoolAuto
			}
			return w.p.check(&store.Group{ID: in.GroupID, Layer: "L4", NodeID: in.NodeID, PoolAuto: auto, PoolIP: in.PoolIP, Ports: in.Ports})
		},
	})

	regSuper(mcp.Tool{
		Name: "save_group", Description: "Create a new DNS group (id=0) or update an existing DNS group (id>0) and rebuild forwarding rules. Supports multi-node L7 routing (node_ids, all_nodes) and Xray outbound routing (xray_outbound).",
		ReadOnly: false, Annotations: wr,
		InputSchema: schema(map[string]any{
			"id":              map[string]any{"type": "integer", "description": "0 to create, or existing group ID to update"},
			"name":            map[string]any{"type": "string"},
			"enabled":         map[string]any{"type": "boolean"},
			"layer":           map[string]any{"type": "string", "enum": []string{"L7", "L4"}},
			"node_id":         map[string]any{"type": "integer", "description": "Single target node ID (required for L4; optional for L7 when node_ids or all_nodes is set)"},
			"node_ids":        map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "Multiple target node IDs for L7 multi-node forwarding"},
			"all_nodes":       map[string]any{"type": "boolean", "description": "Forward L7 group across all enabled L7 nodes"},
			"domains":         map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			"exclude_domains": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Optional domain rules excluded from this group"},
			"geosite":         map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			"ports":           map[string]any{"type": "array"},
			"standby_node_id": map[string]any{"type": "integer"},
			"standby_pool_ip": map[string]any{"type": "string"},
			"standby_ports":   map[string]any{"type": "array"},
			"pool_auto":       map[string]any{"type": "boolean"},
			"pool_ip":         map[string]any{"type": "string"},
			"xray_outbound":   map[string]any{"type": "string", "description": "Optional Xray outbound tag to route this group through"},
			"wt_tunnel_id":    map[string]any{"type": "integer", "description": "Optional managed WatTunnel edge_traffic tunnel ID to route this group through"},
			"wt_fail_open":    map[string]any{"type": "boolean", "description": "Optional explicit direct fallback when WatTunnel fails (default false = fail-closed kill switch)"},
		}, "name", "layer"),
		Handler: func(ctx context.Context, raw json.RawMessage) (any, error) {
			w.p.wtMu.Lock()
			defer w.p.wtMu.Unlock()
			var g store.Group
			g.Enabled = true
			g.PoolAuto = true
			if err := json.Unmarshal(raw, &g); err != nil {
				return nil, err
			}
			if g.ID != 0 {
				before, err := w.p.DB.Group(g.ID)
				if err != nil {
					return nil, errors.New("group not found")
				}
				g.Position, g.Created = before.Position, before.Created
				var present map[string]json.RawMessage
				if json.Unmarshal(raw, &present) == nil {
					if _, ok := present["xray_outbound"]; !ok {
						g.XrayOutbound = before.XrayOutbound
					}
					if _, ok := present["wt_tunnel_id"]; !ok {
						g.WTTunnelID = before.WTTunnelID
					}
					if _, ok := present["wt_fail_open"]; !ok {
						g.WTFailOpen = before.WTFailOpen
					}
				}
			}
			if g.Layer == "L4" {
				g.AllNodes = false
				g.NodeIDs = []int64{}
			} else if g.Layer == "L7" {
				if g.AllNodes {
					g.NodeIDs = []int64{}
					nodes, err := w.p.DB.Nodes()
					if err != nil {
						return nil, err
					}
					var firstL7 int64
					for _, n := range nodes {
						if n.Enabled && n.L7 {
							firstL7 = n.ID
							break
						}
					}
					if firstL7 == 0 {
						return nil, errors.New("no enabled Layer 7 node available")
					}
					g.NodeID = firstL7
				} else if len(g.NodeIDs) > 0 {
					seen := make(map[int64]bool, len(g.NodeIDs))
					clean := make([]int64, 0, len(g.NodeIDs))
					for _, nid := range g.NodeIDs {
						if nid <= 0 || seen[nid] {
							continue
						}
						n, err := w.p.DB.Node(nid)
						if err != nil {
							return nil, fmt.Errorf("node %d not found", nid)
						}
						if !n.L7 {
							return nil, fmt.Errorf("%s does not forward Layer 7", n.Name)
						}
						seen[nid] = true
						clean = append(clean, nid)
					}
					if len(clean) == 0 {
						return nil, errors.New("choose at least one valid Layer 7 node")
					}
					g.NodeIDs = clean
					g.NodeID = clean[0]
				}
			}
			if err := w.p.validateGroup(&g); err != nil {
				return nil, err
			}
			if err := w.p.DB.SaveGroup(&g); err != nil {
				return nil, err
			}
			w.p.Rebuild()
			return g, nil
		},
	})

	regSuper(mcp.Tool{
		Name: "toggle_group", Description: "Enable or disable a DNS group by ID.",
		ReadOnly: false, Annotations: wr,
		InputSchema: schema(map[string]any{
			"id":      map[string]any{"type": "integer"},
			"enabled": map[string]any{"type": "boolean"},
		}, "id", "enabled"),
		Handler: func(ctx context.Context, raw json.RawMessage) (any, error) {
			var in struct {
				ID      int64 `json:"id"`
				Enabled bool  `json:"enabled"`
			}
			if err := json.Unmarshal(raw, &in); err != nil {
				return nil, err
			}
			g, err := w.p.DB.Group(in.ID)
			if err != nil {
				return nil, errors.New("group not found")
			}
			g.Enabled = in.Enabled
			if g.Enabled && g.StandbyNodeID > 0 {
				if err := w.p.validateGroup(g); err != nil {
					return nil, err
				}
			}
			if err := w.p.DB.SaveGroup(g); err != nil {
				return nil, err
			}
			w.p.Rebuild()
			return g, nil
		},
	})

	regSuper(mcp.Tool{
		Name: "delete_group", Description: "Delete a DNS group by ID.",
		ReadOnly: false, Annotations: ds,
		InputSchema: schema(map[string]any{"id": map[string]any{"type": "integer"}}, "id"),
		Handler: func(ctx context.Context, raw json.RawMessage) (any, error) {
			var in struct {
				ID int64 `json:"id"`
			}
			if err := json.Unmarshal(raw, &in); err != nil {
				return nil, err
			}
			status, err := deleteGroupWithCleanup(
				in.ID,
				nil,
				w.p.DB.DeleteGroupAndCleanupClients,
				w.p.Rebuild,
				nil,
			)
			if err != nil {
				if status == http.StatusNotFound {
					return nil, errors.New("group not found")
				}
				return nil, err
			}
			return map[string]bool{"ok": true}, nil
		},
	})
}
