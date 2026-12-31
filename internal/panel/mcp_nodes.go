package panel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/mcp"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

func (w *webServer) mcpNodes() ([]nodeOut, error) {
	return w.nodeViews()
}

func (w *webServer) registerNodeMCP(s *mcp.Server, admin *store.Admin) {
	ro := mcpAnnotReadOnly
	wr := mcpAnnotWrite
	ds := mcpAnnotDestructive
	regSuper := func(t mcp.Tool) {
		registerSuperMCPTool(s, admin, t)
	}

	regSuper(mcp.Tool{
		Name: "list_nodes", Description: "List all forwarding servers (including the local panel server) with live status, roles (L7/L4/DNS/Xray), pool IPs, 24h traffic and observed management availability over 24h/7d/30d. Check samples vs expected for coverage. Zero samples means unknown.",
		ReadOnly: true, Annotations: ro,
		Handler: func(ctx context.Context, _ json.RawMessage) (any, error) { return w.mcpNodes() },
	})

	regSuper(mcp.Tool{
		Name: "get_dns_status", Description: "Get DNS server running state, panel_dns mode, active listeners, upstream resolvers, cache size and query count.",
		ReadOnly: true, Annotations: ro,
		Handler: func(ctx context.Context, _ json.RawMessage) (any, error) {
			var running bool
			var since time.Time
			var ls any
			if w.p.DNS != nil {
				running, since, ls = w.p.DNS.Running()
			}
			cfg := config.LoadDNS(w.p.DB)
			return map[string]any{
				"running": running, "since": since.Unix(), "stopped": cfg.Stopped,
				"panel_dns": cfg.PanelDNS,
				"upstreams": cfg.Upstreams, "cache": cfg.Cache, "ttl": cfg.TTL, "listeners": ls,
			}, nil
		},
	})

	regSuper(mcp.Tool{
		Name: "get_settings", Description: "Get non-sensitive panel settings (all secrets, tokens, key paths and the secret panel URI path are redacted).",
		ReadOnly: true, Annotations: ro,
		Handler: func(ctx context.Context, _ json.RawMessage) (any, error) {
			gen := config.LoadGeneral(w.p.DB)
			ssl := config.LoadSSL(w.p.DB)
			tg := config.LoadTelegram(w.p.DB)
			return map[string]any{
				"general": map[string]any{
					"port": gen.Port, "domain": gen.Domain, "whitelist": gen.Whitelist,
					"public_limit_gb": gen.PublicLimitGB, "public_speed_mbps": gen.PublicSpeedMbps, "retention": gen.Retention,
				},
				"ssl": map[string]any{
					"method": ssl.Method, "auto_renew": ssl.AutoRenew, "cert": w.p.certInfo(),
				},
				"dns":      config.LoadDNS(w.p.DB),
				"geo":      config.LoadGeo(w.p.DB),
				"telegram": map[string]any{"enabled": tg.Enabled, "via": tg.Via, "notify": tg.Notify, "backup": tg.Backup},
				"api":      config.LoadAPI(w.p.DB),
				"update":   config.LoadUpdate(w.p.DB),
			}, nil
		},
	})

	regSuper(mcp.Tool{
		Name: "save_node", Description: "Create a new remote node (id=0) or update an existing node (id>0), including L7, L4, DNS, Xray roles and pool IPs.",
		ReadOnly: false, Annotations: wr,
		InputSchema: schema(map[string]any{
			"preferred_edge_id": map[string]any{"type": "integer"},
			"edge_overrides":    map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "integer"}},
			"id":                map[string]any{"type": "integer", "description": "0 to create a new remote node, or existing node ID to update"},
			"name":              map[string]any{"type": "string", "description": "Node display name (required when creating)"},
			"addr":              map[string]any{"type": "string", "description": "Public IPv4 address (required when creating; ignored on local node)"},
			"addr6":             map[string]any{"type": "string", "description": "Optional public IPv6 address"},
			"api_port":          map[string]any{"type": "integer", "description": "Node API port (default 2097)"},
			"l7":                map[string]any{"type": "boolean", "description": "Enable Layer 7 (HTTP/HTTPS SNI) forwarding role"},
			"l4":                map[string]any{"type": "boolean", "description": "Enable Layer 4 (TCP/UDP port) forwarding role"},
			"dns":               map[string]any{"type": "boolean", "description": "Enable remote DNS server role (remote nodes only)"},
			"xray":              map[string]any{"type": "boolean", "description": "Enable Xray outbound/tunnel role"},
			"drain":             map[string]any{"type": "boolean", "description": "Drain mode: stop sending new DNS answers to this node"},
			"enabled":           map[string]any{"type": "boolean", "description": "Enable or disable the node"},
			"pool":              map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "IPv4 pool addresses for L4 forwarding"},
		}),
		Handler: func(ctx context.Context, raw json.RawMessage) (any, error) {
			var in struct {
				PreferredEdgeID *int64           `json:"preferred_edge_id"`
				EdgeOverrides   *map[int64]int64 `json:"edge_overrides"`
				ID              int64            `json:"id"`
				Name            *string          `json:"name"`
				Addr            *string          `json:"addr"`
				Addr6           *string          `json:"addr6"`
				APIPort         *int             `json:"api_port"`
				L7              *bool            `json:"l7"`
				L4              *bool            `json:"l4"`
				DNS             *bool            `json:"dns"`
				Xray            *bool            `json:"xray"`
				Drain           *bool            `json:"drain"`
				Enabled         *bool            `json:"enabled"`
				Pool            *[]string        `json:"pool"`
			}
			if err := json.Unmarshal(raw, &in); err != nil {
				return nil, err
			}
			var n *store.Node
			if in.ID > 0 {
				var err error
				n, err = w.p.DB.Node(in.ID)
				if err != nil {
					return nil, errors.New("node not found")
				}
			} else {
				if in.Name == nil || strings.TrimSpace(*in.Name) == "" {
					return nil, errors.New("name is required")
				}
				if in.Addr == nil || strings.TrimSpace(*in.Addr) == "" {
					return nil, errors.New("addr is required")
				}
				a, err := netip.ParseAddr(strings.TrimSpace(*in.Addr))
				if err != nil || !a.Is4() {
					return nil, errors.New("addr must be a valid IPv4 address")
				}
				n = &store.Node{
					Name:    strings.TrimSpace(*in.Name),
					Addr:    a.String(),
					Enabled: true,
					L7:      true,
					APIPort: 2097,
					Pool:    []string{},
				}
			}
			if !n.Local {
				if in.Name != nil {
					name := strings.TrimSpace(*in.Name)
					if name == "" {
						return nil, errors.New("name cannot be empty")
					}
					n.Name = name
				}
				if in.Addr != nil {
					a, err := netip.ParseAddr(strings.TrimSpace(*in.Addr))
					if err != nil || !a.Is4() {
						return nil, errors.New("addr must be a valid IPv4 address")
					}
					if n.ID != 0 && n.EffectiveMgmtMode() == store.MgmtModeWatTunnel && a.String() != n.Addr {
						return nil, errors.New("disconnect management WatTunnel before changing node addr")
					}
					n.Addr = a.String()
				}
				if in.APIPort != nil && *in.APIPort > 0 && *in.APIPort < 65536 {
					if n.ID != 0 && n.EffectiveMgmtMode() == store.MgmtModeWatTunnel && *in.APIPort != n.APIPort {
						return nil, errors.New("disconnect management WatTunnel before changing node api_port")
					}
					n.APIPort = *in.APIPort
				}
				if in.Enabled != nil {
					n.Enabled = *in.Enabled
				}
				if in.DNS != nil {
					n.DNS = *in.DNS
				}
			} else {
				n.DNS = false
				n.Enabled = true
			}
			if in.Addr6 != nil {
				s6 := strings.TrimSpace(*in.Addr6)
				if s6 == "" {
					if !n.Local {
						n.Addr6 = ""
					}
				} else {
					a6, err := netip.ParseAddr(s6)
					if err != nil || !a6.Is6() {
						return nil, errors.New("addr6 must be a valid IPv6 address")
					}
					n.Addr6 = a6.String()
				}
			}
			if in.L7 != nil {
				n.L7 = *in.L7
			}
			if in.L4 != nil {
				n.L4 = *in.L4
			}
			if in.Xray != nil {
				n.Xray = *in.Xray
			}
			if in.Drain != nil {
				n.Drain = *in.Drain
			}
			if !n.Local && !n.L7 && !n.L4 && !n.DNS && !n.Xray && !n.WTEntry && !n.WTExit {
				return nil, errors.New("choose at least one role: l7, l4, dns, xray, wt_entry, or wt_exit")
			}
			if in.PreferredEdgeID != nil {
				n.PreferredEdgeID = *in.PreferredEdgeID
			}
			if in.EdgeOverrides != nil {
				n.EdgeOverrides = *in.EdgeOverrides
			}
			if err := w.validateNodeAffinity(n); err != nil {
				return nil, err
			}
			if in.Pool != nil {
				pool, err := expandPoolInputs(*in.Pool)
				if err != nil {
					return nil, err
				}
				n.Pool = pool
			}
			if !n.L4 {
				n.Pool = []string{}
			}
			groups, err := w.p.DB.Groups()
			if err != nil {
				return nil, err
			}
			seen := map[string]bool{}
			for _, ip := range n.Pool {
				seen[ip] = true
			}
			for _, g := range groups {
				if g.Layer == "L4" && g.NodeID == n.ID && g.PoolIP != "" && !seen[g.PoolIP] && !(n.L4 && g.PoolIP == n.Addr) {
					return nil, fmt.Errorf("%s is used by %s: move or delete that group first", g.PoolIP, g.Name)
				}
			}

			if err := w.p.DB.SaveNode(n); err != nil {
				return nil, err
			}
			w.p.Rebuild()
			return n, nil
		},
	})

	regSuper(mcp.Tool{
		Name: "toggle_node", Description: "Enable or disable a node by ID.",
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
			n, err := w.p.DB.Node(in.ID)
			if err != nil {
				return nil, errors.New("node not found")
			}
			if n.Local {
				return nil, errors.New("cannot disable the local panel node")
			}
			n.Enabled = in.Enabled
			if err := w.p.DB.SaveNode(n); err != nil {
				return nil, err
			}
			w.p.Rebuild()
			return map[string]bool{"ok": true}, nil
		},
	})

	regSuper(mcp.Tool{
		Name: "dns_action", Description: "Start, stop or restart the DNS server, or toggle panel_dns mode (true = run DNS on panel, false = Panel-Only Mode).",
		ReadOnly: false, Annotations: ds,
		InputSchema: schema(map[string]any{
			"action":    map[string]any{"type": "string", "enum": []string{"start", "stop", "restart"}},
			"panel_dns": map[string]any{"type": "boolean", "description": "Enable or disable DNS listeners on the panel server itself (false = Panel-Only Mode)"},
		}),
		Handler: func(ctx context.Context, raw json.RawMessage) (any, error) {
			var in struct {
				Action   string `json:"action"`
				PanelDNS *bool  `json:"panel_dns"`
			}
			if err := json.Unmarshal(raw, &in); err != nil {
				return nil, err
			}
			if in.Action == "" && in.PanelDNS == nil {
				return nil, errors.New("action (start, stop, restart) or panel_dns is required")
			}
			dcfg, revision, err := config.ReadDNSRevision(w.p.DB)
			if err != nil {
				return nil, err
			}
			oldPanelDNS := dcfg.PanelDNS
			if in.PanelDNS != nil {
				dcfg.PanelDNS = *in.PanelDNS
			}
			switch in.Action {
			case "start", "restart":
				dcfg.Stopped = false
			case "stop":
				dcfg.Stopped = true
			case "":
			default:
				return nil, errors.New("action must be start, stop or restart")
			}
			if _, err := w.p.DB.PutVersionedJSON(config.KeyDNS, dcfg, revision); err != nil {
				return nil, err
			}
			if in.PanelDNS != nil {
				if w.p.DNS != nil {
					if !dcfg.PanelDNS {
						w.p.DNS.Stop()
					} else if !dcfg.Stopped && in.Action == "" {
						if err := w.p.DNS.Start(dcfg); err != nil {
							return nil, err
						}
					}
				}
				if oldPanelDNS != dcfg.PanelDNS {
					for _, l := range dcfg.Listeners {
						if l.Proto == "doh" && l.Enabled {
							w.restart()
							break
						}
					}
				}
			}
			if in.Action != "" {
				switch in.Action {
				case "start":
					if w.p.DNS != nil && dcfg.PanelDNS {
						if err := w.p.DNS.Start(dcfg); err != nil {
							return nil, err
						}
					}
				case "stop":
					if w.p.DNS != nil {
						w.p.DNS.Stop()
					}
				case "restart":
					if w.p.DNS != nil {
						w.p.DNS.Stop()
						if dcfg.PanelDNS {
							if err := w.p.DNS.Start(dcfg); err != nil {
								return nil, err
							}
						}
					}
				}
			}
			w.p.Rebuild()
			var running bool
			var since time.Time
			if w.p.DNS != nil {
				running, since, _ = w.p.DNS.Running()
			}
			return map[string]any{"running": running, "since": since.Unix(), "stopped": dcfg.Stopped, "panel_dns": dcfg.PanelDNS}, nil
		},
	})

	regSuper(mcp.Tool{
		Name:        "save_dns_settings",
		Description: "Update DNS server settings (including global_bypass_domains, add_bypass_domains, remove_bypass_domains, upstreams, cache, ttl, auto_learn_ttl_h, panel_dns) and optionally flush DNS cache. Omitted fields remain unchanged.",
		ReadOnly:    false,
		Annotations: wr,
		InputSchema: schema(map[string]any{
			"bypass_guard_enabled":  map[string]any{"type": "boolean", "description": "Require policy review for new global bypass rules and high download traffic for recommendations."},
			"global_bypass_domains": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Replace the full global bypass domain list (cannot be combined with add/remove_bypass_domains)"},
			"add_bypass_domains":    map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Append domain rules to global_bypass_domains"},
			"remove_bypass_domains": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Remove domain rules from global_bypass_domains"},
			"upstreams":             map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Replace upstream DNS servers (e.g. https://1.1.1.1/dns-query, tls://8.8.8.8, 9.9.9.9)"},
			"cache":                 map[string]any{"type": "boolean", "description": "Enable or disable DNS cache"},
			"ttl":                   map[string]any{"type": "integer", "description": "TTL of proxied DNS answers in seconds (1-86400)"},
			"auto_learn_ttl_h":      map[string]any{"type": "integer", "description": "Auto-learned client IP TTL in hours (1-168)"},
			"panel_dns":             map[string]any{"type": "boolean", "description": "Run DNS listeners on the panel server itself (false = Panel-Only Mode)"},
			"flush_cache":           map[string]any{"type": "boolean", "description": "Flush DNS cache on the panel and edge DNS nodes after saving"},
		}),
		Handler: func(ctx context.Context, raw json.RawMessage) (any, error) {
			var in struct {
				BypassGuardEnabled  *bool     `json:"bypass_guard_enabled"`
				GlobalBypassDomains *[]string `json:"global_bypass_domains"`
				AddBypassDomains    []string  `json:"add_bypass_domains"`
				RemoveBypassDomains []string  `json:"remove_bypass_domains"`
				Upstreams           *[]string `json:"upstreams"`
				Cache               *bool     `json:"cache"`
				TTL                 *int      `json:"ttl"`
				AutoLearnTTLH       *int      `json:"auto_learn_ttl_h"`
				PanelDNS            *bool     `json:"panel_dns"`
				FlushCache          bool      `json:"flush_cache"`
			}
			if err := json.Unmarshal(raw, &in); err != nil {
				return nil, err
			}
			if in.GlobalBypassDomains != nil && (len(in.AddBypassDomains) > 0 || len(in.RemoveBypassDomains) > 0) {
				return nil, errors.New("cannot combine global_bypass_domains with add_bypass_domains or remove_bypass_domains")
			}
			if in.TTL != nil && (*in.TTL < 1 || *in.TTL > 86400) {
				return nil, errors.New("ttl must be between 1 and 86400")
			}
			if in.AutoLearnTTLH != nil && (*in.AutoLearnTTLH < 1 || *in.AutoLearnTTLH > 168) {
				return nil, errors.New("auto_learn_ttl_h must be between 1 and 168")
			}
			old, err := config.ReadDNS(w.p.DB)
			if err != nil {
				return nil, err
			}
			v := old
			if in.BypassGuardEnabled != nil {
				v.BypassGuardEnabled = *in.BypassGuardEnabled
			}
			v.Listeners = append([]config.Listener(nil), old.Listeners...)
			v.Upstreams = append([]string(nil), old.Upstreams...)
			v.GlobalBypassDomains = append([]string(nil), old.GlobalBypassDomains...)

			if in.GlobalBypassDomains != nil {
				v.GlobalBypassDomains = append([]string(nil), (*in.GlobalBypassDomains)...)
			} else {
				if len(in.RemoveBypassDomains) > 0 {
					rm := make(map[string]bool, len(in.RemoveBypassDomains))
					for _, d := range in.RemoveBypassDomains {
						if nd := normalizeBypassRule(d); nd != "" {
							rm[nd] = true
						}
					}
					kept := make([]string, 0, len(v.GlobalBypassDomains))
					for _, d := range v.GlobalBypassDomains {
						if !rm[normalizeBypassRule(d)] {
							kept = append(kept, d)
						}
					}
					v.GlobalBypassDomains = kept
				}
				if len(in.AddBypassDomains) > 0 {
					v.GlobalBypassDomains = append(v.GlobalBypassDomains, in.AddBypassDomains...)
				}
			}
			if in.Upstreams != nil {
				v.Upstreams = append([]string(nil), (*in.Upstreams)...)
			}
			if in.Cache != nil {
				v.Cache = *in.Cache
			}
			if in.TTL != nil {
				v.TTL = *in.TTL
			}
			if in.AutoLearnTTLH != nil {
				v.AutoLearnTTLH = *in.AutoLearnTTLH
			}
			if in.PanelDNS != nil {
				v.PanelDNS = *in.PanelDNS
			}

			saved, warn, err := w.applyDNSSettings(old, v, false)
			if err != nil {
				return nil, err
			}
			if in.FlushCache {
				w.p.FlushDNSCache(ctx)
			}
			out := map[string]any{
				"dns":           saved,
				"cache_flushed": in.FlushCache,
			}
			if warn != "" {
				out["warning"] = warn
			}
			return out, nil
		},
	})
}
