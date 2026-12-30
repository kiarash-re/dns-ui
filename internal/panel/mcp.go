package panel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/logs"
	"github.com/Sir-MmD/dns-ui/internal/match"
	"github.com/Sir-MmD/dns-ui/internal/mcp"
	"github.com/Sir-MmD/dns-ui/internal/store"
	"github.com/Sir-MmD/dns-ui/internal/version"
)

// mcpEndpoint handles POST /api/v1/mcp using Bearer API tokens only (cookies are refused).
func (w *webServer) mcpEndpoint(rw http.ResponseWriter, r *http.Request) {
	apiCfg := config.LoadAPI(w.p.DB)
	if !apiCfg.Enabled || !apiCfg.MCPEnabled {
		writeErr(rw, http.StatusForbidden, "the MCP server is turned off in Settings > API")
		return
	}
	auth := r.Header.Get("Authorization")
	if !strings.HasPrefix(auth, "Bearer ") {
		writeErr(rw, http.StatusUnauthorized, "MCP requires Authorization: Bearer <API token>")
		return
	}
	ip := clientIP(r)
	key := "mcp:" + tryKey(ip)
	attempt, allowed := w.try(key)
	if !allowed {
		writeErr(rw, http.StatusTooManyRequests, "too many failed MCP auth attempts, try again later")
		return
	}
	tok := strings.TrimSpace(strings.TrimPrefix(auth, "Bearer "))
	var admin *store.Admin
	var tokErr error
	if tok != "" {
		admin, tokErr = w.p.DB.ResolveToken(tok)
	}
	if tok == "" || tokErr != nil || admin == nil {
		blocked := w.tryFailed(key, attempt)
		res := "failed"
		if blocked {
			res = "blocked"
		}
		w.audit(r, "login", "MCP auth failed", "invalid token", res)
		writeErr(rw, http.StatusUnauthorized, "invalid token")
		return
	}
	w.tryOK(key)

	srv := w.newMCPServer(r, admin)
	srv.ServeHTTP(rw, r, apiCfg.MCPReadOnly)
}

func (w *webServer) newMCPServer(r *http.Request, admin *store.Admin) *mcp.Server {
	audit := func(tool string, readOnly bool, err error) {
		if readOnly && err == nil {
			return // avoid flooding audit log with routine reads
		}
		res := "ok"
		if err != nil {
			res = "error"
		}
		w.audit(r, "change", "MCP tool "+tool, fmt.Sprintf("read_only=%v", readOnly), res)
	}
	s := mcp.NewServer("dns-ui", version.Version, audit)
	w.registerMCPTools(s, admin)
	w.registerMCPResources(s, admin)
	w.registerMCPPrompts(s)
	return s
}

func schema(props map[string]any, required ...string) map[string]any {
	m := map[string]any{"type": "object", "properties": props}
	if len(required) > 0 {
		m["required"] = required
	}
	return m
}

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

func (w *webServer) mcpClientsForAdmin(ctx context.Context, admin *store.Admin) ([]*store.Client, error) {
	if isSuperadmin(admin) {
		return w.p.DB.Clients()
	}
	cs, _, err := w.p.DB.SearchClients(ctx, store.ClientSearch{OwnerID: &admin.ID})
	return cs, err
}

func (w *webServer) registerMCPTools(s *mcp.Server, admin *store.Admin) {
	ro := mcp.ToolAnnotations{ReadOnlyHint: true, IdempotentHint: true}
	wr := mcp.ToolAnnotations{ReadOnlyHint: false, DestructiveHint: false}
	ds := mcp.ToolAnnotations{ReadOnlyHint: false, DestructiveHint: true}
	super := isSuperadmin(admin)
	regSuper := func(t mcp.Tool) {
		if super {
			s.RegisterTool(t)
		}
	}

	w.registerAutomationMCP(s, admin)
	w.registerGREMCP(s, admin)
	w.registerWatTunnelMCP(s, admin)
	w.registerNodeDNSMCP(s, admin)

	// ---- Read-only tools ----

	s.RegisterTool(mcp.Tool{
		Name: "get_status", Description: "Get DNS-UI version, whitelist mode, DNS server state and node health counts.",
		ReadOnly: true, Annotations: ro,
		Handler: func(ctx context.Context, _ json.RawMessage) (any, error) { return w.mcpStatus(), nil },
	})

	regSuper(mcp.Tool{
		Name: "get_node_diagnostics", Description: "Read management health and sanitized production traces for one or all remote nodes.", ReadOnly: true, Annotations: ro,
		InputSchema: schema(map[string]any{"node_id": map[string]any{"type": "integer", "minimum": 0}}),
		Handler: func(ctx context.Context, raw json.RawMessage) (any, error) {
			var in struct {
				ID int64 `json:"node_id"`
			}
			if len(raw) > 0 {
				if err := json.Unmarshal(raw, &in); err != nil {
					return nil, err
				}
			}
			if in.ID < 0 {
				return nil, errors.New("invalid node ID")
			}
			nodes, err := w.p.DB.Nodes()
			if err != nil {
				return nil, err
			}
			out := []map[string]any{}
			for _, n := range nodes {
				if !n.Local && (in.ID == 0 || in.ID == n.ID) {
					out = append(out, w.diagnosticHistory(n))
				}
			}
			return out, nil
		},
	})
	regSuper(mcp.Tool{
		Name: "run_node_diagnostics", Description: "Run bounded non-destructive tests against a saved, joined remote node.", ReadOnly: true, Annotations: ro,
		InputSchema: schema(map[string]any{
			"node_id":  map[string]any{"type": "integer", "minimum": 1},
			"mode":     map[string]any{"type": "string", "enum": []string{"direct", "current"}},
			"test":     map[string]any{"type": "string", "enum": []string{"single", "repeated", "persistent", "protocol_compare", "payload", "config_dryrun"}},
			"protocol": map[string]any{"type": "string", "enum": []string{"auto", "h2", "http1"}},
		}, "node_id", "mode"),
		Handler: func(ctx context.Context, raw json.RawMessage) (any, error) {
			var in struct {
				ID int64 `json:"node_id"`
				diagnosticInput
			}
			if err := json.Unmarshal(raw, &in); err != nil {
				return nil, err
			}
			if err := in.validate(false); err != nil {
				return nil, err
			}
			if in.ID <= 0 {
				return nil, errors.New("invalid node ID")
			}
			n, err := w.p.DB.Node(in.ID)
			if err != nil {
				return nil, errors.New("no such node")
			}
			return w.runDiagnostics(ctx, n, in.diagnosticInput)
		},
	})

	regSuper(mcp.Tool{
		Name: "get_edge_quality", Description: "Get per-resolver edge quality, p95 TLS reply latency, jitter, error rate, degraded windows, failover decisions and cooldown. Reads the last completed probe batch without launching probes.",
		ReadOnly: true, Annotations: ro,
		Handler: func(ctx context.Context, _ json.RawMessage) (any, error) { return w.p.edgeQualityView() },
	})

	regSuper(mcp.Tool{
		Name: "list_nodes", Description: "List all forwarding servers (including the local panel server) with live status, roles (L7/L4/DNS/Xray), pool IPs, 24h traffic and observed management availability over 24h/7d/30d. Check samples vs expected for coverage. Zero samples means unknown.",
		ReadOnly: true, Annotations: ro,
		Handler: func(ctx context.Context, _ json.RawMessage) (any, error) { return w.mcpNodes() },
	})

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

	s.RegisterTool(mcp.Tool{
		Name: "list_clients", Description: "List whitelisted clients, their IP ranges, allowed groups, limits, usage and expiry.",
		ReadOnly: true, Annotations: ro,
		Handler: func(ctx context.Context, _ json.RawMessage) (any, error) { return w.mcpClientsForAdmin(ctx, admin) },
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
		Name: "search_dns_logs", Description: "Search recent DNS query logs by free text, client IP, mode (L7/L4/DIRECT), group or time window.",
		ReadOnly: true, Annotations: ro,
		InputSchema: schema(map[string]any{
			"text":   map[string]any{"type": "string", "description": "Free-text search in domain name or client"},
			"client": map[string]any{"type": "string", "description": "Filter by exact client IP"},
			"mode":   map[string]any{"type": "string", "description": "Filter by mode: L7, L4, or DIRECT"},
			"limit":  map[string]any{"type": "integer", "description": "Max rows (default 50, max 200)"},
		}),
		Handler: func(ctx context.Context, raw json.RawMessage) (any, error) {
			var in struct {
				Text   string `json:"text"`
				Client string `json:"client"`
				Mode   string `json:"mode"`
				Limit  int    `json:"limit"`
			}
			_ = json.Unmarshal(raw, &in)
			if in.Limit <= 0 || in.Limit > 200 {
				in.Limit = 50
			}
			flt := logs.Filter{Text: in.Text}
			if in.Client != "" {
				flt.F = append(flt.F, logs.Cond{K: "client", Vals: []string{in.Client}})
			}
			if in.Mode != "" {
				flt.F = append(flt.F, logs.Cond{K: "mode", Vals: []string{strings.ToUpper(in.Mode)}})
			}
			rows, next, err := w.p.Logs.ListDNS(flt, 0, 0, in.Limit)
			if err != nil {
				return nil, err
			}
			out := make([]queryOut, 0, len(rows))
			for _, q := range rows {
				out = append(out, qOut(q))
			}
			return map[string]any{"rows": out, "next": next}, nil
		},
	})

	regSuper(mcp.Tool{
		Name: "get_live_dns_logs", Description: "Get the newest in-memory DNS queries (oldest first), useful for discovering domains a game or app just queried.",
		ReadOnly: true, Annotations: ro,
		InputSchema: schema(map[string]any{
			"limit": map[string]any{"type": "integer", "description": "Number of recent queries (default 100, max 500)"},
		}),
		Handler: func(ctx context.Context, raw json.RawMessage) (any, error) {
			var in struct {
				Limit int `json:"limit"`
			}
			_ = json.Unmarshal(raw, &in)
			if in.Limit <= 0 || in.Limit > 500 {
				in.Limit = 100
			}
			qs := w.p.Logs.LastQueries(in.Limit)
			out := make([]queryOut, 0, len(qs))
			for i := len(qs) - 1; i >= 0; i-- {
				out = append(out, qOut(qs[i]))
			}
			return map[string]any{"rows": out}, nil
		},
	})

	regSuper(mcp.Tool{
		Name: "search_conn_logs", Description: "Search Layer 7 / Layer 4 connection logs by destination, client IP or result.",
		ReadOnly: true, Annotations: ro,
		InputSchema: schema(map[string]any{
			"text":   map[string]any{"type": "string", "description": "Free-text search in destination or client"},
			"client": map[string]any{"type": "string", "description": "Filter by exact client IP"},
			"limit":  map[string]any{"type": "integer", "description": "Max rows (default 50, max 200)"},
		}),
		Handler: func(ctx context.Context, raw json.RawMessage) (any, error) {
			var in struct {
				Text   string `json:"text"`
				Client string `json:"client"`
				Limit  int    `json:"limit"`
			}
			_ = json.Unmarshal(raw, &in)
			if in.Limit <= 0 || in.Limit > 200 {
				in.Limit = 50
			}
			flt := logs.Filter{Text: in.Text}
			if in.Client != "" {
				flt.F = append(flt.F, logs.Cond{K: "client", Vals: []string{in.Client}})
			}
			rows, next, err := w.p.Logs.ListConns(flt, 0, 0, in.Limit)
			if err != nil {
				return nil, err
			}
			if rows == nil {
				rows = []logs.Conn{}
			}
			return map[string]any{"rows": rows, "next": next}, nil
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

	s.RegisterTool(mcp.Tool{
		Name:        "diagnose_client_domains",
		Description: "Correlate a client's recent DNS queries and L7/L4 connections to diagnose routing misses, direct fallbacks, and heavy download CDNs. Resellers may only inspect clients they own.",
		ReadOnly:    true, Annotations: ro,
		InputSchema: schema(map[string]any{
			"client":  map[string]any{"type": "string", "description": "Client IP address to diagnose"},
			"minutes": map[string]any{"type": "integer", "description": "Lookback window in minutes (default 10)"},
		}, "client"),
		Handler: func(ctx context.Context, raw json.RawMessage) (any, error) {
			var in struct {
				Client  string `json:"client"`
				Minutes int    `json:"minutes"`
			}
			if err := json.Unmarshal(raw, &in); err != nil {
				return nil, err
			}
			if in.Minutes <= 0 {
				in.Minutes = 10
			}
			return w.p.DiagnoseClientDomains(ctx, admin, strings.TrimSpace(in.Client), in.Minutes, 0)
		},
	})

	regSuper(mcp.Tool{
		Name: "list_monitor_evidence", Description: "Read the last scoped L7 monitoring sample, including coverage and freshness. No live probes.",
		ReadOnly: true, Annotations: ro, InputSchema: schema(map[string]any{}),
		Handler: func(ctx context.Context, _ json.RawMessage) (any, error) { return w.p.MonitorReport(ctx) },
	})

	regSuper(mcp.Tool{
		Name: "get_domain_detail", Description: "Read exact-domain observations over seven days and current routing; never starts probes.", ReadOnly: true, Annotations: ro,
		InputSchema: schema(map[string]any{
			"domain": map[string]any{"type": "string"}, "kind": map[string]any{"type": "string", "enum": []string{"", "all", "dns", "connection", "probe", "decision"}},
			"group_id": map[string]any{"type": "integer", "minimum": 0}, "node_id": map[string]any{"type": "integer", "minimum": 0},
			"limit": map[string]any{"type": "integer", "minimum": 0, "maximum": 100}, "offset": map[string]any{"type": "integer", "minimum": 0},
		}, "domain"),
		Handler: func(ctx context.Context, raw json.RawMessage) (any, error) {
			var q DomainDetailQuery
			if err := json.Unmarshal(raw, &q); err != nil {
				return nil, err
			}
			return w.p.DomainDetail(ctx, q)
		},
	})

	regSuper(mcp.Tool{
		Name: "get_analytics_summary", Description: "Read analytics KPIs, cost, QoE, services and abuse counts.", ReadOnly: true, Annotations: ro,
		InputSchema: schema(map[string]any{"range": map[string]any{"type": "string"}, "node_id": map[string]any{"type": "integer", "minimum": 0}}),
		Handler: func(ctx context.Context, raw json.RawMessage) (any, error) {
			var in struct {
				Range  string `json:"range"`
				NodeID int64  `json:"node_id"`
			}
			if len(raw) > 0 {
				if err := json.Unmarshal(raw, &in); err != nil {
					return nil, err
				}
			}
			if in.NodeID < 0 {
				return nil, errors.New("invalid node ID")
			}
			if in.Range == "" {
				in.Range = "24h"
			}
			q := url.Values{"range": {in.Range}, "node_id": {strconv.FormatInt(in.NodeID, 10)}}
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, "/analytics?"+q.Encode(), nil)
			if err != nil {
				return nil, err
			}
			capture := &analyticsCapture{header: make(http.Header)}
			w.analytics(capture, req)
			if capture.status >= 400 {
				return nil, fmt.Errorf("analytics request failed (%d)", capture.status)
			}
			var out struct {
				Comparison store.AnalyticsComparison   `json:"comparison"`
				CostROI    analyticsCostROI            `json:"cost_roi"`
				EdgeQoE    []store.AnalyticsEdgeQoE    `json:"edge_qoe"`
				DNSNodeQoE []store.AnalyticsDNSNodeQoE `json:"dns_node_qoe"`
				Services   []store.AnalyticsServiceQoE `json:"services"`
				Abuse      store.AnalyticsAbuseReport  `json:"abuse"`
			}
			if err := json.Unmarshal(capture.body.Bytes(), &out); err != nil {
				return nil, err
			}
			if len(out.Services) > 10 {
				out.Services = out.Services[:10]
			}
			return map[string]any{"comparison": out.Comparison, "cost_roi": out.CostROI, "edge_qoe": out.EdgeQoE, "dns_node_qoe": out.DNSNodeQoE, "services": out.Services, "abuse": map[string]int{"ip_hopping": len(out.Abuse.IPHopping), "spikes": len(out.Abuse.Spikes)}}, nil
		},
	})

	regSuper(mcp.Tool{
		Name:        "list_domain_traffic",
		Description: "List per-domain traffic analytics (bytes, connections, group, Xray usage, bypass and probe status) filtered by time range, node, group, layer, or search query.",
		ReadOnly:    true, Annotations: ro,
		InputSchema: schema(map[string]any{
			"range":    map[string]any{"type": "string", "description": "Time range: 1h, 2h, 4h, 6h, 12h, 24h (default), 2d, 3d, 5d, 1w, 2w, 1m, or all"},
			"node_id":  map[string]any{"type": "integer", "description": "Optional node ID filter"},
			"group_id": map[string]any{"type": "integer", "description": "Optional DNS group ID filter"},
			"layer":    map[string]any{"type": "string", "description": "Optional layer filter: l7, l4, xray, or direct"},
			"q":        map[string]any{"type": "string", "description": "Optional domain substring filter"},
			"limit":    map[string]any{"type": "integer", "description": "Max rows (default 50, max 500)"},
			"offset":   map[string]any{"type": "integer", "description": "Pagination offset"},
		}),
		Handler: func(ctx context.Context, raw json.RawMessage) (any, error) {
			var in struct {
				Range   string `json:"range"`
				NodeID  int64  `json:"node_id"`
				GroupID int64  `json:"group_id"`
				Layer   string `json:"layer"`
				Q       string `json:"q"`
				Limit   int    `json:"limit"`
				Offset  int    `json:"offset"`
			}
			if len(raw) > 0 {
				if err := json.Unmarshal(raw, &in); err != nil {
					return nil, err
				}
			}
			now := time.Now().UTC()
			rng := strings.TrimSpace(in.Range)
			if rng == "" {
				rng = "24h"
			}
			f := store.DomainTrafficFilter{
				To:      now,
				NodeID:  in.NodeID,
				GroupID: in.GroupID,
				Layer:   strings.TrimSpace(in.Layer),
				Search:  strings.TrimSpace(in.Q),
				Limit:   in.Limit,
				Offset:  in.Offset,
			}
			if rng == "all" {
				start, err := w.p.DB.AnalyticsStart(ctx, in.NodeID)
				if err != nil {
					return nil, err
				}
				if start.IsZero() || !start.Before(now) {
					start = now.Add(-24 * time.Hour)
				}
				f.From = start
			} else {
				d, ok := analyticsRanges[rng]
				if !ok {
					return nil, fmt.Errorf("invalid range %q", rng)
				}
				f.From = now.Add(-d)
			}
			page, err := w.p.domainTraffic(ctx, f)
			if err != nil {
				return nil, err
			}
			cfg := config.LoadDNS(w.p.DB)
			if len(page.Items) > 0 && len(cfg.GlobalBypassDomains) > 0 {
				bypass := match.Build([]match.Group{{ID: 1, Domains: cfg.GlobalBypassDomains}}, w.p.geoSite())
				for i := range page.Items {
					page.Items[i].Bypassed = bypass.Match(page.Items[i].Dest) != 0
				}
			}
			return page, nil
		},
	})

	regSuper(mcp.Tool{
		Name:        "list_discovered_domains",
		Description: "List domains evaluated by dual-vantage discovery, filtered by classification status, review state, source, or search substring.",
		ReadOnly:    true, Annotations: ro,
		InputSchema: schema(map[string]any{
			"status": map[string]any{"type": "string", "description": "Classification status: open, degraded_direct, filtered, sanctioned, non_http, or inconclusive"},
			"state":  map[string]any{"type": "string", "description": "Review state: pending, approved, or ignored"},
			"source": map[string]any{"type": "string", "description": "Discovery source: direct_dns, l7_no_conn, analytics, or manual"},
			"q":      map[string]any{"type": "string", "description": "Domain substring filter"},
			"limit":  map[string]any{"type": "integer", "description": "Max rows (default 50, max 500)"},
			"offset": map[string]any{"type": "integer", "description": "Pagination offset"},
		}),
		Handler: func(ctx context.Context, raw json.RawMessage) (any, error) {
			var in struct {
				Status string `json:"status"`
				State  string `json:"state"`
				Source string `json:"source"`
				Q      string `json:"q"`
				Limit  int    `json:"limit"`
				Offset int    `json:"offset"`
			}
			if len(raw) > 0 {
				if err := json.Unmarshal(raw, &in); err != nil {
					return nil, err
				}
			}
			items, total, err := w.p.DB.ListDomainProbes(ctx, store.DomainProbeFilter{
				Status: strings.TrimSpace(in.Status),
				State:  strings.TrimSpace(in.State),
				Source: strings.TrimSpace(in.Source),
				Search: strings.TrimSpace(in.Q),
				Limit:  in.Limit,
				Offset: in.Offset,
			})
			if err != nil {
				return nil, err
			}
			if items == nil {
				items = []store.DomainProbe{}
			}
			return map[string]any{
				"items":    items,
				"total":    total,
				"settings": w.p.assessDiscoveryList(items),
			}, nil
		},
	})

	regSuper(mcp.Tool{
		Name:        "probe_domain",
		Description: "Compare reachability from Iran and abroad, or probe a single node with node_id. TCP-only probes default to the panel. Never infer DIRECT safety from HTTP success alone. Saving a dual-vantage result requires write access.",
		ReadOnly:    true, Annotations: wr,
		Writes: func(raw json.RawMessage) bool {
			var in struct {
				Save bool `json:"save"`
			}
			return json.Unmarshal(raw, &in) == nil && in.Save
		},
		InputSchema: schema(map[string]any{
			"domain":     map[string]any{"type": "string", "description": "Domain name to probe"},
			"node_id":    map[string]any{"type": "integer", "minimum": 0, "description": "Single probe origin, 0 for the local panel"},
			"timeout_ms": map[string]any{"type": "integer", "minimum": 100, "maximum": 30000, "default": 5000},
			"tcp_only":   map[string]any{"type": "boolean", "description": "Skip TLS and HTTP checks"},
			"save":       map[string]any{"type": "boolean", "description": "Save a full dual-vantage probe without node_id or tcp_only"},
		}, "domain"),
		Handler: func(ctx context.Context, raw json.RawMessage) (any, error) {
			var in struct {
				Domain    string `json:"domain"`
				Save      bool   `json:"save"`
				NodeID    *int64 `json:"node_id"`
				TimeoutMS int    `json:"timeout_ms"`
				TCPOnly   bool   `json:"tcp_only"`
			}
			if err := json.Unmarshal(raw, &in); err != nil {
				return nil, err
			}
			if !in.Save {
				return callMCPJSONHandler(ctx, http.MethodPost, "/diagnostics/probe", 0, raw, w.diagnosticsProbe)
			}
			// Discovery stores paired observations only. Never substitute a
			// dual-vantage probe when the caller requested a specific origin.
			if in.NodeID != nil || in.TCPOnly {
				return nil, errors.New("save requires a full dual-vantage probe")
			}
			if in.TimeoutMS != 0 {
				if in.TimeoutMS < 100 || in.TimeoutMS > 30000 {
					return nil, errors.New("timeout_ms must be between 100 and 30000")
				}
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, time.Duration(in.TimeoutMS)*time.Millisecond)
				defer cancel()
			}
			return w.p.ProbeDomainDualVantage(ctx, in.Domain, true)
		},
	})

	// ---- Write tools (disabled when MCPReadOnly is true) ----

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

	s.RegisterTool(mcp.Tool{
		Name: "save_client", Description: "Create (id=0) or update (id>0) a whitelisted client.",
		ReadOnly: false, Annotations: wr,
		InputSchema: schema(map[string]any{
			"id":           map[string]any{"type": "integer"},
			"name":         map[string]any{"type": "string"},
			"enabled":      map[string]any{"type": "boolean"},
			"status":       map[string]any{"type": "string", "enum": []string{"active", "on_hold", "disabled"}},
			"on_hold_days": map[string]any{"type": "integer"},
			"template_id":  map[string]any{"type": "integer"},
			"next_plan":    map[string]any{"type": "object"},
			"ips":          map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			"all_groups":   map[string]any{"type": "boolean"},
			"groups":       map[string]any{"type": "array", "items": map[string]any{"type": "integer"}},
			"limit_gb":     map[string]any{"type": "number"},
			"speed_mbps":   map[string]any{"type": "number"},
			"reset":        map[string]any{"type": "string", "enum": []string{"never", "month", "week", "day"}},
			"expires":      map[string]any{"type": "string", "description": "YYYY-MM-DD or empty"},
			"max_devices":  map[string]any{"type": "integer", "description": "Max auto-learned DoH/DoT device IPs (1-100, default 3)"},
		}, "name"),
		Handler: func(ctx context.Context, raw json.RawMessage) (any, error) {
			var in struct {
				ID         int64           `json:"id"`
				Name       string          `json:"name"`
				Enabled    *bool           `json:"enabled"`
				Status     string          `json:"status"`
				OnHoldDays *int            `json:"on_hold_days"`
				TemplateID int64           `json:"template_id"`
				NextPlan   *store.NextPlan `json:"next_plan"`
				IPs        []string        `json:"ips"`
				AllGroups  *bool           `json:"all_groups"`
				Groups     []int64         `json:"groups"`
				LimitGB    *float64        `json:"limit_gb"`
				SpeedMbps  *float64        `json:"speed_mbps"`
				Reset      string          `json:"reset"`
				Expires    *string         `json:"expires"`
				MaxDevices *int            `json:"max_devices"`
			}
			if err := json.Unmarshal(raw, &in); err != nil {
				return nil, err
			}
			var c *store.Client
			if !super {
				defer w.p.lockOwner(admin.ID)()
			}
			var existing *store.Client
			if in.ID > 0 {
				var err error
				c, err = w.p.DB.Client(in.ID)
				if err != nil {
					return nil, errors.New("client not found")
				}
				if !canAccessClient(admin, c) {
					return nil, errors.New("forbidden")
				}
				cp := *c
				existing = &cp
			} else {
				c = &store.Client{
					Enabled:   true,
					Status:    "active",
					AllGroups: super,
					Reset:     "month",
				}
			}
			if in.TemplateID > 0 {
				tpl, err := w.p.DB.Template(in.TemplateID)
				if err != nil {
					return nil, errors.New("template not found")
				}
				if !templateAllowedForAdmin(admin, tpl) {
					return nil, errors.New("template is not allowed for this reseller")
				}
				applyTemplateToClient(c, tpl, time.Now())
			}

			if in.ID > 0 && in.IPs == nil {
				in.IPs = append([]string(nil), c.IPs...)
			}
			c.Name = strings.TrimSpace(in.Name)
			allowEmptyIPs := config.LoadGeneral(w.p.DB).ClientPortal
			if !allowEmptyIPs {
				for _, l := range config.LoadDNS(w.p.DB).Listeners {
					if l.Enabled && (l.Proto == "doh" || l.Proto == "dot") {
						allowEmptyIPs = true
						break
					}
				}
			}
			if c.Name == "" || (len(in.IPs) == 0 && !allowEmptyIPs) {
				return nil, errors.New("name and at least one IP or CIDR are required")
			}
			var clean []string
			seen := map[string]bool{}
			for _, ip := range in.IPs {
				norm, ok := validIPOrPrefix(ip)
				if !ok {
					return nil, fmt.Errorf("invalid IP or CIDR: %s", ip)
				}
				if !seen[norm] {
					seen[norm] = true
					clean = append(clean, norm)
				}
			}
			c.IPs = clean
			if in.Enabled != nil {
				c.Enabled = *in.Enabled
			}
			if in.Status != "" {
				c.Status = in.Status
			}
			if in.OnHoldDays != nil {
				c.OnHoldDays = *in.OnHoldDays
			}
			if in.NextPlan != nil {
				np, err := normalizeNextPlan(w.p.DB, ctx, admin, in.NextPlan, existing)
				if err != nil {
					return nil, fmt.Errorf("next_plan: %w", err)
				}
				c.NextPlan = np
			}
			if in.AllGroups != nil {
				c.AllGroups = *in.AllGroups
			} else if len(in.Groups) > 0 {
				c.AllGroups = false
			}
			if in.Groups != nil {
				c.Groups = in.Groups
			}
			if c.Groups == nil {
				c.Groups = []int64{}
			}
			if in.LimitGB != nil {
				if !finiteNonNeg(*in.LimitGB) {
					return nil, errors.New("limits cannot be negative")
				}
				c.LimitGB = *in.LimitGB
			}
			if in.SpeedMbps != nil {
				if !finiteNonNeg(*in.SpeedMbps) {
					return nil, errors.New("limits cannot be negative")
				}
				c.SpeedMbps = *in.SpeedMbps
			}
			if in.Reset != "" {
				switch in.Reset {
				case "never", "month", "week", "day":
					c.Reset = in.Reset
				default:
					return nil, errors.New("reset must be never, month, week, or day")
				}
			}
			if in.Expires != nil {
				exp := strings.TrimSpace(*in.Expires)
				if exp != "" {
					if _, err := time.Parse("2006-01-02", exp); err != nil {
						return nil, errors.New("expires must be YYYY-MM-DD or empty")
					}
				}
				c.Expires = exp
			}
			if in.MaxDevices != nil {
				if *in.MaxDevices < 0 || *in.MaxDevices > 100 {
					return nil, errors.New("max_devices must be between 1 and 100")
				}
				if *in.MaxDevices == 0 {
					c.MaxDevices = 3
				} else {
					c.MaxDevices = *in.MaxDevices
				}
			}
			if !super {
				ownerID := admin.ID
				c.OwnerID = &ownerID
				if err := validateResellerClient(ctx, w.p.DB, admin, c.AllGroups, c.Groups, c.LimitGB, c.NextPlan, existing, 0, 0); err != nil {
					return nil, err
				}
			}
			if err := w.p.DB.SaveClient(c); err != nil {
				return nil, err
			}
			w.p.syncClients(c.ID)
			return c, nil
		},
	})

	s.RegisterTool(mcp.Tool{
		Name: "apply_template", Description: "Apply a commercial plan template to an existing client by ID.",
		ReadOnly: false, Annotations: wr,
		InputSchema: schema(map[string]any{
			"client_id":   map[string]any{"type": "integer"},
			"template_id": map[string]any{"type": "integer"},
		}, "client_id", "template_id"),
		Handler: func(ctx context.Context, raw json.RawMessage) (any, error) {
			var in struct {
				ClientID   int64 `json:"client_id"`
				TemplateID int64 `json:"template_id"`
			}
			if err := json.Unmarshal(raw, &in); err != nil {
				return nil, err
			}
			if !super {
				defer w.p.lockOwner(admin.ID)()
			}
			c, err := w.p.DB.Client(in.ClientID)
			if err != nil {
				return nil, errors.New("client not found")
			}
			if !canAccessClient(admin, c) {
				return nil, errors.New("forbidden")
			}
			tpl, err := w.p.DB.Template(in.TemplateID)
			if err != nil {
				return nil, errors.New("template not found")
			}
			if !templateAllowedForAdmin(admin, tpl) {
				return nil, errors.New("template is not allowed for this reseller")
			}
			existing := *c
			applyTemplateToClient(c, tpl, time.Now())
			if !super {
				if err := validateResellerClient(ctx, w.p.DB, admin, c.AllGroups, c.Groups, c.LimitGB, c.NextPlan, &existing, 0, 0); err != nil {
					return nil, err
				}
			}
			if err := w.p.DB.SaveClient(c); err != nil {
				return nil, err
			}
			w.p.syncClients(c.ID)
			return c, nil
		},
	})

	s.RegisterTool(mcp.Tool{
		Name: "delete_client", Description: "Delete a whitelisted client by ID.",
		ReadOnly: false, Annotations: ds,
		InputSchema: schema(map[string]any{"id": map[string]any{"type": "integer"}}, "id"),
		Handler: func(ctx context.Context, raw json.RawMessage) (any, error) {
			var in struct {
				ID int64 `json:"id"`
			}
			if err := json.Unmarshal(raw, &in); err != nil {
				return nil, err
			}
			c, err := w.p.DB.Client(in.ID)
			if err != nil {
				return nil, errors.New("client not found")
			}
			if !canAccessClient(admin, c) {
				return nil, errors.New("forbidden")
			}
			if err := w.p.DB.DeleteClient(in.ID); err != nil {
				return nil, err
			}
			w.p.syncClients(in.ID)
			return map[string]bool{"ok": true}, nil
		},
	})

	s.RegisterTool(mcp.Tool{
		Name: "reset_client_usage", Description: "Zero a client's data usage counter and start a new billing period.",
		ReadOnly: false, Annotations: wr,
		InputSchema: schema(map[string]any{"id": map[string]any{"type": "integer"}}, "id"),
		Handler: func(ctx context.Context, raw json.RawMessage) (any, error) {
			var in struct {
				ID int64 `json:"id"`
			}
			if err := json.Unmarshal(raw, &in); err != nil {
				return nil, err
			}
			c, err := w.p.DB.Client(in.ID)
			if err != nil {
				return nil, errors.New("client not found")
			}
			if !canAccessClient(admin, c) {
				return nil, errors.New("forbidden")
			}
			if err := w.p.DB.ResetClientUsage(in.ID); err != nil {
				return nil, err
			}
			w.p.syncClients(in.ID)
			return w.p.DB.Client(in.ID)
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

	for _, preview := range []bool{true, false} {
		props := map[string]any{
			"domain":          map[string]any{"type": "string", "description": "Required with action for a new decision"},
			"action":          map[string]any{"type": "string", "enum": []string{"add_to_group", "exclude_from_group", "move_to_l4", "global_bypass", "ignore", "restore"}},
			"group_id":        map[string]any{"type": "integer", "description": "Group to add to, exclude from, or move from"},
			"target_group_id": map[string]any{"type": "integer", "description": "Destination L4 group for move_to_l4"},
			"pattern":         map[string]any{"type": "string", "description": "Defaults to the exact domain"},
			"rollback_of":     map[string]any{"type": "string", "description": "Original operation ID for rollback or its preview"},
		}
		tool := mcp.Tool{
			Name:        "preview_domain_policy",
			Description: "Preview a domain and action or supply rollback_of to preview a reversal. Returns effective routes, scope, confirmation requirements and revision without applying changes.",
			ReadOnly:    true, Annotations: ro,
			Handler: func(ctx context.Context, raw json.RawMessage) (any, error) {
				var req DiscoveryReviewRequest
				if err := json.Unmarshal(raw, &req); err != nil {
					return nil, err
				}
				if preview {
					// The schema is descriptive. Never trust a caller-supplied mode here.
					req.Mode = "preview"
				}
				actor := "mcp"
				if admin != nil && admin.Username != "" {
					actor = admin.Username
				}
				return w.p.ReviewDiscoveredDomain(ctx, actor, req)
			},
		}
		if !preview {
			tool.Name = "review_discovered_domain"
			tool.Description = "Review domain and action (default apply), retry by operation_id, or reverse rollback_of. Inspect persisted, applied, partial and nodes before reporting success."
			tool.ReadOnly, tool.Annotations = false, wr
			props["mode"] = map[string]any{"type": "string", "enum": []string{"preview", "validate", "apply", "retry", "rollback"}, "default": "apply"}
			props["operation_id"] = map[string]any{"type": "string", "description": "Unique ID per decision. Reuse it for duplicate submission or retry"}
			props["expected_revision"] = map[string]any{"type": "string", "description": "Revision from preview for guarded apply or rollback"}
			props["confirm_bypass_risk"] = map[string]any{"type": "boolean", "description": "Set only with explicit approval of the previewed bypass risks."}
			props["confirm_global"] = map[string]any{"type": "boolean", "description": "Set only after explicit approval of global scope"}
			props["confirm_wildcard"] = map[string]any{"type": "boolean", "description": "Set only after explicit approval of expanded scope"}
		}
		tool.InputSchema = schema(props)
		regSuper(tool)
	}
}

func (w *webServer) registerMCPResources(s *mcp.Server, admin *store.Admin) {
	s.RegisterResource(mcp.Resource{
		URI: "dns-ui://status", Name: "Panel Status", Description: "Live version, DNS server state, whitelist mode and node health.",
		Handler: func(ctx context.Context) (any, error) { return w.mcpStatus(), nil },
	})
	s.RegisterResource(mcp.Resource{
		URI: "dns-ui://groups", Name: "DNS Groups", Description: "All configured DNS groups in priority order.",
		Handler: func(ctx context.Context) (any, error) { return w.mcpGroupsForAdmin(admin) },
	})
	if isSuperadmin(admin) {
		s.RegisterResource(mcp.Resource{
			URI: "dns-ui://nodes", Name: "Nodes", Description: "All forwarding servers and their live status.",
			Handler: func(ctx context.Context) (any, error) { return w.mcpNodes() },
		})
	}
	s.RegisterResource(mcp.Resource{
		URI: "dns-ui://clients", Name: "Clients", Description: "All whitelisted clients and their usage.",
		Handler: func(ctx context.Context) (any, error) { return w.mcpClientsForAdmin(ctx, admin) },
	})
}

func (w *webServer) registerMCPPrompts(s *mcp.Server) {
	s.RegisterPrompt(mcp.Prompt{
		Name:        "discover-game-domains",
		Description: "Analyze recent DNS queries from a client IP to separate sanctioned auth/matchmaking domains from heavy download CDNs and propose a DNS group.",
		Arguments: []mcp.PromptArg{
			{Name: "client_ip", Description: "Client IP address playing the game or launching the app", Required: true},
			{Name: "app_name", Description: "Name of the game or application (e.g. PUBG, Xbox, Spotify)", Required: true},
		},
		Handler: func(args map[string]string) ([]mcp.PromptMessage, error) {
			ip := strings.TrimSpace(args["client_ip"])
			app := strings.TrimSpace(args["app_name"])
			if ip == "" || app == "" {
				return nil, errors.New("client_ip and app_name are required")
			}
			return []mcp.PromptMessage{{
				Role: "user",
				Content: mcp.PromptContent{
					Type: "text",
					Text: fmt.Sprintf("Use search_dns_logs (client=%s, mode=DIRECT) and get_live_dns_logs to inspect domains recently queried while using %s. Separate likely sanctioned auth/API/matchmaking domains from heavy static download CDNs. Check download evidence and Iran latency before suggesting DIRECT. Never suggest DIRECT for degraded_direct domains. Check existing groups with list_groups and propose a clean DNS group (L7 or L4).", ip, app),
				},
			}}, nil
		},
	})

	s.RegisterPrompt(mcp.Prompt{
		Name:        "diagnose-domain",
		Description: "Diagnose why a specific domain is or is not being routed through DNS-UI.",
		Arguments:   []mcp.PromptArg{{Name: "domain", Description: "Domain name to inspect (e.g. chatgpt.com)", Required: true}},
		Handler: func(args map[string]string) ([]mcp.PromptMessage, error) {
			d := strings.TrimSpace(args["domain"])
			if d == "" {
				return nil, errors.New("domain is required")
			}
			return []mcp.PromptMessage{{
				Role: "user",
				Content: mcp.PromptContent{
					Type: "text",
					Text: fmt.Sprintf("Diagnose routing for %s: call list_groups, list_nodes, search_dns_logs (text=%s), and search_conn_logs (text=%s). Explain which group matches (if any), whether the target node is healthy, and what is failing.", d, d, d),
				},
			}}, nil
		},
	})

	s.RegisterPrompt(mcp.Prompt{
		Name:        "audit-health",
		Description: "Produce a concise health and configuration audit of this DNS-UI installation.",
		Handler: func(_ map[string]string) ([]mcp.PromptMessage, error) {
			return []mcp.PromptMessage{{
				Role: "user",
				Content: mcp.PromptContent{
					Type: "text",
					Text: "Call get_status, list_nodes, get_dns_status, and get_settings. Summarize server health, offline/degraded nodes, SSL certificate expiry, and any configuration warnings.",
				},
			}}, nil
		},
	})
}

func (w *webServer) mcpStatus() map[string]any {
	gen := config.LoadGeneral(w.p.DB)
	nodes, _ := w.p.DB.Nodes()
	var total, ok, warn, down int
	for _, n := range nodes {
		if !n.Enabled {
			continue
		}
		total++
		if w.p.nodes == nil {
			ok++
			continue
		}
		switch w.p.nodes.live(n).Status {
		case "ok":
			ok++
		case "warn":
			warn++
		default:
			down++
		}
	}
	var running bool
	var since time.Time
	if w.p.DNS != nil {
		running, since, _ = w.p.DNS.Running()
	}
	dcfg := config.LoadDNS(w.p.DB)
	host, _ := os.Hostname()
	return map[string]any{
		"version": version.Version, "whitelist": gen.Whitelist, "host": host, "arch": runtime.GOARCH,
		"nodes": map[string]int{"total": total, "ok": ok, "warn": warn, "down": down},
		"dns":   map[string]any{"running": running, "since": since.Unix(), "panel_dns": dcfg.PanelDNS},
		"time":  time.Now().Unix(),
	}
}

func (w *webServer) mcpNodes() ([]nodeOut, error) {
	return w.nodeViews()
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
