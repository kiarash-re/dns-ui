package panel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/logs"
	"github.com/Sir-MmD/dns-ui/internal/match"
	"github.com/Sir-MmD/dns-ui/internal/mcp"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

func (w *webServer) registerDiagnosticsMCP(s *mcp.Server, admin *store.Admin) {
	ro := mcpAnnotReadOnly
	wr := mcpAnnotWrite
	regSuper := func(t mcp.Tool) {
		registerSuperMCPTool(s, admin, t)
	}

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
