package panel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/mcp"
	"github.com/Sir-MmD/dns-ui/internal/store"
	"github.com/Sir-MmD/dns-ui/internal/version"
)

var (
	mcpAnnotReadOnly    = mcp.ToolAnnotations{ReadOnlyHint: true, IdempotentHint: true}
	mcpAnnotWrite       = mcp.ToolAnnotations{ReadOnlyHint: false, DestructiveHint: false}
	mcpAnnotDestructive = mcp.ToolAnnotations{ReadOnlyHint: false, DestructiveHint: true}
)

func registerSuperMCPTool(s *mcp.Server, admin *store.Admin, t mcp.Tool) {
	if isSuperadmin(admin) {
		s.RegisterTool(t)
	}
}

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

func (w *webServer) registerMCPTools(s *mcp.Server, admin *store.Admin) {
	w.registerAutomationMCP(s, admin)
	w.registerGREMCP(s, admin)
	w.registerWatTunnelMCP(s, admin)
	w.registerNodeDNSMCP(s, admin)

	s.RegisterTool(mcp.Tool{
		Name: "get_status", Description: "Get DNS-UI version, whitelist mode, DNS server state and node health counts.",
		ReadOnly: true, Annotations: mcpAnnotReadOnly,
		Handler: func(ctx context.Context, _ json.RawMessage) (any, error) { return w.mcpStatus(), nil },
	})

	w.registerGroupMCP(s, admin)
	w.registerNodeMCP(s, admin)
	w.registerClientMCP(s, admin)
	w.registerDiagnosticsMCP(s, admin)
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
