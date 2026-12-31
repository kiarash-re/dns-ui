package panel

import (
	"net/http"
	"strings"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/version"
)

// route is one API call. The API is registered from the routes list and the API page in the
// panel (GET /api/v1/docs) is made from the same list, so the two always match.
type route struct {
	Method        string  `json:"method"`
	Path          string  `json:"path"` // after /api/v1
	Group         string  `json:"group"`
	Title         string  `json:"title"`
	Desc          string  `json:"desc,omitempty"`
	Auth          string  `json:"auth"`                     // admin (session or token), public, node
	Params        []param `json:"params,omitempty"`         // path, query, body and form fields
	Body          string  `json:"body,omitempty"`           // example JSON body
	Returns       string  `json:"returns,omitempty"`        // example JSON answer
	File          string  `json:"file,omitempty"`           // the answer is a file of this type
	Upload        bool    `json:"upload,omitempty"`         // the body is multipart/form-data
	AllowReseller bool    `json:"allow_reseller,omitempty"` // resellers may call this admin route

	h http.HandlerFunc
}

type param struct {
	Name string `json:"name"`
	In   string `json:"in"` // path, query, body, form
	Type string `json:"type"`
	Req  bool   `json:"required,omitempty"`
	Desc string `json:"desc"`
}

func p(name, in, typ string, req bool, desc string) param {
	return param{Name: name, In: in, Type: typ, Req: req, Desc: desc}
}

var idParam = p("id", "path", "integer", true, "the id from the list")

// withPath serves a fixed path with the handler of a {name} pattern.
func withPath(name, value string, h http.HandlerFunc) http.HandlerFunc {
	return func(rw http.ResponseWriter, r *http.Request) {
		r.SetPathValue(name, value)
		h(rw, r)
	}
}

const (
	okJSON    = `{"ok": true}`
	groupJSON = `{
  "id": 3, "name": "Streaming", "enabled": true, "position": 3,
  "domains": ["netflix.com", "*.nflxvideo.net", "domain:spotify.com"],
  "geosite": ["disney"], "layer": "L7", "node_id": 2,
  "pool_ip": "", "pool_auto": false, "ports": [],
  "created": 1796500000, "updated": 1796500000, "queries_24h": 12873
}`
	groupL4JSON = `{
  "name": "Games", "enabled": true, "layer": "L4", "node_id": 2,
  "domains": ["play.example.com"], "geosite": [],
  "pool_auto": true, "pool_ip": "",
  "ports": [{"proto": "udp", "from": 27000, "to": 27100}, {"proto": "tcp", "from": 443}]
}`
	nodeJSON = `{
  "id": 2, "name": "node-nl", "local": false, "enabled": true,
  "addr": "203.0.113.11", "addr6": "", "api_port": 2097,
  "l7": true, "l4": true, "pool": ["203.0.113.21", "203.0.113.22"],
  "cert_expires": 1859714868, "join_expires": 0, "joined": true,
  "info": {"version": "v0.2.0", "arch": "amd64", "addrs": ["203.0.113.11"], "last_seen": 1796556477},
  "created": 1796500000, "cc": "NL",
  "live": {"status": "ok", "last_seen": 1796556477, "latency_ms": 41.5, "version": "v0.2.0", "open": 12, "l4_maps": 3, "spark": [0, 5321], "synced": true},
  "availability": {
    "24h": {"percent": 100, "samples": 1440, "expected": 1440},
    "7d": {"percent": 99.9, "samples": 10000, "expected": 10080},
    "30d": {"percent": 99.9, "samples": 40000, "expected": 43200}
  },
  "traffic_24h": 7340032, "pool_use": {"203.0.113.21": [{"group": "Games", "ports": [{"proto": "udp", "from": 27000, "to": 27100}]}]},
  "detected": ["203.0.113.11", "203.0.113.21", "203.0.113.22"]
}`
	clientJSON = `{
  "id": 4, "name": "Office", "enabled": true,
  "ips": ["198.51.100.7", "198.51.100.64/28"],
  "all_groups": false, "groups": [3, 5],
  "limit_gb": 50, "speed_mbps": 2, "reset": "month", "expires": "2027-03-01",
  "used_bytes": 1932735283, "period_start": 1796300000, "created": 1796000000,
  "ccs": ["IR", "IR"], "blocked": false, "throttled": false
}`
	filterDesc = `the same filter the Logs page builds: {"f": [conditions], "text": "free text", "from": unix seconds, "to": unix seconds}. A condition is {"k": field, "vals": [values], "not": false}, {"k": field, "text": "contains"}, or for response time {"k": "ms", "op": ">" or "<", "n": milliseconds}. Fields of dns: cc, client, qname, group, mode (L7, L4, DIRECT), node, type, rcode, cache (hit, miss), proto, ms. Fields of conn: cc, client, dest, layer (L7, L4), node, group, result, proto.`
)

func (w *webServer) routes() []route {
	const (
		admin  = "admin"
		public = "public"
	)
	kind := p("kind", "path", "string", true, "dns (DNS queries) or conn (Layer 7 and Layer 4 connections)")
	filter := p("filter", "body", "object", false, filterDesc)
	section := func(sec, title, desc string, params []param, body string) route {
		return route{Method: "PUT", Path: "/settings/" + sec, Group: "Settings", Title: title, Auth: admin,
			Desc: desc + " Send only the fields to change; the others keep their value.", Params: params, Body: body,
			Returns: okJSON, h: withPath("section", sec, w.putSettings)}
	}
	dnsAction := func(action, title, desc string) route {
		return route{Method: "POST", Path: "/dns/" + action, Group: "DNS server", Title: title, Desc: desc, Auth: admin,
			Returns: `{"running": true, "since": 1796556000, "stopped": false, "listeners": [...], "queries": 1834420, "cache": 9120}`,
			h:       withPath("action", action, w.dnsAction)}
	}
	return append(append(append(append(append(append(append(w.packetwayRoutes(), w.wtRoutes()...), w.dualVantageRoutes()...), w.commercialRoutes()...), w.rollingUpdateRoutes()...), w.backupScheduleRoutes()...), w.federationRoutes()...), []route{
		// ---- sign in ----
		{Method: "POST", Path: "/login", Group: "Sign in", Title: "Sign in", Auth: public,
			Desc:   "Signs in and sets the session cookie, for scripts that prefer a session to a token. Five wrong tries in 15 minutes block the address for 15 minutes. With two-factor sign-in on, the first call without a code answers need_code. Calls with a session cookie (not a token) must also send the header X-DNS-UI: 1 on every request that is not a GET.",
			Params: []param{p("username", "body", "string", true, ""), p("password", "body", "string", true, ""), p("code", "body", "string", false, "the 6 digit two-factor code, when it is on")},
			Body:   `{"username": "admin", "password": "secret password", "code": "123456"}`, Returns: `{"ok": true}  or  {"need_code": true}`, h: w.login},
		{Method: "POST", Path: "/logout", Group: "Sign in", Title: "Sign out", Auth: public, Desc: "Ends the session of the cookie sent.", Returns: okJSON, h: w.logout},
		{Method: "GET", Path: "/me", Group: "Sign in", Title: "Who am I", Auth: admin, AllowReseller: true, Desc: "The admin the session or token acts as.",
			Returns: `{"id": 1, "username": "admin", "role": "superadmin", "enabled": true, "totp": true, "theme": {"mode": "dark"}}`, h: w.me},
		{Method: "PUT", Path: "/ui/theme", Group: "Sign in", Title: "Save the theme", Auth: admin, AllowReseller: true, Desc: "Stores the panel's look for this admin (any JSON object; the panel's own editor writes it).",
			Body: `{"mode": "dark", "accent": "#2f6fe4", "fs": 1.1, "zoom": 1.05}`, Returns: okJSON, h: w.putTheme},

		// ---- overview ----
		{Method: "GET", Path: "/status", Group: "Overview", Title: "Status", Auth: admin, AllowReseller: true, Desc: "Version, update, whitelist mode, node health and DNS server state, as the top bar shows them.",
			Returns: `{"version": "v0.2.0", "latest": "v0.2.1", "update": true, "whitelist": false, "host": "panel", "arch": "amd64",
 "nodes": {"total": 3, "ok": 2, "warn": 0, "down": 1}, "dns": {"running": true, "since": 1796556000}, "time": 1796559600}`, h: w.status},
		{Method: "GET", Path: "/overview", Group: "Overview", Title: "Overview", Auth: admin, AllowReseller: true,
			Desc:    "Everything on the Overview page: servers with status and 24 h traffic, the live numbers per server (kpi: dns, px, l7, l4 with sparklines), queries of the last minute (hist), the answer mix with p50/p95 response times, DNS listeners, host load and the top SNI names.",
			Returns: `{"servers": [...], "kpi": {"dns": {"by": {...}, "spark": {...}}, ...}, "throttled": 0, "hist": [...], "mix": {"l7": 812, "l4": 40, "direct": 2210, "total": 3062, "nx": 31, "p50": 4, "p95": 61}, "dns": {...}, "host": {...}, "top_sni": [...], "local": 1}`,
			h:       w.overview},
		{Method: "GET", Path: "/packetway", Group: "DNS", Title: "Admission, abuse review and path health", Auth: admin, h: w.packetWayGet},
		{Method: "PUT", Path: "/packetway", Group: "DNS", Title: "Update PacketWay settings", Auth: admin, h: w.packetWayPut},
		{Method: "POST", Path: "/packetway/release", Group: "Analytics", Title: "Release temporary containment", Auth: admin, h: w.packetWayRelease},
		{Method: "GET", Path: "/encrypted-dns", Group: "DNS", Title: "Encrypted DNS listener status", Auth: admin, h: w.encryptedDNS},
		{Method: "GET", Path: "/analytics", Group: "Analytics", Title: "Fleet analytics", Auth: admin,
			Desc: "Traffic, cost, top domains, DNS performance, groups, clients, and system history for the selected range.",
			Params: []param{p("node_id", "query", "integer", false, "omit for the fleet"),
				p("range", "query", "string", false, "1h, 2h, 4h, 6h, 12h, 24h, 2d, 3d, 5d, 1w, 2w, 1m or all (default 24h)"),
				p("from", "query", "string", false, "custom start in Unix milliseconds or RFC3339"),
				p("to", "query", "string", false, "custom end in Unix milliseconds or RFC3339"),
				p("period", "query", "string", false, "auto, 5m, 1h or 1d")},
			Returns: `{"period":"5m","nodes":[],"system":[],"traffic":[],"cost":[],"domains":[],"dns":[],"groups":[],"clients":[],"client_status":{},"history":[]}`, h: w.analytics},
		{Method: "GET", Path: "/analytics/export", Group: "Analytics", Title: "Export analytics CSV", Auth: admin, h: w.analyticsExport},
		{Method: "POST", Path: "/analytics/digest/send", Group: "Analytics", Title: "Send analytics digest", Auth: admin, h: w.analyticsDigestSend},
		{Method: "GET", Path: "/analytics/live", Group: "Analytics", Title: "Live system and database statistics", Auth: admin,
			Params:  []param{p("node_id", "query", "integer", false, "omit for all available nodes")},
			Returns: `{"system":[],"database":{"timescaledb":true,"pgbouncer":true,"dropped":0}}`, h: w.analyticsLive},
		{Method: "POST", Path: "/analytics/bypass/evidence", Group: "Analytics", Title: "Check approved download artifact", Auth: admin, h: w.analyticsBypassEvidence},
		{Method: "POST", Path: "/analytics/bypass/recheck", Group: "Analytics", Title: "Recheck global bypass and measured traffic", Auth: admin, h: w.analyticsBypassRecheck},
		{Method: "POST", Path: "/analytics/bypass", Group: "Analytics", Title: "Bypass a traffic domain", Auth: admin,
			Desc:   "Adds an exact domain to the global direct-routing rules and audits the change.",
			Params: []param{p("domain", "body", "string", true, "domain from the analytics report"), p("confirm_global", "body", "boolean", true, "explicit approval of global bypass"), p("expected_revision", "body", "string", false, "required by bypass guard after discovery/review preview"), p("confirm_bypass_risk", "body", "boolean", false, "explicit approval of previewed risks")}, Body: `{"domain":"downloads.example.org","confirm_global":true}`,
			Returns: `{"ok":true,"domain":"downloads.example.org","changed":true}`, h: w.analyticsBypass},
		{Method: "GET", Path: "/domains/detail", Group: "Domains", Title: "Domain detail", Auth: admin,
			Desc:   "Exact-domain observations over seven days and the current effective route. Read-only; no probes are started.",
			Params: []param{p("domain", "query", "string", true, "exact hostname"), p("kind", "query", "string", false, "all, dns, connection, probe or decision"), p("group_id", "query", "integer", false, "scope filter"), p("node_id", "query", "integer", false, "scope filter"), p("limit", "query", "integer", false, "default 25, maximum 100"), p("offset", "query", "integer", false, "timeline offset")}, h: w.domainDetail},
		{Method: "GET", Path: "/analytics/domains", Group: "Analytics", Title: "Per-domain traffic analytics", Auth: admin,
			Desc: "Per-domain bandwidth, connections, CDN classification, and bypass status for the selected range.",
			Params: []param{
				p("range", "query", "string", false, "1h, 2h, 4h, 6h, 12h, 24h, 2d, 3d, 5d, 1w, 2w, 1m or all (default 24h)"),
				p("from", "query", "string", false, "custom start in Unix milliseconds or RFC3339"),
				p("to", "query", "string", false, "custom end in Unix milliseconds or RFC3339"),
				p("node_id", "query", "integer", false, "filter by node id"),
				p("group_id", "query", "integer", false, "filter by DNS group id"),
				p("layer", "query", "string", false, "filter by layer: L7, L4 or empty for all"),
				p("q", "query", "string", false, "domain substring filter"),
				p("limit", "query", "integer", false, "rows per page (default 50, max 200)"),
				p("offset", "query", "integer", false, "rows to skip"),
			},
			Returns: `{"items":[],"total":0,"from":0,"to":0}`, h: w.analyticsDomains},

		{Method: "GET", Path: "/probes/evidence", Group: "Monitoring", Title: "Read scoped L7 evidence and coverage", Auth: admin, h: w.monitorReport},
		{Method: "GET", Path: "/probes", Group: "Monitoring", Title: "Probe settings and results", Auth: admin,
			Desc: "Returns monitoring settings, eligible nodes and groups, and the most recent probe results and suggestions.", h: w.probesGet},
		{Method: "PUT", Path: "/probes", Group: "Monitoring", Title: "Configure proactive probes", Auth: admin,
			Params: []param{p("revision", "body", "integer", true, "current settings revision from GET /probes"), p("enabled", "body", "boolean", false, "enable scheduled monitoring"), p("interval_minutes", "body", "integer", false, "between 5 and 15 minutes"),
				p("cdn_gb_per_hour", "body", "number", false, "hourly threshold for CDN alerts"), p("groups", "body", "object[]", false, "service and subscription settings by group"),
				p("paths", "body", "object[]", false, "configured source and target nodes")},
			Body: `{"revision":0,"enabled":true,"interval_minutes":10,"cdn_gb_per_hour":5,"groups":[],"paths":[]}`, h: w.probesPut},
		{Method: "POST", Path: "/probes/preview", Group: "Monitoring", Title: "Preview a domain subscription", Auth: admin,
			Params: []param{p("group_id", "body", "integer", true, "group with a saved subscription URL")}, Body: `{"group_id":1}`, h: w.probesPreview},
		{Method: "POST", Path: "/probes/apply", Group: "Monitoring", Title: "Apply a previewed domain subscription", Auth: admin,
			Params: []param{p("group_id", "body", "integer", true, "group to update"), p("revision", "body", "string", true, "revision returned by preview")},
			Body:   `{"group_id":1,"revision":"example-revision"}`, h: w.probesApply},
		{Method: "POST", Path: "/probes/suggestions", Group: "Monitoring", Title: "Review a suggested domain", Auth: admin,
			Params: []param{p("group_id", "body", "integer", true, "matching group"), p("domain", "body", "string", true, "suggested domain"),
				p("action", "body", "string", true, "add or dismiss")}, Body: `{"group_id":1,"domain":"meet.example.com","action":"add"}`, h: w.probesSuggestion},

		// ---- diagnostics ----
		{Method: "GET", Path: "/diagnostics/client", Group: "Diagnostics", Title: "Diagnose a client's recent domains", Auth: admin, AllowReseller: true,
			Desc: "Correlates a client's recent DNS queries and L7/L4 connections to identify routing issues, direct misses, and heavy download CDNs.",
			Params: []param{
				p("client", "query", "string", true, "client IP address"),
				p("minutes", "query", "integer", false, "lookback window in minutes (default 10)"),
				p("since", "query", "integer", false, "optional start timestamp in Unix milliseconds"),
			},
			Returns: `{"client":"198.51.100.7","window_minutes":10,"domains":[]}`, h: w.clientDiagnostics},
		{Method: "POST", Path: "/diagnostics/probe", Group: "Diagnostics", Title: "Probe domain reachability", Auth: admin,
			Desc: "Omit node_id for a full dual-vantage comparison. Set node_id to run a single probe on that node. A TCP-only probe defaults to the local panel.",
			Params: []param{
				p("domain", "body", "string", true, "domain name to probe"),
				p("node_id", "body", "integer", false, "node id to probe from (0 for local panel)"),
				p("timeout_ms", "body", "integer", false, "timeout in milliseconds, 100 to 30000 (default 5000)"),
				p("tcp_only", "body", "boolean", false, "skip TLS and HTTP checks"),
			},
			Body:    `{"domain":"example.com","node_id":0,"timeout_ms":5000,"tcp_only":false}`,
			Returns: `{"domain":"example.com","node_id":0,"execution_origin":"local_panel","resolver_type":"system","tcp_443_ok":true,"tls_ok":true,"http_status":200}`, h: w.diagnosticsProbe},

		// ---- controlled automation ----
		{Method: "GET", Path: "/automation/config", Group: "Automation", Title: "Automation config", Auth: admin, h: w.automationAPI("config")},
		{Method: "GET", Path: "/automation/status", Group: "Automation", Title: "Automation status", Auth: admin, h: w.automationAPI("status")},
		{Method: "GET", Path: "/automation/recommendations", Group: "Automation", Title: "Automation recommendations", Auth: admin, h: w.automationAPI("recommendations")},
		{Method: "GET", Path: "/automation/detail", Group: "Automation", Title: "Automation detail", Auth: admin, h: w.automationAPI("detail")},
		{Method: "GET", Path: "/automation/active", Group: "Automation", Title: "Automation active", Auth: admin, h: w.automationAPI("active")},
		{Method: "GET", Path: "/automation/history", Group: "Automation", Title: "Automation history", Auth: admin, h: w.automationAPI("history")},
		{Method: "POST", Path: "/automation/configure", Group: "Automation", Title: "Automation configure", Auth: admin, h: w.automationAPI("configure")},
		{Method: "POST", Path: "/automation/disable", Group: "Automation", Title: "Automation disable", Auth: admin, h: w.automationAPI("disable")},
		{Method: "POST", Path: "/automation/evaluate", Group: "Automation", Title: "Automation evaluate", Auth: admin, h: w.automationAPI("evaluate")},
		{Method: "POST", Path: "/automation/preview", Group: "Automation", Title: "Automation preview", Auth: admin, h: w.automationAPI("preview")},
		{Method: "POST", Path: "/automation/approve", Group: "Automation", Title: "Automation approve", Auth: admin, h: w.automationAPI("approve")},
		{Method: "POST", Path: "/automation/reject", Group: "Automation", Title: "Automation reject", Auth: admin, h: w.automationAPI("reject")},
		{Method: "POST", Path: "/automation/dismiss", Group: "Automation", Title: "Automation dismiss", Auth: admin, h: w.automationAPI("dismiss")},
		{Method: "POST", Path: "/automation/restore", Group: "Automation", Title: "Automation restore", Auth: admin, h: w.automationAPI("restore")},
		{Method: "POST", Path: "/automation/retry", Group: "Automation", Title: "Automation retry", Auth: admin, h: w.automationAPI("retry")},
		{Method: "POST", Path: "/automation/rollback", Group: "Automation", Title: "Automation rollback", Auth: admin, h: w.automationAPI("rollback")},

		// ---- discovery ----
		{Method: "GET", Path: "/discovery/domains", Group: "Discovery", Title: "List discovered domains", Auth: admin,
			Desc: "Lists domains evaluated by dual-vantage discovery along with current discovery settings.",
			Params: []param{
				p("status", "query", "string", false, "open, degraded_direct, filtered, sanctioned, non_http or inconclusive"),
				p("state", "query", "string", false, "pending, approved or ignored"),
				p("source", "query", "string", false, "direct_dns, manual or conn"),
				p("q", "query", "string", false, "domain substring filter"),
				p("limit", "query", "integer", false, "rows per page (default 50, max 200)"),
				p("offset", "query", "integer", false, "rows to skip"),
			},
			Returns: `{"items":[],"total":0,"settings":{"enabled":false,"interval_hours":6,"min_hits":5,"max_per_hour":100,"concurrency":4}}`, h: w.discoveryList},
		{Method: "POST", Path: "/discovery/probe", Group: "Discovery", Title: "Run a dual-vantage domain probe", Auth: admin,
			Desc: "Probes a domain in parallel from an Iran vantage and a Foreign vantage, classifies censorship, sanctions and optional DIRECT quality, and optionally saves the result.",
			Params: []param{
				p("domain", "body", "string", true, "domain name to probe"),
				p("save", "body", "boolean", false, "save the probe result to domain_probes"),
			},
			Body:    `{"domain":"example.com","save":true}`,
			Returns: `{"domain":"example.com","root_domain":"example.com","status":"open","reason":"Reachable from both Iran and Foreign"}`, h: w.discoveryProbe},
		{Method: "POST", Path: "/discovery/run", Group: "Discovery", Title: "Trigger a discovery sweep", Auth: admin,
			Desc:    "Runs a bounded dual-vantage discovery sweep over recent unrouted domains within the hourly rate limit.",
			Returns: `{"ok":true,"probed":10,"flagged":2}`, h: w.discoveryRun},
		{Method: "POST", Path: "/discovery/review", Group: "Discovery", Title: "Review a discovered domain", Auth: admin,
			Desc: "Preview effective routing before applying a decision. A persisted partial result needs reconciliation. Retry using the saved operation ID. Revision conflicts return HTTP 409.",
			Params: []param{
				p("mode", "body", "string", false, "preview, validate, apply (default), retry or rollback"),
				p("domain", "body", "string", false, "required for a new decision"),
				p("action", "body", "string", false, "add_to_group, exclude_from_group, move_to_l4, global_bypass, ignore or restore"),
				p("group_id", "body", "integer", false, "group to edit or source group for a move"),
				p("target_group_id", "body", "integer", false, "destination L4 group for a move"),
				p("pattern", "body", "string", false, "defaults to the exact domain"),
				p("operation_id", "body", "string", false, "unique per decision, reuse on retry"),
				p("expected_revision", "body", "string", false, "revision returned by preview"),
				p("rollback_of", "body", "string", false, "original operation ID for inverse preview or rollback"),
				p("confirm_global", "body", "boolean", false, "explicit approval of global scope"),
				p("confirm_bypass_risk", "body", "boolean", false, "explicit approval of previewed risks"),
				p("confirm_wildcard", "body", "boolean", false, "explicit approval of wildcard scope"),
			},
			Body:    `{"mode":"preview","domain":"api.example.com","action":"add_to_group","group_id":3}`,
			Returns: `{"ok":true,"mode":"preview","scope":"exact","persisted":false,"applied":false,"partial":false}`, h: w.discoveryReview},
		{Method: "PUT", Path: "/discovery/settings", Group: "Discovery", Title: "Update domain discovery settings", Auth: admin,
			Desc: "Updates scheduled dual-vantage discovery settings (interval, hit threshold, hourly budget, concurrency, vantage nodes, and Telegram notifications).",
			Params: []param{
				p("enabled", "body", "boolean", false, "enable scheduled discovery sweeps"),
				p("direct_quality_enabled", "body", "boolean", false, "check DIRECT latency on manual and scheduled probes (default off)"),
				p("direct_max_latency_ms", "body", "integer", false, "maximum Iran latency in ms (1–5000, default 400)"),
				p("direct_max_ratio", "body", "number", false, "maximum Iran to Foreign latency ratio (1–100, default 2)"),
				p("interval_hours", "body", "integer", false, "hours between sweeps (1 to 24, default 6)"),
				p("min_hits", "body", "integer", false, "minimum 24h direct DNS hits to consider (1 to 1000, default 5)"),
				p("max_per_hour", "body", "integer", false, "maximum probes per hour (1 to 100, default 100)"),
				p("concurrency", "body", "integer", false, "parallel probe workers (1 to 4, default 4)"),
				p("ir_node_id", "body", "integer", false, "preferred Iran vantage node id (0 for auto)"),
				p("foreign_node_id", "body", "integer", false, "preferred Foreign vantage node id (0 for auto)"),
				p("notify_telegram", "body", "boolean", false, "send Telegram summary of newly flagged domains"),
			},
			Body:    `{"enabled":true,"interval_hours":6,"min_hits":5,"max_per_hour":100,"concurrency":4,"ir_node_id":0,"foreign_node_id":0,"notify_telegram":false}`,
			Returns: `{"enabled":true,"interval_hours":6,"min_hits":5,"max_per_hour":100,"concurrency":4}`, h: w.discoverySettingsPut},

		// ---- DNS groups ----
		{Method: "GET", Path: "/groups", Group: "DNS groups", Title: "List DNS groups", Auth: admin, AllowReseller: true, Desc: "In order: the first group that matches a name wins. queries_24h counts the answers of the last 24 hours.", Returns: "[" + groupJSON + "]", h: w.listGroups},
		{Method: "GET", Path: "/groups/{id}", Group: "DNS groups", Title: "Get a DNS group", Auth: admin, Params: []param{idParam}, Returns: groupJSON, h: w.getGroup},
		{Method: "POST", Path: "/groups", Group: "DNS groups", Title: "Add a DNS group", Auth: admin,
			Desc: "Domain rules: example.com (that name only), *.example.com (its subdomains), domain:example.com (the name and all subdomains), full:, keyword:, regexp:, and geosite:category, which moves to geosite. A Layer 4 group needs ports and gets a free pool IP of the node (pool_auto), or the pool_ip you give; ports that collide with another group are refused.",
			Params: []param{
				p("name", "body", "string", true, ""), p("enabled", "body", "boolean", false, ""),
				p("layer", "body", "string", true, "L7 (SNI proxy on 80/443) or L4 (ports forwarded by nftables)"),
				p("node_id", "body", "integer", true, "the server it forwards to (GET /nodes); the panel itself is a node too"),
				p("domains", "body", "string[]", false, "domain rules; with geosite at least one entry is needed"),
				p("exclude_domains", "body", "string[]", false, "domain rules excluded from this group"),
				p("geosite", "body", "string[]", false, "geosite.dat categories (GET /geo/sites)"),
				p("ports", "body", "object[]", false, `Layer 4 only: {"proto": "tcp", "udp" or "both", "from": port, "to": last port or 0}`),
				p("standby_node_id", "body", "integer", false, "Optional second L4 edge"),
				p("standby_pool_ip", "body", "string", false, "Reserved standby IPv4 address"),
				p("standby_ports", "body", "array", false, "Standby port bindings"),
				p("pool_auto", "body", "boolean", false, "Layer 4: let the panel pick a free pool IP"),
				p("pool_ip", "body", "string", false, "Layer 4: the pool IP to use when pool_auto is false"),
				p("xray_outbound", "body", "string", false, "local node only: empty for direct, \"auto\" for active/failover Xray outbound, or an outbound tag"),
			},
			Body: groupL4JSON, Returns: groupJSON, h: w.saveGroup},
		{Method: "PUT", Path: "/groups/{id}", Group: "DNS groups", Title: "Change a DNS group", Auth: admin,
			Desc:   "Replaces the whole group: send every field, as GET /groups/{id} gives it (a field left out is reset, enabled included).",
			Params: []param{idParam}, Body: groupL4JSON, Returns: groupJSON, h: w.saveGroup},
		{Method: "PATCH", Path: "/groups/{id}", Group: "DNS groups", Title: "Turn a DNS group on or off", Auth: admin,
			Params: []param{idParam, p("enabled", "body", "boolean", true, "")}, Body: `{"enabled": false}`, Returns: groupJSON, h: w.toggleGroup},
		{Method: "DELETE", Path: "/groups/{id}", Group: "DNS groups", Title: "Delete a DNS group", Auth: admin, Desc: "Its names go back to normal answers from the upstream servers.", Params: []param{idParam}, Returns: okJSON, h: w.deleteGroup},
		{Method: "POST", Path: "/groups/check", Group: "DNS groups", Title: "Check Layer 4 ports", Auth: admin,
			Desc: "Checks a Layer 4 group before saving it: which pool IP it would get, and which ports collide on each pool IP of the node (row is the index in ports). Send the group as for POST /groups, with its id when it exists.",
			Body: groupL4JSON, Returns: `{"ok": false, "error": "UDP 27015 is used by Steam on 203.0.113.21", "pool": "", "pools": [{"ip": "203.0.113.21", "groups": 2, "clashes": [{"row": 0, "mine": {"proto": "udp", "from": 27000, "to": 27100}, "theirs": {"proto": "udp", "from": 27015}, "group": "Steam", "pool": "203.0.113.21"}]}], "alt": {"3": "198.51.100.40"}}`,
			h: w.checkGroupAPI},
		{Method: "POST", Path: "/groups/order", Group: "DNS groups", Title: "Reorder DNS groups", Auth: admin, Desc: "Sets the order: the first group that matches a name wins.",
			Params: []param{p("ids", "body", "integer[]", true, "every group id, in the new order")}, Body: `{"ids": [5, 3, 4]}`, Returns: okJSON, h: w.orderGroups},
		{Method: "GET", Path: "/geo/sites", Group: "DNS groups", Title: "Geosite categories", Auth: admin, Desc: "Every category in the geosite.dat in use, for the geosite list of a group.",
			Returns: `{"version": "202612052203", "sites": [{"name": "netflix", "rules": 34}, {"name": "spotify", "rules": 21}, ...]}`, h: w.geoSites},

		// ---- nodes ----
		{Method: "GET", Path: "/nodes", Group: "Nodes", Title: "List nodes", Auth: admin, Desc: "Every server, the panel itself included (local: true), with its live state, 24 h traffic, pool usage and management availability. Percent is based on observed one-minute samples. Zero samples means unknown. Missing minutes reduce coverage (samples / expected).", Returns: "[" + nodeJSON + "]", h: w.listNodes},
		{Method: "GET", Path: "/nodes/{id}", Group: "Nodes", Title: "Get a node", Auth: admin, Params: []param{idParam}, Returns: nodeJSON, h: w.getNode},
		{Method: "POST", Path: "/nodes", Group: "Nodes", Title: "Add a node", Auth: admin,
			Desc: "Adds a node and answers with its install command (install) and the same for Docker (install_docker): run one on the new server as root within 30 minutes.",
			Params: []param{
				p("name", "body", "string", true, ""), p("addr", "body", "string", true, "the node's public IPv4 address"),
				p("addr6", "body", "string", false, "its public IPv6 address"), p("api_port", "body", "integer", false, "port of the node API (default 2097)"),
				p("enabled", "body", "boolean", false, ""), p("l7", "body", "boolean", false, "forward Layer 7"), p("l4", "body", "boolean", false, "forward Layer 4"),
				p("dns", "body", "boolean", false, "run as a Secondary / Edge DNS server on port 53 (UDP/TCP)"),
				p("xray", "body", "boolean", false, "run Xray-core on this node"),
				p("drain", "body", "boolean", false, "stop routing new DNS answers to this node while keeping existing connections alive"),
				p("pool", "body", "string[]", false, "Layer 4 pool IPs (IPv4) on the node"),
			},
			Body:    `{"name": "node-nl", "addr": "203.0.113.11", "enabled": true, "l7": true, "l4": true, "pool": ["203.0.113.21"]}`,
			Returns: `{"id": 2, "name": "node-nl", ..., "install": "f=$(mktemp) && curl -fsSLk -o \"$f\" 'https://panel.example.com:2053/secret/node.sh' && echo \"…  $f\" | sha256sum -c --quiet && bash \"$f\" --join …; rm -f \"$f\""}`,
			h:       w.saveNode},
		{Method: "PUT", Path: "/nodes/{id}", Group: "Nodes", Title: "Change a node", Auth: admin,
			Desc:   "Send node settings as returned by GET /nodes/{id}. Omit dns_upstreams to keep existing overrides. Only diagnostics update dns_upstreams_health.",
			Params: []param{idParam}, Body: `{"name": "node-nl", "addr": "203.0.113.11", "api_port": 2097, "enabled": true, "l7": true, "l4": true, "pool": ["203.0.113.21", "203.0.113.22"]}`, Returns: nodeJSON, h: w.saveNode},
		{Method: "PATCH", Path: "/nodes/{id}", Group: "Nodes", Title: "Turn a node on, off or drain", Auth: admin, Desc: "A node that is off gets no traffic; draining stops new DNS answers while keeping existing connections alive.",
			Params: []param{idParam, p("enabled", "body", "boolean", false, "enable or disable a remote node"), p("drain", "body", "boolean", false, "toggle drain mode")}, Body: `{"enabled": false, "drain": false}`, Returns: okJSON, h: w.toggleNode},
		{Method: "DELETE", Path: "/nodes/{id}", Group: "Nodes", Title: "Delete a node", Auth: admin, Desc: "Refused while DNS groups forward to it. Its certificate stops working at once; uninstall it on the server with dns-ui, option 9.", Params: []param{idParam}, Returns: okJSON, h: w.deleteNode},
		{Method: "POST", Path: "/nodes/{id}/restart", Group: "Nodes", Title: "Restart a node", Auth: admin, Desc: "Restarts DNS-UI on the node (for the panel itself: its forwarding engine).", Params: []param{idParam}, Returns: okJSON, h: w.restartNode},
		{Method: "POST", Path: "/nodes/{id}/update", Group: "Nodes", Title: "Update a node", Auth: admin,
			Desc:   "Moves an online node to the panel's version now: it downloads the binary, checks its SHA-256 and restarts. The answer comes once the update has started; the node list shows live.updating, then the new version (or live.update_error). With nodes_too on (PUT /settings/update), nodes follow the panel on their own. A node in Docker (live.docker) is refused: pull the new image on it instead.",
			Params: []param{idParam}, Returns: okJSON, h: w.updateNodeNow},
		{Method: "POST", Path: "/nodes/updateall", Group: "Nodes", Title: "Update all outdated nodes", Auth: admin,
			Desc:    "Starts a sequential rolling update of all online non-Docker nodes running an older version than the panel.",
			Returns: `{"ok": true, "queued": ["node-nl", "node-de"]}`, h: w.updateAllNodes},
		{Method: "GET", Path: "/nodes/{id}/diagnostics/history", Group: "Nodes", Title: "Read node health and recent management requests", Auth: admin, Params: []param{idParam}, h: w.nodeDiagnosticHistory},
		{Method: "POST", Path: "/nodes/{id}/diagnostics", Group: "Nodes", Title: "Test a node management connection", Auth: admin,
			Desc:   "Runs isolated mTLS tests without changing settings or health. The default test opens a fresh connection to /v1/hello. Connection time includes proxy setup. Time to first byte starts at request initiation. Probe failures return HTTP 200 with ok=false and the last stage reached.",
			Params: []param{idParam, p("mode", "body", "string", true, "current uses the saved management path; direct bypasses the panel Xray dialer"), p("test", "body", "string", false, "single, repeated, persistent, protocol_compare, payload, config_dryrun or full"), p("protocol", "body", "string", false, "auto, h2 or http1"), p("count", "body", "integer", false, "2 to 10 attempts, default 5")},
			Body:   `{"mode":"direct"}`, Returns: `{"ok":true,"mode":"direct","address":"192.0.2.1:2097","stage":"done","connect_ms":30,"tls_ms":35,"ttfb_ms":98,"total_ms":99,"tls_version":"TLS 1.3","protocol":"HTTP/2.0","mtls":true,"status_code":200}`, h: w.nodeDiagnostics},
		{Method: "GET", Path: "/nodes/{id}/dns-upstreams", Group: "Nodes", Title: "Get node DNS upstreams", Auth: admin,
			Desc:   "Returns configured and effective DNS and engine upstreams, reported runtime lists, diagnostics support and latest health. Sync status is applied only when all enabled roles report matching lists.",
			Params: []param{idParam}, h: w.getNodeDNSUpstreams},
		{Method: "PUT", Path: "/nodes/{id}/dns-upstreams", Group: "Nodes", Title: "Replace node DNS upstreams", Auth: admin,
			Desc:   "The node inherits global DNS by default. The engine inherits the node list unless overridden. Returns the same view as GET after requesting a rebuild.",
			Params: []param{idParam, p("mode", "body", "string", true, "inherit or custom"), p("upstreams", "body", "string[]", false, "ordered, nonempty list for custom mode"), p("engine", "body", "object", false, "mode and optional upstreams for the forwarding engine")},
			Body:   `{"mode":"custom","upstreams":["1.1.1.1","tls://dns.example.com"],"engine":{"mode":"inherit"}}`, h: w.changeNodeDNSUpstreams},
		{Method: "DELETE", Path: "/nodes/{id}/dns-upstreams", Group: "Nodes", Title: "Reset node DNS upstreams", Auth: admin,
			Desc: "Clear both overrides, request a rebuild and return the updated DNS upstream view.", Params: []param{idParam}, h: w.changeNodeDNSUpstreams},
		{Method: "POST", Path: "/nodes/{id}/dns-upstreams/test", Group: "Nodes", Title: "Test upstreams from this node", Auth: admin,
			Desc: "One uncached test per node at a time. Remote tests run only on that node. Legacy nodes return status unsupported. Offline nodes return HTTP 502.",
			Params: []param{idParam, p("mode", "body", "string", false, "individual (default) or effective for ordered failover"),
				p("target", "body", "string", false, "dns (default), engine or candidate"), p("upstreams", "body", "string[]", false, "up to eight explicit upstreams, always treated as candidates"),
				p("domain", "body", "string", false, "default example.com"), p("qtype", "body", "string", false, "A (default) or AAAA"),
				p("timeout_ms", "body", "integer", false, "per upstream, 500 to 10000 (default 3000)"), p("save_health", "body", "boolean", false, "defaults to false for candidates and true otherwise")},
			Body: `{"mode":"effective","target":"dns","domain":"example.com","qtype":"A"}`, h: w.testNodeDNSUpstreams},
		{Method: "GET", Path: "/nodes/{id}/dns-upstreams/health", Group: "Nodes", Title: "Get latest node DNS health", Auth: admin,
			Desc: "Returns the last saved diagnostic, marked stale after 24 hours, and current sync status.", Params: []param{idParam},
			Returns: `{"node_id":2,"node_name":"node-nl","health":null,"stale":false,"sync_status":"unknown"}`, h: w.getNodeDNSHealth},
		{Method: "GET", Path: "/dns/upstreams/overview", Group: "DNS server", Title: "List DNS upstreams across nodes", Auth: admin,
			Desc: "Returns global_upstreams, inheriting_count, custom_count and each node's configured, effective and reported upstreams.", h: w.nodeDNSOverview},
		{Method: "GET", Path: "/nodes/{id}/gre", Group: "Nodes", Title: "Get node GRE management tunnel status", Auth: admin,
			Desc:   "Returns saved GRE4/GRE6 tunnel configuration, provisioning state, host preflight checks, live interface status, and suggested non-colliding defaults.",
			Params: []param{idParam}, h: w.getNodeGRE},
		{Method: "POST", Path: "/nodes/{id}/gre/apply", Group: "Nodes", Title: "Configure and cut over node GRE management tunnel", Auth: admin,
			Desc:   "Runs a 6-stage lockout-proof transactional cutover (validate, panel setup, staged node setup with dead-man's-switch, mTLS+MTU verify, commit, cutover) with automatic rollback on failure.",
			Params: []param{idParam}, h: w.applyNodeGRE},
		{Method: "POST", Path: "/nodes/{id}/gre/reconnect", Group: "Nodes", Title: "Reconnect node GRE management tunnel", Auth: admin,
			Desc:   "Re-ensures the panel GRE interface and verifies or re-provisions the remote node tunnel.",
			Params: []param{idParam}, h: w.reconnectNodeGRE},
		{Method: "POST", Path: "/nodes/{id}/gre/disconnect", Group: "Nodes", Title: "Disconnect node GRE management tunnel", Auth: admin,
			Desc:   "Switches management back to the fallback transport (direct or xray) and tears down the tunnel while preserving the saved GRE configuration.",
			Params: []param{idParam}, h: w.disconnectNodeGRE},
		{Method: "DELETE", Path: "/nodes/{id}/gre", Group: "Nodes", Title: "Delete node GRE management tunnel", Auth: admin,
			Desc:   "Switches management back to the fallback transport, tears down the tunnel on both hosts, and clears the saved GRE configuration.",
			Params: []param{idParam}, h: w.deleteNodeGRE},
		{Method: "POST", Path: "/nodes/{id}/sync", Group: "Nodes", Title: "Force sync a node", Auth: admin,
			Desc:   "Pushes the current config immediately (or rebuilds locally). The next scheduled poll confirms the node state.",
			Params: []param{idParam}, Returns: okJSON, h: w.syncNode},
		{Method: "POST", Path: "/nodes/{id}/geo", Group: "Nodes", Title: "Update geo files on a node", Auth: admin,
			Desc:   "Downloads the newest geosite.dat and geoip.dat on the specified local or remote node.",
			Params: []param{idParam}, Returns: `{"ok": true, "version": "202612062205", "changed": true}`, h: w.nodeGeoUpdate},
		{Method: "GET", Path: "/nodes/{id}/logs", Group: "Nodes", Title: "Node logs", Auth: admin,
			Desc: "Recent system or Xray logs from the specified local or remote node.",
			Params: []param{
				idParam,
				p("type", "query", "string", false, "node (default) or xray"),
				p("lines", "query", "integer", false, "number of lines, up to 500 (default 200)"),
				p("level", "query", "string", false, "filter by level: info, warn or error"),
				p("since", "query", "integer", false, "only entries with timestamp >= since (unix ms)"),
			},
			Returns: `{"lines": [{"ts": 1796559600123, "level": "info", "comp": "node", "msg": "config applied"}]}`, h: w.nodeLogs},
		{Method: "POST", Path: "/nodes/{id}/token", Group: "Nodes", Title: "New install command", Auth: admin,
			Desc:   "A fresh install command, valid 30 minutes. Running it on a server makes that server this node; a node joined before is replaced and its old certificate stops working.",
			Params: []param{idParam}, Returns: `{"install": "f=$(mktemp) && curl … --join …", "install_docker": "docker run -d --name dns-ui … -e DNS_UI_JOIN='…' ghcr.io/kiarash-re/dns-ui:v0.2.0", "expires": 1796558000}`, h: w.nodeToken},
		{Method: "POST", Path: "/node/join", Group: "Nodes", Title: "Join (used by node.sh)", Auth: "node",
			Desc: "Called by a new node with its install token, not by API clients. The token's secret never travels: both sides prove they hold it with an HMAC of the request and of the answer.", h: w.nodeJoin},
		{Method: "POST", Path: "/node/mapl4", Group: "Nodes", Title: "Relay L4 mapping (used by Edge DNS nodes)", Auth: "node",
			Desc: "Called by an Edge DNS node with a timestamped X-Node-Relay request signature to install an L4 mapping on a target forwarding node.", Returns: okJSON, h: w.nodeMapL4Relay},
		{Method: "POST", Path: "/node/learn", Group: "Nodes", Title: "Relay learned client IP (used by Edge DNS nodes)", Auth: "node",
			Desc: "Called by an Edge DNS node with a timestamped X-Node-Relay request signature to propagate an auto-learned DoH/DoT client IP.", Returns: okJSON, h: w.nodeLearnRelay},
		{Method: "POST", Path: "/node/activate", Group: "Nodes", Title: "Relay on_hold client activation (used by Edge DNS nodes)", Auth: "node",
			Desc: "Called by an Edge DNS node with a timestamped X-Node-Relay request signature when an on_hold client sends its first DNS query.", Returns: okJSON, h: w.nodeActivateRelay},

		// ---- xray tunnel ----
		{Method: "GET", Path: "/xray", Group: "Xray tunnel", Title: "Xray state and settings", Auth: admin,
			Desc:    "Live status of the managed Xray-core process, TUN interface, outbounds, subscriptions and settings.",
			Returns: `{"status": {"installed": true, "version": "v25.3.6", "running": true, "active_tag": "de-reality", "tun_name": "xray0", "tun_up": true}, "settings": {...}}`,
			h:       w.xrayState},
		{Method: "PUT", Path: "/xray/settings", Group: "Xray tunnel", Title: "Update Xray settings", Auth: admin,
			Desc: "Updates TUN, SOCKS5, mirror URL, failover and kill-switch settings. Send only the fields to change.",
			Params: []param{
				p("enabled", "body", "boolean", false, "turn Xray-core tunnel on or off"),
				p("mirror_url", "body", "string", false, "optional GitHub mirror prefix or proxy URL for downloads"),
				p("tun_name", "body", "string", false, "TUN interface name (default xray0)"),
				p("tun_addr", "body", "string", false, "TUN interface CIDR (default 172.19.0.1/30)"),
				p("tun_mtu", "body", "integer", false, "TUN MTU (default 1500)"),
				p("socks_port", "body", "integer", false, "local SOCKS5 port (default 10808)"),
				p("active_tag", "body", "string", false, "active outbound tag or \"auto\""),
				p("failover", "body", "boolean", false, "automatically switch to a healthy backup outbound on failure"),
				p("failover_interval_sec", "body", "integer", false, "seconds between failover health checks"),
				p("failover_test_url", "body", "string", false, "HTTP URL used for delay and failover checks"),
				p("kill_switch", "body", "boolean", false, "fail closed instead of falling back to direct if Xray is down"),
				p("log_level", "body", "string", false, "none, error, warning, info or debug"),
			},
			Body: `{"enabled": true, "tun_name": "xray0", "failover": true, "kill_switch": false}`, Returns: `{"status": {...}, "settings": {...}}`,
			h: w.xrayPutSettings},
		{Method: "POST", Path: "/xray/start", Group: "Xray tunnel", Title: "Start Xray-core", Auth: admin,
			Desc: "Enables and starts Xray-core with TUN policy routing.", Returns: `{"running": true, "version": "v25.3.6"}`,
			h: withPath("action", "start", w.xrayAction)},
		{Method: "POST", Path: "/xray/stop", Group: "Xray tunnel", Title: "Stop Xray-core", Auth: admin,
			Desc: "Stops Xray-core and removes TUN policy routing rules.", Returns: `{"running": false}`,
			h: withPath("action", "stop", w.xrayAction)},
		{Method: "POST", Path: "/xray/restart", Group: "Xray tunnel", Title: "Restart Xray-core", Auth: admin,
			Desc: "Regenerates config.json and restarts Xray-core.", Returns: `{"running": true}`,
			h: withPath("action", "restart", w.xrayAction)},
		{Method: "GET", Path: "/xray/logs", Group: "Xray tunnel", Title: "Xray logs", Auth: admin,
			Desc:    "Recent stdout/stderr lines captured from Xray-core.",
			Params:  []param{p("n", "query", "integer", false, "number of lines, up to 500 (default 200)")},
			Returns: `{"lines": [{"ts": 1796559600123, "line": "[dns-ui] TUN xray0 ready"}]}`,
			h:       w.xrayLogs},
		{Method: "GET", Path: "/xray/versions", Group: "Xray tunnel", Title: "List Xray-core releases", Auth: admin,
			Desc:    "Fetches available Xray-core releases from GitHub (using mirror_url if set).",
			Params:  []param{p("mirror", "query", "string", false, "optional override mirror or proxy URL")},
			Returns: `{"installed": true, "current": "v25.3.6", "releases": [{"tag": "v25.3.6", "asset_name": "Xray-linux-64.zip"}]}`,
			h:       w.xrayVersions},
		{Method: "POST", Path: "/xray/versions/install", Group: "Xray tunnel", Title: "Install Xray-core version", Auth: admin,
			Desc:   "Downloads, verifies and installs the requested Xray-core version (or \"latest\").",
			Params: []param{p("version", "body", "string", false, "release tag like v25.3.6 or latest"), p("mirror", "body", "string", false, "optional mirror/proxy URL")},
			Body:   `{"version": "latest"}`, Returns: `{"ok": true, "version": "v25.3.6", "status": {...}}`,
			h: w.xrayInstallVersion},
		{Method: "POST", Path: "/xray/versions/upload", Group: "Xray tunnel", Title: "Upload Xray-core binary", Auth: admin, Upload: true,
			Desc:    "Uploads an official Xray-core .zip archive or raw xray binary, verifies it and installs it.",
			Params:  []param{p("file", "form", "file", true, "Xray .zip archive or xray binary")},
			Returns: `{"ok": true, "version": "v25.3.6", "status": {...}}`,
			h:       w.xrayUploadBinary},
		{Method: "POST", Path: "/xray/outbounds", Group: "Xray tunnel", Title: "Add Xray outbound", Auth: admin,
			Desc: "Adds an outbound from a share link (vless://, vmess://, trojan://, ss://, wireguard://) or raw Xray outbound JSON, validated with xray run -test.",
			Params: []param{
				p("name", "body", "string", false, "display name"),
				p("tag", "body", "string", false, "unique outbound tag"),
				p("uri", "body", "string", false, "share link URI"),
				p("raw_json", "body", "object", false, "raw Xray outbound JSON object"),
				p("enabled", "body", "boolean", false, ""),
				p("priority", "body", "integer", false, "lower numbers have higher priority for failover"),
			},
			Body: `{"name": "DE Reality", "uri": "vless://uuid@example.com:443?security=reality&sni=google.com&pbk=KEY#DE"}`, Returns: `{"id": "a1b2c3", "tag": "de-reality", "protocol": "vless"}`,
			h: w.xrayAddOutbound},
		{Method: "PUT", Path: "/xray/outbounds/{id}", Group: "Xray tunnel", Title: "Update Xray outbound", Auth: admin,
			Params: []param{p("id", "path", "string", true, "outbound id")},
			Body:   `{"name": "DE Reality", "enabled": true, "priority": 1}`, Returns: `{"id": "a1b2c3", "tag": "de-reality"}`,
			h: w.xrayUpdateOutbound},
		{Method: "DELETE", Path: "/xray/outbounds/{id}", Group: "Xray tunnel", Title: "Delete Xray outbound", Auth: admin,
			Params: []param{p("id", "path", "string", true, "outbound id")}, Returns: okJSON,
			h: w.xrayDeleteOutbound},
		{Method: "POST", Path: "/xray/outbounds/{id}/activate", Group: "Xray tunnel", Title: "Activate Xray outbound", Auth: admin,
			Desc:   "Sets this outbound as the active default outbound and reloads Xray.",
			Params: []param{p("id", "path", "string", true, "outbound id")}, Returns: `{"ok": true, "active_tag": "de-reality"}`,
			h: w.xrayActivateOutbound},
		{Method: "POST", Path: "/xray/outbounds/{id}/test", Group: "Xray tunnel", Title: "Test Xray outbound delay", Auth: admin,
			Params:  []param{p("id", "path", "string", true, "outbound id"), p("node_id", "query", "string", false, "local, all, or a numeric node id")},
			Returns: `{"id": "a1b2c3", "tag": "de-reality", "ok": true, "delay_ms": 142, "results": [...], "by_node": {"1": [...]}}`,
			h:       w.xrayTestOutbound},
		{Method: "POST", Path: "/xray/outbounds/test", Group: "Xray tunnel", Title: "Test all Xray outbounds", Auth: admin,
			Desc:    "Measures HTTP delay through every enabled outbound in parallel (on local, a specific node, or all online Xray nodes).",
			Params:  []param{p("node_id", "query", "string", false, "local, all, or a numeric node id")},
			Returns: `{"ok": true, "results": [{"id": "a1b2c3", "tag": "de-reality", "ok": true, "delay_ms": 142}], "by_node": {"1": [...]}}`,
			h:       w.xrayTestAll},
		{Method: "POST", Path: "/xray/nodes/{id}/restart", Group: "Xray tunnel", Title: "Restart Xray on a node", Auth: admin,
			Desc:    "Restarts Xray-core on the specified local or remote Xray-enabled node.",
			Params:  []param{idParam},
			Returns: okJSON,
			h:       w.xrayNodeRestart},
		{Method: "GET", Path: "/xray/nodes/{id}/logs", Group: "Xray tunnel", Title: "Xray logs on a node", Auth: admin,
			Desc:    "Recent stdout/stderr lines captured from Xray-core on the specified local or remote node.",
			Params:  []param{idParam, p("n", "query", "integer", false, "number of lines, up to 500 (default 200)")},
			Returns: `{"lines": [{"ts": 1796559600123, "line": "[dns-ui] TUN xray0 ready"}]}`,
			h:       w.xrayNodeLogs},
		{Method: "POST", Path: "/xray/nodes/{id}/update", Group: "Xray tunnel", Title: "Update Xray-core on a node", Auth: admin,
			Desc:    "Installs or updates Xray-core to the requested version on the specified local or remote node.",
			Params:  []param{idParam, p("version", "body", "string", false, "release tag like v25.3.6 or latest"), p("mirror", "body", "string", false, "optional mirror/proxy URL")},
			Body:    `{"version": "latest"}`,
			Returns: okJSON,
			h:       w.xrayNodeUpdate},
		{Method: "POST", Path: "/xray/subscriptions", Group: "Xray tunnel", Title: "Add Xray subscription", Auth: admin,
			Params: []param{
				p("name", "body", "string", true, "subscription name"),
				p("url", "body", "string", true, "subscription URL"),
				p("enabled", "body", "boolean", false, ""),
				p("interval_h", "body", "integer", false, "hours between automatic syncs, 0 for manual only"),
				p("sync_now", "body", "boolean", false, "fetch links immediately after saving"),
			},
			Body: `{"name": "Main sub", "url": "https://example.com/sub", "interval_h": 24, "sync_now": true}`, Returns: `{"id": "sub1", "name": "Main sub"}`,
			h: w.xrayAddSub},
		{Method: "PUT", Path: "/xray/subscriptions/{id}", Group: "Xray tunnel", Title: "Update Xray subscription", Auth: admin,
			Params: []param{p("id", "path", "string", true, "subscription id")},
			Body:   `{"name": "Main sub", "enabled": true, "interval_h": 12}`, Returns: `{"id": "sub1", "name": "Main sub"}`,
			h: w.xrayUpdateSub},
		{Method: "DELETE", Path: "/xray/subscriptions/{id}", Group: "Xray tunnel", Title: "Delete Xray subscription", Auth: admin,
			Desc:   "Deletes the subscription and removes outbounds imported from it.",
			Params: []param{p("id", "path", "string", true, "subscription id")}, Returns: okJSON,
			h: w.xrayDeleteSub},
		{Method: "POST", Path: "/xray/subscriptions/{id}/sync", Group: "Xray tunnel", Title: "Sync Xray subscription", Auth: admin,
			Desc:   "Fetches the subscription URL now and refreshes its imported outbounds.",
			Params: []param{p("id", "path", "string", true, "subscription id")}, Returns: `{"id": "sub1", "last_count": 5}`,
			h: w.xraySyncSub},

		// ---- templates ----
		{Method: "GET", Path: "/templates", Group: "Templates", Title: "List plan templates", Auth: admin, AllowReseller: true,
			Desc: "Reusable commercial plan templates (filtered to allowed groups for resellers).", Returns: `[{"id": 1, "name": "Monthly 50GB", "limit_gb": 50, "speed_mbps": 2, "duration_days": 30, "reset": "month", "all_groups": true, "group_ids": [], "max_devices": 3, "on_hold_default": false}]`, h: w.listTemplates},
		{Method: "GET", Path: "/templates/{id}", Group: "Templates", Title: "Get a plan template", Auth: admin, AllowReseller: true, Params: []param{idParam},
			Returns: `{"id": 1, "name": "Monthly 50GB", "limit_gb": 50, "speed_mbps": 2, "duration_days": 30}`, h: w.getTemplate},
		{Method: "POST", Path: "/templates", Group: "Templates", Title: "Create a plan template", Auth: admin,
			Body:    `{"name": "Monthly 50GB", "limit_gb": 50, "speed_mbps": 2, "duration_days": 30, "reset": "month", "all_groups": true, "group_ids": [], "max_devices": 3, "on_hold_default": false}`,
			Returns: `{"id": 1, "name": "Monthly 50GB"}`, h: w.saveTemplate},
		{Method: "PUT", Path: "/templates/{id}", Group: "Templates", Title: "Update a plan template", Auth: admin, Params: []param{idParam},
			Body:    `{"name": "Monthly 50GB", "limit_gb": 50, "speed_mbps": 2, "duration_days": 30, "reset": "month", "all_groups": true, "group_ids": [], "max_devices": 3, "on_hold_default": false}`,
			Returns: `{"id": 1, "name": "Monthly 50GB"}`, h: w.saveTemplate},
		{Method: "DELETE", Path: "/templates/{id}", Group: "Templates", Title: "Delete a plan template", Auth: admin, Params: []param{idParam}, Returns: okJSON, h: w.deleteTemplate},

		// ---- clients ----
		{Method: "GET", Path: "/clients", Group: "Clients", Title: "List clients", Auth: admin, AllowReseller: true,
			Desc: "Returns a page of clients when either page or limit is supplied. Otherwise preserves the array response.",
			Params: []param{p("page", "query", "integer", false, "first page is 1"), p("limit", "query", "integer", false, "default 50, maximum 200"),
				p("q", "query", "string", false, "case-insensitive substring in the name or IP/CIDR"), p("status", "query", "string", false, "all, active, on_hold, disabled, limited, throttled or expired"),
				p("sort", "query", "string", false, "name, name_desc, usage, usage_asc, newest or oldest")},
			Returns: `{"items":[` + clientJSON + `],"total":1,"page":1,"limit":50}`, h: w.listClients},
		{Method: "GET", Path: "/clients/export", Group: "Clients", Title: "Export clients", Auth: admin, AllowReseller: true,
			Desc: "Exports owned/filtered clients as CSV or JSON, optionally including portal links.", File: "text/csv or application/json",
			Params: []param{p("format", "query", "string", false, "csv (default) or json"), p("portal", "query", "boolean", false, "include portal_url column")}, h: w.exportClients},
		{Method: "POST", Path: "/clients/import", Group: "Clients", Title: "Import clients", Auth: admin, AllowReseller: true,
			Desc:    "Imports clients from CSV or JSON with optional dry-run preview, duplicate IP checks, template application and reseller quota enforcement.",
			Body:    `{"format": "csv", "data": "name,ips,limit_gb\nAlice,198.51.100.10,50", "dry_run": true, "template_id": 0}`,
			Returns: `{"dry_run": true, "valid": 1, "conflicts": [], "errors": []}`, h: w.importClients},
		{Method: "POST", Path: "/clients/bulk", Group: "Clients", Title: "Bulk client actions", Auth: admin, AllowReseller: true,
			Desc: "Applies enable, disable, delete, resetusage, extenddays, setgroups or applytemplate to multiple clients at once.",
			Body: `{"ids": [1, 2], "action": "extenddays", "days": 30}`, Returns: `{"ok": true, "affected": 2}`, h: w.bulkClients},
		{Method: "GET", Path: "/clients/{id}", Group: "Clients", Title: "Get a client", Auth: admin, AllowReseller: true, Params: []param{idParam}, Returns: clientJSON, h: w.getClient},
		{Method: "POST", Path: "/clients", Group: "Clients", Title: "Add a client", Auth: admin, AllowReseller: true,
			Params: []param{
				p("name", "body", "string", true, ""), p("enabled", "body", "boolean", false, ""),
				p("status", "body", "string", false, "active, on_hold or disabled"),
				p("on_hold_days", "body", "integer", false, "days to activate for on first DNS/portal activity when status is on_hold"),
				p("template_id", "body", "integer", false, "optional template to apply"),
				p("ips", "body", "string[]", true, "IP addresses or ranges (198.51.100.0/24); one IP belongs to one client"),
				p("all_groups", "body", "boolean", false, "use every DNS group (also when groups is empty)"),
				p("groups", "body", "integer[]", false, "the DNS groups it may use"),
				p("limit_gb", "body", "number", false, "data per period, 0 for no limit"),
				p("speed_mbps", "body", "number", false, "speed after the limit, 0 to block until the period ends"),
				p("reset", "body", "string", false, "when usage starts again: never, month (default), week or day"),
				p("expires", "body", "string", false, "last day, like 2027-03-01; empty for never"),
				p("max_devices", "body", "integer", false, "max auto-learned DoH/DoT device IPs (1 to 100, default 3)"),
			},
			Body:    `{"name": "Office", "enabled": true, "ips": ["198.51.100.7"], "all_groups": false, "groups": [3, 5], "limit_gb": 50, "speed_mbps": 2, "reset": "month", "expires": "2027-03-01"}`,
			Returns: clientJSON, h: w.saveClient},
		{Method: "PUT", Path: "/clients/{id}", Group: "Clients", Title: "Change a client", Auth: admin, AllowReseller: true, Desc: "Replaces the client's settings: send every field, as GET /clients/{id} gives it. Usage is kept.",
			Params: []param{idParam}, Body: `{"name": "Office", "enabled": true, "ips": ["198.51.100.7", "198.51.100.8"], "all_groups": true, "limit_gb": 0, "speed_mbps": 0, "reset": "never", "expires": ""}`, Returns: clientJSON, h: w.saveClient},
		{Method: "PATCH", Path: "/clients/{id}", Group: "Clients", Title: "Turn a client on or off", Auth: admin, AllowReseller: true, Params: []param{idParam, p("enabled", "body", "boolean", true, "")}, Body: `{"enabled": false}`, Returns: clientJSON, h: w.toggleClient},
		{Method: "DELETE", Path: "/clients/{id}", Group: "Clients", Title: "Delete a client", Auth: admin, AllowReseller: true, Desc: "Its IPs can no longer use the resolver.", Params: []param{idParam}, Returns: okJSON, h: w.deleteClient},
		{Method: "POST", Path: "/clients/{id}/reset", Group: "Clients", Title: "Reset usage", Auth: admin, AllowReseller: true, Desc: "Sets the client's used data to zero and starts a new period.", Params: []param{idParam}, Returns: clientJSON, h: w.resetClient},
		{Method: "POST", Path: "/clients/{id}/key", Group: "Clients", Title: "Client portal registration key", Auth: admin, AllowReseller: true,
			Desc:   "Returns (or rotates when rotate=true) the client's self-registration key and public PWA link.",
			Params: []param{idParam, p("rotate", "body", "boolean", false, "generate a new key, revoking the old link")},
			Body:   `{"rotate": false}`, Returns: `{"auth_key": "…", "portal_url": "https://panel.example.com:2053/connect#…"}`, h: w.clientAuthKey},

		// ---- logs ----
		{Method: "GET", Path: "/logs/info", Group: "Logs", Title: "Log storage", Auth: admin, Desc: "Database engine, pooling, size, compression, free disk, growth per month, row counts, dropped entries and warnings of the last 24 hours.",
			Returns: `{"retention": true, "size": 734003200, "free": 21474836480, "per_month": 2202009600, "dns": 1834420, "conn": 52311, "audit": 412, "sys_warn": 2, "dropped": 0, "db_engine": "timescaledb", "pgbouncer": false, "hypertables": 5, "chunks": 12, "compression_before_bytes": 524288000, "compression_after_bytes": 62914560}`, h: w.logInfo},
		{Method: "GET", Path: "/logs/live", Group: "Logs", Title: "Live DNS queries", Auth: admin, Desc: "The newest DNS queries, oldest first. Call again with after set to the last id to get only new ones.",
			Params:  []param{p("after", "query", "integer", false, "id of the last query you have"), p("n", "query", "integer", false, "how many, up to 2000 (default 500)")},
			Returns: `[{"id": 99120, "ts": 1796559600123, "client": "198.51.100.7", "cc": "IR", "name": "www.netflix.com", "type": 1, "type_name": "A", "group_id": 3, "node_id": 2, "layer": 1, "layer_name": "L7", "rcode": 0, "rcode_name": "NOERROR", "cache": false, "answer": "203.0.113.11", "ms": 3, "proto": "udp"}]`, h: w.logLive},
		{Method: "POST", Path: "/logs/{kind}/list", Group: "Logs", Title: "Search logs", Auth: admin,
			Desc:    "One page of log rows, newest first. For the next page send before = next from the last answer, or an offset.",
			Params:  []param{kind, filter, p("limit", "body", "integer", false, "rows per page"), p("before", "body", "integer", false, "next from the previous page"), p("offset", "body", "integer", false, "rows to skip"), p("count", "body", "boolean", false, "also count every matching row (total, capped)")},
			Body:    `{"filter": {"f": [{"k": "cc", "vals": ["IR"]}, {"k": "mode", "vals": ["L7"]}], "text": "netflix", "from": 1796473200, "to": 0}, "limit": 50, "count": true}`,
			Returns: `{"rows": [...], "next": 99021, "total": 1203, "capped": false}`, h: w.logList},
		{Method: "POST", Path: "/logs/{kind}/values", Group: "Logs", Title: "Values of a field", Auth: admin, Desc: "The values of one field with how often each appears, for the given filter (as in the Logs page filter menu).",
			Params: []param{kind, p("field", "body", "string", true, "a filter field, like cc or client"), filter}, Body: `{"field": "cc", "filter": {"f": [], "text": ""}}`, Returns: `[{"v": "IR", "n": 18201}, {"v": "DE", "n": 311}]`, h: w.logValues},
		{Method: "POST", Path: "/logs/{kind}/summary", Group: "Logs", Title: "Summary", Auth: admin, Desc: "Counts behind the summary line of the Logs page, for the given filter.",
			Params: []param{kind, filter}, Body: `{"filter": {"f": [{"k": "node", "vals": ["2"]}]}}`, Returns: `{"rows": 1203, ...}`, h: w.logSummary},
		{Method: "POST", Path: "/logs/{kind}/export", Group: "Logs", Title: "Export logs", Auth: admin, Desc: "Every matching row as a CSV or JSON file.", File: "text/csv or application/json",
			Params: []param{kind, filter, p("format", "body", "string", false, "csv (default) or json")}, Body: `{"filter": {"f": [{"k": "cc", "vals": ["IR"]}]}, "format": "csv"}`, h: w.logExport},
		{Method: "GET", Path: "/logs/audit", Group: "Logs", Title: "Audit log", Auth: admin, Desc: "Sign-ins and every change, newest first. For the next page send before = next.",
			Params:  []param{p("limit", "query", "integer", false, "up to 5000 (default 50)"), p("before", "query", "integer", false, "next from the previous page"), p("kind", "query", "string", false, "login, change, backup, node or system"), p("q", "query", "string", false, "text in the event, details or IP")},
			Returns: `{"rows": [{"id": 412, "ts": 1796559600, "kind": "change", "event": "DNS group added", "details": "Games, L4", "ip": "198.51.100.7", "cc": "IR", "result": "saved"}], "next": 362, "counts": {...}}`, h: w.auditList},
		{Method: "GET", Path: "/logs/sys", Group: "Logs", Title: "System log", Auth: admin, Desc: "The program's own log, newest first. For the next page send before = next.",
			Params:  []param{p("limit", "query", "integer", false, "up to 5000 (default 50)"), p("before", "query", "integer", false, "next from the previous page"), p("level", "query", "string", false, "info, warn or error"), p("comp", "query", "string", false, "component, like dns, panel or node:node-nl"), p("q", "query", "string", false, "text in the message")},
			Returns: `{"rows": [{"id": 9120, "ts": 1796559600123, "level": "info", "comp": "node:node-nl", "msg": "config applied version=..."}], "next": 9070, "counts": {...}, "comps": ["dns", "panel", ...]}`, h: w.sysList},

		// ---- settings ----
		{Method: "GET", Path: "/settings", Group: "Settings", Title: "All settings", Auth: admin, Desc: "Every settings section, the certificate in use and the account. Secrets come back as ********; send that value back to keep a secret unchanged.",
			Returns: `{"general": {...}, "ssl": {...}, "cert": {...}, "dns": {...}, "geo": {...}, "telegram": {...}, "api": {"enabled": true}, "update": {...}, "account": {"username": "admin", "totp": true}, "base_url": "https://panel.example.com:2053/secret/", "server_ip": "203.0.113.10", "version": "v0.2.0", "built": "2026-12-06T10:37:07Z"}`, h: w.getSettings},
		section("general", "General settings", "Changing the port, the path or the listen IP restarts the web server: the answer then has the new address in redirect.",
			[]param{
				p("port", "body", "integer", false, "panel port"), p("path", "body", "string", false, "panel path, starts and ends with / (letters, digits and . _ ~ - /)"),
				p("listen_ip", "body", "string", false, "address the panel listens on, empty for all"), p("domain", "body", "string", false, "the panel's address: a domain like panel.example.com or an IP address, used for SSL and node links"),
				p("whitelist", "body", "boolean", false, "only clients may use the resolver"), p("public_limit_gb", "body", "number", false, "public mode: data per IP and month, 0 for no limit"),
				p("public_speed_mbps", "body", "number", false, "public mode: speed after that limit"), p("retention", "body", "boolean", false, "delete logs older than one month"),
				p("client_portal", "body", "boolean", false, "enable the public client IP self-registration PWA"), p("portal_path", "body", "string", false, "public path of the portal, like /connect"),
			}, `{"whitelist": true, "retention": true}`),
		section("ssl", "SSL", "The panel's certificate, also used by DNS over TLS and HTTPS, for the address in general.domain. An IP address gets a short-lived Let's Encrypt certificate (about 6 days) that renews on its own; it needs http, not cf. Then call POST /ssl/obtain.",
			[]param{
				p("method", "body", "string", false, "none, http (Let's Encrypt, HTTP-01), cf (Let's Encrypt, Cloudflare DNS) or custom (your files)"),
				p("email", "body", "string", false, "Let's Encrypt account email (optional)"), p("http_port", "body", "integer", false, "port for HTTP-01 (default 80)"),
				p("cf_token", "body", "string", false, "Cloudflare API token (secret)"), p("cert_path", "body", "string", false, "custom: certificate file"), p("key_path", "body", "string", false, "custom: key file"),
				p("auto_renew", "body", "boolean", false, "renew Let's Encrypt certificates on their own"),
			}, `{"method": "cf", "email": "admin@example.com", "cf_token": "********", "auto_renew": true}`),
		section("dns", "DNS server settings", "Listeners, upstream servers, cache and the TTL of forwarded answers. The DNS server and DoH restart with them.",
			[]param{
				p("listeners", "body", "object[]", false, `every listener: {"proto": "udp", "tcp", "dot", "doh" or "doq", "ip": "0.0.0.0", "port": 53, "path": "/dns-query" (doh), "enabled": true}; doh port 0 is the panel port`),
				p("upstreams", "body", "string[]", false, "like 9.9.9.9, tls://8.8.8.8 or https://1.1.1.1/dns-query"),
				p("cache", "body", "boolean", false, ""), p("ttl", "body", "integer", false, "TTL of forwarded answers in seconds (1 to 86400)"),
				p("global_bypass_domains", "body", "string[]", false, "domain rules that always bypass proxy groups"),
				p("bypass_guard_enabled", "body", "boolean", false, "require download evidence for recommendations and policy review for new global bypass rules"),
				p("auto_learn_ttl_h", "body", "integer", false, "hours an auto-learned DoH/DoT client IP stays active (1 to 168, default 6)"),
			}, `{"upstreams": ["https://1.1.1.1/dns-query", "tls://8.8.8.8"], "cache": true, "ttl": 60}`),
		section("geo", "Geo file settings", "", []param{p("interval_h", "body", "integer", false, "hours between update checks, 0 for never")}, `{"interval_h": 24}`),
		section("telegram", "Telegram", "Alerts and backups through a Telegram bot. POST /telegram/test checks them.",
			[]param{
				p("enabled", "body", "boolean", false, ""), p("token", "body", "string", false, "bot token (secret)"), p("chat_id", "body", "string", false, "admin chat ID"),
				p("via", "body", "integer", false, "0 to reach Telegram directly, -1 for the panel's local Xray, or a node id whose Layer 7 forwards it"),
				p("notify", "body", "object", false, `{"login": true, "failed_login": true, "node_down": true, "cert_expiry": true}`),
				p("backup", "body", "boolean", false, "send backups"), p("backup_interval_h", "body", "integer", false, "hours between backups"),
				p("backup_password", "body", "string", false, "encrypts the backups (secret)"),
			}, `{"enabled": true, "token": "123456:ABC...", "chat_id": "11223344", "backup": true, "backup_interval_h": 24, "backup_password": "********"}`),
		section("api", "API, MCP and Prometheus settings", "When API is off every token is refused (sessions still work). MCP exposes tools, resources and prompts over Streamable HTTP at POST /api/v1/mcp and defaults to off + read-only. Prometheus /metrics requires a superadmin Bearer token when enabled.",
			[]param{
				p("enabled", "body", "boolean", false, "enable REST API tokens"),
				p("mcp_enabled", "body", "boolean", false, "enable the MCP server endpoint at POST /api/v1/mcp"),
				p("mcp_read_only", "body", "boolean", false, "restrict MCP to read-only tools (default true)"),
				p("metrics_enabled", "body", "boolean", false, "enable Prometheus GET /metrics with superadmin Bearer auth"),
			}, `{"enabled": true, "mcp_enabled": true, "mcp_read_only": true, "metrics_enabled": false}`),
		section("update", "Update settings", "", []param{p("nodes_too", "body", "boolean", false, "update the nodes after the panel"), p("check_daily", "body", "boolean", false, "look for a new release every day")}, `{"nodes_too": true, "check_daily": true}`),

		// ---- DNS server ----
		{Method: "GET", Path: "/dns", Group: "DNS server", Title: "DNS server state", Auth: admin, Desc: "Whether it runs, since when, each listener with any error, the queries answered and the cache size.",
			Returns: `{"running": true, "since": 1796556000, "stopped": false, "listeners": [{"proto": "udp", "ip": "0.0.0.0", "port": 53, "enabled": true, "up": true}], "queries": 1834420, "cache": 9120}`, h: w.dnsStatus},
		dnsAction("start", "Start the DNS server", "Starts it after a stop."),
		dnsAction("stop", "Stop the DNS server", "Clients get no answers until it starts again; it stays stopped across restarts."),
		dnsAction("restart", "Restart the DNS server", "Opens every listener again."),
		{Method: "POST", Path: "/dns/lookup", Group: "DNS server", Title: "Diagnostic DNS lookup", Auth: admin,
			Desc: "Runs a diagnostic DNS query against the panel's DNS server or a remote Edge DNS node and shows the matched group, layer and answers.",
			Params: []param{
				p("name", "body", "string", true, "domain name to resolve"),
				p("type", "body", "string", false, "record type: A (default), AAAA, CNAME, TXT"),
				p("node_id", "body", "integer", false, "0 or local node id for panel DNS, or remote Edge DNS node id"),
				p("client", "body", "string", false, "optional simulated client IP"),
			},
			Body:    `{"name": "netflix.com", "type": "A", "node_id": 0}`,
			Returns: `{"name": "netflix.com", "type": "A", "rcode": "NOERROR", "answers": ["203.0.113.11"], "group": "Streaming", "group_id": 3, "node_id": 2, "layer": "L7", "ms": 2}`,
			h:       w.dnsLookup},
		{Method: "POST", Path: "/dns/flush", Group: "DNS server", Title: "Flush DNS cache", Auth: admin,
			Desc:    "Clears the upstream DNS cache on the panel and all online Edge DNS nodes.",
			Returns: okJSON,
			h:       w.dnsFlush},

		// ---- SSL, geo files, backup, Telegram ----
		{Method: "POST", Path: "/ssl/obtain", Group: "Settings", Title: "Get the certificate", Auth: admin, Desc: "Gets a Let's Encrypt certificate (or loads the custom files) with the SSL settings. Takes up to 3 minutes. reload: the panel moved to https.",
			Returns: `{"ok": true, "cert": {"domain": "panel.example.com", "issuer": "Let's Encrypt", "expires": 1804300000, "days": 89, "valid": true, "short": false}, "reload": true}`, h: w.sslObtain},
		{Method: "GET", Path: "/geo", Group: "Settings", Title: "Geo files", Auth: admin, Desc: "The geosite.dat and geoip.dat in use: release, sizes and whether they came with the program (bundled) or from an update.",
			Returns: `{"version": "202612052203", "bundled": "202612052203", "from_disk": false, "sites": 1412, "site_size": 11706640, "ip_codes": 251, "ip_size": 16752043, "settings": {"interval_h": 24, "last_check": 1796556000}}`, h: w.geoInfo},
		{Method: "POST", Path: "/geo/update", Group: "Settings", Title: "Update the geo files", Auth: admin, Desc: "Downloads the newest release now and loads it live (nodes follow).", Returns: `{"version": "202612062205", "changed": true}`, h: w.geoUpdate},
		{Method: "GET", Path: "/backup", Group: "Backup", Title: "Download a backup", Auth: admin, Desc: "One .tar.zst file with the database (settings, groups, nodes, clients, logs), the certificate authority and the SSL files. Keep it safe: it holds the keys.", File: "application/zstd", h: w.backup},
		{Method: "POST", Path: "/restore", Group: "Backup", Title: "Restore a backup", Auth: admin, Upload: true,
			Desc:    "Replaces everything with a backup; the panel restarts with it. A backup Telegram sent in parts is given as every part, in any order.",
			Params:  []param{p("file", "form", "file", true, "the backup (repeat the field for each part)"), p("password", "form", "string", false, "for an encrypted backup")},
			Returns: okJSON, h: w.restore},
		{Method: "POST", Path: "/telegram/test", Group: "Settings", Title: "Test Telegram", Auth: admin, Desc: "Sends a test message, and a backup when backups are on.", Returns: okJSON, h: w.telegramTest},

		// ---- API tokens ----
		{Method: "GET", Path: "/tokens", Group: "API tokens", Title: "List tokens", Auth: admin, AllowReseller: true, Desc: "Only the last 4 characters of each token are kept.",
			Returns: `[{"id": 1, "name": "billing", "last4": "x9Qa", "created": 1796500000, "last_used": 1796559600, "expires": 0}]`, h: w.listTokens},
		{Method: "POST", Path: "/tokens", Group: "API tokens", Title: "New token", Auth: admin, AllowReseller: true, Desc: "The secret is shown in this answer only.",
			Params:  []param{p("name", "body", "string", true, ""), p("days", "body", "integer", false, "valid for this many days, 0 for no end")},
			Body:    `{"name": "billing", "days": 365}`,
			Returns: `{"token": {"id": 2, "name": "billing", "last4": "x9Qa", "created": 1796559600, "last_used": 0, "expires": 1828095600}, "secret": "dns-ui_…"}`, h: w.newToken},
		{Method: "DELETE", Path: "/tokens/{id}", Group: "API tokens", Title: "Revoke a token", Auth: admin, AllowReseller: true, Params: []param{idParam}, Returns: okJSON, h: w.deleteToken},

		// ---- admins & resellers ----
		{Method: "GET", Path: "/admins", Group: "Admins", Title: "List admins and resellers", Auth: admin,
			Desc:    "Superadmin only. Lists panel logins with quotas and live usage.",
			Returns: `[{"id": 1, "username": "admin", "role": "superadmin", "enabled": true, "client_count": 5, "allocated_gb": 250}]`, h: w.listAdmins},
		{Method: "POST", Path: "/admins", Group: "Admins", Title: "Create admin or reseller", Auth: admin,
			Body:    `{"username": "reseller1", "password": "strong password", "role": "reseller", "enabled": true, "max_clients": 50, "max_traffic_gb": 500, "allowed_group_ids": [1]}`,
			Returns: `{"id": 2, "username": "reseller1", "role": "reseller"}`, h: w.createAdmin},
		{Method: "PUT", Path: "/admins/{id}", Group: "Admins", Title: "Update admin or reseller", Auth: admin, Params: []param{idParam},
			Body:    `{"enabled": true, "max_clients": 100, "max_traffic_gb": 1000, "allowed_group_ids": [1, 2]}`,
			Returns: `{"id": 2, "username": "reseller1", "role": "reseller"}`, h: w.updateAdmin},
		{Method: "DELETE", Path: "/admins/{id}", Group: "Admins", Title: "Delete admin or reseller", Auth: admin, Params: []param{idParam}, Returns: okJSON, h: w.deleteAdmin},

		// ---- webhooks ----
		{Method: "GET", Path: "/webhooks", Group: "Webhooks", Title: "List webhooks", Auth: admin,
			Desc:    "Superadmin only. Secrets are never returned; has_secret indicates whether HMAC signing is configured.",
			Returns: `[{"id": 1, "name": "Sales bot", "url": "https://bot.example.com/hook", "has_secret": true, "enabled": true, "events": ["quota_reached", "expired"]}]`, h: w.listWebhooks},
		{Method: "POST", Path: "/webhooks", Group: "Webhooks", Title: "Create webhook", Auth: admin,
			Body:    `{"name": "Sales bot", "url": "https://bot.example.com/hook", "secret": "my-secret", "enabled": true, "events": ["quota_warning", "quota_reached", "expired", "activated_from_hold", "plan_renewed", "node_down", "xray_failover"]}`,
			Returns: `{"id": 1, "name": "Sales bot", "has_secret": true}`, h: w.saveWebhook},
		{Method: "PUT", Path: "/webhooks/{id}", Group: "Webhooks", Title: "Update webhook", Auth: admin, Params: []param{idParam},
			Body:    `{"name": "Sales bot", "url": "https://bot.example.com/hook", "enabled": true, "events": ["quota_reached"]}`,
			Returns: `{"id": 1, "name": "Sales bot", "has_secret": true}`, h: w.saveWebhook},
		{Method: "DELETE", Path: "/webhooks/{id}", Group: "Webhooks", Title: "Delete webhook", Auth: admin, Params: []param{idParam}, Returns: okJSON, h: w.deleteWebhook},
		{Method: "POST", Path: "/webhooks/{id}/test", Group: "Webhooks", Title: "Send test webhook", Auth: admin, Params: []param{idParam}, Returns: `{"ok": true, "status": 200}`, h: w.testWebhook},

		// ---- MCP server ----
		{Method: "POST", Path: "/mcp", Group: "MCP", Title: "MCP Streamable HTTP endpoint", Auth: public,
			Desc:    "Model Context Protocol (JSON-RPC 2.0) endpoint for AI clients (Claude, Cursor, Antigravity). Requires Authorization: Bearer <API token> (browser cookies are rejected) and both api.enabled and api.mcp_enabled turned on in Settings > API.",
			Body:    `{"jsonrpc": "2.0", "id": 1, "method": "tools/list"}`,
			Returns: `{"jsonrpc": "2.0", "id": 1, "result": {"tools": [...]}}`,
			h:       w.mcpEndpoint},

		// ---- update ----
		{Method: "GET", Path: "/update", Group: "Update", Title: "Update state", Auth: admin, Returns: `{"current": "v0.2.0", "built": "2026-12-06T10:37:07Z", "settings": {"nodes_too": true, "check_daily": true, "last_check": 1796556000, "latest": "v0.2.1", "latest_date": "2026-12-10", "notes": ["..."]}, "available": true, "docker": false}`, h: w.updateInfo},
		{Method: "POST", Path: "/update/check", Group: "Update", Title: "Look for an update", Auth: admin, Desc: "Asks GitHub for the newest release now.", Returns: `{"current": "v0.2.0", "settings": {...}, "available": true}`, h: w.updateCheck},
		{Method: "POST", Path: "/update/apply", Group: "Update", Title: "Update now", Auth: admin, Desc: "Makes a backup, downloads the new release, checks its SHA-256, swaps the binary and restarts (then the nodes, when nodes_too is on). A panel in Docker answers 409: pull the new image instead.", Returns: `{"ok": true, "steps": ["backup", "download", "verify", "restart"]}`, h: w.updateApply},

		// ---- account, panel ----
		{Method: "PUT", Path: "/account", Group: "Account", Title: "Change the account", Auth: admin, AllowReseller: true,
			Desc: "Username, password and two-factor sign-in. The current password is always needed. A change signs out every other session.",
			Params: []param{
				p("current", "body", "string", true, "the current password"), p("username", "body", "string", false, "new username"),
				p("password", "body", "string", false, "new password, 8 characters to 72 bytes"),
				p("totp", "body", "boolean", false, "true with secret and code turns two-factor sign-in on, false turns it off"),
				p("secret", "body", "string", false, "from POST /account/totp"), p("code", "body", "string", false, "a code the authenticator app shows for that secret"),
			},
			Body: `{"current": "old password", "password": "new long password"}`, Returns: okJSON, h: w.putAccount},
		{Method: "POST", Path: "/account/totp", Group: "Account", Title: "New two-factor secret", Auth: admin, AllowReseller: true, Desc: "A secret and its otpauth:// link for an authenticator app; turn it on with PUT /account.",
			Returns: `{"secret": "JBSWY3DPEHPK3PXP", "url": "otpauth://totp/DNS-UI:admin?secret=JBSWY3DPEHPK3PXP&issuer=DNS-UI"}`, h: w.totpSetup},
		{Method: "POST", Path: "/panel/restart", Group: "Account", Title: "Restart the panel", Auth: admin, Desc: "Restarts DNS-UI on the panel server (systemd starts it again in a few seconds).", Returns: okJSON, h: w.panelRestart},
		{Method: "GET", Path: "/docs", Group: "Account", Title: "This documentation", Auth: admin, AllowReseller: true, Desc: "Every API call, as JSON. The API page of the panel is made from it.", Returns: `{"version": "v0.2.0", "base": "https://panel.example.com:2053/secret/api/v1", "enabled": true, "routes": [{"method": "GET", "path": "/groups", ...}]}`, h: w.docs},
	}...)
}

// api registers the routes under /api/v1 (paths here are relative to the panel path).
func (w *webServer) api() http.Handler {
	m := http.NewServeMux()
	for _, rt := range w.routes() {
		h := rt.h
		if rt.Auth == "admin" {
			if !rt.AllowReseller {
				h = w.requireSuperadmin(h)
			}
			h = w.authed(h)
		}
		m.HandleFunc(rt.Method+" /api/v1"+rt.Path, h)
	}
	m.HandleFunc("/api/", func(rw http.ResponseWriter, r *http.Request) { writeErr(rw, 404, "no such API call") })
	return m
}

func (w *webServer) docs(rw http.ResponseWriter, r *http.Request) {
	rs := w.routes()
	writeJSON(rw, map[string]any{"version": version.Version, "base": strings.TrimSuffix(w.baseURL(r), "/") + "/api/v1",
		"enabled": config.LoadAPI(w.p.DB).Enabled, "routes": rs})
}

func (w *webServer) panelRestart(rw http.ResponseWriter, r *http.Request) {
	w.audit(r, "system", "Panel restarted", "", "ok")
	writeJSON(rw, map[string]bool{"ok": true})
	go func() { time.Sleep(300 * time.Millisecond); w.p.requestRestart() }()
}
