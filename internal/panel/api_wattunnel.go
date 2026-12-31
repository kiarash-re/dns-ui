package panel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/node"
	"github.com/Sir-MmD/dns-ui/internal/store"
	"github.com/Sir-MmD/dns-ui/internal/wattunnel"
)

func (w *webServer) wtRoutes() []route {
	var routes []route
	add := func(method, path, title, action string) {
		rt := route{Method: method, Path: path, Group: "WatTunnel", Auth: "admin", Title: title, Upload: action == "upload"}
		if strings.Contains(path, "{id}") {
			rt.Params = []param{idParam}
		}
		rt.h = func(rw http.ResponseWriter, r *http.Request) {
			if strings.Contains(path, "{id}") && pathID(r) <= 0 {
				writeErr(rw, 400, "invalid ID")
				return
			}
			result, err := w.wtAPI(rw, r, action)
			if method != "GET" {
				status := "ok"
				if err != nil {
					status = "failed"
				}
				w.audit(r, "wattunnel", title, fmt.Sprintf("%s %s id=%d", method, path, pathID(r)), status)
			}
			if err != nil {
				code := 400
				if errors.Is(err, store.ErrNotFound) {
					code = 404
				}
				if errors.Is(err, errWTConflict) {
					code = 409
				}
				if errors.Is(err, context.DeadlineExceeded) {
					code = 504
				}
				if t, ok := result.(*store.WatTunnel); ok && t != nil && len(t.DeployStages) > 0 {
					rw.Header().Set("Content-Type", "application/json")
					rw.WriteHeader(code)
					writeJSON(rw, map[string]any{"error": wtMCPKey.ReplaceAllString(wtRedact(err.Error(), t.PSK), "[redacted]"), "id": t.ID, "deploy_stages": t.DeployStages})
				} else {
					writeErr(rw, code, wtMCPKey.ReplaceAllString(err.Error(), "[redacted]"))
				}
				return
			}
			if result == nil {
				result = map[string]bool{"ok": true}
			}
			writeJSON(rw, result)
		}
		routes = append(routes, rt)
	}
	add("GET", "/wattunnel/overview", "WatTunnel overview", "overview")
	add("GET", "/wattunnel/capabilities", "Supported carriers, presets and features", "capabilities")
	add("GET", "/wattunnel/settings", "Read WatTunnel settings", "settings")
	add("PUT", "/wattunnel/settings", "Change WatTunnel settings", "settings")
	add("GET", "/wattunnel/core/status", "Check panel and node cores", "status")
	add("GET", "/wattunnel/core/releases", "List WatTunnel releases", "releases")
	add("POST", "/wattunnel/core/install", "Install WatTunnel core", "install")
	add("POST", "/wattunnel/core/upload", "Upload WatTunnel core", "upload")
	add("POST", "/wattunnel/core/rollback", "Roll back WatTunnel core", "rollback")
	add("POST", "/wattunnel/parse-uri", "Parse external WatTunnel URI", "parse-uri")
	add("GET", "/wattunnel/tunnels", "List managed tunnels", "list")
	add("POST", "/wattunnel/tunnels", "Create and provision WatTunnel", "create")
	add("GET", "/wattunnel/tunnels/{id}", "Read WatTunnel", "get")
	add("GET", "/wattunnel/tunnels/{id}/external-snippet", "Generate external WatTunnel exit snippet", "external-snippet")
	add("GET", "/wattunnel/tunnels/{id}/inspect", "Inspect WatTunnel runtime and configuration", "inspect")
	add("GET", "/wattunnel/tunnels/{id}/history", "Read WatTunnel runtime history", "history")
	add("POST", "/wattunnel/tunnels/{id}/carrier-toggle", "Toggle a WatTunnel carrier", "carrier-toggle")
	add("POST", "/wattunnel/tunnels/{id}/full-check", "Run all WatTunnel health checks", "full-check")
	add("PUT", "/wattunnel/tunnels/{id}", "Update and provision WatTunnel", "edit")
	add("DELETE", "/wattunnel/tunnels/{id}", "Remove WatTunnel", "delete")
	add("POST", "/wattunnel/tunnels/{id}/toggle", "Enable or disable WatTunnel", "toggle")
	add("POST", "/wattunnel/tunnels/{id}/restart", "Restart WatTunnel", "restart")
	add("POST", "/wattunnel/tunnels/{id}/test", "Verify WatTunnel connectivity and egress", "test")
	add("POST", "/wattunnel/tunnels/{id}/speedtest", "Test WatTunnel speed", "speedtest")
	add("GET", "/wattunnel/tunnels/{id}/logs", "Read WatTunnel logs", "logs")
	add("GET", "/wattunnel/exits", "List managed Exits and authorized Entries", "exits")
	add("POST", "/wattunnel/diagnostics", "Run WatTunnel diagnostics", "diagnostics")
	add("POST", "/wattunnel/benchmark", "Benchmark Edge transports", "benchmark")
	add("GET", "/nodes/{id}/wattunnel", "Read management WatTunnel", "mgmt")
	add("POST", "/nodes/{id}/wattunnel/apply", "Stage and verify management WatTunnel", "apply")
	add("POST", "/nodes/{id}/wattunnel/reconnect", "Reconnect management WatTunnel", "reconnect")
	add("POST", "/nodes/{id}/wattunnel/disconnect", "Switch to fallback and disconnect WatTunnel", "disconnect")
	add("DELETE", "/nodes/{id}/wattunnel", "Remove management WatTunnel", "remove")
	return routes
}

// Registered through the same superadmin-only dispatcher as the lifecycle tools.
func registerWTDiagnosticsMCP(register func(string, string, string, string, map[string]any, ...string)) {
	id := map[string]any{"type": "integer", "minimum": 1}
	side := map[string]any{"type": "string", "enum": []string{"entry", "exit"}, "default": "entry"}
	register("get_wattunnel_history", "Read the runtime history ring on Entry (panel for management) or Exit.", "GET", "history", map[string]any{
		"tunnel_id": id, "side": side,
	}, "tunnel_id")
	register("toggle_wattunnel_carrier", "Mute or unmute one carrier on a running tunnel.", "POST", "carrier-toggle", map[string]any{
		"tunnel_id": id, "side": side, "carrier": map[string]any{"type": "string", "minLength": 1, "maxLength": 64},
	}, "tunnel_id", "carrier")
	register("benchmark_wattunnel", "Probe Direct and Xray latency and run a WatTunnel exit probe and download on one Edge. Transfers traffic.", "POST", "benchmark", map[string]any{
		"edge_node_id": id, "tunnel_id": id,
		"xray_tag":   map[string]any{"type": "string", "description": "Enabled outbound tag. Defaults to the first enabled outbound."},
		"target_url": map[string]any{"type": "string", "description": "Public HTTPS URL for the Direct probe only, without credentials, query, or fragment."},
		"bytes":      map[string]any{"type": "integer", "minimum": 1 << 20, "maximum": 256 << 20, "default": 8 << 20, "description": "WatTunnel download budget, rounded down to whole MiB."},
	}, "edge_node_id")
}

func (w *webServer) wtAPI(rw http.ResponseWriter, r *http.Request, action string) (any, error) {
	p, ctx, id := w.p, r.Context(), pathID(r)
	switch action {
	case "capabilities":
		return map[string]any{"version": wattunnel.DefaultPinnedVersion, "commit": wattunnel.UpstreamCommit, "carriers": wattunnel.Carriers(), "presets": wattunnel.Presets(), "capability_matrix": wattunnel.CapabilityMatrix()}, nil
	case "overview":
		return p.wtOverview(ctx)
	case "exits":
		return p.wtExits(ctx)
	case "status":
		return p.wtCoreStatuses(ctx)
	case "settings", "releases":
		s, e := p.wtSettings()
		if e != nil {
			return nil, e
		}
		if action == "releases" {
			return wattunnel.ListReleases(ctx, s.Repo, s.Mirror)
		}
		if r.Method == "PUT" {
			if e = readJSON(r, &s); e != nil {
				return nil, e
			}
			if !wtVersion.MatchString(s.PinnedVersion) || !wtRepo.MatchString(s.Repo) || s.DefaultMTU < 1280 || s.DefaultMTU > 1420 {
				return nil, errors.New("use owner/repo, a pinned version and a default MTU of 1280..1420")
			}
			if s.Mirror != "" {
				u, e := url.Parse(s.Mirror)
				if e != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Scheme != "https" && u.Scheme != "socks5" && u.Scheme != "socks5h" && u.Scheme != "http" {
					return nil, errors.New("invalid or credential-bearing mirror")
				}
			}
			e = p.DB.PutJSON(config.KeyWatTunnel, s)
		}
		return s, e
	case "install", "upload", "rollback":
		return p.wtCoreAction(rw, r, action)
	case "parse-uri":
		var req struct {
			URI     string `json:"uri"`
			Wat1URI string `json:"wat1_uri"`
		}
		if err := readJSON(r, &req); err != nil {
			return nil, err
		}
		rawURI := req.URI
		if rawURI == "" {
			rawURI = req.Wat1URI
		}
		return ParseWat1URI(rawURI)
	case "list":
		return p.DB.ListWatTunnels(ctx)
	case "get":
		return p.DB.GetWatTunnel(ctx, id)
	case "external-snippet":
		t, err := p.DB.GetWatTunnel(ctx, id)
		if err != nil {
			return nil, err
		}
		if !t.IsExternalExit() {
			return nil, errors.New("external setup snippet is only available for external exit tunnels")
		}
		entryNode, _ := p.DB.Node(t.EntryNodeID)
		return BuildExternalExitSnippet(t, entryNode), nil
	case "history", "carrier-toggle":
		var req struct {
			Side    string `json:"side"`
			Carrier string `json:"carrier"`
		}
		// MCP forwards even GET arguments as a JSON body.
		if action == "carrier-toggle" || r.ContentLength > 0 {
			if err := readJSON(r, &req); err != nil {
				return nil, err
			}
		}
		if action == "history" && r.URL.Query().Has("side") {
			req.Side = r.URL.Query().Get("side")
		}
		if req.Side != "" && req.Side != "entry" && req.Side != "exit" {
			return nil, errors.New("side must be entry or exit")
		}
		if action == "carrier-toggle" {
			if err := wattunnel.ValidateCarrierID(req.Carrier); err != nil {
				return nil, err
			}
		}
		t, err := p.DB.GetWatTunnel(ctx, id)
		if err != nil {
			return nil, err
		}
		if t.IsExternalExit() && req.Side == "exit" {
			return nil, errors.New("external exit is unmanaged; use entry side")
		}
		if action == "history" {
			return p.wtHistory(ctx, t, req.Side)
		}
		return p.wtToggleCarrier(ctx, t, req.Side, req.Carrier)
	case "benchmark":
		var req wtBenchmarkRequest
		if err := readJSON(r, &req); err != nil {
			return nil, err
		}
		return p.benchmarkWT(ctx, req)
	case "inspect", "full-check":
		t, err := p.DB.GetWatTunnel(ctx, id)
		if err != nil {
			return nil, err
		}
		if action == "inspect" {
			if t.IsExternalExit() {
				return p.wtInspectExternal(ctx, t)
			}
			return p.wtInspect(ctx, t)
		}
		if t.IsExternalExit() {
			return p.wtFullCheckExternal(ctx, t), nil
		}
		return p.wtFullCheck(ctx, t), nil
	case "delete":
		return nil, p.DeleteTunnel(ctx, id, r.URL.Query().Get("force") == "1")
	case "logs":
		return p.wtLogs(ctx, id, r.URL.Query().Get("limit"))
	case "test", "diagnostics", "speedtest":
		var q wtDiagnostic
		if r.ContentLength != 0 {
			if e := readJSON(r, &q); e != nil {
				return nil, e
			}
		}
		if action != "diagnostics" {
			q.TunnelID, q.Type = id, action
		}
		if q.TunnelID > 0 {
			if t, err := p.DB.GetWatTunnel(ctx, q.TunnelID); err == nil && t.IsExternalExit() {
				return p.diagnoseExternalWT(ctx, t, q)
			}
		}
		return p.diagnoseWT(ctx, q)
	case "mgmt":
		return p.GetNodeMgmtWatTunnel(ctx, id)
	case "apply":
		var req struct {
			store.NodeWTMgmtConfig
			Config *store.NodeWTMgmtConfig `json:"config"`
		}
		if e := readJSON(r, &req); e != nil {
			return nil, e
		}
		if req.Config != nil {
			req.NodeWTMgmtConfig = *req.Config
		}
		return p.ApplyNodeMgmtWatTunnel(ctx, id, req.NodeWTMgmtConfig)
	case "reconnect":
		return p.ReconnectNodeMgmtWatTunnel(ctx, id)
	case "disconnect", "remove":
		req := greFallbackRequest{FallbackMode: r.URL.Query().Get("fallback_mode"), MgmtXrayTag: r.URL.Query().Get("mgmt_xray_tag")}
		if r.ContentLength != 0 {
			if e := readJSON(r, &req); e != nil {
				return nil, e
			}
		}
		if action == "remove" {
			return nil, p.DeleteNodeMgmtWatTunnel(ctx, id, req)
		}
		return nil, p.DisconnectNodeMgmtWatTunnel(ctx, id, req)
	case "create", "edit", "toggle", "restart":
		return p.mutateWT(r, id, action)
	}
	return nil, store.ErrNotFound
}

var wtVersion = regexp.MustCompile(`^v?[0-9]+\.[0-9]+\.[0-9]+([-+][A-Za-z0-9_.-]+)?$`)
var wtRepo = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]*/[A-Za-z0-9][A-Za-z0-9_.-]*$`)

func (p *Panel) wtCoreAction(rw http.ResponseWriter, r *http.Request, action string) (any, error) {
	ctx := r.Context()
	s, err := p.wtSettings()
	if err != nil {
		return nil, err
	}
	var req struct {
		Target  string `json:"target"`
		NodeID  int64  `json:"node_id"`
		Version string `json:"version"`
		SHA256  string `json:"sha256"`
	}
	var image io.Reader
	if action == "upload" {
		r.Body = http.MaxBytesReader(rw, r.Body, (128<<20)+(1<<20))
		image = r.Body
		if strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/form-data") {
			if err = r.ParseMultipartForm(4 << 20); err != nil {
				return nil, err
			}
			defer r.MultipartForm.RemoveAll()
			f, _, e := r.FormFile("file")
			if e != nil {
				return nil, e
			}
			defer f.Close()
			image = f
		}
		req.SHA256 = r.Header.Get("X-WatTunnel-SHA256")
		if req.SHA256 == "" {
			req.SHA256 = r.FormValue("sha256")
		}
	} else if r.ContentLength != 0 {
		if err = readJSON(r, &req); err != nil {
			return nil, err
		}
	}
	if id := r.FormValue("node_id"); id != "" {
		req.NodeID, err = strconv.ParseInt(id, 10, 64)
		if err != nil {
			return nil, errors.New("invalid node ID")
		}
	}
	if req.Target == "" {
		req.Target = r.FormValue("target")
	}
	if req.NodeID < 0 || req.Target == "panel" && req.NodeID != 0 || req.Target != "" && req.Target != "panel" && ((req.Target != "node" && req.Target != "node_id") || req.NodeID == 0) {
		return nil, errors.New("choose panel or a positive node_id")
	}
	if req.Version == "" {
		req.Version = s.PinnedVersion
	}
	if action == "install" && !wtVersion.MatchString(req.Version) {
		return nil, errors.New("a pinned WatTunnel version is required")
	}
	p.wtMu.Lock()
	defer p.wtMu.Unlock()
	h, err := p.wtHost(req.NodeID)
	if err != nil {
		return nil, err
	}
	if !h.n.Local {
		switch action {
		case "upload":
			return h.client.UploadWatTunnelCore(ctx, image, req.SHA256)
		case "rollback":
			return h.client.RollbackWatTunnelCore(ctx)
		default:
			return h.client.InstallWatTunnelCore(ctx, node.WatTunnelInstallRequest{Repo: s.Repo, Version: req.Version, Mirror: s.Mirror})
		}
	}
	switch action {
	case "upload":
		data, e := io.ReadAll(io.LimitReader(image, (128<<20)+1))
		if e != nil {
			return nil, e
		}
		_, err = p.WatTunnel.InstallUploaded(data, req.SHA256)
	case "rollback":
		_, err = p.WatTunnel.RollbackBinary()
	default:
		_, err = p.WatTunnel.InstallVersion(ctx, s.Repo, req.Version, s.Mirror)
	}
	return p.WatTunnel.CoreStatus(), err
}

// Copy only editable fields. API round trips cannot replace keys, slots,
// runtime state, ownership or applied revisions.
func wtEdit(r *http.Request, t *store.WatTunnel) (bool, error) {
	bodyBytes, err := io.ReadAll(io.LimitReader(r.Body, (1<<20)+1))
	if err != nil {
		return false, err
	}
	if len(bodyBytes) > 1<<20 {
		return false, errors.New("request body too large")
	}
	var rawKeys map[string]json.RawMessage
	if err := json.Unmarshal(bodyBytes, &rawKeys); err != nil {
		return false, errors.New("invalid JSON")
	}
	in := struct {
		store.WatTunnel
		LegOverrides    json.RawMessage `json:"per_leg_ports"`
		AutoEnable      bool            `json:"auto_enable"`
		AutoEnableRoles bool            `json:"auto_enable_roles"`
		Wat1URI         string          `json:"wat1_uri"`
	}{WatTunnel: *t}
	// encoding/json merges objects into existing maps, even on a failed decode.
	in.PerLegPorts = maps.Clone(t.PerLegPorts)
	if err := json.Unmarshal(bodyBytes, &in); err != nil {
		return false, errors.New("invalid JSON")
	}

	curExitMode := strings.ToLower(strings.TrimSpace(t.ExitMode))
	if curExitMode == "" {
		curExitMode = store.WTExitModeManaged
	}
	newExitMode := strings.ToLower(strings.TrimSpace(in.ExitMode))
	if newExitMode == "" {
		newExitMode = curExitMode
	}

	var parsedURI *ParsedWat1
	if strings.TrimSpace(in.Wat1URI) != "" {
		parsedURI, err = ParseWat1URI(in.Wat1URI)
		if err != nil {
			return false, err
		}
		if t.ID != 0 && curExitMode != store.WTExitModeExternal {
			return false, errors.New("wat1_uri is only supported for external exit tunnels")
		}
		if rawKeys["exit_mode"] != nil && newExitMode != store.WTExitModeExternal {
			return false, errors.New("wat1_uri requires external exit_mode")
		}
		newExitMode = store.WTExitModeExternal
		in.ExitNodeID = 0
		if rawKeys["external_endpoint"] == nil && parsedURI.Endpoint != "" {
			in.ExternalEndpoint = parsedURI.Endpoint
		}
		if rawKeys["carrier"] == nil && parsedURI.Carrier != "" {
			in.Carrier = parsedURI.Carrier
		}
		if rawKeys["reverse_mode"] == nil && parsedURI.Reverse {
			in.ReverseMode = parsedURI.Reverse
		}
		if rawKeys["external_wg_pub"] == nil && parsedURI.WGPub != "" {
			in.ExternalWGPub = parsedURI.WGPub
		}
		in.Advanced, err = wtMergeWat1Advanced(in.Advanced, parsedURI)
		if err != nil {
			return false, err
		}
	}

	// Drop inherited ports for removed legs before applying explicit overrides.
	// An override for an absent leg must still fail validation.
	if in.Carrier != t.Carrier {
		ids := wattunnel.BondPortIDs(in.Carrier)
		maps.DeleteFunc(in.PerLegPorts, func(id string, _ int) bool { return !slices.Contains(ids, id) })
	}
	if len(in.LegOverrides) != 0 {
		if err := json.Unmarshal(in.LegOverrides, &in.PerLegPorts); err != nil {
			return false, errors.New("invalid WatTunnel leg ports")
		}
	}
	if t.ID != 0 && (t.Purpose != in.Purpose || t.EntryNodeID != in.EntryNodeID || t.ExitNodeID != in.ExitNodeID || curExitMode != newExitMode) {
		return false, errors.New("changing tunnel purpose, exit mode or endpoints requires a new tunnel")
	}
	t.Name, t.Enabled, t.Purpose, t.EntryNodeID, t.ExitNodeID = in.Name, in.Enabled, in.Purpose, in.EntryNodeID, in.ExitNodeID
	t.ExitMode = newExitMode
	t.ExternalEndpoint = strings.TrimSpace(in.ExternalEndpoint)
	t.ExternalWGPub = strings.TrimSpace(in.ExternalWGPub)
	if t.IsExternalExit() && t.ExternalWGPub != "" {
		t.WGExitPub = t.ExternalWGPub
	}
	if parsedURI != nil && parsedURI.PSK != "" {
		t.PSK = parsedURI.PSK
		t.HasPSK = true
	}
	oldIPv6Subnet := t.IPv6Subnet
	t.IPv6Enabled = in.IPv6Enabled
	t.IPv6Subnet = strings.TrimSpace(in.IPv6Subnet)
	if t.IPv6Subnet != oldIPv6Subnet {
		t.WGEntryIP6, t.WGExitIP6 = "", ""
	}
	if t.IPv6Enabled && t.IPv6Subnet != "" {
		c, en6, ex6, err := store.ValidateTunnelSubnetIPv6(t.IPv6Subnet, t.WGEntryIP6, t.WGExitIP6)
		if err != nil {
			return false, err
		}
		t.IPv6Subnet, t.WGEntryIP6, t.WGExitIP6 = c, en6, ex6
	}
	t.Carrier, t.ReverseMode, t.BondMode, t.Advanced = in.Carrier, in.ReverseMode, in.BondMode, in.Advanced
	t.LocalBindPort, t.MetricsPort, t.TransportPort = in.LocalBindPort, in.MetricsPort, in.TransportPort
	t.PerLegPorts = in.PerLegPorts
	if t.Purpose == wattunnel.PurposeEdgeTraffic {
		t.WGMTU, t.WGListenPort = in.WGMTU, in.WGListenPort
		if t.WGMTU != 0 && (t.WGMTU < 1280 || t.WGMTU > 1420) {
			return false, errors.New("WireGuard MTU must be 1280..1420")
		}
	}
	if t.Purpose == wattunnel.PurposeMgmt && (t.EntryNodeID != 0 || t.ExitNodeID < 1 || t.BondMode != "") {
		return false, errors.New("management requires panel Entry, a remote Exit and no bond override")
	}
	if _, err := wtOptions(t.Advanced); err != nil {
		return false, err
	}
	return in.AutoEnable || in.AutoEnableRoles, t.Validate()
}

func (p *Panel) mutateWT(r *http.Request, id int64, action string) (*store.WatTunnel, error) {
	p.wtMu.Lock()
	defer p.wtMu.Unlock()
	ctx := r.Context()
	var old *store.WatTunnel
	var err error
	t := store.WatTunnel{Enabled: true, Purpose: wattunnel.PurposeEdgeTraffic, Carrier: "udp"}
	if id > 0 {
		old, err = p.DB.GetWatTunnel(ctx, id)
		if err != nil {
			return nil, err
		}
		t = *old
	}
	auto := false
	switch action {
	case "toggle":
		enabled := !t.Enabled
		if r.ContentLength != 0 {
			req := struct {
				Enabled bool `json:"enabled"`
			}{enabled}
			if err = readJSON(r, &req); err != nil {
				return nil, err
			}
			enabled = req.Enabled
		}
		if enabled == t.Enabled {
			return &t, nil
		}
		t.Enabled = enabled
	case "restart":
		if !t.Enabled {
			return nil, errors.New("enable WatTunnel before restart")
		}
		if t.Purpose == wattunnel.PurposeEdgeTraffic {
			nodeIDs := []int64{t.ExitNodeID, t.EntryNodeID}
			if t.IsExternalExit() {
				nodeIDs = []int64{t.EntryNodeID}
			}
			for _, nodeID := range nodeIDs {
				h, e := p.wtHost(nodeID)
				if e != nil {
					return nil, e
				}
				if h.n.Local {
					e = p.WatTunnel.RestartTunnel(ctx, t.WGIface)
				} else {
					_, e = h.client.RestartWatTunnel(ctx, t.WGIface)
				}
				if e != nil {
					return nil, e
				}
			}
			p.wtEvent(ctx, &t, "restart", nil)
			return &t, nil
		}
	default:
		auto, err = wtEdit(r, &t)
		if err != nil {
			return nil, err
		}
	}
	if action == "create" {
		if _, e := p.DB.GetWatTunnelByName(ctx, strings.TrimSpace(t.Name)); e == nil {
			return nil, fmt.Errorf("%w: tunnel name in use", errWTConflict)
		} else if !errors.Is(e, store.ErrNotFound) {
			return nil, e
		}
	}
	// Validate before disconnecting a working tunnel on a disabling edit.
	if !t.Enabled && old != nil && old.Enabled {
		used, err := p.DB.ReservedWTPorts(ctx, t.ID)
		if err != nil {
			return nil, err
		}
		if err := t.ReservePorts(used); err != nil {
			return nil, err
		}
	}
	t.DesiredRev++
	if t.Purpose == wattunnel.PurposeMgmt {
		if old == nil {
			current, e := p.managementRow(ctx, t.ExitNodeID)
			if e != nil {
				return nil, e
			}
			if current != nil {
				return nil, fmt.Errorf("%w: node already has a management tunnel", errWTConflict)
			}
		}
		if t.Enabled {
			return &t, p.applyMgmtWT(ctx, &t, old, "")
		}
		if old != nil && old.Enabled {
			return &t, p.disconnectMgmtWT(ctx, &t, greFallbackRequest{}, false)
		}
		n, e := p.DB.Node(t.ExitNodeID)
		if e != nil {
			return nil, e
		}
		if n.Local {
			return nil, errors.New("local management is unsupported")
		}
	} else {
		if t.Enabled {
			return &t, p.provisionWT(ctx, &t, old, auto)
		}
		if old != nil && old.Enabled {
			if err = p.stopWT(ctx, old, false); err != nil {
				return nil, err
			}
		} else if _, _, err = p.wtEndpoints(&t, auto); err != nil {
			return nil, err
		}
	}
	t.DeployStatus, t.AppliedEntryRev, t.AppliedExitRev = "disabled", 0, 0
	t.HealthState, t.StatsSnapshot = nil, nil
	if _, err = p.DB.SaveWatTunnel(ctx, &t); err != nil {
		return nil, err
	}
	p.wtEvent(ctx, &t, "disabled", nil)
	p.Rebuild()
	return &t, nil
}

func (p *Panel) wtLogs(ctx context.Context, id int64, rawLimit string) (any, error) {
	t, err := p.DB.GetWatTunnel(ctx, id)
	if err != nil {
		return nil, err
	}
	limit, _ := strconv.Atoi(rawLimit)
	if limit < 1 || limit > 500 {
		limit = 100
	}
	out := map[string]any{}
	roles := map[string]int64{"entry": t.EntryNodeID, "exit": t.ExitNodeID}
	if t.IsExternalExit() {
		roles = map[string]int64{"entry": t.EntryNodeID}
		out["exit"] = []wattunnel.LogLine{}
	}
	for role, nid := range roles {
		h, e := p.wtHost(nid)
		var lines []wattunnel.LogLine
		if e == nil {
			if h.n.Local {
				lines = p.WatTunnel.Logs(wtName(t), limit)
			} else {
				lines, e = h.client.WatTunnelLogs(ctx, wtName(t), limit)
			}
		}
		if e != nil {
			out[role+"_error"] = wtRedact(e.Error(), t.PSK)
		}
		for i := range lines {
			lines[i].Line = wtRedact(lines[i].Line, t.PSK)
		}
		out[role] = lines
	}
	out["events"], err = p.DB.ListWatTunnelEvents(ctx, id, limit)
	return out, err
}
