package panel

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/engine"
	"github.com/Sir-MmD/dns-ui/internal/node"
	"github.com/Sir-MmD/dns-ui/internal/resolver"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

type NodeDNSUpstreamsResponse struct {
	NodeID                 int64                        `json:"node_id"`
	NodeName               string                       `json:"node_name"`
	Local                  bool                         `json:"local"`
	Configured             store.NodeDNSUpstreamsConfig `json:"configured"`
	Effective              store.EffectiveDNSUpstreams  `json:"effective"`
	SyncStatus             string                       `json:"sync_status"`
	AppliedDNSUpstreams    []string                     `json:"applied_dns_upstreams,omitempty"`
	AppliedEngineUpstreams []string                     `json:"applied_engine_upstreams,omitempty"`
	DiagnosticsSupported   bool                         `json:"diagnostics_supported"`
	Health                 *store.NodeDNSUpstreamHealth `json:"health,omitempty"`
}

// A successful configuration push alone cannot confirm which resolvers are in use.
func nodeDNSSyncStatus(n *store.Node, dnsEnabled bool, live Live, effective store.EffectiveDNSUpstreams) string {
	if !n.Local {
		switch {
		case !n.Joined || !live.Reachable:
			return "offline"
		case live.SyncError != "" || live.ConfigDegraded || live.ConfigSaveErr != "" || !live.AuthOK || !live.APIResponsive:
			return "failed"
		case !live.Synced:
			return "pending"
		}
	}
	engineEnabled := n.L7 || n.L4
	if !dnsEnabled && !engineEnabled {
		return "unknown"
	}
	if (dnsEnabled && len(live.AppliedDNSUpstreams) == 0) || (engineEnabled && len(live.AppliedEngineUpstreams) == 0) {
		return "unknown"
	}
	if (dnsEnabled && !slices.Equal(live.AppliedDNSUpstreams, effective.EffectiveDNSUpstreams)) ||
		(engineEnabled && !slices.Equal(live.AppliedEngineUpstreams, effective.EffectiveEngineUpstreams)) {
		return "pending"
	}
	return "applied"
}

func (w *webServer) nodeDNSView(n *store.Node, cfg config.DNS, live Live) NodeDNSUpstreamsResponse {
	dnsEnabled := n.DNS
	if n.Local {
		dnsEnabled = cfg.PanelDNS
		live = Live{DNSDiagnosticsSupported: true}
		if w.p.DNS != nil && dnsEnabled && !cfg.Stopped {
			running, _, _ := w.p.DNS.Running()
			if res := w.p.DNS.Resolver(); running && res != nil {
				live.AppliedDNSUpstreams = res.Upstreams()
			}
		}
		if w.p.Engine != nil {
			active := w.p.Engine.Config()
			if active.Version > 0 && active.L7 == n.L7 && active.L4 == n.L4 && (active.L7 || active.L4) {
				live.AppliedEngineUpstreams = w.p.Engine.Upstreams()
			}
		}
	}
	effective := store.ResolveEffectiveUpstreams(cfg.Upstreams, n.DNSUpstreams)
	return NodeDNSUpstreamsResponse{
		NodeID: n.ID, NodeName: n.Name, Local: n.Local, Configured: n.DNSUpstreams.Normalized(),
		Effective: effective, SyncStatus: nodeDNSSyncStatus(n, dnsEnabled, live, effective),
		AppliedDNSUpstreams: live.AppliedDNSUpstreams, AppliedEngineUpstreams: live.AppliedEngineUpstreams,
		DiagnosticsSupported: live.DNSDiagnosticsSupported, Health: n.DNSUpstreamsHealth,
	}
}

func (w *webServer) nodeDNSResponse(n *store.Node, cfg config.DNS) NodeDNSUpstreamsResponse {
	var live Live
	if !n.Local && w.p.nodes != nil {
		live = w.p.nodes.live(n)
	}
	return w.nodeDNSView(n, cfg, live)
}

func (w *webServer) loadNodeDNS(rw http.ResponseWriter, r *http.Request) (*store.Node, config.DNS) {
	n, err := w.p.DB.Node(pathID(r))
	if errors.Is(err, store.ErrNotFound) {
		writeErr(rw, http.StatusNotFound, "no such node")
		return nil, config.DNS{}
	}
	if err != nil {
		writeErr(rw, http.StatusInternalServerError, "could not load node")
		return nil, config.DNS{}
	}
	cfg, err := config.ReadDNS(w.p.DB)
	if err != nil {
		writeErr(rw, http.StatusInternalServerError, "DNS settings unavailable")
		return nil, config.DNS{}
	}
	return n, cfg
}

func (w *webServer) getNodeDNSUpstreams(rw http.ResponseWriter, r *http.Request) {
	if n, cfg := w.loadNodeDNS(rw, r); n != nil {
		writeJSON(rw, w.nodeDNSResponse(n, cfg))
	}
}

// SaveNode writes the entire row. Serialize its final read and write with the
// two column-specific updates so a legacy edit cannot undo a concurrent save
// or health check. Limit the lock table and never hold a lock across a probe.
var nodeDNSWriteLocks [64]sync.Mutex

func nodeDNSWriteLock(id int64) *sync.Mutex {
	return &nodeDNSWriteLocks[uint64(id)%uint64(len(nodeDNSWriteLocks))]
}

func (w *webServer) saveNodeWithDNS(n *store.Node, override store.NodeDNSUpstreamsConfig) error {
	if n.ID != 0 {
		lock := nodeDNSWriteLock(n.ID)
		lock.Lock()
		defer lock.Unlock()
		current, err := w.p.DB.Node(n.ID)
		if err != nil {
			return err
		}
		n.DNSUpstreams, n.DNSUpstreamsHealth = current.DNSUpstreams, current.DNSUpstreamsHealth
		if err := w.p.DB.SaveNode(n); err != nil {
			return err
		}
		if !override.IsZero() {
			normalized, err := store.ValidateNodeDNSUpstreams(override)
			if err != nil {
				return err
			}
			if err := w.p.DB.UpdateNodeDNSUpstreams(n.ID, normalized); err != nil {
				return err
			}
			n.DNSUpstreams = normalized
		}
		return nil
	}
	if !override.IsZero() {
		n.DNSUpstreams = override
	}
	return w.p.DB.SaveNode(n)
}

func (w *webServer) changeNodeDNSUpstreams(rw http.ResponseWriter, r *http.Request) {
	n, cfg := w.loadNodeDNS(rw, r)
	if n == nil {
		return
	}
	var req store.NodeDNSUpstreamsConfig
	event := "Node DNS upstreams changed"
	if r.Method == http.MethodDelete {
		req.Mode = store.DNSUpstreamModeInherit
		event = "Node DNS upstreams reset"
	} else if err := readJSON(r, &req); err != nil {
		writeErr(rw, http.StatusBadRequest, err.Error())
		return
	} else if strings.TrimSpace(req.Mode) == "" {
		writeErr(rw, http.StatusBadRequest, "mode is required ('inherit' or 'custom')")
		return
	} else if req.Engine != nil && strings.TrimSpace(req.Engine.Mode) == "" {
		writeErr(rw, http.StatusBadRequest, "engine.mode is required when engine is specified")
		return
	}
	normalized, err := store.ValidateNodeDNSUpstreams(req)
	if err != nil {
		writeErr(rw, http.StatusBadRequest, err.Error())
		return
	}
	lock := nodeDNSWriteLock(n.ID)
	lock.Lock()
	err = w.p.DB.UpdateNodeDNSUpstreams(n.ID, normalized)
	lock.Unlock()
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeErr(rw, http.StatusNotFound, "no such node")
		} else {
			writeErr(rw, http.StatusInternalServerError, "could not save node DNS upstreams")
		}
		return
	}
	n.DNSUpstreams = normalized
	w.audit(r, "node", event, fmt.Sprintf("%s (id=%d, dns=%s, engine=%s)", n.Name, n.ID, normalized.Mode, normalized.Engine.Mode), "saved")
	w.p.Rebuild()
	writeJSON(rw, w.nodeDNSResponse(n, cfg))
}

func (w *webServer) getNodeDNSHealth(rw http.ResponseWriter, r *http.Request) {
	n, cfg := w.loadNodeDNS(rw, r)
	if n == nil {
		return
	}
	out := w.nodeDNSResponse(n, cfg)
	writeJSON(rw, map[string]any{
		"node_id": n.ID, "node_name": n.Name, "health": out.Health, "sync_status": out.SyncStatus,
		"stale": out.Health != nil && time.Since(time.Unix(out.Health.TestedAt, 0)) > 24*time.Hour,
	})
}

func (w *webServer) nodeDNSOverview(rw http.ResponseWriter, r *http.Request) {
	cfg, err := config.ReadDNS(w.p.DB)
	if err != nil {
		writeErr(rw, http.StatusInternalServerError, "DNS settings unavailable")
		return
	}
	nodes, err := w.p.DB.Nodes()
	if err != nil {
		writeErr(rw, http.StatusInternalServerError, "could not load nodes")
		return
	}
	out := make([]NodeDNSUpstreamsResponse, 0, len(nodes))
	inheriting := 0
	for _, n := range nodes {
		row := w.nodeDNSResponse(n, cfg)
		if row.Effective.InheritsGlobal {
			inheriting++
		}
		out = append(out, row)
	}
	writeJSON(rw, map[string]any{
		"global_upstreams": cfg.Upstreams, "inheriting_count": inheriting,
		"custom_count": len(out) - inheriting, "nodes": out,
	})
}

type NodeDNSTestRequest struct {
	Mode       string   `json:"mode,omitempty"`
	Target     string   `json:"target,omitempty"`
	Upstreams  []string `json:"upstreams,omitempty"`
	Domain     string   `json:"domain,omitempty"`
	QType      string   `json:"qtype,omitempty"`
	TimeoutMS  int      `json:"timeout_ms,omitempty"`
	SaveHealth *bool    `json:"save_health,omitempty"`
}

type NodeDNSTestResponse struct {
	NodeID           int64                         `json:"node_id"`
	NodeName         string                        `json:"node_name"`
	ExecutionOrigin  string                        `json:"execution_origin"`
	ResolverSource   string                        `json:"resolver_source"`
	Mode             string                        `json:"mode"`
	Domain           string                        `json:"domain"`
	QType            string                        `json:"qtype"`
	Status           string                        `json:"status"`
	SelectedUpstream string                        `json:"selected_upstream"`
	LatencyMS        float64                       `json:"latency_ms"`
	Timestamp        int64                         `json:"timestamp"`
	CacheBypassed    bool                          `json:"cache_bypassed"`
	Error            string                        `json:"error"`
	Results          []resolver.UpstreamDiagnostic `json:"results"`
}

func (req *NodeDNSTestRequest) normalize() error {
	if req.Mode == "" {
		req.Mode = resolver.DiagModeIndividual
	}
	if req.Mode != resolver.DiagModeIndividual && req.Mode != resolver.DiagModeEffective {
		return errors.New("mode must be individual or effective")
	}
	req.Domain = strings.TrimSpace(req.Domain)
	if req.Domain == "" {
		req.Domain = "example.com"
	}
	req.QType = strings.ToUpper(req.QType)
	if req.QType == "" {
		req.QType = "A"
	}
	if req.QType != "A" && req.QType != "AAAA" {
		return errors.New("qtype must be A or AAAA")
	}
	if req.TimeoutMS == 0 {
		req.TimeoutMS = 3000
	}
	req.TimeoutMS = max(500, min(req.TimeoutMS, 10000))
	switch req.Target {
	case "":
		req.Target = "dns"
	case "candidate", "dns", "engine":
	default:
		return errors.New("target must be candidate, dns or engine")
	}
	// The node RPC treats any explicit list as a candidate. Never let a
	// caller's ad-hoc list replace the last active health check by default.
	if len(req.Upstreams) != 0 || req.Target == "candidate" {
		req.Target = "candidate"
		if len(req.Upstreams) > 8 {
			return errors.New("at most 8 upstreams can be tested at once")
		}
		_, err := resolver.ValidateUpstreams(req.Upstreams)
		return err
	}
	return nil
}

func (out NodeDNSTestResponse) health() *store.NodeDNSUpstreamHealth {
	h := &store.NodeDNSUpstreamHealth{
		Status: out.Status, Mode: out.Mode, Domain: out.Domain, QType: out.QType, TestedAt: out.Timestamp,
		OriginNodeID: out.NodeID, OriginNodeName: out.NodeName, SelectedUpstream: out.SelectedUpstream,
		LatencyMS: out.LatencyMS, Error: out.Error, Results: make([]store.NodeDNSUpstreamProbeItem, len(out.Results)),
	}
	for i, result := range out.Results {
		h.Results[i] = store.NodeDNSUpstreamProbeItem(result)
	}
	return h
}

// One in-flight diagnostic per panel and node, shared by REST and MCP. Entries
// live only for the duration of a request.
var nodeDNSInFlight sync.Map

func (w *webServer) testNodeDNSUpstreams(rw http.ResponseWriter, r *http.Request) {
	n, cfg := w.loadNodeDNS(rw, r)
	if n == nil {
		return
	}
	var req NodeDNSTestRequest
	if err := readJSON(r, &req); err != nil {
		writeErr(rw, http.StatusBadRequest, err.Error())
		return
	}
	if err := req.normalize(); err != nil {
		writeErr(rw, http.StatusBadRequest, err.Error())
		return
	}
	key := struct {
		panel *Panel
		id    int64
	}{w.p, n.ID}
	if _, busy := nodeDNSInFlight.LoadOrStore(key, struct{}{}); busy {
		writeErr(rw, http.StatusTooManyRequests, "DNS diagnostics already running on this node")
		return
	}
	defer nodeDNSInFlight.Delete(key)

	var result *resolver.DiagnosticResult
	var origin, source, failure string
	if n.Local {
		origin = "local_panel"
		effective := store.ResolveEffectiveUpstreams(cfg.Upstreams, n.DNSUpstreams)
		switch req.Target {
		case "dns":
			req.Upstreams, source = effective.EffectiveDNSUpstreams, effective.DNSSource
		case "engine":
			req.Upstreams, source = effective.EffectiveEngineUpstreams, effective.EngineSource
		case "candidate":
			source = "candidate"
		}
		if err := w.validateLocalDiagnosticTargets(req.Upstreams, cfg); err != nil {
			writeErr(rw, http.StatusBadRequest, err.Error())
			return
		}
		var err error
		result, err = resolver.RunDiagnostics(r.Context(), resolver.DiagnosticRequest{
			Mode: req.Mode, Domain: req.Domain, QType: req.QType, Upstreams: req.Upstreams, TimeoutMS: req.TimeoutMS,
		})
		if err != nil {
			writeErr(rw, http.StatusBadRequest, err.Error())
			return
		}
	} else {
		origin = "remote_node"
		offline := fmt.Sprintf("node %q (id=%d) is offline or unreachable", n.Name, n.ID)
		if !n.Joined || w.p.nodes == nil || !w.p.nodes.live(n).Reachable {
			writeErr(rw, http.StatusBadGateway, offline)
			return
		}
		// With no candidate list the remote node must inspect its active
		// resolver. Sending the panel's desired configuration would mask drift.
		res, err := w.p.nodes.testDNSUpstreams(r.Context(), n.ID, node.DNSDiagnosticsRequest{
			Mode: req.Mode, Target: req.Target, Upstreams: req.Upstreams,
			Domain: req.Domain, QType: req.QType, TimeoutMS: req.TimeoutMS,
		})
		switch {
		case errors.Is(err, node.ErrDNSDiagnosticsUnsupported):
			failure = err.Error()
			result = &resolver.DiagnosticResult{
				Mode: req.Mode, Domain: req.Domain, QType: req.QType, Timestamp: time.Now().Unix(),
				Status: resolver.HealthUnsupported, Results: []resolver.UpstreamDiagnostic{},
			}
		case node.IsConnErr(err):
			writeErr(rw, http.StatusBadGateway, offline)
			return
		case err != nil || res == nil || res.Result == nil || res.NodeID != n.ID:
			writeErr(rw, http.StatusBadGateway, fmt.Sprintf("DNS diagnostics failed on node %q (id=%d)", n.Name, n.ID))
			return
		default:
			source, result = res.ResolverSource, res.Result
		}
	}
	out := NodeDNSTestResponse{
		NodeID: n.ID, NodeName: n.Name, ExecutionOrigin: origin, ResolverSource: source,
		Mode: result.Mode, Domain: result.Domain, QType: result.QType, Status: result.Status,
		SelectedUpstream: result.SelectedUpstream, LatencyMS: result.LatencyMS, Timestamp: result.Timestamp,
		CacheBypassed: result.CacheBypassed, Error: failure, Results: result.Results,
	}
	save := req.Target != "candidate"
	if req.SaveHealth != nil {
		save = *req.SaveHealth
	}
	if save {
		lock := nodeDNSWriteLock(n.ID)
		lock.Lock()
		err := w.p.DB.UpdateNodeDNSUpstreamsHealth(n.ID, out.health())
		lock.Unlock()
		if err != nil {
			writeErr(rw, http.StatusInternalServerError, "could not save node DNS upstream health")
			return
		}
	}
	writeJSON(rw, out)
}

func (w *webServer) validateLocalDiagnosticTargets(upstreams []string, dnsCfg config.DNS) error {
	ups, err := resolver.ValidateUpstreams(upstreams)
	if err != nil {
		return err
	}
	blockedPorts := map[string]bool{}
	gen := config.LoadGeneral(w.p.DB)
	if gen.Port > 0 {
		blockedPorts[strconv.Itoa(gen.Port)] = true
	}
	if dnsCfg.PanelDNS && !dnsCfg.Stopped {
		for _, l := range dnsCfg.Listeners {
			if l.Enabled && l.Port > 0 {
				blockedPorts[strconv.Itoa(l.Port)] = true
			}
		}
	}
	localAddrs := engine.LocalAddrs()
	for _, u := range ups {
		_, port, _ := net.SplitHostPort(u.Addr)
		if !blockedPorts[port] {
			continue
		}
		ip, err := netip.ParseAddr(u.Host)
		ip = ip.Unmap()
		if err != nil || ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || slices.Contains(localAddrs, ip) {
			return errors.New("DNS diagnostics cannot target the panel management API or local DNS listeners")
		}
	}
	return nil
}
