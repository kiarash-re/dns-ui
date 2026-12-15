package panel

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/gre"
	"github.com/Sir-MmD/dns-ui/internal/node"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

type greNodeStore interface {
	Node(id int64) (*store.Node, error)
	Nodes() ([]*store.Node, error)
	LocalNode() (*store.Node, error)
	SaveNode(n *store.Node) error
	Audit(e store.AuditEntry)
}

func (p *Panel) greDB() greNodeStore {
	if p.greStore != nil {
		return p.greStore
	}
	return p.DB
}

func (p *Panel) greCertOK(id int64, serial string) bool {
	if p.DB != nil {
		return p.nodeCertOK(id, serial)
	}
	if p.greStore != nil {
		n, err := p.greStore.Node(id)
		if err != nil || !n.Joined {
			return false
		}
		return n.CertSerial == "" || serial == n.CertSerial
	}
	return true
}

func (w *webServer) greAudit(r *http.Request, kind, event, details, result string) {
	if w.p.DB != nil {
		w.audit(r, kind, event, details, result)
		return
	}
	if w.p.greStore != nil {
		ip := clientIP(r)
		w.p.greStore.Audit(store.AuditEntry{Kind: kind, Event: event, Details: details, IP: ip.String(), Result: result})
	}
}

func (p *Panel) greManager() *gre.Manager {
	if p.greMgr != nil {
		return p.greMgr
	}
	return gre.NewManager(nil)
}

func (p *Panel) tryLockNodeGRE(nodeID int64) (func(), bool) {
	v, _ := p.greLocks.LoadOrStore(nodeID, &sync.Mutex{})
	mu := v.(*sync.Mutex)
	if !mu.TryLock() {
		return nil, false
	}
	return mu.Unlock, true
}

func panelGRESpec(cfg store.NodeGREConfig) gre.Spec {
	return gre.Spec{
		Mode:          cfg.Mode,
		Interface:     cfg.Interface,
		LocalOuterIP:  cfg.PanelOuterIP,
		RemoteOuterIP: cfg.NodeOuterIP,
		LocalInnerIP:  cfg.PanelInnerIP,
		PeerInnerIP:   cfg.NodeInnerIP,
		PrefixLen:     cfg.PrefixLen,
		MTU:           cfg.MTU,
		TTL:           cfg.TTL,
		Key:           cfg.Key,
		MSS:           cfg.MSS,
	}
}

func nodeGRESpec(cfg store.NodeGREConfig) gre.Spec {
	return gre.Spec{
		Mode:          cfg.Mode,
		Interface:     cfg.Interface,
		LocalOuterIP:  cfg.NodeOuterIP,
		RemoteOuterIP: cfg.PanelOuterIP,
		LocalInnerIP:  cfg.NodeInnerIP,
		PeerInnerIP:   cfg.PanelInnerIP,
		PrefixLen:     cfg.PrefixLen,
		MTU:           cfg.MTU,
		TTL:           cfg.TTL,
		Key:           cfg.Key,
		MSS:           cfg.MSS,
	}
}

func classifyGREFailureHint(err error, cfg store.NodeGREConfig) string {
	if err == nil {
		return ""
	}
	if errors.Is(err, node.ErrUnsupported) {
		return "The remote node is running an older version without GRE management support. Update the node first and retry."
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "already in use by host gre interface") || strings.Contains(msg, "file exists"):
		return "An existing GRE tunnel on this host already uses the same outer IP pair. Set a unique GRE key (e.g. 20974) in Advanced options so both tunnels can coexist."
	case strings.Contains(msg, "overlaps with existing address"):
		return "The chosen inner tunnel subnet overlaps an IP already configured on another interface on this host. Choose an unused inner subnet (e.g. 10.251.x.0/30)."
	case strings.Contains(msg, "require linux"):
		return "GRE tunnels require Linux hosts with iproute2 installed on both the panel and the remote node."
	case strings.Contains(msg, "operation not permitted") || strings.Contains(msg, "permission denied") || strings.Contains(msg, "cap_net_admin"):
		return "Insufficient Linux privileges to manage GRE links. Ensure the service runs as root or with CAP_NET_ADMIN."
	case strings.Contains(msg, "ip_gre") || strings.Contains(msg, "ip6_gre") || strings.Contains(msg, "operation not supported") || strings.Contains(msg, "unknown device type"):
		mod := "ip_gre"
		if cfg.Mode == store.MgmtModeGRE6 {
			mod = "ip6_gre"
		}
		return fmt.Sprintf("Kernel module %s is unavailable. Load it with 'modprobe %s' or check container/kernel GRE support.", mod, mod)
	case strings.Contains(msg, "diag echo") || strings.Contains(msg, "payload mismatch") || strings.Contains(msg, "eof") || strings.Contains(msg, "connection reset"):
		return fmt.Sprintf("Small handshake packets succeeded or started, but 4 KB payload verification failed. Lower MTU (currently %d) or set TCP MSS clamping (e.g. %d) to avoid fragmentation blackholes.", cfg.MTU, max(1200, cfg.MTU-40))
	case strings.Contains(msg, "tls:") || strings.Contains(msg, "x509") || strings.Contains(msg, "certificate"):
		return "mTLS certificate verification failed over the GRE tunnel. Check node certificate validity and system clocks."
	case strings.Contains(msg, "connection refused"):
		return "The GRE tunnel carried packets to the node, but the node API port refused the connection. Verify the node API is listening on all interfaces and firewall rules allow the tunnel interface."
	case strings.Contains(msg, "no route") || strings.Contains(msg, "network is unreachable") || strings.Contains(msg, "host is unreachable"):
		return "No route to the peer outer or inner IP. Verify both outer IPs are reachable and match each server's actual interface IP."
	case errors.Is(err, context.DeadlineExceeded) || strings.Contains(msg, "timeout") || strings.Contains(msg, "deadline exceeded"):
		return "GRE verification timed out. Verify IP protocol 47 (GRE) is allowed in both firewalls and upstream ISPs/NAT, and that Panel Outer IP and Node Outer IP match each server's real interface IP."
	default:
		return "Verify IP protocol 47 (GRE) is allowed between both servers, outer IPs match each host's real interface IP, and MTU is appropriate for the path."
	}
}

func checkNodeGRECollisions(nodeID int64, cfg store.NodeGREConfig, allNodes []*store.Node) error {
	prefix, err := cfg.InnerCIDR()
	if err != nil {
		return err
	}
	wantIface := strings.ToLower(strings.TrimSpace(cfg.Interface))
	for _, other := range allNodes {
		if other == nil || other.ID == nodeID || !other.MgmtGRE.IsConfigured() {
			continue
		}
		if otherIface := strings.ToLower(strings.TrimSpace(other.MgmtGRE.Interface)); otherIface != "" && otherIface == wantIface {
			return fmt.Errorf("GRE interface name %q is already used by node %q (ID %d)", cfg.Interface, other.Name, other.ID)
		}
		if otherPrefix, err := other.MgmtGRE.InnerCIDR(); err == nil && prefix.Overlaps(otherPrefix) {
			return fmt.Errorf("GRE inner subnet %s overlaps with node %q (ID %d, %s)", prefix, other.Name, other.ID, otherPrefix)
		}
	}
	return nil
}

func suggestNodeGREDefaults(n, local *store.Node, allNodes []*store.Node, hostUsed ...netip.Prefix) map[string]store.NodeGREConfig {
	usedIfaces := map[string]bool{}
	usedPrefixes := append([]netip.Prefix(nil), hostUsed...)
	for _, other := range allNodes {
		if other == nil || other.ID == n.ID || !other.MgmtGRE.IsConfigured() {
			continue
		}
		if iface := strings.ToLower(strings.TrimSpace(other.MgmtGRE.Interface)); iface != "" {
			usedIfaces[iface] = true
		}
		if pfx, err := other.MgmtGRE.InnerCIDR(); err == nil {
			usedPrefixes = append(usedPrefixes, pfx)
		}
	}
	overlaps := func(p netip.Prefix) bool {
		for _, u := range usedPrefixes {
			if p.Overlaps(u) {
				return true
			}
		}
		return false
	}

	pickIface := func(base int64) string {
		cand := fmt.Sprintf("dnsgre%d", base)
		if !usedIfaces[strings.ToLower(cand)] {
			return cand
		}
		for i := 1; i < 1000; i++ {
			c := fmt.Sprintf("dnsgre%d_%d", base, i)
			if len(c) <= 15 && !usedIfaces[strings.ToLower(c)] {
				return c
			}
		}
		return cand
	}

	pickV4 := func(id int64) (string, string) {
		start := int(id % 250)
		if start < 1 {
			start = 1
		}
		for off := 0; off < 250; off++ {
			third := ((start - 1 + off) % 250) + 1
			for hostBase := 0; hostBase < 252; hostBase += 4 {
				pIP := netip.AddrFrom4([4]byte{10, 250, byte(third), byte(hostBase + 1)})
				nIP := netip.AddrFrom4([4]byte{10, 250, byte(third), byte(hostBase + 2)})
				pfx := netip.PrefixFrom(pIP, 30).Masked()
				if !overlaps(pfx) {
					return pIP.String(), nIP.String()
				}
			}
		}
		return "10.250.1.1", "10.250.1.2"
	}

	pickV6 := func(id int64) (string, string) {
		for idx := id; idx < id+1000; idx++ {
			if idx <= 0 {
				idx = 1
			}
			pStr := fmt.Sprintf("fd00:250:%x::1", idx)
			nStr := fmt.Sprintf("fd00:250:%x::2", idx)
			pIP, err := netip.ParseAddr(pStr)
			if err != nil {
				continue
			}
			pfx := netip.PrefixFrom(pIP, 126).Masked()
			if !overlaps(pfx) {
				return pIP.String(), nStr
			}
		}
		return "fd00:250:1::1", "fd00:250:1::2"
	}

	var panelV4, panelV6 string
	if local != nil {
		panelV4 = strings.TrimSpace(local.Addr)
		panelV6 = strings.TrimSpace(local.Addr6)
	}
	fallback := store.MgmtModeDirect
	if n.EffectiveMgmtMode() == store.MgmtModeXray {
		fallback = store.MgmtModeXray
	}
	iface := pickIface(n.ID)
	p4, n4 := pickV4(n.ID)
	p6, n6 := pickV6(n.ID)

	gre4 := store.DefaultNodeGREConfig(n.ID, store.MgmtModeGRE4)
	gre4.Interface = iface
	gre4.PanelOuterIP = panelV4
	gre4.NodeOuterIP = strings.TrimSpace(n.Addr)
	gre4.PanelInnerIP = p4
	gre4.NodeInnerIP = n4
	gre4.PrefixLen = 30
	gre4.FallbackMode = fallback

	gre6 := store.DefaultNodeGREConfig(n.ID, store.MgmtModeGRE6)
	gre6.Interface = iface
	gre6.PanelOuterIP = panelV6
	gre6.NodeOuterIP = strings.TrimSpace(n.Addr6)
	gre6.PanelInnerIP = p6
	gre6.NodeInnerIP = n6
	gre6.PrefixLen = 126
	gre6.FallbackMode = fallback

	return map[string]store.NodeGREConfig{
		store.MgmtModeGRE4: gre4,
		store.MgmtModeGRE6: gre6,
	}
}

func (p *Panel) ensurePanelGRE(n *store.Node) {
	if n == nil || n.Local || !n.Enabled {
		return
	}
	mode := n.EffectiveMgmtMode()
	if mode != store.MgmtModeGRE4 && mode != store.MgmtModeGRE6 {
		return
	}
	cfg := n.MgmtGRE.Normalize(n.ID)
	if err := cfg.Validate(); err != nil {
		return
	}
	unlock, ok := p.tryLockNodeGRE(n.ID)
	if !ok {
		return
	}
	defer unlock()
	p.ensurePanelGRELocked(n, cfg)
}
func (p *Panel) ensurePanelGRELocked(n *store.Node, cfg store.NodeGREConfig) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	recreated, err := p.greManager().Ensure(ctx, panelGRESpec(cfg))
	if err != nil {
		if p.Log != nil {
			p.Log.Warn("panel GRE ensure failed", "node", n.Name, "iface", cfg.Interface, "err", err)
		}
	} else if recreated && p.Log != nil {
		p.Log.Info("panel GRE interface ensured", "node", n.Name, "iface", cfg.Interface)
	}
}

func (p *Panel) reconcilePanelGRE(ctx context.Context) {
	db := p.greDB()
	if db == nil {
		return
	}
	nodes, err := db.Nodes()
	if err != nil {
		return
	}
	for _, n := range nodes {
		if ctx.Err() != nil {
			return
		}
		if n.Local || !n.Enabled || !n.Joined {
			continue
		}
		mode := n.EffectiveMgmtMode()
		if mode != store.MgmtModeGRE4 && mode != store.MgmtModeGRE6 {
			continue
		}
		p.ensurePanelGRE(n)
	}
}

func (p *Panel) currentMgmtClientForNode(n *store.Node) (*node.Client, func()) {
	if p.nodes != nil {
		if c, err := p.nodes.clientFor(n.ID); err == nil && c != nil {
			return c, func() {}
		}
	}
	c := p.managementClient(n, n.EffectiveMgmtMode())
	return c, c.Close
}

func (p *Panel) greProbeClient(n *store.Node, cfg store.NodeGREConfig) *node.Client {
	id := n.ID
	o := n.EffectiveMgmtSettings()
	return node.NewClientWithOptions(id, cfg.NodeInnerIP, n.EffectiveMgmtPort(), p.CA, func(serial string) bool {
		return p.greCertOK(id, serial)
	}, p.greProbeDial, node.ClientOptions{
		Protocol:          o.Protocol,
		ConnectTimeout:    5 * time.Second,
		RequestTimeout:    10 * time.Second,
		ConfigSyncTimeout: time.Duration(o.ConfigSyncTimeoutMS) * time.Millisecond,
		KeepAlive:         time.Duration(o.KeepAliveSec) * time.Second,
		IdleConnTimeout:   time.Duration(o.IdleConnTimeoutSec) * time.Second,
	})
}

func (p *Panel) verifyGRETunnel(ctx context.Context, probe *node.Client) (latencyMS float64, mtuVerified bool, err error) {
	start := time.Now()
	if _, err := probe.Hello(ctx); err != nil {
		return 0, false, fmt.Errorf("mTLS handshake/Hello over GRE failed: %w", err)
	}
	latencyMS = float64(time.Since(start).Microseconds()) / 1000.0

	if err := probe.DiagEcho(ctx, 4096); err != nil {
		if errors.Is(err, node.ErrUnsupported) {
			// Older diag endpoint missing; verify stability with a second Hello.
			if _, err2 := probe.Hello(ctx); err2 != nil {
				return latencyMS, false, fmt.Errorf("secondary Hello over GRE failed: %w", err2)
			}
			return latencyMS, false, nil
		}
		return latencyMS, false, fmt.Errorf("4 KB MTU echo test over GRE failed: %w", err)
	}
	return latencyMS, true, nil
}

func (p *Panel) rollbackPanelGRE(ctx context.Context, newIface string, prevSpec *gre.Spec) {
	mgr := p.greManager()
	if prevSpec != nil {
		if prevSpec.Interface != newIface && newIface != "" {
			_ = mgr.Delete(ctx, newIface)
		}
		_ = mgr.Apply(ctx, *prevSpec)
		return
	}
	if newIface != "" {
		_ = mgr.Delete(ctx, newIface)
	}
}

func (p *Panel) syncNodesAfterGRE() {
	p.Rebuild()
	if p.nodes != nil {
		if db := p.greDB(); db != nil {
			if nodes, err := db.Nodes(); err == nil {
				p.nodes.sync(nodes)
			}
		}
	}
}

// ---- HTTP Handlers ----

func (w *webServer) getNodeGRE(rw http.ResponseWriter, r *http.Request) {
	db := w.p.greDB()
	n, err := db.Node(pathID(r))
	if err != nil {
		writeErr(rw, http.StatusNotFound, "no such node")
		return
	}
	if n.Local {
		writeErr(rw, http.StatusBadRequest, "GRE management tunnel is only available for remote nodes")
		return
	}
	local, _ := db.LocalNode()
	allNodes, _ := db.Nodes()

	mgr := w.p.greManager()
	ctx := r.Context()
	panelPreflight := map[string]gre.PreflightResult{
		store.MgmtModeGRE4: mgr.Preflight(ctx, store.MgmtModeGRE4),
		store.MgmtModeGRE6: mgr.Preflight(ctx, store.MgmtModeGRE6),
	}
	var panelStatus gre.InterfaceStatus
	if n.MgmtGRE.Interface != "" {
		panelStatus = mgr.Status(ctx, n.MgmtGRE.Interface)
	}

	var nodeReachable, nodeUnsupported bool
	var nodeStatus *node.GREStatusResponse
	var nodeError string
	if n.Joined && n.Enabled {
		c, cleanup := w.p.currentMgmtClientForNode(n)
		defer cleanup()
		nctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		st, err := c.GetMgmtGRE(nctx)
		cancel()
		if err == nil {
			nodeReachable = true
			nodeStatus = &st
		} else if errors.Is(err, node.ErrUnsupported) {
			nodeReachable = true
			nodeUnsupported = true
			nodeError = "Node does not support GRE management; update the node first"
		} else {
			nodeError = err.Error()
		}
	}

	var detectedV4, detectedV6 string
	if local != nil {
		detectedV4 = strings.TrimSpace(local.Addr)
		detectedV6 = strings.TrimSpace(local.Addr6)
	}

	writeJSON(rw, map[string]any{
		"node_id":           n.ID,
		"mgmt_mode":         n.EffectiveMgmtMode(),
		"config":            n.MgmtGRE,
		"state":             n.MgmtGREState,
		"panel_status":      panelStatus,
		"panel_preflight":   panelPreflight,
		"node_reachable":    nodeReachable,
		"node_unsupported":  nodeUnsupported,
		"node_status":       nodeStatus,
		"node_error":        nodeError,
		"detected_panel_v4": detectedV4,
		"detected_panel_v6": detectedV6,
		"defaults":          suggestNodeGREDefaults(n, local, allNodes, mgr.HostUsedPrefixes(r.Context(), n.MgmtGRE.Interface)...),
	})
}

type greApplyResponse struct {
	OK       bool                   `json:"ok"`
	MgmtMode string                 `json:"mgmt_mode"`
	Config   store.NodeGREConfig    `json:"config"`
	State    store.NodeGREState     `json:"state"`
	Stages   []store.GREStageResult `json:"stages"`
	Error    string                 `json:"error,omitempty"`
	Hint     string                 `json:"hint,omitempty"`
}

func (w *webServer) applyNodeGRE(rw http.ResponseWriter, r *http.Request) {
	id := pathID(r)
	var cfg store.NodeGREConfig
	if err := readJSON(r, &cfg); err != nil {
		writeErr(rw, http.StatusBadRequest, err.Error())
		return
	}
	unlock, ok := w.p.tryLockNodeGRE(id)
	if !ok {
		writeErr(rw, http.StatusConflict, "another GRE operation is already running on this node")
		return
	}
	defer unlock()

	status, resp := w.executeGREApply(r, id, cfg, "apply")
	writeJSONCode(rw, status, resp)
}

func (w *webServer) executeGREApply(r *http.Request, nodeID int64, rawCfg store.NodeGREConfig, action string) (int, greApplyResponse) {
	now := time.Now().Unix()
	db := w.p.greDB()
	n, err := db.Node(nodeID)
	if err != nil {
		return http.StatusNotFound, greApplyResponse{OK: false, Error: "no such node"}
	}
	if n.Local {
		return http.StatusBadRequest, greApplyResponse{OK: false, Error: "GRE management tunnel is only available for remote nodes"}
	}
	if !n.Joined {
		return http.StatusBadRequest, greApplyResponse{OK: false, Error: "node must be joined before configuring a GRE tunnel"}
	}

	var stages []store.GREStageResult
	addStage := func(stage, label, status, msg, errStr string, start time.Time) {
		stages = append(stages, store.GREStageResult{
			Stage:      stage,
			Label:      label,
			Status:     status,
			DurationMS: time.Since(start).Milliseconds(),
			Message:    msg,
			Error:      errStr,
		})
	}

	// ---- Stage 1: Validate ----
	t1 := time.Now()
	cfg := rawCfg.Normalize(n.ID)
	if err := cfg.Validate(); err != nil {
		addStage("validate", "Validate configuration & preflight", "failed", "", err.Error(), t1)
		return http.StatusBadRequest, greApplyResponse{
			OK:       false,
			MgmtMode: n.EffectiveMgmtMode(),
			Config:   n.MgmtGRE,
			State:    n.MgmtGREState,
			Stages:   stages,
			Error:    err.Error(),
		}
	}

	allNodes, err := db.Nodes()
	if err != nil {
		addStage("validate", "Validate configuration & preflight", "failed", "", err.Error(), t1)
		return http.StatusInternalServerError, greApplyResponse{OK: false, MgmtMode: n.EffectiveMgmtMode(), Stages: stages, Error: err.Error()}
	}
	if err := checkNodeGRECollisions(n.ID, cfg, allNodes); err != nil {
		addStage("validate", "Validate configuration & preflight", "failed", "", err.Error(), t1)
		return http.StatusConflict, greApplyResponse{
			OK:       false,
			MgmtMode: n.EffectiveMgmtMode(),
			Config:   n.MgmtGRE,
			State:    n.MgmtGREState,
			Stages:   stages,
			Error:    err.Error(),
		}
	}

	mgr := w.p.greManager()
	pf := mgr.Preflight(r.Context(), cfg.Mode)
	if !pf.OK {
		errMsg := strings.Join(pf.Errors, "; ")
		addStage("validate", "Validate configuration & preflight", "failed", "", errMsg, t1)
		return http.StatusUnprocessableEntity, greApplyResponse{
			OK:       false,
			MgmtMode: n.EffectiveMgmtMode(),
			Config:   n.MgmtGRE,
			State:    n.MgmtGREState,
			Stages:   stages,
			Error:    errMsg,
			Hint:     classifyGREFailureHint(errors.New(errMsg), cfg),
		}
	}

	if err := mgr.CheckHostConflicts(r.Context(), panelGRESpec(cfg)); err != nil {
		addStage("validate", "Validate configuration & preflight", "failed", "", err.Error(), t1)
		return http.StatusConflict, greApplyResponse{
			OK:       false,
			MgmtMode: n.EffectiveMgmtMode(),
			Config:   n.MgmtGRE,
			State:    n.MgmtGREState,
			Stages:   stages,
			Error:    err.Error(),
			Hint:     classifyGREFailureHint(err, cfg),
		}
	}

	var prevPanelSpec *gre.Spec
	if n.MgmtGRE.IsConfigured() {
		prevNorm := n.MgmtGRE.Normalize(n.ID)
		if prevNorm.Validate() == nil {
			sp := panelGRESpec(prevNorm)
			prevPanelSpec = &sp
		}
	}

	curClient, cleanupCur := w.p.currentMgmtClientForNode(n)
	defer func() {
		if cleanupCur != nil {
			cleanupCur()
		}
	}()

	// If the node is currently managed over GRE and the new config reuses the same interface name,
	// Stage 2 (recreating the panel interface) would sever the active GRE path before Stage 3 can reach the node.
	// Use the fallback management path (direct/xray) if reachable, otherwise require a new interface name or disconnect first.
	curMode := n.EffectiveMgmtMode()
	if (curMode == store.MgmtModeGRE4 || curMode == store.MgmtModeGRE6) &&
		prevPanelSpec != nil && prevPanelSpec.Interface == cfg.Interface {
		fbMode := cfg.FallbackMode
		if fbMode != store.MgmtModeXray {
			fbMode = store.MgmtModeDirect
		}
		fbClient := w.p.managementClient(n, fbMode)
		fbCtx, cancelFB := context.WithTimeout(r.Context(), 5*time.Second)
		_, fbErr := fbClient.Hello(fbCtx)
		cancelFB()
		if fbErr == nil {
			cleanupCur()
			curClient = fbClient
			cleanupCur = func() { fbClient.Close() }
		} else {
			fbClient.Close()
			errMsg := fmt.Sprintf("cannot reconfigure active GRE interface %s in-place while fallback path (%s) is unreachable", cfg.Interface, fbMode)
			addStage("validate", "Validate configuration & preflight", "failed", "", errMsg, t1)
			return http.StatusUnprocessableEntity, greApplyResponse{
				OK:       false,
				MgmtMode: curMode,
				Config:   n.MgmtGRE,
				State:    n.MgmtGREState,
				Stages:   stages,
				Error:    errMsg,
				Hint:     "To edit an active GRE tunnel without losing access, either choose a different interface name (for zero-downtime migration) or disconnect to Direct/Xray first.",
			}
		}
	}

	helloCtx, cancelHello := context.WithTimeout(r.Context(), 5*time.Second)
	_, helloErr := curClient.Hello(helloCtx)
	cancelHello()
	if helloErr != nil {
		errMsg := fmt.Sprintf("node is currently unreachable via %s (%v); an active Direct or Xray management path is required to configure the remote node", n.EffectiveMgmtMode(), helloErr)
		addStage("validate", "Validate configuration & preflight", "failed", "", errMsg, t1)
		return http.StatusUnprocessableEntity, greApplyResponse{
			OK:       false,
			MgmtMode: n.EffectiveMgmtMode(),
			Config:   n.MgmtGRE,
			State:    n.MgmtGREState,
			Stages:   stages,
			Error:    errMsg,
			Hint:     "Ensure the node is online over its current management transport (Direct or Xray) before enabling GRE.",
		}
	}
	addStage("validate", "Validate configuration & preflight", "ok", "Configuration valid and node reachable", "", t1)

	saveFailedState := func(status, errMsg, hint string, auditResult string) store.NodeGREState {
		st := store.NodeGREState{
			Status:        status,
			LastAction:    action,
			LastAttemptAt: now,
			LastSuccessAt: n.MgmtGREState.LastSuccessAt,
			LastError:     errMsg,
			Hint:          hint,
			Stages:        stages,
		}
		n.MgmtGREState = st
		_ = db.SaveNode(n)
		w.greAudit(r, "node", "gre_"+action, fmt.Sprintf("%s (%s %s): %s", n.Name, cfg.Mode, cfg.Interface, errMsg), auditResult)
		return st
	}

	// ---- Stage 2: Panel Setup ----
	t2 := time.Now()
	pSpec := panelGRESpec(cfg)
	panelCtx, cancelPanel := context.WithTimeout(r.Context(), 10*time.Second)
	panelErr := mgr.Apply(panelCtx, pSpec)
	cancelPanel()
	if panelErr != nil {
		rbCtx, cancelRB := context.WithTimeout(context.Background(), 5*time.Second)
		w.p.rollbackPanelGRE(rbCtx, cfg.Interface, prevPanelSpec)
		cancelRB()

		hint := classifyGREFailureHint(panelErr, cfg)
		addStage("panel_setup", "Configure panel GRE interface", "failed", "", panelErr.Error(), t2)
		st := saveFailedState("failed", panelErr.Error(), hint, "failed")
		return http.StatusUnprocessableEntity, greApplyResponse{
			OK:       false,
			MgmtMode: n.EffectiveMgmtMode(),
			Config:   n.MgmtGRE,
			State:    st,
			Stages:   stages,
			Error:    panelErr.Error(),
			Hint:     hint,
		}
	}
	addStage("panel_setup", "Configure panel GRE interface", "ok", fmt.Sprintf("Panel interface %s (%s/%d) up", cfg.Interface, cfg.PanelInnerIP, cfg.PrefixLen), "", t2)

	// ---- Stage 3: Node Setup (Staged with Dead-Man's-Switch) ----
	t3 := time.Now()
	nodeCtx, cancelNode := context.WithTimeout(r.Context(), 15*time.Second)
	_, nodeErr := curClient.PutMgmtGRE(nodeCtx, node.GREApplyRequest{
		Spec:             nodeGRESpec(cfg),
		Staged:           true,
		CommitTimeoutSec: 45,
	})
	cancelNode()
	if nodeErr != nil {
		rbCtx, cancelRB := context.WithTimeout(context.Background(), 5*time.Second)
		w.p.rollbackPanelGRE(rbCtx, cfg.Interface, prevPanelSpec)
		cancelRB()

		errMsg := nodeErr.Error()
		if errors.Is(nodeErr, node.ErrUnsupported) {
			errMsg = "Node does not support GRE management; update the node first"
		}
		hint := classifyGREFailureHint(nodeErr, cfg)
		addStage("node_setup", "Stage GRE interface on remote node", "failed", "Panel interface rolled back", errMsg, t3)
		st := saveFailedState("rolled_back", errMsg, hint, "rolled_back")
		return http.StatusUnprocessableEntity, greApplyResponse{
			OK:       false,
			MgmtMode: n.EffectiveMgmtMode(),
			Config:   n.MgmtGRE,
			State:    st,
			Stages:   stages,
			Error:    errMsg,
			Hint:     hint,
		}
	}
	addStage("node_setup", "Stage GRE interface on remote node", "ok", "Node interface staged (45s dead-man's-switch armed)", "", t3)

	// ---- Stage 4: Verify over GRE (mTLS Hello + 4KB MTU Echo) ----
	t4 := time.Now()
	probeClient := w.p.greProbeClient(n, cfg)
	defer probeClient.Close()

	verifyCtx, cancelVerify := context.WithTimeout(r.Context(), 10*time.Second)
	latencyMS, mtuVerified, verifyErr := w.p.verifyGRETunnel(verifyCtx, probeClient)
	cancelVerify()
	if verifyErr != nil {
		// Lockout-proof rollback: roll back remote node over previous working path + roll back panel interface.
		rbCtx, cancelRB := context.WithTimeout(context.Background(), 5*time.Second)
		_, _ = curClient.RollbackMgmtGRE(rbCtx)
		w.p.rollbackPanelGRE(rbCtx, cfg.Interface, prevPanelSpec)
		cancelRB()

		hint := classifyGREFailureHint(verifyErr, cfg)
		addStage("verify", "Verify mTLS & MTU over GRE tunnel", "failed", "", verifyErr.Error(), t4)
		addStage("rollback", "Automatic lockout-proof rollback", "rolled_back", "Remote node and panel GRE interfaces rolled back; management path unchanged", "", time.Now())
		st := saveFailedState("rolled_back", verifyErr.Error(), hint, "rolled_back")
		return http.StatusUnprocessableEntity, greApplyResponse{
			OK:       false,
			MgmtMode: n.EffectiveMgmtMode(),
			Config:   n.MgmtGRE,
			State:    st,
			Stages:   stages,
			Error:    verifyErr.Error(),
			Hint:     hint,
		}
	}
	verifyMsg := fmt.Sprintf("mTLS verified in %.1f ms", latencyMS)
	if mtuVerified {
		verifyMsg += " (4 KB MTU payload verified)"
	}
	addStage("verify", "Verify mTLS & MTU over GRE tunnel", "ok", verifyMsg, "", t4)

	// ---- Stage 5: Commit ----
	t5 := time.Now()
	commitCtx, cancelCommit := context.WithTimeout(r.Context(), 10*time.Second)
	_, commitErr := probeClient.CommitMgmtGRE(commitCtx)
	if commitErr != nil {
		// Fallback to previous management client to commit.
		_, commitErr = curClient.CommitMgmtGRE(commitCtx)
	}
	cancelCommit()
	if commitErr != nil {
		rbCtx, cancelRB := context.WithTimeout(context.Background(), 5*time.Second)
		_, _ = curClient.RollbackMgmtGRE(rbCtx)
		w.p.rollbackPanelGRE(rbCtx, cfg.Interface, prevPanelSpec)
		cancelRB()

		hint := classifyGREFailureHint(commitErr, cfg)
		addStage("commit", "Commit GRE configuration", "failed", "", commitErr.Error(), t5)
		addStage("rollback", "Automatic lockout-proof rollback", "rolled_back", "Commit failed; rolled back node and panel interfaces", "", time.Now())
		st := saveFailedState("rolled_back", commitErr.Error(), hint, "rolled_back")
		return http.StatusUnprocessableEntity, greApplyResponse{
			OK:       false,
			MgmtMode: n.EffectiveMgmtMode(),
			Config:   n.MgmtGRE,
			State:    st,
			Stages:   stages,
			Error:    commitErr.Error(),
			Hint:     hint,
		}
	}

	addStage("commit", "Commit GRE configuration", "ok", "Node persisted gre.json and cancelled rollback timer", "", t5)

	// ---- Stage 6: Persist & Cutover ----
	t6 := time.Now()
	addStage("cutover", "Switch panel management traffic to GRE", "ok", fmt.Sprintf("Switched management transport to %s (%s)", cfg.Mode, cfg.NodeInnerIP), "", t6)

	activeState := store.NodeGREState{
		Status:        "active",
		LastAction:    action,
		LastAttemptAt: now,
		LastSuccessAt: now,
		LatencyMS:     latencyMS,
		MTUVerified:   mtuVerified,
		Stages:        stages,
	}
	prevMode := n.MgmtMode
	prevGRE := n.MgmtGRE
	prevState := n.MgmtGREState

	n.MgmtMode = cfg.Mode
	n.MgmtGRE = cfg
	n.MgmtGREState = activeState
	if err := db.SaveNode(n); err != nil {
		// Restore previous node & panel state on DB failure without breaking an existing GRE tunnel.
		n.MgmtMode, n.MgmtGRE, n.MgmtGREState = prevMode, prevGRE, prevState
		rbCtx, cancelRB := context.WithTimeout(context.Background(), 5*time.Second)
		if prevGRE.IsConfigured() && (prevMode == store.MgmtModeGRE4 || prevMode == store.MgmtModeGRE6) {
			prevNorm := prevGRE.Normalize(n.ID)
			if prevNorm.Validate() == nil {
				_, _ = probeClient.PutMgmtGRE(rbCtx, node.GREApplyRequest{
					Spec:   nodeGRESpec(prevNorm),
					Staged: false,
				})
			}
		} else {
			_, _ = curClient.DeleteMgmtGRE(rbCtx)
		}
		w.p.rollbackPanelGRE(rbCtx, cfg.Interface, prevPanelSpec)
		cancelRB()
		return http.StatusInternalServerError, greApplyResponse{
			OK:       false,
			MgmtMode: n.EffectiveMgmtMode(),
			Config:   n.MgmtGRE,
			State:    n.MgmtGREState,
			Stages:   stages,
			Error:    "save node GRE config to database: " + err.Error(),
		}
	}

	// Only remove a replaced panel interface AFTER DB save has succeeded.
	if prevPanelSpec != nil && prevPanelSpec.Interface != cfg.Interface {
		delCtx, cancelDel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = mgr.Delete(delCtx, prevPanelSpec.Interface)
		cancelDel()
	}

	w.p.syncNodesAfterGRE()
	w.greAudit(r, "node", "gre_"+action, fmt.Sprintf("%s (%s %s -> %s)", n.Name, cfg.Mode, cfg.Interface, cfg.NodeInnerIP), "ok")
	return http.StatusOK, greApplyResponse{
		OK:       true,
		MgmtMode: n.EffectiveMgmtMode(),
		Config:   n.MgmtGRE,
		State:    n.MgmtGREState,
		Stages:   stages,
	}
}

func (w *webServer) reconnectNodeGRE(rw http.ResponseWriter, r *http.Request) {
	id := pathID(r)
	unlock, ok := w.p.tryLockNodeGRE(id)
	if !ok {
		writeErr(rw, http.StatusConflict, "another GRE operation is already running on this node")
		return
	}
	defer unlock()

	db := w.p.greDB()
	n, err := db.Node(id)
	if err != nil {
		writeErr(rw, http.StatusNotFound, "no such node")
		return
	}
	if n.Local {
		writeErr(rw, http.StatusBadRequest, "GRE management tunnel is only available for remote nodes")
		return
	}
	if !n.MgmtGRE.IsConfigured() {
		writeErr(rw, http.StatusBadRequest, "no saved GRE configuration for this node")
		return
	}
	cfg := n.MgmtGRE.Normalize(n.ID)
	if err := cfg.Validate(); err != nil {
		writeErr(rw, http.StatusBadRequest, "saved GRE configuration is invalid: "+err.Error())
		return
	}

	now := time.Now().Unix()
	mgr := w.p.greManager()
	ensureCtx, cancelEnsure := context.WithTimeout(r.Context(), 10*time.Second)
	_, ensureErr := mgr.Ensure(ensureCtx, panelGRESpec(cfg))
	cancelEnsure()
	if ensureErr != nil {
		hint := classifyGREFailureHint(ensureErr, cfg)
		n.MgmtGREState.Status = "failed"
		n.MgmtGREState.LastAction = "reconnect"
		n.MgmtGREState.LastAttemptAt = now
		n.MgmtGREState.LastError = ensureErr.Error()
		n.MgmtGREState.Hint = hint
		_ = db.SaveNode(n)
		w.greAudit(r, "node", "gre_reconnect", n.Name+": "+ensureErr.Error(), "failed")
		writeJSONCode(rw, http.StatusUnprocessableEntity, greApplyResponse{
			OK:       false,
			MgmtMode: n.EffectiveMgmtMode(),
			Config:   n.MgmtGRE,
			State:    n.MgmtGREState,
			Error:    ensureErr.Error(),
			Hint:     hint,
		})
		return
	}

	// Probe over GRE directly first.
	probe := w.p.greProbeClient(n, cfg)
	defer probe.Close()
	verifyCtx, cancelVerify := context.WithTimeout(r.Context(), 8*time.Second)
	latencyMS, mtuVerified, verifyErr := w.p.verifyGRETunnel(verifyCtx, probe)
	cancelVerify()
	if verifyErr == nil {
		n.MgmtMode = cfg.Mode
		n.MgmtGRE = cfg
		n.MgmtGREState = store.NodeGREState{
			Status:        "active",
			LastAction:    "reconnect",
			LastAttemptAt: now,
			LastSuccessAt: now,
			LatencyMS:     latencyMS,
			MTUVerified:   mtuVerified,
		}
		if err := db.SaveNode(n); err != nil {
			writeErr(rw, http.StatusInternalServerError, err.Error())
			return
		}
		w.p.syncNodesAfterGRE()
		w.greAudit(r, "node", "gre_reconnect", fmt.Sprintf("%s (%s %s)", n.Name, cfg.Mode, cfg.Interface), "ok")
		writeJSON(rw, greApplyResponse{
			OK:       true,
			MgmtMode: n.EffectiveMgmtMode(),
			Config:   n.MgmtGRE,
			State:    n.MgmtGREState,
		})
		return
	}

	// GRE probe failed: if node is reachable via fallback/current path, re-apply full 6-stage flow.
	fbMode := cfg.FallbackMode
	if fbMode != store.MgmtModeXray {
		fbMode = store.MgmtModeDirect
	}
	fbClient := w.p.managementClient(n, fbMode)
	fbCtx, cancelFB := context.WithTimeout(r.Context(), 5*time.Second)
	_, fbErr := fbClient.Hello(fbCtx)
	cancelFB()
	fbClient.Close()
	if fbErr == nil {
		// Temporarily switch client lookup context via executeGREApply using current mode if fallback is current,
		// or if node was in gre mode, switch DB mode only if needed? No: keep DB safe, re-provision via fallback!
		if n.EffectiveMgmtMode() == store.MgmtModeGRE4 || n.EffectiveMgmtMode() == store.MgmtModeGRE6 {
			// Re-apply directly via fallback without mutating n.MgmtMode.
			status, resp := w.executeGREApplyWithClient(r, n, cfg, "reconnect", fbMode)
			writeJSONCode(rw, status, resp)
			return
		}
		status, resp := w.executeGREApply(r, id, cfg, "reconnect")
		writeJSONCode(rw, status, resp)
		return
	}

	hint := classifyGREFailureHint(verifyErr, cfg)
	n.MgmtGREState.Status = "degraded"
	n.MgmtGREState.LastAction = "reconnect"
	n.MgmtGREState.LastAttemptAt = now
	n.MgmtGREState.LastError = verifyErr.Error()
	n.MgmtGREState.Hint = hint
	_ = db.SaveNode(n)
	w.greAudit(r, "node", "gre_reconnect", n.Name+": "+verifyErr.Error(), "failed")
	writeJSONCode(rw, http.StatusUnprocessableEntity, greApplyResponse{
		OK:       false,
		MgmtMode: n.EffectiveMgmtMode(),
		Config:   n.MgmtGRE,
		State:    n.MgmtGREState,
		Error:    verifyErr.Error(),
		Hint:     hint,
	})
}

func (w *webServer) executeGREApplyWithClient(r *http.Request, n *store.Node, cfg store.NodeGREConfig, action, viaMode string) (int, greApplyResponse) {
	// Used by reconnect when GRE is down but fallback (direct/xray) is up.
	origMode := n.MgmtMode
	n.MgmtMode = viaMode
	// Save temporarily? No — build client directly and run stages without touching DB until commit.
	fbClient := w.p.managementClient(n, viaMode)
	defer fbClient.Close()
	n.MgmtMode = origMode

	now := time.Now().Unix()
	db := w.p.greDB()
	mgr := w.p.greManager()
	nodeCtx, cancelNode := context.WithTimeout(r.Context(), 15*time.Second)
	_, nodeErr := fbClient.PutMgmtGRE(nodeCtx, node.GREApplyRequest{
		Spec:             nodeGRESpec(cfg),
		Staged:           true,
		CommitTimeoutSec: 45,
	})
	cancelNode()
	if nodeErr != nil {
		hint := classifyGREFailureHint(nodeErr, cfg)
		n.MgmtGREState.Status = "degraded"
		n.MgmtGREState.LastAction = action
		n.MgmtGREState.LastAttemptAt = now
		n.MgmtGREState.LastError = nodeErr.Error()
		n.MgmtGREState.Hint = hint
		_ = db.SaveNode(n)
		w.greAudit(r, "node", "gre_"+action, n.Name+": "+nodeErr.Error(), "failed")
		return http.StatusUnprocessableEntity, greApplyResponse{
			OK: false, MgmtMode: n.EffectiveMgmtMode(), Config: n.MgmtGRE, State: n.MgmtGREState, Error: nodeErr.Error(), Hint: hint,
		}
	}

	probe := w.p.greProbeClient(n, cfg)
	defer probe.Close()
	verifyCtx, cancelVerify := context.WithTimeout(r.Context(), 10*time.Second)
	latencyMS, mtuVerified, verifyErr := w.p.verifyGRETunnel(verifyCtx, probe)
	cancelVerify()
	if verifyErr != nil {
		rbCtx, cancelRB := context.WithTimeout(context.Background(), 5*time.Second)
		_, _ = fbClient.RollbackMgmtGRE(rbCtx)
		cancelRB()
		hint := classifyGREFailureHint(verifyErr, cfg)
		n.MgmtGREState.Status = "rolled_back"
		n.MgmtGREState.LastAction = action
		n.MgmtGREState.LastAttemptAt = now
		n.MgmtGREState.LastError = verifyErr.Error()
		n.MgmtGREState.Hint = hint
		_ = db.SaveNode(n)
		w.greAudit(r, "node", "gre_"+action, n.Name+": "+verifyErr.Error(), "rolled_back")
		return http.StatusUnprocessableEntity, greApplyResponse{
			OK: false, MgmtMode: n.EffectiveMgmtMode(), Config: n.MgmtGRE, State: n.MgmtGREState, Error: verifyErr.Error(), Hint: hint,
		}
	}

	commitCtx, cancelCommit := context.WithTimeout(r.Context(), 10*time.Second)
	_, commitErr := probe.CommitMgmtGRE(commitCtx)
	if commitErr != nil {
		_, commitErr = fbClient.CommitMgmtGRE(commitCtx)
	}
	cancelCommit()
	if commitErr != nil {
		rbCtx, cancelRB := context.WithTimeout(context.Background(), 5*time.Second)
		_, _ = fbClient.RollbackMgmtGRE(rbCtx)
		cancelRB()
		hint := classifyGREFailureHint(commitErr, cfg)
		n.MgmtGREState.Status = "rolled_back"
		n.MgmtGREState.LastAction = action
		n.MgmtGREState.LastAttemptAt = now
		n.MgmtGREState.LastError = commitErr.Error()
		n.MgmtGREState.Hint = hint
		_ = db.SaveNode(n)
		w.greAudit(r, "node", "gre_"+action, n.Name+": "+commitErr.Error(), "rolled_back")
		return http.StatusUnprocessableEntity, greApplyResponse{
			OK: false, MgmtMode: n.EffectiveMgmtMode(), Config: n.MgmtGRE, State: n.MgmtGREState, Error: commitErr.Error(), Hint: hint,
		}
	}
	_ = mgr // already ensured on panel
	n.MgmtMode = cfg.Mode
	n.MgmtGRE = cfg
	n.MgmtGREState = store.NodeGREState{
		Status:        "active",
		LastAction:    action,
		LastAttemptAt: now,
		LastSuccessAt: now,
		LatencyMS:     latencyMS,
		MTUVerified:   mtuVerified,
	}
	if err := db.SaveNode(n); err != nil {
		return http.StatusInternalServerError, greApplyResponse{OK: false, Error: err.Error()}
	}
	w.p.syncNodesAfterGRE()
	w.greAudit(r, "node", "gre_"+action, fmt.Sprintf("%s (%s %s)", n.Name, cfg.Mode, cfg.Interface), "ok")
	return http.StatusOK, greApplyResponse{
		OK: true, MgmtMode: n.EffectiveMgmtMode(), Config: n.MgmtGRE, State: n.MgmtGREState,
	}
}

type greFallbackRequest struct {
	FallbackMode string `json:"fallback_mode"`
	MgmtXrayTag  string `json:"mgmt_xray_tag"`
}

func resolveGREFallback(req greFallbackRequest, n *store.Node) (mode string, xrayTag string, err error) {
	mode = strings.ToLower(strings.TrimSpace(req.FallbackMode))
	if mode == "" {
		mode = strings.ToLower(strings.TrimSpace(n.MgmtGRE.FallbackMode))
	}
	if mode == "" {
		mode = store.MgmtModeDirect
	}
	if mode != store.MgmtModeDirect && mode != store.MgmtModeXray {
		return "", "", fmt.Errorf("fallback_mode must be %q or %q", store.MgmtModeDirect, store.MgmtModeXray)
	}
	if mode == store.MgmtModeXray {
		xrayTag = strings.TrimSpace(req.MgmtXrayTag)
		if xrayTag == "" {
			xrayTag = strings.TrimSpace(n.MgmtXrayTag)
		}
	}
	return mode, xrayTag, nil
}

func (p *Panel) deleteRemoteGREBestEffort(ctx context.Context, n *store.Node, fallbackMode string) {
	if !n.Joined {
		return
	}
	// Prefer the fallback transport (direct/xray) first so deleting the GRE link on the node
	// does not sever the TCP connection carrying the HTTP response.
	fb := p.managementClient(n, fallbackMode)
	defer fb.Close()
	fctx, fcancel := context.WithTimeout(ctx, 5*time.Second)
	_, err := fb.DeleteMgmtGRE(fctx)
	fcancel()
	if err == nil {
		return
	}
	if curMode := n.EffectiveMgmtMode(); curMode != fallbackMode {
		c, cleanup := p.currentMgmtClientForNode(n)
		defer cleanup()
		dctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		_, _ = c.DeleteMgmtGRE(dctx)
		cancel()
	}
}

func (w *webServer) disconnectNodeGRE(rw http.ResponseWriter, r *http.Request) {
	id := pathID(r)
	var req greFallbackRequest
	if r.Body != nil {
		if err := readJSON(r, &req); err != nil && !errors.Is(err, io.EOF) {
			writeErr(rw, http.StatusBadRequest, err.Error())
			return
		}
	}
	unlock, ok := w.p.tryLockNodeGRE(id)
	if !ok {
		writeErr(rw, http.StatusConflict, "another GRE operation is already running on this node")
		return
	}
	defer unlock()

	db := w.p.greDB()
	n, err := db.Node(id)
	if err != nil {
		writeErr(rw, http.StatusNotFound, "no such node")
		return
	}
	if n.Local {
		writeErr(rw, http.StatusBadRequest, "GRE management tunnel is only available for remote nodes")
		return
	}
	fallbackMode, xrayTag, err := resolveGREFallback(req, n)
	if err != nil {
		writeErr(rw, http.StatusBadRequest, err.Error())
		return
	}

	prevCopy := *n
	now := time.Now().Unix()
	n.MgmtMode = fallbackMode
	n.MgmtXrayTag = xrayTag
	n.MgmtGREState.Status = "disconnected"
	n.MgmtGREState.LastAction = "disconnect"
	n.MgmtGREState.LastAttemptAt = now
	n.MgmtGREState.LastSuccessAt = now
	n.MgmtGREState.LastError = ""
	n.MgmtGREState.Hint = ""
	if err := db.SaveNode(n); err != nil {
		writeErr(rw, http.StatusInternalServerError, err.Error())
		return
	}

	w.p.syncNodesAfterGRE()
	w.p.deleteRemoteGREBestEffort(r.Context(), &prevCopy, fallbackMode)

	if n.MgmtGRE.Interface != "" {
		delCtx, cancelDel := context.WithTimeout(r.Context(), 5*time.Second)
		_ = w.p.greManager().Delete(delCtx, n.MgmtGRE.Interface)
		cancelDel()
	}

	w.greAudit(r, "node", "gre_disconnect", fmt.Sprintf("%s switched to %s", n.Name, fallbackMode), "ok")
	writeJSON(rw, map[string]any{
		"ok":        true,
		"mgmt_mode": n.EffectiveMgmtMode(),
		"config":    n.MgmtGRE,
		"state":     n.MgmtGREState,
	})
}

func (w *webServer) deleteNodeGRE(rw http.ResponseWriter, r *http.Request) {
	id := pathID(r)
	var req greFallbackRequest
	if r.Body != nil {
		if err := readJSON(r, &req); err != nil && !errors.Is(err, io.EOF) {
			writeErr(rw, http.StatusBadRequest, err.Error())
			return
		}
	}
	if req.FallbackMode == "" {
		req.FallbackMode = r.URL.Query().Get("fallback_mode")
	}
	if req.MgmtXrayTag == "" {
		req.MgmtXrayTag = r.URL.Query().Get("mgmt_xray_tag")
	}

	unlock, ok := w.p.tryLockNodeGRE(id)
	if !ok {
		writeErr(rw, http.StatusConflict, "another GRE operation is already running on this node")
		return
	}
	defer unlock()

	db := w.p.greDB()
	n, err := db.Node(id)
	if err != nil {
		writeErr(rw, http.StatusNotFound, "no such node")
		return
	}
	if n.Local {
		writeErr(rw, http.StatusBadRequest, "GRE management tunnel is only available for remote nodes")
		return
	}
	fallbackMode, xrayTag, err := resolveGREFallback(req, n)
	if err != nil {
		writeErr(rw, http.StatusBadRequest, err.Error())
		return
	}

	prevCopy := *n
	oldIface := n.MgmtGRE.Interface
	now := time.Now().Unix()
	n.MgmtMode = fallbackMode
	n.MgmtXrayTag = xrayTag
	n.MgmtGRE = store.NodeGREConfig{}
	n.MgmtGREState = store.NodeGREState{
		Status:        "unconfigured",
		LastAction:    "delete",
		LastAttemptAt: now,
		LastSuccessAt: now,
	}
	if err := db.SaveNode(n); err != nil {
		writeErr(rw, http.StatusInternalServerError, err.Error())
		return
	}

	w.p.syncNodesAfterGRE()
	w.p.deleteRemoteGREBestEffort(r.Context(), &prevCopy, fallbackMode)

	if oldIface != "" {
		delCtx, cancelDel := context.WithTimeout(r.Context(), 5*time.Second)
		_ = w.p.greManager().Delete(delCtx, oldIface)
		cancelDel()
	}

	w.greAudit(r, "node", "gre_delete", fmt.Sprintf("%s switched to %s", n.Name, fallbackMode), "ok")
	writeJSON(rw, map[string]any{
		"ok":        true,
		"mgmt_mode": n.EffectiveMgmtMode(),
		"config":    n.MgmtGRE,
		"state":     n.MgmtGREState,
	})
}
