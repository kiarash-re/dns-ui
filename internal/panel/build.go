package panel

import (
	"context"
	"fmt"
	"github.com/Sir-MmD/dns-ui/internal/node"
	"github.com/Sir-MmD/dns-ui/internal/wattunnel"
	"net/netip"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/abuse"
	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/dnssrv"
	"github.com/Sir-MmD/dns-ui/internal/engine"
	"github.com/Sir-MmD/dns-ui/internal/logs"
	"github.com/Sir-MmD/dns-ui/internal/match"
	"github.com/Sir-MmD/dns-ui/internal/resolver"
	"github.com/Sir-MmD/dns-ui/internal/store"
	"github.com/Sir-MmD/dns-ui/internal/xray"
)

// snapshot is everything read from the database for one rebuild.
type snapshot struct {
	groups     []*store.Group
	tunnels    map[int64]store.WatTunnel
	nodes      []*store.Node
	clients    []*store.Client
	gen        config.General
	dns        config.DNS
	ssl        config.SSL
	xray       xray.Settings
	monitoring monitorSettings
	routing    routingConfig
}

func (p *Panel) snapshot() (*snapshot, error) {
	s := &snapshot{gen: config.DefaultGeneral(), dns: config.DefaultDNS(), ssl: config.DefaultSSL(), xray: xray.DefaultSettings(), monitoring: defaultMonitoring()}
	rows, err := p.DB.ReadPolicy(map[string]any{
		config.KeyGeneral: &s.gen, config.KeyDNS: &s.dns, config.KeySSL: &s.ssl, config.KeyXray: &s.xray, monitorKey: &s.monitoring, routingSetting: &s.routing,
	})
	if err != nil {
		return nil, err
	}
	s.gen.Normalize()
	s.dns.Normalize()
	s.xray.Normalize()
	s.groups, s.nodes, s.clients = rows.Groups, rows.Nodes, rows.Clients
	if slices.ContainsFunc(s.groups, func(g *store.Group) bool { return g.WTTunnelID > 0 }) {
		tunnels, err := p.DB.ListWatTunnels(context.Background())
		if err != nil {
			return nil, err
		}
		s.tunnels = make(map[int64]store.WatTunnel, len(tunnels))
		for _, t := range tunnels {
			s.tunnels[t.ID] = t
		}
	}
	return s, nil
}

func supportsWT(h node.Hello) bool { return h.WatTunnel != nil && h.WatTunnel.Supported }

func (p *Panel) wtTarget(g *store.Group, n *store.Node, t store.WatTunnel) bool {
	if n == nil || t.ID != g.WTTunnelID || t.Purpose != wattunnel.PurposeEdgeTraffic {
		return false
	}
	if n.ID != t.EntryNodeID {
		return g.Layer == "L7"
	}
	if n.Local {
		return true
	}
	if p.nodes != nil && n.Joined {
		if remote := p.nodes.get(n.ID); remote != nil {
			remote.mu.Lock()
			defer remote.mu.Unlock()
			return supportsWT(remote.hello)
		}
	}
	return false
}

func wtGroupConf(g *store.Group, t store.WatTunnel, nodeID int64) engine.GroupConf {
	c := engine.GroupConf{ID: g.ID, Name: g.Name, Layer: g.Layer, Domains: g.Domains, ExcludeDomains: g.ExcludeDomains, Geosite: g.Geosite, Pool: g.PoolIP, Ports: g.Ports, XrayOutbound: g.XrayOutbound}
	if g.WTTunnelID > 0 {
		c.XrayOutbound = ""
		// Only the Entry tunnels traffic. Other L7 members serve it directly.
		if g.Layer == "L7" && t.ID == g.WTTunnelID && nodeID != t.EntryNodeID {
			return c
		}
		c.WTTunnelID, c.WTFailOpen = g.WTTunnelID, g.WTFailOpen
		c.WTTunnelName = t.Name
		// Keep the ID even while disabled. An unavailable interface makes the
		// engine fail closed unless this group explicitly opted into fallback.
		if t.Enabled && t.ID == g.WTTunnelID {
			c.WTTunnelSlot, c.WTTunnelIface, c.WTTunnelLocalIP = t.RouteSlot, t.WGIface, t.WGEntryIP
		}
	}
	return c
}

// clientBlocked reports whether a client may not use the service now.
func clientBlocked(c *store.Client) bool {
	if !c.Enabled || c.Status == "disabled" {
		return true
	}
	if c.Status == "on_hold" {
		return false
	}
	if store.IsClientExpired(c.Expires, time.Now()) {
		return true
	}
	// over the limit with no speed left: stopped
	if c.LimitGB > 0 && c.SpeedMbps <= 0 && float64(c.UsedBytes) >= c.LimitGB*1e9 {
		return true
	}
	return false
}

// eligiblePolicyTargets is shared by the runtime and policy previews. Health
// influences target selection after matching, not group membership.
func eligiblePolicyTargets(g *store.Group, allL7 []int64, nodeByID map[int64]*store.Node) []int64 {
	if !g.Enabled {
		return nil
	}
	rawIDs := g.TargetNodeIDs(allL7)
	var targetIDs []int64
	for _, id := range rawIDs {
		n := nodeByID[id]
		if n == nil || !n.Enabled {
			continue
		}
		if g.Layer == "L4" {
			if !n.L4 {
				continue
			}
			if ip, err := netip.ParseAddr(g.PoolIP); err != nil || !ip.IsValid() {
				continue
			}
		} else {
			if !n.L7 {
				continue
			}
		}
		targetIDs = append(targetIDs, id)
	}
	return targetIDs
}

// PolicyNodeStatus reports honest per-node reconciliation status for a policy rebuild.
type PolicyNodeStatus struct {
	NodeID           int64  `json:"node_id"`
	Name             string `json:"name"`
	Status           string `json:"status"` // applied | queued | offline | failed
	RequestedVersion string `json:"requested_version,omitempty"`
	AppliedVersion   string `json:"applied_version,omitempty"`
	Error            string `json:"error,omitempty"`
}

// PolicyReconcileReport summarizes local and remote reconciliation after a policy rebuild.
type PolicyReconcileReport struct {
	RequestedVersion string
	Applied          bool
	Partial          bool
	Error            string
	LocalError       error
	Nodes            []PolicyNodeStatus
}

// A rebuild gives each changed node a new version. Compare the desired
// payload, including any client deltas already folded into the previous one.
// Clients and throttles use the same ordering for full builds and deltas.
func sameNodeConfig(a, b engine.Config) bool {
	if !slices.EqualFunc(a.Clients, b.Clients, engine.ClientConf.Equal) || !slices.Equal(a.Throttle, b.Throttle) {
		return false
	}
	a.Clients, b.Clients = nil, nil
	a.Throttle, b.Throttle = nil, nil
	a.Version, a.ClientRevision = b.Version, b.ClientRevision
	return reflect.DeepEqual(a, b)
}

// Rebuild reads the database and pushes the result to the DNS server, the local engine and
// every node. It is called after every change.
func (p *Panel) Rebuild() {
	if err := p.rebuild(); err != nil && p.Log != nil {
		p.Log.Error("rebuild failed", "err", err)
	}
}

func (p *Panel) rebuild() error {
	if p.rebuildFn == nil && (p.DNS == nil || p.Engine == nil || p.nodes == nil || p.Geo == nil || p.usage == nil) {
		return nil
	}
	report, err := p.rebuildWithReport()
	if err != nil {
		return err
	}
	return report.LocalError
}

func (p *Panel) rebuildWithReport() (PolicyReconcileReport, error) {
	if p.rebuildFn != nil {
		return p.rebuildFn()
	}
	if p.DB == nil {
		return PolicyReconcileReport{}, fmt.Errorf("panel database unavailable")
	}
	p.buildMu.Lock()
	defer p.buildMu.Unlock()
	s, err := p.snapshot()
	if err != nil {
		return PolicyReconcileReport{Error: err.Error()}, err
	}
	var throttle []engine.Throttle
	if p.usage != nil {
		throttle, err = p.usage.compute(s)
		if err != nil {
			return PolicyReconcileReport{Error: err.Error()}, err
		}
	}
	pw, err := p.packetSettings()
	if err != nil {
		return PolicyReconcileReport{}, err
	}
	actions, err := p.activeActions()
	if err != nil {
		return PolicyReconcileReport{}, err
	}
	return p.applySnapshot(s, throttle, pw, actions, time.Now().UnixNano())
}

// applySnapshot runs under buildMu after the rebuild inputs have been read.
func (p *Panel) applySnapshot(s *snapshot, throttle []engine.Throttle, pw packetSettings, actions []abuse.Action, ver int64) (PolicyReconcileReport, error) {
	verStr := strconv.FormatInt(ver, 10)
	// Keep the observed revision active until standby decisions consume it.

	// DNS policy
	pol := dnssrv.NewPolicy()
	pol.Whitelist = s.gen.Whitelist
	pol.Domain = strings.ToLower(strings.TrimSpace(s.gen.Domain))
	if s.dns.TTL > 0 {
		pol.TTL = uint32(s.dns.TTL)
	}
	nodeByID := map[int64]*store.Node{}
	var allL7 []int64
	var localNode *store.Node
	for _, n := range s.nodes {
		nodeByID[n.ID] = n
		if n.Local {
			localNode = n
		}
		if !n.Enabled {
			continue
		}
		if n.L7 {
			allL7 = append(allL7, n.ID)
		}
		up := n.Local && !n.Drain
		if p.nodes != nil {
			up = p.nodes.isUp(n)
		}
		t := &dnssrv.Target{NodeID: n.ID, Name: n.Name, Up: up}
		t.Addr4, _ = netip.ParseAddr(n.Addr)
		t.Addr6, _ = netip.ParseAddr(n.Addr6)
		pol.Targets[n.ID] = t
	}
	if p.DNS != nil {
		var localDNSUpstreams []string
		if localNode != nil {
			localDNSUpstreams = store.ResolveEffectiveUpstreams(s.dns.Upstreams, localNode.DNSUpstreams).EffectiveDNSUpstreams
		} else {
			localDNSUpstreams = slices.Clone(s.dns.Upstreams)
		}
		dnsKey := fmt.Sprintf("%t|%q", s.dns.Cache, localDNSUpstreams)
		if dnsKey != p.lastDNSKey {
			cache := 0
			if s.dns.Cache {
				cache = 50000
			}
			r, err := resolver.New(localDNSUpstreams, cache)
			if err != nil {
				return PolicyReconcileReport{Error: fmt.Sprintf("bad upstream: %v", err)}, fmt.Errorf("bad upstream: %w", err)
			}
			p.DNS.SetResolver(r)
			p.lastDNSKey = dnsKey
		}
		p.DNS.SetLearnTTL(time.Duration(s.dns.AutoLearnTTLH) * time.Hour)
	}
	monitoring := s.monitoring
	var resolverID int64
	if localNode != nil {
		resolverID = localNode.ID
	}
	byGroup := map[int64]*store.Group{}
	groupTargets := map[int64][]int64{}
	effective := map[int64]*store.Group{}
	var mg []match.Group
	for _, original := range s.groups {
		g, err := p.effectiveL4(original, nodeByID, time.Now())
		if err != nil {
			return PolicyReconcileReport{Error: err.Error()}, err
		}
		effective[g.ID] = g
		targetIDs := eligiblePolicyTargets(g, allL7, nodeByID)
		if g.WTTunnelID > 0 {
			t := s.tunnels[g.WTTunnelID]
			targetIDs = slices.DeleteFunc(targetIDs, func(id int64) bool {
				if p.wtTarget(g, nodeByID[id], t) {
					return false
				}
				if p.Log != nil {
					p.Log.Warn("excluding incompatible WatTunnel target", "node", id, "group", g.ID, "tunnel", g.WTTunnelID)
				}
				return true
			})
		}
		if len(targetIDs) == 0 {
			continue
		}
		groupTargets[g.ID] = targetIDs
		byGroup[g.ID] = g
		targetIDs = p.monitorTargets(monitoring, 0, g.ID, targetIDs, nodeByID)
		r := &dnssrv.GroupRule{ID: g.ID, Name: g.Name, Layer: logs.L7, NodeID: targetIDs[0], NodeIDs: targetIDs, PreferredNodeID: resolvePreferredEdge(localNode, g.ID, targetIDs, nodeByID)}
		if g.Layer == "L4" {
			r.Layer = logs.L4
			r.Pool, _ = netip.ParseAddr(g.PoolIP)
		}
		r.Packetway = p.servicePolicy(s, g, resolverID, nodeByID)
		pol.Groups[g.ID] = r
		mg = append(mg, match.Group{ID: g.ID, Domains: g.Domains, ExcludeDomains: g.ExcludeDomains, Geosite: g.Geosite})
	}
	pol.Matcher = match.BuildWithGlobalBypass(mg, s.dns.GlobalBypassDomains, p.geoSite())
	if len(pol.Matcher.Missing) > 0 && p.Log != nil {
		p.Log.Warn("geosite categories not found", "comp", "dns", "names", pol.Matcher.Missing)
	}
	for _, c := range s.clients {
		update := dnsClient(c)
		pol.AddClient(update.Rule, update.IPs)
	}
	p.clientIPIdx.ReplaceAll(s.clients)
	ccs := p.buildClientConfs(s.clients)
	if p.DNS != nil {
		p.DNS.SetPolicy(pol)
		if p.Log != nil {
			p.Log.Info("rules loaded", "comp", "dns", "groups", len(pol.Groups), "rules", pol.Matcher.Rules)
		}
	}

	// engine configs, one per node

	var trusted []string
	for _, n := range s.nodes {
		if n.Local {
			for _, a := range []string{n.Addr, n.Addr6} {
				if a != "" {
					trusted = append(trusted, a)
				}
			}
		}
	}
	// Build shared DNS Edge policy snapshot for remote nodes with DNS enabled.
	var dnsTargets []engine.DNSTarget
	for _, n := range s.nodes {
		if !n.Enabled {
			continue
		}
		up := n.Local && !n.Drain
		if p.nodes != nil {
			up = p.nodes.isUp(n)
		}
		dnsTargets = append(dnsTargets, engine.DNSTarget{NodeID: n.ID, Name: n.Name, Addr4: n.Addr, Addr6: n.Addr6, Up: up})
	}
	var dnsGroups []engine.DNSGroup
	for _, original := range s.groups {
		g := effective[original.ID]
		targetIDs := groupTargets[g.ID]
		if len(targetIDs) == 0 {
			continue
		}
		dnsGroups = append(dnsGroups, engine.DNSGroup{ID: g.ID, Name: g.Name, Layer: g.Layer, NodeID: targetIDs[0], NodeIDs: targetIDs, PoolIP: g.PoolIP, Domains: g.Domains, ExcludeDomains: g.ExcludeDomains, Geosite: g.Geosite})
	}
	var tlsCertPEM, tlsKeyPEM string
	if s.ssl.Method != "none" && s.ssl.Method != "" && s.ssl.CertPath != "" && s.ssl.KeyPath != "" {
		if cb, err1 := os.ReadFile(s.ssl.CertPath); err1 == nil {
			if kb, err2 := os.ReadFile(s.ssl.KeyPath); err2 == nil {
				tlsCertPEM = string(cb)
				tlsKeyPEM = string(kb)
			}
		}
	}
	p.updatePathRevision(s, pw, tlsCertPEM, ver)
	p.cfgVer.Store(ver)
	synthetic := p.SyntheticConfigForNode(0)
	if p.DNS != nil {
		if err := p.DNS.SetAdmission(pw.Admission); err != nil {
			return PolicyReconcileReport{}, err
		}
		if err := p.DNS.SetAbuse(pw.Abuse, actions, pw.Revision); err != nil {
			return PolicyReconcileReport{}, err
		}
		if err := p.DNS.SetSyntheticConfig(synthetic); err != nil {
			return PolicyReconcileReport{}, err
		}
	}
	edgeDNS := &engine.DNSConfig{
		Synthetic: synthetic, Admission: pw.Admission, AdmissionRevision: pw.Revision, Abuse: pw.Abuse, Containment: actions,
		Enabled:             !s.dns.Stopped,
		TTL:                 s.dns.TTL,
		Cache:               s.dns.Cache,
		Targets:             dnsTargets,
		Groups:              dnsGroups,
		GlobalBypassDomains: s.dns.GlobalBypassDomains,
		Listeners:           s.dns.Listeners,
		Domain:              strings.ToLower(strings.TrimSpace(s.gen.Domain)),
		TLSCertPEM:          tlsCertPEM,
		TLSKeyPEM:           tlsKeyPEM,
		AutoLearnTTLH:       s.dns.AutoLearnTTLH,
		PanelURL:            panelBaseURL(s.gen, p.Cert() != nil, nil),
	}

	xcfg := s.xray
	var xrayVer string
	if p.Xray != nil {
		if v, ok := p.Xray.InstalledVersion(); ok {
			xrayVer = v
		}
	}
	var geoVer string
	if p.Geo != nil {
		if f := p.Geo.Get(); f != nil {
			geoVer = f.Version
		}
	}

	type remoteRequest struct {
		node    *store.Node
		version int64
	}
	var (
		localErr    error
		nodeReports []PolicyNodeStatus
		remoteNodes []remoteRequest
	)
	for _, n := range s.nodes {
		eff := store.ResolveEffectiveUpstreams(s.dns.Upstreams, n.DNSUpstreams)
		cfg := engine.Config{Version: ver, NodeID: n.ID, L7: n.Enabled && n.L7, L4: n.Enabled && n.L4, Pool: n.Pool,
			GlobalBypassDomains: s.dns.GlobalBypassDomains,
			Upstreams:           eff.EffectiveEngineUpstreams,
			Whitelist:           s.gen.Whitelist, Clients: ccs, Throttle: throttle, Geo: geoVer,
			XrayEnabled: n.Enabled && n.Xray && xcfg.Enabled, XrayKillSwitch: xcfg.KillSwitch, XrayTUN: xcfg.TUNName}
		if cfg.L7 && synthetic.Enabled {
			cfg.ProbeAccounting = synthetic
			cfg.ProbeAccounting.PolicyRevision = ""
		}
		if !n.Local {
			cfg.PathMonitor = withStandbyTargets(monitoredListeners(pw.Path, s.gen, s.dns, p.localNodeID.Load()), s.groups)
			cfg.ProbePeers = p.monitorPeers(monitoring, n.ID, nodeByID)
			cfg.Trusted = trusted
			if n.Enabled && n.DNS {
				nodeDNS := *edgeDNS
				nodeDNS.Upstreams = eff.EffectiveDNSUpstreams
				if monitoring.Enabled || n.HasEdgeAffinity() || s.routing.Enabled {
					nodeDNS.Groups = append([]engine.DNSGroup(nil), edgeDNS.Groups...)
					for i, group := range nodeDNS.Groups {
						ids := group.NodeIDs
						if monitoring.Enabled {
							ids = p.monitorTargets(monitoring, n.ID, group.ID, ids, nodeByID)
						}
						nodeDNS.Groups[i].PreferredNodeID = resolvePreferredEdge(n, group.ID, ids, nodeByID)
						nodeDNS.Groups[i].Packetway = p.servicePolicy(s, byGroup[group.ID], n.ID, nodeByID)
						nodeDNS.Groups[i].NodeIDs = ids
						nodeDNS.Groups[i].NodeID = ids[0]
					}
				}
				nodeDNS.RelayToken = p.relayToken(n.ID)
				cfg.DNS = &nodeDNS
			}
			if cfg.XrayEnabled {
				xcfgCopy := xcfg
				cfg.XrayConfig = &xcfgCopy
				cfg.XrayVersion = xrayVer
			}
		}
		for _, g := range s.groups {
			if !g.Enabled {
				continue
			}
			targeted := false
			if g.Layer == "L4" && g.StandbyNodeID > 0 && g.WTTunnelID == 0 {
				if n.ID == g.StandbyNodeID {
					g = standbyGroup(g)
				} else if n.ID != g.NodeID {
					continue
				}
				targeted = n.L4 && n.Enabled
			}
			for _, tid := range groupTargets[g.ID] {
				if tid == n.ID {
					targeted = true
					break
				}
			}
			if !targeted {
				continue
			}
			cfg.Groups = append(cfg.Groups, wtGroupConf(g, s.tunnels[g.WTTunnelID], n.ID))
		}
		if n.Local {
			if p.Xray != nil {
				if !cfg.XrayEnabled {
					p.Xray.Stop()
				} else if xcfg.Enabled && !p.Xray.Status().Running {
					xcfgCopy := xcfg
					go func() {
						if err := p.Xray.Apply(xcfgCopy); err != nil && p.Log != nil {
							p.Log.Warn("local xray start", "comp", "xray", "err", err)
						}
					}()
				}
			}
			if p.Engine != nil {
				p.localL4Applied = 0
				if err := p.Engine.Apply(cfg); err != nil {
					localErr = fmt.Errorf("local engine: %w", err)
					if p.Log != nil {
						p.Log.Error("local engine", "comp", "engine", "err", err)
					}
					if n.Enabled {
						// Engine.Apply publishes the attempted configuration before
						// listener setup completes. A failed version is unconfirmed.
						nodeReports = append(nodeReports, PolicyNodeStatus{
							NodeID:           n.ID,
							Name:             n.Name,
							Status:           "failed",
							RequestedVersion: verStr,
							Error:            "local engine apply failed",
						})
					}
				} else if n.Enabled {
					p.localL4Applied = cfg.Version
					appliedVer := verStr
					if cur := p.Engine.Config(); cur.Version > 0 {
						appliedVer = strconv.FormatInt(cur.Version, 10)
					}
					nodeReports = append(nodeReports, PolicyNodeStatus{
						NodeID:           n.ID,
						Name:             n.Name,
						Status:           "applied",
						RequestedVersion: verStr,
						AppliedVersion:   appliedVer,
					})
				}
			} else if n.Enabled {
				localErr = fmt.Errorf("local engine unavailable")
				nodeReports = append(nodeReports, PolicyNodeStatus{
					NodeID: n.ID, Name: n.Name, Status: "failed", RequestedVersion: verStr, Error: localErr.Error(),
				})
			}
			continue
		}
		if p.nodes != nil {
			cfg.Version = p.nodes.setConfig(n, cfg)
		}
		if n.Enabled {
			remoteNodes = append(remoteNodes, remoteRequest{n, cfg.Version})
		}
	}
	if p.nodes != nil && p.CA != nil {
		p.nodes.sync(s.nodes)
	}

	for _, req := range remoteNodes {
		nodeReports = append(nodeReports, p.remoteNodeReconcileStatus(req.node, req.version, strconv.FormatInt(req.version, 10)))
	}

	return summarizeReconcileReport(verStr, localErr, nodeReports), nil
}

func (p *Panel) remoteNodeReconcileStatus(n *store.Node, ver int64, verStr string) PolicyNodeStatus {
	st := PolicyNodeStatus{
		NodeID:           n.ID,
		Name:             n.Name,
		RequestedVersion: verStr,
	}
	if !n.Joined {
		st.Status = "offline"
		st.Error = "node not joined"
		return st
	}
	if p.nodes == nil {
		st.Status = "offline"
		st.Error = "node manager unavailable"
		return st
	}
	live := p.nodes.live(n)
	if live.AppliedConfig != nil && live.AppliedConfig.Version > 0 {
		st.AppliedVersion = strconv.FormatInt(live.AppliedConfig.Version, 10)
	}
	switch {
	case live.Status == "down" || !live.Reachable || !live.AuthOK || !live.APIResponsive:
		st.Status = "offline"
		st.Error = "node offline or unavailable"
	case live.SyncError != "" || live.HealthState == "config_error" || live.HealthState == "online_sync_failed" || live.ConfigDegraded:
		st.Status = "failed"
		st.Error = "node config sync failed"
	case live.Synced && live.AppliedConfig != nil && live.AppliedConfig.Version == ver:
		st.Status = "applied"
	default:
		// Online node whose live AppliedConfig version has not yet confirmed ver.
		st.Status = "queued"
	}
	return st
}

func summarizeReconcileReport(verStr string, localErr error, nodes []PolicyNodeStatus) PolicyReconcileReport {
	report := PolicyReconcileReport{
		RequestedVersion: verStr,
		LocalError:       localErr,
		Nodes:            nodes,
	}
	if len(nodes) == 0 {
		if localErr != nil {
			report.Error = localErr.Error()
			return report
		}
		report.Applied = true
		return report
	}
	var appliedCount, queuedCount int
	var errs []string
	for _, n := range nodes {
		switch n.Status {
		case "applied":
			appliedCount++
		case "queued":
			queuedCount++
			errs = append(errs, fmt.Sprintf("node %s: config queued (not yet applied)", n.Name))
		case "offline":
			msg := n.Error
			if msg == "" {
				msg = "offline"
			}
			errs = append(errs, fmt.Sprintf("node %s: %s", n.Name, msg))
		case "failed":
			msg := n.Error
			if msg == "" {
				msg = "apply failed"
			}
			errs = append(errs, fmt.Sprintf("node %s: %s", n.Name, msg))
		}
	}
	report.Applied = appliedCount == len(nodes) && localErr == nil
	report.Partial = !report.Applied && (appliedCount > 0 || queuedCount > 0)
	if len(errs) > 0 {
		report.Error = strings.Join(errs, "; ")
	} else if localErr != nil {
		report.Error = localErr.Error()
	}
	return report
}

// buildClientConfs builds engine.ClientConf slices merging static client IPs with auto-learned IPs.
func (p *Panel) buildClientConfs(clients []*store.Client) []engine.ClientConf {
	ccs := make([]engine.ClientConf, 0, len(clients))
	for _, c := range clients {
		ips := make([]string, 0, len(c.IPs))
		seen := make(map[string]bool, len(c.IPs))
		for _, s := range c.IPs {
			if !seen[s] {
				seen[s] = true
				ips = append(ips, s)
			}
		}
		if p.DNS != nil {
			for _, a := range p.DNS.LearnedIPs(c.ID) {
				s := a.Unmap().String()
				if !seen[s] {
					seen[s] = true
					ips = append(ips, s)
				}
			}
		}
		ccs = append(ccs, engine.ClientConf{
			ID:          c.ID,
			Name:        c.Name,
			IPs:         ips,
			AuthKey:     c.AuthKey,
			MaxDevices:  c.EffectiveMaxDevices(),
			All:         c.AllGroups,
			Groups:      c.Groups,
			Blocked:     clientBlocked(c),
			OnHold:      c.Enabled && c.Status == "on_hold",
			ThrottleBps: clientThrottleRate(c),
		})
	}
	return ccs
}

func resolvePreferredEdge(dnsNode *store.Node, groupID int64, targetIDs []int64, nodeByID map[int64]*store.Node) int64 {
	if dnsNode == nil {
		return 0
	}
	pref := dnsNode.PreferredEdgeForGroup(groupID)
	if pref <= 0 {
		return 0
	}
	for _, id := range targetIDs {
		if id == pref && nodeByID[id] != nil && nodeByID[id].Enabled {
			return id
		}
	}
	return 0
}
