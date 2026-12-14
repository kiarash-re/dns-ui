package panel

import (
	"fmt"
	"net/netip"
	"os"
	"strings"
	"time"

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
	nodes      []*store.Node
	clients    []*store.Client
	gen        config.General
	dns        config.DNS
	ssl        config.SSL
	xray       xray.Settings
	monitoring monitorSettings
}

func (p *Panel) snapshot() (*snapshot, error) {
	s := &snapshot{gen: config.DefaultGeneral(), dns: config.DefaultDNS(), ssl: config.DefaultSSL(), xray: xray.DefaultSettings(), monitoring: defaultMonitoring()}
	rows, err := p.DB.ReadPolicy(map[string]any{
		config.KeyGeneral: &s.gen, config.KeyDNS: &s.dns, config.KeySSL: &s.ssl, config.KeyXray: &s.xray, monitorKey: &s.monitoring,
	})
	if err != nil {
		return nil, err
	}
	s.gen.Normalize()
	s.dns.Normalize()
	s.xray.Normalize()
	s.groups, s.nodes, s.clients = rows.Groups, rows.Nodes, rows.Clients
	return s, nil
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

// Rebuild reads the database and pushes the result to the DNS server, the local engine and
// every node. It is called after every change.
func (p *Panel) Rebuild() {
	if err := p.rebuild(); err != nil {
		p.Log.Error("rebuild failed", "err", err)
	}
}

func (p *Panel) rebuild() error {
	if p.DNS == nil || p.Engine == nil || p.nodes == nil || p.Geo == nil || p.usage == nil {
		return nil
	}
	p.buildMu.Lock()
	defer p.buildMu.Unlock()
	s, err := p.snapshot()
	if err != nil {
		return err
	}
	throttle, err := p.usage.compute(s)
	if err != nil {
		return err
	}
	dnsKey := fmt.Sprintf("%t|%s", s.dns.Cache, strings.Join(s.dns.Upstreams, ","))
	if dnsKey != p.lastDNSKey {
		cache := 0
		if s.dns.Cache {
			cache = 50000
		}
		r, err := resolver.New(s.dns.Upstreams, cache)
		if err != nil {
			return fmt.Errorf("bad upstream: %w", err)
		}
		p.DNS.SetResolver(r)
		p.lastDNSKey = dnsKey
	}
	ver := time.Now().UnixNano()
	p.cfgVer.Store(ver)

	// DNS policy
	pol := dnssrv.NewPolicy()
	pol.Whitelist = s.gen.Whitelist
	pol.Domain = strings.ToLower(strings.TrimSpace(s.gen.Domain))
	if s.dns.TTL > 0 {
		pol.TTL = uint32(s.dns.TTL)
	}
	p.DNS.SetLearnTTL(time.Duration(s.dns.AutoLearnTTLH) * time.Hour)
	nodeByID := map[int64]*store.Node{}
	var allL7 []int64
	for _, n := range s.nodes {
		nodeByID[n.ID] = n
		if !n.Enabled {
			continue
		}
		if n.L7 {
			allL7 = append(allL7, n.ID)
		}
		t := &dnssrv.Target{NodeID: n.ID, Name: n.Name, Up: p.nodes.isUp(n)}
		t.Addr4, _ = netip.ParseAddr(n.Addr)
		t.Addr6, _ = netip.ParseAddr(n.Addr6)
		pol.Targets[n.ID] = t
	}
	monitoring := s.monitoring
	groupTargets := map[int64][]int64{}
	var mg []match.Group
	for _, g := range s.groups {
		if !g.Enabled {
			continue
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
		if len(targetIDs) == 0 {
			continue
		}
		groupTargets[g.ID] = targetIDs
		targetIDs = p.monitorTargets(monitoring, 0, g.ID, targetIDs, nodeByID)
		r := &dnssrv.GroupRule{ID: g.ID, Name: g.Name, Layer: logs.L7, NodeID: targetIDs[0], NodeIDs: targetIDs}
		if g.Layer == "L4" {
			r.Layer = logs.L4
			r.Pool, _ = netip.ParseAddr(g.PoolIP)
		}
		pol.Groups[g.ID] = r
		mg = append(mg, match.Group{ID: g.ID, Domains: g.Domains, ExcludeDomains: g.ExcludeDomains, Geosite: g.Geosite})
	}
	pol.Matcher = match.BuildWithGlobalBypass(mg, s.dns.GlobalBypassDomains, p.Geo.Get().Site)
	if len(pol.Matcher.Missing) > 0 {
		p.Log.Warn("geosite categories not found", "comp", "dns", "names", pol.Matcher.Missing)
	}
	for _, c := range s.clients {
		update := dnsClient(c)
		pol.AddClient(update.Rule, update.IPs)
	}
	p.clientIPIdx.ReplaceAll(s.clients)
	ccs := p.buildClientConfs(s.clients)
	p.DNS.SetPolicy(pol)
	p.Log.Info("rules loaded", "comp", "dns", "groups", len(pol.Groups), "rules", pol.Matcher.Rules)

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
		dnsTargets = append(dnsTargets, engine.DNSTarget{NodeID: n.ID, Name: n.Name, Addr4: n.Addr, Addr6: n.Addr6, Up: p.nodes.isUp(n)})
	}
	var dnsGroups []engine.DNSGroup
	for _, g := range s.groups {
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
	edgeDNS := &engine.DNSConfig{
		Enabled:             !s.dns.Stopped,
		TTL:                 s.dns.TTL,
		Cache:               s.dns.Cache,
		Upstreams:           s.dns.Upstreams,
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
	for _, n := range s.nodes {
		cfg := engine.Config{Version: ver, NodeID: n.ID, L7: n.Enabled && n.L7, L4: n.Enabled && n.L4, Pool: n.Pool,
			GlobalBypassDomains: s.dns.GlobalBypassDomains,
			Whitelist:           s.gen.Whitelist, Clients: ccs, Throttle: throttle, Upstreams: s.dns.Upstreams, Geo: p.Geo.Get().Version,
			XrayEnabled: n.Enabled && n.Xray && xcfg.Enabled, XrayKillSwitch: xcfg.KillSwitch, XrayTUN: xcfg.TUNName}
		if !n.Local {
			cfg.ProbePeers = p.monitorPeers(monitoring, n.ID, nodeByID)
			cfg.Trusted = trusted
			if n.Enabled && n.DNS {
				nodeDNS := *edgeDNS
				if monitoring.Enabled {
					nodeDNS.Groups = append([]engine.DNSGroup(nil), edgeDNS.Groups...)
					for i, group := range nodeDNS.Groups {
						ids := p.monitorTargets(monitoring, n.ID, group.ID, group.NodeIDs, nodeByID)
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
			for _, tid := range groupTargets[g.ID] {
				if tid == n.ID {
					targeted = true
					break
				}
			}
			if !targeted {
				continue
			}
			cfg.Groups = append(cfg.Groups, engine.GroupConf{ID: g.ID, Name: g.Name, Layer: g.Layer, Domains: g.Domains, ExcludeDomains: g.ExcludeDomains, Geosite: g.Geosite, Pool: g.PoolIP, Ports: g.Ports, XrayOutbound: g.XrayOutbound})
		}
		if n.Local {
			if p.Xray != nil {
				if !cfg.XrayEnabled {
					p.Xray.Stop()
				} else if xcfg.Enabled && !p.Xray.Status().Running {
					xcfgCopy := xcfg
					go func() {
						if err := p.Xray.Apply(xcfgCopy); err != nil {
							p.Log.Warn("local xray start", "comp", "xray", "err", err)
						}
					}()
				}
			}
			if err := p.Engine.Apply(cfg); err != nil {
				p.Log.Error("local engine", "comp", "engine", "err", err)
			}
			continue
		}
		p.nodes.setConfig(n, cfg)
	}
	p.nodes.sync(s.nodes)
	return nil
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
