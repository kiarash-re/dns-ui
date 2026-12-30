package panel

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/dnssrv"
	"github.com/Sir-MmD/dns-ui/internal/logs"
	"github.com/Sir-MmD/dns-ui/internal/node"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

type poolUse struct {
	Group string       `json:"group"`
	Ports []store.Port `json:"ports"`
}

type NodeEdgeAffinityStatus struct {
	PreferredEdgeID     int64  `json:"preferred_edge_id,omitempty"`
	PreferredEdgeName   string `json:"preferred_edge_name,omitempty"`
	PreferredEdgeAddr   string `json:"preferred_edge_addr,omitempty"`
	PreferredEdgeStatus string `json:"preferred_edge_status,omitempty"`
	Active              bool   `json:"active"`
	FailoverActive      bool   `json:"failover_active"`
	FallbackEdgeID      int64  `json:"fallback_edge_id,omitempty"`
	FallbackEdgeName    string `json:"fallback_edge_name,omitempty"`
	OverrideCount       int    `json:"override_count,omitempty"`
}
type NodePoolSummary struct {
	TotalIPs            int    `json:"total_ips"`
	PrimaryIncluded     bool   `json:"primary_included"`
	PrimaryGroups       int    `json:"primary_groups"`
	ExtraIPs            int    `json:"extra_ips"`
	UsedIPs             int    `json:"used_ips"`
	FreeIPs             int    `json:"free_ips"`
	TotalGroups         int    `json:"total_groups"`
	SharedPortGroups    int    `json:"shared_port_groups"`
	RecommendedPoolSize string `json:"recommended_pool_size"`
	SizingHint          string `json:"sizing_hint,omitempty"`
}

func expandPoolInputs(raw []string) ([]string, error) {
	out := []string{}
	seen := map[string]bool{}
	add := func(a netip.Addr) {
		v := a.String()
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	for _, input := range raw {
		v := strings.TrimSpace(input)
		if a, err := netip.ParseAddr(v); err == nil && a.Is4() {
			add(a)
			continue
		}
		prefix, err := netip.ParsePrefix(v)
		if err != nil || !prefix.Addr().Is4() {
			return nil, fmt.Errorf("%s is not an IPv4 address or CIDR", input)
		}
		if prefix.Bits() < 26 {
			return nil, fmt.Errorf("%s is too large; use a compact /28 (8-14 IPs) pool", input)
		}
		prefix = prefix.Masked()
		for a := prefix.Addr(); prefix.Contains(a); a = a.Next() {
			next := a.Next()
			if prefix.Bits() <= 30 && (a == prefix.Addr() || !prefix.Contains(next)) {
				continue
			}
			add(a)
		}
	}
	return out, nil
}

func (w *webServer) validateNodeAffinity(n *store.Node) error {
	if n.PreferredEdgeID < 0 {
		return fmt.Errorf("preferred_edge_id must not be negative")
	}
	validateEdge := func(id int64) error {
		if id == n.ID {
			if !n.L7 && !n.L4 {
				return fmt.Errorf("edge %d must be an existing L7 or L4 node", id)
			}
			return nil
		}
		edge, err := w.p.DB.Node(id)
		if err != nil || edge == nil || (!edge.L7 && !edge.L4) {
			return fmt.Errorf("edge %d must be an existing L7 or L4 node", id)
		}
		return nil
	}
	if n.PreferredEdgeID > 0 {
		if err := validateEdge(n.PreferredEdgeID); err != nil {
			return err
		}
	}
	for group, edge := range n.EdgeOverrides {
		if edge <= 0 {
			delete(n.EdgeOverrides, group)
			continue
		}
		if group <= 0 {
			return fmt.Errorf("edge override group ID must be positive")
		}
		if _, err := w.p.DB.Group(group); err != nil {
			return fmt.Errorf("edge override group %d does not exist", group)
		}
		if err := validateEdge(edge); err != nil {
			return err
		}
	}
	return nil
}

type nodeOut struct {
	EffectiveDNSUpstreams  *store.EffectiveDNSUpstreams `json:"effective_dns_upstreams,omitempty"`
	DNSUpstreamsSyncStatus string                       `json:"dns_upstreams_sync_status,omitempty"`
	Availability           store.NodeAvailability       `json:"availability,omitempty"`
	EdgeAffinity           *NodeEdgeAffinityStatus      `json:"edge_affinity,omitempty"`
	PoolSummary            *NodePoolSummary             `json:"pool_summary,omitempty"`
	*store.Node
	CC            string               `json:"cc"`
	Live          Live                 `json:"live"`
	Traffic       int64                `json:"traffic_24h"`
	PoolUse       map[string][]poolUse `json:"pool_use"`
	Detected      []string             `json:"detected"`
	Install       string               `json:"install,omitempty"`
	InstallDocker string               `json:"install_docker,omitempty"` // the same join for a node that runs the Docker image
}

func (w *webServer) nodeView(n *store.Node, groups []*store.Group, traffic map[int64]int64, allNodes []*store.Node) nodeOut {
	var cfg config.DNS
	if w.p.DB != nil {
		cfg = config.LoadDNS(w.p.DB)
	}
	return w.nodeViewWithDNS(n, groups, traffic, allNodes, cfg)
}

func (w *webServer) nodeViewWithDNS(n *store.Node, groups []*store.Group, traffic map[int64]int64, allNodes []*store.Node, cfg config.DNS) nodeOut {
	if n.Local {
		cp := *n
		cp.DNS = cfg.PanelDNS
		n = &cp
	}
	o := nodeOut{Node: n, Traffic: traffic[n.ID], PoolUse: map[string][]poolUse{}}
	if snapshot := w.p.availability.Load(); snapshot != nil && time.Since(snapshot.at) < 2*time.Minute {
		o.Availability = snapshot.nodes[n.ID]
	}
	if w.p.nodes != nil {
		o.Live = w.p.nodes.live(n)
	}
	dns := w.nodeDNSView(n, cfg, o.Live)
	o.EffectiveDNSUpstreams, o.DNSUpstreamsSyncStatus = &dns.Effective, dns.SyncStatus
	if n.DNS || n.HasEdgeAffinity() {
		a := &NodeEdgeAffinityStatus{PreferredEdgeID: n.PreferredEdgeID, PreferredEdgeStatus: "none", OverrideCount: len(n.EdgeOverrides)}
		if n.PreferredEdgeID > 0 {
			a.PreferredEdgeStatus = "not_found"
			for _, edge := range allNodes {
				if edge.ID != n.PreferredEdgeID {
					continue
				}
				a.PreferredEdgeName = edge.Name
				a.PreferredEdgeAddr = edge.Addr
				switch {
				case !edge.Enabled:
					a.PreferredEdgeStatus = "disabled"
				case edge.Drain:
					a.PreferredEdgeStatus = "draining"
				case edge.Local:
					a.PreferredEdgeStatus = "active"
					a.Active = true
				case w.p.nodes == nil:
					a.PreferredEdgeStatus = "offline"
				default:
					live := w.p.nodes.live(edge)
					if live.TrafficEligible {
						a.PreferredEdgeStatus = "active"
						a.Active = true
					} else if !live.Reachable {
						a.PreferredEdgeStatus = "offline"
					} else {
						a.PreferredEdgeStatus = "unhealthy"
					}
				}
				break
			}
			if !a.Active {
				nodeByID := map[int64]*store.Node{}
				var allL7 []int64
				for _, edge := range allNodes {
					nodeByID[edge.ID] = edge
					if edge.Enabled && edge.L7 {
						allL7 = append(allL7, edge.ID)
					}
				}
				monitoring, _ := w.p.monitoring()
				source := n.ID
				if n.Local {
					source = 0
				}
				for _, group := range groups {
					if !group.Enabled || n.PreferredEdgeForGroup(group.ID) != n.PreferredEdgeID {
						continue
					}
					preferredTargeted := group.Layer != "L4" && group.AllNodes
					if !preferredTargeted {
						if group.NodeID == n.PreferredEdgeID {
							preferredTargeted = true
						} else {
							for _, id := range group.NodeIDs {
								if id == n.PreferredEdgeID {
									preferredTargeted = true
									break
								}
							}
						}
					}
					if !preferredTargeted {
						continue
					}
					ids := eligiblePolicyTargets(group, allL7, nodeByID)
					if w.p.nodes != nil {
						ids = w.p.monitorTargets(monitoring, source, group.ID, ids, nodeByID)
					}
					for _, id := range ids {
						edge := nodeByID[id]
						if id == n.PreferredEdgeID || edge == nil {
							continue
						}
						up := edge.Local && !edge.Drain
						if w.p.nodes != nil {
							up = w.p.nodes.isUp(edge)
						}
						if up {
							ip, err := netip.ParseAddr(edge.Addr)
							if err == nil && ip.Is4() {
								a.FailoverActive = true
								a.FallbackEdgeID = edge.ID
								a.FallbackEdgeName = edge.Name
								break
							}
						}
					}
					if a.FailoverActive {
						break
					}
				}
			}
		}
		o.EdgeAffinity = a
	}
	groups = l4Reservations(groups)
	if n.L4 || len(n.Pool) > 0 {
		ips := effectiveL4Pool(n)
		sum := &NodePoolSummary{TotalIPs: len(ips), RecommendedPoolSize: "/28 (8-14 IPs)"}
		a, err := netip.ParseAddr(n.Addr)
		sum.PrimaryIncluded = n.L4 && err == nil && a.Is4()
		for _, ip := range ips {
			if ip != n.Addr {
				sum.ExtraIPs++
			}
			used := false
			for _, g := range groups {
				if g.Layer == "L4" && g.NodeID == n.ID && g.PoolIP == ip {
					used = true
				}
			}
			if used {
				sum.UsedIPs++
			}
		}
		sum.FreeIPs = sum.TotalIPs - sum.UsedIPs
		for _, g := range groups {
			if g.Layer != "L4" || g.NodeID != n.ID {
				continue
			}
			sum.TotalGroups++
			if g.PoolIP == n.Addr {
				sum.PrimaryGroups++
			}
			shared := false
			for _, other := range groups {
				if other.ID == g.ID || other.Layer != "L4" || other.NodeID != n.ID {
					continue
				}
				for _, p := range g.Ports {
					for _, q := range other.Ports {
						if p.Overlaps(q) {
							shared = true
						}
					}
				}
			}
			if shared {
				sum.SharedPortGroups++
			}
		}
		switch {
		case sum.ExtraIPs == 0:
			sum.SizingHint = "direct_only"
		case sum.ExtraIPs > 14:
			sum.SizingHint = "oversized"
		default:
			sum.SizingHint = "compact_28"
		}
		o.PoolSummary = sum
	}
	if a, err := netip.ParseAddr(n.Addr); err == nil {
		o.CC = w.p.Country(a)
	}
	for _, g := range groups {
		if g.Layer == "L4" && g.NodeID == n.ID && g.PoolIP != "" {
			o.PoolUse[g.PoolIP] = append(o.PoolUse[g.PoolIP], poolUse{g.Name, g.Ports})
		}
	}
	// addresses found on the server, IPv4 only (pools are IPv4)
	seen := map[string]bool{}
	for _, a := range o.Live.Addrs {
		if ip, err := netip.ParseAddr(a); err == nil && ip.Is4() && !ip.IsPrivate() && !seen[a] {
			seen[a] = true
			o.Detected = append(o.Detected, a)
		}
	}
	if o.Detected == nil {
		o.Detected = []string{}
	}
	return o
}

func (w *webServer) traffic24h() map[int64]int64 {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := w.p.DB.Traffic24h(ctx, time.Now().Add(-24*time.Hour))
	if err != nil || out == nil {
		return map[int64]int64{}
	}
	return out
}

func (w *webServer) listNodes(rw http.ResponseWriter, r *http.Request) {
	out, err := w.nodeViews()
	if err != nil {
		writeErr(rw, 500, err.Error())
		return
	}
	writeJSON(rw, out)
}

func (w *webServer) nodeViews() ([]nodeOut, error) {
	nodes, err := w.p.DB.Nodes()
	if err != nil {
		return nil, err
	}
	cfg, err := config.ReadDNS(w.p.DB)
	if err != nil {
		return nil, fmt.Errorf("DNS settings unavailable")
	}
	groups, _ := w.p.DB.Groups()
	tr := w.traffic24h()
	out := make([]nodeOut, 0, len(nodes))
	for _, n := range nodes {
		out = append(out, w.nodeViewWithDNS(n, groups, tr, nodes, cfg))
	}
	return out, nil
}

// dockerRepo is the image a node in Docker runs, in the panel's version.
const dockerRepo = "ghcr.io/kiarash-re/dns-ui"

// joinToken creates a fresh install token for a node (valid 30 minutes, used once) and returns
// the install command for a server with systemd and the docker run command for the image.
func (w *webServer) joinToken(r *http.Request, n *store.Node) (string, string, error) {
	secret := store.RandomAlnum(24)
	n.JoinHash = store.Hash(secret)
	n.JoinExpires = time.Now().Add(30 * time.Minute).Unix()
	if err := w.p.DB.SaveNode(n); err != nil {
		return "", "", err
	}
	base := w.baseURL(r)
	t := node.JoinToken{Panel: base, Secret: secret, CA: w.p.CA.Fingerprint(), NodeID: n.ID, Port: n.APIPort}
	// the panel may have no trusted certificate yet, so the command checks node.sh by its
	// SHA-256 (and node.sh checks the binary) instead of trusting the connection
	sh, err := w.renderNodeSh(base)
	if err != nil {
		return "", "", err
	}
	sum := sha256.Sum256([]byte(sh))
	install := fmt.Sprintf("f=$(mktemp) && curl -fsSLk -o \"$f\" '%snode.sh' && echo \"%x  $f\" | sha256sum -c --quiet && bash \"$f\" --join %s; rm -f \"$f\"",
		base, sum, t.Encode())
	// the token is used once, so it may stay in the container's settings after the join
	docker := fmt.Sprintf("docker run -d --name dns-ui --network host --cap-add NET_ADMIN --restart unless-stopped -v dns-ui:/etc/dns-ui -e DNS_UI_JOIN='%s' %s:%s",
		t.Encode(), dockerRepo, versionString())
	return install, docker, nil
}

func (w *webServer) getNode(rw http.ResponseWriter, r *http.Request) {
	n, err := w.p.DB.Node(pathID(r))
	if err != nil {
		writeErr(rw, 404, "no such node")
		return
	}
	groups, _ := w.p.DB.Groups()
	nodes, _ := w.p.DB.Nodes()
	writeJSON(rw, w.nodeView(n, groups, w.traffic24h(), nodes))
}

func (w *webServer) saveNode(rw http.ResponseWriter, r *http.Request) {
	w.p.wtMu.Lock()
	defer w.p.wtMu.Unlock()
	var in struct {
		store.Node
		Settings *store.NodeMgmtSettings `json:"mgmt_settings"`
		Entry    *bool                   `json:"wt_entry"`
		Exit     *bool                   `json:"wt_exit"`
	}
	if err := readJSON(r, &in); err != nil {
		writeErr(rw, 400, err.Error())
		return
	}
	id := pathID(r)
	var n *store.Node
	if id != 0 {
		var err error
		if n, err = w.p.DB.Node(id); err != nil {
			writeErr(rw, 404, "no such node")
			return
		}
	} else {
		n = &store.Node{Enabled: true, APIPort: 2097}
	}
	if !n.Local {
		n.Name = strings.TrimSpace(in.Name)
		if n.Name == "" {
			writeErr(rw, 400, "enter a name")
			return
		}
		a, err := netip.ParseAddr(strings.TrimSpace(in.Addr))
		if err != nil || !a.Is4() {
			writeErr(rw, 400, "enter the node's public IPv4 address")
			return
		}
		if n.EffectiveMgmtMode() == store.MgmtModeWatTunnel && (a.String() != n.Addr || in.APIPort > 0 && in.APIPort != n.APIPort) {
			writeErr(rw, 409, "disconnect management WatTunnel before changing node address or API port")
			return
		}
		n.Addr = a.String()
		if in.APIPort > 0 && in.APIPort < 65536 {
			n.APIPort = in.APIPort
		}
		if in.Settings != nil {
			n.MgmtSettings = *in.Settings
			if err := n.ValidateMgmtSettings(); err != nil {
				writeErr(rw, 400, err.Error())
				return
			}
		}
		mgmtAddr := strings.TrimSpace(in.MgmtAddr)
		if mgmtAddr != "" && !config.ValidHost(mgmtAddr) {
			writeErr(rw, 400, "management address must be a valid IP address or hostname")
			return
		}
		n.MgmtAddr = mgmtAddr
		if in.MgmtPort < 0 || in.MgmtPort >= 65536 {
			writeErr(rw, 400, "management port must be between 1 and 65535 (or 0 to use node port)")
			return
		}
		n.MgmtPort = in.MgmtPort
		mgmtMode := strings.ToLower(strings.TrimSpace(in.MgmtMode))
		if n.EffectiveMgmtMode() == store.MgmtModeWatTunnel {
			if mgmtMode != "" && mgmtMode != store.MgmtModeWatTunnel {
				writeErr(rw, 409, "use the WatTunnel disconnect endpoint to verify fallback first")
				return
			}
			mgmtMode = store.MgmtModeWatTunnel
		}
		switch mgmtMode {
		case store.MgmtModeWatTunnel:
			// Config, PSK and verified state are owned by the staged management API.
			if n.EffectiveMgmtMode() != mgmtMode || !n.MgmtWT.Enabled {
				writeErr(rw, 400, "use the WatTunnel apply endpoint to enable management")
				return
			}
		case "", store.MgmtModeDirect:
			n.MgmtMode = store.MgmtModeDirect
			n.MgmtXrayTag = ""
		case store.MgmtModeXray:
			n.MgmtMode = store.MgmtModeXray
			n.MgmtXrayTag = strings.TrimSpace(in.MgmtXrayTag)
		case store.MgmtModeGRE4, store.MgmtModeGRE6:
			if in.MgmtGRE.IsConfigured() {
				cfg := in.MgmtGRE.Normalize(n.ID)
				if err := cfg.Validate(); err != nil {
					writeErr(rw, 400, "invalid GRE configuration: "+err.Error())
					return
				}
				n.MgmtGRE = cfg
			}
			if !n.MgmtGRE.IsConfigured() {
				writeErr(rw, 400, "GRE management mode requires a configured GRE tunnel")
				return
			}
			cfg := n.MgmtGRE.Normalize(n.ID)
			if err := cfg.Validate(); err != nil {
				writeErr(rw, 400, "invalid GRE configuration: "+err.Error())
				return
			}
			if cfg.Mode != mgmtMode {
				writeErr(rw, 400, fmt.Sprintf("management mode %q does not match GRE config mode %q", mgmtMode, cfg.Mode))
				return
			}
			allNodes, err := w.p.DB.Nodes()
			if err != nil {
				writeErr(rw, 500, err.Error())
				return
			}
			if err := checkNodeGRECollisions(n.ID, cfg, allNodes); err != nil {
				writeErr(rw, 409, err.Error())
				return
			}
			n.MgmtMode = mgmtMode
			n.MgmtXrayTag = ""
		default:
			writeErr(rw, 400, "management mode must be direct, xray, gre4, gre6 or wattunnel")
			return
		}
	}
	if in.Addr6 != "" {
		if a, err := netip.ParseAddr(in.Addr6); err == nil && a.Is6() {
			n.Addr6 = a.String()
		}
	} else if !n.Local {
		n.Addr6 = ""
	}
	n.Enabled = in.Enabled || n.Local
	n.L7, n.L4 = in.L7, in.L4
	n.Xray = in.Xray
	if in.Entry != nil {
		n.WTEntry = *in.Entry
	}
	if in.Exit != nil {
		n.WTExit = *in.Exit
	}
	n.Drain = in.Drain
	if !n.Local {
		n.DNS = in.DNS
		if !n.L7 && !n.L4 && !n.DNS && !n.Xray && !n.WTEntry && !n.WTExit {
			writeErr(rw, 400, "choose at least one role: Layer 7, Layer 4, DNS Server, Xray, WatTunnel Entry or Exit")
			return
		}
	}
	// pool IPs: IPv4 only; keep the ones groups use
	dcfg, err := config.ReadDNS(w.p.DB)
	if err != nil {
		writeErr(rw, 500, "DNS settings unavailable")
		return
	}
	gen, err := config.ReadGeneral(w.p.DB)
	if err != nil {
		writeErr(rw, 500, "general settings unavailable")
		return
	}
	if n.Local {
		dcfg.PanelDNS = in.DNS
	}
	if err := checkListenerOwner(n, dcfg, gen); err != nil {
		writeErr(rw, 400, err.Error())
		return
	}
	groups, err := w.p.DB.Groups()
	if err != nil {
		writeErr(rw, 500, "group inventory unavailable")
		return
	}
	pool, err := expandPoolInputs(in.Pool)
	if err != nil {
		writeErr(rw, 400, err.Error())
		return
	}
	seen := map[string]bool{}
	for _, ip := range pool {
		seen[ip] = true
	}
	n.PreferredEdgeID, n.EdgeOverrides = in.PreferredEdgeID, in.EdgeOverrides
	if err := w.validateNodeAffinity(n); err != nil {
		writeErr(rw, 400, err.Error())
		return
	}
	if !n.L4 {
		pool = nil
	}
	for _, g := range l4Reservations(groups) {
		if g.Layer == "L4" && g.NodeID == n.ID && g.PoolIP != "" && !seen[g.PoolIP] && !(n.L4 && g.PoolIP == n.Addr) {
			writeErr(rw, 400, g.PoolIP+" is used by "+g.Name+": move or delete that group first")
			return
		}
		targetsNode := g.NodeID == n.ID
		if !targetsNode && !g.AllNodes {
			for _, nid := range g.NodeIDs {
				if nid == n.ID {
					targetsNode = true
					break
				}
			}
		}
		if targetsNode && !g.AllNodes && g.Enabled && ((g.Layer == "L7" && !n.L7) || (g.Layer == "L4" && !n.L4)) {
			writeErr(rw, 400, g.Name+" forwards "+g.Layer+" here: change that group first")
			return
		}
	}
	if pool == nil {
		pool = []string{}
	}
	n.Pool = pool
	isNew := n.ID == 0
	if err := w.saveNodeWithDNS(n, in.DNSUpstreams); err != nil {
		writeErr(rw, 400, err.Error())
		return
	}
	if n.Local {
		dcfg, revision, err := config.ReadDNSRevision(w.p.DB)
		if err != nil {
			writeErr(rw, 500, "node saved but could not read DNS settings")
			return
		}
		if in.DNS != dcfg.PanelDNS {
			oldDoH := dohListener(dcfg)
			dcfg.PanelDNS = in.DNS
			if _, err := w.p.DB.PutVersionedJSON(config.KeyDNS, dcfg, revision); err != nil {
				if err == store.ErrSettingConflict {
					writeErr(rw, 409, "node saved but "+err.Error())
				} else {
					writeErr(rw, 500, "node saved but could not update DNS settings")
				}
				return
			}
			if w.p.DNS != nil {
				if !dcfg.PanelDNS || dcfg.Stopped {
					w.p.DNS.Stop()
				} else if err := w.p.DNS.Start(dcfg); err != nil {
					w.p.Log.Warn("dns start", "comp", "dns", "err", err)
				}
			}
			if oldDoH.Enabled {
				w.restart()
			}
		}
		if w.p.Xray != nil {
			xcfg := config.LoadXray(w.p.DB)
			if n.Xray && xcfg.Enabled {
				if !w.p.Xray.Status().Running {
					if err := w.p.Xray.Apply(xcfg); err != nil {
						w.p.Log.Warn("xray start", "comp", "xray", "err", err)
					}
				}
			} else if !n.Xray {
				w.p.Xray.Stop()
			}
			w.p.xrayGen.Add(1)
		}
	}
	nodes, _ := w.p.DB.Nodes()
	out := w.nodeView(n, groups, w.traffic24h(), nodes)
	if isNew {
		cmd, dcmd, err := w.joinToken(r, n)
		if err != nil {
			writeErr(rw, 500, err.Error())
			return
		}
		out.Install, out.InstallDocker = cmd, dcmd
		out.JoinExpires = n.JoinExpires
		w.audit(r, "node", "Node added", n.Name+" ("+layers(n)+")", "saved")
	} else {
		w.audit(r, "node", "Node changed", n.Name+" ("+layers(n)+")", "saved")
	}
	w.p.Rebuild()
	writeJSON(rw, out)
}

func layers(n *store.Node) string {
	var l []string
	if n.L7 {
		l = append(l, "L7")
	}
	if n.L4 {
		l = append(l, "L4")
	}
	return strings.Join(l, "+")
}

func (w *webServer) toggleNode(rw http.ResponseWriter, r *http.Request) {
	w.p.wtMu.Lock()
	defer w.p.wtMu.Unlock()
	var in struct {
		Enabled *bool `json:"enabled"`
		Drain   *bool `json:"drain"`
	}
	if err := readJSON(r, &in); err != nil {
		writeErr(rw, 400, err.Error())
		return
	}
	n, err := w.p.DB.Node(pathID(r))
	if err != nil {
		writeErr(rw, 404, "no such node")
		return
	}
	if in.Enabled != nil {
		if n.Local {
			writeErr(rw, 404, "no such node")
			return
		}
		n.Enabled = *in.Enabled
	}
	if in.Drain != nil {
		n.Drain = *in.Drain
	}
	w.p.DB.SaveNode(n)
	w.p.Rebuild()
	writeJSON(rw, map[string]bool{"ok": true})
}

func (w *webServer) deleteNode(rw http.ResponseWriter, r *http.Request) {
	w.p.wtMu.Lock()
	defer w.p.wtMu.Unlock()
	n, err := w.p.DB.Node(pathID(r))
	if err != nil || n.Local {
		writeErr(rw, 404, "no such node")
		return
	}
	tunnels, err := w.p.DB.ListWatTunnels(r.Context())
	if err != nil {
		writeErr(rw, 500, err.Error())
		return
	}
	for _, t := range tunnels {
		if t.EntryNodeID == n.ID || t.ExitNodeID == n.ID {
			writeErr(rw, 409, "delete WatTunnel "+t.Name+" before removing this node")
			return
		}
	}
	w.p.forgetPendingCerts(n.ID)
	if err := w.p.DB.DeleteNode(n.ID); err != nil {
		writeErr(rw, 400, err.Error())
		return
	}
	if iface := strings.TrimSpace(n.MgmtGRE.Interface); iface != "" {
		delCtx, cancelDel := context.WithTimeout(r.Context(), 5*time.Second)
		_ = w.p.greManager().Delete(delCtx, iface)
		cancelDel()
	}
	w.p.Rebuild()
	w.audit(r, "node", "Node deleted", n.Name, "saved")
	writeJSON(rw, map[string]bool{"ok": true})
}

func (w *webServer) restartNode(rw http.ResponseWriter, r *http.Request) {
	n, err := w.p.DB.Node(pathID(r))
	if err != nil {
		writeErr(rw, 404, "no such node")
		return
	}
	if n.Local {
		// the local engine: re-apply its config (listeners and rules start again)
		if err := w.p.Engine.Close(); err != nil {
			writeErr(rw, http.StatusBadGateway, err.Error())
			return
		}
		w.p.Rebuild()
		writeJSON(rw, map[string]bool{"ok": true})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	if err := w.p.nodes.restart(ctx, n.ID); err != nil {
		writeErr(rw, 502, err.Error())
		return
	}
	w.audit(r, "node", "Node restarted", n.Name, "ok")
	writeJSON(rw, map[string]bool{"ok": true})
}

// updateNodeNow moves a node to the panel's version now. It answers once the update has
// started; the node list shows it as updating, then with the new version.
func (w *webServer) updateNodeNow(rw http.ResponseWriter, r *http.Request) {
	n, err := w.p.DB.Node(pathID(r))
	if err != nil {
		writeErr(rw, 404, "no such node")
		return
	}
	if n.Local {
		writeErr(rw, 400, "this server runs the panel's version already")
		return
	}
	rn := w.p.nodes.get(n.ID)
	live := w.p.nodes.live(n)
	switch {
	case rn == nil || live.Status != "ok":
		writeErr(rw, 409, n.Name+" is not online")
		return
	case live.Updating:
		writeErr(rw, 409, n.Name+" is updating already")
		return
	case live.Version == versionString():
		writeErr(rw, 409, n.Name+" runs "+versionString()+" already")
		return
	case live.Docker:
		writeErr(rw, 409, n.Name+" runs in Docker: pull the new image on it and recreate the container (docker compose pull && docker compose up -d)")
		return
	case !w.p.nodes.updateSlot(true):
		writeErr(rw, 409, "another node is updating: try again in a minute")
		return
	}
	w.audit(r, "node", "Node update started", n.Name+", "+live.Version+" to "+versionString(), "ok")
	go w.p.nodes.updateNode(rn, n.Info.Arch, live.Version)
	writeJSON(rw, map[string]bool{"ok": true})
}

func (w *webServer) nodeToken(rw http.ResponseWriter, r *http.Request) {
	n, err := w.p.DB.Node(pathID(r))
	if err != nil || n.Local {
		writeErr(rw, 404, "no such node")
		return
	}
	cmd, dcmd, err := w.joinToken(r, n)
	if err != nil {
		writeErr(rw, 500, err.Error())
		return
	}
	writeJSON(rw, map[string]any{"install": cmd, "install_docker": dcmd, "expires": n.JoinExpires})
}

// nodeJoin is called by a new node with its install token (no session).
func (w *webServer) nodeJoin(rw http.ResponseWriter, r *http.Request) {
	var in node.JoinRequest
	if err := readJSON(r, &in); err != nil {
		writeErr(rw, 400, err.Error())
		return
	}
	ip := clientIP(r)
	key := "join|" + tryKey(ip)
	attempt, allowed := w.try(key)
	if !allowed {
		writeErr(rw, 429, "too many failed attempts")
		return
	}
	n, err := w.p.DB.Node(in.NodeID)
	if err != nil || n.Local || n.JoinHash == "" || n.JoinExpires < time.Now().Unix() ||
		!hmac.Equal([]byte(in.Proof), []byte(in.RequestProof([]byte(n.JoinHash)))) {
		w.tryFailed(key, attempt)
		w.audit(r, "node", "Node join refused", "invalid or expired token", "failed")
		writeErr(rw, 403, "the token is invalid or expired: create a new install command in the panel")
		return
	}
	w.tryOK(key)
	joinKey := []byte(n.JoinHash)
	addrs := append([]string{n.Addr}, in.Addrs...)
	cert, exp, serial, err := w.p.CA.SignNode([]byte(in.CSR), n.ID, addrs)
	if err != nil {
		writeErr(rw, 400, err.Error())
		return
	}
	n.JoinHash, n.JoinExpires = "", 0
	n.Joined = true
	w.p.forgetPendingCerts(n.ID)
	n.CertSerial, n.CertExpires = serial, exp.Unix()
	if in.Port > 0 {
		n.APIPort = in.Port
	}
	n.Info.Version, n.Info.Arch, n.Info.Addrs = in.Version, in.Arch, in.Addrs
	err = w.p.DB.SaveNode(n)
	if err == nil {
		err = w.p.DB.SetNodeCert(n.ID, serial, exp.Unix())
	}
	if err != nil {
		writeErr(rw, 500, err.Error())
		return
	}
	w.audit(r, "node", "Node joined", n.Name+" ("+layers(n)+"), mTLS certificate issued, valid 2 years", "ok")
	w.p.Log.Info("node joined", "comp", "node:"+n.Name, "from", ip)
	go func() { time.Sleep(2 * time.Second); w.p.Rebuild() }()
	resp := node.JoinResponse{Cert: string(cert), CA: string(w.p.CA.PEM), Name: n.Name}
	resp.Proof = resp.ResponseProof(joinKey)
	writeJSON(rw, resp)
}

func (w *webServer) updateAllNodes(rw http.ResponseWriter, r *http.Request) {
	queued, err := w.p.nodes.updateAllOutdated()
	if err != nil {
		writeErr(rw, 409, err.Error())
		return
	}
	if len(queued) > 0 {
		w.audit(r, "node", "Rolling node update started", strings.Join(queued, ", "), "ok")
	}
	writeJSON(rw, map[string]any{"ok": true, "queued": queued})
}

func (w *webServer) nodeDiagnostics(rw http.ResponseWriter, r *http.Request) {
	var in diagnosticInput
	if err := readJSON(r, &in); err != nil {
		writeErr(rw, 400, err.Error())
		return
	}
	if err := in.validate(true); err != nil {
		writeErr(rw, 400, err.Error())
		return
	}
	n, err := w.p.DB.Node(pathID(r))
	if err != nil {
		writeErr(rw, 404, "no such node")
		return
	}
	result, err := w.runDiagnostics(r.Context(), n, in)
	if err != nil {
		code := 400
		if err == errDiagnosticBusy {
			code = 429
		} else if err == context.DeadlineExceeded {
			code = 504
		}
		writeErr(rw, code, err.Error())
		return
	}
	writeJSON(rw, result)
}

func (w *webServer) syncNode(rw http.ResponseWriter, r *http.Request) {
	n, err := w.p.DB.Node(pathID(r))
	if err != nil {
		writeErr(rw, 404, "no such node")
		return
	}
	if n.Local {
		w.p.Rebuild()
		writeJSON(rw, map[string]bool{"ok": true})
		return
	}
	if err := w.p.nodes.forceSync(r.Context(), n.ID); err != nil {
		writeErr(rw, 502, err.Error())
		return
	}
	writeJSON(rw, map[string]bool{"ok": true})
}

func (w *webServer) nodeLogs(rw http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if strings.ToLower(strings.TrimSpace(q.Get("type"))) == "xray" {
		w.xrayNodeLogs(rw, r)
		return
	}
	n, err := w.p.DB.Node(pathID(r))
	if err != nil {
		writeErr(rw, 404, "no such node")
		return
	}
	lines := 200
	if raw := q.Get("lines"); raw != "" {
		if v, err := strconv.Atoi(raw); err == nil && v > 0 && v <= 500 {
			lines = v
		}
	} else if raw := q.Get("n"); raw != "" {
		if v, err := strconv.Atoi(raw); err == nil && v > 0 && v <= 500 {
			lines = v
		}
	}
	level := strings.ToLower(strings.TrimSpace(q.Get("level")))
	since, _ := strconv.ParseInt(q.Get("since"), 10, 64)
	if n.Local {
		entries, _, _, _, err := w.p.DB.ListSyslog(r.Context(), 0, level, "", "", lines)
		if err != nil {
			writeErr(rw, 500, err.Error())
			return
		}
		out := make([]node.NodeLogLine, 0, len(entries))
		for i := len(entries) - 1; i >= 0; i-- {
			e := entries[i]
			if since > 0 && e.TS < since {
				continue
			}
			out = append(out, node.NodeLogLine{
				TS:    e.TS,
				Level: e.Level,
				Comp:  e.Comp,
				Msg:   e.Msg,
			})
		}
		writeJSON(rw, map[string]any{"lines": out})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	out, err := w.p.nodes.nodeLogs(ctx, n.ID, lines, level, since)
	if err != nil {
		writeErr(rw, 502, err.Error())
		return
	}
	if out == nil {
		out = []node.NodeLogLine{}
	}
	writeJSON(rw, map[string]any{"lines": out})
}

func (w *webServer) nodeGeoUpdate(rw http.ResponseWriter, r *http.Request) {
	n, err := w.p.DB.Node(pathID(r))
	if err != nil {
		writeErr(rw, 404, "no such node")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()
	if n.Local {
		ver, changed, err := w.p.updateGeo(ctx, true)
		if err != nil {
			writeErr(rw, 502, err.Error())
			return
		}
		writeJSON(rw, map[string]any{"ok": true, "version": ver, "changed": changed})
		return
	}
	resp, err := w.p.nodes.geoUpdate(ctx, n.ID)
	if err != nil {
		writeErr(rw, 502, err.Error())
		return
	}
	writeJSON(rw, map[string]any{"ok": true, "version": resp.Version, "changed": resp.Changed})
}

func (w *webServer) nodeMapL4Relay(rw http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(rw, r.Body, 4096))
	var req node.RelayMapL4Request
	if err != nil || json.Unmarshal(body, &req) != nil {
		writeErr(rw, 400, "invalid relay request")
		return
	}
	if !w.relayAuth.Authorized(req.NodeID, w.p.relayToken(req.NodeID), node.RelayMapL4Path, r, body, time.Now()) {
		writeErr(rw, 403, "unauthorized relay")
		return
	}
	if auth, known := w.p.nodes.hasDNSNode(req.NodeID); known {
		if !auth {
			writeErr(rw, 403, "node is not authorized for DNS relay")
			return
		}
	} else {
		n, err := w.p.DB.Node(req.NodeID)
		if err != nil || !n.Enabled || !n.Joined || !n.DNS {
			writeErr(rw, 403, "node is not authorized for DNS relay")
			return
		}
	}
	groupOK := false
	if w.p.DNS != nil {
		if pol := w.p.DNS.Policy(); pol != nil && len(pol.Groups) > 0 {
			if g, ok := pol.Groups[req.GroupID]; ok && g.Layer == logs.L4 && g.NodeID == req.TargetNodeID {
				groupOK = true
			} else {
				writeErr(rw, 400, "invalid L4 group or target node")
				return
			}
		}
	}
	if !groupOK {
		g, err := w.p.DB.Group(req.GroupID)
		if err == nil && g.StandbyNodeID > 0 {
			var state dnssrv.StandbyState
			err = w.p.DB.GetJSON(standbyKey(g.ID), &state)
			if state.Generation == standbyRevision(g) && state.Current == g.StandbyNodeID {
				g = standbyGroup(g)
			}
		}
		if err != nil || !g.Enabled || g.Layer != "L4" || g.NodeID != req.TargetNodeID {
			writeErr(rw, 400, "invalid L4 group or target node")
			return
		}
	}
	var poolAddr netip.Addr
	if strings.TrimSpace(req.Pool) != "" {
		poolAddr, err = netip.ParseAddr(strings.TrimSpace(req.Pool))
		if err != nil {
			writeErr(rw, 400, "invalid pool address")
			return
		}
	}
	clientAddr, err := netip.ParseAddr(strings.TrimSpace(req.Client))
	if err != nil {
		writeErr(rw, 400, "invalid client address")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	if err := (mapper{w.p}).MapL4(ctx, req.TargetNodeID, req.GroupID, poolAddr.Unmap(), clientAddr.Unmap(), req.Name); err != nil {
		writeErr(rw, 502, err.Error())
		return
	}
	writeJSON(rw, map[string]bool{"ok": true})
}

func (w *webServer) nodeLearnRelay(rw http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(rw, r.Body, 4096))
	var req node.RelayLearnRequest
	if err != nil || json.Unmarshal(body, &req) != nil {
		writeErr(rw, 400, "invalid relay request")
		return
	}
	if !w.relayAuth.Authorized(req.NodeID, w.p.relayToken(req.NodeID), node.RelayLearnPath, r, body, time.Now()) {
		writeErr(rw, 403, "unauthorized relay")
		return
	}
	n, err := w.p.DB.Node(req.NodeID)
	if err != nil || !n.Enabled || !n.Joined || !n.DNS {
		writeErr(rw, 403, "node is not authorized for DNS relay")
		return
	}
	ip, err := netip.ParseAddr(strings.TrimSpace(req.IP))
	if err != nil {
		writeErr(rw, 400, "invalid IP address")
		return
	}
	cl, cerr := w.p.DB.Client(req.ClientID)
	if cerr != nil || !cl.Enabled || clientBlocked(cl) {
		writeErr(rw, 403, "unknown or blocked client")
		return
	}
	if w.p.DNS != nil {
		w.p.DNS.RecordLearned(cl.ID, cl.EffectiveMaxDevices(), ip.Unmap())
	}
	writeJSON(rw, map[string]bool{"ok": true})
}

func (w *webServer) nodeActivateRelay(rw http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(rw, r.Body, 4096))
	var req node.RelayActivateRequest
	if err != nil || json.Unmarshal(body, &req) != nil {
		writeErr(rw, 400, "invalid relay request")
		return
	}
	if !w.relayAuth.Authorized(req.NodeID, w.p.relayToken(req.NodeID), node.RelayActivatePath, r, body, time.Now()) {
		writeErr(rw, 403, "unauthorized relay")
		return
	}
	n, err := w.p.DB.Node(req.NodeID)
	if err != nil || !n.Enabled || !n.Joined || !n.DNS {
		writeErr(rw, 403, "node is not authorized for DNS relay")
		return
	}
	if _, _, err := w.p.activateOnHold(req.ClientID, true); err != nil {
		writeErr(rw, 502, err.Error())
		return
	}
	writeJSON(rw, map[string]bool{"ok": true})
}
