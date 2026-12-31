package panel

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/node"
	"github.com/Sir-MmD/dns-ui/internal/store"
	"github.com/Sir-MmD/dns-ui/internal/wattunnel"
)

var errWTConflict = store.ErrWTConflict

func (p *Panel) wtSettings() (wattunnel.CoreSettings, error) {
	s := config.ReadWatTunnel("")
	return s, p.DB.GetJSON(config.KeyWatTunnel, &s)
}

func wtPSK() string {
	var key [32]byte
	rand.Read(key[:])
	return base64.StdEncoding.EncodeToString(key[:])
}

func wtRedact(msg, key string) string {
	if key != "" {
		msg = strings.ReplaceAll(msg, key, "[redacted]")
	}
	return msg
}

func (p *Panel) wtEvent(ctx context.Context, t *store.WatTunnel, action string, err error) {
	ev := store.WatTunnelEvent{TunnelID: t.ID, Action: action, Message: t.Name, Level: "info"}
	if err != nil {
		ev.Level = "error"
		ev.Message = wtRedact(err.Error(), t.PSK)
	}
	if e := p.DB.AddWatTunnelEvent(ctx, ev); e != nil && p.Log != nil {
		p.Log.Warn("record WatTunnel event", "err", e)
	}
}

func wtStage(t *store.WatTunnel, name string, run func() error) error {
	start := time.Now()
	err := run()
	s := store.WTStageResult{Stage: name, Status: "ok", DurationMs: time.Since(start).Milliseconds()}
	if err != nil {
		s.Status = "failed"
		s.Message = wtRedact(err.Error(), t.PSK)
		if s.Message != err.Error() {
			err = errors.New(s.Message)
		}
		err = fmt.Errorf("%s: %w", name, err)
	}
	t.DeployStages = append(t.DeployStages, s)
	return err
}

type wtLeg struct {
	id      string
	hasPort bool
	reverse bool
}

// Use the same override IDs as wattunnel.ValidateTunnelConfig. Direction
// suffixes are routing hints, while "-rev" is part of the leg ID.
func wtLegs(expr string) []wtLeg {
	if expr == "fortress" {
		expr = "icmp+tcp+tls+wss+udp"
	}
	carriers := wattunnel.Carriers()
	var legs []wtLeg
	for _, part := range strings.Split(expr, "+") {
		id, _, _ := strings.Cut(part, ":")
		base, rev := strings.CutSuffix(id, "-rev")
		for _, cap := range carriers {
			if cap.Name == base {
				legs = append(legs, wtLeg{id: id, hasPort: cap.DefaultPort != 0, reverse: rev})
				break
			}
		}
	}
	return legs
}

// Allocate each port once, including explicit overrides and disabled rows.
func (p *Panel) allocateWTPorts(ctx context.Context, t *store.WatTunnel) error {
	used, err := p.DB.ReservedWTPorts(ctx, t.ID)
	if err != nil {
		return err
	}
	if err := t.ReservePorts(used); err != nil {
		return err
	}

	// Stage all allocations separately until every port has been reserved.
	next := *t
	next.PerLegPorts = maps.Clone(t.PerLegPorts)
	fields := []*int{&next.TransportPort, &next.LocalBindPort, &next.MetricsPort}
	if t.Purpose != wattunnel.PurposeMgmt || t.WGListenPort != 0 {
		fields = append(fields, &next.WGListenPort)
	}
	free := func(base int) (int, error) {
		for {
			port, err := p.DB.NextFreeLocalPort(ctx, base)
			if err != nil {
				return 0, err
			}
			if !used[port] {
				used[port] = true
				return port, nil
			}
			base = port + 1
		}
	}
	for i, port := range fields {
		if *port == 0 {
			*port, err = free(24000 + 2000*i)
			if err != nil {
				return err
			}
		}
	}
	base := 24000
	for _, id := range wattunnel.BondPortIDs(t.Carrier) {
		if next.PerLegPorts[id] != 0 {
			continue
		}
		port, err := free(base)
		if err != nil {
			return err
		}
		if next.PerLegPorts == nil {
			next.PerLegPorts = make(map[string]int)
		}
		next.PerLegPorts[id] = port
		base = port + 1
	}
	if next.PSK == "" {
		next.PSK = wtPSK()
	}
	next.HasPSK = true
	*t = next
	return nil
}

func wtAddress(t *store.WatTunnel) error {
	var err error
	t.RouteTable, err = wattunnel.RouteTableForSlot(t.RouteSlot)
	if err != nil {
		return err
	}
	t.FWMark, _ = wattunnel.TunnelMarkForSlot(t.RouteSlot)
	t.WGIface = fmt.Sprintf("dnswt%d", t.ID)
	t.WGEnabled = true
	t.WGSubnet, t.WGEntryIP, t.WGExitIP, err = wattunnel.AllocateTunnelSubnet(t.ID)
	if err != nil {
		return err
	}
	if t.IPv6Enabled {
		if t.IPv6Subnet == "" {
			t.IPv6Subnet, t.WGEntryIP6, t.WGExitIP6, err = store.AllocateTunnelSubnetIPv6(t.ID)
		} else {
			t.IPv6Subnet, t.WGEntryIP6, t.WGExitIP6, err = store.ValidateTunnelSubnetIPv6(t.IPv6Subnet, t.WGEntryIP6, t.WGExitIP6)
		}
	}
	return err
}

// wtIPv6SpecParams returns normalized IPv6 local/peer addresses and prefix length
// for a dual-stack tunnel so WGSpec IPv6 fields can be wired without duplicating parsing.
func wtIPv6SpecParams(t *store.WatTunnel, entry bool) (localIP6, peerIP6 string, prefixLen6 int, enabled bool) {
	if t == nil || !t.IPv6Enabled || t.IPv6Subnet == "" || t.WGEntryIP6 == "" || t.WGExitIP6 == "" {
		return "", "", 0, false
	}
	p, err := netip.ParsePrefix(t.IPv6Subnet)
	if err != nil || !p.Addr().Is6() {
		return "", "", 0, false
	}
	if entry {
		return t.WGEntryIP6, t.WGExitIP6, p.Bits(), true
	}
	return t.WGExitIP6, t.WGEntryIP6, p.Bits(), true
}

// Only tuning options come from advanced. Never accept a replacement
// endpoint, key, listener, forwarding allowlist or metrics address.
func wtOptions(raw json.RawMessage) (c wattunnel.TunnelConfig, err error) {
	if len(raw) == 0 {
		return c, nil
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&c) != nil || c.Name != "" || c.Mode != "" || c.Carrier != "" || c.Bind != "" || c.Listen != "" || c.Peer != "" || c.MetricsAddr != "" || c.Ports != nil || c.PerLegPeers != nil || c.PerLegListens != nil || c.AllowClients != nil || c.SrcIP != "" || c.PerLegSrcIPs != nil {
		return c, errors.New("invalid or reserved advanced WatTunnel option")
	}
	return c, nil
}

func wtConfig(t *store.WatTunnel, client bool, peer string, target int) (wattunnel.TunnelConfig, error) {
	c, err := wtOptions(t.Advanced)
	if err != nil {
		return c, err
	}
	c.Name = t.WGIface
	proto := "udp"
	if t.Purpose == wattunnel.PurposeMgmt {
		c.Name = fmt.Sprintf("mgmt-%d", t.ExitNodeID)
		proto = "tcp"
	}
	c.Key, c.Carrier, c.Reverse, c.BondMode = t.PSK, t.Carrier, t.ReverseMode, t.BondMode
	if c.Carrier == "" || c.Carrier == "auto" {
		c.Carrier = "udp"
	}
	if c.Reverse {
		c.Sessions = 1
	}
	c.Bind = "127.0.0.1"
	c.MetricsAddr = fmt.Sprintf("127.0.0.1:%d", t.MetricsPort)
	c.Mode = wattunnel.ModeServer
	c.Ports = []string{fmt.Sprintf("%d/%s", target, proto)}
	if client {
		c.Mode = wattunnel.ModeClient
		c.Ports = []string{fmt.Sprintf("%d:%d/%s", t.LocalBindPort, target, proto)}
	}
	legs := wtLegs(c.Carrier)
	bond := len(legs) > 1
	if bond {
		c.PerLegPeers = make(map[string]string)
		c.PerLegListens = make(map[string]string)
	}
	external := t.IsExternalExit() && client
	var extHost, extPort string
	if external {
		var splitErr error
		extHost, extPort, splitErr = net.SplitHostPort(t.ExternalEndpoint)
		if splitErr != nil || extHost == "" || extPort == "" {
			return c, errors.New("external WatTunnel endpoint must be host:port")
		}
	}
	for _, leg := range legs {
		port := t.TransportPort
		// Pre-migration tunnels retain their original endpoints until reprovisioned.
		if bond && t.PerLegPorts[leg.id] != 0 {
			port = t.PerLegPorts[leg.id]
		}
		dial := client != (leg.reverse || c.Reverse)
		if dial || client && leg.id == "icmp" {
			var addr string
			if external {
				addr = extHost
				if leg.hasPort {
					if bond && t.PerLegPorts[leg.id] != 0 {
						addr = net.JoinHostPort(extHost, strconv.Itoa(t.PerLegPorts[leg.id]))
					} else {
						addr = net.JoinHostPort(extHost, extPort)
					}
				}
			} else {
				addr = peer
				if leg.hasPort {
					addr = net.JoinHostPort(peer, strconv.Itoa(port))
				}
			}
			if bond {
				c.PerLegPeers[leg.id] = addr
			} else {
				c.Peer = addr
			}
		}
		// Reverse UDP still binds a socket on the dialing server. Without
		// an explicit listener every Exit would use the engine default.
		if leg.hasPort && (!dial || !client && (leg.id == "udp" || leg.id == "udp-rev")) {
			addr := fmt.Sprintf(":%d", port)
			if bond {
				c.PerLegListens[leg.id] = addr
			} else {
				c.Listen = addr
			}
		}
	}
	return c, wattunnel.ValidateTunnelConfig(c)
}

func wtRequest(t *store.WatTunnel, entry bool, peer string) (node.WatTunnelEnsureRequest, error) {
	c, err := wtConfig(t, entry, peer, t.WGListenPort)
	if err != nil {
		return node.WatTunnelEnsureRequest{}, err
	}
	spec := wattunnel.WGSpec{Interface: t.WGIface, PrefixLen: 30, MTU: t.WGMTU}
	req := node.WatTunnelEnsureRequest{Config: c, Key: t.PSK, WGConfig: &spec}
	if entry {
		spec.Role, spec.LocalIP, spec.PeerIP = "entry", t.WGEntryIP, t.WGExitIP
		allowed := []string{"0.0.0.0/0"}
		if local6, peer6, bits6, ok := wtIPv6SpecParams(t, true); ok {
			spec.LocalIP6, spec.PeerIP6, spec.PrefixLen6 = local6, peer6, bits6
			allowed = append(allowed, "::/0")
		}
		spec.Peers = []wattunnel.WGPeerSpec{{PublicKey: t.EffectiveExitWGPub(), Endpoint: fmt.Sprintf("127.0.0.1:%d", t.LocalBindPort), AllowedIPs: allowed, PersistentKeepalive: 25}}
		req.EdgeRouting = &node.WatTunnelEdgeRouting{Slot: t.RouteSlot, ExitWGIP: t.WGExitIP}
	} else {
		spec.Role, spec.LocalIP, spec.PeerIP, spec.ListenPort = "exit", t.WGExitIP, t.WGEntryIP, t.WGListenPort
		allowed := []string{t.WGEntryIP + "/32"}
		if local6, peer6, bits6, ok := wtIPv6SpecParams(t, false); ok {
			spec.LocalIP6, spec.PeerIP6, spec.PrefixLen6 = local6, peer6, bits6
			allowed = append(allowed, t.WGEntryIP6+"/128")
		}
		spec.Peers = []wattunnel.WGPeerSpec{{PublicKey: t.WGEntryPub, AllowedIPs: allowed}}
		req.ExitNetworking = &node.WatTunnelExitNetworking{Enabled: true, EdgeInnerIPs: []string{t.WGEntryIP}}
	}
	return req, spec.Validate()
}

type wtHost struct {
	p      *Panel
	n      *store.Node
	client *node.Client // nil only for the panel host
}

func (p *Panel) wtHost(id int64) (wtHost, error) {
	if id == 0 {
		return wtHost{p: p, n: &store.Node{Local: true}}, nil
	}
	n, err := p.DB.Node(id)
	if err != nil {
		return wtHost{}, err
	}
	h := wtHost{p: p, n: n}
	if !n.Local {
		h.client, err = p.nodes.clientFor(id)
		if err != nil {
			return wtHost{}, fmt.Errorf("node %d: %w", id, err)
		}
	}
	return h, nil
}

func (h wtHost) check(ctx context.Context, traffic bool) error {
	if !h.n.Local {
		hello, err := h.client.Hello(ctx)
		if err != nil {
			return err
		}
		if !supportsWT(hello) {
			return fmt.Errorf("upgrade node %d to a WatTunnel-capable version", h.n.ID)
		}
	}
	if !traffic {
		return nil
	}
	var pf wattunnel.WGPreflightResult
	if h.n.Local {
		pf = h.p.WG.WGPreflight(ctx)
	} else {
		st, err := h.client.GetWatTunnelStatus(ctx)
		if err != nil {
			return err
		}
		pf = st.WGPreflight
	}
	if !pf.OK {
		return fmt.Errorf("node %d needs WireGuard, iproute2, nftables and NET_ADMIN: %s", h.n.ID, strings.Join(pf.Errors, ", "))
	}
	return nil
}

func (h wtHost) ensureCore(ctx context.Context, s wattunnel.CoreSettings) error {
	if h.n.Local {
		if h.p.WatTunnel.CoreStatus().Installed {
			return nil
		}
		_, err := h.p.WatTunnel.InstallVersion(ctx, s.Repo, s.PinnedVersion, s.Mirror)
		return err
	}
	st, err := h.client.GetWatTunnelStatus(ctx)
	if err != nil {
		return err
	}
	if st.Core.Installed {
		return nil
	}
	core, err := h.client.InstallWatTunnelCore(ctx, node.WatTunnelInstallRequest{Repo: s.Repo, Version: s.PinnedVersion, Mirror: s.Mirror})
	if err == nil && !core.Installed {
		return errors.New("WatTunnel core did not install")
	}
	return err
}

func (h wtHost) key(ctx context.Context, iface string) (string, error) {
	if h.n.Local {
		return h.p.WG.EnsureKeyPair(iface)
	}
	return h.client.EnsureWGKey(ctx, iface)
}

func (h wtHost) ensure(ctx context.Context, t *store.WatTunnel, other wtHost) error {
	peer := ""
	if other.n != nil {
		peer = other.n.Addr
	}
	req, err := wtRequest(t, h.n.ID == t.EntryNodeID, peer)
	if err != nil {
		return err
	}
	if !h.n.Local {
		out, e := h.client.EnsureWatTunnel(ctx, t.WGIface, req)
		if e != nil {
			return e
		}
		if !out.OK {
			return fmt.Errorf("node %d did not apply tunnel: %s", h.n.ID, out.Error)
		}
		return nil
	}
	if err = h.p.WatTunnel.EnsureTunnel(ctx, req.Config); err != nil {
		return err
	}
	if err = h.p.WG.ApplyWG(ctx, *req.WGConfig); err != nil {
		return err
	}
	if req.EdgeRouting != nil {
		if err = h.p.WG.ApplyEdgeRouting(ctx, t.RouteSlot, t.WGIface, t.WGExitIP); err != nil {
			return err
		}
		if req.WGConfig != nil && req.WGConfig.LocalIP6 != "" {
			return h.p.WG.ApplyEdgeRoutingV6(ctx, t.RouteSlot, t.WGIface, t.WGExitIP6)
		}
		return nil
	}
	if err = h.p.WG.ApplyExitNetworking(ctx); err != nil {
		return err
	}
	if req.WGConfig != nil && req.WGConfig.LocalIP6 != "" {
		return h.p.WG.ApplyExitNATV6(ctx, t.WGIface, t.IPv6Subnet)
	}
	return nil
}

func (h wtHost) remove(ctx context.Context, t *store.WatTunnel, removeKey bool) error {
	if t.WGIface == "" {
		return nil
	}
	if err := wattunnel.ValidateWGIfaceName(t.WGIface); err != nil {
		return err
	}
	if !h.n.Local {
		return h.client.DeleteWatTunnel(ctx, t.WGIface, removeKey)
	}
	p := h.p
	err := p.WatTunnel.RemoveTunnel(t.WGIface)
	if h.n.ID == t.EntryNodeID {
		err = errors.Join(err, p.WG.RemoveEdgeRouting(ctx, t.RouteSlot, t.WGIface))
		err = errors.Join(err, p.WG.CleanupEdgeRoutingV6(ctx, t.RouteSlot, t.WGIface))
	}
	err = errors.Join(err, p.WG.RemoveWG(ctx, t.WGIface))
	isExit := !t.IsExternalExit() && h.n.ID == t.ExitNodeID
	if isExit {
		err = errors.Join(err, p.WG.CleanupExitNATV6(ctx, t.WGIface))
	}
	if isExit && err == nil {
		// WGManager regenerates the peer allowlist from the remaining WG specs.
		all, e := p.DB.ListWatTunnels(ctx)
		if e != nil {
			return e
		}
		last := true
		for _, other := range all {
			if other.ID != t.ID && other.ExitNodeID == h.n.ID && other.WGEnabled && other.AppliedExitRev > 0 {
				last = false
			}
		}
		if last {
			err = p.WG.RemoveExitNetworking(ctx)
		}
	}
	if err == nil && removeKey {
		e := os.Remove(filepath.Join(p.WatTunnel.Dir(), "wg", t.WGIface+".key"))
		if !errors.Is(e, os.ErrNotExist) {
			err = e
		}
	}
	return err
}

func wtValidateNode(n *store.Node, entry, auto bool) error {
	if n == nil || !n.Enabled || !n.Local && !n.Joined {
		return errors.New("both WatTunnel nodes must be enabled and joined")
	}
	if !n.Local && !auto && (entry && !n.WTEntry || !entry && !n.WTExit) {
		return fmt.Errorf("enable the required WatTunnel role on node %d", n.ID)
	}
	return nil
}

// bootstrapExternalWT allocates WGIface, ports, subnets, and the Entry node's
// WireGuard keypair when saving a disabled external exit tunnel so the operator
// can copy the real Entry WG public key before activating.
func (p *Panel) bootstrapExternalWT(t *store.WatTunnel, entry wtHost) error {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if t.WGMTU == 0 {
		if settings, err := p.wtSettings(); err == nil && settings.DefaultMTU != 0 {
			t.WGMTU = settings.DefaultMTU
		} else {
			t.WGMTU = 1360
		}
	}
	if err := p.allocateWTPorts(ctx, t); err != nil {
		return err
	}
	if t.RouteSlot == 0 {
		slot, err := p.DB.NextFreeRouteSlot(ctx, t.EntryNodeID)
		if err != nil {
			return err
		}
		t.RouteSlot = slot
	}
	wasNew := t.ID == 0
	if wasNew {
		t.DeployStatus = "disabled"
		if t.EffectiveExitWGPub() == "" {
			t.WGEnabled = false
		}
		if _, err := p.DB.SaveWatTunnel(ctx, t); err != nil {
			return err
		}
	}
	cleanupNew := func() {
		if wasNew && t.ID != 0 {
			_ = p.DB.DeleteWatTunnel(ctx, t.ID)
			t.ID = 0
		}
	}
	if err := wtAddress(t); err != nil {
		cleanupNew()
		return err
	}
	if pub := t.EffectiveExitWGPub(); pub != "" {
		t.WGExitPub = pub
		t.ExternalWGPub = pub
	} else {
		t.WGEnabled = false
	}
	if t.WGEntryPub == "" {
		pub, err := entry.key(ctx, t.WGIface)
		if err != nil {
			cleanupNew()
			return fmt.Errorf("generate Entry WireGuard key: %w", err)
		}
		t.WGEntryPub = pub
	}
	return nil
}

func (p *Panel) wtEndpoints(t *store.WatTunnel, auto bool) (wtHost, wtHost, error) {
	a, err := p.wtHost(t.EntryNodeID)
	if err != nil {
		return a, wtHost{}, err
	}
	if err = wtValidateNode(a.n, true, auto); err != nil {
		return a, wtHost{}, err
	}
	if t.IsExternalExit() {
		if err = store.ValidateExternalEndpoint(t.ExternalEndpoint); err != nil {
			return a, wtHost{}, err
		}
		if !t.Enabled && p != nil && p.DB != nil {
			if err = p.bootstrapExternalWT(t, a); err != nil {
				return a, wtHost{}, err
			}
		}
		return a, wtHost{}, nil
	}
	b, err := p.wtHost(t.ExitNodeID)
	if err != nil {
		return a, b, err
	}
	if err = wtValidateNode(b.n, false, auto); err != nil {
		return a, b, err
	}
	return a, b, nil
}

func (p *Panel) wtFailure(ctx context.Context, t, old *store.WatTunnel, err error) error {
	msg := wtRedact(err.Error(), t.PSK)
	stages := t.DeployStages
	if old != nil {
		keepPub := t.IsExternalExit() && old.WGEntryPub == "" && t.WGEntryPub != ""
		pub := t.WGEntryPub
		*t = *old
		t.PerLegPorts = maps.Clone(old.PerLegPorts)
		if keepPub {
			t.WGEntryPub = pub
		}
	} else {
		t.Enabled = false
		t.DeployStatus = "failed"
		t.AppliedEntryRev, t.AppliedExitRev = 0, 0
	}
	t.LastError, t.DeployStages = msg, stages
	if t.ID != 0 {
		_, e := p.DB.SaveWatTunnel(ctx, t)
		if msg != err.Error() {
			err = errors.New(msg)
		}
		err = errors.Join(err, e)
	}
	p.wtEvent(ctx, t, "provision_failed", err)
	return err
}

// Caller holds wtMu. A replacement keeps the old applied revision and keys
// until both endpoints (or Entry only for external exits) and the marked egress probe have succeeded.
func (p *Panel) provisionWT(ctx context.Context, t, old *store.WatTunnel, auto bool) (err error) {
	var entry, exit wtHost
	var settings wattunnel.CoreSettings
	var touchedEntry, touchedExit bool
	var health wtHealth
	external := t.IsExternalExit()
	t.DeployStages = nil
	t.LastError = ""
	defer func() {
		if err == nil {
			return
		}
		clean, cancel := context.WithTimeout(context.WithoutCancel(ctx), 60*time.Second)
		defer cancel()
		if touchedEntry || touchedExit {
			rb := wtStage(t, "rollback", func() error {
				if old != nil && old.Enabled && old.AppliedEntryRev > 0 {
					if external {
						return entry.ensure(clean, old, wtHost{})
					}
					return errors.Join(exit.ensure(clean, old, entry), entry.ensure(clean, old, exit))
				}
				var e error
				if touchedEntry {
					// Preserve Entry WG identity across unsuccessful activation attempts
					// for external exits so the operator can finish remote exit setup.
					e = entry.remove(clean, t, !external && (old == nil || old.WGEntryPub == ""))
				}
				if touchedExit && !external {
					e = errors.Join(e, exit.remove(clean, t, old == nil || old.WGExitPub == ""))
				}
				return e
			})
			err = errors.Join(err, rb)
		}
		err = p.wtFailure(clean, t, old, err)
	}()
	type wtStep struct {
		name string
		run  func() error
	}
	var steps []wtStep
	if external {
		steps = []wtStep{
			{"validate_nodes", func() error {
				var e error
				entry, _, e = p.wtEndpoints(t, auto)
				if e != nil {
					return e
				}
				pub := t.EffectiveExitWGPub()
				if pub == "" {
					return errors.New("external WireGuard public key is required to deploy an external exit tunnel")
				}
				if e = wattunnel.ValidateWGKey(pub); e != nil {
					return fmt.Errorf("invalid external WireGuard public key: %w", e)
				}
				settings, e = p.wtSettings()
				if e != nil {
					return e
				}
				if !entry.n.WTEntry {
					entry.n.WTEntry = true
					if e = p.DB.SaveNode(entry.n); e != nil {
						return e
					}
				}
				return nil
			}},
			{"preflight", func() error { return entry.check(ctx, true) }},
			{"entry_core", func() error { return entry.ensureCore(ctx, settings) }},
			{"exit_external_skipped", func() error { return nil }},
			{"allocate", func() error {
				if t.WGMTU == 0 {
					t.WGMTU = settings.DefaultMTU
				}
				if e := p.allocateWTPorts(ctx, t); e != nil {
					return e
				}
				if t.RouteSlot == 0 {
					slot, e := p.DB.NextFreeRouteSlot(ctx, t.EntryNodeID)
					if e != nil {
						return e
					}
					t.RouteSlot = slot
				}
				if t.ID == 0 {
					t.DeployStatus = "provisioning"
					if _, e := p.DB.SaveWatTunnel(ctx, t); e != nil {
						return e
					}
				}
				if e := wtAddress(t); e != nil {
					return e
				}
				t.WGExitPub = t.EffectiveExitWGPub()
				t.ExternalWGPub = t.WGExitPub
				if _, e := wtConfig(t, true, "", t.WGListenPort); e != nil {
					return e
				}
				if old == nil {
					_, e := p.DB.SaveWatTunnel(ctx, t)
					return e
				}
				return nil
			}},
			{"entry_key", func() error { touchedEntry = true; var e error; t.WGEntryPub, e = entry.key(ctx, t.WGIface); return e }},
			{"entry_client_wireguard_routing", func() error { return entry.ensure(ctx, t, wtHost{}) }},
			{"connectivity", func() error {
				return wtWait(ctx, 15*time.Second, func(c context.Context) error { return wtConnectivity(c, t, entry) })
			}},
			{"wg_handshake", func() error {
				return wtWait(ctx, 25*time.Second, func(c context.Context) error { return entry.handshake(c, t) })
			}},
			{"routing_firewall", func() error {
				out, e := wtProbeEntryOnly(ctx, t, entry)
				health = out
				if e != nil && !out.RoutingOK || !out.FirewallOK {
					return errors.Join(e, errors.New("verify Edge policy routing and edge kill-switch firewall"))
				}
				return nil
			}},
			{"exit_ip", func() error {
				if health.ExitIP == "" {
					return fmt.Errorf("marked exit IP verification failed: %s", health.Error)
				}
				return nil
			}},
			{"activate", func() error {
				t.AppliedEntryRev, t.AppliedExitRev, t.DeployStatus = t.DesiredRev, t.DesiredRev, "active"
				t.HealthState, _ = json.Marshal(health)
				return nil
			}},
		}
	} else {
		steps = []wtStep{
			{"validate_nodes", func() error {
				var e error
				entry, exit, e = p.wtEndpoints(t, auto)
				if e != nil {
					return e
				}
				settings, e = p.wtSettings()
				if e != nil {
					return e
				}
				if !entry.n.WTEntry {
					entry.n.WTEntry = true
					if e = p.DB.SaveNode(entry.n); e != nil {
						return e
					}
				}
				if !exit.n.WTExit {
					exit.n.WTExit = true
					if e = p.DB.SaveNode(exit.n); e != nil {
						return e
					}
				}
				return nil
			}},
			{"preflight", func() error { return errors.Join(entry.check(ctx, true), exit.check(ctx, true)) }},
			{"entry_core", func() error { return entry.ensureCore(ctx, settings) }},
			{"exit_core", func() error { return exit.ensureCore(ctx, settings) }},
			{"allocate", func() error {
				if t.WGMTU == 0 {
					t.WGMTU = settings.DefaultMTU
				}
				if e := p.allocateWTPorts(ctx, t); e != nil {
					return e
				}
				if t.RouteSlot == 0 {
					slot, e := p.DB.NextFreeRouteSlot(ctx, t.EntryNodeID)
					if e != nil {
						return e
					}
					t.RouteSlot = slot
				}
				if t.ID == 0 {
					t.DeployStatus = "provisioning"
					if _, e := p.DB.SaveWatTunnel(ctx, t); e != nil {
						return e
					}
				}
				if e := wtAddress(t); e != nil {
					return e
				}
				if _, e := wtConfig(t, true, exit.n.Addr, t.WGListenPort); e != nil {
					return e
				}
				if _, e := wtConfig(t, false, entry.n.Addr, t.WGListenPort); e != nil {
					return e
				}
				if old == nil {
					_, e := p.DB.SaveWatTunnel(ctx, t)
					return e
				}
				return nil
			}},
			{"entry_key", func() error { touchedEntry = true; var e error; t.WGEntryPub, e = entry.key(ctx, t.WGIface); return e }},
			{"exit_key", func() error { touchedExit = true; var e error; t.WGExitPub, e = exit.key(ctx, t.WGIface); return e }},
			{"exit_server_wireguard_firewall", func() error { return exit.ensure(ctx, t, entry) }},
			{"entry_client_wireguard_routing", func() error { return entry.ensure(ctx, t, exit) }},
			{"connectivity", func() error {
				return wtWait(ctx, 15*time.Second, func(c context.Context) error { return wtConnectivity(c, t, entry, exit) })
			}},
			{"wg_handshake", func() error {
				return wtWait(ctx, 25*time.Second, func(c context.Context) error { return entry.handshake(c, t) })
			}},
			{"routing_firewall", func() error {
				out, e := wtProbe(ctx, t, entry, exit)
				health = out
				if e != nil && !out.RoutingOK || !out.FirewallOK {
					return errors.Join(e, errors.New("verify Edge policy routing and both nftables tables"))
				}
				return nil
			}},
			{"exit_ip", func() error {
				if health.ExitIP == "" {
					return fmt.Errorf("marked exit IP verification failed: %s", health.Error)
				}
				return nil
			}},
			{"activate", func() error {
				t.AppliedEntryRev, t.AppliedExitRev, t.DeployStatus = t.DesiredRev, t.DesiredRev, "active"
				t.HealthState, _ = json.Marshal(health)
				return nil
			}},
		}
	}
	for _, s := range steps {
		if err = wtStage(t, s.name, s.run); err != nil {
			return err
		}
	}
	if _, err = p.DB.SaveWatTunnel(ctx, t); err != nil {
		return fmt.Errorf("persist applied revisions: %w", err)
	}
	p.wtEvent(ctx, t, "activated", nil)
	p.Rebuild()
	return nil
}

func wtWait(ctx context.Context, timeout time.Duration, check func(context.Context) error) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	for {
		err := check(ctx)
		if err == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return err
		case <-time.After(500 * time.Millisecond):
		}
	}
}

func (p *Panel) stopWT(ctx context.Context, t *store.WatTunnel, remove bool) error {
	if t.WGIface == "" {
		return nil
	}
	entry, err := p.wtHost(t.EntryNodeID)
	if err != nil {
		return err
	}
	if err = entry.remove(ctx, t, remove); err != nil {
		return fmt.Errorf("Entry cleanup: %w", err)
	}
	if t.IsExternalExit() {
		return nil
	}
	exit, err := p.wtHost(t.ExitNodeID)
	if err != nil {
		return err
	}
	if err = exit.remove(ctx, t, remove); err != nil {
		return fmt.Errorf("Exit cleanup: %w", err)
	}
	return nil
}

// DeleteTunnel disables dependent groups on explicit force, avoiding any
// unexpected switch to direct forwarding, even while the teardown is running.
func (p *Panel) DeleteTunnel(ctx context.Context, id int64, force bool) error {
	p.wtMu.Lock()
	defer p.wtMu.Unlock()
	t, err := p.DB.GetWatTunnel(ctx, id)
	if err != nil {
		return err
	}
	if t.Purpose == wattunnel.PurposeMgmt {
		return p.disconnectMgmtWT(ctx, t, greFallbackRequest{}, true)
	}
	gs, err := p.DB.Groups()
	if err != nil {
		return err
	}
	for _, g := range gs {
		if g.WTTunnelID != id {
			continue
		}
		if !force {
			return fmt.Errorf("%w: DNS group %q still references this tunnel; use force=1 to disable it", errWTConflict, g.Name)
		}
		g.Enabled, g.WTTunnelID, g.WTFailOpen = false, 0, false
		if err = p.DB.SaveGroup(g); err != nil {
			return err
		}
	}
	if force {
		p.Rebuild()
	}
	if t.Enabled || t.AppliedEntryRev != 0 || t.AppliedExitRev != 0 {
		if err = p.stopWT(ctx, t, true); err != nil {
			p.wtEvent(ctx, t, "delete_failed", err)
			if !force {
				return err
			}
		}
	}
	if err = p.DB.DeleteWatTunnel(ctx, id); err != nil {
		return err
	}
	p.Rebuild()
	p.wtEvent(ctx, t, "deleted", nil)
	return nil
}

func (p *Panel) restoreLocalWatTunnels(ctx context.Context) {
	if err := p.WG.LoadAndEnsureAll(ctx); err != nil {
		p.Log.Warn("restore local WireGuard", "err", err)
	}
	if ns, err := p.DB.Nodes(); err == nil {
		for _, n := range ns {
			if n.Local || !n.Enabled || !n.MgmtWT.Enabled || n.EffectiveMgmtMode() != store.MgmtModeWatTunnel {
				continue
			}
			t := p.committedMgmtTunnel(ctx, n)
			cfg, e := wtConfig(&t, true, n.Addr, n.APIPort)
			if e == nil {
				e = p.WatTunnel.EnsureTunnel(ctx, cfg)
			}
			if e != nil && p.Log != nil {
				p.Log.Warn("restore management WatTunnel client", "node", n.ID, "err", wtRedact(e.Error(), t.PSK))
			}
		}
	}
	ts, err := p.DB.ListWatTunnels(ctx)
	if err != nil {
		p.Log.Warn("restore WatTunnel", "err", err)
		return
	}
	for i := range ts {
		t := &ts[i]
		if !t.Enabled || !t.WGEnabled || t.AppliedEntryRev == 0 {
			continue
		}
		a, e := p.DB.Node(t.EntryNodeID)
		if e != nil {
			continue
		}
		if t.IsExternalExit() {
			if !a.Local {
				continue
			}
			if e = (wtHost{p: p, n: a}).ensure(ctx, t, wtHost{}); e != nil {
				p.Log.Warn("restore local WatTunnel", "id", t.ID, "err", e)
			}
			continue
		}
		b, e := p.DB.Node(t.ExitNodeID)
		if e != nil {
			continue
		}
		if !a.Local && !b.Local {
			continue
		}
		if b.Local {
			a, b = b, a
		}
		if e = (wtHost{p: p, n: a}).ensure(ctx, t, wtHost{p: p, n: b}); e != nil {
			p.Log.Warn("restore local WatTunnel", "id", t.ID, "err", e)
		}
	}
}
