package panel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/node"
	"github.com/Sir-MmD/dns-ui/internal/store"
	"github.com/Sir-MmD/dns-ui/internal/wattunnel"
)

type wtHealth struct {
	Connected  bool   `json:"connected"`
	Handshake  bool   `json:"wg_handshake"`
	RoutingOK  bool   `json:"routing_ok"`
	FirewallOK bool   `json:"firewall_ok"`
	ExitIP     string `json:"exit_ip,omitempty"`
	LatencyMS  *int64 `json:"latency_ms,omitempty"`
	Error      string `json:"error,omitempty"`
}

func wtName(t *store.WatTunnel) string {
	if t.Purpose == wattunnel.PurposeMgmt {
		return fmt.Sprintf("mgmt-%d", t.ExitNodeID)
	}
	return t.WGIface
}

func (h wtHost) status(ctx context.Context) (node.WatTunnelStatusResponse, error) {
	if !h.n.Local {
		return h.client.GetWatTunnelStatus(ctx)
	}
	m := h.p.WatTunnel
	out := node.WatTunnelStatusResponse{Core: m.CoreStatus(), Tunnels: m.AllTunnelStatuses()}
	for i, r := range out.Tunnels {
		if r.Running {
			out.Tunnels[i].Stats, _ = m.ScrapeStats(ctx, r.Name)
		}
		if wattunnel.ValidateWGIfaceName(r.Name) == nil {
			if wg, e := h.p.WG.GetWGStatus(ctx, r.Name); e == nil && wg != nil {
				out.WGInterfaces = append(out.WGInterfaces, *wg)
			}
		}
	}
	return out, nil
}

func wtRuntime(st node.WatTunnelStatusResponse, t *store.WatTunnel) (wattunnel.TunnelRuntimeStatus, error) {
	for _, r := range st.Tunnels {
		if r.Name == wtName(t) {
			if !r.Running {
				return r, fmt.Errorf("WatTunnel %s stopped: %s", r.Name, r.LastError)
			}
			if r.Stats != nil && !r.Stats.Alive && r.Stats.SessionsUp == 0 {
				return r, errors.New("no live WatTunnel sessions")
			}
			return r, nil
		}
	}
	return wattunnel.TunnelRuntimeStatus{}, errors.New("tunnel missing from runtime")
}

func wtConnectivity(ctx context.Context, t *store.WatTunnel, hosts ...wtHost) error {
	for _, host := range hosts {
		st, e := host.status(ctx)
		if e != nil {
			return e
		}
		if _, e = wtRuntime(st, t); e != nil {
			return fmt.Errorf("node %d: %w", host.n.ID, e)
		}
	}
	return nil
}

func wtHandshake(st node.WatTunnelStatusResponse, t *store.WatTunnel) bool {
	for _, wg := range st.WGInterfaces {
		if wg.Interface != t.WGIface || !wg.Up {
			continue
		}
		for _, peer := range wg.Peers {
			if peer.PublicKey == t.WGExitPub && peer.LatestHandshakeUnix > 0 && peer.HandshakeAgeSec >= 0 && peer.HandshakeAgeSec < 180 {
				return true
			}
		}
	}
	return false
}

func (h wtHost) handshake(ctx context.Context, t *store.WatTunnel) error {
	st, e := h.status(ctx)
	if e != nil {
		return e
	}
	if !wtHandshake(st, t) {
		return errors.New("no recent WireGuard handshake with the configured Exit; check UDP forwarding and peer keys")
	}
	return nil
}

// Same fixed HTTPS echo as the node RPC. Never resolve a hostname or follow
// redirects on the unmarked network when the Entry is the panel itself.
func (p *Panel) localWTProbe(ctx context.Context, t *store.WatTunnel) (out node.WatTunnelExitIPResponse, err error) {
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	out.WGStatus, err = p.WG.GetWGStatus(ctx, t.WGIface)
	if err != nil {
		return out, err
	}
	out.Routing, err = p.WG.VerifyEdgeRouting(ctx, t.RouteSlot, t.WGIface)
	if err != nil {
		return out, err
	}
	raw, e := (wattunnel.OSCmdRunner{}).Run(ctx, "nft", "list", "table", "inet", "dns_ui_wt_edge")
	ok := e == nil && strings.Count(string(raw), `oifname != "dnswt*" drop`) >= 2 && strings.Contains(string(raw), `oifname "dnswt*" masquerade`)
	out.EdgeFirewallOK = &ok
	if !ok || !out.Routing.OK || out.WGStatus == nil || !out.WGStatus.Up {
		return out, errors.New("local entry routing, firewall or interface unavailable")
	}
	mark, e := wattunnel.TunnelMarkForSlot(t.RouteSlot)
	if e != nil {
		return out, e
	}
	ip := net.ParseIP(t.WGEntryIP)
	if ip.To4() == nil {
		return out, errors.New("invalid Entry IP")
	}
	d := net.Dialer{LocalAddr: &net.TCPAddr{IP: ip}, Control: wattunnel.ControlMark(mark)}
	c := http.Client{Transport: &http.Transport{DialContext: d.DialContext, DisableKeepAlives: true}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://1.1.1.1/cdn-cgi/trace", nil)
	start := time.Now()
	resp, e := c.Do(req)
	if e != nil {
		return out, e
	}
	defer resp.Body.Close()
	b, e := io.ReadAll(io.LimitReader(resp.Body, 8192))
	if e != nil {
		return out, e
	}
	ms := time.Since(start).Milliseconds()
	if resp.StatusCode == http.StatusOK {
		for line := range strings.SplitSeq(string(b), "\n") {
			if v, ok := strings.CutPrefix(line, "ip="); ok {
				out.ExitIP = strings.TrimSpace(v)
				out.LatencyMS = &ms
				return out, nil
			}
		}
	}
	return out, errors.New("exit IP echo unavailable")
}

func wtProbe(ctx context.Context, t *store.WatTunnel, a, b wtHost) (wtHealth, error) {
	var entry, exit node.WatTunnelExitIPResponse
	var err, e error
	if a.n.Local {
		entry, err = a.p.localWTProbe(ctx, t)
	} else {
		entry, err = a.client.DiagWatTunnelExitIP(ctx, node.WatTunnelExitIPRequest{Interface: t.WGIface, Slot: t.RouteSlot})
	}
	if b.n.Local {
		exit.Firewall, e = b.p.WG.VerifyExitNetworking(ctx, []string{t.WGIface})
	} else {
		// Exit returns the firewall result plus an instruction to run the IP
		// probe on Entry. Only the structured firewall result is authoritative.
		exit, e = b.client.DiagWatTunnelExitIP(ctx, node.WatTunnelExitIPRequest{Interface: t.WGIface})
	}
	health := wtHealth{LatencyMS: entry.LatencyMS, RoutingOK: entry.Routing != nil && entry.Routing.OK,
		FirewallOK: entry.EdgeFirewallOK != nil && *entry.EdgeFirewallOK && exit.Firewall != nil && exit.Firewall.OK}
	if entry.WGStatus != nil {
		health.Handshake = wtHandshake(node.WatTunnelStatusResponse{WGInterfaces: []wattunnel.WGStatus{*entry.WGStatus}}, t)
	}
	if !health.FirewallOK {
		err = errors.Join(err, e, errors.New("firewall verification failed"))
	}
	if !health.RoutingOK {
		err = errors.Join(err, errors.New("policy routing verification failed"))
	}
	if !health.Handshake {
		err = errors.Join(err, errors.New("WireGuard peer has no recent handshake"))
	}
	ip, parseErr := netip.ParseAddr(entry.ExitIP)
	if parseErr != nil || !ip.IsGlobalUnicast() || ip.IsPrivate() {
		err = errors.Join(err, errors.New("no public exit IP"))
	}
	if err == nil {
		health.ExitIP = ip.String()
		health.Connected = true
	} else {
		health.Error = wtRedact(err.Error(), t.PSK)
	}
	return health, err
}

func (p *Panel) watTunnelLoop(ctx context.Context) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		c, cancel := context.WithTimeout(ctx, 25*time.Second)
		p.refreshWT(c)
		cancel()
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (p *Panel) refreshWT(ctx context.Context) {
	if !p.wtMu.TryLock() {
		return
	}
	settings, sErr := p.wtSettings()
	ns, err := p.DB.Nodes()
	if err == nil && sErr == nil && settings.AutoHeal {
		for _, n := range ns {
			if n.Local || !n.Enabled || !n.MgmtWT.Enabled || n.EffectiveMgmtMode() != store.MgmtModeWatTunnel {
				continue
			}
			t := mgmtTunnel(n)
			cfg, e := wtConfig(&t, true, n.Addr, n.APIPort)
			if e == nil {
				e = p.WatTunnel.EnsureTunnel(ctx, cfg)
			}
			if e != nil && p.Log != nil {
				p.Log.Warn("reconcile management WatTunnel", "node", n.ID, "err", wtRedact(e.Error(), t.PSK))
			}
		}
	}
	tunnels, err := p.DB.ListWatTunnels(ctx)
	p.wtMu.Unlock()
	if err != nil {
		return
	}
	// Fetch once per host, outside the deployment lock. Re-check the revision
	// before writing so a stale scrape cannot overwrite a cutover or disable.
	type sample struct {
		st  node.WatTunnelStatusResponse
		err error
	}
	cache := map[int64]sample{}
	fetch := func(id int64) sample {
		if v, ok := cache[id]; ok {
			return v
		}
		h, e := p.wtHost(id)
		v := sample{err: e}
		if e == nil {
			v.st, v.err = h.status(ctx)
		}
		cache[id] = v
		return v
	}
	for _, t := range tunnels {
		if !t.Enabled || t.AppliedEntryRev == 0 || ctx.Err() != nil {
			continue
		}
		a, b := fetch(t.EntryNodeID), fetch(t.ExitNodeID)
		runtime, e := wtRuntime(a.st, &t)
		_, f := wtRuntime(b.st, &t)
		var health wtHealth
		_ = json.Unmarshal(t.HealthState, &health)
		prev := health
		health.Handshake = t.WGEnabled && wtHandshake(a.st, &t)
		health.Connected = a.err == nil && b.err == nil && e == nil && f == nil && (!t.WGEnabled || health.Handshake)
		health.Error = ""
		if issue := errors.Join(a.err, b.err, e, f); issue != nil {
			health.Error = wtRedact(issue.Error(), t.PSK)
		}
		if health == prev && time.Since(t.UpdatedAt) < 60*time.Second {
			continue
		}
		if !p.wtMu.TryLock() {
			continue
		}
		cur, e := p.DB.GetWatTunnel(ctx, t.ID)
		if e == nil && cur.UpdatedAt.Equal(t.UpdatedAt) && ctx.Err() == nil {
			healthJSON, _ := json.Marshal(health)
			stats, _ := json.Marshal(runtime.Stats)
			if runtime.Stats == nil {
				stats = []byte("{}")
			}
			e = p.DB.UpdateWatTunnelRuntime(ctx, t.ID, t.DeployStatus, t.DeployStages, t.LastError, t.AppliedEntryRev, t.AppliedExitRev, healthJSON, stats)
			if e != nil && p.Log != nil {
				p.Log.Warn("update WatTunnel runtime", "err", e)
			}
		}
		p.wtMu.Unlock()
	}
}

type wtDiagnostic struct {
	TunnelID int64  `json:"tunnel_id"`
	Type     string `json:"type"`
	Dir      string `json:"dir"`
	MB       int    `json:"mb"`
}

func (p *Panel) diagnoseWT(ctx context.Context, q wtDiagnostic) (any, error) {
	t, err := p.DB.GetWatTunnel(ctx, q.TunnelID)
	if err != nil {
		return nil, err
	}
	if !t.Enabled {
		return nil, errors.New("WatTunnel is disabled")
	}
	a, err := p.wtHost(t.EntryNodeID)
	if err != nil {
		return nil, err
	}
	b, err := p.wtHost(t.ExitNodeID)
	if err != nil {
		return nil, err
	}
	switch q.Type {
	case "speed", "speedtest":
		if q.Dir == "" {
			q.Dir = "down"
		}
		if q.MB == 0 {
			q.MB = 8
		}
		if a.n.Local {
			return p.WatTunnel.SpeedTest(ctx, wtName(t), q.Dir, q.MB)
		}
		return a.client.DiagWatTunnelSpeedtest(ctx, node.WatTunnelSpeedtestRequest{Name: wtName(t), Dir: q.Dir, MB: q.MB})
	case "connectivity", "carrier", "mtu", "wg_handshake", "routing", "exit_ip", "firewall", "test":
	default:
		return nil, errors.New("unknown WatTunnel diagnostic")
	}
	if t.Purpose == wattunnel.PurposeMgmt {
		if q.Type != "connectivity" && q.Type != "mtu" && q.Type != "carrier" && q.Type != "test" {
			return nil, errors.New("management tunnels do not use WireGuard or policy routing")
		}
		probe := p.managementClient(b.n, store.MgmtModeWatTunnel)
		defer probe.Close()
		ms, e := verifyMgmtWT(ctx, probe)
		return map[string]any{"ok": e == nil, "latency_ms": ms, "echo_bytes": 4096, "carrier": t.Carrier}, e
	}
	if q.Type == "wg_handshake" {
		err = a.handshake(ctx, t)
		return map[string]bool{"wg_handshake": err == nil}, err
	}
	if q.Type == "connectivity" || q.Type == "carrier" || q.Type == "test" {
		if err = wtConnectivity(ctx, t, a, b); err != nil {
			return nil, err
		}
		if q.Type != "test" {
			return map[string]any{"ok": true, "carrier": t.Carrier}, nil
		}
	}
	if q.Type == "mtu" {
		for _, h := range []wtHost{a, b} {
			st, e := h.status(ctx)
			if e != nil {
				return nil, e
			}
			match := false
			for _, wg := range st.WGInterfaces {
				if wg.Interface == t.WGIface && wg.Up && wg.MTU == t.WGMTU {
					match = true
				}
			}
			if !match {
				return nil, fmt.Errorf("node %d WireGuard MTU does not match %d", h.n.ID, t.WGMTU)
			}
		}
		return map[string]any{"ok": true, "wg_mtu": t.WGMTU}, nil
	}
	health, e := wtProbe(ctx, t, a, b)
	switch q.Type {
	case "routing":
		return map[string]bool{"ok": health.RoutingOK}, e
	case "firewall":
		return map[string]bool{"ok": health.FirewallOK}, e
	}
	return health, e
}

func (p *Panel) wtCoreStatuses(ctx context.Context) (map[string]any, error) {
	ns, err := p.DB.Nodes()
	if err != nil {
		return nil, err
	}
	rows := []map[string]any{}
	for _, n := range ns {
		if n.Local {
			continue
		}
		row := map[string]any{"node_id": n.ID, "name": n.Name}
		h, e := p.wtHost(n.ID)
		if e == nil {
			var st node.WatTunnelStatusResponse
			st, e = h.status(ctx)
			if e == nil {
				row["core"] = st.Core
				row["wg_preflight"] = st.WGPreflight
			}
		}
		if e != nil {
			row["error"] = e.Error()
		}
		rows = append(rows, row)
	}
	return map[string]any{"panel": p.WatTunnel.CoreStatus(), "nodes": rows}, nil
}

func (p *Panel) wtOverview(ctx context.Context) (map[string]any, error) {
	ts, err := p.DB.ListWatTunnels(ctx)
	if err != nil {
		return nil, err
	}
	events, err := p.DB.ListWatTunnelEvents(ctx, 0, 30)
	if err != nil {
		return nil, err
	}
	var stats wattunnel.LiveStats
	var active, disabled, count int
	for _, t := range ts {
		if !t.Enabled {
			disabled++
			continue
		}
		var health wtHealth
		_ = json.Unmarshal(t.HealthState, &health)
		if health.Connected {
			active++
		}
		var s wattunnel.LiveStats
		if json.Unmarshal(t.StatsSnapshot, &s) != nil {
			continue
		}
		stats.BytesInTotal += s.BytesInTotal
		stats.BytesOutTotal += s.BytesOutTotal
		if health.Connected {
			stats.RateBps += s.RateBps
			if s.SRTTMs > 0 {
				stats.SRTTMs += s.SRTTMs
				stats.LossPct += s.LossPct
				count++
			}
		}
	}
	if count > 0 {
		stats.SRTTMs /= float64(count)
		stats.LossPct /= float64(count)
	}
	stats.Alive = active > 0
	return map[string]any{"core": p.WatTunnel.CoreStatus(), "total": len(ts), "active": active, "disabled": disabled, "disconnected": len(ts) - disabled - active, "stats": stats, "events": events, "capability_matrix": wattunnel.CapabilityMatrix()}, nil
}

func (p *Panel) wtExits(ctx context.Context) ([]map[string]any, error) {
	ns, err := p.DB.Nodes()
	if err != nil {
		return nil, err
	}
	ts, err := p.DB.ListWatTunnels(ctx)
	if err != nil {
		return nil, err
	}
	rows := []map[string]any{}
	names := map[int64]string{}
	for _, n := range ns {
		names[n.ID] = n.Name
	}
	for _, n := range ns {
		if !n.WTExit {
			continue
		}
		entries := []map[string]any{}
		var connected int
		var rx, tx uint64
		var ip string
		for _, t := range ts {
			if t.Purpose != wattunnel.PurposeEdgeTraffic || t.ExitNodeID != n.ID {
				continue
			}
			var health wtHealth
			_ = json.Unmarshal(t.HealthState, &health)
			var s wattunnel.LiveStats
			_ = json.Unmarshal(t.StatsSnapshot, &s)
			if t.Enabled && health.Connected {
				connected++
				if health.ExitIP != "" {
					ip = health.ExitIP
				}
			}
			rx += s.BytesInTotal
			tx += s.BytesOutTotal
			entries = append(entries, map[string]any{"node_id": t.EntryNodeID, "name": names[t.EntryNodeID], "tunnel_id": t.ID, "enabled": t.Enabled, "health": health, "stats": s})
		}
		row := map[string]any{"node_id": n.ID, "name": n.Name, "addr": n.Addr, "enabled": n.Enabled, "entries": entries, "connected": connected, "exit_ip": ip, "bytes_in": rx, "bytes_out": tx}
		if n.Local {
			row["core_version"] = p.WatTunnel.CoreStatus().Version
			row["sys"] = node.ReadSysStats()
		} else if r := p.nodes.get(n.ID); r != nil {
			r.mu.Lock()
			row["sys"] = r.hello.Sys
			if r.hello.WatTunnel != nil {
				row["core_version"] = r.hello.WatTunnel.CoreVersion
			}
			r.mu.Unlock()
		}
		rows = append(rows, row)
	}
	return rows, nil
}
