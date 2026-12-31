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
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/node"
	"github.com/Sir-MmD/dns-ui/internal/probe"
	"github.com/Sir-MmD/dns-ui/internal/store"
	"github.com/Sir-MmD/dns-ui/internal/wattunnel"
	"github.com/Sir-MmD/dns-ui/internal/xray"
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

func (p *Panel) wtRuntimeHost(t *store.WatTunnel, side string) (wtHost, error) {
	if side == "exit" && t.IsExternalExit() {
		return wtHost{}, errors.New("external exit is unmanaged; use entry side")
	}
	id := t.EntryNodeID
	if side == "exit" {
		id = t.ExitNodeID
	} else if t.Purpose == wattunnel.PurposeMgmt {
		id = 0
	}
	return p.wtHost(id)
}

// Node errors may contain arbitrary response bodies. Expose only known
// categories to REST, MCP and the persistent event log.
func wtRemoteDiagnosticError(action string, err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, context.DeadlineExceeded):
		return context.DeadlineExceeded
	case errors.Is(err, node.ErrUnsupported):
		return fmt.Errorf("node does not support WatTunnel %s", action)
	default:
		return fmt.Errorf("remote WatTunnel %s failed", action)
	}
}

func (p *Panel) wtHistory(ctx context.Context, t *store.WatTunnel, side string) (any, error) {
	h, err := p.wtRuntimeHost(t, side)
	if err != nil {
		return nil, err
	}
	var samples []wattunnel.HistorySample
	if h.n.Local {
		samples, err = p.WatTunnel.ScrapeHistory(ctx, wtName(t))
	} else {
		samples, err = h.client.WatTunnelHistory(ctx, wtName(t))
		err = wtRemoteDiagnosticError("history", err)
	}
	if err != nil {
		return nil, err
	}
	if samples == nil {
		samples = []wattunnel.HistorySample{}
	}
	return map[string]any{"tunnel_id": t.ID, "name": wtName(t), "samples": samples}, nil
}

func (p *Panel) wtToggleCarrier(ctx context.Context, t *store.WatTunnel, side, carrier string) (any, error) {
	h, err := p.wtRuntimeHost(t, side)
	var result wattunnel.CarrierToggleResult
	if err == nil {
		if h.n.Local {
			result, err = p.WatTunnel.ToggleCarrier(ctx, wtName(t), carrier)
		} else {
			result, err = h.client.ToggleWatTunnelCarrier(ctx, wtName(t), carrier)
			err = wtRemoteDiagnosticError("carrier toggle", err)
		}
	}
	p.wtEvent(ctx, t, "carrier_toggle", err)
	if err != nil {
		return nil, err
	}
	return struct {
		TunnelID int64 `json:"tunnel_id"`
		wattunnel.CarrierToggleResult
	}{t.ID, result}, nil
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

const wtHandshakeStaleSec = 180

func wtHandshake(st node.WatTunnelStatusResponse, t *store.WatTunnel) bool {
	exitPub := t.EffectiveExitWGPub()
	if exitPub == "" {
		return false
	}
	for _, wg := range st.WGInterfaces {
		if wg.Interface != t.WGIface || !wg.Up {
			continue
		}
		for _, peer := range wg.Peers {
			if peer.PublicKey == exitPub && peer.LatestHandshakeUnix > 0 && peer.HandshakeAgeSec >= 0 && peer.HandshakeAgeSec <= wtHandshakeStaleSec {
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

func (h wtHost) entryProbe(ctx context.Context, t *store.WatTunnel) (node.WatTunnelExitIPResponse, error) {
	if h.n.Local {
		return h.p.localWTProbe(ctx, t)
	}
	return h.client.DiagWatTunnelExitIP(ctx, node.WatTunnelExitIPRequest{Interface: t.WGIface, Slot: t.RouteSlot})
}

func (h wtHost) exitFirewall(ctx context.Context, t *store.WatTunnel) (*wattunnel.ExitNetVerification, error) {
	if h.n.Local {
		return h.p.WG.VerifyExitNetworking(ctx, []string{t.WGIface})
	}
	// The Exit RPC also instructs the caller to probe on Entry. Its
	// structured firewall result is authoritative.
	exit, err := h.client.DiagWatTunnelExitIP(ctx, node.WatTunnelExitIPRequest{Interface: t.WGIface})
	if exit.Firewall != nil && exit.Firewall.OK {
		return exit.Firewall, nil
	}
	return exit.Firewall, err
}

func wtProbe(ctx context.Context, t *store.WatTunnel, a, b wtHost) (wtHealth, error) {
	entry, err := a.entryProbe(ctx, t)
	firewall, e := b.exitFirewall(ctx, t)
	health := wtHealth{LatencyMS: entry.LatencyMS, RoutingOK: entry.Routing != nil && entry.Routing.OK,
		FirewallOK: entry.EdgeFirewallOK != nil && *entry.EdgeFirewallOK && firewall != nil && firewall.OK}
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
	alerts := make(wtAlertState)
	for {
		p.watchWTOnce(ctx, alerts, 25*time.Second)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (p *Panel) watchWTOnce(ctx context.Context, alerts wtAlertState, refreshTimeout time.Duration) {
	refreshCtx, cancel := context.WithTimeout(ctx, refreshTimeout)
	p.refreshWT(refreshCtx)
	cancel()

	// A stalled refresh must not suppress alerts for already recorded failures.
	alertCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	alerts.check(alertCtx, p)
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
			t := p.committedMgmtTunnel(ctx, n)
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
			hostCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
			v.st, v.err = h.status(hostCtx)
			cancel()
		}
		cache[id] = v
		return v
	}
	for _, t := range tunnels {
		if !t.Enabled || t.AppliedEntryRev == 0 || ctx.Err() != nil {
			continue
		}
		a := fetch(t.EntryNodeID)
		runtime, e := wtRuntime(a.st, &t)
		var bErr, f error
		if !t.IsExternalExit() {
			b := fetch(t.ExitNodeID)
			bErr = b.err
			_, f = wtRuntime(b.st, &t)
		}
		var health wtHealth
		_ = json.Unmarshal(t.HealthState, &health)
		prev := health
		health.Handshake = t.WGEnabled && wtHandshake(a.st, &t)
		health.Connected = a.err == nil && bErr == nil && e == nil && f == nil && (!t.WGEnabled || health.Handshake)
		health.Error = ""
		if issue := errors.Join(a.err, bErr, e, f); issue != nil {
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
			healthJSON := wtHealthJSON(health, a.st, &t)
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

func (h wtHost) wtSpeedtest(ctx context.Context, name, dir string, mb int) (map[string]any, error) {
	if h.n.Local {
		return h.p.WatTunnel.SpeedTest(ctx, name, dir, mb)
	}
	return h.client.DiagWatTunnelSpeedtest(ctx, node.WatTunnelSpeedtestRequest{Name: name, Dir: dir, MB: mb})
}

func (p *Panel) diagnoseWT(ctx context.Context, q wtDiagnostic) (any, error) {
	t, err := p.DB.GetWatTunnel(ctx, q.TunnelID)
	if err != nil {
		return nil, err
	}
	if t.IsExternalExit() {
		return p.diagnoseExternalWT(ctx, t, q)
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
		return a.wtSpeedtest(ctx, wtName(t), q.Dir, q.MB)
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

func (p *Panel) wtGroupsByTunnel() (map[int64][]map[string]any, error) {
	groups, err := p.DB.Groups()
	if err != nil {
		return nil, err
	}
	byTunnel := make(map[int64][]map[string]any)
	for _, g := range groups {
		if g.WTTunnelID > 0 {
			byTunnel[g.WTTunnelID] = append(byTunnel[g.WTTunnelID], map[string]any{
				"id": g.ID, "name": g.Name, "layer": g.Layer, "enabled": g.Enabled,
			})
		}
	}
	return byTunnel, nil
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
	groups, err := p.wtGroupsByTunnel()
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
	return map[string]any{"core": p.WatTunnel.CoreStatus(), "total": len(ts), "active": active, "disabled": disabled, "disconnected": len(ts) - disabled - active, "stats": stats, "events": events, "groups_by_tunnel": groups, "capability_matrix": wattunnel.CapabilityMatrix()}, nil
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

func wtDiagnosticText(msg string, t *store.WatTunnel) string {
	return wtMCPKey.ReplaceAllString(wtRedact(msg, t.PSK), "[redacted]")
}

func wtSafeLabel(name string, secrets ...string) string {
	name = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, name)
	// Redact before truncating so a partial key cannot survive the length cap.
	for _, secret := range secrets {
		name = wtRedact(name, secret)
	}
	name = wtMCPKey.ReplaceAllString(name, "[redacted]")
	runes := []rune(name)
	return string(runes[:min(64, len(runes))])
}

func wtRedactedConfig(t *store.WatTunnel, entry bool, peer string, target int) (string, error) {
	// Render a copy so the actual key never enters the generated text.
	redacted := *t
	redacted.PSK = "[redacted]"
	cfg, err := wtConfig(&redacted, entry, peer, target)
	if err != nil {
		return "", err
	}
	return wattunnel.RenderConfig(cfg)
}

func (p *Panel) wtInspect(ctx context.Context, t *store.WatTunnel) (map[string]any, error) {
	if t.IsExternalExit() {
		return p.wtInspectExternal(ctx, t)
	}
	byTunnel, err := p.wtGroupsByTunnel()
	if err != nil {
		return nil, err
	}
	groups := byTunnel[t.ID]
	if groups == nil {
		groups = []map[string]any{}
	}
	public := *t
	public.PSK = ""
	public.LastError = wtDiagnosticText(t.LastError, t)
	if len(t.HealthState) > 0 {
		public.HealthState = json.RawMessage(wtDiagnosticText(string(t.HealthState), t))
	}
	public.DeployStages = slices.Clone(t.DeployStages)
	for i, stage := range public.DeployStages {
		public.DeployStages[i].Message = wtDiagnosticText(stage.Message, t)
	}
	out := map[string]any{"tunnel": &public, "groups": groups}
	// Keep the stored endpoint and configuration visible even when the
	// management connection is down. Never serialize a whole node or host.
	inspect := func(role string, id int64) *store.Node {
		var n *store.Node
		var err error
		if id == 0 {
			n, err = p.DB.LocalNode()
		} else {
			n, err = p.DB.Node(id)
		}
		out[role+"_runtime"], out[role+"_wg"] = nil, nil
		if err != nil {
			out[role+"_error"] = wtDiagnosticText(err.Error(), t)
			n = &store.Node{ID: id, Local: id == 0}
		}
		name := n.Name
		if id == 0 {
			name = "Panel"
		}
		out[role+"_node"] = map[string]any{"id": id, "name": name, "addr": n.Addr, "cc": n.Info.CC}
		if err != nil && !n.Local {
			return n
		}
		h := wtHost{p: p, n: n}
		if !n.Local {
			h.client, err = p.nodes.clientFor(id)
			if err != nil {
				out[role+"_error"] = wtDiagnosticText(err.Error(), t)
				return n
			}
		}
		st, err := h.status(ctx)
		if err != nil {
			out[role+"_error"] = wtDiagnosticText(err.Error(), t)
			return n
		}
		if runtime, _ := wtRuntime(st, t); runtime.Name != "" {
			runtime.LastError = wtDiagnosticText(runtime.LastError, t)
			out[role+"_runtime"] = &runtime
		}
		for _, wg := range st.WGInterfaces {
			if t.Purpose == wattunnel.PurposeEdgeTraffic && wg.Interface == t.WGIface {
				out[role+"_wg"] = &wg
				break
			}
		}
		return n
	}
	entry := inspect("entry", t.EntryNodeID)
	exit := inspect("exit", t.ExitNodeID)
	target := t.WGListenPort
	if t.Purpose == wattunnel.PurposeMgmt {
		target = exit.APIPort
	}
	for role, peer := range map[string]string{"entry": exit.Addr, "exit": entry.Addr} {
		config, err := wtRedactedConfig(t, role == "entry", peer, target)
		out[role+"_config_redacted"] = config
		if err != nil {
			out[role+"_config_error"] = wtDiagnosticText(err.Error(), t)
		}
	}
	return out, nil
}

type wtCheck struct {
	Name       string `json:"name"`
	OK         bool   `json:"ok"`
	DurationMS int64  `json:"duration_ms"`
	Summary    string `json:"summary"`
	Detail     any    `json:"detail"`
}

type wtCheckReport struct {
	OK      bool      `json:"ok"`
	TotalMS int64     `json:"total_ms"`
	Checks  []wtCheck `json:"checks"`
}

func (p *Panel) wtFullCheck(ctx context.Context, t *store.WatTunnel) wtCheckReport {
	if t.IsExternalExit() {
		return p.wtFullCheckExternal(ctx, t)
	}
	start := time.Now()
	report := wtCheckReport{OK: true}
	check := func(name, summary string, run func() (any, error)) {
		begin := time.Now()
		detail, err := run()
		if err != nil {
			report.OK = false
			summary = wtDiagnosticText(err.Error(), t)
		}
		report.Checks = append(report.Checks, wtCheck{name, err == nil, time.Since(begin).Milliseconds(), summary, detail})
	}

	// Scrape each host once. A failed side must not hide the other side's results.
	core := func(role string, id int64) (host wtHost, status node.WatTunnelStatusResponse) {
		check("core_"+role, "WatTunnel core installed", func() (any, error) {
			var err error
			host, err = p.wtHost(id)
			if err != nil {
				return nil, err
			}
			status, err = host.status(ctx)
			if err != nil {
				return nil, err
			}
			detail := map[string]any{"installed": status.Core.Installed, "version": status.Core.Version}
			if !status.Core.Installed {
				return detail, errors.New("WatTunnel core not installed")
			}
			return detail, nil
		})
		return host, status
	}
	a, entry := core("entry", t.EntryNodeID)
	b, exit := core("exit", t.ExitNodeID)
	check("connectivity", "Both tunnel processes are running", func() (any, error) {
		if !t.Enabled {
			return nil, errors.New("WatTunnel is disabled")
		}
		_, e1 := wtRuntime(entry, t)
		_, e2 := wtRuntime(exit, t)
		return map[string]any{"entry": e1 == nil, "exit": e2 == nil, "carrier": t.Carrier}, errors.Join(e1, e2)
	})
	if t.Purpose == wattunnel.PurposeMgmt {
		check("mtls_echo", "Authenticated 4 KB echo succeeded", func() (any, error) {
			if !t.Enabled || b.n == nil || b.n.MgmtWT.TunnelID != t.ID {
				return nil, errors.New("management tunnel unavailable")
			}
			client := p.managementClient(b.n, store.MgmtModeWatTunnel)
			defer client.Close()
			ms, err := verifyMgmtWT(ctx, client)
			return map[string]any{"latency_ms": ms, "echo_bytes": 4096}, err
		})
	} else {
		check("wg_handshake", "Recent WireGuard handshake with Exit", func() (any, error) {
			if !t.Enabled || !wtHandshake(entry, t) {
				return nil, errors.New("no recent WireGuard handshake with the configured Exit")
			}
			return map[string]any{"interface": t.WGIface}, nil
		})
		// The Entry RPC verifies routing and the kill switch before its marked
		// HTTPS request. Reuse that observation for exit_ip, even if Exit is down.
		var probe node.WatTunnelExitIPResponse
		var probeErr error
		check("routing_killswitch", "Entry policy routing and kill switch verified", func() (any, error) {
			if !t.Enabled || a.n == nil {
				probeErr = errors.New("Entry tunnel unavailable")
				return nil, probeErr
			}
			probe, probeErr = a.entryProbe(ctx, t)
			detail := map[string]any{"routing": probe.Routing, "edge_firewall_ok": probe.EdgeFirewallOK}
			if probe.Routing == nil || !probe.Routing.OK || probe.EdgeFirewallOK == nil || !*probe.EdgeFirewallOK {
				return detail, errors.Join(errors.New("Entry routing or kill switch verification failed"), probeErr)
			}
			return detail, nil
		})
		check("exit_firewall", "Exit forwarding and firewall verified", func() (any, error) {
			if !t.Enabled || b.n == nil {
				return nil, errors.New("Exit tunnel unavailable")
			}
			fw, err := b.exitFirewall(ctx, t)
			if fw == nil || !fw.OK {
				return fw, errors.Join(errors.New("Exit firewall verification failed"), err)
			}
			return fw, err
		})
		check("exit_ip", "Public exit IP observed", func() (any, error) {
			detail := map[string]any{"exit_ip": probe.ExitIP, "latency_ms": probe.LatencyMS}
			if probeErr != nil {
				return detail, probeErr
			}
			ip, err := netip.ParseAddr(probe.ExitIP)
			if err != nil || !ip.IsGlobalUnicast() || ip.IsPrivate() {
				return detail, errors.New("no public exit IP")
			}
			return detail, nil
		})
	}
	report.TotalMS = time.Since(start).Milliseconds()
	return report
}

type wtBenchmarkRequest struct {
	EdgeNodeID int64  `json:"edge_node_id"`
	TunnelID   int64  `json:"tunnel_id"`
	XrayTag    string `json:"xray_tag"`
	TargetURL  string `json:"target_url"`
	Bytes      int64  `json:"bytes"`
}

type wtBenchmarkResult struct {
	EdgeNodeID   int64             `json:"edge_node_id"`
	EdgeNodeName string            `json:"edge_node_name"`
	TunnelID     int64             `json:"tunnel_id,omitempty"`
	TunnelName   string            `json:"tunnel_name,omitempty"`
	MeasuredAt   int64             `json:"measured_at"`
	Paths        []wtBenchmarkPath `json:"paths"`
}

type wtBenchmarkPath struct {
	Transport       string  `json:"transport"`
	Label           string  `json:"label"`
	Available       bool    `json:"available"`
	LatencyMS       *int64  `json:"latency_ms,omitempty"`
	ThroughputScope string  `json:"throughput_scope,omitempty"`
	ThroughputMbps  float64 `json:"throughput_mbps,omitempty"`
	ExitIP          string  `json:"exit_ip,omitempty"`
	Error           string  `json:"error,omitempty"`
	Reason          string  `json:"reason,omitempty"`
}

func (p *Panel) benchmarkWT(ctx context.Context, req wtBenchmarkRequest) (wtBenchmarkResult, error) {
	var out wtBenchmarkResult
	if req.EdgeNodeID < 0 || req.TunnelID < 0 || req.EdgeNodeID == 0 && req.TunnelID == 0 {
		return out, errors.New("provide a positive edge_node_id or tunnel_id")
	}
	if req.Bytes == 0 {
		req.Bytes = 8 << 20
	}
	if req.Bytes < 1<<20 || req.Bytes > 256<<20 {
		return out, errors.New("bytes must be between 1 and 256 MiB")
	}
	if req.TargetURL == "" {
		req.TargetURL = "https://www.gstatic.com/generate_204"
	}
	target, err := probe.HTTPSURL(req.TargetURL)
	if err != nil {
		return out, err
	}
	var tun *store.WatTunnel
	if req.TunnelID != 0 {
		tun, err = p.DB.GetWatTunnel(ctx, req.TunnelID)
		if err != nil {
			return out, err
		}
		if tun.Purpose != wattunnel.PurposeEdgeTraffic || req.EdgeNodeID != 0 && tun.EntryNodeID != req.EdgeNodeID {
			return out, errors.New("select an edge_traffic tunnel on the requested Edge")
		}
		req.EdgeNodeID = tun.EntryNodeID
	} else {
		tunnels, err := p.DB.ListWatTunnels(ctx)
		if err != nil {
			return out, err
		}
		for i := range tunnels {
			t := &tunnels[i]
			if t.EntryNodeID == req.EdgeNodeID && t.Purpose == wattunnel.PurposeEdgeTraffic && t.Enabled {
				tun = t
				break
			}
		}
	}
	edge, err := p.DB.Node(req.EdgeNodeID)
	if err != nil {
		return out, err
	}
	out.EdgeNodeID, out.EdgeNodeName, out.MeasuredAt = edge.ID, edge.Name, time.Now().Unix()
	if tun != nil {
		out.TunnelID, out.TunnelName = tun.ID, wtDiagnosticText(tun.Name, tun)
	}
	out.Paths = []wtBenchmarkPath{
		{Transport: "direct", Label: "Direct"},
		{Transport: "xray", Label: "Xray"},
		{Transport: "wattunnel", Label: "WatTunnel (WireGuard egress, engine throughput)"},
	}
	h := wtHost{p: p, n: edge}
	if edge.Enabled && !edge.Local && edge.Joined && p.nodes != nil {
		h.client, _ = p.nodes.clientFor(edge.ID)
	}
	if !edge.Enabled || !edge.Local && h.client == nil {
		for i := range out.Paths {
			out.Paths[i].Reason = "edge node disabled or not connected"
		}
		return out, nil
	}
	// The existing HTTPS and Xray probes measure latency only. Run them
	// before the download so its traffic cannot distort either measurement.
	h.benchmarkDirect(ctx, target.String(), &out.Paths[0])
	h.benchmarkXray(ctx, req.XrayTag, &out.Paths[1])
	h.benchmarkTunnel(ctx, tun, int(req.Bytes>>20), &out.Paths[2])
	return out, nil
}

func (h wtHost) benchmarkDirect(ctx context.Context, target string, path *wtBenchmarkPath) {
	var res probe.ServiceResult
	var err error
	if h.n.Local {
		res = probe.Service(ctx, target)
	} else {
		res, err = h.client.ServiceProbe(ctx, target)
	}
	if err != nil || res.Status != probe.Healthy || res.MS <= 0 {
		path.Error = "direct HTTPS probe failed or returned no latency"
		return
	}
	path.Reason = "latency only, throughput not measured"
	path.Available, path.LatencyMS = true, &res.MS
}

func (h wtHost) benchmarkXray(ctx context.Context, tag string, path *wtBenchmarkPath) {
	path.Reason = "no xray outbound configured on edge node"
	if !h.n.Xray {
		return
	}
	cfg, err := config.ReadXray(h.p.DB)
	if err != nil {
		path.Reason = "cannot read Xray configuration"
		return
	}
	if !cfg.Enabled {
		return
	}
	idx := slices.IndexFunc(cfg.Outbounds, func(o xray.Outbound) bool {
		return o.Enabled && o.Tag != "" && (tag == "" || o.Tag == tag)
	})
	if idx < 0 {
		if tag != "" {
			path.Reason = "requested Xray outbound is not enabled on edge node"
		}
		return
	}
	tag = cfg.Outbounds[idx].Tag
	path.Reason = ""
	var results []xray.TestResult
	if h.n.Local {
		if h.p.Xray == nil {
			path.Reason = "Xray manager unavailable"
			return
		}
		results = []xray.TestResult{h.p.Xray.TestOutbound(ctx, tag)}
	} else {
		results, err = h.client.XrayTest(ctx, tag)
	}
	if err != nil || len(results) != 1 || results[0].Tag != tag || !results[0].OK || results[0].DelayMS <= 0 {
		path.Error = "Xray outbound delay test failed or returned no latency"
		return
	}
	ms := int64(results[0].DelayMS)
	path.Reason = "latency only, throughput not measured"
	path.Available, path.LatencyMS = true, &ms
}

func (h wtHost) benchmarkTunnel(ctx context.Context, t *store.WatTunnel, mb int, path *wtBenchmarkPath) {
	if t == nil || !t.Enabled {
		path.Reason = "no enabled edge_traffic tunnel on edge node"
		return
	}
	exit, err := h.entryProbe(ctx, t)
	if err != nil || exit.LatencyMS == nil || *exit.LatencyMS < 0 || net.ParseIP(exit.ExitIP) == nil {
		path.Error = "WireGuard exit IP probe failed or returned incomplete measurements"
		return
	}
	speed, err := h.wtSpeedtest(ctx, wtName(t), "down", mb)
	mbps, _ := speed["mbit_per_s"].(float64)
	if err != nil || mbps <= 0 || speed["error"] != nil && speed["error"] != "" || speed["ok"] == false {
		path.Error = "WatTunnel download failed or returned no throughput"
		return
	}
	path.ThroughputScope = "wattunnel_engine"
	path.Available, path.LatencyMS, path.ExitIP, path.ThroughputMbps = true, exit.LatencyMS, exit.ExitIP, mbps
}
