package panel

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/node"
	"github.com/Sir-MmD/dns-ui/internal/store"
	"github.com/Sir-MmD/dns-ui/internal/wattunnel"
)

func mgmtTunnel(n *store.Node) store.WatTunnel {
	c := n.MgmtWT
	return store.WatTunnel{ID: c.TunnelID, Name: fmt.Sprintf("mgmt-%d", n.ID), ExitNodeID: n.ID, Purpose: wattunnel.PurposeMgmt, Enabled: c.Enabled,
		PerLegPorts: maps.Clone(c.PerLegPorts), Carrier: c.Carrier, ReverseMode: c.Reverse, TransportPort: c.TransportPort, LocalBindPort: c.LocalBindPort, MetricsPort: c.MetricsPort, PSK: c.PSK, Advanced: c.Advanced}
}

// Older node snapshots lack bonded ports. Prefer the matching tunnel row
// but never use a stale reference to another node's provisioning credentials.
func (p *Panel) committedMgmtTunnel(ctx context.Context, n *store.Node) store.WatTunnel {
	if id := n.MgmtWT.TunnelID; id > 0 {
		if t, err := p.DB.GetWatTunnel(ctx, id); err == nil && t.Purpose == wattunnel.PurposeMgmt && t.ExitNodeID == n.ID {
			return *t
		}
	}
	return mgmtTunnel(n)
}

func wtMgmtConfig(t *store.WatTunnel, fallback string) store.NodeWTMgmtConfig {
	return store.NodeWTMgmtConfig{TunnelID: t.ID, PerLegPorts: maps.Clone(t.PerLegPorts), Enabled: t.Enabled, Carrier: t.Carrier, Reverse: t.ReverseMode, TransportPort: t.TransportPort,
		LocalBindPort: t.LocalBindPort, MetricsPort: t.MetricsPort, PSK: t.PSK, Advanced: t.Advanced, FallbackMode: fallback}
}

func (p *Panel) GetNodeMgmtWatTunnel(ctx context.Context, id int64) (map[string]any, error) {
	n, err := p.DB.Node(id)
	if err != nil {
		return nil, err
	}
	t := mgmtTunnel(n)
	local, _ := p.WatTunnel.TunnelStatus(t.Name)
	out := map[string]any{"node_id": id, "mgmt_mode": n.EffectiveMgmtMode(), "mgmt_wt": n.MgmtWT, "mgmt_wt_state": n.MgmtWTState, "local": local}
	c, err := p.nodes.clientFor(id)
	if err == nil {
		var status node.MgmtWatTunnelStatusResponse
		status, err = c.GetMgmtWatTunnel(ctx)
		if err == nil {
			out["remote"] = status
		}
	}
	if err != nil {
		out["error"] = wtRedact(err.Error(), t.PSK)
	}
	return out, nil
}

func (p *Panel) managementRow(ctx context.Context, id int64) (*store.WatTunnel, error) {
	ts, err := p.DB.ListWatTunnels(ctx)
	if err != nil {
		return nil, err
	}
	for _, t := range ts {
		if t.Purpose == wattunnel.PurposeMgmt && t.ExitNodeID == id {
			return &t, nil
		}
	}
	return nil, nil
}

func (p *Panel) ApplyNodeMgmtWatTunnel(ctx context.Context, id int64, c store.NodeWTMgmtConfig) (*store.WatTunnel, error) {
	p.wtMu.Lock()
	defer p.wtMu.Unlock()
	if err := c.Validate(); err != nil {
		return nil, err
	}
	old, err := p.managementRow(ctx, id)
	if err != nil {
		return nil, err
	}
	c.TunnelID, c.Enabled = 0, true
	t := mgmtTunnel(&store.Node{ID: id, MgmtWT: c})
	if old != nil {
		t.ID, t.PSK, t.Name, t.DesiredRev = old.ID, old.PSK, old.Name, old.DesiredRev+1
		if t.PerLegPorts == nil && t.Carrier == old.Carrier {
			t.PerLegPorts = maps.Clone(old.PerLegPorts)
		}
		if t.LocalBindPort == 0 {
			t.LocalBindPort = old.LocalBindPort
		}
		if t.MetricsPort == 0 {
			t.MetricsPort = old.MetricsPort
		}
		if t.TransportPort == 0 {
			t.TransportPort = old.TransportPort
		}
	}
	return &t, p.applyMgmtWT(ctx, &t, old, c.FallbackMode)
}

func verifyMgmtWT(ctx context.Context, c *node.Client) (float64, error) {
	start := time.Now()
	h, err := c.Hello(ctx)
	if err != nil {
		return 0, fmt.Errorf("mTLS hello: %w", err)
	}
	if !supportsWT(h) {
		return 0, errors.New("node does not support WatTunnel")
	}
	latency := float64(time.Since(start).Microseconds()) / 1000
	if err = c.DiagEcho(ctx, 4096); err != nil {
		return 0, fmt.Errorf("4 KB echo: %w", err)
	}
	return latency, nil
}

// The rollback client is independent of the candidate. Keep it alive until
// the database and node have both committed, even if the request is cancelled.
type wtCutover struct {
	current                          *node.Client
	staged, commitAttempted, started bool
	remote, local                    wattunnel.TunnelConfig
	previousRemote, previousLocal    *wattunnel.TunnelConfig
	manager                          *wattunnel.Manager
}

func (x *wtCutover) rollback(ctx context.Context) error {
	var err error
	if x.staged {
		_, err = x.current.RollbackMgmtWatTunnel(ctx)
		// Rollback is a no-op after a successful commit (including a lost
		// response). Reinstall the prior committed server or delete the new one.
		if x.commitAttempted {
			var e error
			if x.previousRemote != nil {
				_, e = x.current.PutMgmtWatTunnel(ctx, node.MgmtWatTunnelApplyRequest{Config: *x.previousRemote, Key: x.previousRemote.Key})
			} else {
				_, e = x.current.DeleteMgmtWatTunnel(ctx)
			}
			err = errors.Join(err, e)
		}
	}
	if x.started {
		err = errors.Join(err, x.manager.RemoveTunnel(x.local.Name))
		if x.previousLocal != nil {
			err = errors.Join(err, x.manager.EnsureTunnel(ctx, *x.previousLocal))
		}
	}
	return err
}

func (p *Panel) applyMgmtWT(ctx context.Context, t, old *store.WatTunnel, fallback string) (err error) {
	unlock, ok := p.tryLockNodeGRE(t.ExitNodeID)
	if !ok {
		return fmt.Errorf("%w: management change in progress", errWTConflict)
	}
	defer unlock()
	var n *store.Node
	var previous store.Node
	var latency float64
	x := wtCutover{manager: p.WatTunnel}
	t.DeployStages = nil
	t.LastError = ""
	defer func() {
		if x.current != nil {
			defer x.current.Close()
		}
		if err == nil {
			return
		}
		clean, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		if x.staged {
			err = errors.Join(err, wtStage(t, "rollback", func() error { return x.rollback(clean) }))
		}
		err = p.wtFailure(clean, t, old, err)
	}()
	err = wtStage(t, "preflight", func() error {
		if e := t.Validate(); e != nil {
			return e
		}
		if t.EntryNodeID != 0 || t.ExitNodeID <= 0 {
			return errors.New("management requires panel Entry and a remote Exit")
		}
		var e error
		n, e = p.DB.Node(t.ExitNodeID)
		if e != nil {
			return e
		}
		if n.Local || !n.Enabled || !n.Joined {
			return errors.New("choose an enabled, joined remote node")
		}
		previous = *n
		if n.MgmtWT.TunnelID != 0 && n.MgmtWT.TunnelID != t.ID {
			return fmt.Errorf("%w: management tunnel already assigned", errWTConflict)
		}
		mode := n.EffectiveMgmtMode()
		if fallback == "" {
			fallback = n.MgmtWT.FallbackMode
		}
		if fallback == "" {
			fallback = store.MgmtModeDirect
			if mode == store.MgmtModeXray {
				fallback = mode
			}
		}
		if fallback != store.MgmtModeDirect && fallback != store.MgmtModeXray {
			return errors.New("fallback must be direct or xray")
		}
		local, e := p.DB.LocalNode()
		if e != nil {
			return e
		}
		if mode == store.MgmtModeWatTunnel {
			// Replacing listeners can interrupt the current path. Verify a separate
			// control connection before touching either end of an active tunnel.
			mode = fallback
			prev := p.committedMgmtTunnel(ctx, n)
			a, e := wtConfig(&prev, true, n.Addr, n.APIPort)
			if e != nil {
				return e
			}
			b, e := wtConfig(&prev, false, local.Addr, n.APIPort)
			if e != nil {
				return e
			}
			x.previousLocal, x.previousRemote = &a, &b
		}
		x.current = p.managementClient(n, mode)
		remote := wtHost{p: p, n: n, client: x.current}
		if e = remote.check(ctx, false); e != nil {
			return fmt.Errorf("management via %s: %w", mode, e)
		}
		s, e := p.wtSettings()
		if e != nil {
			return e
		}
		if e = (wtHost{p: p, n: local}).ensureCore(ctx, s); e != nil {
			return e
		}
		if e = remote.ensureCore(ctx, s); e != nil {
			return e
		}
		if e = p.allocateWTPorts(ctx, t); e != nil {
			return e
		}
		for _, port := range t.PerLegPorts {
			if port == n.APIPort {
				return errors.New("management tunnel port conflicts with node API port")
			}
		}
		if t.LocalBindPort == n.APIPort || t.MetricsPort == n.APIPort || t.TransportPort == n.APIPort {
			return errors.New("management tunnel port conflicts with node API port")
		}
		x.remote, e = wtConfig(t, false, local.Addr, n.APIPort)
		if e != nil {
			return e
		}
		x.local, e = wtConfig(t, true, n.Addr, n.APIPort)
		if e != nil {
			return e
		}
		if t.ID == 0 {
			t.DeployStatus = "provisioning"
			if _, e = p.DB.SaveWatTunnel(ctx, t); e != nil {
				return e
			}
		}
		n.MgmtWT = wtMgmtConfig(t, fallback)
		return nil
	})
	if err != nil {
		return err
	}
	stageCtx, cancel := context.WithTimeout(ctx, 40*time.Second)
	defer cancel()
	err = wtStage(t, "stage_node", func() error {
		x.staged = true
		st, e := x.current.PutMgmtWatTunnel(stageCtx, node.MgmtWatTunnelApplyRequest{Config: x.remote, Key: t.PSK, Staged: true, CommitTimeoutSec: 45})
		if e == nil && st.Staged == nil {
			return errors.New("node did not confirm staged management listener")
		}
		return e
	})
	if err != nil {
		return err
	}
	err = wtStage(t, "start_client", func() error {
		x.started = true
		return p.WatTunnel.EnsureTunnel(stageCtx, x.local)
	})
	if err != nil {
		return err
	}
	probe := p.managementClient(n, store.MgmtModeWatTunnel)
	defer probe.Close()
	err = wtStage(t, "verify", func() error {
		return wtWait(stageCtx, 18*time.Second, func(c context.Context) error {
			var e error
			latency, e = verifyMgmtWT(c, probe)
			return e
		})
	})
	if err != nil {
		return err
	}
	err = wtStage(t, "commit", func() error {
		x.commitAttempted = true
		st, e := probe.CommitMgmtWatTunnel(stageCtx)
		if e != nil {
			return e
		}
		if st.Committed == nil || st.Staged != nil {
			return errors.New("node did not confirm management commit")
		}
		n.MgmtMode = store.MgmtModeWatTunnel
		n.MgmtWTState = store.NodeWTMgmtState{Status: "active", Active: true, FallbackMode: fallback, LastVerifiedAt: time.Now().Unix(), LatencyMs: latency}
		t.DeployStatus, t.AppliedEntryRev, t.AppliedExitRev = "active", t.DesiredRev, t.DesiredRev
		return nil
	})
	if err != nil {
		return err
	}
	err = wtStage(t, "cutover", func() error {
		n.MgmtWTState.Stages = append(t.DeployStages, store.WTStageResult{Stage: "cutover", Status: "ok"})
		dbCtx, dbCancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer dbCancel()
		if _, e := p.DB.SaveWatTunnel(dbCtx, t); e != nil {
			return e
		}
		if e := p.DB.SaveNode(n); e != nil {
			return e
		}
		nodes, e := p.DB.Nodes()
		if e != nil {
			return errors.Join(e, p.DB.SaveNode(&previous))
		}
		p.nodes.sync(nodes)
		return nil
	})
	if err != nil {
		return err
	}
	if e := p.DB.UpdateWatTunnelRuntime(ctx, t.ID, t.DeployStatus, t.DeployStages, "", t.AppliedEntryRev, t.AppliedExitRev, nil, nil); e != nil && p.Log != nil {
		p.Log.Warn("save WatTunnel cutover timing", "err", e)
	}
	p.wtEvent(ctx, t, "management_cutover", nil)
	p.Rebuild()
	return nil
}

func (p *Panel) ReconnectNodeMgmtWatTunnel(ctx context.Context, id int64) (*store.WatTunnel, error) {
	p.wtMu.Lock()
	defer p.wtMu.Unlock()
	t, err := p.managementRow(ctx, id)
	if err != nil {
		return nil, err
	}
	if t == nil {
		return nil, store.ErrNotFound
	}
	n, err := p.DB.Node(id)
	if err != nil {
		return nil, err
	}
	if n.EffectiveMgmtMode() == store.MgmtModeWatTunnel && n.MgmtWT.Enabled {
		c, e := wtConfig(t, true, n.Addr, n.APIPort)
		if e == nil && p.WatTunnel.EnsureTunnel(ctx, c) == nil {
			probe := p.managementClient(n, store.MgmtModeWatTunnel)
			defer probe.Close()
			if latency, e := verifyMgmtWT(ctx, probe); e == nil {
				n.MgmtWTState.LatencyMs, n.MgmtWTState.LastVerifiedAt = latency, time.Now().Unix()
				return t, p.DB.SaveNode(n)
			}
		}
	}
	old := *t
	t.Enabled = true
	t.DesiredRev++
	return t, p.applyMgmtWT(ctx, t, &old, n.MgmtWT.FallbackMode)
}

func (p *Panel) DisconnectNodeMgmtWatTunnel(ctx context.Context, id int64, req greFallbackRequest) error {
	return p.stopNodeMgmtWT(ctx, id, req, false)
}
func (p *Panel) DeleteNodeMgmtWatTunnel(ctx context.Context, id int64, req greFallbackRequest) error {
	return p.stopNodeMgmtWT(ctx, id, req, true)
}
func (p *Panel) stopNodeMgmtWT(ctx context.Context, id int64, req greFallbackRequest, remove bool) error {
	p.wtMu.Lock()
	defer p.wtMu.Unlock()
	t, err := p.managementRow(ctx, id)
	if err != nil {
		return err
	}
	if t == nil {
		return store.ErrNotFound
	}
	return p.disconnectMgmtWT(ctx, t, req, remove)
}

func (p *Panel) disconnectMgmtWT(ctx context.Context, t *store.WatTunnel, req greFallbackRequest, remove bool) error {
	unlock, ok := p.tryLockNodeGRE(t.ExitNodeID)
	if !ok {
		return errWTConflict
	}
	defer unlock()
	n, err := p.DB.Node(t.ExitNodeID)
	if err != nil {
		return err
	}
	if n.MgmtWT.TunnelID != 0 && n.MgmtWT.TunnelID != t.ID {
		return errWTConflict
	}
	if req.FallbackMode == "" {
		req.FallbackMode = n.MgmtWT.FallbackMode
	}
	if req.FallbackMode == "" {
		req.FallbackMode = store.MgmtModeDirect
	}
	mode, tag, err := resolveGREFallback(req, n)
	if err != nil {
		return err
	}
	active := n.EffectiveMgmtMode() == store.MgmtModeWatTunnel
	if active || t.Enabled || n.MgmtWTState.Status == "cleanup_failed" {
		n.MgmtXrayTag = tag
		fb := p.managementClient(n, mode)
		defer fb.Close()
		if _, e := verifyMgmtWT(ctx, fb); e != nil {
			return fmt.Errorf("fallback verification failed, leaving tunnel intact: %w", e)
		}
		if active {
			n.MgmtMode = mode
			n.MgmtWT.Enabled = false
			n.MgmtWT.FallbackMode = mode
			n.MgmtWTState = store.NodeWTMgmtState{Status: "cleanup_failed", FallbackMode: mode}
			if err = p.DB.SaveNode(n); err != nil {
				return err
			}
			nodes, e := p.DB.Nodes()
			if e != nil {
				return e
			}
			p.nodes.sync(nodes)
		}
		if _, err = fb.DeleteMgmtWatTunnel(ctx); err != nil {
			return fmt.Errorf("fallback active; retry remote cleanup: %w", err)
		}
		if err = p.WatTunnel.RemoveTunnel(fmt.Sprintf("mgmt-%d", n.ID)); err != nil {
			return err
		}
	}
	t.Enabled, t.DeployStatus, t.AppliedEntryRev, t.AppliedExitRev = false, "disabled", 0, 0
	t.DesiredRev++
	n.MgmtWTState = store.NodeWTMgmtState{Status: "disconnected", FallbackMode: mode}
	n.MgmtWT = wtMgmtConfig(t, mode)
	if remove {
		n.MgmtWTState = store.NodeWTMgmtState{}
		n.MgmtWT = store.NodeWTMgmtConfig{}
	}
	if err = p.DB.SaveNode(n); err != nil {
		return err
	}
	if remove {
		err = p.DB.DeleteWatTunnel(ctx, t.ID)
	} else {
		_, err = p.DB.SaveWatTunnel(ctx, t)
	}
	p.wtEvent(ctx, t, "management_disconnect", err)
	p.Rebuild()
	return err
}
