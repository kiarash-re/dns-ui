package node

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/wattunnel"
)

// Management has its own lock. A stuck ip/wg command must never delay a
// commit or the dead-man's switch. Only the committed spec survives restart.
type wtMgmtController struct {
	mu                sync.Mutex
	core              *wattunnel.Manager
	log               *slog.Logger
	filePath          string
	port              int
	committed, staged *wattunnel.TunnelConfig
	timer             *time.Timer
	expires           time.Time
	testCommitTimeout time.Duration
}

func saveWatTunnel(path string, value any) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".wattunnel-*") // 0600, even when replacing an older file
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err = os.Rename(f.Name(), path); err != nil {
		return err
	}
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

func removeWatTunnelFile(path string) error {
	err := os.Remove(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func (c *wtMgmtController) config(req MgmtWatTunnelApplyRequest) (wattunnel.TunnelConfig, error) {
	cfg := req.Config
	cfg.Key = req.Key
	if cfg.Name == "" {
		cfg.Name = "mgmt"
	}
	// The panel cannot select a different local service or a UDP target.
	cfg.Mode = wattunnel.ModeServer
	cfg.Bind = "127.0.0.1"
	cfg.Ports = []string{strconv.Itoa(c.port) + "/tcp"}
	return cfg, wattunnel.ValidateTunnelConfig(cfg)
}

func (c *wtMgmtController) LoadAndEnsure(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	b, err := os.ReadFile(c.filePath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var req MgmtWatTunnelApplyRequest
	if json.Unmarshal(b, &req) != nil {
		return errors.New("invalid management WatTunnel state")
	}
	cfg, err := c.config(req)
	if err != nil {
		return err
	}
	c.committed = &cfg
	return c.core.EnsureTunnel(ctx, cfg)
}

func (c *wtMgmtController) reconcile(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.staged != nil || c.committed == nil || ctx.Err() != nil {
		return nil
	}
	return c.core.EnsureTunnel(ctx, *c.committed)
}

func (c *wtMgmtController) reserved(cfg wattunnel.TunnelConfig) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, cur := range []*wattunnel.TunnelConfig{c.staged, c.committed} {
		if cur != nil && (cur.Name == cfg.Name || cur.MetricsAddr == cfg.MetricsAddr) {
			return true
		}
	}
	return false
}

func (c *wtMgmtController) clearStageLocked() {
	if c.timer != nil {
		c.timer.Stop()
	}
	c.timer, c.staged, c.expires = nil, nil, time.Time{}
}

// Restore even if applying the candidate closed the caller's own connection.
func (c *wtMgmtController) rollbackLocked() error {
	if c.staged == nil {
		return nil
	}
	name := c.staged.Name
	c.clearStageLocked()
	// Stop the candidate's supervisor even if rendering the old spec fails.
	err := c.core.RemoveTunnel(name)
	if c.committed != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		err = errors.Join(err, c.core.EnsureTunnel(ctx, *c.committed))
	}
	return err
}

func (c *wtMgmtController) Apply(ctx context.Context, req MgmtWatTunnelApplyRequest) (MgmtWatTunnelStatusResponse, error) {
	cfg, err := c.config(req)
	if err != nil {
		return MgmtWatTunnelStatusResponse{}, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.rollbackLocked(); err != nil {
		return c.statusLocked(), err
	}
	// Keep the old control path available when both listeners can coexist.
	// A renamed replacement may need the same listener or metrics port.
	if old := c.committed; old != nil && old.Name != cfg.Name &&
		(old.MetricsAddr == cfg.MetricsAddr || old.Listen != "" && old.Listen == cfg.Listen) {
		if err := c.core.StopTunnel(old.Name); err != nil {
			return c.statusLocked(), err
		}
	}
	c.staged = &cfg
	if err := c.core.EnsureTunnel(ctx, cfg); err != nil {
		err = errors.Join(err, c.rollbackLocked())
		return c.statusLocked(), err
	}
	if !req.Staged {
		err := c.commitLocked()
		if err != nil {
			err = errors.Join(err, c.rollbackLocked())
		}
		return c.statusLocked(), err
	}
	sec := req.CommitTimeoutSec
	if sec <= 0 {
		sec = 45
	}
	timeout := time.Duration(min(180, max(15, sec))) * time.Second
	if c.testCommitTimeout > 0 {
		timeout = c.testCommitTimeout
	}
	c.expires = time.Now().Add(timeout)
	c.timer = time.AfterFunc(timeout, func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		// Stop cannot recall an already-fired callback waiting on mu.
		if c.staged != &cfg {
			return
		}
		err := c.rollbackLocked()
		c.log.Warn("management WatTunnel stage expired, rolling back", "name", cfg.Name, "err", err)
	})
	return c.statusLocked(), nil
}

var errNoStagedWatTunnel = errors.New("no live staged management WatTunnel to commit")

func (c *wtMgmtController) commitLocked() error {
	if c.staged == nil || (!c.expires.IsZero() && !time.Now().Before(c.expires)) {
		return errNoStagedWatTunnel
	}
	next, prev := c.staged, c.committed
	if st, ok := c.core.TunnelStatus(next.Name); !ok || !st.Running {
		return errors.New("management WatTunnel is not running")
	}
	// The timer and previous spec must remain intact on any write failure.
	if err := saveWatTunnel(c.filePath, MgmtWatTunnelApplyRequest{Config: *next, Key: next.Key}); err != nil {
		return fmt.Errorf("persist management WatTunnel: %w", err)
	}
	c.committed = next
	c.clearStageLocked()
	if prev != nil && prev.Name != next.Name {
		return c.core.RemoveTunnel(prev.Name)
	}
	return nil
}

func (c *wtMgmtController) Commit() (MgmtWatTunnelStatusResponse, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	err := c.commitLocked()
	return c.statusLocked(), err
}

func (c *wtMgmtController) Rollback() (MgmtWatTunnelStatusResponse, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	err := c.rollbackLocked()
	return c.statusLocked(), err
}

func (c *wtMgmtController) Delete() (MgmtWatTunnelStatusResponse, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := removeWatTunnelFile(c.filePath); err != nil {
		return c.statusLocked(), err
	}
	var err error
	if c.staged != nil && (c.committed == nil || c.staged.Name != c.committed.Name) {
		err = c.core.RemoveTunnel(c.staged.Name)
	}
	if c.committed != nil {
		err = errors.Join(err, c.core.RemoveTunnel(c.committed.Name))
	}
	c.clearStageLocked()
	c.committed = nil
	return c.statusLocked(), err
}

func (c *wtMgmtController) Status() MgmtWatTunnelStatusResponse {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.statusLocked()
}

func (c *wtMgmtController) statusLocked() MgmtWatTunnelStatusResponse {
	public := func(cfg *wattunnel.TunnelConfig) *wattunnel.TunnelConfig {
		if cfg == nil {
			return nil
		}
		cp := *cfg
		cp.Key = ""
		return &cp
	}
	out := MgmtWatTunnelStatusResponse{Committed: public(c.committed), Staged: public(c.staged)}
	active := c.committed
	if c.staged != nil {
		active = c.staged
		out.StagedExpiresAt = c.expires.Unix()
	}
	if active != nil {
		out.Configured = true
		if st, ok := c.core.TunnelStatus(active.Name); ok {
			out.RuntimeStatus = &st
		}
	}
	return out
}

type watTunnelService struct {
	core      *wattunnel.Manager
	wg        *wattunnel.WGManager
	runner    wattunnel.CmdRunner
	mgmt      *wtMgmtController
	wgReady   atomic.Bool
	mu        sync.Mutex // serializes traffic changes and management name allocation
	traffic   map[string]WatTunnelEnsureRequest
	statePath string
	loadErr   error
	closed    bool
}

func newWatTunnelService(dir string, port int, log *slog.Logger, runner wattunnel.CmdRunner) *watTunnelService {
	if runner == nil {
		runner = wattunnel.OSCmdRunner{}
	}
	core := wattunnel.NewManager(dir)
	return &watTunnelService{
		core: core, wg: wattunnel.NewWGManager(dir, runner), runner: runner,
		mgmt:    &wtMgmtController{core: core, port: port, log: log, filePath: filepath.Join(dir, "node", "mgmt-wattunnel.json")},
		traffic: make(map[string]WatTunnelEnsureRequest), statePath: filepath.Join(core.Dir(), "traffic.json"),
	}
}

func (s *watTunnelService) close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	s.mgmt.mu.Lock()
	defer s.mgmt.mu.Unlock()
	s.mgmt.clearStageLocked()
	if err := s.core.StopAll(); err != nil {
		s.mgmt.log.Warn("stop WatTunnel", "err", err)
	}
}

func (s *watTunnelService) hello() *WatTunnelHelloStatus {
	if s == nil {
		return nil
	}
	st := s.core.CoreStatus()
	mgmt := s.mgmt.Status().RuntimeStatus
	return &WatTunnelHelloStatus{
		Supported: true, CoreInstalled: st.Installed, CoreVersion: st.Version,
		RunningTunnels: st.RunningTunnels, TotalTunnels: st.TotalTunnels,
		WGReady: s.wgReady.Load(), MgmtActive: mgmt != nil && mgmt.Running,
	}
}

func (s *watTunnelService) preflight(ctx context.Context) wattunnel.WGPreflightResult {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	p := s.wg.WGPreflight(ctx)
	s.wgReady.Store(p.OK)
	return p
}

// wg-state.json belongs to WGManager. Inspect only validated specs to
// enumerate interfaces, including ones saved before a node restart.
func (s *watTunnelService) wgSpecs() (map[string]wattunnel.WGSpec, error) {
	b, err := os.ReadFile(filepath.Join(s.core.Dir(), "wg-state.json"))
	if errors.Is(err, os.ErrNotExist) {
		return make(map[string]wattunnel.WGSpec), nil
	}
	if err != nil {
		return nil, err
	}
	var specs map[string]wattunnel.WGSpec
	if json.Unmarshal(b, &specs) != nil || specs == nil {
		return nil, errors.New("invalid WireGuard state")
	}
	for name, spec := range specs {
		if spec.Interface != name || spec.Validate() != nil {
			return nil, errors.New("invalid WireGuard state")
		}
	}
	return specs, nil
}

func (s *watTunnelService) status(ctx context.Context) WatTunnelStatusResponse {
	out := WatTunnelStatusResponse{Core: s.core.CoreStatus(), Tunnels: s.core.AllTunnelStatuses(), WGPreflight: s.preflight(ctx), WGInterfaces: []wattunnel.WGStatus{}}
	for i := range out.Tunnels {
		if !out.Tunnels[i].Running || out.Tunnels[i].MetricsAddr == "" {
			continue
		}
		sctx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
		if stats, e := s.core.ScrapeStats(sctx, out.Tunnels[i].Name); e == nil && stats != nil {
			out.Tunnels[i].Stats = stats
		}
		cancel()
	}
	specs, err := s.wgSpecs()
	for _, name := range slices.Sorted(maps.Keys(specs)) {
		st, e := s.wg.GetWGStatus(ctx, name)
		if e != nil {
			err = errors.Join(err, e)
			continue
		}
		out.WGInterfaces = append(out.WGInterfaces, *st)
	}
	if err != nil {
		out.Error = err.Error()
	}
	return out
}

func (r *WatTunnelEnsureRequest) validate(name string) error {
	if r.Config.Name == "" {
		r.Config.Name = name
	}
	if r.Config.Name != name {
		return errors.New("tunnel name mismatch")
	}
	r.Config.Key = r.Key
	if err := wattunnel.ValidateTunnelConfig(r.Config); err != nil {
		return err
	}
	wg := r.WGConfig
	if wg != nil {
		if err := wg.Validate(); err != nil {
			return err
		}
	}
	if edge := r.EdgeRouting; edge != nil {
		if wg == nil || wg.Role != "entry" || wg.PeerIP != edge.ExitWGIP {
			return errors.New("edge routing requires an entry and its WireGuard peer IP")
		}
		if wg.LocalIP6 != "" && wg.PeerIP6 == "" {
			return errors.New("dual-stack edge routing requires WireGuard peer IPv6 address")
		}
		if _, err := wattunnel.TunnelMarkForSlot(edge.Slot); err != nil {
			return err
		}
	}
	if exit := r.ExitNetworking; exit != nil && exit.Enabled {
		if wg == nil || wg.Role != "exit" {
			return errors.New("exit networking requires a WireGuard exit")
		}
		// WGManager derives the firewall allowlist from the validated peer /32s.
		if len(exit.EdgeInnerIPs) > 0 {
			allowed := make(map[string]bool)
			for _, p := range wg.Peers {
				for _, cidr := range p.AllowedIPs {
					if ip4, ok := strings.CutSuffix(cidr, "/32"); ok {
						allowed[ip4] = true
					}
				}
			}
			for _, ip := range exit.EdgeInnerIPs {
				if !allowed[ip] {
					return errors.New("edge IP is not an authorized exit peer")
				}
				delete(allowed, ip)
			}
			if len(allowed) != 0 {
				return errors.New("missing edge IP for exit peer")
			}
		}
	}
	return nil
}

func (s *watTunnelService) checkOwnership(req WatTunnelEnsureRequest) error {
	if s.mgmt.reserved(req.Config) {
		return errors.New("management WatTunnel name or metrics address is reserved")
	}
	for name, other := range s.traffic {
		if name == req.Config.Name {
			continue
		}
		if req.Config.MetricsAddr == other.Config.MetricsAddr ||
			req.WGConfig != nil && other.WGConfig != nil && req.WGConfig.Interface == other.WGConfig.Interface ||
			req.EdgeRouting != nil && other.EdgeRouting != nil && req.EdgeRouting.Slot == other.EdgeRouting.Slot {
			return errors.New("WatTunnel metrics address, interface or slot already assigned")
		}
	}
	return nil
}

func (s *watTunnelService) loadTraffic() error {
	raw, err := os.ReadFile(s.statePath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var saved map[string]WatTunnelEnsureRequest
	if json.Unmarshal(raw, &saved) != nil || saved == nil {
		return errors.New("invalid traffic WatTunnel state")
	}
	for name, req := range saved {
		if err := req.validate(name); err != nil {
			return err
		}
		if err := s.checkOwnership(req); err != nil {
			return err
		}
		s.traffic[name] = req
	}
	s.syncRoutingV6Registry()
	return nil
}

func (s *watTunnelService) syncRoutingV6Registry() {
	for _, req := range s.traffic {
		if req.WGConfig == nil || req.WGConfig.LocalIP6 == "" {
			continue
		}
		if e := req.EdgeRouting; e != nil {
			_ = s.wg.RegisterEdgeV6Slot(e.Slot, req.WGConfig.Interface)
		}
		if req.ExitNetworking != nil && req.ExitNetworking.Enabled {
			if subnet6, err := wgSubnet6(req.WGConfig); err == nil && subnet6 != "" {
				_ = s.wg.RegisterExitV6Subnet(req.WGConfig.Interface, subnet6)
			}
		}
	}
}

func (s *watTunnelService) LoadAndEnsure(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	mgmtErr := s.mgmt.LoadAndEnsure(ctx)
	s.preflight(ctx)
	s.loadErr = s.loadTraffic()
	wgErr := s.wg.LoadAndEnsureAll(ctx)
	return errors.Join(mgmtErr, wgErr, s.reconcileTraffic(ctx))
}

func (s *watTunnelService) Watchdog(ctx context.Context) {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := s.reconcile(ctx); err != nil {
				s.mgmt.log.Warn("WatTunnel watchdog", "err", err)
			}
		}
	}
}

func (s *watTunnelService) reconcile(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	s.preflight(ctx)
	return errors.Join(s.mgmt.reconcile(ctx), s.reconcileTraffic(ctx))
}

func (s *watTunnelService) reconcileTraffic(ctx context.Context) error {
	if s.loadErr != nil {
		return s.loadErr
	}
	s.syncRoutingV6Registry()
	var err error
	for name, req := range s.traffic {
		if e := s.core.EnsureTunnel(ctx, req.Config); e != nil {
			err = errors.Join(err, fmt.Errorf("restore tunnel %s: %w", name, e))
		}
	}
	specs, readErr := s.wgSpecs()
	if readErr != nil {
		return errors.Join(err, readErr)
	}
	for _, req := range s.traffic {
		if wg := req.WGConfig; wg != nil {
			if _, saved := specs[wg.Interface]; !saved {
				// Traffic state is committed only after ApplyWG. Recover its
				// missing index even if the kernel link is still up, but never
				// silently rotate a previously provisioned identity.
				if _, e := os.Lstat(filepath.Join(s.core.Dir(), "wg", wg.Interface+".key")); e != nil {
					err = errors.Join(err, fmt.Errorf("existing WireGuard identity unavailable: %w", e))
					continue
				}
				err = errors.Join(err, s.wg.ApplyWG(ctx, *wg))
				continue
			}
			specs[wg.Interface] = *wg
		}
	}
	// Reconfiguring an up link every tick would reset dynamic listen ports.
	for name, spec := range specs {
		st, e := s.wg.GetWGStatus(ctx, name)
		if e == nil && !st.Up {
			e = s.wg.ApplyWG(ctx, spec)
		}
		err = errors.Join(err, e)
	}
	for _, req := range s.traffic {
		err = errors.Join(err, s.applyRouting(ctx, req, true))
	}
	return err
}

func wgSubnet6(wg *wattunnel.WGSpec) (string, error) {
	if wg == nil || wg.LocalIP6 == "" {
		return "", nil
	}
	addr, err := netip.ParseAddr(wg.LocalIP6)
	if err != nil {
		return "", err
	}
	return netip.PrefixFrom(addr, wg.PrefixLen6).Masked().String(), nil
}

func (s *watTunnelService) applyRouting(ctx context.Context, req WatTunnelEnsureRequest, check bool) error {
	if e := req.EdgeRouting; e != nil {
		iface := req.WGConfig.Interface
		needV4 := true
		if check {
			r, err := s.wg.VerifyEdgeRouting(ctx, e.Slot, iface)
			if err != nil {
				return err
			}
			if ok, _ := s.edgeFirewall(ctx); r.OK && ok {
				needV4 = false
			}
		}
		if needV4 {
			if err := s.wg.ApplyEdgeRouting(ctx, e.Slot, iface, e.ExitWGIP); err != nil {
				return err
			}
		}
		if req.WGConfig.LocalIP6 != "" {
			needV6 := true
			if check {
				r6, err := s.wg.VerifyEdgeRoutingV6(ctx, e.Slot, iface)
				if err != nil {
					return err
				}
				if r6.OK {
					needV6 = false
				}
			}
			if needV6 {
				if err := s.wg.ApplyEdgeRoutingV6(ctx, e.Slot, iface, req.WGConfig.PeerIP6); err != nil {
					return err
				}
			}
		}
		return nil
	}
	if req.ExitNetworking != nil && req.ExitNetworking.Enabled {
		needV4 := true
		if check {
			st, err := s.wg.VerifyExitNetworking(ctx, []string{req.WGConfig.Interface})
			if err != nil {
				return err
			}
			if st.OK {
				needV4 = false
			}
		}
		if needV4 {
			if err := s.wg.ApplyExitNetworking(ctx); err != nil {
				return err
			}
		}
		if req.WGConfig.LocalIP6 != "" {
			subnet6, err := wgSubnet6(req.WGConfig)
			if err != nil {
				return err
			}
			needV6 := true
			if check {
				ok6, err := s.wg.VerifyExitNATV6(ctx, req.WGConfig.Interface)
				if err != nil {
					return err
				}
				if ok6 {
					needV6 = false
				}
			}
			if needV6 {
				if err := s.wg.ApplyExitNATV6(ctx, req.WGConfig.Interface, subnet6); err != nil {
					return err
				}
			}
		}
		return nil
	}
	return nil
}

// Retire only resources no longer owned by the replacement. Edge policy
// remains fail-closed during ordinary updates and link failures.
func (s *watTunnelService) retire(ctx context.Context, old, next WatTunnelEnsureRequest) error {
	wg := old.WGConfig
	if wg == nil {
		return nil
	}
	replaced := next.WGConfig == nil || wg.Interface != next.WGConfig.Interface
	v6Removed := wg.LocalIP6 != "" && (replaced || next.WGConfig.LocalIP6 == "")
	if e := old.EdgeRouting; e != nil {
		edgeChanged := replaced || next.EdgeRouting == nil || e.Slot != next.EdgeRouting.Slot
		if wg.LocalIP6 != "" && (edgeChanged || v6Removed) {
			if err := s.wg.CleanupEdgeRoutingV6(ctx, e.Slot, wg.Interface); err != nil {
				return err
			}
		}
		if edgeChanged {
			if err := s.wg.RemoveEdgeRouting(ctx, e.Slot, wg.Interface); err != nil {
				return err
			}
		}
	}
	if wg.Role == "exit" && wg.LocalIP6 != "" && (v6Removed || next.WGConfig.Role != "exit" || next.ExitNetworking == nil || !next.ExitNetworking.Enabled) {
		if err := s.wg.CleanupExitNATV6(ctx, wg.Interface); err != nil {
			return err
		}
	}
	if replaced {
		if err := s.wg.RemoveWG(ctx, wg.Interface); err != nil {
			return err
		}
	}
	if wg.Role == "exit" && (next.WGConfig == nil || next.WGConfig.Role != "exit") {
		specs, err := s.wgSpecs()
		if err != nil {
			return err
		}
		for _, spec := range specs {
			if spec.Role == "exit" {
				return nil
			}
		}
		return s.wg.RemoveExitNetworking(ctx)
	}
	return nil
}

func (s *watTunnelService) restore(name string, old, failed WatTunnelEnsureRequest) error {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	err := s.retire(ctx, failed, old)
	if old.Config.Name == "" {
		return errors.Join(err, s.core.RemoveTunnel(name))
	}
	err = errors.Join(err, s.core.EnsureTunnel(ctx, old.Config))
	if old.WGConfig != nil {
		err = errors.Join(err, s.wg.ApplyWG(ctx, *old.WGConfig))
	}
	return errors.Join(err, s.applyRouting(ctx, old, false))
}

func (s *watTunnelService) ensure(ctx context.Context, req WatTunnelEnsureRequest) (out WatTunnelEnsureResponse, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.loadErr != nil {
		return out, s.loadErr
	}
	if err := s.checkOwnership(req); err != nil {
		return out, err
	}
	name := req.Config.Name
	old := s.traffic[name]
	var applied WatTunnelEnsureRequest
	defer func() {
		if err != nil {
			err = errors.Join(err, s.restore(name, old, applied))
		}
	}()
	if err = s.core.EnsureTunnel(ctx, req.Config); err != nil {
		return out, err
	}
	if wg := req.WGConfig; wg != nil {
		if err = s.wg.ApplyWG(ctx, *wg); err != nil {
			return out, err
		}
		applied.WGConfig = wg
		out.WGPublicKey, err = s.wg.EnsureKeyPair(wg.Interface)
		if err != nil {
			return out, err
		}
		out.WGStatus, err = s.wg.GetWGStatus(ctx, wg.Interface)
		if err != nil {
			return out, err
		}
	}
	if err = s.retire(ctx, old, req); err != nil {
		return out, err
	}
	applied = req
	if err = s.applyRouting(ctx, req, false); err != nil {
		return out, err
	}
	next := maps.Clone(s.traffic)
	next[name] = req
	if err = saveWatTunnel(s.statePath, next); err != nil {
		return out, err
	}
	s.traffic = next
	out.RuntimeStatus, _ = s.core.TunnelStatus(name)
	out.OK = true
	return out, nil
}

func (s *watTunnelService) delete(ctx context.Context, name string, removeKey bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.loadErr != nil {
		return s.loadErr
	}
	old, ok := s.traffic[name]
	if !ok {
		if s.mgmt.reserved(wattunnel.TunnelConfig{Name: name}) {
			return errors.New("use management endpoint for this tunnel")
		}
		if removeKey && wattunnel.ValidateWGIfaceName(name) == nil {
			for _, other := range s.traffic {
				if other.WGConfig != nil && other.WGConfig.Interface == name {
					return nil
				}
			}
			if specs, err := s.wgSpecs(); err == nil {
				if _, exists := specs[name]; exists {
					return nil
				}
			}
			return removeWatTunnelFile(filepath.Join(s.core.Dir(), "wg", name+".key"))
		}
		return nil
	}
	next := maps.Clone(s.traffic)
	delete(next, name)
	err := s.retire(ctx, old, WatTunnelEnsureRequest{})
	if err == nil {
		err = s.core.RemoveTunnel(name)
	}
	if err == nil {
		err = saveWatTunnel(s.statePath, next)
	}
	if err != nil {
		return errors.Join(err, s.restore(name, old, WatTunnelEnsureRequest{}))
	}
	s.traffic = next
	if removeKey && old.WGConfig != nil {
		return removeWatTunnelFile(filepath.Join(s.core.Dir(), "wg", old.WGConfig.Interface+".key"))
	}
	return nil
}

func (s *watTunnelService) edgeFirewall(ctx context.Context) (bool, error) {
	out, err := s.runner.Run(ctx, "nft", "list", "table", "inet", "dns_ui_wt_edge")
	if err != nil {
		return false, fmt.Errorf("read Edge firewall: %w", err)
	}
	rules := string(out)
	return strings.Contains(rules, "chain guard_forward") && strings.Contains(rules, "chain guard_output") &&
		strings.Count(rules, "oifname != \"dnswt*\" drop") >= 2 && strings.Contains(rules, "oifname \"dnswt*\" masquerade"), nil
}

func (s *watTunnelService) exitIP(ctx context.Context, query WatTunnelExitIPRequest) (out WatTunnelExitIPResponse, err error) {
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	if err := wattunnel.ValidateWGIfaceName(query.Interface); err != nil {
		return out, err
	}
	s.mu.Lock()
	var req WatTunnelEnsureRequest
	for _, r := range s.traffic {
		if r.WGConfig != nil && r.WGConfig.Interface == query.Interface {
			req = r
			break
		}
	}
	s.mu.Unlock()
	if req.WGConfig == nil {
		return out, errors.New("unknown WatTunnel interface")
	}
	out.WGStatus, err = s.wg.GetWGStatus(ctx, query.Interface)
	if err != nil {
		return out, err
	}
	if req.WGConfig.Role == "exit" {
		out.Firewall, err = s.wg.VerifyExitNetworking(ctx, []string{query.Interface})
		return out, errors.Join(err, errors.New("run the exit IP probe on the entry node"))
	}
	edge := req.EdgeRouting
	if edge == nil || (query.Slot != 0 && query.Slot != edge.Slot) {
		return out, errors.New("no matching entry routing slot")
	}
	out.Routing, err = s.wg.VerifyEdgeRouting(ctx, edge.Slot, query.Interface)
	if err != nil {
		return out, err
	}
	ok, err := s.edgeFirewall(ctx)
	if err != nil {
		return out, err
	}
	out.EdgeFirewallOK = &ok
	if !out.WGStatus.Up || !out.Routing.OK || !ok {
		return out, errors.New("entry interface, routing or firewall verification failed")
	}
	mark, err := wattunnel.TunnelMarkForSlot(edge.Slot)
	if err != nil {
		return out, err
	}
	dialer := &net.Dialer{Control: wattunnel.ControlMark(mark), LocalAddr: &net.TCPAddr{IP: net.ParseIP(req.WGConfig.LocalIP)}}
	out.ExitIP, out.LatencyMS, err = probeWatTunnelIP(ctx, dialer)
	// Retain the pre-probe sample if a timeout prevents a fresh handshake read.
	if ctx.Err() == nil {
		if st, e := s.wg.GetWGStatus(ctx, query.Interface); e == nil {
			out.WGStatus = st
		} else {
			err = errors.Join(err, e)
		}
	}
	return out, err
}

func probeWatTunnelIP(ctx context.Context, dialer *net.Dialer) (string, *int64, error) {
	// Fixed HTTPS IP literal: no proxy, unmarked DNS lookup or redirect.
	client := http.Client{Transport: &http.Transport{DialContext: dialer.DialContext, DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://1.1.1.1/cdn-cgi/trace", nil)
	if err != nil {
		return "", nil, err
	}
	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return "", nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", nil, fmt.Errorf("IP echo returned HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 8192))
	if err != nil {
		return "", nil, err
	}
	ms := time.Since(start).Milliseconds()
	for line := range strings.SplitSeq(string(raw), "\n") {
		if value, ok := strings.CutPrefix(line, "ip="); ok {
			ip, err := netip.ParseAddr(strings.TrimSpace(value))
			if err == nil && ip.IsGlobalUnicast() && !ip.IsPrivate() {
				return ip.String(), &ms, nil
			}
		}
	}
	return "", nil, errors.New("IP echo did not return a public IP address")
}

func wtFailure(w http.ResponseWriter, code int, err error) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	writeJSON(w, map[string]any{"ok": false, "error": err.Error()})
}

func wtRead(w http.ResponseWriter, r *http.Request, dst any) bool {
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	// Includes private_key and preshared_key, even within nested peer objects.
	d.DisallowUnknownFields()
	if d.Decode(dst) != nil || d.Decode(new(any)) != io.EOF {
		wtFailure(w, http.StatusBadRequest, errors.New("invalid or unknown WatTunnel request fields"))
		return false
	}
	return true
}

func wtRespond(w http.ResponseWriter, value any, err error) {
	if err != nil {
		code := http.StatusInternalServerError
		if errors.Is(err, errNoStagedWatTunnel) {
			code = http.StatusConflict
		}
		wtFailure(w, code, err)
		return
	}
	writeJSON(w, value)
}

// register is called only on the node's panel-authenticated mTLS mux.
func (s *watTunnelService) register(mux *http.ServeMux) {
	mux.HandleFunc("GET /v1/wattunnel/status", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, s.status(r.Context()))
	})
	mux.HandleFunc("POST /v1/wattunnel/core/install", func(w http.ResponseWriter, r *http.Request) {
		var req WatTunnelInstallRequest
		if !wtRead(w, r, &req) {
			return
		}
		var err error
		if req.URL != "" {
			_, err = s.core.InstallFromURL(r.Context(), req.URL, req.SHA256, req.Mirror)
		} else {
			if req.SHA256 != "" {
				wtFailure(w, 400, errors.New("sha256 requires url"))
				return
			}
			_, err = s.core.InstallVersion(r.Context(), req.Repo, req.Version, req.Mirror)
		}
		wtRespond(w, s.core.CoreStatus(), err)
	})
	mux.HandleFunc("POST /v1/wattunnel/core/upload", func(w http.ResponseWriter, r *http.Request) {
		// The manager validates and activates a bounded in-memory image.
		data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 128<<20))
		if err != nil {
			wtFailure(w, http.StatusRequestEntityTooLarge, err)
			return
		}
		_, err = s.core.InstallUploaded(data, r.Header.Get("X-WatTunnel-SHA256"))
		wtRespond(w, s.core.CoreStatus(), err)
	})
	mux.HandleFunc("POST /v1/wattunnel/core/rollback", func(w http.ResponseWriter, r *http.Request) {
		_, err := s.core.RollbackBinary()
		wtRespond(w, s.core.CoreStatus(), err)
	})
	mux.HandleFunc("POST /v1/wattunnel/core/uninstall", func(w http.ResponseWriter, r *http.Request) {
		err := s.core.UninstallBinary()
		wtRespond(w, s.core.CoreStatus(), err)
	})
	mux.HandleFunc("PUT /v1/wattunnel/tunnels/{name}", func(w http.ResponseWriter, r *http.Request) {
		var req WatTunnelEnsureRequest
		if !wtRead(w, r, &req) {
			return
		}
		if err := req.validate(r.PathValue("name")); err != nil {
			wtFailure(w, 400, err)
			return
		}
		out, err := s.ensure(r.Context(), req)
		wtRespond(w, out, err)
	})
	mux.HandleFunc("DELETE /v1/wattunnel/tunnels/{name}", func(w http.ResponseWriter, r *http.Request) {
		removeKey, _ := strconv.ParseBool(r.URL.Query().Get("remove_key"))
		err := s.delete(r.Context(), r.PathValue("name"), removeKey)
		wtRespond(w, map[string]bool{"ok": err == nil}, err)
	})
	mux.HandleFunc("POST /v1/wattunnel/tunnels/{name}/restart", func(w http.ResponseWriter, r *http.Request) {
		name := r.PathValue("name")
		s.mu.Lock()
		defer s.mu.Unlock()
		if _, ok := s.traffic[name]; !ok {
			wtFailure(w, 400, errors.New("unknown traffic tunnel"))
			return
		}
		err := s.core.RestartTunnel(r.Context(), name)
		out, _ := s.core.TunnelStatus(name)
		wtRespond(w, out, err)
	})
	mux.HandleFunc("GET /v1/wattunnel/tunnels/{name}/logs", func(w http.ResponseWriter, r *http.Request) {
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		writeJSON(w, WatTunnelLogsResponse{Lines: s.core.Logs(r.PathValue("name"), limit)})
	})
	mux.HandleFunc("GET /v1/wattunnel/tunnels/{name}/history", func(w http.ResponseWriter, r *http.Request) {
		samples, err := s.core.ScrapeHistory(r.Context(), r.PathValue("name"))
		if samples == nil {
			samples = []wattunnel.HistorySample{}
		}
		wtRespond(w, WatTunnelHistoryResponse{Samples: samples}, err)
	})
	mux.HandleFunc("POST /v1/wattunnel/tunnels/{name}/carrier-toggle", func(w http.ResponseWriter, r *http.Request) {
		var req WatTunnelCarrierToggleRequest
		if !wtRead(w, r, &req) {
			return
		}
		if err := wattunnel.ValidateCarrierID(req.Carrier); err != nil {
			wtFailure(w, http.StatusBadRequest, err)
			return
		}
		out, err := s.core.ToggleCarrier(r.Context(), r.PathValue("name"), req.Carrier)
		wtRespond(w, out, err)
	})
	mux.HandleFunc("POST /v1/wattunnel/wg/keygen", func(w http.ResponseWriter, r *http.Request) {
		var req WGKeyRequest
		if !wtRead(w, r, &req) {
			return
		}
		if err := wattunnel.ValidateWGIfaceName(req.Interface); err != nil {
			wtFailure(w, 400, err)
			return
		}
		s.mu.Lock()
		pub, err := s.wg.EnsureKeyPair(req.Interface)
		s.mu.Unlock()
		wtRespond(w, WGKeyResponse{PublicKey: pub}, err)
	})
	mux.HandleFunc("POST /v1/wattunnel/diag/exit-ip", func(w http.ResponseWriter, r *http.Request) {
		var req WatTunnelExitIPRequest
		if !wtRead(w, r, &req) {
			return
		}
		out, err := s.exitIP(r.Context(), req)
		if err != nil {
			out.Error = err.Error()
		}
		writeJSON(w, out) // preserve partial diagnostics even on a failed probe
	})
	mux.HandleFunc("POST /v1/wattunnel/diag/speedtest", func(w http.ResponseWriter, r *http.Request) {
		var req WatTunnelSpeedtestRequest
		if !wtRead(w, r, &req) {
			return
		}
		out, err := s.core.SpeedTest(r.Context(), req.Name, req.Dir, req.MB)
		wtRespond(w, out, err)
	})
	mux.HandleFunc("GET /v1/mgmt/wattunnel", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, s.mgmt.Status())
	})
	mux.HandleFunc("PUT /v1/mgmt/wattunnel", func(w http.ResponseWriter, r *http.Request) {
		var req MgmtWatTunnelApplyRequest
		if !wtRead(w, r, &req) {
			return
		}
		cfg, err := s.mgmt.config(req)
		if err != nil {
			wtFailure(w, 400, err)
			return
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		for _, t := range s.traffic {
			if cfg.Name == t.Config.Name || cfg.MetricsAddr == t.Config.MetricsAddr {
				wtFailure(w, 409, errors.New("traffic tunnel already uses this name or metrics address"))
				return
			}
		}
		out, err := s.mgmt.Apply(r.Context(), req)
		wtRespond(w, out, err)
	})
	mux.HandleFunc("POST /v1/mgmt/wattunnel/commit", func(w http.ResponseWriter, r *http.Request) {
		out, err := s.mgmt.Commit()
		wtRespond(w, out, err)
	})
	mux.HandleFunc("POST /v1/mgmt/wattunnel/rollback", func(w http.ResponseWriter, r *http.Request) {
		out, err := s.mgmt.Rollback()
		wtRespond(w, out, err)
	})
	mux.HandleFunc("DELETE /v1/mgmt/wattunnel", func(w http.ResponseWriter, r *http.Request) {
		out, err := s.mgmt.Delete()
		wtRespond(w, out, err)
	})
}

type WatTunnelHistoryResponse struct {
	Samples []wattunnel.HistorySample `json:"samples"`
}

type WatTunnelCarrierToggleRequest struct {
	Carrier string `json:"carrier"`
}

func (c *Client) WatTunnelHistory(ctx context.Context, name string) ([]wattunnel.HistorySample, error) {
	var out WatTunnelHistoryResponse
	err := c.do(ctx, http.MethodGet, "/v1/wattunnel/tunnels/"+url.PathEscape(name)+"/history", nil, &out)
	if err != nil {
		return nil, err
	}
	if out.Samples == nil {
		return []wattunnel.HistorySample{}, nil
	}
	return out.Samples, nil
}

func (c *Client) ToggleWatTunnelCarrier(ctx context.Context, name, carrier string) (wattunnel.CarrierToggleResult, error) {
	if err := wattunnel.ValidateCarrierID(carrier); err != nil {
		return wattunnel.CarrierToggleResult{}, err
	}
	var out json.RawMessage
	if err := c.do(ctx, http.MethodPost, "/v1/wattunnel/tunnels/"+url.PathEscape(name)+"/carrier-toggle", WatTunnelCarrierToggleRequest{Carrier: carrier}, &out); err != nil {
		return wattunnel.CarrierToggleResult{}, err
	}
	return wattunnel.ParseCarrierToggle(carrier, out)
}
