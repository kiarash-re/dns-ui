package panel

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/dnssrv"
	"github.com/Sir-MmD/dns-ui/internal/engine"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

const standbyDrain = 30*time.Minute + 30*time.Second

func standbyKey(id int64) string { return fmt.Sprintf("packetway.c.standby.%d", id) }

func standbyRevision(g *store.Group) uint64 {
	b, _ := json.Marshal([]any{g.ID, g.NodeID, g.PoolIP, g.Ports, g.StandbyNodeID, g.StandbyPoolIP, g.StandbyPorts, g.Domains, g.ExcludeDomains, g.Geosite, g.XrayOutbound})
	h := sha256.Sum256(b)
	return binary.BigEndian.Uint64(h[:8])
}

// A3 supplies cached observations. Reading this adapter must never launch a probe.
func (p *Panel) healthRows(ctx context.Context, hosts []string, now time.Time) []HealthObservationV1 {
	h, _, _ := p.downloadHooks()
	if h == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	rows, available, err := h.HealthObservations(ctx, hosts, now)
	if err != nil || !available {
		return nil
	}
	return rows
}

func freshObservation(r HealthObservationV1, now time.Time) (time.Time, time.Time, bool) {
	fresh, err := r.Validate(now)
	if err != nil || !fresh {
		return time.Time{}, time.Time{}, false
	}
	observed, _ := time.Parse(time.RFC3339, r.ObservedAt)
	expires, _ := time.Parse(time.RFC3339, r.ExpiresAt)
	return observed, expires, !observed.After(now) && now.Before(expires)
}

func confirmedHealth(now time.Time, g *store.Group, rev uint64, rows []HealthObservationV1) dnssrv.StandbyObservation {
	result := dnssrv.StandbyObservation{Generation: rev}
	seen := map[string]bool{}
	var host, protocol string
	for _, r := range rows {
		if r.PolicyRevision != strconv.FormatUint(rev, 10) || r.GroupID != g.ID || r.EdgeID != g.NodeID || r.ResolverID <= 0 || r.Stage != "l4" || (r.Protocol != "tcp" && r.Protocol != "udp") || !slices.Contains(g.Domains, r.Hostname) {
			continue
		}
		observed, expires, ok := freshObservation(r, now)
		if !ok {
			continue
		}
		if r.Outcome != "pass" && r.Outcome != "fail" || result.Outcome != "" && (result.Outcome != r.Outcome || host != r.Hostname || protocol != r.Protocol) {
			return dnssrv.StandbyObservation{}
		}
		host, protocol = r.Hostname, r.Protocol
		result.Outcome = r.Outcome
		if result.ObservedAt.Before(observed) {
			result.ObservedAt = observed
		}
		if result.ExpiresAt.IsZero() || expires.Before(result.ExpiresAt) {
			result.ExpiresAt = expires
		}
		seen[r.VantageID] = true
	}
	result.Confirmed = len(seen) >= 2
	return result
}

func (p *Panel) stagedL4(n *store.Node, g *store.Group) bool {
	if n == nil || !n.Enabled || !n.L4 || n.Drain || !p.supportsStandby(n) {
		return false
	}
	var cfg engine.Config
	if n.Local {
		if p.Engine == nil {
			return false
		}
		cfg = p.Engine.Config()
		if cfg.Version == 0 || cfg.Version != p.localL4Applied {
			return false
		}
	} else {
		r := p.nodes.get(n.ID)
		if r == nil {
			return false
		}
		r.mu.Lock()
		defer r.mu.Unlock()
		durable, known := r.durableConfig()
		if !known || !r.synced() || durable != r.desiredConfig() {
			return false
		}
		cfg = r.cfg
	}
	for _, c := range cfg.Groups {
		if cfg.L4 && c.ID == g.ID && c.Layer == "L4" && c.Pool == g.PoolIP && slices.Equal(c.Ports, g.Ports) && slices.Equal(c.Domains, g.Domains) && slices.Equal(c.Geosite, g.Geosite) && slices.Equal(c.ExcludeDomains, g.ExcludeDomains) && c.XrayOutbound == g.XrayOutbound {
			return true
		}
	}
	return false
}

// Called under buildMu. Both edge bindings stay installed while DNS advertises
// only the selected binding through its normal generation-fenced mapper.
func (p *Panel) effectiveL4(g *store.Group, nodes map[int64]*store.Node, now time.Time) (*store.Group, error) {
	if !g.Enabled || g.Layer != "L4" || g.StandbyNodeID == 0 {
		return g, nil
	}
	rev := standbyRevision(g)
	var state dnssrv.StandbyState
	if err := p.DB.GetJSON(standbyKey(g.ID), &state); err != nil {
		return nil, err
	}
	initial := state.Generation != rev
	if initial {
		state = dnssrv.StandbyState{Current: g.NodeID, Generation: rev, Since: now}
	}
	other := standbyGroup(g)
	if h, _, _ := p.downloadHooks(); h != nil {
		evidence := confirmedHealth(now, g, rev, p.healthRows(context.Background(), g.Domains, now))
		var a, b uint64
		if p.stagedL4(nodes[g.NodeID], g) {
			a = rev
		}
		if p.stagedL4(nodes[other.NodeID], other) {
			b = rev
		}
		next := dnssrv.NewStandbyDecision(state).Select(now, rev, g.NodeID, other.NodeID, a, b, evidence, 30*time.Second, 30*time.Minute, 2*time.Minute)
		if next != state || (evidence.Confirmed && a == rev && b == rev && state.Current == g.NodeID && initial) {
			if err := p.DB.PutJSON(standbyKey(g.ID), next); err != nil {
				return nil, err
			}
			state = next
		}
	}
	if state.Current == other.NodeID {
		return other, nil
	}
	return g, nil
}

func (p *Panel) checkStandbyDrain(g *store.Group) error {
	if g.ID == 0 {
		return nil
	}
	before, err := p.DB.Group(g.ID)
	if err != nil {
		return err
	}
	if before.StandbyNodeID == 0 || standbyRevision(before) == standbyRevision(g) {
		return nil
	}
	var state dnssrv.StandbyState
	if err := p.DB.GetJSON(standbyKey(g.ID), &state); err != nil {
		return err
	}
	if state.Generation == standbyRevision(before) && (state.Current == before.StandbyNodeID || time.Since(state.Since) < standbyDrain) {
		return fmt.Errorf("wait for stable primary and standby mapping drain before changing bindings")
	}
	return nil
}

func (p *Panel) groupOutput(g *store.Group, queries int64) groupOut {
	out := groupOut{Group: g, Queries: queries}
	if g.StandbyNodeID == 0 {
		return out
	}
	out.StandbyStatus = "unavailable"
	h, _, _ := p.downloadHooks()
	var state dnssrv.StandbyState
	if p.DB.GetJSON(standbyKey(g.ID), &state) == nil && state.Generation == standbyRevision(g) {
		if state.Current == g.StandbyNodeID {
			out.StandbyStatus = "standby"
		} else if state.Current == g.NodeID && h != nil {
			out.StandbyStatus = "primary"
		}
	}
	return out
}

// A3 calls this after publishing a new batch, outside its own locks.
// Coalesce bursts while an earlier batch is being reconciled.
func (p *Panel) NotifyStandbyHealth() {
	select {
	case p.standbyEvents <- struct{}{}:
	default:
	}
}

func (p *Panel) runStandby(ctx context.Context) {
	var timer *time.Timer
	var wake <-chan time.Time
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()
	for {
		select {
		case <-ctx.Done():
			return
		case <-p.standbyEvents:
		case <-wake:
		}
		if timer != nil {
			timer.Stop()
			wake = nil
		}
		groups, err := p.DB.Groups()
		if err != nil {
			continue
		}
		var deadline time.Time
		active := false
		for _, g := range groups {
			if g.Enabled && g.Layer == "L4" && g.StandbyNodeID > 0 {
				active = true
				break
			}
		}
		if !active {
			continue
		}
		p.Rebuild()
		for _, g := range groups {
			if !g.Enabled || g.StandbyNodeID == 0 {
				continue
			}
			var state dnssrv.StandbyState
			if p.DB.GetJSON(standbyKey(g.ID), &state) != nil || state.Generation != standbyRevision(g) || state.Current != g.StandbyNodeID || state.HealthySince.IsZero() {
				continue
			}
			due := state.Since.Add(standbyDrain)
			if stable := state.HealthySince.Add(2 * time.Minute); stable.After(due) {
				due = stable
			}
			if due.After(time.Now()) && due.Before(state.HealthyUntil) && (deadline.IsZero() || due.Before(deadline)) {
				deadline = due
			}
		}
		if !deadline.IsZero() {
			timer = time.NewTimer(time.Until(deadline))
			wake = timer.C
		}
	}
}
