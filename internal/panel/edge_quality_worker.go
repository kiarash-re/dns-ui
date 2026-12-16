package panel

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

func (p *Panel) edgeQualitySettings() (*edgeQualityStatus, error) {
	out := &edgeQualityStatus{Config: defaultEdgeQuality(), Resolvers: []resolverQuality{}, Revision: "0"}
	if p.DB == nil {
		return out, nil
	}
	var err error
	out.Revision, err = p.DB.GetVersionedJSON(store.EdgeQualitySetting, &out.Config)
	if err == nil && !out.Config.valid() {
		err = errors.New("invalid edge quality settings")
	}
	return out, err
}

func (p *Panel) edgeQualityView() (*edgeQualityStatus, error) {
	out, err := p.edgeQualitySettings()
	if err != nil {
		return nil, err
	}
	if last := p.edgeQuality.Load(); last != nil && last.Revision == out.Revision && last.policy == p.pathRevision() &&
		time.Since(time.Unix(last.Observed, 0)) < 2*time.Minute && out.Config.Mode != "off" {
		return last, nil
	}
	return out, nil
}

func (p *Panel) packetwayEdgeQuality(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
	case http.MethodPut:
		var in struct {
			Config   edgeQualityConfig `json:"config"`
			Revision string            `json:"revision"`
		}
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192))
		dec.DisallowUnknownFields()
		if dec.Decode(&in) != nil || dec.Decode(new(any)) != io.EOF || !in.Config.valid() || in.Revision == "" {
			writeErr(w, 400, "invalid edge quality settings or missing revision")
			return
		}
		if p.DB == nil {
			writeErr(w, 503, "edge quality settings unavailable")
			return
		}
		if _, err := p.DB.PutVersionedJSON(store.EdgeQualitySetting, in.Config, in.Revision); err != nil {
			if errors.Is(err, store.ErrSettingConflict) {
				writeErr(w, 409, "reload edge quality settings")
			} else {
				writeErr(w, 503, "edge quality settings unavailable")
			}
			return
		}
		p.edgeQuality.Store(nil)
		details, _ := json.Marshal(in.Config)
		p.DB.Audit(store.AuditEntry{Kind: "change", Event: "edge_quality_settings", Details: string(details)})
	default:
		writeErr(w, 405, "method not allowed")
		return
	}
	view, err := p.edgeQualityView()
	if err != nil {
		writeErr(w, 503, "edge quality settings unavailable")
		return
	}
	writeJSON(w, view)
}

// One worker owns all window transitions. GET and MCP only read immutable
// snapshots and never initiate network probes or advance a counter.
func (p *Panel) runEdgeQuality(ctx context.Context) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case tick := <-ticker.C:
			if time.Since(tick) > time.Minute {
				continue
			}
			if err := p.refreshEdgeQuality(ctx, tick, p.edgeQualityObservations); err != nil && p.Log != nil {
				p.Log.Warn("edge quality cycle", "err", err)
			}
		}
	}
}

func (p *Panel) refreshEdgeQuality(ctx context.Context, tick time.Time, probe func(context.Context) []packetwayHealthObservation) error {
	next, err := p.edgeQualitySettings()
	if err != nil {
		return err
	}
	if next.Config.Mode == "off" {
		p.edgeQuality.Store(nil)
		return nil
	}
	next.window = tick.Unix() / 60
	next.policy = p.pathRevision()
	if next.policy <= 0 || p.nodes == nil {
		return nil
	}
	prev := p.edgeQuality.Load()
	if prev != nil && prev.window >= next.window {
		return nil
	}
	if prev != nil && (prev.switched || prev.Revision != next.Revision || prev.policy != next.policy || prev.window != next.window-1) {
		prev = nil
	}
	start := time.Now()
	probeCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
	rows := probe(probeCtx)
	cancel()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	s, err := p.snapshot()
	if err != nil {
		return err
	}
	if !s.monitoring.Enabled || next.policy != p.pathRevision() {
		p.edgeQuality.Store(nil)
		return nil
	}
	states := map[int64]store.EdgeQualityState{}
	stateRev, err := p.DB.GetVersionedJSON(store.EdgeQualityStateKey, &states)
	if err != nil {
		return err
	}
	now := time.Now()
	next.Observed = now.Unix()
	samples := qualitySamples(rows, start, now, next.policy)
	changes, dirty := p.evaluateEdgeQuality(s, next, prev, states, samples, now)
	var delivery map[int64]string
	if next.Config.Mode == "auto" && dirty {
		commitCtx, stop := context.WithTimeout(ctx, 5*time.Second)
		defer stop()
		if next.policy != p.pathRevision() {
			return store.ErrSettingConflict
		}
		err = p.DB.CommitEdgeQuality(commitCtx, next.Revision, stateRev, s.monitoring.Revision, s.groups, states, changes)
		if err != nil {
			for i, r := range next.Resolvers {
				if r.Proposed != 0 {
					next.Resolvers[i].Reason = "conflict"
				}
			}
			p.edgeQuality.Store(next)
			return err
		}
		if len(changes) > 0 {
			var report PolicyReconcileReport
			report, err = p.rebuildWithReport()
			if err == nil {
				err = report.LocalError
			}
			delivery = qualityDelivery(report, changes, err)
			for i := range next.Resolvers {
				r := &next.Resolvers[i]
				if r.Proposed == 0 {
					continue
				}
				r.Reason = "switched"
				if r.Proposed == r.Original {
					r.Reason = "returned"
				}
				if reason := delivery[r.ID]; reason != "" {
					r.Reason = reason
				}
				r.Preferred, r.Proposed = r.Proposed, 0
				r.setOwnership(states[r.ID], next.Config)
			}
			// A persisted preference changes the path revision. Never carry the
			// pre-switch evidence into another decision on the new policy.
			next.policy = p.pathRevision()
			next.switched = true
		}
	}
	p.edgeQuality.Store(next)
	if len(changes) > 0 {
		p.notifyEdgeQuality(ctx, changes, delivery)
	}
	return err
}

func (r *resolverQuality) setOwnership(owner store.EdgeQualityState, cfg edgeQualityConfig) {
	r.Original, r.LastSwitch = owner.Original, owner.Switched
	if owner.Switched > 0 {
		r.CooldownUntil = owner.Switched + int64(cfg.Cooldown)
	}
}

func (p *Panel) evaluateEdgeQuality(s *snapshot, next, prev *edgeQualityStatus, states map[int64]store.EdgeQualityState, samples map[monitorKeyPair][]packetwayHealthObservation, now time.Time) ([]store.EdgeQualityChange, bool) {
	nodes := map[int64]*store.Node{}
	var all []int64
	for _, n := range s.nodes {
		nodes[n.ID] = n
		if n.Enabled && n.L7 {
			all = append(all, n.ID)
		}
	}
	last := map[int64]resolverQuality{}
	if prev != nil {
		for _, r := range prev.Resolvers {
			last[r.ID] = r
		}
	}
	var changes []store.EdgeQualityChange
	dirty := false
	for id, state := range states {
		// A deliberate preference edit revokes our ownership, including the
		// right to move the resolver back to its former primary.
		if n := nodes[id]; n == nil || n.PreferredEdgeID != state.Current || !n.DNS {
			delete(states, id)
			dirty = true
		}
	}
	for _, dns := range s.nodes {
		if !dns.DNS || dns.Local || !dns.Enabled {
			continue
		}
		r := resolverQuality{ID: dns.ID, Name: dns.Name, Preferred: dns.PreferredEdgeID, Edges: []edgeQualityMetric{}}
		r.setOwnership(states[dns.ID], next.Config)
		targets := p.qualityTargets(s, dns, r.Original, nodes, all, now)
		previous := last[dns.ID]
		if previous.Preferred != r.Preferred {
			previous = resolverQuality{}
		}
		for _, id := range all {
			n := nodes[id]
			m := measureQuality(next.Config, previous.metric(id), samples[monitorKeyPair{dns.ID, id}], now.Unix())
			if !p.nodes.isUp(n) {
				m = edgeQualityMetric{State: "offline"}
			}
			m.ID, m.Name, m.Eligible = id, n.Name, targets[id]
			r.Edges = append(r.Edges, m)
		}
		r.decide(next.Config, now.Unix(), p.nodes.isUp(dns))
		// A persisted preference is only desired state until the resolver
		// confirms delivery. Do not start another move while it is outstanding.
		if r.LastSwitch > 0 {
			live := p.nodes.live(dns)
			switch {
			case !live.Reachable || !live.AuthOK || live.SyncError != "" || live.ConfigDegraded || live.HealthState == "config_error":
				r.Reason, r.Proposed = "reconcile_failed", 0
			case !live.Synced:
				r.Reason, r.Proposed = "delivery_pending", 0
			}
		}
		if r.Proposed != 0 && next.Config.Mode == "auto" {
			primary := r.Original
			if primary == 0 {
				primary = r.Preferred
			} else if primary == r.Proposed {
				primary = 0
			}
			states[dns.ID] = store.EdgeQualityState{Current: r.Proposed, Original: primary, Switched: now.Unix()}
			changes = append(changes, store.EdgeQualityChange{Resolver: dns, From: nodes[r.Preferred], To: nodes[r.Proposed], Details: r.notice()})
			dirty = true
		}
		next.Resolvers = append(next.Resolvers, r)
	}
	return changes, dirty
}

// Do not use the aggregate Applied bit. Other nodes may be lagging, and a
// successful local rebuild says nothing about an individual resolver.
func qualityDelivery(report PolicyReconcileReport, changes []store.EdgeQualityChange, rebuildErr error) map[int64]string {
	status := make(map[int64]string, len(report.Nodes))
	for _, n := range report.Nodes {
		status[n.NodeID] = n.Status
	}
	result := make(map[int64]string, len(changes))
	for _, c := range changes {
		id := c.Resolver.ID
		switch {
		case rebuildErr != nil || status[id] == "offline" || status[id] == "failed":
			result[id] = "reconcile_failed"
		case status[id] != "applied":
			result[id] = "delivery_pending"
		}
	}
	return result
}

func (p *Panel) notifyEdgeQuality(ctx context.Context, changes []store.EdgeQualityChange, delivery map[int64]string) {
	t := config.LoadTelegram(p.DB)
	if !t.Enabled || t.Token == "" || t.ChatID == "" {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	for _, c := range changes {
		msg := c.Details
		switch delivery[c.Resolver.ID] {
		case "reconcile_failed":
			msg += "\nPreference saved, policy reconciliation failed."
		case "delivery_pending":
			msg += "\nPreference saved, awaiting resolver acknowledgement."
		}
		if err := p.tgSend(ctx, t, msg); err != nil && p.Log != nil {
			p.Log.Warn("edge quality Telegram notification failed", "resolver", c.Resolver.ID)
		}
	}
}
