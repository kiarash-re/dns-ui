package panel

import (
	"context"
	"strconv"
	"strings"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/probe"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

// bindPacketWay installs the internal producers before any workers start.
func (p *Panel) bindPacketWay() {
	p.packetwayObservations = func() []packetwayHealthObservation {
		now := time.Now().UTC()
		rows := p.PathHealthObservations(now)
		st := p.pathState()
		st.mu.RLock()
		if st.hasConfig && st.cfg.Enabled && st.report.PolicyRevision == st.lastSnapshot.PolicyRevision && st.lastSnapshot.PolicyRevision == strconv.FormatInt(p.pathRevision(), 10) {
			rows = append(rows, st.routingHistory...)
		}
		st.mu.RUnlock()
		out := make([]packetwayHealthObservation, 0, len(rows))
		for _, r := range rows {
			if r.Validate() != nil || r.IsExpired(now) || r.PolicyRevision == "" {
				continue
			}
			at, err := r.ObservedTime()
			if err != nil || at.After(now) {
				continue
			}
			exp, err := time.Parse(time.RFC3339, r.ExpiresAt)
			if err != nil {
				continue
			}
			stage := r.Stage
			if stage == probe.PathStageApp {
				stage = "application"
			}
			out = append(out, packetwayHealthObservation{r.SchemaVersion, at, exp, r.VantageID, r.ResolverID, r.GroupID, r.EdgeID, r.Hostname, r.Protocol, stage, r.Outcome, r.LatencyMS, r.Synthetic, r.PolicyRevision})
		}
		return out
	}
	RegisterHealthObservationProvider(p, packetwayHealthBridge{p})
	RegisterCostEstimateProvider(p, packetwayCostBridge{p})
}

type packetwayHealthBridge struct{ p *Panel }

func (b packetwayHealthBridge) HealthObservations(ctx context.Context, hosts []string, now time.Time) ([]HealthObservationV1, bool, error) {
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	wanted := map[string]bool{}
	for _, host := range hosts {
		if h, ok := probe.Domain(host); ok {
			wanted[h] = true
		}
	}
	rows := b.p.PathHealthObservations(now)
	out := make([]HealthObservationV1, 0, len(rows))
	for _, r := range rows {
		if r.Validate() != nil || r.IsExpired(now) || strings.TrimSpace(r.PolicyRevision) == "" {
			continue
		}
		at, err := r.ObservedTime()
		if err != nil || at.After(now) {
			continue
		}
		host, ok := probe.Domain(r.Hostname)
		if !ok || (len(hosts) > 0 && !wanted[host]) {
			continue
		}
		out = append(out, HealthObservationV1{r.SchemaVersion, r.ObservedAt, r.ExpiresAt, r.VantageID, r.ResolverID, r.GroupID, r.EdgeID, host, r.Protocol, r.Stage, r.Outcome, r.LatencyMS, r.Synthetic, r.PolicyRevision})
	}
	return out, len(out) > 0, nil
}

type packetwayCostBridge struct{ p *Panel }

func (b packetwayCostBridge) CostEstimates(ctx context.Context, hosts []string, from, to time.Time) ([]CostEstimateV1, bool, error) {
	if b.p.DB == nil {
		return nil, false, nil
	}
	var cfg packetwayCostSettings
	if err := b.p.DB.GetJSON(packetwayCostsSetting, &cfg); err != nil {
		return nil, false, err
	}
	if !cfg.Enabled {
		return nil, false, nil
	}
	now := time.Now().UTC()
	active := map[billablePath]store.PacketwayTariff{}
	for _, t := range cfg.Tariffs {
		if !t.Valid() {
			return nil, false, nil
		}
		loc, _ := time.LoadLocation(t.Zone)
		key := billablePath{t.Edge, t.Path}
		if t.Effective <= now.In(loc).Format(time.DateOnly) && t.Effective > active[key].Effective {
			active[key] = t
		}
	}
	wanted := map[string]bool{}
	for _, host := range hosts {
		if h, ok := probe.Domain(host); ok {
			wanted[h] = true
		}
	}
	var out []CostEstimateV1
	for _, t := range active {
		_, rows, err := b.p.DB.PacketwayMeter(ctx, t, now, true)
		if err != nil {
			return nil, false, err
		}
		for _, r := range rows {
			host, ok := probe.Domain(r.Hostname)
			if !ok || (len(hosts) > 0 && !wanted[host]) || (!from.IsZero() && r.PeriodStart.Before(from)) || (!to.IsZero() && r.PeriodEnd.After(to)) {
				continue
			}
			out = append(out, CostEstimateV1{r.SchemaVersion, r.GroupID, r.EdgeID, host, r.PeriodStart.UTC().Format(time.RFC3339), r.PeriodEnd.UTC().Format(time.RFC3339), r.BillableBytes, r.Currency, r.EstimatedSavings})
		}
	}
	return out, len(out) > 0, nil
}
