package panel

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/probe"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

func validCanary(g *store.Group, t probe.PathTarget) bool {
	if g == nil || !g.Enabled || g.Layer != "L4" || g.StandbyNodeID <= 0 || t.GroupID != g.ID || !slices.Contains(g.Domains, t.Hostname) || strings.TrimSpace(t.ExpectedBody) == "" {
		return false
	}
	port := t.Port
	if port == 0 {
		port = 443
	}
	for _, bindings := range [][]store.Port{g.Ports, g.StandbyPorts} {
		if !slices.ContainsFunc(bindings, func(b store.Port) bool { return b.Overlaps(store.Port{Proto: "tcp", From: port}) }) {
			return false
		}
	}
	return true
}
func withStandbyTargets(cfg probe.PathConfig, groups []*store.Group) probe.PathConfig {
	for i, t := range cfg.Targets {
		t.PrimaryPool, t.StandbyPool = "", ""
		if t.Kind == probe.PathTargetKindL4 {
			for _, g := range groups {
				if validCanary(g, t) {
					t.PrimaryPool, t.StandbyPool = g.PoolIP, g.StandbyPoolIP
					break
				}
			}
		}
		cfg.Targets[i] = t
	}
	return cfg
}
func (p *Panel) mapCanary(ctx context.Context, v probe.PathVantage, t probe.PathTarget) error {
	n, err := p.DB.Node(v.NodeID)
	if err != nil || n == nil || !n.Enabled || !n.Joined || n.Local || n.Addr != v.SourceIP {
		return errors.New("canary source no longer enrolled")
	}
	g, err := p.DB.Group(t.GroupID)
	ip, parseErr := netip.ParseAddr(v.SourceIP)
	if err != nil || !validCanary(g, t) || g.PoolIP != t.PrimaryPool || g.StandbyPoolIP != t.StandbyPool || parseErr != nil || !ip.Is4() || !probe.PublicIP(ip) {
		return errors.New("L4 canary unavailable")
	}
	for _, edge := range []*store.Group{g, standbyGroup(g)} {
		pool, err := netip.ParseAddr(edge.PoolIP)
		if err != nil || !probe.PublicIP(pool) {
			return errors.New("invalid canary pool")
		}
		if err := (mapper{p}).MapL4(ctx, edge.NodeID, g.ID, pool, ip, t.Hostname); err != nil {
			return errors.New("canary mapping not acknowledged")
		}
	}
	return nil
}
func appendStandbyObservation(rec *PathProbeRecord, res probe.PathProbeResult, job pathProbeJob, snap PathPolicySnapshot, now time.Time, ttl time.Duration) {
	g := snap.StandbyGroups[job.target.GroupID]
	if !validCanary(g, job.target) || !rec.Correlated || !rec.AnswerValid || rec.ObservedPolicyRevision != snap.PolicyRevision || res.TestID != job.req.TestID || res.Hostname != job.target.Hostname || res.GroupID != g.ID || res.ResolverID != job.resolver.ID || res.Protocol != "tcp" || job.target.PrimaryPool != g.PoolIP || job.target.StandbyPool != g.StandbyPoolIP {
		return
	}
	outcome := res.PrimaryOutcome
	if outcome != "pass" && (outcome != "fail" || res.StandbyOutcome != "pass") {
		outcome = "unknown"
	}
	rec.Observations = append(rec.Observations, probe.NewHealthObservation(now, now.Add(ttl), probe.HealthObservation{VantageID: strings.ToLower(strings.TrimSpace(job.vantage.Network)), ResolverID: job.resolver.ID, GroupID: g.ID, EdgeID: g.NodeID, Hostname: job.target.Hostname, Protocol: "tcp", Stage: "l4", Outcome: outcome, Synthetic: true, PolicyRevision: strconv.FormatUint(standbyRevision(g), 10)}))
}
