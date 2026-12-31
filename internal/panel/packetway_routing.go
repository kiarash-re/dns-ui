package panel

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"maps"
	"math"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/engine"
	"github.com/Sir-MmD/dns-ui/internal/node"
	"github.com/Sir-MmD/dns-ui/internal/packetway"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

type routingChoice struct {
	Resolver int64     `json:"resolver_id"`
	Group    int64     `json:"group_id"`
	Service  string    `json:"service_id"`
	Current  int64     `json:"current_edge_id"`
	Proposed int64     `json:"proposed_edge_id"`
	Samples  int       `json:"sample_size"`
	At       time.Time `json:"evidence_at"`
	Reason   string    `json:"reason"`
	Degraded bool      `json:"degraded"`
}
type routingKey struct {
	resolver, group int64
	service         string
}
type routingSnapshot struct {
	at        time.Time
	choices   []routingChoice
	decisions map[routingKey]packetway.Decision
	switched  map[routingKey]time.Time
	exits     map[int64]map[int64]packetway.Exit
	revisions map[int64]string
	countries map[int64][]string
}

func routingRevision(s *snapshot, g *store.Group) string {
	var wt any
	if g.WTTunnelID > 0 && s.tunnels != nil {
		wt = s.tunnels[g.WTTunnelID]
	}
	groupRouting := struct {
		Enabled  bool
		Mode     string
		Hosts    map[string]string
		Affinity bool
		Strict   bool
		Endpoint string
	}{
		Enabled:  s.routing.Enabled,
		Mode:     s.routing.Mode,
		Hosts:    s.routing.Hosts[g.ID],
		Affinity: s.routing.Affinity,
		Strict:   s.routing.Strict,
		Endpoint: s.routing.Endpoint,
	}
	edgeXray := make(map[int64]bool)
	members := g.TargetNodeIDs(nil)
	for _, n := range s.nodes {
		if n.Enabled && n.L7 && (g.AllNodes || slices.Contains(members, n.ID)) {
			edgeXray[n.ID] = n.Xray
		}
	}
	data, _ := json.Marshal([]any{g.ID, g.XrayOutbound, edgeXray, g.WTTunnelID, g.WTFailOpen, wt, s.xray, groupRouting})
	return fmt.Sprintf("%x", sha256.Sum256(data))
}

func cloneDecision(d packetway.Decision) packetway.Decision {
	out := d
	if len(d.Ranked) > 0 {
		out.Ranked = slices.Clone(d.Ranked)
	}
	if len(d.Unhealthy) > 0 {
		out.Unhealthy = maps.Clone(d.Unhealthy)
	}
	return out
}

func (p *Panel) servicePolicy(s *snapshot, g *store.Group, resolver int64, nodes map[int64]*store.Node) *packetway.Policy {
	cfg := s.routing
	if !cfg.Enabled || cfg.Mode != "active" || g.Layer == "L4" {
		return nil
	}
	rev := routingRevision(s, g)
	pol := &packetway.Policy{
		Hosts:            maps.Clone(cfg.Hosts[g.ID]),
		Revision:         rev,
		Drained:          map[int64]bool{},
		Services:         map[string]packetway.Decision{},
		OutboundRevision: rev,
	}
	for id, n := range nodes {
		if n != nil && n.Drain {
			pol.Drained[id] = true
		}
	}
	if cfg.Affinity {
		pol.Strict = cfg.Strict
		if key := p.relaySecret(); len(key) > 0 {
			mac := hmac.New(sha256.New, key)
			mac.Write([]byte("packetway-affinity-v1"))
			pol.Seed = mac.Sum(nil)
			if p.DNS != nil {
				pol.Leases = p.DNS.Affinity.Snapshot(g.ID, false, time.Now())
			}
		}
	}
	snap := p.pwSnapshot.Load()
	if pol.Strict && g.Enabled && (snap == nil || snap.revisions[g.ID] != rev) {
		// The first rebuild can precede both monitoring and the first DNS
		// observation. Verify the whole revision once for all resolvers.
		snap = p.refreshPacketwaySnapshot(context.Background(), s, time.Now().UTC())
	}
	if snap == nil || snap.revisions[g.ID] != rev {
		return pol
	}
	for k, d := range snap.decisions {
		if k.group == g.ID && k.resolver == resolver {
			pol.Services[k.service] = cloneDecision(d)
		}
	}
	if cfg.Affinity {
		if exits := snap.exits[g.ID]; len(exits) > 0 {
			pol.Exits = maps.Clone(exits)
		}
		if countries := snap.countries[g.ID]; len(countries) > 0 {
			pol.LeaseCountries = slices.Clone(countries)
		}
		pol.LeaseEpoch = snap.at.Unix() / 3600
	}
	return pol
}

// Only complete, adjacent one-minute windows count. A sparse window breaks
// the streak. Confirmed failures can be removed without waiting for cooldown.
func routeWindows(k routingKey, samples []packetwaySample, eligible map[int64]bool, current int64, now time.Time, last time.Time) (routingChoice, packetway.Decision) {
	choice := routingChoice{Resolver: k.resolver, Group: k.group, Service: k.service, Current: current, Reason: "insufficient_evidence"}
	d := packetway.Decision{Unhealthy: map[int64]bool{}, Expires: now.Add(2 * time.Minute)}
	if len(eligible) == 0 {
		choice.Degraded = true
		choice.Reason = "all_drained"
		return choice, d
	}
	var windows [3][]packetwaySample
	for _, s := range samples {
		if !eligible[s.EdgeID] || !s.ExpiresAt.After(now) || s.At.After(now) {
			continue
		}
		i := int(now.Truncate(time.Minute).Sub(s.At.Truncate(time.Minute))/time.Minute) - 1
		if i < 0 || i > 2 {
			continue
		}
		windows[i] = append(windows[i], s)
		if s.ExpiresAt.Before(d.Expires) {
			d.Expires = s.ExpiresAt
		}
	}
	streak := true
	var healthyRanked []int64
	for i, w := range windows {
		ranked := packetwayRank(w, eligible, now, 3)
		if len(ranked) == 1 && len(eligible) == 1 {
			if i == 0 {
				best := ranked[0]
				choice.Proposed, choice.At, choice.Samples = best.EdgeID, best.EvidenceAt, best.Samples
				if best.Passes == 0 {
					d.Unhealthy[best.EdgeID] = true
					choice.Degraded = true
					choice.Reason = "all_unhealthy"
					return choice, d
				}
				d.Edge = best.EdgeID
				d.Ranked = []int64{best.EdgeID}
				choice.Reason = "single_eligible_edge"
				return choice, d
			}
			streak = false
			continue
		}
		if len(ranked) < 2 {
			streak = false
			continue
		}
		best := ranked[0]
		if i == 0 {
			choice.Proposed, choice.At, choice.Samples = best.EdgeID, best.EvidenceAt, best.Samples
			if best.Passes == 0 {
				if len(ranked) == len(eligible) {
					for _, e := range ranked {
						d.Unhealthy[e.EdgeID] = true
					}
					choice.Degraded = true
					choice.Reason = "all_unhealthy"
				} else {
					choice.Reason = "insufficient_evidence"
				}
				return choice, d
			}
			healthyRanked = healthyRanked[:0]
			for _, e := range ranked {
				if e.Passes == 0 {
					d.Unhealthy[e.EdgeID] = true
				} else {
					healthyRanked = append(healthyRanked, e.EdgeID)
				}
			}
			if d.Unhealthy[current] {
				d.Edge = best.EdgeID
				d.Ranked = slices.Clone(healthyRanked)
				choice.Reason = "confirmed_failure"
				return choice, d
			}
			choice.Reason = "waiting_for_evidence"
		}
		if best.EdgeID != choice.Proposed || best.Passes == 0 || len(ranked) != len(eligible) {
			streak = false
		}
		runner := ranked[1]
		if int64(best.Passes)*int64(runner.Samples) == int64(runner.Passes)*int64(best.Samples) && best.TimeoutRate == runner.TimeoutRate && best.P95MS >= runner.P95MS {
			streak = false
		}
	}
	if streak && choice.Proposed != 0 {
		if !last.IsZero() && now.Sub(last) < 10*time.Minute && current != choice.Proposed {
			choice.Reason = "cooldown"
			d.Edge = current
		} else {
			d.Edge = choice.Proposed
			choice.Reason = "sustained_advantage"
		}
		d.Ranked = slices.Clone(healthyRanked)
	} else if choice.Reason == "waiting_for_evidence" {
		// The caller uses these qualifying edges to validate a prior decision.
		// A single window must never publish a new ranking.
		d.Ranked = healthyRanked
	}
	return choice, d
}

func (p *Panel) refreshPacketway(ctx context.Context) {
	var cfg routingConfig
	if p.DB.GetJSON(routingSetting, &cfg) != nil || !cfg.Enabled {
		p.pwSnapshot.Store(nil)
		return
	}
	s, err := p.snapshot()
	if err != nil || !s.routing.Enabled {
		if err == nil {
			p.pwSnapshot.Store(nil)
		}
		return
	}
	prev := p.pwSnapshot.Load()
	next := p.refreshPacketwaySnapshot(ctx, s, time.Now().UTC())
	if s.routing.Mode == "active" && (len(next.decisions) > 0 || len(next.exits) > 0 || (prev != nil && (len(prev.decisions) > 0 || len(prev.exits) > 0))) {
		p.Rebuild()
	}
}

func (p *Panel) refreshPacketwaySnapshot(ctx context.Context, s *snapshot, now time.Time) *routingSnapshot {
	prev := p.pwSnapshot.Load()
	next := p.buildPacketwaySnapshot(ctx, s, now, prev)
	// A slower monitor refresh must not overwrite a newly activated policy.
	p.pwSnapshot.CompareAndSwap(prev, next)
	return next
}

func (p *Panel) buildPacketwaySnapshot(ctx context.Context, s *snapshot, now time.Time, prev *routingSnapshot) *routingSnapshot {
	next := &routingSnapshot{
		at:        now,
		countries: map[int64][]string{},
		decisions: map[routingKey]packetway.Decision{},
		switched:  map[routingKey]time.Time{},
		exits:     map[int64]map[int64]packetway.Exit{},
		revisions: map[int64]string{},
	}
	nodes := map[int64]*store.Node{}
	var all []int64
	for _, n := range s.nodes {
		nodes[n.ID] = n
		if n.Enabled && n.L7 {
			all = append(all, n.ID)
		}
	}
	groups := map[int64]*store.Group{}
	for _, g := range s.groups {
		if g.Enabled && g.Layer != "L4" {
			groups[g.ID] = g
			next.revisions[g.ID] = routingRevision(s, g)
		}
	}
	samples := map[routingKey][]packetwaySample{}
	revisions := map[routingKey]string{}
	for _, o := range p.packetwayHealthAt(now) {
		if groups[o.GroupID] == nil || nodes[o.ResolverID] == nil || (o.Stage != "application" && o.Stage != "http" && o.Stage != "https") || o.Outcome == "unknown" {
			continue
		}
		k := routingKey{o.ResolverID, o.GroupID, packetway.Service(o.Hostname, o.GroupID, s.routing.Hosts[o.GroupID])}
		if rev, ok := revisions[k]; ok && rev != o.PolicyRevision {
			revisions[k] = ""
			continue
		}
		revisions[k] = o.PolicyRevision
		samples[k] = append(samples[k], packetwaySample{EdgeID: o.EdgeID, At: o.ObservedAt, ExpiresAt: o.ExpiresAt, Outcome: o.Outcome, LatencyMS: o.LatencyMS})
	}
	p.attachPacketwayConnections(s, now, samples)
	for k, events := range samples {
		if revisions[k] == "" {
			continue
		}
		g := groups[k.group]
		ids := eligiblePolicyTargets(g, all, nodes)
		ids = p.monitorTargetsAt(s.monitoring, k.resolver, k.group, ids, nodes, now)
		eligible := map[int64]bool{}
		for _, id := range ids {
			if !nodes[id].Drain {
				eligible[id] = true
			}
		}
		pref := resolvePreferredEdge(nodes[k.resolver], k.group, ids, nodes)
		if !eligible[pref] {
			pref = 0
		}
		current := pref
		var last time.Time
		var old packetway.Decision
		if prev != nil && prev.revisions[k.group] == next.revisions[k.group] {
			last = prev.switched[k]
			old = prev.decisions[k]
			if current == 0 && eligible[old.Edge] {
				current = old.Edge
			}
		}
		if current == 0 {
			for _, id := range ids {
				if eligible[id] {
					current = id
					break
				}
			}
		}
		choice, d := routeWindows(k, events, eligible, current, now, last)
		var qualifying []int64
		if choice.Reason == "waiting_for_evidence" {
			qualifying, d.Ranked = d.Ranked, nil
		}
		if pref != 0 && eligible[pref] && !d.Unhealthy[pref] {
			prefUp := nodes[pref].Local && !nodes[pref].Drain
			if p.nodes != nil {
				prefUp = p.nodes.isUp(nodes[pref])
			}
			if prefUp {
				choice.Reason = "operator_preference"
				d.Edge = pref
			}
		}
		if d.Edge == 0 && !choice.Degraded && old.Edge != 0 && eligible[old.Edge] && !d.Unhealthy[old.Edge] {
			if slices.Contains(qualifying, old.Edge) {
				d.Edge = old.Edge
				d.Ranked = slices.DeleteFunc(slices.Clone(old.Ranked), func(id int64) bool {
					return !slices.Contains(qualifying, id)
				})
			} else if old.Expires.After(now) {
				d.Edge = old.Edge
				d.Expires = old.Expires
				d.Ranked = slices.DeleteFunc(slices.Clone(old.Ranked), func(id int64) bool {
					return !eligible[id] || d.Unhealthy[id]
				})
			}
		}
		// B2 consults the rest of the ranking when the global winner is
		// outside the leased country. Hold that order through cooldown too.
		if len(d.Ranked) > 0 && len(old.Ranked) > 0 && now.Sub(last) < 10*time.Minute {
			order := slices.DeleteFunc(slices.Clone(old.Ranked), func(id int64) bool {
				return !slices.Contains(d.Ranked, id)
			})
			for _, id := range d.Ranked {
				if !slices.Contains(order, id) {
					order = append(order, id)
				}
			}
			d.Ranked = order
		}
		if d.Edge != 0 && (d.Edge != current || len(d.Ranked) > 0 && !slices.Equal(old.Ranked, d.Ranked)) {
			last = now
		}
		next.switched[k] = last
		if d.Edge != 0 || len(d.Unhealthy) > 0 {
			next.decisions[k] = d
		}
		next.choices = append(next.choices, choice)
	}
	sort.Slice(next.choices, func(i, j int) bool {
		a, b := next.choices[i], next.choices[j]
		if a.Resolver != b.Resolver {
			return a.Resolver < b.Resolver
		}
		if a.Group != b.Group {
			return a.Group < b.Group
		}
		return a.Service < b.Service
	})
	if s.routing.Affinity {
		c, cancel := context.WithTimeout(ctx, 25*time.Second)
		defer cancel()
		for id, g := range groups {
			edges := eligiblePolicyTargets(g, all, nodes)
			if len(edges) == 0 {
				continue // No DNS rule will be installed for this group.
			}
			tunnel := s.tunnels[g.WTTunnelID]
			next.exits[id] = map[int64]packetway.Exit{}
			// Keep the assignment set fixed until the lease epoch ends. A missing
			// observation may remove eligibility but must not silently change country.
			if prev != nil && prev.at.Unix()/3600 == now.Unix()/3600 && prev.revisions[id] == next.revisions[id] {
				next.countries[id] = slices.Clone(prev.countries[id])
			}
			frozen := len(next.countries[id]) > 0
			for _, edge := range edges {
				if nodes[edge].Drain || c.Err() != nil {
					continue
				}
				// CheckCountry cannot bind to a WatTunnel interface. Only
				// non-entry L7 members actually use their direct WAN.
				if g.WTTunnelID > 0 && (tunnel.ID != g.WTTunnelID || tunnel.EntryNodeID <= 0 || edge == tunnel.EntryNodeID) {
					continue
				}
				group := wtGroupConf(g, tunnel, edge)
				req := node.CountryRequest{GroupID: id, Endpoint: s.routing.Endpoint, Tag: group.XrayOutbound}
				var out node.CountryResult
				var e error
				if nodes[edge].Local && p.Engine != nil {
					cfg := p.Engine.Config()
					if cfg.Version == 0 && len(cfg.Groups) == 0 {
						// DNS is compiled before the initial local Engine.Apply.
						cfg.Groups = []engine.GroupConf{group}
						cfg.XrayEnabled = nodes[edge].Xray && s.xray.Enabled
						cfg.XrayKillSwitch = s.xray.KillSwitch
					}
					out, e = node.CheckCountry(c, cfg, p.Xray, req)
				} else if p.nodes != nil {
					if client, err := p.nodes.clientFor(edge); err == nil {
						out, e = client.PacketwayCountry(c, req)
					}
				}
				if e == nil && packetway.ValidCountry(out.Country) && matchesCountryOutbound(s, nodes[edge], req.Tag, out.Outbound) {
					if !frozen && !slices.Contains(next.countries[id], out.Country) {
						next.countries[id] = append(next.countries[id], out.Country)
					}
					next.exits[id][edge] = packetway.Exit{Country: out.Country, Revision: next.revisions[id], Expires: now.Add(3 * time.Minute)}
				}
			}
		}
	}
	return next
}

// An edge can still be running its previous configuration during a rebuild.
func matchesCountryOutbound(s *snapshot, edge *store.Node, tag, observed string) bool {
	if !edge.Xray || !s.xray.Enabled || tag == "" {
		return observed == "direct"
	}
	return observed != "" && observed != "direct" && (tag == "auto" || tag == "__active__" || observed == tag)
}

func (p *Panel) packetwayHealthAt(now time.Time) []packetwayHealthObservation {
	if p.packetwayObservations == nil {
		return nil
	}
	var fresh []packetwayHealthObservation
	seen := make(map[packetwayHealthObservation]bool)
	for _, o := range p.packetwayObservations() {
		if o.SchemaVersion != 1 || o.ResolverID <= 0 || o.GroupID <= 0 || o.EdgeID <= 0 ||
			o.ObservedAt.IsZero() || o.ObservedAt.After(now) || !o.ExpiresAt.After(now) ||
			strings.TrimSpace(o.VantageID) == "" || strings.TrimSpace(o.PolicyRevision) == "" ||
			o.Protocol == "" || o.Stage == "" || o.Hostname == "" || strings.ContainsAny(o.Hostname, " /@?#:") ||
			o.LatencyMS < 0 || math.IsNaN(o.LatencyMS) || math.IsInf(o.LatencyMS, 0) ||
			(o.Outcome != "pass" && o.Outcome != "fail" && o.Outcome != "unknown") {
			continue
		}
		o.Hostname = strings.ToLower(strings.TrimSuffix(o.Hostname, "."))
		o.ObservedAt = o.ObservedAt.UTC()
		o.ExpiresAt = o.ExpiresAt.UTC()
		if o.Hostname != "" && !seen[o] {
			seen[o] = true
			fresh = append(fresh, o)
		}
	}
	return fresh
}
