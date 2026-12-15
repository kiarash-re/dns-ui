package panel

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"slices"
	"time"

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
	data, _ := json.Marshal([]any{g.ID, g.XrayOutbound, s.xray, s.routing})
	return fmt.Sprintf("%x", sha256.Sum256(data))
}
func (p *Panel) servicePolicy(s *snapshot, g *store.Group, resolver int64, nodes map[int64]*store.Node) *packetway.Policy {
	cfg := s.routing
	if !cfg.Enabled || cfg.Mode != "active" || g.Layer == "L4" {
		return nil
	}
	rev := routingRevision(s, g)
	pol := &packetway.Policy{Hosts: cfg.Hosts[g.ID], Revision: rev, Drained: map[int64]bool{}, Services: map[string]packetway.Decision{}, OutboundRevision: rev}
	for id, n := range nodes {
		if n.Drain {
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
	if snap == nil || snap.revisions[g.ID] != rev {
		return pol
	}
	for k, d := range snap.decisions {
		if k.group == g.ID && k.resolver == resolver {
			pol.Services[k.service] = d
		}
	}
	if cfg.Affinity {
		pol.Exits = snap.exits[g.ID]
		pol.LeaseCountries = snap.countries[g.ID]
		pol.LeaseEpoch = snap.at.Unix() / 3600
	}
	return pol
}

// Only complete, adjacent one-minute windows count. A sparse window breaks
// the streak. Confirmed failures can be removed without waiting for cooldown.
func routeWindows(k routingKey, samples []packetwaySample, eligible map[int64]bool, current int64, now time.Time, last time.Time) (routingChoice, packetway.Decision) {
	choice := routingChoice{Resolver: k.resolver, Group: k.group, Service: k.service, Current: current, Reason: "insufficient_evidence"}
	d := packetway.Decision{Unhealthy: map[int64]bool{}, Expires: now.Add(2 * time.Minute)}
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
	for i, w := range windows {
		ranked := packetwayRank(w, eligible, now, 3)
		if len(ranked) < 2 {
			streak = false
			continue
		}
		best := ranked[0]
		if i == 0 {
			choice.Proposed, choice.At, choice.Samples = best.EdgeID, best.EvidenceAt, best.Samples
			if best.Passes == 0 {
				choice.Degraded = true
				choice.Reason = "all_unhealthy"
				return choice, d
			}
			for _, e := range ranked {
				if e.Passes == 0 {
					d.Unhealthy[e.EdgeID] = true
				}
			}
			if d.Unhealthy[current] {
				d.Edge = best.EdgeID
				choice.Reason = "confirmed_failure"
				return choice, d
			}
			choice.Reason = "waiting_for_evidence"
		}
		if best.EdgeID != choice.Proposed || best.Passes == 0 || len(ranked) != len(eligible) {
			streak = false
		}
		runner := ranked[1]
		if best.Passes*runner.Samples == runner.Passes*best.Samples && best.TimeoutRate == runner.TimeoutRate && best.P95MS >= runner.P95MS {
			streak = false
		}
	}
	if streak && choice.Proposed != 0 {
		if now.Sub(last) < 10*time.Minute && current != choice.Proposed {
			choice.Reason = "cooldown"
			d.Edge = current
		} else {
			d.Edge = choice.Proposed
			choice.Reason = "sustained_advantage"
		}
	}
	return choice, d
}

func (p *Panel) refreshPacketway(ctx context.Context) {
	var cfg routingConfig
	if p.DB.GetJSON(routingSetting, &cfg) != nil || !cfg.Enabled {
		return
	}
	s, err := p.snapshot()
	if err != nil || !s.routing.Enabled {
		return
	}
	now := time.Now().UTC()
	prev := p.pwSnapshot.Load()
	next := &routingSnapshot{at: now, countries: map[int64][]string{}, decisions: map[routingKey]packetway.Decision{}, switched: map[routingKey]time.Time{}, exits: map[int64]map[int64]packetway.Exit{}, revisions: map[int64]string{}}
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
	for _, o := range p.packetwayHealth() {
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
		current := pref
		var last time.Time
		if prev != nil && prev.revisions[k.group] == next.revisions[k.group] {
			last = prev.switched[k]
			if current == 0 && eligible[prev.decisions[k].Edge] {
				current = prev.decisions[k].Edge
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
		if pref != 0 && eligible[pref] && !d.Unhealthy[pref] && p.nodes.isUp(nodes[pref]) {
			choice.Reason = "operator_preference"
			d.Edge = pref
		}
		if d.Edge == 0 && !choice.Degraded && prev != nil && prev.revisions[k.group] == next.revisions[k.group] {
			old := prev.decisions[k]
			if old.Edge != 0 && eligible[old.Edge] && old.Expires.After(now) && !d.Unhealthy[old.Edge] {
				d.Edge = old.Edge
				if old.Expires.Before(d.Expires) {
					d.Expires = old.Expires
				}
			}
		}
		if d.Edge != 0 && d.Edge != current {
			last = now
		}
		next.switched[k] = last
		if d.Edge != 0 || len(d.Unhealthy) > 0 {
			next.decisions[k] = d
		}
		next.choices = append(next.choices, choice)
	}
	if s.routing.Affinity && len(samples) > 0 {
		c, cancel := context.WithTimeout(ctx, 25*time.Second)
		defer cancel()
		for id, g := range groups {
			next.exits[id] = map[int64]packetway.Exit{}
			// Keep the assignment set fixed until the lease epoch ends. A missing
			// observation may remove eligibility but must not silently change country.
			if prev != nil && prev.at.Unix()/3600 == now.Unix()/3600 && prev.revisions[id] == next.revisions[id] {
				next.countries[id] = prev.countries[id]
			}
			frozen := len(next.countries[id]) > 0
			for _, edge := range eligiblePolicyTargets(g, all, nodes) {
				if nodes[edge].Drain || c.Err() != nil {
					continue
				}
				req := node.CountryRequest{GroupID: id, Endpoint: s.routing.Endpoint, Tag: g.XrayOutbound}
				var out node.CountryResult
				var e error
				if nodes[edge].Local {
					out, e = node.CheckCountry(c, p.Engine.Config(), p.Xray, req)
				} else if client, err := p.nodes.clientFor(edge); err == nil {
					out, e = client.PacketwayCountry(c, req)
				}
				if e == nil && len(out.Country) == 2 {
					if !frozen && !slices.Contains(next.countries[id], out.Country) {
						next.countries[id] = append(next.countries[id], out.Country)
					}
					next.exits[id][edge] = packetway.Exit{Country: out.Country, Revision: next.revisions[id], Expires: now.Add(3 * time.Minute)}
				}
			}
		}
	}
	p.pwSnapshot.Store(next)
	if s.routing.Mode == "active" && (len(next.decisions) > 0 || len(next.exits) > 0 || (prev != nil && (len(prev.decisions) > 0 || len(prev.exits) > 0))) {
		p.Rebuild()
	}
}
