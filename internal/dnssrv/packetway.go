package dnssrv

import (
	"net/netip"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/packetway"
)

// PickTargetForClient runs only after access and hostname matching. A nil
// result with a policy installed must never fall through to direct resolution.
func (g *GroupRule) PickTargetForClient(targets map[int64]*Target, qtype uint16, host string, client netip.Addr, now time.Time) *Target {
	return g.pickForClient(targets, qtype, host, client, now, nil)
}
func (g *GroupRule) pickForClient(targets map[int64]*Target, qtype uint16, host string, client netip.Addr, now time.Time, leases *packetway.LeaseBook) *Target {
	p := g.Packetway
	if p == nil {
		return g.PickTargetFor(targets, qtype)
	}
	if p.Strict && len(p.Seed) < 32 {
		return nil
	}
	service := packetway.Service(host, g.ID, p.Hosts)
	decision := p.Services[service]
	if !decision.Expires.After(now) {
		decision = packetway.Decision{}
	}
	all := map[int64]*Target{}
	healthy := map[int64]*Target{}
	countries := map[string]bool{}
	for _, id := range g.NodeIDs {
		t := targets[id]
		if t == nil || p.Drained[id] || !t.Addr4.IsValid() {
			continue
		}
		all[id] = t
		if t.Up && !decision.Unhealthy[id] {
			e := p.Exits[id]
			if len(p.Seed) > 0 && !p.Verified(e, now) {
				continue
			}
			healthy[id] = t
			countries[e.Country] = true
		}
	}
	// B2 gives an explicit operator preference precedence over a lease.
	// Strict mode still requires a verified exit for that preference.
	if t := healthy[g.PreferredNodeID]; t != nil {
		return t
	}
	if len(p.Seed) > 0 {
		key := p.LeaseKey(g.ID, service, client)
		leased := leases.Lookup(key, p.OutboundRevision, now)
		country := leased
		if country == "" {
			country = p.Country(g.ID, service, client, now, nil)
		}
		if !countries[country] || country == "" {
			if p.Strict {
				return nil
			}
			country = p.Country(g.ID, service, client, now, countries)
		}
		if country != "" {
			if leased != country {
				leases.Remember(packetway.Lease{Group: g.ID, Key: key, Country: country, Revision: p.OutboundRevision, Expires: now.Add(time.Hour)})
			}
			for id := range healthy {
				if p.Exits[id].Country != country {
					delete(healthy, id)
				}
			}
		}
	}
	if t := healthy[decision.Edge]; t != nil {
		return t
	}
	if len(healthy) > 0 {
		return g.PickTargetFor(healthy, qtype)
	}
	return g.PickTargetFor(all, qtype)
}
