package panel

import (
	"crypto/sha256"
	"encoding/json"

	"github.com/Sir-MmD/dns-ui/internal/store"
)

// Under buildMu. A delivery version changes when a lease or decision is
// refreshed. Health evidence belongs to the underlying policy, not that delivery.
func (p *Panel) updatePathRevision(s *snapshot, pw packetSettings, cert string, version int64) {
	h := sha256.New()
	enc := json.NewEncoder(h)
	err := enc.Encode([]any{s.groups, s.dns, s.gen.Domain, s.gen.Port, s.gen.Whitelist, s.monitoring, s.routing, s.xray, pw, cert})
	for _, n := range s.nodes {
		if err != nil {
			break
		}
		eff := store.ResolveEffectiveUpstreams(s.dns.Upstreams, n.DNSUpstreams)
		err = enc.Encode([]any{n.ID, n.Enabled, n.Joined, n.Local, n.L4, n.L7, n.DNS, n.Xray, n.Addr, n.Addr6, n.Drain, n.Pool, n.PreferredEdgeID, n.EdgeOverrides, eff.EffectiveDNSUpstreams, eff.EffectiveEngineUpstreams})
	}
	digest := [32]byte(h.Sum(nil))
	if err != nil || p.pathDigest != digest || p.pathVersion.Load() == 0 {
		p.pathDigest = digest
		p.pathVersion.Store(version)
	}
}

func (p *Panel) pathRevision() int64 {
	if v := p.pathVersion.Load(); v > 0 {
		return v
	}
	return p.cfgVer.Load()
}
