package dnssrv

import (
	"net/netip"
	"sync"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/packetway"
)

// PickTargetForClient runs only after access and hostname matching. A nil
// result with a policy installed must never fall through to direct resolution.
func (g *GroupRule) PickTargetForClient(targets map[int64]*Target, qtype uint16, host string, client netip.Addr, now time.Time) *Target {
	return g.pickForClient(targets, qtype, host, client, now, nil)
}

// PickTargetForIdentity selects a target using an explicit authenticated
// client ID when available, falling back to the normalized client address.
func (g *GroupRule) PickTargetForIdentity(targets map[int64]*Target, qtype uint16, host string, clientID int64, client netip.Addr, now time.Time) *Target {
	return g.pickForIdentity(targets, qtype, host, clientID, client, now, nil)
}

func (g *GroupRule) pickForClient(targets map[int64]*Target, qtype uint16, host string, client netip.Addr, now time.Time, leases *packetway.LeaseBook) *Target {
	// Address-only callers have no resolved request identity.
	clientID := g.policy.Load().ClientIDForIP(client)
	return g.pickForIdentity(targets, qtype, host, clientID, client, now, leases)
}

func (g *GroupRule) pickForIdentity(targets map[int64]*Target, qtype uint16, host string, clientID int64, client netip.Addr, now time.Time, leases *packetway.LeaseBook) *Target {
	p := g.Packetway
	if p == nil {
		return g.PickTargetFor(targets, qtype)
	}
	affinityActive := len(p.Seed) >= 32
	if p.Strict && !affinityActive {
		return nil
	}
	service := packetway.Service(host, g.ID, p.Hosts)
	decision := p.Services[service]
	if !decision.Expires.After(now) {
		decision = packetway.Decision{}
	}
	ids := g.NodeIDs
	if len(ids) == 0 && g.NodeID > 0 {
		ids = []int64{g.NodeID}
	}
	all := map[int64]*Target{}
	healthy := map[int64]*Target{}
	verified := map[int64]*Target{}
	countries := map[string]bool{}
	for _, id := range ids {
		t := targets[id]
		if t == nil || p.Drained[id] || !t.Addr4.IsValid() {
			continue
		}
		all[id] = t
		if t.Up && !decision.Unhealthy[id] {
			healthy[id] = t
			if affinityActive {
				if e := p.Exits[id]; p.Verified(e, now) {
					verified[id] = t
					countries[e.Country] = true
				}
			}
		}
	}
	// B2 gives an explicit operator preference precedence over a lease.
	// Strict mode still requires a verified exit for that preference.
	if g.PreferredNodeID > 0 {
		if affinityActive && p.Strict {
			if t := verified[g.PreferredNodeID]; t != nil {
				return t
			}
		} else if t := healthy[g.PreferredNodeID]; t != nil {
			return t
		}
	}
	if affinityActive {
		key := p.LeaseKeyFor(g.ID, service, clientID, client)
		leased := leases.Lookup(key, p.OutboundRevision, now)
		country := leased
		if country == "" {
			country = p.CountryFor(g.ID, service, clientID, client, now, nil)
		}
		if country == "" || !countries[country] {
			if p.Strict {
				return nil
			}
			country = p.CountryFor(g.ID, service, clientID, client, now, countries)
		}
		if country != "" {
			if leased != country && key != "" {
				leases.Remember(packetway.Lease{Group: g.ID, Key: key, Country: country, Revision: p.OutboundRevision, Expires: now.Add(time.Hour)})
			}
			candidates := make(map[int64]*Target, len(verified))
			for id, t := range verified {
				if p.Exits[id].Country == country {
					candidates[id] = t
				}
			}
			if t := candidates[decision.Edge]; t != nil {
				return t
			}
			for _, id := range decision.Ranked {
				if t := candidates[id]; t != nil {
					return t
				}
			}
			return g.PickTargetFor(candidates, qtype)
		}
	}
	if t := healthy[decision.Edge]; t != nil {
		return t
	}
	for _, id := range decision.Ranked {
		if t := healthy[id]; t != nil {
			return t
		}
	}
	if len(healthy) > 0 {
		return g.PickTargetFor(healthy, qtype)
	}
	return g.PickTargetFor(all, qtype)
}

type scopedAnswerEntry struct {
	answer   string
	affinity bool
	expires  time.Time
}

// ScopedAnswerCache stores DNS answers keyed by effective selection and policy
// revision and supports invalidating affinity-scoped entries without touching
// unrelated cached answers.
type ScopedAnswerCache struct {
	mu      sync.Mutex
	maxSize int
	entries map[string]scopedAnswerEntry
}

// NewScopedAnswerCache constructs a bounded selection-scoped answer cache.
func NewScopedAnswerCache(maxSize int) *ScopedAnswerCache {
	if maxSize <= 0 {
		maxSize = 4096
	}
	return &ScopedAnswerCache{
		maxSize: maxSize,
		entries: make(map[string]scopedAnswerEntry),
	}
}

// Put stores an answer under a pre-scoped key.
func (c *ScopedAnswerCache) Put(key, answer string, affinity bool, expires time.Time) {
	if c == nil || key == "" || expires.IsZero() {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, exists := c.entries[key]; !exists && len(c.entries) >= c.maxSize {
		now := time.Now()
		for k, e := range c.entries {
			if !e.expires.After(now) {
				delete(c.entries, k)
			}
		}
		if len(c.entries) >= c.maxSize {
			for k := range c.entries {
				delete(c.entries, k)
				break
			}
		}
	}
	c.entries[key] = scopedAnswerEntry{answer: answer, affinity: affinity, expires: expires}
}

// Get retrieves an unexpired answer for key.
func (c *ScopedAnswerCache) Get(key string, now time.Time) (string, bool) {
	if c == nil || key == "" {
		return "", false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.entries[key]
	if !ok {
		return "", false
	}
	if !e.expires.After(now) {
		delete(c.entries, key)
		return "", false
	}
	return e.answer, true
}

// InvalidateAffinity removes only affinity-scoped cache entries while
// preserving all unrelated cached answers.
func (c *ScopedAnswerCache) InvalidateAffinity() {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for k, e := range c.entries {
		if e.affinity {
			delete(c.entries, k)
		}
	}
}

// Len returns the number of entries currently stored.
func (c *ScopedAnswerCache) Len() int {
	if c == nil {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.entries)
}
