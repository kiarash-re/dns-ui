package dnssrv

import (
	"net/netip"
	"sort"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/miekg/dns"

	"github.com/Sir-MmD/dns-ui/internal/match"
	"github.com/Sir-MmD/dns-ui/internal/packetway"
)

// Target is where a group forwards to: the address clients get for L7.
type Target struct {
	NodeID int64
	Name   string
	Addr4  netip.Addr
	Addr6  netip.Addr
	Up     bool
}

// GroupRule is a compiled DNS group.
type GroupRule struct {
	Packetway       *packetway.Policy `json:"packetway,omitempty"`
	PreferredNodeID int64
	ID              int64
	Name            string
	Layer           int // logs.L7 or logs.L4
	NodeID          int64
	NodeIDs         []int64
	Pool            netip.Addr
	rr              atomic.Uint64
	policy          atomic.Pointer[Policy]
}

// PickTarget chooses a target node for this group using Round-Robin across healthy targets.
// If all configured targets are down, it falls back to Round-Robin across all configured targets.
func (g *GroupRule) PickTarget(targets map[int64]*Target) *Target {
	return g.PickTargetFor(targets, 0)
}

// PickTargetFor chooses a target node for this group, preferring healthy targets that have an
// address matching qtype (Addr4 for TypeA, Addr6 for TypeAAAA).
func (g *GroupRule) PickTargetFor(targets map[int64]*Target, qtype uint16) *Target {
	if g.PreferredNodeID > 0 {
		member := len(g.NodeIDs) == 0 && g.NodeID == g.PreferredNodeID
		for _, id := range g.NodeIDs {
			if id == g.PreferredNodeID {
				member = true
				break
			}
		}
		if t := targets[g.PreferredNodeID]; member && t != nil && t.Up {
			if (qtype != dns.TypeA && qtype != dns.TypeAAAA) || t.Addr4.IsValid() {
				return t
			}
		}
	}
	ids := g.NodeIDs
	if len(ids) == 0 {
		if g.NodeID > 0 {
			return targets[g.NodeID]
		}
		return nil
	}
	if len(ids) == 1 {
		return targets[ids[0]]
	}
	hasAddr := func(t *Target) bool {
		switch qtype {
		case dns.TypeA, dns.TypeAAAA:
			return t.Addr4.IsValid()
		default:
			return true
		}
	}
	healthyMatch := make([]*Target, 0, len(ids))
	healthyAny := make([]*Target, 0, len(ids))
	allMatch := make([]*Target, 0, len(ids))
	all := make([]*Target, 0, len(ids))
	for _, id := range ids {
		t := targets[id]
		if t == nil {
			continue
		}
		all = append(all, t)
		matched := hasAddr(t)
		if matched {
			allMatch = append(allMatch, t)
		}
		if t.Up {
			healthyAny = append(healthyAny, t)
			if matched {
				healthyMatch = append(healthyMatch, t)
			}
		}
	}
	var pool []*Target
	switch {
	case len(healthyMatch) > 0:
		pool = healthyMatch
	case len(healthyAny) > 0:
		pool = healthyAny
	case len(allMatch) > 0:
		pool = allMatch
	default:
		pool = all
	}
	if len(pool) == 0 {
		return nil
	}
	if len(pool) == 1 {
		return pool[0]
	}
	idx := (g.rr.Add(1) - 1) % uint64(len(pool))
	return pool[idx]
}

// ClientRule is a compiled whitelist client.
type ClientRule struct {
	ID         int64
	Name       string
	AuthKey    string
	MaxDevices int
	All        bool
	Groups     map[int64]bool
	Blocked    bool // disabled or expired
	OnHold     atomic.Bool
}

type prefixRule struct {
	p netip.Prefix
	c *ClientRule
}

// Policy is everything the DNS server needs to answer, rebuilt on every change.
type Policy struct {
	Matcher   *match.Matcher
	Groups    map[int64]*GroupRule
	Targets   map[int64]*Target
	Whitelist bool
	TTL       uint32
	Domain    string
	clientMu  sync.RWMutex
	exact     map[netip.Addr]*ClientRule
	prefixes  []prefixRule
	byToken   map[string]*ClientRule
	byID      map[int64]*ClientRule
	clientIPs map[int64][]string
}

// NewPolicy returns an empty policy (public mode, no groups).
func NewPolicy() *Policy {
	return &Policy{
		Groups:    map[int64]*GroupRule{},
		Targets:   map[int64]*Target{},
		exact:     map[netip.Addr]*ClientRule{},
		byToken:   map[string]*ClientRule{},
		byID:      map[int64]*ClientRule{},
		clientIPs: map[int64][]string{},
		TTL:       60,
	}
}

// AddClient registers a client for its IPs and ranges.
func (p *Policy) AddClient(c *ClientRule, ips []string) {
	p.clientMu.Lock()
	defer p.clientMu.Unlock()
	p.removeClient(c.ID)
	p.addClient(c, ips)
	p.bindGroups()
}

func (p *Policy) bindGroups() {
	for _, g := range p.Groups {
		if g != nil {
			g.policy.Store(p)
		}
	}
}

func (p *Policy) addClient(c *ClientRule, ips []string) {
	if p.byID == nil {
		p.byID = map[int64]*ClientRule{}
	}
	p.byID[c.ID] = c
	if p.clientIPs == nil {
		p.clientIPs = map[int64][]string{}
	}
	p.clientIPs[c.ID] = ips
	if c.AuthKey != "" {
		if p.byToken == nil {
			p.byToken = map[string]*ClientRule{}
		}
		p.byToken[strings.ToLower(c.AuthKey)] = c
	}
	prefixes := len(p.prefixes)
	for _, s := range ips {
		if pf, err := netip.ParsePrefix(s); err == nil {
			if pf.IsSingleIP() {
				p.exact[pf.Addr().Unmap()] = c
			} else {
				p.prefixes = append(p.prefixes, prefixRule{pf.Masked(), c})
			}
			continue
		}
		if a, err := netip.ParseAddr(s); err == nil {
			p.exact[a.Unmap()] = c
		}
	}
	// longest prefix first
	if len(p.prefixes) != prefixes {
		sort.SliceStable(p.prefixes, func(i, j int) bool { return p.prefixes[i].p.Bits() > p.prefixes[j].p.Bits() })
	}
}

func (p *Policy) removeClient(id int64) {
	client := p.byID[id]
	if client == nil {
		return
	}
	delete(p.byID, id)
	if key := strings.ToLower(client.AuthKey); p.byToken[key] == client {
		delete(p.byToken, key)
	}
	for _, raw := range p.clientIPs[id] {
		ip, err := netip.ParseAddr(raw)
		if err != nil {
			prefix, err := netip.ParsePrefix(raw)
			if err != nil || !prefix.IsSingleIP() {
				continue
			}
			ip = prefix.Addr()
		}
		if p.exact[ip.Unmap()] == client {
			delete(p.exact, ip.Unmap())
		}
	}
	delete(p.clientIPs, id)
	if len(p.prefixes) != 0 {
		newPrefixes := p.prefixes[:0]
		for _, prefix := range p.prefixes {
			if prefix.c != client {
				newPrefixes = append(newPrefixes, prefix)
			}
		}
		clear(p.prefixes[len(newPrefixes):])
		p.prefixes = newPrefixes
	}
}

type ClientUpdate struct {
	Rule *ClientRule
	IPs  []string
}

// UpdateClients changes authorization without replacing DNS groups, targets, or caches.
func (p *Policy) UpdateClients(upsert []ClientUpdate, remove []int64) {
	p.clientMu.Lock()
	defer p.clientMu.Unlock()
	for _, id := range remove {
		p.removeClient(id)
	}
	for _, next := range upsert {
		p.removeClient(next.Rule.ID)
	}
	for _, next := range upsert {
		p.addClient(next.Rule, next.IPs)
	}
	p.bindGroups()
}

// ClientByToken looks up a client by its auth key (case-insensitive, O(1)).
func (p *Policy) ClientByToken(token string) (*ClientRule, bool) {
	if token == "" {
		return nil, false
	}
	p.clientMu.RLock()
	defer p.clientMu.RUnlock()
	c := p.byToken[strings.ToLower(token)]
	return c, c != nil && !c.Blocked
}

// ClientByID looks up a client by its ID.
func (p *Policy) ClientByID(id int64) (*ClientRule, bool) {
	p.clientMu.RLock()
	defer p.clientMu.RUnlock()
	c := p.byID[id]
	return c, c != nil && !c.Blocked
}

// ClientIDForIP only considers static address mappings. A request that has
// already passed authorization should use its resolved ClientRule instead.
func (p *Policy) ClientIDForIP(a netip.Addr) int64 {
	if p == nil || !a.IsValid() {
		return 0
	}
	p.clientMu.RLock()
	defer p.clientMu.RUnlock()
	a = a.Unmap()
	if c, ok := p.exact[a]; ok {
		if c != nil && !c.Blocked {
			return c.ID
		}
		return 0
	}
	for _, r := range p.prefixes {
		if r.p.Contains(a) {
			if r.c != nil && !r.c.Blocked {
				return r.c.ID
			}
			return 0
		}
	}
	return 0
}

// Client finds the client of an address. In public mode everyone is an anonymous client.
func (p *Policy) Client(a netip.Addr) (*ClientRule, bool) {
	if !p.Whitelist {
		return nil, true
	}
	p.clientMu.RLock()
	defer p.clientMu.RUnlock()
	a = a.Unmap()
	if c, ok := p.exact[a]; ok {
		return c, !c.Blocked
	}
	for _, r := range p.prefixes {
		if r.p.Contains(a) {
			return r.c, !r.c.Blocked
		}
	}
	return nil, false
}

// identity returns zero for anonymous public queries.
func (c *ClientRule) identity() int64 {
	if c == nil {
		return 0
	}
	return c.ID
}

// Allows reports whether a client may use a group.
func (c *ClientRule) Allows(gid int64) bool {
	return c == nil || c.All || c.Groups[gid]
}
