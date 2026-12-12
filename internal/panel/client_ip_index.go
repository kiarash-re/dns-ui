package panel

import (
	"net/netip"
	"strings"
	"sync"

	"github.com/Sir-MmD/dns-ui/internal/store"
)

type staticPrefixEntry struct {
	prefix   netip.Prefix
	clientID int64
}

type indexedClientIP struct {
	staticAddrs    []netip.Addr
	staticPrefixes []netip.Prefix
	dynamicAddr    netip.Addr
	hasDynamic     bool
}

// clientIPIndex provides O(1) conflict and dynamic auth_ip ownership lookups for /connect
// registrations across 10k+ clients without scanning DB.Clients() on every request.
type clientIPIndex struct {
	mu             sync.RWMutex
	ready          bool
	staticExact    map[netip.Addr]map[int64]struct{}
	staticPrefixes []staticPrefixEntry
	dynamicByIP    map[netip.Addr]int64
	byClient       map[int64]*indexedClientIP
}

func (idx *clientIPIndex) initLocked() {
	if idx.staticExact == nil {
		idx.staticExact = map[netip.Addr]map[int64]struct{}{}
	}
	if idx.dynamicByIP == nil {
		idx.dynamicByIP = map[netip.Addr]int64{}
	}
	if idx.byClient == nil {
		idx.byClient = map[int64]*indexedClientIP{}
	}
}

func (idx *clientIPIndex) ReplaceAll(clients []*store.Client) {
	idx.mu.Lock()
	defer idx.mu.Unlock()
	idx.staticExact = make(map[netip.Addr]map[int64]struct{}, len(clients))
	idx.staticPrefixes = idx.staticPrefixes[:0]
	idx.dynamicByIP = make(map[netip.Addr]int64, len(clients))
	idx.byClient = make(map[int64]*indexedClientIP, len(clients))
	for _, c := range clients {
		idx.upsertLocked(c)
	}
	idx.ready = true
}

func (idx *clientIPIndex) Invalidate() {
	idx.mu.Lock()
	idx.ready = false
	idx.mu.Unlock()
}

func (idx *clientIPIndex) Upsert(clients ...*store.Client) {
	idx.mu.Lock()
	defer idx.mu.Unlock()
	if !idx.ready {
		return
	}
	for _, c := range clients {
		if c != nil && c.ID > 0 {
			idx.upsertLocked(c)
		}
	}
}

func (idx *clientIPIndex) Delete(ids ...int64) {
	idx.mu.Lock()
	defer idx.mu.Unlock()
	if !idx.ready {
		return
	}
	for _, id := range ids {
		idx.removeLocked(id)
	}
}

func (idx *clientIPIndex) removeLocked(id int64) {
	prev := idx.byClient[id]
	if prev == nil {
		return
	}
	for _, a := range prev.staticAddrs {
		if owners := idx.staticExact[a]; owners != nil {
			delete(owners, id)
			if len(owners) == 0 {
				delete(idx.staticExact, a)
			}
		}
	}
	if len(prev.staticPrefixes) > 0 && len(idx.staticPrefixes) > 0 {
		kept := idx.staticPrefixes[:0]
		for _, e := range idx.staticPrefixes {
			if e.clientID != id {
				kept = append(kept, e)
			}
		}
		idx.staticPrefixes = kept
	}
	if prev.hasDynamic && idx.dynamicByIP[prev.dynamicAddr] == id {
		delete(idx.dynamicByIP, prev.dynamicAddr)
	}
	delete(idx.byClient, id)
}

func (idx *clientIPIndex) upsertLocked(c *store.Client) {
	idx.initLocked()
	idx.removeLocked(c.ID)

	entry := &indexedClientIP{}
	var authAddr netip.Addr
	hasAuth := false
	if s := strings.TrimSpace(c.AuthIP); s != "" {
		if a, err := netip.ParseAddr(s); err == nil {
			authAddr = a.Unmap()
			hasAuth = true
		}
	}

	// Track whether we skipped the single dynamic auth_ip entry from staticExact.
	skippedDynamic := false
	for _, raw := range c.IPs {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if pf, err := netip.ParsePrefix(raw); err == nil {
			if pf.IsSingleIP() {
				a := pf.Addr().Unmap()
				if hasAuth && a == authAddr && !skippedDynamic {
					skippedDynamic = true
					continue
				}
				entry.staticAddrs = append(entry.staticAddrs, a)
				owners := idx.staticExact[a]
				if owners == nil {
					owners = map[int64]struct{}{}
					idx.staticExact[a] = owners
				}
				owners[c.ID] = struct{}{}
			} else {
				mp := pf.Masked()
				entry.staticPrefixes = append(entry.staticPrefixes, mp)
				idx.staticPrefixes = append(idx.staticPrefixes, staticPrefixEntry{prefix: mp, clientID: c.ID})
			}
			continue
		}
		if a, err := netip.ParseAddr(raw); err == nil {
			a = a.Unmap()
			if hasAuth && a == authAddr && !skippedDynamic {
				skippedDynamic = true
				continue
			}
			entry.staticAddrs = append(entry.staticAddrs, a)
			owners := idx.staticExact[a]
			if owners == nil {
				owners = map[int64]struct{}{}
				idx.staticExact[a] = owners
			}
			owners[c.ID] = struct{}{}
		}
	}

	if hasAuth {
		entry.dynamicAddr = authAddr
		entry.hasDynamic = true
		idx.dynamicByIP[authAddr] = c.ID
	}

	idx.byClient[c.ID] = entry
}

// LookupConflict checks in O(1) (plus any static CIDR prefixes) whether ip is owned by another client:
// - staticOwner != 0: ip belongs to another client's static IP or CIDR (must return 409 Conflict).
// - dynamicOwner != 0: ip is held ONLY as another client's dynamic auth_ip (eligible for LWW transfer).
func (idx *clientIPIndex) LookupConflict(ip netip.Addr, selfID int64) (staticOwner int64, dynamicOwner int64) {
	ip = ip.Unmap()
	idx.mu.RLock()
	defer idx.mu.RUnlock()

	if owners := idx.staticExact[ip]; owners != nil {
		for id := range owners {
			if id != selfID {
				return id, 0
			}
		}
	}
	for _, e := range idx.staticPrefixes {
		if e.clientID != selfID && e.prefix.Contains(ip) {
			return e.clientID, 0
		}
	}
	if owner, ok := idx.dynamicByIP[ip]; ok && owner != 0 && owner != selfID {
		return 0, owner
	}
	return 0, 0
}

func (p *Panel) ensureClientIPIndex() error {
	p.clientIPIdx.mu.RLock()
	ready := p.clientIPIdx.ready
	p.clientIPIdx.mu.RUnlock()
	if ready {
		return nil
	}
	clients, err := p.DB.Clients()
	if err != nil {
		return err
	}
	p.clientIPIdx.ReplaceAll(clients)
	return nil
}
