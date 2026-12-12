package dnssrv

import (
	"net/netip"
	"sync"
	"time"
)

const defaultLearnTTL = 6 * time.Hour

type learnedEntry struct {
	ip        netip.Addr
	seen      time.Time
	expires   time.Time
	relayedAt time.Time
}

// LearnStore tracks IP addresses automatically learned from token-authenticated
// DoH and DoT queries, enforcing per-client device limits and TTL expiration.
type LearnStore struct {
	mu         sync.RWMutex
	ttl        time.Duration
	byIP       map[netip.Addr]int64
	byClient   map[int64][]learnedEntry
	onChange   func(clientID int64, ip netip.Addr)
	onRefresh  func(clientID int64, ip netip.Addr)
	onReassign func(oldClientID int64)
}

// NewLearnStore creates a LearnStore with the given TTL (defaults to 6h if <= 0).
func NewLearnStore(ttl time.Duration) *LearnStore {
	if ttl <= 0 {
		ttl = defaultLearnTTL
	}
	return &LearnStore{
		ttl:      ttl,
		byIP:     map[netip.Addr]int64{},
		byClient: map[int64][]learnedEntry{},
	}
}

// SetTTL updates the TTL applied to newly learned or refreshed IPs (defaults to 6h if <= 0).
func (s *LearnStore) SetTTL(ttl time.Duration) {
	if ttl <= 0 {
		ttl = defaultLearnTTL
	}
	s.mu.Lock()
	s.ttl = ttl
	s.mu.Unlock()
}

// SetOnChange registers a callback invoked asynchronously when an IP is newly added
// or reassigned to a client.
func (s *LearnStore) SetOnChange(fn func(clientID int64, ip netip.Addr)) {
	s.mu.Lock()
	s.onChange = fn
	s.mu.Unlock()
}

// SetOnRefresh registers a callback invoked asynchronously at most once per ttl/3
// when an already-learned IP is refreshed, so edge nodes keep the panel's TTL alive.
func (s *LearnStore) SetOnRefresh(fn func(clientID int64, ip netip.Addr)) {
	s.mu.Lock()
	s.onRefresh = fn
	s.mu.Unlock()
}

func (s *LearnStore) SetOnReassign(fn func(oldClientID int64)) {
	s.mu.Lock()
	s.onReassign = fn
	s.mu.Unlock()
}

// Record associates ip with clientID, enforcing maxDevices (default 3 if <= 0).
// Returns true if ip was newly added or reassigned to clientID, false otherwise.
func (s *LearnStore) Record(clientID int64, maxDevices int, ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return false
	}

	now := time.Now()

	// Fast read-only path: already associated with this client and recently seen.
	s.mu.RLock()
	if cid, ok := s.byIP[ip]; ok && cid == clientID {
		for _, e := range s.byClient[clientID] {
			if e.ip == ip && now.Sub(e.seen) < 5*time.Minute && e.expires.After(now) {
				s.mu.RUnlock()
				return false
			}
		}
	}
	s.mu.RUnlock()

	s.mu.Lock()
	// Prune expired entries for clientID.
	list := s.byClient[clientID]
	kept := list[:0]
	for _, e := range list {
		if e.expires.After(now) {
			kept = append(kept, e)
		} else if s.byIP[e.ip] == clientID {
			delete(s.byIP, e.ip)
		}
	}
	list = kept

	// If ip already exists for clientID, refresh timestamps and optionally heartbeat-relay.
	for i := range list {
		if list[i].ip == ip {
			list[i].seen = now
			list[i].expires = now.Add(s.ttl)
			var refreshCB func(int64, netip.Addr)
			if s.onRefresh != nil && now.Sub(list[i].relayedAt) >= s.ttl/3 {
				list[i].relayedAt = now
				refreshCB = s.onRefresh
			}
			s.byClient[clientID] = list
			s.byIP[ip] = clientID
			s.mu.Unlock()
			if refreshCB != nil {
				go refreshCB(clientID, ip)
			}
			return false
		}
	}

	// If ip was assigned to another client (e.g. CGNAT reassignment), remove it there.
	var previousOwner int64
	if oldCID, ok := s.byIP[ip]; ok && oldCID != clientID {
		previousOwner = oldCID
		oldList := s.byClient[oldCID]
		newOld := oldList[:0]
		for _, e := range oldList {
			if e.ip != ip {
				newOld = append(newOld, e)
			}
		}
		if len(newOld) == 0 {
			delete(s.byClient, oldCID)
		} else {
			s.byClient[oldCID] = newOld
		}
	}

	list = append(list, learnedEntry{
		ip:        ip,
		seen:      now,
		expires:   now.Add(s.ttl),
		relayedAt: now,
	})
	s.byIP[ip] = clientID

	limit := maxDevices
	if limit <= 0 {
		limit = 3
	}
	for len(list) > limit {
		oldestIdx := 0
		for i := 1; i < len(list); i++ {
			if list[i].seen.Before(list[oldestIdx].seen) {
				oldestIdx = i
			}
		}
		evicted := list[oldestIdx]
		if s.byIP[evicted.ip] == clientID {
			delete(s.byIP, evicted.ip)
		}
		list = append(list[:oldestIdx], list[oldestIdx+1:]...)
	}
	s.byClient[clientID] = list
	cb := s.onChange
	reassign := s.onReassign
	s.mu.Unlock()

	if cb != nil {
		go cb(clientID, ip)
	}
	if reassign != nil && previousOwner != 0 {
		go reassign(previousOwner)
	}
	return true
}

// ClientID returns the client ID associated with ip if present and unexpired.
func (s *LearnStore) ClientID(ip netip.Addr) (int64, bool) {
	ip = ip.Unmap()
	if !ip.IsValid() {
		return 0, false
	}
	now := time.Now()
	s.mu.RLock()
	defer s.mu.RUnlock()
	cid, ok := s.byIP[ip]
	if !ok {
		return 0, false
	}
	for _, e := range s.byClient[cid] {
		if e.ip == ip && e.expires.After(now) {
			return cid, true
		}
	}
	return 0, false
}

// ActiveIPs returns all unexpired learned IPs for clientID.
func (s *LearnStore) ActiveIPs(clientID int64) []netip.Addr {
	now := time.Now()
	s.mu.RLock()
	defer s.mu.RUnlock()
	list := s.byClient[clientID]
	if len(list) == 0 {
		return nil
	}
	var out []netip.Addr
	for _, e := range list {
		if e.expires.After(now) {
			out = append(out, e.ip)
		}
	}
	return out
}

// AllActive returns a copy of all unexpired learned IPs per client.
func (s *LearnStore) AllActive() map[int64][]netip.Addr {
	now := time.Now()
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make(map[int64][]netip.Addr, len(s.byClient))
	for cid, list := range s.byClient {
		var ips []netip.Addr
		for _, e := range list {
			if e.expires.After(now) {
				ips = append(ips, e.ip)
			}
		}
		if len(ips) > 0 {
			out[cid] = ips
		}
	}
	return out
}

// Count returns the number of unexpired learned IPs for clientID.
func (s *LearnStore) Count(clientID int64) int {
	now := time.Now()
	s.mu.RLock()
	defer s.mu.RUnlock()
	n := 0
	for _, e := range s.byClient[clientID] {
		if e.expires.After(now) {
			n++
		}
	}
	return n
}

// Prune removes expired entries and entries belonging to clients not in validIDs
// (when validIDs is non-nil).
func (s *LearnStore) Prune(validIDs map[int64]bool) {
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	for cid, list := range s.byClient {
		if validIDs != nil && !validIDs[cid] {
			for _, e := range list {
				if s.byIP[e.ip] == cid {
					delete(s.byIP, e.ip)
				}
			}
			delete(s.byClient, cid)
			continue
		}
		kept := list[:0]
		for _, e := range list {
			if e.expires.After(now) {
				kept = append(kept, e)
			} else if s.byIP[e.ip] == cid {
				delete(s.byIP, e.ip)
			}
		}
		if len(kept) == 0 {
			delete(s.byClient, cid)
		} else {
			s.byClient[cid] = kept
		}
	}
}
