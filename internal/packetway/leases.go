package packetway

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/netip"
	"sort"
	"strconv"
	"sync"
	"time"
)

// Lease keys are scoped, keyed digests. Source addresses are never replicated.
type Lease struct {
	Group    int64
	Key      string
	Country  string
	Revision string
	Expires  time.Time
}

const MaxLeases = 8192

type LeaseBook struct {
	mu        sync.Mutex
	entries   map[string]Lease
	pending   map[string]bool
	revisions map[int64]string
	nextPrune time.Time
}

func validLeaseKey(key string) bool {
	if len(key) != 64 {
		return false
	}
	_, err := hex.DecodeString(key)
	return err == nil
}

func (p *Policy) LeaseKey(group int64, service string, ip netip.Addr) string {
	if p == nil || len(p.Seed) < 32 || !ip.IsValid() {
		return ""
	}
	mac := hmac.New(sha256.New, p.Seed)
	mac.Write([]byte("lease/v1/" + strconv.FormatInt(group, 10) + "/" + service + "/"))
	mac.Write(ip.Unmap().AsSlice())
	return hex.EncodeToString(mac.Sum(nil))
}

// LeaseKeyFor returns a keyed HMAC digest for an authenticated client ID when
// present, falling back to the normalized source address. Raw tokens and IPs
// never appear in the returned key.
func (p *Policy) LeaseKeyFor(group int64, service string, clientID int64, ip netip.Addr) string {
	if p == nil || len(p.Seed) < 32 {
		return ""
	}
	if clientID > 0 {
		mac := hmac.New(sha256.New, p.Seed)
		mac.Write([]byte("lease/v1/client/" + strconv.FormatInt(group, 10) + "/" + service + "/" + strconv.FormatInt(clientID, 10)))
		return hex.EncodeToString(mac.Sum(nil))
	}
	return p.LeaseKey(group, service, ip)
}

func (b *LeaseBook) Configure(revisions map[int64]string, in []Lease, now time.Time) {
	if b == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	cloned := make(map[int64]string, len(revisions))
	for group, rev := range revisions {
		if rev != "" {
			cloned[group] = rev
		}
	}
	b.revisions = cloned
	if b.entries == nil {
		b.entries = map[string]Lease{}
		b.pending = map[string]bool{}
	}
	b.pruneExpiredLocked(now)
	b.merge(in, now)
	// A node acknowledges an update only when the panel echoes it (or a
	// newer assignment) in a subsequent policy. A lost poll is retried.
	for _, l := range in {
		if current, ok := b.entries[l.Key]; ok && current.Revision == l.Revision && current.Expires.Equal(l.Expires) && current.Country == l.Country {
			delete(b.pending, l.Key)
		}
	}
}

func (b *LeaseBook) Merge(in []Lease, now time.Time) {
	if b == nil || len(in) == 0 {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.pruneExpiredLocked(now)
	b.merge(in, now)
}

func (b *LeaseBook) pruneExpiredLocked(now time.Time) {
	for k, v := range b.entries {
		if !v.Expires.After(now) || b.revisions[v.Group] != v.Revision {
			delete(b.entries, k)
			delete(b.pending, k)
		}
	}
}

func (b *LeaseBook) merge(in []Lease, now time.Time) {
	if b.entries == nil {
		b.entries = map[string]Lease{}
		b.pending = map[string]bool{}
	}
	for _, l := range in {
		if !validLeaseKey(l.Key) || !ValidCountry(l.Country) || l.Revision == "" || b.revisions[l.Group] != l.Revision || !l.Expires.After(now) || l.Expires.After(now.Add(time.Hour+time.Minute)) {
			continue
		}
		old, ok := b.entries[l.Key]
		if (!ok && len(b.entries) >= MaxLeases) || (ok && !l.Expires.After(old.Expires)) {
			continue
		}
		b.entries[l.Key] = l
	}
}

func (b *LeaseBook) Lookup(key, revision string, now time.Time) string {
	if b == nil || key == "" || revision == "" {
		return ""
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	l, ok := b.entries[key]
	if !ok {
		return ""
	}
	if l.Revision == revision && l.Expires.After(now) {
		return l.Country
	}
	if !l.Expires.After(now) || b.revisions[l.Group] != l.Revision {
		delete(b.entries, key)
		delete(b.pending, key)
	}
	return ""
}

func (b *LeaseBook) Remember(l Lease) {
	if b == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if !validLeaseKey(l.Key) || !ValidCountry(l.Country) || l.Revision == "" || l.Expires.IsZero() || b.revisions[l.Group] != l.Revision {
		return
	}
	if b.entries == nil {
		b.entries = map[string]Lease{}
		b.pending = map[string]bool{}
	}
	if _, ok := b.entries[l.Key]; !ok && len(b.entries) >= MaxLeases {
		now := time.Now()
		if now.Before(b.nextPrune) {
			return
		}
		b.nextPrune = now.Add(time.Second)
		b.pruneExpiredLocked(now)
		if len(b.entries) >= MaxLeases {
			return
		}
	}
	b.entries[l.Key] = l
	b.pending[l.Key] = true
}

func (b *LeaseBook) Snapshot(group int64, pending bool, now time.Time) []Lease {
	if b == nil {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []Lease
	for key, l := range b.entries {
		if !l.Expires.After(now) || b.revisions[l.Group] != l.Revision {
			delete(b.entries, key)
			delete(b.pending, key)
			continue
		}
		if group != 0 && l.Group != group || pending && !b.pending[key] {
			continue
		}
		out = append(out, l)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	if pending && len(out) > 512 {
		return out[:512]
	}
	return out
}
