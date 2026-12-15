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
}

func (p *Policy) LeaseKey(group int64, service string, ip netip.Addr) string {
	mac := hmac.New(sha256.New, p.Seed)
	mac.Write([]byte("lease/v1/" + strconv.FormatInt(group, 10) + "/" + service + "/"))
	mac.Write(ip.Unmap().AsSlice())
	return hex.EncodeToString(mac.Sum(nil))
}

func (b *LeaseBook) Configure(revisions map[int64]string, in []Lease, now time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.revisions = revisions
	if b.entries == nil {
		b.entries = map[string]Lease{}
		b.pending = map[string]bool{}
	}
	for k, v := range b.entries {
		if revisions[v.Group] != v.Revision || !v.Expires.After(now) {
			delete(b.entries, k)
			delete(b.pending, k)
		}
	}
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
	b.mu.Lock()
	defer b.mu.Unlock()
	b.merge(in, now)
}
func (b *LeaseBook) merge(in []Lease, now time.Time) {
	for _, l := range in {
		if len(l.Key) != 64 || len(l.Country) != 2 || l.Revision == "" || b.revisions[l.Group] != l.Revision || !l.Expires.After(now) || l.Expires.After(now.Add(time.Hour+time.Minute)) {
			continue
		}
		if _, err := hex.DecodeString(l.Key); err != nil {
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
	if b == nil {
		return ""
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	l := b.entries[key]
	if l.Revision == revision && l.Expires.After(now) {
		return l.Country
	}
	return ""
}
func (b *LeaseBook) Remember(l Lease) {
	if b == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if l.Revision == "" || b.revisions[l.Group] != l.Revision {
		return
	}
	if _, ok := b.entries[l.Key]; !ok && len(b.entries) >= MaxLeases {
		return
	}
	b.entries[l.Key] = l
	b.pending[l.Key] = true
}
func (b *LeaseBook) Snapshot(group int64, pending bool, now time.Time) []Lease {
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []Lease
	for key, l := range b.entries {
		if !l.Expires.After(now) {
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
