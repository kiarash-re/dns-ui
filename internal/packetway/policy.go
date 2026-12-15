// Package packetway defines the immutable panel-to-resolver policy extension.
package packetway

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

type Decision struct {
	Edge      int64
	Unhealthy map[int64]bool
	Expires   time.Time
}
type Exit struct {
	Country  string
	Revision string
	Expires  time.Time
}
type Policy struct {
	Revision         string
	Hosts            map[string]string
	Drained          map[int64]bool
	Services         map[string]Decision
	Seed             []byte
	Strict           bool
	Exits            map[int64]Exit
	OutboundRevision string
	LeaseCountries   []string
	LeaseEpoch       int64
	Leases           []Lease
}

func Service(host string, group int64, hosts map[string]string) string {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if id := hosts[host]; id != "" {
		return id
	}
	return strconv.FormatInt(group, 10)
}

// Rendezvous hashing provides a stable initial assignment before replication.
// The initial country is independent of per-resolver availability.
func (p *Policy) Country(group int64, service string, client netip.Addr, now time.Time, allowed map[string]bool) string {
	if len(p.Seed) < 32 || !client.IsValid() {
		return ""
	}
	key := hmac.New(sha256.New, p.Seed)
	key.Write(client.Unmap().AsSlice())
	key.Write([]byte("/" + strconv.FormatInt(group, 10) + "/" + service))
	digest := key.Sum(nil)
	var best uint64
	var country string
	pool := p.LeaseCountries
	if len(pool) == 0 || p.LeaseEpoch != now.Unix()/3600 || allowed != nil {
		pool = nil
		for _, exit := range p.Exits {
			if p.Verified(exit, now) {
				pool = append(pool, exit.Country)
			}
		}
	}
	for _, cc := range pool {
		if allowed != nil && !allowed[cc] {
			continue
		}
		h := hmac.New(sha256.New, digest)
		h.Write([]byte(cc))
		score := binary.BigEndian.Uint64(h.Sum(nil))
		if country == "" || score > best || (score == best && cc < country) {
			country = cc
			best = score
		}
	}
	return country
}
func (p *Policy) Verified(e Exit, now time.Time) bool {
	return len(e.Country) == 2 && e.Revision != "" && e.Revision == p.OutboundRevision && e.Expires.After(now)
}
