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
	Ranked    []int64 `json:",omitempty"`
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
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if id := hosts[host]; id != "" {
		return id
	}
	return strconv.FormatInt(group, 10)
}

// ValidCountry reports whether cc is an uppercase ISO 3166-1 alpha-2 code
// excluding the unspecified territory sentinel "ZZ".
func ValidCountry(cc string) bool {
	return len(cc) == 2 && cc[0] >= 'A' && cc[0] <= 'Z' && cc[1] >= 'A' && cc[1] <= 'Z' && cc != "ZZ"
}

// Rendezvous hashing provides a stable initial assignment before replication.
// The initial country is independent of per-resolver availability.
func (p *Policy) Country(group int64, service string, client netip.Addr, now time.Time, allowed map[string]bool) string {
	return p.CountryFor(group, service, 0, client, now, allowed)
}

// CountryFor deterministically chooses an exit country using a stable
// authenticated client ID when available, or the normalized source address.
func (p *Policy) CountryFor(group int64, service string, clientID int64, client netip.Addr, now time.Time, allowed map[string]bool) string {
	if p == nil || len(p.Seed) < 32 {
		return ""
	}
	key := hmac.New(sha256.New, p.Seed)
	if clientID > 0 {
		key.Write([]byte("client/" + strconv.FormatInt(clientID, 10) + "/" + strconv.FormatInt(group, 10) + "/" + service))
	} else if client.IsValid() {
		key.Write(client.Unmap().AsSlice())
		key.Write([]byte("/" + strconv.FormatInt(group, 10) + "/" + service))
	} else {
		return ""
	}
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
		if !ValidCountry(cc) {
			continue
		}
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
	return p != nil && ValidCountry(e.Country) && e.Revision != "" && e.Revision == p.OutboundRevision && e.Expires.After(now)
}

// CacheScope returns a privacy-safe cache key scoped by policy revision,
// outbound revision, group, service, query, selected target/country, and a
// keyed subject digest. Raw client IPs and auth tokens are never included.
func (p *Policy) CacheScope(group int64, host string, qtype uint16, clientID int64, client netip.Addr, edge int64, country string) string {
	if p == nil {
		return ""
	}
	normHost := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	service := Service(normHost, group, p.Hosts)
	scopeKind := "policy"
	subject := "-"
	if len(p.Seed) >= 32 {
		scopeKind = "affinity"
		subject = p.LeaseKeyFor(group, service, clientID, client)
		if subject == "" {
			return ""
		}
	}
	var b strings.Builder
	b.Grow(128)
	b.WriteString(scopeKind)
	b.WriteByte('|')
	b.WriteString(p.Revision)
	b.WriteByte('|')
	b.WriteString(p.OutboundRevision)
	b.WriteByte('|')
	b.WriteString(strconv.FormatInt(group, 10))
	b.WriteByte('|')
	b.WriteString(service)
	b.WriteByte('|')
	b.WriteString(normHost)
	b.WriteByte('|')
	b.WriteString(strconv.FormatUint(uint64(qtype), 10))
	b.WriteByte('|')
	b.WriteString(strconv.FormatInt(edge, 10))
	b.WriteByte('|')
	b.WriteString(country)
	b.WriteByte('|')
	b.WriteString(subject)
	return b.String()
}
