// Package resolver sends DNS queries to upstream servers (plain, TLS or HTTPS) with failover
// and an answer cache. The DNS server uses it for names outside DNS groups, and the proxies use
// it to find the real address of a destination.
package resolver

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
)

// Upstream is one parsed upstream server.
type Upstream struct {
	Raw   string
	kind  string // udp, tcp, tls, https
	addr  string // host:port for udp/tcp/tls
	url   string // for https
	fails atomic.Int32
	last  atomic.Int64 // unix nanoseconds of the last failure
}

// down: failed 3 times in a row, the last time less than 30 seconds ago. After that the
// upstream gets one more chance at its place in the order, so a recovered server is used again.
func (u *Upstream) down() bool {
	return u.fails.Load() >= 3 && time.Since(time.Unix(0, u.last.Load())) < 30*time.Second
}

// ParseUpstream accepts 9.9.9.9, 9.9.9.9:53, udp://, tcp://, tls://host[:853], https://host/path.
func ParseUpstream(s string) (*Upstream, error) {
	s = strings.TrimSpace(s)
	u := &Upstream{Raw: s}
	switch {
	case strings.HasPrefix(s, "https://"):
		if _, err := url.Parse(s); err != nil {
			return nil, err
		}
		u.kind, u.url = "https", s
		return u, nil
	case strings.HasPrefix(s, "tls://"):
		u.kind, u.addr = "tls", withPort(strings.TrimPrefix(s, "tls://"), "853")
	case strings.HasPrefix(s, "tcp://"):
		u.kind, u.addr = "tcp", withPort(strings.TrimPrefix(s, "tcp://"), "53")
	case strings.HasPrefix(s, "udp://"):
		u.kind, u.addr = "udp", withPort(strings.TrimPrefix(s, "udp://"), "53")
	default:
		u.kind, u.addr = "udp", withPort(s, "53")
	}
	host, _, err := net.SplitHostPort(u.addr)
	if err != nil || host == "" {
		return nil, fmt.Errorf("bad upstream %q", s)
	}
	return u, nil
}

func withPort(h, port string) string {
	if _, _, err := net.SplitHostPort(h); err == nil {
		return h
	}
	if strings.Count(h, ":") > 1 && !strings.HasPrefix(h, "[") {
		return "[" + h + "]:" + port
	}
	return h + ":" + port
}

// Resolver queries upstreams in order, moving past ones that fail.
type Resolver struct {
	ups    []*Upstream
	cache  *Cache
	http   *http.Client
	dialer *net.Dialer
}

// New builds a resolver. cacheSize 0 disables the cache.
func New(upstreams []string, cacheSize int) (*Resolver, error) {
	r := &Resolver{dialer: &net.Dialer{Timeout: 3 * time.Second}}
	for _, s := range upstreams {
		if strings.TrimSpace(s) == "" {
			continue
		}
		u, err := ParseUpstream(s)
		if err != nil {
			return nil, err
		}
		r.ups = append(r.ups, u)
	}
	if len(r.ups) == 0 {
		u, _ := ParseUpstream("1.1.1.1")
		r.ups = append(r.ups, u)
	}
	if cacheSize > 0 {
		r.cache = NewCache(cacheSize)
	}
	r.http = &http.Client{
		Timeout: 4 * time.Second,
		Transport: &http.Transport{
			ForceAttemptHTTP2:   true,
			MaxIdleConnsPerHost: 8,
			IdleConnTimeout:     90 * time.Second,
			TLSHandshakeTimeout: 3 * time.Second,
			DialContext:         r.dialer.DialContext,
		},
	}
	return r, nil
}

// Upstreams returns the configured upstreams.
func (r *Resolver) Upstreams() []string {
	out := make([]string, len(r.ups))
	for i, u := range r.ups {
		out[i] = u.Raw
	}
	return out
}

// CacheLen is the number of cached answers.
func (r *Resolver) CacheLen() int {
	if r.cache == nil {
		return 0
	}
	return r.cache.Len()
}

// Flush empties the resolver cache.
func (r *Resolver) Flush() {
	if r != nil && r.cache != nil {
		r.cache.Flush()
	}
}

// Exchange answers q from the cache or the upstreams. cached reports a cache hit.
func (r *Resolver) Exchange(ctx context.Context, q *dns.Msg) (resp *dns.Msg, cached bool, err error) {
	if len(q.Question) != 1 {
		return nil, false, errors.New("one question expected")
	}
	cacheable := canCacheQuery(q)
	var key string
	if cacheable {
		key = cacheKey(q)
		if r.cache != nil {
			if m := r.cache.Get(key); m != nil {
				m.Id = q.Id
				return m, true, nil
			}
		}
	}
	out := q.Copy()
	out.Id = dns.Id()
	out.RecursionDesired = true
	if out.IsEdns0() == nil {
		out.SetEdns0(1232, false)
	}
	var last error
	// healthy upstreams first, in the configured order
	order := make([]*Upstream, 0, len(r.ups))
	for _, u := range r.ups {
		if !u.down() {
			order = append(order, u)
		}
	}
	for _, u := range r.ups {
		if u.down() {
			order = append(order, u)
		}
	}
	for _, u := range order {
		m, err := r.one(ctx, u, out)
		if err != nil {
			last = err
			u.last.Store(time.Now().UnixNano())
			if u.fails.Add(1) > 50 {
				u.fails.Store(3)
			}
			continue
		}
		u.fails.Store(0)
		m.Id = q.Id
		if cacheable && r.cache != nil && canCacheResponse(m) {
			r.cache.Put(key, m)
		}
		return m, false, nil
	}
	if last == nil {
		last = errors.New("no upstream")
	}
	return nil, false, last
}

func (r *Resolver) one(ctx context.Context, u *Upstream, q *dns.Msg) (*dns.Msg, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	switch u.kind {
	case "https":
		b, err := q.Pack()
		if err != nil {
			return nil, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.url, bytes.NewReader(b))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/dns-message")
		req.Header.Set("Accept", "application/dns-message")
		resp, err := r.http.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			return nil, fmt.Errorf("%s: %s", u.url, resp.Status)
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, 65535))
		if err != nil {
			return nil, err
		}
		m := new(dns.Msg)
		if err := m.Unpack(body); err != nil {
			return nil, err
		}
		return m, nil
	case "tls":
		host, _, _ := net.SplitHostPort(u.addr)
		c := &dns.Client{Net: "tcp-tls", Timeout: 3 * time.Second, TLSConfig: &tls.Config{ServerName: host}}
		m, _, err := c.ExchangeContext(ctx, q, u.addr)
		return m, err
	case "tcp":
		c := &dns.Client{Net: "tcp", Timeout: 3 * time.Second}
		m, _, err := c.ExchangeContext(ctx, q, u.addr)
		return m, err
	default:
		c := &dns.Client{Net: "udp", Timeout: 2 * time.Second, UDPSize: 1232}
		m, _, err := c.ExchangeContext(ctx, q, u.addr)
		if err == nil && m.Truncated {
			c = &dns.Client{Net: "tcp", Timeout: 3 * time.Second}
			m, _, err = c.ExchangeContext(ctx, q, u.addr)
		}
		return m, err
	}
}

// LookupIP returns the addresses of a name (A for v4, AAAA for v6).
func (r *Resolver) LookupIP(ctx context.Context, name string, v6 bool) ([]netip.Addr, error) {
	t := dns.TypeA
	if v6 {
		t = dns.TypeAAAA
	}
	q := new(dns.Msg)
	q.SetQuestion(dns.Fqdn(name), t)
	m, _, err := r.Exchange(ctx, q)
	if err != nil {
		return nil, err
	}
	if m.Rcode != dns.RcodeSuccess {
		return nil, fmt.Errorf("%s: %s", name, dns.RcodeToString[m.Rcode])
	}
	var out []netip.Addr
	for _, rr := range m.Answer {
		switch a := rr.(type) {
		case *dns.A:
			if ip, ok := netip.AddrFromSlice(a.A.To4()); ok {
				out = append(out, ip)
			}
		case *dns.AAAA:
			if ip, ok := netip.AddrFromSlice(a.AAAA); ok {
				out = append(out, ip)
			}
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%s: no address", name)
	}
	return out, nil
}

// ---- cache ----

type entry struct {
	msg    *dns.Msg
	stored time.Time
	expire time.Time
}

// Cache is a size-capped answer cache with TTL countdown.
type Cache struct {
	mu   sync.Mutex
	max  int
	m    map[string]*entry
	hits atomic.Int64
	miss atomic.Int64
}

func NewCache(max int) *Cache { return &Cache{max: max, m: map[string]*entry{}} }

func cacheKey(q *dns.Msg) string {
	qq := q.Question[0]
	do := false
	if o := q.IsEdns0(); o != nil {
		do = o.Do()
	}
	return fmt.Sprintf("%s|%d|%d|%t|%t", strings.ToLower(qq.Name), qq.Qtype, qq.Qclass, do, q.CheckingDisabled)
}

// canCacheQuery reports whether q can safely use the shared answer cache.
// Queries carrying EDNS0 options (such as ECS or DNS Cookies), non-OPT extra
// records (such as TSIG), non-zero EDNS versions, or non-standard opcodes
// bypass the shared cache so request-specific answers and echoed options
// never leak across clients.
func canCacheQuery(q *dns.Msg) bool {
	if q == nil || q.Opcode != dns.OpcodeQuery {
		return false
	}
	opts := 0
	for _, rr := range q.Extra {
		opt, ok := rr.(*dns.OPT)
		if !ok {
			return false
		}
		opts++
		if opts > 1 || opt.Version() != 0 || len(opt.Option) > 0 {
			return false
		}
	}
	return true
}

// canCacheResponse reports whether m is safe to store in the shared cache.
func canCacheResponse(m *dns.Msg) bool {
	if m == nil || m.Truncated || (m.Rcode != dns.RcodeSuccess && m.Rcode != dns.RcodeNameError) {
		return false
	}
	for _, rr := range m.Extra {
		switch x := rr.(type) {
		case *dns.OPT:
			for _, o := range x.Option {
				switch o.Option() {
				case dns.EDNS0SUBNET, dns.EDNS0COOKIE, dns.EDNS0NSID:
					return false
				}
			}
		case *dns.TSIG, *dns.SIG:
			return false
		}
	}
	return true
}

func minTTL(m *dns.Msg) uint32 {
	ttl := uint32(3600)
	n := 0
	for _, sec := range [][]dns.RR{m.Answer, m.Ns} {
		for _, rr := range sec {
			if rr.Header().Rrtype == dns.TypeOPT {
				continue
			}
			n++
			t := rr.Header().Ttl
			if rr.Header().Rrtype == dns.TypeSOA {
				if soa, ok := rr.(*dns.SOA); ok && soa.Minttl < t {
					t = soa.Minttl
				}
			}
			if t < ttl {
				ttl = t
			}
		}
	}
	if n == 0 {
		return 30
	}
	return ttl
}

func (c *Cache) Put(key string, m *dns.Msg) {
	ttl := minTTL(m)
	if ttl == 0 {
		return
	}
	now := time.Now()
	c.mu.Lock()
	if len(c.m) >= c.max {
		// drop about a tenth, expired first, then random entries
		n := 0
		for k, e := range c.m {
			if e.expire.Before(now) || rand.IntN(10) == 0 {
				delete(c.m, k)
				n++
			}
			if n > c.max/10 {
				break
			}
		}
	}
	c.m[key] = &entry{msg: m.Copy(), stored: now, expire: now.Add(time.Duration(ttl) * time.Second)}
	c.mu.Unlock()
}

func (c *Cache) Get(key string) *dns.Msg {
	c.mu.Lock()
	e := c.m[key]
	c.mu.Unlock()
	now := time.Now()
	if e == nil || e.expire.Before(now) {
		c.miss.Add(1)
		return nil
	}
	c.hits.Add(1)
	m := e.msg.Copy()
	age := uint32(now.Sub(e.stored).Seconds())
	for _, sec := range [][]dns.RR{m.Answer, m.Ns, m.Extra} {
		for _, rr := range sec {
			h := rr.Header()
			if h.Rrtype == dns.TypeOPT {
				continue
			}
			if h.Ttl > age {
				h.Ttl -= age
			} else {
				h.Ttl = 1
			}
		}
	}
	return m
}

func (c *Cache) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.m)
}

// HitRate returns hits and misses since start.
func (c *Cache) HitRate() (int64, int64) { return c.hits.Load(), c.miss.Load() }

// Flush empties the cache.
func (c *Cache) Flush() {
	c.mu.Lock()
	c.m = map[string]*entry{}
	c.mu.Unlock()
}
