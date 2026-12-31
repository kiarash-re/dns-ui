// Package dnssrv is the DNS server clients use. Names in a DNS group get the forward target's
// address (Layer 7) or a pool IP with a per-client mapping on the target (Layer 4); everything
// else is resolved through the upstreams.
package dnssrv

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/sync/singleflight"
	"golang.org/x/sys/unix"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/logs"
	"github.com/Sir-MmD/dns-ui/internal/packetway"
	"github.com/Sir-MmD/dns-ui/internal/resolver"
)

// Mapper installs a Layer 4 mapping (client -> real address of name) on a node.
type Mapper interface {
	MapL4(ctx context.Context, nodeID, groupID int64, pool, client netip.Addr, name string) error
}

// Country looks up a client's country.
type Country func(netip.Addr) string

type QueryCounterKey struct {
	Layer int
	Proto string
	Rcode int
}

// Server is the DNS server.
type Server struct {
	Affinity packetway.LeaseBook

	log         *slog.Logger
	logs        *logs.Logs
	onQuery     func(logs.Query)
	onFirstSeen func(int64)
	country     Country
	mapper      Mapper
	policy      atomic.Pointer[Policy]
	resolver    atomic.Pointer[resolver.Resolver]
	certs       func() *tls.Certificate
	learned     *LearnStore
	stopped     atomic.Bool

	mu         sync.Mutex
	servers    map[string][]*dns.Server
	doq        map[string]*doqListener
	running    bool
	started    time.Time
	status     []ListenerStatus
	recent     sync.Map // l4 mapping cache: mapKey -> mapSeen
	qCounters  sync.Map // QueryCounterKey -> *atomic.Int64
	cacheHits  atomic.Int64
	cacheTotal atomic.Int64
	stored     atomic.Int64
	total      atomic.Int64
	l4fail     atomic.Int64

	inflight      chan struct{} // queries being answered, to drop floods instead of piling up
	doqInflight   chan struct{} // dedicated sub-cap so stalled DoQ streams cannot starve UDP/TCP/DoT
	mapSem        chan struct{} // Layer 4 mappings being installed
	mapRate       rateGate      // new Layer 4 mappings per second
	mapFlight     singleflight.Group
	mapGeneration atomic.Uint64
	rrl           rrl
	admission     admissionState
}

type mapKey struct {
	generation uint64
	node       int64
	group      int64
	client     netip.Addr
}

type mapSeen struct {
	name string
	at   time.Time
}

// ListenerStatus reports one listener.
type ListenerStatus struct {
	Proto string `json:"proto"`
	Addr  string `json:"addr"`
	Up    bool   `json:"up"`
	Error string `json:"error,omitempty"`
}

// New creates a stopped server.
func New(log *slog.Logger, lg *logs.Logs, country Country, mapper Mapper, certs func() *tls.Certificate) *Server {
	s := &Server{log: log, logs: lg, country: country, mapper: mapper, certs: certs,
		learned:  NewLearnStore(6 * time.Hour),
		inflight: make(chan struct{}, 4096), doqInflight: make(chan struct{}, 512), mapSem: make(chan struct{}, 16),
		mapRate: rateGate{rate: 200, burst: 1000}}
	s.policy.Store(NewPolicy())
	r, _ := resolver.New(nil, 20000)
	s.resolver.Store(r)
	return s
}

// SetOnLearn registers a callback invoked asynchronously when a client IP is learned.
func (s *Server) SetOnLearn(fn func(clientID int64, ip netip.Addr)) { s.learned.SetOnChange(fn) }

// SetOnLearnRefresh registers a periodic heartbeat callback when a learned IP is refreshed.
func (s *Server) SetOnLearnRefresh(fn func(clientID int64, ip netip.Addr)) {
	s.learned.SetOnRefresh(fn)
}

// PruneLearned removes expired entries and entries for deleted clients.
func (s *Server) PruneLearned(validIDs map[int64]bool) { s.learned.Prune(validIDs) }

// UpdateClients updates compiled client rules and clears cached L4 mapping markers so
// re-enabled or reassigned clients immediately re-install nftables DNAT rules.
func (s *Server) UpdateClients(upsert []ClientUpdate, remove []int64) {
	if p := s.policy.Load(); p != nil {
		p.UpdateClients(upsert, remove)
	}
	s.mapGeneration.Add(1)
	s.recent.Clear()
}

// SetOnLearnReassign reports the client that lost an IP when it was assigned to someone else.
func (s *Server) SetOnLearnReassign(fn func(oldClientID int64)) { s.learned.SetOnReassign(fn) }

// SetLearnTTL updates the auto-learn TTL for newly learned client IPs.
func (s *Server) SetLearnTTL(ttl time.Duration) { s.learned.SetTTL(ttl) }

// RecordLearned manually records a learned IP for a client (e.g. relayed from an edge node).
func (s *Server) RecordLearned(clientID int64, maxDevices int, ip netip.Addr) bool {
	return s.learned.Record(clientID, maxDevices, ip)
}

// LearnedIPs returns unexpired auto-learned IPs for a client.
func (s *Server) LearnedIPs(clientID int64) []netip.Addr { return s.learned.ActiveIPs(clientID) }

// AllLearned returns a copy of all unexpired auto-learned IPs per client.
func (s *Server) AllLearned() map[int64][]netip.Addr { return s.learned.AllActive() }

// LearnedCount returns the number of unexpired auto-learned IPs for a client.
func (s *Server) LearnedCount(clientID int64) int { return s.learned.Count(clientID) }

// ClientForIP finds the client rule for an IP, checking static policy entries first
// and then auto-learned IPs when whitelist mode is enabled.
func (s *Server) ClientForIP(a netip.Addr) (*ClientRule, bool) {
	p := s.policy.Load()
	if p == nil {
		return nil, false
	}
	if cl, ok := p.Client(a); ok || cl != nil {
		return cl, ok
	}
	if p.Whitelist {
		if cid, has := s.learned.ClientID(a); has {
			return p.ClientByID(cid)
		}
	}
	return nil, false
}

// SetOnQuery registers an optional callback invoked for every answered DNS query (used by DNS Edge nodes).
func (s *Server) SetOnQuery(fn func(logs.Query)) { s.onQuery = fn }

// SetOnFirstSeen registers an optional callback invoked asynchronously the first time an on_hold client queries DNS.
func (s *Server) SetOnFirstSeen(fn func(clientID int64)) { s.onFirstSeen = fn }

func (s *Server) recordQueryCounter(layer int, proto string, rcode int, cached bool) {
	if proto == "" {
		proto = "udp"
	}
	k := QueryCounterKey{Layer: layer, Proto: proto, Rcode: rcode}
	if v, ok := s.qCounters.Load(k); ok {
		v.(*atomic.Int64).Add(1)
	} else {
		c := &atomic.Int64{}
		actual, _ := s.qCounters.LoadOrStore(k, c)
		actual.(*atomic.Int64).Add(1)
	}
	if layer == logs.Direct {
		s.cacheTotal.Add(1)
		if cached {
			s.cacheHits.Add(1)
		}
	}
}

// QueryCounters returns a snapshot of query counts by (layer, proto, rcode).
func (s *Server) QueryCounters() map[QueryCounterKey]int64 {
	out := map[QueryCounterKey]int64{}
	s.qCounters.Range(func(k, v any) bool {
		out[k.(QueryCounterKey)] = v.(*atomic.Int64).Load()
		return true
	})
	return out
}

// CacheHitRatio returns the upstream cache hit ratio in [0, 1].
func (s *Server) CacheHitRatio() float64 {
	tot := s.cacheTotal.Load()
	if tot <= 0 {
		return 0
	}
	return float64(s.cacheHits.Load()) / float64(tot)
}

// SetPolicy swaps the policy (groups, targets, clients) live.
func (s *Server) SetPolicy(p *Policy) {
	revisions := map[int64]string{}
	var leases []packetway.Lease
	if p != nil {
		for id, g := range p.Groups {
			if g != nil && g.Packetway != nil && len(g.Packetway.Seed) > 0 {
				revisions[id] = g.Packetway.OutboundRevision
				leases = append(leases, g.Packetway.Leases...)
			}
		}
	}
	s.Affinity.Configure(revisions, leases, time.Now())
	s.policy.Store(p)
	s.mapGeneration.Add(1)
	s.recent.Clear()
}

// Policy returns the policy in use.
func (s *Server) Policy() *Policy { return s.policy.Load() }

// SetResolver swaps the upstream resolver live.
func (s *Server) SetResolver(r *resolver.Resolver) { s.resolver.Store(r) }

// Resolver returns the resolver in use.
func (s *Server) Resolver() *resolver.Resolver { return s.resolver.Load() }

// Running reports whether the listeners are up and since when.
func (s *Server) Running() (bool, time.Time, []ListenerStatus) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.running, s.started, append([]ListenerStatus(nil), s.status...)
}

// Total is the number of queries answered since start.
func (s *Server) Total() int64 { return s.total.Load() }

// Start opens the enabled listeners (DoH is served by the panel web server, not here).
func (s *Server) Start(cfg config.DNS) error {
	return s.StartWithCommit(cfg, nil)
}

// StartWithCommit reuses unchanged sockets and discards newly opened sockets
// if another bind or the companion DoH deployment fails.
func (s *Server) StartWithCommit(cfg config.DNS, commit func() error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := config.ValidateQUICListeners(cfg.Listeners); err != nil {
		return err
	}
	next := map[string][]*dns.Server{}
	nextDoQ := map[string]*doqListener{}
	var startupErrors []error
	var status []ListenerStatus
	var opened []*dns.Server
	committed := false
	defer func() {
		if !committed {
			for key, ln := range nextDoQ {
				if s.doq[key] == nil {
					ln.Close()
				}
			}
			for _, srv := range opened {
				srv.Shutdown()
			}
		}
	}()
	for _, l := range cfg.Listeners {
		if !l.Enabled || l.Proto == "doh" {
			continue
		}
		addr := hostPort(l.IP, l.EdgePort())
		key := l.Proto + " " + addr
		var err error
		if l.Proto == "doq" {
			ln := s.doq[addr]
			if ln == nil {
				ln, err = s.listenDoQ(addr)
			}
			if err == nil {
				nextDoQ[addr] = ln
			}
		} else {
			if a, err := netip.ParseAddr(strings.TrimSpace(l.IP)); err == nil && a.Is6() {
				continue
			}
			if next[key] != nil {
				return fmt.Errorf("duplicate listener %s", key)
			}
			srvs := s.servers[key]
			if srvs == nil {
				srvs, err = s.listenAll(l.Proto, l.IP, l.Port)
				opened = append(opened, srvs...)
			}
			if err == nil {
				next[key] = srvs
			}
		}
		if err != nil {
			if len(s.servers)+len(s.doq) > 0 || commit != nil {
				return fmt.Errorf("%s: %w", key, err)
			}
			// At initial startup keep available plain DNS even if a separate listener fails.
			status = append(status, ListenerStatus{Proto: l.Proto, Addr: addr, Error: err.Error()})
			startupErrors = append(startupErrors, fmt.Errorf("%s: %w", key, err))
			continue
		}
		status = append(status, ListenerStatus{Proto: l.Proto, Addr: addr, Up: true})
	}
	if commit != nil {
		if err := commit(); err != nil {
			return err
		}
	}
	committed = true
	for key, set := range s.servers {
		if next[key] == nil {
			for _, srv := range set {
				srv.Shutdown()
			}
		}
	}
	for addr, ln := range s.doq {
		if nextDoQ[addr] == nil {
			ln.Close()
		}
	}
	s.servers, s.doq, s.status = next, nextDoQ, status
	s.stopped.Store(false)
	s.running = len(next)+len(nextDoQ) > 0
	s.started = time.Now()
	return errors.Join(startupErrors...)
}

func hostPort(ip string, port int) string {
	if ip == "" {
		ip = "0.0.0.0"
	}
	return net.JoinHostPort(ip, fmt.Sprint(port))
}

// listenAll opens an IPv4-only listener on ip:port. When the wildcard address is taken on part of the
// machine (systemd-resolved keeps 127.0.0.53:53), it listens on every other IPv4 address instead.
func (s *Server) listenAll(proto, ip string, port int) ([]*dns.Server, error) {
	if ipStr := strings.TrimSpace(ip); ipStr != "" {
		if a, err := netip.ParseAddr(ipStr); err == nil && a.Is6() {
			return nil, errors.New("IPv6 DNS listeners are disabled (IPv4-only)")
		}
	}
	srv, err := s.listen(proto, hostPort(ip, port))
	if err == nil {
		return []*dns.Server{srv}, nil
	}
	if port != 53 || !(ip == "" || ip == "0.0.0.0") || !errors.Is(err, syscall.EADDRINUSE) {
		return nil, err
	}
	var out []*dns.Server
	for _, a := range localAddrs() {
		one, e := s.listen(proto, net.JoinHostPort(a.String(), fmt.Sprint(port)))
		if e != nil {
			continue
		}
		out = append(out, one)
	}
	if len(out) == 0 {
		return nil, err
	}
	s.log.Info("listening per address because the wildcard address is busy", "proto", proto, "port", port, "addresses", len(out))
	return out, nil
}

func localAddrs() []netip.Addr {
	var out []netip.Addr
	ifs, _ := net.Interfaces()
	for _, i := range ifs {
		addrs, _ := i.Addrs()
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok {
				if ip, ok := netip.AddrFromSlice(n.IP); ok {
					ip = ip.Unmap()
					if !ip.Is4() || ip.IsLinkLocalUnicast() {
						continue
					}
					out = append(out, ip)
				}
			}
		}
	}
	return out
}

// reuse lets the listener share port 53 with systemd-resolved's stub on 127.0.0.53.
func reuse(network, address string, c syscall.RawConn) error {
	var err error
	c.Control(func(fd uintptr) {
		err = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1)
	})
	return err
}

func (s *Server) listen(proto, addr string) (*dns.Server, error) {
	lc := net.ListenConfig{Control: reuse}
	h := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) { s.serve(w, r, proto) })
	var srv *dns.Server
	switch proto {
	case "udp":
		pc, err := lc.ListenPacket(context.Background(), "udp4", addr)
		if err != nil {
			return nil, err
		}
		srv = &dns.Server{PacketConn: pc, Handler: h, UDPSize: 65535}
	case "tcp":
		ln, err := lc.Listen(context.Background(), "tcp4", addr)
		if err != nil {
			return nil, err
		}
		srv = &dns.Server{Listener: ln, Handler: h, ReadTimeout: 10 * time.Second}
	case "dot":
		if s.certs == nil || s.certs() == nil {
			return nil, errors.New("needs a panel certificate (Settings > SSL)")
		}
		ln, err := lc.Listen(context.Background(), "tcp4", addr)
		if err != nil {
			return nil, err
		}
		tl := tls.NewListener(ln, &tls.Config{GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return s.certs(), nil }, MinVersion: tls.VersionTLS12})
		srv = &dns.Server{Listener: tl, Net: "tcp-tls", Handler: h, ReadTimeout: 10 * time.Second}
	default:
		return nil, fmt.Errorf("unknown protocol %q", proto)
	}
	started := make(chan error, 1)
	srv.NotifyStartedFunc = func() { started <- nil }
	go func() {
		if err := srv.ActivateAndServe(); err != nil {
			select {
			case started <- err:
			default:
			}
		}
	}()
	select {
	case err := <-started:
		if err != nil {
			return nil, err
		}
	case <-time.After(3 * time.Second):
		return nil, errors.New("listener did not start")
	}
	return srv, nil
}

// Stop closes every listener.
func (s *Server) Stop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stopped.Store(true)
	for _, set := range s.servers {
		for _, srv := range set {
			srv.Shutdown()
		}
	}
	s.servers = nil
	for _, ln := range s.doq {
		ln.Close()
	}
	s.doq = nil
	s.running = false
	for i := range s.status {
		s.status[i].Up = false
	}
}

func remoteAddr(w dns.ResponseWriter) netip.Addr {
	switch a := w.RemoteAddr().(type) {
	case *net.UDPAddr:
		ip, _ := netip.AddrFromSlice(a.IP)
		return ip.Unmap()
	case *net.TCPAddr:
		ip, _ := netip.AddrFromSlice(a.IP)
		return ip.Unmap()
	}
	return netip.Addr{}
}

// ExtractDoTToken extracts a single-label client auth token from a DoT TLS SNI
// of the form "<token>.<domain>".
func ExtractDoTToken(sni, domain string) string {
	domain = strings.ToLower(strings.TrimSpace(domain))
	if domain == "" {
		return ""
	}
	sni = strings.ToLower(strings.TrimSpace(sni))
	suffix := "." + domain
	if !strings.HasSuffix(sni, suffix) {
		return ""
	}
	prefix := strings.TrimSuffix(sni, suffix)
	if prefix == "" || strings.Contains(prefix, ".") {
		return ""
	}
	return prefix
}

func (s *Server) serve(w dns.ResponseWriter, r *dns.Msg, proto string) {
	select {
	case s.inflight <- struct{}{}:
		defer func() { <-s.inflight }()
	default:
		return // overloaded: drop it, the client asks again
	}
	client := remoteAddr(w)
	var token string
	if proto == "dot" {
		if cs, ok := w.(dns.ConnectionStater); ok && cs.ConnectionState() != nil {
			if p := s.policy.Load(); p != nil {
				token = ExtractDoTToken(cs.ConnectionState().ServerName, p.Domain)
			}
		}
	}
	resp := s.AnswerWithToken(context.Background(), r, client, proto, token)
	if resp == nil {
		return
	}
	if proto == "udp" {
		size := 512
		if o := r.IsEdns0(); o != nil && int(o.UDPSize()) > size {
			size = int(o.UDPSize())
		}
		if size > maxUDP {
			size = maxUDP
		}
		if len(r.Question) == 1 {
			if send, slip := s.rrl.check(client, r.Question[0]); !send {
				if !slip {
					return
				}
				m := new(dns.Msg)
				m.SetReply(r)
				m.Truncated = true
				resp = m
			}
		}
		resp.Truncate(size)
	}
	w.WriteMsg(resp)
}

// mapL4 installs a Layer 4 mapping, with a limit on how many start each second and run at
// once, so a flood of spoofed queries cannot queue up without end.
func (s *Server) mapL4(ctx context.Context, k mapKey, pool netip.Addr, name string) error {
	key := fmt.Sprintf("%d|%d|%d|%s|%s", k.generation, k.node, k.group, k.client, name)
	_, err, _ := s.mapFlight.Do(key, func() (any, error) {
		if !s.mapRate.allow() {
			return nil, errors.New("too many new Layer 4 mappings, try again")
		}
		mctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		select {
		case s.mapSem <- struct{}{}:
			defer func() { <-s.mapSem }()
		case <-mctx.Done():
			return nil, mctx.Err()
		}
		if k.generation != s.mapGeneration.Load() {
			return nil, errors.New("Layer 4 policy changed while waiting")
		}
		return nil, s.mapper.MapL4(mctx, k.node, k.group, pool, k.client, name)
	})
	return err
}

// remember stores a mapping in the cache and now and then drops old ones.
func (s *Server) remember(key mapKey, name string) {
	now := time.Now()
	s.recent.Store(key, mapSeen{name, now})
	if s.stored.Add(1)%4096 == 0 {
		s.recent.Range(func(k, v any) bool {
			if now.Sub(v.(mapSeen).at) > 2*time.Minute {
				s.recent.Delete(k)
			}
			return true
		})
	}
}

// Answer builds the reply to one query from a client. It is shared by every listener.
func (s *Server) Answer(ctx context.Context, r *dns.Msg, client netip.Addr, proto string) *dns.Msg {
	return s.AnswerWithToken(ctx, r, client, proto, "")
}

// AnswerWithToken builds the reply to one query, optionally authenticating the client by token.
func (s *Server) AnswerWithToken(ctx context.Context, r *dns.Msg, client netip.Addr, proto, token string) *dns.Msg {
	client = client.Unmap()
	if m, ok := s.AnswerSyntheticProbe(ctx, r, client, proto); ok {
		return m
	}
	if !s.admitToken(client, proto, token) {
		if proto == "udp" || r == nil {
			return nil
		}
		m := new(dns.Msg)
		m.SetRcode(r, dns.RcodeRefused)
		return m
	}
	m, _, _ := s.answerWithToken(ctx, r, client, proto, token, true)
	return m
}

// Lookup runs a diagnostic DNS lookup without recording it in query logs or mutating L4 mappings.
func (s *Server) Lookup(ctx context.Context, name string, qtype uint16, client netip.Addr) (*dns.Msg, *GroupRule, int64, int64) {
	start := time.Now()
	if qtype == 0 {
		qtype = dns.TypeA
	}
	q := new(dns.Msg)
	q.SetQuestion(dns.Fqdn(strings.TrimSpace(name)), qtype)
	m, g, nodeID := s.answerWithToken(ctx, q, client, "diag", "", false)
	return m, g, nodeID, time.Since(start).Milliseconds()
}

func (s *Server) answerWithToken(ctx context.Context, r *dns.Msg, client netip.Addr, proto, token string, record bool) (*dns.Msg, *GroupRule, int64) {
	if r == nil {
		return nil, nil, 0
	}
	if len(r.Question) != 1 || r.Response {
		m := new(dns.Msg)
		m.SetRcode(r, dns.RcodeFormatError)
		return m, nil, 0
	}
	start := time.Now()
	if record {
		s.total.Add(1)
	}
	q := r.Question[0]
	generation := s.mapGeneration.Load()
	p := s.policy.Load()
	entry := logs.Query{TS: start.UnixMilli(), Client: client.String(), Name: strings.TrimSuffix(strings.ToLower(q.Name), "."), Type: q.Qtype, Proto: proto}
	if s.country != nil && client.IsValid() {
		entry.CC = s.country(client)
	}
	if record {
		defer func() {
			entry.MS = int(time.Since(start).Milliseconds())
			s.recordQueryCounter(entry.Layer, entry.Proto, entry.Rcode, entry.Cache)
			if s.logs != nil {
				s.logs.AddQuery(entry)
			}
			if s.onQuery != nil {
				s.onQuery(entry)
			}
		}()
	}

	var cl *ClientRule
	var ok bool
	if token != "" {
		cl, ok = p.ClientByToken(token)
		if !ok {
			m := new(dns.Msg)
			m.SetRcode(r, dns.RcodeRefused)
			entry.Rcode = dns.RcodeRefused
			return m, nil, 0
		}
		s.learned.Record(cl.ID, cl.MaxDevices, client)
	} else {
		cl, ok = s.ClientForIP(client)
		if !ok {
			m := new(dns.Msg)
			m.SetRcode(r, dns.RcodeRefused)
			entry.Rcode = dns.RcodeRefused
			return m, nil, 0
		}
	}
	if record && cl != nil && cl.OnHold.CompareAndSwap(true, false) {
		if fn := s.onFirstSeen; fn != nil {
			go fn(cl.ID)
		}
	}

	if gid := p.Matcher.Match(q.Name); gid != 0 && cl.Allows(gid) {
		if g := p.Groups[gid]; g != nil {
			if m, handled := s.group(ctx, r, p, g, cl.identity(), client, &entry, record, generation); handled {
				return m, g, entry.NodeID
			}
		}
	}

	m, cached, err := s.resolver.Load().Exchange(ctx, r)
	if err != nil {
		m = new(dns.Msg)
		m.SetRcode(r, dns.RcodeServerFailure)
		entry.Rcode = dns.RcodeServerFailure
		entry.Answer = "upstream failed"
		return m, nil, 0
	}
	m.RecursionAvailable = true
	entry.Cache = cached
	entry.Rcode = m.Rcode
	entry.Answer = firstAnswer(m)
	return m, nil, 0
}

// group answers a name that belongs to a DNS group. handled=false sends it upstream.
func (s *Server) group(ctx context.Context, r *dns.Msg, p *Policy, g *GroupRule, clientID int64, client netip.Addr, e *logs.Query, doMap bool, generation uint64) (*dns.Msg, bool) {
	q := r.Question[0]
	var leases *packetway.LeaseBook
	if doMap {
		leases = &s.Affinity
	}
	t := g.pickForIdentity(p.Targets, q.Qtype, q.Name, clientID, client, time.Now(), leases)
	if t == nil && g.Packetway != nil {
		m := new(dns.Msg)
		m.SetRcode(r, dns.RcodeServerFailure)
		e.GroupID, e.Layer, e.Rcode = g.ID, g.Layer, dns.RcodeServerFailure
		return m, true
	}
	if t == nil {
		return nil, false
	}
	e.GroupID, e.NodeID, e.Layer = g.ID, t.NodeID, g.Layer
	m := new(dns.Msg)
	m.SetReply(r)
	m.RecursionAvailable = true
	m.Authoritative = false
	hdr := dns.RR_Header{Name: q.Name, Class: dns.ClassINET, Ttl: p.TTL}
	switch q.Qtype {
	case dns.TypeA:
		var ip netip.Addr
		if g.Layer == logs.L4 {
			ip = g.Pool
			hdr.Ttl = 30
			if doMap && s.mapper != nil && client.Is4() {
				// one mapping per client and group: a name of the group other than the last
				// one looked up must re-point it
				key, name := mapKey{generation: generation, node: t.NodeID, group: g.ID, client: client}, strings.ToLower(strings.TrimSuffix(q.Name, "."))
				if v, ok := s.recent.Load(key); !ok || v.(mapSeen).name != name || time.Since(v.(mapSeen).at) > 60*time.Second {
					if err := s.mapL4(ctx, key, g.Pool, name); err != nil {
						s.l4fail.Add(1)
						s.log.Warn("l4 mapping failed", "group", g.Name, "client", client, "name", q.Name, "err", err)
						m.Rcode = dns.RcodeServerFailure
						e.Rcode = dns.RcodeServerFailure
						e.Answer = "mapping failed"
						return m, true
					}
					s.remember(key, name)
				}
				// Old lookup completions cannot authorize an answer or populate the
				// next generation's singleflight/cache, even after an A -> B -> A move.
				if generation != s.mapGeneration.Load() {
					s.recent.Delete(key)
					m.Rcode, e.Rcode, e.Answer = dns.RcodeServerFailure, dns.RcodeServerFailure, "mapping policy changed"
					return m, true
				}
			}
		} else {
			ip = t.Addr4
		}
		if ip.IsValid() && ip.Is4() {
			hdr.Rrtype = dns.TypeA
			m.Answer = append(m.Answer, &dns.A{Hdr: hdr, A: ip.AsSlice()})
			e.Answer = ip.String()
		}
	case dns.TypeAAAA:
		// Proxied groups are IPv4-only: return empty NOERROR so clients use IPv4 A records.
		// DIRECT domains bypass group() and continue receiving normal upstream responses.
	case dns.TypeHTTPS, dns.TypeSVCB:
		// HTTPS records carry the real addresses (ipv4hint) and ECH keys: answer with none.
	default:
		return nil, false
	}
	return m, true
}

func firstAnswer(m *dns.Msg) string {
	for _, rr := range m.Answer {
		switch a := rr.(type) {
		case *dns.A:
			return a.A.String()
		case *dns.AAAA:
			return a.AAAA.String()
		}
	}
	for _, rr := range m.Answer {
		if c, ok := rr.(*dns.CNAME); ok {
			return strings.TrimSuffix(c.Target, ".")
		}
	}
	if m.Rcode != dns.RcodeSuccess {
		return dns.RcodeToString[m.Rcode]
	}
	return ""
}

// ServeDoH handles DNS over HTTPS (RFC 8484, GET and POST) for the panel web server.
func (s *Server) ServeDoH(w http.ResponseWriter, r *http.Request, client netip.Addr) {
	s.ServeDoHWithToken(w, r, client, "")
}

// ServeDoHWithToken handles DNS over HTTPS with an optional per-client auth token.
func (s *Server) ServeDoHWithToken(w http.ResponseWriter, r *http.Request, client netip.Addr, token string) {
	select {
	case s.inflight <- struct{}{}:
		defer func() { <-s.inflight }()
	default:
		http.Error(w, "service unavailable", http.StatusServiceUnavailable)
		return
	}
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(5 * time.Second))
	_ = rc.SetWriteDeadline(time.Now().Add(10 * time.Second))

	var raw []byte
	var err error
	switch r.Method {
	case http.MethodGet:
		raw, err = base64.RawURLEncoding.DecodeString(r.URL.Query().Get("dns"))
	case http.MethodPost:
		raw, err = io.ReadAll(io.LimitReader(r.Body, 65535))
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err != nil || len(raw) == 0 {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	q := new(dns.Msg)
	if err := q.Unpack(raw); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if s.Policy() == nil || s.stopped.Load() {
		http.Error(w, "dns server stopped", http.StatusServiceUnavailable)
		return
	}
	m, synthetic := s.AnswerSyntheticProbe(r.Context(), q, client.Unmap(), "doh")
	if !synthetic && !s.admitToken(client, "doh", token) {
		http.Error(w, "too many requests", http.StatusTooManyRequests)
		return
	}
	if !synthetic {
		m, _, _ = s.answerWithToken(r.Context(), q, client.Unmap(), "doh", token, true)
	}
	b, err := m.Pack()
	if err != nil {
		http.Error(w, "server error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/dns-message")
	w.Header().Set("Cache-Control", "max-age=0")
	w.Write(b)
}
