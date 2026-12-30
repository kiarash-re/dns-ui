package engine

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/sys/unix"

	"github.com/Sir-MmD/dns-ui/internal/logs"
)

// Failure stages describe the terminal L7 failure without logging raw errors.
const (
	FailStageDNSTimeout         = "dns_timeout"
	FailStageDNSLookupFailed    = "dns_lookup_failed"
	FailStageDNSRcodeFailed     = "dns_rcode_failed"
	FailStageNoUsableIP         = "no_usable_ip"
	FailStageDestRejected       = "dest_rejected"
	FailStageTCPDialTimeout     = "tcp_dial_timeout"
	FailStageTCPDialFailed      = "tcp_dial_failed"
	FailStageInitialWriteFailed = "initial_write_failed"
	FailStageXrayDialFailed     = "xray_dial_failed"
	FailStageWTDialFailed       = "wt_dial_failed"
)

func isL7Timeout(err error) bool {
	var ne net.Error
	return errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout())
}

func classifyDNSFailStage(err error) string {
	if err == nil {
		return FailStageNoUsableIP
	}
	if isL7Timeout(err) {
		return FailStageDNSTimeout
	}
	// Resolver.LookupIP reports untyped "<name>: <rcode>" or "<name>: no address".
	reason := err.Error()
	if i := strings.LastIndex(reason, ": "); i >= 0 {
		reason = reason[i+2:]
	}
	if reason == "no address" {
		return FailStageNoUsableIP
	}
	if code, ok := dns.StringToRcode[reason]; ok && code != dns.RcodeSuccess {
		return FailStageDNSRcodeFailed
	}
	return FailStageDNSLookupFailed
}

func classifyDialFailStage(err error) string {
	if isL7Timeout(err) {
		return FailStageTCPDialTimeout
	}
	return FailStageTCPDialFailed
}

// ActiveL7Conn summarizes currently open Layer 7 connections for one client/host/port/group tuple.
type ActiveL7Conn struct {
	Client  string `json:"client"`
	Host    string `json:"host"`
	Port    int    `json:"port"`
	GroupID int64  `json:"group_id,omitempty"`
	Started int64  `json:"started"` // unix ms (earliest open conn for this key)
	Count   int    `json:"count"`
}

type activeL7Entry struct {
	client  string
	host    string
	port    int
	groupID int64
	started int64
}

type activeL7Key struct {
	client  string
	host    string
	port    int
	groupID int64
}

func (e *Engine) trackActiveL7(client, host string, port int, groupID int64) func() {
	now := time.Now().UnixMilli()
	e.activeL7Mu.Lock()
	if e.activeL7 == nil {
		e.activeL7 = make(map[uint64]activeL7Entry)
	}
	e.activeL7Seq++
	id := e.activeL7Seq
	e.activeL7[id] = activeL7Entry{
		client:  client,
		host:    host,
		port:    port,
		groupID: groupID,
		started: now,
	}
	e.activeL7Mu.Unlock()

	var once sync.Once
	return func() {
		once.Do(func() {
			e.activeL7Mu.Lock()
			delete(e.activeL7, id)
			e.activeL7Mu.Unlock()
		})
	}
}

// ActiveL7Snapshot returns a sorted snapshot of currently open Layer 7 connections.
// If clientFilter is non-empty, only connections from that client IP are returned.
func (e *Engine) ActiveL7Snapshot(clientFilter string) []ActiveL7Conn {
	e.activeL7Mu.Lock()
	agg := make(map[activeL7Key]*ActiveL7Conn, len(e.activeL7))
	for _, entry := range e.activeL7 {
		if clientFilter != "" && entry.client != clientFilter {
			continue
		}
		k := activeL7Key{
			client:  entry.client,
			host:    entry.host,
			port:    entry.port,
			groupID: entry.groupID,
		}
		if cur, ok := agg[k]; ok {
			cur.Count++
			if entry.started < cur.Started {
				cur.Started = entry.started
			}
		} else {
			agg[k] = &ActiveL7Conn{
				Client:  entry.client,
				Host:    entry.host,
				Port:    entry.port,
				GroupID: entry.groupID,
				Started: entry.started,
				Count:   1,
			}
		}
	}
	e.activeL7Mu.Unlock()

	out := make([]ActiveL7Conn, 0, len(agg))
	for _, item := range agg {
		out = append(out, *item)
	}
	slices.SortFunc(out, func(a, b ActiveL7Conn) int {
		if c := cmp.Compare(a.Client, b.Client); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Host, b.Host); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Port, b.Port); c != 0 {
			return c
		}
		return cmp.Compare(a.GroupID, b.GroupID)
	})
	return out
}

var copyBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 32<<10)
		return &b
	},
}

// setL7 starts or stops the Layer 7 listeners (TCP 443 for TLS, TCP 80 for HTTP).
func (e *Engine) setL7(on bool) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if on && len(e.l7ln) == 2 {
		return nil
	}
	for _, ln := range e.l7ln {
		ln.Close()
	}
	e.l7ln = nil
	if !on {
		return nil
	}
	lc := net.ListenConfig{Control: func(network, address string, c syscall.RawConn) error {
		var err error
		c.Control(func(fd uintptr) { err = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1) })
		return err
	}}
	var errs []error
	for i, port := range e.l7Ports {
		ln, err := lc.Listen(context.Background(), "tcp", ":"+strconv.Itoa(port))
		if err != nil {
			errs = append(errs, fmt.Errorf("layer 7 port %d: %w", port, err))
			continue
		}
		e.l7ln = append(e.l7ln, ln)
		tlsPort := i == 0
		go e.accept(ln, tlsPort)
	}
	return errors.Join(errs...)
}

func (e *Engine) accept(ln net.Listener, tlsPort bool) {
	wait := 5 * time.Millisecond
	for {
		c, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			// out of file descriptors or memory: wait and try again rather than stop for good
			time.Sleep(wait)
			if wait < time.Second {
				wait *= 2
			}
			continue
		}
		wait = 5 * time.Millisecond
		go e.handle(c, tlsPort)
	}
}

func addrOf(a net.Addr) netip.Addr {
	if t, ok := a.(*net.TCPAddr); ok {
		ip, _ := netip.AddrFromSlice(t.IP)
		return ip.Unmap()
	}
	return netip.Addr{}
}

func (e *Engine) handle(c net.Conn, tlsPort bool) {
	defer c.Close()
	start := time.Now()
	client := addrOf(c.RemoteAddr())
	port := 443
	if !tlsPort {
		port = 80
	}
	ev := logs.Conn{TS: start.UnixMilli(), Layer: logs.L7, Client: client.String(), Port: port, Proto: "tcp", NodeID: e.Config().NodeID}
	synthetic := false
	finish := func(result string) {
		ev.End = time.Now().UnixMilli()
		ev.Result = result
		if e.events != nil && !synthetic {
			e.events(ev)
		}
	}

	c.SetReadDeadline(time.Now().Add(10 * time.Second))
	var head []byte
	var name, path string
	var err error
	if tlsPort {
		head, name, err = readClientHello(c)
	} else {
		head, name, path, err = readHTTPHost(c)
	}
	c.SetReadDeadline(time.Time{})
	if err != nil || name == "" {
		// scanners and broken clients: not worth a log line each
		return
	}
	ev.Dest = name

	// HTTP-01 challenges for the panel's own certificate
	if !tlsPort && e.acme != nil {
		if body, ok := e.acme(name, path); ok {
			fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: close\r\n\r\n", len(body))
			c.Write(body)
			return
		}
	}

	cfg := e.cfg.Load()
	synthetic = tlsPort && syntheticConnection(cfg.cfg.ProbeAccounting, head, name, client, start)
	gid := cfg.matcher.Match(name)
	ev.GroupID = gid
	cl, ok := cfg.client(client)
	if cl != nil {
		ev.ClientID = cl.ID
	}
	allowed := gid != 0 && ok && cl.allows(gid)
	if cfg.trusted[client] {
		allowed = true // the panel itself, for example Telegram through this node
	}
	if !allowed {
		finish("refused")
		return
	}

	var up net.Conn
	g := cfg.groups[gid]
	useWT := g != nil && g.WTTunnelID > 0
	useXray := !useWT && g != nil && g.XrayOutbound != "" && cfg.cfg.XrayEnabled && e.xrayDial != nil
	if useWT {
		ev.OutboundTag = g.wtTag()
	}
	if useXray {
		dctx, dcancel := context.WithTimeout(context.Background(), 10*time.Second)
		var outbound string
		up, outbound, err = e.xrayDial(dctx, g.XrayOutbound, net.JoinHostPort(name, strconv.Itoa(port)))
		dcancel()
		if err != nil {
			if cfg.cfg.XrayKillSwitch {
				ev.FailStage = FailStageXrayDialFailed
				finish("failed")
				return
			}
			// Fall back to direct dial when kill switch is off.
			up = nil
		} else {
			ev.ViaXray, ev.OutboundTag = true, outbound
		}
	}
	if up == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		ips, err := e.res.Load().LookupIP(ctx, name, false)
		cancel()
		var dest netip.Addr
		for _, ip := range ips {
			if (!useWT || ip.Is4()) && e.allowedDest(ip) {
				dest = ip
				break
			}
		}
		if !dest.IsValid() {
			if len(ips) == 0 {
				ev.FailStage = classifyDNSFailStage(err)
			} else {
				ev.FailStage = FailStageDestRejected
			}
			finish("failed")
			return
		}
		if useWT {
			dctx, dcancel := context.WithTimeout(context.Background(), 8*time.Second)
			up, err = e.WTTunnelDialer(dctx, *g, dest.String(), port)
			dcancel()
			if err != nil {
				if !g.WTFailOpen {
					ev.FailStage = FailStageWTDialFailed
					finish("wt_dial_failed")
					return
				}
				ev.OutboundTag = "direct_fallback"
			}
		}
		if up == nil {
			up, err = e.dialDirect("tcp", netip.AddrPortFrom(dest, uint16(port)).String(), 8*time.Second)
			if err != nil {
				ev.FailStage = classifyDialFailStage(err)
				finish("failed")
				return
			}
		}
	}
	defer up.Close()
	if _, err := up.Write(head); err != nil {
		ev.FailStage = FailStageInitialWriteFailed
		finish("failed")
		return
	}
	e.counters.l7conns.Add(1)
	e.counters.open.Add(1)
	defer e.counters.open.Add(-1)
	if !synthetic {
		untrackActive := e.trackActiveL7(ev.Client, name, port, gid)
		defer untrackActive()
	}
	b := e.acquireBucket(client)
	defer e.releaseBucket(client, b)
	if synthetic {
		client = netip.Addr{}
	}
	ev.Up = int64(len(head))
	act := newIdleClock(l7IdleTimeout)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		n := e.pipeShared(up, c, b, client, true, act)
		ev.Up += n
		if t, ok := up.(*net.TCPConn); ok {
			t.CloseWrite()
		}
	}()
	ev.Down = e.pipeShared(c, up, b, client, false, act)
	if t, ok := c.(*net.TCPConn); ok {
		t.CloseWrite()
	}
	// give the other direction a moment to finish after one side closed
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		c.Close()
		up.Close()
		<-done
	}
	if !synthetic {
		e.addUsage(ev.Client, int64(len(head)))
	}
	finish("closed")
}

// l7IdleTimeout is how long a proxied connection may carry no data in EITHER direction
// before it is closed. Long-lived push channels (Xbox RTA/presence WebSockets, Steam CM,
// chat) can be silent at the application layer for many minutes while still healthy; the
// old per-direction 10 minute read deadline half-closed them (exactly ~600 s after the last
// byte), which made consoles and launchers drop their sessions. Dead peers are still
// reaped by TCP keepalive, which Go enables by default on accepted and dialed sockets.
var l7IdleTimeout = 2 * time.Hour

// l7WriteTimeout bounds a single blocked write to a peer that stopped reading.
const l7WriteTimeout = 10 * time.Minute

// idleClock tracks the last time either direction of one proxied connection moved data.
type idleClock struct {
	timeout time.Duration
	last    atomic.Int64 // unix nanoseconds
}

func newIdleClock(timeout time.Duration) *idleClock {
	c := &idleClock{timeout: timeout}
	c.touch()
	return c
}

func (c *idleClock) touch() { c.last.Store(time.Now().UnixNano()) }

// deadline is when the connection becomes idle if no direction moves data before then.
func (c *idleClock) deadline() time.Time {
	return time.Unix(0, c.last.Load()).Add(c.timeout)
}

// pipe copies src to dst with its own idle clock (used where only one direction exists).
func (e *Engine) pipe(dst, src net.Conn, b *bucket, client netip.Addr, upstream bool) int64 {
	return e.pipeShared(dst, src, b, client, upstream, newIdleClock(l7IdleTimeout))
}

// pipeShared copies src to dst, counting bytes (and slowing down when the client is
// throttled). A read timeout only ends the copy when the shared clock says the whole
// connection, not just this direction, has been idle for the full timeout.
func (e *Engine) pipeShared(dst, src net.Conn, b *bucket, client netip.Addr, upstream bool, act *idleClock) int64 {
	bp := copyBufPool.Get().(*[]byte)
	buf := *bp
	defer copyBufPool.Put(bp)
	var total, pending int64
	ip := client.String()
	defer func() {
		if pending > 0 && client.IsValid() {
			e.addUsage(ip, pending)
		}
	}()
	for {
		src.SetReadDeadline(act.deadline())
		n, err := src.Read(buf)
		if n > 0 {
			act.touch()
			if b != nil {
				b.wait(n)
			}
			dst.SetWriteDeadline(time.Now().Add(l7WriteTimeout))
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return total + int64(n)
			}
			total += int64(n)
			if client.IsValid() {
				pending += int64(n)
			}
			if upstream {
				e.counters.l7up.Add(int64(n))
			} else {
				e.counters.l7down.Add(int64(n))
			}
			if pending >= 64<<10 {
				e.addUsage(ip, pending)
				pending = 0
			}
		}
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() && time.Now().Before(act.deadline()) {
				// only this direction was quiet; the other one is still moving data
				continue
			}
			return total
		}
	}
}

func (e *Engine) acquireBucket(client netip.Addr) *bucket {
	e.bucketsMu.Lock()
	if e.buckets == nil {
		e.buckets = map[netip.Addr]*bucket{}
	}
	b, ok := e.buckets[client]
	if !ok {
		var bps int64
		if cfg := e.cfg.Load(); cfg != nil {
			bps = cfg.rate(client)
		}
		b = newBucket(bps)
		e.buckets[client] = b
	}
	b.refs++
	e.bucketsMu.Unlock()
	return b
}

func (e *Engine) releaseBucket(client netip.Addr, b *bucket) {
	if b == nil {
		return
	}
	e.bucketsMu.Lock()
	b.refs--
	if b.refs <= 0 && e.buckets[client] == b && b.currentRate() <= 0 {
		delete(e.buckets, client)
	}
	e.bucketsMu.Unlock()
}

func (e *Engine) syncLimiters(cfg *compiled) {
	e.bucketsMu.Lock()
	for client, b := range e.buckets {
		bps := cfg.rate(client)
		b.setRate(bps)
		if b.refs <= 0 && bps <= 0 {
			delete(e.buckets, client)
		}
	}
	e.bucketsMu.Unlock()
}

// bucket is a dynamic token bucket shared by every connection of one client.
// A rate <= 0 means unlimited. Rate changes take effect immediately on active
// streams, including waking goroutines waiting under an older rate.
type bucket struct {
	mu      sync.Mutex
	rate    float64 // bytes per second; <= 0 means unlimited
	tokens  float64
	last    time.Time
	changed chan struct{}
	refs    int // guarded by Engine.bucketsMu
}

func newBucket(bps int64) *bucket {
	r := float64(bps)
	if r < 0 {
		r = 0
	}
	return &bucket{
		rate:    r,
		tokens:  r,
		last:    time.Now(),
		changed: make(chan struct{}),
	}
}

func (b *bucket) currentRate() float64 {
	b.mu.Lock()
	r := b.rate
	b.mu.Unlock()
	return r
}

func (b *bucket) setRate(bps int64) {
	b.mu.Lock()
	newRate := float64(bps)
	if newRate < 0 {
		newRate = 0
	}
	if b.rate == newRate {
		b.mu.Unlock()
		return
	}
	now := time.Now()
	if b.rate > 0 {
		b.tokens += now.Sub(b.last).Seconds() * b.rate
		if b.tokens > b.rate {
			b.tokens = b.rate
		}
	}
	b.last = now
	oldRate := b.rate
	b.rate = newRate
	if newRate == 0 || oldRate == 0 {
		b.tokens = 0
	} else if b.tokens > newRate {
		b.tokens = newRate
	}
	close(b.changed)
	b.changed = make(chan struct{})
	b.mu.Unlock()
}

func (b *bucket) wait(n int) {
	if n <= 0 {
		return
	}
	need := float64(n)
	for {
		b.mu.Lock()
		if b.rate <= 0 {
			b.mu.Unlock()
			return
		}
		now := time.Now()
		b.tokens += now.Sub(b.last).Seconds() * b.rate
		if b.tokens > b.rate {
			b.tokens = b.rate
		}
		b.last = now
		if b.tokens >= need {
			b.tokens -= need
			b.mu.Unlock()
			return
		}
		if b.tokens > 0 {
			need -= b.tokens
			b.tokens = 0
		}
		take := need
		if take > b.rate {
			take = b.rate
		}
		sleep := time.Duration(take / b.rate * float64(time.Second))
		if sleep <= 0 {
			sleep = time.Microsecond
		}
		ch := b.changed
		b.mu.Unlock()

		timer := time.NewTimer(sleep)
		select {
		case <-timer.C:
		case <-ch:
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
		}
	}
}
