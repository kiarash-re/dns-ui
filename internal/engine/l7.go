package engine

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/Sir-MmD/dns-ui/internal/logs"
)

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
	finish := func(result string) {
		ev.End = time.Now().UnixMilli()
		ev.Result = result
		if e.events != nil {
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
	useXray := g != nil && g.XrayOutbound != "" && cfg.cfg.XrayEnabled && e.xrayDial != nil
	if useXray {
		dctx, dcancel := context.WithTimeout(context.Background(), 10*time.Second)
		var outbound string
		up, outbound, err = e.xrayDial(dctx, g.XrayOutbound, net.JoinHostPort(name, strconv.Itoa(port)))
		dcancel()
		if err != nil {
			if cfg.cfg.XrayKillSwitch {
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
			if e.allowedDest(ip) {
				dest = ip
				break
			}
		}
		if !dest.IsValid() {
			finish("failed")
			return
		}
		up, err = net.DialTimeout("tcp", netip.AddrPortFrom(dest, uint16(port)).String(), 8*time.Second)
		if err != nil {
			finish("failed")
			return
		}
	}
	defer up.Close()
	if _, err := up.Write(head); err != nil {
		finish("failed")
		return
	}
	e.counters.l7conns.Add(1)
	e.counters.open.Add(1)
	defer e.counters.open.Add(-1)

	b := e.acquireBucket(client)
	defer e.releaseBucket(client, b)
	ev.Up = int64(len(head))
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		n := e.pipe(up, c, b, client, true)
		ev.Up += n
		if t, ok := up.(*net.TCPConn); ok {
			t.CloseWrite()
		}
	}()
	ev.Down = e.pipe(c, up, b, client, false)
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
	e.addUsage(ev.Client, int64(len(head)))
	finish("closed")
}

// pipe copies src to dst, counting bytes (and slowing down when the client is throttled).
func (e *Engine) pipe(dst, src net.Conn, b *bucket, client netip.Addr, upstream bool) int64 {
	bp := copyBufPool.Get().(*[]byte)
	buf := *bp
	defer copyBufPool.Put(bp)
	var total, pending int64
	ip := client.String()
	defer func() {
		if pending > 0 {
			e.addUsage(ip, pending)
		}
	}()
	for {
		src.SetReadDeadline(time.Now().Add(10 * time.Minute))
		n, err := src.Read(buf)
		if n > 0 {
			if b != nil {
				b.wait(n)
			}
			dst.SetWriteDeadline(time.Now().Add(10 * time.Minute))
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return total + int64(n)
			}
			total += int64(n)
			pending += int64(n)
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
			if !errors.Is(err, io.EOF) {
				return total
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
