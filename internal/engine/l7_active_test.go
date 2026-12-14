package engine

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"sync"
	"testing"
	"time"
)

type tcpAddrConn struct {
	net.Conn
	remote *net.TCPAddr
}

func (c *tcpAddrConn) RemoteAddr() net.Addr { return c.remote }

func waitForActiveL7(t *testing.T, e *Engine, filter string, wantCount int) []ActiveL7Conn {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		snap := e.ActiveL7Snapshot(filter)
		total := 0
		for _, item := range snap {
			total += item.Count
		}
		if total == wantCount {
			return snap
		}
		time.Sleep(5 * time.Millisecond)
	}
	snap := e.ActiveL7Snapshot(filter)
	t.Fatalf("timed out waiting for active L7 count=%d (filter=%q); got %+v", wantCount, filter, snap)
	return nil
}

func TestActiveL7TrackingThroughHandle(t *testing.T) {
	var upstreamMu sync.Mutex
	var upstreams []net.Conn

	e := New(Options{
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		XrayDial: func(_ context.Context, tag, addr string) (net.Conn, string, error) {
			proxySide, remoteSide := net.Pipe()
			upstreamMu.Lock()
			upstreams = append(upstreams, remoteSide)
			upstreamMu.Unlock()
			// Drain initial request bytes so handle() proceeds past up.Write(head).
			go func() {
				buf := make([]byte, 4096)
				for {
					if _, err := remoteSide.Read(buf); err != nil {
						return
					}
				}
			}()
			return proxySide, tag, nil
		},
	})

	cfg := Config{
		Version:     1,
		XrayEnabled: true,
		Whitelist:   false,
		Groups: []GroupConf{
			{
				ID:           10,
				Name:         "web",
				Layer:        "L7",
				Domains:      []string{"example.com", "api.example.org"},
				XrayOutbound: "out-1",
			},
			{
				ID:           20,
				Name:         "media",
				Layer:        "L7",
				Domains:      []string{"cdn.media.net"},
				XrayOutbound: "out-2",
			},
		},
	}
	if err := e.Apply(cfg); err != nil {
		t.Fatalf("Apply: %v", err)
	}

	openConn := func(clientIP, host string) (net.Conn, <-chan struct{}) {
		clientSide, serverSide := net.Pipe()
		wrapped := &tcpAddrConn{
			Conn:   serverSide,
			remote: &net.TCPAddr{IP: net.ParseIP(clientIP), Port: 54321},
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			e.handle(wrapped, false)
		}()
		req := fmt.Sprintf("GET / HTTP/1.1\r\nHost: %s\r\n\r\n", host)
		if _, err := clientSide.Write([]byte(req)); err != nil {
			t.Fatalf("write HTTP head: %v", err)
		}
		return clientSide, done
	}

	// Open first long-lived connection for client A -> example.com.
	c1, done1 := openConn("198.51.100.10", "example.com")
	snap := waitForActiveL7(t, e, "", 1)
	if len(snap) != 1 {
		t.Fatalf("expected 1 active entry, got %+v", snap)
	}
	if snap[0].Client != "198.51.100.10" || snap[0].Host != "example.com" || snap[0].Port != 80 || snap[0].GroupID != 10 || snap[0].Count != 1 {
		t.Fatalf("unexpected active entry: %+v", snap[0])
	}
	firstStarted := snap[0].Started
	if firstStarted <= 0 {
		t.Fatalf("expected positive started timestamp, got %d", firstStarted)
	}

	// Sleep briefly so second connection has a strictly later timestamp.
	time.Sleep(15 * time.Millisecond)

	// Open second concurrent connection with the same tuple, plus another client & group.
	c2, done2 := openConn("198.51.100.10", "example.com")
	c3, done3 := openConn("198.51.100.20", "cdn.media.net")

	snap = waitForActiveL7(t, e, "", 3)
	if len(snap) != 2 {
		t.Fatalf("expected 2 aggregated active entries, got %+v", snap)
	}
	if snap[0].Client != "198.51.100.10" || snap[0].Host != "example.com" || snap[0].Count != 2 || snap[0].Started != firstStarted {
		t.Fatalf("unexpected first aggregated entry: %+v (want started=%d, count=2)", snap[0], firstStarted)
	}
	if snap[1].Client != "198.51.100.20" || snap[1].Host != "cdn.media.net" || snap[1].GroupID != 20 || snap[1].Count != 1 {
		t.Fatalf("unexpected second aggregated entry: %+v", snap[1])
	}

	// Verify client filtering.
	filtered := e.ActiveL7Snapshot("198.51.100.20")
	if len(filtered) != 1 || filtered[0].Client != "198.51.100.20" || filtered[0].Host != "cdn.media.net" {
		t.Fatalf("unexpected filtered snapshot: %+v", filtered)
	}
	if empty := e.ActiveL7Snapshot("198.51.100.99"); len(empty) != 0 {
		t.Fatalf("expected empty snapshot for unknown client, got %+v", empty)
	}

	// Close the first connection and its upstream so handle() exits promptly;
	// the second connection should remain with Count=1 and a newer Started timestamp.
	c1.Close()
	upstreamMu.Lock()
	upstreams[0].Close()
	upstreamMu.Unlock()
	select {
	case <-done1:
	case <-time.After(2 * time.Second):
		t.Fatal("first connection handler did not exit")
	}

	snap = waitForActiveL7(t, e, "198.51.100.10", 1)
	if len(snap) != 1 || snap[0].Count != 1 {
		t.Fatalf("expected count=1 after closing c1, got %+v", snap)
	}
	if snap[0].Started <= firstStarted {
		t.Fatalf("expected remaining connection started (%d) > closed first connection started (%d)", snap[0].Started, firstStarted)
	}

	// Close remaining connections and verify complete cleanup.
	c2.Close()
	c3.Close()
	upstreamMu.Lock()
	for i := 1; i < len(upstreams); i++ {
		upstreams[i].Close()
	}
	upstreamMu.Unlock()
	for i, ch := range []<-chan struct{}{done2, done3} {
		select {
		case <-ch:
		case <-time.After(2 * time.Second):
			t.Fatalf("connection handler %d did not exit", i+2)
		}
	}

	if got := e.ActiveL7Snapshot(""); len(got) != 0 {
		t.Fatalf("expected 0 active L7 connections after cleanup, got %+v", got)
	}
}

func TestActiveL7ConcurrentRace(t *testing.T) {
	e := New(Options{Log: slog.New(slog.NewTextHandler(io.Discard, nil))})

	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			client := fmt.Sprintf("198.51.100.%d", idx%4)
			host := fmt.Sprintf("svc%d.example.com", idx%3)
			port := 443
			if idx%2 == 0 {
				port = 80
			}
			for j := 0; j < 25; j++ {
				release := e.trackActiveL7(client, host, port, int64(idx%2+1))
				_ = e.ActiveL7Snapshot("")
				_ = e.ActiveL7Snapshot(client)
				release()
				// Calling release twice must be a safe no-op.
				release()
			}
		}(i)
	}
	wg.Wait()

	if got := e.ActiveL7Snapshot(""); len(got) != 0 {
		t.Fatalf("expected empty snapshot after all releases, got %+v", got)
	}
}

func TestActiveL7LongLivedStreamsIndependentOfStartTime(t *testing.T) {
	var upstreamMu sync.Mutex
	var upstreams []net.Conn

	e := New(Options{
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		XrayDial: func(_ context.Context, tag, _ string) (net.Conn, string, error) {
			proxySide, remoteSide := net.Pipe()
			upstreamMu.Lock()
			upstreams = append(upstreams, remoteSide)
			upstreamMu.Unlock()
			go func() {
				buf := make([]byte, 4096)
				for {
					if _, err := remoteSide.Read(buf); err != nil {
						return
					}
				}
			}()
			return proxySide, tag, nil
		},
	})

	if err := e.Apply(Config{
		Version:     1,
		XrayEnabled: true,
		Whitelist:   false,
		Groups: []GroupConf{
			{
				ID:           15,
				Name:         "streaming",
				Layer:        "L7",
				Domains:      []string{"stream.example.com"},
				XrayOutbound: "out-1",
			},
		},
	}); err != nil {
		t.Fatalf("Apply: %v", err)
	}

	openConn := func(clientIP, host string) (net.Conn, <-chan struct{}) {
		clientSide, serverSide := net.Pipe()
		wrapped := &tcpAddrConn{
			Conn:   serverSide,
			remote: &net.TCPAddr{IP: net.ParseIP(clientIP), Port: 55001},
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			e.handle(wrapped, false)
		}()
		req := fmt.Sprintf("GET / HTTP/1.1\r\nHost: %s\r\n\r\n", host)
		if _, err := clientSide.Write([]byte(req)); err != nil {
			t.Fatalf("write HTTP head: %v", err)
		}
		return clientSide, done
	}

	// Open a real L7 stream and deterministically backdate its start timestamp by 7 days
	// to represent a long-lived stream that predates any query window or snapshot freshness bound.
	c1, done1 := openConn("198.51.100.42", "stream.example.com")
	waitForActiveL7(t, e, "198.51.100.42", 1)

	sevenDaysAgo := time.Now().Add(-7 * 24 * time.Hour).UnixMilli()
	e.activeL7Mu.Lock()
	if len(e.activeL7) != 1 {
		e.activeL7Mu.Unlock()
		t.Fatalf("expected 1 tracked entry, got %d", len(e.activeL7))
	}
	for id, entry := range e.activeL7 {
		entry.started = sevenDaysAgo
		e.activeL7[id] = entry
	}
	e.activeL7Mu.Unlock()

	snap := e.ActiveL7Snapshot("198.51.100.42")
	if len(snap) != 1 || snap[0].Count != 1 || snap[0].Started != sevenDaysAgo {
		t.Fatalf("long-lived stream not preserved with original start time: %+v (want started=%d)", snap, sevenDaysAgo)
	}

	// Open a second concurrent stream on the same tuple: aggregate must keep Count=2
	// and preserve the 7-day-old earliest start time.
	c2, done2 := openConn("198.51.100.42", "stream.example.com")
	snap = waitForActiveL7(t, e, "198.51.100.42", 2)
	if len(snap) != 1 || snap[0].Count != 2 || snap[0].Started != sevenDaysAgo {
		t.Fatalf("expected aggregated count=2 with earliest started=%d, got %+v", sevenDaysAgo, snap)
	}

	// Close the newer stream: the long-lived stream must remain tracked with Count=1
	// and its original 7-day-old start time.
	_ = c2.Close()
	upstreamMu.Lock()
	_ = upstreams[1].Close()
	upstreamMu.Unlock()
	select {
	case <-done2:
	case <-time.After(2 * time.Second):
		t.Fatal("second stream did not exit")
	}

	snap = waitForActiveL7(t, e, "198.51.100.42", 1)
	if len(snap) != 1 || snap[0].Count != 1 || snap[0].Started != sevenDaysAgo {
		t.Fatalf("expected long-lived stream remaining with count=1 and started=%d, got %+v", sevenDaysAgo, snap)
	}

	// Close the long-lived stream and verify valid empty non-nil snapshot.
	_ = c1.Close()
	upstreamMu.Lock()
	_ = upstreams[0].Close()
	upstreamMu.Unlock()
	select {
	case <-done1:
	case <-time.After(2 * time.Second):
		t.Fatal("long-lived stream did not exit")
	}

	empty := e.ActiveL7Snapshot("")
	if empty == nil || len(empty) != 0 {
		t.Fatalf("expected non-nil empty snapshot after cleanup, got %#v", empty)
	}
}

func TestActiveL7ValidEmptyAndDeterministicOrder(t *testing.T) {
	e := New(Options{Log: slog.New(slog.NewTextHandler(io.Discard, nil))})

	if got := e.ActiveL7Snapshot(""); got == nil || len(got) != 0 {
		t.Fatalf("expected non-nil empty snapshot for idle engine, got %#v", got)
	}
	if got := e.ActiveL7Snapshot("198.51.100.1"); got == nil || len(got) != 0 {
		t.Fatalf("expected non-nil empty filtered snapshot for idle engine, got %#v", got)
	}

	r1 := e.trackActiveL7("198.51.100.20", "b.example.com", 443, 2)
	r2 := e.trackActiveL7("198.51.100.10", "b.example.com", 443, 1)
	r3 := e.trackActiveL7("198.51.100.10", "a.example.com", 443, 0)
	r4 := e.trackActiveL7("198.51.100.10", "a.example.com", 80, 0)
	defer r1()
	defer r2()
	defer r3()
	defer r4()

	snap := e.ActiveL7Snapshot("")
	if len(snap) != 4 {
		t.Fatalf("expected 4 sorted entries, got %+v", snap)
	}
	want := []struct {
		client  string
		host    string
		port    int
		groupID int64
	}{
		{"198.51.100.10", "a.example.com", 80, 0},
		{"198.51.100.10", "a.example.com", 443, 0},
		{"198.51.100.10", "b.example.com", 443, 1},
		{"198.51.100.20", "b.example.com", 443, 2},
	}
	for i, w := range want {
		if snap[i].Client != w.client || snap[i].Host != w.host || snap[i].Port != w.port || snap[i].GroupID != w.groupID || snap[i].Count != 1 {
			t.Fatalf("entry %d = %+v, want %+v", i, snap[i], w)
		}
	}
}
