package engine

import (
	"bytes"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"
)

func TestL7ActiveStreamObservesDynamicThrottle(t *testing.T) {
	e := New(Options{Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	client := netip.MustParseAddr("198.51.100.42")

	// Start with unlimited config (Version 1, ClientRevision 1).
	cfg := Config{
		Version:        1,
		ClientRevision: 1,
		Whitelist:      false,
	}
	if err := e.Apply(cfg); err != nil {
		t.Fatalf("Apply: %v", err)
	}

	b := e.acquireBucket(client)
	defer e.releaseBucket(client, b)

	// Wire up an active pipe: writer -> srcConn ==pipe==> dstConn -> reader.
	writer, srcConn := net.Pipe()
	dstConn, reader := net.Pipe()
	defer writer.Close()
	defer srcConn.Close()
	defer dstConn.Close()
	defer reader.Close()

	pipeDone := make(chan int64, 1)
	go func() {
		pipeDone <- e.pipe(dstConn, srcConn, b, client, false)
	}()

	transfer := func(payload []byte) time.Duration {
		t.Helper()
		start := time.Now()
		errCh := make(chan error, 1)
		go func() {
			_, err := writer.Write(payload)
			errCh <- err
		}()
		got := make([]byte, len(payload))
		if _, err := io.ReadFull(reader, got); err != nil {
			t.Fatalf("ReadFull: %v", err)
		}
		if err := <-errCh; err != nil {
			t.Fatalf("Write: %v", err)
		}
		if !bytes.Equal(got, payload) {
			t.Fatalf("payload mismatch")
		}
		return time.Since(start)
	}

	// Phase 1: Unlimited transfer should finish quickly.
	d1 := transfer(bytes.Repeat([]byte("a"), 32<<10))
	if d1 > 500*time.Millisecond {
		t.Fatalf("unlimited transfer too slow: %v", d1)
	}

	// Phase 2: Mid-stream delta throttles this client to 4096 B/s.
	_, err := e.ApplyClientDelta(ClientDelta{
		Version:      1,
		BaseRevision: 1,
		Revision:     2,
		Throttle:     map[string]int64{client.String(): 4096},
	})
	if err != nil {
		t.Fatalf("ApplyClientDelta(throttle): %v", err)
	}
	// A new connection for the same client must share the exact same limiter handle.
	b2 := e.acquireBucket(client)
	if b2 != b {
		t.Fatalf("expected shared per-client limiter handle across active and new streams")
	}
	e.releaseBucket(client, b2)

	// 1536 bytes at 4096 B/s should take ~375ms (no initial burst when crossing from unlimited -> limited).
	d2 := transfer(bytes.Repeat([]byte("b"), 1536))
	if d2 < 250*time.Millisecond {
		t.Fatalf("expected active stream to be throttled after delta, took only %v", d2)
	}

	// Phase 3: Lower rate to 100 B/s, start a 1024-byte write (would take ~10s), then clear throttle mid-wait.
	_, err = e.ApplyClientDelta(ClientDelta{
		Version:      1,
		BaseRevision: 2,
		Revision:     3,
		Throttle:     map[string]int64{client.String(): 100},
	})
	if err != nil {
		t.Fatalf("ApplyClientDelta(slow): %v", err)
	}

	unthrottledDone := make(chan time.Duration, 1)
	go func() {
		unthrottledDone <- transfer(bytes.Repeat([]byte("c"), 1024))
	}()

	time.Sleep(50 * time.Millisecond)
	_, err = e.ApplyClientDelta(ClientDelta{
		Version:      1,
		BaseRevision: 3,
		Revision:     4,
		Throttle:     map[string]int64{client.String(): 0},
	})
	if err != nil {
		t.Fatalf("ApplyClientDelta(clear): %v", err)
	}

	select {
	case d3 := <-unthrottledDone:
		if d3 > time.Second {
			t.Fatalf("clearing throttle did not wake active stream promptly: %v", d3)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("active stream remained stuck under old slow rate after throttle was cleared")
	}

	// Phase 4: Full Apply() also updates the active stream's limiter in-place.
	cfg2 := Config{
		Version:        2,
		ClientRevision: 1,
		Throttle:       []Throttle{{CIDR: client.String() + "/32", Bps: 4096}},
	}
	if err := e.Apply(cfg2); err != nil {
		t.Fatalf("Apply(v2): %v", err)
	}
	d4 := transfer(bytes.Repeat([]byte("d"), 1024))
	if d4 < 150*time.Millisecond {
		t.Fatalf("expected active stream to observe full Apply throttle, took only %v", d4)
	}

	// Close stream and verify pipe exits cleanly.
	writer.Close()
	select {
	case n := <-pipeDone:
		want := int64((32 << 10) + 1536 + 1024 + 1024)
		if n != want {
			t.Fatalf("copied %d bytes, want %d", n, want)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("pipe did not exit after close")
	}
}

func TestL7DynamicThrottleConcurrentRace(t *testing.T) {
	e := New(Options{Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	client := netip.MustParseAddr("203.0.113.7")
	if err := e.Apply(Config{Version: 1, ClientRevision: 1}); err != nil {
		t.Fatalf("Apply: %v", err)
	}

	var wg sync.WaitGroup
	stop := make(chan struct{})

	// Concurrent rate updater.
	wg.Add(1)
	go func() {
		defer wg.Done()
		rev := int64(1)
		rates := []int64{1 << 20, 0, 512 << 10, 0}
		for i := 0; i < 20; i++ {
			select {
			case <-stop:
				return
			default:
			}
			_, _ = e.ApplyClientDelta(ClientDelta{
				Version:      1,
				BaseRevision: rev,
				Revision:     rev + 1,
				Throttle:     map[string]int64{client.String(): rates[i%len(rates)]},
			})
			rev++
			time.Sleep(2 * time.Millisecond)
		}
	}()

	// Concurrent active streams sharing the client's limiter.
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			b := e.acquireBucket(client)
			defer e.releaseBucket(client, b)
			for j := 0; j < 20; j++ {
				b.wait(1024)
			}
		}()
	}

	wg.Wait()
	close(stop)

	// After clearing throttle and releasing all refs, the idle unlimited bucket should be cleaned up.
	if err := e.Apply(Config{Version: 2, ClientRevision: 1}); err != nil {
		t.Fatalf("Apply cleanup: %v", err)
	}
	e.bucketsMu.Lock()
	remaining := len(e.buckets)
	e.bucketsMu.Unlock()
	if remaining != 0 {
		t.Fatalf("expected 0 buckets after releasing idle unlimited client, got %d", remaining)
	}
}
