package engine

import (
	"io"
	"log/slog"
	"net"
	"net/netip"
	"testing"
	"time"
)

// A push channel (server -> client only) must not be cut because the client direction is
// silent; only a connection idle in both directions may time out.
func TestL7SharedIdleKeepsOneWayStreamOpen(t *testing.T) {
	old := l7IdleTimeout
	l7IdleTimeout = 150 * time.Millisecond
	defer func() { l7IdleTimeout = old }()

	e := New(Options{Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	client := netip.MustParseAddr("198.51.100.7")

	// client <-> c ==proxy==> up <-> server
	clientEnd, c := net.Pipe()
	up, serverEnd := net.Pipe()
	defer clientEnd.Close()
	defer serverEnd.Close()

	act := newIdleClock(l7IdleTimeout)
	upDone := make(chan struct{})
	go func() { e.pipeShared(up, c, nil, client, true, act); close(upDone) }()
	go func() { e.pipeShared(c, up, nil, client, false, act) }()
	go io.Copy(io.Discard, clientEnd)

	// Server pushes every 50 ms for 4x the idle timeout; client never sends anything.
	for i := 0; i < 12; i++ {
		if _, err := serverEnd.Write([]byte("x")); err != nil {
			t.Fatalf("push %d: %v", i, err)
		}
		time.Sleep(50 * time.Millisecond)
	}
	select {
	case <-upDone:
		t.Fatal("silent client direction was closed while the server direction was active")
	default:
	}

	// Now both directions go quiet: the connection must time out.
	select {
	case <-upDone:
	case <-time.After(2 * time.Second):
		t.Fatal("fully idle connection did not time out")
	}
}
