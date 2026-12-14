package dnssrv

import (
	"context"
	"io"
	"log/slog"
	"net/netip"
	"testing"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/logs"
	"github.com/Sir-MmD/dns-ui/internal/match"
	"github.com/miekg/dns"
)

type blockedMapping struct {
	calls   chan int64
	release chan struct{}
}

func (m blockedMapping) MapL4(ctx context.Context, node, group int64, pool, ip netip.Addr, name string) error {
	m.calls <- node
	if node == 1 {
		select {
		case <-m.release:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}

func TestL4PolicyChangeDuringMapping(t *testing.T) {
	m := blockedMapping{make(chan int64, 4), make(chan struct{})}
	s := New(slog.New(slog.NewTextHandler(io.Discard, nil)), nil, nil, m, nil)
	set := func(id int64) {
		p := NewPolicy()
		p.Groups[1] = &GroupRule{ID: 1, Layer: logs.L4, NodeID: id, Pool: netip.MustParseAddr("203.0.113.1")}
		p.Targets[id] = &Target{NodeID: id, Up: true}
		p.Matcher = match.Build([]match.Group{{ID: 1, Domains: []string{"test.example"}}}, nil)
		s.SetPolicy(p)
	}
	query := func() *dns.Msg {
		return s.Answer(t.Context(), new(dns.Msg).SetQuestion("test.example.", dns.TypeA), netip.MustParseAddr("198.51.100.8"), "udp")
	}
	set(1)
	first := make(chan *dns.Msg, 1)
	go func() { first <- query() }()
	select {
	case id := <-m.calls:
		if id != 1 {
			t.Fatalf("first node %d", id)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("mapper not reached")
	}
	set(2)
	if a := query(); a.Rcode != dns.RcodeSuccess {
		t.Fatalf("fresh query: %v", a)
	}
	close(m.release)
	if a := <-first; a.Rcode != dns.RcodeServerFailure || len(a.Answer) != 0 {
		t.Fatalf("stale query: %v", a)
	}
	if a := query(); a.Rcode != dns.RcodeSuccess {
		t.Fatalf("cache: %v", a)
	}
	if len(m.calls) != 1 || <-m.calls != 2 {
		t.Fatal("new target should be installed exactly once")
	}
}
