package engine

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/resolver"
	"github.com/miekg/dns"
)

func fakeL4(t *testing.T) (*Engine, netip.Addr) {
	t.Helper()
	e := New(Options{StateDir: t.TempDir()})
	client := netip.MustParseAddr("198.51.100.35")
	group := GroupConf{ID: 1, Layer: "L4"}
	cfg := Config{Version: 8, L4: true, Whitelist: true, Groups: []GroupConf{group}, Clients: []ClientConf{{ID: 7, All: true, IPs: []string{client.String()}}}}
	c := &compiled{cfg: cfg, groups: map[int64]*GroupConf{1: &group}}
	c.buildClientAccess(cfg)
	e.cfg.Store(c)
	e.l4.run = func(context.Context, string) error { return errors.New("unexpected nft command") }
	e.l4.active = true
	e.l4.groups[1] = true
	return e, client
}

func TestL4WithdrawalDuringLookup(t *testing.T) {
	e, client := fakeL4(t)
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	started, release := make(chan struct{}, 1), make(chan struct{})
	upstream := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		select {
		case started <- struct{}{}:
		default:
		}
		<-release
		msg := new(dns.Msg).SetReply(q)
		msg.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.IPv4(203, 0, 113, 3)}}
		_ = w.WriteMsg(msg)
	})}
	go upstream.ActivateAndServe()
	defer upstream.Shutdown()
	r, err := resolver.New([]string{pc.LocalAddr().String()}, 0)
	if err != nil {
		t.Fatal(err)
	}
	e.res.Store(r)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { _, err := e.MapL4(ctx, 1, client, "test.example"); done <- err }()
	select {
	case <-started:
	case <-ctx.Done():
		close(release)
		t.Fatal(ctx.Err())
	}
	_, err = e.ApplyClientDelta(ClientDelta{Version: 8, Revision: 1, Remove: map[int64]bool{7: true}})
	close(release)
	if err != nil {
		t.Fatal(err)
	}
	if err = <-done; err == nil || !strings.Contains(err.Error(), "policy changed") {
		t.Fatalf("stale lookup result: %v", err)
	}
	if _, err = e.MapL4(ctx, 1, client, "test.example"); err == nil || !strings.Contains(err.Error(), "client may not") {
		t.Fatalf("revoked client: %v", err)
	}
}

func TestL4LegacyClientWithdrawal(t *testing.T) {
	e, ip := fakeL4(t)
	e.l4.maps[1] = map[netip.Addr]mapping{ip: {expires: time.Now().Add(time.Minute)}}
	if err := e.UpdateClients(nil); err == nil || len(e.Config().Clients) != 1 {
		t.Fatalf("failed removal must not be acknowledged: %v", err)
	}
	var script string
	e.l4.run = func(_ context.Context, s string) error { script = s; return nil }
	if err := e.UpdateClients(nil); err != nil || !strings.Contains(script, "delete element") || len(e.Config().Clients) != 0 || e.l4.mappings() != 0 {
		t.Fatalf("retry failed: %v, %q", err, script)
	}
}

func TestL4DisableRetryAndStartup(t *testing.T) {
	e, ip := fakeL4(t)
	if err := os.WriteFile(e.l4.marker, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := e.Apply(Config{}); err == nil || !e.l4.pendingDelete {
		t.Fatalf("unreported withdrawal: %v", err)
	}
	if err := e.l4.mapClient(t.Context(), 1, ip, netip.MustParseAddr("203.0.113.1"), "test.example"); err == nil || !strings.Contains(err.Error(), "no Layer 4 rules") {
		t.Fatalf("pending map: %v", err)
	}
	if err := e.Close(); err == nil {
		t.Fatal("failed cleanup on close reported success")
	}
	// Restart with no in-memory state, using the same marker.
	next := newL4(nil)
	next.marker = e.l4.marker
	var scripts []string
	next.run = func(_ context.Context, s string) error { scripts = append(scripts, s); return nil }
	if err := next.apply(Config{}, nil); err != nil {
		t.Fatal(err)
	}
	if err := next.close(); err != nil {
		t.Fatal(err)
	}
	if len(scripts) != 1 || !strings.Contains(scripts[0], "delete table ip "+nftTable) {
		t.Fatalf("cleanup: %q", scripts)
	}
	if _, err := os.Stat(next.marker); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("marker remained: %v", err)
	}
}
