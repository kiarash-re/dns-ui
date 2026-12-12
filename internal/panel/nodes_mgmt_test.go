package panel

import (
	"context"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"

	"github.com/Sir-MmD/dns-ui/internal/pki"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

func TestNodeManagerMgmtAddrAndXrayDialerRebuild(t *testing.T) {
	ca, err := pki.LoadOrCreateCA(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	p := &Panel{CA: ca}
	m := newNodeManager(p)
	p.nodes = m

	var dialTag atomic.Value
	var dialAddr atomic.Value
	p.mgmtXrayDial = func(ctx context.Context, tag, targetAddr string) (net.Conn, error) {
		dialTag.Store(tag)
		dialAddr.Store(targetAddr)
		return nil, context.DeadlineExceeded
	}

	// 1. Default (empty mgmt_addr/mgmt_port, direct mode): uses Addr:APIPort.
	n := &store.Node{
		ID: 10, Name: "netcup-de", Enabled: true, Joined: true,
		Addr: "89.58.25.226", APIPort: 2097,
	}
	m.sync([]*store.Node{n})
	r := m.get(10)
	if r == nil || r.client == nil {
		t.Fatal("expected remoteNode client to be created")
	}
	if r.client.Addr != "89.58.25.226:2097" || r.mgmtMode != "direct" {
		t.Fatalf("unexpected default client addr=%q mode=%q", r.client.Addr, r.mgmtMode)
	}
	c1 := r.client

	// 2. Setting mgmt_addr and mgmt_port rebuilds client to use mgmt_addr:mgmt_port,
	// while n.Addr stays the public IP for DNS answers.
	n.MgmtAddr = "10.247.203.2"
	n.MgmtPort = 2099
	m.sync([]*store.Node{n})
	if r.client == c1 {
		t.Fatal("expected client to rebuild when mgmt_addr/mgmt_port changed")
	}
	if r.client.Addr != "10.247.203.2:2099" {
		t.Fatalf("expected client addr 10.247.203.2:2099, got %q", r.client.Addr)
	}
	if n.Addr != "89.58.25.226" {
		t.Fatalf("expected public addr unchanged, got %q", n.Addr)
	}
	c2 := r.client

	// 3. Switching to mgmt_mode="xray" with empty tag rebuilds client with Xray dialer.
	n.MgmtMode = "xray"
	n.MgmtXrayTag = ""
	m.sync([]*store.Node{n})
	if r.client == c2 {
		t.Fatal("expected client to rebuild when mgmt_mode changed to xray")
	}
	_, _ = r.client.Hello(context.Background())
	if got, _ := dialAddr.Load().(string); got != "10.247.203.2:2099" {
		t.Fatalf("expected xray dialer target 10.247.203.2:2099, got %q", got)
	}
	if got, _ := dialTag.Load().(string); got != "" {
		t.Fatalf("expected empty xray tag (active outbound), got %q", got)
	}
	c3 := r.client

	// 4. Changing mgmt_xray_tag rebuilds client with the new tag.
	n.MgmtXrayTag = "de-vless"
	m.sync([]*store.Node{n})
	if r.client == c3 {
		t.Fatal("expected client to rebuild when mgmt_xray_tag changed")
	}
	_, _ = r.client.Hello(context.Background())
	if got, _ := dialTag.Load().(string); got != "de-vless" {
		t.Fatalf("expected xray tag de-vless, got %q", got)
	}
	c4 := r.client

	// 5. Bumping panel xrayGen rebuilds xray-managed node client on next sync.
	p.xrayGen.Add(1)
	m.sync([]*store.Node{n})
	if r.client == c4 {
		t.Fatal("expected client to rebuild when panel xray settings changed")
	}
}

func TestClientIPIndexStaticProtectionAndDynamicLWW(t *testing.T) {
	var idx clientIPIndex
	idx.ReplaceAll([]*store.Client{
		{ID: 1, Name: "Alice", IPs: []string{"198.51.100.1", "203.0.113.10"}, AuthIP: "203.0.113.10"},
		{ID: 2, Name: "Corp", IPs: []string{"192.0.2.0/24"}},
	})

	// Alice's static IP is protected (409).
	if st, dyn := idx.LookupConflict(netip.MustParseAddr("198.51.100.1"), 3); st != 1 || dyn != 0 {
		t.Fatalf("expected static conflict with client 1, got static=%d dynamic=%d", st, dyn)
	}

	// Corp's static CIDR is protected (409).
	if st, dyn := idx.LookupConflict(netip.MustParseAddr("192.0.2.55"), 3); st != 2 || dyn != 0 {
		t.Fatalf("expected static CIDR conflict with client 2, got static=%d dynamic=%d", st, dyn)
	}

	// Alice's dynamic auth_ip is eligible for LWW transfer (staticOwner=0, dynamicOwner=1).
	if st, dyn := idx.LookupConflict(netip.MustParseAddr("203.0.113.10"), 3); st != 0 || dyn != 1 {
		t.Fatalf("expected dynamic owner 1, got static=%d dynamic=%d", st, dyn)
	}

	// After transferring 203.0.113.10 from Alice (1) to Bob (3):
	idx.Upsert(
		&store.Client{ID: 1, Name: "Alice", IPs: []string{"198.51.100.1"}, AuthIP: ""},
		&store.Client{ID: 3, Name: "Bob", IPs: []string{"203.0.113.10"}, AuthIP: "203.0.113.10"},
	)
	if st, dyn := idx.LookupConflict(netip.MustParseAddr("203.0.113.10"), 1); st != 0 || dyn != 3 {
		t.Fatalf("expected dynamic owner 3 after transfer, got static=%d dynamic=%d", st, dyn)
	}
	if st, dyn := idx.LookupConflict(netip.MustParseAddr("198.51.100.1"), 3); st != 1 || dyn != 0 {
		t.Fatalf("expected Alice's static IP still protected after transfer, got static=%d dynamic=%d", st, dyn)
	}
}
