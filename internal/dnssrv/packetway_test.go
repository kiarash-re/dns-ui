package dnssrv

import (
	"encoding/json"
	"github.com/Sir-MmD/dns-ui/internal/logs"
	"github.com/Sir-MmD/dns-ui/internal/match"
	"github.com/Sir-MmD/dns-ui/internal/packetway"
	"github.com/miekg/dns"
	"net/netip"
	"testing"
	"time"
)

func TestPacketwayServiceAndCountry(t *testing.T) {
	now := time.Now()
	later := now.Add(time.Hour)
	p := &packetway.Policy{Hosts: map[string]string{"a.test": "game", "b.test": "game"}, Drained: map[int64]bool{}, Services: map[string]packetway.Decision{"game": {Edge: 2, Expires: later}}, OutboundRevision: "v1", Exits: map[int64]packetway.Exit{1: {Country: "DE", Revision: "v1", Expires: later}, 2: {Country: "TR", Revision: "v1", Expires: later}}}
	targets := map[int64]*Target{1: {NodeID: 1, Addr4: netip.MustParseAddr("192.0.2.1"), Up: true}, 2: {NodeID: 2, Addr4: netip.MustParseAddr("192.0.2.2"), Up: true}}
	group := func(policy *packetway.Policy) *GroupRule {
		return &GroupRule{ID: 5, NodeIDs: []int64{1, 2}, Packetway: policy}
	}
	g := group(p)
	ip := netip.MustParseAddr("192.0.2.14")
	pick := func(g *GroupRule, host string) *Target {
		return g.PickTargetForClient(targets, dns.TypeA, host, ip, now)
	}
	if pick(g, "A.test.") != targets[2] || pick(g, "b.test") != targets[2] || pick(g, "other.test") != targets[1] {
		t.Fatal("service scope")
	}
	p.Seed = make([]byte, 32)
	p.Strict = true
	data, _ := json.Marshal(p)
	var replica packetway.Policy
	if err := json.Unmarshal(data, &replica); err != nil {
		t.Fatal(err)
	}
	other := group(&replica)
	seen := map[int64]bool{}
	for i := 1; i < 100; i++ {
		ip = netip.AddrFrom4([4]byte{192, 0, 2, byte(i)})
		a, b := pick(g, "a.test"), pick(other, "b.test")
		if a == nil || a != b {
			t.Fatal("lease diverged")
		}
		seen[a.NodeID] = true
	}
	if len(seen) != 2 {
		t.Fatal("clients not distributed")
	}
	original := pick(g, "a.test")
	alternate := targets[3-original.NodeID]
	g.PreferredNodeID = alternate.NodeID
	if pick(g, "a.test") != alternate {
		t.Fatal("manual preference")
	}
	g.PreferredNodeID = 0
	original.Up = false
	if pick(g, "a.test") != nil {
		t.Fatal("strict outage")
	}
	p.Strict = false
	if pick(g, "a.test") != alternate {
		t.Fatal("regional failover")
	}
	original.Up = true
	p.Strict = true
	if pick(g, "a.test") != original {
		t.Fatal("recovery")
	}
	p.OutboundRevision = "v2"
	if pick(g, "a.test") != nil {
		t.Fatal("stale exit")
	}
	p.OutboundRevision = "v1"
	now = later
	if pick(g, "a.test") != nil {
		t.Fatal("expired exit")
	}
	p.Seed = nil
	p.Drained[1] = true
	p.Drained[2] = true
	if pick(g, "a.test") != nil {
		t.Fatal("all drained")
	}
	g.Packetway = nil
	if pick(g, "a.test") == pick(g, "a.test") {
		t.Fatal("round robin not restored")
	}
}

func TestPacketwayAnswerLeaseAndDrain(t *testing.T) {
	now := time.Now()
	policy := func() *Policy {
		p := NewPolicy()
		p.Matcher = match.Build([]match.Group{{ID: 7, Domains: []string{"a.example", "b.example"}}}, nil)
		p.Targets = map[int64]*Target{1: {NodeID: 1, Addr4: netip.MustParseAddr("192.0.2.1"), Up: true}, 2: {NodeID: 2, Addr4: netip.MustParseAddr("192.0.2.2"), Up: true}}
		p.Groups[7] = &GroupRule{ID: 7, Layer: logs.L7, NodeIDs: []int64{1, 2}, Packetway: &packetway.Policy{Hosts: map[string]string{"a.example": "game", "b.example": "game"}, Strict: true, Seed: make([]byte, 32), OutboundRevision: "r", Exits: map[int64]packetway.Exit{1: {Country: "DE", Revision: "r", Expires: now.Add(time.Hour)}, 2: {Country: "TR", Revision: "r", Expires: now.Add(time.Hour)}}}}
		return p
	}
	a, b := New(nil, nil, nil, nil, nil), New(nil, nil, nil, nil, nil)
	p := policy()
	a.SetPolicy(p)
	query := func(s *Server, host string, ip string) *dns.Msg {
		req := new(dns.Msg)
		req.SetQuestion(host+".", dns.TypeA)
		return s.Answer(t.Context(), req, netip.MustParseAddr(ip), "udp")
	}
	client := "192.0.2.44"
	answer := query(a, "a.example", client)
	if len(answer.Answer) != 1 {
		t.Fatal(answer)
	}
	leases := a.Affinity.Snapshot(7, true, now)
	if len(leases) != 1 {
		t.Fatal(leases)
	}
	q := policy()
	q.Groups[7].Packetway.Leases = leases
	b.SetPolicy(q)
	next := query(b, "b.example", client)
	if len(next.Answer) != 1 || next.Answer[0].(*dns.A).A.String() != answer.Answer[0].(*dns.A).A.String() {
		t.Fatal("replica mismatch")
	}
	q = policy()
	q.Groups[7].Packetway.Drained = map[int64]bool{1: true, 2: true}
	b.SetPolicy(q)
	if r := query(b, "b.example", client); r.Rcode != dns.RcodeServerFailure || len(r.Answer) > 0 {
		t.Fatal("cached answer leaked", r)
	}
	q = policy()
	q.Groups[7].Packetway.OutboundRevision = "changed"
	b.SetPolicy(q)
	if r := query(b, "b.example", client); r.Rcode != dns.RcodeServerFailure {
		t.Fatal("revision accepted", r)
	}
	q = policy()
	q.Groups[7].Packetway = nil
	b.SetPolicy(q)
	if r := query(b, "b.example", client); r.Rcode != dns.RcodeSuccess || len(b.Affinity.Snapshot(0, false, now)) != 0 {
		t.Fatal("rollback", r)
	}
}
