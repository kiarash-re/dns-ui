package engine

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/Sir-MmD/dns-ui/internal/logs"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

func TestWatTunnelRuleset(t *testing.T) {
	cfg := Config{XrayEnabled: true, XrayKillSwitch: true, XrayTUN: "xray0",
		Throttle: []Throttle{{CIDR: "192.0.2.1", Bps: 1024}},
		Groups: []GroupConf{
			{ID: 1},
			{ID: 2, XrayOutbound: "proxy"},
			{ID: 65537, WTTunnelID: 3, WTTunnelSlot: 1, WTTunnelIface: "dnswt3"},
			{ID: 4, WTTunnelID: 8, WTTunnelSlot: 15, WTTunnelIface: "dnswt8"},
			{ID: 5, WTTunnelID: 5, WTTunnelSlot: 3, WTTunnelIface: "dnswt5", WTFailOpen: true},
			{ID: 6, WTTunnelID: 6, WTTunnelIface: "dnswt6"},
			{ID: 7, WTTunnelID: 7, WTTunnelSlot: 2},
			{ID: 8, WTTunnelID: 8, WTTunnelSlot: 16, WTFailOpen: true, XrayOutbound: "proxy"},
			{ID: 9, WTTunnelID: 9, WTTunnelSlot: 4, WTTunnelIface: "bad\";accept"},
		},
	}
	for i := range cfg.Groups {
		g := &cfg.Groups[i]
		g.Layer, g.Pool = "L4", fmt.Sprintf("192.0.2.%d", i+1)
		g.Ports = []store.Port{{Proto: "both", From: 53}, {Proto: "tcp", From: 8000, To: 8009}}
	}
	s, groups := ruleset(cfg)
	if len(groups) != len(cfg.Groups) {
		t.Fatalf("missing maps: %v", groups)
	}
	chain := func(name string) string {
		t.Helper()
		_, body, ok := strings.Cut(s, "chain "+name+" {\n")
		if !ok {
			t.Fatalf("missing %s", name)
		}
		body, _, _ = strings.Cut(body, "\n\t}")
		return body
	}
	check := func(body, rule string) {
		t.Helper()
		if !strings.Contains(body, rule) {
			t.Errorf("missing %q in %s", rule, body)
		}
	}
	pre, mangle, post, count := chain("l4_pre"), chain("l4_mangle"), chain("l4_post"), chain("l4_count")
	for i, mark := range []string{"0x0d5e0001", "0x0d5f0002", "0x0d610001", "0x0d6f0004", "0x0d630005", "", "", "0x0d5e0008", ""} {
		g := cfg.Groups[i]
		for _, proto := range []string{"tcp dport { 53, 8000-8009 }", "udp dport { 53 }"} {
			match := "ip daddr " + g.Pool + " " + proto
			if mark == "" {
				check(mangle, "ct direction original "+match+" drop")
				if strings.Contains(pre, match) {
					t.Errorf("unready tunnel allowed: %s", match)
				}
				continue
			}
			marks := "ct mark set " + mark
			if i != 0 && i != 7 {
				marks += " meta mark set " + mark
			}
			check(pre, fmt.Sprintf("%s %s dnat ip to ip saddr map @g%d", match, marks, g.ID))
		}
	}
	check(mangle, "ct direction original ip daddr 192.0.2.3 udp dport { 53 } ct status dnat ct mark != 0x0d610001 drop")
	check(mangle, "ct mark & 0xffff0000 == 0x0d5f0000 ct direction original meta mark set ct mark")
	const wt = "ct mark & 0xfff00000 == 0x0d600000"
	check(mangle, wt+" ct direction original meta mark set ct mark")
	if strings.Count(mangle, "meta mark set") != 2 || strings.Contains(s, "bad") || strings.Contains(count, "dnswt5") {
		t.Fatalf("unexpected restore or guard: %s", s)
	}
	for _, guard := range []string{
		`ct mark & 0xffff0000 == 0x0d5f0000 ct direction original oifname != "xray0" drop`,
		`ct direction original ct mark & 0xffff0000 == 0x0d610000 oifname != "dnswt3" drop`,
		`ct direction original ct mark & 0xffff0000 == 0x0d6f0000 oifname != "dnswt8" drop`,
	} {
		check(count, guard)
		if strings.Index(count, guard) > strings.Index(count, "jump l4_throttle") {
			t.Errorf("late guard: %s", guard)
		}
	}
	for _, class := range []string{"ct mark & 0xfffe0000 == 0x0d5e0000", wt} {
		check(post, class+" masquerade")
		for _, action := range []string{
			"jump l4_throttle",
			"ct direction original update @flow_up { ct mark . ip saddr . ip daddr . meta oifname counter }",
			"ct direction reply update @flow_down { ct mark . ip daddr . ip saddr . meta iifname counter }",
			"ct direction original counter name up update @acct_up { ip saddr counter } accept",
			"ct direction reply counter name down update @acct_down { ip daddr counter } accept",
		} {
			check(count, class+" "+action)
		}
	}
	limits := chain("l4_throttle")
	check(limits, "ct direction original ip saddr 192.0.2.1/32 limit rate over 1024 bytes/second")
	check(limits, "ct direction reply ip daddr 192.0.2.1/32 limit rate over 1024 bytes/second")
	if strings.Contains(limits, "ct mark") || strings.Count(limits, "limit rate") != 2 {
		t.Errorf("expected one shared rate per direction: %s", limits)
	}
}

func TestWatTunnelThrottleUpdate(t *testing.T) {
	l := newL4(nil)
	l.active = true
	var script string
	l.run = func(_ context.Context, update string) error {
		script = update
		return nil
	}
	if err := l.updateClientAccess(nil, []Throttle{{CIDR: "192.0.2.0/24", Bps: 2048}}, nil); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(script, "flush chain ip dns-ui l4_throttle\n") {
		t.Fatalf("unexpected throttle update: %s", script)
	}
	const prefix = "add rule ip dns-ui l4_throttle "
	update := sharedThrottleRules(script, prefix)
	for _, direction := range []string{"original ip saddr", "reply ip daddr"} {
		if !strings.Contains(update, prefix+"ct direction "+direction+" 192.0.2.0/24 limit rate over 2048 bytes/second") {
			t.Errorf("missing shared limit for %s: %s", direction, update)
		}
	}
}

func TestWatTunnelFlowAnalytics(t *testing.T) {
	now := time.Now()
	l := newL4(nil)
	c := &compiled{cfg: Config{XrayTUN: "xray0"}, groups: map[int64]*GroupConf{
		1:      {ID: 1},
		2:      {ID: 2, XrayOutbound: "proxy"},
		65537:  {ID: 65537, WTTunnelID: 8, WTTunnelSlot: 1, WTTunnelIface: "dnswt8", WTTunnelName: "east"},
		131073: {ID: 131073, WTTunnelID: 9, WTTunnelSlot: 15, WTTunnelIface: "dnswt9"},
	}}
	for id := range c.groups {
		l.groups[id] = true
	}
	counts := parseL4FlowCounters([]byte(`{"nftables":[{"set":{"name":"flow_up","elem":[
		{"elem":{"val":{"concat":["0x0d610001","192.0.2.1","203.0.113.1","dnswt8"]},"counter":{"bytes":10}}},
		{"elem":{"val":{"concat":["0x0d6f0001","192.0.2.1","203.0.113.1","dnswt9"]},"counter":{"bytes":20}}},
		{"elem":{"val":{"concat":["0x0d5e0001","192.0.2.1","203.0.113.1","eth0"]},"counter":{"bytes":30}}},
		{"elem":{"val":{"concat":["0x0d5f0002","192.0.2.1","203.0.113.1","xray0"]},"counter":{"bytes":40}}}
	]}},{"set":{"name":"flow_down","elem":[
		{"elem":{"val":{"concat":["0x0d610001","192.0.2.1","203.0.113.1","dnswt8"]},"counter":{"bytes":50}}}
	]}}]}`))
	got := l.flowEvents(c, now, "proxy", counts)
	want := map[int64]string{1: "", 2: "proxy", 65537: "wt:east", 131073: "wt:slot-15"}
	if len(got) != len(want) {
		t.Fatalf("events: %+v", got)
	}
	for _, ev := range got {
		tag, ok := want[ev.GroupID]
		if !ok || ev.OutboundTag != tag || ev.ViaXray != (ev.GroupID == 2) ||
			ev.GroupID == 65537 && (ev.Up != 10 || ev.Down != 50) {
			t.Errorf("wrong flow attribution: %+v", ev)
		}
		delete(want, ev.GroupID)
	}
	if len(l.flowEvents(c, now.Add(time.Minute), "proxy", counts)) != 0 {
		t.Error("unchanged flows counted twice")
	}
}

func TestWTTunnelDialerValidation(t *testing.T) {
	g := GroupConf{WTTunnelID: 3, WTTunnelSlot: 12, WTTunnelIface: "dnswt3", WTTunnelLocalIP: "10.214.0.14"}
	d, err := wtSocketDialer(g)
	if err != nil || d.Control == nil || d.LocalAddr.String() != "10.214.0.14:0" {
		t.Fatalf("source bind and mark: %+v, %v", d, err)
	}
	e := New(Options{WTDial: func(context.Context, GroupConf, string) (net.Conn, error) {
		t.Fatal("invalid destination reached dialer")
		return nil, nil
	}})
	e.refreshSelf([]string{"203.0.113.2"})
	for _, addr := range []string{"example.org", "10.0.0.1", "127.0.0.1", "169.254.169.254", "203.0.113.2", "::1", "2001:db8::1"} {
		if _, err := e.WTTunnelDialer(t.Context(), g, addr, 443); err == nil {
			t.Errorf("accepted %q", addr)
		}
	}
	for _, src := range []string{"invalid", "0.0.0.0", "127.0.0.1", "2001:db8::1"} {
		g.WTTunnelLocalIP = src
		if _, err := e.WTTunnelDialer(t.Context(), g, "203.0.113.1", 443); err == nil {
			t.Errorf("accepted source %q", src)
		}
	}
}

func wtClientHello(t *testing.T, name string) []byte {
	t.Helper()
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	server.SetDeadline(time.Now().Add(3 * time.Second))
	go tls.Client(client, &tls.Config{ServerName: name}).HandshakeContext(t.Context())
	head, got, err := readClientHello(server)
	if err != nil || got != name {
		t.Fatalf("read TLS hello: %q, %v", got, err)
	}
	return head
}

func TestWatTunnelL7(t *testing.T) {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		reply := new(dns.Msg).SetReply(q)
		ip := net.IPv4(203, 0, 113, 1)
		switch q.Question[0].Name {
		case "private.example.":
			ip = net.IPv4(10, 0, 0, 1)
		case "metadata.example.":
			ip = net.IPv4(169, 254, 169, 254)
		case "loopback.example.":
			ip = net.IPv4(127, 0, 0, 1)
		case "self.example.":
			ip = net.IPv4(203, 0, 113, 2)
		case "xray.example.":
			t.Error("Xray unexpectedly resolved the destination locally")
		}
		reply.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET}, A: ip}}
		_ = w.WriteMsg(reply)
	})}
	go server.ActivateAndServe()
	defer server.Shutdown()

	wt := GroupConf{WTTunnelID: 8, WTTunnelSlot: 2, WTTunnelIface: "dnswt8", WTTunnelName: "east", WTTunnelLocalIP: "10.214.0.34"}
	unnamed, open, noSlot, noIface, mixed := wt, wt, wt, wt, wt
	unnamed.WTTunnelName = ""
	open.WTFailOpen = true
	noSlot.WTTunnelSlot = 0
	noIface.WTTunnelIface = ""
	mixed.XrayOutbound = "proxy"
	unreadyOpen := noSlot
	unreadyOpen.WTFailOpen = true
	for _, tc := range []struct {
		name, host                string
		group                     GroupConf
		tls, fail                 bool
		calls, tag, result, stage string
	}{
		{"HTTP", "ok", wt, false, false, "wt", "wt:east", "closed", ""},
		{"TLS", "ok", unnamed, true, false, "wt", "wt:8", "closed", ""},
		{"tunnel takes priority", "ok", mixed, false, false, "wt", "wt:east", "closed", ""},
		{"dial error", "ok", wt, false, true, "wt", "wt:east", "wt_dial_failed", "wt_dial_failed"},
		{"no slot", "ok", noSlot, true, false, "", "wt:east", "wt_dial_failed", "wt_dial_failed"},
		{"no interface", "ok", noIface, false, false, "", "wt:east", "wt_dial_failed", "wt_dial_failed"},
		{"fallback on error", "ok", open, true, true, "wt direct", "direct_fallback", "closed", ""},
		{"fallback unready", "ok", unreadyOpen, false, false, "direct", "direct_fallback", "closed", ""},
		{"private", "private", wt, false, false, "", "wt:east", "failed", "dest_rejected"},
		{"metadata", "metadata", open, true, false, "", "wt:east", "failed", "dest_rejected"},
		{"loopback", "loopback", wt, true, false, "", "wt:east", "failed", "dest_rejected"},
		{"self", "self", open, false, false, "", "wt:east", "failed", "dest_rejected"},
		{"direct", "ok", GroupConf{}, false, false, "direct", "", "closed", ""},
		{"Xray", "xray", GroupConf{XrayOutbound: "proxy"}, true, false, "xray", "proxy", "closed", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			host := tc.host + ".example"
			port := 80
			head := []byte(fmt.Sprintf("GET / HTTP/1.1\r\nHost: %s\r\n\r\n", host))
			if tc.tls {
				port = 443
				head = wtClientHello(t, host)
			}
			g := tc.group
			g.ID, g.Layer, g.Domains = 4, "L7", []string{host}
			addr := fmt.Sprintf("203.0.113.1:%d", port)
			var calls []string
			var events []logs.Conn
			up, peer := net.Pipe()
			defer up.Close()
			defer peer.Close()
			e := New(Options{
				Events: func(ev logs.Conn) { events = append(events, ev) },
				WTDial: func(ctx context.Context, group GroupConf, got string) (net.Conn, error) {
					calls = append(calls, "wt")
					if _, ok := ctx.Deadline(); !ok || got != addr || group.WTTunnelSlot != 2 || group.WTTunnelLocalIP != wt.WTTunnelLocalIP {
						t.Errorf("unexpected WT dial: %s %+v", got, group)
					}
					if tc.fail {
						return nil, errors.New("tunnel offline")
					}
					return up, nil
				},
				XrayDial: func(_ context.Context, tag, got string) (net.Conn, string, error) {
					calls = append(calls, "xray")
					if got != "xray.example:443" || tag != "proxy" {
						t.Errorf("unexpected Xray dial: %s %s", got, tag)
					}
					return up, tag, nil
				},
			})
			e.dialDirect = func(network, got string, timeout time.Duration) (net.Conn, error) {
				calls = append(calls, "direct")
				if got != addr || network != "tcp" || timeout != 8*time.Second {
					t.Errorf("unexpected direct dial: %s %s %v", network, got, timeout)
				}
				return up, nil
			}
			if err := e.Apply(Config{
				Upstreams: []string{pc.LocalAddr().String()}, Groups: []GroupConf{g}, Pool: []string{"203.0.113.2"},
				XrayEnabled: true, XrayKillSwitch: true,
			}); err != nil {
				t.Fatal(err)
			}
			client, edge := net.Pipe()
			defer client.Close()
			deadline := time.Now().Add(4 * time.Second)
			client.SetDeadline(deadline)
			peer.SetDeadline(deadline)
			done := make(chan struct{})
			go func() {
				defer close(done)
				e.handle(&tcpAddrConn{Conn: edge, remote: &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1)}}, tc.tls)
			}()
			if _, err := client.Write(head); err != nil {
				t.Fatal(err)
			}
			if tc.result == "closed" {
				got := make([]byte, len(head))
				if _, err := io.ReadFull(peer, got); err != nil || !bytes.Equal(got, head) {
					t.Fatalf("initial bytes not forwarded intact: %v", err)
				}
				snap := waitForActiveL7(t, e, "192.0.2.1", 1)
				if snap[0].GroupID != 4 || snap[0].Host != host || snap[0].Port != port {
					t.Fatalf("unexpected active connection: %+v", snap)
				}
				if _, err := peer.Write([]byte("ok")); err != nil {
					t.Fatal(err)
				}
				if _, err := io.ReadFull(client, got[:2]); err != nil || string(got[:2]) != "ok" {
					t.Fatalf("response: %v", err)
				}
			} else if _, err := client.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
				t.Fatalf("expected client close, got %v", err)
			}
			peer.Close()
			client.Close()
			select {
			case <-done:
			case <-time.After(4 * time.Second):
				t.Fatal("handler did not finish")
			}
			if strings.Join(calls, " ") != tc.calls || len(events) != 1 {
				t.Fatalf("calls=%v events=%+v", calls, events)
			}
			ev := events[0]
			if ev.OutboundTag != tc.tag || ev.Result != tc.result || ev.FailStage != tc.stage || ev.ViaXray != (tc.calls == "xray") {
				t.Errorf("wrong outbound or result: %+v", ev)
			}
			if tc.result == "closed" && (ev.Up != int64(len(head)) || ev.Down != 2 || e.Stats().Usage[ev.Client] != ev.Up+ev.Down) {
				t.Errorf("wrong accounting: %+v", ev)
			}
			if len(e.ActiveL7Snapshot("")) != 0 {
				t.Error("connection still tracked")
			}
		})
	}
}
