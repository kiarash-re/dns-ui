package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/Sir-MmD/dns-ui/internal/logs"
)

func TestL7FailStageClassifiers(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want string
	}{
		{fmt.Errorf("query: %w", context.DeadlineExceeded), "dns_timeout"},
		{&net.DNSError{IsTimeout: true}, "dns_timeout"},
		{errors.New("example.org: NXDOMAIN"), "dns_rcode_failed"},
		{errors.New("example.org: no address"), "no_usable_ip"},
		{nil, "no_usable_ip"},
		{errors.New("upstream connection refused"), "dns_lookup_failed"},
	} {
		if got := classifyDNSFailStage(tc.err); got != tc.want {
			t.Errorf("classifyDNSFailStage(%v) = %q, want %q", tc.err, got, tc.want)
		}
	}
	for _, tc := range []struct {
		err  error
		want string
	}{
		{context.DeadlineExceeded, "tcp_dial_timeout"},
		{&net.OpError{Op: "dial", Err: os.ErrDeadlineExceeded}, "tcp_dial_timeout"},
		{&net.OpError{Op: "dial", Err: errors.New("connection refused")}, "tcp_dial_failed"},
	} {
		if got := classifyDialFailStage(tc.err); got != tc.want {
			t.Errorf("classifyDialFailStage(%v) = %q, want %q", tc.err, got, tc.want)
		}
	}
}

func TestL7FailStageEvents(t *testing.T) {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	upstream := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		reply := new(dns.Msg).SetReply(q)
		switch q.Question[0].Name {
		case "rcode.example.":
			reply.Rcode = dns.RcodeServerFailure
		case "private.example.":
			reply.Answer = []dns.RR{&dns.A{
				Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET},
				A:   net.IPv4(10, 0, 0, 1),
			}}
		case "empty.example.":
			// A successful reply without addresses.
		default:
			t.Errorf("unexpected direct lookup for %q", q.Question[0].Name)
		}
		if err := w.WriteMsg(reply); err != nil {
			t.Error(err)
		}
	})}
	go upstream.ActivateAndServe()
	defer upstream.Shutdown()

	for _, tc := range []struct {
		name, host, outbound string
		killSwitch           bool
		result, stage        string
	}{
		{"rcode", "rcode.example", "", false, "failed", "dns_rcode_failed"},
		{"no addresses", "empty.example", "", false, "failed", "no_usable_ip"},
		{"private answer", "private.example", "", false, "failed", "dest_rejected"},
		{"kill switch", "xray.example", "fail", true, "failed", "xray_dial_failed"},
		{"direct fallback", "private.example", "fail", false, "failed", "dest_rejected"},
		{"initial write", "write.example", "closed", true, "failed", "initial_write_failed"},
		{"success", "ok.example", "ok", true, "closed", ""},
		{"refused", "other.test", "", false, "refused", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var events []logs.Conn
			var dialed bool
			e := New(Options{
				Events: func(ev logs.Conn) { events = append(events, ev) },
				XrayDial: func(_ context.Context, tag, addr string) (net.Conn, string, error) {
					dialed = true
					if tag == "fail" {
						return nil, "", errors.New("sensitive dial detail")
					}
					c, peer := net.Pipe()
					if tag == "closed" {
						peer.Close()
					} else {
						go func() {
							defer peer.Close()
							_, _ = peer.Read(make([]byte, 4096))
						}()
					}
					return c, tag, nil
				},
			})
			if err := e.Apply(Config{
				Upstreams:   []string{pc.LocalAddr().String()},
				XrayEnabled: true, XrayKillSwitch: tc.killSwitch,
				Groups: []GroupConf{{ID: 1, Layer: "L7", Domains: []string{"domain:example"}, XrayOutbound: tc.outbound}},
			}); err != nil {
				t.Fatal(err)
			}
			client, server := net.Pipe()
			defer client.Close()
			done := make(chan struct{})
			go func() {
				defer close(done)
				e.handle(&tcpAddrConn{Conn: server, remote: &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1)}}, false)
			}()
			if _, err := fmt.Fprintf(client, "GET / HTTP/1.1\r\nHost: %s\r\n\r\n", tc.host); err != nil {
				t.Fatal(err)
			}
			client.Close()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("L7 handler did not finish")
			}
			if dialed != (tc.outbound != "") || len(events) != 1 {
				t.Fatalf("Xray dialed=%t, events=%+v", dialed, events)
			}
			ev := events[0]
			if ev.Result != tc.result || ev.FailStage != tc.stage {
				t.Fatalf("got result=%q stage=%q, want %q %q", ev.Result, ev.FailStage, tc.result, tc.stage)
			}
			raw, err := json.Marshal(ev)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(raw), "sensitive dial detail") || strings.Contains(string(raw), `"fail_stage"`) != (tc.stage != "") {
				t.Fatalf("unexpected live event JSON: %s", raw)
			}
		})
	}
}
