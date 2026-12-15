package probe

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestEncryptedPathDoHExchange(t *testing.T) {
	q := new(dns.Msg)
	q.SetQuestion("example.org.", dns.TypeA)
	mode := "ok"
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/dns-query" || r.Header.Get("Accept") != "application/dns-message" {
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.String())
		}
		var wire []byte
		var err error
		if r.Method == http.MethodGet {
			wire, err = base64.RawURLEncoding.DecodeString(r.URL.Query().Get("dns"))
		} else {
			if r.Header.Get("Content-Type") != "application/dns-message" {
				t.Error("missing content type")
			}
			wire, err = io.ReadAll(r.Body)
		}
		var got dns.Msg
		if err != nil || got.Unpack(wire) != nil || got.Id != q.Id {
			t.Errorf("invalid DNS query: %v", err)
			w.WriteHeader(400)
			return
		}
		answer := new(dns.Msg)
		answer.SetReply(&got)
		if mode == "mismatch" {
			answer.Id++
		}
		out, _ := answer.Pack()
		w.Header().Set("Content-Type", "application/dns-message")
		switch mode {
		case "status":
			w.WriteHeader(503)
		case "type":
			w.Header().Set("Content-Type", "text/plain")
		case "oversize":
			out = make([]byte, 65536)
		case "invalid":
			out = []byte{1, 2}
		}
		_, _ = w.Write(out)
	}))
	defer s.Close()
	host, portString, _ := net.SplitHostPort(s.Listener.Addr().String())
	port, _ := strconv.Atoi(portString)
	path := EncryptedPath{Host: "example.org", Port: port, Path: "/dns-query"}
	tc := s.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	// Use the test certificate name while dialing the advertised IP.
	tc.ServerName = "example.com"
	for _, proto := range []string{"doh_get", "doh_post"} {
		for _, test := range []struct {
			mode string
			ok   bool
		}{{"ok", true}, {"status", false}, {"type", false}, {"mismatch", false}, {"invalid", false}, {"oversize", false}} {
			t.Run(proto+"/"+test.mode, func(t *testing.T) {
				mode = test.mode
				got, err := path.exchange(context.Background(), proto, net.JoinHostPort(host, "53"), q, time.Second, tc)
				if (err == nil) != test.ok || (test.ok && (got == nil || !got.Response || got.Id != q.Id)) {
					t.Fatalf("answer=%+v err=%v", got, err)
				}
			})
		}
	}
	bad := tc.Clone()
	bad.ServerName = "wrong.example"
	if _, err := path.exchange(context.Background(), "doh_get", net.JoinHostPort(host, "53"), q, time.Second, bad); err == nil {
		t.Fatal("accepted wrong certificate name")
	}
}

func TestEncryptedPathDoTExchange(t *testing.T) {
	certServer := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer certServer.Close()
	cfg := &tls.Config{Certificates: certServer.TLS.Certificates, MinVersion: tls.VersionTLS12}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	server := &dns.Server{Listener: ln, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) { a := new(dns.Msg); a.SetReply(q); _ = w.WriteMsg(a) })}
	go func() { _ = server.ActivateAndServe() }()
	defer server.Shutdown()
	host, portString, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portString)
	tc := certServer.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	tc.ServerName = "example.com"
	q := new(dns.Msg)
	q.SetQuestion("example.org.", dns.TypeA)
	p := EncryptedPath{Host: "example.com", Port: port}
	answer, err := p.exchange(context.Background(), "dot", net.JoinHostPort(host, "53"), q, time.Second, tc)
	if err != nil || answer == nil || !answer.Response || answer.Id != q.Id {
		t.Fatalf("answer=%+v err=%v", answer, err)
	}
	tc.ServerName = "wrong.example"
	if _, err := p.exchange(context.Background(), "dot", net.JoinHostPort(host, "53"), q, time.Second, tc); err == nil {
		t.Fatal("accepted wrong certificate name")
	}
}
