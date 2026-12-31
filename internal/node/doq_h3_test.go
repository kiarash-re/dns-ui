package node

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/quic-go/quic-go/http3"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/dnssrv"
	"github.com/Sir-MmD/dns-ui/internal/engine"
	"github.com/Sir-MmD/dns-ui/internal/match"
	"github.com/Sir-MmD/dns-ui/internal/pki"
)

func h3Listener(t *testing.T, port int) config.Listener {
	t.Helper()
	var l config.Listener
	if err := json.Unmarshal([]byte(fmt.Sprintf(`{"proto":"doh","ip":"127.0.0.1","port":%d,"enabled":true,"http3":true}`, port)), &l); err != nil {
		t.Fatal(err)
	}
	return l
}

func reserveDNSPort(t *testing.T) (net.PacketConn, int) {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	return pc, pc.LocalAddr().(*net.UDPAddr).Port
}

func TestPreflightQUICConflicts(t *testing.T) {
	pc, port := reserveDNSPort(t)
	h3 := h3Listener(t, port)
	doq := config.Listener{Proto: "doq", IP: "127.0.0.1", Port: port, Enabled: true}
	for _, l := range []config.Listener{doq, h3} {
		if err := checkEncryptedBindings([]config.Listener{l}, false, pc.LocalAddr().String(), nil); err == nil || !strings.Contains(err.Error(), "UDP") {
			t.Errorf("%s failed to detect occupied UDP port: %v", l.Proto, err)
		}
	}
	if err := checkEncryptedBindings([]config.Listener{doq}, false, "", []dnssrv.ListenerStatus{{Proto: "doq", Addr: pc.LocalAddr().String(), Up: true}}); err != nil {
		t.Fatal(err)
	}
	if err := checkEncryptedBindings([]config.Listener{h3}, false, pc.LocalAddr().String(), []dnssrv.ListenerStatus{{Proto: "h3", Addr: pc.LocalAddr().String(), Up: true}}); err != nil {
		t.Fatalf("owned HTTP/3: %v", err)
	}
	pc.Close()
	if err := checkEncryptedBindings([]config.Listener{doq, h3}, false, "", nil); err == nil {
		t.Error("accepted competing QUIC listeners")
	}
	dot := doq
	dot.Proto = "dot"
	if err := checkEncryptedBindings([]config.Listener{doq, dot}, false, "", nil); err != nil {
		t.Fatal(err)
	}
}

func TestPreflightQUICDefaultPortConflicts(t *testing.T) {
	for _, tc := range []struct {
		l    config.Listener
		port int
	}{
		{config.Listener{Proto: "doq", IP: "127.0.0.1", Enabled: true}, 853},
		{h3Listener(t, 0), 443},
	} {
		plain := config.Listener{Proto: "udp", IP: "0.0.0.0", Port: tc.port, Enabled: true}
		listeners := []config.Listener{plain, tc.l}
		if _, err := stageCandidateConfig(engine.Config{Version: 1, DNS: &engine.DNSConfig{Enabled: true, Listeners: listeners}}); err == nil {
			t.Errorf("staged competing UDP listeners on %d", tc.port)
		}
		if err := checkEncryptedBindings(listeners, false, "", nil); err == nil || !strings.Contains(err.Error(), "UDP") {
			t.Errorf("missed UDP conflict on %d: %v", tc.port, err)
		}
	}
}

func TestDoQConfigValidation(t *testing.T) {
	l := h3Listener(t, 853)
	l.Proto = "doq"
	for _, bad := range []config.Listener{l, {Proto: "doq", Port: 53, Enabled: true}} {
		if _, err := stageCandidateConfig(engine.Config{Version: 1, DNS: &engine.DNSConfig{Enabled: true, Listeners: []config.Listener{bad}}}); err == nil {
			t.Errorf("invalid listener accepted: %+v", bad)
		}
	}
	s := &Server{dns: dnssrv.New(slog.Default(), nil, nil, nil, nil)}
	defer s.dns.Stop()
	_, port := reserveDNSPort(t)
	if err := s.applyDNS(engine.Config{DNS: &engine.DNSConfig{Enabled: true, Listeners: []config.Listener{{Proto: "doq", IP: "127.0.0.1", Port: port, Enabled: true}}}}); err == nil || !strings.Contains(err.Error(), "TLS") {
		t.Fatalf("DoQ should validate TLS before binding: %v", err)
	}
}

func TestHTTP3DoH(t *testing.T) {
	s := &Server{log: slog.Default()}
	s.dns = dnssrv.New(s.log, nil, nil, nil, s.dnsCert.Load)
	t.Cleanup(s.dns.CloseSyntheticProbe)
	t.Cleanup(s.stopDoH)
	p := dnssrv.NewPolicy()
	p.Whitelist = true
	p.Matcher = match.Build([]match.Group{{ID: 1, Domains: []string{"dns.test"}}}, nil)
	p.Groups[1] = &dnssrv.GroupRule{ID: 1, NodeID: 1}
	p.Targets[1] = &dnssrv.Target{NodeID: 1, Up: true, Addr4: netip.MustParseAddr("192.0.2.1")}
	p.AddClient(&dnssrv.ClientRule{ID: 1, All: true, AuthKey: "secret"}, nil)
	s.dns.SetPolicy(p)
	roots := x509.NewCertPool()
	issue := func() *tls.Certificate {
		c, err := pki.SelfSigned([]string{"127.0.0.1"})
		if err != nil {
			t.Fatal(err)
		}
		leaf, err := x509.ParseCertificate(c.Certificate[0])
		if err != nil {
			t.Fatal(err)
		}
		roots.AddCert(leaf)
		return &c
	}
	first, second := issue(), issue()
	s.dnsCert.Store(first)
	pc, port := reserveDNSPort(t)
	addr := pc.LocalAddr().String()
	l := h3Listener(t, port)
	plain := config.Listener{Proto: "doh", IP: l.IP, Port: port, Enabled: true}
	if err := s.applyDoH(false, &plain); err != nil {
		t.Fatal(err)
	}
	tc := &tls.Config{RootCAs: roots}
	tcp := &http.Client{Transport: &http.Transport{TLSClientConfig: tc}, Timeout: 3 * time.Second}
	defer tcp.CloseIdleConnections()
	query := new(dns.Msg).SetQuestion("dns.test.", dns.TypeA)
	wire, err := query.Pack()
	if err != nil {
		t.Fatal(err)
	}
	request := func(client *http.Client, method, path string, want int) *http.Response {
		t.Helper()
		url := "https://" + addr + path
		var body io.Reader
		if method == "GET" {
			url += "?dns=" + base64.RawURLEncoding.EncodeToString(wire)
		} else {
			body = bytes.NewReader(wire)
		}
		req, err := http.NewRequestWithContext(t.Context(), method, url, body)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/dns-message")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		if err != nil || resp.StatusCode != want {
			t.Fatalf("%s status %d: %s %v", method, resp.StatusCode, b, err)
		}
		if want == 200 {
			m := new(dns.Msg)
			if err = m.Unpack(b); err != nil || m.Id != query.Id || !m.Response {
				t.Fatalf("invalid DNS reply: %v %v", m, err)
			}
			if strings.HasSuffix(path, "/secret") {
				if m.Rcode != dns.RcodeSuccess || len(m.Answer) != 1 {
					t.Fatalf("token query: %v", m)
				}
			} else if m.Rcode != dns.RcodeRefused {
				t.Fatalf("bad token accepted: %v", m)
			}
		}
		return resp
	}
	const path = "/dns-query/secret"
	if err := s.applyDoH(false, &l); err == nil {
		t.Error("enabled HTTP/3 over occupied UDP")
	}
	if alt := request(tcp, "GET", path, 200).Header.Get("Alt-Svc"); alt != "" {
		t.Fatalf("advertised failed listener %q", alt)
	}
	pc.Close()
	if err := s.applyDoH(false, &l); err != nil {
		t.Fatal(err)
	}
	if alt := request(tcp, "GET", path, 200).Header.Get("Alt-Svc"); alt != fmt.Sprintf(`h3=":%d"; ma=86400`, port) {
		t.Fatalf("Alt-Svc %q", alt)
	}
	newClient := func() *http.Client {
		tr := &http3.Transport{TLSClientConfig: tc.Clone()}
		t.Cleanup(func() { tr.Close() })
		return &http.Client{Transport: tr, Timeout: 3 * time.Second}
	}
	h3 := newClient()
	request(h3, "GET", "/dns-query/wrong", 200)
	if err := s.dns.SetAdmission(dnssrv.AdmissionConfig{Mode: "enforce", QPS: 1, Burst: 2}); err != nil {
		t.Fatal(err)
	}
	for _, method := range []string{"GET", "POST"} {
		resp := request(h3, method, path, 200)
		if resp.ProtoMajor != 3 || !bytes.Equal(resp.TLS.PeerCertificates[0].Raw, first.Certificate[0]) {
			t.Fatal("unexpected HTTP/3 handshake")
		}
	}
	request(h3, "GET", path, 429)
	request(tcp, "POST", path, 429)
	if err := s.dns.SetAdmission(dnssrv.AdmissionConfig{}); err != nil {
		t.Fatal(err)
	}
	s.dnsCert.Store(second)
	l.Path = "/new"
	if err := s.applyDoH(false, &l); err != nil {
		t.Fatal(err)
	}
	request(h3, "GET", path, 404)
	if resp := request(newClient(), "GET", "/new/secret", 200); !bytes.Equal(resp.TLS.PeerCertificates[0].Raw, second.Certificate[0]) {
		t.Fatal("stale HTTP/3 cert")
	}
	_, busy := reserveDNSPort(t)
	bad := h3Listener(t, busy)
	if err := s.applyDoH(false, &bad); err == nil {
		t.Fatal("accepted failed rebind")
	}
	request(h3, "POST", "/new/secret", 200)
	request(tcp, "GET", "/new/secret", 200)
	// A rejected replacement must not retire the live encrypted endpoints.
	invalid := &engine.DNSConfig{Enabled: true, Upstreams: []string{"https://["}, Listeners: []config.Listener{{Proto: "udp", Enabled: false}}}
	if err := s.applyDNS(engine.Config{DNS: invalid}); err == nil {
		t.Fatal("invalid DNS upstream accepted")
	}
	if s.dnsCert.Load() != second {
		t.Fatal("failed reload removed live certificate")
	}
	request(h3, "GET", "/new/secret", 200)
	if err := s.applyDoH(false, &plain); err != nil {
		t.Fatal(err)
	}
	if alt := request(tcp, "GET", path, 200).Header.Get("Alt-Svc"); alt != "" {
		t.Fatalf("stale Alt-Svc %q", alt)
	}
	if err := s.applyDoH(false, &l); err != nil {
		t.Fatal(err)
	}
	s.stopDoH()
	if err := checkEncryptedBindings([]config.Listener{l}, false, "", nil); err != nil {
		t.Fatalf("listener leaked: %v", err)
	}
}
