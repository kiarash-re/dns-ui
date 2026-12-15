package dnssrv

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/logs"
	"github.com/Sir-MmD/dns-ui/internal/match"
	"github.com/Sir-MmD/dns-ui/internal/resolver"
)

type testPKI struct {
	caCert *x509.Certificate
	caKey  *ecdsa.PrivateKey
	pool   *x509.CertPool
}

func newTestPKI(t *testing.T) *testPKI {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	now := time.Now().UTC()
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "PacketWay Local Test CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create CA cert: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse CA cert: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	return &testPKI{caCert: caCert, caKey: caKey, pool: pool}
}

func (p *testPKI) issueLeaf(t *testing.T, serial int64, dnsNames []string, notBefore, notAfter time.Time) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate leaf key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: dnsNames[0]},
		DNSNames:     dnsNames,
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, p.caCert, &key.PublicKey, p.caKey)
	if err != nil {
		t.Fatalf("create leaf cert: %v", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse leaf cert: %v", err)
	}
	return tls.Certificate{
		Certificate: [][]byte{der, p.caCert.Raw},
		PrivateKey:  key,
		Leaf:        leaf,
	}
}

func startLocalMockUpstream(t *testing.T, aRecords map[string]string) string {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock upstream: %v", err)
	}
	srv := &dns.Server{
		PacketConn: pc,
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			m := new(dns.Msg)
			m.SetReply(r)
			if len(r.Question) == 1 {
				q := r.Question[0]
				name := strings.ToLower(strings.TrimSuffix(q.Name, "."))
				if ipStr, ok := aRecords[name]; ok && q.Qtype == dns.TypeA {
					m.Answer = append(m.Answer, &dns.A{
						Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
						A:   net.ParseIP(ipStr).To4(),
					})
				}
			}
			_ = w.WriteMsg(m)
		}),
	}
	started := make(chan struct{})
	srv.NotifyStartedFunc = func() { close(started) }
	go func() { _ = srv.ActivateAndServe() }()
	<-started
	t.Cleanup(func() { _ = srv.Shutdown() })
	return pc.LocalAddr().String()
}

func boundListenerAddr(t *testing.T, s *Server, proto string) string {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, set := range s.servers {
		for _, srv := range set {
			switch proto {
			case "udp":
				if srv.PacketConn != nil {
					return srv.PacketConn.LocalAddr().String()
				}
			case "tcp":
				if srv.Listener != nil && srv.Net != "tcp-tls" {
					return srv.Listener.Addr().String()
				}
			case "dot":
				if srv.Listener != nil && srv.Net == "tcp-tls" {
					return srv.Listener.Addr().String()
				}
			}
		}
	}
	t.Fatalf("no bound %s listener found", proto)
	return ""
}

func startLocalDoHFixture(t *testing.T, s *Server, getCert func() *tls.Certificate) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/dns-query", func(w http.ResponseWriter, r *http.Request) {
		client := testClientIP(r)
		s.ServeDoH(w, r, client)
	})
	mux.HandleFunc("/dns-query/", func(w http.ResponseWriter, r *http.Request) {
		token := strings.TrimPrefix(r.URL.Path, "/dns-query/")
		client := testClientIP(r)
		s.ServeDoHWithToken(w, r, client, token)
	})
	ts := httptest.NewUnstartedServer(mux)
	ts.TLS = &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			c := getCert()
			if c == nil {
				return nil, errors.New("no certificate")
			}
			return c, nil
		},
	}
	ts.StartTLS()
	t.Cleanup(ts.Close)
	return ts
}

func testClientIP(r *http.Request) netip.Addr {
	if raw := strings.TrimSpace(r.Header.Get("X-Test-Client-IP")); raw != "" {
		if ip, err := netip.ParseAddr(raw); err == nil {
			return ip.Unmap()
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil {
		if ip, err := netip.ParseAddr(host); err == nil {
			return ip.Unmap()
		}
	}
	return netip.MustParseAddr("127.0.0.1")
}

func newDoHHTTPClient(caPool *x509.CertPool, serverName string) *http.Client {
	return &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs:    caPool,
				ServerName: serverName,
				MinVersion: tls.VersionTLS12,
			},
		},
	}
}

func exchangeDoH(t *testing.T, client *http.Client, method, endpoint string, q *dns.Msg, clientIP string) (*dns.Msg, int) {
	t.Helper()
	wire, err := q.Pack()
	if err != nil {
		t.Fatalf("pack query: %v", err)
	}
	var req *http.Request
	switch method {
	case http.MethodGet:
		u := endpoint + "?dns=" + base64.RawURLEncoding.EncodeToString(wire)
		req, err = http.NewRequestWithContext(context.Background(), http.MethodGet, u, nil)
	case http.MethodPost:
		req, err = http.NewRequestWithContext(context.Background(), http.MethodPost, endpoint, bytes.NewReader(wire))
		if err == nil {
			req.Header.Set("Content-Type", "application/dns-message")
		}
	default:
		t.Fatalf("unsupported DoH method %s", method)
	}
	if err != nil {
		t.Fatalf("build DoH request: %v", err)
	}
	req.Header.Set("Accept", "application/dns-message")
	if clientIP != "" {
		req.Header.Set("X-Test-Client-IP", clientIP)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("DoH %s %s failed: %v", method, endpoint, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read DoH response: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, resp.StatusCode
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/dns-message" {
		t.Fatalf("expected Content-Type application/dns-message, got %q", ct)
	}
	ans := new(dns.Msg)
	if err := ans.Unpack(body); err != nil {
		t.Fatalf("unpack DoH wire answer: %v", err)
	}
	return ans, resp.StatusCode
}

func exchangeDoT(addr, serverName string, caPool *x509.CertPool, q *dns.Msg) (*dns.Msg, *tls.ConnectionState, error) {
	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: 3 * time.Second},
		Config: &tls.Config{
			ServerName: serverName,
			RootCAs:    caPool,
			MinVersion: tls.VersionTLS12,
		},
	}
	conn, err := dialer.DialContext(context.Background(), "tcp4", addr)
	if err != nil {
		return nil, nil, err
	}
	defer conn.Close()
	tlsConn := conn.(*tls.Conn)
	state := tlsConn.ConnectionState()
	dc := &dns.Conn{Conn: tlsConn}
	_ = dc.SetDeadline(time.Now().Add(3 * time.Second))
	if err := dc.WriteMsg(q); err != nil {
		return nil, &state, err
	}
	resp, err := dc.ReadMsg()
	return resp, &state, err
}

func firstA(m *dns.Msg) string {
	for _, rr := range m.Answer {
		if a, ok := rr.(*dns.A); ok {
			return a.A.String()
		}
	}
	return ""
}

func TestPacketWayCrossProtocolPublicAnswers(t *testing.T) {
	pki := newTestPKI(t)
	now := time.Now().UTC()
	leaf := pki.issueLeaf(t, 10, []string{"dns.local.test", "*.dns.local.test"}, now.Add(-time.Hour), now.Add(24*time.Hour))

	upAddr := startLocalMockUpstream(t, map[string]string{
		"direct.example": "198.51.100.88",
	})
	res, err := resolver.New([]string{upAddr}, 0)
	if err != nil {
		t.Fatalf("new resolver: %v", err)
	}

	srv := New(slog.New(slog.NewTextHandler(io.Discard, nil)), nil, nil, nil, func() *tls.Certificate { return &leaf })
	srv.SetResolver(res)

	pol := NewPolicy()
	pol.Whitelist = false
	pol.Domain = "dns.local.test"
	pol.Targets[1] = &Target{NodeID: 1, Name: "edge-1", Addr4: netip.MustParseAddr("203.0.113.10"), Up: true}
	pol.Groups[1] = &GroupRule{ID: 1, Name: "Apps", Layer: logs.L7, NodeID: 1, NodeIDs: []int64{1}}
	pol.Matcher = match.Build([]match.Group{{ID: 1, Domains: []string{"app.example"}}}, nil)
	srv.SetPolicy(pol)

	if err := srv.Start(config.DNS{
		Listeners: []config.Listener{
			{Proto: "udp", IP: "127.0.0.1", Port: 0, Enabled: true},
			{Proto: "tcp", IP: "127.0.0.1", Port: 0, Enabled: true},
			{Proto: "dot", IP: "127.0.0.1", Port: 0, Enabled: true},
		},
	}); err != nil {
		t.Fatalf("start listeners: %v", err)
	}
	t.Cleanup(srv.Stop)

	udpAddr := boundListenerAddr(t, srv, "udp")
	tcpAddr := boundListenerAddr(t, srv, "tcp")
	dotAddr := boundListenerAddr(t, srv, "dot")
	dohSrv := startLocalDoHFixture(t, srv, func() *tls.Certificate { return &leaf })
	httpClient := newDoHHTTPClient(pki.pool, "dns.local.test")

	cases := []struct {
		domain string
		qtype  uint16
		wantA  string
	}{
		{domain: "app.example.", qtype: dns.TypeA, wantA: "203.0.113.10"},
		{domain: "app.example.", qtype: dns.TypeAAAA, wantA: ""},
		{domain: "direct.example.", qtype: dns.TypeA, wantA: "198.51.100.88"},
	}

	for _, tc := range cases {
		q := new(dns.Msg)
		q.SetQuestion(tc.domain, tc.qtype)

		// 1. UDP
		udpResp, _, err := (&dns.Client{Net: "udp", Timeout: 3 * time.Second}).Exchange(q.Copy(), udpAddr)
		if err != nil {
			t.Fatalf("udp %s: %v", tc.domain, err)
		}
		if udpResp.Rcode != dns.RcodeSuccess || firstA(udpResp) != tc.wantA {
			t.Fatalf("udp %s: rcode=%d got=%q want=%q", tc.domain, udpResp.Rcode, firstA(udpResp), tc.wantA)
		}

		// 2. TCP
		tcpResp, _, err := (&dns.Client{Net: "tcp", Timeout: 3 * time.Second}).Exchange(q.Copy(), tcpAddr)
		if err != nil {
			t.Fatalf("tcp %s: %v", tc.domain, err)
		}
		if tcpResp.Rcode != dns.RcodeSuccess || firstA(tcpResp) != tc.wantA {
			t.Fatalf("tcp %s: rcode=%d got=%q want=%q", tc.domain, tcpResp.Rcode, firstA(tcpResp), tc.wantA)
		}

		// 3. DoT (TLS)
		dotResp, st, err := exchangeDoT(dotAddr, "dns.local.test", pki.pool, q.Copy())
		if err != nil {
			t.Fatalf("dot %s: %v", tc.domain, err)
		}
		if !st.HandshakeComplete || len(st.PeerCertificates) == 0 {
			t.Fatalf("dot %s: missing TLS handshake state", tc.domain)
		}
		if dotResp.Rcode != dns.RcodeSuccess || firstA(dotResp) != tc.wantA {
			t.Fatalf("dot %s: rcode=%d got=%q want=%q", tc.domain, dotResp.Rcode, firstA(dotResp), tc.wantA)
		}

		// 4. DoH GET
		dohGetResp, code := exchangeDoH(t, httpClient, http.MethodGet, dohSrv.URL+"/dns-query", q.Copy(), "198.51.100.20")
		if code != http.StatusOK || dohGetResp.Rcode != dns.RcodeSuccess || firstA(dohGetResp) != tc.wantA {
			t.Fatalf("doh GET %s: http=%d rcode=%d got=%q want=%q", tc.domain, code, dohGetResp.Rcode, firstA(dohGetResp), tc.wantA)
		}

		// 5. DoH POST
		dohPostResp, code := exchangeDoH(t, httpClient, http.MethodPost, dohSrv.URL+"/dns-query", q.Copy(), "198.51.100.20")
		if code != http.StatusOK || dohPostResp.Rcode != dns.RcodeSuccess || firstA(dohPostResp) != tc.wantA {
			t.Fatalf("doh POST %s: http=%d rcode=%d got=%q want=%q", tc.domain, code, dohPostResp.Rcode, firstA(dohPostResp), tc.wantA)
		}
	}

	counters := srv.QueryCounters()
	for _, proto := range []string{"udp", "tcp", "dot", "doh"} {
		var total int64
		for k, v := range counters {
			if k.Proto == proto {
				total += v
			}
		}
		if total == 0 {
			t.Fatalf("expected non-zero query counter for protocol %q, counters=%v", proto, counters)
		}
	}
}

func TestPacketWayCrossProtocolAuthenticatedAndSharedAdmission(t *testing.T) {
	pki := newTestPKI(t)
	now := time.Now().UTC()
	leaf := pki.issueLeaf(t, 20, []string{"dns.local.test", "*.dns.local.test"}, now.Add(-time.Hour), now.Add(24*time.Hour))

	upAddr := startLocalMockUpstream(t, map[string]string{
		"group2.example": "198.51.100.77",
	})
	res, err := resolver.New([]string{upAddr}, 0)
	if err != nil {
		t.Fatalf("new resolver: %v", err)
	}

	srv := New(slog.New(slog.NewTextHandler(io.Discard, nil)), nil, nil, nil, func() *tls.Certificate { return &leaf })
	srv.SetResolver(res)

	pol := NewPolicy()
	pol.Whitelist = true
	pol.Domain = "dns.local.test"
	pol.Targets[1] = &Target{NodeID: 1, Name: "edge-1", Addr4: netip.MustParseAddr("203.0.113.11"), Up: true}
	pol.Targets[2] = &Target{NodeID: 2, Name: "edge-2", Addr4: netip.MustParseAddr("203.0.113.22"), Up: true}
	pol.Groups[1] = &GroupRule{ID: 1, Name: "AllowedGroup", Layer: logs.L7, NodeID: 1, NodeIDs: []int64{1}}
	pol.Groups[2] = &GroupRule{ID: 2, Name: "RestrictedGroup", Layer: logs.L7, NodeID: 2, NodeIDs: []int64{2}}
	pol.Matcher = match.Build([]match.Group{
		{ID: 1, Domains: []string{"group1.example"}},
		{ID: 2, Domains: []string{"group2.example"}},
	}, nil)

	alpha := &ClientRule{ID: 101, Name: "alpha", AuthKey: "tokalpha", MaxDevices: 2, Groups: map[int64]bool{1: true}}
	blocked := &ClientRule{ID: 102, Name: "blocked", AuthKey: "tokblocked", MaxDevices: 2, All: true, Blocked: true}
	pol.AddClient(alpha, []string{"198.51.100.10"})
	pol.AddClient(blocked, []string{"198.51.100.11"})
	srv.SetPolicy(pol)

	if err := srv.Start(config.DNS{
		Listeners: []config.Listener{
			{Proto: "udp", IP: "127.0.0.1", Port: 0, Enabled: true},
			{Proto: "dot", IP: "127.0.0.1", Port: 0, Enabled: true},
		},
	}); err != nil {
		t.Fatalf("start listeners: %v", err)
	}
	t.Cleanup(srv.Stop)

	dotAddr := boundListenerAddr(t, srv, "dot")
	dohSrv := startLocalDoHFixture(t, srv, func() *tls.Certificate { return &leaf })
	httpClient := newDoHHTTPClient(pki.pool, "dns.local.test")

	qG1 := new(dns.Msg)
	qG1.SetQuestion("group1.example.", dns.TypeA)
	qG2 := new(dns.Msg)
	qG2.SetQuestion("group2.example.", dns.TypeA)

	// Unauthenticated queries from unknown IP must be REFUSED across DoH GET, DoH POST, DoT (bare domain), and plain Answer.
	unauthIP := "198.51.100.99"
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		ans, code := exchangeDoH(t, httpClient, method, dohSrv.URL+"/dns-query", qG1.Copy(), unauthIP)
		if code != http.StatusOK || ans.Rcode != dns.RcodeRefused {
			t.Fatalf("unauthenticated DoH %s: http=%d rcode=%d want REFUSED", method, code, ans.Rcode)
		}
	}
	dotBare, _, err := exchangeDoT(dotAddr, "dns.local.test", pki.pool, qG1.Copy())
	if err != nil {
		t.Fatalf("bare DoT exchange: %v", err)
	}
	if dotBare.Rcode != dns.RcodeRefused {
		t.Fatalf("bare DoT from non-whitelisted loopback: rcode=%d want REFUSED", dotBare.Rcode)
	}
	if plain := srv.Answer(context.Background(), qG1.Copy(), netip.MustParseAddr(unauthIP), "udp"); plain.Rcode != dns.RcodeRefused {
		t.Fatalf("plain UDP from unknown IP: rcode=%d want REFUSED", plain.Rcode)
	}

	// Blocked and unknown tokens must be REFUSED across DoH GET, DoH POST, and DoT.
	for _, badTok := range []string{"tokblocked", "tokunknown"} {
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			ans, code := exchangeDoH(t, httpClient, method, dohSrv.URL+"/dns-query/"+badTok, qG1.Copy(), unauthIP)
			if code != http.StatusOK || ans.Rcode != dns.RcodeRefused {
				t.Fatalf("bad token %q DoH %s: http=%d rcode=%d want REFUSED", badTok, method, code, ans.Rcode)
			}
		}
		dotBad, _, err := exchangeDoT(dotAddr, badTok+".dns.local.test", pki.pool, qG1.Copy())
		if err != nil {
			t.Fatalf("bad token %q DoT: %v", badTok, err)
		}
		if dotBad.Rcode != dns.RcodeRefused {
			t.Fatalf("bad token %q DoT: rcode=%d want REFUSED", badTok, dotBad.Rcode)
		}
	}

	// Valid token over DoH GET & POST and DoT: allowed Group 1 gets L7 target, restricted Group 2 goes direct to upstream.
	learnedIP := "198.51.100.44"
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		ans1, code := exchangeDoH(t, httpClient, method, dohSrv.URL+"/dns-query/tokalpha", qG1.Copy(), learnedIP)
		if code != http.StatusOK || ans1.Rcode != dns.RcodeSuccess || firstA(ans1) != "203.0.113.11" {
			t.Fatalf("auth DoH %s group1: http=%d rcode=%d got=%q", method, code, ans1.Rcode, firstA(ans1))
		}
		ans2, code := exchangeDoH(t, httpClient, method, dohSrv.URL+"/dns-query/tokalpha", qG2.Copy(), learnedIP)
		if code != http.StatusOK || ans2.Rcode != dns.RcodeSuccess || firstA(ans2) != "198.51.100.77" {
			t.Fatalf("auth DoH %s restricted group2: http=%d rcode=%d got=%q want upstream 198.51.100.77", method, code, ans2.Rcode, firstA(ans2))
		}
	}

	dotAuth1, _, err := exchangeDoT(dotAddr, "tokalpha.dns.local.test", pki.pool, qG1.Copy())
	if err != nil {
		t.Fatalf("auth DoT group1: %v", err)
	}
	if dotAuth1.Rcode != dns.RcodeSuccess || firstA(dotAuth1) != "203.0.113.11" {
		t.Fatalf("auth DoT group1: rcode=%d got=%q", dotAuth1.Rcode, firstA(dotAuth1))
	}
	dotAuth2, _, err := exchangeDoT(dotAddr, "tokalpha.dns.local.test", pki.pool, qG2.Copy())
	if err != nil {
		t.Fatalf("auth DoT group2: %v", err)
	}
	if dotAuth2.Rcode != dns.RcodeSuccess || firstA(dotAuth2) != "198.51.100.77" {
		t.Fatalf("auth DoT restricted group2: rcode=%d got=%q want upstream 198.51.100.77", dotAuth2.Rcode, firstA(dotAuth2))
	}

	// Shared admission: learnedIP authenticated via DoH is now admitted on plain UDP with the exact same group ACL.
	plainG1 := srv.Answer(context.Background(), qG1.Copy(), netip.MustParseAddr(learnedIP), "udp")
	if plainG1.Rcode != dns.RcodeSuccess || firstA(plainG1) != "203.0.113.11" {
		t.Fatalf("shared admission UDP group1 after DoH learn: rcode=%d got=%q", plainG1.Rcode, firstA(plainG1))
	}
	plainG2 := srv.Answer(context.Background(), qG2.Copy(), netip.MustParseAddr(learnedIP), "udp")
	if plainG2.Rcode != dns.RcodeSuccess || firstA(plainG2) != "198.51.100.77" {
		t.Fatalf("shared admission UDP restricted group2: rcode=%d got=%q", plainG2.Rcode, firstA(plainG2))
	}

	// Revoking/blocking alpha immediately enforces REFUSED across DoH, DoT, and plain UDP.
	srv.UpdateClients([]ClientUpdate{{
		Rule: &ClientRule{ID: 101, Name: "alpha", AuthKey: "tokalpha", MaxDevices: 2, Groups: map[int64]bool{1: true}, Blocked: true},
		IPs:  []string{"198.51.100.10"},
	}}, nil)

	revokedDoH, code := exchangeDoH(t, httpClient, http.MethodPost, dohSrv.URL+"/dns-query/tokalpha", qG1.Copy(), learnedIP)
	if code != http.StatusOK || revokedDoH.Rcode != dns.RcodeRefused {
		t.Fatalf("revoked client DoH POST: http=%d rcode=%d want REFUSED", code, revokedDoH.Rcode)
	}
	revokedDoT, _, err := exchangeDoT(dotAddr, "tokalpha.dns.local.test", pki.pool, qG1.Copy())
	if err != nil {
		t.Fatalf("revoked client DoT: %v", err)
	}
	if revokedDoT.Rcode != dns.RcodeRefused {
		t.Fatalf("revoked client DoT: rcode=%d want REFUSED", revokedDoT.Rcode)
	}
	if revokedPlain := srv.Answer(context.Background(), qG1.Copy(), netip.MustParseAddr(learnedIP), "udp"); revokedPlain.Rcode != dns.RcodeRefused {
		t.Fatalf("revoked client plain UDP: rcode=%d want REFUSED", revokedPlain.Rcode)
	}
}

func TestPacketWayDoTAndDoHNegativeAndRenewal(t *testing.T) {
	pki := newTestPKI(t)
	now := time.Now().UTC()

	// 1. Missing certificate rejects DoT start while still starting plain UDP listener.
	srvMissing := New(slog.New(slog.NewTextHandler(io.Discard, nil)), nil, nil, nil, nil)
	t.Cleanup(srvMissing.Stop)
	err := srvMissing.Start(config.DNS{
		Listeners: []config.Listener{
			{Proto: "udp", IP: "127.0.0.1", Port: 0, Enabled: true},
			{Proto: "dot", IP: "127.0.0.1", Port: 0, Enabled: true},
		},
	})
	if err == nil {
		t.Fatal("expected error starting DoT without certificate")
	}
	running, _, statuses := srvMissing.Running()
	if !running {
		t.Fatal("expected plain UDP listener to remain up when DoT certificate is missing")
	}
	var dotStatus ListenerStatus
	for _, st := range statuses {
		if st.Proto == "dot" {
			dotStatus = st
		}
	}
	if dotStatus.Up || dotStatus.Error == "" {
		t.Fatalf("expected DoT listener status down with error, got %+v", dotStatus)
	}

	// 2. Occupied port fails cleanly with error status on the affected listener.
	blocker, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("occupy local port: %v", err)
	}
	defer blocker.Close()
	occupiedPort := blocker.Addr().(*net.TCPAddr).Port

	validCertV1 := pki.issueLeaf(t, 101, []string{"dns.local.test", "*.dns.local.test"}, now.Add(-time.Hour), now.Add(24*time.Hour))
	srvBusy := New(slog.New(slog.NewTextHandler(io.Discard, nil)), nil, nil, nil, func() *tls.Certificate { return &validCertV1 })
	t.Cleanup(srvBusy.Stop)
	if err := srvBusy.Start(config.DNS{
		Listeners: []config.Listener{{Proto: "dot", IP: "127.0.0.1", Port: occupiedPort, Enabled: true}},
	}); err == nil {
		t.Fatalf("expected occupied port %d to fail DoT start", occupiedPort)
	}
	_, _, busyStatuses := srvBusy.Running()
	if len(busyStatuses) != 1 || busyStatuses[0].Up || busyStatuses[0].Error == "" {
		t.Fatalf("expected occupied DoT listener to report error, got %+v", busyStatuses)
	}

	// 3. Expired certificate is rejected by standard TLS verification.
	expiredCert := pki.issueLeaf(t, 102, []string{"dns.local.test"}, now.Add(-48*time.Hour), now.Add(-time.Hour))
	srvExpired := New(slog.New(slog.NewTextHandler(io.Discard, nil)), nil, nil, nil, func() *tls.Certificate { return &expiredCert })
	t.Cleanup(srvExpired.Stop)
	if err := srvExpired.Start(config.DNS{
		Listeners: []config.Listener{{Proto: "dot", IP: "127.0.0.1", Port: 0, Enabled: true}},
	}); err != nil {
		t.Fatalf("start expired-cert DoT listener: %v", err)
	}
	q := new(dns.Msg)
	q.SetQuestion("app.example.", dns.TypeA)
	if _, _, err := exchangeDoT(boundListenerAddr(t, srvExpired, "dot"), "dns.local.test", pki.pool, q.Copy()); err == nil {
		t.Fatal("expected TLS client to reject expired DoT certificate")
	} else {
		var certErr x509.CertificateInvalidError
		if !errors.As(err, &certErr) || certErr.Reason != x509.Expired {
			t.Fatalf("expected x509.Expired error, got %v", err)
		}
	}

	// 4. Wrong SNI fails TLS hostname verification, and live certificate renewal swaps served leaf without restart.
	var currentCert atomic.Pointer[tls.Certificate]
	currentCert.Store(&validCertV1)

	srvRenew := New(slog.New(slog.NewTextHandler(io.Discard, nil)), nil, nil, nil, func() *tls.Certificate { return currentCert.Load() })
	pol := NewPolicy()
	pol.Whitelist = false
	pol.Domain = "dns.local.test"
	pol.Targets[1] = &Target{NodeID: 1, Name: "edge-1", Addr4: netip.MustParseAddr("203.0.113.55"), Up: true}
	pol.Groups[1] = &GroupRule{ID: 1, Name: "Apps", Layer: logs.L7, NodeID: 1, NodeIDs: []int64{1}}
	pol.Matcher = match.Build([]match.Group{{ID: 1, Domains: []string{"app.example"}}}, nil)
	srvRenew.SetPolicy(pol)
	if err := srvRenew.Start(config.DNS{
		Listeners: []config.Listener{{Proto: "dot", IP: "127.0.0.1", Port: 0, Enabled: true}},
	}); err != nil {
		t.Fatalf("start renewal DoT listener: %v", err)
	}
	t.Cleanup(srvRenew.Stop)
	dotAddr := boundListenerAddr(t, srvRenew, "dot")

	// Wrong SNI fails hostname check.
	if _, _, err := exchangeDoT(dotAddr, "wrong.other.test", pki.pool, q.Copy()); err == nil {
		t.Fatal("expected wrong SNI to fail TLS hostname verification")
	} else {
		var hostErr x509.HostnameError
		if !errors.As(err, &hostErr) {
			t.Fatalf("expected x509.HostnameError for wrong SNI, got %v", err)
		}
	}

	// Before renewal: serial 101 and valid answer.
	resp1, st1, err := exchangeDoT(dotAddr, "dns.local.test", pki.pool, q.Copy())
	if err != nil {
		t.Fatalf("DoT before renewal: %v", err)
	}
	if got := st1.PeerCertificates[0].SerialNumber.Int64(); got != 101 {
		t.Fatalf("before renewal serial=%d want 101", got)
	}
	if firstA(resp1) != "203.0.113.55" {
		t.Fatalf("before renewal answer=%q want 203.0.113.55", firstA(resp1))
	}

	// Swap certificate live (serial 202) and verify next TLS connection serves the renewed cert without restart.
	validCertV2 := pki.issueLeaf(t, 202, []string{"dns.local.test", "*.dns.local.test"}, now.Add(-time.Hour), now.Add(48*time.Hour))
	currentCert.Store(&validCertV2)

	resp2, st2, err := exchangeDoT(dotAddr, "dns.local.test", pki.pool, q.Copy())
	if err != nil {
		t.Fatalf("DoT after renewal: %v", err)
	}
	if got := st2.PeerCertificates[0].SerialNumber.Int64(); got != 202 {
		t.Fatalf("after renewal serial=%d want 202", got)
	}
	if firstA(resp2) != "203.0.113.55" {
		t.Fatalf("after renewal answer=%q want 203.0.113.55", firstA(resp2))
	}

	// 5. DoH HTTP protocol validation (405, 400, 503 when stopped).
	dohSrv := startLocalDoHFixture(t, srvRenew, func() *tls.Certificate { return currentCert.Load() })
	httpClient := newDoHHTTPClient(pki.pool, "dns.local.test")

	putReq, _ := http.NewRequestWithContext(context.Background(), http.MethodPut, dohSrv.URL+"/dns-query", nil)
	putResp, err := httpClient.Do(putReq)
	if err != nil {
		t.Fatalf("DoH PUT: %v", err)
	}
	putResp.Body.Close()
	if putResp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("DoH PUT status=%d want 405", putResp.StatusCode)
	}

	badGetResp, err := httpClient.Get(dohSrv.URL + "/dns-query?dns=%%%invalid")
	if err != nil {
		t.Fatalf("DoH bad GET: %v", err)
	}
	badGetResp.Body.Close()
	if badGetResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("DoH bad GET status=%d want 400", badGetResp.StatusCode)
	}

	badPostResp, err := httpClient.Post(dohSrv.URL+"/dns-query", "application/dns-message", bytes.NewReader([]byte{0x01, 0x02}))
	if err != nil {
		t.Fatalf("DoH bad POST: %v", err)
	}
	badPostResp.Body.Close()
	if badPostResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("DoH bad POST status=%d want 400", badPostResp.StatusCode)
	}

	srvRenew.Stop()
	_, stoppedCode := exchangeDoH(t, httpClient, http.MethodPost, dohSrv.URL+"/dns-query", q.Copy(), "198.51.100.20")
	if stoppedCode != http.StatusServiceUnavailable {
		t.Fatalf("DoH POST after Stop status=%d want 503", stoppedCode)
	}
}

func TestPacketWayCrossProtocolL7SelectionPreserved(t *testing.T) {
	pki := newTestPKI(t)
	now := time.Now().UTC()
	leaf := pki.issueLeaf(t, 30, []string{"dns.local.test"}, now.Add(-time.Hour), now.Add(24*time.Hour))

	srv := New(slog.New(slog.NewTextHandler(io.Discard, nil)), nil, nil, nil, func() *tls.Certificate { return &leaf })
	pol := NewPolicy()
	pol.Whitelist = false
	pol.Domain = "dns.local.test"
	pol.Targets[1] = &Target{NodeID: 1, Name: "edge-fallback", Addr4: netip.MustParseAddr("203.0.113.101"), Up: true}
	pol.Targets[2] = &Target{NodeID: 2, Name: "edge-preferred", Addr4: netip.MustParseAddr("203.0.113.102"), Up: true}
	pol.Groups[1] = &GroupRule{
		ID:              1,
		Name:            "MultiL7",
		Layer:           logs.L7,
		NodeID:          1,
		NodeIDs:         []int64{1, 2},
		PreferredNodeID: 2,
	}
	pol.Matcher = match.Build([]match.Group{{ID: 1, Domains: []string{"stream.example"}}}, nil)
	srv.SetPolicy(pol)

	if err := srv.Start(config.DNS{
		Listeners: []config.Listener{
			{Proto: "udp", IP: "127.0.0.1", Port: 0, Enabled: true},
			{Proto: "dot", IP: "127.0.0.1", Port: 0, Enabled: true},
		},
	}); err != nil {
		t.Fatalf("start listeners: %v", err)
	}
	t.Cleanup(srv.Stop)

	udpAddr := boundListenerAddr(t, srv, "udp")
	dotAddr := boundListenerAddr(t, srv, "dot")
	dohSrv := startLocalDoHFixture(t, srv, func() *tls.Certificate { return &leaf })
	httpClient := newDoHHTTPClient(pki.pool, "dns.local.test")

	checkAll := func(wantIP string) {
		t.Helper()
		q := new(dns.Msg)
		q.SetQuestion("stream.example.", dns.TypeA)

		udpResp, _, err := (&dns.Client{Net: "udp", Timeout: 3 * time.Second}).Exchange(q.Copy(), udpAddr)
		if err != nil || firstA(udpResp) != wantIP {
			t.Fatalf("UDP L7 got=%q err=%v want=%q", firstA(udpResp), err, wantIP)
		}
		dotResp, _, err := exchangeDoT(dotAddr, "dns.local.test", pki.pool, q.Copy())
		if err != nil || firstA(dotResp) != wantIP {
			t.Fatalf("DoT L7 got=%q err=%v want=%q", firstA(dotResp), err, wantIP)
		}
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			dohResp, code := exchangeDoH(t, httpClient, method, dohSrv.URL+"/dns-query", q.Copy(), "198.51.100.30")
			if code != http.StatusOK || firstA(dohResp) != wantIP {
				t.Fatalf("DoH %s L7 http=%d got=%q want=%q", method, code, firstA(dohResp), wantIP)
			}
		}
	}

	// Preferred edge 2 is healthy -> all protocols select 203.0.113.102.
	checkAll("203.0.113.102")

	// Mark preferred edge 2 down -> all protocols fail over cleanly to healthy edge 1 (203.0.113.101).
	pol2 := NewPolicy()
	pol2.Whitelist = false
	pol2.Domain = "dns.local.test"
	pol2.Targets[1] = &Target{NodeID: 1, Name: "edge-fallback", Addr4: netip.MustParseAddr("203.0.113.101"), Up: true}
	pol2.Targets[2] = &Target{NodeID: 2, Name: "edge-preferred", Addr4: netip.MustParseAddr("203.0.113.102"), Up: false}
	pol2.Groups[1] = &GroupRule{
		ID:              1,
		Name:            "MultiL7",
		Layer:           logs.L7,
		NodeID:          1,
		NodeIDs:         []int64{1, 2},
		PreferredNodeID: 2,
	}
	pol2.Matcher = match.Build([]match.Group{{ID: 1, Domains: []string{"stream.example"}}}, nil)
	srv.SetPolicy(pol2)

	checkAll("203.0.113.101")
}
