package node

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/engine"
	"github.com/Sir-MmD/dns-ui/internal/pki"
	"github.com/Sir-MmD/dns-ui/internal/resolver"
)

func nodeDiagnosticUpstream(t *testing.T, network string, handler dns.HandlerFunc) string {
	t.Helper()
	ready := make(chan error, 1)
	srv := &dns.Server{Handler: handler, NotifyStartedFunc: func() { ready <- nil }}
	var addr string
	if network == "tcp" {
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		srv.Listener, addr = ln, ln.Addr().String()
	} else {
		pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		srv.PacketConn, addr = pc, pc.LocalAddr().String()
	}
	go func() {
		if err := srv.ActivateAndServe(); err != nil {
			ready <- err
		}
	}()
	if err := <-ready; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Shutdown() })
	return network + "://" + addr
}

func diagnosticReply(w dns.ResponseWriter, q *dns.Msg) {
	m := new(dns.Msg).SetReply(q)
	question := q.Question[0]
	h := dns.RR_Header{Name: question.Name, Rrtype: question.Qtype, Class: dns.ClassINET, Ttl: 60}
	if question.Qtype == dns.TypeAAAA {
		m.Answer = []dns.RR{&dns.AAAA{Hdr: h, AAAA: net.ParseIP("2001:db8::7")}}
	} else {
		m.Answer = []dns.RR{&dns.A{Hdr: h, A: net.ParseIP("192.0.2.7")}}
	}
	_ = w.WriteMsg(m)
}

func diagnosticClient(t *testing.T, s *Server) *Client {
	t.Helper()
	ca, err := pki.LoadOrCreateCA(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/hello", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, s.hello()) })
	mux.HandleFunc("POST /v1/diagnostics/dns-upstreams", s.dnsDiagnostics)
	host, port, stop := startTestMTLSServer(t, ca, s.state.ID, gzipMiddleware(mux))
	t.Cleanup(stop)
	c := NewClient(s.state.ID, host, port, ca, nil)
	t.Cleanup(c.Close)
	return c
}

func diagnosticNode(t *testing.T, dnsAddr, engineAddr string) *Server {
	t.Helper()
	s := newTestConfigServer(t, t.TempDir())
	t.Cleanup(s.ClosePathProbeState)
	t.Cleanup(s.dns.CloseSyntheticProbe)
	s.state = State{ID: 7, Name: "edge-seven", Port: 2097}
	cfg := engine.Config{
		Version: 1, NodeID: s.state.ID, Upstreams: []string{engineAddr},
		DNS: &engine.DNSConfig{
			Enabled: true, Cache: true, Upstreams: []string{dnsAddr},
			Listeners: []config.Listener{{IP: "127.0.0.1", Proto: "udp", Enabled: true}},
		},
	}
	if code, res := doPutConfig(t, s, cfg); code != http.StatusOK || !res.OK {
		t.Fatalf("apply config: %d %+v", code, res)
	}
	return s
}

func TestDNSDiagnosticsMTLS(t *testing.T) {
	udp := nodeDiagnosticUpstream(t, "udp", diagnosticReply)
	tcp := nodeDiagnosticUpstream(t, "tcp", diagnosticReply)
	s := diagnosticNode(t, udp, tcp)
	c := diagnosticClient(t, s)
	live := s.dns.Resolver()
	for _, tc := range []struct {
		name, target, source, upstream string
		override                       []string
	}{
		{"default candidate", "", "candidate", tcp, []string{tcp}},
		{"candidate", "candidate", "candidate", udp, []string{udp}},
		{"default DNS", "", "active_dns", udp, nil},
		{"active DNS", "dns", "active_dns", udp, nil},
		{"active engine", "engine", "active_engine", tcp, nil},
		{"override DNS", "dns", "candidate", tcp, []string{tcp}},
		{"override engine", "engine", "candidate", udp, []string{udp}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := DNSDiagnosticsRequest{Target: tc.target, Domain: "example.test", Upstreams: tc.override}
			if tc.upstream == tcp {
				req.Mode, req.QType = "effective", "AAAA"
			}
			out, err := c.TestDNSUpstreams(t.Context(), req)
			if err != nil {
				t.Fatal(err)
			}
			if out.NodeID != 7 || out.NodeName != "edge-seven" || out.ExecutionOrigin != "remote_node" ||
				out.ResolverSource != tc.source || !slices.Equal(out.ActiveDNSUpstreams, []string{udp}) ||
				!slices.Equal(out.ActiveEngineUpstreams, []string{tcp}) {
				t.Fatalf("unexpected node or resolver: %+v", out)
			}
			r := out.Result
			if r == nil || !r.CacheBypassed || r.Domain != req.Domain || r.Status != resolver.HealthHealthy || len(r.Results) != 1 {
				t.Fatalf("diagnostic result: %+v", r)
			}
			d := r.Results[0]
			if !d.CacheBypassed || d.Upstream != tc.upstream || d.Rcode != "NOERROR" {
				t.Fatalf("upstream result: %+v", d)
			}
			if tc.upstream == tcp {
				if r.SelectedUpstream != tcp || r.Mode != "effective" || !slices.Equal(d.AAAARecords, []string{"2001:db8::7"}) {
					t.Fatalf("TCP result: %+v", r)
				}
			} else if r.Mode != "individual" || !slices.Equal(d.ARecords, []string{"192.0.2.7"}) {
				t.Fatalf("UDP result: %+v", r)
			}
		})
	}
	if s.dns.Resolver() != live || live.CacheLen() != 0 || s.dns.Total() != 0 ||
		!slices.Equal(live.Upstreams(), []string{udp}) || !slices.Equal(s.eng.Config().Upstreams, []string{tcp}) {
		t.Fatal("diagnostics modified live resolvers, DNS cache or traffic counters")
	}
}

func TestHelloDNSDiagnostics(t *testing.T) {
	s := diagnosticNode(t, "10.0.0.1", "192.168.0.1")
	c := diagnosticClient(t, s)
	local := s.hello()
	local.AppliedDNSUpstreams[0], local.AppliedEngineUpstreams[0] = "changed", "changed"
	h, err := c.Hello(t.Context())
	if err != nil || !h.DNSDiagnosticsSupported || !h.DNSRunning ||
		!slices.Equal(h.AppliedDNSUpstreams, []string{"10.0.0.1"}) ||
		!slices.Equal(h.AppliedEngineUpstreams, []string{"192.168.0.1"}) {
		t.Fatalf("hello: %+v, %v", h, err)
	}

	// A DNS failure after the engine swap must restore both upstream lists.
	cfg := engine.Config{Version: 2, Upstreams: []string{"172.16.0.5"}, DNS: &engine.DNSConfig{
		Enabled: true, Listeners: []config.Listener{{IP: "127.0.0.1", Proto: "dot", Enabled: true}},
	}}
	if code, res := doPutConfig(t, s, cfg); code != http.StatusOK || res.OK {
		t.Fatalf("expected failure without a DoT certificate: %d %+v", code, res)
	}
	h = s.hello()
	if h.Config != 1 || !slices.Equal(h.AppliedDNSUpstreams, []string{"10.0.0.1"}) ||
		!slices.Equal(h.AppliedEngineUpstreams, []string{"192.168.0.1"}) {
		t.Fatalf("failed config leaked through hello: %+v", h)
	}
	cfg.DNS = nil
	if code, res := doPutConfig(t, s, cfg); code != http.StatusOK || !res.OK {
		t.Fatalf("apply config: %d %+v", code, res)
	}
	h = s.hello()
	if h.DNSRunning || h.AppliedDNSUpstreams != nil || !slices.Equal(h.AppliedEngineUpstreams, cfg.Upstreams) {
		t.Fatalf("stopped DNS or changed engine: %+v", h)
	}
}

func TestDNSDiagnosticsLegacyNode(t *testing.T) {
	ca, s := testNode(t, time.Now().Add(time.Hour))
	host, port := serve(t, s)
	c := NewClient(s.state.ID, host, port, ca, nil)
	defer c.Close()
	h, err := c.Hello(t.Context())
	if err != nil || h.DNSDiagnosticsSupported || h.AppliedDNSUpstreams != nil || h.AppliedEngineUpstreams != nil {
		t.Fatalf("legacy hello: %+v, %v", h, err)
	}
	out, err := c.TestDNSUpstreams(t.Context(), DNSDiagnosticsRequest{Domain: "example.test"})
	if out != nil || !errors.Is(err, ErrDNSDiagnosticsUnsupported) || c.LastTrace().StatusCode != http.StatusNotFound {
		t.Fatalf("legacy response: %+v, %v", out, err)
	}
}

func TestDNSDiagnosticsTimeout(t *testing.T) {
	udp := nodeDiagnosticUpstream(t, "udp", func(dns.ResponseWriter, *dns.Msg) {})
	s := &Server{state: State{ID: 7, Port: 2097}}
	c := diagnosticClient(t, s)
	req := DNSDiagnosticsRequest{Domain: "example.test", Upstreams: []string{udp}, TimeoutMS: 500}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	out, err := c.TestDNSUpstreams(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	if out.Result == nil || out.Result.Status != resolver.HealthTimeout || len(out.Result.Results) != 1 || !out.Result.Results[0].Timeout {
		t.Fatalf("expected per-upstream timeout: %+v", out.Result)
	}
}

func TestDNSDiagnosticsConcurrencyAndCancellation(t *testing.T) {
	queries := make(chan struct{}, 4)
	udp := nodeDiagnosticUpstream(t, "udp", func(dns.ResponseWriter, *dns.Msg) { queries <- struct{}{} })
	s := &Server{state: State{ID: 7, Port: 2097}}
	c := diagnosticClient(t, s)
	req := DNSDiagnosticsRequest{Domain: "example.test", Upstreams: []string{udp}, TimeoutMS: 10000}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 4)
	for range 4 {
		go func() {
			_, err := c.TestDNSUpstreams(ctx, req)
			done <- err
		}()
	}
	deadline := time.After(3 * time.Second)
	for range 4 {
		select {
		case <-queries:
		case err := <-done:
			t.Fatalf("diagnostic returned before cancellation: %v", err)
		case <-deadline:
			t.Fatal("did not receive all four DNS queries")
		}
	}
	out, err := c.TestDNSUpstreams(t.Context(), req)
	if out != nil || err == nil || !strings.Contains(err.Error(), "too many concurrent DNS diagnostics requests") ||
		c.LastTrace().StatusCode != http.StatusTooManyRequests {
		t.Fatalf("request at capacity: %+v, %v", out, err)
	}
	cancel()
	for range 4 {
		select {
		case err := <-done:
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("canceled request: %v", err)
			}
		case <-deadline:
			t.Fatal("canceled RPC did not return")
		}
	}
	// The HTTP/2 reset reaches the node asynchronously after the client exits.
	for s.dnsDiagnosticsInFlight.Load() != 0 {
		select {
		case <-deadline:
			t.Fatal("node kept probing after cancellation")
		case <-time.After(time.Millisecond):
		}
	}
}

func TestDNSDiagnosticsInvalidRequests(t *testing.T) {
	s := &Server{state: State{ID: 7, Port: 2097}}
	c := diagnosticClient(t, s)
	for _, tc := range []struct {
		body string
		want string
	}{
		{`{`, "invalid DNS diagnostics request"},
		{`{} {}`, "invalid DNS diagnostics request"},
		{`{"domain":"example.test","extra":true}`, "invalid DNS diagnostics request"},
		{`{"domain":"example.test"}` + strings.Repeat(" ", 64<<10), "invalid DNS diagnostics request"},
		{`{"domain":"example.test","target":"dns"}`, "node has no active DNS upstreams"},
		{`{"domain":"example.test","target":"engine"}`, "node has no active engine upstreams"},
		{`{"domain":"example.test","target":"candidate"}`, "at least one upstream"},
		{`{"domain":"example.test","target":"unknown","upstreams":["127.0.0.1"]}`, "target"},
		{`{"domain":"example.test","upstreams":["127.0.0.1","udp://127.0.0.1:53"]}`, "duplicates"},
		{`{"domain":"example.test","upstreams":["http://localhost"]}`, "protocol"},
		{`{"domain":"example.test","upstreams":["a","b","c","d","e","f","g","h","i"]}`, "at most 8"},
		{`{"domain":"invalid..domain","upstreams":["127.0.0.1"]}`, "hostname"},
		{`{"domain":"example.test","mode":"unknown","upstreams":["127.0.0.1"]}`, "mode"},
		{`{"domain":"example.test","qtype":"MX","upstreams":["127.0.0.1"]}`, "query type"},
	} {
		rec := httptest.NewRecorder()
		s.dnsDiagnostics(rec, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(tc.body)))
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), tc.want) {
			t.Errorf("want 400 containing %q, got %d %q", tc.want, rec.Code, rec.Body.String())
		}
	}
	out, err := c.TestDNSUpstreams(t.Context(), DNSDiagnosticsRequest{Domain: "example.test"})
	if out != nil || err == nil || errors.Is(err, ErrDNSDiagnosticsUnsupported) || c.LastTrace().StatusCode != http.StatusBadRequest {
		t.Fatalf("unexpected validation response: %+v, %v", out, err)
	}
}

func TestDNSDiagnosticsManagementPort(t *testing.T) {
	s := &Server{state: State{Port: 2097}}
	for _, addr := range []string{
		"127.0.0.1:2097", "tcp://127.0.0.2:02097", "tls://[::1]:2097", "localhost:2097",
		"https://LOCALHOST.:2097/dns-query", "udp://[::ffff:127.0.0.1]:2097", "0.0.0.0:2097", "[::]:2097",
	} {
		rec := call(s.dnsDiagnostics, DNSDiagnosticsRequest{Domain: "example.test", Upstreams: []string{addr}})
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "management API") {
			t.Errorf("management endpoint %s: %d %s", addr, rec.Code, rec.Body)
		}
	}
	for _, addr := range []string{"127.0.0.1:53", "[::1]:5353", "localhost:53", "10.1.2.3", "172.16.0.5", "192.168.1.10:5353"} {
		if err := validateDiagnosticUpstreams([]string{addr}, s.state.Port); err != nil {
			t.Errorf("rejected resolver %s: %v", addr, err)
		}
	}
}
