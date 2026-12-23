package resolver

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestValidateUpstream(t *testing.T) {
	for _, tc := range []struct {
		raw, protocol, host, addr string
		isIP                      bool
	}{
		{" 1.1.1.1 ", "udp", "1.1.1.1", "1.1.1.1:53", true},
		{"1.1.1.1:5353", "udp", "1.1.1.1", "1.1.1.1:5353", true},
		{"2606:4700:4700::1111", "udp", "2606:4700:4700::1111", "[2606:4700:4700::1111]:53", true},
		{"[2606:4700:4700::1111]:5353", "udp", "2606:4700:4700::1111", "[2606:4700:4700::1111]:5353", true},
		{"udp://[::1]", "udp", "::1", "[::1]:53", true},
		{"tcp://127.0.0.1:1", "tcp", "127.0.0.1", "127.0.0.1:1", true},
		{"tcp://DNS.example", "tcp", "dns.example", "dns.example:53", false},
		{"tls://DNS.example", "tls", "dns.example", "dns.example:853", false},
		{"tls://[2001:db8::1]:65535", "tls", "2001:db8::1", "[2001:db8::1]:65535", true},
		{"https://dns.example/dns-query", "https", "dns.example", "dns.example:443", false},
		{"https://[::1]:8443/query?key=ABC", "https", "::1", "[::1]:8443", true},
	} {
		got, err := ValidateUpstream(tc.raw)
		if err != nil {
			t.Errorf("%q: %v", tc.raw, err)
			continue
		}
		if got.Raw != strings.TrimSpace(tc.raw) || got.Protocol != tc.protocol || ProtocolOf(tc.raw) != tc.protocol ||
			got.Host != tc.host || got.Addr != tc.addr || got.IsIP != tc.isIP || got.IsHostname == tc.isIP {
			t.Errorf("%q: %+v", tc.raw, got)
		}
		if tc.protocol == "https" && got.URL != got.Raw {
			t.Errorf("unexpected DoH URL: %q", got.URL)
		}
		again, err := ValidateUpstream(got.Normalized)
		if err != nil || again.Normalized != got.Normalized {
			t.Errorf("unstable normalization of %q: %+v, %v", got.Normalized, again, err)
		}
	}
}

func TestInvalidUpstreams(t *testing.T) {
	for _, raw := range []string{
		"", "  ", "one two", "bad\x00host", "bad\nname", "dns.\u00a0example", "https://dns.example/a b",
		"http://dns.example", "ftp://dns.example", "file:///etc/hosts", "quic://dns.example",
		":53", "udp://", "tcp://:53", "tls://:853", "https://", "https:///dns-query", "https://:443",
		"udp://a:b@host", "tls://u@host", "https://user:pass@dns.example/query", "https://@dns.example",
		"1.2.3.4:", "1.2.3.4:0", "[::1]:65536", "udp://a:-1", "tcp://a:+1", "tls://a:abc",
		"https://host:0/dns-query", "https://host:65536", "https://host:", "https://host:bad",
		"1.2.3.999", "2001:db8:::1", "[::1", "[example.com]:53", "udp://[127.0.0.1]:53",
		"tcp://host/path", "tls://host?key=value", "bad..name", "-invalid.name", "dns.example-",
		"https://host/dns-query#fragment", "https://2001:db8::1/dns-query",
	} {
		if got, err := ValidateUpstream(raw); err == nil || ProtocolOf(raw) != "" {
			t.Errorf("accepted %q: %+v, %v", raw, got, err)
		}
	}
}

func TestValidateUpstreams(t *testing.T) {
	for _, list := range [][]string{
		nil, {}, {"dns.example", ""}, {"dns.example", "ftp://host"},
		{"1.1.1.1", "udp://1.1.1.1:53"}, {"2001:db8::1", "[2001:0db8::1]:53"},
		{"tls://DNS.example", "tls://dns.example:853"},
		{"https://dns.example/dns-query", "https://DNS.example:443/dns-query"},
		{"https://dns.example", "https://dns.example/"},
	} {
		if got, err := ValidateUpstreams(list); err == nil {
			t.Errorf("accepted %q as %+v", list, got)
		}
	}
	list := []string{"tcp://1.1.1.1", "1.1.1.1", "https://dns.example/Query", "https://dns.example/query"}
	ups, err := ValidateUpstreams(list)
	if err != nil || len(ups) != len(list) {
		t.Fatalf("validation: %+v, %v", ups, err)
	}
	for i, u := range ups {
		if u.Raw != list[i] {
			t.Errorf("upstream %d: got %q, want %q", i, u.Raw, list[i])
		}
	}
}

func TestDiagnosticInputs(t *testing.T) {
	for _, domain := range []string{
		"", ".", "example..org", "-bad.org", "bad-.org", "bad_org", "http://example.org", "example.org/path",
		"bad host", "bad\thost", "host:53", "*.example", "127.0.0.1", "::1", strings.Repeat("x", 64) + ".org",
		strings.Repeat("x.", 126) + "xx",
	} {
		_, err := RunDiagnostics(t.Context(), DiagnosticRequest{Domain: domain, Upstreams: []string{"127.0.0.1:53"}})
		if err == nil {
			t.Errorf("accepted domain %q", domain)
		}
	}
	for _, req := range []DiagnosticRequest{
		{Domain: "example.org", Mode: "all", Upstreams: []string{"127.0.0.1"}},
		{Domain: "example.org", QType: "MX", Upstreams: []string{"127.0.0.1"}},
		{Domain: "example.org"},
		{Domain: "example.org", Upstreams: []string{"http://127.0.0.1"}},
		{Domain: "example.org", Upstreams: []string{"127.0.0.1", "udp://127.0.0.1"}},
		{Domain: "example.org", Upstreams: []string{"127.0.0.1:1", "127.0.0.1:2", "127.0.0.1:3", "127.0.0.1:4", "127.0.0.1:5",
			"127.0.0.1:6", "127.0.0.1:7", "127.0.0.1:8", "127.0.0.1:9"}},
	} {
		if _, err := RunDiagnostics(t.Context(), req); err == nil {
			t.Errorf("accepted request %+v", req)
		}
	}
	for ms, want := range map[int]int{-1: 500, 0: 3000, 1: 500, 750: 750, 10001: 10000} {
		if got := diagnosticTimeout(ms); got != time.Duration(want)*time.Millisecond {
			t.Errorf("timeout for %d: %s", ms, got)
		}
	}
}

func startDiagnosticTCP(t *testing.T, addr string, config *tls.Config, handler dns.HandlerFunc) string {
	t.Helper()
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	if config != nil {
		ln = tls.NewListener(ln, config)
	}
	ready := make(chan struct{})
	server := dns.Server{Listener: ln, Handler: handler, NotifyStartedFunc: func() { close(ready) }}
	go func() {
		if err := server.ActivateAndServe(); err != nil {
			t.Errorf("DNS server: %v", err)
		}
	}()
	<-ready
	t.Cleanup(func() { server.Shutdown() })
	return ln.Addr().String()
}

func diagnosticAnswer(q *dns.Msg) *dns.Msg {
	m := new(dns.Msg).SetReply(q)
	alias := "alias.example."
	m.Answer = append(m.Answer, &dns.CNAME{
		Hdr:    dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60},
		Target: alias,
	})
	header := dns.RR_Header{Name: alias, Rrtype: q.Question[0].Qtype, Class: dns.ClassINET, Ttl: 60}
	if header.Rrtype == dns.TypeAAAA {
		m.Answer = append(m.Answer, &dns.AAAA{Hdr: header, AAAA: net.ParseIP("2001:db8::1")})
	} else {
		m.Answer = append(m.Answer, &dns.A{Hdr: header, A: net.ParseIP("192.0.2.1")})
	}
	return m
}

func answerDiagnostic(w dns.ResponseWriter, q *dns.Msg) {
	_ = w.WriteMsg(diagnosticAnswer(q))
}

func trustDiagnosticServer(s *httptest.Server) *tls.Config {
	roots := x509.NewCertPool()
	roots.AddCert(s.Certificate())
	return &tls.Config{RootCAs: roots}
}

func TestDiagnosticTransports(t *testing.T) {
	https := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/dns-query" ||
			r.Header.Get("Content-Type") != "application/dns-message" || r.Header.Get("Accept") != "application/dns-message" {
			t.Errorf("invalid DoH request: %v", r)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var q dns.Msg
		wire, err := io.ReadAll(r.Body)
		if err != nil || q.Unpack(wire) != nil || len(q.Question) != 1 || q.Question[0].Name != "www.example." ||
			!q.RecursionDesired || q.IsEdns0() == nil || q.IsEdns0().UDPSize() != 1232 {
			t.Error("invalid DoH query")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		body, err := diagnosticAnswer(&q).Pack()
		if err != nil {
			t.Error(err)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(body)
	}))
	defer https.Close()
	tlsCfg := trustDiagnosticServer(https)
	tlsAddr := startDiagnosticTCP(t, "127.0.0.1:0", &tls.Config{Certificates: https.TLS.Certificates}, answerDiagnostic)
	tcp := startDiagnosticTCP(t, "127.0.0.1:0", nil, answerDiagnostic)
	udp := startMockUpstream(t, answerDiagnostic)
	list := []string{https.URL + "/dns-query", udp, "tls://" + tlsAddr, "tcp://" + tcp}
	for _, qtype := range []string{"", "aAaA"} {
		req := DiagnosticRequest{Domain: "www.example", Upstreams: list, QType: qtype}
		out, err := RunDiagnosticsWithTLSConfig(t.Context(), req, tlsCfg)
		if err != nil {
			t.Fatal(err)
		}
		wantType := "A"
		if qtype != "" {
			wantType = "AAAA"
		}
		if out.Mode != DiagModeIndividual || out.QType != wantType || out.Status != HealthHealthy ||
			!out.CacheBypassed || out.Timestamp <= 0 || out.LatencyMS <= 0 || out.SelectedUpstream != "" || len(out.Results) != len(list) {
			t.Fatalf("unexpected result: %+v", out)
		}
		for i, d := range out.Results {
			if d.Upstream != list[i] || d.AttemptOrder != i+1 || d.Protocol != ProtocolOf(list[i]) ||
				d.Status != HealthHealthy || d.Rcode != "NOERROR" || d.LatencyMS <= 0 || !d.CacheBypassed ||
				!slices.Equal(d.CNAMERecords, []string{"alias.example."}) {
				t.Errorf("result %d: %+v", i, d)
			}
			if wantType == "A" && (!slices.Equal(d.ARecords, []string{"192.0.2.1"}) || len(d.AAAARecords) != 0) ||
				wantType == "AAAA" && (!slices.Equal(d.AAAARecords, []string{"2001:db8::1"}) || len(d.ARecords) != 0) {
				t.Errorf("unexpected %s records: %+v", wantType, d)
			}
		}
	}
	if tlsCfg.ServerName != "" || len(tlsCfg.NextProtos) != 0 {
		t.Error("probe mutated the caller's TLS config")
	}

	// The same servers must fail under normal certificate validation.
	out, err := RunDiagnostics(t.Context(), DiagnosticRequest{Domain: "www.example", Upstreams: []string{list[0], list[2]}})
	if err != nil || out.Status != HealthUnreachable || len(out.Results) != 2 {
		t.Fatalf("untrusted servers: %+v, %v", out, err)
	}
	for _, d := range out.Results {
		if d.Status != HealthUnreachable || d.TLSError == "" || d.TransportError != "" || d.Timeout {
			t.Errorf("expected TLS failure: %+v", d)
		}
	}
}

func TestDiagnosticDoHRefusesRedirect(t *testing.T) {
	var followed atomic.Bool
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/dns-query" {
			http.Redirect(w, r, "/other", http.StatusTemporaryRedirect)
			return
		}
		followed.Store(true)
	}))
	defer s.Close()
	req := DiagnosticRequest{Domain: "www.example", Upstreams: []string{s.URL + "/dns-query"}}
	out, err := RunDiagnosticsWithTLSConfig(t.Context(), req, trustDiagnosticServer(s))
	if err != nil {
		t.Fatal(err)
	}
	d := out.Results[0]
	if followed.Load() || d.Status != HealthUnreachable || d.TLSError != "" || !strings.Contains(d.TransportError, "307") {
		t.Errorf("redirect followed=%v, result=%+v", followed.Load(), d)
	}
}

func TestDiagnosticCancellation(t *testing.T) {
	for _, mode := range []string{DiagModeIndividual, DiagModeEffective} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			up := startMockUpstream(t, func(dns.ResponseWriter, *dns.Msg) { cancel() })
			req := DiagnosticRequest{Mode: mode, Domain: "www.example", Upstreams: []string{up}, TimeoutMS: 10000}
			start := time.Now()
			if out, err := RunDiagnostics(ctx, req); !errors.Is(err, context.Canceled) || out != nil {
				t.Fatalf("in-flight cancellation: %+v, %v", out, err)
			}
			if time.Since(start) > 2*time.Second {
				t.Error("cancellation did not interrupt the blocked DNS read")
			}
			if out, err := RunDiagnostics(ctx, req); !errors.Is(err, context.Canceled) || out != nil {
				t.Fatalf("pre-canceled request: %+v, %v", out, err)
			}
		})
	}
}

func TestDiagnosticEffectiveResponses(t *testing.T) {
	var secondaryCalls atomic.Int32
	secondary := startMockUpstream(t, func(w dns.ResponseWriter, q *dns.Msg) {
		secondaryCalls.Add(1)
		answerDiagnostic(w, q)
	})
	for _, tc := range []struct {
		rcode int
		want  string
	}{
		{dns.RcodeSuccess, HealthHealthy}, // NODATA
		{dns.RcodeNameError, HealthHealthy},
		{dns.RcodeServerFailure, HealthDNSError},
		{dns.RcodeRefused, HealthDNSError},
		{dns.RcodeFormatError, HealthDNSError},
		{dns.RcodeNotImplemented, HealthDNSError},
	} {
		t.Run(dns.RcodeToString[tc.rcode], func(t *testing.T) {
			primary := startMockUpstream(t, func(w dns.ResponseWriter, q *dns.Msg) {
				_ = w.WriteMsg(new(dns.Msg).SetRcode(q, tc.rcode))
			})
			req := DiagnosticRequest{Mode: DiagModeEffective, Domain: "www.example", Upstreams: []string{primary, secondary}}
			out, err := RunDiagnostics(t.Context(), req)
			if err != nil {
				t.Fatal(err)
			}
			if len(out.Results) != 1 || out.Status != tc.want || out.SelectedUpstream != primary || secondaryCalls.Load() != 0 {
				t.Fatalf("unexpected fallback: %+v", out)
			}
			d := out.Results[0]
			if d.Status != tc.want || d.Rcode != dns.RcodeToString[tc.rcode] || len(d.ARecords) != 0 || d.AttemptOrder != 1 {
				t.Errorf("unexpected response: %+v", d)
			}
		})
	}
}

func TestDiagnosticEffectiveIgnoresMismatchedAnswer(t *testing.T) {
	primary := startMockUpstream(t, func(w dns.ResponseWriter, q *dns.Msg) {
		m := new(dns.Msg).SetReply(q)
		m.Question[0].Name = "unrelated.example."
		_ = w.WriteMsg(m)
	})
	secondary := startMockUpstream(t, answerDiagnostic)
	req := DiagnosticRequest{Mode: DiagModeEffective, Domain: "www.example", Upstreams: []string{primary, secondary}}
	out, err := RunDiagnostics(t.Context(), req)
	if err != nil || len(out.Results) != 2 || out.SelectedUpstream != secondary || out.Status != HealthDegraded {
		t.Fatalf("mismatched reply stopped fallback: %+v, %v", out, err)
	}
	if d := out.Results[0]; d.Status != HealthUnreachable || d.TransportError == "" || d.Rcode != "" {
		t.Errorf("unexpected primary result: %+v", d)
	}
}

func diagnosticBlackhole(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	return pc.LocalAddr().String()
}

func TestDiagnosticEffectiveTimeouts(t *testing.T) {
	primary, secondary := diagnosticBlackhole(t), startMockUpstream(t, answerDiagnostic)
	req := DiagnosticRequest{
		Mode: DiagModeEffective, Domain: "www.example", Upstreams: []string{primary, secondary}, TimeoutMS: 500,
	}
	out, err := RunDiagnostics(t.Context(), req)
	if err != nil || len(out.Results) != 2 || out.Status != HealthDegraded || out.SelectedUpstream != secondary {
		t.Fatalf("fallback failure: %+v, %v", out, err)
	}
	if first, second := out.Results[0], out.Results[1]; !first.Timeout || first.Status != HealthTimeout ||
		first.ErrorCategory != "timeout" || first.Upstream != primary || first.AttemptOrder != 1 ||
		second.Upstream != secondary || second.Status != HealthHealthy || second.AttemptOrder != 2 {
		t.Fatalf("attempts out of order: %+v", out.Results)
	}

	req.Upstreams[1] = diagnosticBlackhole(t)
	start := time.Now()
	out, err = RunDiagnostics(t.Context(), req)
	elapsed := time.Since(start)
	if err != nil || len(out.Results) != 2 || out.Status != HealthTimeout || out.SelectedUpstream != "" {
		t.Fatalf("double timeout: %+v, %v", out, err)
	}
	for i, d := range out.Results {
		if !d.Timeout || d.Status != HealthTimeout || d.ErrorCategory != "timeout" || d.LatencyMS < 450 ||
			d.AttemptOrder != i+1 || d.Upstream != req.Upstreams[i] {
			t.Errorf("unexpected timeout: %+v", d)
		}
	}
	// Two sequential budgets, allowing for scheduler delays under -race.
	if elapsed < 900*time.Millisecond || elapsed > 3*time.Second || out.LatencyMS < 900 {
		t.Errorf("two 500ms timeouts took %v, reported %.1f ms", elapsed, out.LatencyMS)
	}
}

func TestDiagnosticTruncatedUDPRetriesTCP(t *testing.T) {
	var udpCalls, tcpCalls atomic.Int32
	udp := startMockUpstream(t, func(w dns.ResponseWriter, q *dns.Msg) {
		udpCalls.Add(1)
		m := new(dns.Msg).SetReply(q)
		m.Truncated = true
		_ = w.WriteMsg(m)
	})
	startDiagnosticTCP(t, udp, nil, func(w dns.ResponseWriter, q *dns.Msg) {
		tcpCalls.Add(1)
		answerDiagnostic(w, q)
	})
	out, err := RunDiagnostics(t.Context(), DiagnosticRequest{Domain: "www.example", Upstreams: []string{"udp://" + udp}})
	if err != nil {
		t.Fatal(err)
	}
	d := out.Results[0]
	if !d.Truncated || !d.TCPRetry || d.Status != HealthHealthy || d.Protocol != "udp" ||
		!slices.Equal(d.ARecords, []string{"192.0.2.1"}) || udpCalls.Load() != 1 || tcpCalls.Load() != 1 {
		t.Errorf("unexpected UDP/TCP exchange: %+v", d)
	}
}

func TestDiagnosticResolverIsolation(t *testing.T) {
	var calls atomic.Int32
	primary := startMockUpstream(t, func(w dns.ResponseWriter, q *dns.Msg) {
		// Prime the production cache, then stop answering.
		if calls.Add(1) == 1 {
			answerDiagnostic(w, q)
		}
	})
	secondary := startMockUpstream(t, func(w dns.ResponseWriter, q *dns.Msg) {
		_ = w.WriteMsg(new(dns.Msg).SetRcode(q, dns.RcodeNameError))
	})
	list := []string{primary, secondary}
	r, err := New(list, 10)
	if err != nil {
		t.Fatal(err)
	}
	q := new(dns.Msg).SetQuestion("www.example.", dns.TypeA)
	if m, cached, err := r.Exchange(t.Context(), q); err != nil || cached || firstA(m) != "192.0.2.1" {
		t.Fatalf("prime cache: %v, cached=%v, %v", m, cached, err)
	}
	hits, misses := r.cache.HitRate()
	r.ups[1].fails.Store(3)
	r.ups[1].last.Store(time.Now().UnixNano())
	out, err := RunDiagnostics(t.Context(), DiagnosticRequest{Domain: "www.example", Upstreams: list, TimeoutMS: 500})
	if err != nil || !out.CacheBypassed || out.Status != HealthDegraded || len(out.Results) != 2 ||
		!out.Results[0].CacheBypassed || !out.Results[0].Timeout || !out.Results[1].CacheBypassed ||
		out.Results[1].Rcode != "NXDOMAIN" || calls.Load() != 2 {
		t.Fatalf("diagnostic failed to bypass production cache: %+v, %v", out, err)
	}
	if r.ups[0].fails.Load() != 0 || r.ups[0].last.Load() != 0 || r.ups[1].fails.Load() != 3 || !r.ups[1].down() {
		t.Error("production health changed")
	}
	if h, m := r.cache.HitRate(); h != hits || m != misses || r.CacheLen() != 1 {
		t.Errorf("unexpected production cache access: hits=%d, misses=%d, entries=%d", h, m, r.CacheLen())
	}
	if m, cached, err := r.Exchange(t.Context(), q); err != nil || !cached || firstA(m) != "192.0.2.1" {
		t.Fatalf("production cache changed: %v, cached=%v, %v", m, cached, err)
	}
}

func TestDiagnosticIndividualConcurrency(t *testing.T) {
	const count = 8
	arrived := make(chan struct{}, count)
	release := make(chan struct{})
	list := make([]string, count)
	for i := range list {
		list[i] = startMockUpstream(t, func(w dns.ResponseWriter, q *dns.Msg) {
			arrived <- struct{}{}
			<-release
			answerDiagnostic(w, q)
		})
	}
	done := make(chan struct{})
	var out *DiagnosticResult
	var err error
	go func() {
		defer close(done)
		out, err = RunDiagnostics(t.Context(), DiagnosticRequest{Domain: "www.example", Upstreams: list})
	}()
	// Hold the first four replies until all four queries have arrived.
	timer := time.NewTimer(2 * time.Second)
	defer timer.Stop()
	for range 4 {
		select {
		case <-arrived:
		case <-timer.C:
			close(release)
			<-done
			t.Fatal("expected four concurrent requests")
		}
	}
	select {
	case <-arrived:
		t.Error("more than four concurrent requests")
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	<-done
	if err != nil || len(out.Results) != count || out.Status != HealthHealthy {
		t.Fatalf("individual probes: %+v, %v", out, err)
	}
	for i, d := range out.Results {
		if d.Upstream != list[i] || d.AttemptOrder != i+1 {
			t.Errorf("result %d: %+v", i, d)
		}
	}
}
