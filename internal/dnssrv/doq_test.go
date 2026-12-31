package dnssrv

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/quic-go/quic-go"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/resolver"
)

func doqFixture(t *testing.T) (*Server, config.DNS, func(int64) *quic.Conn) {
	t.Helper()
	ca := newTestPKI(t)
	var cert atomic.Pointer[tls.Certificate]
	rotate := func(serial int64) {
		c := ca.issueLeaf(t, serial, []string{"dns.test"}, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
		cert.Store(&c)
	}
	rotate(2)
	s := New(slog.Default(), nil, nil, nil, cert.Load)
	s.admission.now = func() time.Time { return time.Unix(100, 0) }
	t.Cleanup(s.CloseSyntheticProbe)
	t.Cleanup(s.Stop)
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := pc.LocalAddr().String()
	port := pc.LocalAddr().(*net.UDPAddr).Port
	pc.Close()
	cfg := config.DNS{Listeners: []config.Listener{{Proto: "doq", IP: "127.0.0.1", Port: port, Enabled: true}}}
	if err := s.Start(cfg); err != nil {
		t.Fatal(err)
	}
	up, _, status := s.Running()
	if !up || len(status) != 1 || status[0] != (ListenerStatus{Proto: "doq", Addr: addr, Up: true}) {
		t.Fatalf("DoQ listener unavailable: %+v", status)
	}
	return s, cfg, func(serial int64) *quic.Conn {
		t.Helper()
		if serial != 2 {
			rotate(serial)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancel()
		c, err := quic.DialAddr(ctx, addr, &tls.Config{RootCAs: ca.pool, ServerName: "dns.test", NextProtos: []string{"doq"}}, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.CloseWithError(0, "") })
		cs := c.ConnectionState().TLS
		if cs.NegotiatedProtocol != "doq" || cs.Version != tls.VersionTLS13 || cs.PeerCertificates[0].SerialNumber.Int64() != serial {
			t.Fatalf("unexpected DoQ handshake: %s %d %v", cs.NegotiatedProtocol, cs.Version, cs.PeerCertificates[0].SerialNumber)
		}
		return c
	}
}

func doqQuery(t *testing.T) []byte {
	t.Helper()
	q := new(dns.Msg).SetQuestion("dns.test.", dns.TypeA)
	q.Id = 0
	b, err := q.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return append(binary.BigEndian.AppendUint16(nil, uint16(len(b))), b...)
}

func doqExchange(t *testing.T, c *quic.Conn, frame []byte) ([]byte, error) {
	t.Helper()
	st, err := c.OpenStreamSync(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	st.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err = st.Write(frame); err != nil {
		return nil, err
	}
	if err = st.Close(); err != nil {
		return nil, err
	}
	return io.ReadAll(st)
}

func TestDoQFramingAndAdmission(t *testing.T) {
	s, _, dial := doqFixture(t)
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int64
	ready := make(chan struct{})
	up := &dns.Server{PacketConn: pc, NotifyStartedFunc: func() { close(ready) }, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		calls.Add(1)
		m := new(dns.Msg).SetReply(q)
		m.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: "dns.test.", Rrtype: dns.TypeA, Class: dns.ClassINET}, A: net.IPv4(192, 0, 2, 9)}}
		w.WriteMsg(m)
	})}
	go up.ActivateAndServe()
	<-ready
	t.Cleanup(func() { up.Shutdown() })
	r, err := resolver.New([]string{pc.LocalAddr().String()}, 0)
	if err != nil {
		t.Fatal(err)
	}
	s.SetResolver(r)
	c := dial(2)
	for _, mode := range []string{"enforce", "observe"} {
		if err := s.SetAdmission(AdmissionConfig{Mode: mode, QPS: 1, Burst: 1}); err != nil {
			t.Fatal(err)
		}
		for i := range 2 {
			b, err := doqExchange(t, c, doqQuery(t))
			if err != nil || len(b) < 2 || int(binary.BigEndian.Uint16(b)) != len(b)-2 {
				t.Fatalf("invalid response frame %x: %v", b, err)
			}
			m := new(dns.Msg)
			if err := m.Unpack(b[2:]); err != nil || !m.Response || m.Id != 0 {
				t.Fatalf("invalid response: %v %v", m, err)
			}
			if mode == "enforce" && i == 1 {
				if m.Rcode != dns.RcodeRefused || calls.Load() != 1 || s.Total() != 1 {
					t.Fatalf("refusal: %v calls=%d total=%d", m, calls.Load(), s.Total())
				}
			} else if firstA(m) != "192.0.2.9" {
				t.Fatalf("unexpected answer: %v", m)
			}
		}
	}
	stats := s.AdmissionStats()
	if len(stats) != 1 || stats[0] != (AdmissionStat{Protocol: "doq", Allowed: 2, WouldLimit: 1, Limited: 1}) || calls.Load() != 3 {
		t.Fatalf("admission %+v calls=%d", stats, calls.Load())
	}
}

func TestDoQRejectMalformedStreams(t *testing.T) {
	s, _, dial := doqFixture(t)
	c := dial(2)
	q := doqQuery(t)
	badID := doqQuery(t)
	badID[3] = 1
	oversize := make([]byte, 65538)
	binary.BigEndian.PutUint16(oversize, 65535)
	copy(oversize[2:], q[2:])
	for name, b := range map[string][]byte{
		"short prefix": {0},
		"empty":        {0, 0},
		"short body":   q[:len(q)-1],
		"bad DNS":      {0, 1, 1},
		"second query": append(q, q...),
		"oversize":     oversize,
		"nonzero ID":   badID,
	} {
		_, err := doqExchange(t, c, b)
		var se *quic.StreamError
		if !errors.As(err, &se) || !se.Remote || se.ErrorCode != 2 {
			t.Fatalf("%s: expected DOQ_PROTOCOL_ERROR, got %v", name, err)
		}
	}
	if len(s.AdmissionStats()) != 0 || s.Total() != 0 {
		t.Fatal("malformed query reached policy")
	}
}

func TestDoQReloadAndShutdown(t *testing.T) {
	s, cfg, dial := doqFixture(t)
	c := dial(2)
	if err := s.Start(cfg); err != nil {
		t.Fatal(err)
	}
	dial(3)
	occupied, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	cfg.Listeners[0].Port = occupied.LocalAddr().(*net.UDPAddr).Port
	if err := s.Start(cfg); err == nil {
		t.Fatal("occupied port accepted")
	}
	if err := s.StartWithCommit(config.DNS{}, func() error { return errors.New("companion failed") }); err == nil {
		t.Fatal("commit failure ignored")
	}
	p := NewPolicy()
	p.Whitelist = true
	s.SetPolicy(p)
	if _, err := doqExchange(t, c, doqQuery(t)); err != nil {
		t.Fatalf("existing connection lost: %v", err)
	}
	st, err := c.OpenStreamSync(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err = st.Write([]byte{0}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(time.Second)
	for len(s.inflight) == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if len(s.inflight) == 0 {
		t.Fatal("dangling stream did not use shared guard")
	}
	s.Stop()
	select {
	case <-c.Context().Done():
		var appErr *quic.ApplicationError
		if !errors.As(context.Cause(c.Context()), &appErr) || appErr.ErrorCode != 0 || !appErr.Remote {
			t.Fatalf("unexpected shutdown: %v", context.Cause(c.Context()))
		}
	case <-time.After(time.Second):
		t.Fatal("listener did not notify client of shutdown")
	}
	up, _, status := s.Running()
	if up || status[0].Up || len(s.inflight) != 0 {
		t.Fatal("stream or listener still active")
	}
	pc, err := net.ListenPacket("udp4", status[0].Addr)
	if err != nil {
		t.Fatal(err)
	}
	pc.Close()
}

func TestQUICListenerConnectionCapAndRelease(t *testing.T) {
	ca := newTestPKI(t)
	leaf := ca.issueLeaf(t, 10, []string{"dns.test"}, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	ln, err := ListenQUIC("127.0.0.1:0", &tls.Config{
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{"doq"},
		Certificates: []tls.Certificate{leaf},
	}, -1)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ln.maxConns = 2
	ln.maxPerIP = 1

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	accepted := make(chan *quic.Conn, 4)
	go func() {
		for {
			c, err := ln.Accept(ctx)
			if err != nil {
				return
			}
			accepted <- c
		}
	}()

	dial := func() *quic.Conn {
		t.Helper()
		dctx, dcancel := context.WithTimeout(t.Context(), 2*time.Second)
		defer dcancel()
		c, err := quic.DialAddr(dctx, ln.Addr().String(), &tls.Config{
			RootCAs:    ca.pool,
			ServerName: "dns.test",
			NextProtos: []string{"doq"},
		}, nil)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}

	c1 := dial()
	srv1 := <-accepted
	defer srv1.CloseWithError(0, "")

	// Second connection from same IP exceeds maxPerIP=1 and must be closed with DOQ_EXCESSIVE_LOAD.
	c2 := dial()
	defer c2.CloseWithError(0, "")
	select {
	case <-c2.Context().Done():
		var appErr *quic.ApplicationError
		if !errors.As(context.Cause(c2.Context()), &appErr) || appErr.ErrorCode != doqExcessiveLoad {
			t.Fatalf("expected DOQ_EXCESSIVE_LOAD on excess conn, got %v", context.Cause(c2.Context()))
		}
	case <-time.After(2 * time.Second):
		t.Fatal("excess QUIC connection was not closed")
	}

	// Closing c1 releases the per-IP slot so a new connection succeeds.
	c1.CloseWithError(0, "")
	deadline := time.Now().Add(2 * time.Second)
	for {
		ln.connMu.Lock()
		active := ln.activeConns
		ln.connMu.Unlock()
		if active == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("connection slot was not released: active=%d", active)
		}
		time.Sleep(5 * time.Millisecond)
	}

	c3 := dial()
	defer c3.CloseWithError(0, "")
	select {
	case srv3 := <-accepted:
		srv3.CloseWithError(0, "")
	case <-time.After(2 * time.Second):
		t.Fatal("new connection after slot release was not accepted")
	}
}

func TestDoQSubCapPreventsGlobalInflightStarvation(t *testing.T) {
	s, _, dial := doqFixture(t)
	// Fill doqInflight completely while leaving global s.inflight open.
	for range cap(s.doqInflight) {
		s.doqInflight <- struct{}{}
	}
	defer func() {
		for range cap(s.doqInflight) {
			<-s.doqInflight
		}
	}()

	c := dial(2)
	_, err := doqExchange(t, c, doqQuery(t))
	var se *quic.StreamError
	if !errors.As(err, &se) || !se.Remote || se.ErrorCode != doqExcessiveLoad {
		t.Fatalf("expected DOQ_EXCESSIVE_LOAD when doqInflight is saturated, got %v", err)
	}
	if len(s.inflight) != 0 {
		t.Fatalf("global s.inflight was consumed despite doqInflight saturation: %d", len(s.inflight))
	}
}

type deadlineTrackingWriter struct {
	*httptest.ResponseRecorder
	readDeadlineSet  bool
	writeDeadlineSet bool
}

func (w *deadlineTrackingWriter) SetReadDeadline(time.Time) error {
	w.readDeadlineSet = true
	return nil
}

func (w *deadlineTrackingWriter) SetWriteDeadline(time.Time) error {
	w.writeDeadlineSet = true
	return nil
}

func TestServeDoHInflightGuardAndDeadlines(t *testing.T) {
	s := New(slog.Default(), nil, nil, nil, nil)
	s.SetPolicy(NewPolicy())

	// 1. Verify read/write deadlines are set via http.ResponseController.
	rec := &deadlineTrackingWriter{ResponseRecorder: httptest.NewRecorder()}
	req := httptest.NewRequest(http.MethodPost, "/dns-query", strings.NewReader("bad"))
	s.ServeDoHWithToken(rec, req, netip.MustParseAddr("127.0.0.1"), "")
	if !rec.readDeadlineSet || !rec.writeDeadlineSet {
		t.Fatalf("expected DoH handler to set read and write deadlines (read=%v write=%v)", rec.readDeadlineSet, rec.writeDeadlineSet)
	}
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for malformed POST body, got %d", rec.Code)
	}

	// 2. Verify saturated s.inflight returns 503 immediately.
	for range cap(s.inflight) {
		s.inflight <- struct{}{}
	}
	defer func() {
		for range cap(s.inflight) {
			<-s.inflight
		}
	}()
	rec2 := httptest.NewRecorder()
	req2 := httptest.NewRequest(http.MethodPost, "/dns-query", strings.NewReader("bad"))
	s.ServeDoHWithToken(rec2, req2, netip.MustParseAddr("127.0.0.1"), "")
	if rec2.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when inflight is saturated, got %d", rec2.Code)
	}
}
