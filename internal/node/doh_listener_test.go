package node

import (
	"crypto/tls"
	"fmt"
	"io"
	"log/slog"
	"net"
	"testing"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/dnssrv"
	"github.com/Sir-MmD/dns-ui/internal/engine"
)

func TestInvalidPacketWaySettingsLeaveDNSPolicyIntact(t *testing.T) {
	d := dnssrv.New(nil, nil, nil, nil, nil)
	defer d.CloseSyntheticProbe()
	old := dnssrv.NewPolicy()
	d.SetPolicy(old)
	s := &Server{dns: d}
	for _, dc := range []*engine.DNSConfig{
		{Enabled: true, Admission: dnssrv.AdmissionConfig{Mode: "enforce"}},
		{Enabled: true, Synthetic: dnssrv.SyntheticConfig{Enabled: true}},
	} {
		if err := s.applyDNS(engine.Config{DNS: dc}); err == nil {
			t.Fatal("invalid PacketWay settings accepted")
		}
		if d.Policy() != old {
			t.Fatal("invalid snapshot changed policy")
		}
	}
}

func TestDoHFailedRebindRetainsListener(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	s := &Server{log: log}
	s.dnsCert.Store(&tls.Certificate{})
	old, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := old.Addr().(*net.TCPAddr).Port
	old.Close()
	if err := s.applyDoH(false, &config.Listener{Proto: "doh", IP: "127.0.0.1", Port: port, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	defer s.stopDoH()
	occupied, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	replacement := occupied.Addr().(*net.TCPAddr).Port
	if err := s.applyDoH(false, &config.Listener{Proto: "doh", IP: "127.0.0.1", Port: replacement, Enabled: true}); err == nil {
		t.Fatal("expected occupied port error")
	}
	conn, err := net.Dial("tcp4", net.JoinHostPort("127.0.0.1", fmt.Sprint(port)))
	if err != nil {
		t.Fatalf("previous listener unavailable: %v", err)
	}
	conn.Close()
}

func TestDoHRejectsUnavailableCertificateAndL7Conflict(t *testing.T) {
	s := &Server{}
	l := &config.Listener{Proto: "doh", IP: "127.0.0.1", Port: 443, Enabled: true}
	if err := s.applyDoH(false, l); err == nil {
		t.Fatal("expected missing certificate error")
	}
	s.dnsCert.Store(&tls.Certificate{})
	if err := s.applyDoH(true, l); err == nil {
		t.Fatal("expected L7 conflict error")
	}
}

func TestEncryptedPreflightOccupiedAndOwned(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	listeners := []config.Listener{{IP: "127.0.0.1", Port: ln.Addr().(*net.TCPAddr).Port, Proto: "doh", Enabled: true}}
	if checkEncryptedBindings(listeners, false, "", nil) == nil {
		t.Fatal("occupied port accepted")
	}
	if err := checkEncryptedBindings(listeners, false, ln.Addr().String(), nil); err != nil {
		t.Fatal(err)
	}
	listeners[0].Port = 0
	if checkEncryptedBindings(listeners, true, "", nil) == nil {
		t.Fatal("hybrid 443 accepted")
	}
}
