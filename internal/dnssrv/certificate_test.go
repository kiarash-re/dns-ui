package dnssrv

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"log/slog"
	"net"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/config"
)

func TestEncryptedCertificateAndTransactionalReload(t *testing.T) {
	fixture := httptest.NewTLSServer(nil)
	defer fixture.Close()
	pair := fixture.TLS.Certificates[0]
	roots := x509.NewCertPool()
	leaf := fixture.Certificate()
	roots.AddCert(leaf)
	now := time.Now()
	for _, tc := range []struct {
		pair  *tls.Certificate
		host  string
		at    time.Time
		roots *x509.CertPool
		ok    bool
	}{
		{nil, "example.com", now, roots, false},
		{&pair, "example.com", now, roots, true},
		{&pair, "other.invalid", now, roots, false},
		{&pair, "example.com", leaf.NotAfter.Add(time.Hour), roots, false},
		{&pair, "example.com", now, x509.NewCertPool(), false},
	} {
		if err := VerifyCertificate(tc.pair, tc.host, tc.roots, tc.at); (err == nil) != tc.ok {
			t.Fatalf("host %s valid=%v err=%v", tc.host, tc.ok, err)
		}
	}
	s := New(slog.Default(), nil, nil, nil, func() *tls.Certificate { return &pair })
	defer s.Stop()
	reserve, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := reserve.Addr().(*net.TCPAddr).Port
	reserve.Close()
	d := config.DNS{Listeners: []config.Listener{{Proto: "dot", IP: "127.0.0.1", Port: port, Enabled: true}}}
	if err := s.Start(d); err != nil {
		t.Fatal(err)
	}
	if err := s.Start(d); err != nil {
		t.Fatal(err)
	}
	if err := s.StartWithCommit(config.DNS{}, func() error { return errors.New("companion bind failed") }); err == nil {
		t.Fatal("failed commit accepted")
	}
	d.Listeners = append(d.Listeners, config.Listener{Proto: "tcp", IP: "127.0.0.1", Port: fixture.Listener.Addr().(*net.TCPAddr).Port, Enabled: true})
	if err := s.Start(d); err == nil {
		t.Fatal("occupied port accepted")
	}
	running, _, bound := s.Running()
	if !running || len(bound) != 1 || !bound[0].Up {
		t.Fatal(bound)
	}
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: time.Second}, "tcp4", bound[0].Addr, &tls.Config{ServerName: "example.com", RootCAs: roots, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
}
