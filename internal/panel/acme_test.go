package panel

import (
	"crypto/x509"
	"testing"
	"time"
)

func TestRenewDue(t *testing.T) {
	day := 24 * time.Hour
	nb := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		name string
		life time.Duration
		left time.Duration // time left before the end
		want bool
	}{
		{"90 days, 31 left", 90 * day, 31 * day, false},
		{"90 days, 29 left", 90 * day, 29 * day, true},
		{"1 year, 31 left", 365 * day, 31 * day, false},
		{"1 year, 29 left", 365 * day, 29 * day, true},
		{"6 days, 60 h left", 160 * time.Hour, 60 * time.Hour, false},
		{"6 days, 50 h left", 160 * time.Hour, 50 * time.Hour, true},
		{"expired", 160 * time.Hour, -time.Hour, true},
	} {
		na := nb.Add(c.life)
		if got := renewDue(nb, na, na.Add(-c.left)); got != c.want {
			t.Errorf("%s: renewDue = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestACMECertificateCurrent(t *testing.T) {
	now := time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)
	const host = "dns.example.com"
	for _, tc := range []struct {
		name   string
		method string
		names  []string
		want   bool
	}{
		{name: "existing Cloudflare apex", method: "cf", names: []string{host}},
		{name: "Cloudflare wildcard and apex", method: "cf", names: []string{"*." + host, host}, want: true},
		{name: "single named child", method: "cf", names: []string{host, "child." + host}},
		{name: "wildcard without apex", method: "cf", names: []string{"*." + host}},
		{name: "HTTP apex", method: "http", names: []string{host}, want: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cert := &x509.Certificate{
				DNSNames:  tc.names,
				NotBefore: now.Add(-time.Hour),
				NotAfter:  now.Add(90 * 24 * time.Hour),
			}
			if got := acmeCertificateCurrent(cert, tc.method, host, now); got != tc.want {
				t.Fatalf("acmeCertificateCurrent = %t, want %t", got, tc.want)
			}
		})
	}
}
