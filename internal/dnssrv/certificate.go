package dnssrv

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"strings"
	"time"
)

// VerifyCertificate checks the full server chain, validity interval and intended SNI.
// Production callers use the system trust store.
func VerifyCertificate(pair *tls.Certificate, host string, roots *x509.CertPool, now time.Time) error {
	if pair == nil || len(pair.Certificate) == 0 {
		return errors.New("missing DNS certificate")
	}
	host = strings.TrimSpace(host)
	if host == "" {
		return errors.New("missing DNS hostname")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return err
	}
	intermediates := x509.NewCertPool()
	for _, raw := range pair.Certificate[1:] {
		c, err := x509.ParseCertificate(raw)
		if err != nil {
			return err
		}
		intermediates.AddCert(c)
	}
	_, err = leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, DNSName: host, CurrentTime: now})
	return err
}
