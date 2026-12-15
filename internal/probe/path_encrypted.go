package probe

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/miekg/dns"
)

// EncryptedPath is derived from the resolver's configured listeners. The
// vantage dials the advertised IP directly, retaining the certificate name.
type EncryptedPath struct {
	Host string `json:"host"`
	Port int    `json:"port"`
	Path string `json:"path,omitempty"`
}

func (e EncryptedPath) exchange(ctx context.Context, proto, addr string, q *dns.Msg, timeout time.Duration, tc *tls.Config) (*dns.Msg, error) {
	ip, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	dest := net.JoinHostPort(ip, strconv.Itoa(e.Port))
	if proto == "dot" {
		c := dns.Client{Net: "tcp-tls", TLSConfig: tc, Timeout: timeout}
		answer, _, err := c.ExchangeContext(ctx, q, dest)
		return answer, err
	}
	wire, err := q.Pack()
	if err != nil {
		return nil, err
	}
	u := url.URL{Scheme: "https", Host: net.JoinHostPort(e.Host, strconv.Itoa(e.Port)), Path: e.Path}
	method := http.MethodPost
	var body io.Reader = bytes.NewReader(wire)
	if proto == "doh_get" {
		method = http.MethodGet
		body = nil
		u.RawQuery = "dns=" + base64.RawURLEncoding.EncodeToString(wire)
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/dns-message")
	if body != nil {
		req.Header.Set("Content-Type", "application/dns-message")
	}
	tr := &http.Transport{TLSClientConfig: tc, DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", dest)
	}}
	client := http.Client{Timeout: timeout, Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	typ, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if resp.StatusCode != 200 || err != nil || typ != "application/dns-message" {
		return nil, errors.New("invalid DoH response")
	}
	buf, err := io.ReadAll(io.LimitReader(resp.Body, 65536))
	if err != nil || len(buf) > 65535 {
		return nil, errors.New("invalid DoH message length")
	}
	m := new(dns.Msg)
	if err = m.Unpack(buf); err != nil {
		return nil, err
	}
	if !m.Response || m.Id != q.Id || len(m.Question) != 1 || m.Question[0] != q.Question[0] {
		return nil, errors.New("DoH question mismatch")
	}
	return m, nil
}
