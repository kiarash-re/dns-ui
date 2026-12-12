// Package probe runs bounded HTTPS probes and retrieves public domain lists.
package probe

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"golang.org/x/net/idna"
)

var specialNetworks = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"), netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"), netip.MustParsePrefix("2001::/23"),
	netip.MustParsePrefix("2001:db8::/32"), netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("3fff::/20"),
}

var publicIPv6 = netip.MustParsePrefix("2000::/3")

// PublicIP admits only public unicast addresses, including after unmapping IPv4 aliases.
func PublicIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	if ip.Zone() != "" || !ip.IsGlobalUnicast() || ip.IsPrivate() || (ip.Is6() && !publicIPv6.Contains(ip)) {
		return false
	}
	for _, prefix := range specialNetworks {
		if prefix.Contains(ip) {
			return false
		}
	}
	return true
}

// Domain returns a lowercase IDNA DNS hostname. Domain lists accept exact hostnames.
func Domain(raw string) (string, bool) {
	host, err := idna.Lookup.ToASCII(strings.TrimSuffix(strings.TrimSpace(raw), "."))
	host = strings.ToLower(host)
	if err != nil || len(host) > 253 || !strings.Contains(host, ".") {
		return "", false
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return "", false
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return "", false
			}
		}
	}
	return host, true
}

// HTTPSURL validates target syntax. Each connection resolves and validates the addresses again.
func HTTPSURL(raw string) (*url.URL, error) {
	if len(raw) > 2000 {
		return nil, errors.New("HTTPS URL is too long")
	}
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme != "https" || u.User != nil || u.Fragment != "" || u.Opaque != "" || u.ForceQuery || u.RawQuery != "" || (u.Port() != "" && u.Port() != "443") {
		return nil, errors.New("use a public https:// hostname on port 443 without credentials, query, or fragment")
	}
	host, ok := Domain(u.Hostname())
	if !ok || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".internal") || strings.HasSuffix(host, ".onion") || strings.HasSuffix(host, ".home.arpa") {
		return nil, errors.New("use a public DNS hostname")
	}
	u.Host = host
	return u, nil
}

// ValidateWebhookURL validates an outbound webhook URL (http or https) and blocks
// internal/private destinations unless allowLoopback is explicitly true (for tests/local bots).
func ValidateWebhookURL(raw string, allowLoopback bool) (*url.URL, error) {
	if len(raw) > 2000 {
		return nil, errors.New("webhook URL is too long")
	}
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.User != nil || u.Fragment != "" || u.Opaque != "" || u.Hostname() == "" {
		return nil, errors.New("use a valid http:// or https:// webhook URL without credentials")
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		if PublicIP(ip) || (allowLoopback && ip.IsLoopback()) {
			return u, nil
		}
		return nil, errors.New("webhook IP must be a public address")
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		if allowLoopback {
			return u, nil
		}
		return nil, errors.New("webhook hostname must be public")
	}
	if _, ok := Domain(host); !ok || strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".internal") || strings.HasSuffix(host, ".onion") || strings.HasSuffix(host, ".home.arpa") {
		return nil, errors.New("webhook hostname must be a public DNS name")
	}
	return u, nil
}

// PublicDialContext returns a DialContext function that resolves the hostname and verifies
// every returned IP is public (or loopback when allowLoopback is true) before dialing.
func PublicDialContext(allowLoopback bool) func(context.Context, string, string) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil || port == "" {
			return nil, errors.New("invalid destination address")
		}
		if ip, err := netip.ParseAddr(host); err == nil {
			ip = ip.Unmap()
			if !PublicIP(ip) && !(allowLoopback && ip.IsLoopback()) {
				return nil, errors.New("destination resolves to a non-public address")
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		}
		lookupHost := host
		if !strings.HasSuffix(lookupHost, ".") && lookupHost != "localhost" {
			lookupHost += "."
		}
		ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", lookupHost)
		if err != nil || len(ips) == 0 {
			return nil, errors.New("destination hostname resolution failed")
		}
		for _, ip := range ips {
			uip := ip.Unmap()
			if !PublicIP(uip) && !(allowLoopback && uip.IsLoopback()) {
				return nil, errors.New("destination resolves to a non-public address")
			}
		}
		var last error
		for _, ip := range ips {
			attempt, cancel := context.WithTimeout(ctx, 3*time.Second)
			conn, err := dialer.DialContext(attempt, network, net.JoinHostPort(ip.Unmap().String(), port))
			cancel()
			if err == nil {
				return conn, nil
			}
			last = err
		}
		return nil, last
	}
}

type resolveIP func(context.Context, string, string) ([]netip.Addr, error)
type dialIP func(context.Context, string, string) (net.Conn, error)

func publicDial(resolve resolveIP, dial dialIP) dialIP {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil || port != "443" {
			return nil, errors.New("invalid HTTPS destination")
		}
		// Use a fully qualified name, then dial an address from this exact answer.
		ips, err := resolve(ctx, "ip", host+".")
		if err != nil || len(ips) == 0 {
			return nil, errors.New("public hostname resolution failed")
		}
		for _, ip := range ips {
			if !PublicIP(ip) {
				return nil, errors.New("hostname resolves to a non-public address")
			}
		}
		var last error
		for _, ip := range ips {
			attempt, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
			conn, err := dial(attempt, network, net.JoinHostPort(ip.Unmap().String(), port))
			cancel()
			if err == nil {
				return conn, nil
			}
			last = err
		}
		return nil, last
	}
}

func httpsClient(redirects bool) (*http.Client, *http.Transport) {
	dialer := &net.Dialer{Timeout: 4 * time.Second}
	transport := &http.Transport{
		DialContext:         publicDial(net.DefaultResolver.LookupNetIP, dialer.DialContext),
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout: 4 * time.Second, ResponseHeaderTimeout: 4 * time.Second,
		DisableKeepAlives: true, MaxResponseHeaderBytes: 32 << 10,
	}
	client := &http.Client{Timeout: 8 * time.Second, Transport: transport, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if !redirects {
			return http.ErrUseLastResponse
		}
		if len(via) > 3 {
			return errors.New("too many HTTPS redirects")
		}
		u, err := HTTPSURL(req.URL.String())
		if err != nil {
			return err
		}
		req.URL = u
		req.Header.Del("Referer")
		return nil
	}}
	return client, transport
}

func httpsRequest(ctx context.Context, raw, accept string, redirects bool) (*http.Response, error) {
	u, err := HTTPSURL(raw)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", accept)
	req.Header.Set("User-Agent", "DNS-UI-Monitor/1")
	client, _ := httpsClient(redirects)
	resp, err := client.Do(req)
	if err != nil {
		var urlErr *url.Error
		if errors.As(err, &urlErr) {
			return nil, fmt.Errorf("HTTPS request failed: %w", urlErr.Err)
		}
		return nil, err
	}
	return resp, nil
}
