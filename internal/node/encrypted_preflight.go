package node

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/dnssrv"
)

// The preflight contains the public chain only. The mTLS response confirms
// node reachability and local bind capability, separate from A3 client checks.
type DNSPreflight struct {
	Host      string            `json:"host"`
	Chain     [][]byte          `json:"chain"`
	Listeners []config.Listener `json:"listeners"`
}

func (s *Server) preflightDNS(w http.ResponseWriter, r *http.Request) {
	var in DNSPreflight
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 128<<10)).Decode(&in); err != nil {
		http.Error(w, "invalid preflight", 400)
		return
	}
	if err := dnssrv.VerifyCertificate(&tls.Certificate{Certificate: in.Chain}, in.Host, nil, time.Now()); err != nil {
		http.Error(w, "invalid DNS certificate or hostname", 400)
		return
	}
	if s.dns == nil || s.eng == nil {
		http.Error(w, "DNS service unavailable", 503)
		return
	}
	_, _, status := s.dns.Running()
	s.mu.Lock()
	current := ""
	if s.dohSrv != nil {
		current = s.dohSrv.Addr
	}
	s.mu.Unlock()
	if err := checkEncryptedBindings(in.Listeners, s.eng.Config().L7, current, status); err != nil {
		http.Error(w, err.Error(), 409)
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}

func checkEncryptedBindings(listeners []config.Listener, l7 bool, doh string, status []dnssrv.ListenerStatus) error {
	for _, l := range listeners {
		if !l.Enabled || (l.Proto != "dot" && l.Proto != "doh") {
			continue
		}
		if l.IP == "" {
			l.IP = "0.0.0.0"
		}
		if l.Port == 0 && l.Proto == "doh" {
			l.Port = 443
		}
		if ip, err := netip.ParseAddr(l.IP); err != nil || !ip.Is4() || l.Port < 1 || l.Port > 65535 {
			return fmt.Errorf("invalid %s address", l.Proto)
		}
		if l7 && (l.Port == 443 || l.Port == 80) {
			return fmt.Errorf("%s conflicts with L7", l.Proto)
		}
		addr := net.JoinHostPort(l.IP, strconv.Itoa(l.Port))
		owned := l.Proto == "doh" && doh == addr
		for _, st := range status {
			if st.Up && st.Proto == l.Proto && st.Addr == addr {
				owned = true
			}
		}
		if owned {
			continue
		}
		ln, err := net.Listen("tcp4", addr)
		if err != nil {
			return fmt.Errorf("%s TCP %d unavailable", l.Proto, l.Port)
		}
		defer ln.Close()
	}
	return nil
}

func (c *Client) PreflightDNS(ctx context.Context, in DNSPreflight) error {
	var ack struct {
		OK bool `json:"ok"`
	}
	if err := c.do(ctx, http.MethodPost, "/v1/dns/preflight", in, &ack); err != nil {
		return err
	}
	if !ack.OK {
		return fmt.Errorf("missing preflight acknowledgement")
	}
	return nil
}
