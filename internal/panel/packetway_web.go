package panel

import (
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/config"
)

func (w *webServer) webTLS() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		if pair := w.p.Cert(); pair != nil {
			return pair, nil
		}
		return nil, errors.New("no certificate")
	}}
}

// The panel HTTP server stays up. Bind a new dedicated socket before saving,
// keep the existing socket for path-only changes, and publish after commit.
func (w *webServer) configureDoHLocked(gen config.General, d config.DNS, commit func() error) error {
	l := dohListener(d)
	var mux *http.ServeMux
	var addr string
	shared := false
	if d.PanelDNS && l.Enabled {
		if !w.tls || len(w.srvs) == 0 {
			return errors.New("panel TLS listener unavailable")
		}
		mux = http.NewServeMux()
		path := strings.TrimRight(dohPath(&l), "/")
		if path == "" || !config.ValidPath(path) {
			return errors.New("invalid DoH path")
		}
		for _, pattern := range []string{path, path + "/{token}"} {
			if err := handle(mux, pattern, http.HandlerFunc(w.doh)); err != nil {
				return err
			}
		}
		shared = l.Port == 0 || l.Port == gen.Port
		if shared {
			if path == strings.TrimRight(w.base, "/") || path == "/metrics" {
				return errors.New("reserved panel path")
			}
			l.IP, l.Port = gen.ListenIP, gen.Port
		}
		if l.IP == "" {
			l.IP = "0.0.0.0"
		}
		addr = net.JoinHostPort(l.IP, strconv.Itoa(l.Port))
	}
	keep := !shared && mux != nil && len(w.srvs) > 1 && w.boundDoH == "doh "+addr
	var ln net.Listener
	if !keep && !shared && mux != nil {
		var err error
		ln, err = net.Listen("tcp", addr)
		if err != nil {
			return err
		}
	}
	if err := commit(); err != nil {
		if ln != nil {
			ln.Close()
		}
		return err
	}
	if !keep && len(w.srvs) > 1 {
		w.lns[1].Close()
		old := w.srvs[1]
		w.srvs, w.lns = w.srvs[:1], w.lns[:1]
		go old.Close()
	}
	w.sharedDoH.Store(nil)
	w.boundDoH = ""
	if mux == nil {
		return nil
	}
	if shared {
		w.sharedDoH.Store(mux)
	} else {
		w.extraDoH.Store(mux)
		if ln != nil {
			srv := &http.Server{Handler: securityHeaders(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) { w.extraDoH.Load().ServeHTTP(rw, r) })), TLSConfig: w.webTLS(), ReadHeaderTimeout: 15 * time.Second, IdleTimeout: 2 * time.Minute}
			w.lns = append(w.lns, ln)
			w.srvs = append(w.srvs, srv)
			go srv.ServeTLS(ln, "", "")
		}
	}
	w.boundDoH = "doh " + addr
	return nil
}
