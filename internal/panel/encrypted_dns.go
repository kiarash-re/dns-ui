package panel

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/dnssrv"
	"github.com/Sir-MmD/dns-ui/internal/node"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

type encryptedNode struct {
	ID        int64    `json:"node_id"`
	Name      string   `json:"name"`
	Requested []string `json:"requested"`
	Bound     []string `json:"bound"`
	Status    string   `json:"status"`
	URL       string   `json:"doh_url,omitempty"`
	Host      string   `json:"dot_hostname,omitempty"`
	Error     string   `json:"error,omitempty"`
}

func encryptedPort(l config.Listener, local bool, gen config.General) int {
	if l.Proto == "doh" && l.Port == 0 {
		if local {
			return gen.Port
		}
		return 443
	}
	return l.Port
}

func checkListenerOwner(n *store.Node, d config.DNS, gen config.General) error {
	if !n.Enabled || (n.Local && !d.PanelDNS) || (!n.Local && !n.DNS) {
		return nil
	}
	seen := map[string]bool{}
	for _, l := range d.Listeners {
		if !l.Enabled || (l.Proto != "doh" && l.Proto != "dot") {
			continue
		}
		if seen[l.Proto] {
			return fmt.Errorf("%s: duplicate %s listener", n.Name, l.Proto)
		}
		seen[l.Proto] = true
		port := encryptedPort(l, n.Local, gen)
		if n.L7 && (port == 443 || port == 80) {
			return fmt.Errorf("%s: %s conflicts with L7 on TCP %d", n.Name, l.Proto, port)
		}
		if (!n.Local && port == n.APIPort) || (n.Local && l.Proto == "dot" && port == gen.Port) {
			return fmt.Errorf("%s: %s conflicts with management listener", n.Name, l.Proto)
		}
		for _, o := range d.Listeners {
			if o.Enabled && (o.Proto == "tcp" || (o.Proto == "dot" && l.Proto == "doh")) && o.Port == port {
				return fmt.Errorf("%s: conflicting TCP listeners on %d", n.Name, port)
			}
		}
	}
	return nil
}

func (w *webServer) preflightEncrypted(old, d config.DNS) error {
	gen, err := config.ReadGeneral(w.p.DB)
	if err != nil {
		return err
	}
	nodes, err := w.p.DB.Nodes()
	if err != nil {
		return err
	}
	for _, n := range nodes {
		if err := checkListenerOwner(n, d, gen); err != nil {
			return err
		}
	}
	if !slices.Equal(d.Listeners, old.Listeners) || old.PanelDNS != d.PanelDNS {
		for _, l := range d.Listeners {
			if !l.Enabled || (l.Proto != "dot" && l.Proto != "doh") {
				continue
			}
			if err := dnssrv.VerifyCertificate(w.p.Cert(), gen.Domain, nil, time.Now()); err != nil {
				return fmt.Errorf("encrypted DNS: %w", err)
			}
			if slices.Equal(old.Listeners, d.Listeners) {
				break
			}
			pair := w.p.Cert()
			if pair == nil {
				return fmt.Errorf("DNS certificate unavailable")
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			for _, n := range nodes {
				if n.Local || !n.Enabled || !n.DNS {
					continue
				}
				if w.p.nodes == nil {
					return fmt.Errorf("%s: node manager unavailable", n.Name)
				}
				c, err := w.p.nodes.clientFor(n.ID)
				if err != nil {
					return fmt.Errorf("%s: DNS preflight unavailable", n.Name)
				}
				if err := c.PreflightDNS(ctx, node.DNSPreflight{Host: gen.Domain, Chain: pair.Certificate, Listeners: d.Listeners}); err != nil {
					return fmt.Errorf("%s: DNS preflight: %w", n.Name, err)
				}
			}
			break
		}
	}
	return nil
}

func (w *webServer) encryptedDNS(rw http.ResponseWriter, r *http.Request) {
	d, err := config.ReadDNS(w.p.DB)
	if err != nil {
		writeErr(rw, 500, "DNS settings unavailable")
		return
	}
	gen, err := config.ReadGeneral(w.p.DB)
	if err != nil {
		writeErr(rw, 500, "general settings unavailable")
		return
	}
	nodes, err := w.p.DB.Nodes()
	if err != nil {
		writeErr(rw, 500, "node inventory unavailable")
		return
	}
	now := time.Now().UTC()
	rows := w.p.healthRows(r.Context(), []string{gen.Domain}, now)
	out := []encryptedNode{}
	for _, n := range nodes {
		if n.Local && !d.PanelDNS || !n.Local && !n.DNS {
			continue
		}
		row := encryptedNode{ID: n.ID, Name: n.Name, Requested: []string{}, Bound: []string{}, Status: "unavailable"}
		for _, l := range d.Listeners {
			if !l.Enabled || l.Proto != "dot" && l.Proto != "doh" {
				continue
			}
			port := encryptedPort(l, n.Local, gen)
			ip := l.IP
			if n.Local && l.Proto == "doh" && port == gen.Port {
				ip = gen.ListenIP
			}
			if ip == "" {
				ip = "0.0.0.0"
			}
			row.Requested = append(row.Requested, l.Proto+" "+net.JoinHostPort(ip, strconv.Itoa(port)))
		}
		known := false
		revision := w.p.pathRevision()
		if n.Local && w.p.DNS != nil {
			known = true
			_, _, status := w.p.DNS.Running()
			for _, s := range status {
				if s.Up && s.Proto == "dot" {
					row.Bound = append(row.Bound, "dot "+s.Addr)
				}
			}
			w.mu.Lock()
			if w.boundDoH != "" {
				row.Bound = append(row.Bound, w.boundDoH)
			}
			w.mu.Unlock()
		} else if !n.Local && w.p.nodes != nil {
			if remote := w.p.nodes.get(n.ID); remote != nil {
				remote.mu.Lock()
				revision = 0
				if remote.cfg.DNS != nil {
					revision, _ = strconv.ParseInt(remote.cfg.DNS.Synthetic.PolicyRevision, 10, 64)
				}
				known = remote.authOK && time.Since(remote.lastSeen) < 2*time.Minute && remote.hello.ListenerTelemetry
				if known {
					row.Bound = append(row.Bound, remote.hello.DNSBound...)
				}
				if !remote.synced() {
					row.Error = "configuration not acknowledged"
				}
				remote.mu.Unlock()
			}
		}
		slices.Sort(row.Requested)
		slices.Sort(row.Bound)
		switch {
		case !n.Enabled || d.Stopped || len(row.Requested) == 0:
			row.Status = "disabled"
		case !known:
			row.Error = "listener telemetry unavailable"
		case !slices.Equal(row.Requested, row.Bound):
			row.Error = "listener mismatch"
		case dnssrv.VerifyCertificate(w.p.Cert(), gen.Domain, nil, time.Now()) != nil:
			row.Error = "certificate or hostname invalid"
		case row.Error == "":
			row.Status = "bound"
			if revision == 0 || !encryptedReady(n.ID, gen.Domain, strconv.FormatInt(revision, 10), d, rows, now) {
				break
			}
			row.Status = "ready"
			for _, l := range d.Listeners {
				if !l.Enabled {
					continue
				}
				if l.Proto == "dot" {
					row.Host = gen.Domain
				}
				if l.Proto == "doh" {
					row.URL = "https://" + net.JoinHostPort(gen.Domain, strconv.Itoa(encryptedPort(l, n.Local, gen))) + dohPath(&l)
				}
			}
		}
		out = append(out, row)
	}
	writeJSON(rw, map[string]any{"nodes": out})
}

// An answer observation attests to a verified TLS handshake and expected DNS
// answer on the same connection. Never infer reachability from a bound socket.
func encryptedReady(id int64, host, revision string, d config.DNS, rows []HealthObservationV1, now time.Time) bool {
	required := map[string]map[string]bool{}
	for _, l := range d.Listeners {
		if !l.Enabled {
			continue
		}
		switch l.Proto {
		case "doh":
			required["doh_get"] = map[string]bool{}
			required["doh_post"] = map[string]bool{}
		case "dot":
			required["dot"] = map[string]bool{}
		}
	}
	for _, r := range rows {
		seen, ok := required[r.Protocol]
		if !ok || r.ResolverID != id || r.Hostname != host || r.Stage != "tls_answer" || r.PolicyRevision != revision || !r.Synthetic {
			continue
		}
		if _, _, fresh := freshObservation(r, now); !fresh {
			continue
		}
		if r.Outcome != "pass" {
			return false
		}
		seen[r.VantageID] = true
	}
	for _, seen := range required {
		if len(seen) < 2 {
			return false
		}
	}
	return len(required) > 0
}
