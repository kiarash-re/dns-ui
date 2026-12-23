package node

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/dnssrv"
	"github.com/Sir-MmD/dns-ui/internal/engine"
	"github.com/Sir-MmD/dns-ui/internal/resolver"
)

// ErrDNSDiagnosticsUnsupported indicates a node without the DNS diagnostics RPC.
var ErrDNSDiagnosticsUnsupported = errors.New("node does not support DNS upstream diagnostics")

type DNSDiagnosticsRequest struct {
	Mode      string   `json:"mode,omitempty"`
	Target    string   `json:"target,omitempty"`
	Domain    string   `json:"domain"`
	QType     string   `json:"qtype,omitempty"`
	Upstreams []string `json:"upstreams,omitempty"`
	TimeoutMS int      `json:"timeout_ms,omitempty"`
}

type DNSDiagnosticsResponse struct {
	NodeID                int64                      `json:"node_id"`
	NodeName              string                     `json:"node_name"`
	ExecutionOrigin       string                     `json:"execution_origin"`
	ResolverSource        string                     `json:"resolver_source"`
	ActiveDNSUpstreams    []string                   `json:"active_dns_upstreams,omitempty"`
	ActiveEngineUpstreams []string                   `json:"active_engine_upstreams,omitempty"`
	Result                *resolver.DiagnosticResult `json:"result"`
}

type resolverStatus struct {
	dnsRunning bool
	bound      []string
	dns        []string
	engine     []string
}

// Hello and diagnostics share the same view of active listeners, including
// DoH-only nodes. Stopping DNS leaves a resolver installed but inactive.
func (s *Server) resolverStatus() resolverStatus {
	var status resolverStatus
	if s.dns != nil {
		var listeners []dnssrv.ListenerStatus
		status.dnsRunning, _, listeners = s.dns.Running()
		for _, st := range listeners {
			if st.Up && st.Proto == "dot" {
				status.bound = append(status.bound, "dot "+st.Addr)
			}
		}
	}
	s.mu.Lock()
	if s.dohSrv != nil {
		status.bound = append(status.bound, "doh "+s.dohSrv.Addr)
		status.dnsRunning = true
	}
	s.mu.Unlock()
	if s.eng != nil {
		status.engine = s.eng.Upstreams()
	}
	if status.dnsRunning && s.dns != nil {
		if res := s.dns.Resolver(); res != nil {
			status.dns = res.Upstreams()
		}
	}
	return status
}

func (req DNSDiagnosticsRequest) selectUpstreams(active resolverStatus) ([]string, string, error) {
	switch req.Target {
	case "", "candidate", "dns", "engine":
	default:
		return nil, "", errors.New("target must be candidate, dns or engine")
	}
	// Explicit upstreams always describe a candidate, even with a named target.
	if len(req.Upstreams) > 0 || req.Target == "candidate" {
		return req.Upstreams, "candidate", nil
	}
	if req.Target == "engine" {
		if len(active.engine) == 0 {
			return nil, "", errors.New("node has no active engine upstreams")
		}
		return active.engine, "active_engine", nil
	}
	if len(active.dns) == 0 {
		return nil, "", errors.New("node has no active DNS upstreams")
	}
	return active.dns, "active_dns", nil
}

func validateDiagnosticUpstreams(upstreams []string, apiPort int) error {
	if len(upstreams) > 8 {
		return errors.New("at most 8 upstreams can be tested at once")
	}
	ups, err := resolver.ValidateUpstreams(upstreams)
	if err != nil {
		return err
	}
	for _, u := range ups {
		_, port, _ := net.SplitHostPort(u.Addr)
		if port != strconv.Itoa(apiPort) {
			continue
		}
		// The API listens on all interfaces. On its port require a nonlocal
		// IP literal, since a hostname can resolve back to this node at dial time.
		ip, err := netip.ParseAddr(u.Host)
		ip = ip.Unmap()
		if err != nil || ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || slices.Contains(engine.LocalAddrs(), ip) {
			return errors.New("DNS diagnostics cannot target the node management API")
		}
	}
	return nil
}

func (s *Server) dnsDiagnostics(w http.ResponseWriter, r *http.Request) {
	inFlight := s.dnsDiagnosticsInFlight.Add(1)
	defer s.dnsDiagnosticsInFlight.Add(-1)
	if inFlight > 4 {
		http.Error(w, "too many concurrent DNS diagnostics requests", http.StatusTooManyRequests)
		return
	}

	var req DNSDiagnosticsRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil || dec.Decode(new(any)) != io.EOF {
		http.Error(w, "invalid DNS diagnostics request", http.StatusBadRequest)
		return
	}
	active := s.resolverStatus()
	upstreams, source, err := req.selectUpstreams(active)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	apiPort := s.state.Port
	if local, ok := r.Context().Value(http.LocalAddrContextKey).(*net.TCPAddr); ok && apiPort == 0 {
		apiPort = local.Port
	}
	if err := validateDiagnosticUpstreams(upstreams, apiPort); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	// RunDiagnostics bounds each attempt to 500..10000 ms. Also cap the
	// entire failover sequence below the management client's 15s default.
	ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
	defer cancel()
	result, err := resolver.RunDiagnostics(ctx, resolver.DiagnosticRequest{
		Mode: req.Mode, Domain: req.Domain, QType: req.QType,
		Upstreams: upstreams, TimeoutMS: req.TimeoutMS,
	})
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			http.Error(w, "DNS diagnostics timed out", http.StatusGatewayTimeout)
		} else if !errors.Is(err, context.Canceled) {
			http.Error(w, err.Error(), http.StatusBadRequest)
		}
		return
	}
	writeJSON(w, DNSDiagnosticsResponse{
		NodeID: s.state.ID, NodeName: s.state.Name, ExecutionOrigin: "remote_node",
		ResolverSource: source, ActiveDNSUpstreams: active.dns,
		ActiveEngineUpstreams: active.engine, Result: result,
	})
}
