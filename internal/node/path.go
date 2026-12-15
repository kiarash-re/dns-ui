package node

import (
	"encoding/json"
	"net/http"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/dnssrv"
	"github.com/Sir-MmD/dns-ui/internal/probe"
)

// PathObservationsResponse is returned by GET /v1/probe/path/observations on resolver nodes.
type PathObservationsResponse struct {
	NodeID         int64                         `json:"node_id"`
	DNSRunning     bool                          `json:"dns_running"`
	PolicyRevision string                        `json:"policy_revision,omitempty"`
	ServerTimeMS   int64                         `json:"server_time_ms"`
	LastUpdatedMS  int64                         `json:"last_updated_ms,omitempty"`
	Observations   []dnssrv.SyntheticObservation `json:"observations"`
}

type nodePathState struct {
	mu           sync.RWMutex
	hasAllowlist bool
	allowlist    probe.PathConfig
	deps         probe.PathProbeDeps
}

var serverPathStates sync.Map // *Server -> *nodePathState

func (s *Server) pathState() *nodePathState {
	if s == nil {
		return nil
	}
	if v, ok := serverPathStates.Load(s); ok {
		return v.(*nodePathState)
	}
	st := &nodePathState{}
	actual, _ := serverPathStates.LoadOrStore(s, st)
	return actual.(*nodePathState)
}

// ClosePathProbeState releases per-server path-probe state (for shutdown or tests).
func (s *Server) ClosePathProbeState() {
	if s == nil {
		return
	}
	serverPathStates.Delete(s)
}

// RegisterPathRoutes registers PacketWay A3 path-probe and resolver observation RPCs on mux.
// Integration hook for internal/node/node.go: call s.RegisterPathRoutes(mux) when building the node API mux.
func (s *Server) RegisterPathRoutes(mux *http.ServeMux) {
	if mux == nil {
		return
	}
	mux.HandleFunc("POST /v1/probe/path", s.pathProbe)
	mux.HandleFunc("GET /v1/probe/path/observations", s.pathObservations)
}

// SetPathProbeAllowlist restricts POST /v1/probe/path on this node to operator-approved
// targets and resolvers from cfg.
func (s *Server) SetPathProbeAllowlist(cfg probe.PathConfig) {
	st := s.pathState()
	if st == nil {
		return
	}
	cfg.Normalize()
	st.mu.Lock()
	st.hasAllowlist = true
	st.allowlist = cfg
	st.mu.Unlock()
}

// SetPathProbeDeps overrides transport/clock dependencies for isolated simulated tests.
func (s *Server) SetPathProbeDeps(deps probe.PathProbeDeps) {
	st := s.pathState()
	if st == nil {
		return
	}
	st.mu.Lock()
	st.deps = deps
	st.mu.Unlock()
}

func (s *Server) pathProbe(w http.ResponseWriter, r *http.Request) {
	var in probe.PathProbeRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&in); err != nil {
		http.Error(w, "invalid path probe request", http.StatusBadRequest)
		return
	}

	st := s.pathState()
	st.mu.RLock()
	deps := st.deps
	hasAllowlist := st.hasAllowlist
	allowlist := st.allowlist
	st.mu.RUnlock()

	if err := in.ValidateWithOptions(probe.PathValidationOptions{AllowLoopback: deps.AllowLoopback}); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if !hasAllowlist || !allowlist.Enabled {
		http.Error(w, "path monitoring disabled", http.StatusForbidden)
		return
	}
	{
		approved := false
		for _, target := range allowlist.Targets {
			if target.Enabled && reflect.DeepEqual(target, in.Target) {
				approved = true
				break
			}
		}
		if !approved {
			http.Error(w, "path probe target is not in the operator-approved target list", http.StatusForbidden)
			return
		}
		if in.Protocol == "dot" || strings.HasPrefix(in.Protocol, "doh_") {
			approved = false
			for _, r := range allowlist.Resolvers {
				if r.Enabled && r.ID == in.ResolverID && r.Address == in.ResolverAddr && r.Encrypted[in.Protocol] == in.Endpoint {
					approved = true
					break
				}
			}
			if !approved {
				http.Error(w, "unapproved encrypted resolver", http.StatusForbidden)
				return
			}
		}
		if !allowlist.ResolverAllowed(in.ResolverAddr) {
			http.Error(w, "path probe resolver is not in the operator-approved resolver list", http.StatusForbidden)
			return
		}
	}

	if !acquireProbe(w) {
		return
	}
	defer func() { <-probeSlots }()

	writeJSON(w, probe.RunPathProbe(r.Context(), in, deps))
}

func (s *Server) pathObservations(w http.ResponseWriter, r *http.Request) {
	var since time.Time
	if rawSince := strings.TrimSpace(r.URL.Query().Get("since_ms")); rawSince != "" {
		ms, err := strconv.ParseInt(rawSince, 10, 64)
		if err != nil || ms < 0 {
			http.Error(w, "invalid since_ms parameter", http.StatusBadRequest)
			return
		}
		since = time.UnixMilli(ms).UTC()
	}
	testID := strings.TrimSpace(r.URL.Query().Get("test_id"))

	resp := PathObservationsResponse{
		NodeID:       s.state.ID,
		ServerTimeMS: time.Now().UTC().UnixMilli(),
		Observations: []dnssrv.SyntheticObservation{},
	}
	if s.dns != nil {
		running, _, _ := s.dns.Running()
		st := s.dns.SyntheticStatus()
		resp.DNSRunning = running
		resp.PolicyRevision = st.PolicyRevision
		resp.ServerTimeMS = st.ServerTimeMS
		resp.LastUpdatedMS = st.LastUpdatedMS
		resp.Observations = s.dns.SyntheticObservations(since, testID)
	}
	writeJSON(w, resp)
}
