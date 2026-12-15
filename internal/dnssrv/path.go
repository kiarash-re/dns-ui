package dnssrv

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"

	"github.com/Sir-MmD/dns-ui/internal/probe"
)

const (
	defaultSyntheticMaxQPS     = 30
	maxSyntheticMaxQPS         = 200
	syntheticObservationBufCap = 1024
	syntheticObservationMaxAge = 30 * time.Minute
)

// SyntheticConfig controls authorized PacketWay A3 synthetic path-probe recognition,
// observation recording, and exclusion from client, log, and abuse metrics.
type SyntheticConfig struct {
	Enabled        bool     `json:"enabled"`
	AllowedSources []string `json:"allowed_sources"`
	Secret         string   `json:"secret,omitempty"`
	PolicyRevision string   `json:"policy_revision,omitempty"`
	MaxQPS         int      `json:"max_qps,omitempty"`
}

// Validate checks SyntheticConfig. When Enabled, at least one authorization mechanism
// (AllowedSources or Secret) is required so untrusted clients cannot bypass A1 admission.
func (c SyntheticConfig) Validate() error {
	if c.MaxQPS < 0 || c.MaxQPS > maxSyntheticMaxQPS {
		return fmt.Errorf("synthetic max_qps must be between 0 and %d", maxSyntheticMaxQPS)
	}
	for _, raw := range c.AllowedSources {
		if _, err := parseSyntheticPrefix(raw); err != nil {
			return fmt.Errorf("invalid synthetic source %q: %w", raw, err)
		}
	}
	if c.Enabled && len(c.AllowedSources) == 0 && strings.TrimSpace(c.Secret) == "" {
		return errors.New("enabled synthetic probe recognition requires allowed_sources or secret")
	}
	return nil
}

// SyntheticObservation records one correlated synthetic path-probe query seen by this resolver.
type SyntheticObservation struct {
	TestID         string   `json:"test_id"`
	ObservedAtMS   int64    `json:"observed_at_ms"`
	VantageIP      string   `json:"vantage_ip"`
	Hostname       string   `json:"hostname"`
	Protocol       string   `json:"protocol"`
	GroupID        int64    `json:"group_id"`
	EdgeID         int64    `json:"edge_id"`
	Answers        []string `json:"answers,omitempty"`
	Rcode          int      `json:"rcode"`
	PolicyRevision string   `json:"policy_revision"`
	LatencyMS      float64  `json:"latency_ms"`
}

// SyntheticStatus summarizes the resolver's synthetic observation buffer health.
type SyntheticStatus struct {
	Enabled        bool   `json:"enabled"`
	PolicyRevision string `json:"policy_revision,omitempty"`
	LastUpdatedMS  int64  `json:"last_updated_ms,omitempty"`
	BufferedCount  int    `json:"buffered_count"`
	ServerTimeMS   int64  `json:"server_time_ms"`
}

type syntheticState struct {
	mu           sync.Mutex
	cfg          SyntheticConfig
	sources      []netip.Prefix
	maxQPS       int
	tokens       float64
	lastRefill   time.Time
	lastUpdated  time.Time
	observations []SyntheticObservation
	nowFn        func() time.Time
}

var serverSyntheticStates sync.Map // *Server -> *syntheticState

func (s *Server) synthetic() *syntheticState {
	if s == nil {
		return nil
	}
	if v, ok := serverSyntheticStates.Load(s); ok {
		return v.(*syntheticState)
	}
	st := &syntheticState{maxQPS: defaultSyntheticMaxQPS}
	actual, _ := serverSyntheticStates.LoadOrStore(s, st)
	return actual.(*syntheticState)
}

// CloseSyntheticProbe releases per-server synthetic probe state (for shutdown or tests).
func (s *Server) CloseSyntheticProbe() {
	if s == nil {
		return
	}
	serverSyntheticStates.Delete(s)
}

// SetSyntheticConfig validates and applies synthetic probe recognition live without restarting listeners.
func (s *Server) SetSyntheticConfig(cfg SyntheticConfig) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	prefixes := make([]netip.Prefix, 0, len(cfg.AllowedSources))
	for _, raw := range cfg.AllowedSources {
		pf, err := parseSyntheticPrefix(raw)
		if err != nil {
			return err
		}
		prefixes = append(prefixes, pf)
	}
	maxQPS := cfg.MaxQPS
	if maxQPS <= 0 {
		maxQPS = defaultSyntheticMaxQPS
	}
	cfg.AllowedSources = append([]string(nil), cfg.AllowedSources...)
	cfg.Secret = strings.TrimSpace(cfg.Secret)
	cfg.PolicyRevision = strings.TrimSpace(cfg.PolicyRevision)

	st := s.synthetic()
	st.mu.Lock()
	defer st.mu.Unlock()
	st.cfg = cfg
	st.sources = prefixes
	st.maxQPS = maxQPS
	st.tokens = float64(maxQPS)
	st.lastRefill = time.Time{}
	if !cfg.Enabled {
		st.observations = nil
	}
	return nil
}

// SetSyntheticPolicyRevision updates the effective policy revision attached to synthetic observations.
func (s *Server) SetSyntheticPolicyRevision(rev string) {
	st := s.synthetic()
	if st == nil {
		return
	}
	st.mu.Lock()
	st.cfg.PolicyRevision = strings.TrimSpace(rev)
	st.mu.Unlock()
}

// SetSyntheticClock injects a clock for deterministic tests.
func (s *Server) SetSyntheticClock(nowFn func() time.Time) {
	st := s.synthetic()
	if st == nil {
		return
	}
	st.mu.Lock()
	st.nowFn = nowFn
	st.mu.Unlock()
}

// IsSyntheticProbe reports whether (r, client) is an authorized synthetic path probe.
func (s *Server) IsSyntheticProbe(r *dns.Msg, client netip.Addr) bool {
	_, ok := s.matchSyntheticProbe(r, client)
	return ok
}

// AnswerSyntheticProbe handles authorized PacketWay A3 synthetic path probes against the live
// DNS policy while excluding them from A1 admission buckets, client query logs, usage/abuse
// counters, client IP learning, and L4 mapping mutations.
//
// Integration hook for internal/dnssrv/server.go (at top of AnswerWithToken, before s.admit):
//
//	if m, ok := s.AnswerSyntheticProbe(ctx, r, client, proto); ok {
//		return m
//	}
func (s *Server) AnswerSyntheticProbe(ctx context.Context, r *dns.Msg, client netip.Addr, proto string) (*dns.Msg, bool) {
	if s == nil || r == nil || len(r.Question) != 1 || r.Response {
		return nil, false
	}
	testID, ok := s.matchSyntheticProbe(r, client)
	if !ok {
		return nil, false
	}

	st := s.synthetic()
	st.mu.Lock()
	now := st.nowLocked()
	allowed := st.takeTokenLocked(now)
	policyRev := st.cfg.PolicyRevision
	st.mu.Unlock()

	if !allowed {
		if proto == "udp" {
			return nil, true
		}
		m := new(dns.Msg)
		m.SetRcode(r, dns.RcodeRefused)
		return m, true
	}

	startWall := time.Now()
	cleanReq := probe.StripSyntheticEDNS(r)
	q := cleanReq.Question[0]
	hostname := strings.TrimSuffix(strings.ToLower(q.Name), ".")
	proto = strings.ToLower(strings.TrimSpace(proto))
	if proto == "" {
		proto = "udp"
	}

	reply, group, edgeID := s.answerWithToken(ctx, cleanReq, client.Unmap(), proto, "", false)
	var groupID int64
	if group != nil {
		groupID = group.ID
	}
	obs := SyntheticObservation{
		TestID:         testID,
		ObservedAtMS:   now.UTC().UnixMilli(),
		VantageIP:      client.Unmap().String(),
		Hostname:       hostname,
		Protocol:       proto,
		GroupID:        groupID,
		EdgeID:         edgeID,
		Answers:        extractAnswerIPs(reply),
		Rcode:          reply.Rcode,
		PolicyRevision: policyRev,
		LatencyMS:      float64(time.Since(startWall).Microseconds()) / 1000.0,
	}

	st.mu.Lock()
	st.recordObservationLocked(obs, now)
	st.mu.Unlock()

	return reply, true
}

// SyntheticObservations returns recorded synthetic observations matching since and optional testID.
func (s *Server) SyntheticObservations(since time.Time, testID string) []SyntheticObservation {
	st := s.synthetic()
	if st == nil {
		return []SyntheticObservation{}
	}
	testID = strings.TrimSpace(testID)
	sinceMS := int64(0)
	if !since.IsZero() {
		sinceMS = since.UTC().UnixMilli()
	}

	st.mu.Lock()
	defer st.mu.Unlock()
	now := st.nowLocked()
	st.pruneLocked(now)

	out := make([]SyntheticObservation, 0, len(st.observations))
	for _, obs := range st.observations {
		if sinceMS > 0 && obs.ObservedAtMS < sinceMS {
			continue
		}
		if testID != "" && obs.TestID != testID {
			continue
		}
		cp := obs
		cp.Answers = append([]string(nil), obs.Answers...)
		out = append(out, cp)
	}
	return out
}

// SyntheticStatus returns resolver synthetic-probe buffer status and timestamps.
func (s *Server) SyntheticStatus() SyntheticStatus {
	st := s.synthetic()
	if st == nil {
		return SyntheticStatus{ServerTimeMS: time.Now().UTC().UnixMilli()}
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	now := st.nowLocked()
	st.pruneLocked(now)
	var lastMS int64
	if !st.lastUpdated.IsZero() {
		lastMS = st.lastUpdated.UTC().UnixMilli()
	}
	return SyntheticStatus{
		Enabled:        st.cfg.Enabled,
		PolicyRevision: st.cfg.PolicyRevision,
		LastUpdatedMS:  lastMS,
		BufferedCount:  len(st.observations),
		ServerTimeMS:   now.UTC().UnixMilli(),
	}
}

func (s *Server) matchSyntheticProbe(r *dns.Msg, client netip.Addr) (string, bool) {
	st := s.synthetic()
	if st == nil || r == nil || !client.IsValid() {
		return "", false
	}
	st.mu.Lock()
	enabled := st.cfg.Enabled
	secret := st.cfg.Secret
	sources := st.sources
	st.mu.Unlock()

	if !enabled || (len(sources) == 0 && secret == "") {
		return "", false
	}
	if len(sources) > 0 {
		uip := client.Unmap()
		allowed := false
		for _, pf := range sources {
			if pf.Contains(uip) {
				allowed = true
				break
			}
		}
		if !allowed {
			return "", false
		}
	}
	return probe.ExtractSyntheticEDNS(r, secret)
}

func (st *syntheticState) nowLocked() time.Time {
	if st.nowFn != nil {
		return st.nowFn().UTC()
	}
	return time.Now().UTC()
}

func (st *syntheticState) takeTokenLocked(now time.Time) bool {
	if st.maxQPS <= 0 {
		st.maxQPS = defaultSyntheticMaxQPS
	}
	if st.lastRefill.IsZero() {
		st.tokens = float64(st.maxQPS)
	} else if d := now.Sub(st.lastRefill).Seconds(); d > 0 {
		st.tokens += d * float64(st.maxQPS)
		if st.tokens > float64(st.maxQPS) {
			st.tokens = float64(st.maxQPS)
		}
	}
	st.lastRefill = now
	if st.tokens < 1 {
		return false
	}
	st.tokens--
	return true
}

func (st *syntheticState) recordObservationLocked(obs SyntheticObservation, now time.Time) {
	st.pruneLocked(now)
	if len(st.observations) >= syntheticObservationBufCap {
		copy(st.observations, st.observations[1:])
		st.observations = st.observations[:syntheticObservationBufCap-1]
	}
	st.observations = append(st.observations, obs)
	st.lastUpdated = now.UTC()
}

func (st *syntheticState) pruneLocked(now time.Time) {
	if len(st.observations) == 0 {
		return
	}
	cutoffMS := now.UTC().Add(-syntheticObservationMaxAge).UnixMilli()
	keep := st.observations[:0]
	for _, obs := range st.observations {
		if obs.ObservedAtMS >= cutoffMS {
			keep = append(keep, obs)
		}
	}
	clear(st.observations[len(keep):])
	st.observations = keep
}

func extractAnswerIPs(m *dns.Msg) []string {
	if m == nil {
		return nil
	}
	var out []string
	for _, rr := range m.Answer {
		switch a := rr.(type) {
		case *dns.A:
			if ip, ok := netip.AddrFromSlice(a.A); ok {
				out = append(out, ip.Unmap().String())
			}
		case *dns.AAAA:
			if ip, ok := netip.AddrFromSlice(a.AAAA); ok {
				out = append(out, ip.Unmap().String())
			}
		}
	}
	return out
}

func parseSyntheticPrefix(raw string) (netip.Prefix, error) {
	s := strings.TrimSpace(raw)
	if a, err := netip.ParseAddr(s); err == nil {
		a = a.Unmap()
		return netip.PrefixFrom(a, a.BitLen()), nil
	}
	pf, err := netip.ParsePrefix(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	if pf.Addr().Is4In6() {
		if pf.Bits() < 96 {
			return netip.Prefix{}, errors.New("invalid IPv4-mapped prefix")
		}
		pf = netip.PrefixFrom(pf.Addr().Unmap(), pf.Bits()-96)
	}
	return pf.Masked(), nil
}
