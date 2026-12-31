package dnssrv

import (
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/abuse"
)

// AdmissionConfig controls per-address admission. Zero values leave it disabled.
type AdmissionConfig struct {
	Mode       string   `json:"mode"`
	QPS        int      `json:"qps"`
	Burst      int      `json:"burst"`
	Ceiling    int      `json:"ceiling"`
	Exceptions []string `json:"exceptions"`
}

func (c AdmissionConfig) Validate() error {
	if c.Mode != "" && c.Mode != "off" && c.Mode != "observe" && c.Mode != "enforce" {
		return fmt.Errorf("invalid admission mode %q", c.Mode)
	}
	if c.QPS < 0 || c.Burst < 0 || c.Ceiling < 0 {
		return fmt.Errorf("admission limits must be nonnegative")
	}
	if (c.Mode == "observe" || c.Mode == "enforce") && (c.QPS == 0 || c.Burst == 0) {
		return fmt.Errorf("qps and burst must be positive")
	}
	for _, e := range c.Exceptions {
		if _, err := abuse.ParsePrefix(e); err != nil {
			return fmt.Errorf("invalid exception %q: %w", e, err)
		}
	}
	return nil
}

type AdmissionStat struct {
	Protocol   string `json:"protocol"`
	Allowed    uint64 `json:"allowed"`
	WouldLimit uint64 `json:"would_limit"`
	Limited    uint64 `json:"limited"`
}
type admissionBucket struct {
	credit      float64
	at          time.Time
	initialized bool
}
type admissionState struct {
	abuse              abuse.Config
	actions            map[netip.Addr]abuse.Action
	throttles          map[netip.Addr]admissionBucket
	events             []abuse.Decision
	windows            map[netip.Addr]*evidenceWindow
	started, nextPrune time.Time
	revision           int64
	mu                 sync.Mutex
	config             AdmissionConfig
	exceptions         []netip.Prefix
	buckets            map[netip.Addr]admissionBucket
	overflow, ceiling  admissionBucket
	stats              map[string]AdmissionStat
	containment        func(netip.Addr) bool
	saturation         func(netip.Addr)
	nextSweep          time.Time
	now                func() time.Time
}

const admissionMaxBuckets = 4096
const admissionIdle = 2 * time.Minute

// SetAdmission validates and applies a configuration without restarting listeners.
func (s *Server) SetAdmission(c AdmissionConfig) error {
	if err := c.Validate(); err != nil {
		return err
	}
	prefixes := make([]netip.Prefix, 0, len(c.Exceptions))
	for _, e := range c.Exceptions {
		p, _ := abuse.ParsePrefix(e)
		prefixes = append(prefixes, p)
	}
	c.Exceptions = append([]string(nil), c.Exceptions...)
	a := &s.admission
	a.mu.Lock()
	defer a.mu.Unlock()
	old := a.config
	if old.Mode == c.Mode && old.Burst == c.Burst && old.QPS == c.QPS && old.Ceiling == c.Ceiling && slices.Equal(old.Exceptions, c.Exceptions) {
		return nil
	}
	a.config, a.exceptions = c, prefixes
	if a.windows != nil {
		a.resetEvidence()
	}
	a.buckets = nil
	a.overflow = admissionBucket{}
	a.ceiling = admissionBucket{}
	return nil
}
func (s *Server) SetContainment(fn func(netip.Addr) bool) {
	a := &s.admission
	a.mu.Lock()
	defer a.mu.Unlock()
	a.containment = fn
}
func (s *Server) SetSaturation(fn func(netip.Addr)) {
	a := &s.admission
	a.mu.Lock()
	defer a.mu.Unlock()
	a.saturation = fn
}
func (s *Server) AdmissionStats() []AdmissionStat {
	a := &s.admission
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]AdmissionStat, 0, len(a.stats))
	for _, v := range a.stats {
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Protocol < out[j].Protocol })
	return out
}
func admissionTake(b admissionBucket, now time.Time, rate, burst int) (admissionBucket, bool) {
	// Accumulate nanosecond credits so repeated fractional refills reach an
	// exact token boundary. Float storage avoids overflowing on long gaps.
	const cost = float64(time.Second)
	capacity := float64(burst) * cost
	if !b.initialized {
		b = admissionBucket{credit: capacity, at: now, initialized: true}
	} else if d := now.Sub(b.at); d > 0 {
		b.credit = min(capacity, b.credit+float64(d)*float64(rate))
		b.at = now
	}
	if b.credit < cost {
		return b, false
	}
	b.credit -= cost
	return b, true
}

func (a *admissionState) clock() time.Time {
	if a.now != nil {
		return a.now()
	}
	return time.Now()
}

func (s *Server) admit(client netip.Addr, proto string) bool { return s.admitToken(client, proto, "") }
func (s *Server) admitToken(client netip.Addr, proto, token string) bool {
	a := &s.admission
	client = client.Unmap()
	a.mu.Lock()
	containment := a.containment
	a.mu.Unlock()
	contained := containment != nil && containment(client)
	a.mu.Lock()
	c := a.config
	now := a.clock()
	// Shared budgets can reject a request but cannot prove peer saturation.
	var peerExcess, overflowExceeded bool
	if c.Mode == "observe" || c.Mode == "enforce" {
		exempt := false
		for _, p := range a.exceptions {
			if p.Contains(client) {
				exempt = true
				break
			}
		}
		if !exempt {
			if a.buckets == nil {
				a.buckets = make(map[netip.Addr]admissionBucket)
			}
			b, exists := a.buckets[client]
			if exists && now.Sub(b.at) >= admissionIdle {
				delete(a.buckets, client)
				b, exists = admissionBucket{}, false
			}
			if !exists && len(a.buckets) >= admissionMaxBuckets && !now.Before(a.nextSweep) {
				a.nextSweep = now.Add(time.Second)
				for k, v := range a.buckets {
					if now.Sub(v.at) >= admissionIdle {
						delete(a.buckets, k)
					}
				}
			}
			var ok bool
			if exists || len(a.buckets) < admissionMaxBuckets {
				b, ok = admissionTake(b, now, c.QPS, c.Burst)
				a.buckets[client] = b
				peerExcess = !ok
			} else {
				a.overflow, ok = admissionTake(a.overflow, now, c.QPS, c.Burst)
				overflowExceeded = !ok
			}
		}
	}
	ceilingExceeded := false
	if c.Mode != "off" && c.Mode != "" && c.Ceiling > 0 {
		var ok bool
		a.ceiling, ok = admissionTake(a.ceiling, now, c.Ceiling, c.Ceiling)
		ceilingExceeded = !ok
	}
	if c.Mode == "observe" || c.Mode == "enforce" {
		s.observePeer(client, now, peerExcess, token)
	}
	excess := peerExcess || overflowExceeded || ceilingExceeded
	rejected := s.restricted(client, now, token) || contained || (excess && c.Mode == "enforce")
	if a.stats == nil {
		a.stats = make(map[string]AdmissionStat)
	}
	st := a.stats[proto]
	st.Protocol = proto
	if rejected {
		st.Limited++
	} else if excess {
		st.WouldLimit++
	} else {
		st.Allowed++
	}
	a.stats[proto] = st
	saturation := a.saturation
	a.mu.Unlock()
	if peerExcess && saturation != nil {
		saturation(client)
	}
	return !rejected
}
