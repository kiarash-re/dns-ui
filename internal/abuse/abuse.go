// Package abuse contains the phase A abuse decision and local containment primitives.
package abuse

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// Schema is registered by the phase A migration owner.
const Schema = `
CREATE TABLE IF NOT EXISTS abuse_actions (
 id TEXT PRIMARY KEY, incident_id TEXT NOT NULL UNIQUE, subject TEXT NOT NULL,
 address TEXT NOT NULL, identified BOOLEAN NOT NULL DEFAULT FALSE, reason TEXT NOT NULL, window_start TIMESTAMPTZ NOT NULL,
 window_end TIMESTAMPTZ NOT NULL, action TEXT NOT NULL, issuer TEXT NOT NULL,
 issued_at TIMESTAMPTZ NOT NULL, expires_at TIMESTAMPTZ NOT NULL,
 released_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS abuse_actions_active_idx ON abuse_actions (expires_at) WHERE released_at IS NULL;
`

type Config struct {
	Mode       string   `json:"mode"`
	Exclusions []string `json:"exclusions"`
}

// ParsePrefix normalizes addresses and CIDRs for both admission and containment.
func ParsePrefix(s string) (netip.Prefix, error) {
	if a, err := netip.ParseAddr(s); err == nil {
		a = a.Unmap()
		return netip.PrefixFrom(a, a.BitLen()), nil
	}
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return p, err
	}
	if p.Addr().Is4In6() {
		if p.Bits() < 96 {
			return netip.Prefix{}, fmt.Errorf("invalid mapped prefix")
		}
		p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
	}
	return p.Masked(), nil
}

func (c Config) Validate() error {
	switch c.Mode {
	case "report", "throttle", "block", "off":
	default:
		return errors.New("invalid abuse mode")
	}
	for _, s := range c.Exclusions {
		if _, err := ParsePrefix(s); err != nil {
			return fmt.Errorf("invalid exclusion %q", s)
		}
	}
	return nil
}
func (c Config) Excluded(a netip.Addr) bool {
	a = a.Unmap()
	for _, s := range c.Exclusions {
		if p, err := ParsePrefix(s); err == nil && p.Contains(a) {
			return true
		}
	}
	return false
}

const Window = 5 * time.Minute

// Sample describes one complete, UTC-aligned window. Complete must be asserted by
// the collector; missing windows are never treated as zero traffic.
type Sample struct {
	Subject    string     `json:"subject"`
	Address    netip.Addr `json:"address"`
	Start      time.Time  `json:"start"`
	Volume     int64      `json:"volume"`
	Complete   bool       `json:"complete"`
	Ambiguous  bool       `json:"ambiguous"`
	Identified bool       `json:"identified"`
	Saturated  bool       `json:"saturated"`
}
type Decision struct {
	IncidentID     string
	Subject        string
	Address        netip.Addr
	Start, End     time.Time
	Action, Reason string
}

// Detect requires a contiguous baseline and two consecutive breaches, with an
// independent signal in both windows. The baseline excludes the two breaches.
func Detect(c Config, samples []Sample, minVolume int64, multiplier float64, minBaseline int) (Decision, bool) {
	if c.Mode == "off" || minVolume <= 0 || multiplier <= 1 || minBaseline < 2 || minBaseline > len(samples)-2 {
		return Decision{}, false
	}
	samples = samples[len(samples)-(minBaseline+2):]
	first := samples[0]
	if strings.TrimSpace(first.Subject) == "" || !first.Address.IsValid() {
		return Decision{}, false
	}
	// Most peers never saturate. Avoid parsing the operator's prefix list for
	// each of them while the resolver is closing a window.
	for _, s := range samples[minBaseline:] {
		if !s.Saturated || s.Volume < minVolume {
			return Decision{}, false
		}
	}
	if c.Validate() != nil || c.Excluded(first.Address) {
		return Decision{}, false
	}
	var sum int64
	for i, s := range samples {
		if !s.Complete || s.Ambiguous || s.Volume < 0 || s.Subject != first.Subject ||
			s.Identified != first.Identified || s.Address.Unmap() != first.Address.Unmap() ||
			!s.Start.Equal(s.Start.UTC().Truncate(Window)) || !s.Start.Equal(first.Start.Add(time.Duration(i)*Window)) {
			return Decision{}, false
		}
		if i < minBaseline {
			if s.Volume > (int64(^uint64(0)>>1) - sum) {
				return Decision{}, false
			}
			sum += s.Volume
		}
	}
	baseline := float64(sum) / float64(minBaseline)
	for _, s := range samples[minBaseline:] {
		if float64(s.Volume) < baseline*multiplier {
			return Decision{}, false
		}
	}
	last := samples[len(samples)-1]
	prev := samples[len(samples)-2]
	action := "report"
	if c.Mode == "throttle" || c.Mode == "block" {
		action = "throttle"
	}
	// Escalation to block requires a separately persisted, prior incident.
	return Decision{IncidentID: fmt.Sprintf("%s:%d", first.Subject, prev.Start.Unix()), Subject: first.Subject, Address: first.Address.Unmap(), Start: prev.Start, End: last.Start.Add(Window), Action: action, Reason: "sustained volume spike and admission saturation"}, true
}

type Action struct {
	ID          string     `json:"id"`
	IncidentID  string     `json:"incident_id"`
	Subject     string     `json:"subject"`
	Address     netip.Addr `json:"address"`
	Identified  bool       `json:"identified"`
	Reason      string     `json:"reason"`
	WindowStart time.Time  `json:"window_start"`
	WindowEnd   time.Time  `json:"window_end"`
	Action      string     `json:"action"`
	Issuer      string     `json:"issuer"`
	IssuedAt    time.Time  `json:"issued_at"`
	ExpiresAt   time.Time  `json:"expires_at"`
	ReleasedAt  *time.Time `json:"released_at,omitempty"`
}

// Runtime is an independent, expiring overlay; it never mutates operator limits.
// Throttles must be enforced by an adapter with a real rate limiter; reject only
// blocks here. Atomic replacement lets a node apply a new panel snapshot.
type Runtime struct {
	mu      sync.RWMutex
	actions []Action
	mode    string
	config  Config
	now     func() time.Time
}

func NewRuntime() *Runtime { return &Runtime{mode: "report", now: time.Now} }
func (r *Runtime) Replace(c Config, actions []Action) error {
	if err := c.Validate(); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.mode = c.Mode
	r.config = Config{Mode: c.Mode, Exclusions: append([]string(nil), c.Exclusions...)}
	r.actions = append([]Action(nil), actions...)
	return nil
}
func (r *Runtime) Reject(ip netip.Addr) bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.mode != "block" || !ip.IsValid() || r.config.Excluded(ip) {
		return false
	}
	now := r.now()
	for _, a := range r.actions {
		if a.Action == "block" && a.Identified && a.ReleasedAt == nil && a.Address.Unmap() == ip.Unmap() && !now.Before(a.IssuedAt) && now.Before(a.ExpiresAt) {
			return true
		}
	}
	return false
}
