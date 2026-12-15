package dnssrv

import (
	"sync"
	"time"
)

// StandbyObservation is a confirmed observation for one policy revision. Unknown,
// expired, future-dated, or mismatched observations cannot change routing.
type StandbyObservation struct {
	Generation            uint64
	ObservedAt, ExpiresAt time.Time
	Outcome               string // pass, fail, or unknown
	Confirmed             bool
}

// StandbyState must be persisted by the owner when Current changes and restored
// before serving requests after a restart. Generation identifies the staged policy.
type StandbyState struct {
	Generation   uint64
	Current      int64
	Since        time.Time
	HealthySince time.Time
	HealthyUntil time.Time
}

// StandbyDecision serializes cutovers. Acknowledgements are valid only for the
// exact generation; the owner must clear them when an edge restarts or loses state.
type StandbyDecision struct {
	mu    sync.Mutex
	state StandbyState
}

func NewStandbyDecision(state StandbyState) *StandbyDecision { return &StandbyDecision{state: state} }

// Select returns the current edge and a snapshot for durable storage. A zero
// current edge means the caller must preserve its existing route. Failback waits
// for uninterrupted confirmed health and for cached answers and mappings to drain.
func (d *StandbyDecision) Select(now time.Time, generation uint64, primary, standby int64, primaryAck, standbyAck uint64, health StandbyObservation, ttl, drain, stable time.Duration) StandbyState {
	d.mu.Lock()
	defer d.mu.Unlock()
	s := &d.state
	if generation == 0 || primary <= 0 || standby <= 0 || primary == standby || s.Generation != generation || (s.Current != primary && s.Current != standby) {
		return *s
	}
	fresh := health.Generation == generation && health.Confirmed && !health.ObservedAt.IsZero() && !health.ObservedAt.After(now) && health.ExpiresAt.After(now) && health.ExpiresAt.After(health.ObservedAt)
	if !fresh || (health.Outcome != "pass" && health.Outcome != "fail") {
		s.HealthySince, s.HealthyUntil = time.Time{}, time.Time{}
		return *s
	}
	if s.Current == primary {
		s.HealthySince, s.HealthyUntil = time.Time{}, time.Time{}
		if health.Outcome == "fail" && primaryAck == generation && standbyAck == generation {
			s.Current, s.Since = standby, now
		}
		return *s
	}
	if health.Outcome != "pass" || primaryAck != generation || standbyAck != generation {
		s.HealthySince, s.HealthyUntil = time.Time{}, time.Time{}
		return *s
	}
	if s.HealthySince.IsZero() || health.ObservedAt.After(s.HealthyUntil) {
		s.HealthySince = health.ObservedAt
	}
	if health.ExpiresAt.After(s.HealthyUntil) {
		s.HealthyUntil = health.ExpiresAt
	}
	if ttl < 0 || drain < 0 || stable < 0 || s.Since.IsZero() || s.Since.After(now) {
		return *s
	}
	if now.Sub(s.HealthySince) >= stable && now.Sub(s.Since) >= ttl+drain {
		s.Current, s.Since, s.HealthySince, s.HealthyUntil = primary, now, time.Time{}, time.Time{}
	}
	return *s
}
