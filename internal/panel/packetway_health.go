package panel

import (
	"math"
	"strings"
	"time"
)

// The legacy service probe does not traverse a resolver. It cannot establish
// independent vantage coverage or stand in for an A3 observation.
type packetwayHealthObservation struct {
	SchemaVersion  int       `json:"schema_version"`
	ObservedAt     time.Time `json:"observed_at"`
	ExpiresAt      time.Time `json:"expires_at"`
	VantageID      string    `json:"vantage_id"`
	ResolverID     int64     `json:"resolver_id"`
	GroupID        int64     `json:"group_id"`
	EdgeID         int64     `json:"edge_id"`
	Hostname       string    `json:"hostname"`
	Protocol       string    `json:"protocol"`
	Stage          string    `json:"stage"`
	Outcome        string    `json:"outcome"`
	LatencyMS      float64   `json:"latency_ms"`
	Synthetic      bool      `json:"synthetic"`
	PolicyRevision string    `json:"policy_revision"`
}

func (p *Panel) packetwayHealth() []packetwayHealthObservation {
	if p.packetwayObservations == nil {
		return nil
	}
	now := time.Now()
	var fresh []packetwayHealthObservation
	seen := make(map[packetwayHealthObservation]bool)
	for _, o := range p.packetwayObservations() {
		if o.SchemaVersion != 1 || o.ResolverID <= 0 || o.GroupID <= 0 || o.EdgeID <= 0 ||
			o.ObservedAt.IsZero() || o.ObservedAt.After(now) || !o.ExpiresAt.After(now) ||
			strings.TrimSpace(o.VantageID) == "" || strings.TrimSpace(o.PolicyRevision) == "" ||
			o.Protocol == "" || o.Stage == "" || o.Hostname == "" || strings.ContainsAny(o.Hostname, " /@?#:") ||
			o.LatencyMS < 0 || math.IsNaN(o.LatencyMS) || math.IsInf(o.LatencyMS, 0) ||
			(o.Outcome != "pass" && o.Outcome != "fail" && o.Outcome != "unknown") {
			continue
		}
		o.Hostname = strings.ToLower(strings.TrimSuffix(o.Hostname, "."))
		o.ObservedAt = o.ObservedAt.UTC()
		o.ExpiresAt = o.ExpiresAt.UTC()
		if o.Hostname != "" && !seen[o] {
			seen[o] = true
			fresh = append(fresh, o)
		}
	}
	return fresh
}
