package probe

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"
)

const (
	// HealthSchemaVersion is the PacketWay Phase A health observation JSON v1 schema version.
	HealthSchemaVersion = 1

	HealthOutcomePass    = "pass"
	HealthOutcomeFail    = "fail"
	HealthOutcomeUnknown = "unknown"

	PathStageDNS         = "dns"
	PathStageCorrelation = "correlation"
	PathStageAnswer      = "answer"
	PathStageConnect     = "connect"
	PathStageTLS         = "tls"
	PathStageApp         = "app"
	PathStageCoverage    = "coverage"
	PathStageComplete    = "complete"
)

// HealthObservation is the internal PacketWay v1 health observation exchange record.
// All 14 fields are serialized explicitly (no omitempty) for strict producer/consumer parity.
type HealthObservation struct {
	SchemaVersion  int     `json:"schema_version"`
	ObservedAt     string  `json:"observed_at"`
	ExpiresAt      string  `json:"expires_at"`
	VantageID      string  `json:"vantage_id"`
	ResolverID     int64   `json:"resolver_id"`
	GroupID        int64   `json:"group_id"`
	EdgeID         int64   `json:"edge_id"`
	Hostname       string  `json:"hostname"`
	Protocol       string  `json:"protocol"`
	Stage          string  `json:"stage"`
	Outcome        string  `json:"outcome"`
	LatencyMS      float64 `json:"latency_ms"`
	Synthetic      bool    `json:"synthetic"`
	PolicyRevision string  `json:"policy_revision"`
}

// NewHealthObservation constructs a v1 HealthObservation with normalized UTC RFC3339 timestamps.
func NewHealthObservation(observedAt, expiresAt time.Time, obs HealthObservation) HealthObservation {
	obs.SchemaVersion = HealthSchemaVersion
	obs.ObservedAt = observedAt.UTC().Format(time.RFC3339)
	obs.ExpiresAt = expiresAt.UTC().Format(time.RFC3339)
	obs.VantageID = strings.TrimSpace(obs.VantageID)
	obs.Hostname = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(obs.Hostname), "."))
	obs.Protocol = strings.ToLower(strings.TrimSpace(obs.Protocol))
	obs.Stage = strings.ToLower(strings.TrimSpace(obs.Stage))
	obs.Outcome = strings.ToLower(strings.TrimSpace(obs.Outcome))
	obs.PolicyRevision = strings.TrimSpace(obs.PolicyRevision)
	if math.IsNaN(obs.LatencyMS) || math.IsInf(obs.LatencyMS, 0) || obs.LatencyMS < 0 {
		obs.LatencyMS = 0
	}
	return obs
}

// Validate enforces the PacketWay v1 health observation JSON contract.
func (o HealthObservation) Validate() error {
	if o.SchemaVersion != HealthSchemaVersion {
		return fmt.Errorf("health observation schema_version must be %d, got %d", HealthSchemaVersion, o.SchemaVersion)
	}
	obsAt, err := parseUTCRFC3339(o.ObservedAt)
	if err != nil {
		return fmt.Errorf("invalid observed_at: %w", err)
	}
	expAt, err := parseUTCRFC3339(o.ExpiresAt)
	if err != nil {
		return fmt.Errorf("invalid expires_at: %w", err)
	}
	if !expAt.After(obsAt) {
		return errors.New("expires_at must be after observed_at")
	}
	if strings.TrimSpace(o.VantageID) == "" {
		return errors.New("vantage_id is required")
	}
	if o.ResolverID < 0 || o.GroupID < 0 || o.EdgeID < 0 {
		return errors.New("resolver_id, group_id, and edge_id must be non-negative")
	}
	if strings.TrimSpace(o.Protocol) == "" {
		return errors.New("protocol is required")
	}
	if !isValidPathStage(o.Stage) {
		return fmt.Errorf("invalid stage %q", o.Stage)
	}
	if o.Stage != PathStageCoverage && strings.TrimSpace(o.Hostname) == "" {
		return errors.New("hostname is required")
	}
	switch o.Outcome {
	case HealthOutcomePass, HealthOutcomeFail, HealthOutcomeUnknown:
	default:
		return fmt.Errorf("invalid outcome %q", o.Outcome)
	}
	if math.IsNaN(o.LatencyMS) || math.IsInf(o.LatencyMS, 0) || o.LatencyMS < 0 {
		return errors.New("latency_ms must be a finite non-negative number")
	}
	return nil
}

// IsExpired reports whether the observation has expired at now (or has an invalid expires_at).
func (o HealthObservation) IsExpired(now time.Time) bool {
	expAt, err := parseUTCRFC3339(o.ExpiresAt)
	if err != nil {
		return true
	}
	return !now.UTC().Before(expAt)
}

// ObservedTime parses ObservedAt as a UTC time.Time.
func (o HealthObservation) ObservedTime() (time.Time, error) {
	return parseUTCRFC3339(o.ObservedAt)
}

// MarshalHealthObservationsJSON validates and encodes v1 health observations to JSON.
func MarshalHealthObservationsJSON(obs []HealthObservation) ([]byte, error) {
	if obs == nil {
		obs = []HealthObservation{}
	}
	for i, item := range obs {
		if err := item.Validate(); err != nil {
			return nil, fmt.Errorf("observation[%d]: %w", i, err)
		}
	}
	return json.Marshal(obs)
}

// UnmarshalHealthObservationsJSON decodes and validates v1 health observations from JSON.
func UnmarshalHealthObservationsJSON(raw []byte) ([]HealthObservation, error) {
	var obs []HealthObservation
	if err := json.Unmarshal(raw, &obs); err != nil {
		return nil, err
	}
	for i, item := range obs {
		if err := item.Validate(); err != nil {
			return nil, fmt.Errorf("observation[%d]: %w", i, err)
		}
	}
	return obs, nil
}

func parseUTCRFC3339(raw string) (time.Time, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}, errors.New("timestamp is empty")
	}
	if !strings.HasSuffix(s, "Z") {
		return time.Time{}, fmt.Errorf("timestamp %q must be UTC RFC3339 (ending in Z)", raw)
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Time{}, err
	}
	return t.UTC(), nil
}

func isValidPathStage(stage string) bool {
	switch stage {
	case "tls_answer", "l4", PathStageDNS, PathStageCorrelation, PathStageAnswer, PathStageConnect, PathStageTLS, PathStageApp, PathStageCoverage, PathStageComplete:
		return true
	default:
		return false
	}
}
