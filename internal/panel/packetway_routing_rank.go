package panel

import (
	"sort"
	"time"
)

// packetwaySample is a single application-level observation. Callers must
// deduplicate connection events before constructing samples.
type packetwaySample struct {
	EdgeID                int64
	At, ExpiresAt         time.Time
	Outcome               string
	LatencyMS             float64
	Connections, Timeouts int
}

type packetwayEvidence struct {
	EdgeID      int64     `json:"edge_id"`
	Samples     int       `json:"sample_size"`
	Passes      int       `json:"passes"`
	Failures    int       `json:"failures"`
	TimeoutRate float64   `json:"timeout_rate"`
	P95MS       float64   `json:"p95_ms"`
	EvidenceAt  time.Time `json:"evidence_at"`
}

// packetwayRank considers only fresh, definitive application observations.
// A candidate without the minimum evidence is never ranked.
func packetwayRank(samples []packetwaySample, eligible map[int64]bool, now time.Time, minSamples int) []packetwayEvidence {
	type accumulator struct {
		e                     packetwayEvidence
		latency               []float64
		connections, timeouts int
	}
	byEdge := make(map[int64]*accumulator)
	for _, s := range samples {
		if !eligible[s.EdgeID] || s.EdgeID <= 0 || s.At.IsZero() || s.At.After(now) || !s.ExpiresAt.After(now) || !s.ExpiresAt.After(s.At) || (s.Outcome != "pass" && s.Outcome != "fail") {
			continue
		}
		a := byEdge[s.EdgeID]
		if a == nil {
			a = &accumulator{e: packetwayEvidence{EdgeID: s.EdgeID}}
			byEdge[s.EdgeID] = a
		}
		if s.Connections > 0 {
			a.connections += s.Connections
			if s.Timeouts > 0 {
				a.timeouts += min(s.Timeouts, s.Connections)
			}
		}
		a.e.Samples++
		if s.Outcome == "pass" {
			a.e.Passes++
			if s.LatencyMS >= 0 {
				a.latency = append(a.latency, s.LatencyMS)
			}
		} else {
			a.e.Failures++
		}
		if s.At.After(a.e.EvidenceAt) {
			a.e.EvidenceAt = s.At
		}
	}
	var out []packetwayEvidence
	for _, a := range byEdge {
		if a.e.Samples < max(1, minSamples) {
			continue
		}
		if a.connections >= minSamples {
			a.e.TimeoutRate = float64(a.timeouts) / float64(a.connections)
		}
		sort.Float64s(a.latency)
		if len(a.latency) > 0 {
			a.e.P95MS = a.latency[(95*len(a.latency)+99)/100-1]
		}
		out = append(out, a.e)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		// Compare success rates rather than raw counts, so unequal observation
		// volumes do not reward a worse edge.
		if x, y := int64(a.Passes)*int64(b.Samples), int64(b.Passes)*int64(a.Samples); x != y {
			return x > y
		}
		if a.TimeoutRate != b.TimeoutRate {
			return a.TimeoutRate < b.TimeoutRate
		}
		if a.P95MS != b.P95MS {
			return a.P95MS < b.P95MS
		}
		return a.EdgeID < b.EdgeID
	})
	return out
}
