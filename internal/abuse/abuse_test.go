package abuse

import (
	"net/netip"
	"testing"
	"time"
)

func TestDetectionEvidenceAndDuplicates(t *testing.T) {
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	ip := netip.MustParseAddr("192.0.2.1")
	var s []Sample
	for i := 0; i < 6; i++ {
		v := int64(10)
		if i >= 4 {
			v = 100
		}
		s = append(s, Sample{Subject: "client:1", Address: ip, Start: start.Add(time.Duration(i) * Window), Volume: v, Complete: true, Identified: true, Saturated: i >= 4})
	}
	c := Config{Mode: "throttle"}
	d, ok := Detect(c, s, 50, 3, 4)
	if !ok || d.Action != "throttle" {
		t.Fatalf("decision: %+v %v", d, ok)
	}
	d2, ok := Detect(c, s, 50, 3, 4)
	if !ok || d.IncidentID != d2.IncidentID {
		t.Fatal("unstable incident")
	}
	for _, mutate := range []func([]Sample){func(x []Sample) { x[2].Complete = false }, func(x []Sample) { x[4].Saturated = false }, func(x []Sample) { x[5].Ambiguous = true }, func(x []Sample) { x[4].Start = x[4].Start.Add(Window) }} {
		cp := append([]Sample(nil), s...)
		mutate(cp)
		if _, ok := Detect(c, cp, 50, 3, 4); ok {
			t.Fatal("unsafe evidence accepted")
		}
	}
	if _, ok := Detect(Config{Mode: "block", Exclusions: []string{"192.0.2.0/24"}}, s, 50, 3, 4); ok {
		t.Fatal("excluded")
	}
}
func TestRuntimeExpiryReleaseAndEmergencyDisable(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	ip := netip.MustParseAddr("192.0.2.1")
	r := NewRuntime()
	r.now = func() time.Time { return now }
	a := Action{Address: ip, Identified: true, Action: "block", IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
	if err := r.Replace(Config{Mode: "block"}, []Action{a}); err != nil {
		t.Fatal(err)
	}
	if !r.Reject(ip) {
		t.Fatal("not blocked")
	}
	now = now.Add(time.Minute)
	if r.Reject(ip) {
		t.Fatal("expired")
	}
	now = now.Add(-time.Minute)
	a.ReleasedAt = &now
	_ = r.Replace(Config{Mode: "block"}, []Action{a})
	if r.Reject(ip) {
		t.Fatal("released")
	}
	a.ReleasedAt = nil
	_ = r.Replace(Config{Mode: "off"}, []Action{a})
	if r.Reject(ip) {
		t.Fatal("off")
	}
}

func TestA2RollingBaseline(t *testing.T) {
	start := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	ip := netip.MustParseAddr("192.0.2.7")
	var samples []Sample
	// An old spike outside the six-window baseline must roll out.
	for i, v := range []int64{100000, 500, 500, 500, 1000, 1000, 1000, 3000, 3000} {
		samples = append(samples, Sample{Subject: "client:42", Address: ip, Identified: true, Complete: true, Start: start.Add(time.Duration(i) * Window), Volume: v, Saturated: i >= 7})
	}
	cfg := Config{Mode: "block"}
	d, ok := Detect(cfg, samples, 3000, 4, 6)
	if !ok || d.Action != "throttle" || d.Address != ip || !d.Start.Equal(start.Add(7*Window)) || !d.End.Equal(start.Add(9*Window)) {
		t.Fatalf("first incident: %+v", d)
	}
	for _, tc := range []struct {
		name   string
		mutate func([]Sample)
	}{
		{"missing baseline", func(s []Sample) { s[2].Complete = false }},
		{"partial breach", func(s []Sample) { s[8].Complete = false }},
		{"ambiguous baseline", func(s []Sample) { s[1].Ambiguous = true }},
		{"mixed attribution", func(s []Sample) { s[7].Identified = false }},
		{"rotating IP", func(s []Sample) { s[8].Address = ip.Next() }},
		{"unaligned", func(s []Sample) {
			for i := range s {
				s[i].Start = s[i].Start.Add(time.Second)
			}
		}},
		{"single update", func(s []Sample) { s[7].Volume = 500 }},
		{"below absolute floor", func(s []Sample) { s[1].Volume = 1; s[8].Volume = 2999 }},
		{"below rolling ratio", func(s []Sample) { s[1].Volume++ }},
		{"no independent signal", func(s []Sample) { s[7].Saturated = false }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cp := append([]Sample(nil), samples...)
			tc.mutate(cp)
			if got, ok := Detect(cfg, cp, 3000, 4, 6); ok {
				t.Fatalf("unsafe decision %+v", got)
			}
		})
	}
}

func TestA2MappedExclusions(t *testing.T) {
	ip := netip.MustParseAddr("192.0.2.7")
	c := Config{Mode: "block", Exclusions: []string{"::ffff:192.0.2.0/120"}}
	if c.Validate() != nil || !c.Excluded(ip) || !c.Excluded(netip.MustParseAddr("::ffff:192.0.2.7")) || c.Excluded(netip.MustParseAddr("192.0.3.7")) {
		t.Error("mapped exclusion mismatch")
	}
	c.Exclusions = []string{"::ffff:192.0.2.0/95"}
	if c.Validate() == nil {
		t.Error("invalid mapped exclusion accepted")
	}
}
