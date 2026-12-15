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
