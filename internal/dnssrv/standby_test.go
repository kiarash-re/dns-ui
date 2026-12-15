package dnssrv

import (
	"sync"
	"testing"
	"time"
)

func TestStandbyDecisionEvidenceAndDrain(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	d := NewStandbyDecision(StandbyState{Generation: 7, Current: 1, Since: now})
	h := StandbyObservation{Generation: 7, ObservedAt: now, ExpiresAt: now.Add(time.Hour), Outcome: "fail", Confirmed: true}
	selectAt := func(at time.Time, a, b uint64) StandbyState {
		return d.Select(at, 7, 1, 2, a, b, h, 30*time.Second, 30*time.Minute, time.Minute)
	}
	if got := selectAt(now, 7, 0); got.Current != 1 {
		t.Fatal(got)
	}
	h.Generation = 6
	if got := selectAt(now, 7, 7); got.Current != 1 {
		t.Fatal(got)
	}
	h.Generation = 7
	if got := selectAt(now, 7, 7); got.Current != 2 {
		t.Fatal(got)
	}
	h.Outcome = "pass"
	if got := selectAt(now.Add(time.Minute), 7, 7); got.Current != 2 {
		t.Fatal(got)
	}
	if got := selectAt(now.Add(31*time.Minute), 7, 7); got.Current != 1 {
		t.Fatal(got)
	}
}

func TestStandbyDecisionRestartAndConcurrency(t *testing.T) {
	now := time.Now()
	d := NewStandbyDecision(StandbyState{Generation: 4, Current: 2, Since: now})
	h := StandbyObservation{Generation: 4, ObservedAt: now, ExpiresAt: now.Add(time.Hour), Outcome: "pass", Confirmed: true}
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); d.Select(now, 4, 1, 2, 4, 4, h, time.Second, time.Minute, time.Minute) }()
	}
	wg.Wait()
	snapshot := d.Select(now, 4, 1, 2, 4, 4, h, time.Second, time.Minute, time.Minute)
	restored := NewStandbyDecision(snapshot)
	h.ExpiresAt = now
	if got := restored.Select(now.Add(2*time.Minute), 4, 1, 2, 4, 4, h, time.Second, time.Minute, time.Minute); got.Current != 2 || !got.HealthySince.IsZero() {
		t.Fatal(got)
	}
	if got := restored.Select(now.Add(2*time.Minute), 5, 1, 2, 5, 5, h, 0, 0, 0); got.Current != 2 {
		t.Fatal(got)
	}
}
