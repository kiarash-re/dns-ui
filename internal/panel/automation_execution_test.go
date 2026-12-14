package panel

import (
	"testing"

	"github.com/Sir-MmD/dns-ui/internal/store"
)

func TestAutomationPreviewSafety(t *testing.T) {
	r := store.AutomationRecord{Action: "exclude_from_group", GroupID: 7, Revision: "rev"}
	good := DiscoveryReviewResult{OK: true, Changed: true, Scope: "exact", Revision: "rev", Before: EffectiveRoute{GroupID: 7}, After: EffectiveRoute{GroupName: "DIRECT", Layer: "DIRECT"}}
	tests := []struct {
		name string
		edit func(*DiscoveryReviewResult)
		want bool
	}{
		{"direct", func(*DiscoveryReviewResult) {}, true},
		{"fallthrough", func(v *DiscoveryReviewResult) { v.After.GroupID = 8 }, false},
		{"global bypass", func(v *DiscoveryReviewResult) { v.After.GroupName = "global_bypass" }, false},
		{"stale revision", func(v *DiscoveryReviewResult) { v.Revision = "other" }, false},
		{"shadowed source", func(v *DiscoveryReviewResult) { v.Before.GroupID = 8 }, false},
		{"unchanged", func(v *DiscoveryReviewResult) { v.Changed = false }, false},
		{"wildcard", func(v *DiscoveryReviewResult) { v.Scope = "wildcard" }, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v := good
			tt.edit(&v)
			if got := automationPreviewSafe(r, v, true); got != tt.want {
				t.Fatalf("got %v, want %v", got, tt.want)
			}
		})
	}
}

func TestAutomationBackoffBoundedAndDeterministic(t *testing.T) {
	for i := 1; i <= 3; i++ {
		a := automationBackoff("record", i)
		if a != automationBackoff("record", i) || a < int64(60000*(1<<(i-1))) || a >= int64(60000*(1<<(i-1))+30000) {
			t.Fatalf("attempt %d: unexpected backoff %d", i, a)
		}
	}
}
