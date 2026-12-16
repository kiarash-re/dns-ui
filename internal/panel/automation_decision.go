package panel

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"

	"github.com/Sir-MmD/dns-ui/internal/store"
)

// automationIdentity uses length-delimited JSON fields to avoid ambiguous keys.
func automationIdentity(key []byte, fields ...any) string {
	b, _ := json.Marshal(fields)
	h := hmac.New(sha256.New, key)
	_, _ = h.Write(b)
	return hex.EncodeToString(h.Sum(nil))
}

// automationIndependent selects only complete, disjoint windows for exactly one
// evidence scope and revision. A replay, overlap, or time reversal cannot count.
func automationIndependent(history []store.AutomationObservation, current store.AutomationObservation, g store.AutomationGroup) []store.AutomationObservation {
	rows := append([]store.AutomationObservation(nil), history...)
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].End == rows[j].End {
			return rows[i].ID < rows[j].ID
		}
		return rows[i].End < rows[j].End
	})
	var out []store.AutomationObservation
	seen := map[string]bool{}
	interval := int64(max(5, g.IntervalMinutes)) * 60000
	horizon := int64(max(2*max(30, g.WindowMinutes), g.ValidMinutes)) * 60000
	for _, o := range rows {
		if o.ID == "" || seen[o.ID] || o.Domain != current.Domain || o.GroupID != current.GroupID || o.NodeID != current.NodeID || o.ClientHash != current.ClientHash || o.Layer != current.Layer || o.Revision != current.Revision || o.Start <= 0 || o.End <= o.Start || o.End > current.End || current.End-o.End > horizon || o.GroupID <= 0 || o.NodeID <= 0 || o.ClientHash == "" || o.Category != DiagCatL7Failed || !o.Usable || !o.Complete || o.Contradiction || o.DNS <= 0 || o.Failed <= 0 || o.Completed > 0 || o.Active > 0 {
			continue
		}
		seen[o.ID] = true
		if len(out) > 0 {
			prev := out[len(out)-1]
			if o.Start < prev.End || o.End-prev.End < interval {
				continue
			}
		}
		out = append(out, o)
	}
	return out
}

func automationEvidenceQualified(history []store.AutomationObservation, current store.AutomationObservation, g store.AutomationGroup) (int, bool) {
	rows := automationIndependent(history, current, g)
	count := len(rows)
	minimum := max(3, g.MinObservations)
	window := int64(max(30, g.WindowMinutes)) * 60000
	if count < minimum || rows[count-1].End != current.End || rows[count-1].End-rows[0].End < window {
		return count, false
	}
	return count, true
}

const degradedDirectReason = "degraded_direct: Iran latency exceeds the configured limit"

// The probe is domain-wide. A slow Iran path vetoes exclusions to DIRECT
// but does not veto adding the host to a proxy group or moving it to L4.
func automationDirectDegraded(items []ClassifiedEvidence) bool {
	for _, e := range items {
		if e.ProbeStatus == "degraded_direct" {
			return true
		}
	}
	return false
}

// The full affected scope is authoritative: a healthy or incomplete sibling
// client/node vetoes an exclusion even when one client has repeated failures.
func automationScopeVeto(items []ClassifiedEvidence, groupID int64) string {
	if len(items) == 0 {
		return "no diagnostic evidence"
	}
	for _, e := range items {
		if e.Key.Layer != 1 {
			continue
		}
		if e.Key.GroupID != groupID && e.Key.GroupID != 0 {
			continue
		}
		if e.Key.GroupID == 0 || e.Key.NodeID <= 0 || e.Key.Client == "" {
			return "unattributed evidence"
		}
		if e.L7ActiveConns > 0 || e.L7Conns > 0 {
			return "active or successful L7 connection"
		}
		if e.Coverage.ActiveL7 != "complete" || e.Coverage.LogIngestion != "complete" || (e.Coverage.NodeTelemetry != "local" && e.Coverage.NodeTelemetry != "complete") || !e.Coverage.Settled || len(e.Coverage.Gaps) > 0 {
			return "incomplete telemetry"
		}
		if e.Probe != nil && (e.Probe.Challenge || e.Probe.State == "ignored" || !e.Probe.Fresh) {
			return "challenge, ignored domain, or stale probe"
		}
	}
	return ""
}

func automationExactPreviewSafe(r DiscoveryReviewResult, domain string, groupID int64) error {
	if !r.OK || !r.Changed || r.Action != "exclude_from_group" || r.Pattern != domain || r.Scope != "exact" || r.RequiresConfirmGlobal || r.RequiresConfirmWildcard || r.Before.GroupID != groupID || r.After.GroupID != 0 || r.After.GroupName != "DIRECT" || r.After.Layer != "DIRECT" {
		return fmt.Errorf("policy preview does not prove exact group exclusion to DIRECT")
	}
	return nil
}
