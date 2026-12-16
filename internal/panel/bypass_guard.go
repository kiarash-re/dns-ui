package panel

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/store"
)

func protectedBypassHost(host string) bool {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if mixed, _ := isMixedAuthHost(host); mixed || host == "steamcommunity.com" || strings.HasSuffix(host, ".steamcommunity.com") {
		return true
	}
	for _, label := range strings.Split(host, ".") {
		for _, part := range strings.Split(label, "-") {
			switch part {
			case "store", "storefront", "shop", "api", "apis", "community", "signin", "login", "auth", "account", "accounts":
				return true
			}
		}
	}
	return false
}

// Only divide measured bytes by the matching number of completed transfers.
// Rollup buckets may include unrelated active connections and L4 traffic.
func bypassDownloadProfile(up, down, closedConns int64) bool {
	return up >= 0 && closedConns >= 2 && down >= downloadMinTotalDownBytes &&
		down/closedConns >= downloadMinAvgBytesPerConn && float64(down)/(float64(up)+float64(down)) >= downloadMinDownstreamShare
}

func bypassAdded(before, after []string) bool {
	old := make(map[string]bool, len(before))
	for _, r := range before {
		old[normalizeBypassRule(r)] = true
	}
	for _, r := range after {
		if !old[normalizeBypassRule(r)] {
			return true
		}
	}
	return false
}

// Check both forward decisions and inverses that would reintroduce a rule.
// Risk acknowledgements are transient request fields, never DNS settings.
func (p *Panel) guardBypassReview(ctx context.Context, snap store.ReviewSnapshot, after store.ReviewPatch, req DiscoveryReviewRequest, res *DiscoveryReviewResult) error {
	if !snap.BypassGuardEnabled || after.Bypass == nil || !bypassAdded(snap.Bypass, *after.Bypass) {
		return nil
	}
	if res.Mode != "preview" && res.Mode != "validate" && strings.TrimSpace(req.ExpectedRevision) == "" {
		return errors.New("bypass guard: preview this change and supply expected_revision")
	}
	warn := func(msg string) { res.Warnings = append(res.Warnings, msg); res.RequiresConfirmBypassRisk = true }
	host := res.Domain
	if protectedBypassHost(host) {
		warn("Protected storefront, API, community or authentication host. DIRECT routing may break access.")
	}
	if wildcardReview(res.Pattern) {
		warn("A single download cannot establish safety for every host covered by this rule.")
	}
	dp, err := p.DB.GetDomainProbe(ctx, host)
	if err != nil {
		return err
	}
	if dp != nil {
		switch status := effectiveProbeStatus(*dp, p.loadDiscoverySettings()); status {
		case "degraded_direct", "filtered", "sanctioned":
			warn("Iran probe reports " + status + ". Keep this host proxied.")
		}
	}
	now := p.downloadNow()
	stats, err := p.DB.DownloadTransferStats(ctx, store.AnalyticsFilter{From: now.Add(-24 * time.Hour), To: now}, []string{host})
	if err != nil {
		return err
	}
	st := stats[host]
	if !bypassDownloadProfile(st.ClosedUp, st.ClosedDown, st.ClosedConns) {
		warn(fmt.Sprintf("Insufficient download traffic over 24h (%d closed connections, %d bytes downloaded). Require at least 2 connections, 20 MiB downloaded, 5 MiB average and 80%% downstream.", st.ClosedConns, st.ClosedDown))
	}
	ev, err := p.DB.GetDownloadEvidence(ctx, host)
	if err != nil {
		return err
	}
	if ev == nil || ev.Status != "verified_direct" || ev.MixedAuth || !ev.DirectOK || !ev.EdgeOK || !ev.ContentMatch || !ev.TLSMatch || ev.TargetPath == "" || ev.TargetPath == "/" || isEvidenceRecordStale(*ev, now) || !p.approvedDownloadArtifact(host, ev.TargetPath) {
		warn("No fresh verified download artifact from both Iran and the edge.")
	}
	rc, err := p.DB.GetBypassRecheck(ctx, host)
	if err != nil {
		return err
	}
	if rc != nil && (rc.Degraded || rc.RollbackRecommended) {
		warn("The latest bypass recheck detected degradation.")
	}
	return nil
}
