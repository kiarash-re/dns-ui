package panel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/probe"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

// The lexicographic cursor wraps at the end of the candidate set, avoiding a
// permanent top-N bias. The query and the work per run are bounded to 25.
func (p *Panel) automationCandidates(ctx context.Context, q store.AutomationQuery) ([]string, error) {
	if q.Domain != "" {
		d, ok := probe.Domain(q.Domain)
		if !ok {
			return nil, errors.New("invalid domain")
		}
		return []string{d}, nil
	}
	cursor := p.automationCursor
	const sql = `SELECT DISTINCT lower(rtrim(trim(domain),'.')) d FROM dns_logs WHERE ts >= now()-interval '24 hours' AND ts <= now() AND layer=1 AND group_id>0 AND domain<>'' AND lower(rtrim(trim(domain),'.')) > $1 ORDER BY d LIMIT 25`
	read := func(after string) ([]string, error) {
		rows, err := p.DB.Pool.Query(ctx, sql, after)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		var out []string
		for rows.Next() {
			var d string
			if err := rows.Scan(&d); err != nil {
				return nil, err
			}
			out = append(out, d)
		}
		return out, rows.Err()
	}
	out, err := read(cursor)
	if err != nil {
		return nil, err
	}
	if len(out) == 0 && cursor != "" {
		out, err = read("")
		if err != nil {
			return nil, err
		}
	}
	if len(out) > 0 {
		p.automationCursor = out[len(out)-1]
	} else {
		p.automationCursor = ""
	}
	return out, nil
}

func (p *Panel) automationManualDecision(ctx context.Context, domain string) (bool, error) {
	var found bool
	err := p.DB.Pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM policy_reviews WHERE lower(rtrim(trim(domain),'.'))=$1 AND actor <> 'automation')`, domain).Scan(&found)
	return found, err
}

func (p *Panel) evaluateAutomation(ctx context.Context, cfg store.AutomationConfig, actor string, q store.AutomationQuery) ([]store.AutomationRecord, error) {
	if p == nil || p.DB == nil {
		return nil, errors.New("database unavailable")
	}
	if cfg.Emergency || cfg.Default.Mode == "off" {
		return nil, nil
	}
	key := p.relaySecret()
	if len(key) == 0 {
		return nil, errors.New("automation pseudonym key unavailable")
	}
	domains, err := p.automationCandidates(ctx, q)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	end := now.Add(-defaultEvidenceSettlingGrace).Truncate(5 * time.Minute)
	start := end.Add(-5 * time.Minute)
	var result []store.AutomationRecord
	for _, domain := range domains {
		if err := ctx.Err(); err != nil {
			return result, err
		}
		domain, ok := probe.Domain(domain)
		if !ok {
			continue
		}
		snap, err := p.DB.ReviewSnapshot(ctx, domain)
		if err != nil {
			return result, err
		}
		manual, err := p.automationManualDecision(ctx, domain)
		if err != nil {
			return result, err
		}
		recent, err := p.automationEvidence(ctx, domain, start, end, now)
		if errors.Is(err, errAutomationSuccess) {
			if err = p.suppressSuccessfulDomain(ctx, domain, cfg, actor); err != nil {
				return result, err
			}
			continue
		}
		if err != nil {
			if !errors.Is(err, errAutomationIncomplete) {
				return result, err
			}
			continue
		}
		full, err := p.automationEvidence(ctx, domain, now.Add(-7*24*time.Hour), now.Add(-defaultEvidenceSettlingGrace), now)
		if errors.Is(err, errAutomationSuccess) {
			if err = p.suppressSuccessfulDomain(ctx, domain, cfg, actor); err != nil {
				return result, err
			}
			continue
		}
		if err != nil {
			if !errors.Is(err, errAutomationIncomplete) {
				return result, err
			}
			continue
		}
		degraded := automationDirectDegraded(full)
		if degraded {
			// A new probe can invalidate an earlier recommendation even if
			// this five-minute traffic window has already been processed.
			if err = p.suppressAutomation(ctx, domain, cfg, actor, "exclude_from_group", degradedDirectReason); err != nil {
				return result, err
			}
		}
		// Rotate the first scope so a high-volume domain cannot permanently
		// monopolize the scan with its first 25 clients.
		for i := range recent {
			e := recent[(i+int(end.Unix()/300)%len(recent))%len(recent)]
			if e.Key.Domain != domain || e.Key.Layer != 1 || e.Key.GroupID <= 0 || e.Key.NodeID <= 0 || e.Key.Client == "" || (q.GroupID > 0 && q.GroupID != e.Key.GroupID) || (q.NodeID > 0 && q.NodeID != e.Key.NodeID) {
				continue
			}
			g := cfg.Effective(e.Key.GroupID)
			if g.Mode == "off" {
				continue
			}
			o := automationObservation(key, e, snap.Revision, start, end)
			history, err := p.DB.ObserveAutomation(ctx, o, cfg)
			if err != nil {
				return result, err
			}
			id := automationIdentity(key, "recommendation", domain, o.GroupID, o.NodeID, o.ClientHash)
			r, err := p.DB.GetAutomation(ctx, id)
			if err != nil && !errors.Is(err, store.ErrNotFound) {
				return result, err
			}
			if err == nil {
				// Replays cannot extend validity, and a reversed clock must not
				// replace a decision made from a later window.
				if r.LastSeen >= o.End && r.ConfigVersion == cfg.Version {
					continue
				}
				switch r.State {
				case "expired", "rolled_back":
					if now.UnixMilli() < r.UpdatedAt+int64(g.CooldownMinutes)*60000 {
						continue
					}
					r = store.AutomationRecord{Version: r.Version}
				case "dismissed", "rejected", "applying", "applied", "partial", "rollback_pending", "failed", "conflict":
					continue
				}
			}
			count, qualified := automationEvidenceQualified(history, o, g)
			reason := automationScopeVeto(full, o.GroupID)
			if manual || snap.State == "ignored" || snap.State == "approved" {
				reason = "previous operator decision"
			}
			// A group allowing only moves selects the first effective L4 target in
			// policy order. A historical source that is now DIRECT may instead
			// be proposed for explicit re-addition. Neither is automatic.
			action, target := "exclude_from_group", int64(0)
			plan := func() (DiscoveryReviewResult, error) {
				return p.ReviewDiscoveredDomain(ctx, actor, DiscoveryReviewRequest{Mode: "preview", Domain: domain, Action: action, Pattern: domain, GroupID: o.GroupID, TargetGroupID: target})
			}
			preview, err := plan()
			if g.AllowAdd && preview.Before.GroupName == "DIRECT" && preview.Before.GroupID == 0 {
				action = "add_to_group"
				preview, err = plan()
			} else if g.AllowMove && !g.AllowExclude {
				for _, candidate := range snap.Groups {
					if !candidate.Enabled || candidate.Layer != "L4" {
						continue
					}
					action, target = "move_to_l4", candidate.ID
					preview, err = plan()
					if err == nil && preview.OK && preview.After.GroupID == target {
						break
					}
				}
			}
			if degraded && action == "exclude_from_group" {
				reason = degradedDirectReason
			}
			if err != nil {
				reason = "policy preview unavailable"
			} else if !automationPreviewSafe(store.AutomationRecord{Action: action, GroupID: o.GroupID, TargetGroupID: target, Revision: snap.Revision}, preview, action == "exclude_from_group") || preview.Pattern != domain {
				reason = "ineffective or ambiguous policy preview"
			}
			if preview.Revision != snap.Revision {
				reason = "policy changed during evaluation"
			}
			evidence, _ := json.Marshal(history)
			pv, _ := json.Marshal(preview)
			r.ID = id
			r.Domain = domain
			r.GroupID = o.GroupID
			r.NodeID = o.NodeID
			r.ClientHash = o.ClientHash
			r.Action, r.TargetGroupID = action, target
			r.Revision = snap.Revision
			r.ConfigVersion = cfg.Version
			r.FirstSeen = o.Start
			if len(history) > 0 {
				r.FirstSeen = history[0].Start
			}
			r.LastSeen = o.End
			r.Observations = count
			r.Evidence = evidence
			r.Preview = pv
			r.ValidUntil = now.Add(time.Duration(g.ValidMinutes) * time.Minute).UnixMilli()
			r.Confidence = "low"
			r.AutoEligible = false
			r.State = "insufficient_evidence"
			r.Reason = "independent complete failure observations required"
			if reason != "" {
				r.Reason = reason
			} else if qualified {
				r.Reason = "repeated independent L7 failures"
				r.Confidence = "high"
				switch g.Mode {
				case "observe":
					r.State = "recommended"
				case "dry_run":
					r.State = "dry_run"
				case "manual", "auto":
					if (action == "exclude_from_group" && g.AllowExclude) || (action == "add_to_group" && g.AllowAdd) || (action == "move_to_l4" && g.AllowMove) {
						r.State = "pending_approval"
						r.AutoEligible = g.Mode == "auto" && action == "exclude_from_group"
					} else {
						r.State = "recommended"
						r.Reason = "group does not allow exclusion"
					}
				}
			}
			saved, err := p.DB.SaveAutomation(ctx, r, actor)
			if err != nil {
				return result, fmt.Errorf("save automation decision: %w", err)
			}
			result = append(result, saved)
			if len(result) >= min(25, q.Limit) {
				if q.Domain == "" {
					p.automationCursor = domain
				}
				return result, nil
			}
		}
	}
	return result, nil
}

func (p *Panel) revalidateAutomation(ctx context.Context, cfg store.AutomationConfig, r store.AutomationRecord) error {
	if p == nil || p.DB == nil || cfg.Emergency || cfg.Version != r.ConfigVersion || r.ValidUntil <= time.Now().UnixMilli() {
		return store.ErrSettingConflict
	}
	snap, err := p.DB.ReviewSnapshot(ctx, r.Domain)
	if err != nil {
		return err
	}
	if snap.Revision != r.Revision || snap.State == "ignored" || snap.State == "approved" {
		return store.ErrSettingConflict
	}
	manual, err := p.automationManualDecision(ctx, r.Domain)
	if err != nil {
		return err
	}
	if manual {
		return store.ErrSettingConflict
	}
	var history []store.AutomationObservation
	if json.Unmarshal(r.Evidence, &history) != nil || len(history) == 0 {
		return store.ErrSettingConflict
	}
	current := history[len(history)-1]
	age := time.Now().UnixMilli() - current.End
	if age < 0 || age > int64(max(5, cfg.Effective(r.GroupID).IntervalMinutes)*2)*60000 {
		return store.ErrSettingConflict
	}
	if current.Domain != r.Domain || current.GroupID != r.GroupID || current.NodeID != r.NodeID || current.ClientHash != r.ClientHash || current.Revision != r.Revision {
		return store.ErrSettingConflict
	}
	if _, ok := automationEvidenceQualified(history, current, cfg.Effective(r.GroupID)); !ok {
		return store.ErrSettingConflict
	}
	now := time.Now().UTC()
	full, err := p.automationEvidence(ctx, r.Domain, now.Add(-7*24*time.Hour), now.Add(-defaultEvidenceSettlingGrace), now)
	if err != nil {
		return err
	}
	if (r.Action == "exclude_from_group" && automationDirectDegraded(full)) || automationScopeVeto(full, r.GroupID) != "" {
		return store.ErrSettingConflict
	}
	key := p.relaySecret()
	if len(key) == 0 {
		return store.ErrSettingConflict
	}
	found := false
	for _, e := range full {
		if e.Key.Domain == r.Domain && e.Key.GroupID == r.GroupID && e.Key.NodeID == r.NodeID && e.Key.Layer == 1 && e.Key.Client != "" && automationIdentity(key, "client", normalizeEvidenceClient(e.Key.Client)) == r.ClientHash && e.Category == DiagCatL7Failed && e.DNSQueries > 0 && e.L7Failed > 0 {
			found = true
			break
		}
	}
	if !found {
		return store.ErrSettingConflict
	}
	v, err := p.ReviewDiscoveredDomain(ctx, "automation", DiscoveryReviewRequest{Mode: "preview", Domain: r.Domain, Action: r.Action, Pattern: r.Domain, GroupID: r.GroupID, TargetGroupID: r.TargetGroupID})
	if err != nil {
		return err
	}
	if v.Revision != r.Revision {
		return store.ErrSettingConflict
	}
	if !automationPreviewSafe(r, v, r.Action == "exclude_from_group") || v.Pattern != r.Domain || v.Action != r.Action {
		return store.ErrSettingConflict
	}
	return nil
}

// A positive signal invalidates approval even if the prior failure window
// has already been processed. The CAS preserves concurrent operator changes.
func (p *Panel) suppressSuccessfulDomain(ctx context.Context, domain string, cfg store.AutomationConfig, actor string) error {
	return p.suppressAutomation(ctx, domain, cfg, actor, "", "active or successful L7 connection")
}

func (p *Panel) suppressAutomation(ctx context.Context, domain string, cfg store.AutomationConfig, actor, action, reason string) error {
	disabled := make([]string, 0)
	for id, group := range cfg.Groups {
		if group.Mode == "off" {
			disabled = append(disabled, id)
		}
	}
	rows, err := p.DB.Pool.Query(ctx, `SELECT id FROM automation_records WHERE data->>'domain'=$1 AND (data->>'state'='pending_approval' OR ($3<>'' AND data->>'state' IN ('recommended','dry_run')))
		AND ($3='' OR data->>'action'=$3) AND NOT ((data->>'group_id')=ANY($2::text[])) ORDER BY id LIMIT 25`, domain, disabled, action)
	if err != nil {
		return err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return err
	}
	for _, id := range ids {
		r, e := p.DB.GetAutomation(ctx, id)
		if e != nil {
			return e
		}
		eligible := r.State == "pending_approval" || (action != "" && (r.State == "recommended" || r.State == "dry_run"))
		if !eligible || (action != "" && r.Action != action) || cfg.Effective(r.GroupID).Mode == "off" {
			continue
		}
		r.State, r.AutoEligible, r.ValidUntil, r.ConfigVersion, r.Reason = "insufficient_evidence", false, 0, cfg.Version, reason
		if _, e = p.DB.SaveAutomation(ctx, r, actor); e != nil && !errors.Is(e, store.ErrSettingConflict) {
			return e
		}
	}
	return nil
}
