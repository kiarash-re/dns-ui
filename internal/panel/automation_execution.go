package panel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/store"
)

// automationPreview always delegates policy simulation to M5. Rollback previews
// are tied to the original operation, never reconstructed from a stale record.
func (p *Panel) automationPreview(ctx context.Context, r store.AutomationRecord) (DiscoveryReviewResult, error) {
	req := DiscoveryReviewRequest{Mode: "preview", Domain: r.Domain, Action: r.Action, GroupID: r.GroupID, TargetGroupID: r.TargetGroupID, Pattern: r.Domain}
	if (r.State == "applied" || r.State == "partial") && r.Owned {
		req.RollbackOf = r.OperationID
	}
	return p.ReviewDiscoveredDomain(ctx, "automation", req)
}

func automationPreviewSafe(r store.AutomationRecord, v DiscoveryReviewResult, auto bool) bool {
	if !v.OK || !v.Changed || v.Scope != "exact" || v.Revision != r.Revision || (r.Action != "add_to_group" && v.Before.GroupID != r.GroupID) {
		return false
	}
	switch r.Action {
	case "exclude_from_group":
		// Even an operator must see the actual outcome; automatic exclusions must
		// never fall through or be shadowed by a global bypass.
		return !auto || (v.After.GroupID == 0 && v.After.GroupName == "DIRECT" && v.After.Layer == "DIRECT")
	case "add_to_group":
		return !auto && v.Before.GroupID == 0 && v.Before.GroupName == "DIRECT" && v.After.GroupID == r.GroupID
	case "move_to_l4":
		return !auto && v.After.GroupID == r.TargetGroupID
	}
	return false
}

func (p *Panel) executeAutomation(ctx context.Context, actor string, req AutomationRequest) (AutomationResponse, error) {
	if p == nil || p.DB == nil {
		return AutomationResponse{}, errors.New("panel database unavailable")
	}
	actor = strings.TrimSpace(actor)
	if actor == "" {
		return AutomationResponse{}, errors.New("actor is required")
	}
	r, err := p.DB.GetAutomation(ctx, req.ID)
	if err != nil {
		return AutomationResponse{}, err
	}
	if req.Command == "preview" {
		if r.State != "pending_approval" && !((r.State == "applied" || r.State == "partial") && r.Owned) {
			return AutomationResponse{}, store.ErrSettingConflict
		}
		v, err := p.automationPreview(ctx, r)
		if err != nil {
			return AutomationResponse{}, err
		}
		return AutomationResponse{Record: &r, Preview: &v}, nil
	}
	if strings.TrimSpace(req.OperationID) == "" || len(req.OperationID) > 128 || strings.TrimSpace(req.OperationID) != req.OperationID {
		return AutomationResponse{}, errors.New("invalid operation id")
	}
	if req.OperationID != "" && actor == r.Actor && req.Command == r.LastCommand && req.OperationID == r.LastRequest && req.Version+1 == r.Version {
		return AutomationResponse{Record: &r}, nil
	}
	if req.Version != r.Version {
		if actor == r.Actor && req.OperationID != "" && ((req.Command == "approve" && req.OperationID == r.OperationID && req.ExpectedRevision == r.Revision) || (req.Command == "rollback" && req.OperationID == r.RollbackID)) {
			return AutomationResponse{Record: &r}, nil
		}
		return AutomationResponse{}, store.ErrSettingConflict
	}
	now := time.Now().UnixMilli()
	r.LastRequest, r.LastCommand = req.OperationID, req.Command
	switch req.Command {
	case "reject", "dismiss":
		if r.State != "pending_approval" && r.State != "recommended" && r.State != "dry_run" && r.State != "insufficient_evidence" {
			return AutomationResponse{}, store.ErrSettingConflict
		}
		if req.Command == "reject" {
			r.State = "rejected"
		} else {
			r.State = "dismissed"
		}
	case "restore":
		if r.State != "rejected" && r.State != "dismissed" {
			return AutomationResponse{}, store.ErrSettingConflict
		}
		// Restoration requires fresh evaluation rather than reviving stale evidence.
		r.State, r.AutoEligible, r.ValidUntil = "insufficient_evidence", false, 0
	case "approve":
		if r.State != "pending_approval" || r.ValidUntil <= now || strings.TrimSpace(req.OperationID) == "" || req.ExpectedRevision == "" || req.ExpectedRevision != r.Revision {
			return AutomationResponse{}, store.ErrSettingConflict
		}
		cfg, err := p.DB.AutomationConfig(ctx)
		if err != nil {
			return AutomationResponse{}, err
		}
		g := cfg.Effective(r.GroupID)
		if cfg.Emergency || (g.Mode != "manual" && g.Mode != "auto") || cfg.Version != r.ConfigVersion {
			return AutomationResponse{}, store.ErrSettingConflict
		}
		switch r.Action {
		case "exclude_from_group":
			if !g.AllowExclude {
				return AutomationResponse{}, store.ErrSettingConflict
			}
		case "add_to_group":
			if !g.AllowAdd {
				return AutomationResponse{}, store.ErrSettingConflict
			}
		case "move_to_l4":
			if !g.AllowMove {
				return AutomationResponse{}, store.ErrSettingConflict
			}
		default:
			return AutomationResponse{}, errors.New("unsupported automation action")
		}
		auto := actor == "automation"
		if auto && (!r.AutoEligible || g.Mode != "auto" || r.Action != "exclude_from_group") {
			return AutomationResponse{}, store.ErrSettingConflict
		}
		if err := p.revalidateAutomation(ctx, cfg, r); err != nil {
			if errors.Is(err, errAutomationIncomplete) || errors.Is(err, errAutomationSuccess) {
				return AutomationResponse{}, store.ErrSettingConflict
			}
			return AutomationResponse{}, err
		}
		v, err := p.automationPreview(ctx, r)
		if err != nil {
			return AutomationResponse{}, err
		}
		if !automationPreviewSafe(r, v, auto) {
			return AutomationResponse{}, store.ErrSettingConflict
		}
		r.State, r.OperationID, r.Actor = "applying", req.OperationID, actor
		r.Attempts, r.RetryAt = 0, now+120000
		if r.Action == "exclude_from_group" {
			r.ExpiresAt = now + int64(g.TemporaryMinutes)*60000
		}
		r, err = p.DB.SaveAutomation(ctx, r, actor)
		if err != nil {
			return AutomationResponse{}, err
		}
		m5 := DiscoveryReviewRequest{Mode: "apply", Domain: r.Domain, Action: r.Action, GroupID: r.GroupID, TargetGroupID: r.TargetGroupID, Pattern: r.Domain, OperationID: r.OperationID, ExpectedRevision: req.ExpectedRevision, automationID: r.ID}
		result, callErr := p.ReviewDiscoveredDomain(ctx, actor, m5)
		return p.finishAutomation(ctx, r, result, callErr, false, false)
	case "retry":
		if (r.State == "applying" || r.State == "rollback_pending") && r.RetryAt > now {
			return AutomationResponse{}, store.ErrSettingConflict
		}
		if r.State != "partial" && r.State != "applying" && r.State != "rollback_pending" {
			return AutomationResponse{}, store.ErrSettingConflict
		}
		return p.retryAutomation(ctx, r, actor)
	case "rollback":
		if !r.Owned || r.RollbackID != "" || (r.State != "applied" && r.State != "partial") || req.OperationID == "" || req.ExpectedRevision == "" {
			return AutomationResponse{}, store.ErrSettingConflict
		}
		return p.rollbackAutomation(ctx, r, actor, req.OperationID, req.ExpectedRevision, false)
	default:
		return AutomationResponse{}, fmt.Errorf("unsupported automation command %q", req.Command)
	}
	r, err = p.DB.SaveAutomation(ctx, r, actor)
	if err != nil {
		return AutomationResponse{}, err
	}
	return AutomationResponse{Record: &r}, nil
}

// finishAutomation only marks an application successful when M5 confirms it.
// A failed state save deliberately leaves the durable intent for recovery.
func (p *Panel) finishAutomation(ctx context.Context, r store.AutomationRecord, result DiscoveryReviewResult, callErr error, rollback, expired bool) (AutomationResponse, error) {
	now := time.Now().UnixMilli()
	r.Attempts++
	if callErr != nil && !errors.Is(callErr, store.ErrSettingConflict) {
		// An interrupted call may have committed; leave the intent for a later
		// lookup instead of replaying or declaring an uncertain operation failed.
		r.RetryAt = now + automationBackoff(r.ID, r.Attempts)
		saved, err := p.DB.SaveAutomation(ctx, r, r.Actor)
		if err != nil {
			return AutomationResponse{}, err
		}
		return AutomationResponse{Record: &saved}, callErr
	}
	if callErr != nil {
		if errors.Is(callErr, store.ErrSettingConflict) {
			r.State = "conflict"
		} else {
			r.State = "failed"
		}
		r.Reason = "policy operation could not be completed"
	} else {
		r.Result, _ = json.Marshal(result)
		switch {
		case result.Persisted && result.Applied && !result.Partial && result.OK:
			if rollback {
				if expired {
					r.State = "expired"
				} else {
					r.State = "rolled_back"
				}
				r.Owned = false
			} else {
				r.State = "applied"
				r.Owned = true
				r.AppliedAt = now
				cfg, err := p.DB.AutomationConfig(ctx)
				if err != nil {
					return AutomationResponse{}, err
				}
				r.PostCheckAt = now + int64(cfg.Effective(r.GroupID).PostCheckMinutes)*60000
			}
			r.RetryAt = 0
		case result.Persisted:
			r.State = "partial"
			r.Owned = !rollback
			if r.Attempts < 3 {
				r.RetryAt = now + automationBackoff(r.ID, r.Attempts)
			} else {
				r.RetryAt = 0
			}
		default:
			r.State = "failed"
		}
	}
	saved, err := p.DB.SaveAutomation(ctx, r, r.Actor)
	if err != nil {
		return AutomationResponse{}, err
	}
	if callErr != nil {
		return AutomationResponse{Record: &saved}, callErr
	}
	return AutomationResponse{Record: &saved, Preview: &result}, nil
}
