package panel

import (
	"context"
	"errors"
	"hash/fnv"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/store"
)

func automationBackoff(id string, attempt int) int64 {
	h := fnv.New32a()
	_, _ = h.Write([]byte(id))
	// Deterministic per-record jitter avoids synchronized retries and makes tests reproducible.
	return int64((time.Duration(1<<min(max(attempt-1, 0), 2))*time.Minute + time.Duration(h.Sum32()%30000)*time.Millisecond) / time.Millisecond)
}

func (p *Panel) rollbackAutomation(ctx context.Context, r store.AutomationRecord, actor, opID, revision string, expired bool) (AutomationResponse, error) {
	v, err := p.automationPreview(ctx, r)
	if err != nil {
		return AutomationResponse{}, err
	}
	if !v.OK || !v.Changed || v.Scope != "exact" || v.Revision != revision {
		return AutomationResponse{}, store.ErrSettingConflict
	}
	r.State, r.RollbackID, r.Actor, r.Attempts, r.RetryAt = "rollback_pending", opID, actor, 0, time.Now().Add(2*time.Minute).UnixMilli()
	r, err = p.DB.SaveAutomation(ctx, r, actor)
	if err != nil {
		return AutomationResponse{}, err
	}
	result, callErr := p.ReviewDiscoveredDomain(ctx, actor, DiscoveryReviewRequest{Mode: "rollback", RollbackOf: r.OperationID, OperationID: opID, ExpectedRevision: revision, automationID: r.ID})
	return p.finishAutomation(ctx, r, result, callErr, true, expired)
}

func (p *Panel) retryAutomation(ctx context.Context, r store.AutomationRecord, actor string) (AutomationResponse, error) {
	rollback := r.RollbackID != ""
	id := r.OperationID
	if rollback {
		id = r.RollbackID
	}
	if id == "" {
		return AutomationResponse{}, store.ErrSettingConflict
	}
	// An intent without a committed M5 operation must never be replayed as a new
	// mutation after a crash. Only reconcile a durable operation.
	op, err := p.DB.ReviewOperation(ctx, id)
	if err != nil {
		if !errors.Is(err, store.ErrNotFound) {
			return AutomationResponse{}, err
		}
		r.State, r.RetryAt = "failed", 0
		r.Reason = "interrupted before policy operation was persisted"
		if rollback && r.Owned {
			// Release the uncommitted intent. SaveAutomation checks the M5
			// ledger again under the commit lock before releasing ownership.
			r.State, r.RollbackID = "partial", ""
			if r.AppliedAt > 0 {
				r.State = "applied"
			}
			r.Attempts = 0
		}
		saved, err := p.DB.SaveAutomation(ctx, r, actor)
		if err != nil {
			return AutomationResponse{}, err
		}
		return AutomationResponse{Record: &saved}, nil
	}
	if op.Domain != r.Domain || (!rollback && op.Action != r.Action) || (rollback && op.Action != "rollback") {
		return AutomationResponse{}, store.ErrSettingConflict
	}
	if r.Attempts >= 3 {
		return AutomationResponse{}, store.ErrSettingConflict
	}
	// CAS claims the attempt before rebuilding, preventing concurrent retries.
	r.Attempts++
	r.RetryAt = time.Now().UnixMilli() + automationBackoff(r.ID, r.Attempts)
	claimed, err := p.DB.SaveAutomation(ctx, r, actor)
	if err != nil {
		return AutomationResponse{}, err
	}
	// finishAutomation counts the attempt after the claimed state is durable.
	claimed.Attempts--
	result, callErr := p.ReviewDiscoveredDomain(ctx, op.Actor, DiscoveryReviewRequest{Mode: "retry", OperationID: id})
	return p.finishAutomation(ctx, claimed, result, callErr, rollback, rollback && op.Actor == "automation" && r.ExpiresAt > 0 && r.ExpiresAt <= time.Now().UnixMilli())
}
