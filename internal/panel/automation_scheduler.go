package panel

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/store"
)

// automationLoop runs one bounded batch at a time; cancellation interrupts DB
// work and the next interval is read from the persisted configuration.
func (p *Panel) automationLoop(ctx context.Context) {
	timer := time.NewTimer(0)
	offset := ""
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		scan := 5
		runCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
		cfg, err := p.DB.AutomationConfig(runCtx)
		if err == nil {
			if cfg.ScanMinutes > 0 {
				scan = cfg.ScanMinutes
			}
			if !cfg.Emergency && cfg.Default.Mode != "off" {
				_, err = p.Automation(runCtx, "automation", AutomationRequest{Command: "evaluate", Query: store.AutomationQuery{Limit: 25}})
				if err != nil && p.Log != nil {
					p.Log.Warn("automation evaluation failed", "err", err)
				}
				offset = p.automationDue(runCtx, cfg, offset)
			}
			if e := p.DB.PruneAutomation(runCtx, time.Now()); e != nil && p.Log != nil {
				p.Log.Warn("automation retention failed", "err", e)
			}
			p.automationNotifications(runCtx, cfg)
		} else if p.Log != nil {
			p.Log.Warn("automation configuration failed", "err", err)
		}
		cancel()
		timer.Reset(time.Duration(scan) * time.Minute)
	}
}

func (p *Panel) automationDue(ctx context.Context, cfg store.AutomationConfig, offset string) string {
	rows, _, err := p.DB.ListAutomation(ctx, store.AutomationQuery{Kind: "due", Limit: 25, AfterID: offset})
	if err != nil {
		if p.Log != nil {
			p.Log.Warn("automation recovery query failed", "err", err)
		}
		return offset
	}
	next := ""
	if len(rows) == 25 {
		next = rows[len(rows)-1].ID
	}
	now := time.Now().UnixMilli()
	for _, r := range rows {
		if ctx.Err() != nil {
			return next
		}
		mode := cfg.Effective(r.GroupID).Mode
		if cfg.Emergency || (mode != "manual" && mode != "auto") {
			continue
		}
		err = nil
		switch {
		case (r.State == "applied" || r.State == "partial") && r.RollbackID == "" && r.Owned && r.Action == "exclude_from_group" && r.ExpiresAt > 0 && r.ExpiresAt <= now:
			var v DiscoveryReviewResult
			v, err = p.automationPreview(ctx, r)
			if err == nil && (!v.OK || !v.Changed || v.Scope != "exact" || v.After.GroupID != r.GroupID) {
				err = store.ErrSettingConflict
			}
			if err == nil {
				_, err = p.rollbackAutomation(ctx, r, "automation", newPolicyOperationID(), v.Revision, true)
			}
			if errors.Is(err, store.ErrSettingConflict) {
				r.State = "conflict"
				r.Reason = "restoration no longer matches the owned route"

				_, err = p.DB.SaveAutomation(ctx, r, "automation")
			}
		case (r.State == "applying" || r.State == "rollback_pending" || r.State == "partial") && (r.RetryAt == 0 || r.RetryAt <= now) && r.Attempts < 3:
			_, err = p.retryAutomation(ctx, r, "automation")
		case r.State == "applied" && r.CheckedAt == 0 && r.AppliedAt > 0 && r.PostCheckAt <= now:
			// A missing sample is inconclusive and cannot trigger rollback.
			var completed, failed int64
			err = p.DB.Pool.QueryRow(ctx, `SELECT count(*) FILTER(WHERE result='closed' AND (up>0 OR down>0)),count(*) FILTER(WHERE result IN ('failed','refused')) FROM conn_logs WHERE ts >= $1 AND ts <= $2 AND lower(rtrim(trim(dest),'.'))=$3`, time.UnixMilli(r.AppliedAt), time.UnixMilli(now), r.Domain).Scan(&completed, &failed)
			if err == nil {
				r.CheckedAt = now
				r.Reason = fmt.Sprintf("postcheck across observed routes: %d completed, %d failed; direct traffic may be unobserved", completed, failed)
				_, err = p.DB.SaveAutomation(ctx, r, "automation")
			}
		}
		if err != nil && p.Log != nil {
			p.Log.Warn("automation recovery failed", "record", r.ID, "err", err)
		}
	}
	return next
}
