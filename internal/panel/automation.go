package panel

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/store"
)

// Automation is the common entry point for authorized operators and the scheduler.
// The reserved actor is only used by the internal scheduler.
func (p *Panel) Automation(ctx context.Context, actor string, req AutomationRequest) (out AutomationResponse, err error) {
	if strings.TrimSpace(actor) == "" {
		return out, errors.New("missing actor")
	}
	if p == nil || p.DB == nil {
		return out, errors.New("database unavailable")
	}
	timeout := 15 * time.Second
	if req.Command == "evaluate" {
		timeout = 90 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	switch req.Command {
	case "config", "configure", "disable":
		var cfg store.AutomationConfig
		if req.Command == "configure" {
			if req.Config == nil {
				return out, errors.New("configuration required")
			}
			cfg, err = p.DB.SaveAutomationConfig(ctx, *req.Config, actor)
		} else {
			for attempt := 0; attempt < 3; attempt++ {
				cfg, err = p.DB.AutomationConfig(ctx)
				if err != nil || req.Command == "config" || cfg.Emergency {
					break
				}
				cfg.Emergency = true
				cfg, err = p.DB.SaveAutomationConfig(ctx, cfg, actor)
				if !errors.Is(err, store.ErrSettingConflict) {
					break
				}
			}
		}
		out.Config = &cfg
	case "status":
		var s store.AutomationStatus
		s, err = p.DB.AutomationStats(ctx)
		out.Status = &s
	case "recommendations", "active", "history", "evaluate":
		q := req.Query
		if q.GroupID < 0 || q.NodeID < 0 || q.Offset < 0 || q.Limit < 0 || q.Limit > 100 || len(q.Domain) > 253 || len(q.State) > 64 {
			return out, errors.New("invalid automation query")
		}
		if q.Limit == 0 {
			q.Limit = 25
		}
		q.Kind = req.Command
		if req.Command == "evaluate" {
			q.Limit = min(25, q.Limit)
			return p.runAutomationBatch(ctx, actor, q)
		}
		out.Items, out.Total, err = p.DB.ListAutomation(ctx, q)
		if out.Items == nil {
			out.Items = []store.AutomationRecord{}
		}
	case "detail":
		if req.ID == "" {
			return out, errors.New("record id required")
		}
		var r store.AutomationRecord
		r, err = p.DB.GetAutomation(ctx, req.ID)
		out.Record = &r
	case "preview", "approve", "reject", "dismiss", "restore", "retry", "rollback":
		if req.ID == "" || len(req.ID) > 256 {
			return out, errors.New("invalid record id")
		}
		return p.executeAutomation(ctx, actor, req)
	default:
		return out, errors.New("unknown automation command")
	}
	return out, err
}

func (p *Panel) runAutomationBatch(ctx context.Context, actor string, q store.AutomationQuery) (out AutomationResponse, err error) {
	if !p.automationMu.TryLock() {
		return out, store.ErrSettingConflict
	}
	defer p.automationMu.Unlock()
	cfg, err := p.DB.AutomationConfig(ctx)
	if err != nil {
		return out, err
	}
	if cfg.Emergency || cfg.Default.Mode == "off" {
		return out, store.ErrSettingConflict
	}
	defer func() {
		recordCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
		defer cancel()
		if e := p.DB.RecordAutomationRun(recordCtx, time.Now().UnixMilli(), len(out.Items), err != nil); e != nil && err == nil {
			err = e
		}
	}()
	out.Items, err = p.evaluateAutomation(ctx, cfg, actor, q)
	out.Total = len(out.Items)
	if err != nil {
		return out, err
	}
	// A UI evaluation cannot be used to impersonate the background executor.
	if actor != "automation" || cfg.Default.Mode != "auto" {
		return out, nil
	}
	for i, r := range out.Items {
		if !r.AutoEligible || r.State != "pending_approval" || r.Action != "exclude_from_group" {
			continue
		}
		group := cfg.Effective(r.GroupID)
		if group.Mode != "auto" || !group.AllowExclude {
			continue
		}
		if e := ctx.Err(); e != nil {
			return out, e
		}
		result, e := p.executeAutomation(ctx, actor, AutomationRequest{Command: "approve", ID: r.ID, Version: r.Version, OperationID: newPolicyOperationID(), ExpectedRevision: r.Revision})
		if e != nil {
			return out, e
		}
		if result.Record != nil {
			out.Items[i] = *result.Record
		}
	}
	return out, nil
}
