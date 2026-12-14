package panel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/jackc/pgx/v5"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

func (p *Panel) automationNotifications(ctx context.Context, cfg store.AutomationConfig) {
	for i := 0; i < 25 && ctx.Err() == nil; i++ {
		seq, r, err := p.DB.ClaimAutomationDelivery(ctx, time.Now().UnixMilli())
		if err != nil {
			if !errors.Is(err, pgx.ErrNoRows) && p.Log != nil {
				p.Log.Warn("automation delivery claim failed", "err", err)
			}
			return
		}
		if !cfg.Effective(r.GroupID).Notify {
			_ = p.DB.FinishAutomationDelivery(ctx, seq, r.NotifyAttempts, 0, 0)
			continue
		}
		r.NotifyAt = time.Now().UnixMilli() + automationBackoff(r.ID, r.NotifyAttempts)
		t := config.LoadTelegram(p.DB)
		if !t.Enabled || t.Token == "" || t.ChatID == "" {
			err = fmt.Errorf("telegram unavailable")
		} else {
			msg := fmt.Sprintf("DNS-UI automation: %s\nDomain: %s\nGroup: %d\nAction: %s\nReason: %s\nObservations: %d\nExpires: %d", r.State, r.Domain, r.GroupID, r.Action, r.Reason, r.Observations, r.ExpiresAt)
			var plan DiscoveryReviewResult
			if json.Unmarshal(r.Result, &plan) != nil || plan.Action == "" {
				_ = json.Unmarshal(r.Preview, &plan)
			}
			if plan.Action != "" {
				msg += fmt.Sprintf("\nRoute: %s → %s", plan.Before.GroupName, plan.After.GroupName)
			}
			sendCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
			err = p.tgSend(sendCtx, t, msg)
			cancel()
		}
		if err == nil {
			r.NotifiedAt = time.Now().UnixMilli()
			r.NotifyAt = 0
		} else if r.NotifyAttempts >= 3 {
			r.NotifyAt = 0
		}
		if saveErr := p.DB.FinishAutomationDelivery(ctx, seq, r.NotifyAttempts, r.NotifyAt, r.NotifiedAt); saveErr != nil && p.Log != nil {
			p.Log.Warn("automation notification result persistence failed", "record", r.ID, "err", saveErr)
		}
		if err != nil && p.Log != nil {
			p.Log.Warn("automation notification failed", "record", r.ID)
		}
	}
}
