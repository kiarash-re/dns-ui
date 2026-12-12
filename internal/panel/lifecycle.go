package panel

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/store"
	"github.com/Sir-MmD/dns-ui/internal/webhook"
)

type lifecycleState struct {
	mu           sync.Mutex
	seeded       bool
	quotaWarned  map[int64]int64  // clientID -> periodStart
	quotaReached map[int64]int64  // clientID -> periodStart
	expiredSent  map[int64]string // clientID -> expires date string
	lastDropped  int64
}

func (p *Panel) emitWebhook(event string, data map[string]any) {
	if p.Webhooks != nil {
		p.Webhooks.Emit(event, data)
	}
}

func (p *Panel) onClientFirstSeen(id int64) {
	if _, _, err := p.activateOnHold(id, true); err == nil {
		return
	}
	// the database may have failed for a moment: re-arm the in-memory flag so a later query retries
	time.AfterFunc(5*time.Second, func() {
		if p.DNS == nil || p.ctx == nil || p.ctx.Err() != nil {
			return
		}
		if pol := p.DNS.Policy(); pol != nil {
			if cl, ok := pol.ClientByID(id); ok && cl != nil {
				cl.OnHold.Store(true)
			}
		}
	})
}

// activateOnHold atomically transitions an on_hold client to active on first DNS/portal activity.
func (p *Panel) activateOnHold(id int64, syncNow bool) (*store.Client, bool, error) {
	if p.DB == nil || id <= 0 {
		return nil, false, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, activated, err := p.DB.ActivateOnHoldClient(ctx, id, time.Now().UTC())
	if err != nil {
		p.Log.Warn("activate on_hold client failed", "comp", "clients", "id", id, "err", err)
		return nil, false, err
	}
	if !activated || c == nil {
		return nil, false, nil
	}
	if syncNow {
		p.syncClients(c.ID)
	}
	p.DB.Audit(store.AuditEntry{
		Kind:    "change",
		Event:   "Client activated from hold",
		Details: fmt.Sprintf("%s (expires: %s)", c.Name, c.Expires),
		Result:  "ok",
	})
	p.emitWebhook(webhook.EventActivatedFromHold, map[string]any{
		"client_id":     c.ID,
		"client_name":   c.Name,
		"owner_id":      c.OwnerID,
		"expires":       c.Expires,
		"first_seen_at": c.FirstSeenAt,
		"on_hold_days":  c.OnHoldDays,
	})
	return c, true, nil
}

func (p *Panel) pruneLifecycle(validIDs map[int64]bool) {
	p.lifecycle.mu.Lock()
	defer p.lifecycle.mu.Unlock()
	for id := range p.lifecycle.quotaWarned {
		if !validIDs[id] {
			delete(p.lifecycle.quotaWarned, id)
		}
	}
	for id := range p.lifecycle.quotaReached {
		if !validIDs[id] {
			delete(p.lifecycle.quotaReached, id)
		}
	}
	for id := range p.lifecycle.expiredSent {
		if !validIDs[id] {
			delete(p.lifecycle.expiredSent, id)
		}
	}
}

// processClientLifecycle handles next_plan auto-renewal and deduplicated quota/expiry webhook events.
// Called under p.buildMu inside syncUsage() right before applyClientChanges.
func (p *Panel) processClientLifecycle(rows []*store.Client) {
	if p.DB == nil || len(rows) == 0 {
		return
	}
	now := time.Now().UTC()

	p.lifecycle.mu.Lock()
	if p.lifecycle.quotaWarned == nil {
		p.lifecycle.quotaWarned = map[int64]int64{}
		p.lifecycle.quotaReached = map[int64]int64{}
		p.lifecycle.expiredSent = map[int64]string{}
	}
	firstRun := !p.lifecycle.seeded
	if firstRun {
		p.lifecycle.seeded = true
		for _, c := range rows {
			if !c.Enabled || c.Status == "disabled" || c.Status == "on_hold" {
				continue
			}
			if c.LimitGB > 0 && float64(c.UsedBytes) >= c.LimitGB*1e9 && c.NextPlan == nil {
				p.lifecycle.quotaReached[c.ID] = c.PeriodStart
			} else if c.LimitGB > 0 && float64(c.UsedBytes) >= 0.80*c.LimitGB*1e9 {
				p.lifecycle.quotaWarned[c.ID] = c.PeriodStart
			}
			if store.IsClientExpired(c.Expires, now) && c.NextPlan == nil {
				p.lifecycle.expiredSent[c.ID] = c.Expires
			}
		}
	}
	p.lifecycle.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	for i, c := range rows {
		if !c.Enabled || c.Status == "disabled" || c.Status == "on_hold" {
			continue
		}
		overQuota := c.LimitGB > 0 && float64(c.UsedBytes) >= c.LimitGB*1e9
		isExpired := store.IsClientExpired(c.Expires, now)

		if (overQuota || isExpired) && c.NextPlan != nil {
			reason := "quota_reached"
			if isExpired {
				reason = "expired"
			}
			renewed, ok, err := p.DB.ApplyNextPlan(ctx, c.ID, now)
			if err != nil {
				p.Log.Warn("apply next_plan failed", "comp", "clients", "id", c.ID, "err", err)
				continue
			}
			if ok && renewed != nil {
				rows[i] = renewed
				p.lifecycle.mu.Lock()
				delete(p.lifecycle.quotaWarned, c.ID)
				delete(p.lifecycle.quotaReached, c.ID)
				delete(p.lifecycle.expiredSent, c.ID)
				p.lifecycle.mu.Unlock()
				p.DB.Audit(store.AuditEntry{
					Kind:    "change",
					Event:   "Client plan auto-renewed",
					Details: fmt.Sprintf("%s (%s -> limit %.1f GB, expires %s)", renewed.Name, reason, renewed.LimitGB, renewed.Expires),
					Result:  "ok",
				})
				p.emitWebhook(webhook.EventPlanRenewed, map[string]any{
					"client_id":   renewed.ID,
					"client_name": renewed.Name,
					"owner_id":    renewed.OwnerID,
					"reason":      reason,
					"limit_gb":    renewed.LimitGB,
					"speed_mbps":  renewed.SpeedMbps,
					"expires":     renewed.Expires,
				})
			}
			continue
		}

		if overQuota {
			if c.Status == "active" {
				if err := p.DB.SetClientStatus(ctx, c.ID, "limited"); err != nil {
					p.Log.Warn("set client status", "comp", "clients", "id", c.ID, "err", err)
				} else {
					c.Status = "limited"
				}
			}
			p.lifecycle.mu.Lock()
			last, seen := p.lifecycle.quotaReached[c.ID]
			already := seen && last == c.PeriodStart
			if !already {
				p.lifecycle.quotaReached[c.ID] = c.PeriodStart
			}
			p.lifecycle.mu.Unlock()
			if !already {
				p.emitWebhook(webhook.EventQuotaReached, map[string]any{
					"client_id":   c.ID,
					"client_name": c.Name,
					"owner_id":    c.OwnerID,
					"used_bytes":  c.UsedBytes,
					"limit_gb":    c.LimitGB,
					"speed_mbps":  c.SpeedMbps,
				})
			}
		} else if c.LimitGB > 0 && float64(c.UsedBytes) >= 0.80*c.LimitGB*1e9 {
			p.lifecycle.mu.Lock()
			last, seen := p.lifecycle.quotaWarned[c.ID]
			already := seen && last == c.PeriodStart
			if !already {
				p.lifecycle.quotaWarned[c.ID] = c.PeriodStart
			}
			p.lifecycle.mu.Unlock()
			if !already {
				p.emitWebhook(webhook.EventQuotaWarning, map[string]any{
					"client_id":   c.ID,
					"client_name": c.Name,
					"owner_id":    c.OwnerID,
					"used_bytes":  c.UsedBytes,
					"limit_gb":    c.LimitGB,
					"percent":     100 * float64(c.UsedBytes) / (c.LimitGB * 1e9),
				})
			}
		}

		if isExpired {
			if c.Status == "active" || c.Status == "limited" {
				if err := p.DB.SetClientStatus(ctx, c.ID, "expired"); err != nil {
					p.Log.Warn("set client status", "comp", "clients", "id", c.ID, "err", err)
				} else {
					c.Status = "expired"
				}
			}
			p.lifecycle.mu.Lock()
			last, seen := p.lifecycle.expiredSent[c.ID]
			already := seen && last == c.Expires
			if !already {
				p.lifecycle.expiredSent[c.ID] = c.Expires
			}
			p.lifecycle.mu.Unlock()
			if !already {
				p.emitWebhook(webhook.EventExpired, map[string]any{
					"client_id":   c.ID,
					"client_name": c.Name,
					"owner_id":    c.OwnerID,
					"expires":     c.Expires,
				})
			}
		}
	}
}

// checkOperationalAlerts emits deduplicated Telegram alerts for low disk space and dropped logs.
func (p *Panel) checkOperationalAlerts(ctx context.Context) {
	if free, total := diskFree(p.Dir); total > 0 {
		freePct := 100 * float64(free) / float64(total)
		const twoGiB = 2 << 30
		if freePct < 10.0 || free < twoGiB {
			p.monitorAlert(ctx, "disk_low", fmt.Sprintf("Low disk space on panel (%s free / %s total, %.1f%% free)", humanBytes(int64(free)), humanBytes(int64(total)), freePct))
		}
	}
	if p.Logs != nil {
		dropped := p.Logs.Dropped()
		p.lifecycle.mu.Lock()
		prev := p.lifecycle.lastDropped
		if dropped > prev {
			p.lifecycle.lastDropped = dropped
		}
		p.lifecycle.mu.Unlock()
		if dropped > prev {
			p.monitorAlert(ctx, "logs_dropped", fmt.Sprintf("Log writer dropped %d entries (total dropped: %d); check PostgreSQL/TimescaleDB health", dropped-prev, dropped))
		}
	}
}
