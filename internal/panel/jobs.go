package panel

import (
	"context"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

// jobs runs the background work: usage, retention, geo files, updates, backups, certificates.
func (p *Panel) jobs(ctx context.Context) {
	usage := time.NewTicker(30 * time.Second)
	minute := time.NewTicker(time.Minute)
	defer usage.Stop()
	defer minute.Stop()
	// the first certificate check runs soon after start, so a new install gets its certificate
	// at once (the Layer 7 listener has port 80 by then and answers the challenge)
	lastPrune, lastRenew := time.Time{}, time.Now()
	go func() {
		select {
		case <-ctx.Done():
		case <-time.After(10 * time.Second):
			p.acme.renew(ctx)
		}
	}()
	for {
		select {
		case <-ctx.Done():
			p.usage.flush()
			return
		case <-usage.C:
			p.usage.flush()
		case <-minute.C:
			p.sampleAnalyticsSystems(ctx)
			p.checkOperationalAlerts(ctx)
			now := time.Now()
			if now.Sub(lastPrune) > time.Hour {
				lastPrune = now
				if _, err := p.DB.PurgeExpiredPacketwayReports(ctx, now); err != nil {
					p.Log.Warn("report retention failed", "comp", "packetway", "err", err)
				}
				if _, err := p.DB.BatchedDeleteBefore(ctx, "client_status_stats", "ts", now.AddDate(0, 0, -30), 10000, 50); err != nil {
					p.Log.Warn("client status retention failed", "comp", "analytics", "err", err)
				}
				if !p.DB.HasTimescaleDB() {
					if _, err := p.DB.BatchedDeleteBefore(ctx, "node_sys_stats", "ts", now.AddDate(0, 0, -30), 10000, 50); err != nil {
						p.Log.Warn("system history retention failed", "comp", "analytics", "err", err)
					}
				}
				if gen, err := config.ReadGeneral(p.DB); err != nil {
					p.Log.Warn("skip log retention", "comp", "logs", "err", err)
				} else if gen.Retention {
					if n, err := p.Logs.Prune(p.DB.Config.RetentionDays); err != nil {
						p.Log.Warn("log retention failed", "comp", "logs", "err", err)
					} else if n > 0 {
						p.Log.Info("old logs deleted", "comp", "logs", "days", n)
					}
				}
			}
			p.geoJob(ctx)
			p.updateJob(ctx)
			p.backupJob(ctx)
			p.digestJob(ctx)
			p.xraySubJob(ctx)
			p.discoveryJob(ctx)
			if now.Sub(lastRenew) >= time.Hour { // short-lived IP certificates last about 6 days
				lastRenew = now
				go p.acme.renew(ctx)
			}
		}
	}
}

func (p *Panel) geoJob(ctx context.Context) {
	g := config.LoadGeo(p.DB)
	if g.IntervalH <= 0 || time.Since(time.Unix(g.LastCheck, 0)) < time.Duration(g.IntervalH)*time.Hour {
		return
	}
	g.LastCheck = time.Now().Unix()
	p.DB.PutJSON(config.KeyGeo, g)
	go p.updateGeo(ctx, false)
}

// updateGeo downloads new geo files when there are any. The callback in Run reloads the rules.
func (p *Panel) updateGeo(ctx context.Context, force bool) (string, bool, error) {
	ver, changed, err := p.Geo.Update(ctx, force)
	if err != nil {
		p.Log.Warn("geo update failed", "comp", "geo", "err", err)
		return ver, false, err
	}
	if changed {
		p.DB.Audit(store.AuditEntry{Kind: "system", Event: "Geo files updated", Details: "geosite.dat " + ver + ", geoip.dat " + ver})
	}
	return ver, changed, nil
}

func (p *Panel) updateJob(ctx context.Context) {
	u := config.LoadUpdate(p.DB)
	if !u.CheckDaily || time.Since(time.Unix(u.LastCheck, 0)) < 24*time.Hour {
		return
	}
	go p.checkUpdate(ctx)
}

func (p *Panel) backupJob(ctx context.Context) {
	t := config.LoadTelegram(p.DB)
	if !t.Enabled || !t.Backup || t.BackupIntervalH <= 0 || time.Since(time.Unix(t.LastBackup, 0)) < time.Duration(t.BackupIntervalH)*time.Hour {
		return
	}
	t.LastBackup = time.Now().Unix()
	p.DB.PutJSON(config.KeyTelegram, t)
	go func() {
		if err := p.sendBackup(ctx, "scheduled"); err != nil {
			p.Log.Warn("scheduled backup failed", "comp", "telegram", "err", err)
		}
	}()
}

func (p *Panel) xraySubJob(ctx context.Context) {
	cfg, err := config.ReadXray(p.DB)
	if err != nil {
		p.Log.Warn("skip scheduled xray subscription sync", "comp", "xray", "err", err)
		return
	}
	for _, s := range cfg.Subscriptions {
		if !s.Enabled || s.IntervalH <= 0 {
			continue
		}
		if time.Since(time.Unix(s.LastSync, 0)) < time.Duration(s.IntervalH)*time.Hour {
			continue
		}
		id := s.ID
		go func() {
			if _, err := p.syncXraySub(ctx, id); err != nil {
				p.Log.Warn("scheduled xray subscription sync failed", "comp", "xray", "sub", id, "err", err)
			}
		}()
	}
}

// A failed sweep should neither look successful nor be retried on every
// scheduler tick. Manual requests bypass this in-memory reservation.
func (rt *discoveryRuntime) reserveScheduledAttempt(now time.Time) bool {
	next := rt.nextScheduledAttempt.Load()
	return !rt.running.Load() && next <= now.Unix() &&
		rt.nextScheduledAttempt.CompareAndSwap(next, now.Add(5*time.Minute).Unix())
}

func (p *Panel) discoveryJob(ctx context.Context) {
	if ctx.Err() != nil {
		return
	}
	s := p.loadDiscoverySettings()
	if !s.Enabled || s.IntervalHours <= 0 {
		return
	}
	if s.LastRun > 0 && time.Since(time.Unix(s.LastRun, 0)) < time.Duration(s.IntervalHours)*time.Hour {
		return
	}
	if !discoveryStateFor(p).reserveScheduledAttempt(time.Now()) {
		return
	}
	go func() {
		if _, _, err := p.RunDiscoverySweep(ctx, false); err != nil {
			p.Log.Warn("scheduled domain discovery failed", "comp", "discovery", "err", err)
		}
	}()
}

func (p *Panel) digestJob(ctx context.Context) {
	t := config.LoadTelegram(p.DB)
	if !t.Enabled || (t.DigestMode != "daily" && t.DigestMode != "weekly") {
		return
	}
	interval := 24 * time.Hour
	if t.DigestMode == "weekly" {
		interval = 168 * time.Hour
	}
	if time.Since(time.Unix(t.LastDigest, 0)) < interval {
		return
	}
	t.LastDigest = time.Now().Unix()
	if err := p.DB.PutJSON(config.KeyTelegram, t); err != nil {
		p.Log.Warn("save digest schedule failed", "comp", "telegram", "err", err)
		return
	}
	go func() {
		if err := p.sendAnalyticsDigest(ctx, t.DigestMode); err != nil {
			p.Log.Warn("scheduled analytics digest failed", "comp", "telegram", "err", err)
		}
	}()
}
