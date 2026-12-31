package panel

import (
	"context"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/dnssrv"
	"github.com/Sir-MmD/dns-ui/internal/engine"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

func dnsClient(c *store.Client) dnssrv.ClientUpdate {
	rule := &dnssrv.ClientRule{ID: c.ID, Name: c.Name, AuthKey: c.AuthKey, MaxDevices: c.EffectiveMaxDevices(),
		All: c.AllGroups, Blocked: clientBlocked(c), Groups: make(map[int64]bool, len(c.Groups))}
	rule.OnHold.Store(c.Enabled && c.Status == "on_hold")
	for _, gid := range c.Groups {
		rule.Groups[gid] = true
	}
	return dnssrv.ClientUpdate{Rule: rule, IPs: c.IPs}
}

func (p *Panel) syncClients(ids ...int64) {
	if len(ids) == 0 {
		return
	}
	if p.Engine == nil {
		// Still keep the in-memory /connect IP index fresh when Engine is nil (e.g. unit tests).
		if p.DB != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			rows, err := p.DB.ClientsByID(ctx, ids)
			cancel()
			if err == nil {
				if p.usage != nil {
					p.usage.observeClientResets(rows)
				}
				p.syncClientIPIndex(rows, ids)
			}
		}
		return
	}
	p.buildMu.Lock()
	defer p.buildMu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	rows, err := p.DB.ClientsByID(ctx, ids)
	if err != nil {
		p.Log.Warn("read changed client access", "err", err)
		return
	}
	if p.usage != nil {
		p.usage.observeClientResets(rows)
	}
	p.syncClientIPIndex(rows, ids)
	p.applyClientChanges(rows, ids, false)
}

func (p *Panel) syncClientIPIndex(rows []*store.Client, requestedIDs []int64) {
	found := make(map[int64]bool, len(rows))
	for _, c := range rows {
		found[c.ID] = true
	}
	var deleted []int64
	for _, id := range requestedIDs {
		if !found[id] {
			deleted = append(deleted, id)
		}
	}
	if len(deleted) > 0 {
		p.clientIPIdx.Delete(deleted...)
	}
	if len(rows) > 0 {
		p.clientIPIdx.Upsert(rows...)
	}
}

const portalSyncCoalesce = 50 * time.Millisecond

// queuePortalClientSync coalesces /connect client IP syncs within a 50ms window so bursts
// of concurrent portal registrations batch into a single delta sync across DNS and Edge nodes.
func (p *Panel) queuePortalClientSync(ids ...int64) {
	if len(ids) == 0 {
		return
	}
	p.portalSyncMu.Lock()
	defer p.portalSyncMu.Unlock()
	if p.portalSyncClosed || (p.ctx != nil && p.ctx.Err() != nil) {
		return
	}
	if p.portalSyncIDs == nil {
		p.portalSyncIDs = make(map[int64]bool, len(ids))
	}
	for _, id := range ids {
		if id > 0 {
			p.portalSyncIDs[id] = true
		}
	}
	if p.portalSyncTimer != nil {
		return
	}
	p.portalSyncTimer = time.AfterFunc(portalSyncCoalesce, p.flushPortalClientSync)
}

func (p *Panel) flushPortalClientSync() {
	p.portalSyncMu.Lock()
	if p.portalSyncClosed || len(p.portalSyncIDs) == 0 {
		p.portalSyncIDs = nil
		p.portalSyncTimer = nil
		p.portalSyncMu.Unlock()
		return
	}
	ids := make([]int64, 0, len(p.portalSyncIDs))
	for id := range p.portalSyncIDs {
		ids = append(ids, id)
	}
	p.portalSyncIDs = nil
	// Keep the timer registered while syncClients waits for buildMu. New
	// registrations then share one pending batch instead of queuing callbacks.
	p.portalSyncMu.Unlock()
	if p.ctx == nil || p.ctx.Err() == nil {
		p.syncClients(ids...)
	}

	p.portalSyncMu.Lock()
	defer p.portalSyncMu.Unlock()
	if !p.portalSyncClosed && len(p.portalSyncIDs) > 0 && (p.ctx == nil || p.ctx.Err() == nil) {
		p.portalSyncTimer.Reset(portalSyncCoalesce)
		return
	}
	p.portalSyncTimer = nil
	p.portalSyncIDs = nil
}

func (p *Panel) stopPortalClientSync() {
	p.portalSyncMu.Lock()
	p.portalSyncClosed = true
	if p.portalSyncTimer != nil {
		p.portalSyncTimer.Stop()
		p.portalSyncTimer = nil
	}
	p.portalSyncIDs = nil
	p.portalSyncMu.Unlock()
}

func (p *Panel) syncUsage() {
	if p.Engine == nil {
		return
	}
	p.buildMu.Lock()
	defer p.buildMu.Unlock()
	rows, err := p.DB.Clients()
	if err != nil {
		p.Log.Warn("read client usage", "err", err)
		return
	}
	p.usage.resets(rows)
	p.processClientLifecycle(rows)
	validIDs := make(map[int64]bool, len(rows))
	for _, c := range rows {
		validIDs[c.ID] = true
	}
	if p.DNS != nil {
		p.DNS.PruneLearned(validIDs)
	}
	p.pruneLifecycle(validIDs)
	p.applyClientChanges(rows, nil, true)
}

// applyClientChanges is serialized with the full config builder by buildMu.
func (p *Panel) applyClientChanges(rows []*store.Client, ids []int64, full bool) {
	current := p.Engine.Config()
	if current.Version == 0 {
		return
	}
	delta := engine.ClientDelta{
		Version: current.Version, BaseRevision: current.ClientRevision, Revision: current.ClientRevision + 1,
		Upsert: map[int64]engine.ClientConf{}, Remove: map[int64]bool{}, Throttle: map[string]int64{},
	}
	previous := make(map[int64]engine.ClientConf, len(current.Clients))
	for _, c := range current.Clients {
		previous[c.ID] = c
	}
	for _, id := range ids {
		delta.Remove[id] = true
	}
	if full {
		for id := range previous {
			delta.Remove[id] = true
		}
	}
	var dnsUpdates []dnssrv.ClientUpdate
	for i, entry := range p.buildClientConfs(rows) {
		delete(delta.Remove, entry.ID)
		if !entry.Equal(previous[entry.ID]) {
			delta.Upsert[entry.ID] = entry
			dnsUpdates = append(dnsUpdates, dnsClient(rows[i]))
		}
	}
	var removed []int64
	for id := range delta.Remove {
		if _, ok := previous[id]; !ok {
			delete(delta.Remove, id)
			continue
		}
		removed = append(removed, id)
		delete(previous, id)
	}
	for id, entry := range delta.Upsert {
		previous[id] = entry
	}
	var nextRates map[string]int64
	if current.Whitelist {
		nextRates = map[string]int64{}
		for _, c := range previous {
			if c.ThrottleBps > 0 {
				for _, ip := range c.IPs {
					nextRates[ip] = max(nextRates[ip], c.ThrottleBps)
				}
			}
		}
	} else if full && p.usage != nil {
		gen, err := config.ReadGeneral(p.DB)
		if err != nil {
			if p.Log != nil {
				p.Log.Warn("read general settings for usage rates", "comp", "clients", "err", err)
			}
		} else if !gen.Whitelist {
			throttles, err := p.usage.compute(&snapshot{gen: gen})
			if err != nil {
				if p.Log != nil {
					p.Log.Warn("compute usage rates", "comp", "clients", "err", err)
				}
			} else {
				nextRates = map[string]int64{}
				for _, t := range throttles {
					nextRates[t.CIDR] = t.Bps
				}
			}
		}
	}
	if nextRates != nil {
		for _, throttle := range current.Throttle {
			if value := nextRates[throttle.CIDR]; value != throttle.Bps {
				delta.Throttle[throttle.CIDR] = value
			}
			delete(nextRates, throttle.CIDR)
		}
		for ip, value := range nextRates {
			delta.Throttle[ip] = value
		}
	}
	if len(delta.Upsert)+len(delta.Remove)+len(delta.Throttle) == 0 {
		return
	}
	if _, err := p.Engine.ApplyClientDelta(delta); err != nil {
		p.Log.Warn("apply client changes", "err", err)
		return
	}
	if p.DNS != nil {
		p.DNS.UpdateClients(dnsUpdates, removed)
	}
	if p.nodes != nil {
		p.nodes.queueClientDelta(delta)
	}
}
