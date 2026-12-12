package panel

import (
	"context"
	"net/netip"
	"sort"
	"sync"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/engine"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

// usageTracker adds up traffic per client (whitelist) or per IP (public mode) and decides who
// is slowed down after their limit.
type usageTracker struct {
	p       *Panel
	mu      sync.Mutex
	pending map[string]int64
}

func newUsageTracker(p *Panel) *usageTracker {
	return &usageTracker{p: p, pending: map[string]int64{}}
}

const maxPendingPublicIPs = 100_000

func (u *usageTracker) add(m map[string]int64) {
	if len(m) == 0 {
		return
	}
	u.mu.Lock()
	for ip, b := range m {
		if _, ok := u.pending[ip]; !ok && len(u.pending) >= maxPendingPublicIPs {
			continue
		}
		u.pending[ip] += b
	}
	u.mu.Unlock()
}

func period(t time.Time) string { return t.Format("2006-01") }

// flush writes pending usage and swaps client access when a quota or period changes.
func (u *usageTracker) flush() {
	u.mu.Lock()
	pending := u.pending
	u.pending = map[string]int64{}
	u.mu.Unlock()
	gen := config.LoadGeneral(u.p.DB)
	if len(pending) > 0 {
		if gen.Whitelist && u.p.DNS != nil {
			byClient := map[int64]int64{}
			for ip, b := range pending {
				a, err := netip.ParseAddr(ip)
				if err != nil {
					continue
				}
				if c, _ := u.p.DNS.ClientForIP(a); c != nil {
					byClient[c.ID] += b
				}
			}
			u.p.DB.AddClientUsage(byClient)
		} else if !gen.Whitelist {
			per := period(time.Now())
			flushCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			_ = u.p.DB.AddPublicUsage(flushCtx, per, pending)
			cancel()
		}
	}
	u.p.syncUsage()
}

// resets starts new usage periods for clients whose reset time passed.
func (u *usageTracker) resets(clients []*store.Client) {
	now := time.Now()
	for _, c := range clients {
		start := time.Unix(c.PeriodStart, 0)
		var next time.Time
		switch c.Reset {
		case "day":
			next = start.AddDate(0, 0, 1)
		case "week":
			next = start.AddDate(0, 0, 7)
		case "month":
			next = start.AddDate(0, 1, 0)
		default:
			continue
		}
		if now.After(next) {
			if err := u.p.DB.ResetClientUsage(c.ID); err != nil {
				u.p.Log.Warn("reset usage period", "comp", "clients", "client", c.Name, "err", err)
				continue
			}
			c.UsedBytes, c.PeriodStart = 0, now.Unix()
			if c.Status == "limited" && c.Enabled {
				c.Status = "active"
			}
			u.p.Log.Info("usage period reset", "comp", "clients", "client", c.Name)
		}
	}
	pruneCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	_ = u.p.DB.PrunePublicUsage(pruneCtx, period(now.AddDate(0, -2, 0)))
	cancel()
}

func clientThrottleRate(c *store.Client) int64 {
	if clientBlocked(c) || c.LimitGB <= 0 || c.SpeedMbps <= 0 || float64(c.UsedBytes) < c.LimitGB*1e9 {
		return 0
	}
	return int64(c.SpeedMbps * 125000)
}

// compute works the list out without remembering it.
func (u *usageTracker) compute(s *snapshot) []engine.Throttle {
	var out []engine.Throttle
	if s.gen.Whitelist {
		for _, c := range u.p.buildClientConfs(s.clients) {
			if c.ThrottleBps <= 0 {
				continue
			}
			for _, ip := range c.IPs {
				out = append(out, engine.Throttle{CIDR: ip, Bps: c.ThrottleBps})
			}
		}
	} else if s.gen.PublicLimitGB > 0 && s.gen.PublicSpeedMbps > 0 {
		qCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		ips, err := u.p.DB.PublicUsageOverLimit(qCtx, period(time.Now()), int64(s.gen.PublicLimitGB*1e9))
		cancel()
		if err == nil {
			for _, ip := range ips {
				out = append(out, engine.Throttle{CIDR: ip, Bps: int64(s.gen.PublicSpeedMbps * 125000)})
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CIDR < out[j].CIDR })
	return out
}
