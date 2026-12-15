package panel

import (
	"context"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/store"
)

type availabilitySnapshot struct {
	at    time.Time
	nodes map[int64]store.NodeAvailability
}

// Management availability is independent of routing, drain and config sync.
// A newly connected client still waiting for its first check is unobserved.
func (p *Panel) availabilitySamples(nodes []*store.Node) map[int64]bool {
	samples := make(map[int64]bool, len(nodes))
	for _, n := range nodes {
		if !n.Enabled {
			continue
		}
		if n.Local {
			samples[n.ID] = true
		} else if n.Joined {
			live := p.nodes.live(n)
			if live.HealthState != "connecting" {
				samples[n.ID] = live.Reachable && live.APIResponsive && live.AuthOK
			}
		}
	}
	return samples
}

// Read history on startup, then let health checks settle before sampling.
// A single immutable snapshot serves all node list and detail requests.
func (p *Panel) runAvailability(ctx context.Context) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for sample := false; ; sample = true {
		if err := p.refreshAvailability(ctx, sample); err != nil && ctx.Err() == nil {
			p.Log.Warn("node availability", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (p *Panel) refreshAvailability(ctx context.Context, sample bool) error {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if sample {
		nodes, err := p.DB.Nodes()
		if err != nil {
			return err
		}
		if err := p.DB.RecordAvailability(ctx, time.Now(), p.availabilitySamples(nodes)); err != nil {
			return err
		}
	}
	at := time.Now()
	history, err := p.DB.NodeAvailability(ctx, at)
	if err != nil {
		return err
	}
	p.availability.Store(&availabilitySnapshot{at: at, nodes: history})
	return nil
}
