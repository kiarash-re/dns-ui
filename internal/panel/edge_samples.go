package panel

import (
	"context"
	"strconv"
	"sync"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/node"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

// DNS answers normally point at the preferred edge only. Probe the enrolled
// links independently so an unused standby or recovering primary is visible.
// These observations never enter service routing or public path health.
func (p *Panel) edgeQualityObservations(ctx context.Context) []packetwayHealthObservation {
	revision := p.pathRevision()
	cfg, err := p.monitoring()
	if err != nil || !cfg.Enabled || revision <= 0 || p.nodes == nil {
		return nil
	}
	rows, err := p.DB.Nodes()
	if err != nil {
		return nil
	}
	byID := make(map[int64]*store.Node, len(rows))
	for _, n := range rows {
		byID[n.ID] = n
	}
	ctx, cancel := context.WithTimeout(ctx, 40*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	// Reserve capacity for other probes on each resolver (four slots per node).
	slots := make(chan struct{}, 8)
	perSource := map[int64]chan struct{}{}
	batches := make([][]packetwayHealthObservation, len(cfg.Paths))
	for i, path := range cfg.Paths {
		src, dst := byID[path.Source], byID[path.Target]
		if _, ok := p.validMonitorPath(src, dst); !ok || !src.DNS || !dst.L7 {
			continue
		}
		client, err := p.nodes.clientFor(src.ID)
		if err != nil {
			continue
		}
		if perSource[src.ID] == nil {
			perSource[src.ID] = make(chan struct{}, 2)
		}
		local := perSource[src.ID]
		wg.Go(func() {
			select {
			case local <- struct{}{}:
				defer func() { <-local }()
			case <-ctx.Done():
				return
			}
			select {
			case slots <- struct{}{}:
				defer func() { <-slots }()
			case <-ctx.Done():
				return
			}
			c, stop := context.WithTimeout(ctx, 8*time.Second)
			defer stop()
			result, err := client.EdgeProbe(c, dst.ID)
			if err == nil && c.Err() == nil {
				batches[i] = edgeLinkSamples(path, result, revision, time.Now().UTC())
			}
		})
	}
	wg.Wait()
	if ctx.Err() != nil || p.pathRevision() != revision {
		return nil
	}
	var out []packetwayHealthObservation
	for _, b := range batches {
		out = append(out, b...)
	}
	return out
}

func edgeLinkSamples(path monitorPath, result node.EdgeProbeResult, revision int64, now time.Time) []packetwayHealthObservation {
	if result.Unsupported || result.EnrollmentError != "" || result.Sent < 1 || result.Sent > 3 || len(result.SamplesMS) != result.Sent {
		return nil
	}
	out := make([]packetwayHealthObservation, 0, result.Sent)
	received := 0
	for i, ms := range result.SamplesMS {
		if ms < -1 || ms > 60000 {
			return nil
		}
		outcome := "pass"
		if ms == -1 {
			outcome = "fail"
			ms = 0
		} else {
			received++
		}
		// Order exchanges within the receipt timestamp so equal millisecond
		// timings survive the observation deduplicator.
		out = append(out, packetwayHealthObservation{
			SchemaVersion: 1, ObservedAt: now.Add(time.Duration(i+1-result.Sent) * time.Nanosecond), ExpiresAt: now.Add(2 * time.Minute),
			VantageID: strconv.FormatInt(path.Source, 10), ResolverID: path.Source, EdgeID: path.Target,
			Protocol: "tls", Stage: "application", Outcome: outcome, LatencyMS: float64(ms), Synthetic: true,
			PolicyRevision: strconv.FormatInt(revision, 10),
		})
	}
	if received != result.Received {
		return nil
	}
	return out
}
