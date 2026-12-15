package panel

import (
	"context"
	"errors"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/dnssrv"
	"github.com/Sir-MmD/dns-ui/internal/node"
	"github.com/Sir-MmD/dns-ui/internal/probe"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

const maxPathCycleTimeout = 2 * time.Minute

// PathSchedulerOptions configures a bounded, jittered PacketWay A3 path verification scheduler.
type PathSchedulerOptions struct {
	AllowLoopback     bool
	LoadConfig        func(ctx context.Context) (probe.PathConfig, error)
	LoadSnapshot      func(ctx context.Context, cfg probe.PathConfig) (PathPolicySnapshot, error)
	RunProbe          func(ctx context.Context, vantage probe.PathVantage, req probe.PathProbeRequest) (probe.PathProbeResult, error)
	FetchObservations func(ctx context.Context, resolver probe.PathResolver, since time.Time) (node.PathObservationsResponse, error)
	SyntheticSecret   func() string
	Now               func() time.Time
	RandFloat         func() float64
	NewTestID         func() string
	OnReport          func(report PathHealthReport)
}

// PathScheduler schedules bounded, jittered path verification cycles across independent
// Iranian networks, advertised resolvers (UDP and TCP), and operator-approved targets.
type PathScheduler struct {
	opts    PathSchedulerOptions
	running atomic.Bool
	mu      sync.RWMutex
	last    PathHealthReport
	hasLast bool
}

// NewPathScheduler creates a PathScheduler with safe defaults for clock, RNG, and ID generation.
func NewPathScheduler(opts PathSchedulerOptions) *PathScheduler {
	if opts.Now == nil {
		opts.Now = func() time.Time { return time.Now().UTC() }
	}
	if opts.RandFloat == nil {
		opts.RandFloat = rand.Float64
	}
	if opts.NewTestID == nil {
		opts.NewTestID = probe.NewPathTestID
	}
	return &PathScheduler{opts: opts}
}

// NextDelay computes the next bounded, jittered interval for cfg.
func (s *PathScheduler) NextDelay(cfg probe.PathConfig) time.Duration {
	cfg.Normalize()
	base := time.Duration(cfg.IntervalSeconds) * time.Second
	if base <= 0 {
		base = 5 * time.Minute
	}
	jitterPct := cfg.JitterPercent
	if jitterPct < 0 {
		jitterPct = 0
	}
	if jitterPct > 50 {
		jitterPct = 50
	}
	if jitterPct == 0 {
		return base
	}
	r := s.opts.RandFloat()
	if r < 0 {
		r = 0
	}
	if r > 1 {
		r = 1
	}
	// Symmetric jitter in [-jitterPct%, +jitterPct%].
	factor := 1.0 + (2.0*r-1.0)*(float64(jitterPct)/100.0)
	d := time.Duration(float64(base) * factor)
	if d < time.Second {
		d = time.Second
	}
	return d
}

// LastReport returns the last computed report, if any.
func (s *PathScheduler) LastReport() (PathHealthReport, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.last, s.hasLast
}

type pathProbeJob struct {
	vantage  probe.PathVantage
	resolver probe.PathResolver
	protocol string
	target   probe.PathTarget
	req      probe.PathProbeRequest
}

// RunCycle executes one bounded verification cycle across all enabled vantages, resolvers
// (over UDP and TCP), and operator-approved targets, correlating results against resolver
// observations and updating the report.
func (s *PathScheduler) RunCycle(ctx context.Context) (PathHealthReport, error) {
	if s == nil || s.opts.LoadConfig == nil {
		return PathHealthReport{}, errors.New("path scheduler is not configured")
	}
	if !s.running.CompareAndSwap(false, true) {
		if rep, ok := s.LastReport(); ok {
			return rep, nil
		}
		return PathHealthReport{}, errors.New("path verification cycle already running")
	}
	defer s.running.Store(false)

	now := s.opts.Now().UTC()
	cfg, err := s.opts.LoadConfig(ctx)
	if err != nil {
		return PathHealthReport{}, err
	}
	cfg.Normalize()
	if !cfg.Enabled {
		rep := BuildPathHealthReport(cfg, PathPolicySnapshot{}, nil, now)
		s.publish(rep)
		return rep, nil
	}
	if err := cfg.ValidateWithOptions(probe.PathValidationOptions{AllowLoopback: s.opts.AllowLoopback}); err != nil {
		return PathHealthReport{}, err
	}

	var snap PathPolicySnapshot
	if s.opts.LoadSnapshot != nil {
		snap, err = s.opts.LoadSnapshot(ctx, cfg)
		if err != nil {
			return PathHealthReport{}, err
		}
	}

	secret := ""
	if s.opts.SyntheticSecret != nil {
		secret = s.opts.SyntheticSecret()
	}

	// Build bounded job list from operator-approved config only.
	var jobs []pathProbeJob
	queriedResolvers := make(map[int64]probe.PathResolver)
	for _, v := range cfg.Vantages {
		if !v.Enabled {
			continue
		}
		for _, r := range cfg.Resolvers {
			if !r.Enabled {
				continue
			}
			if v.ResolverID > 0 && v.ResolverID != r.ID {
				continue
			}
			queriedResolvers[r.ID] = r
			protos := r.Protocols
			if len(protos) == 0 {
				protos = []string{"udp", "tcp"}
			}
			protos = slices.Clone(protos)
			for _, method := range []string{"doh_get", "doh_post", "dot"} {
				if _, ok := r.Encrypted[method]; ok {
					protos = append(protos, method)
				}
			}
			for _, proto := range protos {
				proto = strings.ToLower(strings.TrimSpace(proto))
				if _, ok := r.Encrypted[proto]; !ok && proto != "udp" && proto != "tcp" {
					continue
				}
				for _, t := range cfg.Targets {
					if !t.Enabled || (t.Kind == probe.PathTargetKindL4 && proto != "tcp") {
						continue
					}
					req := probe.PathProbeRequest{
						TestID:       s.opts.NewTestID(),
						VantageID:    v.ID,
						ResolverID:   r.ID,
						ResolverAddr: r.Address,
						Protocol:     proto, Endpoint: r.Encrypted[proto],
						Target:          t,
						SyntheticSecret: secret,
						TimeoutMS:       cfg.TimeoutMS,
						MaxRetries:      cfg.MaxRetries,
					}
					jobs = append(jobs, pathProbeJob{
						vantage:  v,
						resolver: r,
						protocol: proto,
						target:   t,
						req:      req,
					})
				}
			}
		}
	}

	concurrency := cfg.MaxConcurrency
	if concurrency <= 0 {
		concurrency = 4
	}
	if concurrency > 16 {
		concurrency = 16
	}

	cycleStart := s.opts.Now().UTC()
	cycleTimeout := time.Duration(len(jobs)+1) * time.Duration(cfg.TimeoutMS) * time.Millisecond
	if cycleTimeout < 10*time.Second {
		cycleTimeout = 10 * time.Second
	}
	if cycleTimeout > maxPathCycleTimeout {
		cycleTimeout = maxPathCycleTimeout
	}
	cycleCtx, cancel := context.WithTimeout(ctx, cycleTimeout)
	defer cancel()

	type rawOutcome struct {
		res probe.PathProbeResult
		err error
	}
	rawResults := make([]rawOutcome, len(jobs))
	sem := make(chan struct{}, concurrency)
	var wg sync.WaitGroup

	for i, job := range jobs {
		select {
		case <-cycleCtx.Done():
			rawResults[i] = rawOutcome{err: cycleCtx.Err()}
			continue
		case sem <- struct{}{}:
		}
		wg.Add(1)
		go func(idx int, j pathProbeJob) {
			defer wg.Done()
			defer func() { <-sem }()
			if s.opts.RunProbe == nil {
				rawResults[idx] = rawOutcome{err: errors.New("no path probe runner configured")}
				return
			}
			probeTimeout := time.Duration(cfg.TimeoutMS+1000) * time.Millisecond
			pctx, pcancel := context.WithTimeout(cycleCtx, probeTimeout)
			defer pcancel()
			res, err := s.opts.RunProbe(pctx, j.vantage, j.req)
			rawResults[idx] = rawOutcome{res: res, err: err}
		}(i, job)
	}
	wg.Wait()

	// Fetch synthetic observations once per queried resolver after probes finish.
	type resolverObs struct {
		resp node.PathObservationsResponse
		err  error
	}
	obsByResolver := make(map[int64]resolverObs, len(queriedResolvers))
	corrWindow := time.Duration(cfg.CorrelationWindowSec) * time.Second
	if corrWindow <= 0 {
		corrWindow = 15 * time.Second
	}
	since := cycleStart.Add(-corrWindow)

	var obsMu sync.Mutex
	var obsWG sync.WaitGroup
	for id, r := range queriedResolvers {
		obsWG.Add(1)
		go func(rid int64, resCfg probe.PathResolver) {
			defer obsWG.Done()
			if s.opts.FetchObservations == nil {
				obsMu.Lock()
				obsByResolver[rid] = resolverObs{err: errors.New("resolver observation fetcher unavailable")}
				obsMu.Unlock()
				return
			}
			fctx, fcancel := context.WithTimeout(cycleCtx, 5*time.Second)
			defer fcancel()
			resp, err := s.opts.FetchObservations(fctx, resCfg, since)
			obsMu.Lock()
			obsByResolver[rid] = resolverObs{resp: resp, err: err}
			obsMu.Unlock()
		}(id, r)
	}
	obsWG.Wait()

	evalNow := s.opts.Now().UTC()
	ttl := time.Duration(cfg.ObservationTTLSeconds) * time.Second
	if ttl <= 0 {
		ttl = 15 * time.Minute
	}

	records := make([]PathProbeRecord, 0, len(jobs))
	for i, job := range jobs {
		raw := rawResults[i]
		if raw.err != nil {
			rec := PathProbeRecord{
				TestID:            job.req.TestID,
				VantageID:         job.vantage.ID,
				VantageNetwork:    job.vantage.Network,
				ResolverID:        job.resolver.ID,
				ResolverAddr:      job.resolver.Address,
				Protocol:          job.protocol,
				TargetID:          job.target.ID,
				TargetKind:        job.target.Kind,
				GroupID:           job.target.GroupID,
				Hostname:          job.target.Hostname,
				ObservedAt:        evalNow.Format(time.RFC3339),
				ExpiresAt:         evalNow.Add(ttl).Format(time.RFC3339),
				PolicyRevision:    snap.PolicyRevision,
				ManagementHealthy: false,
				CorrelationState:  "unavailable",
				Outcome:           probe.HealthOutcomeUnknown,
				FailingStage:      probe.PathStageCoverage,
				Reason:            "vantage_unreachable: " + raw.err.Error(),
			}
			rec.Observations = []probe.HealthObservation{
				probe.NewHealthObservation(evalNow, evalNow.Add(ttl), probe.HealthObservation{
					VantageID:      job.vantage.ID,
					ResolverID:     job.resolver.ID,
					GroupID:        job.target.GroupID,
					EdgeID:         0,
					Hostname:       job.target.Hostname,
					Protocol:       job.protocol,
					Stage:          probe.PathStageCoverage,
					Outcome:        probe.HealthOutcomeUnknown,
					LatencyMS:      0,
					Synthetic:      true,
					PolicyRevision: snap.PolicyRevision,
				}),
			}
			records = append(records, rec)
			continue
		}
		obs := obsByResolver[job.resolver.ID]
		rec := EvaluatePathProbeRecord(cfg, job.vantage, raw.res, obs.resp, obs.err, snap, evalNow)
		if job.target.Kind == probe.PathTargetKindL4 {
			appendStandbyObservation(&rec, raw.res, job, snap, evalNow, ttl)
		}
		if job.req.Endpoint.Host != "" {
			outcome := probe.HealthOutcomeUnknown
			if rec.Correlated && rec.AnswerValid && rec.ObservedPolicyRevision == snap.PolicyRevision && raw.res.Protocol == job.protocol && raw.res.TestID == job.req.TestID && raw.res.ResolverID == job.resolver.ID && raw.res.Hostname == job.target.Hostname && raw.res.VantageID == job.vantage.ID {
				outcome = probe.HealthOutcomePass
			}
			rec.Observations = append(rec.Observations, probe.NewHealthObservation(evalNow, evalNow.Add(ttl), probe.HealthObservation{VantageID: strings.ToLower(strings.TrimSpace(job.vantage.Network)), ResolverID: job.resolver.ID, Hostname: job.req.Endpoint.Host, Protocol: job.protocol, Stage: "tls_answer", Outcome: outcome, Synthetic: true, PolicyRevision: snap.PolicyRevision}))
		}
		records = append(records, rec)
	}

	if len(records) > maxStoredPathRecords {
		records = records[len(records)-maxStoredPathRecords:]
	}
	report := BuildPathHealthReport(cfg, snap, records, evalNow)
	s.publish(report)
	return report, nil
}

func (s *PathScheduler) publish(rep PathHealthReport) {
	s.mu.Lock()
	s.last = rep
	s.hasLast = true
	s.mu.Unlock()
	if s.opts.OnReport != nil {
		s.opts.OnReport(rep)
	}
}

// Run runs the bounded, jittered path verification loop until ctx is canceled.
func (s *PathScheduler) Run(ctx context.Context) {
	if s == nil {
		return
	}
	for {
		cfg := probe.DefaultPathConfig()
		if s.opts.LoadConfig != nil {
			if loaded, err := s.opts.LoadConfig(ctx); err == nil {
				loaded.Normalize()
				cfg = loaded
			}
		}
		if cfg.Enabled {
			_, _ = s.RunCycle(ctx)
		}
		delay := s.NextDelay(cfg)
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

// ensurePathScheduler creates the default Panel-backed PathScheduler wired to node RPCs and local DNS.
func (p *Panel) ensurePathScheduler() *PathScheduler {
	st := p.pathState()
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.scheduler != nil {
		return st.scheduler
	}
	st.scheduler = NewPathScheduler(PathSchedulerOptions{
		LoadConfig: func(_ context.Context) (probe.PathConfig, error) {
			return p.PathConfig()
		},
		LoadSnapshot: func(_ context.Context, cfg probe.PathConfig) (PathPolicySnapshot, error) {
			return p.buildPathPolicySnapshot(cfg)
		},
		RunProbe: func(ctx context.Context, vantage probe.PathVantage, req probe.PathProbeRequest) (probe.PathProbeResult, error) {
			if p.nodes == nil || vantage.NodeID <= 0 {
				return probe.PathProbeResult{}, errors.New("vantage node client unavailable")
			}
			c, err := p.nodes.clientFor(vantage.NodeID)
			if err != nil {
				return probe.PathProbeResult{}, err
			}
			if req.Target.Kind == probe.PathTargetKindL4 {
				if err := p.mapCanary(ctx, vantage, req.Target); err != nil {
					return probe.PathProbeResult{}, err
				}
			}
			return c.PathProbe(ctx, req)
		},
		FetchObservations: func(ctx context.Context, resolver probe.PathResolver, since time.Time) (node.PathObservationsResponse, error) {
			if p.localNodeID.Load() == resolver.ID && p.DNS != nil {
				running, _, _ := p.DNS.Running()
				st := p.DNS.SyntheticStatus()
				return node.PathObservationsResponse{
					NodeID:         resolver.ID,
					DNSRunning:     running,
					PolicyRevision: st.PolicyRevision,
					ServerTimeMS:   st.ServerTimeMS,
					LastUpdatedMS:  st.LastUpdatedMS,
					Observations:   p.DNS.SyntheticObservations(since, ""),
				}, nil
			}
			if p.nodes == nil {
				return node.PathObservationsResponse{}, errors.New("resolver node client unavailable")
			}
			c, err := p.nodes.clientFor(resolver.ID)
			if err != nil {
				return node.PathObservationsResponse{}, err
			}
			return c.PathObservations(ctx, since.UTC().UnixMilli(), "")
		},
		SyntheticSecret: p.SyntheticProbeSecret,
		OnReport: func(report PathHealthReport) {
			p.recordPathReport(report)
		},
	})
	return st.scheduler
}

func (p *Panel) recordPathReport(report PathHealthReport) {
	st := p.pathState()
	st.mu.Lock()
	// Routing uses three complete minute windows. Keep only bounded, fresh
	// application data for this exact revision, separate from the public snapshot.
	history := st.routingHistory[:0]
	if report.Enabled {
		for _, o := range st.routingHistory {
			if o.PolicyRevision == report.PolicyRevision && !o.IsExpired(time.Now()) {
				history = append(history, o)
			}
		}
		for _, o := range report.Observations {
			if o.Stage == probe.PathStageApp && o.PolicyRevision == report.PolicyRevision {
				history = append(history, o)
			}
		}
	}
	if len(history) > 4096 {
		history = slices.Clone(history[len(history)-4096:])
	}
	st.routingHistory = history
	st.report = report
	st.records = append([]PathProbeRecord(nil), report.Results...)
	st.hasReport = true
	st.mu.Unlock()
	for _, o := range report.Observations {
		if o.Stage == "l4" {
			p.NotifyStandbyHealth()
			break
		}
	}
}

func (p *Panel) buildPathPolicySnapshot(cfg probe.PathConfig) (PathPolicySnapshot, error) {
	snap := PathPolicySnapshot{
		EligibleEdgesByGroup: make(map[int64]map[netip.Addr]int64),
		AllEdgeIPs:           make(map[netip.Addr]int64),
		VantageNodes:         make(map[int64]*store.Node),
	}
	if ver := p.pathRevision(); ver > 0 {
		snap.PolicyRevision = strconv.FormatInt(ver, 10)
	}
	if p.Logs != nil {
		cov := p.collectLogCoverage(time.Now().UTC())
		snap.LogCoverage = &cov
	}
	if p.DB == nil {
		return snap, nil
	}
	nodes, err := p.DB.Nodes()
	if err != nil {
		return snap, err
	}
	groups, err := p.DB.Groups()
	if err != nil {
		return snap, err
	}
	p.cachePathConfig(cfg)

	nodeByID := make(map[int64]*store.Node, len(nodes))
	var allL7 []int64
	for _, n := range nodes {
		if n == nil {
			continue
		}
		nodeByID[n.ID] = n
		if n.Enabled && n.L7 {
			allL7 = append(allL7, n.ID)
		}
		for _, raw := range []string{n.Addr, n.Addr6} {
			if ip, err := netip.ParseAddr(strings.TrimSpace(raw)); err == nil {
				snap.AllEdgeIPs[ip.Unmap()] = n.ID
			}
		}
	}
	for _, v := range cfg.Vantages {
		if n := nodeByID[v.NodeID]; n != nil {
			snap.VantageNodes[v.NodeID] = n
		}
	}

	snap.StandbyGroups = map[int64]*store.Group{}
	intendedSet := make(map[int64]bool)
	monitored := map[int64]bool{}
	for _, target := range cfg.Targets {
		if target.Enabled && target.Kind == probe.PathTargetKindL7 {
			monitored[target.GroupID] = true
		}
	}
	for _, g := range groups {
		if g == nil || !g.Enabled {
			continue
		}
		if g.Layer == "L4" && g.StandbyNodeID > 0 {
			a, _ := netip.ParseAddr(g.PoolIP)
			b, _ := netip.ParseAddr(g.StandbyPoolIP)
			snap.EligibleEdgesByGroup[g.ID] = map[netip.Addr]int64{a: g.NodeID, b: g.StandbyNodeID}
			snap.StandbyGroups[g.ID] = g
			continue
		}
		targetIDs := eligiblePolicyTargets(g, allL7, nodeByID)
		if len(targetIDs) == 0 {
			continue
		}
		edgeMap := make(map[netip.Addr]int64, len(targetIDs))
		for _, id := range targetIDs {
			n := nodeByID[id]
			if n == nil {
				continue
			}
			if ip, err := netip.ParseAddr(strings.TrimSpace(n.Addr)); err == nil {
				edgeMap[ip.Unmap()] = n.ID
			}
			if monitored[g.ID] {
				intendedSet[id] = true
			}
		}
		snap.EligibleEdgesByGroup[g.ID] = edgeMap
	}
	for id := range intendedSet {
		snap.IntendedEdges = append(snap.IntendedEdges, id)
	}
	slices.Sort(snap.IntendedEdges)

	st := p.pathState()
	st.mu.Lock()
	st.lastSnapshot = snap
	st.mu.Unlock()
	return snap, nil
}

// RunPathMonitor starts the bounded, jittered path verification loop for the panel.
// Integration hook for internal/panel/panel.go: launch in a worker goroutine inside Panel.Run(ctx).
func (p *Panel) RunPathMonitor(ctx context.Context) {
	if p == nil {
		return
	}
	p.ensurePathScheduler().Run(ctx)
}

// RunPathMonitorCycle runs one immediate bounded path verification cycle.
func (p *Panel) RunPathMonitorCycle(ctx context.Context) (PathHealthReport, error) {
	if p == nil {
		return PathHealthReport{}, errors.New("panel is nil")
	}
	return p.ensurePathScheduler().RunCycle(ctx)
}

// LocalSyntheticObservations returns synthetic observations from the panel's local DNS server, if active.
func (p *Panel) LocalSyntheticObservations(since time.Time, testID string) []dnssrv.SyntheticObservation {
	if p == nil || p.DNS == nil {
		return []dnssrv.SyntheticObservation{}
	}
	return p.DNS.SyntheticObservations(since, testID)
}
