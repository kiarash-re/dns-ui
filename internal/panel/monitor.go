package panel

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/engine"
	"github.com/Sir-MmD/dns-ui/internal/node"
	"github.com/Sir-MmD/dns-ui/internal/probe"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

const (
	monitorKey          = "probe_monitor"
	monitorStateKey     = "probe_monitor_state"
	maxMonitorJobs      = 160
	monitorCycleTimeout = 3 * time.Minute
)

type monitorSettings struct {
	Enabled      bool           `json:"enabled"`
	Minutes      int            `json:"interval_minutes"`
	CDNGBPerHour float64        `json:"cdn_gb_per_hour"`
	Groups       []monitorGroup `json:"groups"`
	Paths        []monitorPath  `json:"paths"`
	Revision     int64          `json:"revision"`
}

type monitorGroup struct {
	ID           int64  `json:"group_id"`
	URL          string `json:"url,omitempty"`
	AutoExclude  bool   `json:"auto_exclude,omitempty"`
	Subscription string `json:"subscription,omitempty"`
	AutoApply    bool   `json:"auto_apply,omitempty"`
}

type monitorPath struct {
	Source   int64 `json:"source_id"`
	Target   int64 `json:"target_id"`
	Failover bool  `json:"failover,omitempty"`
}

type monitorKeyPair struct{ first, second int64 }

type monitorResult struct {
	GroupID  int64                 `json:"group_id,omitempty"`
	Source   int64                 `json:"source_id,omitempty"`
	Target   int64                 `json:"target_id"`
	Status   string                `json:"status"`
	At       time.Time             `json:"at"`
	Service  *probe.ServiceResult  `json:"service,omitempty"`
	Path     *node.EdgeProbeResult `json:"path,omitempty"`
	Excluded bool                  `json:"excluded"`
	Stale    bool                  `json:"stale,omitempty"`
	failures int
}

type monitorCycleCoverage struct {
	StartedAt  time.Time `json:"started_at"`
	FinishedAt time.Time `json:"finished_at"`
	Total      int       `json:"total"`
	Scheduled  int       `json:"scheduled"`
	Completed  int       `json:"completed"`
	Partial    bool      `json:"partial"`
}

type monitorState struct {
	ops              sync.Mutex // serializes operator edits and subscription commits
	mu               sync.RWMutex
	revision         int64
	services         map[monitorKeyPair]monitorResult
	paths            map[monitorKeyPair]monitorResult
	coverage         monitorCycleCoverage
	historyTTL       time.Duration
	suggestions      []monitorSuggestion
	evidenceFindings []MonitorEvidenceFinding
	evidenceCoverage ReportCoverage
	evidenceAt       time.Time
	probeCache       *boundedProbeCache
	blackholeProber  *boundedAsyncProber
	alerts           map[string]time.Time
	alertBudget      time.Time
	alertCount       int
	fetching         atomic.Int64
}

func defaultMonitoring() monitorSettings {
	return monitorSettings{Minutes: 10, CDNGBPerHour: 5, Groups: []monitorGroup{}, Paths: []monitorPath{}}
}
func (p *Panel) monitoring() (monitorSettings, error) {
	s := defaultMonitoring()
	err := p.DB.GetJSON(monitorKey, &s)
	return s, err
}

func (s monitorSettings) interval() time.Duration {
	return time.Duration(max(5, min(15, s.Minutes))) * time.Minute
}

func (p *Panel) runMonitoring(ctx context.Context) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	var checked, analyzed, subscriptions time.Time
	var revision int64
	var probesRunning, analysisRunning, subscriptionsRunning atomic.Bool
	var wg sync.WaitGroup
	var packetwayRunning atomic.Bool
	defer func() {
		wg.Wait()
		p.stopMonitorProber()
	}()
	for {
		select {
		case <-ticker.C:
			if packetwayRunning.CompareAndSwap(false, true) {
				wg.Go(func() { defer packetwayRunning.Store(false); p.refreshPacketway(ctx) })
			}
			s, err := p.monitoring()
			if err != nil || !s.Enabled {
				continue
			}
			if revision != s.Revision {
				// Analysis can finish before the first service probe on startup.
				p.monitor.mu.Lock()
				if p.monitor.revision == 0 && p.monitor.services == nil {
					p.monitor.revision = s.Revision
				}
				p.monitor.mu.Unlock()
				revision = s.Revision
				checked, analyzed, subscriptions = time.Time{}, time.Time{}, time.Time{}
			}
			if time.Since(checked) >= s.interval() && probesRunning.CompareAndSwap(false, true) {
				checked = time.Now()
				wg.Go(func() {
					defer probesRunning.Store(false)
					p.runProbeCycle(ctx, s)
				})
			}
			if time.Since(analyzed) >= s.interval() && analysisRunning.CompareAndSwap(false, true) {
				analyzed = time.Now()
				wg.Go(func() {
					defer analysisRunning.Store(false)
					p.analyzeMonitoring(ctx, s)
				})
			}
			if time.Since(subscriptions) >= time.Hour && subscriptionsRunning.CompareAndSwap(false, true) {
				subscriptions = time.Now()
				wg.Go(func() {
					defer subscriptionsRunning.Store(false)
					p.updateSubscriptions(ctx, s)
				})
			}
		case <-ctx.Done():
			return
		}
	}
}

// Probe addresses come from enrolled nodes and their pinned certificate serials. The
// source endpoint receives only the ID and can dial only its assigned peers.
func monitorPeer(n *store.Node) (engine.ProbePeer, bool) {
	if n == nil || n.Local || !n.Enabled || !n.Joined || n.CertSerial == "" || n.APIPort <= 0 || n.APIPort > 65535 || (!n.L7 && !n.L4) {
		return engine.ProbePeer{}, false
	}
	for _, raw := range []string{n.Addr, n.Addr6} {
		if ip, err := netip.ParseAddr(raw); err == nil && probe.PublicIP(ip) {
			return engine.ProbePeer{ID: n.ID, Address: netip.AddrPortFrom(ip.Unmap(), uint16(n.APIPort)).String(), Serial: n.CertSerial}, true
		}
	}
	return engine.ProbePeer{}, false
}

func (p *Panel) monitorCountry(n *store.Node) string {
	if n.Info.CC != "" {
		return n.Info.CC
	}
	for _, raw := range []string{n.Addr, n.Addr6} {
		if ip, err := netip.ParseAddr(raw); err == nil {
			if country := p.Country(ip); country != "" {
				return country
			}
		}
	}
	return ""
}

func (p *Panel) validMonitorPath(source, target *store.Node) (engine.ProbePeer, bool) {
	if source == nil || source.Local || !source.Enabled || !source.Joined || !(source.DNS || source.L7 || source.L4) || !strings.EqualFold(p.monitorCountry(source), "IR") {
		return engine.ProbePeer{}, false
	}
	peer, ok := monitorPeer(target)
	targetCC := p.monitorCountry(target)
	if !ok || source.ID == target.ID || targetCC == "" || (strings.EqualFold(targetCC, "IR") && !target.Xray) {
		return engine.ProbePeer{}, false
	}
	return peer, true
}

func (p *Panel) monitorPeers(s monitorSettings, id int64, nodes map[int64]*store.Node) []engine.ProbePeer {
	if !s.Enabled {
		return nil
	}
	var peers []engine.ProbePeer
	for _, path := range s.Paths {
		if path.Source == id {
			if peer, ok := p.validMonitorPath(nodes[id], nodes[path.Target]); ok {
				peers = append(peers, peer)
			}
		}
	}
	return peers
}

func monitorFreshnessTTL(s monitorSettings) time.Duration {
	return 3 * s.interval()
}

func monitorHistoryTTL(s monitorSettings, totalJobs, cap, regularTotal, regularScheduled int) time.Duration {
	rotations := 1
	if totalJobs > cap && cap > 0 {
		rotations = (totalJobs + cap - 1) / cap
	}
	if regularTotal > regularScheduled && regularScheduled > 0 {
		if regularRotations := (regularTotal + regularScheduled - 1) / regularScheduled; regularRotations > rotations {
			rotations = regularRotations
		}
	}
	return time.Duration(max(3, rotations+2)) * s.interval()
}

func (p *Panel) monitorTargets(s monitorSettings, source, group int64, ids []int64, nodes map[int64]*store.Node) []int64 {
	return p.monitorTargetsAt(s, source, group, ids, nodes, time.Now())
}

func (p *Panel) monitorTargetsAt(s monitorSettings, source, group int64, ids []int64, nodes map[int64]*store.Node, now time.Time) []int64 {
	if !s.Enabled || len(ids) < 2 {
		return ids
	}
	p.monitor.mu.RLock()
	defer p.monitor.mu.RUnlock()
	if p.monitor.revision != s.Revision {
		return ids
	}
	freshTTL := monitorFreshnessTTL(s)
	fresh := func(r monitorResult) bool {
		return r.Excluded && !r.Stale && !r.At.IsZero() && now.Sub(r.At) < freshTTL
	}
	var preferred []int64
	spare := false
	for _, id := range ids {
		if fresh(p.monitor.services[monitorKeyPair{group, id}]) || fresh(p.monitor.paths[monitorKeyPair{source, id}]) {
			continue
		}
		preferred = append(preferred, id)
		spare = spare || p.nodes.isUp(nodes[id])
	}
	if !spare {
		return ids // Preserve routing when every usable target is affected.
	}
	return preferred
}

var monitorServiceDomains = map[string]string{
	"openai": "chatgpt.com", "chatgpt": "chatgpt.com", "spotify": "open.spotify.com",
	"gemini": "gemini.google.com", "xbox": "www.xbox.com", "steam": "store.steampowered.com",
}

func representative(g *store.Group) string {
	for _, category := range g.Geosite {
		if host := monitorServiceDomains[strings.ToLower(category)]; host != "" {
			return "https://" + host + "/"
		}
	}
	for _, domain := range g.Domains {
		if host, ok := probe.Domain(strings.TrimPrefix(strings.TrimPrefix(strings.TrimPrefix(domain, "full:"), "domain:"), "*.")); ok {
			return "https://" + host + "/"
		}
	}
	return ""
}

type monitorJob struct {
	groupID  int64
	sourceID int64
	targetID int64
	client   *node.Client
	url      string
	exclude  bool
}

func isPriorityMonitorResult(r monitorResult, ok bool) bool {
	if !ok {
		return false
	}
	if r.Excluded || r.failures > 0 {
		return true
	}
	return r.Status != "" && r.Status != probe.Healthy && r.Status != "unsupported"
}

func rotateSlice[T any](items []T, limit int, cycle int64) []T {
	if limit <= 0 || len(items) == 0 {
		return nil
	}
	if len(items) <= limit {
		return append([]T(nil), items...)
	}
	n := int64(len(items))
	c := ((cycle % n) + n) % n
	offset := int((c * int64(limit)) % n)
	out := make([]T, 0, limit)
	if offset+limit <= len(items) {
		return append(out, items[offset:offset+limit]...)
	}
	out = append(out, items[offset:]...)
	out = append(out, items[:limit-len(out)]...)
	return out
}

func selectMonitorJobs(jobs []monitorJob, cap int, now time.Time, interval time.Duration, services, paths map[monitorKeyPair]monitorResult) (selected []monitorJob, regularTotal, regularScheduled int) {
	if cap <= 0 || len(jobs) <= cap {
		return append([]monitorJob(nil), jobs...), len(jobs), len(jobs)
	}
	var failoverPriority, otherPriority, regular []monitorJob
	for _, job := range jobs {
		var prev monitorResult
		var ok bool
		if job.groupID != 0 {
			prev, ok = services[monitorKeyPair{job.groupID, job.targetID}]
		} else {
			prev, ok = paths[monitorKeyPair{job.sourceID, job.targetID}]
		}
		if isPriorityMonitorResult(prev, ok) {
			if job.exclude {
				failoverPriority = append(failoverPriority, job)
			} else {
				otherPriority = append(otherPriority, job)
			}
		} else {
			regular = append(regular, job)
		}
	}
	priority := append(failoverPriority, otherPriority...)
	intervalSec := int64(interval.Seconds())
	if intervalSec <= 0 {
		intervalSec = 1
	}
	cycle := now.Unix() / intervalSec
	priorityReserve := max(1, cap/2)
	priorityCap := max(priorityReserve, cap-len(regular))
	selectedPriority := rotateSlice(priority, min(len(priority), priorityCap), cycle)
	regularSlots := cap - len(selectedPriority)
	selectedRegular := rotateSlice(regular, min(len(regular), regularSlots), cycle)
	selected = make([]monitorJob, 0, len(selectedPriority)+len(selectedRegular))
	selected = append(selected, selectedPriority...)
	selected = append(selected, selectedRegular...)
	return selected, len(regular), len(selectedRegular)
}

func (p *Panel) runProbeCycle(ctx context.Context, s monitorSettings) {
	nodes, err := p.DB.Nodes()
	if err != nil {
		return
	}
	groups, err := p.DB.Groups()
	if err != nil {
		return
	}
	byID := make(map[int64]*store.Node, len(nodes))
	var allL7 []int64
	for _, n := range nodes {
		byID[n.ID] = n
		if n.Enabled && n.L7 {
			allL7 = append(allL7, n.ID)
		}
	}
	var jobs []monitorJob
	for _, path := range s.Paths {
		if _, ok := p.validMonitorPath(byID[path.Source], byID[path.Target]); !ok {
			continue
		}
		if c, err := p.nodes.clientFor(path.Source); err == nil {
			jobs = append(jobs, monitorJob{sourceID: path.Source, targetID: path.Target, client: c, exclude: path.Failover})
		}
	}
	options := make(map[int64]monitorGroup, len(s.Groups))
	for _, g := range s.Groups {
		options[g.ID] = g
	}
	for _, group := range groups {
		if !group.Enabled {
			continue
		}
		opt := options[group.ID]
		url := opt.URL
		if url == "" {
			url = representative(group)
		}
		if url == "" {
			continue
		}
		for _, id := range group.TargetNodeIDs(allL7) {
			n := byID[id]
			if n == nil || n.Local || !n.Enabled || !n.Joined || (group.Layer == "L4" && !n.L4) || (group.Layer == "L7" && !n.L7) {
				continue
			}
			if c, err := p.nodes.clientFor(id); err == nil {
				jobs = append(jobs, monitorJob{groupID: group.ID, targetID: id, client: c, url: url, exclude: opt.AutoExclude})
			}
		}
	}
	p.executeProbeCycle(ctx, s, monitorCycleTimeout, jobs, time.Now().UTC(), byID, groups, p.runMonitorJob)
}

func (p *Panel) executeProbeCycle(ctx context.Context, s monitorSettings, timeout time.Duration, allJobs []monitorJob, now time.Time, nodes map[int64]*store.Node, groups []*store.Group, runner func(context.Context, monitorJob) (monitorResult, bool)) monitorCycleCoverage {
	startedAt := now.UTC()
	wallStart := time.Now()
	p.monitor.mu.RLock()
	var servicesSnap, pathsSnap map[monitorKeyPair]monitorResult
	if p.monitor.revision == s.Revision {
		servicesSnap = p.monitor.services
		pathsSnap = p.monitor.paths
	}
	jobs, regularTotal, regularScheduled := selectMonitorJobs(allJobs, maxMonitorJobs, startedAt, s.interval(), servicesSnap, pathsSnap)
	p.monitor.mu.RUnlock()

	retentionTTL := monitorHistoryTTL(s, len(allJobs), maxMonitorJobs, regularTotal, regularScheduled)
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	results := make([]monitorResult, len(jobs))
	completed := make([]bool, len(jobs))
	wait := sync.WaitGroup{}
	parallel := make(chan struct{}, 10)
dispatch:
	for i, job := range jobs {
		select {
		case <-probeCtx.Done():
			break dispatch
		case parallel <- struct{}{}:
			wait.Add(1)
			go func(idx int, j monitorJob) {
				defer wait.Done()
				defer func() { <-parallel }()
				if r, ok := runner(probeCtx, j); ok {
					results[idx] = r
					completed[idx] = true
				}
			}(i, job)
		}
	}
	wait.Wait()
	timedOut := probeCtx.Err() != nil
	// Cancel the completed probe work before applying results. Notifications use
	// the monitoring service context and can finish after this cycle returns.
	cancel()
	if ctx.Err() != nil {
		return monitorCycleCoverage{}
	}

	finishedAt := startedAt.Add(time.Since(wallStart))
	doneJobs := make([]monitorJob, 0, len(jobs))
	doneResults := make([]monitorResult, 0, len(jobs))
	for i := range jobs {
		if !completed[i] {
			continue
		}
		if results[i].At.IsZero() {
			results[i].At = finishedAt
		}
		doneJobs = append(doneJobs, jobs[i])
		doneResults = append(doneResults, results[i])
	}
	coverage := monitorCycleCoverage{
		StartedAt:  startedAt,
		FinishedAt: finishedAt,
		Total:      len(allJobs),
		Scheduled:  len(jobs),
		Completed:  len(doneResults),
		Partial:    timedOut || len(doneResults) < len(jobs),
	}
	p.applyProbeResults(ctx, s, doneJobs, doneResults, coverage, retentionTTL, finishedAt, nodes, groups)
	return coverage
}

func (p *Panel) runMonitorJob(ctx context.Context, job monitorJob) (monitorResult, bool) {
	r := monitorResult{GroupID: job.groupID, Source: job.sourceID, Target: job.targetID, At: time.Now().UTC()}
	if job.groupID != 0 {
		r.Service = &probe.ServiceResult{}
		service, err := job.client.ServiceProbe(ctx, job.url)
		if err != nil && ctx.Err() != nil && (errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled)) {
			return monitorResult{}, false
		}
		*r.Service, r.Status = service, service.Status
		if err != nil {
			r.Service = nil
			r.Status = probe.Network
			if errors.Is(err, node.ErrUnsupported) {
				r.Status = "unsupported"
			}
		}
		r.At = time.Now().UTC()
		return r, true
	}
	path, err := job.client.EdgeProbe(ctx, job.targetID)
	if err != nil && ctx.Err() != nil && (errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled)) {
		return monitorResult{}, false
	}
	r.At = time.Now().UTC()
	switch {
	case errors.Is(err, node.ErrUnsupported) || path.Unsupported:
		r.Status = "unsupported"
	case err != nil:
		r.Status = probe.Network
	default:
		r.Path = &path
		r.Status = probe.Healthy
		if path.Sent == 0 || path.EnrollmentError != "" || path.Received < path.Sent || path.TCPMS+path.TLSMS+path.ReplyMS > 1500 {
			r.Status = "degraded"
		}
	}
	return r, true
}

func monitorNodeName(nodes map[int64]*store.Node, id int64) string {
	if n := nodes[id]; n != nil && n.Name != "" {
		return n.Name
	}
	return fmt.Sprintf("node %d", id)
}

// serviceConfirmedBanned excludes WAF/bot challenges conservatively because
// challenges cannot establish geography or persistent node-level bans.
func serviceConfirmedBanned(s *probe.ServiceResult) bool {
	if s == nil {
		return false
	}
	return s.Status == probe.Forbidden || s.Status == probe.Blocked
}

func (p *Panel) applyProbeResults(ctx context.Context, s monitorSettings, jobs []monitorJob, results []monitorResult, coverage monitorCycleCoverage, retentionTTL time.Duration, now time.Time, nodes map[int64]*store.Node, groups []*store.Group) {
	p.monitor.ops.Lock()
	defer p.monitor.ops.Unlock()
	if p.DB != nil {
		current, err := p.monitoring()
		if err != nil || !current.Enabled || current.Revision != s.Revision {
			return
		}
	}
	freshTTL := monitorFreshnessTTL(s)
	if retentionTTL < freshTTL {
		retentionTTL = freshTTL
	}
	groupNames := make(map[int64]string, len(groups))
	for _, g := range groups {
		groupNames[g.ID] = g.Name
	}
	notifications := make(map[string]string)
	changed := false
	p.monitor.mu.Lock()
	if p.monitor.revision != s.Revision || p.monitor.services == nil {
		p.monitor.services = make(map[monitorKeyPair]monitorResult)
		p.monitor.paths = make(map[monitorKeyPair]monitorResult)
		p.monitor.revision = s.Revision
	}
	p.monitor.coverage = coverage
	p.monitor.historyTTL = retentionTTL
	for i, r := range results {
		j := jobs[i]
		key, entries := monitorKeyPair{r.GroupID, r.Target}, p.monitor.services
		if r.GroupID == 0 {
			key, entries = monitorKeyPair{r.Source, r.Target}, p.monitor.paths
		}
		old := entries[key]
		hasHistory := !old.At.IsZero() && now.Sub(old.At) < retentionTTL
		if j.exclude && r.Status != "unsupported" {
			if hasHistory {
				r.failures = old.failures
				r.Excluded = old.Excluded
			}
			if r.Status == probe.Healthy {
				r.failures, r.Excluded = 0, false
			}
			if serviceConfirmedBanned(r.Service) {
				r.Excluded = true
			}
			if r.Path != nil && r.Status == "degraded" {
				r.failures++
				r.Excluded = r.failures >= 2
			}
		}
		r.Stale = false
		if serviceConfirmedBanned(r.Service) && (!hasHistory || !serviceConfirmedBanned(old.Service)) {
			key := fmt.Sprintf("service/%d/%d", r.GroupID, r.Target)
			targetLabel := groupNames[r.GroupID]
			if host := strings.TrimSuffix(strings.TrimPrefix(j.url, "https://"), "/"); host != "" {
				targetLabel = fmt.Sprintf("%s (%s)", targetLabel, host)
			}
			notifications[key] = fmt.Sprintf("HTTPS probe %s (%d) for %s on %s", r.Status, r.Service.Code, targetLabel, monitorNodeName(nodes, r.Target))
		}
		if r.Path != nil && r.Status == "degraded" {
			key := fmt.Sprintf("path/%d/%d", r.Source, r.Target)
			notifications[key] = fmt.Sprintf("Edge path %s to %s degraded (%d/%d TLS replies, %d ms)", monitorNodeName(nodes, r.Source), monitorNodeName(nodes, r.Target), r.Path.Received, r.Path.Sent, r.Path.TCPMS+r.Path.TLSMS+r.Path.ReplyMS)
		}
		wasActiveExclusion := old.Excluded && !old.Stale
		changed = changed || wasActiveExclusion != r.Excluded
		entries[key] = r
	}
	for _, entries := range []map[monitorKeyPair]monitorResult{p.monitor.services, p.monitor.paths} {
		for key, r := range entries {
			age := now.Sub(r.At)
			if age >= retentionTTL {
				changed = changed || (r.Excluded && !r.Stale)
				delete(entries, key)
				continue
			}
			stale := age >= freshTTL
			if r.Stale != stale {
				r.Stale = stale
				entries[key] = r
				if r.Excluded {
					changed = true
				}
			}
		}
	}
	p.monitor.mu.Unlock()
	if changed && p.DB != nil {
		p.Rebuild()
	}
	if p.DB != nil {
		for key, message := range notifications {
			p.monitorAlert(ctx, key, message)
		}
	}
}

func monitorKeyFor(group int64, domain string) string {
	return strconv.FormatInt(group, 10) + ":" + domain
}
