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
	monitorKey      = "probe_monitor"
	monitorStateKey = "probe_monitor_state"
	maxMonitorJobs  = 160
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
	failures int
}

type monitorState struct {
	ops         sync.Mutex // serializes operator edits and subscription commits
	mu          sync.RWMutex
	revision    int64
	services    map[monitorKeyPair]monitorResult
	paths       map[monitorKeyPair]monitorResult
	suggestions []monitorSuggestion
	alerts      map[string]time.Time
	alertBudget time.Time
	alertCount  int
	fetching    atomic.Int64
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
	var subscriptionsRunning atomic.Bool
	var subscriptionsWG sync.WaitGroup
	defer subscriptionsWG.Wait()
	for {
		select {
		case <-ticker.C:
			s, err := p.monitoring()
			if err != nil || !s.Enabled {
				continue
			}
			if revision != s.Revision {
				revision = s.Revision
				checked, analyzed, subscriptions = time.Time{}, time.Time{}, time.Time{}
			}
			if time.Since(checked) >= s.interval() {
				checked = time.Now()
				p.runProbeCycle(ctx, s)
			}
			if time.Since(analyzed) >= s.interval() {
				analyzed = time.Now()
				p.analyzeMonitoring(ctx, s)
			}
			if time.Since(subscriptions) >= time.Hour && subscriptionsRunning.CompareAndSwap(false, true) {
				subscriptions = time.Now()
				subscriptionsWG.Go(func() {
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
	if !ok || source.ID == target.ID || strings.EqualFold(p.monitorCountry(target), "IR") || (p.monitorCountry(target) == "") {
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

func (p *Panel) monitorTargets(s monitorSettings, source, group int64, ids []int64, nodes map[int64]*store.Node) []int64 {
	if !s.Enabled || len(ids) < 2 {
		return ids
	}
	p.monitor.mu.RLock()
	defer p.monitor.mu.RUnlock()
	if p.monitor.revision != s.Revision {
		return ids
	}
	fresh := func(r monitorResult) bool { return r.Excluded && time.Since(r.At) < 3*s.interval() }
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

func (p *Panel) runProbeCycle(ctx context.Context, s monitorSettings) {
	probeCtx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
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
	if len(jobs) > maxMonitorJobs {
		// Cycle the bounded window, so large fleets still test all group/node combinations.
		offset := (time.Now().Unix() / int64(s.interval().Seconds()) * maxMonitorJobs) % int64(len(jobs))
		rotated := append(append([]monitorJob(nil), jobs[offset:]...), jobs[:offset]...)
		jobs = rotated[:maxMonitorJobs]
	}
	results := make([]monitorResult, len(jobs))
	wait := sync.WaitGroup{}
	parallel := make(chan struct{}, 10)
	for i, job := range jobs {
		select {
		case <-probeCtx.Done():
			wait.Wait()
			return
		case parallel <- struct{}{}:
			wait.Add(1)
			go func() {
				defer wait.Done()
				defer func() { <-parallel }()
				results[i] = p.runMonitorJob(probeCtx, job)
			}()
		}
	}
	wait.Wait()
	if probeCtx.Err() != nil {
		return
	}
	// Cancel the completed probe work before applying results. Notifications use
	// the monitoring service context and can finish after this cycle returns.
	cancel()
	p.applyProbeResults(ctx, s, jobs, results, byID, groups)
}

func (p *Panel) runMonitorJob(ctx context.Context, job monitorJob) monitorResult {
	r := monitorResult{GroupID: job.groupID, Source: job.sourceID, Target: job.targetID, At: time.Now().UTC()}
	if job.groupID != 0 {
		r.Service = &probe.ServiceResult{}
		service, err := job.client.ServiceProbe(ctx, job.url)
		*r.Service, r.Status = service, service.Status
		if err != nil {
			r.Service = nil
			r.Status = probe.Network
			if errors.Is(err, node.ErrUnsupported) {
				r.Status = "unsupported"
			}
		}
		return r
	}
	path, err := job.client.EdgeProbe(ctx, job.targetID)
	switch {
	case errors.Is(err, node.ErrUnsupported) || path.Unsupported:
		r.Status = "unsupported"
	case err != nil:
		r.Status = probe.Network
	default:
		r.Path = &path
		r.Status = probe.Healthy
		if path.Received < path.Sent || path.TLSMS+path.TCPMS > 1500 {
			r.Status = "degraded"
		}
	}
	return r
}

func (p *Panel) applyProbeResults(ctx context.Context, s monitorSettings, jobs []monitorJob, results []monitorResult, nodes map[int64]*store.Node, groups []*store.Group) {
	p.monitor.ops.Lock()
	defer p.monitor.ops.Unlock()
	current, err := p.monitoring()
	if err != nil || !current.Enabled || current.Revision != s.Revision {
		return
	}
	groupNames := make(map[int64]string, len(groups))
	for _, g := range groups {
		groupNames[g.ID] = g.Name
	}
	var notifications map[string]string = make(map[string]string)
	changed := false
	p.monitor.mu.Lock()
	if p.monitor.revision != s.Revision || p.monitor.services == nil {
		p.monitor.services = make(map[monitorKeyPair]monitorResult)
		p.monitor.paths = make(map[monitorKeyPair]monitorResult)
		p.monitor.revision = s.Revision
	}
	for i, r := range results {
		j := jobs[i]
		key, entries := monitorKeyPair{r.GroupID, r.Target}, p.monitor.services
		if r.GroupID == 0 {
			key, entries = monitorKeyPair{r.Source, r.Target}, p.monitor.paths
		}
		old := entries[key]
		if j.exclude && r.Status != "unsupported" {
			r.failures = old.failures
			r.Excluded = old.Excluded
			if r.Status == probe.Healthy {
				r.failures, r.Excluded = 0, false
			}
			if r.Service != nil && r.Service.Banned() {
				r.Excluded = true
			}
			if r.Path != nil && r.Status == "degraded" {
				r.failures++
				r.Excluded = r.failures >= 2
			}
		}
		if r.Service != nil && r.Service.Banned() {
			key := fmt.Sprintf("service/%d/%d", r.GroupID, r.Target)
			notifications[key] = fmt.Sprintf("HTTPS probe %s (%d) for %s on %s", r.Status, r.Service.Code, groupNames[r.GroupID], nodes[r.Target].Name)
		}
		if r.Path != nil && r.Status == "degraded" {
			key := fmt.Sprintf("path/%d/%d", r.Source, r.Target)
			notifications[key] = fmt.Sprintf("Edge path %s to %s degraded (%d/%d TLS replies, %d ms)", nodes[r.Source].Name, nodes[r.Target].Name, r.Path.Received, r.Path.Sent, r.Path.TCPMS+r.Path.TLSMS)
		}
		changed = changed || old.Excluded != r.Excluded
		entries[key] = r
	}
	for _, entries := range []map[monitorKeyPair]monitorResult{p.monitor.services, p.monitor.paths} {
		for key, r := range entries {
			if time.Since(r.At) >= 3*s.interval() {
				changed = changed || r.Excluded
				delete(entries, key)
			}
		}
	}
	p.monitor.mu.Unlock()
	if changed {
		p.Rebuild()
	}
	for key, message := range notifications {
		p.monitorAlert(ctx, key, message)
	}
}

func monitorKeyFor(group int64, domain string) string {
	return strconv.FormatInt(group, 10) + ":" + domain
}
