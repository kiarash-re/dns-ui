package panel

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/probe"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

type monitorNodeOption struct {
	ID      int64  `json:"id"`
	Name    string `json:"name"`
	Country string `json:"country"`
	Source  bool   `json:"source"`
	Target  bool   `json:"target"`
	DNS     bool   `json:"dns"`
}

type monitorGroupOption struct {
	ID         int64  `json:"id"`
	Name       string `json:"name"`
	DefaultURL string `json:"default_url,omitempty"`
}

func (w *webServer) monitorReport(rw http.ResponseWriter, r *http.Request) {
	report, err := w.p.MonitorReport(r.Context())
	if err != nil {
		writeErr(rw, http.StatusInternalServerError, "could not load monitoring evidence")
		return
	}
	writeJSON(rw, report)
}

func (w *webServer) probesGet(rw http.ResponseWriter, _ *http.Request) {
	p := w.p
	s, err := p.monitoring()
	if err != nil {
		writeErr(rw, http.StatusInternalServerError, "could not read monitoring settings")
		return
	}
	data, err := p.monitoringData()
	if err != nil {
		writeErr(rw, http.StatusInternalServerError, "could not read monitoring state")
		return
	}
	storeGroups, err := p.DB.Groups()
	if err != nil {
		writeErr(rw, http.StatusInternalServerError, "could not load DNS groups")
		return
	}
	storeNodes, err := p.DB.Nodes()
	if err != nil {
		writeErr(rw, http.StatusInternalServerError, "could not load nodes")
		return
	}
	groups := make([]monitorGroupOption, 0, len(storeGroups))
	for _, g := range storeGroups {
		groups = append(groups, monitorGroupOption{ID: g.ID, Name: g.Name, DefaultURL: representative(g)})
	}
	nodes := make([]monitorNodeOption, 0, len(storeNodes))
	for _, n := range storeNodes {
		cc := strings.ToUpper(p.monitorCountry(n))
		_, peer := monitorPeer(n)
		nodes = append(nodes, monitorNodeOption{ID: n.ID, Name: n.Name, Country: cc, DNS: n.DNS,
			Source: cc == "IR" && !n.Local && n.Enabled && n.Joined && (n.DNS || n.L4 || n.L7),
			Target: cc != "" && (cc != "IR" || n.Xray) && peer})
	}
	results := []monitorResult{}
	suggestions := []monitorSuggestion{}
	p.monitor.mu.RLock()
	if s.Enabled && s.Revision == p.monitor.revision {
		for _, entries := range []map[monitorKeyPair]monitorResult{p.monitor.services, p.monitor.paths} {
			for _, r := range entries {
				results = append(results, r)
			}
		}
		cutoff := time.Now().AddDate(0, 0, -30).Unix()
		for _, suggestion := range p.monitor.suggestions {
			if data.Dismissed[monitorKeyFor(suggestion.GroupID, suggestion.Domain)] < cutoff {
				suggestions = append(suggestions, suggestion)
			}
		}
	}
	p.monitor.mu.RUnlock()
	slices.SortFunc(results, func(a, b monitorResult) int {
		if a.GroupID != b.GroupID {
			return cmp.Compare(a.GroupID, b.GroupID)
		}
		if a.Source != b.Source {
			return cmp.Compare(a.Source, b.Source)
		}
		return cmp.Compare(a.Target, b.Target)
	})
	writeJSON(rw, map[string]any{"settings": s, "groups": groups, "nodes": nodes, "results": results, "suggestions": suggestions})
}

func (p *Panel) validateMonitoring(s *monitorSettings, groups []*store.Group, nodes []*store.Node) error {
	if s.Minutes < 5 || s.Minutes > 15 {
		return errors.New("probe interval must be between 5 and 15 minutes")
	}
	if s.CDNGBPerHour <= 0 || s.CDNGBPerHour > 10000 {
		return errors.New("CDN alert threshold must be between 0 and 10000 GB per hour")
	}
	if len(s.Groups) > 64 || len(s.Paths) > 32 {
		return errors.New("monitoring supports up to 64 group overrides and 32 enrolled paths")
	}
	groupIDs := make(map[int64]bool, len(groups))
	for _, g := range groups {
		groupIDs[g.ID] = true
	}
	seenGroups := make(map[int64]bool, len(s.Groups))
	kept := make([]monitorGroup, 0, len(s.Groups))
	for _, g := range s.Groups {
		if !groupIDs[g.ID] || seenGroups[g.ID] {
			return fmt.Errorf("unknown or repeated DNS group %d", g.ID)
		}
		seenGroups[g.ID] = true
		for _, raw := range []*string{&g.URL, &g.Subscription} {
			*raw = strings.TrimSpace(*raw)
			if *raw != "" {
				u, err := probe.HTTPSURL(*raw)
				if err != nil {
					return fmt.Errorf("group %d: %w", g.ID, err)
				}
				*raw = u.String()
			}
		}
		if g.AutoApply && g.Subscription == "" {
			return fmt.Errorf("group %d needs a subscription URL for automatic updates", g.ID)
		}
		if g.URL != "" || g.Subscription != "" || g.AutoExclude {
			kept = append(kept, g)
		}
	}
	s.Groups = kept
	byID := make(map[int64]*store.Node, len(nodes))
	for _, n := range nodes {
		byID[n.ID] = n
	}
	pairs := make(map[monitorKeyPair]bool, len(s.Paths))
	for _, path := range s.Paths {
		key := monitorKeyPair{path.Source, path.Target}
		if _, ok := p.validMonitorPath(byID[path.Source], byID[path.Target]); !ok || pairs[key] {
			return errors.New("each path must connect a distinct enrolled Iran DNS or Edge node to an enrolled foreign Edge")
		}
		if path.Failover && !byID[path.Source].DNS {
			return errors.New("enable DNS on the path’s Iran node to use automatic DNS failover")
		}
		pairs[key] = true
	}
	if s.Paths == nil {
		s.Paths = []monitorPath{}
	}
	return nil
}

func (w *webServer) probesPut(rw http.ResponseWriter, r *http.Request) {
	p := w.p
	var s monitorSettings
	if err := readJSON(r, &s); err != nil {
		writeErr(rw, http.StatusBadRequest, "invalid monitoring settings")
		return
	}
	p.monitor.ops.Lock()
	defer p.monitor.ops.Unlock()
	old, err := p.monitoring()
	if err != nil {
		writeErr(rw, http.StatusInternalServerError, "could not read monitoring settings")
		return
	}
	if s.Revision != old.Revision {
		writeErr(rw, http.StatusConflict, "monitoring settings changed; reload them before saving")
		return
	}
	groups, err := p.DB.Groups()
	if err != nil {
		writeErr(rw, http.StatusInternalServerError, "could not load DNS groups")
		return
	}
	nodes, err := p.DB.Nodes()
	if err != nil {
		writeErr(rw, http.StatusInternalServerError, "could not load nodes")
		return
	}
	if err := p.validateMonitoring(&s, groups, nodes); err != nil {
		writeErr(rw, http.StatusBadRequest, err.Error())
		return
	}
	s.Revision = max(old.Revision+1, time.Now().UnixMilli())
	if err := p.DB.PutJSON(monitorKey, s); err != nil {
		writeErr(rw, http.StatusInternalServerError, "could not save monitoring settings")
		return
	}
	p.monitor.mu.Lock()
	p.monitor.revision = s.Revision
	p.monitor.services = make(map[monitorKeyPair]monitorResult)
	p.monitor.paths = make(map[monitorKeyPair]monitorResult)
	p.monitor.suggestions = nil
	p.monitor.evidenceFindings = nil
	p.monitor.evidenceCoverage = ReportCoverage{}
	p.monitor.evidenceAt = time.Time{}
	p.monitor.mu.Unlock()
	p.Rebuild()
	w.audit(r, "change", "DNS monitoring settings changed", fmt.Sprintf("Monitoring enabled: %t", s.Enabled), "ok")
	writeJSON(rw, s)
}

type subscriptionAction struct {
	ID       int64  `json:"group_id"`
	Revision string `json:"revision"`
}

func (w *webServer) probesPreview(rw http.ResponseWriter, r *http.Request) {
	var in subscriptionAction
	if err := readJSON(r, &in); err != nil || in.ID <= 0 {
		writeErr(rw, http.StatusBadRequest, "a DNS group is required")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	diff, _, _, _, err := w.p.fetchSubscription(ctx, in.ID, 0)
	if err != nil {
		writeErr(rw, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(rw, diff)
}

func (w *webServer) probesApply(rw http.ResponseWriter, r *http.Request) {
	var in subscriptionAction
	if err := readJSON(r, &in); err != nil || in.ID <= 0 || len(in.Revision) != 64 {
		writeErr(rw, http.StatusBadRequest, "a current subscription preview is required")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	diff, err := w.p.applySubscription(ctx, in.ID, in.Revision, 0)
	if errors.Is(err, errMonitorChanged) {
		writeErr(rw, http.StatusConflict, err.Error())
		return
	}
	if err != nil {
		writeErr(rw, http.StatusBadRequest, err.Error())
		return
	}
	if len(diff.Add)+len(diff.Remove) > 0 {
		w.audit(r, "change", "DNS subscription applied", fmt.Sprintf("Group %d: added %d, removed %d, bypassed %d", in.ID, len(diff.Add), len(diff.Remove), diff.Filtered), "ok")
	}
	writeJSON(rw, diff)
}

func (w *webServer) probesSuggestion(rw http.ResponseWriter, r *http.Request) {
	var in struct {
		GroupID int64  `json:"group_id"`
		Domain  string `json:"domain"`
		Action  string `json:"action"`
	}
	if err := readJSON(r, &in); err != nil || in.GroupID <= 0 || (in.Action != "dismiss" && in.Action != "add") {
		writeErr(rw, http.StatusBadRequest, "invalid suggested domain action")
		return
	}
	domain, ok := probe.Domain(in.Domain)
	if !ok {
		writeErr(rw, http.StatusBadRequest, "invalid suggested domain")
		return
	}
	p := w.p
	p.monitor.ops.Lock()
	defer p.monitor.ops.Unlock()
	p.monitor.mu.RLock()
	available := slices.ContainsFunc(p.monitor.suggestions, func(s monitorSuggestion) bool { return s.GroupID == in.GroupID && s.Domain == domain })
	p.monitor.mu.RUnlock()
	if !available {
		writeErr(rw, http.StatusNotFound, "the suggested domain is no longer available")
		return
	}
	data, err := p.monitoringData()
	if err != nil {
		writeErr(rw, http.StatusInternalServerError, "could not read monitoring state")
		return
	}
	now := time.Now()
	for key, at := range data.Dismissed {
		if at < now.AddDate(0, 0, -30).Unix() {
			delete(data.Dismissed, key)
		}
	}
	key := monitorKeyFor(in.GroupID, domain)
	if len(data.Dismissed) >= 5000 && data.Dismissed[key] == 0 {
		var oldest string
		for key, at := range data.Dismissed {
			if oldest == "" || at < data.Dismissed[oldest] {
				oldest = key
			}
		}
		delete(data.Dismissed, oldest)
	}
	data.Dismissed[key] = now.Unix()
	if in.Action == "dismiss" {
		if err := p.DB.PutJSON(monitorStateKey, data); err != nil {
			writeErr(rw, http.StatusInternalServerError, "could not dismiss the suggestion")
			return
		}
	} else {
		g, err := p.DB.Group(in.GroupID)
		if err != nil {
			writeErr(rw, http.StatusNotFound, "DNS group is unavailable")
			return
		}
		dns := config.DefaultDNS()
		if err := p.DB.GetJSON(config.KeyDNS, &dns); err != nil {
			writeErr(rw, http.StatusInternalServerError, "could not read the global bypass list")
			return
		}
		if subscriptionFilter(dns.GlobalBypassDomains, g.ExcludeDomains, p.geoSite()).Match(domain) != 0 {
			writeErr(rw, http.StatusConflict, "the domain matches a direct bypass rule")
			return
		}
		domains := g.Domains
		if !slices.Contains(domains, domain) {
			domains = append(slices.Clone(g.Domains), domain)
		}
		if err := p.saveSubscription(r.Context(), g, dns.GlobalBypassDomains, domains, data); err != nil {
			writeErr(rw, http.StatusConflict, "the DNS group changed; try again")
			return
		}
		p.Rebuild()
		w.audit(r, "change", "Suggested domain added to DNS group", g.Name+": "+domain, "ok")
	}
	writeJSON(rw, map[string]bool{"ok": true})
}

const defaultDualVantageMaxBacklog = 16

var errDualVantageBusy = errors.New("dual-vantage probe queue is full")

type dualVantageFlight struct {
	done     chan struct{}
	cancel   context.CancelFunc
	deadline time.Time
	waiters  int
	res      probe.DualVantageResult
	err      error
}

type dualVantageRuntime struct {
	cache      *probe.DualVantageCache
	sem        chan struct{}
	maxBacklog int
	nodesFn    func() ([]*store.Node, error)
	probeFn    func(ctx context.Context, n *store.Node, domain string) (probe.DomainProbeResult, error)
	nowFn      func() time.Time

	mu              sync.Mutex
	flights         map[string]*dualVantageFlight
	inFlightFlights int
	totalWaiters    int
}

var dualVantageStates sync.Map // *Panel -> *dualVantageRuntime

func dualVantageStateFor(p *Panel) *dualVantageRuntime {
	if p == nil {
		return &dualVantageRuntime{
			cache:      probe.NewDualVantageCache(probe.DefaultDualVantageCacheMaxEntries, probe.DefaultDualVantageCacheTTL),
			sem:        make(chan struct{}, probe.DefaultDualVantageMaxConcurrency),
			maxBacklog: defaultDualVantageMaxBacklog,
			nowFn:      time.Now,
			flights:    make(map[string]*dualVantageFlight),
		}
	}
	if v, ok := dualVantageStates.Load(p); ok {
		return v.(*dualVantageRuntime)
	}
	rt := &dualVantageRuntime{
		cache:      probe.NewDualVantageCache(probe.DefaultDualVantageCacheMaxEntries, probe.DefaultDualVantageCacheTTL),
		sem:        make(chan struct{}, probe.DefaultDualVantageMaxConcurrency),
		maxBacklog: defaultDualVantageMaxBacklog,
		nowFn:      time.Now,
		flights:    make(map[string]*dualVantageFlight),
	}
	actual, _ := dualVantageStates.LoadOrStore(p, rt)
	return actual.(*dualVantageRuntime)
}

func (rt *dualVantageRuntime) backlogLimit() int {
	if rt != nil && rt.maxBacklog > 0 {
		return rt.maxBacklog
	}
	return defaultDualVantageMaxBacklog
}

func (rt *dualVantageRuntime) waiterLimit() int {
	return max(rt.backlogLimit()*4, defaultDualVantageMaxBacklog*4)
}

func (rt *dualVantageRuntime) now() time.Time {
	if rt != nil && rt.nowFn != nil {
		return rt.nowFn().UTC()
	}
	return time.Now().UTC()
}

// SetCachedDualVantage stores a dual-vantage classification in the panel's bounded cache.
func (p *Panel) SetCachedDualVantage(res probe.DualVantageResult, now time.Time) {
	if p == nil {
		return
	}
	dualVantageStateFor(p).cache.Set(res, now)
}

// CachedDualVantageSnapshot returns all non-expired cached dual-vantage classifications.
func (p *Panel) CachedDualVantageSnapshot(now time.Time) map[string]probe.DualVantageResult {
	if p == nil {
		return map[string]probe.DualVantageResult{}
	}
	return dualVantageStateFor(p).cache.Snapshot(now)
}

// CachedDualVantageFor returns cached dual-vantage classifications for the requested domains
// without issuing any database queries.
func (p *Panel) CachedDualVantageFor(domains []string, now time.Time) map[string]probe.DualVantageResult {
	if p == nil || len(domains) == 0 {
		return nil
	}
	return dualVantageStateFor(p).cache.GetMany(domains, now)
}

// selectStrictDualVantageNodes picks an enabled Iran node and an enabled non-Iran Foreign node
// without fabricating or falling back to a non-Iran local node.
func (p *Panel) selectStrictDualVantageNodes(s DiscoverySettings) (irNode, foreignNode *store.Node, err error) {
	rt := dualVantageStateFor(p)
	var nodes []*store.Node
	if rt.nodesFn != nil {
		nodes, err = rt.nodesFn()
		if err != nil {
			return nil, nil, fmt.Errorf("load nodes: %w", err)
		}
	} else {
		if p == nil || p.DB == nil {
			return nil, nil, errors.New("panel database unavailable")
		}
		nodes, err = p.DB.Nodes()
		if err != nil {
			return nil, nil, fmt.Errorf("load nodes: %w", err)
		}
	}
	byID := make(map[int64]*store.Node, len(nodes))
	for _, n := range nodes {
		if n != nil {
			byID[n.ID] = n
		}
	}

	isEligible := func(n *store.Node) bool {
		return n != nil && n.Enabled && (n.Local || n.Joined)
	}

	if s.IRNodeID > 0 {
		if n := byID[s.IRNodeID]; isEligible(n) && strings.EqualFold(strings.TrimSpace(p.monitorCountry(n)), "IR") {
			irNode = n
		}
	}
	if irNode == nil {
		var fallbackIR *store.Node
		for _, n := range nodes {
			if !isEligible(n) {
				continue
			}
			if !strings.EqualFold(strings.TrimSpace(p.monitorCountry(n)), "IR") {
				continue
			}
			if p.isNodeOnline(n) {
				irNode = n
				break
			}
			if fallbackIR == nil {
				fallbackIR = n
			}
		}
		if irNode == nil {
			irNode = fallbackIR
		}
	}

	if s.ForeignNodeID > 0 {
		if n := byID[s.ForeignNodeID]; isEligible(n) && (irNode == nil || n.ID != irNode.ID) {
			cc := strings.ToUpper(strings.TrimSpace(p.monitorCountry(n)))
			if cc != "" && cc != "IR" {
				foreignNode = n
			}
		}
	}
	if foreignNode == nil {
		var fallbackForeign *store.Node
		for _, n := range nodes {
			if !isEligible(n) || (irNode != nil && n.ID == irNode.ID) {
				continue
			}
			cc := strings.ToUpper(strings.TrimSpace(p.monitorCountry(n)))
			if cc == "" || cc == "IR" {
				continue
			}
			if p.isNodeOnline(n) {
				foreignNode = n
				break
			}
			if fallbackForeign == nil {
				fallbackForeign = n
			}
		}
		if foreignNode == nil {
			foreignNode = fallbackForeign
		}
	}

	return irNode, foreignNode, nil
}

// RunDualVantageCheck probes rawDomain from an enabled Iran node and an enabled Foreign node
// with bounded concurrency, bounded request backlog, single-flight coalescing per normalized
// domain, and a request deadline established before semaphore acquisition. If either vantage
// node is absent or a re-check fails, any previous cached result is overwritten with a fresh
// "unknown" classification so reloading never restores a stale bypass recommendation.
func (p *Panel) RunDualVantageCheck(ctx context.Context, rawDomain string, timeout time.Duration) (probe.DualVantageResult, error) {
	host, ok := probe.Domain(rawDomain)
	if !ok {
		return probe.DualVantageResult{}, errors.New("invalid domain name")
	}
	if timeout <= 0 {
		timeout = discoveryProbeTimeout
	}
	timeout = max(500*time.Millisecond, min(15*time.Second, timeout))
	if err := ctx.Err(); err != nil {
		return probe.DualVantageResult{}, err
	}

	rt := dualVantageStateFor(p)

	rt.mu.Lock()
	if rt.flights == nil {
		rt.flights = make(map[string]*dualVantageFlight)
	}
	flight, joined := rt.flights[host]
	if joined {
		if rt.totalWaiters >= rt.waiterLimit() {
			rt.mu.Unlock()
			return probe.DualVantageResult{}, errDualVantageBusy
		}
		flight.waiters++
		rt.totalWaiters++
		rt.mu.Unlock()
	} else {
		if rt.inFlightFlights >= rt.backlogLimit() || rt.totalWaiters >= rt.waiterLimit() {
			rt.mu.Unlock()
			return probe.DualVantageResult{}, errDualVantageBusy
		}
		// Establish the execution deadline BEFORE acquiring the concurrency semaphore.
		flightCtx, flightCancel := context.WithTimeout(context.Background(), timeout)
		flightDeadline, _ := flightCtx.Deadline()
		flight = &dualVantageFlight{
			done:     make(chan struct{}),
			cancel:   flightCancel,
			deadline: flightDeadline,
			waiters:  1,
		}
		rt.flights[host] = flight
		rt.inFlightFlights++
		rt.totalWaiters++
		rt.mu.Unlock()

		go func(f *dualVantageFlight) {
			defer flightCancel()
			res, err := p.executeDualVantageCheck(flightCtx, rt, host)
			rt.mu.Lock()
			f.res = res
			f.err = err
			if rt.flights[host] == f {
				delete(rt.flights, host)
			}
			rt.inFlightFlights--
			close(f.done)
			rt.mu.Unlock()
		}(flight)
	}

	// If a coalesced follower has a shorter requested timeout than the active flight's
	// deadline, enforce the follower's own wait deadline without aborting the shared flight.
	waitCtx := ctx
	var waitCancel context.CancelFunc
	if joined && time.Now().Add(timeout).Before(flight.deadline) {
		waitCtx, waitCancel = context.WithTimeout(ctx, timeout)
		defer waitCancel()
	}

	select {
	case <-flight.done:
		rt.mu.Lock()
		flight.waiters--
		rt.totalWaiters--
		rt.mu.Unlock()
		return flight.res.Clone(), flight.err
	case <-waitCtx.Done():
		rt.mu.Lock()
		flight.waiters--
		rt.totalWaiters--
		shouldCancel := flight.waiters == 0
		if shouldCancel && rt.flights[host] == flight {
			delete(rt.flights, host)
		}
		rt.mu.Unlock()
		if shouldCancel {
			flight.cancel()
		}
		return probe.DualVantageResult{}, waitCtx.Err()
	}
}

func (p *Panel) executeDualVantageCheck(probeCtx context.Context, rt *dualVantageRuntime, host string) (probe.DualVantageResult, error) {
	now := rt.now()

	s := p.loadDiscoverySettings()
	irNode, foreignNode, err := p.selectStrictDualVantageNodes(s)
	if err != nil {
		// Overwrite any previous cached classification so reloading never restores a stale bypass recommendation.
		rt.cache.Set(probe.DualVantageResult{
			Domain:         host,
			Classification: probe.DualVantageUnknown,
			Reason:         "probe_error",
			CheckedAt:      now.UnixMilli(),
		}, now)
		return probe.DualVantageResult{}, err
	}

	if irNode == nil || foreignNode == nil {
		res := probe.DualVantageResult{
			Domain:         host,
			Classification: probe.DualVantageUnknown,
			CheckedAt:      now.UnixMilli(),
		}
		switch {
		case irNode == nil && foreignNode == nil:
			res.Reason = "missing_both_vantages"
		case irNode == nil:
			res.Reason = "missing_iran_vantage"
			fid := foreignNode.ID
			res.ForeignNodeID = &fid
		default:
			res.Reason = "missing_foreign_vantage"
			irid := irNode.ID
			res.IranNodeID = &irid
		}
		rt.cache.Set(res, now)
		return res, nil
	}

	select {
	case rt.sem <- struct{}{}:
		defer func() { <-rt.sem }()
	case <-probeCtx.Done():
		return probe.DualVantageResult{}, probeCtx.Err()
	}

	runProbe := func(n *store.Node) (probe.DomainProbeResult, error) {
		if rt.probeFn != nil {
			return rt.probeFn(probeCtx, n, host)
		}
		return p.probeFromNode(probeCtx, n, host)
	}

	var (
		irRes, foreignRes probe.DomainProbeResult
		irErr, foreignErr error
		wg                sync.WaitGroup
	)
	wg.Add(2)
	go func() {
		defer wg.Done()
		irRes, irErr = runProbe(irNode)
	}()
	go func() {
		defer wg.Done()
		foreignRes, foreignErr = runProbe(foreignNode)
	}()
	wg.Wait()

	if irErr != nil && irRes.Err == "" {
		irRes.Err = irErr.Error()
	}
	if foreignErr != nil && foreignRes.Err == "" {
		foreignRes.Err = foreignErr.Error()
	}
	irID := irNode.ID
	foreignID := foreignNode.ID
	irRes.NodeID = &irID
	foreignRes.NodeID = &foreignID

	checkedAt := rt.now()
	res := probe.ClassifyDualVantage(host, &irRes, &foreignRes, checkedAt)
	rt.cache.Set(res, checkedAt)
	return res, nil
}

func (w *webServer) dualVantageRoutes() []route {
	return []route{
		{
			Method: "GET", Path: "/probes/dual-vantage", Group: "Monitoring",
			Title:   "List cached dual-vantage reachability classifications",
			Auth:    "admin",
			Returns: `{"items":{}}`,
			h:       w.probesDualVantageGet,
		},
		{
			Method: "POST", Path: "/probes/dual-vantage", Group: "Monitoring",
			Title:  "Run a dual-vantage reachability classification",
			Auth:   "admin",
			Params: []param{p("domain", "body", "string", true, "domain name to classify"), p("timeout_ms", "body", "integer", false, "probe timeout in milliseconds (500 to 15000, default 5000)")},
			Body:   `{"domain":"example.com"}`,
			h:      w.probesDualVantagePost,
		},
	}
}

func (w *webServer) probesDualVantageGet(rw http.ResponseWriter, r *http.Request) {
	if a := reqAdmin(r); a != nil && !isSuperadmin(a) {
		writeErr(rw, http.StatusForbidden, "superadmin access required")
		return
	}
	rt := dualVantageStateFor(w.p)
	items := w.p.CachedDualVantageSnapshot(rt.now())
	writeJSON(rw, map[string]any{"items": items})
}

func (w *webServer) probesDualVantagePost(rw http.ResponseWriter, r *http.Request) {
	if a := reqAdmin(r); a != nil && !isSuperadmin(a) {
		writeErr(rw, http.StatusForbidden, "superadmin access required")
		return
	}
	var req struct {
		Domain    string `json:"domain"`
		TimeoutMS int    `json:"timeout_ms"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(rw, http.StatusBadRequest, "invalid dual-vantage probe request")
		return
	}
	if _, ok := probe.Domain(req.Domain); !ok {
		writeErr(rw, http.StatusBadRequest, "invalid domain name")
		return
	}
	if req.TimeoutMS < 0 || req.TimeoutMS > 30000 {
		writeErr(rw, http.StatusBadRequest, "timeout_ms must be between 0 and 30000")
		return
	}
	timeout := discoveryProbeTimeout
	if req.TimeoutMS > 0 {
		timeout = time.Duration(req.TimeoutMS) * time.Millisecond
	}
	res, err := w.p.RunDualVantageCheck(r.Context(), req.Domain, timeout)
	if err != nil {
		if errors.Is(err, errDualVantageBusy) {
			rw.Header().Set("Retry-After", "1")
			writeErr(rw, http.StatusTooManyRequests, "too many concurrent dual-vantage probes; try again shortly")
			return
		}
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
			writeErr(rw, http.StatusGatewayTimeout, "dual-vantage probe timed out")
			return
		}
		writeErr(rw, http.StatusInternalServerError, "could not run dual-vantage probe")
		return
	}
	writeJSON(rw, res)
}
