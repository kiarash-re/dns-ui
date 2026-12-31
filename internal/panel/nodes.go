package panel

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/engine"
	"github.com/Sir-MmD/dns-ui/internal/logs"
	"github.com/Sir-MmD/dns-ui/internal/node"
	"github.com/Sir-MmD/dns-ui/internal/store"
	"github.com/Sir-MmD/dns-ui/internal/webhook"
	"github.com/Sir-MmD/dns-ui/internal/xray"
)

// Live is what the panel knows about a node right now (not stored).
type Live struct {
	HealthState     string               `json:"health_state"`
	Reachable       bool                 `json:"reachable"`
	APIResponsive   bool                 `json:"api_responsive"`
	AuthOK          bool                 `json:"auth_ok"`
	TrafficEligible bool                 `json:"traffic_eligible"`
	LastHealthOK    int64                `json:"last_health_ok,omitempty"`
	LastSyncOK      int64                `json:"last_sync_ok,omitempty"`
	LastPollOK      int64                `json:"last_poll_ok,omitempty"`
	SyncError       string               `json:"sync_error,omitempty"`
	SyncRetryCount  int                  `json:"sync_retry_count,omitempty"`
	NextSyncRetryAt int64                `json:"next_sync_retry_at,omitempty"`
	HealthError     string               `json:"health_error,omitempty"`
	PollError       string               `json:"poll_error,omitempty"`
	Status          string               `json:"status"` // ok, warn, down, pending (not joined), off
	LastSeen        int64                `json:"last_seen"`
	Latency         float64              `json:"latency_ms"`
	Error           string               `json:"error,omitempty"`
	Version         string               `json:"version,omitempty"`
	Started         int64                `json:"started,omitempty"`
	Addrs           []string             `json:"addrs,omitempty"`
	Open            int64                `json:"open"`
	L4Maps          int                  `json:"l4_maps"`
	Spark           []int64              `json:"spark"` // bytes per 30 s, oldest first
	Synced          bool                 `json:"synced"`
	Updating        bool                 `json:"updating,omitempty"`     // moving to the panel's version right now
	UpdErr          string               `json:"update_error,omitempty"` // the last update attempt failed with this
	Docker          bool                 `json:"docker,omitempty"`       // runs in the Docker image: updated by pulling it
	Xray            *xray.Status         `json:"xray,omitempty"`
	Sys             *node.SysStats       `json:"sys,omitempty"`
	GeoVersion      string               `json:"geo_version,omitempty"`
	DNSRunning      bool                 `json:"dns_running,omitempty"`
	DNSTotal        int64                `json:"dns_total,omitempty"`
	DesiredConfig   *node.ConfigRevision `json:"desired_config,omitempty"`
	AppliedConfig   *node.ConfigRevision `json:"applied_config,omitempty"`
	DurableConfig   *node.ConfigRevision `json:"durable_config,omitempty"`
	ConfigDegraded  bool                 `json:"config_degraded,omitempty"`
	ConfigSaveErr   string               `json:"config_save_error,omitempty"`

	DNSDiagnosticsSupported bool     `json:"dns_diagnostics_supported,omitempty"`
	AppliedDNSUpstreams     []string `json:"applied_dns_upstreams,omitempty"`
	AppliedEngineUpstreams  []string `json:"applied_engine_upstreams,omitempty"`
}

type remoteNode struct {
	syncGate        chan struct{} // serializes scheduled and manual configuration writes
	mu              sync.Mutex
	id              int64
	name            string
	host            string
	port            int
	mgmtMode        string
	mgmtXrayTag     string
	mgmtGRESig      string
	xrayGen         int64
	client          *node.Client
	cfg             engine.Config
	pushed          int64
	pushedClients   int64
	clientDelta     engine.ClientDelta
	seq             int64
	lastSeen        time.Time
	since           time.Time // when the panel started watching it: a node down from the start counts from here
	latency         time.Duration
	hello           node.Hello
	err             string
	settings        store.NodeMgmtSettings
	healthBusy      bool
	pollBusy        bool
	syncBusy        bool
	nextHealth      time.Time
	nextPoll        time.Time
	lastSyncOK      time.Time
	lastPollOK      time.Time
	nextSyncRetryAt time.Time
	reachable       bool
	apiResponsive   bool
	authOK          bool
	authFailed      bool
	trafficEligible bool
	drain           bool
	syncErr         string
	healthErr       string
	pollErr         string
	syncRetryCount  int
	open            int64
	maps            int
	spark           sparkline
	wasDown         bool
	unhealthy       bool
	seenOnce        bool

	syncPendingSince time.Time
	recovering       bool
	recoveryFirstOK  time.Time

	renewTry time.Time // last certificate renewal attempt
	updTry   time.Time // last update to the panel's version (see nodeupdate.go)
	updating bool
	updErr   string
}

func newRemoteNode(id int64) *remoteNode {
	return &remoteNode{id: id, since: time.Now(), settings: store.Node{}.EffectiveMgmtSettings(), syncGate: make(chan struct{}, 1)}
}

func (r *remoteNode) lockSync(ctx context.Context) error {
	select {
	case r.syncGate <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (r *remoteNode) unlockSync() { <-r.syncGate }

func (r *remoteNode) desiredConfig() node.ConfigRevision {
	return node.ConfigRevision{Version: r.cfg.Version, ClientRevision: r.cfg.ClientRevision}
}

func (r *remoteNode) appliedConfig() (rev node.ConfigRevision, tracksClients bool) {
	if cs := r.hello.ConfigStatus; cs != nil {
		return cs.Applied, true
	}
	return node.ConfigRevision{Version: r.hello.Config, ClientRevision: r.hello.ClientRevision}, r.hello.ClientDeltas
}

func (r *remoteNode) durableConfig() (rev node.ConfigRevision, known bool) {
	if cs := r.hello.ConfigStatus; cs != nil {
		return cs.Durable, true
	}
	return node.ConfigRevision{}, false
}

func (r *remoteNode) configDegraded() bool {
	return r.hello.ConfigStatus != nil && r.hello.ConfigStatus.Degraded
}

func (r *remoteNode) configSaveErr() string {
	if r.hello.ConfigStatus != nil {
		return r.hello.ConfigStatus.SaveErr
	}
	return ""
}

func (r *remoteNode) hasConfigError() bool {
	if r.err != "" || r.hello.Errors != "" {
		return true
	}
	if cs := r.hello.ConfigStatus; cs != nil {
		return cs.Degraded || cs.ApplyErr != "" || cs.SaveErr != ""
	}
	return false
}

// synced is called with r.mu held. The node must confirm the same config we sent.
func (r *remoteNode) synced() bool {
	if r.cfg.Version == 0 || r.pushed != r.cfg.Version || r.pushedClients != r.cfg.ClientRevision {
		return false
	}
	if r.hasConfigError() || r.syncErr != "" {
		return false
	}
	applied, tracksClients := r.appliedConfig()
	if applied.Version != r.cfg.Version || (tracksClients && applied.ClientRevision != r.cfg.ClientRevision) {
		return false
	}
	if durable, known := r.durableConfig(); known {
		if durable.Version != r.cfg.Version || durable.ClientRevision != r.cfg.ClientRevision {
			return false
		}
	}
	return true
}

// configApplied runs with r.mu held. Changes queued while the request was in flight remain pending.
func (r *remoteNode) configApplied(cfg engine.Config) {
	r.pushed, r.pushedClients = cfg.Version, cfg.ClientRevision
	if r.cfg.Version == cfg.Version && r.cfg.ClientRevision == cfg.ClientRevision {
		r.clientDelta = engine.ClientDelta{}
	}
}

func (r *remoteNode) observeHello(hello node.Hello) {
	helloErr := hello.Errors
	if helloErr == "" && hello.ConfigStatus != nil {
		if hello.ConfigStatus.ApplyErr != "" && hello.ConfigStatus.SaveErr != "" {
			helloErr = hello.ConfigStatus.ApplyErr + "; " + hello.ConfigStatus.SaveErr
		} else {
			helloErr = cmp.Or(hello.ConfigStatus.ApplyErr, hello.ConfigStatus.SaveErr)
		}
	}
	var drifted bool
	if cs := hello.ConfigStatus; cs != nil {
		appliedMatch := cs.Applied.Version == r.pushed && cs.Applied.ClientRevision == r.pushedClients
		durableMatch := cs.Durable.Version == r.pushed && cs.Durable.ClientRevision == r.pushedClients
		drifted = !appliedMatch || !durableMatch || cs.Degraded
	} else {
		drifted = hello.Config != r.pushed || (hello.ClientDeltas && hello.ClientRevision != r.pushedClients)
	}
	if r.seenOnce && (r.hello.Started != hello.Started || r.hello.Version != hello.Version) {
		// An older binary may have persisted the same config version without the new fields.
		r.lastSyncOK = time.Time{}
		r.pushed = 0
		r.pushedClients = 0
	} else if drifted && (helloErr == "" || r.pushed != 0) {
		r.pushed = 0
		r.pushedClients = 0
	}
	r.hello, r.err = hello, helloErr
}

const (
	nodeHealthyAge = 12 * time.Second
	recoveryMinGap = 2 * time.Second
)

// Require two spaced health checks after losing a serving node. Config pushes
// can trigger immediate Hello requests, which must not bypass the hold.
func (r *remoteNode) confirmRecovery(now time.Time) {
	if !r.recovering {
		return
	}
	if r.recoveryFirstOK.IsZero() || now.Sub(r.recoveryFirstOK) >= nodeHealthyAge {
		r.recoveryFirstOK = now
	}
	if now.Sub(r.recoveryFirstOK) >= recoveryMinGap {
		r.recovering = false
		r.recoveryFirstOK = time.Time{}
		return
	}
	if deadline := r.recoveryFirstOK.Add(recoveryMinGap); r.nextHealth.After(deadline) {
		r.nextHealth = deadline
	}
}

// A queued write or its confirmation is normal. Bound the grace period so
// repeated writes cannot hide a peer that never confirms the new revision.
func (r *remoteNode) syncing() bool {
	if r.cfg.Version == 0 || r.syncPendingSince.IsZero() {
		return false
	}
	if cs := r.hello.ConfigStatus; cs != nil && cs.Durable != cs.Applied {
		return false
	}
	timeout := time.Duration(r.settings.ConfigSyncTimeoutMS) * time.Millisecond
	return time.Since(r.syncPendingSince) < timeout+nodeHealthyAge
}

type sparkline struct {
	vals  []int64
	cur   int64
	start time.Time
}

func (s *sparkline) add(n int64) {
	if s.start.IsZero() {
		s.start = time.Now()
	}
	for time.Since(s.start) >= 30*time.Second {
		s.vals = append(s.vals, s.cur)
		if len(s.vals) > 40 {
			s.vals = s.vals[len(s.vals)-40:]
		}
		s.cur = 0
		s.start = s.start.Add(30 * time.Second)
		if time.Since(s.start) > 30*time.Minute {
			s.start = time.Now()
		}
	}
	s.cur += n
}

func (s *sparkline) get() []int64 {
	out := append([]int64{}, s.vals...)
	return append(out, s.cur)
}

type configSyncJob struct {
	ctx  context.Context
	node *remoteNode
}

type nodeManager struct {
	p           *Panel
	mu          sync.Mutex
	remote      map[int64]*remoteNode
	edgeQueries atomic.Int64
	// Scheduled workers and manual requests share the same network budget.
	syncSlots   chan struct{}
	syncMu      sync.Mutex
	syncQueue   []configSyncJob
	syncWorkers int
	syncWG      sync.WaitGroup
	syncClosed  bool

	// one node update at a time (nodeupdate.go)
	updMu      sync.Mutex
	updRunning bool
	updLast    time.Time
	local      struct {
		sync.Mutex
		spark sparkline
		open  int64
		maps  int
	}
}

func newNodeManager(p *Panel) *nodeManager {
	return &nodeManager{p: p, remote: map[int64]*remoteNode{}, syncSlots: make(chan struct{}, 8)}
}

// hasDNSNode checks whether a remote node is authorized for DNS relay from in-memory state.
// Returns known=false if the node manager has not built config for this node yet.
func (m *nodeManager) hasDNSNode(id int64) (authorized bool, known bool) {
	if m == nil {
		return false, false
	}
	m.mu.Lock()
	r := m.remote[id]
	m.mu.Unlock()
	if r == nil {
		return false, false
	}
	r.mu.Lock()
	ver := r.cfg.Version
	dnsOn := r.cfg.DNS != nil
	r.mu.Unlock()
	if ver == 0 {
		return false, false
	}
	return dnsOn, true
}

// sync creates or drops connections to match the node list.
func (m *nodeManager) sync(nodes []*store.Node) {
	m.mu.Lock()
	defer m.mu.Unlock()
	curXrayGen := m.p.xrayGen.Load()
	seen := map[int64]bool{}
	for _, n := range nodes {
		if n.Local || !n.Joined || !n.Enabled {
			continue
		}
		seen[n.ID] = true
		r := m.remote[n.ID]
		if r == nil {
			r = newRemoteNode(n.ID)
			m.remote[n.ID] = r
		}
		host := n.EffectiveMgmtAddr()
		port := n.EffectiveMgmtPort()
		mode := n.EffectiveMgmtMode()
		if mode == store.MgmtModeWatTunnel {
			host, port = "127.0.0.1", n.MgmtWT.LocalBindPort
		}
		tag := strings.TrimSpace(n.MgmtXrayTag)
		greSig := nodeGRESignature(n.MgmtGRE)
		r.mu.Lock()
		r.name = n.Name
		r.drain = n.Drain
		settings := n.EffectiveMgmtSettings()
		needsRebuild := r.settings != settings || r.client == nil || r.host != host || r.port != port ||
			r.mgmtMode != mode || r.mgmtXrayTag != tag || r.mgmtGRESig != greSig ||
			(mode == "xray" && r.xrayGen != curXrayGen)
		if needsRebuild {
			if r.client != nil {
				r.client.Close()
			}
			r.host, r.port = host, port
			r.mgmtMode, r.mgmtXrayTag, r.mgmtGRESig = mode, tag, greSig
			r.xrayGen = curXrayGen
			if mode == store.MgmtModeGRE4 || mode == store.MgmtModeGRE6 {
				nodeCopy := *n
				// Reserve synchronously so a queued repair cannot race a later disconnect.
				if unlock, ok := m.p.tryLockNodeGRE(n.ID); ok {
					go func() {
						defer unlock()
						cfg := nodeCopy.MgmtGRE.Normalize(nodeCopy.ID)
						if nodeCopy.Enabled && !nodeCopy.Local && cfg.Validate() == nil {
							m.p.ensurePanelGRELocked(&nodeCopy, cfg)
						}
					}()
				}
			}
			r.client = m.p.managementClient(n, mode)
			r.settings = settings
			r.since = time.Now()
			r.syncPendingSince = r.since
			r.recovering, r.recoveryFirstOK = false, time.Time{}
			r.unhealthy = false
			r.nextHealth, r.nextPoll, r.lastSeen, r.lastSyncOK, r.lastPollOK = time.Time{}, time.Time{}, time.Time{}, time.Time{}, time.Time{}
			r.reachable, r.apiResponsive, r.authOK, r.authFailed, r.seenOnce = false, false, false, false, false
			r.hello = node.Hello{}
			r.healthErr, r.syncErr, r.pollErr, r.err = "", "", "", ""
			r.resetRetry()
			r.pushed = 0
			r.pushedClients = 0
		}
		m.transition(r)
		r.mu.Unlock()
	}
	for id, r := range m.remote {
		if !seen[id] {
			r.mu.Lock()
			if r.client != nil {
				r.client.Close()
				r.client = nil
			}
			r.mu.Unlock()
			delete(m.remote, id)
		}
	}
}

func nodeGRESignature(cfg store.NodeGREConfig) string {
	return fmt.Sprintf("%s|%s|%s|%s|%s|%s|%d|%d|%d|%d|%d",
		cfg.Mode, cfg.Interface, cfg.PanelOuterIP, cfg.NodeOuterIP,
		cfg.PanelInnerIP, cfg.NodeInnerIP, cfg.PrefixLen, cfg.MTU, cfg.TTL, cfg.Key, cfg.MSS)
}

func (p *Panel) managementClient(n *store.Node, mode string) *node.Client {
	id := n.ID
	var dial node.DialFunc
	var host string
	port := n.EffectiveMgmtPort()
	mode = strings.ToLower(strings.TrimSpace(mode))
	switch mode {
	case store.MgmtModeWatTunnel:
		// Only the socket address changes. TLS still pins node-<id> and its current serial.
		host, port = "127.0.0.1", n.MgmtWT.LocalBindPort
	case store.MgmtModeGRE4, store.MgmtModeGRE6:
		host = strings.TrimSpace(n.MgmtGRE.NodeInnerIP)
		if host == "" {
			host = n.EffectiveMgmtAddr()
		}
		if p.greProbeDial != nil {
			dial = p.greProbeDial
		}
	case store.MgmtModeXray:
		host = strings.TrimSpace(n.MgmtAddr)
		if host == "" {
			host = strings.TrimSpace(n.Addr)
		}
		tag := strings.TrimSpace(n.MgmtXrayTag)
		dial = func(ctx context.Context, _ string, addr string) (net.Conn, error) {
			return p.dialManagementViaXray(ctx, tag, addr)
		}
	default: // "direct"
		host = strings.TrimSpace(n.MgmtAddr)
		if host == "" {
			host = strings.TrimSpace(n.Addr)
		}
	}
	o := n.EffectiveMgmtSettings()
	return node.NewClientWithOptions(id, host, port, p.CA, func(serial string) bool {
		return p.greCertOK(id, serial)
	}, dial, node.ClientOptions{
		ModeLabel:         mode,
		Protocol:          o.Protocol,
		ConnectTimeout:    time.Duration(o.ConnectTimeoutMS) * time.Millisecond,
		RequestTimeout:    time.Duration(o.RequestTimeoutMS) * time.Millisecond,
		ConfigSyncTimeout: time.Duration(o.ConfigSyncTimeoutMS) * time.Millisecond,
		KeepAlive:         time.Duration(o.KeepAliveSec) * time.Second,
		IdleConnTimeout:   time.Duration(o.IdleConnTimeoutSec) * time.Second,
	})
}

func (p *Panel) dialManagementViaXray(ctx context.Context, tag, targetAddr string) (net.Conn, error) {
	if p.mgmtXrayDial != nil {
		return p.mgmtXrayDial(ctx, tag, targetAddr)
	}
	if p.Xray == nil {
		return nil, errors.New("panel xray is not available")
	}
	return p.Xray.Dial(ctx, tag, targetAddr)
}

func (p *Panel) notifyXrayChanged() {
	p.xrayGen.Add(1)
	if p.nodes == nil || p.DB == nil {
		return
	}
	nodes, err := p.DB.Nodes()
	if err != nil {
		return
	}
	p.nodes.sync(nodes)
}

func (m *nodeManager) setConfig(n *store.Node, cfg engine.Config) int64 {
	m.mu.Lock()
	r := m.remote[n.ID]
	if r == nil {
		r = newRemoteNode(n.ID)
		m.remote[n.ID] = r
	}
	m.mu.Unlock()
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.cfg.Version > 0 && sameNodeConfig(r.cfg, cfg) {
		// Preserve pending writes and retry backoff through unrelated rebuilds.
		return r.cfg.Version
	}
	r.resetRetry()
	if r.syncPendingSince.IsZero() {
		r.syncPendingSince = time.Now()
	}
	r.cfg = cfg
	r.clientDelta = engine.ClientDelta{}
	return cfg.Version
}

func (m *nodeManager) get(id int64) *remoteNode {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.remote[id]
}

func (m *nodeManager) isUp(n *store.Node) bool {
	if n == nil || !n.Enabled || n.Drain {
		return false
	}
	if n.Local {
		return true
	}
	if !n.Joined {
		return false
	}
	r := m.get(n.ID)
	if r == nil {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.eligible()
}

func (r *remoteNode) eligible() bool {
	applied, _ := r.appliedConfig()
	if r.drain || r.recovering || !r.reachable || !r.authOK || r.unhealthy || applied.Version == 0 || r.syncErr != "" || r.hasConfigError() {
		return false
	}
	if r.lastSeen.IsZero() {
		return time.Since(r.since) < 15*time.Second && r.synced()
	}
	return time.Since(r.lastSeen) < nodeHealthyAge && (r.synced() || (!r.lastSyncOK.IsZero() && r.syncRetryCount == 0))
}

// transition runs under r.mu, including on timer expiry without a response.
func (m *nodeManager) transition(r *remoteNode) {
	if (r.trafficEligible || r.recovering) && !r.lastSeen.IsZero() &&
		(r.unhealthy || !r.authOK || time.Since(r.lastSeen) >= nodeHealthyAge) {
		r.recovering, r.recoveryFirstOK = true, time.Time{}
	}
	if up := r.eligible(); up != r.trafficEligible {
		r.trafficEligible = up
		go m.p.Rebuild()
	}
}

func (m *nodeManager) run(ctx context.Context) {
	defer m.sync(nil)
	defer m.stopConfigSync()
	t := time.NewTicker(time.Second)
	local := time.NewTicker(3 * time.Second)
	greReconcile := time.NewTicker(30 * time.Second)
	defer greReconcile.Stop()
	defer local.Stop()
	defer t.Stop()
	var greBusy atomic.Bool
	for {
		select {
		case <-ctx.Done():
			return
		case <-greReconcile.C:
			if greBusy.CompareAndSwap(false, true) {
				go func() {
					defer greBusy.Store(false)
					m.p.reconcilePanelGRE(ctx)
				}()
			}
			continue
		case <-local.C:
			m.collectLocal()
			m.p.m.sample(m.p.DNS.Total()+m.edgeQueries.Load(), m.p.proxiedShare(30*time.Second))
			continue
		case now := <-t.C:
			m.mu.Lock()
			list := make([]*remoteNode, 0, len(m.remote))
			for _, r := range m.remote {
				list = append(list, r)
			}
			m.mu.Unlock()
			for _, r := range list {
				m.tick(ctx, r, now)
			}
		}
	}
}

func (m *nodeManager) collectLocal() {
	local, err := m.p.DB.LocalNode()
	if err != nil {
		return
	}
	st := m.p.Engine.Stats()
	m.local.Lock()
	m.local.spark.add(st.L7Up + st.L7Down + st.L4Up + st.L4Down)
	m.local.open = st.Open
	m.local.maps = st.L4Maps
	m.local.Unlock()
	m.p.ingestStats(local.ID, st)
}

func (m *nodeManager) tick(ctx context.Context, r *remoteNode, now time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	c := r.client
	if c == nil || ctx.Err() != nil {
		return
	}
	ref := r.lastSeen
	if ref.IsZero() {
		ref = r.since
	}
	if now.Sub(ref) > 60*time.Second && !r.wasDown && (r.healthErr != "" || r.healthBusy) {
		r.wasDown = true
		go m.down(r.id, r.name, cmp.Or(r.healthErr, "health check timed out"))
	}
	m.transition(r)
	// A long monitoring interval must not make a serving node oscillate in
	// and out of routing. Confirm it before the 12-second traffic lease expires.
	refresh := r.trafficEligible && now.Sub(r.lastSeen) >= nodeHealthyAge-3*time.Second
	if !r.healthBusy && (refresh || !now.Before(r.nextHealth)) {
		r.healthBusy = true
		r.nextHealth = now.Add(time.Duration(r.settings.HealthIntervalSec) * time.Second)
		go m.health(ctx, r, c)
	}
	if !r.reachable || !r.authOK || r.lastSeen.IsZero() {
		return
	}
	if !r.pollBusy && !now.Before(r.nextPoll) {
		r.pollBusy = true
		r.nextPoll = now.Add(time.Duration(r.settings.PollIntervalSec) * time.Second)
		go m.poll(ctx, r, c, r.seq)
	}
	if !r.syncBusy && r.needsSync() && !now.Before(r.nextSyncRetryAt) {
		if r.syncPendingSince.IsZero() {
			r.syncPendingSince = time.Now()
		}
		m.scheduleConfigSync(ctx, r)
	}
}

// Called with r.mu held. Keep one reference per pending node, so later
// deltas coalesce in r.cfg without copying configs or blocking the tick loop.
func (m *nodeManager) scheduleConfigSync(ctx context.Context, r *remoteNode) {
	m.syncMu.Lock()
	defer m.syncMu.Unlock()
	if m.syncClosed || ctx.Err() != nil {
		return
	}
	r.syncBusy = true
	m.syncQueue = append(m.syncQueue, configSyncJob{ctx, r})
	if m.syncWorkers < cap(m.syncSlots) {
		m.syncWorkers++
		m.syncWG.Go(m.configSyncWorker)
	}
}

func (m *nodeManager) configSyncWorker() {
	for {
		m.syncMu.Lock()
		if len(m.syncQueue) == 0 {
			m.syncWorkers--
			m.syncMu.Unlock()
			return
		}
		job := m.syncQueue[0]
		m.syncQueue[0] = configSyncJob{}
		m.syncQueue = m.syncQueue[1:]
		m.syncMu.Unlock()

		r := job.node
		if job.ctx.Err() == nil {
			_ = m.sendConfig(job.ctx, r, false)
		}
		r.mu.Lock()
		r.syncBusy = false
		r.mu.Unlock()
	}
}

// A finishing health check can call tick concurrently with shutdown.
func (m *nodeManager) stopConfigSync() {
	m.syncMu.Lock()
	m.syncClosed = true
	m.syncMu.Unlock()
	m.syncWG.Wait()
}

func (m *nodeManager) down(id int64, name, msg string) {
	m.p.notify("node_down", "Node "+name+" is not answering: "+msg)
	m.p.emitWebhook(webhook.EventNodeDown, map[string]any{"node_id": id, "node": name, "error": msg})
}

func authError(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	msg := strings.ToLower(err.Error())
	if strings.Contains(msg, "handshake timeout") {
		return false
	}
	for _, key := range []string{"tls:", "x509", "certificate", "revoked", "not the panel", "http 401", "http 403"} {
		if strings.Contains(msg, key) {
			return true
		}
	}
	return false
}

// Only expose fixed error categories in diagnostics and notifications.
func failure(err error) string {
	switch {
	case err == nil:
		return ""
	case authError(err):
		return "authentication failed"
	case errors.Is(err, context.DeadlineExceeded):
		return "request timed out"
	case node.IsConnErr(err):
		return "connection failed"
	default:
		return "node request failed"
	}
}

func (m *nodeManager) health(ctx context.Context, r *remoteNode, c *node.Client) {
	start := time.Now()
	h, err := c.Hello(ctx)
	r.mu.Lock()
	r.healthBusy = false
	if r.client != c || ctx.Err() != nil {
		r.mu.Unlock()
		return
	}
	r.healthErr = failure(err)
	if err != nil {
		r.authFailed = authError(err)
		r.authOK = r.authOK && !r.authFailed
		r.reachable = r.authFailed || !node.IsConnErr(err)
		r.apiResponsive = false
		r.unhealthy = true
		m.transition(r)
		r.mu.Unlock()
		return
	}
	previous := r.hello.Xray
	wasSupported := supportsWT(r.hello)
	r.unhealthy, r.authFailed = false, false
	r.reachable, r.apiResponsive, r.authOK = true, true, true
	r.lastSeen = time.Now()
	r.confirmRecovery(r.lastSeen)
	back, name := r.wasDown && !r.recovering, r.name
	if back {
		r.wasDown = false
	}
	r.latency = time.Since(start)
	// A hello started before a successful write can report the previous revision.
	if !start.Before(r.lastSyncOK) {
		r.observeHello(h)
		if r.synced() {
			r.syncPendingSince = time.Time{}
		}
	}
	r.seenOnce = true
	changedWT := wasSupported != supportsWT(r.hello)
	m.transition(r)
	r.mu.Unlock()
	if changedWT {
		m.p.Rebuild()
	}
	m.tick(ctx, r, time.Now())
	if back {
		m.p.notify("node_back_online", "Node "+name+" is back online")
		m.p.emitWebhook(webhook.EventNodeBackOnline, map[string]any{"node_id": r.id, "node": name})
	}
	if previous != nil && previous.Running && previous.ActiveTag != "" && h.Xray != nil && h.Xray.Running && h.Xray.ActiveTag != "" && previous.ActiveTag != h.Xray.ActiveTag {
		m.p.emitWebhook(webhook.EventXrayFailover, map[string]any{"node_id": r.id, "node": name, "from": previous.ActiveTag, "to": h.Xray.ActiveTag})
	}
}

func (m *nodeManager) poll(ctx context.Context, r *remoteNode, c *node.Client, seq int64) {
	defer func() { r.mu.Lock(); r.pollBusy = false; r.mu.Unlock() }()
	poll, err := c.Poll(ctx, seq)
	r.mu.Lock()
	if r.client != c || ctx.Err() != nil {
		r.mu.Unlock()
		return
	}
	r.pollErr = failure(err)
	if err != nil {
		if authError(err) {
			r.authOK = false
			r.authFailed = true
			m.transition(r)
		}
		r.mu.Unlock()
		return
	}
	r.seq = poll.Seq
	r.lastPollOK = time.Now()
	r.open = poll.Stats.Open
	r.maps = poll.Stats.L4Maps
	r.spark.add(poll.Stats.L7Up + poll.Stats.L7Down + poll.Stats.L4Up + poll.Stats.L4Down)
	r.mu.Unlock()
	if m.p.DB == nil {
		return
	}
	if m.p.DNS != nil && len(poll.Leases) > 0 {
		m.p.DNS.Affinity.Merge(poll.Leases, time.Now())
	}
	m.p.ingestStats(r.id, poll.Stats)
	m.renewCert(ctx, r, c)
	m.syncVersion(r, poll.Hello.Version, poll.Hello.Arch, poll.Hello.Docker)
	for _, e := range poll.Events {
		if a, err := netip.ParseAddr(e.Client); err == nil {
			e.CC = m.p.Country(a)
		}
		e.NodeID = r.id
		m.p.Logs.AddConn(e)
	}
	if len(poll.Queries) > 0 {
		m.edgeQueries.Add(int64(len(poll.Queries)))
	}
	for _, q := range poll.Queries {
		if q.CC == "" {
			if a, err := netip.ParseAddr(q.Client); err == nil {
				q.CC = m.p.Country(a)
			}
		}
		q.ResolverID = r.id
		m.p.Logs.AddQuery(q)
	}
	// keep the stored info fresh for restarts of the panel
	if n, err := m.p.DB.Node(r.id); err == nil && time.Now().Unix()-n.Info.LastSeen > 60 {
		n.Info.Version, n.Info.Arch, n.Info.Addrs, n.Info.Started = poll.Hello.Version, poll.Hello.Arch, poll.Hello.Addrs, poll.Hello.Started
		n.Info.Docker = poll.Hello.Docker
		n.Info.LastSeen = time.Now().Unix()
		n.Info.Error = poll.Hello.Errors
		m.p.DB.SetNodeInfo(r.id, n.Info)
	}
}

func (m *nodeManager) mapL4(ctx context.Context, nodeID, groupID int64, client netip.Addr, name string) error {
	r := m.get(nodeID)
	if r == nil {
		return errors.New("node is not connected")
	}
	r.mu.Lock()
	c := r.client
	r.mu.Unlock()
	if c == nil {
		return errors.New("node is not connected")
	}
	return c.Map(ctx, node.MapRequest{Group: groupID, Client: client.String(), Name: name})
}

// live returns the live view of a node.
func (m *nodeManager) live(n *store.Node) Live {
	if n.Local {
		m.local.Lock()
		defer m.local.Unlock()
		addrs := []string{}
		for _, a := range engine.LocalAddrs() {
			addrs = append(addrs, a.String())
		}
		var xst *xray.Status
		if m.p.Xray != nil {
			st := m.p.Xray.Status()
			xst = &st
		}
		var geoVer string
		if m.p.Geo != nil {
			if f := m.p.Geo.Get(); f != nil {
				geoVer = f.Version
			}
		}
		var dnsRunning bool
		var dnsTotal int64
		var dnsUpstreams, engineUpstreams []string
		if m.p.DNS != nil {
			dnsRunning, _, _ = m.p.DNS.Running()
			dnsTotal = m.p.DNS.Total()
			if r := m.p.DNS.Resolver(); dnsRunning && r != nil {
				dnsUpstreams = r.Upstreams()
			}
		}
		var localRev *node.ConfigRevision
		if m.p.Engine != nil {
			engineUpstreams = m.p.Engine.Upstreams()
			if cfg := m.p.Engine.Config(); cfg.Version > 0 {
				localRev = &node.ConfigRevision{Version: cfg.Version, ClientRevision: cfg.ClientRevision}
			}
		}
		return Live{Status: "ok", HealthState: "online", Reachable: true, APIResponsive: true, AuthOK: true, TrafficEligible: n.Enabled && !n.Drain, LastSeen: time.Now().Unix(), Version: versionString(), Started: m.p.Started.Unix(), Addrs: addrs,
			Open: m.local.open, L4Maps: m.local.maps, Spark: m.local.spark.get(), Synced: true, Docker: dockerImage(),
			Xray: xst, Sys: node.ReadSysStats(), GeoVersion: geoVer, DNSRunning: dnsRunning, DNSTotal: dnsTotal,
			DNSDiagnosticsSupported: true, AppliedDNSUpstreams: dnsUpstreams, AppliedEngineUpstreams: engineUpstreams,
			DesiredConfig: localRev, AppliedConfig: localRev, DurableConfig: localRev}
	}
	if !n.Enabled {
		return Live{Status: "off", HealthState: "off", Spark: []int64{}}
	}
	if !n.Joined {
		return Live{Status: "pending", HealthState: "pending", Spark: []int64{}}
	}
	r := m.get(n.ID)
	if r == nil {
		return Live{Status: "down", HealthState: "unreachable", Spark: []int64{}, Addrs: n.Info.Addrs, Version: n.Info.Version, LastSeen: n.Info.LastSeen, Docker: n.Info.Docker}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	l := Live{Version: r.hello.Version, Started: r.hello.Started, Addrs: r.hello.Addrs, Error: r.err, Open: r.open, L4Maps: r.maps,
		Spark: r.spark.get(), Synced: r.synced(), Latency: float64(r.latency.Microseconds()) / 1000,
		Updating: r.updating, UpdErr: r.updErr, Docker: r.hello.Docker || (r.hello.Version == "" && n.Info.Docker),
		Xray: r.hello.Xray, Sys: r.hello.Sys,
		GeoVersion: r.hello.GeoVersion, DNSRunning: r.hello.DNSRunning, DNSTotal: r.hello.DNSTotal,
		DNSDiagnosticsSupported: r.hello.DNSDiagnosticsSupported,
		AppliedDNSUpstreams:     slices.Clone(r.hello.AppliedDNSUpstreams),
		AppliedEngineUpstreams:  slices.Clone(r.hello.AppliedEngineUpstreams)}
	if l.Version == "" {
		l.Version, l.Addrs = n.Info.Version, n.Info.Addrs
	}
	if !r.lastSeen.IsZero() {
		l.LastSeen = r.lastSeen.Unix()
	} else {
		l.LastSeen = n.Info.LastSeen
	}
	l.Reachable, l.APIResponsive, l.AuthOK, l.TrafficEligible = r.reachable, r.apiResponsive, r.authOK, !n.Drain && r.eligible()
	l.LastHealthOK, l.LastPollOK, l.LastSyncOK = unixTime(r.lastSeen), unixTime(r.lastPollOK), unixTime(r.lastSyncOK)
	l.SyncError, l.HealthError, l.PollError = r.syncErr, r.healthErr, r.pollErr
	l.SyncRetryCount, l.NextSyncRetryAt = r.syncRetryCount, unixTime(r.nextSyncRetryAt)
	if r.cfg.Version > 0 {
		d := r.desiredConfig()
		l.DesiredConfig = &d
	}
	if applied, _ := r.appliedConfig(); applied.Version > 0 {
		a := applied
		l.AppliedConfig = &a
	}
	if durable, known := r.durableConfig(); known {
		du := durable
		l.DurableConfig = &du
	}
	l.ConfigDegraded = r.configDegraded()
	l.ConfigSaveErr = r.configSaveErr()
	if l.Error == "" {
		l.Error = cmp.Or(l.ConfigSaveErr, l.HealthError, l.SyncError, l.PollError)
		if l.Error == "" && l.ConfigDegraded {
			l.Error = "node configuration degraded"
		}
	}
	healthStale := max(nodeHealthyAge, time.Duration(r.settings.HealthIntervalSec)*time.Second+3*time.Second)
	l.Status = "warn"
	switch {
	case r.authFailed:
		l.HealthState = "auth_failed"
		l.Status = "down"
	case !r.seenOnce && time.Since(r.since) < 15*time.Second:
		l.HealthState = "connecting"
	case r.lastSeen.IsZero() || time.Since(r.lastSeen) >= healthStale:
		l.HealthState = "unreachable"
		l.Status = "down"
		l.Reachable = false
		l.APIResponsive = false
	case !r.reachable || !r.apiResponsive || !r.authOK:
		l.HealthState = "degraded"
	case r.hasConfigError():
		l.HealthState = "config_error"
	case r.syncErr != "":
		l.HealthState = "online_sync_failed"
	case r.pollErr != "" || time.Since(cmp.Or(r.lastPollOK, r.since)) > max(nodeHealthyAge, 2*time.Duration(r.settings.PollIntervalSec)*time.Second):
		l.HealthState = "degraded"
	case !l.Synced && !r.syncing():
		l.HealthState = "degraded"
	case r.recovering:
		l.HealthState = "recovering"
	case !l.Synced:
		l.HealthState = "syncing"
		if l.TrafficEligible {
			l.Status = "ok"
		}
	default:
		l.HealthState = "online"
		l.Status = "ok"
	}
	return l
}

func (m *nodeManager) clientFor(id int64) (*node.Client, error) {
	r := m.get(id)
	if r == nil {
		return nil, errors.New("node is not connected")
	}
	r.mu.Lock()
	c := r.client
	r.mu.Unlock()
	if c == nil {
		return nil, errors.New("node is not connected")
	}
	return c, nil
}

func (m *nodeManager) restart(ctx context.Context, id int64) error {
	c, err := m.clientFor(id)
	if err != nil {
		return err
	}
	return c.Restart(ctx)
}

func (m *nodeManager) xrayTest(ctx context.Context, nodeID int64, tag string) ([]xray.TestResult, error) {
	c, err := m.clientFor(nodeID)
	if err != nil {
		return nil, err
	}
	return c.XrayTest(ctx, tag)
}

func (m *nodeManager) xrayRestart(ctx context.Context, nodeID int64) error {
	c, err := m.clientFor(nodeID)
	if err != nil {
		return err
	}
	return c.XrayRestart(ctx)
}

func (m *nodeManager) xrayLogs(ctx context.Context, nodeID int64, lines int) ([]xray.LogLine, error) {
	c, err := m.clientFor(nodeID)
	if err != nil {
		return nil, err
	}
	return c.XrayLogs(ctx, lines)
}

func (m *nodeManager) dnsLookup(ctx context.Context, nodeID int64, req node.DNSLookupRequest) (node.DNSLookupResult, error) {
	c, err := m.clientFor(nodeID)
	if err != nil {
		return node.DNSLookupResult{}, err
	}
	return c.DNSLookup(ctx, req)
}

func (m *nodeManager) testDNSUpstreams(ctx context.Context, nodeID int64, req node.DNSDiagnosticsRequest) (*node.DNSDiagnosticsResponse, error) {
	var c *node.Client
	if r := m.get(nodeID); r != nil {
		r.mu.Lock()
		if r.reachable {
			c = r.client
		}
		r.mu.Unlock()
	}
	if c == nil {
		return nil, fmt.Errorf("node %d is offline or not joined", nodeID)
	}
	return c.TestDNSUpstreams(ctx, req)
}

func (m *nodeManager) dnsFlushAll(ctx context.Context) {
	m.mu.Lock()
	list := make([]*remoteNode, 0, len(m.remote))
	for _, r := range m.remote {
		list = append(list, r)
	}
	m.mu.Unlock()
	var wg sync.WaitGroup
	for _, r := range list {
		r.mu.Lock()
		c := r.client
		hasDNS := r.cfg.DNS != nil && r.cfg.DNS.Enabled
		r.mu.Unlock()
		if c == nil || !hasDNS {
			continue
		}
		wg.Add(1)
		go func(cl *node.Client) {
			defer wg.Done()
			cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			_ = cl.DNSFlush(cctx)
		}(c)
	}
	wg.Wait()
}

func unixTime(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.Unix()
}

func (r *remoteNode) resetRetry() { r.syncRetryCount = 0; r.nextSyncRetryAt = time.Time{} }

func (r *remoteNode) needsSync() bool {
	if r.cfg.Version == 0 {
		return false
	}
	if r.pushed != r.cfg.Version || r.pushedClients != r.cfg.ClientRevision || r.clientDelta.Revision != 0 {
		return true
	}
	if cs := r.hello.ConfigStatus; cs != nil {
		desired := r.desiredConfig()
		if cs.Degraded || cs.Applied != desired || cs.Durable != desired {
			return true
		}
	}
	return false
}

func (m *nodeManager) forceSync(ctx context.Context, id int64) error {
	r := m.get(id)
	if r == nil {
		return errors.New("node is not connected")
	}
	return m.sendConfig(ctx, r, true)
}

func (m *nodeManager) sendConfig(parent context.Context, r *remoteNode, force bool) error {
	// One deadline covers serialization, hello, the write and any fallback.
	r.mu.Lock()
	timeout := time.Duration(r.settings.ConfigSyncTimeoutMS) * time.Millisecond
	r.mu.Unlock()
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	if err := r.lockSync(ctx); err != nil {
		return err
	}
	defer r.unlockSync()
	select {
	case m.syncSlots <- struct{}{}:
		defer func() { <-m.syncSlots }()
	case <-ctx.Done():
		return ctx.Err()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	r.mu.Lock()
	if force {
		r.resetRetry()
		r.syncPendingSince = time.Now()
		r.pushed = 0
		r.pushedClients = 0
	} else if !r.needsSync() || time.Now().Before(r.nextSyncRetryAt) || !r.reachable || !r.authOK {
		r.mu.Unlock()
		return nil
	}
	full := force || r.pushed != r.cfg.Version || r.clientDelta.Revision == 0 || r.configDegraded()
	c, cfg, delta, initial := r.client, r.cfg, r.clientDelta, r.lastSeen.IsZero()
	r.mu.Unlock()
	if c == nil {
		return errors.New("node is not connected")
	}
	if cfg.Version == 0 {
		return errors.New("node configuration is not ready")
	}
	var err error
	// A binary downgrade between build and sync must never turn a marked
	// outbound into a direct connection via ignored JSON fields.
	usesWT := slices.ContainsFunc(cfg.Groups, func(g engine.GroupConf) bool { return g.WTTunnelID != 0 })
	if initial || usesWT {
		var hello node.Hello
		hello, err = c.Hello(ctx)
		if err == nil && usesWT && !supportsWT(hello) {
			err = errors.New("node lacks WatTunnel support, refusing unsafe config sync")
		}
	}
	if err == nil {
		if full {
			err = c.PutConfig(ctx, cfg)
		} else {
			err = c.SyncClientDelta(ctx, cfg, delta)
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.client != c {
		return errors.New("node connection changed during sync")
	}
	if err != nil {
		if parent.Err() != nil {
			return parent.Err()
		}
		r.syncErr = failure(err)
		if authError(err) {
			r.authOK = false
			r.authFailed = true
		}
		if r.cfg.Version == cfg.Version {
			delay := time.Second << min(5, r.syncRetryCount+1)
			r.syncRetryCount++
			r.nextSyncRetryAt = time.Now().Add(min(30*time.Second, delay+rand.N(delay/5)))
		}
	} else {
		r.configApplied(cfg)
		r.resetRetry()
		r.syncErr = ""
		r.lastSyncOK = time.Now()
		r.nextHealth = time.Time{}
	}
	m.transition(r)
	return err
}

func (m *nodeManager) nodeLogs(ctx context.Context, id int64, lines int, level string, since int64) ([]node.NodeLogLine, error) {
	c, err := m.clientFor(id)
	if err != nil {
		return nil, err
	}
	return c.NodeLogs(ctx, lines, level, since)
}

func (m *nodeManager) geoUpdate(ctx context.Context, id int64) (node.GeoUpdateResponse, error) {
	c, err := m.clientFor(id)
	if err != nil {
		return node.GeoUpdateResponse{}, err
	}
	return c.GeoUpdate(ctx)
}

func (m *nodeManager) xrayUpdate(ctx context.Context, id int64, version, mirror string) error {
	c, err := m.clientFor(id)
	if err != nil {
		return err
	}
	return c.XrayInstall(ctx, node.XrayInstallRequest{Version: version, Mirror: mirror})
}

func (m *nodeManager) xrayUpload(ctx context.Context, id int64, filename string, data []byte) (string, error) {
	c, err := m.clientFor(id)
	if err != nil {
		return "", err
	}
	return c.XrayUpload(ctx, filename, data)
}

func (m *nodeManager) queueClientDelta(delta engine.ClientDelta) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, r := range m.remote {
		r.mu.Lock()
		// buildMu serializes all client changes with rebuilds. The same edits
		// may now follow a different base version and revision on each node.
		d := delta
		d.Version = r.cfg.Version
		d.BaseRevision, d.Revision = r.cfg.ClientRevision, r.cfg.ClientRevision+1
		if cfg, err := d.Apply(r.cfg); err == nil {
			if r.syncPendingSince.IsZero() {
				r.syncPendingSince = time.Now()
			}
			r.cfg = cfg
			r.clientDelta = engine.MergeClientDeltas(r.clientDelta, d)
		}
		r.mu.Unlock()
	}
}

// ingestStats stores a node's counters: traffic rollups and client usage.
func (p *Panel) ingestStats(nodeID int64, st engine.Stats) {
	if st.L7Up+st.L7Down+st.L7Conns > 0 {
		p.Logs.AddTraffic(logs.Traffic{Minute: st.Minute, NodeID: nodeID, Layer: logs.L7, Up: st.L7Up, Down: st.L7Down, Conns: st.L7Conns})
	}
	if st.L4Up+st.L4Down+st.L4Conns > 0 {
		p.Logs.AddTraffic(logs.Traffic{Minute: st.Minute, NodeID: nodeID, Layer: logs.L4, Up: st.L4Up, Down: st.L4Down, Conns: st.L4Conns})
	}
	p.usage.add(st.Usage)
	p.m.node(nodeID, st)
}
