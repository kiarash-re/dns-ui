package panel

import (
	"context"
	"errors"
	"net"
	"net/netip"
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
	Status     string         `json:"status"` // ok, warn, down, pending (not joined), off
	LastSeen   int64          `json:"last_seen"`
	Latency    float64        `json:"latency_ms"`
	Error      string         `json:"error,omitempty"`
	Version    string         `json:"version,omitempty"`
	Started    int64          `json:"started,omitempty"`
	Addrs      []string       `json:"addrs,omitempty"`
	Open       int64          `json:"open"`
	L4Maps     int            `json:"l4_maps"`
	Spark      []int64        `json:"spark"` // bytes per 30 s, oldest first
	Synced     bool           `json:"synced"`
	Updating   bool           `json:"updating,omitempty"`     // moving to the panel's version right now
	UpdErr     string         `json:"update_error,omitempty"` // the last update attempt failed with this
	Docker     bool           `json:"docker,omitempty"`       // runs in the Docker image: updated by pulling it
	Xray       *xray.Status   `json:"xray,omitempty"`
	Sys        *node.SysStats `json:"sys,omitempty"`
	GeoVersion string         `json:"geo_version,omitempty"`
	DNSRunning bool           `json:"dns_running,omitempty"`
	DNSTotal   int64          `json:"dns_total,omitempty"`
}

type remoteNode struct {
	syncGate      chan struct{} // serializes config writes and their confirmation polls
	mu            sync.Mutex
	id            int64
	name          string
	host          string
	port          int
	mgmtMode      string
	mgmtXrayTag   string
	xrayGen       int64
	client        *node.Client
	cfg           engine.Config
	pushed        int64
	pushedClients int64
	clientDelta   engine.ClientDelta
	seq           int64
	lastSeen      time.Time
	since         time.Time // when the panel started watching it: a node down from the start counts from here
	latency       time.Duration
	hello         node.Hello
	err           string
	busy          bool
	open          int64
	maps          int
	spark         sparkline
	wasDown       bool
	unhealthy     bool
	seenOnce      bool
	failCount     int
	renewTry      time.Time // last certificate renewal attempt
	updTry        time.Time // last update to the panel's version (see nodeupdate.go)
	updating      bool
	updErr        string
}

func newRemoteNode(id int64) *remoteNode {
	return &remoteNode{id: id, since: time.Now(), syncGate: make(chan struct{}, 1)}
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

// synced is called with r.mu held. The node must confirm the same config we sent.
func (r *remoteNode) synced() bool {
	return r.cfg.Version != 0 && r.pushed == r.cfg.Version && r.hello.Config == r.cfg.Version &&
		r.pushedClients == r.cfg.ClientRevision && (!r.hello.ClientDeltas || r.hello.ClientRevision == r.cfg.ClientRevision) && r.err == ""
}

// configApplied runs with r.mu held. Changes queued while the request was in flight remain pending.
func (r *remoteNode) configApplied(cfg engine.Config) {
	r.pushed, r.pushedClients = cfg.Version, cfg.ClientRevision
	if r.cfg.Version == cfg.Version && r.cfg.ClientRevision == cfg.ClientRevision {
		r.clientDelta = engine.ClientDelta{}
	}
}

func (r *remoteNode) observeHello(hello node.Hello) {
	if r.seenOnce && (r.hello.Started != hello.Started || r.hello.Version != hello.Version) {
		// An older binary may have persisted the same config version without the new fields.
		r.pushed = 0
	} else if hello.Errors == "" && (hello.Config != r.pushed || (hello.ClientDeltas && hello.ClientRevision != r.pushedClients)) {
		r.pushed = 0
	}
	r.hello, r.err = hello, hello.Errors
}

const nodeHealthyAge = 12 * time.Second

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

type nodeManager struct {
	p           *Panel
	mu          sync.Mutex
	remote      map[int64]*remoteNode
	edgeQueries atomic.Int64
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
	return &nodeManager{p: p, remote: map[int64]*remoteNode{}}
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
		tag := strings.TrimSpace(n.MgmtXrayTag)
		r.mu.Lock()
		r.name = n.Name
		needsRebuild := r.client == nil || r.host != host || r.port != port ||
			r.mgmtMode != mode || r.mgmtXrayTag != tag ||
			(mode == "xray" && r.xrayGen != curXrayGen)
		if needsRebuild {
			if r.client != nil {
				r.client.CloseIdleConnections()
			}
			r.host, r.port = host, port
			r.mgmtMode, r.mgmtXrayTag = mode, tag
			r.xrayGen = curXrayGen
			r.client = m.p.managementClient(n, mode)
			r.pushed = 0
		}
		r.mu.Unlock()
	}
	for id, r := range m.remote {
		if !seen[id] {
			r.mu.Lock()
			if r.client != nil {
				r.client.CloseIdleConnections()
			}
			r.mu.Unlock()
			delete(m.remote, id)
		}
	}
}

func (p *Panel) managementClient(n *store.Node, mode string) *node.Client {
	id := n.ID
	var dial node.DialFunc
	if mode == "xray" {
		tag := strings.TrimSpace(n.MgmtXrayTag)
		dial = func(ctx context.Context, _ string, addr string) (net.Conn, error) {
			return p.dialManagementViaXray(ctx, tag, addr)
		}
	}
	return node.NewClientWithDialer(id, n.EffectiveMgmtAddr(), n.EffectiveMgmtPort(), p.CA, func(serial string) bool {
		return p.nodeCertOK(id, serial)
	}, dial)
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

func (m *nodeManager) setConfig(n *store.Node, cfg engine.Config) {
	m.mu.Lock()
	r := m.remote[n.ID]
	if r == nil {
		r = newRemoteNode(n.ID)
		m.remote[n.ID] = r
	}
	m.mu.Unlock()
	r.mu.Lock()
	r.cfg = cfg
	r.clientDelta = engine.ClientDelta{}
	r.mu.Unlock()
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
	if r.unhealthy {
		return false
	}
	if r.lastSeen.IsZero() && time.Since(r.since) > 15*time.Second {
		return false
	}
	return true
}

func (m *nodeManager) run(ctx context.Context) {
	t := time.NewTicker(3 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		m.collectLocal()
		m.p.m.sample(m.p.DNS.Total()+m.edgeQueries.Load(), m.p.proxiedShare(30*time.Second))
		m.mu.Lock()
		list := make([]*remoteNode, 0, len(m.remote))
		for _, r := range m.remote {
			list = append(list, r)
		}
		m.mu.Unlock()
		for _, r := range list {
			r.mu.Lock()
			if r.busy || r.client == nil {
				r.mu.Unlock()
				continue
			}
			r.busy = true
			r.mu.Unlock()
			go m.tick(ctx, r)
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

func (m *nodeManager) tick(ctx context.Context, r *remoteNode) {
	defer func() {
		r.mu.Lock()
		r.busy = false
		r.mu.Unlock()
	}()
	if err := r.lockSync(ctx); err != nil {
		return
	}
	defer r.unlockSync()
	r.mu.Lock()
	c, cfg, pushed, seq, delta := r.client, r.cfg, r.pushed, r.seq, r.clientDelta
	r.mu.Unlock()
	cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	fail := func(err error) {
		r.mu.Lock()
		if r.client != c {
			r.mu.Unlock()
			return
		}
		r.err = err.Error()
		r.failCount++
		ref := r.lastSeen
		if ref.IsZero() {
			ref = r.since
		}
		down := time.Since(ref) > 60*time.Second && !r.wasDown
		if down {
			r.wasDown = true
		}
		becameUnhealthy := !r.unhealthy && (r.failCount >= 2 || (!r.lastSeen.IsZero() && time.Since(r.lastSeen) > 10*time.Second))
		if becameUnhealthy {
			r.unhealthy = true
		}
		name := r.name
		r.mu.Unlock()
		if becameUnhealthy {
			m.p.Log.Warn("node unhealthy, failing over", "comp", "node:"+name, "err", err)
			go m.p.Rebuild()
		}
		if down {
			m.p.Log.Warn("node down", "comp", "node:"+name, "err", err)
			m.p.notify("node_down", "Node "+name+" is not answering: "+err.Error())
			m.p.emitWebhook(webhook.EventNodeDown, map[string]any{
				"node_id": r.id,
				"node":    name,
				"error":   err.Error(),
			})
		}
	}
	if cfg.Version != 0 && pushed != cfg.Version {
		if err := c.PutConfig(cctx, cfg); err != nil {
			fail(err)
			if !isConnErr(err) {
				// the node took the config but reported problems applying it
				r.mu.Lock()
				if r.client == c {
					r.pushed, r.pushedClients = cfg.Version, cfg.ClientRevision
				}
				r.mu.Unlock()
			}
			return
		}
		r.mu.Lock()
		if r.client == c {
			r.configApplied(cfg)
		}
		name := r.name
		r.mu.Unlock()
		m.p.Log.Info("config applied", "comp", "node:"+name, "version", cfg.Version)
	} else if delta.Revision != 0 {
		if err := c.SyncClientDelta(cctx, cfg, delta); err != nil {
			fail(err)
			return // the pending delta stays queued for the next poll
		}
		r.mu.Lock()
		if r.client == c {
			r.configApplied(cfg)
		}
		r.mu.Unlock()
	}
	start := time.Now()
	poll, err := c.Poll(cctx, seq)
	if err != nil {
		fail(err)
		return
	}
	lat := time.Since(start)
	r.mu.Lock()
	if r.client != c {
		r.mu.Unlock()
		return
	}
	prevXrayTag := ""
	if r.hello.Xray != nil && r.hello.Xray.Running {
		prevXrayTag = r.hello.Xray.ActiveTag
	}
	back := r.wasDown
	r.wasDown = false
	recovered := r.unhealthy
	r.unhealthy = false
	firstSeen := !r.seenOnce
	r.observeHello(poll.Hello)
	newXrayTag := ""
	if r.hello.Xray != nil && r.hello.Xray.Running {
		newXrayTag = r.hello.Xray.ActiveTag
	}
	xrayFailover := !firstSeen && prevXrayTag != "" && newXrayTag != "" && prevXrayTag != newXrayTag
	r.seenOnce = true
	r.failCount = 0
	r.seq = poll.Seq
	r.lastSeen = time.Now()
	r.latency = lat
	r.open = poll.Stats.Open
	r.maps = poll.Stats.L4Maps
	r.spark.add(poll.Stats.L7Up + poll.Stats.L7Down + poll.Stats.L4Up + poll.Stats.L4Down)
	name := r.name
	r.mu.Unlock()
	if xrayFailover {
		m.p.emitWebhook(webhook.EventXrayFailover, map[string]any{
			"node_id": r.id,
			"node":    name,
			"from":    prevXrayTag,
			"to":      newXrayTag,
		})
	}
	if recovered || firstSeen {
		if recovered {
			m.p.Log.Info("node healthy again", "comp", "node:"+name)
		}
		go m.p.Rebuild()
	}
	if back {
		m.p.Log.Info("node back online", "comp", "node:"+name)
		m.p.notify("node_down", "Node "+name+" is back online")
	}
	m.p.ingestStats(r.id, poll.Stats)
	m.renewCert(cctx, r, c)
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

func isConnErr(err error) bool {
	var ne interface{ Timeout() bool }
	if errors.As(err, &ne) {
		return true
	}
	s := err.Error()
	for _, k := range []string{"connection refused", "no route", "i/o timeout", "tls:", "x509", "EOF", "connection reset", "dial tcp", "certificate"} {
		if strings.Contains(s, k) {
			return true
		}
	}
	return false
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
		if m.p.DNS != nil {
			dnsRunning, _, _ = m.p.DNS.Running()
			dnsTotal = m.p.DNS.Total()
		}
		return Live{Status: "ok", LastSeen: time.Now().Unix(), Version: versionString(), Started: m.p.Started.Unix(), Addrs: addrs,
			Open: m.local.open, L4Maps: m.local.maps, Spark: m.local.spark.get(), Synced: true, Docker: dockerImage(),
			Xray: xst, Sys: node.ReadSysStats(), GeoVersion: geoVer, DNSRunning: dnsRunning, DNSTotal: dnsTotal}
	}
	if !n.Enabled {
		return Live{Status: "off", Spark: []int64{}}
	}
	if !n.Joined {
		return Live{Status: "pending", Spark: []int64{}}
	}
	r := m.get(n.ID)
	if r == nil {
		return Live{Status: "down", Spark: []int64{}, Addrs: n.Info.Addrs, Version: n.Info.Version, LastSeen: n.Info.LastSeen, Docker: n.Info.Docker}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	l := Live{Version: r.hello.Version, Started: r.hello.Started, Addrs: r.hello.Addrs, Error: r.err, Open: r.open, L4Maps: r.maps,
		Spark: r.spark.get(), Synced: r.synced(), Latency: float64(r.latency.Microseconds()) / 1000,
		Updating: r.updating, UpdErr: r.updErr, Docker: r.hello.Docker || (r.hello.Version == "" && n.Info.Docker),
		Xray: r.hello.Xray, Sys: r.hello.Sys,
		GeoVersion: r.hello.GeoVersion, DNSRunning: r.hello.DNSRunning, DNSTotal: r.hello.DNSTotal}
	if l.Version == "" {
		l.Version, l.Addrs = n.Info.Version, n.Info.Addrs
	}
	if !r.lastSeen.IsZero() {
		l.LastSeen = r.lastSeen.Unix()
	} else {
		l.LastSeen = n.Info.LastSeen
	}
	since := time.Since(time.Unix(l.LastSeen, 0))
	switch {
	case l.LastSeen > 0 && since < nodeHealthyAge:
		l.Status = "ok"
	case l.LastSeen > 0 && since < 60*time.Second:
		l.Status = "warn"
	default:
		l.Status = "down"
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

func (m *nodeManager) forceSync(ctx context.Context, id int64) error {
	r := m.get(id)
	if r == nil {
		return errors.New("node is not connected")
	}
	if err := r.lockSync(ctx); err != nil {
		return err
	}
	defer r.unlockSync()
	r.mu.Lock()
	c, cfg := r.client, r.cfg
	r.mu.Unlock()
	if c == nil {
		return errors.New("node is not connected")
	}
	if cfg.Version == 0 {
		return errors.New("node configuration is not ready")
	}
	err := c.PutConfig(ctx, cfg)
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.client != c {
		return errors.New("node connection changed during sync")
	}
	if err != nil {
		r.err = err.Error()
		return err
	}
	// The scheduled poll confirms the config and ingests all of its telemetry.
	r.configApplied(cfg)
	return nil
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
		if cfg, err := delta.Apply(r.cfg); err == nil {
			r.cfg = cfg
			r.clientDelta = engine.MergeClientDeltas(r.clientDelta, delta)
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
