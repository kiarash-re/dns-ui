// Package panel is the panel role: it owns the database, the DNS server, the local forwarding
// engine, the connections to nodes and the web panel with its API.
package panel

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/dnssrv"
	"github.com/Sir-MmD/dns-ui/internal/engine"
	"github.com/Sir-MmD/dns-ui/internal/geo"
	"github.com/Sir-MmD/dns-ui/internal/gre"
	"github.com/Sir-MmD/dns-ui/internal/logs"
	"github.com/Sir-MmD/dns-ui/internal/node"
	"github.com/Sir-MmD/dns-ui/internal/pki"
	"github.com/Sir-MmD/dns-ui/internal/store"
	"github.com/Sir-MmD/dns-ui/internal/wattunnel"
	"github.com/Sir-MmD/dns-ui/internal/webhook"
	"github.com/Sir-MmD/dns-ui/internal/xray"
)

// Panel is the running panel.
type Panel struct {
	packetMu              sync.Mutex
	pwPublic              packetwayPublicState
	pwSnapshot            atomic.Pointer[routingSnapshot]
	edgeQuality           atomic.Pointer[edgeQualityStatus]
	packetwayObservations func() []packetwayHealthObservation // immutable A3 snapshot provider, installed before startup
	standbyEvents         chan struct{}

	Dir       string
	DB        *store.DB
	Log       *slog.Logger
	Geo       *geo.Store
	Logs      *logs.Logs
	CA        *pki.CA
	DNS       *dnssrv.Server
	Engine    *engine.Engine
	Xray      *xray.Manager
	WatTunnel *wattunnel.Manager
	WG        *wattunnel.WGManager
	wtMu      sync.Mutex // serialize allocations, deployments and management cutovers
	Webhooks  *webhook.Dispatcher
	Started   time.Time

	nodes            *nodeManager
	availability     atomic.Pointer[availabilitySnapshot]
	web              *webServer
	cfgVer           atomic.Int64
	pathVersion      atomic.Int64
	pathDigest       [32]byte
	xrayGen          atomic.Int64
	mgmtXrayDial     func(ctx context.Context, tag, targetAddr string) (net.Conn, error) // optional override for tests
	telegramXrayDial func(ctx context.Context, targetAddr string) (net.Conn, error)      // optional override for tests
	telegramAPIBase  string                                                              // optional override for tests
	greProbeDial     node.DialFunc                                                       // optional override for tests
	rebuildFn        func() (PolicyReconcileReport, error)                               // optional override for tests
	greMgr           *gre.Manager
	greStore         greNodeStore // optional override for tests; defaults to DB
	greLocks         sync.Map
	localNodeID      atomic.Int64
	automationCursor string
	automationMu     sync.Mutex
	buildMu          sync.Mutex
	localL4Applied   int64
	lastDNSKey       string
	overviewCache    overviewCache
	portalMu         sync.Mutex
	certMu           sync.RWMutex
	cert             *tls.Certificate
	selfCert         *tls.Certificate
	ctx              context.Context
	sys              *sysHandler
	usage            *usageTracker
	acme             *acmeState
	restart          chan struct{}
	m                *metrics
	relayOnce        sync.Once
	relayKey         []byte
	learnMu          sync.Mutex
	learnTimer       *time.Timer
	learnIDs         map[int64]bool
	clientIPIdx      clientIPIndex
	portalSyncMu     sync.Mutex
	portalSyncTimer  *time.Timer
	portalSyncIDs    map[int64]bool
	portalSyncClosed bool
	monitor          monitorState
	lifecycle        lifecycleState
	ownerLocks       sync.Map
}

// Open prepares the panel from dir (database, geo files, CA). It does not start listeners.
func Open(dir string) (*Panel, error) {
	cfg, err := store.ConfigFromEnv(dir)
	if err != nil {
		return nil, fmt.Errorf("database config: %w", err)
	}
	return OpenWithConfig(dir, cfg)
}

// OpenWithConfig prepares the panel from dir using the provided database config.
func OpenWithConfig(dir string, cfg store.Config) (*Panel, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	db, err := store.Open(context.Background(), cfg, nil)
	if err != nil {
		return nil, fmt.Errorf("database: %w", err)
	}
	p := &Panel{standbyEvents: make(chan struct{}, 1), Dir: dir, DB: db, Started: time.Now(), restart: make(chan struct{}, 1), m: newMetrics(), greMgr: gre.NewManager(nil)}
	p.WatTunnel = wattunnel.NewManager(dir)
	p.WG = wattunnel.NewWGManager(dir, nil)
	p.bindPacketWay()
	p.usage = newUsageTracker(p)
	p.sys = newSysHandler(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}), db)
	p.Log = slog.New(p.sys)
	return p, nil
}

// Run starts every part and blocks until ctx ends.
func (p *Panel) Run(ctx context.Context) error {
	p.ctx = ctx

	// Start syslog writer first; shut it down last so all shutdown logs are flushed.
	sysCtx, sysCancel := context.WithCancel(context.Background())
	var sysWG sync.WaitGroup
	sysWG.Add(1)
	go func() {
		defer sysWG.Done()
		p.sys.run(sysCtx)
	}()
	defer func() {
		sysCancel()
		sysWG.Wait()
	}()

	var err error
	if p.Geo, err = geo.Open(filepath.Join(p.Dir, "geo"), true); err != nil {
		return err
	}
	if p.CA, err = pki.LoadOrCreateCA(filepath.Join(p.Dir, "pki")); err != nil {
		return fmt.Errorf("pki: %w", err)
	}
	if err := p.ensureLocalNode(); err != nil {
		return err
	}

	p.Logs = logs.New(p.DB, 50000, p.Log.With("comp", "logs"))
	logsCtx, logsCancel := context.WithCancel(context.Background())
	var logsWG sync.WaitGroup
	logsWG.Add(1)
	go func() {
		defer logsWG.Done()
		p.Logs.Run(logsCtx)
	}()
	defer func() {
		logsCancel()
		logsWG.Wait()
	}()

	if p.usage == nil {
		p.usage = newUsageTracker(p)
	}
	p.usage.init(ctx)
	p.acme = newACME(p)
	p.loadCert()
	if p.Webhooks == nil {
		p.Webhooks = webhook.New(p.DB, p.Log)
	}
	p.Webhooks.Start(ctx)
	defer p.Webhooks.Close()

	defer p.WatTunnel.StopAll()
	workersCtx, workersCancel := context.WithCancel(ctx)
	var workersWG sync.WaitGroup
	defer func() {
		workersCancel()
		workersWG.Wait()
	}()

	local, _ := p.DB.LocalNode()
	p.Xray = xray.NewManager(p.Dir, filepath.Join(p.Dir, "geo"), p.Log.With("comp", "xray"), nil)
	p.Xray.SetOnSaveDelays(p.saveXrayDelays)
	p.Xray.SetOnSaveActiveTag(p.saveXrayFailoverActiveTag)
	p.Xray.SetOnFailover(func(from, to string, delayMS int) {
		p.notifyXrayChanged()
		nodeName := "This server"
		if local != nil && local.Name != "" {
			nodeName = local.Name
		}
		p.emitWebhook(webhook.EventXrayFailover, map[string]any{
			"node":     nodeName,
			"from":     from,
			"to":       to,
			"delay_ms": delayMS,
		})
	})
	if local != nil && local.Xray {
		if xcfg, err := config.ReadXray(p.DB); err != nil {
			p.Log.Warn("xray startup read", "comp", "xray", "err", err)
		} else if err := p.Xray.Apply(xcfg); err != nil {
			p.Log.Warn("xray startup", "comp", "xray", "err", err)
		}
	}
	defer p.Xray.Stop()
	workersWG.Add(1)
	go func() {
		defer workersWG.Done()
		p.Xray.RunFailoverLoop(workersCtx)
	}()

	p.Engine = engine.New(engine.Options{
		StateDir: p.Dir,
		Log:      p.Log.With("comp", "engine"),
		Geo:      p.Geo,
		Events: func(c logs.Conn) {
			if a, err := netip.ParseAddr(c.Client); err == nil {
				c.CC = p.Country(a)
			}
			c.NodeID = local.ID
			p.Logs.AddConn(c)
		},
		ACME:          p.acme.challenge,
		XrayDial:      p.Xray.DialWithOutbound,
		XrayActiveTag: p.Xray.ActiveTag,
	})
	defer p.Engine.Close()
	p.DNS = dnssrv.New(p.Log.With("comp", "dns"), p.Logs, p.Country, mapper{p}, p.Cert)
	p.DNS.SetOnLearn(func(id int64, _ netip.Addr) { p.onClientLearn(id) })
	p.DNS.SetOnLearnReassign(p.onClientLearn)
	p.DNS.SetOnFirstSeen(p.onClientFirstSeen)
	defer func() {
		p.learnMu.Lock()
		if p.learnTimer != nil {
			p.learnTimer.Stop()
			p.learnTimer = nil
		}
		p.learnMu.Unlock()
	}()
	p.nodes = newNodeManager(p)
	p.bindApprovedArtifacts()
	p.restoreLocalWatTunnels(workersCtx)
	workersWG.Add(1)
	go func() { defer workersWG.Done(); p.watTunnelLoop(workersCtx) }()
	p.Geo.OnChange(func(f *geo.Files) {
		p.Log.Info("geo files loaded", "comp", "geo", "version", f.Version)
		if ns, err := p.DB.Nodes(); err == nil {
			p.nodes.sync(ns)
		}
		p.Rebuild()
	})

	if ns, err := p.DB.Nodes(); err == nil {
		p.nodes.sync(ns)
	}
	if err := p.rebuild(); err != nil {
		return fmt.Errorf("initial policy: %w", err)
	}
	workersWG.Add(2)
	go func() { defer workersWG.Done(); p.RunPathMonitor(workersCtx) }()
	go func() { defer workersWG.Done(); p.runIncidents(workersCtx) }()
	dcfg, err := config.ReadDNS(p.DB)
	if err != nil {
		return err
	}
	if !dcfg.Stopped && dcfg.PanelDNS {
		if err := p.DNS.Start(dcfg); err != nil {
			p.Log.Error("dns listeners", "comp", "dns", "err", err)
		} else {
			p.Log.Info("dns server started", "comp", "dns")
		}
	}
	defer p.DNS.Stop()

	p.web = newWebServer(p)
	if err := p.web.start(); err != nil {
		return err
	}
	defer p.web.stop()
	// after p.web is set: a certificate renewal restarts the web server, and a node update
	// gives the node the panel's download address
	workersWG.Add(6)
	go func() { defer workersWG.Done(); p.runEdgeQuality(workersCtx) }()
	go func() { defer workersWG.Done(); p.runStandby(workersCtx) }()
	if provider, _, _ := p.downloadHooks(); provider != nil {
		p.NotifyStandbyHealth()
	}
	go func() {
		defer workersWG.Done()
		p.runAvailability(workersCtx)
	}()
	go func() {
		defer workersWG.Done()
		p.automationLoop(workersCtx)
	}()
	go func() {
		defer workersWG.Done()
		p.nodes.run(workersCtx)
	}()
	go func() {
		defer workersWG.Done()
		p.jobs(workersCtx)
	}()
	workersWG.Add(1)
	go func() {
		defer workersWG.Done()
		p.runMonitoring(workersCtx)
	}()
	workersWG.Add(1)
	go func() {
		defer workersWG.Done()
		p.startBackupScheduler(workersCtx)
	}()
	p.DB.DeleteSetting("pending_node_update") // the old one-shot node update
	p.Log.Info("panel started", "comp", "panel", "port", config.LoadGeneral(p.DB).Port)
	<-ctx.Done()
	return nil
}

// Close closes the database.
func (p *Panel) Close() {
	ClearDownloadEvidenceHooks(p)
	p.ClosePathMonitor()
	p.stopPortalClientSync()
	p.DB.Close()
}

// Country returns the country code of an address from geoip.dat.
func (p *Panel) Country(a netip.Addr) string {
	if p.Geo == nil {
		return ""
	}
	f := p.Geo.Get()
	if f.IP == nil {
		return ""
	}
	return f.IP.Country(a)
}

// PublicAddrs finds this server's outgoing IPv4 and IPv6 addresses.
func PublicAddrs() (v4, v6 string) {
	if c, err := net.Dial("udp4", "1.1.1.1:53"); err == nil {
		v4 = c.LocalAddr().(*net.UDPAddr).IP.String()
		c.Close()
	}
	if c, err := net.Dial("udp6", "[2606:4700:4700::1111]:53"); err == nil {
		ip := c.LocalAddr().(*net.UDPAddr).IP
		if a, ok := netip.AddrFromSlice(ip); ok && a.IsGlobalUnicast() && !a.IsPrivate() {
			v6 = a.String()
		}
		c.Close()
	}
	return
}

// ensureLocalNode creates the node row for this server on first start.
func (p *Panel) ensureLocalNode() error {
	n, err := p.DB.LocalNode()
	if err == nil {
		if n.Addr == "" {
			n.Addr, n.Addr6 = PublicAddrs()
			p.DB.SaveNode(n)
		}
		p.localNodeID.Store(n.ID)
		return nil
	}
	v4, v6 := PublicAddrs()
	n = &store.Node{Name: "This server", Local: true, Enabled: true, Addr: v4, Addr6: v6, L7: true, L4: true, Xray: true, Joined: true, Pool: []string{}}
	if err := p.DB.SaveNode(n); err != nil {
		return err
	}
	p.localNodeID.Store(n.ID)
	return nil
}

// Cert returns the panel certificate (nil when the panel has none yet).
func (p *Panel) Cert() *tls.Certificate {
	p.certMu.RLock()
	defer p.certMu.RUnlock()
	return p.cert
}

// loadCert reads the certificate files of Settings > SSL.
func (p *Panel) loadCert() error {
	s, err := config.ReadSSL(p.DB)
	if err != nil {
		return err
	}
	if s.Method == "none" || s.Method == "" {
		p.certMu.Lock()
		p.cert = nil
		p.certMu.Unlock()
		return nil
	}
	c, err := tls.LoadX509KeyPair(s.CertPath, s.KeyPath)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) && (s.Method == "http" || s.Method == "cf") {
			p.Log.Info("no certificate yet, Let's Encrypt is asked shortly", "comp", "acme")
		} else {
			p.Log.Warn("certificate not loaded", "comp", "acme", "err", err)
		}
		return err
	}
	dcfg, err := config.ReadDNS(p.DB)
	if err != nil {
		return err
	}
	for _, l := range dcfg.Listeners {
		if l.Enabled && (l.Proto == "dot" || l.Proto == "doh") {
			gen, err := config.ReadGeneral(p.DB)
			if err != nil {
				return err
			}
			if err := dnssrv.VerifyCertificate(&c, gen.Domain, nil, time.Now()); err != nil {
				return err
			}
			break
		}
	}
	p.certMu.Lock()
	p.cert = &c
	p.certMu.Unlock()
	return nil
}

type mapper struct{ p *Panel }

func (m mapper) MapL4(ctx context.Context, nodeID, groupID int64, pool, client netip.Addr, name string) error {
	if m.p.localNodeID.Load() == nodeID {
		_, err := m.p.Engine.MapL4(ctx, groupID, client, name)
		return err
	}
	return m.p.nodes.mapL4(ctx, nodeID, groupID, client, name)
}

// requestRestart asks main to restart the process (after a restore or an update).
func (p *Panel) requestRestart() {
	select {
	case p.restart <- struct{}{}:
	default:
	}
}

// RestartRequested is signalled when the panel should exit so systemd starts it again.
func (p *Panel) RestartRequested() <-chan struct{} { return p.restart }

// FlushDNSCache empties the panel's DNS cache and flushes all connected DNS Edge nodes.
func (p *Panel) FlushDNSCache(ctx context.Context) {
	if p.DNS != nil {
		if r := p.DNS.Resolver(); r != nil {
			r.Flush()
		}
	}
	if p.nodes != nil {
		p.nodes.dnsFlushAll(ctx)
	}
}

func (p *Panel) relaySecret() []byte {
	p.relayOnce.Do(func() {
		if p.Dir != "" {
			if b, err := os.ReadFile(filepath.Join(p.Dir, "pki", "ca.key")); err == nil && len(b) > 0 {
				p.relayKey = b
				return
			}
		}
		if p.CA != nil && p.CA.Key != nil {
			if kd, err := x509.MarshalECPrivateKey(p.CA.Key); err == nil {
				p.relayKey = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd})
			}
		}
	})
	return p.relayKey
}

// relayToken returns a deterministic HMAC-SHA256 hex token for an edge node's relay requests.
func (p *Panel) relayToken(nodeID int64) string {
	key := p.relaySecret()
	if len(key) == 0 || nodeID <= 0 {
		return ""
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("dns-ui-relay:" + strconv.FormatInt(nodeID, 10)))
	return hex.EncodeToString(mac.Sum(nil))
}

// onClientLearn coalesces auto-learned IP updates (leading-edge 150ms) and pushes merged client configs.
func (p *Panel) onClientLearn(clientID int64) {
	p.learnMu.Lock()
	defer p.learnMu.Unlock()
	if p.ctx != nil && p.ctx.Err() != nil {
		return
	}
	if p.learnIDs == nil {
		p.learnIDs = map[int64]bool{}
	}
	p.learnIDs[clientID] = true
	if p.learnTimer != nil {
		return
	}
	p.learnTimer = time.AfterFunc(150*time.Millisecond, func() {
		p.learnMu.Lock()
		ids := make([]int64, 0, len(p.learnIDs))
		for id := range p.learnIDs {
			ids = append(ids, id)
		}
		p.learnIDs = nil
		p.learnTimer = nil
		p.learnMu.Unlock()
		if p.ctx != nil && p.ctx.Err() != nil {
			return
		}
		p.syncClients(ids...)
	})
}
