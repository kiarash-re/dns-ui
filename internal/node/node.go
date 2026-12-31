// Package node is the node role: it joins a panel once, then serves an mTLS API on which the
// panel pushes its config, asks for Layer 4 mappings and collects stats and connection logs.
package node

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/Sir-MmD/dns-ui/internal/abuse"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
	"github.com/quic-go/quic-go/http3"
	"golang.org/x/sys/unix"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/dnssrv"
	"github.com/Sir-MmD/dns-ui/internal/engine"
	"github.com/Sir-MmD/dns-ui/internal/geo"
	"github.com/Sir-MmD/dns-ui/internal/gre"
	"github.com/Sir-MmD/dns-ui/internal/logs"
	"github.com/Sir-MmD/dns-ui/internal/match"
	"github.com/Sir-MmD/dns-ui/internal/packetway"
	"github.com/Sir-MmD/dns-ui/internal/pki"
	"github.com/Sir-MmD/dns-ui/internal/probe"
	"github.com/Sir-MmD/dns-ui/internal/resolver"
	"github.com/Sir-MmD/dns-ui/internal/store"
	"github.com/Sir-MmD/dns-ui/internal/version"
	"github.com/Sir-MmD/dns-ui/internal/wattunnel"
	"github.com/Sir-MmD/dns-ui/internal/xray"
)

// JoinToken is what the panel puts (base64 JSON) in the install command.
type JoinToken struct {
	Panel  string `json:"u"` // panel base URL, ends with the web path
	Secret string `json:"t"`
	CA     string `json:"f"` // CA fingerprint
	NodeID int64  `json:"n"`
	Port   int    `json:"p"`
}

// Encode returns the token as it appears in the command.
func (t JoinToken) Encode() string {
	b, _ := json.Marshal(t)
	return base64.RawURLEncoding.EncodeToString(b)
}

// DecodeJoinToken reads a token from the command line.
func DecodeJoinToken(s string) (JoinToken, error) {
	var t JoinToken
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil {
		return t, errors.New("the join token is not valid")
	}
	if err := json.Unmarshal(b, &t); err != nil || t.Panel == "" || t.Secret == "" {
		return t, errors.New("the join token is not valid")
	}
	return t, nil
}

// JoinRequest is sent by a node to the panel.
type JoinRequest struct {
	Proof   string   `json:"proof"` // RequestProof: the token's secret itself never leaves the node
	NodeID  int64    `json:"node_id"`
	CSR     string   `json:"csr"`
	Addrs   []string `json:"addrs"`
	Version string   `json:"version"`
	Arch    string   `json:"arch"`
	Port    int      `json:"port"`
}

// JoinResponse carries the signed certificate and the CA.
type JoinResponse struct {
	Cert  string `json:"cert"`
	CA    string `json:"ca"`
	Name  string `json:"name"`
	Proof string `json:"proof"` // ResponseProof: only the real panel knows the key
}

// JoinKey is the key both sides use to prove they hold the token: the SHA-256 of its secret,
// which is also all the panel stores. Someone in between learns nothing from the proofs, and
// cannot change the request or the answer without them failing.
func JoinKey(secret string) []byte {
	h := sha256.Sum256([]byte(secret))
	return []byte(hex.EncodeToString(h[:]))
}

func joinMAC(key []byte, parts ...string) string {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(m.Sum(nil))
}

// RequestProof signs everything the node asks for, its certificate request included.
func (r *JoinRequest) RequestProof(key []byte) string {
	return joinMAC(key, "dns-ui join request", strconv.FormatInt(r.NodeID, 10), r.CSR,
		strings.Join(r.Addrs, ","), r.Version, r.Arch, strconv.Itoa(r.Port))
}

// ResponseProof signs the panel's answer.
func (r *JoinResponse) ResponseProof(key []byte) string {
	return joinMAC(key, "dns-ui join response", r.Cert, r.CA, r.Name)
}

// State is stored in dir/node.json once joined.
type State struct {
	ID    int64  `json:"id"`
	Name  string `json:"name"`
	Panel string `json:"panel"`
	Port  int    `json:"port"`
}

// ConfigRevision identifies a node's main configuration version and client delta revision.
type ConfigRevision struct {
	Version        int64 `json:"version"`
	ClientRevision int64 `json:"client_revision,omitempty"`
}

// ConfigStatus separates requested, running, and durable configuration state on a node.
type ConfigStatus struct {
	Desired  ConfigRevision `json:"desired,omitempty"`
	Applied  ConfigRevision `json:"applied,omitempty"`
	Durable  ConfigRevision `json:"durable,omitempty"`
	Degraded bool           `json:"degraded,omitempty"`
	ApplyErr string         `json:"apply_error,omitempty"`
	SaveErr  string         `json:"save_error,omitempty"`
}

// Hello is a node's description of itself.
type Hello struct {
	RolledBack         bool                   `json:"rolled_back,omitempty"`
	LastRollbackReason string                 `json:"last_rollback_reason,omitempty"`
	RolledBackAt       int64                  `json:"rolled_back_at,omitempty"`
	WatTunnel          *WatTunnelHelloStatus  `json:"wattunnel,omitempty"`
	Incidents          []abuse.Decision       `json:"incidents,omitempty"`
	Admission          []dnssrv.AdmissionStat `json:"admission,omitempty"`
	L4Standby          bool                   `json:"l4_standby,omitempty"`
	ListenerTelemetry  bool                   `json:"listener_telemetry,omitempty"`
	DNSBound           []string               `json:"dns_bound,omitempty"`

	DNSDiagnosticsSupported bool     `json:"dns_diagnostics_supported,omitempty"`
	AppliedDNSUpstreams     []string `json:"applied_dns_upstreams,omitempty"`
	AppliedEngineUpstreams  []string `json:"applied_engine_upstreams,omitempty"`

	Version        string        `json:"version"`
	Arch           string        `json:"arch"`
	Addrs          []string      `json:"addrs"`
	Started        int64         `json:"started"`
	Config         int64         `json:"config"` // version of the config in use
	ClientRevision int64         `json:"client_revision,omitempty"`
	ClientDeltas   bool          `json:"client_deltas,omitempty"`
	ConfigStatus   *ConfigStatus `json:"config_status,omitempty"`
	Errors         string        `json:"errors,omitempty"`
	Docker         bool          `json:"docker,omitempty"` // runs in the Docker image: updated by pulling it
	Xray           *xray.Status  `json:"xray,omitempty"`
	Sys            *SysStats     `json:"sys,omitempty"`
	GeoVersion     string        `json:"geo_version,omitempty"`
	DNSRunning     bool          `json:"dns_running,omitempty"`
	DNSTotal       int64         `json:"dns_total,omitempty"`
}

// Poll is the panel's periodic pull.
type Poll struct {
	Leases []packetway.Lease `json:"packetway_leases,omitempty"`

	Hello   Hello        `json:"hello"`
	Stats   engine.Stats `json:"stats"`
	Events  []logs.Conn  `json:"events"`
	Queries []logs.Query `json:"queries,omitempty"`
	Seq     int64        `json:"seq"`
}

// MapRequest asks for a Layer 4 mapping.
type MapRequest struct {
	Group  int64  `json:"group"`
	Client string `json:"client"`
	Name   string `json:"name"`
}

// DomainProbeRequest asks a node to run an SSRF-safe domain reachability probe.
type DomainProbeRequest struct {
	Domain    string `json:"domain"`
	TimeoutMS int    `json:"timeout_ms,omitempty"`
	TCPOnly   bool   `json:"tcp_only,omitempty"`
}

// IsJoined reports whether dir holds a node identity.
func IsJoined(dir string) bool {
	_, err := os.Stat(filepath.Join(dir, "node", "node.json"))
	return err == nil
}

func addrStrings() []string {
	var out []string
	for _, a := range engine.LocalAddrs() {
		out = append(out, a.String())
	}
	return out
}

// Join exchanges the token for a certificate and writes the node identity into dir/node.
func Join(dir, token string, port int, insecure bool) (*State, error) {
	t, err := DecodeJoinToken(token)
	if err != nil {
		return nil, err
	}
	if port == 0 {
		port = t.Port
	}
	if port == 0 {
		port = 2097
	}
	keyPEM, csrPEM, err := pki.NewNodeKey()
	if err != nil {
		return nil, err
	}
	key := JoinKey(t.Secret)
	req := JoinRequest{NodeID: t.NodeID, CSR: string(csrPEM), Addrs: addrStrings(), Version: version.Version, Arch: runtime.GOARCH, Port: port}
	req.Proof = req.RequestProof(key)
	body, _ := json.Marshal(req)
	// the panel may use plain HTTP or a self-signed certificate: the proofs, made with a key
	// from the token, are what show both sides they talk to each other
	hc := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	resp, err := hc.Post(strings.TrimSuffix(t.Panel, "/")+"/api/v1/node/join", "application/json", bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("cannot reach the panel: %w", err)
	}
	defer resp.Body.Close()
	rb, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != 200 {
		var e struct {
			Error string `json:"error"`
		}
		json.Unmarshal(rb, &e)
		if e.Error == "" {
			e.Error = resp.Status
		}
		return nil, fmt.Errorf("the panel refused: %s", e.Error)
	}
	var jr JoinResponse
	if err := json.Unmarshal(rb, &jr); err != nil {
		return nil, err
	}
	if !hmac.Equal([]byte(jr.Proof), []byte(jr.ResponseProof(key))) {
		return nil, errors.New("the answer did not come from the panel that made this token")
	}
	fp, err := pki.FingerprintPEM([]byte(jr.CA))
	if err != nil || (fp != t.CA && !insecure) {
		return nil, errors.New("the panel's certificate authority does not match the token")
	}
	nd := filepath.Join(dir, "node")
	if err := os.MkdirAll(nd, 0o700); err != nil {
		return nil, err
	}
	st := &State{ID: t.NodeID, Name: jr.Name, Panel: t.Panel, Port: port}
	sb, _ := json.MarshalIndent(st, "", "  ")
	for name, data := range map[string][]byte{"node.key": keyPEM, "node.crt": []byte(jr.Cert), "ca.crt": []byte(jr.CA), "node.json": sb} {
		if err := os.WriteFile(filepath.Join(nd, name), data, 0o600); err != nil {
			return nil, err
		}
	}
	return st, nil
}

// Server is a running node.
type Server struct {
	updateGate     *updateGate
	updating       atomic.Bool
	dir            string
	state          State
	log            *slog.Logger
	logBuf         *LogBuffer
	cert           atomic.Pointer[tls.Certificate] // served to the panel; swapped when renewed
	dnsCert        atomic.Pointer[tls.Certificate] // served for DoT, DoQ and DoH on DNS edge nodes
	caPool         *x509.CertPool
	eng            *engine.Engine
	dns            *dnssrv.Server
	xray           *xray.Manager
	xrayInstalling atomic.Bool
	geo            *geo.Store
	geoBusy        atomic.Bool
	gre            *greController
	wt             *watTunnelService
	started        time.Time

	dnsDiagnosticsInFlight atomic.Int32

	relayMu   sync.RWMutex
	relayURL  string
	relayKey  string
	relayCert string
	relayHTTP *http.Client
	configMu  sync.Mutex

	mu            sync.Mutex
	events        []logs.Conn
	queries       []logs.Query
	dnsOn         bool
	dnsResKey     string
	dohSrv        *http.Server
	dohH3         *dohHTTP3
	dohRoutes     atomic.Pointer[dohRoutes]
	seq           int64
	desiredRev    ConfigRevision
	appliedRev    ConfigRevision
	durableRev    ConfigRevision
	appliedCfg    engine.Config
	hasAppliedCfg bool
	degraded      bool
	applyErr      string
	saveErr       string
	xrayErr       string
	xrayCfgJSON   string
	xrayPending   *xray.Settings

	// Optional subsystem hooks for isolated unit testing.
	applyXrayFn   func(engine.Config) error
	applyEngineFn func(engine.Config) error
	applyDNSFn    func(engine.Config) error
	applyDeltaFn  func(engine.ClientDelta) (engine.Config, error)
	saveConfigFn  func(engine.Config) error
	now           func() time.Time

	sys sysSampler
}

// Run starts the node: engine with the last saved config, then the mTLS API.
func Run(ctx context.Context, dir string, log *slog.Logger) (runErr error) {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	gate := &updateGate{dir: dir, exe: exe, running: version.Version, restart: func() { os.Exit(3) }}
	if err := gate.start(); err != nil {
		return err
	}
	defer func() {
		reason := "node stopped before startup health check"
		if runErr != nil {
			reason = runErr.Error()
		}
		if gate.fail(reason) && runErr == nil {
			runErr = errors.New(reason)
		}
	}()
	nd := filepath.Join(dir, "node")
	sb, err := os.ReadFile(filepath.Join(nd, "node.json"))
	if err != nil {
		return err
	}
	logBuf := NewLogBuffer(log.Handler(), defaultLogBufCap)
	log = slog.New(logBuf)
	s := &Server{dir: nd, updateGate: gate, log: log, logBuf: logBuf, started: time.Now()}
	if err := json.Unmarshal(sb, &s.state); err != nil {
		return err
	}
	gs, err := geo.Open(filepath.Join(dir, "geo"), false)
	if err != nil {
		log.Warn("geo files unavailable", "err", err)
	}
	s.geo = gs
	s.gre = newGREController(filepath.Join(nd, "gre.json"), gre.NewManager(nil), log.With("comp", "gre"))
	if err := s.gre.LoadAndEnsure(ctx); err != nil {
		log.Warn("saved GRE tunnel ensure failed", "err", err)
	}
	s.wt = newWatTunnelService(dir, s.state.Port, log.With("comp", "wattunnel"), nil)
	if err := s.wt.LoadAndEnsure(ctx); err != nil {
		log.Warn("saved WatTunnel state ensure failed", "err", err)
	}
	defer s.wt.close()
	s.xray = xray.NewManager(dir, filepath.Join(dir, "geo"), log.With("comp", "xray"), nil)
	s.eng = engine.New(engine.Options{StateDir: nd, Log: log, Geo: gs, Events: s.addEvent, XrayDial: s.xray.DialWithOutbound, XrayActiveTag: s.xray.ActiveTag})
	s.dns = dnssrv.New(log, nil, s.country, nodeMapper{s}, s.dnsCert.Load)
	s.dns.SetOnQuery(s.addQuery)
	s.dns.SetOnLearn(s.onDNSLearn)
	s.dns.SetOnLearnRefresh(s.onDNSLearn)
	s.dns.SetOnFirstSeen(s.onDNSFirstSeen)
	if err := s.loadBootConfig(); err != nil {
		log.Warn("saved config applied with errors", "err", err)
	}
	defer s.xray.Stop()
	defer s.stopDoH()
	defer s.dns.Stop()
	defer s.eng.Close()
	go s.xray.RunFailoverLoop(ctx)
	go s.gre.Watchdog(ctx)
	wtCtx, stopWatchdog := context.WithCancel(ctx)
	defer stopWatchdog()
	go s.wt.Watchdog(wtCtx)
	if gs != nil {
		go geoLoop(ctx, gs, log)
	}

	cert, err := loadNodeCert(nd)
	if err != nil {
		return err
	}
	s.cert.Store(cert)
	caPEM, err := os.ReadFile(filepath.Join(nd, "ca.crt"))
	if err != nil {
		return err
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)
	s.caPool = pool
	tc := &tls.Config{
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return s.cert.Load(), nil },
		ClientCAs:      pool,
		ClientAuth:     tls.RequireAndVerifyClientCert,
		MinVersion:     tls.VersionTLS13,
		VerifyPeerCertificate: func(_ [][]byte, chains [][]*x509.Certificate) error {
			if len(chains) == 0 || chains[0][0].Subject.CommonName != pki.PanelName {
				return errors.New("not the panel")
			}
			return nil
		},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/hello", func(w http.ResponseWriter, r *http.Request) {
		h := s.hello()
		if err := s.updateGate.confirm(h); err != nil {
			http.Error(w, err.Error(), http.StatusServiceUnavailable)
			return
		}
		writeJSON(w, h)
	})
	mux.HandleFunc("PUT /v1/config", s.putConfig)
	mux.HandleFunc("POST /v1/diag/echo", diagEcho)
	mux.HandleFunc("POST /v1/diag/config-dryrun", diagConfig)
	mux.HandleFunc("POST /v1/map", s.mapL4)
	mux.HandleFunc("GET /v1/poll", s.poll)
	mux.HandleFunc("POST /v1/restart", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]bool{"ok": true})
		go func() { time.Sleep(300 * time.Millisecond); os.Exit(3) }() // systemd starts it again
	})
	mux.HandleFunc("POST /v1/update", s.update)
	mux.HandleFunc("POST /v1/csr", s.newCSR)
	mux.HandleFunc("PUT /v1/cert", s.putCert)
	mux.HandleFunc("POST /v1/xray/test", s.xrayTest)
	mux.HandleFunc("POST /v1/xray/restart", s.xrayRestart)
	mux.HandleFunc("GET /v1/xray/logs", s.xrayLogs)
	mux.HandleFunc("POST /v1/xray/install", s.xrayInstall)
	mux.HandleFunc("POST /v1/xray/upload", s.xrayUpload)
	mux.HandleFunc("POST /v1/dns/lookup", s.dnsLookup)
	mux.HandleFunc("POST /v1/dns/flush", s.dnsFlush)
	mux.HandleFunc("GET /v1/logs", s.nodeLogs)
	mux.HandleFunc("GET /v1/l7/active", s.activeL7)
	mux.HandleFunc("POST /v1/probe", s.serviceProbe)
	s.RegisterPathRoutes(mux)
	mux.HandleFunc("POST /v1/probe/edge", s.edgeProbe)
	mux.HandleFunc("POST /v1/probe/country", s.packetwayCountry)
	mux.HandleFunc("POST /v1/probe/domain", s.domainProbe)
	mux.HandleFunc("POST /v1/diagnostics/dns-upstreams", s.dnsDiagnostics)
	mux.HandleFunc("POST /v1/probe/download", s.downloadArtifact)
	mux.HandleFunc("POST /v1/dns/preflight", s.preflightDNS)
	mux.HandleFunc("POST /v1/geo/update", s.geoUpdate)
	mux.HandleFunc("PATCH /v1/clients", s.patchClients)
	mux.HandleFunc("POST /v1/clients/delta", s.clientDelta)
	s.wt.register(mux)
	mux.HandleFunc("GET /v1/mgmt/gre", s.getMgmtGRE)
	mux.HandleFunc("PUT /v1/mgmt/gre", s.putMgmtGRE)
	mux.HandleFunc("POST /v1/mgmt/gre/commit", s.commitMgmtGRE)
	mux.HandleFunc("POST /v1/mgmt/gre/rollback", s.rollbackMgmtGRE)
	mux.HandleFunc("DELETE /v1/mgmt/gre", s.deleteMgmtGRE)
	srv := &http.Server{
		Addr: fmt.Sprintf(":%d", s.state.Port), Handler: gzipMiddleware(mux), TLSConfig: tc,
		IdleTimeout: 2 * time.Minute, ReadHeaderTimeout: 10 * time.Second,
		HTTP2: &http.HTTP2Config{SendPingTimeout: 30 * time.Second, PingTimeout: 10 * time.Second},
	}
	if err := configureEdgeProbe(srv); err != nil {
		return fmt.Errorf("node probe protocol: %w", err)
	}
	ln, err := net.Listen("tcp", srv.Addr)
	if err != nil {
		return err
	}
	log.Info("node API listening", "port", s.state.Port, "node", s.state.Name)
	go func() {
		<-ctx.Done()
		srv.Close()
	}()
	err = srv.ServeTLS(ln, "", "")
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// loadNodeCert loads node.crt and node.key, and finishes a renewal that stopped half way:
// putCert renames the new key into place first, then the new certificate.
func loadNodeCert(nd string) (*tls.Certificate, error) {
	crt, key := filepath.Join(nd, "node.crt"), filepath.Join(nd, "node.key")
	c, err := tls.LoadX509KeyPair(crt, key)
	if err == nil {
		return &c, nil
	}
	if c2, err2 := tls.LoadX509KeyPair(crt+".new", key); err2 == nil {
		os.Rename(crt+".new", crt)
		return &c2, nil
	}
	return nil, err
}

// newCSR makes a new key to renew the node certificate and returns its certificate request.
// The key waits in node.key.new until putCert gets the certificate.
func (s *Server) newCSR(w http.ResponseWriter, r *http.Request) {
	keyPEM, csrPEM, err := pki.NewNodeKey()
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	if err := writeFileSync(filepath.Join(s.dir, "node.key.new"), keyPEM); err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	writeJSON(w, map[string]any{"csr": string(csrPEM), "addrs": addrStrings()})
}

// putCert installs a renewed certificate for the key from newCSR and serves it at once.
func (s *Server) putCert(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Cert string `json:"cert"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req); err != nil || req.Cert == "" {
		http.Error(w, "cert needed", 400)
		return
	}
	keyPath, crtPath := filepath.Join(s.dir, "node.key"), filepath.Join(s.dir, "node.crt")
	keyPEM, err := os.ReadFile(keyPath + ".new")
	if err != nil {
		http.Error(w, "no renewal was started", 409)
		return
	}
	pair, err := tls.X509KeyPair([]byte(req.Cert), keyPEM)
	if err != nil {
		http.Error(w, "the certificate is not for the new key: "+err.Error(), 400)
		return
	}
	if pair.Leaf == nil {
		if pair.Leaf, err = x509.ParseCertificate(pair.Certificate[0]); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
	}
	if err := pki.VerifyNodeCert(s.caPool, pair.Leaf, s.state.ID, false); err != nil {
		http.Error(w, "the certificate is not valid for this node: "+err.Error(), 400)
		return
	}
	if err := writeFileSync(crtPath+".new", []byte(req.Cert)); err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	if err := os.Rename(keyPath+".new", keyPath); err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	if err := os.Rename(crtPath+".new", crtPath); err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	s.cert.Store(&pair)
	s.log.Info("node certificate renewed", "until", pair.Leaf.NotAfter.Format(time.DateOnly))
	writeJSON(w, map[string]bool{"ok": true})
}

// writeFileSync writes a private file and flushes it to disk before it is renamed into place.
func writeFileSync(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// catchUpGeo updates the geo files at once when the panel has newer ones, so names of a new
// geosite category the panel already answers are not refused here.
func (s *Server) catchUpGeo(panel string) {
	if s.geo == nil || panel == "" || panel <= s.geo.Get().Version || !s.geoBusy.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer s.geoBusy.Store(false)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
		defer cancel()
		if v, changed, err := s.geo.Update(ctx, false); err != nil {
			s.log.Warn("geo update failed", "err", err)
		} else if changed {
			s.log.Info("geo files updated to match the panel", "version", v)
		}
	}()
}

func geoLoop(ctx context.Context, gs *geo.Store, log *slog.Logger) {
	t := time.NewTicker(24 * time.Hour)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if v, changed, err := gs.Update(ctx, false); err != nil {
				log.Warn("geo update failed", "err", err)
			} else if changed {
				log.Info("geo files updated", "version", v)
			}
		}
	}
}

func (s *Server) hello() Hello {
	var xr *xray.Status
	if s.xray != nil {
		st := s.xray.Status()
		xr = &st
	}
	var geoVer string
	if s.geo != nil {
		if f := s.geo.Get(); f != nil {
			geoVer = f.Version
		}
	}
	resolvers := s.resolverStatus()
	var dnsTotal int64
	var incidents []abuse.Decision
	var admission []dnssrv.AdmissionStat
	if s.dns != nil {
		dnsTotal = s.dns.Total()
		incidents = s.dns.Incidents(time.Now())
		admission = s.dns.AdmissionStats()
	}
	sys := s.collectSysStats()
	var engRev ConfigRevision
	if s.eng != nil {
		ec := s.eng.Config()
		engRev = ConfigRevision{Version: ec.Version, ClientRevision: ec.ClientRevision}
	}
	s.mu.Lock()
	applied := s.appliedRev
	if applied.Version == 0 && !s.degraded && engRev.Version > 0 {
		applied = engRev
	}
	desired := s.desiredRev
	if desired.Version == 0 && applied.Version > 0 {
		desired = applied
	}
	durable := s.durableRev
	degraded := s.degraded
	applyErr := joinErrStrings(s.applyErr, s.xrayErr)
	saveErr := s.saveErr
	cfgErr := joinErrStrings(applyErr, saveErr)
	s.mu.Unlock()
	cs := &ConfigStatus{
		Desired:  desired,
		Applied:  applied,
		Durable:  durable,
		Degraded: degraded,
		ApplyErr: applyErr,
		SaveErr:  saveErr,
	}
	var status rollbackStatus
	if s.updateGate != nil {
		s.updateGate.mu.Lock()
		status = s.updateGate.status
		s.updateGate.mu.Unlock()
	}
	return Hello{
		RolledBack: status.RolledBack, LastRollbackReason: status.LastRollbackReason, RolledBackAt: status.RolledBackAt,
		L4Standby: true, ListenerTelemetry: true, DNSBound: resolvers.bound,
		DNSDiagnosticsSupported: true,
		AppliedDNSUpstreams:     resolvers.dns,
		AppliedEngineUpstreams:  resolvers.engine,

		Version:        version.Version,
		Arch:           runtime.GOARCH,
		Addrs:          addrStrings(),
		Started:        s.started.Unix(),
		Config:         applied.Version,
		ClientRevision: applied.ClientRevision,
		ClientDeltas:   true,
		ConfigStatus:   cs,
		Errors:         cfgErr,
		Docker:         version.Docker(),
		Xray:           xr,
		WatTunnel:      s.wt.hello(),
		Sys:            sys,
		GeoVersion:     geoVer,
		DNSRunning:     resolvers.dnsRunning,
		DNSTotal:       dnsTotal,
		Incidents:      incidents, Admission: admission,
	}
}

type sysSampler struct {
	mu           sync.Mutex
	prevCPUTotal uint64
	prevCPUIdle  uint64
	netAt        time.Time
	netRx, netTx uint64
}

var defaultSysSampler sysSampler

// ReadSysStats collects lightweight host telemetry on Linux (/proc + Statfs).
// Returns nil on non-Linux hosts.
func ReadSysStats() *SysStats {
	return defaultSysSampler.read()
}

func (s *Server) collectSysStats() *SysStats {
	return s.sys.read()
}

func (sm *sysSampler) read() *SysStats {
	if runtime.GOOS != "linux" {
		return nil
	}
	var stats SysStats
	stats.CPUs = runtime.NumCPU()
	var anyOK bool

	// Memory from /proc/meminfo
	if b, err := os.ReadFile("/proc/meminfo"); err == nil {
		var memTotal, memAvail, memFree, buffers, cached uint64
		var hasAvail bool
		for _, line := range strings.Split(string(b), "\n") {
			fields := strings.Fields(line)
			if len(fields) < 2 {
				continue
			}
			v, err := strconv.ParseUint(fields[1], 10, 64)
			if err != nil {
				continue
			}
			v *= 1024 // kB -> bytes
			switch fields[0] {
			case "MemTotal:":
				memTotal = v
			case "MemAvailable:":
				memAvail = v
				hasAvail = true
			case "MemFree:":
				memFree = v
			case "Buffers:":
				buffers = v
			case "Cached:":
				cached = v
			}
		}
		if memTotal > 0 {
			if !hasAvail {
				memAvail = memFree + buffers + cached
			}
			stats.MemTotal = memTotal
			if memTotal > memAvail {
				stats.MemUsed = memTotal - memAvail
			}
			anyOK = true
		}
	}

	// Load average from /proc/loadavg
	if b, err := os.ReadFile("/proc/loadavg"); err == nil {
		fields := strings.Fields(string(b))
		if len(fields) >= 1 {
			if l1, err := strconv.ParseFloat(fields[0], 64); err == nil {
				stats.Load1 = l1
				anyOK = true
			}
		}
	}

	// Disk usage for "/"
	var st unix.Statfs_t
	if err := unix.Statfs("/", &st); err == nil && st.Blocks > 0 {
		bsize := uint64(st.Bsize)
		stats.DiskTotal = st.Blocks * bsize
		if st.Blocks >= st.Bfree {
			stats.DiskUsed = (st.Blocks - st.Bfree) * bsize
		}
		anyOK = true
	}

	if b, err := os.ReadFile("/proc/uptime"); err == nil {
		if fields := strings.Fields(string(b)); len(fields) > 0 {
			if seconds, err := strconv.ParseFloat(fields[0], 64); err == nil {
				stats.Uptime = int64(seconds)
			}
		}
	}
	if b, err := os.ReadFile("/proc/net/dev"); err == nil {
		rx, tx := networkTotals(string(b))
		now := time.Now()
		sm.mu.Lock()
		if elapsed := now.Sub(sm.netAt).Seconds(); !sm.netAt.IsZero() && elapsed > 0 {
			if rx >= sm.netRx {
				stats.RxBPS = float64(rx-sm.netRx) / elapsed
			}
			if tx >= sm.netTx {
				stats.TxBPS = float64(tx-sm.netTx) / elapsed
			}
		}
		sm.netAt, sm.netRx, sm.netTx = now, rx, tx
		sm.mu.Unlock()
	}

	// CPU percentage delta from /proc/stat
	if b, err := os.ReadFile("/proc/stat"); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			if !strings.HasPrefix(line, "cpu ") {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) >= 5 {
				var total, idle uint64
				for i, f := range fields[1:] {
					v, err := strconv.ParseUint(f, 10, 64)
					if err != nil {
						continue
					}
					total += v
					if i == 3 || i == 4 { // idle + iowait
						idle += v
					}
				}
				sm.mu.Lock()
				if sm.prevCPUTotal > 0 && total > sm.prevCPUTotal {
					dTotal := total - sm.prevCPUTotal
					var dIdle uint64
					if idle >= sm.prevCPUIdle {
						dIdle = idle - sm.prevCPUIdle
					}
					if dTotal > dIdle {
						stats.CPUPct = float64(dTotal-dIdle) * 100.0 / float64(dTotal)
					}
				}
				sm.prevCPUTotal = total
				sm.prevCPUIdle = idle
				sm.mu.Unlock()
				anyOK = true
			}
			break
		}
	}

	if !anyOK {
		return nil
	}
	return &stats
}

func networkTotals(procNetDev string) (rx, tx uint64) {
	for _, line := range strings.Split(procNetDev, "\n") {
		iface, stats, ok := strings.Cut(line, ":")
		if !ok || strings.TrimSpace(iface) == "lo" {
			continue
		}
		fields := strings.Fields(stats)
		if len(fields) < 9 {
			continue
		}
		r, re := strconv.ParseUint(fields[0], 10, 64)
		t, te := strconv.ParseUint(fields[8], 10, 64)
		if re == nil && te == nil {
			rx, tx = rx+r, tx+t
		}
	}
	return rx, tx
}

func (s *Server) addEvent(c logs.Conn) {
	s.mu.Lock()
	s.seq++
	s.events = append(s.events, c)
	if len(s.events) > 20000 {
		s.events = s.events[len(s.events)-20000:]
	}
	s.mu.Unlock()
}

func (s *Server) addQuery(q logs.Query) {
	s.mu.Lock()
	s.queries = append(s.queries, q)
	if len(s.queries) > 10000 {
		s.queries = s.queries[len(s.queries)-10000:]
	}
	s.mu.Unlock()
}

func (s *Server) country(a netip.Addr) string {
	if s.geo == nil {
		return ""
	}
	if f := s.geo.Get(); f != nil && f.IP != nil {
		return f.IP.Country(a)
	}
	return ""
}

func (s *Server) onDNSLearn(clientID int64, ip netip.Addr) {
	maxDevices := 0
	if s.dns != nil {
		if pol := s.dns.Policy(); pol != nil {
			if cl, ok := pol.ClientByID(clientID); ok && cl != nil {
				maxDevices = cl.MaxDevices
			}
		}
	}
	payload := RelayLearnRequest{
		NodeID:     s.state.ID,
		ClientID:   clientID,
		MaxDevices: maxDevices,
		IP:         ip.String(),
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		resp, err := s.relayRequest(ctx, RelayLearnPath, payload)
		if err != nil {
			if s.log != nil {
				s.log.Debug("relay learn failed", "err", err)
			}
			return
		}
		io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
	}()
}

func (s *Server) onDNSFirstSeen(clientID int64) {
	payload := RelayActivateRequest{
		NodeID:   s.state.ID,
		ClientID: clientID,
	}
	rearm := func() {
		time.AfterFunc(5*time.Second, func() {
			if s.dns == nil {
				return
			}
			if pol := s.dns.Policy(); pol != nil {
				if cl, ok := pol.ClientByID(clientID); ok && cl != nil {
					cl.OnHold.Store(true)
				}
			}
		})
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		resp, err := s.relayRequest(ctx, RelayActivatePath, payload)
		if err != nil {
			if s.log != nil {
				s.log.Debug("relay activate failed", "err", err)
			}
			rearm()
			return
		}
		io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		if resp.StatusCode >= 300 {
			if s.log != nil {
				s.log.Debug("relay activate rejected", "status", resp.StatusCode)
			}
			rearm()
		}
	}()
}

type nodeMapper struct{ s *Server }

func (m nodeMapper) MapL4(ctx context.Context, nodeID, groupID int64, pool, client netip.Addr, name string) error {
	if nodeID == m.s.state.ID {
		_, err := m.s.eng.MapL4(ctx, groupID, client, name)
		return err
	}
	resp, err := m.s.relayRequest(ctx, RelayMapL4Path, RelayMapL4Request{
		NodeID:       m.s.state.ID,
		TargetNodeID: nodeID,
		GroupID:      groupID,
		Pool:         pool.String(),
		Client:       client.String(),
		Name:         name,
	})
	if err != nil {
		return fmt.Errorf("relay mapl4 to panel: %w", err)
	}
	defer resp.Body.Close()
	rb, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<10))
	if resp.StatusCode != http.StatusOK {
		var e struct {
			Error string `json:"error"`
		}
		json.Unmarshal(rb, &e)
		msg := strings.TrimSpace(e.Error)
		if msg == "" {
			msg = strings.TrimSpace(string(rb))
		}
		if msg == "" {
			msg = resp.Status
		}
		return fmt.Errorf("relay mapl4 (%d): %s", resp.StatusCode, msg)
	}
	return nil
}

func joinErrStrings(parts ...string) string {
	var nonEmpty []string
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			nonEmpty = append(nonEmpty, p)
		}
	}
	return strings.Join(nonEmpty, "; ")
}

func cloneConfig(cfg engine.Config) engine.Config {
	out := cfg
	if cfg.Pool != nil {
		out.Pool = append([]string(nil), cfg.Pool...)
	}
	if cfg.Groups != nil {
		out.Groups = make([]engine.GroupConf, len(cfg.Groups))
		for i, g := range cfg.Groups {
			gc := g
			if g.Domains != nil {
				gc.Domains = append([]string(nil), g.Domains...)
			}
			if g.Geosite != nil {
				gc.Geosite = append([]string(nil), g.Geosite...)
			}
			if g.ExcludeDomains != nil {
				gc.ExcludeDomains = append([]string(nil), g.ExcludeDomains...)
			}
			if g.Ports != nil {
				gc.Ports = append([]store.Port(nil), g.Ports...)
			}
			out.Groups[i] = gc
		}
	}
	if cfg.GlobalBypassDomains != nil {
		out.GlobalBypassDomains = append([]string(nil), cfg.GlobalBypassDomains...)
	}
	if cfg.Clients != nil {
		out.Clients = make([]engine.ClientConf, len(cfg.Clients))
		for i, c := range cfg.Clients {
			cc := c
			if c.IPs != nil {
				cc.IPs = append([]string(nil), c.IPs...)
			}
			if c.Groups != nil {
				cc.Groups = append([]int64(nil), c.Groups...)
			}
			out.Clients[i] = cc
		}
	}
	if cfg.Throttle != nil {
		out.Throttle = append([]engine.Throttle(nil), cfg.Throttle...)
	}
	if cfg.Upstreams != nil {
		out.Upstreams = append([]string(nil), cfg.Upstreams...)
	}
	if cfg.Reserved != nil {
		out.Reserved = append([]store.Port(nil), cfg.Reserved...)
	}
	if cfg.Trusted != nil {
		out.Trusted = append([]string(nil), cfg.Trusted...)
	}
	if cfg.ProbePeers != nil {
		out.ProbePeers = append([]engine.ProbePeer(nil), cfg.ProbePeers...)
	}
	if cfg.XrayConfig != nil {
		xc := *cfg.XrayConfig
		out.XrayConfig = &xc
	}
	if cfg.DNS != nil {
		dc := *cfg.DNS
		if dc.Upstreams != nil {
			dc.Upstreams = append([]string(nil), dc.Upstreams...)
		}
		if dc.Targets != nil {
			dc.Targets = append([]engine.DNSTarget(nil), dc.Targets...)
		}
		if dc.Groups != nil {
			dc.Groups = append([]engine.DNSGroup(nil), dc.Groups...)
		}
		if dc.GlobalBypassDomains != nil {
			dc.GlobalBypassDomains = append([]string(nil), dc.GlobalBypassDomains...)
		}
		if dc.Listeners != nil {
			dc.Listeners = append([]config.Listener(nil), dc.Listeners...)
		}
		out.DNS = &dc
	}
	return out
}

func stageCandidateConfig(cfg engine.Config) ([]byte, error) {
	if !validConfig(cfg) {
		return nil, errors.New("invalid config structure")
	}
	if cfg.DNS != nil && cfg.DNS.Enabled {
		if err := config.ValidateQUICListeners(cfg.DNS.Listeners); err != nil {
			return nil, err
		}
		for _, l := range cfg.DNS.Listeners {
			if !l.Enabled {
				continue
			}
			if l.Port < 0 || l.Port > 65535 {
				return nil, fmt.Errorf("invalid DNS listener port %d", l.Port)
			}
			if ip := strings.TrimSpace(l.IP); ip != "" {
				if _, err := netip.ParseAddr(ip); err != nil {
					return nil, fmt.Errorf("invalid DNS listener ip %q", l.IP)
				}
			}
			switch strings.ToLower(strings.TrimSpace(l.Proto)) {
			case "", "udp", "tcp", "dot", "doh", "doq":
			default:
				return nil, fmt.Errorf("invalid DNS listener proto %q", l.Proto)
			}
		}
	}
	b, err := json.Marshal(cfg)
	if err != nil {
		return nil, fmt.Errorf("marshal config: %w", err)
	}
	return b, nil
}

func (s *Server) effectiveAppliedRev() ConfigRevision {
	var engRev ConfigRevision
	if s.eng != nil {
		ec := s.eng.Config()
		engRev = ConfigRevision{Version: ec.Version, ClientRevision: ec.ClientRevision}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.appliedRev.Version > 0 || s.degraded {
		return s.appliedRev
	}
	return engRev
}

func (s *Server) loadBootConfig() error {
	if s.dir == "" {
		return nil
	}
	s.configMu.Lock()
	defer s.configMu.Unlock()
	b, err := os.ReadFile(filepath.Join(s.dir, "config.json"))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		s.mu.Lock()
		s.degraded = true
		s.applyErr = fmt.Sprintf("read boot config: %v", err)
		s.mu.Unlock()
		return err
	}
	var cfg engine.Config
	if err := json.Unmarshal(b, &cfg); err != nil {
		s.mu.Lock()
		s.degraded = true
		s.applyErr = fmt.Sprintf("decode boot config: %v", err)
		s.mu.Unlock()
		return err
	}
	if _, err := stageCandidateConfig(cfg); err != nil {
		s.mu.Lock()
		s.degraded = true
		s.applyErr = fmt.Sprintf("invalid boot config: %v", err)
		s.mu.Unlock()
		return err
	}
	rev := ConfigRevision{Version: cfg.Version, ClientRevision: cfg.ClientRevision}
	s.mu.Lock()
	s.durableRev = rev
	s.desiredRev = rev
	s.mu.Unlock()
	if err, degraded := s.applyCandidate(cfg, engine.Config{}, false, &ServerTimings{}); err != nil {
		s.mu.Lock()
		s.degraded = degraded || true
		s.applyErr = err.Error()
		s.mu.Unlock()
		return err
	}
	s.mu.Lock()
	s.appliedRev = rev
	s.appliedCfg = cloneConfig(cfg)
	s.hasAppliedCfg = true
	s.degraded = false
	s.applyErr = ""
	s.mu.Unlock()
	return nil
}

func (s *Server) runApplyXray(cfg engine.Config) error {
	if s.applyXrayFn != nil {
		return s.applyXrayFn(cfg)
	}
	return s.applyXray(cfg)
}

func (s *Server) runApplyEngine(cfg engine.Config) error {
	if s.applyEngineFn != nil {
		return s.applyEngineFn(cfg)
	}
	if s.eng == nil {
		return nil
	}
	return s.eng.Apply(cfg)
}

func (s *Server) runApplyDNS(cfg engine.Config) error {
	if s.applyDNSFn != nil {
		return s.applyDNSFn(cfg)
	}
	s.SetPathProbeAllowlist(cfg.PathMonitor)
	return s.applyDNS(cfg)
}

func (s *Server) runSaveConfig(cfg engine.Config, preMarshaled []byte) error {
	if s.saveConfigFn != nil {
		return s.saveConfigFn(cfg)
	}
	if preMarshaled != nil {
		return s.saveConfigBytes(preMarshaled)
	}
	return s.saveConfig(cfg)
}

func (s *Server) applyAll(cfg engine.Config) error {
	err, _ := s.applyCandidate(cfg, engine.Config{}, false, &ServerTimings{})
	return err
}

// applyCandidate stages subsystems sequentially (xray -> engine -> dns) and rolls
// back any touched subsystems on failure. When rollback fails or no prior working
// config exists, degraded is true so callers never advertise the failed revision.
func (s *Server) applyCandidate(cfg, prev engine.Config, hasPrev bool, t *ServerTimings) (error, bool) {
	rollback := func(step int, cause error) (error, bool) {
		target := engine.Config{}
		if hasPrev {
			target = prev
		}
		var rbErrs []error
		if step >= 3 {
			if err := s.runApplyDNS(target); err != nil {
				rbErrs = append(rbErrs, fmt.Errorf("dns edge: %w", err))
			}
		}
		if step >= 2 {
			if err := s.runApplyEngine(target); err != nil {
				rbErrs = append(rbErrs, err)
			}
		}
		if step >= 1 {
			if err := s.runApplyXray(target); err != nil {
				rbErrs = append(rbErrs, fmt.Errorf("xray: %w", err))
			}
		}
		if len(rbErrs) > 0 {
			return fmt.Errorf("%w; rollback failed: %w", cause, errors.Join(rbErrs...)), true
		}
		return cause, !hasPrev
	}

	start := time.Now()
	if err := s.runApplyXray(cfg); err != nil {
		t.XrayMS = elapsed(start)
		return rollback(1, fmt.Errorf("xray: %w", err))
	}
	t.XrayMS = elapsed(start)

	start = time.Now()
	if err := s.runApplyEngine(cfg); err != nil {
		t.EngineMS = elapsed(start)
		return rollback(2, err)
	}
	t.EngineMS = elapsed(start)

	start = time.Now()
	if err := s.runApplyDNS(cfg); err != nil {
		t.DNSMS = elapsed(start)
		return rollback(3, fmt.Errorf("dns edge: %w", err))
	}
	t.DNSMS = elapsed(start)

	return nil, false
}

func (s *Server) applyXray(cfg engine.Config) error {
	if s.xray == nil {
		return nil
	}
	if !cfg.XrayEnabled || cfg.XrayConfig == nil || !cfg.XrayConfig.Enabled {
		s.xray.Stop()
		s.mu.Lock()
		s.xrayCfgJSON = ""
		s.xrayPending = nil
		s.xrayErr = ""
		s.mu.Unlock()
		return nil
	}
	instVer, installed := s.xray.InstalledVersion()
	if !installed || (cfg.XrayVersion != "" && instVer != cfg.XrayVersion) {
		pending := *cfg.XrayConfig
		s.mu.Lock()
		s.xrayPending = &pending
		s.mu.Unlock()
		if s.xrayInstalling.CompareAndSwap(false, true) {
			ver := cfg.XrayVersion
			mirror := cfg.XrayConfig.MirrorURL
			go func() {
				defer s.xrayInstalling.Store(false)
				ictx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
				defer cancel()
				s.log.Info("installing xray-core on node", "version", ver)
				installedVer, err := s.xray.InstallVersion(ictx, ver, mirror)
				if err != nil {
					s.log.Warn("xray-core install failed", "err", err)
					s.mu.Lock()
					s.xrayErr = "xray install: " + err.Error()
					s.mu.Unlock()
					return
				}
				s.log.Info("xray-core installed on node", "version", installedVer)
				s.mu.Lock()
				p := s.xrayPending
				s.mu.Unlock()
				if p == nil || !p.Enabled {
					return
				}
				if err := s.xray.Apply(*p); err != nil {
					s.log.Warn("xray apply after install failed", "err", err)
					s.mu.Lock()
					s.xrayErr = "xray: " + err.Error()
					s.mu.Unlock()
					return
				}
				hash := xray.EffectiveConfigHash(*p)
				s.mu.Lock()
				s.xrayCfgJSON = hash
				s.xrayErr = ""
				s.mu.Unlock()
			}()
		}
		return nil
	}
	if s.xrayInstalling.Load() {
		pending := *cfg.XrayConfig
		s.mu.Lock()
		s.xrayPending = &pending
		s.mu.Unlock()
		return nil
	}
	hash := xray.EffectiveConfigHash(*cfg.XrayConfig)
	s.mu.Lock()
	same := hash == s.xrayCfgJSON
	s.mu.Unlock()
	if !same || !s.xray.Status().Running {
		if err := s.xray.Apply(*cfg.XrayConfig); err != nil {
			return err
		}
		s.mu.Lock()
		s.xrayCfgJSON = hash
		s.xrayErr = ""
		s.mu.Unlock()
	} else {
		s.mu.Lock()
		s.xrayErr = ""
		s.mu.Unlock()
	}
	return nil
}

func (s *Server) applyDNS(cfg engine.Config) error {
	if cfg.DNS == nil || !cfg.DNS.Enabled {
		s.setRelay("", "", "")
		s.mu.Lock()
		on := s.dnsOn
		s.dnsOn = false
		s.mu.Unlock()
		if on && s.dns != nil {
			s.dns.Stop()
		}
		s.stopDoH()
		return nil
	}
	if s.dns == nil {
		return errors.New("dns server not available")
	}
	dc := cfg.DNS
	// Validate all live PacketWay settings before replacing any listeners or
	// mutating their policy, so a rejected snapshot leaves the old DNS intact.
	if err := dc.Admission.Validate(); err != nil {
		return err
	}
	abuseConfig := dc.Abuse
	if abuseConfig.Mode == "" {
		abuseConfig.Mode = "report"
	}
	if err := abuseConfig.Validate(); err != nil {
		return err
	}
	if err := dc.Synthetic.Validate(); err != nil {
		return err
	}
	pol := dnssrv.NewPolicy()
	pol.Whitelist = cfg.Whitelist
	pol.Domain = strings.ToLower(strings.TrimSpace(dc.Domain))
	if dc.TTL > 0 {
		pol.TTL = uint32(dc.TTL)
	}
	for _, t := range dc.Targets {
		tr := &dnssrv.Target{NodeID: t.NodeID, Name: t.Name, Up: t.Up}
		tr.Addr4, _ = netip.ParseAddr(t.Addr4)
		tr.Addr6, _ = netip.ParseAddr(t.Addr6)
		pol.Targets[t.NodeID] = tr
	}
	var mg []match.Group
	for _, g := range dc.Groups {
		r := &dnssrv.GroupRule{Packetway: g.Packetway, ID: g.ID, Name: g.Name, Layer: logs.L7, NodeID: g.NodeID, NodeIDs: g.NodeIDs, PreferredNodeID: g.PreferredNodeID}
		if g.Layer == "L4" {
			r.Layer = logs.L4
			r.Pool, _ = netip.ParseAddr(g.PoolIP)
			if !r.Pool.IsValid() {
				continue
			}
		}
		pol.Groups[g.ID] = r
		mg = append(mg, match.Group{ID: g.ID, Domains: g.Domains, ExcludeDomains: g.ExcludeDomains, Geosite: g.Geosite})
	}
	var site *geo.Site
	if s.geo != nil {
		if f := s.geo.Get(); f != nil {
			site = f.Site
		}
	}
	pol.Matcher = match.BuildWithGlobalBypass(mg, dc.GlobalBypassDomains, site)
	for _, c := range cfg.Clients {
		cr := &dnssrv.ClientRule{
			ID:         c.ID,
			AuthKey:    c.AuthKey,
			MaxDevices: c.MaxDevices,
			All:        c.All,
			Groups:     map[int64]bool{},
			Blocked:    c.Blocked,
		}
		cr.OnHold.Store(c.OnHold)
		for _, gid := range c.Groups {
			cr.Groups[gid] = true
		}
		pol.AddClient(cr, c.IPs)
	}
	listeners := dc.Listeners
	if len(listeners) == 0 {
		listeners = []config.Listener{
			{Proto: "udp", IP: "0.0.0.0", Port: 53, Enabled: true},
			{Proto: "tcp", IP: "0.0.0.0", Port: 53, Enabled: true},
		}
	}
	if err := config.ValidateQUICListeners(listeners); err != nil {
		return err
	}
	var dnsListeners []config.Listener
	var dohListener *config.Listener
	for i := range listeners {
		l := listeners[i]
		if l.Proto == "doh" {
			if l.Enabled && dohListener == nil {
				cp := l
				dohListener = &cp
			}
			continue
		}
		if cfg.L7 && l.Enabled && (l.Proto == "dot" || l.Proto == "tcp") && (l.Port == 80 || l.Port == 443) {
			return fmt.Errorf("%s listener conflicts with L7 on port %d", l.Proto, l.Port)
		}
		dnsListeners = append(dnsListeners, l)
	}

	var pair *tls.Certificate
	for _, l := range listeners {
		if !l.Enabled || (l.Proto != "dot" && l.Proto != "doh" && l.Proto != "doq") {
			continue
		}
		parsed, err := tls.X509KeyPair([]byte(dc.TLSCertPEM), []byte(dc.TLSKeyPEM))
		if err != nil {
			return fmt.Errorf("DNS TLS key pair: %w", err)
		}
		if err := dnssrv.VerifyCertificate(&parsed, dc.Domain, nil, time.Now()); err != nil {
			return fmt.Errorf("DNS certificate: %w", err)
		}
		pair = &parsed
		break
	}
	cache := 0
	if dc.Cache {
		cache = 50000
	}
	resKey := fmt.Sprintf("%d|%s", cache, strings.Join(dc.Upstreams, "\x00"))
	s.mu.Lock()
	resChanged := s.dnsResKey != resKey
	s.mu.Unlock()
	var nextResolver *resolver.Resolver
	if resChanged {
		var err error
		nextResolver, err = resolver.New(dc.Upstreams, cache)
		if err != nil {
			return fmt.Errorf("dns resolver: %w", err)
		}
	}
	// Keep serving an existing certificate while replacement sockets are
	// staged. Only the first encrypted listener needs a certificate up front.
	old := s.dnsCert.Load()
	if pair != nil && old == nil {
		s.dnsCert.Store(pair)
	}
	err := s.dns.StartWithCommit(config.DNS{Listeners: dnsListeners}, func() error { return s.applyDoH(cfg.L7, dohListener) })
	if err != nil {
		s.dnsCert.Store(old)
		return err
	}
	s.dnsCert.Store(pair)
	s.mu.Lock()
	s.dnsOn = true
	s.mu.Unlock()
	if err := s.applyPacketWay(dc); err != nil {
		return err
	}
	s.dns.SetPolicy(pol)
	s.dns.SetLearnTTL(time.Duration(dc.AutoLearnTTLH) * time.Hour)

	relayURL := strings.TrimRight(strings.TrimSpace(dc.PanelURL), "/")
	if relayURL == "" {
		relayURL = strings.TrimRight(strings.TrimSpace(s.state.Panel), "/")
	}
	s.setRelay(relayURL, dc.RelayToken, dc.TLSCertPEM)

	if nextResolver != nil {
		s.dns.SetResolver(nextResolver)
		s.mu.Lock()
		s.dnsResKey = resKey
		s.mu.Unlock()
	}

	return nil
}

type dohRoutes struct {
	mux    *http.ServeMux
	altSvc string
}

type dohHTTP3 struct {
	server   *http3.Server
	listener *dnssrv.QUICListener
}

func (h *dohHTTP3) close() {
	if h != nil {
		h.server.Close()
		h.listener.Close()
	}
}

func (s *Server) serveDoH(w http.ResponseWriter, r *http.Request) {
	routes := s.dohRoutes.Load()
	if r.ProtoMajor < 3 && routes.altSvc != "" {
		w.Header().Set("Alt-Svc", routes.altSvc)
	}
	routes.mux.ServeHTTP(w, r)
}

func (s *Server) applyDoH(l7Enabled bool, l *config.Listener) error {
	if l == nil || !l.Enabled {
		s.stopDoH()
		return nil
	}
	if s.dnsCert.Load() == nil {
		return errors.New("DoH requires a valid TLS certificate")
	}
	port := l.EdgePort()
	if l7Enabled && (port == 443 || port == 80) {
		return fmt.Errorf("DoH listener conflicts with L7 on port %d", port)
	}
	ip := strings.TrimSpace(l.IP)
	if ip == "" {
		ip = "0.0.0.0"
	} else if a, err := netip.ParseAddr(ip); err != nil || !a.Is4() {
		return errors.New("DoH requires an IPv4 listen address")
	}
	dohPath := strings.TrimSpace(l.Path)
	if dohPath == "" {
		dohPath = "/dns-query"
	}
	if !strings.HasPrefix(dohPath, "/") {
		dohPath = "/" + dohPath
	}
	dohPath = strings.TrimRight(dohPath, "/")
	if !config.ValidPath(dohPath) || strings.Contains(dohPath, "//") {
		return errors.New("invalid DoH path")
	}
	addr := net.JoinHostPort(ip, strconv.Itoa(port))
	mux := http.NewServeMux()
	mux.HandleFunc(dohPath, func(w http.ResponseWriter, r *http.Request) {
		s.dns.ServeDoHWithToken(w, r, remoteIPFromReq(r), "")
	})
	mux.HandleFunc(dohPath+"/{token}", func(w http.ResponseWriter, r *http.Request) {
		s.dns.ServeDoHWithToken(w, r, remoteIPFromReq(r), r.PathValue("token"))
	})
	routes := &dohRoutes{mux: mux}
	if l.HTTP3 {
		routes.altSvc = fmt.Sprintf(`h3=":%d"; ma=86400`, port)
	}
	tc := &tls.Config{
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			c := s.dnsCert.Load()
			if c == nil {
				return nil, errors.New("no TLS certificate")
			}
			return c, nil
		},
		MinVersion: tls.VersionTLS12,
	}
	// Stage both sockets before changing the handler or retiring a listener.
	s.mu.Lock()
	old, oldH3 := s.dohSrv, s.dohH3
	s.mu.Unlock()
	srv := old
	var ln net.Listener
	if old == nil || old.Addr != addr {
		var err error
		ln, err = net.Listen("tcp4", addr)
		if err != nil {
			return err
		}
		srv = &http.Server{
			Addr:              addr,
			Handler:           http.HandlerFunc(s.serveDoH),
			TLSConfig:         tc,
			ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout:       10 * time.Second,
			WriteTimeout:      15 * time.Second,
			IdleTimeout:       30 * time.Second,
		}
	}
	var h3 *dohHTTP3
	if l.HTTP3 {
		if oldH3 != nil && oldH3.server.Addr == addr {
			h3 = oldH3
		} else {
			ql, err := dnssrv.ListenQUIC(addr, http3.ConfigureTLSConfig(tc.Clone()), 16)
			if err != nil {
				if ln != nil {
					ln.Close()
				}
				return fmt.Errorf("DoH HTTP/3 UDP %s: %w", addr, err)
			}
			h3 = &dohHTTP3{
				server: &http3.Server{
					Addr:              addr,
					Handler:           srv.Handler,
					ReadHeaderTimeout: 10 * time.Second,
					IdleTimeout:       30 * time.Second,
				},
				listener: ql,
			}
		}
	}
	s.mu.Lock()
	s.dohRoutes.Store(routes)
	s.dohSrv, s.dohH3 = srv, h3
	s.mu.Unlock()
	if ln != nil {
		go func() {
			if err := srv.ServeTLS(ln, "", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
				s.log.Warn("node DoH server stopped", "addr", addr, "err", err)
			}
		}()
		if old != nil {
			old.Close()
		}
	}
	if oldH3 != h3 {
		if h3 != nil {
			go func() {
				if err := h3.server.ServeListener(h3.listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
					s.log.Warn("node HTTP/3 server stopped", "addr", addr, "err", err)
				}
			}()
		}
		oldH3.close()
	}
	if ln != nil || oldH3 != h3 {
		s.log.Info("edge DoH server started", "addr", addr, "path", dohPath, "http3", l.HTTP3)
	}
	return nil
}

func (s *Server) stopDoH() {
	s.mu.Lock()
	srv, h3 := s.dohSrv, s.dohH3
	s.dohSrv, s.dohH3 = nil, nil
	s.mu.Unlock()
	if srv != nil {
		srv.Close()
	}
	h3.close()
}

func remoteIPFromReq(r *http.Request) netip.Addr {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}
	}
	return ip.Unmap()
}

func (s *Server) putConfig(w http.ResponseWriter, r *http.Request) {
	var t ServerTimings
	defer func() {
		if s.log != nil {
			s.log.Info("config request", "req_id", safeRequestID(r), "timings", t)
		}
	}()
	cfg, _, err := readConfig(r, &t)
	if err != nil {
		t.respond(w, r, 400, map[string]string{"error": "invalid config"})
		return
	}
	start := time.Now()
	s.configMu.Lock()
	t.LockWaitMS = elapsed(start)
	start = time.Now()
	stagedBytes, stageErr := stageCandidateConfig(cfg)
	t.ValidateMS = elapsed(start)
	if stageErr != nil {
		s.configMu.Unlock()
		t.respond(w, r, 400, map[string]string{"error": stageErr.Error()})
		return
	}
	current := s.effectiveAppliedRev()
	if cfg.Version < current.Version || (cfg.Version == current.Version && cfg.ClientRevision < current.ClientRevision) {
		s.configMu.Unlock()
		t.respond(w, r, 200, map[string]bool{"ok": true})
		return
	}
	candRev := ConfigRevision{Version: cfg.Version, ClientRevision: cfg.ClientRevision}
	s.mu.Lock()
	s.desiredRev = candRev
	prevCfg, hasPrev := s.appliedCfg, s.hasAppliedCfg
	if !hasPrev && !s.degraded && s.eng != nil {
		if ec := s.eng.Config(); ec.Version > 0 {
			prevCfg = cloneConfig(ec)
			hasPrev = true
			if s.appliedRev.Version == 0 {
				s.appliedRev = ConfigRevision{Version: ec.Version, ClientRevision: ec.ClientRevision}
			}
		}
	}
	s.mu.Unlock()

	applyErr, degraded := s.applyCandidate(cfg, prevCfg, hasPrev, &t)
	if applyErr != nil {
		s.mu.Lock()
		s.degraded = degraded
		s.applyErr = applyErr.Error()
		s.mu.Unlock()
		s.configMu.Unlock()
		t.respond(w, r, 200, map[string]any{"ok": false, "error": applyErr.Error()})
		return
	}

	start = time.Now()
	s.catchUpGeo(cfg.Geo)
	t.GeoMS = elapsed(start)
	s.mu.Lock()
	s.appliedRev = candRev
	s.appliedCfg = cloneConfig(cfg)
	s.hasAppliedCfg = true
	s.degraded = false
	s.applyErr = ""
	s.mu.Unlock()

	start = time.Now()
	saveErr := s.runSaveConfig(cfg, stagedBytes)
	t.SaveMS = elapsed(start)
	s.mu.Lock()
	if saveErr != nil {
		s.saveErr = "save config: " + saveErr.Error()
	} else {
		s.durableRev = candRev
		s.saveErr = ""
	}
	saveMsg := s.saveErr
	s.mu.Unlock()
	s.configMu.Unlock()
	out := map[string]any{"ok": saveErr == nil}
	if saveErr != nil {
		out["error"] = saveMsg
	}
	t.respond(w, r, 200, out)
}

func (s *Server) mapL4(w http.ResponseWriter, r *http.Request) {
	var m MapRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&m); err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	c, err := netip.ParseAddr(m.Client)
	if err != nil {
		http.Error(w, "bad client", 400)
		return
	}
	real, err := s.eng.MapL4(r.Context(), m.Group, c, m.Name)
	if err != nil {
		w.WriteHeader(502)
		writeJSON(w, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, map[string]string{"real": real.String()})
}

// poll returns stats since the last poll and the connection events after seq.
func (s *Server) poll(w http.ResponseWriter, r *http.Request) {
	var after int64
	fmt.Sscan(r.URL.Query().Get("after"), &after)
	p := Poll{Hello: s.hello(), Stats: s.eng.Stats()}
	if err := s.updateGate.confirm(p.Hello); err != nil {
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
		return
	}
	if s.dns != nil {
		p.Leases = s.dns.Affinity.Snapshot(0, true, time.Now())
	}
	s.mu.Lock()
	// events up to "after" reached the panel: drop them, then send the next ones
	first := s.seq - int64(len(s.events)) + 1
	if after >= first {
		n := after - first + 1
		if n > int64(len(s.events)) {
			n = int64(len(s.events))
		}
		s.events = s.events[n:]
		first += n
	}
	cnt := len(s.events)
	if cnt > 5000 {
		cnt = 5000
	}
	p.Events = append([]logs.Conn(nil), s.events[:cnt]...)
	if cnt > 0 {
		p.Seq = first + int64(cnt) - 1
	} else {
		p.Seq = s.seq
	}
	var qcnt int
	if len(s.queries) > 0 {
		qcnt = len(s.queries)
		if qcnt > 5000 {
			qcnt = 5000
		}
		p.Queries = append([]logs.Query(nil), s.queries[:qcnt]...)
	}
	s.mu.Unlock()
	var buf bytes.Buffer
	if err := json.NewEncoder(&buf).Encode(p); err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if _, err := w.Write(buf.Bytes()); err == nil && qcnt > 0 {
		s.mu.Lock()
		if qcnt > len(s.queries) {
			qcnt = len(s.queries)
		}
		s.queries = s.queries[qcnt:]
		s.mu.Unlock()
	}
}

// update downloads a new binary from the URL the panel gives, checks it against the SHA-256
// the panel sends over mTLS, swaps it and restarts.
func (s *Server) update(w http.ResponseWriter, r *http.Request) {
	var req struct {
		URL    string `json:"url"`
		SHA256 string `json:"sha256"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil || req.URL == "" {
		http.Error(w, "url needed", 400)
		return
	}
	want, err := hex.DecodeString(req.SHA256)
	if err != nil || len(want) != sha256.Size {
		http.Error(w, "sha256 needed", 400)
		return
	}
	if version.Docker() {
		// a new binary would be lost with the container: the image is updated instead
		http.Error(w, version.DockerUpdate, 409)
		return
	}
	if !s.updating.CompareAndSwap(false, true) {
		http.Error(w, "update already running", 409)
		return
	}
	defer s.updating.Store(false)
	exe, err := os.Executable()
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	// the panel may have no trusted certificate; the SHA-256 is what proves the binary
	hc := &http.Client{Timeout: 5 * time.Minute, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: strings.HasPrefix(req.URL, s.state.Panel)}}}
	resp, err := hc.Get(req.URL)
	if err != nil {
		http.Error(w, err.Error(), 502)
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		http.Error(w, resp.Status, 502)
		return
	}
	if err := applySelfUpdate(r.Context(), filepath.Dir(s.dir), exe, resp.Body, want); err != nil {
		http.Error(w, err.Error(), 502)
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
	go func() { time.Sleep(300 * time.Millisecond); os.Exit(3) }()
}

func (s *Server) xrayTest(w http.ResponseWriter, r *http.Request) {
	if s.xray == nil {
		http.Error(w, "xray manager not available", 503)
		return
	}
	var req XrayTestRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		http.Error(w, err.Error(), 400)
		return
	}
	tag := strings.TrimSpace(req.Tag)
	if tag != "" {
		// Allow matching either outbound tag or outbound ID.
		for _, o := range s.xray.Settings().Outbounds {
			if o.Tag == tag || o.ID == tag {
				tag = o.Tag
				break
			}
		}
		res := s.xray.TestOutbound(r.Context(), tag)
		writeJSON(w, XrayTestResponse{Results: []xray.TestResult{res}})
		return
	}
	writeJSON(w, XrayTestResponse{Results: s.xray.TestAll(r.Context())})
}

func (s *Server) xrayRestart(w http.ResponseWriter, r *http.Request) {
	if s.xray == nil {
		http.Error(w, "xray manager not available", 503)
		return
	}
	if err := s.xray.Restart(); err != nil {
		w.WriteHeader(500)
		writeJSON(w, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}

func (s *Server) xrayLogs(w http.ResponseWriter, r *http.Request) {
	if s.xray == nil {
		http.Error(w, "xray manager not available", 503)
		return
	}
	n := 200
	if q := r.URL.Query().Get("lines"); q != "" {
		if parsed, err := strconv.Atoi(q); err == nil && parsed > 0 {
			n = parsed
		}
	}
	writeJSON(w, XrayLogsResponse{Lines: s.xray.Logs(n)})
}

func (s *Server) xrayInstall(w http.ResponseWriter, r *http.Request) {
	if s.xray == nil {
		http.Error(w, "xray manager not available", 503)
		return
	}
	var req XrayInstallRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	var ver string
	var err error
	if strings.TrimSpace(req.URL) == "" && strings.TrimSpace(req.Version) != "" {
		ver, err = s.xray.InstallVersion(r.Context(), strings.TrimSpace(req.Version), strings.TrimSpace(req.Mirror))
	} else if strings.TrimSpace(req.URL) != "" {
		ver, err = s.xray.InstallFromURL(r.Context(), req.URL, req.SHA256)
	} else {
		http.Error(w, "url or version needed", 400)
		return
	}
	if err != nil {
		w.WriteHeader(502)
		writeJSON(w, map[string]string{"error": err.Error()})
		return
	}
	s.applyPendingXray()
	writeJSON(w, map[string]any{"ok": true, "version": ver})
}

func (s *Server) xrayUpload(w http.ResponseWriter, r *http.Request) {
	if s.xray == nil {
		http.Error(w, "xray manager not available", 503)
		return
	}
	filename := strings.TrimSpace(r.URL.Query().Get("filename"))
	if filename == "" {
		filename = "xray"
	}
	ver, err := s.xray.InstallUploaded(io.LimitReader(r.Body, 128<<20), filename)
	if err != nil {
		w.WriteHeader(400)
		writeJSON(w, map[string]string{"error": err.Error()})
		return
	}
	s.applyPendingXray()
	writeJSON(w, map[string]any{"ok": true, "version": ver})
}

func (s *Server) applyPendingXray() {
	s.mu.Lock()
	p := s.xrayPending
	s.mu.Unlock()
	if p == nil || !p.Enabled {
		return
	}
	if err := s.xray.Apply(*p); err != nil {
		s.log.Warn("xray apply after install failed", "err", err)
		s.mu.Lock()
		s.xrayErr = "xray: " + err.Error()
		s.mu.Unlock()
		return
	}
	hash := xray.EffectiveConfigHash(*p)
	s.mu.Lock()
	s.xrayCfgJSON = hash
	s.xrayErr = ""
	s.mu.Unlock()
}

func (s *Server) dnsLookup(w http.ResponseWriter, r *http.Request) {
	if s.dns == nil {
		http.Error(w, "dns server not available", 503)
		return
	}
	var req DNSLookupRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		http.Error(w, "name needed", 400)
		return
	}
	qtypeStr := strings.ToUpper(strings.TrimSpace(req.Type))
	if qtypeStr == "" {
		qtypeStr = "A"
	}
	qtype, ok := dns.StringToType[qtypeStr]
	if !ok {
		http.Error(w, "unsupported record type", 400)
		return
	}
	clientIP := netip.MustParseAddr("127.0.0.1")
	if c := strings.TrimSpace(req.Client); c != "" {
		parsed, err := netip.ParseAddr(c)
		if err != nil {
			http.Error(w, "bad client ip", 400)
			return
		}
		clientIP = parsed.Unmap()
	}

	fqdn := dns.Fqdn(name)
	msg := new(dns.Msg)
	msg.SetQuestion(fqdn, qtype)
	msg.RecursionDesired = true

	start := time.Now()
	resp, _, _, _ := s.dns.Lookup(r.Context(), name, qtype, clientIP)
	ms := time.Since(start).Milliseconds()

	out := DNSLookupResult{
		Name:    strings.TrimSuffix(strings.ToLower(name), "."),
		Type:    qtypeStr,
		Answers: []string{},
		MS:      ms,
	}
	if pol := s.dns.Policy(); pol != nil && pol.Matcher != nil {
		if gid := pol.Matcher.Match(fqdn); gid != 0 {
			if g := pol.Groups[gid]; g != nil {
				out.Group = g.Name
				out.GroupID = g.ID
				out.NodeID = g.NodeID
				if out.NodeID == 0 && len(g.NodeIDs) > 0 {
					out.NodeID = g.NodeIDs[0]
				}
				if g.Layer == logs.L4 {
					out.Layer = "L4"
				} else {
					out.Layer = "L7"
				}
			}
		}
	}
	if resp == nil {
		out.Error = "no response"
	} else {
		out.Rcode = dns.RcodeToString[resp.Rcode]
		for _, rr := range resp.Answer {
			switch a := rr.(type) {
			case *dns.A:
				out.Answers = append(out.Answers, a.A.String())
			case *dns.AAAA:
				out.Answers = append(out.Answers, a.AAAA.String())
			case *dns.CNAME:
				out.Answers = append(out.Answers, strings.TrimSuffix(a.Target, "."))
			case *dns.TXT:
				out.Answers = append(out.Answers, strings.Join(a.Txt, " "))
			default:
				out.Answers = append(out.Answers, rr.String())
			}
		}
	}
	writeJSON(w, out)
}

func (s *Server) dnsFlush(w http.ResponseWriter, r *http.Request) {
	if s.dns != nil {
		if res := s.dns.Resolver(); res != nil {
			if flusher, ok := any(res).(interface{ Flush() }); ok {
				flusher.Flush()
			} else if nr, err := resolver.New(res.Upstreams(), 50000); err == nil {
				s.dns.SetResolver(nr)
			}
		}
	}
	writeJSON(w, map[string]bool{"ok": true})
}

func (s *Server) nodeLogs(w http.ResponseWriter, r *http.Request) {
	if s.logBuf == nil {
		writeJSON(w, NodeLogsResponse{Lines: []NodeLogLine{}})
		return
	}
	q := r.URL.Query()
	lines, _ := strconv.Atoi(q.Get("lines"))
	level := q.Get("level")
	since, _ := strconv.ParseInt(q.Get("since"), 10, 64)
	writeJSON(w, NodeLogsResponse{Lines: s.logBuf.Query(lines, level, since)})
}

func (s *Server) geoUpdate(w http.ResponseWriter, r *http.Request) {
	if s.geo == nil {
		http.Error(w, "geo store not available", 503)
		return
	}
	ver, changed, err := s.geo.Update(r.Context(), true)
	if err != nil {
		w.WriteHeader(502)
		writeJSON(w, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, GeoUpdateResponse{Version: ver, Changed: changed})
}

func (s *Server) patchClients(w http.ResponseWriter, r *http.Request) {
	s.configMu.Lock()
	defer s.configMu.Unlock()
	var req ClientsPatchRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 16<<20)).Decode(&req); err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	if s.eng != nil {
		if err := s.eng.UpdateClients(req.Clients); err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
	}
	if s.dns != nil {
		if cur := s.dns.Policy(); cur != nil {
			next := dnssrv.NewPolicy()
			next.Matcher = cur.Matcher
			next.Groups = cur.Groups
			next.Targets = cur.Targets
			next.Whitelist = cur.Whitelist
			next.TTL = cur.TTL
			next.Domain = cur.Domain
			for _, c := range req.Clients {
				cr := &dnssrv.ClientRule{
					ID:         c.ID,
					AuthKey:    c.AuthKey,
					MaxDevices: c.MaxDevices,
					All:        c.All,
					Groups:     map[int64]bool{},
					Blocked:    c.Blocked,
				}
				cr.OnHold.Store(c.OnHold)
				for _, gid := range c.Groups {
					cr.Groups[gid] = true
				}
				next.AddClient(cr, c.IPs)
			}
			s.dns.SetPolicy(next)
		}
	}
	s.mu.Lock()
	if s.hasAppliedCfg {
		s.appliedCfg.Clients = append([]engine.ClientConf(nil), req.Clients...)
	}
	s.mu.Unlock()
	writeJSON(w, map[string]bool{"ok": true})
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

// DialFunc dials a TCP connection to a node's management address (e.g. direct or via Xray).
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// Client is the panel's connection to one node.
type Client struct {
	lifetime context.Context
	stop     context.CancelFunc
	opts     ClientOptions
	mode     string
	certSent atomic.Bool
	traces   traceHistory
	fresh    func(string) *Client
	ID       int64
	Addr     string // host:port
	hc       *http.Client
	tr       *http.Transport
	serial   atomic.Pointer[string] // serial of the node certificate in the last handshake
	peerGzip atomic.Bool            // set once the node advertises gzip support
	now      func() time.Time       // optional clock override for deterministic tests
}

// NewClient prepares an mTLS client for a node. accept says whether a certificate serial is
// one the panel issued to this node and still trusts: a node joined again, or one whose key
// was lost, has an older certificate that must fail.
func NewClient(id int64, host string, port int, ca *pki.CA, accept func(serial string) bool) *Client {
	return NewClientWithDialer(id, host, port, ca, accept, nil)
}

// NewClientWithDialer prepares an mTLS client for a node using an optional custom DialContext
// (for example, dialing through the panel's Xray outbound while preserving end-to-end TLS 1.3 mTLS).
func NewClientWithDialer(id int64, host string, port int, ca *pki.CA, accept func(serial string) bool, dial DialFunc) *Client {
	return NewClientWithOptions(id, host, port, ca, accept, dial, ClientOptions{})
}
func NewClientWithOptions(id int64, host string, port int, ca *pki.CA, accept func(string) bool, dial DialFunc, opts ClientOptions) *Client {
	opts.defaults()
	c := &Client{ID: id, Addr: net.JoinHostPort(host, fmt.Sprint(port)), opts: opts, mode: "direct"}
	c.lifetime, c.stop = context.WithCancel(context.Background())
	original := dial
	c.fresh = func(protocol string) *Client {
		o := opts
		o.Protocol = protocol
		return NewClientWithOptions(id, host, port, ca, accept, original, o)
	}
	pool := ca.Pool()
	tc := &tls.Config{
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			cert, err := ca.ClientCertificate()
			c.certSent.Store(err == nil && cert != nil && len(cert.Certificate) > 0)
			return cert, err
		},
		ServerName: pki.NodeName(id),
		MinVersion: tls.VersionTLS13,
		// checked in VerifyConnection instead, which still lets an expired certificate in so
		// that it can be renewed
		InsecureSkipVerify: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("the node sent no certificate")
			}
			leaf := cs.PeerCertificates[0]
			if err := pki.VerifyNodeCert(pool, leaf, id, true); err != nil {
				return fmt.Errorf("node certificate: %w", err)
			}
			sn := leaf.SerialNumber.Text(16)
			if accept != nil && !accept(sn) {
				return errors.New("the node certificate was replaced or revoked: join the node again")
			}
			if opts.Protocol == "h2" && cs.NegotiatedProtocol != "h2" {
				return errors.New("HTTP/2 negotiation failed")
			}
			c.serial.Store(&sn)
			return nil
		},
	}
	if dial == nil {
		dial = (&net.Dialer{Timeout: opts.ConnectTimeout, KeepAlive: opts.KeepAlive}).DialContext
	} else {
		c.mode = "xray"
	}
	if label := strings.TrimSpace(opts.ModeLabel); label != "" {
		c.mode = label
	}
	tr := &http.Transport{
		TLSClientConfig:     tc,
		ForceAttemptHTTP2:   opts.Protocol != "http1",
		DisableCompression:  true,
		MaxIdleConnsPerHost: 4,
		IdleConnTimeout:     opts.IdleConnTimeout,
		TLSHandshakeTimeout: min(max(opts.ConnectTimeout, 5*time.Second), 15*time.Second), ExpectContinueTimeout: time.Second,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			ctx, cancel := context.WithTimeout(ctx, opts.ConnectTimeout)
			defer cancel()
			return dial(ctx, network, addr)
		}}
	if opts.Protocol == "http1" {
		tr.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
	} else {
		tr.HTTP2 = &http.HTTP2Config{SendPingTimeout: 15 * time.Second, PingTimeout: 5 * time.Second}
		if opts.Protocol == "h2" {
			tc.NextProtos = []string{"h2"}
			tr.Protocols = new(http.Protocols)
			tr.Protocols.SetHTTP2(true)
		}
	}
	c.tr = tr
	c.hc = &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return c
}

// Close cancels outstanding requests when the manager replaces this client.
func (c *Client) Close() {
	if c.stop != nil {
		c.stop()
	}
	c.ResetConnections()
}

// CloseIdleConnections closes any idle connections held by this client's transport.
func (c *Client) CloseIdleConnections() {
	if c != nil && c.tr != nil {
		c.tr.CloseIdleConnections()
	}
}

// Serial is the serial of the certificate the node showed in the last handshake.
func (c *Client) Serial() string {
	if p := c.serial.Load(); p != nil {
		return *p
	}
	return ""
}

func (c *Client) do(ctx context.Context, method, path string, in, out any) error {
	return c.doWith(c.hc, ctx, method, path, in, out)
}

func (c *Client) Hello(ctx context.Context) (Hello, error) {
	var h Hello
	err := c.do(ctx, "GET", "/v1/hello", nil, &h)
	return h, err
}

func (c *Client) PutConfig(ctx context.Context, cfg engine.Config) error {
	return c.do(ctx, "PUT", "/v1/config", cfg, &configResult{})
}

func (c *Client) Map(ctx context.Context, m MapRequest) error {
	return c.do(ctx, "POST", "/v1/map", m, nil)
}

func (c *Client) Poll(ctx context.Context, after int64) (Poll, error) {
	var p Poll
	err := c.do(ctx, "GET", fmt.Sprintf("/v1/poll?after=%d", after), nil, &p)
	return p, err
}

func (c *Client) Restart(ctx context.Context) error {
	return c.do(ctx, "POST", "/v1/restart", nil, nil)
}

func (c *Client) Update(ctx context.Context, url, sum string) error {
	long := *c.hc
	long.Timeout = 6 * time.Minute // the node downloads the whole binary before it answers
	return c.doWith(&long, ctx, "POST", "/v1/update", map[string]string{"url": url, "sha256": sum}, nil)
}

// NewCSR has the node make a new key for renewing its certificate. It returns the key's
// certificate request and the node's addresses.
func (c *Client) NewCSR(ctx context.Context) (csr string, addrs []string, err error) {
	var out struct {
		CSR   string   `json:"csr"`
		Addrs []string `json:"addrs"`
	}
	err = c.do(ctx, "POST", "/v1/csr", nil, &out)
	return out.CSR, out.Addrs, err
}

// PutCert gives the node its renewed certificate, for the key from NewCSR.
func (c *Client) PutCert(ctx context.Context, cert string) error {
	return c.do(ctx, "PUT", "/v1/cert", map[string]string{"cert": cert}, nil)
}

// XrayTest runs delay test(s) on the remote node's Xray instance. Empty tag tests all outbounds.
func (c *Client) XrayTest(ctx context.Context, tag string) ([]xray.TestResult, error) {
	long := *c.hc
	long.Timeout = 45 * time.Second
	var out XrayTestResponse
	err := c.doWith(&long, ctx, "POST", "/v1/xray/test", XrayTestRequest{Tag: tag}, &out)
	return out.Results, err
}

// XrayRestart restarts the remote node's Xray subprocess.
func (c *Client) XrayRestart(ctx context.Context) error {
	return c.do(ctx, "POST", "/v1/xray/restart", nil, nil)
}

// XrayLogs fetches the last lines of Xray output from the remote node.
func (c *Client) XrayLogs(ctx context.Context, lines int) ([]xray.LogLine, error) {
	if lines <= 0 {
		lines = 200
	}
	var out XrayLogsResponse
	err := c.do(ctx, "GET", fmt.Sprintf("/v1/xray/logs?lines=%d", lines), nil, &out)
	return out.Lines, err
}

// XrayInstall instructs the remote node to download and install an Xray binary from req.URL.
func (c *Client) XrayInstall(ctx context.Context, req XrayInstallRequest) error {
	long := *c.hc
	long.Timeout = 6 * time.Minute
	return c.doWith(&long, ctx, "POST", "/v1/xray/install", req, nil)
}

// XrayUpload pushes a raw Xray-core binary or .zip archive over mTLS directly to the remote node.
func (c *Client) XrayUpload(ctx context.Context, filename string, data []byte) (string, error) {
	long := *c.hc
	long.Timeout = 6 * time.Minute
	q := url.Values{}
	if filename != "" {
		q.Set("filename", filename)
	}
	var out struct {
		Version string `json:"version"`
	}
	err := c.doWith(&long, ctx, http.MethodPost, "/v1/xray/upload?"+q.Encode(), rawBody{data: data}, &out)
	return out.Version, err
}

// DNSLookup runs a diagnostic DNS lookup through the remote node's Edge DNS server.
func (c *Client) DNSLookup(ctx context.Context, req DNSLookupRequest) (DNSLookupResult, error) {
	var out DNSLookupResult
	err := c.do(ctx, "POST", "/v1/dns/lookup", req, &out)
	return out, err
}

// TestDNSUpstreams runs uncached DNS diagnostics on the remote node.
func (c *Client) TestDNSUpstreams(ctx context.Context, req DNSDiagnosticsRequest) (*DNSDiagnosticsResponse, error) {
	var out DNSDiagnosticsResponse
	err := c.do(ctx, http.MethodPost, "/v1/diagnostics/dns-upstreams", req, &out)
	if errors.Is(err, ErrUnsupported) {
		return nil, ErrDNSDiagnosticsUnsupported
	}
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// DNSFlush flushes the remote node's Edge DNS upstream resolver cache.
func (c *Client) DNSFlush(ctx context.Context) error {
	return c.do(ctx, "POST", "/v1/dns/flush", nil, nil)
}

// NodeLogs fetches captured structured logs from the remote node.
func (c *Client) NodeLogs(ctx context.Context, lines int, level string, since int64) ([]NodeLogLine, error) {
	q := url.Values{}
	if lines > 0 {
		q.Set("lines", strconv.Itoa(lines))
	}
	if level != "" {
		q.Set("level", level)
	}
	if since > 0 {
		q.Set("since", strconv.FormatInt(since, 10))
	}
	path := "/v1/logs"
	if enc := q.Encode(); enc != "" {
		path += "?" + enc
	}
	var out NodeLogsResponse
	err := c.do(ctx, "GET", path, nil, &out)
	return out.Lines, err
}

// GeoUpdate triggers an immediate geo database update on the remote node.
func (c *Client) GeoUpdate(ctx context.Context) (GeoUpdateResponse, error) {
	long := *c.hc
	long.Timeout = 5 * time.Minute
	var out GeoUpdateResponse
	err := c.doWith(&long, ctx, "POST", "/v1/geo/update", nil, &out)
	return out, err
}

// PatchClients updates only the client whitelist on the remote node without restarting services.
func (c *Client) PatchClients(ctx context.Context, clients []engine.ClientConf) error {
	return c.do(ctx, "PATCH", "/v1/clients", ClientsPatchRequest{Clients: clients}, nil)
}

func (s *Server) domainProbe(w http.ResponseWriter, r *http.Request) {
	var in DomainProbeRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&in); err != nil {
		http.Error(w, "invalid domain probe", http.StatusBadRequest)
		return
	}
	host, ok := probe.Domain(in.Domain)
	if !ok {
		http.Error(w, "invalid domain", http.StatusBadRequest)
		return
	}
	if !acquireProbe(w) {
		return
	}
	defer func() { <-probeSlots }()
	opts := probe.DomainProbeOptions{
		Timeout: time.Duration(in.TimeoutMS) * time.Millisecond,
		TCPOnly: in.TCPOnly,
	}
	writeJSON(w, probe.ProbeDomain(r.Context(), host, opts))
}

// ProbeDomain runs an SSRF-safe domain reachability probe from the remote node.
func (c *Client) ProbeDomain(ctx context.Context, req DomainProbeRequest) (probe.DomainProbeResult, error) {
	var out probe.DomainProbeResult
	err := c.do(ctx, http.MethodPost, "/v1/probe/domain", req, &out)
	return out, err
}

// WatTunnel RPCs use the same end-to-end mTLS client as config sync.
func (c *Client) GetWatTunnelStatus(ctx context.Context) (out WatTunnelStatusResponse, err error) {
	err = c.do(ctx, http.MethodGet, "/v1/wattunnel/status", nil, &out)
	return
}

func (c *Client) InstallWatTunnelCore(ctx context.Context, req WatTunnelInstallRequest) (out wattunnel.CoreStatus, err error) {
	long := *c.hc
	long.Timeout = 6 * time.Minute
	err = c.doWith(&long, ctx, http.MethodPost, "/v1/wattunnel/core/install", req, &out)
	return
}

// UploadWatTunnelCore streams an image without JSON or a second client-side copy.
func (c *Client) UploadWatTunnelCore(ctx context.Context, image io.Reader, sha256 string) (out wattunnel.CoreStatus, err error) {
	ctx, cancel := context.WithTimeout(ctx, 6*time.Minute)
	defer cancel()
	if c.lifetime != nil {
		stop := context.AfterFunc(c.lifetime, cancel)
		defer stop()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+c.Addr+"/v1/wattunnel/core/upload", image)
	if err != nil {
		return out, err
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	if sha256 != "" {
		req.Header.Set("X-WatTunnel-SHA256", sha256)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return out, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return out, ErrUnsupported
	}
	d := json.NewDecoder(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		var failure WatTunnelEnsureResponse
		_ = d.Decode(&failure)
		return out, fmt.Errorf("WatTunnel upload HTTP %d: %s", resp.StatusCode, failure.Error)
	}
	err = d.Decode(&out)
	return
}

func (c *Client) RollbackWatTunnelCore(ctx context.Context) (out wattunnel.CoreStatus, err error) {
	err = c.do(ctx, http.MethodPost, "/v1/wattunnel/core/rollback", nil, &out)
	return
}

func (c *Client) UninstallWatTunnelCore(ctx context.Context) (out wattunnel.CoreStatus, err error) {
	err = c.do(ctx, http.MethodPost, "/v1/wattunnel/core/uninstall", nil, &out)
	return
}

func (c *Client) EnsureWatTunnel(ctx context.Context, name string, req WatTunnelEnsureRequest) (out WatTunnelEnsureResponse, err error) {
	if req.Key == "" {
		req.Key = req.Config.Key
	}
	err = c.do(ctx, http.MethodPut, "/v1/wattunnel/tunnels/"+url.PathEscape(name), req, &out)
	if err != nil {
		out.Error = err.Error()
	}
	return
}

func (c *Client) DeleteWatTunnel(ctx context.Context, name string, removeKey bool) error {
	return c.do(ctx, http.MethodDelete, "/v1/wattunnel/tunnels/"+url.PathEscape(name)+"?remove_key="+strconv.FormatBool(removeKey), nil, nil)
}

func (c *Client) RestartWatTunnel(ctx context.Context, name string) (out wattunnel.TunnelRuntimeStatus, err error) {
	err = c.do(ctx, http.MethodPost, "/v1/wattunnel/tunnels/"+url.PathEscape(name)+"/restart", nil, &out)
	return
}

func (c *Client) WatTunnelLogs(ctx context.Context, name string, limit int) ([]wattunnel.LogLine, error) {
	var out WatTunnelLogsResponse
	err := c.do(ctx, http.MethodGet, "/v1/wattunnel/tunnels/"+url.PathEscape(name)+"/logs?limit="+strconv.Itoa(limit), nil, &out)
	return out.Lines, err
}

func (c *Client) EnsureWGKey(ctx context.Context, iface string) (string, error) {
	var out WGKeyResponse
	err := c.do(ctx, http.MethodPost, "/v1/wattunnel/wg/keygen", WGKeyRequest{Interface: iface}, &out)
	return out.PublicKey, err
}

func (c *Client) DiagWatTunnelExitIP(ctx context.Context, req WatTunnelExitIPRequest) (out WatTunnelExitIPResponse, err error) {
	err = c.do(ctx, http.MethodPost, "/v1/wattunnel/diag/exit-ip", req, &out)
	if err == nil && out.Error != "" {
		err = errors.New(out.Error)
	}
	return
}

func (c *Client) DiagWatTunnelSpeedtest(ctx context.Context, req WatTunnelSpeedtestRequest) (out map[string]any, err error) {
	long := *c.hc
	long.Timeout = 130 * time.Second
	err = c.doWith(&long, ctx, http.MethodPost, "/v1/wattunnel/diag/speedtest", req, &out)
	return
}

func (c *Client) GetMgmtWatTunnel(ctx context.Context) (out MgmtWatTunnelStatusResponse, err error) {
	err = c.do(ctx, http.MethodGet, "/v1/mgmt/wattunnel", nil, &out)
	return
}

func (c *Client) PutMgmtWatTunnel(ctx context.Context, req MgmtWatTunnelApplyRequest) (out MgmtWatTunnelStatusResponse, err error) {
	if req.Key == "" {
		req.Key = req.Config.Key
	}
	err = c.do(ctx, http.MethodPut, "/v1/mgmt/wattunnel", req, &out)
	return
}

func (c *Client) CommitMgmtWatTunnel(ctx context.Context) (out MgmtWatTunnelStatusResponse, err error) {
	err = c.do(ctx, http.MethodPost, "/v1/mgmt/wattunnel/commit", nil, &out)
	return
}

func (c *Client) RollbackMgmtWatTunnel(ctx context.Context) (out MgmtWatTunnelStatusResponse, err error) {
	err = c.do(ctx, http.MethodPost, "/v1/mgmt/wattunnel/rollback", nil, &out)
	return
}

func (c *Client) DeleteMgmtWatTunnel(ctx context.Context) (out MgmtWatTunnelStatusResponse, err error) {
	err = c.do(ctx, http.MethodDelete, "/v1/mgmt/wattunnel", nil, &out)
	return
}
