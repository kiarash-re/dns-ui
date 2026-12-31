package panel

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/probe"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

const (
	portalCheckWindow      = 10 * time.Minute
	portalCheckScanLimit   = 5000
	portalCheckDBLimit     = 200
	portalCheckRateLimit   = 10
	portalCheckRateWindow  = time.Minute
	portalReportRateLimit  = 5
	portalReportRateWindow = 15 * time.Minute
	portalReportMaxNote    = 400
	portalMaxRateKeys      = 4096
	portalDNSRcodeRefused  = 5
)

var portalCGNATPrefix = netip.MustParsePrefix("100.64.0.0/10")

func isPublicUnicastAddr(a netip.Addr) bool {
	if !a.IsValid() {
		return false
	}
	a = a.Unmap()
	if !a.IsGlobalUnicast() || a.IsPrivate() {
		return false
	}
	if a.Is4() && portalCGNATPrefix.Contains(a) {
		return false
	}
	return true
}

type portalStore interface {
	LoadGeneral() config.General
	LoadDNS() config.DNS
	ClientByAuthKey(key string) (*store.Client, error)
	Nodes() ([]*store.Node, error)
	GetPacketwayPublicSettings(ctx context.Context) (store.PacketwayPublicSettings, error)
	SubmitPacketwayReport(ctx context.Context, in store.PacketwayReportSubmission, now time.Time) (store.PacketwayPublicReport, bool, error)
	Audit(e store.AuditEntry)
}

type dbPortalStore struct {
	db *store.DB
}

func (s dbPortalStore) LoadGeneral() config.General { return config.LoadGeneral(s.db) }
func (s dbPortalStore) LoadDNS() config.DNS         { return config.LoadDNS(s.db) }
func (s dbPortalStore) ClientByAuthKey(key string) (*store.Client, error) {
	if s.db == nil {
		return nil, errors.New("database unavailable")
	}
	return s.db.ClientByAuthKey(key)
}
func (s dbPortalStore) Nodes() ([]*store.Node, error) {
	if s.db == nil {
		return nil, errors.New("database unavailable")
	}
	return s.db.Nodes()
}
func (s dbPortalStore) GetPacketwayPublicSettings(ctx context.Context) (store.PacketwayPublicSettings, error) {
	if s.db == nil || s.db.Pool == nil {
		return store.DefaultPacketwayPublicSettings(), errors.New("database unavailable")
	}
	return s.db.GetPacketwayPublicSettings(ctx)
}
func (s dbPortalStore) SubmitPacketwayReport(ctx context.Context, in store.PacketwayReportSubmission, now time.Time) (store.PacketwayPublicReport, bool, error) {
	if s.db == nil || s.db.Pool == nil {
		return store.PacketwayPublicReport{}, false, errors.New("database unavailable")
	}
	return s.db.SubmitPacketwayReport(ctx, in, now)
}
func (s dbPortalStore) Audit(e store.AuditEntry) {
	if s.db != nil {
		s.db.Audit(e)
	}
}

type portalRateBucket struct {
	windowStart time.Time
	count       int
}

type portalRateLimiter struct {
	mu        sync.Mutex
	limit     int
	window    time.Duration
	maxKeys   int
	buckets   map[int64]*portalRateBucket
	lastSweep time.Time
}

func newPortalRateLimiter(limit int, window time.Duration, maxKeys int) *portalRateLimiter {
	return &portalRateLimiter{
		limit:   limit,
		window:  window,
		maxKeys: maxKeys,
		buckets: make(map[int64]*portalRateBucket),
	}
}

func (rl *portalRateLimiter) allow(clientID int64, now time.Time) (bool, time.Duration) {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	if now.Sub(rl.lastSweep) > time.Minute || len(rl.buckets) >= rl.maxKeys {
		for k, b := range rl.buckets {
			if now.Sub(b.windowStart) >= rl.window {
				delete(rl.buckets, k)
			}
		}
		rl.lastSweep = now
	}
	b := rl.buckets[clientID]
	if b == nil || now.Sub(b.windowStart) >= rl.window {
		if len(rl.buckets) >= rl.maxKeys {
			return false, rl.window
		}
		rl.buckets[clientID] = &portalRateBucket{windowStart: now, count: 1}
		return true, 0
	}
	if b.count >= rl.limit {
		retry := rl.window - now.Sub(b.windowStart)
		if retry < time.Second {
			retry = time.Second
		}
		return false, retry
	}
	b.count++
	return true, 0
}

// portalBasePath returns the normalized portal path (e.g. "/connect").
func portalBasePath(gen config.General) string {
	p := strings.TrimRight(strings.TrimSpace(gen.PortalPath), "/")
	if p == "" || !strings.HasPrefix(p, "/") || p == "/" {
		return "/connect"
	}
	return p
}

// portalURL builds the full public URL of the client registration portal (without exposing the admin path).
func (w *webServer) portalURL(r *http.Request, key string) string {
	gen := config.LoadGeneral(w.p.DB)
	scheme := "http"
	if w.tls {
		scheme = "https"
	}
	host := gen.Domain
	if host == "" {
		if r != nil {
			host, _, _ = net.SplitHostPort(r.Host)
			if host == "" {
				host = r.Host
			}
		}
		if host == "" {
			host, _ = PublicAddrs()
		}
	}
	u := fmt.Sprintf("%s://%s%s/", scheme, net.JoinHostPort(host, strconv.Itoa(gen.Port)), portalBasePath(gen))
	if key != "" {
		u += "#" + key
	}
	return u
}

// clientAuthKey (POST /api/v1/clients/{id}/key) returns or rotates a client's self-registration key.
func (w *webServer) clientAuthKey(rw http.ResponseWriter, r *http.Request) {
	var in struct {
		Rotate bool `json:"rotate"`
	}
	_ = readJSON(r, &in)
	c, err := w.p.DB.Client(pathID(r))
	if err != nil {
		writeErr(rw, 404, "no such client")
		return
	}
	if !canAccessClient(reqAdmin(r), c) {
		writeErr(rw, 403, "forbidden")
		return
	}
	if c.AuthKey == "" || in.Rotate {
		c.AuthKey = store.RandomAlnum(24)
		if err := w.p.DB.SetClientAuthKey(c.ID, c.AuthKey); err != nil {
			writeErr(rw, 500, err.Error())
			return
		}
		w.p.syncClients(c.ID)
		ev := "Client portal key created"
		if in.Rotate {
			ev = "Client portal key rotated"
		}
		w.audit(r, "change", ev, c.Name, "saved")
	}
	writeJSON(rw, map[string]any{
		"auth_key":   c.AuthKey,
		"portal_url": w.portalURL(r, c.AuthKey),
	})
}

// mountPortal attaches the public client IP registration PWA at gen.PortalPath (outside the secret admin path).
func (w *webServer) mountPortal(main *http.ServeMux, gen config.General) {
	if !gen.ClientPortal {
		return
	}
	base := portalBasePath(gen)
	if base+"/" == w.base {
		return
	}
	h := w.portalHandler(base)
	_ = handle(main, base, http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		http.Redirect(rw, r, base+"/", http.StatusFound)
	}))
	_ = handle(main, base+"/", http.StripPrefix(base, h))
}

func (w *webServer) portalHandler(base string) http.Handler {
	return w.portalHandlerWithStore(base, dbPortalStore{db: w.p.DB})
}

func (w *webServer) portalHandlerWithStore(base string, st portalStore) http.Handler {
	checkRL := newPortalRateLimiter(portalCheckRateLimit, portalCheckRateWindow, portalMaxRateKeys)
	reportRL := newPortalRateLimiter(portalReportRateLimit, portalReportRateWindow, portalMaxRateKeys)
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		gen := st.LoadGeneral()
		if !gen.ClientPortal || !gen.Whitelist {
			writeErr(rw, http.StatusNotFound, "client registration portal is disabled")
			return
		}
		p := r.URL.Path
		switch {
		case p == "/" || p == "":
			w.page(rw, nil, "portal.html")
		case p == "/manifest.json":
			rw.Header().Set("Content-Type", "application/manifest+json")
			rw.Header().Set("Cache-Control", "no-cache")
			fmt.Fprintf(rw, `{"name":"DNS-UI Connect","short_name":"DNS Connect","start_url":%q,"scope":%q,"display":"standalone","background_color":"#0c0c0d","theme_color":"#2563eb","icons":[{"src":%q,"sizes":"any","type":"image/svg+xml"}]}`,
				base+"/", base+"/", base+"/icon.svg")
		case p == "/sw.js":
			rw.Header().Set("Content-Type", "text/javascript; charset=utf-8")
			rw.Header().Set("Cache-Control", "no-cache")
			rw.Header().Set("Service-Worker-Allowed", base+"/")
			fmt.Fprintf(rw, portalSW, base+"/")
		case p == "/icon.svg":
			w.asset(rw, r, "assets/logo.svg")
		case p == "/assets/base.css" || p == "/assets/console.css" || p == "/assets/app.css" || p == "/assets/js/portal.js":
			w.asset(rw, r, strings.TrimPrefix(p, "/"))
		case p == "/api/status" && r.Method == http.MethodPost:
			w.portalStatusWithStore(rw, r, st)
		case p == "/api/register" && r.Method == http.MethodPost:
			w.portalRegister(rw, r)
		case p == "/api/check" && r.Method == http.MethodPost:
			w.portalCheckWithStore(rw, r, st, checkRL)
		case p == "/api/report" && r.Method == http.MethodPost:
			w.portalReportWithStore(rw, r, st, reportRL)
		case p == "/api/profile.mobileconfig" && (r.Method == http.MethodGet || r.Method == http.MethodPost):
			w.portalMobileConfigWithStore(rw, r, st)
		default:
			http.NotFound(rw, r)
		}
	})
}

func (w *webServer) portalAudit(st portalStore, r *http.Request, kind, event, details, result string) {
	ip := clientIP(r)
	cc := ""
	if w.p != nil {
		cc = w.p.Country(ip)
	}
	st.Audit(store.AuditEntry{
		Kind:    kind,
		Event:   event,
		Details: details,
		IP:      ip.String(),
		CC:      cc,
		Result:  result,
	})
}

func (w *webServer) portalAuthKey(rw http.ResponseWriter, r *http.Request, st portalStore, rawKey, auditEvent string) (*store.Client, netip.Addr, bool) {
	ip := clientIP(r)
	tkey := "portal:" + tryKey(ip)
	attempt, allowed := w.try(tkey)
	if !allowed {
		writeErr(rw, http.StatusTooManyRequests, "too many attempts, try again in 15 minutes")
		return nil, netip.Addr{}, false
	}
	k := strings.TrimSpace(rawKey)
	c, err := st.ClientByAuthKey(k)
	if err != nil || k == "" {
		blocked := w.tryFailed(tkey, attempt)
		res := "failed"
		if blocked {
			res = "blocked"
		}
		if auditEvent == "" {
			auditEvent = "Portal auth failed"
		}
		w.portalAudit(st, r, "login", auditEvent, "invalid key", res)
		writeErr(rw, http.StatusUnauthorized, "invalid registration key")
		return nil, netip.Addr{}, false
	}
	w.tryOK(tkey)
	return c, ip, true
}

func (w *webServer) portalAuth(rw http.ResponseWriter, r *http.Request) (*store.Client, netip.Addr, bool) {
	return w.portalAuthWithStore(rw, r, dbPortalStore{db: w.p.DB})
}

func (w *webServer) portalAuthWithStore(rw http.ResponseWriter, r *http.Request, st portalStore) (*store.Client, netip.Addr, bool) {
	if r.Header.Get("X-DNS-UI") != "1" {
		writeErr(rw, http.StatusForbidden, "missing request header")
		return nil, netip.Addr{}, false
	}
	var in struct {
		Key string `json:"key"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(rw, r.Body, packetwayPublicMaxReportBytes))
	if err := dec.Decode(&in); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeErr(rw, http.StatusRequestEntityTooLarge, "request body too large")
			return nil, netip.Addr{}, false
		}
		writeErr(rw, http.StatusBadRequest, "invalid request")
		return nil, netip.Addr{}, false
	}
	return w.portalAuthKey(rw, r, st, in.Key, "Portal auth failed")
}

func isUsableClientIP(a netip.Addr) bool {
	if !a.IsValid() {
		return false
	}
	a = a.Unmap()
	if a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() || a.IsMulticast() || a.IsUnspecified() {
		return false
	}
	return true
}

func ipOverlapsList(ip netip.Addr, list []string) bool {
	ip = ip.Unmap()
	for _, s := range list {
		if p, err := netip.ParsePrefix(s); err == nil {
			if p.Contains(ip) {
				return true
			}
		} else if a, err := netip.ParseAddr(s); err == nil {
			if a.Unmap() == ip {
				return true
			}
		}
	}
	return false
}

type portalDNSServer struct {
	Label string `json:"label"`
	IP    string `json:"ip"`
}

func (w *webServer) portalDNSServers() []portalDNSServer {
	return w.portalDNSServersWithStore(dbPortalStore{db: w.p.DB})
}

func (w *webServer) portalDNSServersWithStore(st portalStore) []portalDNSServer {
	servers, _ := w.portalAdvertisedDNSServers(st)
	return servers
}

func (w *webServer) portalAdvertisedDNSServers(st portalStore) ([]portalDNSServer, map[int64]string) {
	dcfg := st.LoadDNS()
	nodes, _ := st.Nodes()
	out := []portalDNSServer{}
	labelsByNodeID := make(map[int64]string)
	add := func(n *store.Node) {
		a, err := netip.ParseAddr(strings.TrimSpace(n.Addr))
		if err != nil || !isPublicUnicastAddr(a) {
			return
		}
		var label string
		switch len(out) {
		case 0:
			label = "Primary DNS"
		case 1:
			label = "Secondary DNS"
		default:
			label = fmt.Sprintf("DNS Server #%d", len(out)+1)
		}
		out = append(out, portalDNSServer{
			Label: label,
			IP:    a.Unmap().String(),
		})
		if n.ID > 0 {
			labelsByNodeID[n.ID] = label
		}
	}
	if dcfg.PanelDNS && !dcfg.Stopped {
		for _, n := range nodes {
			if n.Local && n.Enabled && n.Addr != "" {
				add(n)
				break
			}
		}
	}
	for _, n := range nodes {
		if !n.Local && n.Enabled && n.Joined && n.DNS && n.Addr != "" {
			add(n)
		}
	}
	return out, labelsByNodeID
}

func portalRemainingDays(expires string, now time.Time) *int {
	s := strings.TrimSpace(expires)
	if s == "" {
		return nil
	}
	if len(s) > 10 {
		s = s[:10]
	}
	expDate, err := time.Parse(time.DateOnly, s)
	if err != nil {
		return nil
	}
	nowUTC := now.UTC()
	todayUTC := time.Date(nowUTC.Year(), nowUTC.Month(), nowUTC.Day(), 0, 0, 0, 0, time.UTC)
	days := int((expDate.Unix() - todayUTC.Unix()) / 86400)
	if days < 0 {
		days = 0
	}
	return &days
}

func portalPlanName(c *store.Client, remDays *int) string {
	var parts []string
	if c.LimitGB > 0 {
		parts = append(parts, strconv.FormatFloat(c.LimitGB, 'f', -1, 64)+" GB")
	} else {
		parts = append(parts, "Unlimited")
	}
	if c.Status == "on_hold" && c.OnHoldDays > 0 {
		parts = append(parts, fmt.Sprintf("%dd", c.OnHoldDays))
	} else if remDays != nil {
		parts = append(parts, fmt.Sprintf("%dd", *remDays))
	}
	if c.SpeedMbps > 0 {
		parts = append(parts, strconv.FormatFloat(c.SpeedMbps, 'f', -1, 64)+" Mbps")
	}
	if !c.AllGroups && len(c.Groups) > 0 {
		if len(c.Groups) == 1 {
			parts = append(parts, "1 group")
		} else {
			parts = append(parts, fmt.Sprintf("%d groups", len(c.Groups)))
		}
	}
	return strings.Join(parts, " · ")
}

func portalRemainingBytes(c *store.Client) int64 {
	if c.LimitGB <= 0 {
		return -1
	}
	rem := int64(c.LimitGB*1e9) - c.UsedBytes
	if rem < 0 {
		return 0
	}
	return rem
}

func normalizePortalHost(raw string) (host string, isIP bool, ok bool) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" || len(s) > 253 {
		return "", false, false
	}
	if strings.ContainsAny(s, " \t\r\n\x00/<>\"'?#@\\") {
		return "", false, false
	}
	if a, err := netip.ParseAddr(s); err == nil {
		a = a.Unmap()
		if !a.IsValid() || a.IsUnspecified() || a.IsMulticast() {
			return "", false, false
		}
		return a.String(), true, true
	}
	h, valid := probe.Domain(s)
	if !valid {
		return "", false, false
	}
	return h, false, true
}

func isValidPortalDoHPath(dp string) bool {
	if dp == "" || len(dp) > 256 || !strings.HasPrefix(dp, "/") {
		return false
	}
	for _, r := range dp {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return false
		}
		switch r {
		case '<', '>', '"', '\'', '?', '#', '\\':
			return false
		}
	}
	return true
}

func (w *webServer) portalEncryptedDNS() (dohEnabled bool, dohBase string, dotEnabled bool, dotDomain string) {
	return w.portalEncryptedDNSWithStore(dbPortalStore{db: w.p.DB})
}

func (w *webServer) portalEncryptedDNSWithStore(st portalStore) (dohEnabled bool, dohBase string, dotEnabled bool, dotDomain string) {
	gen := st.LoadGeneral()
	dcfg := st.LoadDNS()
	host, isIP, hostOK := normalizePortalHost(gen.Domain)
	if dcfg.Stopped || !dcfg.PanelDNS {
		return false, "", false, ""
	}
	for i := range dcfg.Listeners {
		l := dcfg.Listeners[i]
		if !l.Enabled {
			continue
		}
		switch l.Proto {
		case "doh":
			dohEnabled = true
			if hostOK {
				port := l.Port
				if port == 0 {
					port = gen.Port
				}
				dp := strings.TrimRight(dohPath(&l), "/")
				if dp == "" {
					dp = "/dns-query"
				}
				if isValidPortalDoHPath(dp) && port > 0 && port <= 65535 {
					if port == 443 {
						if isIP && strings.Contains(host, ":") {
							dohBase = fmt.Sprintf("https://[%s]%s", host, dp)
						} else {
							dohBase = fmt.Sprintf("https://%s%s", host, dp)
						}
					} else {
						dohBase = fmt.Sprintf("https://%s%s", net.JoinHostPort(host, strconv.Itoa(port)), dp)
					}
				}
			}
		case "dot":
			dotEnabled = true
			if hostOK && !isIP && !config.IsIP(host) {
				dotDomain = host
			}
		}
	}
	return dohEnabled, dohBase, dotEnabled, dotDomain
}

func (w *webServer) portalStatusPayload(c *store.Client, curIP, regIP string, matched bool) map[string]any {
	return w.portalStatusPayloadWithStore(dbPortalStore{db: w.p.DB}, c, curIP, regIP, matched)
}

func (w *webServer) portalStatusPayloadWithStore(st portalStore, c *store.Client, curIP, regIP string, matched bool) map[string]any {
	servers := w.portalDNSServersWithStore(st)
	primaryDNS := ""
	if len(servers) > 0 {
		primaryDNS = servers[0].IP
	}
	dohEnabled, dohBase, dotEnabled, dotDomain := w.portalEncryptedDNSWithStore(st)
	activeDevices := 0
	if w.p != nil && w.p.DNS != nil {
		activeDevices = w.p.DNS.LearnedCount(c.ID)
	}
	remDays := portalRemainingDays(c.Expires, time.Now().UTC())
	payload := map[string]any{
		"name":                   c.Name,
		"plan_name":              portalPlanName(c, remDays),
		"enabled":                c.Enabled,
		"blocked":                clientBlocked(c),
		"current_ip":             curIP,
		"registered_ip":          regIP,
		"matched":                matched,
		"dns_server":             primaryDNS,
		"dns_servers":            servers,
		"used_bytes":             c.UsedBytes,
		"limit_gb":               c.LimitGB,
		"remaining_bytes":        portalRemainingBytes(c),
		"expires":                c.Expires,
		"reset":                  c.Reset,
		"speed_mbps":             c.SpeedMbps,
		"doh_base":               dohBase,
		"dot_domain":             dotDomain,
		"doh_enabled":            dohEnabled,
		"dot_enabled":            dotEnabled,
		"mobileconfig_available": (dohEnabled && dohBase != "") || (dotEnabled && dotDomain != ""),
		"max_devices":            c.EffectiveMaxDevices(),
		"active_devices":         activeDevices,
	}
	if remDays != nil {
		payload["remaining_days"] = *remDays
	}
	return payload
}

func (w *webServer) portalStatus(rw http.ResponseWriter, r *http.Request) {
	w.portalStatusWithStore(rw, r, dbPortalStore{db: w.p.DB})
}

func (w *webServer) portalStatusWithStore(rw http.ResponseWriter, r *http.Request, st portalStore) {
	c, ip, ok := w.portalAuthWithStore(rw, r, st)
	if !ok {
		return
	}
	curIP := ""
	if ip.IsValid() {
		curIP = ip.String()
	}
	matched := ip.IsValid() && ipOverlapsList(ip, c.IPs)
	writeJSON(rw, w.portalStatusPayloadWithStore(st, c, curIP, c.AuthIP, matched))
}

func (w *webServer) portalRegister(rw http.ResponseWriter, r *http.Request) {
	c, ip, ok := w.portalAuth(rw, r)
	if !ok {
		return
	}
	if !c.Enabled || clientBlocked(c) {
		writeErr(rw, http.StatusForbidden, "this account is disabled or over its limit")
		return
	}
	if !isUsableClientIP(ip) {
		writeErr(rw, http.StatusBadRequest, "cannot register loopback, link-local or invalid IP address")
		return
	}
	ipStr := ip.Unmap().String()

	w.p.portalMu.Lock()
	defer w.p.portalMu.Unlock()

	// Re-read client inside lock for atomic update.
	c, err := w.p.DB.Client(c.ID)
	if err != nil {
		writeErr(rw, http.StatusNotFound, "account not found")
		return
	}
	if !c.Enabled || clientBlocked(c) {
		writeErr(rw, http.StatusForbidden, "this account is disabled or over its limit")
		return
	}

	// O(1) conflict & dynamic auth_ip ownership lookup (no full DB.Clients() scan).
	if err := w.p.ensureClientIPIndex(); err != nil {
		writeErr(rw, http.StatusInternalServerError, err.Error())
		return
	}
	staticOwner, dynamicOwner := w.p.clientIPIdx.LookupConflict(ip, c.ID)
	if staticOwner != 0 {
		writeErr(rw, http.StatusConflict, "this IP address is already registered to another account")
		return
	}

	// Atomically register ipStr on c (and if held as dynamic auth_ip by dynamicOwner,
	// transfer it via Last-Writer-Wins inside a single PostgreSQL transaction).
	updated, prevOwner, err := w.p.DB.TransferClientAuthIP(r.Context(), dynamicOwner, c.ID, ipStr)
	if errors.Is(err, store.ErrAddressConflict) {
		w.p.clientIPIdx.Invalidate()
		writeErr(rw, http.StatusConflict, err.Error())
		return
	}
	if err != nil {
		writeErr(rw, http.StatusInternalServerError, err.Error())
		return
	}
	c = updated
	w.p.clientIPIdx.Upsert(c)
	syncIDs := []int64{c.ID}
	if prevOwner != nil {
		w.p.clientIPIdx.Upsert(prevOwner)
		syncIDs = append(syncIDs, prevOwner.ID)
	}
	if c.Status == "on_hold" {
		if activated, ok, _ := w.p.activateOnHold(c.ID, false); ok && activated != nil {
			c = activated
			w.p.clientIPIdx.Upsert(c)
		}
	}
	w.p.queuePortalClientSync(syncIDs...)
	details := fmt.Sprintf("%s -> %s", c.Name, ipStr)
	if prevOwner != nil {
		details = fmt.Sprintf("%s -> %s (transferred from %s)", c.Name, ipStr, prevOwner.Name)
	}
	w.audit(r, "change", "Client IP self-registered", details, "saved")
	payload := w.portalStatusPayload(c, ipStr, ipStr, true)
	payload["ok"] = true
	writeJSON(rw, payload)
}

type portalCheckResponse struct {
	Status        string   `json:"status"`
	IPMatched     bool     `json:"ip_matched"`
	DNSActive     bool     `json:"dns_active"`
	EdgeActive    bool     `json:"edge_active"`
	ResolverLabel string   `json:"resolver_label"`
	EdgeLabel     string   `json:"edge_label"`
	LastQueryAt   int64    `json:"last_query_at"`
	LastConnAt    int64    `json:"last_conn_at"`
	CheckedAt     int64    `json:"checked_at"`
	Hints         []string `json:"hints"`
}

func portalClientOwnsAddr(a netip.Addr, c *store.Client, learned map[netip.Addr]bool) bool {
	if !a.IsValid() {
		return false
	}
	a = a.Unmap()
	if learned[a] {
		return true
	}
	if ipOverlapsList(a, c.IPs) {
		return true
	}
	if c.AuthIP != "" && ipOverlapsList(a, []string{c.AuthIP}) {
		return true
	}
	return false
}

func (w *webServer) portalCheckDBFallback(ctx context.Context, c *store.Client, learned map[netip.Addr]bool, cutoff time.Time) (lastQueryAt, lastQueryResolverID, lastConnAt int64) {
	if w.p == nil || w.p.DB == nil || w.p.DB.Pool == nil {
		return 0, 0, 0
	}
	qctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()

	rows, err := w.p.DB.Pool.Query(qctx,
		`SELECT ts, client, rcode FROM dns_logs WHERE ts >= $1 ORDER BY ts DESC LIMIT $2`,
		cutoff.UTC(), portalCheckDBLimit,
	)
	if err == nil {
		defer rows.Close()
		for rows.Next() {
			var (
				ts     time.Time
				client string
				rcode  int16
			)
			if err := rows.Scan(&ts, &client, &rcode); err != nil {
				break
			}
			if int(rcode) == portalDNSRcodeRefused {
				continue
			}
			if qa, err := netip.ParseAddr(client); err == nil && portalClientOwnsAddr(qa, c, learned) {
				if ms := ts.UnixMilli(); ms > lastQueryAt {
					lastQueryAt = ms
				}
				break
			}
		}
	}

	crows, err := w.p.DB.Pool.Query(qctx,
		`SELECT ts, client, client_id, result FROM conn_logs WHERE ts >= $1 ORDER BY ts DESC LIMIT $2`,
		cutoff.UTC(), portalCheckDBLimit,
	)
	if err == nil {
		defer crows.Close()
		for crows.Next() {
			var (
				ts       time.Time
				client   string
				clientID int64
				result   string
			)
			if err := crows.Scan(&ts, &client, &clientID, &result); err != nil {
				break
			}
			if result == "refused" {
				continue
			}
			matched := false
			if clientID > 0 {
				matched = clientID == c.ID
			} else if ca, err := netip.ParseAddr(client); err == nil {
				matched = portalClientOwnsAddr(ca, c, learned)
			}
			if matched {
				if ms := ts.UnixMilli(); ms > lastConnAt {
					lastConnAt = ms
				}
				break
			}
		}
	}
	return lastQueryAt, lastQueryResolverID, lastConnAt
}

func (w *webServer) portalCheckWithStore(rw http.ResponseWriter, r *http.Request, st portalStore, rl *portalRateLimiter) {
	c, ip, ok := w.portalAuthWithStore(rw, r, st)
	if !ok {
		return
	}
	now := time.Now()
	if rl != nil {
		if allowed, retry := rl.allow(c.ID, now); !allowed {
			rw.Header().Set("Retry-After", strconv.Itoa(int(retry.Seconds())))
			writeErr(rw, http.StatusTooManyRequests, "too many connection checks, please wait a moment")
			return
		}
	}

	checkedAt := now.UnixMilli()
	cutoff := now.Add(-portalCheckWindow)
	cutoffMs := cutoff.UnixMilli()
	ipMatched := ip.IsValid() && ipOverlapsList(ip, c.IPs)

	learned := make(map[netip.Addr]bool)
	if w.p != nil && w.p.DNS != nil {
		for _, a := range w.p.DNS.LearnedIPs(c.ID) {
			if a.IsValid() {
				learned[a.Unmap()] = true
			}
		}
	}

	var (
		lastQueryAt         int64
		lastQueryResolverID int64
		lastConnAt          int64
	)

	if w.p != nil && w.p.Logs != nil {
		for _, q := range w.p.Logs.LastQueries(portalCheckScanLimit) {
			if q.TS < cutoffMs || q.Rcode == portalDNSRcodeRefused {
				continue
			}
			if qa, err := netip.ParseAddr(q.Client); err == nil && portalClientOwnsAddr(qa, c, learned) {
				if q.TS > lastQueryAt {
					lastQueryAt = q.TS
					lastQueryResolverID = q.ResolverID
				}
			}
		}
		conns := w.p.Logs.RecentConns(0, portalCheckScanLimit)
		for i := len(conns) - 1; i >= 0; i-- {
			cn := conns[i]
			if cn.TS < cutoffMs || cn.Result == "refused" {
				continue
			}
			matched := false
			if cn.ClientID > 0 {
				matched = cn.ClientID == c.ID
			} else if ca, err := netip.ParseAddr(cn.Client); err == nil {
				matched = portalClientOwnsAddr(ca, c, learned)
			}
			if matched && cn.TS > lastConnAt {
				lastConnAt = cn.TS
			}
		}
	} else {
		lastQueryAt, lastQueryResolverID, lastConnAt = w.portalCheckDBFallback(r.Context(), c, learned, cutoff)
	}

	dnsActive := lastQueryAt > 0
	edgeActive := lastConnAt > 0

	var resolverLabel, edgeLabel string
	if dnsActive || edgeActive {
		if dnsActive {
			if lastQueryResolverID == 0 {
				resolverLabel = "Primary DNS"
			} else {
				_, labelsByNodeID := w.portalAdvertisedDNSServers(st)
				if label, ok := labelsByNodeID[lastQueryResolverID]; ok {
					resolverLabel = label
				} else {
					nodes, _ := st.Nodes()
					resolverLabel = "DNS Resolver"
					for _, n := range nodes {
						if n.ID == lastQueryResolverID && n.Local {
							resolverLabel = "Primary DNS"
							break
						}
					}
				}
			}
		}
		if edgeActive {
			edgeLabel = "Edge Server"
		}
	}

	blocked := !c.Enabled || clientBlocked(c)
	hints := make([]string, 0, 3)
	status := "not_detected"
	overQuota := c.LimitGB > 0 && float64(c.UsedBytes) >= c.LimitGB*1e9

	if blocked {
		status = "not_detected"
		if !c.Enabled || c.Status == "disabled" {
			hints = append(hints, "account_disabled")
		}
		if store.IsClientExpired(c.Expires, now) {
			hints = append(hints, "account_expired")
		}
		if overQuota {
			hints = append(hints, "quota_exceeded")
		}
	} else {
		if overQuota {
			hints = append(hints, "quota_exceeded")
		}
		switch {
		case ipMatched && dnsActive:
			status = "connected"
			if !edgeActive {
				hints = append(hints, "dns_active_no_proxied_traffic")
			} else if len(hints) == 0 {
				hints = append(hints, "all_good")
			}
		case ipMatched || dnsActive:
			status = "partial"
			if !ipMatched {
				hints = append(hints, "ip_not_registered")
			}
			if !dnsActive {
				hints = append(hints, "no_recent_dns_queries")
			}
		default:
			status = "not_detected"
			hints = append(hints, "ip_not_registered", "no_recent_dns_queries")
		}
	}

	writeJSON(rw, portalCheckResponse{
		Status:        status,
		IPMatched:     ipMatched,
		DNSActive:     dnsActive,
		EdgeActive:    edgeActive,
		ResolverLabel: resolverLabel,
		EdgeLabel:     edgeLabel,
		LastQueryAt:   lastQueryAt,
		LastConnAt:    lastConnAt,
		CheckedAt:     checkedAt,
		Hints:         hints,
	})
}

func generatePortalReceipt() (string, error) {
	var buf [8]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", err
	}
	return "RPT-" + strings.ToUpper(hex.EncodeToString(buf[:])), nil
}

func (w *webServer) portalReportWithStore(rw http.ResponseWriter, r *http.Request, st portalStore, rl *portalRateLimiter) {
	if r.Header.Get("X-DNS-UI") != "1" {
		writeErr(rw, http.StatusForbidden, "missing request header")
		return
	}
	ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
	if strings.HasPrefix(ct, "multipart/") || strings.HasPrefix(ct, "application/octet-stream") {
		writeErr(rw, http.StatusUnsupportedMediaType, "attachments are not allowed")
		return
	}
	if ct != "" && !strings.HasPrefix(ct, "application/json") {
		writeErr(rw, http.StatusUnsupportedMediaType, "content type must be application/json")
		return
	}

	var in struct {
		Key     string `json:"key"`
		Domain  string `json:"domain"`
		Symptom string `json:"symptom"`
		Device  string `json:"device"`
		Note    string `json:"note"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(rw, r.Body, packetwayPublicMaxReportBytes))
	if err := dec.Decode(&in); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeErr(rw, http.StatusRequestEntityTooLarge, "request body too large")
			return
		}
		writeErr(rw, http.StatusBadRequest, "invalid request")
		return
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		writeErr(rw, http.StatusBadRequest, "invalid request")
		return
	}

	c, _, ok := w.portalAuthKey(rw, r, st, in.Key, "Portal report auth failed")
	if !ok {
		return
	}

	if err := rejectCredentialsAndAttachments(in.Domain, in.Device, in.Note); err != nil {
		writeErr(rw, http.StatusBadRequest, err.Error())
		return
	}
	if keyLower := strings.ToLower(strings.TrimSpace(c.AuthKey)); keyLower != "" {
		for _, rawInput := range []string{in.Domain, in.Device, in.Note} {
			if strings.Contains(strings.ToLower(rawInput), keyLower) {
				writeErr(rw, http.StatusBadRequest, "credentials are not allowed")
				return
			}
		}
	}

	domain, err := normalizePublicReportHostname(in.Domain)
	if err != nil {
		writeErr(rw, http.StatusBadRequest, err.Error())
		return
	}
	symptom := strings.ToLower(strings.TrimSpace(in.Symptom))
	if !packetwayValidSymptoms[symptom] {
		writeErr(rw, http.StatusBadRequest, "invalid symptom")
		return
	}
	device := strings.ToLower(strings.TrimSpace(in.Device))
	if !packetwayValidDevices[device] {
		writeErr(rw, http.StatusBadRequest, "invalid device")
		return
	}
	note, err := sanitizePublicText(in.Note, portalReportMaxNote)
	if err != nil {
		writeErr(rw, http.StatusBadRequest, "note "+err.Error())
		return
	}

	now := time.Now().UTC()
	if rl != nil {
		if allowed, retry := rl.allow(c.ID, now); !allowed {
			rw.Header().Set("Retry-After", strconv.Itoa(int(retry.Seconds())))
			writeErr(rw, http.StatusTooManyRequests, "too many issue reports, please try again later")
			return
		}
	}

	dedupWindow := 30 * time.Minute
	retentionDays := 14
	if cfg, err := st.GetPacketwayPublicSettings(r.Context()); err == nil {
		if cfg.DedupWindowMinutes >= 5 {
			dedupWindow = time.Duration(cfg.DedupWindowMinutes) * time.Minute
		}
		if cfg.RetentionDays >= 1 && cfg.RetentionDays <= 90 {
			retentionDays = cfg.RetentionDays
		}
	}
	winSec := int64(dedupWindow.Seconds())
	bucketStart := time.Unix((now.Unix()/winSec)*winSec, 0).UTC()
	dedupKey := fmt.Sprintf("portal:%d|host:%s|%s|%d", c.ID, domain, symptom, bucketStart.Unix())

	receipt, err := generatePortalReceipt()
	if err != nil {
		writeErr(rw, http.StatusInternalServerError, "could not generate receipt")
		return
	}

	saved, deduplicated, err := st.SubmitPacketwayReport(r.Context(), store.PacketwayReportSubmission{
		Receipt:     receipt,
		DedupKey:    dedupKey,
		Hostname:    domain,
		Symptom:     symptom,
		OccurredAt:  now,
		BucketStart: bucketStart,
		DeviceClass: device,
		Notes:       note,
		ExpiresAt:   now.Add(time.Duration(retentionDays) * 24 * time.Hour),
	}, now)
	if err != nil {
		writeErr(rw, http.StatusServiceUnavailable, "report intake is temporarily unavailable")
		return
	}
	outReceipt := receipt
	if saved.Receipt != "" {
		outReceipt = saved.Receipt
	}
	writeJSON(rw, map[string]any{
		"receipt":      outReceipt,
		"status":       "received",
		"domain":       domain,
		"deduplicated": deduplicated,
	})
}

func newUUIDv4() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08X-%04X-%04X-%04X-%012X", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func xmlEsc(s string) string {
	var clean strings.Builder
	clean.Grow(len(s))
	for _, r := range s {
		if r == 0x09 || r == 0x0A || r == 0x0D || (r >= 0x20 && r != 0x7F) {
			clean.WriteRune(r)
		}
	}
	var buf bytes.Buffer
	_ = xml.EscapeText(&buf, []byte(clean.String()))
	return buf.String()
}

func (w *webServer) portalMobileConfig(rw http.ResponseWriter, r *http.Request) {
	w.portalMobileConfigWithStore(rw, r, dbPortalStore{db: w.p.DB})
}

func (w *webServer) portalMobileConfigWithStore(rw http.ResponseWriter, r *http.Request, st portalStore) {
	var key string
	if r.Method == http.MethodGet {
		key = strings.TrimSpace(r.URL.Query().Get("key"))
	} else {
		var in struct {
			Key string `json:"key"`
		}
		dec := json.NewDecoder(http.MaxBytesReader(rw, r.Body, packetwayPublicMaxReportBytes))
		if err := dec.Decode(&in); err != nil {
			var maxErr *http.MaxBytesError
			if errors.As(err, &maxErr) {
				writeErr(rw, http.StatusRequestEntityTooLarge, "request body too large")
				return
			}
			writeErr(rw, http.StatusBadRequest, "invalid request")
			return
		}
		key = strings.TrimSpace(in.Key)
	}
	c, _, ok := w.portalAuthKey(rw, r, st, key, "Portal mobileconfig auth failed")
	if !ok {
		return
	}
	if !c.Enabled || clientBlocked(c) {
		writeErr(rw, http.StatusForbidden, "this account is disabled or over its limit")
		return
	}
	dohEnabled, dohBase, dotEnabled, dotDomain := w.portalEncryptedDNSWithStore(st)
	var protoBlock string
	switch {
	case dohEnabled && dohBase != "":
		serverURL := strings.TrimRight(dohBase, "/") + "/" + url.PathEscape(c.AuthKey)
		u, err := url.Parse(serverURL)
		if err != nil || u.Scheme != "https" || u.Host == "" {
			writeErr(rw, http.StatusBadRequest, "encrypted DNS (DoH or DoT) is not configured")
			return
		}
		protoBlock = fmt.Sprintf("\t\t\t\t<key>DNSProtocol</key>\n\t\t\t\t<string>HTTPS</string>\n\t\t\t\t<key>ServerURL</key>\n\t\t\t\t<string>%s</string>\n", xmlEsc(serverURL))
	case dotEnabled && dotDomain != "":
		serverName, valid := probe.Domain(strings.ToLower(c.AuthKey) + "." + dotDomain)
		if !valid {
			writeErr(rw, http.StatusBadRequest, "encrypted DNS (DoH or DoT) is not configured")
			return
		}
		protoBlock = fmt.Sprintf("\t\t\t\t<key>DNSProtocol</key>\n\t\t\t\t<string>TLS</string>\n\t\t\t\t<key>ServerName</key>\n\t\t\t\t<string>%s</string>\n", xmlEsc(serverName))
	default:
		writeErr(rw, http.StatusBadRequest, "encrypted DNS (DoH or DoT) is not configured")
		return
	}
	var addrsBuf strings.Builder
	for _, s := range w.portalDNSServersWithStore(st) {
		if a, err := netip.ParseAddr(strings.TrimSpace(s.IP)); err == nil && isPublicUnicastAddr(a) {
			fmt.Fprintf(&addrsBuf, "\t\t\t\t\t<string>%s</string>\n", xmlEsc(a.Unmap().String()))
		}
	}
	var serverAddrsBlock string
	if addrsBuf.Len() > 0 {
		serverAddrsBlock = "\t\t\t\t<key>ServerAddresses</key>\n\t\t\t\t<array>\n" + addrsBuf.String() + "\t\t\t\t</array>\n"
	}
	profileUUID := xmlEsc(newUUIDv4())
	dnsUUID := xmlEsc(newUUIDv4())
	displayName := "DNS-UI (" + c.Name + ")"
	plist := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>PayloadContent</key>
	<array>
		<dict>
			<key>DNSSettings</key>
			<dict>
%s%s			</dict>
			<key>PayloadDescription</key>
			<string>Configures encrypted DNS for %s</string>
			<key>PayloadDisplayName</key>
			<string>%s</string>
			<key>PayloadIdentifier</key>
			<string>com.dns-ui.dns.%s</string>
			<key>PayloadType</key>
			<string>com.apple.dnsSettings.managed</string>
			<key>PayloadUUID</key>
			<string>%s</string>
			<key>PayloadVersion</key>
			<integer>1</integer>
		</dict>
	</array>
	<key>PayloadDescription</key>
	<string>Encrypted DNS profile for %s</string>
	<key>PayloadDisplayName</key>
	<string>%s</string>
	<key>PayloadIdentifier</key>
	<string>com.dns-ui.profile.%s</string>
	<key>PayloadRemovalDisallowed</key>
	<false/>
	<key>PayloadType</key>
	<string>Configuration</string>
	<key>PayloadUUID</key>
	<string>%s</string>
	<key>PayloadVersion</key>
	<integer>1</integer>
</dict>
</plist>
`, protoBlock, serverAddrsBlock, xmlEsc(c.Name), xmlEsc(displayName), dnsUUID, dnsUUID, xmlEsc(c.Name), xmlEsc(displayName), profileUUID, profileUUID)

	rw.Header().Set("Content-Type", "application/x-apple-aspen-config")
	rw.Header().Set("Content-Disposition", `attachment; filename="dns-ui.mobileconfig"`)
	rw.Header().Set("Cache-Control", "no-store")
	_, _ = rw.Write([]byte(plist))
}

const portalSW = `const CACHE = 'dns-ui-connect-v2';
const BASE = %q;
const SHELL = [BASE, BASE + 'assets/base.css', BASE + 'assets/console.css', BASE + 'assets/app.css', BASE + 'assets/js/portal.js', BASE + 'icon.svg'];
self.addEventListener('install', e => {
  e.waitUntil(caches.open(CACHE).then(c => c.addAll(SHELL)).then(() => self.skipWaiting()));
});
self.addEventListener('activate', e => {
  e.waitUntil(caches.keys().then(ks => Promise.all(ks.filter(k => k !== CACHE).map(k => caches.delete(k)))).then(() => self.clients.claim()));
});
self.addEventListener('fetch', e => {
  const u = new URL(e.request.url);
  if (e.request.method !== 'GET' || !u.pathname.startsWith(BASE) || u.pathname.includes('/api/')) return;
  e.respondWith(fetch(e.request).then(r => {
    const cp = r.clone();
    caches.open(CACHE).then(c => c.put(e.request, cp));
    return r;
  }).catch(() => caches.match(e.request)));
});
`
