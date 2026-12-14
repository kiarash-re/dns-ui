package panel

import (
	"bytes"
	"crypto/rand"
	"encoding/xml"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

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
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		gen := config.LoadGeneral(w.p.DB)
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
			w.portalStatus(rw, r)
		case p == "/api/register" && r.Method == http.MethodPost:
			w.portalRegister(rw, r)
		case p == "/api/profile.mobileconfig" && (r.Method == http.MethodGet || r.Method == http.MethodPost):
			w.portalMobileConfig(rw, r)
		default:
			http.NotFound(rw, r)
		}
	})
}

func (w *webServer) portalAuth(rw http.ResponseWriter, r *http.Request) (*store.Client, netip.Addr, bool) {
	if r.Header.Get("X-DNS-UI") != "1" {
		writeErr(rw, http.StatusForbidden, "missing request header")
		return nil, netip.Addr{}, false
	}
	var in struct {
		Key string `json:"key"`
	}
	if err := readJSON(r, &in); err != nil {
		writeErr(rw, http.StatusBadRequest, "invalid request")
		return nil, netip.Addr{}, false
	}
	ip := clientIP(r)
	tkey := "portal:" + tryKey(ip)
	attempt, allowed := w.try(tkey)
	if !allowed {
		writeErr(rw, http.StatusTooManyRequests, "too many attempts, try again in 15 minutes")
		return nil, netip.Addr{}, false
	}
	k := strings.TrimSpace(in.Key)
	c, err := w.p.DB.ClientByAuthKey(k)
	if err != nil || k == "" {
		blocked := w.tryFailed(tkey, attempt)
		res := "failed"
		if blocked {
			res = "blocked"
		}
		w.audit(r, "login", "Portal auth failed", "invalid key", res)
		writeErr(rw, http.StatusUnauthorized, "invalid registration key")
		return nil, netip.Addr{}, false
	}
	w.tryOK(tkey)
	return c, ip, true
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
	dcfg := config.LoadDNS(w.p.DB)
	nodes, _ := w.p.DB.Nodes()
	out := []portalDNSServer{}
	add := func(n *store.Node) {
		var label string
		switch len(out) {
		case 0:
			label = "Primary DNS"
		case 1:
			label = "Secondary DNS"
		default:
			if n.Name != "" {
				label = n.Name
			} else {
				label = fmt.Sprintf("DNS #%d", len(out)+1)
			}
		}
		out = append(out, portalDNSServer{
			Label: label,
			IP:    n.Addr,
		})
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
	return out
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

func (w *webServer) portalEncryptedDNS() (dohEnabled bool, dohBase string, dotEnabled bool, dotDomain string) {
	gen := config.LoadGeneral(w.p.DB)
	dcfg := config.LoadDNS(w.p.DB)
	domain := strings.ToLower(strings.TrimSpace(gen.Domain))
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
			if domain != "" {
				port := l.Port
				if port == 0 {
					port = gen.Port
				}
				dp := strings.TrimRight(dohPath(&l), "/")
				if port == 443 {
					dohBase = fmt.Sprintf("https://%s%s", domain, dp)
				} else {
					dohBase = fmt.Sprintf("https://%s:%d%s", domain, port, dp)
				}
			}
		case "dot":
			dotEnabled = true
			if domain != "" && !config.IsIP(domain) {
				dotDomain = domain
			}
		}
	}
	return dohEnabled, dohBase, dotEnabled, dotDomain
}

func (w *webServer) portalStatusPayload(c *store.Client, curIP, regIP string, matched bool) map[string]any {
	servers := w.portalDNSServers()
	primaryDNS := ""
	if len(servers) > 0 {
		primaryDNS = servers[0].IP
	}
	dohEnabled, dohBase, dotEnabled, dotDomain := w.portalEncryptedDNS()
	activeDevices := 0
	if w.p.DNS != nil {
		activeDevices = w.p.DNS.LearnedCount(c.ID)
	}
	return map[string]any{
		"name":                   c.Name,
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
}

func (w *webServer) portalStatus(rw http.ResponseWriter, r *http.Request) {
	c, ip, ok := w.portalAuth(rw, r)
	if !ok {
		return
	}
	curIP := ""
	if ip.IsValid() {
		curIP = ip.String()
	}
	matched := ip.IsValid() && ipOverlapsList(ip, c.IPs)
	writeJSON(rw, w.portalStatusPayload(c, curIP, c.AuthIP, matched))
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

func newUUIDv4() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08X-%04X-%04X-%04X-%012X", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func xmlEsc(s string) string {
	var buf bytes.Buffer
	_ = xml.EscapeText(&buf, []byte(s))
	return buf.String()
}

func (w *webServer) portalMobileConfig(rw http.ResponseWriter, r *http.Request) {
	var key string
	if r.Method == http.MethodGet {
		key = strings.TrimSpace(r.URL.Query().Get("key"))
	} else {
		var in struct {
			Key string `json:"key"`
		}
		if err := readJSON(r, &in); err != nil {
			writeErr(rw, http.StatusBadRequest, "invalid request")
			return
		}
		key = strings.TrimSpace(in.Key)
	}
	ip := clientIP(r)
	tkey := "portal:" + tryKey(ip)
	attempt, allowed := w.try(tkey)
	if !allowed {
		writeErr(rw, http.StatusTooManyRequests, "too many attempts, try again in 15 minutes")
		return
	}
	c, err := w.p.DB.ClientByAuthKey(key)
	if err != nil || key == "" {
		blocked := w.tryFailed(tkey, attempt)
		res := "failed"
		if blocked {
			res = "blocked"
		}
		w.audit(r, "login", "Portal mobileconfig auth failed", "invalid key", res)
		writeErr(rw, http.StatusUnauthorized, "invalid registration key")
		return
	}
	w.tryOK(tkey)
	if !c.Enabled || clientBlocked(c) {
		writeErr(rw, http.StatusForbidden, "this account is disabled or over its limit")
		return
	}
	dohEnabled, dohBase, dotEnabled, dotDomain := w.portalEncryptedDNS()
	var protoBlock string
	switch {
	case dohEnabled && dohBase != "":
		serverURL := strings.TrimRight(dohBase, "/") + "/" + c.AuthKey
		protoBlock = fmt.Sprintf("\t\t\t\t<key>DNSProtocol</key>\n\t\t\t\t<string>HTTPS</string>\n\t\t\t\t<key>ServerURL</key>\n\t\t\t\t<string>%s</string>\n", xmlEsc(serverURL))
	case dotEnabled && dotDomain != "":
		serverName := strings.ToLower(c.AuthKey) + "." + dotDomain
		protoBlock = fmt.Sprintf("\t\t\t\t<key>DNSProtocol</key>\n\t\t\t\t<string>TLS</string>\n\t\t\t\t<key>ServerName</key>\n\t\t\t\t<string>%s</string>\n", xmlEsc(serverName))
	default:
		writeErr(rw, http.StatusBadRequest, "encrypted DNS (DoH or DoT) is not configured")
		return
	}
	var addrsBuf strings.Builder
	for _, s := range w.portalDNSServers() {
		if s.IP != "" {
			fmt.Fprintf(&addrsBuf, "\t\t\t\t\t<string>%s</string>\n", xmlEsc(s.IP))
		}
	}
	var serverAddrsBlock string
	if addrsBuf.Len() > 0 {
		serverAddrsBlock = "\t\t\t\t<key>ServerAddresses</key>\n\t\t\t\t<array>\n" + addrsBuf.String() + "\t\t\t\t</array>\n"
	}
	profileUUID := newUUIDv4()
	dnsUUID := newUUIDv4()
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
