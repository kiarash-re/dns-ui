package panel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/miekg/dns"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/dnssrv"
	"github.com/Sir-MmD/dns-ui/internal/geo"
	"github.com/Sir-MmD/dns-ui/internal/logs"
	"github.com/Sir-MmD/dns-ui/internal/match"
	"github.com/Sir-MmD/dns-ui/internal/node"
	"github.com/Sir-MmD/dns-ui/internal/resolver"
	"github.com/Sir-MmD/dns-ui/internal/store"
	"github.com/Sir-MmD/dns-ui/internal/totp"
	"github.com/Sir-MmD/dns-ui/internal/version"
)

const secretMask = "********"

func mask(s string) string {
	if s == "" {
		return ""
	}
	return secretMask
}

func keep(in, old string) string {
	if in == secretMask {
		return old
	}
	return strings.TrimSpace(in)
}

func jsonMarshal(v any) ([]byte, error) { return json.Marshal(v) }

func (w *webServer) getSettings(rw http.ResponseWriter, r *http.Request) {
	gen, rev, err := config.ReadGeneralRevision(w.p.DB)
	if err != nil {
		writeErr(rw, 500, "could not read general settings")
		return
	}
	dnsCfg, err := config.ReadDNS(w.p.DB)
	if err != nil {
		writeErr(rw, 500, "could not read DNS settings")
		return
	}
	ssl, err := config.ReadSSL(w.p.DB)
	if err != nil {
		writeErr(rw, 500, "could not read SSL settings")
		return
	}
	ssl.CFToken = mask(ssl.CFToken)
	tg := config.LoadTelegram(w.p.DB)
	tg.Token = mask(tg.Token)
	tg.BackupPassword = mask(tg.BackupPassword)
	a, _ := w.p.DB.Admin(adminID(r))
	acct := map[string]any{}
	if a != nil {
		acct["username"] = a.Username
		acct["totp"] = a.TOTPSecret != ""
	}
	writeJSON(rw, map[string]any{
		"general": gen, "general_revision": rev,
		"ssl":       ssl,
		"cert":      w.p.certInfo(),
		"dns":       dnsCfg,
		"geo":       config.LoadGeo(w.p.DB),
		"telegram":  tg,
		"api":       config.LoadAPI(w.p.DB),
		"update":    config.LoadUpdate(w.p.DB),
		"account":   acct,
		"base_url":  w.baseURL(r),
		"server_ip": w.serverIP(),
		"version":   version.Version,
		"built":     version.Built,
	})
}

// serverIP is this server's public IPv4 address, as the Nodes page shows it for "This server".
func (w *webServer) serverIP() string {
	if n, err := w.p.DB.LocalNode(); err == nil && n.Addr != "" {
		return n.Addr
	}
	v4, _ := PublicAddrs()
	return v4
}

// dohListener is the DNS over HTTPS listener of a DNS config, or a zero one.
func dohListener(d config.DNS) config.Listener {
	for _, l := range d.Listeners {
		if l.Proto == "doh" {
			return l
		}
	}
	return config.Listener{}
}

func normalizeBypassRule(d string) string {
	d = strings.TrimSpace(d)
	if !strings.HasPrefix(d, "regexp:") {
		d = strings.ToLower(d)
	}
	return d
}

func normalizeBypassDomains(in []string) ([]string, error) {
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, raw := range in {
		d := normalizeBypassRule(raw)
		if d == "" || seen[d] {
			continue
		}
		if ok, why := match.Valid(d); !ok {
			return nil, fmt.Errorf("bypass %s: %s", d, why)
		}
		seen[d] = true
		out = append(out, d)
	}
	return out, nil
}

// preflightDoQOnly covers the case where neither DoT nor DoH triggers
// preflightEncrypted. Mixed configurations already send all listeners.
func (w *webServer) preflightDoQOnly(old, next config.DNS) error {
	changed := !slices.Equal(old.Listeners, next.Listeners)
	if !changed && old.PanelDNS == next.PanelDNS {
		return nil
	}
	doq := false
	for _, l := range next.Listeners {
		if !l.Enabled {
			continue
		}
		switch l.Proto {
		case "doh", "dot":
			return nil
		case "doq":
			doq = true
		}
	}
	if !doq {
		return nil
	}
	gen, err := config.ReadGeneral(w.p.DB)
	if err != nil {
		return err
	}
	pair := w.p.Cert()
	if err := dnssrv.VerifyCertificate(pair, gen.Domain, nil, time.Now()); err != nil {
		return fmt.Errorf("DoQ: %w", err)
	}
	if !changed {
		return nil
	}
	nodes, err := w.p.DB.Nodes()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, n := range nodes {
		if n.Local || !n.Enabled || !n.DNS {
			continue
		}
		if w.p.nodes == nil {
			return fmt.Errorf("%s: node manager unavailable", n.Name)
		}
		c, err := w.p.nodes.clientFor(n.ID)
		if err != nil {
			return fmt.Errorf("%s: DNS preflight unavailable", n.Name)
		}
		if err := c.PreflightDNS(ctx, node.DNSPreflight{Host: gen.Domain, Chain: pair.Certificate, Listeners: next.Listeners}); err != nil {
			return fmt.Errorf("%s: DoQ preflight: %w", n.Name, err)
		}
	}
	return nil
}

// applyDNSSettings validates, persists, and activates DNS server settings.
// When restartListeners is false, listeners are only touched if PanelDNS or DoH changed.
func (w *webServer) applyDNSSettings(old, v config.DNS, restartListeners bool) (config.DNS, string, error) {
	oldDoH := dohListener(old)
	if err := config.ValidateQUICListeners(v.Listeners); err != nil {
		return config.DNS{}, "", err
	}
	for i, l := range v.Listeners {
		if l.Proto == "doq" {
			l.Port = l.EdgePort()
			v.Listeners[i].Port = l.Port
		}
		if l.IP != "" {
			parsed := net.ParseIP(l.IP)
			if parsed == nil {
				return config.DNS{}, "", fmt.Errorf("%s: the listen IP is not an IP address", l.Proto)
			}
			if parsed.To4() == nil {
				return config.DNS{}, "", fmt.Errorf("%s: IPv6 DNS listeners are disabled (use an IPv4 address)", l.Proto)
			}
		}
		if l.Port < 0 || l.Port > 65535 || (l.Port == 0 && l.Proto != "doh") {
			return config.DNS{}, "", fmt.Errorf("%s: enter a port between 1 and 65535", strings.ToUpper(l.Proto))
		}
		if l.Proto == "doh" {
			if l.Path == "" {
				v.Listeners[i].Path = "/dns-query"
			}
			p := dohPath(&v.Listeners[i])
			gen, err := config.ReadGeneral(w.p.DB)
			if err != nil {
				return config.DNS{}, "", err
			}
			if !config.ValidPath(p) || p == "/" || ((l.Port == 0 || l.Port == gen.Port) && p == gen.Path) {
				return config.DNS{}, "", fmt.Errorf("DoH: use a path like /dns-query (letters, digits and . _ ~ - /), not / or the panel path")
			}
		}
	}
	var ups []string
	for _, u := range v.Upstreams {
		if u = strings.TrimSpace(u); u == "" {
			continue
		}
		if _, err := resolver.ParseUpstream(u); err != nil {
			return config.DNS{}, "", err
		}
		ups = append(ups, u)
	}
	if len(ups) == 0 {
		return config.DNS{}, "", fmt.Errorf("enter at least one upstream server")
	}
	v.Upstreams = ups
	if v.TTL < 1 || v.TTL > 86400 {
		v.TTL = 60
	}
	bypass, err := normalizeBypassDomains(v.GlobalBypassDomains)
	if err != nil {
		return config.DNS{}, "", err
	}
	v.GlobalBypassDomains = bypass
	if (old.BypassGuardEnabled || v.BypassGuardEnabled) && bypassAdded(old.GlobalBypassDomains, bypass) {
		return config.DNS{}, "", errors.New("bypass guard: add one rule via discovery/review (MCP preview_domain_policy then review_discovered_domain)")
	}
	if v.AutoLearnTTLH < 1 || v.AutoLearnTTLH > 168 {
		v.AutoLearnTTLH = 6
	}
	v.Stopped = old.Stopped
	if err := w.preflightDoQOnly(old, v); err != nil {
		return config.DNS{}, "", err
	}
	if err := w.preflightEncrypted(old, v); err != nil {
		return config.DNS{}, "", err
	}
	// Do not overwrite a concurrent reviewed change or a newly enabled guard.
	current := config.DefaultDNS()
	revision, err := w.p.DB.GetVersionedJSON(config.KeyDNS, &current)
	if err != nil {
		return config.DNS{}, "", err
	}
	if current.BypassGuardEnabled != old.BypassGuardEnabled || !slices.Equal(current.GlobalBypassDomains, old.GlobalBypassDomains) {
		return config.DNS{}, "", store.ErrSettingConflict
	}
	save := func() error { _, err := w.p.DB.PutVersionedJSON(config.KeyDNS, v, revision); return err }
	restart := w.p.DNS != nil && (restartListeners || old.PanelDNS != v.PanelDNS)
	commit := func() error {
		if restart && v.PanelDNS && !v.Stopped {
			return w.p.DNS.StartWithCommit(v, save)
		}
		if err := save(); err != nil {
			return err
		}
		if restart {
			w.p.DNS.Stop()
		}
		return nil
	}
	if newDoH := dohListener(v); (old.PanelDNS || v.PanelDNS) && (newDoH != oldDoH || old.PanelDNS != v.PanelDNS) && (oldDoH.Enabled || newDoH.Enabled) {
		gen, err := config.ReadGeneral(w.p.DB)
		if err != nil {
			return config.DNS{}, "", err
		}
		w.mu.Lock()
		err = w.configureDoHLocked(gen, v, commit)
		w.mu.Unlock()
		if err != nil {
			return config.DNS{}, "", err
		}
	} else if err := commit(); err != nil {
		return config.DNS{}, "", err
	}
	w.p.Rebuild()
	return v, "", nil
}

func (w *webServer) putSettings(rw http.ResponseWriter, r *http.Request) {
	sec := r.PathValue("section")
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		writeErr(rw, 400, err.Error())
		return
	}
	fail := func(msg string) { writeErr(rw, 400, msg) }
	out := map[string]any{"ok": true}
	switch sec {
	case config.KeyGeneral:
		old, revision, err := config.ReadGeneralRevision(w.p.DB)
		if err != nil {
			writeErr(rw, 500, "could not read general settings")
			return
		}
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(body, &fields); err != nil || len(fields) == 0 {
			fail("expected a settings patch")
			return
		}
		// Retain single-field clients. Whole forms must include the revision they edited.
		if raw, ok := fields["general_revision"]; ok {
			var expected string
			if json.Unmarshal(raw, &expected) != nil || expected != revision {
				writeErr(rw, 409, store.ErrSettingConflict.Error())
				return
			}
		} else if len(fields) > 1 {
			writeErr(rw, 409, "reload settings and send general_revision for multiple fields")
			return
		}
		dnsCfg, err := config.ReadDNS(w.p.DB)
		if err != nil {
			writeErr(rw, 500, "could not read DNS settings")
			return
		}
		ssl, err := config.ReadSSL(w.p.DB)
		if err != nil {
			writeErr(rw, 500, "could not read SSL settings")
			return
		}
		v := old
		if err := json.Unmarshal(body, &v); err != nil {
			fail(err.Error())
			return
		}
		v.ListenIP = strings.TrimSpace(v.ListenIP)
		if v.ListenIP != "" && net.ParseIP(v.ListenIP) == nil {
			fail("the listen IP is not an IP address")
			return
		}
		if v.Port < 1 || v.Port > 65535 {
			fail("the port must be between 1 and 65535")
			return
		}
		v.Path = strings.TrimSpace(v.Path)
		if !strings.HasSuffix(v.Path, "/") || !config.ValidPath(v.Path) {
			fail("the URI path must start and end with / and have only letters, digits and . _ ~ - /")
			return
		}
		for _, l := range dnsCfg.Listeners {
			if l.Proto == "doh" && l.Enabled && (l.Port == 0 || l.Port == v.Port) && dohPath(&l) == v.Path {
				fail("DNS over HTTPS uses this path on this port")
				return
			}
		}
		v.Domain = strings.ToLower(strings.TrimSpace(v.Domain))
		if v.Domain != "" && !config.ValidHost(v.Domain) {
			fail("the address must be a domain like panel.example.com or an IP address")
			return
		}
		if v.Domain != old.Domain && config.IsIP(v.Domain) && ssl.Method == "cf" {
			fail("a Cloudflare token can only prove a domain: switch SSL to Let's Encrypt (HTTP) for an IP address")
			return
		}
		if v.PublicLimitGB < 0 || v.PublicSpeedMbps < 0 {
			fail("limits cannot be negative")
			return
		}
		v.PortalPath = strings.TrimRight(strings.TrimSpace(v.PortalPath), "/")
		if v.PortalPath == "" {
			v.PortalPath = "/connect"
		}
		if !strings.HasPrefix(v.PortalPath, "/") || v.PortalPath == "/" || !config.ValidPath(v.PortalPath) {
			fail("the portal path must look like /connect (letters, digits and . _ ~ - /)")
			return
		}
		if v.PortalPath+"/" == v.Path {
			fail("the portal path cannot be the same as the admin panel path")
			return
		}
		if v.Port != old.Port || v.ListenIP != old.ListenIP {
			if ln, err := net.Listen("tcp", net.JoinHostPort(v.ListenIP, strconv.Itoa(v.Port))); err != nil {
				fail(fmt.Sprintf("port %d is not free: %v", v.Port, err))
				return
			} else {
				ln.Close()
			}
		}
		nextRev, err := w.p.DB.SaveGeneral(r.Context(), v, revision, v.Retention != old.Retention, v.Retention)
		if errors.Is(err, store.ErrSettingConflict) {
			writeErr(rw, 409, err.Error())
			return
		}
		if err != nil {
			w.p.Log.Error("save general settings", "err", err)
			writeErr(rw, 500, "could not save general settings and retention policy")
			return
		}
		out["general_revision"] = nextRev
		out["general"] = v
		w.audit(r, "change", "Settings changed", "General"+changed(old, v), "saved")
		if v.Whitelist != old.Whitelist || v.PublicLimitGB != old.PublicLimitGB || v.PublicSpeedMbps != old.PublicSpeedMbps {
			w.p.Rebuild()
		}
		if v.Port != old.Port || v.Path != old.Path || v.ListenIP != old.ListenIP || v.ClientPortal != old.ClientPortal || v.PortalPath != old.PortalPath {
			w.restart()
			if v.Port != old.Port || v.Path != old.Path || v.ListenIP != old.ListenIP {
				scheme := "http"
				if w.tls {
					scheme = "https"
				}
				host := r.Host
				if h, _, err := net.SplitHostPort(r.Host); err == nil {
					host = h
				}
				out["redirect"] = fmt.Sprintf("%s://%s%s", scheme, net.JoinHostPort(host, strconv.Itoa(v.Port)), v.Path)
			}
		}
	case config.KeySSL:
		old, err := config.ReadSSL(w.p.DB)
		if err != nil {
			writeErr(rw, 500, "could not read SSL settings")
			return
		}
		v := old
		if err := json.Unmarshal(body, &v); err != nil {
			fail(err.Error())
			return
		}
		v.CFToken = keep(v.CFToken, old.CFToken)
		switch v.Method {
		case "none", "http", "cf", "custom":
		default:
			fail("unknown method")
			return
		}
		gen, err := config.ReadGeneral(w.p.DB)
		if err != nil {
			writeErr(rw, 500, "could not read general settings")
			return
		}
		if v.Method == "cf" && config.IsIP(gen.Domain) {
			fail("a Cloudflare token can only prove a domain: use Let's Encrypt (HTTP) for an IP address")
			return
		}
		if err := w.p.DB.PutJSON(config.KeySSL, v); err != nil {
			writeErr(rw, 500, "could not save SSL settings")
			return
		}
		if v.Method == "custom" || v.Method == "none" {
			if err := w.p.loadCert(); err != nil {
				fail("the certificate did not load: " + err.Error())
				return
			}
		} else if _, err := os.Stat(v.CertPath); err == nil {
			// back to Let's Encrypt with a certificate from before: use it until the next renewal
			w.p.loadCert()
		}
		w.audit(r, "change", "Settings changed", "SSL: "+v.Method, "saved")
		if (w.p.Cert() != nil) != w.tls {
			w.restart()
			out["reload"] = true
		}
	case config.KeyDNS:
		old, err := config.ReadDNS(w.p.DB)
		if err != nil {
			writeErr(rw, 500, "could not read DNS settings")
			return
		}
		v := old
		v.Listeners = append([]config.Listener(nil), old.Listeners...)
		// JSON arrays reuse slice storage. Keep the validation baseline independent.
		v.GlobalBypassDomains = slices.Clone(old.GlobalBypassDomains)
		if err := json.Unmarshal(body, &v); err != nil {
			fail(err.Error())
			return
		}
		saved, warn, err := w.applyDNSSettings(old, v, true)
		if errors.Is(err, store.ErrSettingConflict) {
			writeErr(rw, http.StatusConflict, err.Error())
			return
		}
		if err != nil {
			fail(err.Error())
			return
		}
		if warn != "" {
			out["warning"] = warn
		}
		out["dns"] = saved
		w.audit(r, "change", "Settings changed", fmt.Sprintf("DNS server, bypass guard enabled=%t, global rules=%d", saved.BypassGuardEnabled, len(saved.GlobalBypassDomains)), "saved")
	case config.KeyGeo:
		v := config.LoadGeo(w.p.DB)
		if err := json.Unmarshal(body, &v); err != nil {
			fail(err.Error())
			return
		}
		w.p.DB.PutJSON(config.KeyGeo, v)
		w.audit(r, "change", "Settings changed", fmt.Sprintf("Geo files: update every %d h", v.IntervalH), "saved")
	case config.KeyTelegram:
		old := config.LoadTelegram(w.p.DB)
		v := old
		if err := json.Unmarshal(body, &v); err != nil {
			fail(err.Error())
			return
		}
		v.Token = keep(v.Token, old.Token)
		v.BackupPassword = keep(v.BackupPassword, old.BackupPassword)
		v.ChatID = strings.TrimSpace(v.ChatID)
		if v.Via < config.TelegramViaXray {
			fail("invalid telegram route")
			return
		}
		v.DigestMode = strings.ToLower(strings.TrimSpace(v.DigestMode))
		switch v.DigestMode {
		case "", "off":
			v.DigestMode = "off"
		case "daily", "weekly":
		default:
			fail("invalid digest mode")
			return
		}
		v.LastDigest = old.LastDigest
		v.LastBackup = old.LastBackup
		w.p.DB.PutJSON(config.KeyTelegram, v)
		w.audit(r, "change", "Settings changed", "Telegram", "saved")
	case config.KeyAPI:
		v := config.LoadAPI(w.p.DB)
		if err := json.Unmarshal(body, &v); err != nil {
			fail(err.Error())
			return
		}
		w.p.DB.PutJSON(config.KeyAPI, v)
		w.audit(r, "change", "Settings changed", fmt.Sprintf("API enabled: %v, MCP: %v (read-only: %v), metrics: %v", v.Enabled, v.MCPEnabled, v.MCPReadOnly, v.MetricsEnabled), "saved")
	case config.KeyUpdate:
		old := config.LoadUpdate(w.p.DB)
		var v struct {
			NodesToo   bool `json:"nodes_too"`
			CheckDaily bool `json:"check_daily"`
		}
		if err := json.Unmarshal(body, &v); err != nil {
			fail(err.Error())
			return
		}
		old.NodesToo, old.CheckDaily = v.NodesToo, v.CheckDaily
		w.p.DB.PutJSON(config.KeyUpdate, old)
	default:
		writeErr(rw, 404, "no such settings section")
		return
	}
	writeJSON(rw, out)
}

// changed names the fields that differ (for the audit log).
func changed(a, b any) string {
	ja, _ := json.Marshal(a)
	jb, _ := json.Marshal(b)
	var ma, mb map[string]any
	json.Unmarshal(ja, &ma)
	json.Unmarshal(jb, &mb)
	var keys []string
	for k, v := range mb {
		if fmt.Sprint(ma[k]) != fmt.Sprint(v) {
			keys = append(keys, strings.ReplaceAll(k, "_", " ")+" "+fmt.Sprint(v))
		}
	}
	sort.Strings(keys)
	if len(keys) == 0 {
		return ""
	}
	return ": " + strings.Join(keys, ", ")
}

func (w *webServer) dnsStatus(rw http.ResponseWriter, r *http.Request) {
	running, since, ls := w.p.DNS.Running()
	cfg := config.LoadDNS(w.p.DB)
	gen := config.LoadGeneral(w.p.DB)
	type lsn struct {
		config.Listener
		Up    bool   `json:"up"`
		Error string `json:"error,omitempty"`
	}
	var out []lsn
	for _, l := range cfg.Listeners {
		x := lsn{Listener: l}
		if l.Proto == "doh" {
			if l.Port == 0 {
				x.Port = gen.Port
			}
			x.Up = running && l.Enabled && cfg.PanelDNS
		}
		for _, s := range ls {
			if s.Proto == l.Proto {
				x.Up, x.Error = s.Up, s.Error
			}
		}
		out = append(out, x)
	}
	writeJSON(rw, map[string]any{"running": running, "since": since.Unix(), "stopped": cfg.Stopped, "panel_dns": cfg.PanelDNS, "listeners": out, "queries": w.p.DNS.Total(), "cache": w.p.DNS.Resolver().CacheLen()})
}

func (w *webServer) dnsAction(rw http.ResponseWriter, r *http.Request) {
	cfg, revision, err := config.ReadDNSRevision(w.p.DB)
	if err != nil {
		writeErr(rw, 500, "could not read DNS settings")
		return
	}
	action := r.PathValue("action")
	if action != "stop" && action != "start" && action != "restart" {
		writeErr(rw, 404, "unknown action")
		return
	}
	cfg.Stopped = action == "stop"
	if _, err := w.p.DB.PutVersionedJSON(config.KeyDNS, cfg, revision); err != nil {
		if errors.Is(err, store.ErrSettingConflict) {
			writeErr(rw, 409, err.Error())
		} else {
			writeErr(rw, 500, "could not save DNS settings")
		}
		return
	}
	switch action {
	case "stop":
		w.p.DNS.Stop()
		w.audit(r, "change", "DNS server stopped", "", "ok")
		w.p.Log.Warn("dns server stopped from the panel", "comp", "dns")
	case "start", "restart":
		if cfg.PanelDNS {
			err = w.p.DNS.Start(cfg)
		}
		w.audit(r, "change", "DNS server "+r.PathValue("action")+"ed", "", "ok")
		w.p.Log.Info("dns server "+r.PathValue("action")+"ed from the panel", "comp", "dns")
	}
	w.p.Rebuild()
	if err != nil {
		writeErr(rw, 500, err.Error())
		return
	}
	w.dnsStatus(rw, r)
}

func (w *webServer) dnsLookup(rw http.ResponseWriter, r *http.Request) {
	var in struct {
		Name   string `json:"name"`
		Type   string `json:"type"`
		NodeID int64  `json:"node_id"`
		Client string `json:"client"`
	}
	if err := readJSON(r, &in); err != nil {
		writeErr(rw, 400, err.Error())
		return
	}
	name := strings.TrimSpace(in.Name)
	if name == "" {
		writeErr(rw, 400, "domain name is required")
		return
	}
	qtypeStr := strings.ToUpper(strings.TrimSpace(in.Type))
	if qtypeStr == "" {
		qtypeStr = "A"
	}
	qtype, ok := dns.StringToType[qtypeStr]
	if !ok || qtype == 0 {
		writeErr(rw, 400, "unsupported DNS record type: "+qtypeStr)
		return
	}
	local, _ := w.p.DB.LocalNode()
	if in.NodeID > 0 && (local == nil || in.NodeID != local.ID) {
		n, err := w.p.DB.Node(in.NodeID)
		if err != nil {
			writeErr(rw, 404, "no such node")
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		defer cancel()
		res, err := w.p.nodes.dnsLookup(ctx, n.ID, node.DNSLookupRequest{
			Name:   name,
			Type:   qtypeStr,
			Client: strings.TrimSpace(in.Client),
		})
		if err != nil {
			writeErr(rw, 502, err.Error())
			return
		}
		if res.NodeID == 0 {
			res.NodeID = n.ID
		}
		writeJSON(rw, res)
		return
	}
	if w.p.DNS == nil {
		writeErr(rw, 503, "DNS server is not initialized")
		return
	}
	var cip netip.Addr
	if cs := strings.TrimSpace(in.Client); cs != "" {
		a, err := netip.ParseAddr(cs)
		if err != nil {
			writeErr(rw, 400, "invalid client IP: "+cs)
			return
		}
		cip = a.Unmap()
	} else {
		cip = clientIP(r)
		if !cip.IsValid() {
			cip = netip.MustParseAddr("127.0.0.1")
		}
	}
	req := new(dns.Msg)
	req.SetQuestion(dns.Fqdn(name), qtype)
	req.RecursionDesired = true
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	start := time.Now()
	resp, _, _, _ := w.p.DNS.Lookup(ctx, name, qtype, cip)
	ms := time.Since(start).Milliseconds()

	res := node.DNSLookupResult{
		Name:    name,
		Type:    qtypeStr,
		Answers: []string{},
		MS:      ms,
		Layer:   "DIRECT",
	}
	if local != nil {
		res.NodeID = local.ID
	}
	if resp != nil {
		res.Rcode = dns.RcodeToString[resp.Rcode]
		for _, rr := range resp.Answer {
			switch a := rr.(type) {
			case *dns.A:
				res.Answers = append(res.Answers, a.A.String())
			case *dns.AAAA:
				res.Answers = append(res.Answers, a.AAAA.String())
			case *dns.CNAME:
				res.Answers = append(res.Answers, strings.TrimSuffix(a.Target, "."))
			case *dns.TXT:
				res.Answers = append(res.Answers, strings.Join(a.Txt, " "))
			default:
				res.Answers = append(res.Answers, rr.String())
			}
		}
	} else {
		res.Rcode = "SERVFAIL"
	}
	if pol := w.p.DNS.Policy(); pol != nil && pol.Matcher != nil {
		if gid := pol.Matcher.Match(dns.Fqdn(name)); gid != 0 {
			if g := pol.Groups[gid]; g != nil {
				res.GroupID = g.ID
				res.Group = g.Name
				if g.NodeID > 0 {
					res.NodeID = g.NodeID
				}
				switch g.Layer {
				case logs.L7:
					res.Layer = "L7"
				case logs.L4:
					res.Layer = "L4"
				}
			}
		}
	}
	writeJSON(rw, res)
}

func (w *webServer) dnsFlush(rw http.ResponseWriter, r *http.Request) {
	w.p.FlushDNSCache(r.Context())
	w.audit(r, "system", "DNS cache flushed", "", "ok")
	writeJSON(rw, map[string]bool{"ok": true})
}

func (w *webServer) sslObtain(rw http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Minute)
	defer cancel()
	s := config.LoadSSL(w.p.DB)
	if s.Method == "custom" {
		if err := w.p.loadCert(); err != nil {
			writeErr(rw, 400, "the certificate did not load: "+err.Error())
			return
		}
	} else if err := w.p.acme.obtain(ctx); err != nil {
		w.audit(r, "system", "Certificate request failed", err.Error(), "failed")
		writeErr(rw, 400, err.Error())
		return
	}
	if !w.tls {
		w.restart()
	}
	writeJSON(rw, map[string]any{"ok": true, "cert": w.p.certInfo(), "reload": !w.tls})
}

func (w *webServer) geoInfo(rw http.ResponseWriter, r *http.Request) {
	f := w.p.Geo.Get()
	ips := 0
	if f.IP != nil {
		ips = f.IP.Codes()
	}
	writeJSON(rw, map[string]any{"version": f.Version, "bundled": geo.BundledVersion(), "from_disk": f.FromDisk,
		"sites": len(f.Site.Categories()), "site_size": f.SiteSize, "ip_codes": ips, "ip_size": f.IPSize, "settings": config.LoadGeo(w.p.DB)})
}

func (w *webServer) geoUpdate(rw http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()
	g := config.LoadGeo(w.p.DB)
	g.LastCheck = time.Now().Unix()
	w.p.DB.PutJSON(config.KeyGeo, g)
	ver, changed, err := w.p.updateGeo(ctx, false)
	if err != nil {
		writeErr(rw, 502, err.Error())
		return
	}
	writeJSON(rw, map[string]any{"version": ver, "changed": changed})
}

func (w *webServer) backup(rw http.ResponseWriter, r *http.Request) {
	rw.Header().Set("Content-Type", "application/zstd")
	rw.Header().Set("Content-Disposition", `attachment; filename="`+BackupName(false)+`"`)
	w.audit(r, "backup", "Backup", "manual download", "ok")
	if err := w.p.WriteBackup(rw, ""); err != nil {
		w.p.Log.Error("backup failed", "comp", "panel", "err", err)
	}
}

// restore takes one file, or every .partN of a backup sent in parts (joined in order).
func (w *webServer) restore(rw http.ResponseWriter, r *http.Request) {
	if err := r.ParseMultipartForm(64 << 20); err != nil {
		writeErr(rw, 400, err.Error())
		return
	}
	files := r.MultipartForm.File["file"]
	if len(files) == 0 {
		writeErr(rw, 400, "choose a backup file")
		return
	}
	sort.Slice(files, func(i, j int) bool { return partNo(files[i].Filename) < partNo(files[j].Filename) })
	var readers []io.Reader
	for _, fh := range files {
		f, err := fh.Open()
		if err != nil {
			writeErr(rw, 400, err.Error())
			return
		}
		defer f.Close()
		readers = append(readers, f)
	}
	if err := w.p.Restore(io.MultiReader(readers...), r.FormValue("password")); err != nil {
		w.audit(r, "backup", "Restore failed", err.Error(), "failed")
		writeErr(rw, 400, err.Error())
		return
	}
	w.audit(r, "backup", "Restore", fmt.Sprintf("%d file(s)", len(files)), "ok")
	writeJSON(rw, map[string]bool{"ok": true})
}

func partNo(name string) int {
	i := strings.LastIndex(name, ".part")
	if i < 0 {
		return 0
	}
	n, _ := strconv.Atoi(name[i+5:])
	return n
}

func (w *webServer) telegramTest(rw http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()
	t := config.LoadTelegram(w.p.DB)
	if err := w.p.tgSend(ctx, t, "DNS-UI: test message. A backup follows."); err != nil {
		writeErr(rw, 502, err.Error())
		return
	}
	if t.Backup {
		if err := w.p.sendBackup(ctx, "test"); err != nil {
			writeErr(rw, 502, err.Error())
			return
		}
	}
	writeJSON(rw, map[string]bool{"ok": true})
}

func (w *webServer) listTokens(rw http.ResponseWriter, r *http.Request) {
	admin := reqAdmin(r)
	var ts []*store.Token
	var err error
	if admin == nil || isSuperadmin(admin) {
		ts, err = w.p.DB.Tokens()
	} else {
		ts, err = w.p.DB.TokensForAdmin(admin.ID)
	}
	if err != nil {
		writeErr(rw, 500, err.Error())
		return
	}
	writeJSON(rw, ts)
}

func (w *webServer) newToken(rw http.ResponseWriter, r *http.Request) {
	var in struct {
		Name string `json:"name"`
		Days int    `json:"days"`
	}
	if err := readJSON(r, &in); err != nil {
		writeErr(rw, 400, err.Error())
		return
	}
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" {
		writeErr(rw, 400, "enter a name")
		return
	}
	var exp int64
	if in.Days > 0 {
		exp = time.Now().AddDate(0, 0, in.Days).Unix()
	}
	admin := reqAdmin(r)
	var ownerID *int64
	if admin != nil {
		id := admin.ID
		ownerID = &id
	}
	t, secret, err := w.p.DB.NewTokenForAdmin(ownerID, in.Name, exp)
	if err != nil {
		writeErr(rw, 500, err.Error())
		return
	}
	w.audit(r, "change", "API token created", in.Name, "saved")
	writeJSON(rw, map[string]any{"token": t, "secret": secret})
}

func (w *webServer) deleteToken(rw http.ResponseWriter, r *http.Request) {
	id := pathID(r)
	admin := reqAdmin(r)
	if !isSuperadmin(admin) {
		t, err := w.p.DB.TokenByID(id)
		if err != nil {
			writeErr(rw, 404, "no such token")
			return
		}
		if t.AdminID == nil || *t.AdminID != admin.ID {
			writeErr(rw, 403, "forbidden")
			return
		}
	}
	w.p.DB.DeleteToken(id)
	w.audit(r, "change", "API token revoked", "", "saved")
	writeJSON(rw, map[string]bool{"ok": true})
}

func (w *webServer) updateInfo(rw http.ResponseWriter, r *http.Request) {
	u := config.LoadUpdate(w.p.DB)
	_, avail := w.p.UpdateAvailable()
	writeJSON(rw, map[string]any{"current": version.Version, "built": version.Built, "settings": u, "available": avail, "docker": version.Docker()})
}

func (w *webServer) updateCheck(rw http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	u, err := w.p.checkUpdate(ctx)
	_, avail := w.p.UpdateAvailable()
	out := map[string]any{"current": version.Version, "settings": u, "available": avail, "docker": version.Docker()}
	if err != nil {
		out["error"] = err.Error()
	}
	writeJSON(rw, out)
}

func (w *webServer) updateApply(rw http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	var steps []string
	if version.Docker() {
		writeErr(rw, 409, version.DockerUpdate)
		return
	}
	err := w.p.applyUpdate(ctx, func(s string) { steps = append(steps, s) })
	if err != nil {
		writeErr(rw, 502, err.Error())
		return
	}
	writeJSON(rw, map[string]any{"ok": true, "steps": steps})
}

func (w *webServer) putAccount(rw http.ResponseWriter, r *http.Request) {
	var in struct {
		Username string `json:"username"`
		Current  string `json:"current"`
		Password string `json:"password"`
		TOTP     *bool  `json:"totp"`
		Secret   string `json:"secret"`
		Code     string `json:"code"`
	}
	if err := readJSON(r, &in); err != nil {
		writeErr(rw, 400, err.Error())
		return
	}
	a, err := w.p.DB.Admin(adminID(r))
	if err != nil {
		writeErr(rw, 401, "sign in first")
		return
	}
	key := "account|" + tryKey(clientIP(r))
	attempt, allowed := w.try(key)
	if !allowed {
		writeErr(rw, 429, "too many wrong passwords, try again in 15 minutes")
		return
	}
	if !store.CheckPassword(a.PassHash, in.Current) {
		w.tryFailed(key, attempt)
		writeErr(rw, 400, "the current password is wrong")
		return
	}
	w.tryOK(key)
	var what []string
	if u := strings.TrimSpace(in.Username); u != "" && u != a.Username {
		a.Username = u
		what = append(what, "username")
	}
	if in.Password != "" {
		if err := store.PasswordOK(in.Password); err != nil {
			writeErr(rw, 400, err.Error())
			return
		}
		h, err := store.HashPassword(in.Password)
		if err != nil {
			writeErr(rw, 400, err.Error())
			return
		}
		a.PassHash = h
		what = append(what, "password")
	}
	if in.TOTP != nil {
		if *in.TOTP && a.TOTPSecret == "" {
			if in.Secret == "" || !totp.Check(in.Secret, in.Code) {
				writeErr(rw, 400, "the two-factor code is wrong")
				return
			}
			a.TOTPSecret = in.Secret
			what = append(what, "two-factor on")
		} else if !*in.TOTP && a.TOTPSecret != "" {
			a.TOTPSecret = ""
			what = append(what, "two-factor off")
		}
	}
	if err := w.p.DB.UpdateAdmin(a); err != nil {
		writeErr(rw, 400, err.Error())
		return
	}
	if len(what) > 0 {
		// a stolen session must not outlive a new password or two-factor setting
		keep := ""
		if c, err := r.Cookie(sessionCookie); err == nil {
			keep = c.Value
		}
		w.p.DB.DeleteOtherSessions(a.ID, keep)
	}
	w.audit(r, "change", "Account changed", strings.Join(what, ", "), "saved")
	writeJSON(rw, map[string]bool{"ok": true})
}

func (w *webServer) totpSetup(rw http.ResponseWriter, r *http.Request) {
	a, err := w.p.DB.Admin(adminID(r))
	if err != nil {
		writeErr(rw, 401, "sign in first")
		return
	}
	s := totp.NewSecret()
	writeJSON(rw, map[string]string{"secret": s, "url": totp.URL(s, a.Username)})
}

// diskFree returns free and total bytes of the filesystem holding path.
func diskFree(path string) (free, total uint64) {
	var st syscall.Statfs_t
	if syscall.Statfs(path, &st) != nil {
		return 0, 0
	}
	return st.Bavail * uint64(st.Bsize), st.Blocks * uint64(st.Bsize)
}
