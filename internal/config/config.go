// Package config holds the settings sections stored in the database and their defaults.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strings"

	"github.com/Sir-MmD/dns-ui/internal/store"
	"github.com/Sir-MmD/dns-ui/internal/wattunnel"
	"github.com/Sir-MmD/dns-ui/internal/xray"
)

// General is Settings > General.
type General struct {
	ListenIP        string  `json:"listen_ip"`
	Port            int     `json:"port"`
	Path            string  `json:"path"`   // starts and ends with /
	Domain          string  `json:"domain"` // a host name or an IP address
	Whitelist       bool    `json:"whitelist"`
	PublicLimitGB   float64 `json:"public_limit_gb"`
	PublicSpeedMbps float64 `json:"public_speed_mbps"`
	Retention       bool    `json:"retention"`     // delete logs older than 1 month
	ClientPortal    bool    `json:"client_portal"` // public client IP self-registration PWA
	PortalPath      string  `json:"portal_path"`   // public path outside admin panel path, default /connect
}

// SSL is Settings > SSL.
type SSL struct {
	Method    string `json:"method"` // none, http, cf, custom
	Email     string `json:"email"`
	HTTPPort  int    `json:"http_port"`
	CFToken   string `json:"cf_token"`
	CertPath  string `json:"cert_path"`
	KeyPath   string `json:"key_path"`
	AutoRenew bool   `json:"auto_renew"`
}

// Listener is one DNS listener.
type Listener struct {
	Proto   string `json:"proto"` // udp, tcp, dot, doh, doq
	IP      string `json:"ip"`
	Port    int    `json:"port"`
	Path    string `json:"path,omitempty"`
	HTTP3   bool   `json:"http3,omitempty"`
	Enabled bool   `json:"enabled"`
}

// ValidateQUICListeners checks proposed UDP bindings as a set, including
// plain DNS sockets that may not yet be open during encrypted preflight.
func ValidateQUICListeners(listeners []Listener) error {
	ports := make(map[int]map[string]bool)
	for _, l := range listeners {
		if l.HTTP3 && l.Proto != "doh" {
			return errors.New("HTTP/3 is only available for DoH")
		}
		if !l.Enabled || (l.Proto != "udp" && l.Proto != "doq" && !l.HTTP3) {
			continue
		}
		port := l.EdgePort()
		if l.Proto == "doq" && port == 53 {
			return errors.New("DoQ cannot use UDP port 53")
		}
		ip := strings.TrimSpace(l.IP)
		if ip == "" {
			ip = "0.0.0.0"
		}
		ips := ports[port]
		if ips[ip] || ips["0.0.0.0"] || (ip == "0.0.0.0" && len(ips) > 0) {
			return fmt.Errorf("conflicting UDP listeners on port %d", port)
		}
		if ips == nil {
			ips = make(map[string]bool)
			ports[port] = ips
		}
		ips[ip] = true
	}
	return nil
}

// EdgePort resolves encrypted listener defaults on a DNS node. Panel DoH
// uses the panel's own HTTPS port when its configured port is zero.
func (l Listener) EdgePort() int {
	if l.Port == 0 {
		switch l.Proto {
		case "doh":
			return 443
		case "doq":
			return 853
		}
	}
	return l.Port
}

// DNS is Settings > DNS Server.
type DNS struct {
	Listeners           []Listener `json:"listeners"`
	Upstreams           []string   `json:"upstreams"`
	Cache               bool       `json:"cache"`
	Stopped             bool       `json:"stopped"`   // stopped from the panel, stays stopped across restarts
	PanelDNS            bool       `json:"panel_dns"` // run DNS listeners on the panel server itself (false = Panel-Only Mode)
	TTL                 int        `json:"ttl"`       // TTL of proxied answers, seconds
	BypassGuardEnabled  bool       `json:"bypass_guard_enabled,omitempty"`
	GlobalBypassDomains []string   `json:"global_bypass_domains"`
	AutoLearnTTLH       int        `json:"auto_learn_ttl_h"`
}

// Geo is Settings > Geo files.
type Geo struct {
	IntervalH int   `json:"interval_h"` // 0 = never
	LastCheck int64 `json:"last_check"`
}

// Notify switches for Telegram.
type Notify struct {
	Login       bool `json:"login"`
	FailedLogin bool `json:"failed_login"`
	NodeDown    bool `json:"node_down"`
	CertExpiry  bool `json:"cert_expiry"`
}

const (
	TelegramViaDirect int64 = 0
	TelegramViaXray   int64 = -1
)

// Telegram is Settings > Telegram.
type Telegram struct {
	DigestMode      string `json:"digest_mode"`
	LastDigest      int64  `json:"last_digest"`
	Enabled         bool   `json:"enabled"`
	Token           string `json:"token"`
	ChatID          string `json:"chat_id"`
	Via             int64  `json:"via"` // 0 direct, -1 local panel Xray, else a node id whose L7 proxy is used
	Notify          Notify `json:"notify"`
	Backup          bool   `json:"backup"`
	BackupIntervalH int    `json:"backup_interval_h"`
	BackupPassword  string `json:"backup_password"`
	LastBackup      int64  `json:"last_backup"`
}

// API is Settings > API.
type API struct {
	Enabled        bool `json:"enabled"`
	MCPEnabled     bool `json:"mcp_enabled"`
	MCPReadOnly    bool `json:"mcp_read_only"`
	MetricsEnabled bool `json:"metrics_enabled"`
}

// Update is Settings > Update.
type Update struct {
	NodesToo   bool     `json:"nodes_too"`
	CheckDaily bool     `json:"check_daily"`
	LastCheck  int64    `json:"last_check"`
	Latest     string   `json:"latest"`
	LatestDate string   `json:"latest_date"`
	Notes      []string `json:"notes"`
}

func DefaultGeneral() General {
	return General{Port: 2053, Path: "/", PublicLimitGB: 0, PublicSpeedMbps: 1, Retention: true, ClientPortal: false, PortalPath: "/connect"}
}

func DefaultSSL() SSL {
	return SSL{Method: "none", HTTPPort: 80, CertPath: "/etc/dns-ui/ssl/fullchain.pem", KeyPath: "/etc/dns-ui/ssl/privkey.pem", AutoRenew: true}
}

func DefaultDNS() DNS {
	return DNS{
		Listeners: []Listener{
			{Proto: "udp", IP: "0.0.0.0", Port: 53, Enabled: true},
			{Proto: "tcp", IP: "0.0.0.0", Port: 53, Enabled: true},
			{Proto: "dot", IP: "0.0.0.0", Port: 853, Enabled: false},
			{Proto: "doh", IP: "0.0.0.0", Port: 0, Path: "/dns-query", Enabled: false},
			{Proto: "doq", IP: "0.0.0.0", Port: 853, Enabled: false},
		},
		Upstreams:           []string{"https://1.1.1.1/dns-query", "tls://8.8.8.8", "9.9.9.9"},
		Cache:               true,
		PanelDNS:            true,
		TTL:                 60,
		GlobalBypassDomains: []string{},
		AutoLearnTTLH:       6,
	}
}

func DefaultGeo() Geo { return Geo{IntervalH: 24} }

func DefaultTelegram() Telegram {
	return Telegram{Notify: Notify{Login: true, FailedLogin: true, NodeDown: true, CertExpiry: true}, Backup: true, BackupIntervalH: 24}
}

func DefaultAPI() API {
	return API{Enabled: true, MCPEnabled: false, MCPReadOnly: true, MetricsEnabled: false}
}

func DefaultUpdate() Update { return Update{NodesToo: true, CheckDaily: true} }

// Keys of the sections in the settings table.
const (
	KeyGeneral   = "general"
	KeySSL       = "ssl"
	KeyDNS       = "dns"
	KeyGeo       = "geo"
	KeyTelegram  = "telegram"
	KeyAPI       = "api"
	KeyUpdate    = "update"
	KeyXray      = "xray"
	KeyWatTunnel = "wattunnel"
)

// ReadGeneralRevision distinguishes absent settings from query or decode errors.
func ReadGeneralRevision(db *store.DB) (General, string, error) {
	v := DefaultGeneral()
	rev, err := db.GetVersionedJSON(KeyGeneral, &v)
	if err != nil {
		return General{}, "", err
	}
	v.Normalize()
	return v, rev, nil
}

func (v *General) Normalize() {
	if v.Path == "" {
		v.Path = "/"
	}
	if v.PortalPath == "" {
		v.PortalPath = "/connect"
	}
}

func ReadGeneral(db *store.DB) (General, error) {
	v, _, err := ReadGeneralRevision(db)
	return v, err
}

// LoadGeneral is only for display. Writes and policy decisions must use ReadGeneral.
func LoadGeneral(db *store.DB) General {
	v, err := ReadGeneral(db)
	if err != nil {
		return General{Whitelist: true}
	}
	return v
}

func ReadSSL(db *store.DB) (SSL, error) {
	v := DefaultSSL()
	if _, err := db.GetVersionedJSON(KeySSL, &v); err != nil {
		return SSL{}, err
	}
	return v, nil
}

func LoadSSL(db *store.DB) SSL {
	v, _ := ReadSSL(db)
	return v
}

func (v *DNS) Normalize() {
	if v.AutoLearnTTLH <= 0 {
		v.AutoLearnTTLH = 6
	}
	if v.GlobalBypassDomains == nil {
		v.GlobalBypassDomains = []string{}
	}
}

func ReadDNS(db *store.DB) (DNS, error) {
	v, _, err := ReadDNSRevision(db)
	return v, err
}

// ReadDNSRevision binds listener changes to the snapshot they were based on.
// A concurrent policy review can change the bypass list in the same row.
func ReadDNSRevision(db *store.DB) (DNS, string, error) {
	v := DefaultDNS()
	rev, err := db.GetVersionedJSON(KeyDNS, &v)
	if err != nil {
		return DNS{}, "", err
	}
	v.Normalize()
	return v, rev, nil
}

func LoadDNS(db *store.DB) DNS {
	v, _ := ReadDNS(db)
	return v
}

func LoadGeo(db *store.DB) Geo {
	v := DefaultGeo()
	db.GetJSON(KeyGeo, &v)
	return v
}

func LoadTelegram(db *store.DB) Telegram {
	v := DefaultTelegram()
	db.GetJSON(KeyTelegram, &v)
	return v
}

func LoadAPI(db *store.DB) API {
	v := DefaultAPI()
	db.GetJSON(KeyAPI, &v)
	return v
}

func LoadUpdate(db *store.DB) Update {
	v := DefaultUpdate()
	db.GetJSON(KeyUpdate, &v)
	return v
}

func ReadWatTunnel(raw string) wattunnel.CoreSettings {
	defaults := wattunnel.CoreSettings{
		Repo: wattunnel.DefaultRepo, PinnedVersion: wattunnel.DefaultPinnedVersion,
		AutoHeal: true, DefaultMTU: 1360,
	}
	v := defaults
	if err := json.Unmarshal([]byte(raw), &v); err != nil {
		return defaults
	}
	if strings.TrimSpace(v.Repo) == "" {
		v.Repo = defaults.Repo
	}
	if strings.TrimSpace(v.PinnedVersion) == "" {
		v.PinnedVersion = defaults.PinnedVersion
	}
	if v.DefaultMTU <= 0 {
		v.DefaultMTU = defaults.DefaultMTU
	}
	return v
}

func ReadXray(db *store.DB) (xray.Settings, error) {
	v := xray.DefaultSettings()
	if _, err := db.GetVersionedJSON(KeyXray, &v); err != nil {
		return xray.Settings{}, err
	}
	v.Normalize()
	return v, nil
}

func LoadXray(db *store.DB) xray.Settings {
	v, _ := ReadXray(db)
	return v
}

var pathRe = regexp.MustCompile(`^/[A-Za-z0-9._~/-]*$`)

// ValidPath reports whether a web path (the panel path, the DoH path) is safe to serve: it
// starts with / and has only letters, digits and . _ ~ - /.
func ValidPath(p string) bool { return pathRe.MatchString(p) }

var hostRe = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// ValidHost reports whether h can be the panel's address: a host name with at least one dot,
// like panel.example.com, or an IP address.
func ValidHost(h string) bool {
	if _, err := netip.ParseAddr(h); err == nil {
		return !strings.Contains(h, "%") // no IPv6 zone
	}
	return len(h) <= 253 && hostRe.MatchString(h)
}

// IsIP reports whether the panel address h is an IP address rather than a host name.
func IsIP(h string) bool {
	_, err := netip.ParseAddr(h)
	return err == nil
}
