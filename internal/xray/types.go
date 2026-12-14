// Package xray manages an Xray-core process with a TUN inbound (for Layer 4 policy routing)
// and a local SOCKS5 inbound (for per-outbound Layer 7 dialing and delay testing), along with
// version management, share-link parsing, subscriptions and automatic failover.
package xray

import "encoding/json"

// Settings is stored under config.KeyXray in the panel database.
type Settings struct {
	Enabled             bool           `json:"enabled"`
	MirrorURL           string         `json:"mirror_url"`
	TUNName             string         `json:"tun_name"`
	TUNAddr             string         `json:"tun_addr"`
	TUNMTU              int            `json:"tun_mtu"`
	SocksPort           int            `json:"socks_port"`
	ActiveTag           string         `json:"active_tag"` // "" or "auto" = first enabled by priority
	Failover            bool           `json:"failover"`
	FailoverIntervalSec int            `json:"failover_interval_sec"`
	FailoverTestURL     string         `json:"failover_test_url"`
	KillSwitch          bool           `json:"kill_switch"`
	LogLevel            string         `json:"log_level"`
	Outbounds           []Outbound     `json:"outbounds"`
	Subscriptions       []Subscription `json:"subscriptions"`
}

// Outbound is one Xray outbound configuration managed by the panel.
type Outbound struct {
	ID        string          `json:"id"`
	Tag       string          `json:"tag"`
	Name      string          `json:"name"`
	Enabled   bool            `json:"enabled"`
	Priority  int             `json:"priority"`
	Source    string          `json:"source"` // "uri", "json", or "sub:<sub_id>"
	URI       string          `json:"uri,omitempty"`
	RawJSON   json.RawMessage `json:"raw_json"`
	Protocol  string          `json:"protocol"`
	Address   string          `json:"address"`
	Port      int             `json:"port"`
	DelayMS   int             `json:"delay_ms"` // 0 = untested, -1 = failed, >0 = ms
	LastCheck int64           `json:"last_check"`
	LastError string          `json:"last_error,omitempty"`
}

// Subscription is a remote subscription URL that imports share links as outbounds.
type Subscription struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	URL       string `json:"url"`
	Enabled   bool   `json:"enabled"`
	IntervalH int    `json:"interval_h"` // 0 = manual only
	LastSync  int64  `json:"last_sync"`
	LastCount int    `json:"last_count"`
	LastError string `json:"last_error,omitempty"`
}

// Status is the live runtime state of the Xray-core supervisor.
type Status struct {
	Installed  bool   `json:"installed"`
	Version    string `json:"version"`
	Running    bool   `json:"running"`
	Recovering bool   `json:"recovering,omitempty"`
	PID        int    `json:"pid"`
	Started    int64  `json:"started"`
	Error      string `json:"error,omitempty"`
	ActiveTag  string `json:"active_tag"`
	TUNName    string `json:"tun_name"`
	TUNUp      bool   `json:"tun_up"`
	SocksAddr  string `json:"socks_addr"`
	Restarts   int    `json:"restarts"`
}

// LogLine is one captured stdout/stderr line from Xray-core.
type LogLine struct {
	TS   int64  `json:"ts"`
	Line string `json:"line"`
}

// Release is one Xray-core version from GitHub Releases.
type Release struct {
	Tag         string `json:"tag"`
	Name        string `json:"name"`
	PublishedAt string `json:"published_at"`
	Prerelease  bool   `json:"prerelease"`
	AssetName   string `json:"asset_name"`
	AssetURL    string `json:"asset_url"`
	Size        int64  `json:"size"`
}

// TestResult is the outcome of a delay probe against one outbound.
type TestResult struct {
	ID      string `json:"id"`
	Tag     string `json:"tag"`
	OK      bool   `json:"ok"`
	DelayMS int    `json:"delay_ms"`
	Error   string `json:"error,omitempty"`
}

// DefaultSettings returns safe defaults for a fresh panel.
func DefaultSettings() Settings {
	return Settings{
		TUNName:             "xray0",
		TUNAddr:             "172.19.0.1/30",
		TUNMTU:              1500,
		SocksPort:           10808,
		ActiveTag:           "auto",
		Failover:            true,
		FailoverIntervalSec: 60,
		FailoverTestURL:     "https://www.gstatic.com/generate_204",
		KillSwitch:          false,
		LogLevel:            "warning",
		Outbounds:           []Outbound{},
		Subscriptions:       []Subscription{},
	}
}

// Normalize fills missing defaults in s.
func (s *Settings) Normalize() {
	def := DefaultSettings()
	if s.TUNName == "" {
		s.TUNName = def.TUNName
	}
	if s.TUNAddr == "" {
		s.TUNAddr = def.TUNAddr
	}
	if s.TUNMTU <= 0 {
		s.TUNMTU = def.TUNMTU
	}
	if s.SocksPort <= 0 || s.SocksPort > 65535 {
		s.SocksPort = def.SocksPort
	}
	if s.ActiveTag == "" {
		s.ActiveTag = def.ActiveTag
	}
	if s.FailoverIntervalSec < 15 {
		s.FailoverIntervalSec = def.FailoverIntervalSec
	}
	if s.FailoverTestURL == "" {
		s.FailoverTestURL = def.FailoverTestURL
	}
	if s.LogLevel == "" {
		s.LogLevel = def.LogLevel
	}
	if s.Outbounds == nil {
		s.Outbounds = []Outbound{}
	}
	if s.Subscriptions == nil {
		s.Subscriptions = []Subscription{}
	}
}
