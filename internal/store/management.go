package store

import (
	"fmt"
	"strings"
)

const MgmtModeWatTunnel = "wattunnel"

// NormalizeMgmtMode defaults empty or unknown transport modes to direct.
func NormalizeMgmtMode(mode string) string {
	mode = strings.ToLower(strings.TrimSpace(mode))
	switch mode {
	case MgmtModeXray, MgmtModeGRE4, MgmtModeGRE6, MgmtModeWatTunnel:
		return mode
	default:
		return MgmtModeDirect
	}
}

type NodeMgmtSettings struct {
	Protocol            string `json:"protocol,omitempty"`
	ConnectTimeoutMS    int    `json:"connect_timeout_ms,omitempty"`
	RequestTimeoutMS    int    `json:"request_timeout_ms,omitempty"`
	ConfigSyncTimeoutMS int    `json:"config_sync_timeout_ms,omitempty"`
	HealthIntervalSec   int    `json:"health_interval_sec,omitempty"`
	PollIntervalSec     int    `json:"poll_interval_sec,omitempty"`
	KeepAliveSec        int    `json:"keep_alive_sec,omitempty"`
	IdleConnTimeoutSec  int    `json:"idle_conn_timeout_sec,omitempty"`
}

func (n Node) EffectiveMgmtSettings() NodeMgmtSettings {
	s := n.MgmtSettings
	_ = s.normalize()
	return s
}

func (n Node) ValidateMgmtSettings() error { return n.MgmtSettings.normalize() }

func (s *NodeMgmtSettings) normalize() error {
	var err error
	switch s.Protocol {
	case "auto", "h2", "http1":
	case "":
		s.Protocol = "auto"
	default:
		err = fmt.Errorf("invalid management protocol")
		s.Protocol = "auto"
	}
	for _, f := range []struct {
		name           string
		value          *int
		def, low, high int
	}{
		{"connect_timeout_ms", &s.ConnectTimeoutMS, 5000, 1000, 30000},
		{"request_timeout_ms", &s.RequestTimeoutMS, 15000, 3000, 120000},
		{"config_sync_timeout_ms", &s.ConfigSyncTimeoutMS, 30000, 5000, 180000},
		{"health_interval_sec", &s.HealthIntervalSec, 3, 2, 60},
		{"poll_interval_sec", &s.PollIntervalSec, 3, 2, 60},
		{"keep_alive_sec", &s.KeepAliveSec, 30, 5, 120},
		{"idle_conn_timeout_sec", &s.IdleConnTimeoutSec, 90, 10, 600},
	} {
		if *f.value < f.low || *f.value > f.high {
			if *f.value != 0 {
				err = fmt.Errorf("%s must be between %d and %d", f.name, f.low, f.high)
			}
			*f.value = f.def
		}
	}
	return err
}
