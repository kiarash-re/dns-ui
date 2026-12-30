package node

import (
	"errors"

	"github.com/Sir-MmD/dns-ui/internal/engine"
	"github.com/Sir-MmD/dns-ui/internal/wattunnel"
	"github.com/Sir-MmD/dns-ui/internal/xray"
)

// ErrUnsupported is returned when a remote node returns HTTP 404 for a newer API endpoint.
var ErrUnsupported = errors.New("node version does not support this action (upgrade node to v0.8.0)")

// SysStats reports lightweight host telemetry collected on a remote node.
type SysStats struct {
	CPUs      int     `json:"cpus,omitempty"`
	CPUPct    float64 `json:"cpu_pct"`
	MemUsed   uint64  `json:"mem_used"`
	MemTotal  uint64  `json:"mem_total"`
	DiskUsed  uint64  `json:"disk_used"`
	DiskTotal uint64  `json:"disk_total"`
	Load1     float64 `json:"load1"`
	Uptime    int64   `json:"uptime,omitempty"`
	RxBPS     float64 `json:"rx_bps,omitempty"`
	TxBPS     float64 `json:"tx_bps,omitempty"`
}

// XrayTestRequest asks a remote node to run delay test(s) through its local Xray instance.
// Empty Tag tests all outbounds.
type XrayTestRequest struct {
	Tag string `json:"tag,omitempty"`
}

// XrayTestResponse carries delay test results from a remote node.
type XrayTestResponse struct {
	Results []xray.TestResult `json:"results"`
}

// XrayLogsResponse carries captured Xray logs from a remote node.
type XrayLogsResponse struct {
	Lines []xray.LogLine `json:"lines"`
}

// XrayInstallRequest asks a remote node to install an Xray binary from a URL or version.
type XrayInstallRequest struct {
	URL     string `json:"url,omitempty"`
	SHA256  string `json:"sha256,omitempty"`
	Version string `json:"version,omitempty"`
	Mirror  string `json:"mirror,omitempty"`
}

// DNSLookupRequest asks a node's Edge DNS server to answer a diagnostic query.
type DNSLookupRequest struct {
	Name   string `json:"name"`
	Type   string `json:"type"`   // A, AAAA, TXT, CNAME
	Client string `json:"client"` // optional simulated client IP
}

// DNSLookupResult is the structured result of a diagnostic DNS lookup.
type DNSLookupResult struct {
	Name    string   `json:"name"`
	Type    string   `json:"type"`
	Rcode   string   `json:"rcode"`
	Answers []string `json:"answers"`
	Group   string   `json:"group,omitempty"`
	GroupID int64    `json:"group_id,omitempty"`
	NodeID  int64    `json:"node_id,omitempty"`
	Layer   string   `json:"layer,omitempty"`
	MS      int64    `json:"ms"`
	Error   string   `json:"error,omitempty"`
}

// NodeLogLine is a single structured log entry captured from the node's slog handler.
type NodeLogLine struct {
	TS    int64  `json:"ts"`
	Level string `json:"level"`
	Comp  string `json:"comp"`
	Msg   string `json:"msg"`
}

// NodeLogsResponse carries captured node log entries.
type NodeLogsResponse struct {
	Lines []NodeLogLine `json:"lines"`
}

// GeoUpdateResponse reports the result of a manual geo database update on a node.
type GeoUpdateResponse struct {
	Version string `json:"version"`
	Changed bool   `json:"changed"`
}

// ClientsPatchRequest updates only the client whitelist on a node without restarting proxies or DNS.
type ClientsPatchRequest struct {
	Clients []engine.ClientConf `json:"clients"`
}

// RelayMapL4Request asks the panel to relay a Layer 4 mapping from a remote DNS Edge node to a target node.
type RelayMapL4Request struct {
	NodeID       int64  `json:"node_id"`
	TargetNodeID int64  `json:"target_node_id"`
	GroupID      int64  `json:"group_id"`
	Pool         string `json:"pool"`
	Client       string `json:"client"`
	Name         string `json:"name"`
}

// RelayLearnRequest reports an auto-learned client IP from a remote DNS Edge node to the panel.
type RelayLearnRequest struct {
	NodeID     int64  `json:"node_id"`
	ClientID   int64  `json:"client_id"`
	MaxDevices int    `json:"max_devices,omitempty"`
	IP         string `json:"ip"`
}

// RelayActivateRequest notifies the panel that an on_hold client sent its first DNS query on a remote DNS node.
type RelayActivateRequest struct {
	NodeID   int64 `json:"node_id"`
	ClientID int64 `json:"client_id"`
}

type WatTunnelHelloStatus struct {
	Supported      bool   `json:"supported"`
	CoreInstalled  bool   `json:"core_installed"`
	CoreVersion    string `json:"core_version"`
	RunningTunnels int    `json:"running_tunnels"`
	TotalTunnels   int    `json:"total_tunnels"`
	WGReady        bool   `json:"wg_ready"`
	MgmtActive     bool   `json:"mgmt_active"`
}

type WatTunnelStatusResponse struct {
	Core         wattunnel.CoreStatus            `json:"core"`
	Tunnels      []wattunnel.TunnelRuntimeStatus `json:"tunnels"`
	WGPreflight  wattunnel.WGPreflightResult     `json:"wg_preflight"`
	WGInterfaces []wattunnel.WGStatus            `json:"wg_interfaces"`
	Error        string                          `json:"error,omitempty"`
}

type WatTunnelInstallRequest struct {
	Repo    string `json:"repo,omitempty"`
	Version string `json:"version,omitempty"`
	Mirror  string `json:"mirror,omitempty"`
	URL     string `json:"url,omitempty"`
	SHA256  string `json:"sha256,omitempty"`
}

type WatTunnelEdgeRouting struct {
	Slot     int    `json:"slot"`
	ExitWGIP string `json:"exit_wg_ip"`
}

type WatTunnelExitNetworking struct {
	Enabled      bool     `json:"enabled"`
	EdgeInnerIPs []string `json:"edge_inner_ips,omitempty"`
}

// Key is the WatTunnel shared secret, sent over mTLS only. WGSpec has
// public peer material only. The node owns its WireGuard private key.
type WatTunnelEnsureRequest struct {
	Config         wattunnel.TunnelConfig   `json:"config"`
	Key            string                   `json:"key"`
	WGConfig       *wattunnel.WGSpec        `json:"wg_config,omitempty"`
	EdgeRouting    *WatTunnelEdgeRouting    `json:"edge_routing,omitempty"`
	ExitNetworking *WatTunnelExitNetworking `json:"exit_networking,omitempty"`
}

type WatTunnelEnsureResponse struct {
	OK            bool                          `json:"ok"`
	WGPublicKey   string                        `json:"wg_public_key,omitempty"`
	RuntimeStatus wattunnel.TunnelRuntimeStatus `json:"runtime_status"`
	WGStatus      *wattunnel.WGStatus           `json:"wg_status,omitempty"`
	Error         string                        `json:"error,omitempty"`
}

type WatTunnelLogsResponse struct {
	Lines []wattunnel.LogLine `json:"lines"`
}

type WGKeyRequest struct {
	Interface string `json:"interface"`
}
type WGKeyResponse struct {
	PublicKey string `json:"public_key"`
}

type WatTunnelExitIPRequest struct {
	Interface string `json:"interface"`
	Slot      int    `json:"slot,omitempty"`
}
type WatTunnelExitIPResponse struct {
	ExitIP         string                         `json:"exit_ip,omitempty"`
	LatencyMS      *int64                         `json:"latency_ms,omitempty"`
	WGStatus       *wattunnel.WGStatus            `json:"wg_status,omitempty"`
	Routing        *wattunnel.RoutingVerification `json:"routing,omitempty"`
	Firewall       *wattunnel.ExitNetVerification `json:"firewall,omitempty"`
	EdgeFirewallOK *bool                          `json:"edge_firewall_ok,omitempty"`
	Error          string                         `json:"error,omitempty"`
}

type WatTunnelSpeedtestRequest struct {
	Name string `json:"name"`
	Dir  string `json:"dir"`
	MB   int    `json:"mb"`
}

type MgmtWatTunnelApplyRequest struct {
	Config           wattunnel.TunnelConfig `json:"config"`
	Key              string                 `json:"key"`
	Staged           bool                   `json:"staged,omitempty"`
	CommitTimeoutSec int                    `json:"commit_timeout_sec,omitempty"`
}

type MgmtWatTunnelStatusResponse struct {
	Configured      bool                           `json:"configured"`
	Committed       *wattunnel.TunnelConfig        `json:"committed,omitempty"`
	Staged          *wattunnel.TunnelConfig        `json:"staged,omitempty"`
	StagedExpiresAt int64                          `json:"staged_expires_at,omitempty"`
	RuntimeStatus   *wattunnel.TunnelRuntimeStatus `json:"runtime_status,omitempty"`
	Error           string                         `json:"error,omitempty"`
}
