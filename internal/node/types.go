package node

import (
	"errors"

	"github.com/Sir-MmD/dns-ui/internal/engine"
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
