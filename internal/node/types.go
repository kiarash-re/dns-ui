package node

import "github.com/Sir-MmD/dns-ui/internal/xray"

// SysStats reports lightweight host telemetry collected on a remote node.
type SysStats struct {
	CPUPct    float64 `json:"cpu_pct"`
	MemUsed   uint64  `json:"mem_used"`
	MemTotal  uint64  `json:"mem_total"`
	DiskUsed  uint64  `json:"disk_used"`
	DiskTotal uint64  `json:"disk_total"`
	Load1     float64 `json:"load1"`
}

// XrayTestRequest asks a remote node to run delay test(s) through its local Xray instance.
// Empty Tag tests all enabled outbounds.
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

// XrayInstallRequest asks a remote node to install an Xray binary from a URL (e.g. hosted by panel).
type XrayInstallRequest struct {
	URL    string `json:"url"`
	SHA256 string `json:"sha256"`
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
