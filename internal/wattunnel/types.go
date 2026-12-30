// Package wattunnel manages DNS-UI's private WatTunnel binary and foreground tunnels.
package wattunnel

const (
	DefaultRepo          = "JohnWatsoon/WatTunnel"
	DefaultPinnedVersion = "v5.0.2"
	UpstreamCommit       = "b4fe4534d55e5932a5a7efd14ddb94468520acb9"
	UpstreamLicense      = "MIT"
)

type CoreSettings struct {
	Enabled       bool   `json:"enabled"`
	Repo          string `json:"repo"`
	PinnedVersion string `json:"pinned_version"`
	Mirror        string `json:"mirror"`
	AutoHeal      bool   `json:"auto_heal"`
	DefaultMTU    int    `json:"default_mtu"`
	LogLevel      string `json:"log_level"`
}

type CoreStatus struct {
	Installed       bool   `json:"installed"`
	Version         string `json:"version"`
	BinaryPath      string `json:"binary_path"`
	HasRollback     bool   `json:"has_rollback"`
	RollbackVersion string `json:"rollback_version"`
	Arch            string `json:"arch"`
	RunningTunnels  int    `json:"running_tunnels"`
	TotalTunnels    int    `json:"total_tunnels"`
	LastError       string `json:"last_error,omitempty"`
}

type Release struct {
	Tag         string `json:"tag"`
	Name        string `json:"name"`
	PublishedAt string `json:"published_at"`
	Prerelease  bool   `json:"prerelease"`
	AssetName   string `json:"asset_name"`
	DownloadURL string `json:"download_url"`
	ChecksumURL string `json:"checksum_url"`
	Size        int64  `json:"size"`
}

type TunnelPurpose string

const (
	PurposeMgmt        TunnelPurpose = "mgmt"
	PurposeEdgeTraffic TunnelPurpose = "edge_traffic"
)

type TunnelMode string

const (
	ModeClient TunnelMode = "client"
	ModeServer TunnelMode = "server"
)

// TunnelConfig holds engine options. Callers must supply the key separately from JSON.
type TunnelConfig struct {
	Name            string            `json:"name"`
	Mode            TunnelMode        `json:"mode"`
	Key             string            `json:"-"`
	Carrier         string            `json:"carrier"`
	Peer            string            `json:"peer,omitempty"`
	Listen          string            `json:"listen,omitempty"`
	Bind            string            `json:"bind,omitempty"`
	SrcIP           string            `json:"src_ip,omitempty"`
	Reverse         bool              `json:"reverse"`
	BondMode        string            `json:"bond_mode,omitempty"`
	Ports           []string          `json:"ports"`
	UDPIdle         string            `json:"udp_idle,omitempty"`
	MTU             int               `json:"mtu,omitempty"`
	MetricsAddr     string            `json:"metrics_addr"`
	SNI             string            `json:"sni,omitempty"`
	Host            string            `json:"host,omitempty"`
	Path            string            `json:"path,omitempty"`
	Fingerprint     string            `json:"fingerprint,omitempty"`
	ECH             string            `json:"ech,omitempty"`
	FakeSNI         string            `json:"fake_sni,omitempty"`
	FakeMode        string            `json:"fake_mode,omitempty"`
	PoolRotate      string            `json:"pool_rotate,omitempty"`
	PoolRotateBytes string            `json:"pool_rotate_bytes,omitempty"`
	MaxMbps         float64           `json:"max_mbps,omitempty"`
	Lanes           int               `json:"lanes,omitempty"`
	Conns           int               `json:"conns,omitempty"`
	Sessions        int               `json:"sessions,omitempty"`
	FEC             string            `json:"fec,omitempty"`
	Repair          bool              `json:"repair"`
	MTUAdapt        bool              `json:"mtu_adapt"`
	Shape           bool              `json:"shape"`
	Noise           string            `json:"noise,omitempty"`
	Decoy           string            `json:"decoy,omitempty"`
	ProbeGuard      bool              `json:"probe_guard"`
	TCPCC           string            `json:"tcp_cc,omitempty"`
	AllowClients    []string          `json:"allow_clients,omitempty"`
	PerLegPeers     map[string]string `json:"per_leg_peers,omitempty"`
	PerLegListens   map[string]string `json:"per_leg_listens,omitempty"`
	PerLegSrcIPs    map[string]string `json:"per_leg_src_ips,omitempty"`
	Preset          string            `json:"preset,omitempty"`
}

type TunnelRuntimeStatus struct {
	Name        string     `json:"name"`
	Running     bool       `json:"running"`
	PID         int        `json:"pid"`
	State       string     `json:"state"`
	StartedAt   int64      `json:"started_at"`
	UptimeSec   int64      `json:"uptime_sec"`
	Restarts    int        `json:"restarts"`
	LastError   string     `json:"last_error,omitempty"`
	MetricsAddr string     `json:"metrics_addr"`
	ConfigHash  string     `json:"config_hash"`
	RSSBytes    uint64     `json:"rss_bytes"`
	CPUPercent  float64    `json:"cpu_percent"`
	Stats       *LiveStats `json:"stats,omitempty"`
}

type LiveStats struct {
	Alive         bool          `json:"alive"`
	LastRxAgeMs   int64         `json:"last_rx_age_ms"`
	SRTTMs        float64       `json:"srtt_ms"`
	MinRTTMs      float64       `json:"min_rtt_ms"`
	RateBps       float64       `json:"rate_bps"`
	LossPct       float64       `json:"loss_pct"`
	Streams       int           `json:"streams"`
	Sessions      int           `json:"sessions"`
	SessionsUp    int           `json:"sessions_up"`
	BytesIn       uint64        `json:"bytes_in"`
	BytesOut      uint64        `json:"bytes_out"`
	BytesInTotal  uint64        `json:"bytes_in_total"`
	BytesOutTotal uint64        `json:"bytes_out_total"`
	Retrans       uint64        `json:"retrans"`
	SendErrors    uint64        `json:"send_errors"`
	Version       string        `json:"version"`
	FilterProfile FilterProfile `json:"filter_profile"`
}

type FilterProfile struct {
	Mode      string `json:"mode"`
	Verdict   string `json:"verdict"`
	SeqOK     bool   `json:"seq_ok"`
	SumOK     bool   `json:"sum_ok"`
	ConnAlive bool   `json:"conn_alive"`
	Probed    bool   `json:"probed"`
}

type LogLine struct {
	TS     int64  `json:"ts"`
	Tunnel string `json:"tunnel"`
	Line   string `json:"line"`
}
