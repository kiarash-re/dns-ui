package panel

import (
	"archive/tar"
	"bufio"
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/store"
	"github.com/jackc/pgx/v5"
	"github.com/klauspost/compress/zstd"
	"golang.org/x/crypto/scrypt"
)

// Backups are one .tar.zst with a consistent PostgreSQL JSON snapshot (backup.json),
// the node CA (pki/) and the SSL files (ssl/).
// With a password the archive is encrypted: "DNSUIENC1", salt, then AES-256-GCM chunks.

const encMagic = "DNSUIENC1"

// BackupName is the file name for a backup made now.
func BackupName(encrypted bool) string {
	n := "dns-ui-backup-" + time.Now().Format("20060102-1504") + ".tar.zst"
	if encrypted {
		n += ".enc"
	}
	return n
}

// ---- v2 PostgreSQL snapshot schema ----

type backupSnapshot struct {
	WatTunnels        []snapWatTunnel        `json:"wattunnel_tunnels,omitempty"`
	WatTunnelEvents   []snapWatTunnelEvent   `json:"wattunnel_events,omitempty"`
	FederationShards  []snapFederationShard  `json:"federation_shards,omitempty"`
	FederationClients []snapFederationClient `json:"federation_clients,omitempty"`

	Packetway              packetwayBackup   `json:"packetway,omitempty"`
	Version                int               `json:"version"`
	CreatedAt              time.Time         `json:"created_at"`
	Settings               []snapSetting     `json:"settings"`
	Admins                 []snapAdmin       `json:"admins"`
	Sessions               []snapSession     `json:"sessions"`
	APITokens              []snapAPIToken    `json:"api_tokens"`
	Nodes                  []snapNode        `json:"nodes"`
	Groups                 []snapGroup       `json:"groups"`
	Templates              []snapTemplate    `json:"templates,omitempty"`
	Clients                []snapClient      `json:"clients"`
	Webhooks               []snapWebhook     `json:"webhooks,omitempty"`
	PublicUsage            []snapPublicUsage `json:"public_usage"`
	Audit                  []snapAudit       `json:"audit"`
	RollDNS                []snapRollDNS     `json:"roll_dns"`
	RollTraffic            []snapRollTraffic `json:"roll_traffic"`
	RollOutbound           json.RawMessage   `json:"roll_outbound_traffic,omitempty"`
	RollDomain             json.RawMessage   `json:"roll_domain_traffic,omitempty"`
	NodeSystems            json.RawMessage   `json:"node_sys_stats,omitempty"`
	ClientStatus           json.RawMessage   `json:"client_status_stats,omitempty"`
	DomainProbes           json.RawMessage   `json:"domain_probes,omitempty"`
	PolicyReviews          json.RawMessage   `json:"policy_reviews,omitempty"`
	AutomationConfig       json.RawMessage   `json:"automation_config,omitempty"`
	AutomationRecords      json.RawMessage   `json:"automation_records,omitempty"`
	AutomationObservations json.RawMessage   `json:"automation_observations,omitempty"`
	AutomationAudit        json.RawMessage   `json:"automation_audit,omitempty"`
	AutomationRuns         json.RawMessage   `json:"automation_runs,omitempty"`
	ProbeHistory           json.RawMessage   `json:"domain_probe_history,omitempty"`
}

type snapSetting struct {
	Key   string          `json:"key"`
	Value json.RawMessage `json:"value"`
}

type snapAdmin struct {
	ID              int64           `json:"id"`
	Username        string          `json:"username"`
	PassHash        string          `json:"pass_hash"`
	TOTPSecret      string          `json:"totp_secret"`
	Theme           string          `json:"theme"`
	Role            string          `json:"role,omitempty"`
	Enabled         *bool           `json:"enabled,omitempty"`
	MaxClients      int             `json:"max_clients,omitempty"`
	MaxTrafficGB    float64         `json:"max_traffic_gb,omitempty"`
	AllowedGroupIDs json.RawMessage `json:"allowed_group_ids,omitempty"`
	Created         time.Time       `json:"created"`
}

type snapSession struct {
	TokenHash string    `json:"token_hash"`
	AdminID   int64     `json:"admin_id"`
	Created   time.Time `json:"created"`
	ExpiresAt time.Time `json:"expires_at"`
	IP        string    `json:"ip"`
}

type snapAPIToken struct {
	ID        int64      `json:"id"`
	AdminID   *int64     `json:"admin_id,omitempty"`
	Name      string     `json:"name"`
	TokenHash string     `json:"token_hash"`
	Last4     string     `json:"last4"`
	Created   time.Time  `json:"created"`
	LastUsed  *time.Time `json:"last_used,omitempty"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
}

type snapTemplate struct {
	ID            int64           `json:"id"`
	Name          string          `json:"name"`
	LimitGB       float64         `json:"limit_gb"`
	SpeedMbps     float64         `json:"speed_mbps"`
	DurationDays  int             `json:"duration_days"`
	Reset         string          `json:"reset"`
	AllGroups     bool            `json:"all_groups"`
	GroupIDs      json.RawMessage `json:"group_ids"`
	MaxDevices    int             `json:"max_devices"`
	OnHoldDefault bool            `json:"on_hold_default"`
	Created       time.Time       `json:"created"`
	Updated       time.Time       `json:"updated"`
}

type snapWebhook struct {
	ID      int64           `json:"id"`
	Name    string          `json:"name"`
	URL     string          `json:"url"`
	Secret  string          `json:"secret"`
	Enabled bool            `json:"enabled"`
	Events  json.RawMessage `json:"events"`
	Created time.Time       `json:"created"`
}

// Backups must retain provisioning keys. API models deliberately omit them.
type snapWatTunnel struct {
	ID               int64           `json:"id"`
	Name             string          `json:"name"`
	Purpose          string          `json:"purpose"`
	Enabled          bool            `json:"enabled"`
	EntryNodeID      int64           `json:"entry_node_id"`
	ExitNodeID       int64           `json:"exit_node_id"`
	ExitMode         string          `json:"exit_mode,omitempty"`
	ExternalEndpoint string          `json:"external_endpoint,omitempty"`
	ExternalWGPub    string          `json:"external_wg_pub,omitempty"`
	Carrier          string          `json:"carrier"`
	ReverseMode      bool            `json:"reverse_mode"`
	BondMode         string          `json:"bond_mode"`
	Advanced         json.RawMessage `json:"advanced"`
	TransportPort    int             `json:"transport_port"`
	PerLegPorts      map[string]int  `json:"per_leg_ports"`
	LocalBindPort    int             `json:"local_bind_port"`
	MetricsPort      int             `json:"metrics_port"`
	PSK              string          `json:"psk"`
	WGEnabled        bool            `json:"wg_enabled"`
	WGIface          string          `json:"wg_iface"`
	WGSubnet         string          `json:"wg_subnet"`
	WGEntryIP        string          `json:"wg_entry_ip"`
	WGExitIP         string          `json:"wg_exit_ip"`
	IPv6Enabled      bool            `json:"ipv6_enabled,omitempty"`
	IPv6Subnet       string          `json:"ipv6_subnet,omitempty"`
	WGEntryIP6       string          `json:"wg_entry_ip6,omitempty"`
	WGExitIP6        string          `json:"wg_exit_ip6,omitempty"`
	WGEntryPub       string          `json:"wg_entry_pub"`
	WGExitPub        string          `json:"wg_exit_pub"`
	WGListenPort     int             `json:"wg_listen_port"`
	WGMTU            int             `json:"wg_mtu"`
	RouteTable       int             `json:"route_table"`
	FWMark           uint32          `json:"fwmark"`
	RouteSlot        int             `json:"route_slot"`
	DesiredRev       int64           `json:"desired_rev"`
	AppliedEntryRev  int64           `json:"applied_entry_rev"`
	AppliedExitRev   int64           `json:"applied_exit_rev"`
	DeployStatus     string          `json:"deploy_status"`
	DeployStages     json.RawMessage `json:"deploy_stages"`
	LastError        string          `json:"last_error"`
	HealthState      json.RawMessage `json:"health_state"`
	StatsSnapshot    json.RawMessage `json:"stats_snapshot"`
	CreatedAt        time.Time       `json:"created_at"`
	UpdatedAt        time.Time       `json:"updated_at"`
}

// snapWatTunnelRestore serializes all NOT NULL columns explicitly for jsonb_populate_recordset
// so pre-v2.0 snapshots (where migration 23 fields are omitted) never insert NULLs.
type snapWatTunnelRestore struct {
	ID               int64           `json:"id"`
	Name             string          `json:"name"`
	Purpose          string          `json:"purpose"`
	Enabled          bool            `json:"enabled"`
	EntryNodeID      int64           `json:"entry_node_id"`
	ExitNodeID       int64           `json:"exit_node_id"`
	ExitMode         string          `json:"exit_mode"`
	ExternalEndpoint string          `json:"external_endpoint"`
	ExternalWGPub    string          `json:"external_wg_pub"`
	Carrier          string          `json:"carrier"`
	ReverseMode      bool            `json:"reverse_mode"`
	BondMode         string          `json:"bond_mode"`
	Advanced         json.RawMessage `json:"advanced"`
	TransportPort    int             `json:"transport_port"`
	PerLegPorts      map[string]int  `json:"per_leg_ports"`
	LocalBindPort    int             `json:"local_bind_port"`
	MetricsPort      int             `json:"metrics_port"`
	PSK              string          `json:"psk"`
	WGEnabled        bool            `json:"wg_enabled"`
	WGIface          string          `json:"wg_iface"`
	WGSubnet         string          `json:"wg_subnet"`
	WGEntryIP        string          `json:"wg_entry_ip"`
	WGExitIP         string          `json:"wg_exit_ip"`
	IPv6Enabled      bool            `json:"ipv6_enabled"`
	IPv6Subnet       string          `json:"ipv6_subnet"`
	WGEntryIP6       string          `json:"wg_entry_ip6"`
	WGExitIP6        string          `json:"wg_exit_ip6"`
	WGEntryPub       string          `json:"wg_entry_pub"`
	WGExitPub        string          `json:"wg_exit_pub"`
	WGListenPort     int             `json:"wg_listen_port"`
	WGMTU            int             `json:"wg_mtu"`
	RouteTable       int             `json:"route_table"`
	FWMark           uint32          `json:"fwmark"`
	RouteSlot        int             `json:"route_slot"`
	DesiredRev       int64           `json:"desired_rev"`
	AppliedEntryRev  int64           `json:"applied_entry_rev"`
	AppliedExitRev   int64           `json:"applied_exit_rev"`
	DeployStatus     string          `json:"deploy_status"`
	DeployStages     json.RawMessage `json:"deploy_stages"`
	LastError        string          `json:"last_error"`
	HealthState      json.RawMessage `json:"health_state"`
	StatsSnapshot    json.RawMessage `json:"stats_snapshot"`
	CreatedAt        time.Time       `json:"created_at"`
	UpdatedAt        time.Time       `json:"updated_at"`
}

type snapWatTunnelEvent struct {
	ID       int64           `json:"id"`
	TunnelID int64           `json:"tunnel_id"`
	TS       time.Time       `json:"ts"`
	Level    string          `json:"level"`
	Action   string          `json:"action"`
	Message  string          `json:"message"`
	Detail   json.RawMessage `json:"detail"`
}

type snapFederationShard struct {
	ID                int64      `json:"id"`
	Name              string     `json:"name"`
	BaseURL           string     `json:"base_url"`
	APITokenEnc       string     `json:"api_token_enc"`
	Region            string     `json:"region"`
	Enabled           bool       `json:"enabled"`
	MaxClients        int        `json:"max_clients"`
	Weight            int        `json:"weight"`
	LastStatus        string     `json:"last_status"`
	LastError         string     `json:"last_error"`
	LastLatencyMS     float64    `json:"last_latency_ms"`
	LastClients       int        `json:"last_clients"`
	LastActiveClients int        `json:"last_active_clients"`
	LastVersion       string     `json:"last_version"`
	LastCheckedAt     *time.Time `json:"last_checked_at,omitempty"`
	CreatedAt         time.Time  `json:"created_at"`
	UpdatedAt         time.Time  `json:"updated_at"`
}

type snapFederationClient struct {
	ID             int64     `json:"id"`
	ExternalID     string    `json:"external_id"`
	ShardID        int64     `json:"shard_id"`
	RemoteClientID int64     `json:"remote_client_id"`
	Username       string    `json:"username"`
	PlanName       string    `json:"plan_name"`
	Status         string    `json:"status"`
	IdempotencyKey string    `json:"idempotency_key"`
	RequestHash    string    `json:"request_hash"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
}

type snapNode struct {
	WTEntry         bool            `json:"wt_entry,omitempty"`
	WTExit          bool            `json:"wt_exit,omitempty"`
	MgmtWT          json.RawMessage `json:"mgmt_wt,omitempty"`
	MgmtWTState     json.RawMessage `json:"mgmt_wt_state,omitempty"`
	PreferredEdgeID int64           `json:"preferred_edge_id,omitempty"`
	EdgeOverrides   json.RawMessage `json:"edge_overrides,omitempty"`
	ID              int64           `json:"id"`
	Name            string          `json:"name"`
	Local           bool            `json:"local"`
	Enabled         bool            `json:"enabled"`
	Addr            string          `json:"addr"`
	Addr6           string          `json:"addr6"`
	APIPort         int             `json:"api_port"`
	MgmtAddr        string          `json:"mgmt_addr,omitempty"`
	MgmtPort        int             `json:"mgmt_port,omitempty"`
	MgmtMode        string          `json:"mgmt_mode,omitempty"`
	MgmtXrayTag     string          `json:"mgmt_xray_tag,omitempty"`
	MgmtSettings    json.RawMessage `json:"mgmt_settings,omitempty"`
	MgmtGRE         json.RawMessage `json:"mgmt_gre,omitempty"`
	MgmtGREState    json.RawMessage `json:"mgmt_gre_state,omitempty"`
	L7              bool            `json:"l7"`
	L4              bool            `json:"l4"`
	DNS             bool            `json:"dns"`
	Xray            bool            `json:"xray"`
	Drain           bool            `json:"drain"`
	Pool            json.RawMessage `json:"pool"`
	CertSerial      string          `json:"cert_serial"`
	CertExpires     *time.Time      `json:"cert_expires,omitempty"`
	JoinHash        string          `json:"join_hash"`
	JoinExpires     *time.Time      `json:"join_expires,omitempty"`
	Joined          bool            `json:"joined"`
	Info            json.RawMessage `json:"info"`
	Created         time.Time       `json:"created"`

	DNSUpstreams       json.RawMessage `json:"dns_upstreams,omitempty"`
	DNSUpstreamsHealth json.RawMessage `json:"dns_upstreams_health,omitempty"`
}

type snapGroup struct {
	WTTunnelID    int64           `json:"wt_tunnel_id,omitempty"`
	WTFailOpen    bool            `json:"wt_fail_open,omitempty"`
	StandbyNodeID int64           `json:"standby_node_id,omitempty"`
	StandbyPoolIP string          `json:"standby_pool_ip,omitempty"`
	StandbyPorts  json.RawMessage `json:"standby_ports,omitempty"`

	ID             int64           `json:"id"`
	Name           string          `json:"name"`
	Enabled        bool            `json:"enabled"`
	Position       int             `json:"position"`
	Domains        json.RawMessage `json:"domains"`
	ExcludeDomains []string        `json:"exclude_domains,omitempty"`
	Geosite        json.RawMessage `json:"geosite"`
	Layer          string          `json:"layer"`
	NodeID         int64           `json:"node_id"`
	NodeIDs        json.RawMessage `json:"node_ids"`
	AllNodes       bool            `json:"all_nodes"`
	PoolIP         string          `json:"pool_ip"`
	PoolAuto       bool            `json:"pool_auto"`
	Ports          json.RawMessage `json:"ports"`
	XrayOutbound   string          `json:"xray_outbound"`
	Created        time.Time       `json:"created"`
	Updated        time.Time       `json:"updated"`
}

type snapClient struct {
	ID          int64           `json:"id"`
	Name        string          `json:"name"`
	Enabled     bool            `json:"enabled"`
	Status      string          `json:"status,omitempty"`
	OnHoldDays  int             `json:"on_hold_days,omitempty"`
	FirstSeenAt *time.Time      `json:"first_seen_at,omitempty"`
	NextPlan    json.RawMessage `json:"next_plan,omitempty"`
	OwnerID     *int64          `json:"owner_id,omitempty"`
	IPs         json.RawMessage `json:"ips"`
	AllGroups   bool            `json:"all_groups"`
	GroupIDs    json.RawMessage `json:"group_ids"`
	LimitGB     float64         `json:"limit_gb"`
	SpeedMbps   float64         `json:"speed_mbps"`
	Reset       string          `json:"reset"`
	Expires     string          `json:"expires"`
	UsedBytes   int64           `json:"used_bytes"`
	PeriodStart *time.Time      `json:"period_start,omitempty"`
	AuthKey     string          `json:"auth_key"`
	AuthIP      string          `json:"auth_ip"`
	MaxDevices  int             `json:"max_devices,omitempty"`
	Created     time.Time       `json:"created"`
}

type snapPublicUsage struct {
	IP     string `json:"ip"`
	Period string `json:"period"`
	Bytes  int64  `json:"bytes"`
}

type snapAudit struct {
	ID      int64     `json:"id"`
	TS      time.Time `json:"ts"`
	Kind    string    `json:"kind"`
	Event   string    `json:"event"`
	Details string    `json:"details"`
	IP      string    `json:"ip"`
	CC      string    `json:"cc"`
	Result  string    `json:"result"`
}

type snapRollDNS struct {
	Bucket  time.Time `json:"bucket"`
	NodeID  int64     `json:"node_id"`
	GroupID int64     `json:"group_id"`
	Layer   int16     `json:"layer"`
	CC      string    `json:"cc"`
	Rcode   int16     `json:"rcode"`
	N       int64     `json:"n"`
	MS      int64     `json:"ms"`
	Hits    int64     `json:"hits"`
	Slow    int64     `json:"slow"`
	UDP     int64     `json:"udp,omitempty"`
	TCP     int64     `json:"tcp,omitempty"`
	DoT     int64     `json:"dot,omitempty"`
	DoH     int64     `json:"doh,omitempty"`
	Latency []int64   `json:"latency,omitempty"`
}

type snapRollTraffic struct {
	Bucket time.Time `json:"bucket"`
	NodeID int64     `json:"node_id"`
	Layer  int16     `json:"layer"`
	Up     int64     `json:"up"`
	Down   int64     `json:"down"`
	Conns  int64     `json:"conns"`
}

func jsonOrDefault(raw json.RawMessage, def string) string {
	if len(raw) == 0 {
		return def
	}
	return string(raw)
}

func (p *Panel) exportSnapshot(ctx context.Context) (*backupSnapshot, error) {
	tx, err := p.DB.Pool.BeginTx(ctx, pgx.TxOptions{
		IsoLevel:   pgx.RepeatableRead,
		AccessMode: pgx.ReadOnly,
	})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)

	snap := &backupSnapshot{
		Version:   2,
		CreatedAt: time.Now().UTC(),
	}

	// settings
	rows, err := tx.Query(ctx, `SELECT key, value::text FROM settings ORDER BY key`)
	if err != nil {
		return nil, fmt.Errorf("settings: %w", err)
	}
	for rows.Next() {
		var r snapSetting
		var val string
		if err := rows.Scan(&r.Key, &val); err != nil {
			rows.Close()
			return nil, err
		}
		r.Value = json.RawMessage(val)
		snap.Settings = append(snap.Settings, r)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()

	// admins
	rows, err = tx.Query(ctx, `SELECT id, username, pass_hash, totp_secret, theme, role, enabled, max_clients, max_traffic_gb, allowed_group_ids::text, created FROM admins ORDER BY id`)
	if err != nil {
		return nil, fmt.Errorf("admins: %w", err)
	}
	for rows.Next() {
		var r snapAdmin
		var enabled bool
		var allowed string
		if err := rows.Scan(&r.ID, &r.Username, &r.PassHash, &r.TOTPSecret, &r.Theme, &r.Role, &enabled, &r.MaxClients, &r.MaxTrafficGB, &allowed, &r.Created); err != nil {
			rows.Close()
			return nil, err
		}
		r.Enabled = &enabled
		r.AllowedGroupIDs = json.RawMessage(allowed)
		snap.Admins = append(snap.Admins, r)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()

	// sessions
	rows, err = tx.Query(ctx, `SELECT token_hash, admin_id, created, expires_at, ip FROM sessions ORDER BY created`)
	if err != nil {
		return nil, fmt.Errorf("sessions: %w", err)
	}
	for rows.Next() {
		var r snapSession
		if err := rows.Scan(&r.TokenHash, &r.AdminID, &r.Created, &r.ExpiresAt, &r.IP); err != nil {
			rows.Close()
			return nil, err
		}
		snap.Sessions = append(snap.Sessions, r)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()

	// api_tokens
	rows, err = tx.Query(ctx, `SELECT id, admin_id, name, token_hash, last4, created, last_used, expires_at FROM api_tokens ORDER BY id`)
	if err != nil {
		return nil, fmt.Errorf("api_tokens: %w", err)
	}
	for rows.Next() {
		var r snapAPIToken
		if err := rows.Scan(&r.ID, &r.AdminID, &r.Name, &r.TokenHash, &r.Last4, &r.Created, &r.LastUsed, &r.ExpiresAt); err != nil {
			rows.Close()
			return nil, err
		}
		snap.APITokens = append(snap.APITokens, r)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()

	// nodes
	rows, err = tx.Query(ctx, `SELECT id, name, local, enabled, addr, addr6, api_port, mgmt_addr, mgmt_port, mgmt_mode, mgmt_xray_tag, l7, l4, dns, xray, drain, pool::text, cert_serial, cert_expires, join_hash, join_expires, joined, info::text, created, mgmt_settings::text, preferred_edge_id, edge_overrides::text, mgmt_gre::text, mgmt_gre_state::text,
		dns_upstreams::text, dns_upstreams_health::text, wt_entry, wt_exit, NULLIF(mgmt_wt,'{}'::jsonb), NULLIF(mgmt_wt_state,'{}'::jsonb) FROM nodes ORDER BY id`)
	if err != nil {
		return nil, fmt.Errorf("nodes: %w", err)
	}
	for rows.Next() {
		var r snapNode
		var pool, info, mgmtSettings, overrides, mgmtGRE, mgmtGREState string
		var dnsUpstreams, dnsHealth string
		if err := rows.Scan(&r.ID, &r.Name, &r.Local, &r.Enabled, &r.Addr, &r.Addr6, &r.APIPort, &r.MgmtAddr, &r.MgmtPort, &r.MgmtMode, &r.MgmtXrayTag, &r.L7, &r.L4, &r.DNS, &r.Xray, &r.Drain, &pool, &r.CertSerial, &r.CertExpires, &r.JoinHash, &r.JoinExpires, &r.Joined, &info, &r.Created, &mgmtSettings, &r.PreferredEdgeID, &overrides, &mgmtGRE, &mgmtGREState,
			&dnsUpstreams, &dnsHealth, &r.WTEntry, &r.WTExit, &r.MgmtWT, &r.MgmtWTState); err != nil {
			rows.Close()
			return nil, err
		}
		r.MgmtSettings = json.RawMessage(mgmtSettings)
		r.EdgeOverrides = json.RawMessage(overrides)
		r.MgmtGRE = json.RawMessage(mgmtGRE)
		r.MgmtGREState = json.RawMessage(mgmtGREState)
		r.DNSUpstreams = json.RawMessage(dnsUpstreams)
		r.DNSUpstreamsHealth = json.RawMessage(dnsHealth)
		r.Pool = json.RawMessage(pool)
		r.Info = json.RawMessage(info)
		snap.Nodes = append(snap.Nodes, r)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()

	// groups
	rows, err = tx.Query(ctx, `SELECT id, name, enabled, position, domains::text, exclude_domains::text, geosite::text, layer, node_id, node_ids::text, all_nodes, pool_ip, pool_auto, ports::text, xray_outbound, created, updated, standby_node_id, standby_pool_ip, standby_ports, wt_tunnel_id, wt_fail_open FROM groups ORDER BY id`)
	if err != nil {
		return nil, fmt.Errorf("groups: %w", err)
	}
	for rows.Next() {
		var r snapGroup
		var domains, excludeDomains, geosite, nodeIDs, ports string
		if err := rows.Scan(&r.ID, &r.Name, &r.Enabled, &r.Position, &domains, &excludeDomains, &geosite, &r.Layer, &r.NodeID, &nodeIDs, &r.AllNodes, &r.PoolIP, &r.PoolAuto, &ports, &r.XrayOutbound, &r.Created, &r.Updated, &r.StandbyNodeID, &r.StandbyPoolIP, &r.StandbyPorts, &r.WTTunnelID, &r.WTFailOpen); err != nil {
			rows.Close()
			return nil, err
		}
		r.Domains = json.RawMessage(domains)
		_ = json.Unmarshal([]byte(excludeDomains), &r.ExcludeDomains)
		if r.ExcludeDomains == nil {
			r.ExcludeDomains = []string{}
		}
		r.Geosite = json.RawMessage(geosite)
		r.NodeIDs = json.RawMessage(nodeIDs)
		r.Ports = json.RawMessage(ports)
		snap.Groups = append(snap.Groups, r)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()

	if err := tx.QueryRow(ctx, `SELECT COALESCE(jsonb_agg(t ORDER BY id), '[]'::jsonb) FROM wattunnel_tunnels t`).Scan(&snap.WatTunnels); err != nil {
		return nil, fmt.Errorf("wattunnel_tunnels: %w", err)
	}
	if err := tx.QueryRow(ctx, `SELECT COALESCE(jsonb_agg(e ORDER BY id), '[]'::jsonb) FROM wattunnel_events e`).Scan(&snap.WatTunnelEvents); err != nil {
		return nil, fmt.Errorf("wattunnel_events: %w", err)
	}

	// federation_shards
	rows, err = tx.Query(ctx, `SELECT id, name, base_url, api_token_enc, region, enabled, max_clients, weight, last_status, last_error, last_latency_ms, last_clients, last_active_clients, last_version, last_checked_at, created_at, updated_at FROM federation_shards ORDER BY id`)
	if err != nil {
		return nil, fmt.Errorf("federation_shards: %w", err)
	}
	for rows.Next() {
		var r snapFederationShard
		if err := rows.Scan(&r.ID, &r.Name, &r.BaseURL, &r.APITokenEnc, &r.Region, &r.Enabled, &r.MaxClients, &r.Weight, &r.LastStatus, &r.LastError, &r.LastLatencyMS, &r.LastClients, &r.LastActiveClients, &r.LastVersion, &r.LastCheckedAt, &r.CreatedAt, &r.UpdatedAt); err != nil {
			rows.Close()
			return nil, err
		}
		snap.FederationShards = append(snap.FederationShards, r)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()

	// federation_clients
	rows, err = tx.Query(ctx, `SELECT id, external_id, shard_id, remote_client_id, username, plan_name, status, idempotency_key, request_hash, created_at, updated_at FROM federation_clients ORDER BY id`)
	if err != nil {
		return nil, fmt.Errorf("federation_clients: %w", err)
	}
	for rows.Next() {
		var r snapFederationClient
		if err := rows.Scan(&r.ID, &r.ExternalID, &r.ShardID, &r.RemoteClientID, &r.Username, &r.PlanName, &r.Status, &r.IdempotencyKey, &r.RequestHash, &r.CreatedAt, &r.UpdatedAt); err != nil {
			rows.Close()
			return nil, err
		}
		snap.FederationClients = append(snap.FederationClients, r)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()

	// templates
	rows, err = tx.Query(ctx, `SELECT id, name, limit_gb, speed_mbps, duration_days, reset, all_groups, group_ids::text, max_devices, on_hold_default, created, updated FROM templates ORDER BY id`)
	if err != nil {
		return nil, fmt.Errorf("templates: %w", err)
	}
	for rows.Next() {
		var r snapTemplate
		var groupIDs string
		if err := rows.Scan(&r.ID, &r.Name, &r.LimitGB, &r.SpeedMbps, &r.DurationDays, &r.Reset, &r.AllGroups, &groupIDs, &r.MaxDevices, &r.OnHoldDefault, &r.Created, &r.Updated); err != nil {
			rows.Close()
			return nil, err
		}
		r.GroupIDs = json.RawMessage(groupIDs)
		snap.Templates = append(snap.Templates, r)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()

	// webhooks
	rows, err = tx.Query(ctx, `SELECT id, name, url, secret, enabled, events::text, created FROM webhooks ORDER BY id`)
	if err != nil {
		return nil, fmt.Errorf("webhooks: %w", err)
	}
	for rows.Next() {
		var r snapWebhook
		var events string
		if err := rows.Scan(&r.ID, &r.Name, &r.URL, &r.Secret, &r.Enabled, &events, &r.Created); err != nil {
			rows.Close()
			return nil, err
		}
		r.Events = json.RawMessage(events)
		snap.Webhooks = append(snap.Webhooks, r)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()

	// clients
	rows, err = tx.Query(ctx, `SELECT id, name, enabled, status, on_hold_days, first_seen_at, next_plan::text, owner_id, ips::text, all_groups, group_ids::text, limit_gb, speed_mbps, reset, expires, used_bytes, period_start, auth_key, auth_ip, max_devices, created FROM clients ORDER BY id`)
	if err != nil {
		return nil, fmt.Errorf("clients: %w", err)
	}
	for rows.Next() {
		var r snapClient
		var ips, groupIDs string
		var nextPlan *string
		if err := rows.Scan(&r.ID, &r.Name, &r.Enabled, &r.Status, &r.OnHoldDays, &r.FirstSeenAt, &nextPlan, &r.OwnerID, &ips, &r.AllGroups, &groupIDs, &r.LimitGB, &r.SpeedMbps, &r.Reset, &r.Expires, &r.UsedBytes, &r.PeriodStart, &r.AuthKey, &r.AuthIP, &r.MaxDevices, &r.Created); err != nil {
			rows.Close()
			return nil, err
		}
		if nextPlan != nil {
			r.NextPlan = json.RawMessage(*nextPlan)
		}
		r.IPs = json.RawMessage(ips)
		r.GroupIDs = json.RawMessage(groupIDs)
		snap.Clients = append(snap.Clients, r)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()

	// public_usage
	rows, err = tx.Query(ctx, `SELECT ip, period, bytes FROM public_usage ORDER BY period, ip`)
	if err != nil {
		return nil, fmt.Errorf("public_usage: %w", err)
	}
	for rows.Next() {
		var r snapPublicUsage
		if err := rows.Scan(&r.IP, &r.Period, &r.Bytes); err != nil {
			rows.Close()
			return nil, err
		}
		snap.PublicUsage = append(snap.PublicUsage, r)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()

	// audit
	rows, err = tx.Query(ctx, `SELECT id, ts, kind, event, details, ip, cc, result FROM audit ORDER BY id`)
	if err != nil {
		return nil, fmt.Errorf("audit: %w", err)
	}
	for rows.Next() {
		var r snapAudit
		if err := rows.Scan(&r.ID, &r.TS, &r.Kind, &r.Event, &r.Details, &r.IP, &r.CC, &r.Result); err != nil {
			rows.Close()
			return nil, err
		}
		snap.Audit = append(snap.Audit, r)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()

	// roll_dns
	rows, err = tx.Query(ctx, `SELECT bucket, node_id, group_id, layer, cc, rcode, n, ms, hits, slow, udp, tcp, dot, doh, latency FROM roll_dns ORDER BY bucket`)
	if err != nil {
		return nil, fmt.Errorf("roll_dns: %w", err)
	}
	for rows.Next() {
		var r snapRollDNS
		if err := rows.Scan(&r.Bucket, &r.NodeID, &r.GroupID, &r.Layer, &r.CC, &r.Rcode, &r.N, &r.MS, &r.Hits, &r.Slow, &r.UDP, &r.TCP, &r.DoT, &r.DoH, &r.Latency); err != nil {
			rows.Close()
			return nil, err
		}
		snap.RollDNS = append(snap.RollDNS, r)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()

	// roll_traffic
	rows, err = tx.Query(ctx, `SELECT bucket, node_id, layer, up, down, conns FROM roll_traffic ORDER BY bucket`)
	if err != nil {
		return nil, fmt.Errorf("roll_traffic: %w", err)
	}
	for rows.Next() {
		var r snapRollTraffic
		if err := rows.Scan(&r.Bucket, &r.NodeID, &r.Layer, &r.Up, &r.Down, &r.Conns); err != nil {
			rows.Close()
			return nil, err
		}
		snap.RollTraffic = append(snap.RollTraffic, r)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()

	if err := exportPacketway(ctx, tx, &snap.Packetway); err != nil {
		return nil, fmt.Errorf("packetway: %w", err)
	}
	for _, table := range snap.analyticsTables() {
		if err := tx.QueryRow(ctx, `SELECT COALESCE(jsonb_agg(t), '[]'::jsonb) FROM `+table.name+` t`).Scan(table.data); err != nil {
			return nil, fmt.Errorf("%s: %w", table.name, err)
		}
	}
	if err := tx.QueryRow(ctx, `SELECT COALESCE(jsonb_agg(t ORDER BY t.seq), '[]'::jsonb) FROM policy_reviews t`).Scan(&snap.PolicyReviews); err != nil {
		return nil, fmt.Errorf("policy_reviews: %w", err)
	}
	if err := tx.QueryRow(ctx, `SELECT COALESCE(jsonb_agg(t ORDER BY t.id), '[]'::jsonb) FROM domain_probe_history t`).Scan(&snap.ProbeHistory); err != nil {
		return nil, fmt.Errorf("domain_probe_history: %w", err)
	}
	for _, table := range snap.automationTables() {
		if err := tx.QueryRow(ctx, `SELECT COALESCE(jsonb_agg(t), '[]'::jsonb) FROM `+table.name+` t`).Scan(table.data); err != nil {
			return nil, fmt.Errorf("%s: %w", table.name, err)
		}
	}
	return snap, nil
}

func (snap *backupSnapshot) automationTables() []struct {
	name string
	data *json.RawMessage
} {
	return []struct {
		name string
		data *json.RawMessage
	}{
		{"automation_config", &snap.AutomationConfig}, {"automation_records", &snap.AutomationRecords},
		{"automation_observations", &snap.AutomationObservations}, {"automation_audit", &snap.AutomationAudit}, {"automation_runs", &snap.AutomationRuns},
	}
}

func (snap *backupSnapshot) analyticsTables() []struct {
	name string
	data *json.RawMessage
} {
	return []struct {
		name string
		data *json.RawMessage
	}{
		{"roll_outbound_traffic", &snap.RollOutbound},
		{"roll_domain_traffic", &snap.RollDomain},
		{"node_sys_stats", &snap.NodeSystems},
		{"client_status_stats", &snap.ClientStatus},
		{"domain_probes", &snap.DomainProbes},
	}
}

func (p *Panel) invalidateLiveNodeCache() {
	if p == nil || p.nodes == nil {
		return
	}
	p.nodes.mu.Lock()
	for id, r := range p.nodes.remote {
		r.mu.Lock()
		if r.client != nil {
			r.client.Close()
			r.client = nil
		}
		r.mu.Unlock()
		delete(p.nodes.remote, id)
	}
	p.nodes.mu.Unlock()
}

func (p *Panel) importSnapshot(ctx context.Context, snap *backupSnapshot) error {
	tx, err := p.DB.Pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if err := importSnapshotTx(ctx, tx, snap); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	p.invalidateLiveNodeCache()
	for i := range snap.WatTunnels {
		snap.WatTunnels[i].PSK = ""
	}
	for i := range snap.FederationShards {
		snap.FederationShards[i].APITokenEnc = ""
	}
	for i := range snap.Nodes {
		trimmed := bytes.TrimSpace(snap.Nodes[i].MgmtWT)
		if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) || bytes.Equal(trimmed, []byte("{}")) {
			continue
		}
		var obj map[string]any
		if err := json.Unmarshal(trimmed, &obj); err != nil {
			return fmt.Errorf("decode node %d mgmt_wt: %w", snap.Nodes[i].ID, err)
		}
		if _, has := obj["psk"]; has {
			delete(obj, "psk")
			cleaned, err := json.Marshal(obj)
			if err != nil {
				return fmt.Errorf("encode node %d mgmt_wt: %w", snap.Nodes[i].ID, err)
			}
			snap.Nodes[i].MgmtWT = cleaned
		}
	}
	return nil
}

func wtBackupObject(raw json.RawMessage) string {
	s := strings.TrimSpace(string(raw))
	if s == "" || s == "null" {
		return "{}"
	}
	return s
}

func (snap *backupSnapshot) hasWatTunnelData() bool {
	if len(snap.WatTunnels) != 0 || len(snap.WatTunnelEvents) != 0 {
		return true
	}
	for _, n := range snap.Nodes {
		if n.WTEntry || n.WTExit || store.NormalizeMgmtMode(n.MgmtMode) == store.MgmtModeWatTunnel ||
			wtBackupObject(n.MgmtWT) != "{}" || wtBackupObject(n.MgmtWTState) != "{}" {
			return true
		}
	}
	for _, g := range snap.Groups {
		if g.WTTunnelID != 0 || g.WTFailOpen {
			return true
		}
	}
	return false
}

func importSnapshotTx(ctx context.Context, tx pgx.Tx, snap *backupSnapshot) error {
	// A snapshot staged by v9 can be activated before startup runs migration 10.
	// Never silently discard a newer snapshot's journal on an older destination.
	var hasReviews bool
	if err := tx.QueryRow(ctx, `SELECT to_regclass('policy_reviews') IS NOT NULL`).Scan(&hasReviews); err != nil {
		return fmt.Errorf("check policy review schema: %w", err)
	}
	reviews := bytes.TrimSpace(snap.PolicyReviews)
	restoreReviews := len(reviews) > 0 && !bytes.Equal(reviews, []byte("null")) && !bytes.Equal(reviews, []byte("[]"))
	if restoreReviews && !hasReviews {
		return errors.New("restoring policy history requires migration 10")
	}
	var hasHistory bool
	if err := tx.QueryRow(ctx, `SELECT to_regclass('domain_probe_history') IS NOT NULL`).Scan(&hasHistory); err != nil {
		return err
	}
	history := bytes.TrimSpace(snap.ProbeHistory)
	restoreHistory := len(history) > 0 && !bytes.Equal(history, []byte("null")) && !bytes.Equal(history, []byte("[]"))
	if restoreHistory && !hasHistory {
		return errors.New("restoring probe history requires migration 11")
	}
	var hasAutomation bool
	if err := tx.QueryRow(ctx, `SELECT to_regclass('automation_config') IS NOT NULL`).Scan(&hasAutomation); err != nil {
		return err
	}
	for _, table := range snap.automationTables() {
		data := bytes.TrimSpace(*table.data)
		if !hasAutomation && len(data) > 0 && !bytes.Equal(data, []byte("null")) && !bytes.Equal(data, []byte("[]")) {
			return errors.New("restoring automation history requires migration 12")
		}
	}
	var hasAffinity bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'nodes'::regclass AND attname = 'preferred_edge_id' AND NOT attisdropped) AND EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'nodes'::regclass AND attname = 'edge_overrides' AND NOT attisdropped)`).Scan(&hasAffinity); err != nil {
		return err
	}
	if !hasAffinity {
		for _, node := range snap.Nodes {
			overrides := bytes.TrimSpace(node.EdgeOverrides)
			if node.PreferredEdgeID != 0 || (len(overrides) > 0 && !bytes.Equal(overrides, []byte("null")) && !bytes.Equal(overrides, []byte("{}"))) {
				return errors.New("restoring node affinity requires migration 13")
			}
		}
	}
	var hasClientStatus bool
	if err := tx.QueryRow(ctx, `SELECT to_regclass('client_status_stats') IS NOT NULL`).Scan(&hasClientStatus); err != nil {
		return err
	}
	status := bytes.TrimSpace(snap.ClientStatus)
	if !hasClientStatus && len(status) > 0 && !bytes.Equal(status, []byte("null")) && !bytes.Equal(status, []byte("[]")) {
		return errors.New("restoring client status statistics requires migration 14")
	}
	var hasGRE bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'nodes'::regclass AND attname = 'mgmt_gre' AND NOT attisdropped) AND EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'nodes'::regclass AND attname = 'mgmt_gre_state' AND NOT attisdropped)`).Scan(&hasGRE); err != nil {
		return err
	}
	if !hasGRE {
		for _, node := range snap.Nodes {
			gre := bytes.TrimSpace(node.MgmtGRE)
			greState := bytes.TrimSpace(node.MgmtGREState)
			mode := strings.ToLower(strings.TrimSpace(node.MgmtMode))
			if mode == store.MgmtModeGRE4 || mode == store.MgmtModeGRE6 ||
				(len(gre) > 0 && !bytes.Equal(gre, []byte("null")) && !bytes.Equal(gre, []byte("{}"))) ||
				(len(greState) > 0 && !bytes.Equal(greState, []byte("null")) && !bytes.Equal(greState, []byte("{}"))) {
				return errors.New("restoring node GRE configuration requires migration 15")
			}
		}
	}
	var hasDNSUpstreams bool
	if err := tx.QueryRow(ctx, `SELECT count(*) = 2 FROM pg_attribute WHERE attrelid = 'nodes'::regclass
		AND attname IN ('dns_upstreams', 'dns_upstreams_health') AND NOT attisdropped`).Scan(&hasDNSUpstreams); err != nil {
		return err
	}
	if !hasDNSUpstreams {
		for _, node := range snap.Nodes {
			if restoreDNSUpstreamJSON(node.DNSUpstreams) != "{}" || restoreDNSUpstreamJSON(node.DNSUpstreamsHealth) != "{}" {
				return errors.New("restoring node DNS upstreams requires migration 20")
			}
		}
	}
	var hasWT, hasWTLegPorts, hasWTv2Cols bool
	if err := tx.QueryRow(ctx, `SELECT to_regclass('wattunnel_tunnels') IS NOT NULL AND to_regclass('wattunnel_events') IS NOT NULL
		AND (SELECT count(*) = 4 FROM pg_attribute WHERE attrelid = 'nodes'::regclass
			AND attname IN ('wt_entry','wt_exit','mgmt_wt','mgmt_wt_state') AND NOT attisdropped)
		AND (SELECT count(*) = 2 FROM pg_attribute WHERE attrelid = 'groups'::regclass
			AND attname IN ('wt_tunnel_id','wt_fail_open') AND NOT attisdropped),
		EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = to_regclass('wattunnel_tunnels')
			AND attname = 'per_leg_ports' AND NOT attisdropped),
		(SELECT count(*) = 7 FROM pg_attribute WHERE attrelid = to_regclass('wattunnel_tunnels')
			AND attname IN ('exit_mode','external_endpoint','external_wg_pub','ipv6_enabled','ipv6_subnet','wg_entry_ip6','wg_exit_ip6')
			AND NOT attisdropped)`).Scan(&hasWT, &hasWTLegPorts, &hasWTv2Cols); err != nil {
		return err
	}
	if !hasWT && snap.hasWatTunnelData() {
		return errors.New("restoring WatTunnel data requires migration 21")
	}
	reserved := make(map[int]bool)
	management := make(map[int64]*snapWatTunnel)
	for i := range snap.WatTunnels {
		t := &snap.WatTunnels[i]
		if !hasWTLegPorts && len(t.PerLegPorts) > 0 {
			return errors.New("restoring WatTunnel leg ports requires migration 22")
		}
		mode := strings.ToLower(strings.TrimSpace(t.ExitMode))
		if mode == "" {
			mode = store.WTExitModeManaged
		}
		t.ExitMode = mode
		usesWTv2 := mode != store.WTExitModeManaged || t.ExternalEndpoint != "" || t.ExternalWGPub != "" || t.IPv6Enabled || t.IPv6Subnet != "" || t.WGEntryIP6 != "" || t.WGExitIP6 != ""
		if !hasWTv2Cols && usesWTv2 {
			return errors.New("restoring WatTunnel external exits or IPv6 requires migration 23")
		}
		allocation := store.WatTunnel{Carrier: t.Carrier, TransportPort: t.TransportPort, LocalBindPort: t.LocalBindPort, MetricsPort: t.MetricsPort, WGListenPort: t.WGListenPort, PerLegPorts: t.PerLegPorts}
		if err := allocation.ReservePorts(reserved); err != nil {
			return fmt.Errorf("restore WatTunnel %d: %w", t.ID, err)
		}
		if t.Purpose == "mgmt" {
			management[t.ID] = t
		}
		// jsonb_populate_recordset uses NULL for missing fields, bypassing column defaults.
		if t.PerLegPorts == nil {
			t.PerLegPorts = map[string]int{}
		}
	}
	for _, n := range snap.Nodes {
		var c store.NodeWTMgmtConfig
		if err := json.Unmarshal([]byte(wtBackupObject(n.MgmtWT)), &c); err != nil {
			return fmt.Errorf("invalid management WatTunnel for node %d", n.ID)
		}
		if len(c.PerLegPorts) != 0 && !hasWTLegPorts {
			return errors.New("restoring WatTunnel leg ports requires migration 22")
		}
		// Linked management settings mirror the row. Standalone fallback
		// configurations must reserve their own ports.
		if row := management[c.TunnelID]; row != nil && row.ExitNodeID == n.ID {
			if err := c.Validate(); err != nil {
				return err
			}
			for leg, port := range c.PerLegPorts {
				if port != row.PerLegPorts[leg] && reserved[port] {
					return fmt.Errorf("management WatTunnel port %d already allocated", port)
				}
			}
		} else if err := c.PortConfig().ReservePorts(reserved); err != nil {
			return fmt.Errorf("restore management WatTunnel for node %d: %w", n.ID, err)
		}
	}
	var hasFederation bool
	if err := tx.QueryRow(ctx, `SELECT to_regclass('federation_shards') IS NOT NULL AND to_regclass('federation_clients') IS NOT NULL`).Scan(&hasFederation); err != nil {
		return err
	}
	if !hasFederation && (len(snap.FederationShards) > 0 || len(snap.FederationClients) > 0) {
		return errors.New("restoring federation data requires migration 23")
	}
	tables := `TRUNCATE abuse_actions, settings, admins, sessions, api_tokens, nodes, groups, templates, webhooks, clients, public_usage, audit, roll_dns, roll_traffic, roll_outbound_traffic, roll_domain_traffic, node_sys_stats, domain_probes`
	if hasWT {
		tables += ", wattunnel_tunnels, wattunnel_events"
	}
	if hasFederation {
		tables += ", federation_shards, federation_clients"
	}
	if hasClientStatus {
		tables += ", client_status_stats"
	}
	if hasHistory {
		tables += ", domain_probe_history"
	}
	if hasReviews {
		tables += ", policy_reviews"
	}
	if hasAutomation {
		tables += ", automation_config, automation_records, automation_observations, automation_audit, automation_runs, automation_group_generations"
	}
	if _, err := tx.Exec(ctx, tables+" RESTART IDENTITY CASCADE"); err != nil {
		return fmt.Errorf("truncate: %w", err)
	}

	if err := restorePacketway(ctx, tx, snap.Packetway); err != nil {
		return fmt.Errorf("packetway: %w", err)
	}
	for _, r := range snap.Settings {
		if _, err := tx.Exec(ctx, `INSERT INTO settings(key, value) VALUES($1, $2::jsonb)`, r.Key, jsonOrDefault(r.Value, "{}")); err != nil {
			return fmt.Errorf("settings %s: %w", r.Key, err)
		}
	}
	for _, r := range snap.Admins {
		role := r.Role
		if role == "" {
			role = "superadmin"
		}
		enabled := true
		if r.Enabled != nil {
			enabled = *r.Enabled
		}
		if _, err := tx.Exec(ctx, `INSERT INTO admins(id, username, pass_hash, totp_secret, theme, role, enabled, max_clients, max_traffic_gb, allowed_group_ids, created) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10::jsonb,$11)`,
			r.ID, r.Username, r.PassHash, r.TOTPSecret, r.Theme, role, enabled, r.MaxClients, r.MaxTrafficGB, jsonOrDefault(r.AllowedGroupIDs, "[]"), r.Created); err != nil {
			return fmt.Errorf("admins %d: %w", r.ID, err)
		}
	}
	for _, r := range snap.Sessions {
		if _, err := tx.Exec(ctx, `INSERT INTO sessions(token_hash, admin_id, created, expires_at, ip) VALUES($1,$2,$3,$4,$5)`,
			r.TokenHash, r.AdminID, r.Created, r.ExpiresAt, r.IP); err != nil {
			return fmt.Errorf("sessions: %w", err)
		}
	}
	for _, r := range snap.APITokens {
		if _, err := tx.Exec(ctx, `INSERT INTO api_tokens(id, admin_id, name, token_hash, last4, created, last_used, expires_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8)`,
			r.ID, r.AdminID, r.Name, r.TokenHash, r.Last4, r.Created, r.LastUsed, r.ExpiresAt); err != nil {
			return fmt.Errorf("api_tokens %d: %w", r.ID, err)
		}
	}
	for _, r := range snap.Nodes {
		mgmtMode := store.NormalizeMgmtMode(r.MgmtMode)
		query := `INSERT INTO nodes(id, name, local, enabled, addr, addr6, api_port, mgmt_addr, mgmt_port, mgmt_mode, mgmt_xray_tag, l7, l4, dns, xray, drain, pool, cert_serial, cert_expires, join_hash, join_expires, joined, info, created, mgmt_settings`
		values := ` VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17::jsonb,$18,$19,$20,$21,$22,$23::jsonb,$24,$25::jsonb`
		args := []any{r.ID, r.Name, r.Local, r.Enabled, r.Addr, r.Addr6, r.APIPort, r.MgmtAddr, r.MgmtPort, mgmtMode, r.MgmtXrayTag, r.L7, r.L4, r.DNS, r.Xray, r.Drain, jsonOrDefault(r.Pool, "[]"), r.CertSerial, r.CertExpires, r.JoinHash, r.JoinExpires, r.Joined, jsonOrDefault(r.Info, "{}"), r.Created, jsonOrDefault(r.MgmtSettings, "{}")}
		if hasAffinity {
			p1 := len(args) + 1
			p2 := len(args) + 2
			query += ", preferred_edge_id, edge_overrides"
			values += fmt.Sprintf(",$%d,$%d::jsonb", p1, p2)
			args = append(args, r.PreferredEdgeID, jsonOrDefault(r.EdgeOverrides, "{}"))
		}
		if hasGRE {
			p1 := len(args) + 1
			p2 := len(args) + 2
			query += ", mgmt_gre, mgmt_gre_state"
			values += fmt.Sprintf(",$%d::jsonb,$%d::jsonb", p1, p2)
			args = append(args, jsonOrDefault(r.MgmtGRE, "{}"), jsonOrDefault(r.MgmtGREState, "{}"))
		}
		if hasDNSUpstreams {
			upCfg, err := restoreDNSUpstreamConfigJSON(r.DNSUpstreams)
			if err != nil {
				return fmt.Errorf("nodes %d: %w", r.ID, err)
			}
			upHealth, err := restoreDNSUpstreamHealthJSON(r.DNSUpstreamsHealth)
			if err != nil {
				return fmt.Errorf("nodes %d: %w", r.ID, err)
			}
			query += ", dns_upstreams, dns_upstreams_health"
			values += fmt.Sprintf(",$%d::jsonb,$%d::jsonb", len(args)+1, len(args)+2)
			args = append(args, upCfg, upHealth)
		}
		if hasWT {
			query += ", wt_entry, wt_exit, mgmt_wt, mgmt_wt_state"
			values += fmt.Sprintf(",$%d,$%d,$%d::jsonb,$%d::jsonb", len(args)+1, len(args)+2, len(args)+3, len(args)+4)
			args = append(args, r.WTEntry, r.WTExit, wtBackupObject(r.MgmtWT), wtBackupObject(r.MgmtWTState))
		}
		if _, err := tx.Exec(ctx, query+")"+values+")", args...); err != nil {
			return fmt.Errorf("nodes %d: %w", r.ID, err)
		}
	}
	for _, r := range snap.Groups {
		excl := r.ExcludeDomains
		if excl == nil {
			excl = []string{}
		}
		exclJSON, _ := json.Marshal(excl)
		query := `INSERT INTO groups(id, name, enabled, position, domains, exclude_domains, geosite, layer, node_id, node_ids, all_nodes, pool_ip, pool_auto, ports, xray_outbound, created, updated,standby_node_id,standby_pool_ip,standby_ports`
		values := ` VALUES($1,$2,$3,$4,$5::jsonb,$6::jsonb,$7::jsonb,$8,$9,$10::jsonb,$11,$12,$13,$14::jsonb,$15,$16,$17,$18,$19,$20::jsonb`
		args := []any{r.ID, r.Name, r.Enabled, r.Position, jsonOrDefault(r.Domains, "[]"), string(exclJSON), jsonOrDefault(r.Geosite, "[]"), r.Layer, r.NodeID, jsonOrDefault(r.NodeIDs, "[]"), r.AllNodes, r.PoolIP, r.PoolAuto, jsonOrDefault(r.Ports, "[]"), r.XrayOutbound, r.Created, r.Updated, r.StandbyNodeID, r.StandbyPoolIP, jsonOrDefault(r.StandbyPorts, "[]")}
		if hasWT {
			query += ", wt_tunnel_id, wt_fail_open"
			values += ",$21,$22"
			args = append(args, r.WTTunnelID, r.WTFailOpen)
		}
		if _, err := tx.Exec(ctx, query+")"+values+")", args...); err != nil {
			return fmt.Errorf("groups %d: %w", r.ID, err)
		}
	}
	if len(snap.WatTunnels) > 0 {
		rows := make([]snapWatTunnelRestore, len(snap.WatTunnels))
		for i, t := range snap.WatTunnels {
			rows[i] = snapWatTunnelRestore(t)
		}
		data, err := json.Marshal(rows)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO wattunnel_tunnels SELECT * FROM jsonb_populate_recordset(NULL::wattunnel_tunnels, $1::jsonb)`, string(data)); err != nil {
			return fmt.Errorf("restore wattunnel_tunnels: %w", err)
		}
	}
	if len(snap.WatTunnelEvents) > 0 {
		data, err := json.Marshal(snap.WatTunnelEvents)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO wattunnel_events SELECT * FROM jsonb_populate_recordset(NULL::wattunnel_events, $1::jsonb)`, string(data)); err != nil {
			return fmt.Errorf("restore wattunnel_events: %w", err)
		}
	}
	if hasFederation {
		for _, r := range snap.FederationShards {
			status := r.LastStatus
			if status == "" {
				status = "unknown"
			}
			if _, err := tx.Exec(ctx, `INSERT INTO federation_shards(id, name, base_url, api_token_enc, region, enabled, max_clients, weight, last_status, last_error, last_latency_ms, last_clients, last_active_clients, last_version, last_checked_at, created_at, updated_at)
				VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)`,
				r.ID, r.Name, r.BaseURL, r.APITokenEnc, r.Region, r.Enabled, r.MaxClients, r.Weight, status, r.LastError, r.LastLatencyMS, r.LastClients, r.LastActiveClients, r.LastVersion, r.LastCheckedAt, r.CreatedAt, r.UpdatedAt); err != nil {
				return fmt.Errorf("federation_shards %d: %w", r.ID, err)
			}
		}
		for _, r := range snap.FederationClients {
			status := r.Status
			if status == "" {
				status = "active"
			}
			if _, err := tx.Exec(ctx, `INSERT INTO federation_clients(id, external_id, shard_id, remote_client_id, username, plan_name, status, idempotency_key, request_hash, created_at, updated_at)
				VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`,
				r.ID, r.ExternalID, r.ShardID, r.RemoteClientID, r.Username, r.PlanName, status, r.IdempotencyKey, r.RequestHash, r.CreatedAt, r.UpdatedAt); err != nil {
				return fmt.Errorf("federation_clients %d: %w", r.ID, err)
			}
		}
	}
	for _, r := range snap.Templates {
		maxDev := r.MaxDevices
		if maxDev <= 0 {
			maxDev = 3
		}
		if _, err := tx.Exec(ctx, `INSERT INTO templates(id, name, limit_gb, speed_mbps, duration_days, reset, all_groups, group_ids, max_devices, on_hold_default, created, updated) VALUES($1,$2,$3,$4,$5,$6,$7,$8::jsonb,$9,$10,$11,$12)`,
			r.ID, r.Name, r.LimitGB, r.SpeedMbps, r.DurationDays, r.Reset, r.AllGroups, jsonOrDefault(r.GroupIDs, "[]"), maxDev, r.OnHoldDefault, r.Created, r.Updated); err != nil {
			return fmt.Errorf("templates %d: %w", r.ID, err)
		}
	}
	for _, r := range snap.Webhooks {
		if _, err := tx.Exec(ctx, `INSERT INTO webhooks(id, name, url, secret, enabled, events, created) VALUES($1,$2,$3,$4,$5,$6::jsonb,$7)`,
			r.ID, r.Name, r.URL, r.Secret, r.Enabled, jsonOrDefault(r.Events, "[]"), r.Created); err != nil {
			return fmt.Errorf("webhooks %d: %w", r.ID, err)
		}
	}
	for _, r := range snap.Clients {
		maxDev := r.MaxDevices
		if maxDev <= 0 {
			maxDev = 3
		}
		status := r.Status
		if status == "" {
			if r.Enabled {
				status = "active"
			} else {
				status = "disabled"
			}
		}
		var nextPlan *string
		if len(r.NextPlan) > 0 && string(r.NextPlan) != "null" {
			s := string(r.NextPlan)
			nextPlan = &s
		}
		if _, err := tx.Exec(ctx, `INSERT INTO clients(id, name, enabled, status, on_hold_days, first_seen_at, next_plan, owner_id, ips, all_groups, group_ids, limit_gb, speed_mbps, reset, expires, used_bytes, period_start, auth_key, auth_ip, max_devices, created) VALUES($1,$2,$3,$4,$5,$6,$7::jsonb,$8,$9::jsonb,$10,$11::jsonb,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21)`,
			r.ID, r.Name, r.Enabled, status, r.OnHoldDays, r.FirstSeenAt, nextPlan, r.OwnerID, jsonOrDefault(r.IPs, "[]"), r.AllGroups, jsonOrDefault(r.GroupIDs, "[]"), r.LimitGB, r.SpeedMbps, r.Reset, r.Expires, r.UsedBytes, r.PeriodStart, r.AuthKey, r.AuthIP, maxDev, r.Created); err != nil {
			return fmt.Errorf("clients %d: %w", r.ID, err)
		}
	}
	for _, r := range snap.PublicUsage {
		if _, err := tx.Exec(ctx, `INSERT INTO public_usage(ip, period, bytes) VALUES($1,$2,$3)`, r.IP, r.Period, r.Bytes); err != nil {
			return fmt.Errorf("public_usage: %w", err)
		}
	}
	for _, r := range snap.Audit {
		if _, err := tx.Exec(ctx, `INSERT INTO audit(id, ts, kind, event, details, ip, cc, result) VALUES($1,$2,$3,$4,$5,$6,$7,$8)`,
			r.ID, r.TS, r.Kind, r.Event, r.Details, r.IP, r.CC, r.Result); err != nil {
			return fmt.Errorf("audit %d: %w", r.ID, err)
		}
	}
	for _, r := range snap.RollDNS {
		if _, err := tx.Exec(ctx, `INSERT INTO roll_dns(bucket, node_id, group_id, layer, cc, rcode, n, ms, hits, slow, udp, tcp, dot, doh, latency) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,COALESCE($15::bigint[],'{}'))`,
			r.Bucket, r.NodeID, r.GroupID, r.Layer, r.CC, r.Rcode, r.N, r.MS, r.Hits, r.Slow, r.UDP, r.TCP, r.DoT, r.DoH, r.Latency); err != nil {
			return fmt.Errorf("roll_dns: %w", err)
		}
	}
	for _, r := range snap.RollTraffic {
		if _, err := tx.Exec(ctx, `INSERT INTO roll_traffic(bucket, node_id, layer, up, down, conns) VALUES($1,$2,$3,$4,$5,$6)`,
			r.Bucket, r.NodeID, r.Layer, r.Up, r.Down, r.Conns); err != nil {
			return fmt.Errorf("roll_traffic: %w", err)
		}
	}

	for _, table := range snap.analyticsTables() {
		if len(*table.data) == 0 || (table.name == "client_status_stats" && !hasClientStatus) {
			continue
		}
		if _, err := tx.Exec(ctx, `INSERT INTO `+table.name+` SELECT * FROM jsonb_populate_recordset(NULL::`+table.name+`, $1::jsonb)`, jsonOrDefault(*table.data, "[]")); err != nil {
			return fmt.Errorf("%s: %w", table.name, err)
		}
	}
	if restoreHistory {
		if _, err := tx.Exec(ctx, `INSERT INTO domain_probe_history SELECT * FROM jsonb_populate_recordset(NULL::domain_probe_history, $1::jsonb)`, string(history)); err != nil {
			return fmt.Errorf("domain_probe_history: %w", err)
		}
	}
	if hasHistory {
		if _, err := tx.Exec(ctx, `SELECT setval(pg_get_serial_sequence('domain_probe_history','id'), COALESCE((SELECT MAX(id) FROM domain_probe_history),1), EXISTS(SELECT 1 FROM domain_probe_history))`); err != nil {
			return err
		}
	}
	if restoreReviews {
		if _, err := tx.Exec(ctx, `INSERT INTO policy_reviews OVERRIDING SYSTEM VALUE SELECT * FROM jsonb_populate_recordset(NULL::policy_reviews, $1::jsonb)`, string(reviews)); err != nil {
			return fmt.Errorf("policy_reviews: %w", err)
		}
		// The journal retains the reviewed scope and routes, but an acknowledgement
		// from the source runtime cannot establish application on this destination.
		if _, err := tx.Exec(ctx, `UPDATE policy_reviews
			SET result = (result - 'nodes') || '{"ok":false,"applied":false,"partial":true,"reconcile_error":"runtime status unknown after restore"}'::jsonb
			WHERE jsonb_typeof(result) = 'object' AND
				(after_patch ? 'groups' OR after_patch ? 'bypass' OR result ? 'nodes')`); err != nil {
			return fmt.Errorf("reset policy review runtime status: %w", err)
		}
	}

	if hasAutomation {
		for _, table := range snap.automationTables() {
			data := bytes.TrimSpace(*table.data)
			if len(data) == 0 || bytes.Equal(data, []byte("null")) {
				continue
			}
			q := `INSERT INTO ` + table.name + ` OVERRIDING SYSTEM VALUE SELECT * FROM jsonb_populate_recordset(NULL::` + table.name + `, $1::jsonb)`
			if _, err := tx.Exec(ctx, q, string(data)); err != nil {
				return fmt.Errorf("restore %s: %w", table.name, err)
			}
		}
		// A backup can contain work created under the implicit default config.
		cfg := store.DefaultAutomationConfig()
		cfg.Emergency = true
		cfg.Version = 1
		defaultConfig, err := json.Marshal(cfg)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO automation_config(id,version,data) SELECT true,1,$1::jsonb WHERE EXISTS (SELECT 1 FROM automation_records) ON CONFLICT(id) DO NOTHING`, defaultConfig); err != nil {
			return err
		}
		// Source runtime and group generations cannot establish ownership on the destination.
		if _, err := tx.Exec(ctx, `UPDATE automation_config SET version=version+1, data=jsonb_set(jsonb_set(data, '{emergency}', 'true'::jsonb), '{version}', to_jsonb(version+1))`); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE automation_records SET group_generation=-1, target_generation=-1`); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `SELECT setval(pg_get_serial_sequence('automation_audit','seq'), COALESCE((SELECT MAX(seq) FROM automation_audit),1), EXISTS(SELECT 1 FROM automation_audit))`); err != nil {
			return err
		}
	}

	sequences := []string{"admins", "api_tokens", "nodes", "groups", "templates", "webhooks", "clients", "audit"}
	if hasWT {
		sequences = append(sequences, "wattunnel_tunnels", "wattunnel_events")
	}
	if hasFederation {
		sequences = append(sequences, "federation_shards", "federation_clients")
	}
	for _, tbl := range sequences {
		q := fmt.Sprintf(`SELECT setval(pg_get_serial_sequence('%s', 'id'), COALESCE((SELECT MAX(id) FROM %s), 1), (SELECT COUNT(*) > 0 FROM %s))`, tbl, tbl, tbl)
		if _, err := tx.Exec(ctx, q); err != nil {
			return fmt.Errorf("reset sequence %s: %w", tbl, err)
		}
	}
	if hasReviews {
		if _, err := tx.Exec(ctx, `SELECT setval(pg_get_serial_sequence('policy_reviews', 'seq'), COALESCE((SELECT MAX(seq) FROM policy_reviews), 1), (SELECT COUNT(*) > 0 FROM policy_reviews))`); err != nil {
			return fmt.Errorf("reset sequence policy_reviews: %w", err)
		}
	}

	return nil
}

// WriteBackup streams a backup to w.
func (p *Panel) WriteBackup(w io.Writer, password string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if err := validateCredentials(p.Dir); err != nil {
		return err
	}
	snap, err := p.exportSnapshot(ctx)
	if err != nil {
		return fmt.Errorf("database snapshot: %w", err)
	}
	if err := prepareBackupSnapshot(snap, password); err != nil {
		return fmt.Errorf("sanitize snapshot: %w", err)
	}
	snapBytes, err := json.Marshal(snap)
	if err != nil {
		return fmt.Errorf("encode snapshot: %w", err)
	}
	var out io.Writer = w
	var enc *encWriter
	if password != "" {
		enc, err = newEncWriter(w, password)
		if err != nil {
			return err
		}
		out = enc
	}
	zw, err := zstd.NewWriter(out, zstd.WithEncoderLevel(zstd.SpeedDefault))
	if err != nil {
		return err
	}
	tw := tar.NewWriter(zw)
	if err := tw.WriteHeader(&tar.Header{
		Name:    "backup.json",
		Mode:    0o600,
		Size:    int64(len(snapBytes)),
		ModTime: snap.CreatedAt,
	}); err != nil {
		return err
	}
	if _, err := tw.Write(snapBytes); err != nil {
		return err
	}
	files := map[string][32]byte{"backup.json": sha256.Sum256(snapBytes)}
	add := func(path, name string) error {
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		defer f.Close()
		st, err := f.Stat()
		if err != nil {
			return err
		}
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: int64(st.Mode().Perm()), Size: st.Size(), ModTime: st.ModTime()}); err != nil {
			return err
		}
		hash := sha256.New()
		if _, err = io.Copy(io.MultiWriter(tw, hash), f); err != nil {
			return err
		}
		files[name] = [32]byte(hash.Sum(nil))
		return nil
	}
	for _, d := range []string{"pki", "ssl"} {
		entries, err := os.ReadDir(filepath.Join(p.Dir, d))
		if err != nil {
			if d == "ssl" && errors.Is(err, os.ErrNotExist) {
				continue
			}
			return err
		}
		for _, e := range entries {
			if e.Type().IsRegular() {
				if err := add(filepath.Join(p.Dir, d, e.Name()), d+"/"+e.Name()); err != nil {
					return err
				}
			}
		}
	}
	manifest, err := json.Marshal(files)
	if err != nil {
		return err
	}
	if err := tw.WriteHeader(&tar.Header{Name: "manifest.json", Mode: 0600, Size: int64(len(manifest))}); err != nil {
		return err
	}
	if _, err := tw.Write(manifest); err != nil {
		return err
	}
	if err := tw.Close(); err != nil {
		return err
	}
	if err := zw.Close(); err != nil {
		return err
	}
	if enc != nil {
		return enc.Close()
	}
	return nil
}

// prepareBackupSnapshot strips off-site backup secrets from plaintext (unencrypted)
// snapshots while preserving them in encrypted DNSUIENC1 backups.
func prepareBackupSnapshot(snap *backupSnapshot, password string) error {
	if password != "" || snap == nil {
		return nil
	}
	for i := range snap.Settings {
		if snap.Settings[i].Key != config.KeyBackupSchedule {
			continue
		}
		trimmed := bytes.TrimSpace(snap.Settings[i].Value)
		if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
			continue
		}
		var obj map[string]any
		if err := json.Unmarshal(trimmed, &obj); err != nil {
			return fmt.Errorf("decode %s setting: %w", config.KeyBackupSchedule, err)
		}
		delete(obj, "passphrase")
		if rawS3, ok := obj["s3"]; ok && rawS3 != nil {
			s3Obj, ok := rawS3.(map[string]any)
			if !ok {
				return fmt.Errorf("invalid %s.s3 setting", config.KeyBackupSchedule)
			}
			delete(s3Obj, "access_key")
			delete(s3Obj, "secret_key")
			obj["s3"] = s3Obj
		}
		cleaned, err := json.Marshal(obj)
		if err != nil {
			return fmt.Errorf("encode %s setting: %w", config.KeyBackupSchedule, err)
		}
		snap.Settings[i].Value = cleaned
	}
	for i := range snap.WatTunnels {
		snap.WatTunnels[i].PSK = ""
	}
	for i := range snap.FederationShards {
		snap.FederationShards[i].APITokenEnc = ""
	}
	for i := range snap.Nodes {
		trimmed := bytes.TrimSpace(snap.Nodes[i].MgmtWT)
		if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) || bytes.Equal(trimmed, []byte("{}")) {
			continue
		}
		var obj map[string]any
		if err := json.Unmarshal(trimmed, &obj); err != nil {
			return fmt.Errorf("decode node %d mgmt_wt: %w", snap.Nodes[i].ID, err)
		}
		if _, has := obj["psk"]; has {
			delete(obj, "psk")
			cleaned, err := json.Marshal(obj)
			if err != nil {
				return fmt.Errorf("encode node %d mgmt_wt: %w", snap.Nodes[i].ID, err)
			}
			snap.Nodes[i].MgmtWT = cleaned
		}
	}
	return nil
}

// Restore replaces the database, CA and SSL files with a backup, then asks for a restart.
var errBadPassword = errors.New("wrong password, or the backup is damaged")

func (p *Panel) Restore(r io.Reader, password string) error {
	br := bufio.NewReader(r)
	head, _ := br.Peek(len(encMagic))
	var in io.Reader = br
	if string(head) == encMagic {
		if password == "" {
			return errors.New("this backup is encrypted: enter its password")
		}
		dr, err := newEncReader(br, password)
		if err != nil {
			return err
		}
		in = dr
	}
	zr, err := zstd.NewReader(in, zstd.WithDecoderMaxWindow(64<<20))
	if err != nil {
		return err
	}
	defer zr.Close()
	// a small archive can unpack to a huge one: stop before the disk is full
	limit := int64(1) << 62
	if free, _ := diskFree(p.Dir); free > 0 {
		limit = int64(free) - 256<<20
	}
	var written int64
	tmp, err := os.MkdirTemp(p.Dir, ".restore-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	tr := tar.NewReader(zr)
	files := map[string][32]byte{}
	foundJSON := false
	foundSQLite := false
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			if errors.Is(err, errBadPassword) {
				return err
			}
			return fmt.Errorf("not a DNS-UI backup or a damaged one: %w", err)
		}
		if h.Typeflag != tar.TypeReg {
			continue
		}
		name := filepath.Clean(h.Name)
		if strings.HasPrefix(name, "..") || filepath.IsAbs(name) ||
			!(name == "manifest.json" || name == "backup.json" || name == "dns-ui.db" || strings.HasPrefix(name, "pki/") || strings.HasPrefix(name, "ssl/")) {
			continue
		}
		dst := filepath.Join(tmp, name)
		if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
			return err
		}
		f, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		hash := sha256.New()
		n, err := io.Copy(io.MultiWriter(f, hash), io.LimitReader(tr, limit-written+1))
		err = errors.Join(err, f.Sync(), f.Close())
		files[name] = [32]byte(hash.Sum(nil))
		if err != nil {
			return err
		}
		if written += n; written > limit {
			return errors.New("the backup does not fit in the free disk space")
		}
		switch name {
		case "backup.json":
			foundJSON = true
		case "dns-ui.db":
			foundSQLite = true
		}
	}
	// Consume the zstd checksum and the authenticated final chunk, even when
	// the tar reader has already seen its end marker.
	if n, err := io.Copy(io.Discard, io.LimitReader(zr, 1)); err != nil || n != 0 {
		return errors.New("damaged backup trailer")
	}
	if foundJSON == foundSQLite {
		return errors.New("expected exactly one backup database")
	}
	if err := p.stageRestore(tmp, files); err != nil {
		return err
	}
	p.invalidateLiveNodeCache()
	if p.Log != nil {
		p.Log.Info("backup staged for restore on restart", "comp", "panel")
	}
	p.requestRestart()
	return nil
}

// ---- encryption: scrypt key, AES-256-GCM in 1 MiB chunks ----

const chunk = 1 << 20

func deriveKey(password string, salt []byte) (cipher.AEAD, error) {
	key, err := scrypt.Key([]byte(password), salt, 1<<15, 8, 1, 32)
	if err != nil {
		return nil, err
	}
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

type encWriter struct {
	w    io.Writer
	aead cipher.AEAD
	buf  []byte
	n    uint64
}

func newEncWriter(w io.Writer, password string) (*encWriter, error) {
	salt := make([]byte, 16)
	rand.Read(salt)
	aead, err := deriveKey(password, salt)
	if err != nil {
		return nil, err
	}
	if _, err := w.Write(append([]byte(encMagic), salt...)); err != nil {
		return nil, err
	}
	return &encWriter{w: w, aead: aead}, nil
}

func (e *encWriter) Write(p []byte) (int, error) {
	n := len(p)
	for len(p) > 0 {
		take := chunk - len(e.buf)
		if take > len(p) {
			take = len(p)
		}
		e.buf = append(e.buf, p[:take]...)
		p = p[take:]
		if len(e.buf) == chunk {
			if err := e.seal(false); err != nil {
				return 0, err
			}
		}
	}
	return n, nil
}

func (e *encWriter) seal(last bool) error {
	nonce := make([]byte, 12)
	binary.BigEndian.PutUint64(nonce[4:], e.n)
	if last {
		nonce[0] = 1
	}
	e.n++
	ct := e.aead.Seal(nil, nonce, e.buf, nil)
	var l [4]byte
	binary.BigEndian.PutUint32(l[:], uint32(len(ct)))
	if _, err := e.w.Write(l[:]); err != nil {
		return err
	}
	_, err := e.w.Write(ct)
	e.buf = e.buf[:0]
	return err
}

func (e *encWriter) Close() error { return e.seal(true) }

type encReader struct {
	r    io.Reader
	aead cipher.AEAD
	buf  *bytes.Reader
	n    uint64
	done bool
}

func newEncReader(r io.Reader, password string) (*encReader, error) {
	head := make([]byte, len(encMagic)+16)
	if _, err := io.ReadFull(r, head); err != nil {
		return nil, err
	}
	aead, err := deriveKey(password, head[len(encMagic):])
	if err != nil {
		return nil, err
	}
	return &encReader{r: r, aead: aead, buf: bytes.NewReader(nil)}, nil
}

func (d *encReader) Read(p []byte) (int, error) {
	for d.buf.Len() == 0 {
		if d.done {
			return 0, io.EOF
		}
		var l [4]byte
		if _, err := io.ReadFull(d.r, l[:]); err != nil {
			return 0, errors.New("the encrypted backup is cut short")
		}
		n := binary.BigEndian.Uint32(l[:])
		if n > chunk+64 {
			return 0, errors.New("bad encrypted backup")
		}
		ct := make([]byte, n)
		if _, err := io.ReadFull(d.r, ct); err != nil {
			return 0, errors.New("the encrypted backup is cut short")
		}
		nonce := make([]byte, 12)
		binary.BigEndian.PutUint64(nonce[4:], d.n)
		pt, err := d.aead.Open(nil, nonce, ct, nil)
		if err != nil {
			nonce[0] = 1
			if pt, err = d.aead.Open(nil, nonce, ct, nil); err != nil {
				return 0, errBadPassword
			}
			d.done = true
		}
		d.n++
		d.buf = bytes.NewReader(pt)
	}
	return d.buf.Read(p)
}
