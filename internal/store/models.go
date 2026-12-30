package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// Port is one Layer 4 port row: protocol tcp, udp or both, a port and an optional last port.
type Port struct {
	Proto string `json:"proto"`
	From  int    `json:"from"`
	To    int    `json:"to,omitempty"`
}

// Last is the last port of the row.
func (p Port) Last() int {
	if p.To >= p.From {
		return p.To
	}
	return p.From
}

// Overlaps reports whether two rows share a protocol and a port.
func (p Port) Overlaps(q Port) bool {
	proto := p.Proto == "both" || q.Proto == "both" || p.Proto == q.Proto
	return proto && p.From <= q.Last() && q.From <= p.Last()
}

// Group is a DNS group.
type Group struct {
	WTTunnelID    int64  `json:"wt_tunnel_id,omitempty"`
	WTFailOpen    bool   `json:"wt_fail_open"`
	StandbyNodeID int64  `json:"standby_node_id,omitempty"`
	StandbyPoolIP string `json:"standby_pool_ip,omitempty"`
	StandbyPorts  []Port `json:"standby_ports,omitempty"`

	ID             int64    `json:"id"`
	Name           string   `json:"name"`
	Enabled        bool     `json:"enabled"`
	Position       int      `json:"position"`
	Domains        []string `json:"domains"`
	ExcludeDomains []string `json:"exclude_domains"`
	Geosite        []string `json:"geosite"`
	Layer          string   `json:"layer"` // L7 or L4
	NodeID         int64    `json:"node_id"`
	NodeIDs        []int64  `json:"node_ids"`
	AllNodes       bool     `json:"all_nodes"`
	PoolIP         string   `json:"pool_ip"`
	PoolAuto       bool     `json:"pool_auto"`
	Ports          []Port   `json:"ports"`
	XrayOutbound   string   `json:"xray_outbound,omitempty"`
	Created        int64    `json:"created"`
	Updated        int64    `json:"updated"`
}

// TargetNodeIDs resolves the exit node IDs for this group.
// For L4 groups it always returns the single NodeID.
// For L7 groups it returns allL7 when AllNodes is true, otherwise NodeIDs (falling back to NodeID).
func (g *Group) TargetNodeIDs(allL7 []int64) []int64 {
	if g.Layer == "L4" {
		if g.NodeID > 0 {
			return []int64{g.NodeID}
		}
		return nil
	}
	if g.AllNodes {
		return allL7
	}
	if len(g.NodeIDs) > 0 {
		seen := make(map[int64]bool, len(g.NodeIDs))
		out := make([]int64, 0, len(g.NodeIDs))
		for _, id := range g.NodeIDs {
			if id > 0 && !seen[id] {
				seen[id] = true
				out = append(out, id)
			}
		}
		if len(out) > 0 {
			return out
		}
	}
	if g.NodeID > 0 {
		return []int64{g.NodeID}
	}
	return nil
}

// NodeInfo is what a node last reported about itself.
type NodeInfo struct {
	Version  string   `json:"version,omitempty"`
	Arch     string   `json:"arch,omitempty"`
	Addrs    []string `json:"addrs,omitempty"` // addresses found on its interfaces
	CC       string   `json:"cc,omitempty"`
	Started  int64    `json:"started,omitempty"`
	LastSeen int64    `json:"last_seen,omitempty"`
	Error    string   `json:"error,omitempty"`
	Docker   bool     `json:"docker,omitempty"` // runs in the Docker image
}

// Node is a forwarding server. The panel server itself is the node with Local=true.
type Node struct {
	WTEntry         bool             `json:"wt_entry"`
	WTExit          bool             `json:"wt_exit"`
	MgmtWT          NodeWTMgmtConfig `json:"mgmt_wt"`
	MgmtWTState     NodeWTMgmtState  `json:"mgmt_wt_state"`
	PreferredEdgeID int64            `json:"preferred_edge_id,omitempty"`
	EdgeOverrides   map[int64]int64  `json:"edge_overrides,omitempty"`
	ID              int64            `json:"id"`
	Name            string           `json:"name"`
	Local           bool             `json:"local"`
	Enabled         bool             `json:"enabled"`
	Addr            string           `json:"addr"`
	Addr6           string           `json:"addr6"`
	APIPort         int              `json:"api_port"`
	MgmtSettings    NodeMgmtSettings `json:"mgmt_settings,omitempty"`
	MgmtAddr        string           `json:"mgmt_addr,omitempty"`
	MgmtPort        int              `json:"mgmt_port,omitempty"`
	MgmtMode        string           `json:"mgmt_mode,omitempty"`
	MgmtXrayTag     string           `json:"mgmt_xray_tag,omitempty"`
	MgmtGRE         NodeGREConfig    `json:"mgmt_gre"`
	MgmtGREState    NodeGREState     `json:"mgmt_gre_state"`
	L7              bool             `json:"l7"`
	L4              bool             `json:"l4"`
	DNS             bool             `json:"dns"`
	Xray            bool             `json:"xray"`
	Drain           bool             `json:"drain"`
	Pool            []string         `json:"pool"`
	CertSerial      string           `json:"-"`
	CertExpires     int64            `json:"cert_expires"`
	JoinHash        string           `json:"-"`
	JoinExpires     int64            `json:"join_expires"`
	Joined          bool             `json:"joined"`
	Info            NodeInfo         `json:"info"`
	Created         int64            `json:"created"`

	DNSUpstreams       NodeDNSUpstreamsConfig `json:"dns_upstreams,omitempty"`
	DNSUpstreamsHealth *NodeDNSUpstreamHealth `json:"dns_upstreams_health,omitempty"`
}

func (n *Node) HasEdgeAffinity() bool { return n.PreferredEdgeID > 0 || len(n.EdgeOverrides) > 0 }
func (n *Node) PreferredEdgeForGroup(groupID int64) int64 {
	if id := n.EdgeOverrides[groupID]; id > 0 {
		return id
	}
	return n.PreferredEdgeID
}

// EffectiveMgmtAddr returns the management address used for mTLS (GRE inner IP when GRE mode is active, otherwise MgmtAddr falling back to Addr).
func (n *Node) EffectiveMgmtAddr() string {
	mode := n.EffectiveMgmtMode()
	if mode == MgmtModeGRE4 || mode == MgmtModeGRE6 {
		if ip := strings.TrimSpace(n.MgmtGRE.NodeInnerIP); ip != "" {
			return ip
		}
	}
	if s := strings.TrimSpace(n.MgmtAddr); s != "" {
		return s
	}
	return strings.TrimSpace(n.Addr)
}

// EffectiveMgmtPort returns the management port used for mTLS (falling back to APIPort).
func (n *Node) EffectiveMgmtPort() int {
	if n.MgmtPort > 0 && n.MgmtPort < 65536 {
		return n.MgmtPort
	}
	return n.APIPort
}

// EffectiveMgmtMode returns the normalized management transport mode.
func (n *Node) EffectiveMgmtMode() string {
	return NormalizeMgmtMode(n.MgmtMode)
}

// NextPlan holds a queued renewal plan applied automatically on quota reach or expiry.
type NextPlan struct {
	TemplateID   int64   `json:"template_id,omitempty"`
	LimitGB      float64 `json:"limit_gb"`
	SpeedMbps    float64 `json:"speed_mbps"`
	DurationDays int     `json:"duration_days"`
	Reset        string  `json:"reset"`
	AllGroups    bool    `json:"all_groups"`
	Groups       []int64 `json:"group_ids"`
	MaxDevices   int     `json:"max_devices"`
}

// Client is a whitelisted user (used only when the whitelist is on).
type Client struct {
	ID          int64     `json:"id"`
	Name        string    `json:"name"`
	Enabled     bool      `json:"enabled"`
	Status      string    `json:"status"` // active, on_hold, disabled, expired, limited
	OnHoldDays  int       `json:"on_hold_days"`
	FirstSeenAt int64     `json:"first_seen_at,omitempty"`
	NextPlan    *NextPlan `json:"next_plan,omitempty"`
	OwnerID     *int64    `json:"owner_id,omitempty"`
	IPs         []string  `json:"ips"`
	AllGroups   bool      `json:"all_groups"`
	Groups      []int64   `json:"groups"`
	LimitGB     float64   `json:"limit_gb"`
	SpeedMbps   float64   `json:"speed_mbps"`
	Reset       string    `json:"reset"` // never, month, week, day
	Expires     string    `json:"expires"`
	UsedBytes   int64     `json:"used_bytes"`
	PeriodStart int64     `json:"period_start"`
	AuthKey     string    `json:"auth_key,omitempty"`
	AuthIP      string    `json:"auth_ip,omitempty"`
	MaxDevices  int       `json:"max_devices"`
	Created     int64     `json:"created"`
}

// IsClientExpired reports whether a YYYY-MM-DD expiry date is strictly before today (UTC).
func IsClientExpired(expires string, now time.Time) bool {
	s := strings.TrimSpace(expires)
	if s == "" {
		return false
	}
	if len(s) > 10 {
		s = s[:10]
	}
	return s < now.UTC().Format(time.DateOnly)
}

// EffectiveStatus returns the computed runtime status of the client.
func (c *Client) EffectiveStatus(now time.Time) string {
	if !c.Enabled || c.Status == "disabled" {
		return "disabled"
	}
	if c.Status == "on_hold" {
		return "on_hold"
	}
	if IsClientExpired(c.Expires, now) {
		return "expired"
	}
	if c.LimitGB > 0 && float64(c.UsedBytes) >= c.LimitGB*1e9 {
		return "limited"
	}
	return "active"
}

// EffectiveMaxDevices returns the client's max device count, defaulting to 3 when unset.
func (c *Client) EffectiveMaxDevices() int {
	if c.MaxDevices <= 0 {
		return 3
	}
	return c.MaxDevices
}

func nonNilStrings(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// ---- nodes ----

const nodeCols = `id,name,local,enabled,addr,addr6,api_port,mgmt_addr,mgmt_port,mgmt_mode,mgmt_xray_tag,l7,l4,dns,xray,drain,pool,cert_serial,cert_expires,join_hash,join_expires,joined,info,created,mgmt_settings,preferred_edge_id,edge_overrides,mgmt_gre,mgmt_gre_state,dns_upstreams,dns_upstreams_health,wt_entry,wt_exit,mgmt_wt,mgmt_wt_state`

func scanNode(sc interface{ Scan(...any) error }) (*Node, error) {
	var n Node
	var wt storedWTMgmtConfig
	var pool, info, overrides, mgmtGRE, mgmtGREState []byte
	var dnsHealth []byte
	var certExp, joinExp *time.Time
	var created time.Time
	if err := sc.Scan(
		&n.ID, &n.Name, &n.Local, &n.Enabled, &n.Addr, &n.Addr6, &n.APIPort,
		&n.MgmtAddr, &n.MgmtPort, &n.MgmtMode, &n.MgmtXrayTag,
		&n.L7, &n.L4, &n.DNS, &n.Xray, &n.Drain,
		&pool, &n.CertSerial, &certExp, &n.JoinHash, &joinExp, &n.Joined, &info, &created, &n.MgmtSettings, &n.PreferredEdgeID, &overrides, &mgmtGRE, &mgmtGREState,
		&n.DNSUpstreams, &dnsHealth, &n.WTEntry, &n.WTExit, &wt, &n.MgmtWTState,
	); err != nil {
		return nil, err
	}
	n.MgmtWT = wt.NodeWTMgmtConfig
	n.MgmtWT.PSK = wt.Secret
	if n.MgmtMode == "" {
		n.MgmtMode = MgmtModeDirect
	}
	n.CertExpires = nullTimeToUnix(certExp)
	n.JoinExpires = nullTimeToUnix(joinExp)
	n.Created = created.Unix()
	unmarshalJSON(pool, &n.Pool)
	unmarshalJSON(info, &n.Info)
	unmarshalJSON(overrides, &n.EdgeOverrides)
	unmarshalJSON(mgmtGRE, &n.MgmtGRE)
	unmarshalJSON(mgmtGREState, &n.MgmtGREState)
	if len(dnsHealth) > 0 && string(dnsHealth) != "{}" {
		if err := json.Unmarshal(dnsHealth, &n.DNSUpstreamsHealth); err != nil {
			return nil, fmt.Errorf("decode node DNS upstream health: %w", err)
		}
	}
	if n.Pool == nil {
		n.Pool = []string{}
	}
	return &n, nil
}

func (d *DB) Nodes() ([]*Node, error) {
	ctx, cancel := d.queryCtx()
	defer cancel()

	rows, err := d.Pool.Query(ctx, `SELECT `+nodeCols+` FROM nodes ORDER BY local DESC, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Node
	for rows.Next() {
		n, err := scanNode(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

func (d *DB) Node(id int64) (*Node, error) {
	ctx, cancel := d.queryCtx()
	defer cancel()

	n, err := scanNode(d.Pool.QueryRow(ctx, `SELECT `+nodeCols+` FROM nodes WHERE id = $1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return n, err
}

func (d *DB) LocalNode() (*Node, error) {
	ctx, cancel := d.queryCtx()
	defer cancel()

	n, err := scanNode(d.Pool.QueryRow(ctx, `SELECT `+nodeCols+` FROM nodes WHERE local = TRUE LIMIT 1`))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return n, err
}

func (d *DB) SaveNode(n *Node) error {
	if err := n.ValidateMgmtSettings(); err != nil {
		return err
	}
	if !n.DNSUpstreams.IsZero() {
		cfg, err := ValidateNodeDNSUpstreams(n.DNSUpstreams)
		if err != nil {
			return err
		}
		n.DNSUpstreams = cfg
	}
	health, err := marshalNodeDNSHealth(n.DNSUpstreamsHealth)
	if err != nil {
		return err
	}
	if n.Pool == nil {
		n.Pool = []string{}
	}
	for groupID, edgeID := range n.EdgeOverrides {
		if groupID <= 0 || edgeID <= 0 {
			delete(n.EdgeOverrides, groupID)
		}
	}
	overrides := n.EdgeOverrides
	if overrides == nil {
		overrides = map[int64]int64{}
	}
	n.MgmtMode = n.EffectiveMgmtMode()
	if err := n.MgmtWT.Validate(); err != nil {
		return err
	}
	wt, err := json.Marshal(storedWTMgmtConfig{NodeWTMgmtConfig: n.MgmtWT, Secret: n.MgmtWT.PSK})
	if err != nil {
		return err
	}
	wtState, err := json.Marshal(n.MgmtWTState)
	if err != nil {
		return err
	}
	ctx, cancel := d.queryCtx()
	defer cancel()

	if n.ID == 0 {
		n.Created = now()
		err := d.Pool.QueryRow(ctx, `INSERT INTO nodes(
			name,local,enabled,addr,addr6,api_port,mgmt_addr,mgmt_port,mgmt_mode,mgmt_xray_tag,l7,l4,dns,xray,drain,
			pool,cert_serial,cert_expires,join_hash,join_expires,joined,info,created,mgmt_settings,preferred_edge_id,edge_overrides,mgmt_gre,mgmt_gre_state,
			dns_upstreams,dns_upstreams_health,wt_entry,wt_exit,mgmt_wt,mgmt_wt_state
		) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16::jsonb,$17,$18,$19,$20,$21,$22::jsonb,$23,$24::jsonb,$25,$26::jsonb,$27::jsonb,$28::jsonb,$29::jsonb,$30::jsonb,$31,$32,$33::jsonb,$34::jsonb)
		RETURNING id`,
			n.Name, n.Local, n.Enabled, n.Addr, n.Addr6, n.APIPort,
			n.MgmtAddr, n.MgmtPort, n.MgmtMode, n.MgmtXrayTag,
			n.L7, n.L4, n.DNS, n.Xray, n.Drain,
			marshalJSON(n.Pool), n.CertSerial, unixToNullTime(n.CertExpires),
			n.JoinHash, unixToNullTime(n.JoinExpires), n.Joined, marshalJSON(n.Info), unixToTime(n.Created), marshalJSON(n.MgmtSettings), n.PreferredEdgeID, marshalJSON(overrides), marshalJSON(n.MgmtGRE), marshalJSON(n.MgmtGREState),
			marshalJSON(n.DNSUpstreams), health, n.WTEntry, n.WTExit, string(wt), string(wtState),
		).Scan(&n.ID)
		return uniq(err, "a node with this name exists")
	}

	_, err = d.Pool.Exec(ctx, `UPDATE nodes SET
		name=$1,enabled=$2,addr=$3,addr6=$4,api_port=$5,mgmt_addr=$6,mgmt_port=$7,mgmt_mode=$8,mgmt_xray_tag=$9,l7=$10,l4=$11,dns=$12,xray=$13,drain=$14,
		pool=$15::jsonb,join_hash=$16,join_expires=$17,joined=$18,info=$19::jsonb,mgmt_settings=$21::jsonb,preferred_edge_id=$22,edge_overrides=$23::jsonb,mgmt_gre=$24::jsonb,mgmt_gre_state=$25::jsonb,
		wt_entry=$26,wt_exit=$27,mgmt_wt_state=$29::jsonb,
		mgmt_wt=CASE WHEN mgmt_wt ? 'psk' AND NOT ($28::jsonb ? 'psk') AND $28::jsonb <> '{}'::jsonb
			AND (mgmt_wt->'tunnel_id') IS NOT DISTINCT FROM ($28::jsonb->'tunnel_id')
			THEN $28::jsonb || jsonb_build_object('psk',mgmt_wt->'psk') ELSE $28::jsonb END
		WHERE id=$20`,
		n.Name, n.Enabled, n.Addr, n.Addr6, n.APIPort,
		n.MgmtAddr, n.MgmtPort, n.MgmtMode, n.MgmtXrayTag,
		n.L7, n.L4, n.DNS, n.Xray, n.Drain,
		marshalJSON(n.Pool), n.JoinHash, unixToNullTime(n.JoinExpires),
		n.Joined, marshalJSON(n.Info), n.ID, marshalJSON(n.MgmtSettings), n.PreferredEdgeID, marshalJSON(overrides), marshalJSON(n.MgmtGRE), marshalJSON(n.MgmtGREState),
		n.WTEntry, n.WTExit, string(wt), string(wtState),
	)
	return uniq(err, "a node with this name exists")
}

// UpdateNodeDNSUpstreams changes only the node and engine upstream configuration.
func (d *DB) UpdateNodeDNSUpstreams(id int64, cfg NodeDNSUpstreamsConfig) error {
	cfg, err := ValidateNodeDNSUpstreams(cfg)
	if err != nil {
		return err
	}
	ctx, cancel := d.queryCtx()
	defer cancel()
	tag, err := d.Pool.Exec(ctx, `UPDATE nodes SET dns_upstreams = $1::jsonb WHERE id = $2`, marshalJSON(cfg), id)
	if err == nil && tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return err
}

func marshalNodeDNSHealth(health *NodeDNSUpstreamHealth) (string, error) {
	if health == nil {
		return "{}", nil
	}
	b, err := json.Marshal(health)
	return string(b), err
}

// UpdateNodeDNSUpstreamsHealth records the last probe, or clears it when health is nil.
func (d *DB) UpdateNodeDNSUpstreamsHealth(id int64, health *NodeDNSUpstreamHealth) error {
	raw, err := marshalNodeDNSHealth(health)
	if err != nil {
		return err
	}
	ctx, cancel := d.queryCtx()
	defer cancel()
	tag, err := d.Pool.Exec(ctx, `UPDATE nodes SET dns_upstreams_health = $1::jsonb WHERE id = $2`, raw, id)
	if err == nil && tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return err
}

// SetNodeCert records a node's new certificate. SaveNode leaves these columns alone, so a
// renewal is never undone by a save of an older copy of the node.
func (d *DB) SetNodeCert(id int64, serial string, expires int64) error {
	ctx, cancel := d.queryCtx()
	defer cancel()

	_, err := d.Pool.Exec(ctx, `UPDATE nodes SET cert_serial = $1, cert_expires = $2 WHERE id = $3`, serial, unixToNullTime(expires), id)
	return err
}

// SetNodeInfo stores what a node reported without touching its settings.
func (d *DB) SetNodeInfo(id int64, info NodeInfo) error {
	ctx, cancel := d.queryCtx()
	defer cancel()

	_, err := d.Pool.Exec(ctx, `UPDATE nodes SET info = $1::jsonb WHERE id = $2`, marshalJSON(info), id)
	return err
}

func (d *DB) DeleteNode(id int64) error {
	groups, err := d.Groups()
	if err != nil {
		return err
	}
	for _, g := range groups {
		if g.NodeID == id || g.StandbyNodeID == id {
			return errors.New("move or delete the DNS groups that forward to this node first")
		}
		for _, nid := range g.NodeIDs {
			if nid == id {
				return errors.New("move or delete the DNS groups that forward to this node first")
			}
		}
	}
	ctx, cancel := d.queryCtx()
	defer cancel()

	return pgx.BeginFunc(ctx, d.Pool, func(tx pgx.Tx) error {
		var deleted int64
		err := tx.QueryRow(ctx, `DELETE FROM nodes WHERE id = $1 AND local = FALSE RETURNING id`, id).Scan(&deleted)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE nodes SET preferred_edge_id = CASE WHEN preferred_edge_id = $1 THEN 0 ELSE preferred_edge_id END, edge_overrides = COALESCE((SELECT jsonb_object_agg(key,value) FROM jsonb_each(edge_overrides) WHERE value <> to_jsonb($1::bigint)), '{}'::jsonb) WHERE preferred_edge_id = $1 OR EXISTS (SELECT 1 FROM jsonb_each(edge_overrides) WHERE value = to_jsonb($1::bigint))`, id)
		return err
	})
}

// ---- groups ----

const groupCols = `id,name,enabled,position,domains,exclude_domains,geosite,layer,node_id,node_ids,all_nodes,pool_ip,pool_auto,ports,xray_outbound,created,updated,standby_node_id,standby_pool_ip,standby_ports,wt_tunnel_id,wt_fail_open`

func scanGroup(sc interface{ Scan(...any) error }) (*Group, error) {
	var g Group
	var doms, excl, geo, ports, nodeIDs []byte
	var created, updated time.Time
	if err := sc.Scan(
		&g.ID, &g.Name, &g.Enabled, &g.Position,
		&doms, &excl, &geo, &g.Layer, &g.NodeID, &nodeIDs, &g.AllNodes,
		&g.PoolIP, &g.PoolAuto, &ports, &g.XrayOutbound, &created, &updated, &g.StandbyNodeID, &g.StandbyPoolIP, &g.StandbyPorts, &g.WTTunnelID, &g.WTFailOpen,
	); err != nil {
		return nil, err
	}
	g.Created = created.Unix()
	g.Updated = updated.Unix()
	unmarshalJSON(doms, &g.Domains)
	unmarshalJSON(excl, &g.ExcludeDomains)
	unmarshalJSON(geo, &g.Geosite)
	unmarshalJSON(ports, &g.Ports)
	unmarshalJSON(nodeIDs, &g.NodeIDs)
	if g.Domains == nil {
		g.Domains = []string{}
	}
	if g.ExcludeDomains == nil {
		g.ExcludeDomains = []string{}
	}
	if g.Geosite == nil {
		g.Geosite = []string{}
	}
	if g.StandbyPorts == nil {
		g.StandbyPorts = []Port{}
	}
	if g.Ports == nil {
		g.Ports = []Port{}
	}
	if g.NodeIDs == nil {
		g.NodeIDs = []int64{}
	}
	return &g, nil
}

func (d *DB) Groups() ([]*Group, error) {
	ctx, cancel := d.queryCtx()
	defer cancel()

	rows, err := d.Pool.Query(ctx, `SELECT `+groupCols+` FROM groups ORDER BY position, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Group
	for rows.Next() {
		g, err := scanGroup(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

func (d *DB) Group(id int64) (*Group, error) {
	ctx, cancel := d.queryCtx()
	defer cancel()

	g, err := scanGroup(d.Pool.QueryRow(ctx, `SELECT `+groupCols+` FROM groups WHERE id = $1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return g, err
}

func (d *DB) SaveGroup(g *Group) error {
	g.Updated = now()
	if g.Domains == nil {
		g.Domains = []string{}
	}
	g.ExcludeDomains = nonNilStrings(g.ExcludeDomains)
	if g.Geosite == nil {
		g.Geosite = []string{}
	}
	if g.StandbyPorts == nil {
		g.StandbyPorts = []Port{}
	}
	if g.Ports == nil {
		g.Ports = []Port{}
	}
	if g.NodeIDs == nil {
		g.NodeIDs = []int64{}
	}

	ctx, cancel := d.queryCtx()
	defer cancel()

	if g.ID == 0 {
		g.Created = g.Updated
		if g.Position == 0 {
			_ = d.Pool.QueryRow(ctx, `SELECT COALESCE(MAX(position), 0) + 1 FROM groups`).Scan(&g.Position)
		}
		err := d.Pool.QueryRow(ctx, `INSERT INTO groups(
			name,enabled,position,domains,exclude_domains,geosite,layer,node_id,node_ids,all_nodes,
			pool_ip,pool_auto,ports,xray_outbound,created,updated,standby_node_id,standby_pool_ip,standby_ports,wt_tunnel_id,wt_fail_open
		) VALUES($1,$2,$3,$4::jsonb,$5::jsonb,$6::jsonb,$7,$8,$9::jsonb,$10,$11,$12,$13::jsonb,$14,$15,$16,$17,$18,$19::jsonb,$20,$21)
		RETURNING id`,
			g.Name, g.Enabled, g.Position,
			marshalJSON(g.Domains), marshalJSON(nonNilStrings(g.ExcludeDomains)), marshalJSON(g.Geosite), g.Layer,
			g.NodeID, marshalJSON(g.NodeIDs), g.AllNodes,
			g.PoolIP, g.PoolAuto, marshalJSON(g.Ports), g.XrayOutbound,
			unixToTime(g.Created), unixToTime(g.Updated), g.StandbyNodeID, g.StandbyPoolIP, marshalJSON(g.StandbyPorts), g.WTTunnelID, g.WTFailOpen,
		).Scan(&g.ID)
		return uniq(err, "a group with this name exists")
	}

	_, err := d.Pool.Exec(ctx, `UPDATE groups SET
		name=$1,enabled=$2,position=$3,domains=$4::jsonb,exclude_domains=$5::jsonb,geosite=$6::jsonb,layer=$7,
		node_id=$8,node_ids=$9::jsonb,all_nodes=$10,pool_ip=$11,pool_auto=$12,
		ports=$13::jsonb,xray_outbound=$14,updated=$15,standby_node_id=$17,standby_pool_ip=$18,standby_ports=$19::jsonb,wt_tunnel_id=$20,wt_fail_open=$21
		WHERE id=$16`,
		g.Name, g.Enabled, g.Position,
		marshalJSON(g.Domains), marshalJSON(nonNilStrings(g.ExcludeDomains)), marshalJSON(g.Geosite), g.Layer,
		g.NodeID, marshalJSON(g.NodeIDs), g.AllNodes,
		g.PoolIP, g.PoolAuto, marshalJSON(g.Ports), g.XrayOutbound,
		unixToTime(g.Updated), g.ID, g.StandbyNodeID, g.StandbyPoolIP, marshalJSON(g.StandbyPorts), g.WTTunnelID, g.WTFailOpen,
	)
	return uniq(err, "a group with this name exists")
}

// ReorderGroups updates group positions in a single round-trip according to the order of ids.
func (d *DB) ReorderGroups(ids []int64) error {
	if len(ids) == 0 {
		return nil
	}
	positions := make([]int32, len(ids))
	for i := range ids {
		positions[i] = int32(i + 1)
	}
	ctx, cancel := d.queryCtx()
	defer cancel()

	_, err := d.Pool.Exec(ctx, `UPDATE groups AS g
		SET position = u.pos
		FROM UNNEST($1::bigint[], $2::int[]) AS u(id, pos)
		WHERE g.id = u.id`, ids, positions)
	return err
}

func (d *DB) DeleteGroup(id int64) error {
	ctx, cancel := d.queryCtx()
	defer cancel()

	_, err := d.Pool.Exec(ctx, `DELETE FROM groups WHERE id = $1`, id)
	return err
}

// DeleteGroupAndCleanupClients deletes the group and removes its ID from every
// client's group_ids array in a single database transaction. It returns
// ErrNotFound if no group with the given ID exists, or the count of updated
// client rows on success.
func (d *DB) DeleteGroupAndCleanupClients(groupID int64) (int, error) {
	ctx, cancel := d.queryCtx()
	defer cancel()

	var updatedClients int
	err := RetryTx(ctx, d.Pool, 3, func(tx pgx.Tx) error {
		updatedClients = 0
		tag, err := tx.Exec(ctx, `DELETE FROM groups WHERE id = $1`, groupID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		ctag, err := tx.Exec(ctx, `
			UPDATE clients
			SET group_ids = COALESCE(
				(SELECT jsonb_agg(elem ORDER BY ord)
				 FROM jsonb_array_elements(group_ids) WITH ORDINALITY AS t(elem, ord)
				 WHERE elem <> to_jsonb($1::bigint)),
				'[]'::jsonb
			)
			WHERE jsonb_typeof(group_ids) = 'array'
			  AND group_ids @> jsonb_build_array($1::bigint)
		`, groupID)
		if err != nil {
			return err
		}
		updatedClients = int(ctag.RowsAffected())
		return nil
	})
	if err != nil {
		return 0, err
	}
	return updatedClients, nil
}

// ---- clients ----

const clientCols = `id,name,enabled,status,on_hold_days,first_seen_at,next_plan,owner_id,ips,all_groups,group_ids,limit_gb,speed_mbps,reset,expires,used_bytes,period_start,auth_key,auth_ip,max_devices,created`

func scanClient(sc interface{ Scan(...any) error }) (*Client, error) {
	var c Client
	var ips, grp, nextPlan []byte
	var firstSeen, periodStart *time.Time
	var created time.Time
	if err := sc.Scan(
		&c.ID, &c.Name, &c.Enabled, &c.Status, &c.OnHoldDays, &firstSeen, &nextPlan, &c.OwnerID,
		&ips, &c.AllGroups, &grp,
		&c.LimitGB, &c.SpeedMbps, &c.Reset, &c.Expires,
		&c.UsedBytes, &periodStart, &c.AuthKey, &c.AuthIP, &c.MaxDevices, &created,
	); err != nil {
		return nil, err
	}
	if c.Status == "" {
		if c.Enabled {
			c.Status = "active"
		} else {
			c.Status = "disabled"
		}
	}
	c.FirstSeenAt = nullTimeToUnix(firstSeen)
	c.PeriodStart = nullTimeToUnix(periodStart)
	c.Created = created.Unix()
	if len(nextPlan) > 0 && string(nextPlan) != "null" {
		var np NextPlan
		unmarshalJSON(nextPlan, &np)
		if np.Groups == nil {
			np.Groups = []int64{}
		}
		c.NextPlan = &np
	}
	unmarshalJSON(ips, &c.IPs)
	unmarshalJSON(grp, &c.Groups)
	if c.IPs == nil {
		c.IPs = []string{}
	}
	if c.Groups == nil {
		c.Groups = []int64{}
	}
	return &c, nil
}

func marshalNullableNextPlan(np *NextPlan) *string {
	if np == nil {
		return nil
	}
	cp := *np
	if cp.Groups == nil {
		cp.Groups = []int64{}
	}
	s := marshalJSON(cp)
	return &s
}

func normalizeClientStatus(c *Client) {
	switch c.Status {
	case "active", "on_hold", "disabled", "expired", "limited":
	default:
		if c.Enabled {
			c.Status = "active"
		} else {
			c.Status = "disabled"
		}
	}
	if !c.Enabled {
		c.Status = "disabled"
	} else if c.Status == "disabled" {
		c.Status = "active"
	}
}

func (d *DB) Clients() ([]*Client, error) {
	ctx, cancel := d.queryCtx()
	defer cancel()

	rows, err := d.Pool.Query(ctx, `SELECT `+clientCols+` FROM clients ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Client
	for rows.Next() {
		c, err := scanClient(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (d *DB) Client(id int64) (*Client, error) {
	ctx, cancel := d.queryCtx()
	defer cancel()

	c, err := scanClient(d.Pool.QueryRow(ctx, `SELECT `+clientCols+` FROM clients WHERE id = $1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return c, err
}

func (d *DB) SaveClient(c *Client) error {
	ctx, cancel := d.queryCtx()
	defer cancel()
	return d.BulkSaveClients(ctx, []*Client{c})
}

// ClientByAuthKey looks up a client by its self-registration key.
func (d *DB) ClientByAuthKey(key string) (*Client, error) {
	if key == "" {
		return nil, ErrNotFound
	}
	ctx, cancel := d.queryCtx()
	defer cancel()

	c, err := scanClient(d.Pool.QueryRow(ctx, `SELECT `+clientCols+` FROM clients WHERE auth_key = $1`, key))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return c, err
}

// SetClientAuthKey updates a client's self-registration key.
func (d *DB) SetClientAuthKey(id int64, key string) error {
	ctx, cancel := d.queryCtx()
	defer cancel()

	_, err := d.Pool.Exec(ctx, `UPDATE clients SET auth_key = $1 WHERE id = $2`, key, id)
	return err
}

// SetClientAuthIP updates a client's IP list and last self-registered IP.
func (d *DB) SetClientAuthIP(id int64, ips []string, authIP string) error {
	normIPs, err := normalizeClientIPs(ips)
	if err != nil {
		return err
	}
	if s := strings.TrimSpace(authIP); s != "" {
		a, parseErr := netip.ParseAddr(s)
		if parseErr != nil {
			return fmt.Errorf("invalid auth IP: %s", authIP)
		}
		authIP = a.Unmap().String()
	} else {
		authIP = ""
	}
	ctx, cancel := d.queryCtx()
	defer cancel()

	_, err = d.Pool.Exec(ctx, `UPDATE clients SET ips = $1::jsonb, auth_ip = $2 WHERE id = $3`, marshalJSON(normIPs), authIP, id)
	return clientWriteError(err)
}

// TransferClientAuthIP atomically registers ipStr as toID's dynamic auth_ip (Last-Writer-Wins).
// When another client holds ipStr as dynamic auth_ip, it removes ipStr from that client's dynamic
// auth_ip and IPs inside the same PostgreSQL transaction (locking rows in sorted ID order).
// Static IPs and CIDRs owned by another client are protected by client_networks and return ErrAddressConflict.
// No TTL or expiration is applied to auth_ip.
func (d *DB) TransferClientAuthIP(ctx context.Context, fromID, toID int64, ipStr string) (target *Client, prev *Client, err error) {
	if toID <= 0 {
		return nil, nil, ErrNotFound
	}
	ipAddr, parseErr := netip.ParseAddr(strings.TrimSpace(ipStr))
	if parseErr != nil {
		return nil, nil, fmt.Errorf("invalid IP address: %s", ipStr)
	}
	ipAddr = ipAddr.Unmap()
	ipStr = ipAddr.String()
	if ctx == nil {
		var cancel context.CancelFunc
		ctx, cancel = d.queryCtx()
		defer cancel()
	}
	err = RetryTx(ctx, d.Pool, 3, func(tx pgx.Tx) error {
		target, prev = nil, nil
		// The index is a hint. Re-read the current dynamic owner after waiting.
		if _, e := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 1))`, ipStr); e != nil {
			return e
		}
		var ownerID int64
		if e := tx.QueryRow(ctx, `SELECT COALESCE((SELECT id FROM clients WHERE auth_ip=$1 AND auth_ip<>'' LIMIT 1),0)`, ipStr).Scan(&ownerID); e != nil {
			return e
		}
		ids := []int64{toID, ownerID}
		rows, err := tx.Query(ctx, `SELECT `+clientCols+` FROM clients WHERE id = ANY($1) ORDER BY id FOR UPDATE`, ids)
		if err != nil {
			return err
		}
		locked := make(map[int64]*Client, len(ids))
		for rows.Next() {
			c, err := scanClient(rows)
			if err != nil {
				rows.Close()
				return err
			}
			locked[c.ID] = c
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()

		dst := locked[toID]
		if dst == nil {
			return ErrNotFound
		}

		// Remove dynamic auth_ip from previous owner if it still holds ipStr as dynamic auth_ip.
		if ownerID > 0 && ownerID != toID {
			if src := locked[ownerID]; src != nil && src.AuthIP == ipStr {
				nextSrcIPs := make([]string, 0, len(src.IPs))
				removed := false
				for _, existing := range src.IPs {
					if !removed && sameSingleIP(existing, ipAddr) {
						removed = true
						continue
					}
					nextSrcIPs = append(nextSrcIPs, existing)
				}
				src.IPs = nextSrcIPs
				src.AuthIP = ""
				if _, err := tx.Exec(ctx, `UPDATE clients SET ips = $1::jsonb, auth_ip = '' WHERE id = $2`, marshalJSON(src.IPs), src.ID); err != nil {
					return err
				}
				prev = src
			}
		}

		// Replace dst's previous dynamic auth_ip while preserving any static admin IPs/CIDRs.
		var dstAuthAddr netip.Addr
		dstHasAuth := false
		if s := strings.TrimSpace(dst.AuthIP); s != "" {
			if a, err := netip.ParseAddr(s); err == nil {
				dstAuthAddr = a.Unmap()
				dstHasAuth = true
			}
		}
		nextDstIPs := make([]string, 0, len(dst.IPs)+1)
		alreadyDynamic := false
		coveredByStatic := false
		skippedOldDynamic := false
		for _, existing := range dst.IPs {
			isOldDynamic := dstHasAuth && !skippedOldDynamic && sameSingleIP(existing, dstAuthAddr)
			if isOldDynamic {
				skippedOldDynamic = true
				if dstAuthAddr != ipAddr {
					continue
				}
				alreadyDynamic = true
				nextDstIPs = append(nextDstIPs, existing)
				continue
			}
			if prefixCoversIP(existing, ipAddr) {
				coveredByStatic = true
			}
			nextDstIPs = append(nextDstIPs, existing)
		}
		if coveredByStatic {
			// ipStr is already covered by dst's static IP/CIDR; keep it static so it cannot be stolen via LWW.
			dst.AuthIP = ""
		} else {
			if !alreadyDynamic {
				nextDstIPs = append(nextDstIPs, ipStr)
			}
			dst.AuthIP = ipStr
		}
		dst.IPs = nextDstIPs
		if _, err := tx.Exec(ctx, `UPDATE clients SET ips = $1::jsonb, auth_ip = $2 WHERE id = $3`, marshalJSON(dst.IPs), dst.AuthIP, dst.ID); err != nil {
			return err
		}
		target = dst
		return nil
	})
	if err != nil {
		return nil, nil, clientWriteError(err)
	}
	return target, prev, nil
}

// AddClientUsage adds bytes to clients' usage counters in a single UNNEST round-trip.
func (d *DB) AddClientUsage(add map[int64]int64) error {
	if len(add) == 0 {
		return nil
	}
	ids := make([]int64, 0, len(add))
	deltas := make([]int64, 0, len(add))
	for id, delta := range add {
		if delta == 0 {
			continue
		}
		ids = append(ids, id)
		deltas = append(deltas, delta)
	}
	if len(ids) == 0 {
		return nil
	}

	ctx, cancel := d.queryCtx()
	defer cancel()

	return d.WithWritePermit(ctx, func(ctx context.Context) error {
		return RetryTx(ctx, d.Pool, 3, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `UPDATE clients AS c
				SET used_bytes = c.used_bytes + u.delta
				FROM UNNEST($1::bigint[], $2::bigint[]) AS u(id, delta)
				WHERE c.id = u.id`, ids, deltas)
			return err
		})
	})
}

// ResetClientUsage zeroes a client's counter and starts a new period.
func (d *DB) ResetClientUsage(id int64) error {
	ctx, cancel := d.queryCtx()
	defer cancel()

	_, err := d.Pool.Exec(ctx, `UPDATE clients
		SET used_bytes = 0, period_start = $1,
			status = CASE WHEN status = 'limited' AND enabled = TRUE THEN 'active' ELSE status END
		WHERE id = $2`, time.Now().UTC(), id)
	return err
}

// ActivateOnHoldClient atomically transitions an on_hold client to active on first activity.
func (d *DB) ActivateOnHoldClient(ctx context.Context, id int64, at time.Time) (*Client, bool, error) {
	at = at.UTC()
	var activated *Client
	err := d.WithWritePermit(ctx, func(ctx context.Context) error {
		return RetryTx(ctx, d.Pool, 3, func(tx pgx.Tx) error {
			c, err := scanClient(tx.QueryRow(ctx, `SELECT `+clientCols+` FROM clients WHERE id = $1 FOR UPDATE`, id))
			if errors.Is(err, pgx.ErrNoRows) {
				return nil
			}
			if err != nil {
				return err
			}
			if !c.Enabled || c.Status != "on_hold" {
				return nil
			}
			exp := c.Expires
			if c.OnHoldDays > 0 {
				exp = at.AddDate(0, 0, c.OnHoldDays).Format("2006-01-02")
			}
			row := tx.QueryRow(ctx, `UPDATE clients
				SET status = 'active',
					first_seen_at = COALESCE(first_seen_at, $1),
					period_start = $1,
					expires = $2
				WHERE id = $3
				RETURNING `+clientCols, at, exp, id)
			updated, err := scanClient(row)
			if err != nil {
				return err
			}
			activated = updated
			return nil
		})
	})
	return activated, activated != nil, err
}

// ApplyNextPlan atomically applies a client's queued next_plan, resetting usage and clearing next_plan.
func (d *DB) ApplyNextPlan(ctx context.Context, id int64, at time.Time) (*Client, bool, error) {
	at = at.UTC()
	var renewed *Client
	err := d.WithWritePermit(ctx, func(ctx context.Context) error {
		return RetryTx(ctx, d.Pool, 3, func(tx pgx.Tx) error {
			c, err := scanClient(tx.QueryRow(ctx, `SELECT `+clientCols+` FROM clients WHERE id = $1 FOR UPDATE`, id))
			if errors.Is(err, pgx.ErrNoRows) {
				return nil
			}
			if err != nil {
				return err
			}
			if c.NextPlan == nil || !c.Enabled || c.Status == "disabled" || c.Status == "on_hold" {
				return nil
			}
			overQuota := c.LimitGB > 0 && float64(c.UsedBytes) >= c.LimitGB*1e9
			isExpired := IsClientExpired(c.Expires, at)
			if !overQuota && !isExpired {
				return nil // an admin extended or reset the client meanwhile
			}
			np := c.NextPlan
			if c.OwnerID != nil {
				owner, oerr := scanAdmin(tx.QueryRow(ctx, `SELECT `+adminCols+` FROM admins WHERE id = $1 FOR NO KEY UPDATE`, *c.OwnerID))
				if oerr != nil && !errors.Is(oerr, pgx.ErrNoRows) {
					return oerr
				}
				if oerr == nil && !owner.IsSuperadmin() {
					allowed := map[int64]bool{}
					for _, g := range owner.AllowedGroupIDs {
						allowed[g] = true
					}
					ok := owner.Enabled && !np.AllGroups && len(np.Groups) > 0 && (owner.MaxTrafficGB <= 0 || np.LimitGB > 0)
					for _, g := range np.Groups {
						if !allowed[g] {
							ok = false
						}
					}
					if !ok {
						return nil // the owner may no longer hand out this plan: keep the client as it is
					}
				}
			}
			reset := np.Reset
			switch reset {
			case "never", "month", "week", "day":
			default:
				reset = "month"
			}
			maxDev := np.MaxDevices
			if maxDev <= 0 {
				maxDev = c.EffectiveMaxDevices()
			}
			exp := ""
			if np.DurationDays > 0 {
				exp = at.AddDate(0, 0, np.DurationDays).Format("2006-01-02")
			}
			groups := np.Groups
			if groups == nil {
				groups = []int64{}
			}
			row := tx.QueryRow(ctx, `UPDATE clients
				SET used_bytes = 0,
					period_start = $1,
					limit_gb = $2,
					speed_mbps = $3,
					reset = $4,
					all_groups = $5,
					group_ids = $6::jsonb,
					max_devices = $7,
					expires = $8,
					status = 'active',
					enabled = TRUE,
					next_plan = NULL
				WHERE id = $9
				RETURNING `+clientCols,
				at, np.LimitGB, np.SpeedMbps, reset, np.AllGroups, marshalJSON(groups), maxDev, exp, id)
			updated, err := scanClient(row)
			if err != nil {
				return err
			}
			renewed = updated
			return nil
		})
	})
	return renewed, renewed != nil, err
}

// SetClientStatus updates the persisted status column on a client.
func (d *DB) SetClientStatus(ctx context.Context, id int64, status string) error {
	_, err := d.Pool.Exec(ctx, `UPDATE clients SET status = $1 WHERE id = $2`, status, id)
	return err
}

// OwnerQuotaUsage returns a reseller's current client count, total allocated limit_gb, and total used_bytes.
func (d *DB) OwnerQuotaUsage(ctx context.Context, ownerID int64) (clientCount int, allocatedGB float64, usedBytes int64, err error) {
	err = d.Pool.QueryRow(ctx, `SELECT COUNT(*)::int, COALESCE(SUM(GREATEST(limit_gb, COALESCE((next_plan->>'limit_gb')::double precision, 0))), 0)::double precision, COALESCE(SUM(used_bytes), 0)::bigint
		FROM clients WHERE owner_id = $1`, ownerID).Scan(&clientCount, &allocatedGB, &usedBytes)
	return clientCount, allocatedGB, usedBytes, err
}

func (d *DB) DeleteClient(id int64) error {
	ctx, cancel := d.queryCtx()
	defer cancel()

	_, err := d.Pool.Exec(ctx, `DELETE FROM clients WHERE id = $1`, id)
	return err
}

// BulkSaveClients inserts or updates a batch of clients atomically in a single transaction.
func (d *DB) BulkSaveClients(ctx context.Context, clients []*Client) error {
	if len(clients) == 0 {
		return nil
	}
	origIDs := make([]int64, len(clients))
	for i, c := range clients {
		origIDs[i] = c.ID
		normIPs, err := normalizeClientIPs(c.IPs)
		if err != nil {
			return err
		}
		c.IPs = normIPs
		if c.Groups == nil {
			c.Groups = []int64{}
		}
		if c.MaxDevices <= 0 {
			c.MaxDevices = 3
		}
		normalizeClientStatus(c)
	}
	err := d.WithWritePermit(ctx, func(ctx context.Context) error {
		return RetryTx(ctx, d.Pool, 3, func(tx pgx.Tx) error {
			ts := now()
			for i, c := range clients {
				c.ID = origIDs[i]
				if c.ID == 0 {
					c.Created = ts
					if c.PeriodStart == 0 {
						c.PeriodStart = c.Created
					}
					err := tx.QueryRow(ctx, `INSERT INTO clients(
						name,enabled,status,on_hold_days,first_seen_at,next_plan,owner_id,
						ips,all_groups,group_ids,limit_gb,speed_mbps,reset,expires,
						used_bytes,period_start,auth_key,auth_ip,max_devices,created
					) VALUES($1,$2,$3,$4,$5,$6::jsonb,$7,$8::jsonb,$9,$10::jsonb,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20)
					RETURNING id`,
						c.Name, c.Enabled, c.Status, c.OnHoldDays, unixToNullTime(c.FirstSeenAt), marshalNullableNextPlan(c.NextPlan), c.OwnerID,
						marshalJSON(c.IPs), c.AllGroups, marshalJSON(c.Groups),
						c.LimitGB, c.SpeedMbps, c.Reset, c.Expires,
						c.UsedBytes, unixToNullTime(c.PeriodStart), c.AuthKey, c.AuthIP, c.MaxDevices, unixToTime(c.Created),
					).Scan(&c.ID)
					if err != nil {
						return uniq(err, "a client with this name exists")
					}
					continue
				}
				_, err := tx.Exec(ctx, `UPDATE clients SET
					name=$1,enabled=$2,status=$3,on_hold_days=$4,first_seen_at=$5,next_plan=$6::jsonb,owner_id=$7,
					ips=$8::jsonb,all_groups=$9,group_ids=$10::jsonb,
					limit_gb=$11,speed_mbps=$12,reset=$13,expires=$14,auth_key=$15,auth_ip=$16,max_devices=$17
					WHERE id=$18`,
					c.Name, c.Enabled, c.Status, c.OnHoldDays, unixToNullTime(c.FirstSeenAt), marshalNullableNextPlan(c.NextPlan), c.OwnerID,
					marshalJSON(c.IPs), c.AllGroups, marshalJSON(c.Groups),
					c.LimitGB, c.SpeedMbps, c.Reset, c.Expires, c.AuthKey, c.AuthIP, c.MaxDevices, c.ID,
				)
				if err != nil {
					return uniq(err, "a client with this name exists")
				}
			}
			return checkClientQuotas(ctx, tx, clients)
		})
	})
	if err != nil {
		for i, c := range clients {
			c.ID = origIDs[i]
		}
	}
	return clientWriteError(err)
}

// BulkDeleteClients deletes all clients in ids atomically in one transaction.
func (d *DB) BulkDeleteClients(ctx context.Context, ids []int64) error {
	if len(ids) == 0 {
		return nil
	}
	return d.WithWritePermit(ctx, func(ctx context.Context) error {
		return RetryTx(ctx, d.Pool, 3, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `DELETE FROM clients WHERE id = ANY($1::bigint[])`, ids)
			return err
		})
	})
}

// BulkResetClientUsage zeroes usage counters for all clients in ids atomically.
func (d *DB) BulkResetClientUsage(ctx context.Context, ids []int64) error {
	if len(ids) == 0 {
		return nil
	}
	return d.WithWritePermit(ctx, func(ctx context.Context) error {
		return RetryTx(ctx, d.Pool, 3, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `UPDATE clients
				SET used_bytes = 0, period_start = $1,
					status = CASE WHEN status = 'limited' AND enabled = TRUE THEN 'active' ELSE status END
				WHERE id = ANY($2::bigint[])`, time.Now().UTC(), ids)
			return err
		})
	})
}

// ClientStatusCounts returns the count of clients in each effective lifecycle status using one SQL query.
func (d *DB) ClientStatusCounts(ctx context.Context, at time.Time) (map[string]int, error) {
	counts := map[string]int{"active": 0, "on_hold": 0, "disabled": 0, "expired": 0, "limited": 0}
	today := at.UTC().Format(time.DateOnly)
	rows, err := d.Pool.Query(ctx, `SELECT
		CASE
			WHEN NOT enabled OR status = 'disabled' THEN 'disabled'
			WHEN status = 'on_hold' THEN 'on_hold'
			WHEN expires <> '' AND left(expires, 10) < $1 THEN 'expired'
			WHEN limit_gb > 0 AND used_bytes >= limit_gb * 1000000000 THEN 'limited'
			ELSE 'active'
		END AS eff_status,
		COUNT(*)::int
		FROM clients GROUP BY 1`, today)
	if err != nil {
		return counts, err
	}
	defer rows.Close()
	for rows.Next() {
		var st string
		var n int
		if err := rows.Scan(&st, &n); err != nil {
			return counts, err
		}
		counts[st] = n
	}
	return counts, rows.Err()
}

func uniq(err error, msg string) error {
	if err == nil {
		return nil
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		return errors.New(msg)
	}
	return err
}
