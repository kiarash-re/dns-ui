package store

import (
	"database/sql"
	"errors"
	"strings"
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
	ID           int64    `json:"id"`
	Name         string   `json:"name"`
	Enabled      bool     `json:"enabled"`
	Position     int      `json:"position"`
	Domains      []string `json:"domains"`
	Geosite      []string `json:"geosite"`
	Layer        string   `json:"layer"` // L7 or L4
	NodeID       int64    `json:"node_id"`
	NodeIDs      []int64  `json:"node_ids"`
	AllNodes     bool     `json:"all_nodes"`
	PoolIP       string   `json:"pool_ip"`
	PoolAuto     bool     `json:"pool_auto"`
	Ports        []Port   `json:"ports"`
	XrayOutbound string   `json:"xray_outbound,omitempty"`
	Created      int64    `json:"created"`
	Updated      int64    `json:"updated"`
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
	ID          int64    `json:"id"`
	Name        string   `json:"name"`
	Local       bool     `json:"local"`
	Enabled     bool     `json:"enabled"`
	Addr        string   `json:"addr"`
	Addr6       string   `json:"addr6"`
	APIPort     int      `json:"api_port"`
	L7          bool     `json:"l7"`
	L4          bool     `json:"l4"`
	DNS         bool     `json:"dns"`
	Xray        bool     `json:"xray"`
	Drain       bool     `json:"drain"`
	Pool        []string `json:"pool"`
	CertSerial  string   `json:"-"`
	CertExpires int64    `json:"cert_expires"`
	JoinHash    string   `json:"-"`
	JoinExpires int64    `json:"join_expires"`
	Joined      bool     `json:"joined"`
	Info        NodeInfo `json:"info"`
	Created     int64    `json:"created"`
}

// Client is a whitelisted user (used only when the whitelist is on).
type Client struct {
	ID          int64    `json:"id"`
	Name        string   `json:"name"`
	Enabled     bool     `json:"enabled"`
	IPs         []string `json:"ips"`
	AllGroups   bool     `json:"all_groups"`
	Groups      []int64  `json:"groups"`
	LimitGB     float64  `json:"limit_gb"`
	SpeedMbps   float64  `json:"speed_mbps"`
	Reset       string   `json:"reset"` // never, month, week, day
	Expires     string   `json:"expires"`
	UsedBytes   int64    `json:"used_bytes"`
	PeriodStart int64    `json:"period_start"`
	AuthKey     string   `json:"auth_key,omitempty"`
	AuthIP      string   `json:"auth_ip,omitempty"`
	Created     int64    `json:"created"`
}

// ---- nodes ----

const nodeCols = `id,name,local,enabled,addr,addr6,api_port,l7,l4,dns,xray,drain,pool,cert_serial,cert_expires,join_hash,join_expires,joined,info,created`

func scanNode(sc interface{ Scan(...any) error }) (*Node, error) {
	var n Node
	var local, en, l7, l4, dnsFlag, xrayFlag, drainFlag, joined int
	var pool, info string
	if err := sc.Scan(&n.ID, &n.Name, &local, &en, &n.Addr, &n.Addr6, &n.APIPort, &l7, &l4, &dnsFlag, &xrayFlag, &drainFlag, &pool, &n.CertSerial, &n.CertExpires, &n.JoinHash, &n.JoinExpires, &joined, &info, &n.Created); err != nil {
		return nil, err
	}
	n.Local, n.Enabled, n.L7, n.L4, n.DNS, n.Xray, n.Drain, n.Joined = local == 1, en == 1, l7 == 1, l4 == 1, dnsFlag == 1, xrayFlag == 1, drainFlag == 1, joined == 1
	unjs(pool, &n.Pool)
	unjs(info, &n.Info)
	if n.Pool == nil {
		n.Pool = []string{}
	}
	return &n, nil
}

func (d *DB) Nodes() ([]*Node, error) {
	rows, err := d.R.Query(`SELECT ` + nodeCols + ` FROM nodes ORDER BY local DESC, id`)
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
	n, err := scanNode(d.R.QueryRow(`SELECT `+nodeCols+` FROM nodes WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return n, err
}

func (d *DB) LocalNode() (*Node, error) {
	n, err := scanNode(d.R.QueryRow(`SELECT ` + nodeCols + ` FROM nodes WHERE local=1`))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return n, err
}

func (d *DB) SaveNode(n *Node) error {
	if n.Pool == nil {
		n.Pool = []string{}
	}
	if n.ID == 0 {
		n.Created = now()
		res, err := d.W.Exec(`INSERT INTO nodes(name,local,enabled,addr,addr6,api_port,l7,l4,dns,xray,drain,pool,cert_serial,cert_expires,join_hash,join_expires,joined,info,created)
			VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, n.Name, b2i(n.Local), b2i(n.Enabled), n.Addr, n.Addr6, n.APIPort, b2i(n.L7), b2i(n.L4), b2i(n.DNS), b2i(n.Xray), b2i(n.Drain), js(n.Pool),
			n.CertSerial, n.CertExpires, n.JoinHash, n.JoinExpires, b2i(n.Joined), js(n.Info), n.Created)
		if err != nil {
			return uniq(err, "a node with this name exists")
		}
		n.ID, _ = res.LastInsertId()
		return nil
	}
	_, err := d.W.Exec(`UPDATE nodes SET name=?,enabled=?,addr=?,addr6=?,api_port=?,l7=?,l4=?,dns=?,xray=?,drain=?,pool=?,join_hash=?,join_expires=?,joined=?,info=? WHERE id=?`,
		n.Name, b2i(n.Enabled), n.Addr, n.Addr6, n.APIPort, b2i(n.L7), b2i(n.L4), b2i(n.DNS), b2i(n.Xray), b2i(n.Drain), js(n.Pool), n.JoinHash, n.JoinExpires, b2i(n.Joined), js(n.Info), n.ID)
	return uniq(err, "a node with this name exists")
}

// SetNodeCert records a node's new certificate. SaveNode leaves these columns alone, so a
// renewal is never undone by a save of an older copy of the node.
func (d *DB) SetNodeCert(id int64, serial string, expires int64) error {
	_, err := d.W.Exec(`UPDATE nodes SET cert_serial=?, cert_expires=? WHERE id=?`, serial, expires, id)
	return err
}

// SetNodeInfo stores what a node reported without touching its settings.
func (d *DB) SetNodeInfo(id int64, info NodeInfo) error {
	_, err := d.W.Exec(`UPDATE nodes SET info=? WHERE id=?`, js(info), id)
	return err
}

func (d *DB) DeleteNode(id int64) error {
	groups, err := d.Groups()
	if err == nil {
		for _, g := range groups {
			if g.NodeID == id {
				return errors.New("move or delete the DNS groups that forward to this node first")
			}
			for _, nid := range g.NodeIDs {
				if nid == id {
					return errors.New("move or delete the DNS groups that forward to this node first")
				}
			}
		}
	}
	_, err = d.W.Exec(`DELETE FROM nodes WHERE id=? AND local=0`, id)
	return err
}

// ---- groups ----

const groupCols = `id,name,enabled,position,domains,geosite,layer,node_id,node_ids,all_nodes,pool_ip,pool_auto,ports,xray_outbound,created,updated`

func scanGroup(sc interface{ Scan(...any) error }) (*Group, error) {
	var g Group
	var en, auto, allNodes int
	var doms, geo, ports, nodeIDs string
	if err := sc.Scan(&g.ID, &g.Name, &en, &g.Position, &doms, &geo, &g.Layer, &g.NodeID, &nodeIDs, &allNodes, &g.PoolIP, &auto, &ports, &g.XrayOutbound, &g.Created, &g.Updated); err != nil {
		return nil, err
	}
	g.Enabled, g.PoolAuto, g.AllNodes = en == 1, auto == 1, allNodes == 1
	unjs(doms, &g.Domains)
	unjs(geo, &g.Geosite)
	unjs(ports, &g.Ports)
	unjs(nodeIDs, &g.NodeIDs)
	if g.Domains == nil {
		g.Domains = []string{}
	}
	if g.Geosite == nil {
		g.Geosite = []string{}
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
	rows, err := d.R.Query(`SELECT ` + groupCols + ` FROM groups ORDER BY position, id`)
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
	g, err := scanGroup(d.R.QueryRow(`SELECT `+groupCols+` FROM groups WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return g, err
}

func (d *DB) SaveGroup(g *Group) error {
	g.Updated = now()
	if g.NodeIDs == nil {
		g.NodeIDs = []int64{}
	}
	if g.ID == 0 {
		g.Created = g.Updated
		if g.Position == 0 {
			d.R.QueryRow(`SELECT COALESCE(MAX(position),0)+1 FROM groups`).Scan(&g.Position)
		}
		res, err := d.W.Exec(`INSERT INTO groups(name,enabled,position,domains,geosite,layer,node_id,node_ids,all_nodes,pool_ip,pool_auto,ports,xray_outbound,created,updated) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			g.Name, b2i(g.Enabled), g.Position, js(g.Domains), js(g.Geosite), g.Layer, g.NodeID, js(g.NodeIDs), b2i(g.AllNodes), g.PoolIP, b2i(g.PoolAuto), js(g.Ports), g.XrayOutbound, g.Created, g.Updated)
		if err != nil {
			return err
		}
		g.ID, _ = res.LastInsertId()
		return nil
	}
	_, err := d.W.Exec(`UPDATE groups SET name=?,enabled=?,position=?,domains=?,geosite=?,layer=?,node_id=?,node_ids=?,all_nodes=?,pool_ip=?,pool_auto=?,ports=?,xray_outbound=?,updated=? WHERE id=?`,
		g.Name, b2i(g.Enabled), g.Position, js(g.Domains), js(g.Geosite), g.Layer, g.NodeID, js(g.NodeIDs), b2i(g.AllNodes), g.PoolIP, b2i(g.PoolAuto), js(g.Ports), g.XrayOutbound, g.Updated, g.ID)
	return err
}

func (d *DB) DeleteGroup(id int64) error {
	_, err := d.W.Exec(`DELETE FROM groups WHERE id=?`, id)
	return err
}

// ---- clients ----

const clientCols = `id,name,enabled,ips,all_groups,group_ids,limit_gb,speed_mbps,reset,expires,used_bytes,period_start,auth_key,auth_ip,created`

func scanClient(sc interface{ Scan(...any) error }) (*Client, error) {
	var c Client
	var en, all int
	var ips, grp string
	if err := sc.Scan(&c.ID, &c.Name, &en, &ips, &all, &grp, &c.LimitGB, &c.SpeedMbps, &c.Reset, &c.Expires, &c.UsedBytes, &c.PeriodStart, &c.AuthKey, &c.AuthIP, &c.Created); err != nil {
		return nil, err
	}
	c.Enabled, c.AllGroups = en == 1, all == 1
	unjs(ips, &c.IPs)
	unjs(grp, &c.Groups)
	if c.IPs == nil {
		c.IPs = []string{}
	}
	if c.Groups == nil {
		c.Groups = []int64{}
	}
	return &c, nil
}

func (d *DB) Clients() ([]*Client, error) {
	rows, err := d.R.Query(`SELECT ` + clientCols + ` FROM clients ORDER BY id`)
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
	c, err := scanClient(d.R.QueryRow(`SELECT `+clientCols+` FROM clients WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return c, err
}

func (d *DB) SaveClient(c *Client) error {
	if c.ID == 0 {
		c.Created = now()
		if c.PeriodStart == 0 {
			c.PeriodStart = c.Created
		}
		res, err := d.W.Exec(`INSERT INTO clients(name,enabled,ips,all_groups,group_ids,limit_gb,speed_mbps,reset,expires,used_bytes,period_start,auth_key,auth_ip,created) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			c.Name, b2i(c.Enabled), js(c.IPs), b2i(c.AllGroups), js(c.Groups), c.LimitGB, c.SpeedMbps, c.Reset, c.Expires, c.UsedBytes, c.PeriodStart, c.AuthKey, c.AuthIP, c.Created)
		if err != nil {
			return err
		}
		c.ID, _ = res.LastInsertId()
		return nil
	}
	_, err := d.W.Exec(`UPDATE clients SET name=?,enabled=?,ips=?,all_groups=?,group_ids=?,limit_gb=?,speed_mbps=?,reset=?,expires=?,auth_key=?,auth_ip=? WHERE id=?`,
		c.Name, b2i(c.Enabled), js(c.IPs), b2i(c.AllGroups), js(c.Groups), c.LimitGB, c.SpeedMbps, c.Reset, c.Expires, c.AuthKey, c.AuthIP, c.ID)
	return err
}

// ClientByAuthKey looks up a client by its self-registration key.
func (d *DB) ClientByAuthKey(key string) (*Client, error) {
	if key == "" {
		return nil, ErrNotFound
	}
	c, err := scanClient(d.R.QueryRow(`SELECT `+clientCols+` FROM clients WHERE auth_key=?`, key))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return c, err
}

// SetClientAuthKey updates a client's self-registration key.
func (d *DB) SetClientAuthKey(id int64, key string) error {
	_, err := d.W.Exec(`UPDATE clients SET auth_key=? WHERE id=?`, key, id)
	return err
}

// SetClientAuthIP updates a client's IP list and last self-registered IP.
func (d *DB) SetClientAuthIP(id int64, ips []string, authIP string) error {
	_, err := d.W.Exec(`UPDATE clients SET ips=?, auth_ip=? WHERE id=?`, js(ips), authIP, id)
	return err
}

// AddClientUsage adds bytes to clients' usage counters.
func (d *DB) AddClientUsage(add map[int64]int64) error {
	if len(add) == 0 {
		return nil
	}
	tx, err := d.W.Begin()
	if err != nil {
		return err
	}
	for id, b := range add {
		if _, err := tx.Exec(`UPDATE clients SET used_bytes=used_bytes+? WHERE id=?`, b, id); err != nil {
			tx.Rollback()
			return err
		}
	}
	return tx.Commit()
}

// ResetClientUsage zeroes a client's counter and starts a new period.
func (d *DB) ResetClientUsage(id int64) error {
	_, err := d.W.Exec(`UPDATE clients SET used_bytes=0, period_start=? WHERE id=?`, now(), id)
	return err
}

func (d *DB) DeleteClient(id int64) error {
	_, err := d.W.Exec(`DELETE FROM clients WHERE id=?`, id)
	return err
}

func uniq(err error, msg string) error {
	if err != nil && strings.Contains(err.Error(), "UNIQUE") {
		return errors.New(msg)
	}
	return err
}
