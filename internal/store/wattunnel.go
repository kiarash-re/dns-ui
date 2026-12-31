package store

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/wattunnel"
	"github.com/jackc/pgx/v5"
)

type NodeWTMgmtConfig struct {
	Enabled       bool            `json:"enabled,omitempty"`
	TunnelID      int64           `json:"tunnel_id,omitempty"`
	Carrier       string          `json:"carrier,omitempty"`
	Reverse       bool            `json:"reverse,omitempty"`
	TransportPort int             `json:"transport_port,omitempty"`
	PerLegPorts   map[string]int  `json:"per_leg_ports,omitempty"`
	LocalBindPort int             `json:"local_bind_port,omitempty"`
	MetricsPort   int             `json:"metrics_port,omitempty"`
	FallbackMode  string          `json:"fallback_mode,omitempty"`
	Advanced      json.RawMessage `json:"advanced,omitempty"`
	PSK           string          `json:"-"`
}

// Only the database representation includes the provisioning secret.
type storedWTMgmtConfig struct {
	NodeWTMgmtConfig
	Secret string `json:"psk,omitempty"`
}

type NodeWTMgmtState struct {
	Status         string          `json:"status,omitempty"`
	Active         bool            `json:"active,omitempty"`
	FallbackMode   string          `json:"fallback_mode,omitempty"`
	LastError      string          `json:"last_error,omitempty"`
	LastVerifiedAt int64           `json:"last_verified_at,omitempty"`
	LatencyMs      float64         `json:"latency_ms,omitempty"`
	Stages         []WTStageResult `json:"stages,omitempty"`
}

type WTStageResult struct {
	Stage      string `json:"stage"`
	Status     string `json:"status"`
	Message    string `json:"message,omitempty"`
	DurationMs int64  `json:"duration_ms,omitempty"`
}

const (
	WTExitModeManaged  = "managed"
	WTExitModeExternal = "external"
)

var wtHostLabel = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)

type WatTunnel struct {
	ID               int64                   `json:"id"`
	Name             string                  `json:"name"`
	Purpose          wattunnel.TunnelPurpose `json:"purpose"`
	Enabled          bool                    `json:"enabled"`
	EntryNodeID      int64                   `json:"entry_node_id"`
	ExitNodeID       int64                   `json:"exit_node_id"`
	ExitMode         string                  `json:"exit_mode"`
	ExternalEndpoint string                  `json:"external_endpoint,omitempty"`
	ExternalWGPub    string                  `json:"external_wg_pub,omitempty"`
	Carrier          string                  `json:"carrier"`
	ReverseMode      bool                    `json:"reverse_mode"`
	BondMode         string                  `json:"bond_mode"`
	Advanced         json.RawMessage         `json:"advanced"`
	TransportPort    int                     `json:"transport_port"`
	PerLegPorts      map[string]int          `json:"per_leg_ports,omitempty"`
	LocalBindPort    int                     `json:"local_bind_port"`
	MetricsPort      int                     `json:"metrics_port"`
	PSK              string                  `json:"-"`
	HasPSK           bool                    `json:"has_psk"`
	WGEnabled        bool                    `json:"wg_enabled"`
	WGIface          string                  `json:"wg_iface"`
	WGSubnet         string                  `json:"wg_subnet"`
	WGEntryIP        string                  `json:"wg_entry_ip"`
	WGExitIP         string                  `json:"wg_exit_ip"`
	IPv6Enabled      bool                    `json:"ipv6_enabled"`
	IPv6Subnet       string                  `json:"ipv6_subnet,omitempty"`
	WGEntryIP6       string                  `json:"wg_entry_ip6,omitempty"`
	WGExitIP6        string                  `json:"wg_exit_ip6,omitempty"`
	WGEntryPub       string                  `json:"wg_entry_pub"`
	WGExitPub        string                  `json:"wg_exit_pub"`
	WGListenPort     int                     `json:"wg_listen_port"`
	WGMTU            int                     `json:"wg_mtu"`
	RouteTable       int                     `json:"route_table"`
	FWMark           uint32                  `json:"fwmark"`
	RouteSlot        int                     `json:"route_slot"`
	DesiredRev       int64                   `json:"desired_rev"`
	AppliedEntryRev  int64                   `json:"applied_entry_rev"`
	AppliedExitRev   int64                   `json:"applied_exit_rev"`
	DeployStatus     string                  `json:"deploy_status"`
	DeployStages     []WTStageResult         `json:"deploy_stages"`
	LastError        string                  `json:"last_error"`
	HealthState      json.RawMessage         `json:"health_state"`
	StatsSnapshot    json.RawMessage         `json:"stats_snapshot"`
	CreatedAt        time.Time               `json:"created_at"`
	UpdatedAt        time.Time               `json:"updated_at"`
}

func (t WatTunnel) IsExternalExit() bool {
	return strings.EqualFold(strings.TrimSpace(t.ExitMode), WTExitModeExternal)
}

func (t WatTunnel) EffectiveExitWGPub() string {
	if t.IsExternalExit() && strings.TrimSpace(t.ExternalWGPub) != "" {
		return strings.TrimSpace(t.ExternalWGPub)
	}
	return strings.TrimSpace(t.WGExitPub)
}

// ValidateExternalEndpoint validates an external WatTunnel host:port endpoint
// without spaces, control characters, or unsafe config scalars.
func ValidateExternalEndpoint(endpoint string) error {
	if endpoint == "" {
		return errors.New("external WatTunnel endpoint is required")
	}
	if err := wattunnel.SanitizeScalar(endpoint); err != nil {
		return errors.New("external WatTunnel endpoint contains unsafe characters")
	}
	host, portStr, err := net.SplitHostPort(endpoint)
	if err != nil || host == "" || portStr == "" || portStr[0] == '0' {
		return errors.New("external WatTunnel endpoint must be host:port")
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || port == 0 {
		return errors.New("external WatTunnel endpoint port must be between 1 and 65535")
	}
	if net.ParseIP(host) == nil {
		if len(host) > 253 || strings.Trim(host, ".0123456789") == "" {
			return errors.New("external WatTunnel endpoint host is invalid")
		}
		for _, label := range strings.Split(strings.TrimSuffix(host, "."), ".") {
			if !wtHostLabel.MatchString(label) {
				return errors.New("external WatTunnel endpoint host is invalid")
			}
		}
	}
	return nil
}

// AllocateTunnelSubnetIPv6 derives a deterministic ULA /126 subnet from tunnel ID:
// fd14:214:<hex-id>::/126 with exit ::1 and entry ::2.
func AllocateTunnelSubnetIPv6(tunnelID int64) (cidr, entryIP6, exitIP6 string, err error) {
	if tunnelID < 1 || tunnelID > 65535 {
		return "", "", "", errors.New("WatTunnel tunnel ID must be 1..65535 for automatic IPv6 addressing")
	}
	var raw [16]byte
	raw[0], raw[1], raw[2], raw[3] = 0xfd, 0x14, 0x02, 0x14
	raw[4], raw[5] = byte(tunnelID>>8), byte(tunnelID)
	base := netip.AddrFrom16(raw)
	return netip.PrefixFrom(base, 126).String(), base.Next().Next().String(), base.Next().String(), nil
}

// ValidateTunnelSubnetIPv6 validates an explicit ULA IPv6 subnet and optional entry/exit endpoints.
// When entryIP6 and exitIP6 are both empty, ::2 (entry) and ::1 (exit) are derived from the prefix.
func ValidateTunnelSubnetIPv6(cidr, entryIP6, exitIP6 string) (normCIDR, normEntry, normExit string, err error) {
	p, err := netip.ParsePrefix(strings.TrimSpace(cidr))
	if err != nil || !p.Addr().Is6() || p.Addr().Is4In6() || p != p.Masked() {
		return "", "", "", errors.New("IPv6 tunnel subnet must be a canonical IPv6 CIDR")
	}
	raw := p.Addr().As16()
	if raw[0]&0xfe != 0xfc {
		return "", "", "", errors.New("IPv6 tunnel subnet must be within ULA fc00::/7")
	}
	if p.Bits() < 112 || p.Bits() > 126 {
		return "", "", "", errors.New("IPv6 tunnel subnet prefix length must be between /112 and /126")
	}
	entryStr, exitStr := strings.TrimSpace(entryIP6), strings.TrimSpace(exitIP6)
	if entryStr == "" && exitStr == "" {
		return p.String(), p.Addr().Next().Next().String(), p.Addr().Next().String(), nil
	}
	entry, e1 := netip.ParseAddr(entryStr)
	exit, e2 := netip.ParseAddr(exitStr)
	if e1 != nil || e2 != nil || !entry.Is6() || entry.Is4In6() || entry.Zone() != "" || !exit.Is6() || exit.Is4In6() || exit.Zone() != "" ||
		entry == exit || !p.Contains(entry) || !p.Contains(exit) || entry == p.Addr() || exit == p.Addr() {
		return "", "", "", errors.New("IPv6 tunnel endpoints must be distinct host addresses within the specified ULA subnet")
	}
	return p.String(), entry.String(), exit.String(), nil
}

type WatTunnelEvent struct {
	ID       int64           `json:"id"`
	TunnelID int64           `json:"tunnel_id"`
	TS       time.Time       `json:"ts"`
	Level    string          `json:"level"`
	Action   string          `json:"action"`
	Message  string          `json:"message"`
	Detail   json.RawMessage `json:"detail"`
}

func wtObject(raw json.RawMessage) json.RawMessage {
	if len(raw) == 0 || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return json.RawMessage("{}")
	}
	return raw
}

func validateWTOptions(carrier string, reverse bool, advanced json.RawMessage, ports ...int) error {
	if carrier != "" && carrier != "auto" {
		if err := wattunnel.ValidateCarrierExpr(carrier, reverse); err != nil {
			return err
		}
	}
	for _, port := range ports {
		if port < 0 || port > 65535 {
			return errors.New("WatTunnel ports must be between 0 and 65535")
		}
	}
	if len(advanced) > 0 {
		var options map[string]json.RawMessage
		if err := json.Unmarshal(advanced, &options); err != nil {
			return errors.New("WatTunnel advanced options must be a JSON object")
		}
		for key := range options {
			if strings.EqualFold(key, "psk") || strings.EqualFold(key, "key") {
				return errors.New("WatTunnel secrets must be supplied separately from advanced options")
			}
		}
	}
	return nil
}

func (c NodeWTMgmtConfig) Validate() error {
	if c.TunnelID < 0 {
		return errors.New("invalid management tunnel ID")
	}
	switch c.FallbackMode {
	case "", MgmtModeDirect, MgmtModeXray:
	default:
		return errors.New("invalid WatTunnel fallback mode")
	}
	if err := c.PortConfig().ReservePorts(map[int]bool{}); err != nil {
		return err
	}
	return validateWTOptions(c.Carrier, c.Reverse, c.Advanced, c.TransportPort, c.LocalBindPort, c.MetricsPort)
}

func (c NodeWTMgmtConfig) PortConfig() WatTunnel {
	return WatTunnel{Carrier: c.Carrier, TransportPort: c.TransportPort, LocalBindPort: c.LocalBindPort, MetricsPort: c.MetricsPort, PerLegPorts: c.PerLegPorts}
}

func (t *WatTunnel) normalize() {
	t.Name = strings.TrimSpace(t.Name)
	if t.Purpose == "" {
		t.Purpose = wattunnel.PurposeEdgeTraffic
	}
	t.ExitMode = strings.ToLower(strings.TrimSpace(t.ExitMode))
	if t.ExitMode == "" {
		t.ExitMode = WTExitModeManaged
	}
	t.ExternalEndpoint = strings.TrimSpace(t.ExternalEndpoint)
	t.ExternalWGPub = strings.TrimSpace(t.ExternalWGPub)
	t.WGExitPub = strings.TrimSpace(t.WGExitPub)
	if t.ExitMode == WTExitModeExternal {
		if t.ExternalWGPub != "" && t.WGExitPub == "" {
			t.WGExitPub = t.ExternalWGPub
		} else if t.WGExitPub != "" && t.ExternalWGPub == "" {
			t.ExternalWGPub = t.WGExitPub
		}
	}
	t.IPv6Subnet = strings.TrimSpace(t.IPv6Subnet)
	t.WGEntryIP6 = strings.TrimSpace(t.WGEntryIP6)
	t.WGExitIP6 = strings.TrimSpace(t.WGExitIP6)
	if t.IPv6Subnet != "" {
		if c, en, ex, err := ValidateTunnelSubnetIPv6(t.IPv6Subnet, t.WGEntryIP6, t.WGExitIP6); err == nil {
			t.IPv6Subnet, t.WGEntryIP6, t.WGExitIP6 = c, en, ex
		}
	}
	if t.Carrier == "" {
		t.Carrier = "auto"
	}
	if t.WGMTU == 0 {
		t.WGMTU = 1360
	}
	if t.DesiredRev == 0 {
		t.DesiredRev = 1
	}
	if t.DeployStatus == "" {
		t.DeployStatus = "pending"
	}
	if t.DeployStages == nil {
		t.DeployStages = []WTStageResult{}
	}
	if t.PerLegPorts == nil {
		t.PerLegPorts = map[string]int{}
	}
	t.Advanced = wtObject(t.Advanced)
	t.HealthState = wtObject(t.HealthState)
	t.StatsSnapshot = wtObject(t.StatsSnapshot)
}

func ValidateWTLegPorts(ports map[string]int) error {
	for id, port := range ports {
		if strings.TrimSpace(id) == "" || port < 1 || port > 65535 {
			return errors.New("WatTunnel leg ports require a leg name and a port between 1 and 65535")
		}
	}
	return nil
}

var ErrWTConflict = errors.New("WatTunnel conflict")

// ReservePorts validates an allocation against earlier rows in the same set.
// Unallocated scalar fields and legacy empty leg maps reserve nothing.
func (t WatTunnel) ReservePorts(used map[int]bool) error {
	if err := ValidateWTLegPorts(t.PerLegPorts); err != nil {
		return err
	}
	ports := []int{t.TransportPort, t.LocalBindPort, t.MetricsPort, t.WGListenPort}
	if len(t.PerLegPorts) != 0 {
		ids := wattunnel.BondPortIDs(t.Carrier)
		for id, port := range t.PerLegPorts {
			if !slices.Contains(ids, id) {
				return errors.New("WatTunnel leg port requires a port-bearing leg in the selected bond")
			}
			ports = append(ports, port)
		}
	}
	for _, port := range ports {
		if port == 0 {
			continue
		}
		if port < 0 || port > 65535 {
			return errors.New("invalid WatTunnel port")
		}
		if used[port] {
			return fmt.Errorf("%w: port %d already allocated", ErrWTConflict, port)
		}
		used[port] = true
	}
	return nil
}

func (t WatTunnel) Validate() error {
	if strings.TrimSpace(t.Name) == "" {
		return errors.New("WatTunnel name is required")
	}
	mode := strings.ToLower(strings.TrimSpace(t.ExitMode))
	if mode == "" {
		mode = WTExitModeManaged
	}
	switch mode {
	case WTExitModeManaged, WTExitModeExternal:
	default:
		return errors.New("WatTunnel exit_mode must be managed or external")
	}
	switch t.Purpose {
	case "", wattunnel.PurposeEdgeTraffic:
		if mode == WTExitModeExternal {
			if t.EntryNodeID <= 0 {
				return errors.New("external edge tunnel requires a positive entry node ID")
			}
			if t.ExitNodeID != 0 {
				return errors.New("external edge tunnel must have exit_node_id = 0")
			}
			if err := ValidateExternalEndpoint(t.ExternalEndpoint); err != nil {
				return err
			}
			extPub := strings.TrimSpace(t.ExternalWGPub)
			exitPub := strings.TrimSpace(t.WGExitPub)
			if extPub != "" && exitPub != "" && extPub != exitPub {
				return errors.New("external_wg_pub and wg_exit_pub must match")
			}
			pub := extPub
			if pub == "" {
				pub = exitPub
			}
			if pub != "" {
				if err := wattunnel.ValidateWGKey(pub); err != nil {
					return fmt.Errorf("invalid external WireGuard public key: %w", err)
				}
			} else if t.WGEnabled {
				return errors.New("external edge tunnel with WireGuard requires external_wg_pub")
			}
		} else {
			if t.EntryNodeID <= 0 || t.ExitNodeID <= 0 || t.EntryNodeID == t.ExitNodeID {
				return errors.New("edge tunnel requires distinct entry and exit nodes")
			}
		}
	case wattunnel.PurposeMgmt:
		if mode == WTExitModeExternal {
			return errors.New("management tunnels do not support external exit mode")
		}
		// The panel endpoint may be represented by node ID zero.
		if t.EntryNodeID < 0 || t.ExitNodeID < 0 || t.EntryNodeID == t.ExitNodeID {
			return errors.New("invalid management tunnel endpoints")
		}
	default:
		return errors.New("invalid WatTunnel purpose")
	}
	if strings.TrimSpace(t.IPv6Subnet) != "" || strings.TrimSpace(t.WGEntryIP6) != "" || strings.TrimSpace(t.WGExitIP6) != "" {
		if strings.TrimSpace(t.IPv6Subnet) == "" {
			return errors.New("IPv6 tunnel endpoints require ipv6_subnet")
		}
		if _, _, _, err := ValidateTunnelSubnetIPv6(t.IPv6Subnet, t.WGEntryIP6, t.WGExitIP6); err != nil {
			return err
		}
	}
	if t.RouteSlot < 0 || t.RouteSlot > wattunnel.MaxTunnelSlots {
		return errors.New("invalid WatTunnel route slot")
	}
	if t.WGMTU < 0 || t.WGMTU > 65535 || t.DesiredRev < 0 || t.AppliedEntryRev < 0 || t.AppliedExitRev < 0 {
		return errors.New("invalid WatTunnel MTU or revision")
	}
	if err := t.ReservePorts(map[int]bool{}); err != nil {
		return err
	}
	return validateWTOptions(t.Carrier, t.ReverseMode, t.Advanced, t.TransportPort, t.LocalBindPort, t.MetricsPort, t.WGListenPort)
}

const wtFields = `name,purpose,enabled,entry_node_id,exit_node_id,carrier,reverse_mode,bond_mode,advanced,
	transport_port,local_bind_port,metrics_port,psk,wg_enabled,wg_iface,wg_subnet,wg_entry_ip,wg_exit_ip,
	wg_entry_pub,wg_exit_pub,wg_listen_port,wg_mtu,route_table,fwmark,route_slot,desired_rev,
	applied_entry_rev,applied_exit_rev,deploy_status,deploy_stages,last_error,health_state,stats_snapshot,per_leg_ports,
	exit_mode,external_endpoint,external_wg_pub,ipv6_enabled,ipv6_subnet,wg_entry_ip6,wg_exit_ip6`

const wtSelect = `SELECT id,` + wtFields + `,created_at,updated_at FROM wattunnel_tunnels`

func scanWatTunnel(row pgx.Row) (*WatTunnel, error) {
	var t WatTunnel
	err := row.Scan(&t.ID, &t.Name, &t.Purpose, &t.Enabled, &t.EntryNodeID, &t.ExitNodeID, &t.Carrier, &t.ReverseMode, &t.BondMode, &t.Advanced,
		&t.TransportPort, &t.LocalBindPort, &t.MetricsPort, &t.PSK, &t.WGEnabled, &t.WGIface, &t.WGSubnet, &t.WGEntryIP, &t.WGExitIP,
		&t.WGEntryPub, &t.WGExitPub, &t.WGListenPort, &t.WGMTU, &t.RouteTable, &t.FWMark, &t.RouteSlot, &t.DesiredRev,
		&t.AppliedEntryRev, &t.AppliedExitRev, &t.DeployStatus, &t.DeployStages, &t.LastError, &t.HealthState, &t.StatsSnapshot,
		&t.PerLegPorts, &t.ExitMode, &t.ExternalEndpoint, &t.ExternalWGPub, &t.IPv6Enabled, &t.IPv6Subnet, &t.WGEntryIP6, &t.WGExitIP6,
		&t.CreatedAt, &t.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if t.ExitMode == "" {
		t.ExitMode = WTExitModeManaged
	}
	t.HasPSK = t.PSK != ""
	return &t, nil
}

func (d *DB) ListWatTunnels(ctx context.Context) ([]WatTunnel, error) {
	rows, err := d.Pool.Query(ctx, wtSelect+` ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []WatTunnel{}
	for rows.Next() {
		t, err := scanWatTunnel(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *t)
	}
	return out, rows.Err()
}

func (d *DB) GetWatTunnel(ctx context.Context, id int64) (*WatTunnel, error) {
	return scanWatTunnel(d.Pool.QueryRow(ctx, wtSelect+` WHERE id=$1`, id))
}

func (d *DB) GetWatTunnelByName(ctx context.Context, name string) (*WatTunnel, error) {
	return scanWatTunnel(d.Pool.QueryRow(ctx, wtSelect+` WHERE name=$1`, name))
}

func (d *DB) SaveWatTunnel(ctx context.Context, t *WatTunnel) (int64, error) {
	if t == nil {
		return 0, errors.New("missing WatTunnel")
	}
	t.normalize()
	if err := t.Validate(); err != nil {
		return 0, err
	}
	if t.ID != 0 && t.IPv6Enabled && t.IPv6Subnet == "" {
		cidr, entry6, exit6, err := AllocateTunnelSubnetIPv6(t.ID)
		if err != nil {
			return 0, err
		}
		t.IPv6Subnet, t.WGEntryIP6, t.WGExitIP6 = cidr, entry6, exit6
	}
	args := []any{t.Name, string(t.Purpose), t.Enabled, t.EntryNodeID, t.ExitNodeID, t.Carrier, t.ReverseMode, t.BondMode, string(t.Advanced),
		t.TransportPort, t.LocalBindPort, t.MetricsPort, t.PSK, t.WGEnabled, t.WGIface, t.WGSubnet, t.WGEntryIP, t.WGExitIP,
		t.WGEntryPub, t.WGExitPub, t.WGListenPort, t.WGMTU, t.RouteTable, t.FWMark, t.RouteSlot, t.DesiredRev,
		t.AppliedEntryRev, t.AppliedExitRev, t.DeployStatus, marshalJSON(t.DeployStages), t.LastError, string(t.HealthState), string(t.StatsSnapshot), marshalJSON(t.PerLegPorts),
		t.ExitMode, t.ExternalEndpoint, t.ExternalWGPub, t.IPv6Enabled, t.IPv6Subnet, t.WGEntryIP6, t.WGExitIP6}
	const beforeKey = `($1,$2,$3,$4,$5,$6,$7,$8,$9::jsonb,$10,$11,$12,`
	const afterKey = `,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25,$26,$27,$28,$29,$30::jsonb,$31,$32::jsonb,$33::jsonb,$34::jsonb,$35,$36,$37,$38,$39,$40,$41)`
	query := `INSERT INTO wattunnel_tunnels (` + wtFields + `) VALUES ` + beforeKey + `$13` + afterKey
	if t.ID != 0 {
		// A redacted API round trip must not clear an existing key.
		query = `UPDATE wattunnel_tunnels SET (` + wtFields + `)=` + beforeKey + `COALESCE(NULLIF($13,''),psk)` + afterKey + `,updated_at=now() WHERE id=$42`
		args = append(args, t.ID)
	}
	// Serialize the check and write so concurrent disabled edits cannot claim
	// the same port. Runtime reads can continue during this short transaction.
	tx, err := d.Pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(ctx)
	if _, err = tx.Exec(ctx, "LOCK TABLE wattunnel_tunnels IN SHARE ROW EXCLUSIVE MODE"); err != nil {
		return 0, err
	}
	used, err := reservedWTPorts(ctx, tx, t.ID)
	if err != nil {
		return 0, err
	}
	if err = t.ReservePorts(used); err != nil {
		return 0, err
	}
	err = tx.QueryRow(ctx, query+` RETURNING id,created_at,updated_at,psk`, args...).Scan(&t.ID, &t.CreatedAt, &t.UpdatedAt, &t.PSK)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, ErrNotFound
	}
	if err != nil {
		return 0, uniq(err, "a WatTunnel with this name exists")
	}
	if t.IPv6Enabled && t.IPv6Subnet == "" {
		cidr, entry6, exit6, err := AllocateTunnelSubnetIPv6(t.ID)
		if err != nil {
			return 0, err
		}
		if _, err := tx.Exec(ctx, `UPDATE wattunnel_tunnels SET ipv6_subnet=$2, wg_entry_ip6=$3, wg_exit_ip6=$4 WHERE id=$1`, t.ID, cidr, entry6, exit6); err != nil {
			return 0, err
		}
		t.IPv6Subnet, t.WGEntryIP6, t.WGExitIP6 = cidr, entry6, exit6
	}
	if err = tx.Commit(ctx); err != nil {
		return 0, err
	}
	t.HasPSK = t.PSK != ""
	return t.ID, nil
}

func (d *DB) UpdateWatTunnelRuntime(ctx context.Context, id int64, status string, stages []WTStageResult, lastErr string, appliedEntryRev, appliedExitRev int64, healthJSON, statsJSON []byte) error {
	if stages == nil {
		stages = []WTStageResult{}
	}
	tag, err := d.Pool.Exec(ctx, `UPDATE wattunnel_tunnels SET deploy_status=$2,deploy_stages=$3::jsonb,
		last_error=$4,applied_entry_rev=$5,applied_exit_rev=$6,
		health_state=COALESCE(NULLIF($7,'')::jsonb,health_state),
		stats_snapshot=COALESCE(NULLIF($8,'')::jsonb,stats_snapshot),updated_at=now() WHERE id=$1`,
		id, status, marshalJSON(stages), lastErr, appliedEntryRev, appliedExitRev, string(healthJSON), string(statsJSON))
	if err == nil && tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return err
}

func (d *DB) DeleteWatTunnel(ctx context.Context, id int64) error {
	tag, err := d.Pool.Exec(ctx, `DELETE FROM wattunnel_tunnels WHERE id=$1`, id)
	if err == nil && tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return err
}

func (d *DB) AddWatTunnelEvent(ctx context.Context, ev WatTunnelEvent) error {
	if ev.Level == "" {
		ev.Level = "info"
	}
	if ev.TS.IsZero() {
		ev.TS = time.Now()
	}
	_, err := d.Pool.Exec(ctx, `INSERT INTO wattunnel_events(tunnel_id,ts,level,action,message,detail)
		VALUES($1,$2,$3,$4,$5,$6::jsonb)`, ev.TunnelID, ev.TS, ev.Level, ev.Action, ev.Message, string(wtObject(ev.Detail)))
	return err
}

func (d *DB) ListWatTunnelEvents(ctx context.Context, tunnelID int64, limit int) ([]WatTunnelEvent, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := d.Pool.Query(ctx, `SELECT id,tunnel_id,ts,level,action,message,detail FROM wattunnel_events
		WHERE ($1::bigint=0 OR tunnel_id=$1) ORDER BY ts DESC,id DESC LIMIT $2`, tunnelID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	events := []WatTunnelEvent{}
	for rows.Next() {
		var ev WatTunnelEvent
		if err := rows.Scan(&ev.ID, &ev.TunnelID, &ev.TS, &ev.Level, &ev.Action, &ev.Message, &ev.Detail); err != nil {
			return nil, err
		}
		events = append(events, ev)
	}
	return events, rows.Err()
}

func (d *DB) NextFreeRouteSlot(ctx context.Context, entryNodeID int64) (int, error) {
	var slot int
	err := d.Pool.QueryRow(ctx, `SELECT slot FROM generate_series(1,$2::int) slot
		WHERE NOT EXISTS (SELECT 1 FROM wattunnel_tunnels WHERE entry_node_id=$1 AND route_slot=slot)
		ORDER BY slot LIMIT 1`, entryNodeID, wattunnel.MaxTunnelSlots).Scan(&slot)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, fmt.Errorf("no free WatTunnel route slots on node %d", entryNodeID)
	}
	return slot, err
}

// NextFreeLocalPort checks saved allocations (including stopped tunnels) and
// live loopback listeners. The caller must bind the returned port before use.
func (d *DB) NextFreeLocalPort(ctx context.Context, basePort int) (int, error) {
	if basePort < 1 || basePort > 65535 {
		return 0, errors.New("invalid WatTunnel base port")
	}
	used, err := d.ReservedWTPorts(ctx, 0)
	if err != nil {
		return 0, err
	}
	for port := basePort; port <= 65535; port++ {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		if used[port] {
			continue
		}
		addr := fmt.Sprintf("127.0.0.1:%d", port)
		tcp, err := net.Listen("tcp4", addr)
		if err != nil {
			continue
		}
		tcp.Close()
		udp, err := net.ListenPacket("udp4", addr)
		if err == nil {
			udp.Close()
			return port, nil
		}
	}
	return 0, errors.New("no free WatTunnel loopback port")
}

// ReservedWTPorts excludes the candidate's previous revision. A management
// node's cached settings are a fallback when its tunnel row is missing.
func (d *DB) ReservedWTPorts(ctx context.Context, exceptID int64) (map[int]bool, error) {
	return reservedWTPorts(ctx, d.Pool, exceptID)
}

func reservedWTPorts(ctx context.Context, q interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}, exceptID int64) (map[int]bool, error) {
	rows, err := q.Query(ctx, `WITH allocations AS (
		SELECT transport_port, local_bind_port, metrics_port, wg_listen_port, per_leg_ports
		FROM wattunnel_tunnels WHERE id <> $1
		UNION ALL
		SELECT (mgmt_wt->>'transport_port')::int, (mgmt_wt->>'local_bind_port')::int,
			(mgmt_wt->>'metrics_port')::int, 0, mgmt_wt->'per_leg_ports'
		FROM nodes n WHERE mgmt_wt <> '{}'::jsonb AND NOT EXISTS (
			SELECT 1 FROM wattunnel_tunnels t WHERE t.id = (n.mgmt_wt->>'tunnel_id')::bigint
				AND t.purpose='mgmt' AND t.exit_node_id=n.id)
	)
	SELECT unnest(ARRAY[transport_port,local_bind_port,metrics_port,wg_listen_port]) FROM allocations
	UNION ALL SELECT leg.value::int FROM allocations
		CROSS JOIN LATERAL jsonb_each_text(NULLIF(per_leg_ports, 'null'::jsonb)) leg`, exceptID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	used := make(map[int]bool)
	for rows.Next() {
		var port *int
		if err := rows.Scan(&port); err != nil {
			return nil, err
		}
		if port != nil && *port != 0 {
			used[*port] = true
		}
	}
	return used, rows.Err()
}
