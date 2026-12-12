package engine

import (
	"errors"
	"maps"
	"net/netip"
	"slices"
	"sort"
)

var ErrClientGeneration = errors.New("client configuration generation differs")

// ClientDelta carries the newest value for every change between two client revisions.
// The main config version identifies the node's routing and listener config.
type ClientDelta struct {
	Version      int64                `json:"version"`
	BaseRevision int64                `json:"base_revision"`
	Revision     int64                `json:"revision"`
	Upsert       map[int64]ClientConf `json:"upsert,omitempty"`
	Remove       map[int64]bool       `json:"remove,omitempty"`
	Throttle     map[string]int64     `json:"throttle,omitempty"` // 0 removes a rate limit
}

func MergeClientDeltas(older, newer ClientDelta) ClientDelta {
	if older.Revision == 0 || older.Version != newer.Version {
		return newer
	}
	out := ClientDelta{
		Version: newer.Version, BaseRevision: older.BaseRevision, Revision: newer.Revision,
		Upsert: maps.Clone(older.Upsert), Remove: maps.Clone(older.Remove), Throttle: maps.Clone(older.Throttle),
	}
	if out.Upsert == nil {
		out.Upsert = map[int64]ClientConf{}
	}
	if out.Remove == nil {
		out.Remove = map[int64]bool{}
	}
	if out.Throttle == nil {
		out.Throttle = map[string]int64{}
	}
	for id, c := range newer.Upsert {
		delete(out.Remove, id)
		out.Upsert[id] = c
	}
	for id := range newer.Remove {
		delete(out.Upsert, id)
		out.Remove[id] = true
	}
	maps.Copy(out.Throttle, newer.Throttle)
	return out
}

func (d ClientDelta) Apply(cfg Config) (Config, error) {
	if d.Version <= 0 || d.Version != cfg.Version || d.BaseRevision < 0 ||
		d.Revision <= d.BaseRevision || cfg.ClientRevision < d.BaseRevision {
		return cfg, ErrClientGeneration
	}
	if cfg.ClientRevision >= d.Revision {
		return cfg, nil // a duplicate or an out-of-order retry must not undo newer changes
	}
	for id, c := range d.Upsert {
		if id <= 0 || id != c.ID || d.Remove[id] {
			return cfg, errors.New("invalid client delta")
		}
	}
	for id := range d.Remove {
		if id <= 0 {
			return cfg, errors.New("invalid client delta")
		}
	}
	if len(d.Upsert)+len(d.Remove) != 0 {
		clients := make([]ClientConf, 0, len(cfg.Clients)+len(d.Upsert))
		for _, c := range cfg.Clients {
			if _, changed := d.Upsert[c.ID]; !changed && !d.Remove[c.ID] {
				clients = append(clients, c)
			}
		}
		for _, c := range d.Upsert {
			clients = append(clients, c)
		}
		sort.Slice(clients, func(i, j int) bool { return clients[i].ID < clients[j].ID })
		cfg.Clients = clients
	}
	if len(d.Throttle) != 0 {
		rates := make([]Throttle, 0, len(cfg.Throttle)+len(d.Throttle))
		for _, t := range cfg.Throttle {
			if _, changed := d.Throttle[t.CIDR]; !changed {
				rates = append(rates, t)
			}
		}
		for ip, bps := range d.Throttle {
			if bps > 0 {
				rates = append(rates, Throttle{CIDR: ip, Bps: bps})
			}
		}
		sort.Slice(rates, func(i, j int) bool { return rates[i].CIDR < rates[j].CIDR })
		cfg.Throttle = rates
	}
	cfg.ClientRevision = d.Revision
	return cfg, nil
}

func (c ClientConf) Equal(other ClientConf) bool {
	return c.ID == other.ID && c.Name == other.Name && c.AuthKey == other.AuthKey &&
		c.MaxDevices == other.MaxDevices && c.All == other.All && c.Blocked == other.Blocked &&
		c.OnHold == other.OnHold && c.ThrottleBps == other.ThrottleBps &&
		slices.Equal(c.IPs, other.IPs) && slices.Equal(c.Groups, other.Groups)
}

// ApplyClientDelta preserves routing, listeners and resolver state while changing client access.
func (e *Engine) ApplyClientDelta(delta ClientDelta) (Config, error) {
	e.applyMu.Lock()
	defer e.applyMu.Unlock()
	cur := e.cfg.Load()
	cfg, err := delta.Apply(cur.cfg)
	if err != nil || cfg.ClientRevision == cur.cfg.ClientRevision {
		return cur.cfg, err
	}
	next := &compiled{cfg: cfg, matcher: cur.matcher, groups: cur.groups, trusted: cur.trusted}
	next.buildClientAccess(cfg)
	if err := e.l4.updateClientAccess(cur.cfg.Throttle, cfg.Throttle, func(a netip.Addr, id int64) bool {
		cl, ok := next.client(a)
		return ok && cl.allows(id)
	}); err != nil {
		return cur.cfg, err
	}
	e.cfg.Store(next)
	if len(delta.Throttle) != 0 {
		e.buckets.Clear()
	}
	return cfg, nil
}
