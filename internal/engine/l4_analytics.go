package engine

import (
	"context"
	"encoding/json"
	"maps"
	"net/netip"
	"os/exec"
	"strconv"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/logs"
	"github.com/Sir-MmD/dns-ui/internal/wattunnel"
)

type l4FlowKey struct {
	mark         uint64
	client, dest netip.Addr
	iface        string
}

type l4FlowCounter struct {
	l4FlowKey
	down bool
}

type l4FlowBytes struct {
	up, down int64
}

func parseL4FlowCounters(data []byte) map[l4FlowCounter]int64 {
	var doc nftJSON
	if json.Unmarshal(data, &doc) != nil {
		return nil
	}
	out := make(map[l4FlowCounter]int64)
	for _, obj := range doc.Nftables {
		var set struct {
			Name string `json:"name"`
			Elem []struct {
				Elem struct {
					Value struct {
						Concat []json.RawMessage `json:"concat"`
					} `json:"val"`
					Counter struct {
						Bytes int64 `json:"bytes"`
					} `json:"counter"`
				} `json:"elem"`
			} `json:"elem"`
		}
		if json.Unmarshal(obj["set"], &set) != nil || (set.Name != "flow_up" && set.Name != "flow_down") {
			continue
		}
		for _, element := range set.Elem {
			parts := element.Elem.Value.Concat
			if len(parts) != 4 {
				continue
			}
			var group uint64
			if json.Unmarshal(parts[0], &group) != nil {
				var value string
				if json.Unmarshal(parts[0], &value) != nil {
					continue
				}
				var err error
				if group, err = strconv.ParseUint(value, 0, 32); err != nil {
					continue
				}
			}
			var client, dest netip.Addr
			var iface string
			if json.Unmarshal(parts[1], &client) != nil || json.Unmarshal(parts[2], &dest) != nil ||
				json.Unmarshal(parts[3], &iface) != nil || !client.Is4() || !dest.Is4() {
				continue
			}
			key := l4FlowKey{mark: group, client: client, dest: dest, iface: iface}
			out[l4FlowCounter{l4FlowKey: key, down: set.Name == "flow_down"}] = element.Elem.Counter.Bytes
		}
	}
	return out
}

func (l *nftL4) resetFlowCounters() {
	l.flowGeneration++
	l.flowAt = time.Time{}
	l.flowLast = nil
}

// sampleFlowCounters records bytes actually forwarded. It never uses a DNS mapping
// as evidence of traffic, and falls back to the destination IP when a name is ambiguous.
func (l *nftL4) sampleFlowCounters(c *compiled, now time.Time, activeTag string) []logs.Conn {
	minute := now.Truncate(time.Minute)
	l.mu.Lock()
	if !l.active || !l.flowAt.Before(minute) {
		l.mu.Unlock()
		return nil
	}
	l.flowAt = minute
	generation := l.flowGeneration
	l.mu.Unlock()

	// Read just the telemetry sets; listing the whole table also dumps every DNS map.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	counts := make(map[l4FlowCounter]int64)
	for _, direction := range []string{"flow_up", "flow_down"} {
		raw, err := exec.CommandContext(ctx, "nft", "-j", "list", "set", "ip", nftTable, direction).Output()
		if err != nil {
			return nil
		}
		parsed := parseL4FlowCounters(raw)
		if parsed == nil {
			return nil
		}
		maps.Copy(counts, parsed)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if generation != l.flowGeneration {
		return nil
	}
	return l.flowEvents(c, now, activeTag, counts)
}

// flowEvents converts a sample into per-flow deltas with l.mu held.
func (l *nftL4) flowEvents(c *compiled, now time.Time, activeTag string, counts map[l4FlowCounter]int64) []logs.Conn {
	var out []logs.Conn
	ids := make(map[uint64]int64, len(l.groups))
	index := func(key uint64, id int64) {
		if _, exists := ids[key]; exists {
			ids[key] = 0 // Ambiguous even with the available mark bits.
		} else {
			ids[key] = id
		}
	}
	for id := range l.groups {
		key := uint64(id) & 0xffff
		index(key, id)
		if g := c.groups[id]; g != nil {
			if base := g.l4MarkBase(c.cfg.XrayEnabled); base != 0 {
				index(uint64(base)|key, id)
			}
		}
	}
	flows := make(map[l4FlowKey]l4FlowBytes, len(counts))
	for k, value := range counts {
		delta := value - l.flowLast[k]
		if delta < 0 {
			delta = value
		}
		if delta == 0 {
			continue
		}
		bytes := flows[k.l4FlowKey]
		if k.down {
			bytes.down += delta
		} else {
			bytes.up += delta
		}
		flows[k.l4FlowKey] = bytes
	}
	l.flowLast = counts
	for k, value := range flows {
		wt := uint32(k.mark)&wattunnel.WatTunnelMarkClassMask == wattunnel.WatTunnelMarkClass
		gid, known := ids[k.mark]
		if !known {
			// Old conntrack marks may outlive a policy change. Only use
			// the low bits alone when they identify a unique group.
			gid = ids[k.mark&0xffff]
		}
		g := c.groups[gid]
		if g == nil {
			continue
		}
		dest := k.dest.String()
		if m := l.maps[gid][k.client]; m.real == k.dest && m.name != "" && m.expires.After(now) {
			dest = m.name
		}
		e := logs.Conn{TS: now.UnixMilli(), End: now.UnixMilli(), Layer: logs.L4, Client: k.client.String(), Dest: dest,
			NodeID: c.cfg.NodeID, GroupID: gid, Pool: g.Pool, Result: "traffic", Up: value.up, Down: value.down}
		if cl, ok := c.client(k.client); ok && cl != nil {
			e.ClientID = cl.ID
		}
		if wt {
			e.OutboundTag = "wt:" + g.WTTunnelName
			slot := int(k.mark >> 16 & 0xf)
			if g.WTTunnelName == "" || g.WTTunnelSlot != 0 && g.WTTunnelSlot != slot {
				e.OutboundTag = "wt:slot-" + strconv.Itoa(slot)
			}
		} else if k.mark&markMask == markXray && c.cfg.XrayTUN != "" && k.iface == c.cfg.XrayTUN {
			e.ViaXray, e.OutboundTag = true, activeTag
		}
		out = append(out, e)
	}
	return out
}
