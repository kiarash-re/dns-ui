package panel

import (
	"errors"
	"fmt"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/store"
)

// Expand reservations only for capacity checks. DNS still has one effective target.
func l4Reservations(groups []*store.Group) []*store.Group {
	out := append([]*store.Group(nil), groups...)
	for _, g := range groups {
		if g.Layer == "L4" && g.StandbyNodeID > 0 {
			out = append(out, standbyGroup(g))
		}
	}
	return out
}

func standbyGroup(g *store.Group) *store.Group {
	copy := *g
	copy.NodeID, copy.PoolIP, copy.Ports = g.StandbyNodeID, g.StandbyPoolIP, g.StandbyPorts
	copy.PoolAuto = false
	copy.StandbyNodeID, copy.StandbyPoolIP, copy.StandbyPorts = 0, "", nil
	return &copy
}

func (p *Panel) supportsStandby(n *store.Node) bool {
	if n.Local {
		return true
	}
	if p.nodes == nil || !n.Joined {
		return false
	}
	r := p.nodes.get(n.ID)
	if r == nil {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.hello.L4Standby && r.authOK && time.Since(r.lastSeen) < 2*time.Minute
}

func (p *Panel) validateStandby(g *store.Group) error {
	if g.StandbyNodeID == 0 && g.StandbyPoolIP == "" && len(g.StandbyPorts) == 0 {
		return nil
	}
	if g.Layer != "L4" || g.StandbyNodeID <= 0 || g.StandbyNodeID == g.NodeID {
		return errors.New("choose a distinct Layer 4 standby")
	}
	if g.StandbyPoolIP == "" {
		return errors.New("choose a standby pool IP")
	}
	for _, ports := range [][]store.Port{g.Ports, g.StandbyPorts} {
		for i, port := range ports {
			for _, other := range ports[:i] {
				if port.Overlaps(other) {
					return errors.New("overlapping Layer 4 ports on one target")
				}
			}
		}
	}
	for _, b := range g.Ports {
		for _, proto := range []string{"tcp", "udp"} {
			if b.Proto != proto && b.Proto != "both" {
				continue
			}
			for port := b.From; port <= b.Last(); {
				if port < 1 || b.Last() > 65535 {
					return errors.New("invalid Layer 4 port range")
				}
				next := port
				for _, sb := range g.StandbyPorts {
					if (sb.Proto == proto || sb.Proto == "both") && sb.From <= port && sb.Last() >= port && sb.Last() <= 65535 {
						next = max(next, sb.Last()+1)
					}
				}
				if next == port {
					return errors.New("standby must cover every primary protocol and port")
				}
				port = next
			}
		}
	}
	c, err := p.check(standbyGroup(g))
	if err != nil {
		return err
	}
	if !c.OK {
		return fmt.Errorf("standby: %s", c.Error)
	}
	nodes, err := p.DB.Nodes()
	if err != nil {
		return err
	}
	for _, n := range nodes {
		target := n.ID == g.NodeID || n.ID == g.StandbyNodeID
		if target && (!n.Enabled || !n.L4 || n.Drain) {
			return fmt.Errorf("%s: Layer 4 target unavailable", n.Name)
		}
		if g.Enabled && (target || n.Enabled && n.DNS) && !p.supportsStandby(n) {
			return fmt.Errorf("%s: standby capability unavailable", n.Name)
		}
	}
	return nil
}
