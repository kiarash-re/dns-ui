package engine

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"time"
)

const l4ThrottleChain = "l4_throttle"

func ipv4ThrottleRates(throttles []Throttle) map[string]int64 {
	rates := make(map[string]int64, len(throttles))
	for _, rate := range throttles {
		prefix, err := netip.ParsePrefix(rate.CIDR)
		if err != nil {
			ip, err := netip.ParseAddr(rate.CIDR)
			if err != nil {
				continue
			}
			prefix = netip.PrefixFrom(ip, ip.BitLen())
		}
		if prefix.Addr().Is4() && rate.Bps > 0 {
			rates[prefix.Masked().String()] = rate.Bps
		}
	}
	return rates
}

func l4ThrottleRules(out *strings.Builder, command, prefix string, bps int64) {
	for _, side := range [][2]string{{"original", "saddr"}, {"reply", "daddr"}} {
		fmt.Fprintf(out, "%sct mark & 0x%08x == 0x%08x ct direction %s ip %s %s limit rate over %d bytes/second burst %d bytes drop comment %q\n",
			command, markAllMask, markBase, side[0], side[1], prefix, bps, bps, prefix)
	}
}

func (l *nftL4) updateClientAccess(before, after []Throttle, allowed func(netip.Addr, int64) bool) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.pendingDelete || l.pendingRules {
		return fmt.Errorf("Layer 4 rules require reconciliation")
	}
	if !l.active {
		return nil
	}
	l.pendingClients = true
	oldRates, newRates := ipv4ThrottleRates(before), ipv4ThrottleRates(after)
	ratesChanged := len(oldRates) != len(newRates)
	if !ratesChanged {
		for prefix, rate := range oldRates {
			if newRates[prefix] != rate {
				ratesChanged = true
				break
			}
		}
	}
	if ratesChanged {
		var script strings.Builder
		fmt.Fprintf(&script, "flush chain ip %s %s\n", nftTable, l4ThrottleChain)
		for prefix, rate := range newRates {
			l4ThrottleRules(&script, "add rule ip "+nftTable+" "+l4ThrottleChain+" ", prefix, rate)
		}
		if err := l.run(context.Background(), script.String()); err != nil {
			return err
		}
	}
	now := time.Now()
	for id, clients := range l.maps {
		for ip, mapping := range clients {
			if !mapping.expires.After(now) {
				delete(clients, ip)
			} else if !allowed(ip, id) {
				if err := l.run(context.Background(), fmt.Sprintf("delete element ip %s g%d { %s }\n", nftTable, id, ip)); err != nil {
					msg := err.Error()
					if !strings.Contains(msg, "No such file or directory") && !strings.Contains(msg, "does not exist") && time.Now().Before(mapping.expires) {
						return err
					}
				}
				delete(clients, ip)
			}
		}
	}
	l.pendingClients = false
	return nil
}
