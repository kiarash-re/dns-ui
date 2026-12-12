package engine

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os/exec"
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
	if !l.active {
		return nil
	}
	var script strings.Builder
	oldRates, newRates := ipv4ThrottleRates(before), ipv4ThrottleRates(after)
	changed := map[string]bool{}
	for prefix, rate := range oldRates {
		if newRates[prefix] != rate {
			changed[prefix] = true
		}
	}
	if len(changed) != 0 {
		out, err := exec.Command("nft", "-j", "-a", "list", "chain", "ip", nftTable, l4ThrottleChain).Output()
		if err != nil {
			return fmt.Errorf("list Layer 4 rate limit rules: %w", err)
		}
		var rules struct {
			Objects []struct {
				Rule struct {
					Handle  uint64 `json:"handle"`
					Comment string `json:"comment"`
				} `json:"rule"`
			} `json:"nftables"`
		}
		if err := json.Unmarshal(out, &rules); err != nil {
			return fmt.Errorf("decode Layer 4 rate limit rules: %w", err)
		}
		for _, item := range rules.Objects {
			if item.Rule.Handle != 0 && changed[item.Rule.Comment] {
				fmt.Fprintf(&script, "delete rule ip %s %s handle %d\n", nftTable, l4ThrottleChain, item.Rule.Handle)
			}
		}
	}
	for prefix, rate := range newRates {
		if oldRates[prefix] != rate {
			l4ThrottleRules(&script, "add rule ip "+nftTable+" "+l4ThrottleChain+" ", prefix, rate)
		}
	}
	if script.Len() != 0 {
		if err := nft(script.String()); err != nil {
			return err
		}
	}
	now := time.Now()
	for id, clients := range l.maps {
		for ip, mapping := range clients {
			if !mapping.expires.After(now) {
				delete(clients, ip)
			} else if !allowed(ip, id) {
				if err := nft(fmt.Sprintf("delete element ip %s g%d { %s }\n", nftTable, id, ip)); err != nil && time.Now().Before(mapping.expires) {
					return err
				}
				delete(clients, ip)
			}
		}
	}
	return nil
}
