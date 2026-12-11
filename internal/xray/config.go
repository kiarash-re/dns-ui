package xray

import (
	"encoding/json"
	"errors"
	"sort"
)

// LoopMark is the Linux SO_MARK applied to Xray's own outbound sockets so its packets
// are never captured back by DNS-UI's policy routing table.
const LoopMark = 255

// ResolveActiveTag chooses the effective outbound tag from cfg.
func ResolveActiveTag(cfg Settings) string {
	var enabled []Outbound
	for _, o := range cfg.Outbounds {
		if o.Enabled && len(o.RawJSON) > 0 {
			enabled = append(enabled, o)
		}
	}
	if len(enabled) == 0 {
		return ""
	}
	if cfg.ActiveTag != "" && cfg.ActiveTag != "auto" {
		for _, o := range enabled {
			if o.Tag == cfg.ActiveTag {
				return o.Tag
			}
		}
	}
	sort.SliceStable(enabled, func(i, j int) bool {
		if enabled[i].Priority != enabled[j].Priority {
			return enabled[i].Priority < enabled[j].Priority
		}
		return i < j
	})
	return enabled[0].Tag
}

// BuildConfig builds a full Xray-core JSON configuration containing:
//   - a local password-authenticated SOCKS5 inbound with one user per outbound tag (plus __active__),
//     enabling per-group Layer 7 routing and per-outbound delay testing;
//   - a TUN inbound (autoRoute=false) for Layer 4 policy-routed traffic;
//   - all enabled outbounds with sockopt.mark = LoopMark to prevent routing loops.
func BuildConfig(cfg Settings, internalPass string) ([]byte, string, error) {
	cfg.Normalize()
	activeTag := ResolveActiveTag(cfg)
	if activeTag == "" {
		return nil, "", errors.New("add and enable at least one Xray outbound")
	}

	var enabled []Outbound
	for _, o := range cfg.Outbounds {
		if o.Enabled && len(o.RawJSON) > 0 {
			enabled = append(enabled, o)
		}
	}

	// Build SOCKS accounts & routing rules per outbound tag.
	accounts := []map[string]string{
		{"user": "__active__", "pass": internalPass},
	}
	rules := []map[string]any{
		{
			"type":        "field",
			"inboundTag":  []string{"socks-in"},
			"user":        []string{"__active__"},
			"outboundTag": activeTag,
		},
	}

	// Put active outbound first so it is also Xray's default outbound.
	outbounds := make([]map[string]any, 0, len(enabled)+2)
	addOB := func(o Outbound) error {
		var m map[string]any
		if err := json.Unmarshal(o.RawJSON, &m); err != nil {
			return err
		}
		m["tag"] = o.Tag
		injectLoopMark(m)
		outbounds = append(outbounds, m)
		accounts = append(accounts, map[string]string{"user": o.Tag, "pass": internalPass})
		rules = append(rules, map[string]any{
			"type":        "field",
			"inboundTag":  []string{"socks-in"},
			"user":        []string{o.Tag},
			"outboundTag": o.Tag,
		})
		return nil
	}

	for _, o := range enabled {
		if o.Tag == activeTag {
			if err := addOB(o); err != nil {
				return nil, "", err
			}
		}
	}
	for _, o := range enabled {
		if o.Tag != activeTag {
			if err := addOB(o); err != nil {
				return nil, "", err
			}
		}
	}

	// Direct & block fallbacks.
	outbounds = append(outbounds,
		map[string]any{
			"tag":      "direct",
			"protocol": "freedom",
			"streamSettings": map[string]any{
				"sockopt": map[string]any{"mark": LoopMark},
			},
		},
		map[string]any{
			"tag":      "block",
			"protocol": "blackhole",
		},
	)

	// TUN inbound routes to the active outbound.
	rules = append(rules, map[string]any{
		"type":        "field",
		"inboundTag":  []string{"tun-in"},
		"outboundTag": activeTag,
	})

	inbounds := []map[string]any{
		{
			"tag":      "socks-in",
			"listen":   "127.0.0.1",
			"port":     cfg.SocksPort,
			"protocol": "socks",
			"settings": map[string]any{
				"auth":     "password",
				"accounts": accounts,
				"udp":      true,
			},
		},
		{
			"tag":      "tun-in",
			"port":     0,
			"protocol": "tun",
			"settings": map[string]any{
				"name":      cfg.TUNName,
				"MTU":       cfg.TUNMTU,
				"userLevel": 0,
			},
			"sniffing": map[string]any{
				"enabled":      true,
				"destOverride": []string{"http", "tls", "quic"},
				"routeOnly":    true,
			},
		},
	}

	doc := map[string]any{
		"log": map[string]any{
			"loglevel": cfg.LogLevel,
		},
		"dns": map[string]any{
			"servers": []string{"localhost", "https+local://1.1.1.1/dns-query", "8.8.8.8"},
		},
		"inbounds":  inbounds,
		"outbounds": outbounds,
		"routing": map[string]any{
			"domainStrategy": "AsIs",
			"rules":          rules,
		},
	}

	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, "", err
	}
	return b, activeTag, nil
}

func injectLoopMark(ob map[string]any) {
	ss, ok := ob["streamSettings"].(map[string]any)
	if !ok || ss == nil {
		ss = map[string]any{}
		ob["streamSettings"] = ss
	}
	so, ok := ss["sockopt"].(map[string]any)
	if !ok || so == nil {
		so = map[string]any{}
		ss["sockopt"] = so
	}
	so["mark"] = LoopMark
}
