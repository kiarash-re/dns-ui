package store

import (
	"fmt"
	"slices"
	"strings"

	"github.com/Sir-MmD/dns-ui/internal/resolver"
)

const (
	DNSUpstreamModeInherit = "inherit"
	DNSUpstreamModeCustom  = "custom"
)

type EngineDNSUpstreamsConfig struct {
	Mode      string   `json:"mode,omitempty"`
	Upstreams []string `json:"upstreams,omitempty"`
}

type NodeDNSUpstreamsConfig struct {
	Mode      string                    `json:"mode,omitempty"`
	Upstreams []string                  `json:"upstreams,omitempty"`
	Engine    *EngineDNSUpstreamsConfig `json:"engine,omitempty"`
}

type NodeDNSUpstreamProbeItem struct {
	Upstream       string   `json:"upstream"`
	Protocol       string   `json:"protocol"`
	Status         string   `json:"status"`
	LatencyMS      float64  `json:"latency_ms"`
	Timeout        bool     `json:"timeout,omitempty"`
	Rcode          string   `json:"rcode,omitempty"`
	ARecords       []string `json:"a_records,omitempty"`
	AAAARecords    []string `json:"aaaa_records,omitempty"`
	CNAMERecords   []string `json:"cname_records,omitempty"`
	TransportError string   `json:"transport_error,omitempty"`
	TLSError       string   `json:"tls_error,omitempty"`
	Truncated      bool     `json:"truncated,omitempty"`
	TCPRetry       bool     `json:"tcp_retry,omitempty"`
	AttemptOrder   int      `json:"attempt_order,omitempty"`
	CacheBypassed  bool     `json:"cache_bypassed"`
	ErrorCategory  string   `json:"error_category,omitempty"`
}

type NodeDNSUpstreamHealth struct {
	Status           string                     `json:"status"`
	Mode             string                     `json:"mode,omitempty"`
	Domain           string                     `json:"domain,omitempty"`
	QType            string                     `json:"qtype,omitempty"`
	TestedAt         int64                      `json:"tested_at,omitempty"`
	OriginNodeID     int64                      `json:"origin_node_id,omitempty"`
	OriginNodeName   string                     `json:"origin_node_name,omitempty"`
	SelectedUpstream string                     `json:"selected_upstream,omitempty"`
	LatencyMS        float64                    `json:"latency_ms,omitempty"`
	Error            string                     `json:"error,omitempty"`
	Results          []NodeDNSUpstreamProbeItem `json:"results,omitempty"`
}

type EffectiveDNSUpstreams struct {
	GlobalUpstreams           []string `json:"global_upstreams"`
	NodeMode                  string   `json:"node_mode"`
	NodeConfiguredUpstreams   []string `json:"node_configured_upstreams"`
	EffectiveDNSUpstreams     []string `json:"effective_dns_upstreams"`
	DNSSource                 string   `json:"dns_source"`
	EngineMode                string   `json:"engine_mode"`
	EngineConfiguredUpstreams []string `json:"engine_configured_upstreams"`
	EffectiveEngineUpstreams  []string `json:"effective_engine_upstreams"`
	EngineSource              string   `json:"engine_source"`
	InheritsGlobal            bool     `json:"inherits_global"`
	EngineInheritsNode        bool     `json:"engine_inherits_node"`
}

// IsZero distinguishes a missing configuration from an explicit reset to inherit.
func (c NodeDNSUpstreamsConfig) IsZero() bool {
	return c.Mode == "" && len(c.Upstreams) == 0 && c.Engine == nil
}

func normalizeDNSUpstreams(mode string, upstreams []string) (string, []string) {
	mode = strings.TrimSpace(mode)
	if mode == "" || mode == DNSUpstreamModeInherit {
		return DNSUpstreamModeInherit, nil
	}
	out := make([]string, len(upstreams))
	for i, s := range upstreams {
		out[i] = strings.TrimSpace(s)
	}
	return mode, out
}

// Normalized returns an independent configuration with both inheritance modes explicit.
func (c NodeDNSUpstreamsConfig) Normalized() NodeDNSUpstreamsConfig {
	c.Mode, c.Upstreams = normalizeDNSUpstreams(c.Mode, c.Upstreams)
	engine := EngineDNSUpstreamsConfig{Mode: DNSUpstreamModeInherit}
	if c.Engine != nil {
		engine.Mode, engine.Upstreams = normalizeDNSUpstreams(c.Engine.Mode, c.Engine.Upstreams)
	}
	c.Engine = &engine
	return c
}

func ValidateNodeDNSUpstreams(cfg NodeDNSUpstreamsConfig) (NodeDNSUpstreamsConfig, error) {
	cfg = cfg.Normalized()
	if err := validateDNSUpstreams(cfg.Mode, cfg.Upstreams); err != nil {
		return NodeDNSUpstreamsConfig{}, fmt.Errorf("node DNS upstreams: %w", err)
	}
	if err := validateDNSUpstreams(cfg.Engine.Mode, cfg.Engine.Upstreams); err != nil {
		return NodeDNSUpstreamsConfig{}, fmt.Errorf("engine DNS upstreams: %w", err)
	}
	return cfg, nil
}

func validateDNSUpstreams(mode string, upstreams []string) error {
	switch mode {
	case DNSUpstreamModeInherit:
		return nil
	case DNSUpstreamModeCustom:
		if len(upstreams) == 0 {
			return fmt.Errorf("custom mode requires at least one upstream")
		}
	default:
		return fmt.Errorf("invalid mode %q", mode)
	}
	seen := make(map[string]bool, len(upstreams))
	for i, s := range upstreams {
		// Check the strict settings rules as well as the runtime parser.
		upstream, err := resolver.ValidateUpstream(s)
		if err != nil {
			return fmt.Errorf("invalid upstream at position %d: %w", i+1, err)
		}
		if _, err := resolver.ParseUpstream(s); err != nil {
			return fmt.Errorf("invalid upstream at position %d: %w", i+1, err)
		}
		key := upstream.Normalized
		if seen[key] {
			return fmt.Errorf("duplicate upstream at position %d", i+1)
		}
		seen[key] = true
	}
	return nil
}

// ResolveEffectiveUpstreams applies global → node → engine inheritance in order.
// Every returned list can be changed independently, even when both layers inherit.
func ResolveEffectiveUpstreams(global []string, cfg NodeDNSUpstreamsConfig) EffectiveDNSUpstreams {
	cfg = cfg.Normalized()
	e := EffectiveDNSUpstreams{
		GlobalUpstreams:           slices.Clone(nonNilStrings(global)),
		NodeMode:                  cfg.Mode,
		NodeConfiguredUpstreams:   nonNilStrings(cfg.Upstreams),
		EngineMode:                cfg.Engine.Mode,
		EngineConfiguredUpstreams: nonNilStrings(cfg.Engine.Upstreams),
		InheritsGlobal:            cfg.Mode != DNSUpstreamModeCustom,
		EngineInheritsNode:        cfg.Engine.Mode != DNSUpstreamModeCustom,
	}
	if e.InheritsGlobal {
		e.EffectiveDNSUpstreams = slices.Clone(e.GlobalUpstreams)
		e.DNSSource = "global"
	} else {
		e.EffectiveDNSUpstreams = slices.Clone(e.NodeConfiguredUpstreams)
		e.DNSSource = "node_custom"
	}
	if e.EngineInheritsNode {
		e.EffectiveEngineUpstreams = slices.Clone(e.EffectiveDNSUpstreams)
		e.EngineSource = e.DNSSource
	} else {
		e.EffectiveEngineUpstreams = slices.Clone(e.EngineConfiguredUpstreams)
		e.EngineSource = "engine_custom"
	}
	return e
}
