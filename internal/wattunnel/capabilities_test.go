package wattunnel

import (
	"slices"
	"strings"
	"testing"
)

func TestCarrierCatalog(t *testing.T) {
	names := strings.Fields("icmp udp tcp tls ws wss h2 h2c grpc gre ipip gre-tcp ipip-tcp ptcp spray sit 6to4 xfrm-ipsec etherip l2tpv3 fou-gre gue-ipip vxlan geneve dnscrypt-udp ntp-direct openvpn-dco srtp-direct")
	if len(Carriers()) != 28 {
		t.Fatal("expected 28 carriers")
	}
	for _, c := range Carriers() {
		i := slices.Index(names, c.Name)
		if i < 0 {
			t.Fatal("unknown or duplicate", c.Name)
		}
		names = slices.Delete(names, i, i+1)
		if c.DefaultMTU < 256 || c.MaxMTU < c.DefaultMTU || c.Description == "" || !slices.Contains([]string{"stable", "field_tested", "experimental"}, c.Stability) {
			t.Error(c)
		}
		if err := ValidateCarrierExpr(c.Name, false); err != nil {
			t.Error(c.Name, err)
		}
		if (ValidateCarrierExpr(c.Name, true) == nil) != c.SupportsReverse {
			t.Error("reverse", c.Name)
		}
		if c.Name != "udp" && (ValidateCarrierExpr(c.Name+"+udp", false) == nil) != c.SupportsBond {
			t.Error("bond", c.Name)
		}
	}
}

func TestCarrierExpressions(t *testing.T) {
	for _, s := range []string{"tcp+tls-rev", "fortress", "tcp:up+udp:down", "icmp+udp+tls", "tls+tls-rev", "ipip+gre"} {
		if err := ValidateCarrierExpr(s, false); err != nil {
			t.Errorf("%s: %v", s, err)
		}
	}
	for _, s := range []string{"", "tcp+", "udp++tls", "udp+udp", "tcp+tcp:up", "icmp-rev", "udp-rev", "vxlan+tcp", "ptcp+tcp", "fortress+icmp", "udp:up", "udp:up+tls:down", "h2:up+tls:up", "tcp\npairing:true"} {
		if ValidateCarrierExpr(s, false) == nil {
			t.Errorf("accepted %q", s)
		}
	}
}

func TestPresetsAndCapabilities(t *testing.T) {
	if len(Presets()) != 8 || ValidatePreset("off") || ValidatePreset("typo") {
		t.Fatal("preset inventory")
	}
	for _, name := range Presets() {
		if !ValidatePreset(name) {
			t.Error(name)
		}
	}
	disabled := map[string]bool{"scepter": true, "latch": true, "web_panel": true}
	for _, e := range CapabilityMatrix() {
		if !e.UpstreamSupported || e.Notes == "" {
			t.Error(e)
		}
		if disabled[e.Feature] && e.DNSUIStatus == "disabled" {
			delete(disabled, e.Feature)
		}
	}
	if len(disabled) != 0 {
		t.Fatal("missing explicit limits", disabled)
	}
}
