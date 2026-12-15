package engine

import (
	"net/netip"
	"testing"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/dnssrv"
	"github.com/Sir-MmD/dns-ui/internal/probe"
)

func TestProbeAccountingPreservesSharedNAT(t *testing.T) {
	ip := netip.MustParseAddr("192.0.2.1")
	cfg := dnssrv.SyntheticConfig{Enabled: true, Secret: "fixture", AllowedSources: []string{ip.String()}}
	now := time.Now()
	const host = "app.example.com"
	marker := probe.AccountingMarker(host, cfg.Secret, now)
	offer := append([]byte{byte(len(marker))}, marker...)
	if !syntheticConnection(cfg, offer, host, ip, now) {
		t.Fatal("missing probe")
	}
	if syntheticConnection(cfg, nil, host, ip, now) || syntheticConnection(cfg, offer, "other.example.com", ip, now) || syntheticConnection(cfg, offer, host, ip, now.Add(time.Minute)) || syntheticConnection(cfg, offer, host, ip.Next(), now) {
		t.Fatal("ordinary traffic excluded")
	}
}
