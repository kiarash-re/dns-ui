package engine

import (
	"bytes"
	"net/netip"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/dnssrv"
	"github.com/Sir-MmD/dns-ui/internal/probe"
)

// A vantage IP alone is insufficient. Verify the signed ALPN offer for this
// host and time slot, allowing one slot of clock skew in either direction.
func syntheticConnection(c dnssrv.SyntheticConfig, hello []byte, host string, ip netip.Addr, now time.Time) bool {
	if !c.Enabled || c.Secret == "" || !bytes.Contains(hello, []byte("pw1-")) {
		return false
	}
	for _, raw := range c.AllowedSources {
		a, _ := netip.ParseAddr(raw)
		prefix, _ := netip.ParsePrefix(raw)
		if a.Unmap() != ip.Unmap() && !prefix.Contains(ip.Unmap()) {
			continue
		}
		for i := -1; i <= 1; i++ {
			marker := probe.AccountingMarker(host, c.Secret, now.Add(time.Duration(i)*30*time.Second))
			if bytes.Contains(hello, append([]byte{byte(len(marker))}, marker...)) {
				return true
			}
		}
	}
	return false
}
