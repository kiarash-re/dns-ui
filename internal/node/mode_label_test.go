package node

import (
	"net"
	"testing"
	"time"
)

func TestClientOptionsModeLabel(t *testing.T) {
	ca, s := testNode(t, time.Now().Add(time.Hour))
	host, port := serve(t, s)
	dial := (&net.Dialer{}).DialContext
	for _, tc := range []struct {
		name  string
		label string
		dial  DialFunc
		want  string
	}{
		{"WatTunnel", "wattunnel", nil, "wattunnel"},
		{"GRE4", "gre4", nil, "gre4"},
		{"GRE6", "gre6", nil, "gre6"},
		{"custom GRE dialer", " gre4 ", dial, "gre4"},
		{"direct default", "", nil, "direct"},
		{"Xray default", "", dial, "xray"},
		{"blank label", "  ", dial, "xray"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := NewClientWithOptions(2, host, port, ca, nil, tc.dial, ClientOptions{ModeLabel: tc.label})
			defer c.Close()
			got := c.Diagnose(t.Context())
			if !got.OK {
				t.Fatalf("diagnosis failed: %+v", got)
			}
			if got.Mode != tc.want {
				t.Errorf("diagnostic mode = %q, want %q", got.Mode, tc.want)
			}
		})
	}
}
