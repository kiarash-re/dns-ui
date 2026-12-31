package panel

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/node"
	"github.com/Sir-MmD/dns-ui/internal/store"
	"github.com/Sir-MmD/dns-ui/internal/wattunnel"
)

// Persist the measured age alongside the watchdog's boolean health. A peer
// that never handshook also reports age zero, so require a real timestamp.
func wtHealthJSON(health wtHealth, st node.WatTunnelStatusResponse, t *store.WatTunnel) []byte {
	out := struct {
		wtHealth
		Age *int64 `json:"wg_handshake_age_sec,omitempty"`
	}{wtHealth: health}
	exitPub := t.EffectiveExitWGPub()
	if t.Purpose == wattunnel.PurposeEdgeTraffic && t.WGEnabled && exitPub != "" {
		for _, wg := range st.WGInterfaces {
			if wg.Interface != t.WGIface || !wg.Up {
				continue
			}
			for _, peer := range wg.Peers {
				if peer.PublicKey == exitPub && peer.LatestHandshakeUnix > 0 && peer.HandshakeAgeSec >= 0 {
					out.Age = &peer.HandshakeAgeSec
					break
				}
			}
		}
	}
	b, _ := json.Marshal(out)
	return b
}

const wtAlertCooldown = 15 * time.Minute

type wtAlertKey struct {
	id   int64
	kind string
}

type wtAlert struct {
	last   time.Time
	active bool
}

// Owned by the watchdog goroutine. Remember the last successful alert even
// after recovery so a flapping tunnel cannot bypass the cooldown.
type wtAlertState map[wtAlertKey]wtAlert

func (state wtAlertState) check(ctx context.Context, p *Panel) {
	if ctx.Err() != nil {
		return
	}
	cfg := config.DefaultTelegram()
	if err := p.DB.GetJSON(config.KeyTelegram, &cfg); err != nil {
		return
	}
	if !cfg.Enabled {
		clear(state)
		return
	}
	tunnels, err := p.DB.ListWatTunnels(ctx)
	if err != nil {
		return
	}
	state.evaluate(cfg, tunnels, time.Now(), func(text string) error {
		err := p.tgSend(ctx, cfg, text)
		if err != nil && p.Log != nil {
			p.Log.Warn("WatTunnel Telegram notification failed")
		}
		return err
	})
}

func (state wtAlertState) evaluate(cfg config.Telegram, tunnels []store.WatTunnel, now time.Time, send func(string) error) {
	if !cfg.Enabled || strings.TrimSpace(cfg.Token) == "" || strings.TrimSpace(cfg.ChatID) == "" {
		return
	}
	enabled := make(map[int64]bool, len(tunnels))
	for i := range tunnels {
		t := &tunnels[i]
		if !t.Enabled {
			continue
		}
		enabled[t.ID] = true
		s := readWTSnapshot(t)
		notify := func(kind, recovery string, bad bool) {
			key := wtAlertKey{t.ID, kind}
			alert, seen := state[key]
			if bad {
				if seen && now.Sub(alert.last) < wtAlertCooldown {
					return
				}
				alert.last = now
			} else {
				if !alert.active {
					return
				}
				kind = recovery
			}
			name := wtSafeLabel(t.Name, t.PSK, cfg.Token)
			text := fmt.Sprintf("DNS-UI: %s — %s (#%d)", kind, name, t.ID)
			if send(text) == nil {
				alert.active = bad
				state[key] = alert
			}
		}
		if s.connected != nil {
			notify("WatTunnel Disconnected", "WatTunnel Recovered", !*s.connected)
		}
		if s.age != nil {
			notify("WireGuard Stale Handshake", "WireGuard Handshake Recovered", *s.age > wtHandshakeStaleSec)
		}
	}
	for key := range state {
		if !enabled[key.id] {
			delete(state, key)
		}
	}
}
