package panel

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/node"
	"github.com/Sir-MmD/dns-ui/internal/store"
	"github.com/Sir-MmD/dns-ui/internal/wattunnel"
)

func TestWatTunnelAlertSlowNode(t *testing.T) {
	p := wtIntegrationPanel(t)
	entry := &store.Node{Name: "slow", Addr: "127.0.0.1", Joined: true, Enabled: true, WTEntry: true}
	if err := p.DB.SaveNode(entry); err != nil {
		t.Fatal(err)
	}
	var requested atomic.Bool
	wtTestServer(t, p, entry, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requested.Store(true)
		<-r.Context().Done()
	}))
	if err := p.DB.SaveNode(entry); err != nil {
		t.Fatal(err)
	}
	exit := wtIntegrationNode(t, p, "exit", true)
	tun := wtFixture(t, 1)
	tun.ID, tun.EntryNodeID, tun.ExitNodeID, tun.AppliedEntryRev = 0, entry.ID, exit.n.ID, 1
	tun.HealthState = json.RawMessage(`{"connected":true}`)
	id, err := p.DB.SaveWatTunnel(t.Context(), &tun)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 9*time.Second)
	defer cancel()
	p.refreshWT(ctx)
	got, err := p.DB.GetWatTunnel(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	if !requested.Load() {
		t.Fatal("watchdog never contacted slow node")
	}
	if s := readWTSnapshot(got); s.connected == nil || *s.connected {
		t.Fatal("slow node exhausted refresh budget before the disconnect could be recorded")
	}
}

func TestWatTunnelAlertConfigReadFailure(t *testing.T) {
	p := &Panel{DB: store.OpenTestDB(t)}
	key := wtAlertKey{1, "WatTunnel Disconnected"}
	sent := wtAlert{last: time.Now(), active: true}
	state := wtAlertState{key: sent}
	if _, err := p.DB.Pool.Exec(t.Context(), "ALTER TABLE settings RENAME TO unavailable_settings"); err != nil {
		t.Fatal(err)
	}
	state.check(t.Context(), p)
	if state[key] != sent {
		t.Error("settings read failure discarded the cooldown or pending recovery")
	}
	if _, err := p.DB.Pool.Exec(t.Context(), "ALTER TABLE unavailable_settings RENAME TO settings"); err != nil {
		t.Fatal(err)
	}
	if err := p.DB.PutJSON(config.KeyTelegram, config.Telegram{Enabled: false}); err != nil {
		t.Fatal(err)
	}
	state.check(t.Context(), p)
	if len(state) != 0 {
		t.Error("explicitly disabling Telegram should clear alert state")
	}
}

func TestWatTunnelAlertHandshakeBoundary(t *testing.T) {
	tun := wtFixture(t, 1)
	cfg := config.Telegram{Enabled: true, Token: "token", ChatID: "42"}
	for _, tc := range []struct {
		age   int64
		fresh bool
	}{{180, true}, {181, false}} {
		st := node.WatTunnelStatusResponse{WGInterfaces: []wattunnel.WGStatus{{
			Interface: tun.WGIface, Up: true, Peers: []wattunnel.WGPeerStatus{{
				PublicKey: tun.WGExitPub, LatestHandshakeUnix: 123, HandshakeAgeSec: tc.age,
			}},
		}}}
		fresh := wtHandshake(st, &tun)
		if fresh != tc.fresh {
			t.Errorf("age %ds: handshake fresh=%t, want %t", tc.age, fresh, tc.fresh)
		}
		tun.HealthState = wtHealthJSON(wtHealth{Connected: true, Handshake: fresh}, st, &tun)
		var text string
		make(wtAlertState).evaluate(cfg, []store.WatTunnel{tun}, time.Now(), func(msg string) error {
			text = msg
			return nil
		})
		if strings.Contains(text, "Stale Handshake") != !tc.fresh {
			t.Errorf("age %ds: unexpected notification %q", tc.age, text)
		}
	}
}

func TestWatTunnelAlertExpiredRefresh(t *testing.T) {
	p := &Panel{DB: store.OpenTestDB(t)}
	cfg := config.Telegram{Enabled: true, Token: "12345:test-secret", ChatID: "42"}
	if err := p.DB.PutJSON(config.KeyTelegram, cfg); err != nil {
		t.Fatal(err)
	}
	tun := wtFixture(t, 1)
	tun.ID = 0
	tun.HealthState = json.RawMessage(`{"connected":false}`)
	if _, err := p.DB.SaveWatTunnel(t.Context(), &tun); err != nil {
		t.Fatal(err)
	}
	var sent atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sent.Add(1)
		writeJSON(w, map[string]bool{"ok": true})
	}))
	defer srv.Close()
	p.telegramAPIBase = srv.URL
	p.watchWTOnce(t.Context(), make(wtAlertState), 0)
	if sent.Load() != 1 {
		t.Error("expired health refresh suppressed the stored disconnect alert")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	p.watchWTOnce(ctx, make(wtAlertState), 0)
	if sent.Load() > 1 {
		t.Error("watchdog ignored parent cancellation")
	}
}

func TestWatTunnelAlertWatchdog(t *testing.T) {
	p := &Panel{DB: store.OpenTestDB(t)}
	cfg := config.Telegram{Enabled: true, Token: "12345:test-secret", ChatID: "42"}
	if err := p.DB.PutJSON(config.KeyTelegram, cfg); err != nil {
		t.Fatal(err)
	}
	tun := wtFixture(t, 1)
	tun.ID, tun.AppliedEntryRev = 0, 1
	// Missing endpoints force the watchdog to observe a disconnect.
	tun.HealthState = json.RawMessage(`{"connected":true}`)
	if _, err := p.DB.SaveWatTunnel(t.Context(), &tun); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	messages := make(chan string, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var msg struct {
			ChatID string `json:"chat_id"`
			Text   string `json:"text"`
		}
		if !strings.HasSuffix(r.URL.Path, "/sendMessage") || json.NewDecoder(r.Body).Decode(&msg) != nil || msg.ChatID != cfg.ChatID {
			t.Error("invalid Telegram message")
		}
		messages <- msg.Text
		writeJSON(w, map[string]bool{"ok": true})
	}))
	defer srv.Close()
	p.telegramAPIBase = srv.URL
	done := make(chan struct{})
	go func() { defer close(done); p.watTunnelLoop(ctx) }()
	select {
	case text := <-messages:
		if !strings.Contains(text, "WatTunnel Disconnected") || !strings.Contains(text, tun.Name) || strings.Contains(text, tun.PSK) || strings.Contains(text, cfg.Token) {
			t.Error("missing or unsafe disconnect notification")
		}
	case <-ctx.Done():
		t.Error("watchdog did not notify Telegram")
	}
	cancel()
	<-done
}

func TestTelegramAPIErrorRedactsToken(t *testing.T) {
	cfg := config.Telegram{Token: "12345:test-secret", ChatID: "42"}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]any{"ok": false, "description": "invalid path " + r.URL.Path})
	}))
	defer srv.Close()
	p := &Panel{telegramAPIBase: srv.URL}
	if err := p.tgSend(t.Context(), cfg, "test"); err == nil || strings.Contains(err.Error(), cfg.Token) {
		t.Fatal("expected a redacted Telegram API error")
	}
}

func TestTelegramViaLocalXray(t *testing.T) {
	var sendCalls, docCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/sendMessage"):
			sendCalls.Add(1)
		case strings.HasSuffix(r.URL.Path, "/sendDocument"):
			docCalls.Add(1)
		default:
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"ok": true})
	}))
	defer srv.Close()

	var dialCount atomic.Int32
	var dialedAddr string
	p := &Panel{
		telegramAPIBase: srv.URL,
		telegramXrayDial: func(ctx context.Context, targetAddr string) (net.Conn, error) {
			dialCount.Add(1)
			dialedAddr = targetAddr
			return (&net.Dialer{}).DialContext(ctx, "tcp", srv.Listener.Addr().String())
		},
	}

	cfg := config.Telegram{
		Enabled: true,
		Token:   "12345:SECRET_TOKEN",
		ChatID:  "999999",
		Via:     config.TelegramViaXray,
	}

	if err := p.tgSend(context.Background(), cfg, "hello via xray"); err != nil {
		t.Fatalf("tgSend via local xray failed: %v", err)
	}
	if sendCalls.Load() != 1 {
		t.Fatalf("expected 1 sendMessage call, got %d", sendCalls.Load())
	}
	if dialCount.Load() != 1 {
		t.Fatalf("expected 1 xray dial call, got %d", dialCount.Load())
	}
	if dialedAddr == "" {
		t.Fatal("expected non-empty target address passed to xray dialer")
	}

	if err := p.tgDocument(context.Background(), cfg, "backup.tar.zst", strings.NewReader("payload"), "test"); err != nil {
		t.Fatalf("tgDocument via local xray failed: %v", err)
	}
	if docCalls.Load() != 1 {
		t.Fatalf("expected 1 sendDocument call, got %d", docCalls.Load())
	}
	if dialCount.Load() < 2 {
		t.Fatalf("expected xray dialer to be used for tgDocument too, dialCount=%d", dialCount.Load())
	}
}

func TestTelegramViaLocalXrayUnavailableRedactsToken(t *testing.T) {
	p := &Panel{
		telegramAPIBase: "http://127.0.0.1:1",
	}
	cfg := config.Telegram{
		Enabled: true,
		Token:   "12345:SUPER_SECRET_TOKEN",
		ChatID:  "999999",
		Via:     config.TelegramViaXray,
	}
	err := p.tgSend(context.Background(), cfg, "hello")
	if err == nil {
		t.Fatal("expected error when panel xray is unavailable")
	}
	if !strings.Contains(err.Error(), "panel xray is not available") {
		t.Fatalf("unexpected error: %v", err)
	}
	if strings.Contains(err.Error(), "SUPER_SECRET_TOKEN") {
		t.Fatalf("error leaked bot token: %v", err)
	}
}

func TestWatTunnelAlertCooldownAndRecovery(t *testing.T) {
	now := time.Unix(100000, 0)
	cfg := config.Telegram{Enabled: true, Token: "12345:test-secret", ChatID: "42"}
	tun := store.WatTunnel{ID: 3, Name: "edge", Enabled: true, Purpose: "edge_traffic", PSK: "hidden-psk"}
	other := store.WatTunnel{ID: 5, Name: "other", Enabled: true, Purpose: "mgmt", HealthState: json.RawMessage(`{"connected":true,"wg_handshake_age_sec":999}`)}
	state := make(wtAlertState)
	var texts []string
	send := func(text string) error {
		texts = append(texts, text)
		return nil
	}
	check := func(minute int, health string, want ...string) {
		t.Helper()
		tun.HealthState = json.RawMessage(health)
		texts = nil
		state.evaluate(cfg, []store.WatTunnel{tun, other}, now.Add(time.Duration(minute)*time.Minute), send)
		if len(texts) != len(want) {
			t.Fatalf("minute %d got %v, want %v", minute, texts, want)
		}
		for i, part := range want {
			if !strings.Contains(texts[i], part) || strings.Contains(texts[i], tun.PSK) || strings.Contains(texts[i], cfg.Token) {
				t.Fatalf("minute %d expected safe notification containing %q", minute, part)
			}
		}
	}
	const fresh = `{"connected":true,"wg_handshake_age_sec":180}`
	const stale = `{"connected":false,"wg_handshake_age_sec":181,"error":"hidden-psk 12345:test-secret"}`
	check(0, fresh)
	check(1, `{"connected":false}`, "WatTunnel Disconnected")
	check(2, stale, "WireGuard Stale Handshake")
	check(3, `{}`)
	check(4, `{"connected":true}`, "Recovered")
	check(5, fresh, "Recovered")
	check(6, stale)
	check(7, fresh)
	other.HealthState = json.RawMessage(`{"connected":false}`)
	check(8, stale, "other")
	check(15, stale)
	check(16, stale, "WatTunnel Disconnected")
	check(17, stale, "WireGuard Stale Handshake")
	check(18, stale)
	check(19, fresh, "Recovered", "Recovered")
	check(20, fresh)
}

func TestWatTunnelAlertConfigAndDelivery(t *testing.T) {
	cfg := config.Telegram{Enabled: true, Token: "12345:test-secret", ChatID: "42"}
	tunnels := []store.WatTunnel{{ID: 1, Name: "test", Enabled: true, HealthState: json.RawMessage(`{"connected":false}`)}}
	state := make(wtAlertState)
	calls := 0
	send := func(string) error {
		calls++
		if calls == 1 {
			return context.DeadlineExceeded
		}
		return nil
	}
	now := time.Now()
	for _, invalid := range []config.Telegram{
		{Enabled: false, Token: cfg.Token, ChatID: cfg.ChatID},
		{Enabled: true, Token: cfg.Token},
		{Enabled: true, ChatID: cfg.ChatID},
	} {
		state.evaluate(invalid, tunnels, now, send)
	}
	tunnels[0].Enabled = false
	state.evaluate(cfg, tunnels, now, send)
	if calls != 0 {
		t.Fatal("sent despite incomplete configuration or disabled tunnel")
	}
	tunnels[0].Enabled = true
	state.evaluate(cfg, tunnels, now, send)
	state.evaluate(cfg, tunnels, now.Add(time.Minute), send)
	state.evaluate(cfg, tunnels, now.Add(2*time.Minute), send)
	if calls != 2 {
		t.Fatalf("want retry then suppression, got %d calls", calls)
	}
}
