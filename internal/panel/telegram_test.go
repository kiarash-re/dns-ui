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

	"github.com/Sir-MmD/dns-ui/internal/config"
)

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
