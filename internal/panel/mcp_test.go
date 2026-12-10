package panel

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

func newMCPTestWeb(t *testing.T) (*webServer, string) {
	t.Helper()
	dir := t.TempDir()
	p, err := Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { p.Close() })
	if err := p.DB.SetAdmin("admin", "secretpass123"); err != nil {
		t.Fatal(err)
	}
	_, secret, err := p.DB.NewToken("mcp-test", 0)
	if err != nil {
		t.Fatal(err)
	}
	// Seed secrets to verify redaction.
	ssl := config.LoadSSL(p.DB)
	ssl.CFToken = "cf-super-secret-token"
	p.DB.PutJSON(config.KeySSL, ssl)
	tg := config.LoadTelegram(p.DB)
	tg.Token = "12345:TELEGRAM_SECRET"
	tg.BackupPassword = "backup-secret-pw"
	p.DB.PutJSON(config.KeyTelegram, tg)
	gen := config.LoadGeneral(p.DB)
	gen.Path = "/ultra-secret-panel-path/"
	p.DB.PutJSON(config.KeyGeneral, gen)

	return newWebServer(p), secret
}

func TestMCPEndpointSecurityAndRedaction(t *testing.T) {
	w, tok := newMCPTestWeb(t)
	h := w.api()

	call := func(authHeader, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/mcp", strings.NewReader(body))
		req.RemoteAddr = "198.51.100.10:12345"
		if authHeader != "" {
			req.Header.Set("Authorization", authHeader)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// 1. Disabled by default -> 403
	rec := call("Bearer "+tok, `{"jsonrpc":"2.0","id":1,"method":"ping"}`)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when MCP is disabled by default, got %d: %s", rec.Code, rec.Body.String())
	}

	// Enable MCP (stays read-only by default)
	apiCfg := config.LoadAPI(w.p.DB)
	apiCfg.MCPEnabled = true
	w.p.DB.PutJSON(config.KeyAPI, apiCfg)

	// 2. Missing Bearer token (even with session cookie) -> 401
	a, _ := w.p.DB.FirstAdmin()
	sess, _ := w.p.DB.NewSession(a.ID, "198.51.100.10", 3600)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	req.RemoteAddr = "198.51.100.10:12345"
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: sess})
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 when using cookie instead of Bearer token, got %d", rec.Code)
	}

	// 3. Valid Bearer token -> ping succeeds
	rec = call("Bearer "+tok, `{"jsonrpc":"2.0","id":1,"method":"ping"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on ping, got %d: %s", rec.Code, rec.Body.String())
	}

	// 4. Write tool rejected while read-only is on
	rec = call("Bearer "+tok, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"delete_group","arguments":{"id":1}}}`)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "read-only") {
		t.Fatalf("expected read-only rejection, got %d: %s", rec.Code, rec.Body.String())
	}

	// 5. get_settings redacts all secrets and secret panel path
	rec = call("Bearer "+tok, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"get_settings","arguments":{}}}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("get_settings failed: %d %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	for _, secret := range []string{"cf-super-secret-token", "TELEGRAM_SECRET", "backup-secret-pw", "ultra-secret-panel-path"} {
		if strings.Contains(body, secret) {
			t.Fatalf("secret %q leaked in get_settings MCP response: %s", secret, body)
		}
	}

	// 6. Prompts & Resources work
	rec = call("Bearer "+tok, `{"jsonrpc":"2.0","id":4,"method":"prompts/list"}`)
	var pr struct {
		Result struct {
			Prompts []map[string]any `json:"prompts"`
		} `json:"result"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &pr); err != nil || len(pr.Result.Prompts) < 3 {
		t.Fatalf("expected >=3 prompts, got %s", rec.Body.String())
	}
	rec = call("Bearer "+tok, `{"jsonrpc":"2.0","id":5,"method":"resources/read","params":{"uri":"dns-ui://status"}}`)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "dns-ui://status") {
		t.Fatalf("resources/read failed: %d %s", rec.Code, rec.Body.String())
	}

	// 7. Turning API off blocks MCP even if MCPEnabled is true
	apiCfg.Enabled = false
	w.p.DB.PutJSON(config.KeyAPI, apiCfg)
	rec = call("Bearer "+tok, `{"jsonrpc":"2.0","id":6,"method":"ping"}`)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when API is disabled, got %d", rec.Code)
	}
	_ = store.ErrNotFound
}
