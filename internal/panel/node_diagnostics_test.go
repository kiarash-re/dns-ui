package panel

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Sir-MmD/dns-ui/internal/pki"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

func TestNodeDiagnosticsRequiresExplicitMode(t *testing.T) {
	w := &webServer{}
	for _, body := range []string{"", "{}", `{"mode":"xray"}`, `{"mode":"unknown"}`} {
		rec := httptest.NewRecorder()
		w.nodeDiagnostics(rec, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body)))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("unexpected status for %s: %d", body, rec.Code)
		}
	}
}

func TestNodeDiagnosticsIsolatedDialer(t *testing.T) {
	ca, err := pki.LoadOrCreateCA(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	p := &Panel{CA: ca}
	p.nodes = newNodeManager(p)
	var calls atomic.Int32
	p.mgmtXrayDial = func(_ context.Context, tag, addr string) (net.Conn, error) {
		calls.Add(1)
		if tag != "test-tag" || addr != "127.0.0.1:0" {
			t.Errorf("unexpected dial parameters %s %s", tag, addr)
		}
		return nil, errors.New("test proxy")
	}
	n := &store.Node{ID: 2, Enabled: true, Joined: true, Addr: "127.0.0.1", MgmtMode: "xray", MgmtXrayTag: "test-tag"}
	p.nodes.sync([]*store.Node{n})
	live := p.nodes.get(n.ID).client
	direct := p.managementClient(n, "direct")
	if direct == live || direct.Diagnose(t.Context()).OK || calls.Load() != 0 {
		t.Fatal("direct diagnostic reused the polling client or proxy")
	}
	current := p.managementClient(n, n.EffectiveMgmtMode())
	if current == live || !strings.Contains(current.Diagnose(t.Context()).Error, "test proxy") || calls.Load() != 1 {
		t.Fatal("current diagnostic did not use a dedicated client with the saved proxy")
	}
	if p.nodes.get(n.ID).client != live || n.MgmtMode != "xray" {
		t.Fatal("diagnostics changed the active management client")
	}
}
