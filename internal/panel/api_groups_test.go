package panel

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

func TestDeleteGroupWithCleanupErrorPropagation(t *testing.T) {
	t.Run("REST store failure returns 500 without rebuild or audit", func(t *testing.T) {
		rebuilt := false
		audited := false
		status, err := deleteGroupWithCleanup(
			42,
			func(id int64) (*store.Group, error) {
				return &store.Group{ID: id, Name: "streaming"}, nil
			},
			func(id int64) (int, error) {
				return 0, errors.New("tx failed: serialization error")
			},
			func() { rebuilt = true },
			func(name string) { audited = true },
		)
		if err == nil {
			t.Fatal("expected error, got nil")
		}
		if status != http.StatusInternalServerError {
			t.Fatalf("status = %d, want 500", status)
		}
		if rebuilt {
			t.Fatal("Rebuild must not be called when delete transaction fails")
		}
		if audited {
			t.Fatal("audit must not be called when delete transaction fails")
		}
	})

	t.Run("REST not found returns 404 without rebuild or audit", func(t *testing.T) {
		rebuilt := false
		audited := false
		status, err := deleteGroupWithCleanup(
			42,
			func(id int64) (*store.Group, error) {
				return &store.Group{ID: id, Name: "streaming"}, nil
			},
			func(id int64) (int, error) {
				return 0, store.ErrNotFound
			},
			func() { rebuilt = true },
			func(name string) { audited = true },
		)
		if err == nil || status != http.StatusNotFound {
			t.Fatalf("status=%d err=%v, want 404", status, err)
		}
		if rebuilt || audited {
			t.Fatal("Rebuild and audit must not be called on 404")
		}
	})

	t.Run("MCP store failure returns error without rebuild", func(t *testing.T) {
		rebuilt := false
		status, err := deleteGroupWithCleanup(
			42,
			nil,
			func(id int64) (int, error) {
				return 0, errors.New("db unavailable")
			},
			func() { rebuilt = true },
			nil,
		)
		if err == nil || status != http.StatusInternalServerError {
			t.Fatalf("status=%d err=%v, want 500 error", status, err)
		}
		if rebuilt {
			t.Fatal("Rebuild must not be called when MCP delete fails")
		}
	})

	t.Run("success calls rebuild and audit only after commit", func(t *testing.T) {
		var order []string
		status, err := deleteGroupWithCleanup(
			7,
			func(id int64) (*store.Group, error) {
				order = append(order, "get")
				return &store.Group{ID: id, Name: "gaming"}, nil
			},
			func(id int64) (int, error) {
				order = append(order, "delete")
				return 3, nil
			},
			func() { order = append(order, "rebuild") },
			func(name string) {
				if name != "gaming" {
					t.Errorf("audit name = %q, want gaming", name)
				}
				order = append(order, "audit")
			},
		)
		if err != nil || status != http.StatusOK {
			t.Fatalf("status=%d err=%v, want 200 nil", status, err)
		}
		want := []string{"get", "delete", "rebuild", "audit"}
		if !reflect.DeepEqual(order, want) {
			t.Fatalf("call order = %v, want %v", order, want)
		}
	})
}

func TestDeleteGroupRESTAndMCPIntegration(t *testing.T) {
	w, tok := newMCPTestWeb(t)

	// Enable MCP write access for testing MCP delete_group.
	apiCfg := config.LoadAPI(w.p.DB)
	apiCfg.MCPEnabled = true
	apiCfg.MCPReadOnly = false
	if err := w.p.DB.PutJSON(config.KeyAPI, apiCfg); err != nil {
		t.Fatalf("PutJSON api config: %v", err)
	}

	localNode := &store.Node{
		Name:    "local",
		Local:   true,
		Enabled: true,
		Addr:    "127.0.0.1",
		L7:      true,
	}
	if err := w.p.DB.SaveNode(localNode); err != nil {
		t.Fatalf("SaveNode: %v", err)
	}

	gREST := &store.Group{Name: "rest-del", Enabled: true, Layer: "L7", NodeID: localNode.ID, Domains: []string{"rest.example"}}
	gMCP := &store.Group{Name: "mcp-del", Enabled: true, Layer: "L7", NodeID: localNode.ID, Domains: []string{"mcp.example"}}
	gKeep := &store.Group{Name: "keep-me", Enabled: true, Layer: "L7", NodeID: localNode.ID, Domains: []string{"keep.example"}}
	for _, g := range []*store.Group{gREST, gMCP, gKeep} {
		if err := w.p.DB.SaveGroup(g); err != nil {
			t.Fatalf("SaveGroup %s: %v", g.Name, err)
		}
	}

	c := &store.Client{
		Name:      "alice",
		Enabled:   true,
		IPs:       []string{"198.51.100.42"},
		AllGroups: false,
		Groups:    []int64{gREST.ID, gMCP.ID, gKeep.ID},
	}
	if err := w.p.DB.SaveClient(c); err != nil {
		t.Fatalf("SaveClient: %v", err)
	}

	h := w.api()

	// 1. Delete via REST API.
	req := httptest.NewRequest(http.MethodDelete, "/api/v1/groups/"+strconv.FormatInt(gREST.ID, 10), nil)
	req.RemoteAddr = "198.51.100.10:12345"
	req.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("REST deleteGroup status=%d body=%s", rec.Code, rec.Body.String())
	}

	got, err := w.p.DB.Client(c.ID)
	if err != nil {
		t.Fatalf("Client after REST delete: %v", err)
	}
	if !reflect.DeepEqual(got.Groups, []int64{gMCP.ID, gKeep.ID}) {
		t.Fatalf("client groups after REST delete = %v, want [%d %d]", got.Groups, gMCP.ID, gKeep.ID)
	}

	// 2. Delete via MCP delete_group.
	mcpBody := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"delete_group","arguments":{"id":` + strconv.FormatInt(gMCP.ID, 10) + `}}}`
	req2 := httptest.NewRequest(http.MethodPost, "/api/v1/mcp", strings.NewReader(mcpBody))
	req2.RemoteAddr = "198.51.100.10:12345"
	req2.Header.Set("Authorization", "Bearer "+tok)
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK || strings.Contains(rec2.Body.String(), `"isError":true`) {
		t.Fatalf("MCP delete_group status=%d body=%s", rec2.Code, rec2.Body.String())
	}

	got, err = w.p.DB.Client(c.ID)
	if err != nil {
		t.Fatalf("Client after MCP delete: %v", err)
	}
	if !reflect.DeepEqual(got.Groups, []int64{gKeep.ID}) {
		t.Fatalf("client groups after MCP delete = %v, want [%d]", got.Groups, gKeep.ID)
	}
}
