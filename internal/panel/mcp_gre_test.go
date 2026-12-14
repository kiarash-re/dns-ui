package panel

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/Sir-MmD/dns-ui/internal/mcp"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

func TestMCPGRERegistrationRBAC(t *testing.T) {
	ws := &webServer{}

	superSrv := mcp.NewServer("dns-ui", "test", nil)
	ws.registerGREMCP(superSrv, &store.Admin{ID: 1, Role: "superadmin"})

	resp := superSrv.Handle(context.Background(), &mcp.Request{
		JSONRPC: "2.0",
		ID:      json.RawMessage(`1`),
		Method:  "tools/list",
	}, false)
	if resp.Error != nil {
		t.Fatalf("tools/list error: %v", resp.Error)
	}
	b, _ := json.Marshal(resp.Result)
	var list struct {
		Tools []struct {
			Name string `json:"name"`
		} `json:"tools"`
	}
	if err := json.Unmarshal(b, &list); err != nil {
		t.Fatalf("unmarshal tools/list: %v", err)
	}
	want := map[string]bool{
		"get_node_gre":        true,
		"apply_node_gre":      true,
		"reconnect_node_gre":  true,
		"disconnect_node_gre": true,
		"delete_node_gre":     true,
	}
	if len(list.Tools) != len(want) {
		t.Fatalf("expected %d GRE MCP tools for superadmin, got %d", len(want), len(list.Tools))
	}
	for _, tl := range list.Tools {
		if !want[tl.Name] {
			t.Fatalf("unexpected tool: %s", tl.Name)
		}
	}

	// Read-only MCP mode should expose only get_node_gre.
	roResp := superSrv.Handle(context.Background(), &mcp.Request{
		JSONRPC: "2.0",
		ID:      json.RawMessage(`2`),
		Method:  "tools/list",
	}, true)
	roB, _ := json.Marshal(roResp.Result)
	var roList struct {
		Tools []struct {
			Name string `json:"name"`
		} `json:"tools"`
	}
	_ = json.Unmarshal(roB, &roList)
	if len(roList.Tools) != 1 || roList.Tools[0].Name != "get_node_gre" {
		t.Fatalf("expected only get_node_gre in read-only MCP mode, got %+v", roList.Tools)
	}

	// Reseller should see zero GRE MCP tools.
	resellerSrv := mcp.NewServer("dns-ui", "test", nil)
	ws.registerGREMCP(resellerSrv, &store.Admin{ID: 2, Role: "reseller"})
	resResp := resellerSrv.Handle(context.Background(), &mcp.Request{
		JSONRPC: "2.0",
		ID:      json.RawMessage(`3`),
		Method:  "tools/list",
	}, false)
	resB, _ := json.Marshal(resResp.Result)
	var resList struct {
		Tools []struct {
			Name string `json:"name"`
		} `json:"tools"`
	}
	_ = json.Unmarshal(resB, &resList)
	if len(resList.Tools) != 0 {
		t.Fatalf("expected 0 GRE MCP tools for reseller, got %d", len(resList.Tools))
	}
}
