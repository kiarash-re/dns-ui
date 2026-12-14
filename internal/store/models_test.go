package store

import (
	"errors"
	"reflect"
	"testing"
)

func TestDeleteGroupAndCleanupClients(t *testing.T) {
	db := OpenTestDB(t)

	node := &Node{
		Name:    "local",
		Local:   true,
		Enabled: true,
		Addr:    "127.0.0.1",
		L7:      true,
	}
	if err := db.SaveNode(node); err != nil {
		t.Fatalf("SaveNode: %v", err)
	}

	g1 := &Group{Name: "grp-1", Enabled: true, Layer: "L7", NodeID: node.ID, Domains: []string{"a.example"}}
	g2 := &Group{Name: "grp-2", Enabled: true, Layer: "L7", NodeID: node.ID, Domains: []string{"b.example"}}
	g3 := &Group{Name: "grp-3", Enabled: true, Layer: "L7", NodeID: node.ID, Domains: []string{"c.example"}}
	for _, g := range []*Group{g1, g2, g3} {
		if err := db.SaveGroup(g); err != nil {
			t.Fatalf("SaveGroup %s: %v", g.Name, err)
		}
	}

	c1 := &Client{Name: "c1", Enabled: true, IPs: []string{"192.0.2.1"}, AllGroups: false, Groups: []int64{g1.ID, g2.ID, g3.ID}}
	c2 := &Client{Name: "c2", Enabled: true, IPs: []string{"192.0.2.2"}, AllGroups: false, Groups: []int64{g2.ID}}
	c3 := &Client{Name: "c3", Enabled: true, IPs: []string{"192.0.2.3"}, AllGroups: false, Groups: []int64{g1.ID, g3.ID}}
	for _, c := range []*Client{c1, c2, c3} {
		if err := db.SaveClient(c); err != nil {
			t.Fatalf("SaveClient %s: %v", c.Name, err)
		}
	}

	updated, err := db.DeleteGroupAndCleanupClients(g2.ID)
	if err != nil {
		t.Fatalf("DeleteGroupAndCleanupClients: %v", err)
	}
	if updated != 2 {
		t.Fatalf("expected 2 updated clients, got %d", updated)
	}

	if _, err := db.Group(g2.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected deleted group to return ErrNotFound, got %v", err)
	}

	got1, err := db.Client(c1.ID)
	if err != nil {
		t.Fatalf("Client c1: %v", err)
	}
	if !reflect.DeepEqual(got1.Groups, []int64{g1.ID, g3.ID}) {
		t.Fatalf("c1 groups = %v, want [%d %d]", got1.Groups, g1.ID, g3.ID)
	}

	got2, err := db.Client(c2.ID)
	if err != nil {
		t.Fatalf("Client c2: %v", err)
	}
	if len(got2.Groups) != 0 {
		t.Fatalf("c2 groups = %v, want empty", got2.Groups)
	}

	got3, err := db.Client(c3.ID)
	if err != nil {
		t.Fatalf("Client c3: %v", err)
	}
	if !reflect.DeepEqual(got3.Groups, []int64{g1.ID, g3.ID}) {
		t.Fatalf("c3 groups = %v, want [%d %d]", got3.Groups, g1.ID, g3.ID)
	}

	// Deleting again returns ErrNotFound.
	if _, err := db.DeleteGroupAndCleanupClients(g2.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound on second delete, got %v", err)
	}
}
