package store

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestFederationShardSecret(t *testing.T) {
	s := FederationShard{APIToken: "never-show-token", HasToken: true, BaseURL: "https://peer.example.org"}
	raw, err := json.Marshal(s)
	if err != nil || strings.Contains(string(raw), s.APIToken) || !strings.Contains(string(raw), `"has_token":true`) {
		t.Fatal("unsafe shard JSON")
	}
	secret := []byte("test panel secret used for federation")
	a, err := sealFederationToken(secret, s.BaseURL, s.APIToken)
	if err != nil {
		t.Fatal(err)
	}
	b, err := sealFederationToken(secret, s.BaseURL, s.APIToken)
	if err != nil || a == b || strings.Contains(a, s.APIToken) {
		t.Fatal("token not randomized or not encrypted")
	}
	if _, err := sealFederationToken(nil, s.BaseURL, s.APIToken); err == nil {
		t.Fatal("accepted missing key")
	}
	if _, err := openFederationToken(secret, "https://other.example.org", a); err == nil {
		t.Fatal("ciphertext transferable to a different peer")
	}
}

func TestFederationStore(t *testing.T) {
	db := OpenTestDB(t)
	ctx := t.Context()
	secret := []byte("test panel secret used for federation")
	s := FederationShard{Name: "West", BaseURL: "https://peer.example.org", APIToken: "opaque-bearer", Enabled: true, Weight: 100, MaxClients: 25}
	if err := db.CreateFederationShard(ctx, &s, secret); err != nil {
		t.Fatal(err)
	}
	var enc string
	if err := db.Pool.QueryRow(ctx, "SELECT api_token_enc FROM federation_shards WHERE id=$1", s.ID).Scan(&enc); err != nil || enc == "" || strings.Contains(enc, s.APIToken) {
		t.Fatal("missing or plaintext secret", err)
	}
	if _, err := db.GetFederationShard(ctx, s.ID, []byte("incorrect key")); err == nil {
		t.Fatal("accepted incorrect key")
	}
	s.APIToken = "  "
	s.Region = "us"
	if err := db.UpdateFederationShard(ctx, &s, secret); err != nil {
		t.Fatal(err)
	}
	got, err := db.GetFederationShard(ctx, s.ID, secret)
	if err != nil || got.APIToken != "opaque-bearer" || !got.HasToken || got.Region != "us" {
		t.Fatal("lost shard settings", err)
	}
	got.LastStatus, got.LastClients, got.LastActiveClients, got.LastVersion = "ok", 8, 5, "v2"
	if err := db.UpdateFederationShardHealth(ctx, got); err != nil {
		t.Fatal(err)
	}
	all, err := db.ListFederationShards(ctx)
	if err != nil || len(all) != 1 || all[0].APIToken != "" || !all[0].HasToken || all[0].LastCheckedAt == nil || all[0].LastClients != 8 || all[0].LastActiveClients != 5 || all[0].LastVersion != "v2" {
		t.Fatal("unexpected shard metadata", err)
	}
	s.APIToken = "rotated"
	if err := db.UpdateFederationShard(ctx, &s, secret); err != nil {
		t.Fatal(err)
	}
	if got, err := db.GetFederationShard(ctx, s.ID, secret); err != nil || got.APIToken != "rotated" {
		t.Fatal("rotation failed", err)
	}
	c := FederationClient{ExternalID: "sub-a", ShardID: s.ID, RemoteClientID: 42, Username: "Alice", PlanName: "Gold", Status: "active", IdempotencyKey: "key1", RequestHash: "digest"}
	if err := db.UpsertFederationClient(ctx, &c); err != nil {
		t.Fatal(err)
	}
	c.PlanName = "Silver"
	if err := db.UpsertFederationClient(ctx, &c); err != nil {
		t.Fatal(err)
	}
	saved, err := db.GetFederationClientByIdempotencyKey(ctx, "key1")
	if err != nil || saved.ID != c.ID || saved.PlanName != "Silver" || saved.RequestHash != "digest" {
		t.Fatal("idempotency lookup", err)
	}
	c.ExternalID = "sub-b"
	if err := db.UpsertFederationClient(ctx, &c); err == nil {
		t.Fatal("allowed duplicate idempotency key")
	}
	c.IdempotencyKey = "key2"
	c.RemoteClientID = 73
	if err := db.UpsertFederationClient(ctx, &c); err != nil {
		t.Fatal(err)
	}
	if err := db.UpdateFederationClientStatus(ctx, saved.ID, "suspended"); err != nil {
		t.Fatal(err)
	}
	first, err := db.GetFederationClientByExternalID(ctx, "sub-a")
	if err != nil || first.Status != "suspended" {
		t.Fatal("status update", err)
	}
	f := FederationClientSearch{Query: "aLi", Page: 2, Limit: 1}
	items, total, err := db.SearchFederationClients(ctx, f)
	if err != nil || total != 2 || len(items) != 1 || items[0].ExternalID != "sub-b" {
		t.Fatal("pagination", err)
	}
	f.Page, f.ShardID, f.Status = 1, s.ID, "suspended"
	items, total, err = db.SearchFederationClients(ctx, f)
	if err != nil || total != 1 || len(items) != 1 || items[0].ExternalID != "sub-a" {
		t.Fatal("search filters", err)
	}
	if err := db.DeleteFederationClient(ctx, first.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.GetFederationClientByExternalID(ctx, "sub-a"); !errors.Is(err, ErrNotFound) {
		t.Fatal("client still exists", err)
	}
	if err := db.DeleteFederationShard(ctx, s.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.GetFederationShard(ctx, s.ID, secret); !errors.Is(err, ErrNotFound) {
		t.Fatal("shard still exists", err)
	}
}

func TestFederationShardURLRotation(t *testing.T) {
	db, ctx := OpenTestDB(t), t.Context()
	secret := []byte("panel secret")
	s := FederationShard{Name: "west", BaseURL: "https://peer.example.org/panel", APIToken: "old-token"}
	if err := db.CreateFederationShard(ctx, &s, secret); err != nil {
		t.Fatal(err)
	}
	s.BaseURL += "/"
	s.APIToken = ""
	if err := db.UpdateFederationShard(ctx, &s, secret); err != nil {
		t.Fatal("equivalent URL requires a new token", err)
	}
	s.BaseURL, s.APIToken = "https://new.example.org/panel", "  "
	if err := db.UpdateFederationShard(ctx, &s, secret); err == nil {
		t.Fatal("changed URL without replacing token")
	}
	got, err := db.GetFederationShard(ctx, s.ID, secret)
	if err != nil || got.BaseURL != "https://peer.example.org/panel" || got.APIToken != "old-token" {
		t.Fatal("rejected update modified shard", err)
	}
	s.APIToken = "replacement-token"
	if err := db.UpdateFederationShard(ctx, &s, secret); err != nil {
		t.Fatal(err)
	}
	if got, err := db.GetFederationShard(ctx, s.ID, secret); err != nil || got.BaseURL != s.BaseURL || got.APIToken != "replacement-token" {
		t.Fatal("replacement credential not bound to new URL", err)
	}
}

func TestFederationCommittedReservationConsumesLastSlot(t *testing.T) {
	db, ctx := OpenTestDB(t), t.Context()
	secret := []byte("panel secret")
	s := FederationShard{Name: "last", BaseURL: "https://peer.example.org", APIToken: "token", Enabled: true, MaxClients: 100}
	if err := db.CreateFederationShard(ctx, &s, secret); err != nil {
		t.Fatal(err)
	}
	s.LastStatus, s.LastClients, s.LastActiveClients = "ok", 99, 90
	if err := db.UpdateFederationShardHealth(ctx, &s); err != nil {
		t.Fatal(err)
	}
	c := FederationClient{ExternalID: "one", ShardID: s.ID, IdempotencyKey: "key1", RequestHash: "hash1"}
	if err := db.ReserveFederationClient(ctx, &c, s.UpdatedAt); err != nil {
		t.Fatal(err)
	}
	c.RemoteClientID, c.Status = 100, "active"
	for range 2 {
		if err := db.UpsertFederationClient(ctx, &c); err != nil {
			t.Fatal(err)
		}
	}
	other := FederationClient{ExternalID: "two", ShardID: s.ID, IdempotencyKey: "key2", RequestHash: "hash2"}
	if err := db.ReserveFederationClient(ctx, &other, s.UpdatedAt); !errors.Is(err, ErrFederationFull) {
		t.Errorf("last slot reused after activation: %v", err)
	}
	// A probe started before activation must not put the slot back.
	_ = db.UpdateFederationShardHealth(ctx, &s)
	got, err := db.GetFederationShard(ctx, s.ID, secret)
	if err != nil || got.LastClients != 100 || got.LastActiveClients != 91 {
		t.Fatalf("capacity after replay and stale probe = %+v, %v", got, err)
	}
}
