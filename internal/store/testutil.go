package store

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// TestDBConfig creates an isolated temporary PostgreSQL schema for a test and returns
// a Config pointing at that schema via search_path=<schema>,public plus a cleanup function.
// If neither DNS_UI_TEST_DATABASE_URL nor DNS_UI_DATABASE_URL is set, the test is skipped.
func TestDBConfig(t *testing.T, modify ...func(*Config)) (Config, func()) {
	t.Helper()

	baseURL := strings.TrimSpace(os.Getenv("DNS_UI_TEST_DATABASE_URL"))
	if baseURL == "" {
		baseURL = strings.TrimSpace(os.Getenv("DNS_UI_DATABASE_URL"))
	}
	if baseURL == "" {
		t.Skip("set DNS_UI_TEST_DATABASE_URL to run PostgreSQL/TimescaleDB tests")
	}

	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		t.Fatalf("generate test schema name: %v", err)
	}
	schema := "test_" + hex.EncodeToString(rnd[:])

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	conn, err := pgx.Connect(ctx, baseURL)
	if err != nil {
		t.Fatalf("connect base database: %v", err)
	}
	if _, err := conn.Exec(ctx, fmt.Sprintf(`CREATE SCHEMA %s`, pgx.Identifier{schema}.Sanitize())); err != nil {
		_ = conn.Close(ctx)
		t.Fatalf("create test schema %s: %v", schema, err)
	}
	_ = conn.Close(ctx)

	u, err := url.Parse(baseURL)
	if err != nil {
		t.Fatalf("parse database url: %v", err)
	}
	q := u.Query()
	q.Set("search_path", schema+",public")
	u.RawQuery = q.Encode()

	cfg := DefaultConfig(u.String())
	cfg.MinConns = 1
	cfg.MaxConns = 8
	for _, fn := range modify {
		if fn != nil {
			fn(&cfg)
		}
	}

	var once sync.Once
	cleanup := func() {
		once.Do(func() {
			dropCtx, dropCancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer dropCancel()
			c, err := pgx.Connect(dropCtx, baseURL)
			if err != nil {
				return
			}
			defer c.Close(dropCtx)
			_, _ = c.Exec(dropCtx, fmt.Sprintf(`DROP SCHEMA IF EXISTS %s CASCADE`, pgx.Identifier{schema}.Sanitize()))
		})
	}
	t.Cleanup(cleanup)

	return cfg, cleanup
}

// OpenTestDB opens a migrated *DB in an isolated temporary schema and registers cleanup.
func OpenTestDB(t *testing.T, modify ...func(*Config)) *DB {
	t.Helper()

	cfg, _ := TestDBConfig(t, modify...)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	db, err := Open(ctx, cfg, nil)
	if err != nil {
		t.Fatalf("Open test db: %v", err)
	}
	// Registered after TestDBConfig's schema-drop cleanup so Close runs first (LIFO).
	t.Cleanup(func() {
		_ = db.Close()
	})
	return db
}
