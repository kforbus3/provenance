package store

import (
	"context"
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/kforbus3/provenance/backend/internal/db"
)

// Tunables round-trip under their own prefix, a save is all-or-nothing, and the
// generic settings list never sees them.
func TestRuntimeSettingsRoundTripAndStayOutOfTheGenericList(t *testing.T) {
	url := os.Getenv("PROV_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("no test database offered; run via `make test-db`")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	pool, err := pgxpool.New(ctx, url)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer pool.Close()
	if _, err := db.Migrate(ctx, pool); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	s := &Store{pool: pool}
	t.Cleanup(func() { _ = s.SaveRuntimeSettings(context.Background(), nil, []string{"test.a", "test.b"}) })

	if err := s.SaveRuntimeSettings(ctx, map[string]json.RawMessage{
		"test.a": json.RawMessage(`{"v":"15m"}`),
		"test.b": json.RawMessage(`{"sealed":"abc"}`),
	}, nil); err != nil {
		t.Fatalf("save: %v", err)
	}
	got, err := s.RuntimeSettings(ctx)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if string(got["test.a"]) != `{"v": "15m"}` && string(got["test.a"]) != `{"v":"15m"}` {
		t.Fatalf("test.a = %s", got["test.a"])
	}
	if _, ok := got["test.b"]; !ok {
		t.Fatal("test.b missing")
	}

	// Update one, delete the other, delete one that was never stored.
	if err := s.SaveRuntimeSettings(ctx, map[string]json.RawMessage{"test.a": json.RawMessage(`{"v":"2h"}`)},
		[]string{"test.b", "test.never"}); err != nil {
		t.Fatalf("update: %v", err)
	}
	got, _ = s.RuntimeSettings(ctx)
	var a struct{ V string }
	_ = json.Unmarshal(got["test.a"], &a)
	if a.V != "2h" {
		t.Fatalf("update lost: %s", got["test.a"])
	}
	if _, ok := got["test.b"]; ok {
		t.Fatal("test.b not deleted")
	}

	// A failing statement rolls the whole save back.
	err = s.SaveRuntimeSettings(ctx, map[string]json.RawMessage{
		"test.a": json.RawMessage(`{"v":"9h"}`),
		"test.b": json.RawMessage(`not json`),
	}, nil)
	if err == nil {
		t.Fatal("invalid JSON was stored")
	}
	got, _ = s.RuntimeSettings(ctx)
	_ = json.Unmarshal(got["test.a"], &a)
	if a.V != "2h" {
		t.Fatalf("a failed save half-applied: test.a = %s", got["test.a"])
	}

	all, err := s.ListSettings(ctx)
	if err != nil {
		t.Fatalf("list settings: %v", err)
	}
	for k := range all {
		if IsRuntimeSettingKey(k) {
			t.Fatalf("generic list returned %s", k)
		}
	}
}
