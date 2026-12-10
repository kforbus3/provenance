package store

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/kforbus3/provenance/backend/internal/db"
)

// The side menu's first choices are seeded once and never over an administrator's;
// saves merge; usage reads what each feature keeps.
func TestMenuChoicesSeedOnceAndMerge(t *testing.T) {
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
	clear := func() { _, _ = pool.Exec(context.Background(), `DELETE FROM settings WHERE key = 'features'`) }
	clear()
	t.Cleanup(clear)

	if _, saved, err := s.MenuChoices(ctx); err != nil || saved {
		t.Fatalf("before anything is saved: saved=%v err=%v", saved, err)
	}
	usage, err := s.MenuUsage(ctx)
	if err != nil {
		t.Fatalf("usage: %v", err)
	}
	for _, k := range []string{"databases", "kubernetes", "sessions", "proxmox", "approvals", "imaging"} {
		if _, ok := usage[k]; !ok {
			t.Errorf("usage has no %q", k)
		}
	}

	// A database registered: usage says so.
	if _, err := pool.Exec(ctx, `INSERT INTO databases (name, address) VALUES ('menu-test', 'db.example.test')`); err != nil {
		t.Fatalf("insert a database: %v", err)
	}
	t.Cleanup(func() { _, _ = pool.Exec(context.Background(), `DELETE FROM databases WHERE name = 'menu-test'`) })
	if usage, _ = s.MenuUsage(ctx); !usage["databases"] {
		t.Error("a registered database does not count as using Databases")
	}

	stored, err := s.SeedMenuChoices(ctx, map[string]bool{"proxmox": true, "kubernetes": false})
	if err != nil || !stored {
		t.Fatalf("first seed: stored=%v err=%v", stored, err)
	}
	// An administrator turns Kubernetes on; a later seed (another instance, a
	// restart) must not undo it.
	merged, err := s.SaveMenuChoices(ctx, map[string]bool{"kubernetes": true})
	if err != nil || !merged["kubernetes"] || !merged["proxmox"] {
		t.Fatalf("save merges: %v %v", merged, err)
	}
	if again, err := s.SeedMenuChoices(ctx, map[string]bool{"kubernetes": false}); err != nil || again {
		t.Fatalf("a second seed stored over saved choices: %v %v", again, err)
	}
	got, saved, err := s.MenuChoices(ctx)
	if err != nil || !saved || !got["kubernetes"] || !got["proxmox"] {
		t.Fatalf("after re-seed: %v saved=%v err=%v", got, saved, err)
	}
}
