package store

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/kforbus3/provenance/backend/internal/db"
)

// The evaluator's whole memory of what it has announced lives in this table, so
// a column that does not round-trip is an alert that repeats (notified_level
// lost) or never resolves (absent_since lost) after the next restart.
func TestAlertStatesRoundTripAndGoWithTheirHost(t *testing.T) {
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
	h, err := s.CreateHost(ctx, HostInput{Hostname: "alertstate-" + uuid.NewString()[:8]})
	if err != nil {
		t.Fatalf("create host: %v", err)
	}
	since := time.Now().Add(-2 * time.Hour).UTC().Truncate(time.Microsecond)
	notified := since.Add(time.Minute)
	key := "disk:" + h.ID.String()
	in := AlertState{Key: key, Source: "disk", EventType: "host.disk", Level: "critical",
		Title: "x: disk 4% free", Body: "detail", HostID: &h.ID, Since: since,
		LastSeenAt: notified, NotifiedLevel: "warning", LastNotifiedAt: &notified}
	if err := s.SaveAlertState(ctx, in); err != nil {
		t.Fatalf("save: %v", err)
	}
	// An update of the same key replaces every column.
	absent := notified.Add(time.Minute)
	in.AbsentSince = &absent
	in.NotifiedLevel = "critical"
	if err := s.SaveAlertState(ctx, in); err != nil {
		t.Fatalf("update: %v", err)
	}
	got := findAlertState(ctx, t, s, key)
	if got == nil || got.Level != "critical" || got.NotifiedLevel != "critical" ||
		got.AbsentSince == nil || !got.AbsentSince.Equal(absent) || !got.Since.Equal(since) ||
		got.HostID == nil || *got.HostID != h.ID || got.LastNotifiedAt == nil {
		t.Fatalf("round trip lost a column: %+v", got)
	}

	if err := s.DeleteHost(ctx, h.ID); err != nil {
		t.Fatalf("delete host: %v", err)
	}
	if findAlertState(ctx, t, s, key) != nil {
		t.Fatalf("a deleted host's alert state survived it")
	}
	if err := s.DeleteAlertState(ctx, key); err != nil {
		t.Fatalf("deleting an already-gone key must not fail: %v", err)
	}
}

func findAlertState(ctx context.Context, t *testing.T, s *Store, key string) *AlertState {
	t.Helper()
	all, err := s.ListAlertStates(ctx)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	for i := range all {
		if all[i].Key == key {
			return &all[i]
		}
	}
	return nil
}
