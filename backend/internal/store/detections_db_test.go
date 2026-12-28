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

// Which reports put a detection back in front of somebody is the whole point of the
// table: too eager and "resolved" means nothing, too shy and a returning intruder is
// silent.
func TestDetectionLifecycle(t *testing.T) {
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
	h, err := s.CreateHost(ctx, HostInput{Hostname: "detect-" + uuid.NewString()[:8]})
	if err != nil {
		t.Fatalf("create host: %v", err)
	}
	t0 := time.Now().Add(-time.Hour).UTC()
	apply := func(source string, snapshot bool, gen time.Time, errText string, fps ...string) int {
		t.Helper()
		rep := DetectionReport{Source: source, GeneratedAt: gen, Snapshot: snapshot, Error: errText, MaxAge: 24 * time.Hour}
		for _, fp := range fps {
			rep.Detections = append(rep.Detections, ReportedDetection{Fingerprint: fp, Severity: "high", Title: fp,
				Occurrences: 1, FirstSeen: gen, LastSeen: gen, Attrs: map[string]string{"k": "v"}})
		}
		opened, err := s.ApplyDetectionReport(ctx, h.ID, rep)
		if err != nil {
			t.Fatalf("apply: %v", err)
		}
		return len(opened)
	}
	find := func(title string) SecurityDetection {
		t.Helper()
		list, err := s.ListDetections(ctx, "", 0)
		if err != nil {
			t.Fatalf("list: %v", err)
		}
		for _, d := range list {
			if d.HostID == h.ID && d.Title == title {
				return d
			}
		}
		t.Fatalf("%s is not stored", title)
		return SecurityDetection{}
	}
	set := func(title, state, note string) {
		t.Helper()
		if n, err := s.SetDetectionState(ctx, []uuid.UUID{find(title).ID}, state, note, "alice"); err != nil || n != 1 {
			t.Fatalf("set state: n=%d err=%v", n, err)
		}
	}
	want := func(what string, got, n int, title, state string) {
		t.Helper()
		if d := find(title); got != n || d.State != state {
			t.Errorf("%s: opened %d (want %d), %s is %s (want %s)", what, got, n, title, d.State, state)
		}
	}

	want("first report", apply("filescan", true, t0, "", "a", "b"), 2, "a", DetectionOpen)
	want("same report again", apply("filescan", true, t0, "", "a", "b"), 0, "a", DetectionOpen)
	want("a failed scan clears nothing", apply("filescan", true, t0.Add(time.Minute), "boom"), 0, "a", DetectionOpen)
	want("b was deleted", apply("filescan", true, t0.Add(2*time.Minute), "", "a"), 0, "b", DetectionResolved)
	if d := find("b"); d.ClearedAt == nil || d.StateBy != "" {
		t.Errorf("b should be cleared by Provenance itself: %+v", d)
	}
	want("b came back", apply("filescan", true, t0.Add(3*time.Minute), "", "a", "b"), 1, "b", DetectionOpen)

	set("a", DetectionResolved, "cleaned")
	want("a report from before the decision", apply("filescan", true, t0.Add(4*time.Minute), "", "a", "b"), 0, "a", DetectionResolved)
	want("still there afterwards", apply("filescan", true, time.Now().Add(time.Minute), "", "a", "b"), 1, "a", DetectionOpen)
	set("a", DetectionIgnored, "")
	if d := find("a"); d.Note != "cleaned" || d.StateBy != "alice" || d.Attrs["k"] != "v" {
		t.Errorf("an empty note must keep the old one: %+v", d)
	}
	want("ignored stays ignored", apply("filescan", true, time.Now().Add(2*time.Minute), "", "a", "b"), 0, "a", DetectionIgnored)

	want("a honeypot hit", apply("honeypot", false, t0, "", "hit"), 1, "hit", DetectionOpen)
	want("ageing out of the log is not resolution", apply("honeypot", false, t0.Add(time.Minute), ""), 0, "hit", DetectionOpen)
	set("hit", DetectionResolved, "")
	want("it happened again", apply("honeypot", false, time.Now().Add(time.Minute), "", "hit"), 1, "hit", DetectionOpen)

	reps, err := s.ListDetectionReporters(ctx)
	if err != nil {
		t.Fatalf("reporters: %v", err)
	}
	n := 0
	for _, r := range reps {
		if r.HostID == h.ID {
			n++
			if r.Stale {
				t.Errorf("%s reported just now but is called overdue", r.Source)
			}
		}
	}
	if n != 2 {
		t.Errorf("%d reporters, want 2", n)
	}
	if _, err := s.CountDetections(ctx); err != nil {
		t.Errorf("count: %v", err)
	}
}
