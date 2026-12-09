package store

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/kforbus3/provenance/backend/internal/db"
	"github.com/kforbus3/provenance/backend/internal/models"
)

// The mirror check decides what to compare from what hosts report, and its
// verdict is only as good as the "first seen behind" dates that survive between
// runs.
func TestAptSourcesAggregateAndMirrorChecksRoundTrip(t *testing.T) {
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
	mirror := "http://mirror-" + uuid.NewString()[:8] + ".lan/"
	now := time.Now().UTC().Truncate(time.Second)
	for i := 0; i < 2; i++ {
		h, err := s.CreateHost(ctx, HostInput{Hostname: "aptsrc-" + uuid.NewString()[:8]})
		if err != nil {
			t.Fatalf("create host: %v", err)
		}
		if err := s.UpdateHostAptSources(ctx, uuid.New(), nil, now); err == nil {
			t.Fatal("apt sources for a host that does not exist reported success")
		}
		if err := s.UpsertInventory(ctx, h.ID, models.HostInventory{OSName: "Debian GNU/Linux 13", CollectedAt: &now}); err != nil {
			t.Fatalf("inventory: %v", err)
		}
		src := []models.AptSource{{URI: mirror, Suite: "trixie-security", Component: "main", Arch: "amd64"}}
		if i == 0 {
			src = append(src, models.AptSource{URI: mirror, Suite: "trixie", Component: "contrib", Arch: "amd64"})
		}
		if err := s.UpdateHostAptSources(ctx, h.ID, src, now); err != nil {
			t.Fatalf("apt sources: %v", err)
		}
	}
	uses, err := s.AptSourcesInUse(ctx)
	if err != nil {
		t.Fatalf("in use: %v", err)
	}
	got := map[string]int{}
	for _, u := range uses {
		if u.URI == mirror {
			got[u.Suite+"/"+u.Component] = u.Hosts
		}
	}
	if got["trixie-security/main"] != 2 || got["trixie/contrib"] != 1 || len(got) != 2 {
		t.Fatalf("aggregated = %v", got)
	}

	since := now.Add(-40 * time.Hour)
	c := AptMirrorCheck{MirrorURI: mirror, Suite: "trixie-security", UpstreamURI: "https://security.debian.org/debian-security",
		CheckedAt: now, MirrorDate: &since, UpstreamDate: &now, Compared: 2598, Outdated: 1,
		Behind:      []AptBehind{{Package: "openssl", Mirror: "3.5.1-1", Upstream: "3.5.4-1", FirstSeen: since}},
		BehindSince: &since}
	if err := s.SaveAptMirrorCheck(ctx, c); err != nil {
		t.Fatalf("save: %v", err)
	}
	c.Error, c.ErrorSince = "mirror: timeout", &now
	if err := s.SaveAptMirrorCheck(ctx, c); err != nil {
		t.Fatalf("update: %v", err)
	}
	list, err := s.ListAptMirrorChecks(ctx)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	var found *AptMirrorCheck
	for i := range list {
		if list[i].MirrorURI == mirror {
			found = &list[i]
		}
	}
	if found == nil || found.Compared != 2598 || found.Outdated != 1 || len(found.Behind) != 1 ||
		!found.Behind[0].FirstSeen.Equal(since) || found.BehindSince == nil || !found.BehindSince.Equal(since) ||
		found.Error != "mirror: timeout" || found.ErrorSince == nil {
		t.Fatalf("round trip: %+v", found)
	}
	if err := s.DeleteAptMirrorCheck(ctx, mirror, "trixie-security"); err != nil {
		t.Fatalf("delete: %v", err)
	}
}
