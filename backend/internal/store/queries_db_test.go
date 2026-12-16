package store

import (
	"context"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/kforbus3/provenance/backend/internal/db"
)

// Every read query in this package, executed against a real PostgreSQL.
//
// Nothing here asserts what comes BACK. An empty database returns empty results,
// and that is the point: the failure this exists for is a query that cannot run
// at all.
//
// DiscoveredProjects shipped with a comma where it needed CROSS JOIN LATERAL, so
// a LEFT JOIN could not see the table it joined on. It failed to parse on every
// call, from the release that introduced the screen it feeds — and that screen
// said "no compose projects found yet", which reads as a fact about the fleet.
// The package has no database in its tests and the panel's test mocks the API,
// so a query that could not parse passed the whole gate, twice over.
//
// A compile error in the same file is caught in milliseconds. SQL in a string
// gets no such treatment unless something runs it.
func TestStoreQueriesParse(t *testing.T) {
	// Either name. This test arrived with PROVENANCE_TEST_DB_URL and its own
	// `make store-queries` target; the later containerised target (`make test-db`)
	// standardised on PROV_TEST_DATABASE_URL, and adding this test to it made it
	// SKIP -- which reads as a pass. Accepting both means the query-execution
	// check runs wherever a database is offered, rather than only where somebody
	// remembered which spelling that target used.
	url := os.Getenv("PROV_TEST_DATABASE_URL")
	if url == "" {
		url = os.Getenv("PROVENANCE_TEST_DB_URL")
	}
	if url == "" {
		t.Skip("no test database offered (PROV_TEST_DATABASE_URL or PROVENANCE_TEST_DB_URL); " +
			"run via `make test-db` or `make store-queries`")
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

	id := uuid.New()
	// Each entry runs one query. Add a line here when adding a read method --
	// it costs nothing and is the only thing standing between a malformed query
	// and production.
	cases := []struct {
		name string
		run  func() error
	}{
		{"DiscoveredProjects", func() error { _, err := s.DiscoveredProjects(ctx); return err }},
		{"ImageUpdates", func() error { _, err := s.ImageUpdates(ctx); return err }},
		{"ImageUpdatesWithHosts", func() error { _, err := s.ImageUpdatesWithHosts(ctx, "provenance"); return err }},
		{"TrackedImages", func() error { _, err := s.TrackedImages(ctx); return err }},
		{"EnabledStackComposes", func() error { _, err := s.EnabledStackComposes(ctx); return err }},
		{"LastCheckedAt", func() error { _, err := s.LastCheckedAt(ctx); return err }},
		{"StaleImageChecks", func() error {
			_, err := s.StaleImageChecks(ctx, []TrackedImage{{Repository: "a/b", Tag: "1"}}, time.Hour)
			return err
		}},
		{"PutCachedTags", func() error { return s.PutCachedTags(ctx, "a/b", []string{"1.0"}, true) }},
		{"CachedTags", func() error { _, _, _ = s.CachedTags(ctx, "a/b", time.Hour); return nil }},
		{"ListStacks", func() error { _, err := s.ListStacks(ctx, nil); return err }},
		{"ListStacksForHost", func() error { _, err := s.ListStacks(ctx, &id); return err }},
		{"ListUpdateRollouts", func() error { _, err := s.ListUpdateRollouts(ctx); return err }},
		{"ActiveUpdateRollouts", func() error { _, err := s.ActiveUpdateRollouts(ctx); return err }},
		{"UpdateRolloutHosts", func() error { _, err := s.UpdateRolloutHosts(ctx, id); return err }},
		{"HostsRunningAnyImage", func() error {
			_, err := s.HostsRunningAnyImage(ctx, []RolloutImage{{Repository: "a/b", FromTag: "1", ToTag: "2"}})
			return err
		}},
		{"HostContainers", func() error { _, err := s.HostContainers(ctx, id); return err }},
		{"DeleteFinishedUpdateRollouts", func() error { _, err := s.DeleteFinishedUpdateRollouts(ctx); return err }},
		{"DeleteUpdateRollout", func() error { return s.DeleteUpdateRollout(ctx, id) }},
		{"MarkStackDeploying", func() error { return s.MarkStackDeploying(ctx, id) }},
		{"PruneImageUpdates", func() error { return s.PruneImageUpdates(ctx, []TrackedImage{{Repository: "a/b", Tag: "1"}}) }},
		{"UnhealthyContainers", func() error { _, err := s.UnhealthyContainers(ctx); return err }},
		{"ListNetScans", func() error { _, err := s.ListNetScans(ctx, &id, &id, 10); return err }},
		{"LatestNetScans", func() error { _, err := s.LatestNetScans(ctx); return err }},
		{"LatestNetScansForHost", func() error { _, err := s.LatestNetScansForHost(ctx, id); return err }},
		{"ExposedServices", func() error { _, err := s.ExposedServices(ctx); return err }},
		{"PreviousNetPorts", func() error { _, _, err := s.PreviousNetPorts(ctx, id); return err }},
		{"ListNetScanRanges", func() error { _, err := s.ListNetScanRanges(ctx); return err }},
		{"NetScanAddressIndex", func() error { _, err := s.NetScanAddressIndex(ctx); return err }},
		{"LatestNetScansBySource", func() error { _, err := s.LatestNetScansBySource(ctx); return err }},
		{"ExportNetScanFindings", func() error {
			_, err := s.ExportNetScanFindings(ctx, time.Now().Add(-time.Hour), time.Now())
			return err
		}},
		{"LatestNetScansForAssistant", func() error { _, err := s.LatestNetScansForAssistant(ctx, id, false); return err }},
		{"LatestVulnCVEsForHost", func() error { _, _, err := s.LatestVulnCVEsForHost(ctx, id); return err }},
		{"ListAlertStates", func() error { _, err := s.ListAlertStates(ctx); return err }},
		{"RuntimeSettings", func() error { _, err := s.RuntimeSettings(ctx); return err }},
		{"MenuUsage", func() error { _, err := s.MenuUsage(ctx); return err }},
		{"MenuChoices", func() error { _, _, err := s.MenuChoices(ctx); return err }},
		{"ListSettings", func() error { _, err := s.ListSettings(ctx); return err }},
		{"DeleteAlertState", func() error { return s.DeleteAlertState(ctx, "disk:"+id.String()) }},
		{"MarkInventoryStale", func() error { _ = s.MarkInventoryStale(ctx, id); return nil }},
		{"AptSourcesInUse", func() error { _, err := s.AptSourcesInUse(ctx); return err }},
		{"ListAptMirrorChecks", func() error { _, err := s.ListAptMirrorChecks(ctx); return err }},
		{"GetHostPQC", func() error { _, err := s.GetHostPQC(ctx, id); return err }},
		{"ListHostPQC", func() error { _, err := s.ListHostPQC(ctx); return err }},
		{"GetHostWGPSK", func() error { _, err := s.GetHostWGPSK(ctx, id); return err }},
		{"SealedWGPSKs", func() error { _, err := s.SealedWGPSKs(ctx); return err }},
		{"ListWGPeers", func() error { _, err := s.ListWGPeers(ctx); return err }},
		{"QueryHostsForAssistantReboot", func() error {
			yes := true
			_, err := s.QueryHostsForAssistant(ctx, HostQuery{RebootRequired: &yes, IsSuperAdmin: true})
			return err
		}},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if err := c.run(); malformed(err) {
				t.Errorf("%s: %v", c.name, err)
			}
		})
	}

	// A method added without a line above is a query nothing runs. Named
	// explicitly rather than counted, so the failure says which.
	covered := map[string]bool{}
	for _, c := range cases {
		covered[c.name] = true
	}
	for _, m := range []string{
		"DiscoveredProjects", "ImageUpdates", "ImageUpdatesWithHosts", "TrackedImages",
		"EnabledStackComposes", "LastCheckedAt", "ListStacks", "ListUpdateRollouts",
		"UnhealthyContainers", "ListNetScans", "LatestNetScans", "LatestNetScansForHost",
		"ExposedServices", "PreviousNetPorts", "ListNetScanRanges", "LatestVulnCVEsForHost",
		"NetScanAddressIndex", "LatestNetScansBySource",
	} {
		if !covered[m] {
			t.Errorf("%s is not exercised here", m)
		}
		if _, ok := reflect.TypeOf(s).MethodByName(m); !ok {
			t.Errorf("%s no longer exists; update this list", m)
		}
	}
}

// malformed reports whether an error means the QUERY is wrong, as opposed to the
// database simply not holding the row asked for.
//
// An empty database is the point of this test, so "no rows" and a foreign key
// violation are expected and say nothing about the SQL. PostgreSQL class 42 is
// the one that matters: 42601 syntax error, 42703 undefined column, 42P01
// undefined table — which is exactly what DiscoveredProjects returned on every
// call for as long as it existed.
func malformed(err error) bool {
	if err == nil || errors.Is(err, pgx.ErrNoRows) {
		return false
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return strings.HasPrefix(pgErr.SQLState(), "42")
	}
	// Not a database error at all — a connection or scan problem, which is worth
	// failing on rather than silently tolerating.
	return true
}
