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

// "Pending since" is what turns a reboot that is merely due into one that was
// missed, so it has to survive the checks that cannot date it, and must not
// survive the reboot. And the full inventory write must leave it alone -- that
// writer knows nothing about reboots and runs on its own clock.
func TestARebootCheckKeepsItsFirstSightingAndClearsOnReboot(t *testing.T) {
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
	h, err := s.CreateHost(ctx, HostInput{Hostname: "reboot-" + uuid.NewString()[:8]})
	if err != nil {
		t.Fatalf("create host: %v", err)
	}
	// A host with no inventory row (one deleted mid-sweep): the write must say it
	// landed nowhere rather than succeed at nothing.
	if err := s.UpdateHostReboot(ctx, uuid.New(), RebootCheck{CheckedAt: time.Now()}); err == nil {
		t.Fatal("a reboot check for a host that does not exist reported success")
	}
	now := time.Now().UTC().Truncate(time.Second)
	if err := s.UpsertInventory(ctx, h.ID, models.HostInventory{OSName: "Debian GNU/Linux 13", CollectedAt: &now}); err != nil {
		t.Fatalf("inventory: %v", err)
	}

	read := func() *models.HostInventory {
		t.Helper()
		got, err := s.GetHost(ctx, h.ID)
		if err != nil || got.Inventory == nil {
			t.Fatalf("get host: %v", err)
		}
		return got.Inventory
	}

	// Undated (marker file without an mtime): the first sighting is the date...
	first := now.Add(-48 * time.Hour)
	if err := s.UpdateHostReboot(ctx, h.ID, RebootCheck{Required: true, Reason: "requested by libc6",
		NewestKernel: "6.12.121+deb13-amd64", CheckedAt: first}); err != nil {
		t.Fatalf("first check: %v", err)
	}
	// ...and a later undated check keeps it rather than restarting the clock.
	if err := s.UpdateHostReboot(ctx, h.ID, RebootCheck{Required: true, Reason: "requested by libc6",
		NewestKernel: "6.12.121+deb13-amd64", CheckedAt: now}); err != nil {
		t.Fatalf("second check: %v", err)
	}
	inv := read()
	if inv.RebootRequired == nil || !*inv.RebootRequired || inv.RebootReason != "requested by libc6" ||
		inv.RebootRequiredSince == nil || !inv.RebootRequiredSince.Equal(first) ||
		inv.NewestKernel != "6.12.121+deb13-amd64" || inv.RebootCheckedAt == nil {
		t.Fatalf("after two undated checks: %+v", inv)
	}

	// The hourly inventory write knows nothing about reboots and must not touch them.
	later := now.Add(time.Hour)
	if err := s.UpsertInventory(ctx, h.ID, models.HostInventory{OSName: "Debian GNU/Linux 13", CollectedAt: &later}); err != nil {
		t.Fatalf("inventory again: %v", err)
	}
	if inv = read(); inv.RebootRequired == nil || !*inv.RebootRequired || inv.RebootRequiredSince == nil {
		t.Fatalf("the inventory write erased the reboot check: %+v", inv)
	}

	// A dated check uses the host's date.
	dated := now.Add(-72 * time.Hour)
	if err := s.UpdateHostReboot(ctx, h.ID, RebootCheck{Required: true, Since: &dated, CheckedAt: now}); err != nil {
		t.Fatalf("dated check: %v", err)
	}
	if inv = read(); inv.RebootRequiredSince == nil || !inv.RebootRequiredSince.Equal(dated) {
		t.Fatalf("since = %v, want the host's own date %v", inv.RebootRequiredSince, dated)
	}

	// Rebooted: nothing pending, and the date goes with it.
	if err := s.UpdateHostReboot(ctx, h.ID, RebootCheck{Required: false, NewestKernel: "6.12.121+deb13-amd64", CheckedAt: now}); err != nil {
		t.Fatalf("after reboot: %v", err)
	}
	if inv = read(); inv.RebootRequired == nil || *inv.RebootRequired || inv.RebootRequiredSince != nil || inv.RebootReason != "" {
		t.Fatalf("after the reboot: %+v", inv)
	}
}
