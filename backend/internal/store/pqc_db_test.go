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

// The post-quantum state keeps three facts apart -- asked for, applied, observed --
// and every writer touches only its own. A writer that overwrote another's columns
// (an apply clearing the monitor's observation, a failed apply erasing what the
// last good one applied) would make the readiness report say something untrue.
func TestHostPQCRoundTripKeepsItsThreeFactsApart(t *testing.T) {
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
	h, err := s.CreateHost(ctx, HostInput{Hostname: "pqc-" + uuid.NewString()[:8]})
	if err != nil {
		t.Fatalf("create host: %v", err)
	}

	// Nothing yet is a state, not an error.
	p, err := s.GetHostPQC(ctx, h.ID)
	if err != nil || p.Policy != "" || p.SSHKex != "" || p.HasWGPSK {
		t.Fatalf("empty state: %+v, %v", p, err)
	}

	if err := s.RecordHostSSHKex(ctx, h.ID, "curve25519-sha256"); err != nil {
		t.Fatal(err)
	}
	if err := s.SetHostPQCPolicy(ctx, h.ID, "require"); err != nil {
		t.Fatal(err)
	}
	yes := true
	if err := s.RecordHostPQCProbe(ctx, h.ID, PQCProbe{OpenSSHVersion: "OpenSSH_10.0p2", SSHDKex: "mlkem768x25519-sha256", MLKEMCapable: &yes}); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordHostPQCApply(ctx, h.ID, PQCApplyRecord{Applied: "require", Steps: []string{"a", "b"}, OverlayState: "psk"}); err != nil {
		t.Fatal(err)
	}
	if err := s.SetHostWGPSK(ctx, h.ID, "sealed-value", "mlkem768x25519-sha256"); err != nil {
		t.Fatal(err)
	}
	p, _ = s.GetHostPQC(ctx, h.ID)
	if p.Policy != "require" || p.AppliedPolicy != "require" || p.AppliedAt == nil || p.SSHKex != "curve25519-sha256" ||
		p.MLKEMCapable == nil || !*p.MLKEMCapable || !p.HasWGPSK || p.WGPSKKex != "mlkem768x25519-sha256" ||
		len(p.ApplySteps) != 2 || p.OverlayState != "psk" {
		t.Fatalf("round trip lost a fact: %+v", p)
	}

	// A FAILED apply records its error and steps but keeps what was last applied: the
	// host was rolled back to it, so it is still the truth.
	if err := s.RecordHostPQCApply(ctx, h.ID, PQCApplyRecord{Err: "refused", Steps: []string{"x"}}); err != nil {
		t.Fatal(err)
	}
	p, _ = s.GetHostPQC(ctx, h.ID)
	if p.AppliedPolicy != "require" || p.ApplyError != "refused" || p.SSHKex != "curve25519-sha256" || !p.HasWGPSK {
		t.Fatalf("a failed apply overwrote applied state: %+v", p)
	}

	// The sealed key is readable for a standby hub rebuild, never through the state.
	if v, _ := s.GetHostWGPSK(ctx, h.ID); v != "sealed-value" {
		t.Fatalf("sealed key %q", v)
	}
	if ok, err := s.ReplaceSealedWGPSK(ctx, h.ID, "stale", "x"); err != nil || ok {
		t.Fatalf("replacing a value that is no longer current must not match: %v %v", ok, err)
	}
	if err := s.SetHostWGPSK(ctx, h.ID, "", ""); err != nil {
		t.Fatal(err)
	}
	if p, _ = s.GetHostPQC(ctx, h.ID); p.HasWGPSK || p.OverlayState != "none" {
		t.Fatalf("clearing the key: %+v", p)
	}

	// Every host appears in the report, including one nobody has looked at.
	h2, err := s.CreateHost(ctx, HostInput{Hostname: "pqc-none-" + uuid.NewString()[:8]})
	if err != nil {
		t.Fatal(err)
	}
	rows, err := s.ListHostPQC(ctx)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[uuid.UUID]bool{}
	for _, r := range rows {
		seen[r.HostID] = true
	}
	if !seen[h.ID] || !seen[h2.ID] {
		t.Fatal("the report left out a host")
	}

	// The row goes with its host.
	if err := s.DeleteHost(ctx, h.ID); err != nil {
		t.Fatalf("delete host: %v", err)
	}
	var n int
	_ = pool.QueryRow(ctx, `SELECT count(*) FROM host_pqc WHERE host_id=$1`, h.ID).Scan(&n)
	if n != 0 {
		t.Fatal("host_pqc row outlived its host")
	}
}
