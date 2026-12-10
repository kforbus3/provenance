package insights

import (
	"context"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/kforbus3/provenance/backend/internal/models"
)

func TestLinregFitsAKnownLine(t *testing.T) {
	// y = -2x + 100 (disk free falling 2%/day from 100%).
	xs := []float64{0, 1, 2, 3, 4}
	ys := []float64{100, 98, 96, 94, 92}
	slope, intercept, r2, ok := linreg(xs, ys)
	if !ok {
		t.Fatal("expected ok")
	}
	if math.Abs(slope-(-2)) > 1e-9 {
		t.Fatalf("slope = %v, want -2", slope)
	}
	if math.Abs(intercept-100) > 1e-9 {
		t.Fatalf("intercept = %v, want 100", intercept)
	}
	if math.Abs(r2-1) > 1e-9 {
		t.Fatalf("r2 = %v, want 1 for a perfect line", r2)
	}
}

func TestLinregRejectsZeroVariance(t *testing.T) {
	// All x identical: slope is undefined.
	if _, _, _, ok := linreg([]float64{3, 3, 3}, []float64{1, 2, 3}); ok {
		t.Fatal("expected ok=false for zero x-variance")
	}
}

func TestSeverityRankOrdersCriticalFirst(t *testing.T) {
	if !(severityRank(SeverityCritical) < severityRank(SeverityWarning) &&
		severityRank(SeverityWarning) < severityRank(SeverityInfo)) {
		t.Fatal("severity ranking is not critical < warning < info")
	}
}

func TestProjectRunwayTrends(t *testing.T) {
	// Flat at 13% free for a week: low, but not filling (the nas case).
	if _, _, trend := projectRunway([]float64{0, 1, 2, 3, 4, 5, 6}, []float64{13, 13, 13.1, 13, 12.98, 13, 13}); trend != TrendSteady {
		t.Errorf("flat series: trend = %q, want %q", trend, TrendSteady)
	}
	// Too few samples to fit anything.
	if _, _, trend := projectRunway([]float64{0, 1, 2}, []float64{20, 18, 16}); trend != TrendUnknown {
		t.Errorf("3 samples: trend = %q, want %q", trend, TrendUnknown)
	}
	// Falling 2%/day, now at 12%: full in ~6 days, perfect fit.
	days, conf, trend := projectRunway([]float64{0, 1, 2, 3, 4}, []float64{20, 18, 16, 14, 12})
	if trend != TrendFilling || conf != "high" || math.Abs(days-6) > 1e-9 {
		t.Errorf("falling series: days=%v conf=%q trend=%q, want 6 high filling", days, conf, trend)
	}
	// Already projected at or below zero: filling, zero days left.
	if days, _, trend := projectRunway([]float64{0, 1, 2, 3}, []float64{6, 4, 2, 0}); trend != TrendFilling || days != 0 {
		t.Errorf("exhausted series: days=%v trend=%q, want 0 filling", days, trend)
	}
}

// devbox, 2026-12-03 18:00 to 12-10 18:00 in six-hour averages of free %: a build
// filled it to 3.5%, a cleanup took it to 31.9%, and it then sat flat for two days.
// The week-long fit still said "full in ~10 days (low confidence)" and raised a
// disk alert for space that had already been reclaimed.
var devboxWeek = []float64{
	21.6, 36.1, 39.8, 39.8, 39.8, 39.8, 39.7, 39.7, 30.3, 29.6, 29.6, 29.6, 29.6, 23.4,
	22.8, 22.8, 22.8, 7.5, 3.5, 3.5, 4.9, 31.9, 31.9, 31.9, 31.9, 31.4, 31.0, 31.0, 31.0,
}

func sixHourly(n int) []float64 {
	xs := make([]float64, n)
	for i := range xs {
		xs[i] = float64(i) / 4
	}
	return xs
}

func TestARunwayFitStartsAfterTheLastCleanup(t *testing.T) {
	days, _, trend := projectRunway(sixHourly(len(devboxWeek)), devboxWeek)
	if trend == TrendFilling && days <= runwayWarnDays {
		t.Fatalf("devbox after its cleanup: full in %.0f days (%s), want no runway warning", days, trend)
	}
	// What it projects from is the two flat days after the cleanup.
	if got := sinceLastCleanup(devboxWeek); devboxWeek[got] != 31.9 || devboxWeek[got-1] != 4.9 {
		t.Errorf("fit starts at %d (%v), want the first sample after 4.9 -> 31.9", got, devboxWeek[got])
	}
}

func TestAHostFillingSinceItsCleanupStillWarns(t *testing.T) {
	// Cleaned from 5% to 40%, then losing 4 points a day: full in ~5 days from 20%.
	ys := []float64{8, 6, 5, 40, 39, 38, 37, 36, 35, 34, 33, 32, 31, 30, 29, 28, 27, 26, 25, 24, 23, 22, 21, 20}
	days, _, trend := projectRunway(sixHourly(len(ys)), ys)
	if trend != TrendFilling || math.Abs(days-5) > 0.01 {
		t.Fatalf("days=%v trend=%q, want ~5 filling", days, trend)
	}
}

func TestRoutineChurnDoesNotRestartTheFit(t *testing.T) {
	// A nightly backup rotation: 2.4 points used while the new one is written, freed
	// when the oldest is deleted, net a little down each day. Every rise is under the
	// cleanup threshold, so the whole week is fitted and the slow decline is seen.
	var ys []float64
	free := 30.0
	for d := 0; d < 7; d++ {
		ys = append(ys, free, free-2.4, free-0.4, free-0.4)
		free -= 0.4
	}
	if got := sinceLastCleanup(ys); got != 0 {
		t.Fatalf("fit starts at %d, want 0 (no cleanup in a rotation)", got)
	}
	if _, _, trend := projectRunway(sixHourly(len(ys)), ys); trend != TrendFilling {
		t.Errorf("trend = %q, want filling (0.4%%/day)", trend)
	}
}

func TestAFitNeedsHalfADayAfterACleanup(t *testing.T) {
	// Four hourly samples right after a cleanup: too short to project from, however
	// steep. A build started straight after a cleanup is not a week's trend.
	xs := []float64{0, 1.0 / 24, 2.0 / 24, 3.0 / 24, 4.0 / 24}
	ys := []float64{5, 40, 38, 36, 34}
	if _, _, trend := projectRunway(xs, ys); trend != TrendUnknown {
		t.Errorf("trend = %q, want unknown", trend)
	}
}

func TestAPendingRebootIsInfoUntilItHasWaitedAWeek(t *testing.T) {
	yes := true
	mk := func(d time.Duration) models.Host {
		since := time.Now().Add(-d)
		return models.Host{ID: uuid.New(), Hostname: "ai", Inventory: &models.HostInventory{
			RebootRequired: &yes, RebootRequiredSince: &since,
			RebootReason: "kernel 6.12.121+deb13-amd64 installed, running 6.12.118+deb13-amd64"}}
	}
	s := &Service{}
	for _, tc := range []struct {
		age   time.Duration
		sev   string
		title string
	}{{time.Hour, SeverityInfo, "Reboot pending"}, {8 * 24 * time.Hour, SeverityWarning, "Reboot pending for 8 days"}} {
		out := s.compute(context.Background(), []models.Host{mk(tc.age)}, true, false)
		if len(out) != 1 || out[0].Category != "reboot" || out[0].Severity != tc.sev || out[0].Title != tc.title ||
			!strings.Contains(out[0].Detail, "kernel 6.12.121") {
			t.Fatalf("age %s: insights = %+v", tc.age, out)
		}
	}
	no := false
	if out := s.compute(context.Background(), []models.Host{{ID: uuid.New(), Hostname: "x",
		Inventory: &models.HostInventory{RebootRequired: &no}}}, true, false); len(out) != 0 {
		t.Fatalf("a host with no pending reboot produced %+v", out)
	}
}
