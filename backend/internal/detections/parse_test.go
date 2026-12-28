package detections

import (
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/kforbus3/provenance/backend/internal/notify"
	"github.com/kforbus3/provenance/backend/internal/store"
)

var at = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

func report(source, mode, dets string) string {
	return marker + "\n" + `{"schema":1,"source":"` + source + `","mode":"` + mode +
		`","generatedAt":"2026-01-02T03:00:00Z","maxAgeSeconds":3600,"detections":[` + dets + `]}` + "\n\n"
}

func TestParseReadsEveryReportAndSkipsOnlyTheBrokenOne(t *testing.T) {
	out := report("filescan", "snapshot", `{"id":"a","severity":"HIGH","title":"t","subject":"/x"}`) +
		marker + "\n{not json\n\n" +
		report("honeypot", "events", `{"id":"b","severity":"odd","count":0}`) + "DONE\n"
	reps, errs, ok := Parse(out, at)
	if !ok || len(reps) != 2 || len(errs) != 1 {
		t.Fatalf("ok=%v reports=%d errs=%v", ok, len(reps), errs)
	}
	f, h := reps[0], reps[1]
	if !f.Snapshot || f.MaxAge != time.Hour || f.Detections[0].Severity != "high" {
		t.Errorf("filescan report read wrongly: %+v", f)
	}
	// An unknown severity is not harmless, and one report is at least one occurrence.
	if h.Snapshot || h.Detections[0].Severity != "medium" || h.Detections[0].Occurrences != 1 {
		t.Errorf("honeypot report read wrongly: %+v", h)
	}
}

func TestParseRefusesATruncatedRead(t *testing.T) {
	if _, _, ok := Parse(report("filescan", "snapshot", ""), at); ok {
		t.Error("output without DONE was accepted")
	}
	if reps, errs, ok := Parse("DONE\n", at); !ok || len(reps)+len(errs) != 0 {
		t.Error("a host with no reports is complete and empty")
	}
}

// The host may be the compromised thing, so what it says is bounded and cleaned.
func TestParseBoundsWhatAHostCanSay(t *testing.T) {
	d := `{"id":"a","title":"` + strings.Repeat("x", 5000) + `","subject":"/tmp/\u202egpj.exe\u0007","lastSeen":"2099-01-01T00:00:00Z","firstSeen":"2099-01-01T00:00:00Z"}`
	reps, _, _ := Parse(report("filescan", "snapshot", d)+"DONE", at)
	got := reps[0].Detections[0]
	if n := len([]rune(got.Title)); n > 201 {
		t.Errorf("title is %d long", n)
	}
	if got.Subject != "/tmp/gpj.exe" {
		t.Errorf("control characters survived: %q", got.Subject)
	}
	if got.LastSeen.After(at) || got.FirstSeen.After(at) {
		t.Errorf("a time in the future was believed: %v", got.LastSeen)
	}
	many := strings.TrimSuffix(strings.Repeat(`{"id":"a"},`, MaxDetections+1), ",")
	reps, _, _ = Parse(report("filescan", "snapshot", many)+"DONE", at)
	// The error is what stops the store treating a cut-off list as "the rest is gone".
	if len(reps[0].Detections) != MaxDetections || reps[0].Error == "" {
		t.Errorf("an oversized list kept %d, error %q", len(reps[0].Detections), reps[0].Error)
	}
	for _, bad := range []string{
		report("../etc", "snapshot", ""), report("filescan", "other", ""), report("filescan", "events", `{"title":"no id"}`),
	} {
		if reps, errs, _ := Parse(bad+"DONE", at); len(reps) != 0 || len(errs) != 1 {
			t.Errorf("accepted %s", bad)
		}
	}
}

func TestOneNotificationPerReportAndNoneForMinorFindings(t *testing.T) {
	low := store.SecurityDetection{ID: uuid.New(), Severity: "low", Title: "l"}
	med := store.SecurityDetection{ID: uuid.New(), Severity: "medium", Title: "m", Subject: "/m"}
	crit := store.SecurityDetection{ID: uuid.New(), Severity: "critical", Title: "c", Subject: "/c"}
	if _, send := event(uuid.New(), "web-01", "filescan", []store.SecurityDetection{low}); send {
		t.Error("a low finding interrupted somebody")
	}
	ev, send := event(uuid.New(), "web-01", "filescan", []store.SecurityDetection{low, med})
	if !send || ev.Severity != notify.SeverityWarning || ev.Title != "File scan on web-01: m" {
		t.Errorf("medium: %v %+v", send, ev)
	}
	ev, _ = event(uuid.New(), "web-01", "honeypot", []store.SecurityDetection{med, crit})
	if ev.Severity != notify.SeverityError || !strings.Contains(ev.Body, "/c") || !strings.Contains(ev.Title, "2 new") {
		t.Errorf("critical: %+v", ev)
	}
}
