// Package detections brings in what security tools running on the hosts found (a
// file scanner, a honeypot) and lets operators work through it.
//
// A tool writes /var/lib/provenance/detections/<source>.json; the monitor reads the
// directory on every sweep. See docs/detections.md for the file format.
//
// What a host reports is untrusted: the host may be the thing that was compromised.
// Everything is length-bounded, stripped of control characters and counted before
// it is stored, and it is only ever displayed as text.
package detections

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode"

	"github.com/kforbus3/provenance/backend/internal/store"
)

// Limits on one report.
const (
	MaxFileBytes  = 1 << 20
	MaxDetections = 500
	maxFiles      = 8
	marker        = "==PROV-DETECTIONS=="
)

// CollectScript prints every report on a host, each preceded by a marker line, and
// DONE at the end so a truncated read is not mistaken for a complete one.
var CollectScript = fmt.Sprintf(`
n=0
for f in /var/lib/provenance/detections/*.json; do
  [ -f "$f" ] || continue
  n=$((n+1)); [ $n -gt %d ] && break
  echo '%s'
  head -c %d "$f"
  echo
done
echo DONE`, maxFiles, marker, MaxFileBytes)

type fileDetection struct {
	ID        string            `json:"id"`
	Severity  string            `json:"severity"`
	Title     string            `json:"title"`
	Subject   string            `json:"subject"`
	Detail    string            `json:"detail"`
	Count     int64             `json:"count"`
	FirstSeen time.Time         `json:"firstSeen"`
	LastSeen  time.Time         `json:"lastSeen"`
	Attrs     map[string]string `json:"attrs"`
}

type fileReport struct {
	Schema      int               `json:"schema"`
	Source      string            `json:"source"`
	Mode        string            `json:"mode"` // snapshot | events
	GeneratedAt time.Time         `json:"generatedAt"`
	MaxAgeSecs  int64             `json:"maxAgeSeconds"`
	Error       string            `json:"error"`
	Stats       map[string]string `json:"stats"`
	Detections  []fileDetection   `json:"detections"`
}

var (
	sourceRE   = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
	severities = map[string]bool{"critical": true, "high": true, "medium": true, "low": true, "info": true}
)

// Parse reads CollectScript's output. ok is false when the output is incomplete.
// A report that cannot be read is returned as an error beside the ones that can: a
// broken honeypot file must not hide the file scanner's.
func Parse(out string, now time.Time) (reports []store.DetectionReport, errs []error, ok bool) {
	body, done := strings.CutSuffix(strings.TrimSpace(out), "DONE")
	if !done {
		return nil, nil, false
	}
	parts := strings.Split(body, marker+"\n")
	for _, p := range parts[1:] {
		r, err := parseOne([]byte(p), now)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		reports = append(reports, r)
	}
	return reports, errs, true
}

func parseOne(b []byte, now time.Time) (store.DetectionReport, error) {
	var f fileReport
	if err := json.Unmarshal(b, &f); err != nil {
		return store.DetectionReport{}, fmt.Errorf("unreadable report: %w", err)
	}
	switch {
	case f.Schema != 1:
		return store.DetectionReport{}, fmt.Errorf("report schema %d is not supported", f.Schema)
	case !sourceRE.MatchString(f.Source):
		return store.DetectionReport{}, fmt.Errorf("invalid report source %q", clean(f.Source, 40))
	case f.Mode != "snapshot" && f.Mode != "events":
		return store.DetectionReport{}, fmt.Errorf("%s: invalid mode %q", f.Source, clean(f.Mode, 40))
	case f.GeneratedAt.IsZero():
		return store.DetectionReport{}, fmt.Errorf("%s: no generation time", f.Source)
	}
	r := store.DetectionReport{
		Source: f.Source, GeneratedAt: f.GeneratedAt, Snapshot: f.Mode == "snapshot",
		Error: clean(f.Error, 500), Stats: cleanMap(f.Stats),
	}
	if f.MaxAgeSecs > 0 && f.MaxAgeSecs < 366*86400 {
		r.MaxAge = time.Duration(f.MaxAgeSecs) * time.Second
	}
	list := f.Detections
	if len(list) > MaxDetections {
		// Not a complete snapshot any more, so it must not clear anything.
		r.Error = strings.TrimSpace(fmt.Sprintf("%s %d findings reported; only the first %d are kept.", r.Error, len(list), MaxDetections))
		list = list[:MaxDetections]
	}
	for _, d := range list {
		id := clean(d.ID, 128)
		if id == "" {
			return store.DetectionReport{}, fmt.Errorf("%s: a finding has no id", f.Source)
		}
		sev := strings.ToLower(d.Severity)
		if !severities[sev] {
			sev = "medium" // unknown is not harmless
		}
		last := d.LastSeen
		// A host with a wrong clock must not pin a finding to the top for ever, or
		// make it look newer than any decision taken about it.
		if last.IsZero() || last.After(now) {
			last = now
		}
		first := d.FirstSeen
		if first.IsZero() || first.After(last) {
			first = last
		}
		r.Detections = append(r.Detections, store.ReportedDetection{
			Fingerprint: id, Severity: sev, Title: clean(d.Title, 200), Subject: clean(d.Subject, 1000),
			Detail: clean(d.Detail, 4000), Attrs: cleanMap(d.Attrs), Occurrences: max(d.Count, 1),
			FirstSeen: first, LastSeen: last,
		})
	}
	return r, nil
}

// clean bounds a string and drops control and direction-override characters, which
// can make a file name read as something it is not.
func clean(s string, limit int) string {
	s = strings.ToValidUTF8(s, "\uFFFD")
	s = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' {
			return r
		}
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, s)
	if rs := []rune(s); len(rs) > limit {
		s = string(rs[:limit]) + "…"
	}
	return strings.TrimSpace(s)
}

func cleanMap(m map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range m {
		if len(out) >= 24 {
			break
		}
		if k = clean(k, 40); k != "" {
			out[k] = clean(v, 1000)
		}
	}
	return out
}
