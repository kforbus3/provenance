package detections

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/kforbus3/provenance/backend/internal/notify"
	"github.com/kforbus3/provenance/backend/internal/store"
)

// Notifier is the part of notify.Service used here.
type Notifier interface {
	Notify(ctx context.Context, ev notify.Event)
}

// Broadcaster is the part of ws.Hub used here.
type Broadcaster interface {
	Broadcast(eventType string, data any)
}

// Recorder is the store call used here.
type Recorder interface {
	ApplyDetectionReport(ctx context.Context, hostID uuid.UUID, rep store.DetectionReport) ([]store.SecurityDetection, error)
}

// Ingest stores what CollectScript read from a host and announces what is new.
func Ingest(ctx context.Context, st Recorder, nfy Notifier, hub Broadcaster, log *slog.Logger, hostID uuid.UUID, hostname, out string) {
	reports, errs, ok := Parse(out, time.Now())
	if !ok {
		log.Debug("detections: incomplete read", "host", hostname)
		return
	}
	for _, err := range errs {
		log.Warn("detections: report not stored", "host", hostname, "err", err)
	}
	for _, rep := range reports {
		opened, err := st.ApplyDetectionReport(ctx, hostID, rep)
		if err != nil {
			log.Warn("detections: storing a report", "host", hostname, "source", rep.Source, "err", err)
			continue
		}
		if len(opened) == 0 {
			continue
		}
		if hub != nil {
			hub.Broadcast("detections.changed", map[string]any{"hostId": hostID, "new": len(opened)})
		}
		if ev, send := event(hostID, hostname, rep.Source, opened); send && nfy != nil {
			nfy.Notify(ctx, ev)
		}
	}
}

func label(source string) string {
	switch source {
	case "filescan":
		return "File scan"
	case "honeypot":
		return "Honeypot"
	}
	return source
}

func rank(sev string) int {
	return map[string]int{"critical": 4, "high": 3, "medium": 2, "low": 1}[sev]
}

// event is one notification for everything a report opened: a scan that finds forty
// files should arrive as one message, not forty. Low and informational findings are
// on the page but are not worth interrupting anybody for.
func event(hostID uuid.UUID, hostname, source string, opened []store.SecurityDetection) (notify.Event, bool) {
	var worth []store.SecurityDetection
	worst := 0
	for _, d := range opened {
		if r := rank(d.Severity); r >= 2 {
			worth = append(worth, d)
			worst = max(worst, r)
		}
	}
	if len(worth) == 0 {
		return notify.Event{}, false
	}
	sev := notify.SeverityWarning
	if worst >= 3 {
		sev = notify.SeverityError
	}
	title := fmt.Sprintf("%s on %s: %s", label(source), hostname, worth[0].Title)
	if len(worth) > 1 {
		title = fmt.Sprintf("%s on %s: %d new detections", label(source), hostname, len(worth))
	}
	const show = 10
	var b strings.Builder
	for i, d := range worth {
		if i == show {
			fmt.Fprintf(&b, "...and %d more.\n", len(worth)-show)
			break
		}
		fmt.Fprintf(&b, "[%s] %s: %s\n", d.Severity, d.Title, d.Subject)
	}
	b.WriteString("\nSee Security > Detections in Provenance.")
	return notify.Event{
		Type: notify.EventSecurityDetection, Severity: sev, Title: title, Body: b.String(),
		// Per finding, so the throttle cannot swallow a second, different one.
		DedupeKey: hostID.String() + "|" + source + "|" + worth[0].ID.String() + "|" + worth[0].LastSeen.String(),
	}, true
}
