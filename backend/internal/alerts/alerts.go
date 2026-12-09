// Package alerts turns STATES into notifications.
//
// Most of what Provenance notifies about is an event: a host went offline, a
// rollout halted. Some of the things an operator most needs to hear about are not
// events at all but conditions that persist -- a disk that is nearly full, a
// container stuck in a restart loop, a host that has needed a reboot for a week.
// The dashboard has drawn those for a long time; nothing sent them anywhere, so a
// disk filled on a host nobody had open.
//
// A condition cannot simply be notified each time it is seen, or it would arrive
// every few minutes for as long as it lasts. So the evaluator keeps a record per
// condition (table alert_states) and notifies only on a change:
//
//   - a new condition, once it has lasted its source's minimum duration;
//   - an escalation from warning to critical;
//   - a reminder when a critical condition has gone a day without being cleared;
//   - a resolution, once the condition has been gone for a grace period -- so a
//     value hovering around a threshold does not alternate "low" and "resolved".
//
// Each source decides what counts as a condition and may also name subjects it is
// deliberately not judging right now (a host in a maintenance window, or one whose
// data is stale because it is offline). Those keep their state untouched: a
// maintenance window must not "resolve" a full disk and then raise it again.
package alerts

import (
	"context"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/kforbus3/provenance/backend/internal/notify"
	"github.com/kforbus3/provenance/backend/internal/store"
)

// Levels a condition can be at. "ok" is not a level: an ok subject is simply
// absent from its source's report.
const (
	LevelWarning  = "warning"
	LevelCritical = "critical"
)

// Condition is one subject a source currently judges to be not ok.
type Condition struct {
	// Subject is unique within the source (a host ID, "host/container", ...). The
	// stored key is "<source>:<subject>".
	Subject string
	Level   string
	// Title is the one-line summary used as the notification subject; Body the
	// detail. Both are refreshed on every evaluation so a reminder carries the
	// current numbers rather than the ones from when it started.
	Title  string
	Body   string
	HostID *uuid.UUID
}

// Report is what one source says on one evaluation.
type Report struct {
	Conditions []Condition
	// Suppressed lists subjects the source is deliberately not judging right now.
	// Their stored state is left exactly as it was: neither notified nor resolved.
	// An entry ending in "*" suppresses every subject with that prefix.
	Suppressed []string
}

// Source is one kind of condition.
type Source struct {
	// Name prefixes every key this source owns and must not contain ':'.
	Name string
	// EventType is the notify event every notification from this source is sent
	// as, so one routing row in Settings controls the whole source.
	EventType string
	// MinDuration is how long a condition must last before its first notification.
	// Zero announces it on the evaluation that first sees it.
	MinDuration time.Duration
	// Evaluate reports the current conditions. An error skips the source for this
	// evaluation entirely: a failed read must not resolve everything it owns.
	Evaluate func(ctx context.Context) (Report, error)
}

// Policy holds the timings shared by every source.
type Policy struct {
	// ResolveGrace is how long a condition must stay gone before it is resolved.
	ResolveGrace time.Duration
	// CriticalReminder is how often an unresolved critical condition is repeated.
	// Zero disables reminders.
	CriticalReminder time.Duration
}

// DefaultPolicy is what the backend runs with.
var DefaultPolicy = Policy{ResolveGrace: 15 * time.Minute, CriticalReminder: 24 * time.Hour}

// Notifier is the part of notify.Service the evaluator needs.
type Notifier interface {
	Notify(ctx context.Context, ev notify.Event)
	WouldDeliver(ctx context.Context, ev notify.Event) bool
}

// Store is the part of store.Store the evaluator needs.
type Store interface {
	ListAlertStates(ctx context.Context) ([]store.AlertState, error)
	SaveAlertState(ctx context.Context, a store.AlertState) error
	DeleteAlertState(ctx context.Context, key string) error
}

// Evaluator runs the sources and applies the transitions.
type Evaluator struct {
	store   Store
	notify  Notifier
	log     *slog.Logger
	policy  Policy
	sources []Source
	now     func() time.Time
}

// New builds an evaluator over the given sources.
func New(st Store, nfy Notifier, log *slog.Logger, policy Policy, sources ...Source) *Evaluator {
	return &Evaluator{store: st, notify: nfy, log: log, policy: policy, sources: sources, now: time.Now}
}

// Evaluate runs every source once and applies what changed. It returns an error
// naming every source that could not be evaluated or whose state could not be
// written; the others are applied regardless.
func (e *Evaluator) Evaluate(ctx context.Context) error {
	all, err := e.store.ListAlertStates(ctx)
	if err != nil {
		return fmt.Errorf("reading alert states: %w", err)
	}
	bySource := map[string]map[string]store.AlertState{}
	for _, a := range all {
		if bySource[a.Source] == nil {
			bySource[a.Source] = map[string]store.AlertState{}
		}
		bySource[a.Source][a.Key] = a
	}
	var problems []string
	for _, src := range e.sources {
		rep, err := src.Evaluate(ctx)
		if err != nil {
			problems = append(problems, src.Name+": "+err.Error())
			continue
		}
		plan := Step(e.now(), e.policy, src, bySource[src.Name], rep)
		// Decide which sends can go anywhere BEFORE recording them as sent.
		for i := range plan.Sends {
			s := &plan.Sends[i]
			if e.notify != nil && e.notify.WouldDeliver(ctx, s.Event) {
				e.notify.Notify(ctx, s.Event)
				s.Delivered = true
			}
		}
		plan.markUndelivered()
		for _, a := range plan.Saves {
			if err := e.store.SaveAlertState(ctx, a); err != nil {
				problems = append(problems, src.Name+": saving "+a.Key+": "+err.Error())
			}
		}
		for _, k := range plan.Deletes {
			if err := e.store.DeleteAlertState(ctx, k); err != nil {
				problems = append(problems, src.Name+": deleting "+k+": "+err.Error())
			}
		}
	}
	if len(problems) > 0 {
		return fmt.Errorf("%s", strings.Join(problems, "; "))
	}
	return nil
}

// Run evaluates on an interval, on the leader only. record receives each pass's
// outcome for the background-jobs status the Health page shows.
func (e *Evaluator) Run(ctx context.Context, leader func() bool, interval, firstDelay time.Duration, record func(error)) {
	pass := func() {
		if leader != nil && !leader() {
			return
		}
		err := e.Evaluate(ctx)
		if err != nil {
			e.log.Warn("alert evaluation", "err", err)
		}
		if record != nil {
			record(err)
		}
	}
	select {
	case <-ctx.Done():
		return
	case <-time.After(firstDelay):
		pass()
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			pass()
		}
	}
}

// Send is one notification a step decided on.
type Send struct {
	Key   string
	Event notify.Event
	// Kind is new | escalated | reminder | resolved.
	Kind string
	// Delivered is set by the evaluator once the event was handed to a channel.
	Delivered bool
	// undo restores the state fields the send set, applied when it could not be
	// delivered, so the condition is announced once a route exists.
	undo func(*store.AlertState)
}

// Plan is the outcome of one source's step: rows to write, keys to delete,
// notifications to send.
type Plan struct {
	Saves   []store.AlertState
	Deletes []string
	Sends   []Send
}

// markUndelivered rolls back the "notified" bookkeeping of every send that went
// nowhere, and keeps a resolved condition that could not be announced from being
// silently forgotten only when it had been announced at all -- a resolution
// nobody can hear about is still a resolution, so the row is deleted either way.
func (p *Plan) markUndelivered() {
	idx := map[string]int{}
	for i := range p.Saves {
		idx[p.Saves[i].Key] = i
	}
	for _, s := range p.Sends {
		if s.Delivered || s.undo == nil {
			continue
		}
		if i, ok := idx[s.Key]; ok {
			s.undo(&p.Saves[i])
		}
	}
}

func rank(level string) int {
	switch level {
	case LevelCritical:
		return 2
	case LevelWarning:
		return 1
	default:
		return 0
	}
}

func severity(level string) notify.Severity {
	if level == LevelCritical {
		return notify.SeverityError
	}
	return notify.SeverityWarning
}

// Step is the whole transition logic for one source, as a pure function of the
// clock, the stored rows the source owns, and what the source reported -- so
// every rule above can be tested without a database, a channel or a timer.
func Step(now time.Time, pol Policy, src Source, prev map[string]store.AlertState, rep Report) Plan {
	var plan Plan
	seen := map[string]bool{}
	suppressed := map[string]bool{}
	var suppressedPrefixes []string
	for _, sub := range rep.Suppressed {
		if strings.HasSuffix(sub, "*") {
			suppressedPrefixes = append(suppressedPrefixes, src.Name+":"+strings.TrimSuffix(sub, "*"))
			continue
		}
		suppressed[src.Name+":"+sub] = true
	}
	isSuppressed := func(key string) bool {
		if suppressed[key] {
			return true
		}
		for _, p := range suppressedPrefixes {
			if strings.HasPrefix(key, p) {
				return true
			}
		}
		return false
	}

	conds := append([]Condition(nil), rep.Conditions...)
	sort.Slice(conds, func(i, j int) bool { return conds[i].Subject < conds[j].Subject })
	for _, c := range conds {
		key := src.Name + ":" + c.Subject
		if seen[key] {
			continue // a source reporting a subject twice gets its first word
		}
		seen[key] = true
		level := c.Level
		if rank(level) == 0 {
			level = LevelWarning
		}
		st, existed := prev[key]
		if !existed {
			st = store.AlertState{Key: key, Source: src.Name, Since: now}
		}
		st.EventType = src.EventType
		st.Level = level
		st.Title = c.Title
		st.Body = c.Body
		st.HostID = c.HostID
		st.LastSeenAt = now
		st.AbsentSince = nil

		prevNotified, prevAt := st.NotifiedLevel, st.LastNotifiedAt
		undo := func(a *store.AlertState) { a.NotifiedLevel, a.LastNotifiedAt = prevNotified, prevAt }
		at := now
		switch {
		case st.NotifiedLevel == "":
			if now.Sub(st.Since) >= src.MinDuration {
				plan.Sends = append(plan.Sends, Send{Key: key, Kind: "new", undo: undo,
					Event: event(src, key, "new", severity(level), c.Title, c.Body, st.Since)})
				st.NotifiedLevel, st.LastNotifiedAt = level, &at
			}
		case rank(level) > rank(st.NotifiedLevel):
			plan.Sends = append(plan.Sends, Send{Key: key, Kind: "escalated", undo: undo,
				Event: event(src, key, "escalated", severity(level), "Now critical: "+c.Title, c.Body, st.Since)})
			st.NotifiedLevel, st.LastNotifiedAt = level, &at
		case level == LevelCritical && pol.CriticalReminder > 0 &&
			(st.LastNotifiedAt == nil || now.Sub(*st.LastNotifiedAt) >= pol.CriticalReminder):
			plan.Sends = append(plan.Sends, Send{Key: key, Kind: "reminder", undo: undo,
				Event: event(src, key, "reminder", severity(level),
					"Still critical: "+c.Title, c.Body, st.Since)})
			st.LastNotifiedAt = &at
		}
		// A drop from critical to warning is not announced and does not lower
		// NotifiedLevel: a value wobbling across the critical threshold would
		// otherwise send "now critical" each time it crossed back.
		plan.Saves = append(plan.Saves, st)
	}

	keys := make([]string, 0, len(prev))
	for k := range prev {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, key := range keys {
		if seen[key] || isSuppressed(key) {
			continue
		}
		st := prev[key]
		if st.AbsentSince == nil {
			at := now
			st.AbsentSince = &at
			plan.Saves = append(plan.Saves, st)
			continue
		}
		if now.Sub(*st.AbsentSince) < pol.ResolveGrace {
			continue
		}
		if st.NotifiedLevel != "" {
			body := fmt.Sprintf("Cleared after %s.", humanDuration(st.AbsentSince.Sub(st.Since)))
			if st.Body != "" {
				body += "\n\nLast reported: " + st.Body
			}
			plan.Sends = append(plan.Sends, Send{Key: key, Kind: "resolved",
				Event: event(src, key, "resolved", notify.SeverityInfo, "Resolved: "+st.Title, body, st.Since)})
		}
		plan.Deletes = append(plan.Deletes, key)
	}
	return plan
}

func event(src Source, key, kind string, sev notify.Severity, title, body string, since time.Time) notify.Event {
	if kind != "resolved" {
		body = strings.TrimSpace(body + "\n\nFirst seen " + since.UTC().Format("2006-01-02 15:04 MST") + ".")
	}
	return notify.Event{
		Type: src.EventType, Severity: sev, Title: title, Body: body,
		// Per key AND kind, so the notify throttle never swallows a resolution that
		// follows its own announcement within the throttle window.
		DedupeKey: key + "|" + kind,
	}
}

func humanDuration(d time.Duration) string {
	switch {
	case d < time.Minute:
		return "less than a minute"
	case d < time.Hour:
		return fmt.Sprintf("%d min", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%.0f h", d.Hours())
	default:
		return fmt.Sprintf("%.0f days", d.Hours()/24)
	}
}
