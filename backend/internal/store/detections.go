package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Detection states. A reporter can only ever open, re-open or clear a detection;
// acknowledged and ignored are decisions a person makes.
const (
	DetectionOpen         = "open"
	DetectionAcknowledged = "acknowledged"
	DetectionResolved     = "resolved"
	DetectionIgnored      = "ignored"
)

// ReportedDetection is one finding as a tool on a host reported it, already
// validated and bounded (see package detections).
type ReportedDetection struct {
	Fingerprint string
	Severity    string
	Title       string
	Subject     string
	Detail      string
	Attrs       map[string]string
	Occurrences int64
	FirstSeen   time.Time
	LastSeen    time.Time
}

// DetectionReport is everything one tool on one host reported.
type DetectionReport struct {
	Source      string
	GeneratedAt time.Time
	MaxAge      time.Duration
	Error       string
	Stats       map[string]string
	// Snapshot means the list is the complete current truth, so a finding missing
	// from it is gone (a file that was deleted). Otherwise the list is a log of
	// things that happened, and one that has aged out of it still happened.
	Snapshot   bool
	Detections []ReportedDetection
}

// SecurityDetection is one stored detection.
type SecurityDetection struct {
	ID          uuid.UUID         `json:"id"`
	HostID      uuid.UUID         `json:"hostId"`
	Hostname    string            `json:"hostname"`
	Source      string            `json:"source"`
	Severity    string            `json:"severity"`
	Title       string            `json:"title"`
	Subject     string            `json:"subject"`
	Detail      string            `json:"detail"`
	Attrs       map[string]string `json:"attrs"`
	Occurrences int64             `json:"occurrences"`
	FirstSeen   time.Time         `json:"firstSeen"`
	LastSeen    time.Time         `json:"lastSeen"`
	State       string            `json:"state"`
	ClearedAt   *time.Time        `json:"clearedAt,omitempty"`
	Note        string            `json:"note"`
	StateBy     string            `json:"stateBy"`
	StateAt     time.Time         `json:"stateAt"`
}

// DetectionReporter is one tool on one host, and when it last reported.
type DetectionReporter struct {
	HostID      uuid.UUID         `json:"hostId"`
	Hostname    string            `json:"hostname"`
	Source      string            `json:"source"`
	GeneratedAt time.Time         `json:"generatedAt"`
	CollectedAt time.Time         `json:"collectedAt"`
	Stale       bool              `json:"stale"`
	Error       string            `json:"error,omitempty"`
	Stats       map[string]string `json:"stats"`
	Open        int               `json:"open"`
}

type detectionRow struct {
	id       uuid.UUID
	state    string
	stateAt  time.Time
	lastSeen time.Time
	cleared  *time.Time
	severity string
}

// reopens decides whether a report puts a detection back in front of somebody.
//
// Ignored never comes back: that is what ignoring is for. Acknowledged is already
// being looked at. Resolved comes back only on evidence newer than the decision --
// for a snapshot, a report made after it that still contains the finding; for an
// event log, an event that happened after it. A report generated before the
// decision says nothing about whether the fix worked.
func reopens(cur detectionRow, rep DetectionReport, d ReportedDetection) bool {
	if cur.state != DetectionResolved {
		return false
	}
	if rep.Snapshot {
		return cur.cleared != nil || rep.GeneratedAt.After(cur.stateAt)
	}
	return d.LastSeen.After(cur.stateAt) && d.LastSeen.After(cur.lastSeen)
}

// ApplyDetectionReport stores a report and returns the detections it opened or
// re-opened, which are the ones worth telling somebody about. A report already
// stored (same generation time) is a no-op, so the monitor can offer the same file
// on every sweep.
func (s *Store) ApplyDetectionReport(ctx context.Context, hostID uuid.UUID, rep DetectionReport) ([]SecurityDetection, error) {
	// Postgres keeps microseconds: compare what it will hand back next time.
	rep.GeneratedAt = rep.GeneratedAt.UTC().Truncate(time.Microsecond)
	var have time.Time
	err := s.pool.QueryRow(ctx, `SELECT generated_at FROM detection_reporters WHERE host_id=$1 AND source=$2`,
		hostID, rep.Source).Scan(&have)
	if err == nil && have.Equal(rep.GeneratedAt) {
		return nil, nil
	}
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	stats, err := json.Marshal(nonNilMap(rep.Stats))
	if err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO detection_reporters (host_id, source, generated_at, collected_at, max_age_s, error, stats)
		VALUES ($1,$2,$3,now(),$4,$5,$6)
		ON CONFLICT (host_id, source) DO UPDATE SET
		    generated_at = EXCLUDED.generated_at, collected_at = now(),
		    max_age_s = EXCLUDED.max_age_s, error = EXCLUDED.error, stats = EXCLUDED.stats`,
		hostID, rep.Source, rep.GeneratedAt, int64(rep.MaxAge.Seconds()), rep.Error, stats); err != nil {
		return nil, err
	}

	cur := map[string]detectionRow{}
	rows, err := tx.Query(ctx, `
		SELECT fingerprint, id, state, state_at, last_seen, cleared_at, severity
		FROM security_detections WHERE host_id=$1 AND source=$2 FOR UPDATE`, hostID, rep.Source)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var fp string
		var r detectionRow
		if err := rows.Scan(&fp, &r.id, &r.state, &r.stateAt, &r.lastSeen, &r.cleared, &r.severity); err != nil {
			rows.Close()
			return nil, err
		}
		cur[fp] = r
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}

	var opened []SecurityDetection
	seen := map[string]bool{}
	for _, d := range rep.Detections {
		if seen[d.Fingerprint] {
			continue
		}
		seen[d.Fingerprint] = true
		attrs, err := json.Marshal(nonNilMap(d.Attrs))
		if err != nil {
			return nil, err
		}
		out := SecurityDetection{HostID: hostID, Source: rep.Source, Severity: d.Severity, Title: d.Title,
			Subject: d.Subject, Detail: d.Detail, Attrs: d.Attrs, Occurrences: d.Occurrences,
			FirstSeen: d.FirstSeen, LastSeen: d.LastSeen, State: DetectionOpen}
		c, exists := cur[d.Fingerprint]
		if !exists {
			if err := tx.QueryRow(ctx, `
				INSERT INTO security_detections (host_id, source, fingerprint, severity, title, subject, detail,
				                                 attrs, occurrences, first_seen, last_seen)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) RETURNING id`,
				hostID, rep.Source, d.Fingerprint, d.Severity, d.Title, d.Subject, d.Detail,
				attrs, d.Occurrences, d.FirstSeen, d.LastSeen).Scan(&out.ID); err != nil {
				return nil, err
			}
			opened = append(opened, out)
			continue
		}
		again := reopens(c, rep, d)
		if _, err := tx.Exec(ctx, `
			UPDATE security_detections SET severity=$2, title=$3, subject=$4, detail=$5, attrs=$6,
			    occurrences=$7, first_seen=LEAST(first_seen,$8), last_seen=GREATEST(last_seen,$9), cleared_at=NULL,
			    state    = CASE WHEN $10 THEN 'open' ELSE state END,
			    state_by = CASE WHEN $10 THEN ''     ELSE state_by END,
			    state_at = CASE WHEN $10 THEN now()  ELSE state_at END
			WHERE id=$1`,
			c.id, d.Severity, d.Title, d.Subject, d.Detail, attrs, d.Occurrences,
			d.FirstSeen, d.LastSeen, again); err != nil {
			return nil, err
		}
		if again {
			out.ID = c.id
			opened = append(opened, out)
		}
	}

	// A snapshot that failed part-way is not evidence that anything went away.
	if rep.Snapshot && rep.Error == "" {
		for fp, c := range cur {
			if seen[fp] || c.cleared != nil {
				continue
			}
			if _, err := tx.Exec(ctx, `
				UPDATE security_detections SET cleared_at=now(),
				    state_by = CASE WHEN state IN ('open','acknowledged') THEN ''    ELSE state_by END,
				    state_at = CASE WHEN state IN ('open','acknowledged') THEN now() ELSE state_at END,
				    state    = CASE WHEN state IN ('open','acknowledged') THEN 'resolved' ELSE state END
				WHERE id=$1`, c.id); err != nil {
				return nil, err
			}
		}
	}
	return opened, tx.Commit(ctx)
}

func nonNilMap(m map[string]string) map[string]string {
	if m == nil {
		return map[string]string{}
	}
	return m
}

// ListDetections returns stored detections, most serious and most recent first.
// An empty state means every state.
func (s *Store) ListDetections(ctx context.Context, state string, limit int) ([]SecurityDetection, error) {
	if limit <= 0 || limit > 5000 {
		limit = 5000
	}
	rows, err := s.pool.Query(ctx, `
		SELECT d.id, d.host_id, h.hostname, d.source, d.severity, d.title, d.subject, d.detail, d.attrs,
		       d.occurrences, d.first_seen, d.last_seen, d.state, d.cleared_at, d.note, d.state_by, d.state_at
		FROM security_detections d JOIN hosts h ON h.id = d.host_id
		WHERE $1 = '' OR d.state = $1
		ORDER BY array_position(ARRAY['critical','high','medium','low','info'], d.severity), d.last_seen DESC
		LIMIT $2`, state, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SecurityDetection{}
	for rows.Next() {
		var d SecurityDetection
		var attrs []byte
		if err := rows.Scan(&d.ID, &d.HostID, &d.Hostname, &d.Source, &d.Severity, &d.Title, &d.Subject, &d.Detail,
			&attrs, &d.Occurrences, &d.FirstSeen, &d.LastSeen, &d.State, &d.ClearedAt, &d.Note, &d.StateBy, &d.StateAt); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(attrs, &d.Attrs); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// CountDetections returns how many detections are in each state.
func (s *Store) CountDetections(ctx context.Context) (map[string]int, error) {
	rows, err := s.pool.Query(ctx, `SELECT state, count(*) FROM security_detections GROUP BY state`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{DetectionOpen: 0, DetectionAcknowledged: 0, DetectionResolved: 0, DetectionIgnored: 0}
	for rows.Next() {
		var st string
		var n int
		if err := rows.Scan(&st, &n); err != nil {
			return nil, err
		}
		out[st] = n
	}
	return out, rows.Err()
}

// SetDetectionState records a person's decision about some detections and returns
// how many it changed, so a caller naming ids that no longer exist finds out.
func (s *Store) SetDetectionState(ctx context.Context, ids []uuid.UUID, state, note, by string) (int64, error) {
	tag, err := s.pool.Exec(ctx, `
		UPDATE security_detections SET state=$2, note=CASE WHEN $3 = '' THEN note ELSE $3 END, state_by=$4, state_at=now() WHERE id = ANY($1)`,
		ids, state, note, by)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

// ListDetectionReporters returns every tool that has ever reported, by host.
func (s *Store) ListDetectionReporters(ctx context.Context) ([]DetectionReporter, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT r.host_id, h.hostname, r.source, r.generated_at, r.collected_at,
		       r.max_age_s > 0 AND r.generated_at < now() - make_interval(secs => r.max_age_s),
		       r.error, r.stats,
		       (SELECT count(*) FROM security_detections d
		        WHERE d.host_id = r.host_id AND d.source = r.source AND d.state = 'open')
		FROM detection_reporters r JOIN hosts h ON h.id = r.host_id
		ORDER BY r.source, h.hostname`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []DetectionReporter{}
	for rows.Next() {
		var r DetectionReporter
		var stats []byte
		if err := rows.Scan(&r.HostID, &r.Hostname, &r.Source, &r.GeneratedAt, &r.CollectedAt, &r.Stale,
			&r.Error, &stats, &r.Open); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(stats, &r.Stats); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
