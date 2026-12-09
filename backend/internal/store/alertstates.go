package store

import (
	"context"
	"time"

	"github.com/google/uuid"
)

// AlertState is one condition the condition-alert evaluator is tracking: a state
// (not an event) such as a nearly full disk, with what has already been sent
// about it. See migration 0121 and package alerts.
type AlertState struct {
	Key            string     `json:"key"`
	Source         string     `json:"source"`
	EventType      string     `json:"eventType"`
	Level          string     `json:"level"`
	Title          string     `json:"title"`
	Body           string     `json:"body"`
	HostID         *uuid.UUID `json:"hostId,omitempty"`
	Since          time.Time  `json:"since"`
	LastSeenAt     time.Time  `json:"lastSeenAt"`
	AbsentSince    *time.Time `json:"absentSince,omitempty"`
	NotifiedLevel  string     `json:"notifiedLevel"`
	LastNotifiedAt *time.Time `json:"lastNotifiedAt,omitempty"`
}

// ListAlertStates returns every tracked condition, oldest first.
func (s *Store) ListAlertStates(ctx context.Context) ([]AlertState, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT key, source, event_type, level, title, body, host_id, since,
		       last_seen_at, absent_since, notified_level, last_notified_at
		FROM alert_states
		ORDER BY since, key`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AlertState{}
	for rows.Next() {
		var a AlertState
		if err := rows.Scan(&a.Key, &a.Source, &a.EventType, &a.Level, &a.Title, &a.Body,
			&a.HostID, &a.Since, &a.LastSeenAt, &a.AbsentSince, &a.NotifiedLevel,
			&a.LastNotifiedAt); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// SaveAlertState writes the evaluator's whole view of one condition. The
// evaluator owns every column, so this is a plain upsert of all of them rather
// than a narrow setter: a partial write here is exactly how a "since" or a
// "notified" stamp would drift away from the level it describes.
func (s *Store) SaveAlertState(ctx context.Context, a AlertState) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO alert_states (key, source, event_type, level, title, body, host_id,
		                          since, last_seen_at, absent_since, notified_level, last_notified_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
		ON CONFLICT (key) DO UPDATE SET
		    source = EXCLUDED.source, event_type = EXCLUDED.event_type,
		    level = EXCLUDED.level, title = EXCLUDED.title, body = EXCLUDED.body,
		    host_id = EXCLUDED.host_id, since = EXCLUDED.since,
		    last_seen_at = EXCLUDED.last_seen_at, absent_since = EXCLUDED.absent_since,
		    notified_level = EXCLUDED.notified_level, last_notified_at = EXCLUDED.last_notified_at`,
		a.Key, a.Source, a.EventType, a.Level, a.Title, a.Body, a.HostID,
		a.Since, a.LastSeenAt, a.AbsentSince, a.NotifiedLevel, a.LastNotifiedAt)
	return err
}

// DeleteAlertState forgets a resolved condition. Deleting a key that is already
// gone is not an error: the evaluator is the only writer and a second delete
// changes nothing.
func (s *Store) DeleteAlertState(ctx context.Context, key string) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM alert_states WHERE key = $1`, key)
	return err
}
