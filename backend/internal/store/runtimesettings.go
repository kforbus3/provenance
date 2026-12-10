package store

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/jackc/pgx/v5"
)

// RuntimeSettingPrefix marks the rows that hold the tunables edited in Settings
// (package runtimesettings). They live in the ordinary settings table, one row
// per tunable, but only their own endpoint may read or write them: it validates,
// seals secrets and applies the change. The generic settings endpoints skip them.
const RuntimeSettingPrefix = "runtime:"

// IsRuntimeSettingKey reports whether a settings key belongs to the tunables.
func IsRuntimeSettingKey(key string) bool { return strings.HasPrefix(key, RuntimeSettingPrefix) }

// RuntimeSettings returns the stored tunables, keyed without the prefix.
func (s *Store) RuntimeSettings(ctx context.Context) (map[string]json.RawMessage, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT key, value FROM settings WHERE starts_with(key, $1)`, RuntimeSettingPrefix)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]json.RawMessage{}
	for rows.Next() {
		var k string
		var v json.RawMessage
		if err := rows.Scan(&k, &v); err != nil {
			return nil, err
		}
		out[strings.TrimPrefix(k, RuntimeSettingPrefix)] = v
	}
	return out, rows.Err()
}

// SaveRuntimeSettings writes set and removes del, keys without the prefix, in one
// transaction: a save that changes several related values (a certificate lifetime
// and its renewal window) lands whole or not at all. Removing a key that is not
// stored is not an error; it already reads as unset.
func (s *Store) SaveRuntimeSettings(ctx context.Context, set map[string]json.RawMessage, del []string) error {
	return s.tx(ctx, func(tx pgx.Tx) error {
		for k, v := range set {
			if _, err := tx.Exec(ctx, `
				INSERT INTO settings (key, value, updated_at) VALUES ($1, $2, now())
				ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()`,
				RuntimeSettingPrefix+k, v); err != nil {
				return err
			}
		}
		for _, k := range del {
			if _, err := tx.Exec(ctx, `DELETE FROM settings WHERE key = $1`, RuntimeSettingPrefix+k); err != nil {
				return err
			}
		}
		return nil
	})
}
