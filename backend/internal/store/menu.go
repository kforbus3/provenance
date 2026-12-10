package store

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/jackc/pgx/v5"
)

// menuSettingKey mirrors menu.SettingKey (the store cannot import package menu
// without a cycle through the packages that use both).
const menuSettingKey = "features"

// MenuUsage reports, for each optional menu section that keeps data of its own,
// whether this install has any. It is asked once, to choose the first menu of an
// install that has never saved one (menu.SeedChoices); one statement, so that
// costs a single round trip. Imaging counts a machine that has checked in, not
// a configured builder: a builder nobody provisions with is not use. The log
// collector, which keeps no data here, is added by the caller.
func (s *Store) MenuUsage(ctx context.Context) (map[string]bool, error) {
	var databases, kubernetes, sessions, schedules, enrollment, netExposure, credentials,
		roles, groups, serviceAccounts, accessPolicies, commandControl, accessReviews,
		approvals, proxmox, reports, imaging bool
	err := s.pool.QueryRow(ctx, `
		SELECT
			EXISTS (SELECT 1 FROM databases),
			EXISTS (SELECT 1 FROM k8s_clusters),
			EXISTS (SELECT 1 FROM session_recordings),
			EXISTS (SELECT 1 FROM schedules),
			EXISTS (SELECT 1 FROM enrollment_jobs),
			EXISTS (SELECT 1 FROM net_scans),
			EXISTS (SELECT 1 FROM vault_secrets),
			EXISTS (SELECT 1 FROM roles WHERE NOT is_builtin),
			EXISTS (SELECT 1 FROM groups),
			EXISTS (SELECT 1 FROM users WHERE is_service_account),
			EXISTS (SELECT 1 FROM access_policies),
			EXISTS (SELECT 1 FROM command_policies),
			EXISTS (SELECT 1 FROM access_reviews),
			EXISTS (SELECT 1 FROM approval_requests) OR EXISTS (SELECT 1 FROM command_approvals),
			COALESCE((SELECT (value->>'enabled')::boolean FROM settings WHERE key = 'proxmox'), false),
			COALESCE((SELECT (value->>'enabled')::boolean FROM settings WHERE key = 'report_schedule'), false),
			EXISTS (SELECT 1 FROM imaging_machines)`,
	).Scan(&databases, &kubernetes, &sessions, &schedules, &enrollment, &netExposure, &credentials,
		&roles, &groups, &serviceAccounts, &accessPolicies, &commandControl, &accessReviews,
		&approvals, &proxmox, &reports, &imaging)
	if err != nil {
		return nil, err
	}
	return map[string]bool{
		"databases": databases, "kubernetes": kubernetes, "sessions": sessions,
		"schedules": schedules, "enrollment": enrollment, "network-exposure": netExposure,
		"credentials": credentials, "roles": roles, "groups": groups,
		"service-accounts": serviceAccounts, "access-policies": accessPolicies,
		"command-control": commandControl, "access-reviews": accessReviews,
		"approvals": approvals, "proxmox": proxmox, "reports": reports, "imaging": imaging,
	}, nil
}

// MenuChoices returns the saved side-menu choices, and whether any are saved.
// A read error is returned rather than treated as "none saved", so that a
// database hiccup at start-up cannot be mistaken for a new install.
func (s *Store) MenuChoices(ctx context.Context) (map[string]bool, bool, error) {
	raw, err := s.GetSetting(ctx, menuSettingKey)
	if errors.Is(err, ErrNotFound) {
		return map[string]bool{}, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	out := map[string]bool{}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, true, err
	}
	return out, true, nil
}

// SeedMenuChoices stores the first choices if none are saved. Insert-if-absent,
// so an administrator's choice saved meanwhile, or another instance's seed, is
// never overwritten. Reports whether it stored anything.
func (s *Store) SeedMenuChoices(ctx context.Context, choices map[string]bool) (bool, error) {
	b, err := json.Marshal(choices)
	if err != nil {
		return false, err
	}
	tag, err := s.pool.Exec(ctx, `
		INSERT INTO settings (key, value, updated_at) VALUES ($1, $2, now())
		ON CONFLICT (key) DO NOTHING`, menuSettingKey, b)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

// SaveMenuChoices merges changes into the saved choices in one transaction, so
// two administrators changing different sections at once both keep their change.
func (s *Store) SaveMenuChoices(ctx context.Context, changes map[string]bool) (map[string]bool, error) {
	var merged map[string]bool
	err := s.tx(ctx, func(tx pgx.Tx) error {
		merged = map[string]bool{}
		var raw []byte
		err := tx.QueryRow(ctx, `SELECT value FROM settings WHERE key = $1 FOR UPDATE`, menuSettingKey).Scan(&raw)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if len(raw) > 0 {
			if err := json.Unmarshal(raw, &merged); err != nil {
				return err
			}
		}
		for k, v := range changes {
			merged[k] = v
		}
		b, err := json.Marshal(merged)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `
			INSERT INTO settings (key, value, updated_at) VALUES ($1, $2, now())
			ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()`, menuSettingKey, b)
		return err
	})
	return merged, err
}
