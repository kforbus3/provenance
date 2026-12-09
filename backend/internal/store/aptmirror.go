package store

import (
	"context"
	"encoding/json"
	"time"
)

// AptSourceUse is one package index the fleet reads, with how many hosts read it.
type AptSourceUse struct {
	URI       string `json:"uri"`
	Suite     string `json:"suite"`
	Component string `json:"component"`
	Arch      string `json:"arch"`
	Hosts     int    `json:"hosts"`
}

// AptSourcesInUse lists every distinct index the hosts' apt reads.
func (s *Store) AptSourcesInUse(ctx context.Context) ([]AptSourceUse, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT src->>'uri', src->>'suite', src->>'component', src->>'arch', count(DISTINCT hi.host_id)
		FROM host_inventory hi
		CROSS JOIN LATERAL jsonb_array_elements(COALESCE(hi.apt_sources, '[]'::jsonb)) AS src
		WHERE COALESCE(src->>'uri','') <> '' AND COALESCE(src->>'suite','') <> ''
		GROUP BY 1, 2, 3, 4
		ORDER BY 1, 2, 3, 4`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AptSourceUse{}
	for rows.Next() {
		var u AptSourceUse
		if err := rows.Scan(&u.URI, &u.Suite, &u.Component, &u.Arch, &u.Hosts); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// AptBehind is one package a mirror serves at an older version than upstream.
type AptBehind struct {
	Package   string    `json:"package"`
	Mirror    string    `json:"mirror"`
	Upstream  string    `json:"upstream"`
	FirstSeen time.Time `json:"firstSeen"`
}

// AptMirrorCheck is the last comparison of one mirror suite with upstream.
type AptMirrorCheck struct {
	MirrorURI    string     `json:"mirrorUri"`
	Suite        string     `json:"suite"`
	UpstreamURI  string     `json:"upstreamUri"`
	CheckedAt    time.Time  `json:"checkedAt"`
	MirrorDate   *time.Time `json:"mirrorDate,omitempty"`
	UpstreamDate *time.Time `json:"upstreamDate,omitempty"`
	// Compared is how many packages both sides carry: the evidence behind an
	// "up to date", which would otherwise look the same as comparing nothing.
	Compared    int         `json:"compared"`
	Outdated    int         `json:"outdated"`
	Behind      []AptBehind `json:"behind"`
	BehindSince *time.Time  `json:"behindSince,omitempty"`
	Error       string      `json:"error,omitempty"`
	ErrorSince  *time.Time  `json:"errorSince,omitempty"`
}

// ListAptMirrorChecks returns every stored comparison.
func (s *Store) ListAptMirrorChecks(ctx context.Context) ([]AptMirrorCheck, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT mirror_uri, suite, upstream_uri, checked_at, mirror_date, upstream_date,
		       compared, outdated, behind, behind_since, error, error_since
		FROM apt_mirror_checks ORDER BY mirror_uri, suite`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AptMirrorCheck{}
	for rows.Next() {
		var c AptMirrorCheck
		var behind []byte
		if err := rows.Scan(&c.MirrorURI, &c.Suite, &c.UpstreamURI, &c.CheckedAt, &c.MirrorDate,
			&c.UpstreamDate, &c.Compared, &c.Outdated, &behind, &c.BehindSince, &c.Error, &c.ErrorSince); err != nil {
			return nil, err
		}
		c.Behind = []AptBehind{}
		if len(behind) > 0 {
			_ = json.Unmarshal(behind, &c.Behind)
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// SaveAptMirrorCheck writes one comparison in full.
func (s *Store) SaveAptMirrorCheck(ctx context.Context, c AptMirrorCheck) error {
	if c.Behind == nil {
		c.Behind = []AptBehind{}
	}
	behind, err := json.Marshal(c.Behind)
	if err != nil {
		return err
	}
	_, err = s.pool.Exec(ctx, `
		INSERT INTO apt_mirror_checks (mirror_uri, suite, upstream_uri, checked_at, mirror_date,
		                               upstream_date, compared, outdated, behind, behind_since, error, error_since)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
		ON CONFLICT (mirror_uri, suite) DO UPDATE SET
		    upstream_uri = EXCLUDED.upstream_uri, checked_at = EXCLUDED.checked_at,
		    mirror_date = EXCLUDED.mirror_date, upstream_date = EXCLUDED.upstream_date,
		    compared = EXCLUDED.compared, outdated = EXCLUDED.outdated, behind = EXCLUDED.behind,
		    behind_since = EXCLUDED.behind_since, error = EXCLUDED.error,
		    error_since = EXCLUDED.error_since`,
		c.MirrorURI, c.Suite, c.UpstreamURI, c.CheckedAt, c.MirrorDate, c.UpstreamDate,
		c.Compared, c.Outdated, behind, c.BehindSince, c.Error, c.ErrorSince)
	return err
}

// DeleteAptMirrorCheck forgets a suite no host reads any more. A key that is
// already gone is not an error: the checker is the only writer.
func (s *Store) DeleteAptMirrorCheck(ctx context.Context, mirrorURI, suite string) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM apt_mirror_checks WHERE mirror_uri = $1 AND suite = $2`,
		mirrorURI, suite)
	return err
}
