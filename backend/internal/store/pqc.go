package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// HostPQC is one host's post-quantum state (migration 0124). The three kinds of
// fact are kept apart on purpose: what was asked for (Policy), what an apply
// configured and verified (Applied*), and what Provenance's own last connection
// actually negotiated (SSHKex).
type HostPQC struct {
	HostID         uuid.UUID  `json:"hostId"`
	Policy         string     `json:"policy"`
	AppliedPolicy  string     `json:"appliedPolicy"`
	AppliedAt      *time.Time `json:"appliedAt,omitempty"`
	ApplyError     string     `json:"applyError,omitempty"`
	ApplySteps     []string   `json:"applySteps"`
	OpenSSHVersion string     `json:"opensshVersion,omitempty"`
	OpenSSLVersion string     `json:"opensslVersion,omitempty"`
	SSHDKex        string     `json:"sshdKex,omitempty"`
	MLKEMCapable   *bool      `json:"mlkemCapable,omitempty"`
	SSHKex         string     `json:"sshKex,omitempty"`
	SSHKexAt       *time.Time `json:"sshKexAt,omitempty"`
	OverlayState   string     `json:"overlayState,omitempty"`
	// HasWGPSK says whether a WireGuard pre-shared key is on record. The key itself
	// never leaves the store through this type.
	HasWGPSK   bool       `json:"hasWgPsk"`
	WGPSKSetAt *time.Time `json:"wgPskSetAt,omitempty"`
	WGPSKKex   string     `json:"wgPskKex,omitempty"`
}

const hostPQCCols = `policy, applied_policy, applied_at, apply_error, apply_steps, openssh_version,
	openssl_version, sshd_kex, mlkem_capable, ssh_kex, ssh_kex_at, overlay_state,
	wg_psk_sealed <> '', wg_psk_set_at, wg_psk_kex`

func scanHostPQC(row interface{ Scan(...any) error }, p *HostPQC) error {
	var steps []byte
	if err := row.Scan(&p.Policy, &p.AppliedPolicy, &p.AppliedAt, &p.ApplyError, &steps, &p.OpenSSHVersion,
		&p.OpenSSLVersion, &p.SSHDKex, &p.MLKEMCapable, &p.SSHKex, &p.SSHKexAt, &p.OverlayState,
		&p.HasWGPSK, &p.WGPSKSetAt, &p.WGPSKKex); err != nil {
		return err
	}
	if len(steps) > 0 {
		_ = json.Unmarshal(steps, &p.ApplySteps)
	}
	if p.ApplySteps == nil {
		p.ApplySteps = []string{}
	}
	return nil
}

// GetHostPQC returns a host's post-quantum state. A host that has never had any
// returns the zero state (nothing asked for, nothing applied, nothing observed),
// not an error: that is a true description of it.
func (s *Store) GetHostPQC(ctx context.Context, hostID uuid.UUID) (*HostPQC, error) {
	p := &HostPQC{HostID: hostID, ApplySteps: []string{}}
	err := scanHostPQC(s.pool.QueryRow(ctx, `SELECT `+hostPQCCols+` FROM host_pqc WHERE host_id=$1`, hostID), p)
	if errors.Is(err, pgx.ErrNoRows) {
		return p, nil
	}
	if err != nil {
		return nil, err
	}
	return p, nil
}

// HostPQCRow is a host with its post-quantum state, for the readiness report.
type HostPQCRow struct {
	HostPQC
	Hostname   string `json:"hostname"`
	Enrolled   bool   `json:"enrolled"`
	Protocol   string `json:"protocol"`
	AuthMethod string `json:"authMethod"`
	DeviceType string `json:"deviceType,omitempty"`
	Overlay    string `json:"overlay,omitempty"`
	WGAddress  string `json:"wgAddress,omitempty"`
	OSName     string `json:"osName,omitempty"`
	OSVersion  string `json:"osVersion,omitempty"`
	SSHVersion string `json:"sshVersion,omitempty"` // from the inventory refresh, for hosts not yet probed
	Status     string `json:"status,omitempty"`
}

// ListHostPQC returns every host with its post-quantum state, hosts with none
// included (LEFT JOIN): the readiness report must show the hosts nobody has looked
// at, not only the ones that have a row.
func (s *Store) ListHostPQC(ctx context.Context) ([]HostPQCRow, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT h.id, h.hostname, h.enrolled, COALESCE(h.protocol,'ssh'), COALESCE(h.auth_method,''),
		       CASE WHEN h.host_options->>'deviceType' = 'routeros'
		            OR COALESCE((h.host_options->>'routerOsApi')::boolean, false) THEN 'routeros' ELSE '' END, COALESCE(h.overlay,''), COALESCE(host(h.wg_address),''),
		       COALESCE(i.os_name,''), COALESCE(i.os_version,''), COALESCE(i.ssh_version,''),
		       COALESCE(st.status,''),
		       COALESCE(p.policy,''), COALESCE(p.applied_policy,''), p.applied_at, COALESCE(p.apply_error,''),
		       COALESCE(p.apply_steps,'[]'::jsonb), COALESCE(p.openssh_version,''), COALESCE(p.openssl_version,''),
		       COALESCE(p.sshd_kex,''), p.mlkem_capable, COALESCE(p.ssh_kex,''), p.ssh_kex_at,
		       COALESCE(p.overlay_state,''), COALESCE(p.wg_psk_sealed,'') <> '', p.wg_psk_set_at,
		       COALESCE(p.wg_psk_kex,'')
		FROM hosts h
		LEFT JOIN host_pqc p ON p.host_id = h.id
		LEFT JOIN host_inventory i ON i.host_id = h.id
		LEFT JOIN host_status st ON st.host_id = h.id
		ORDER BY h.hostname`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []HostPQCRow
	for rows.Next() {
		var r HostPQCRow
		var steps []byte
		if err := rows.Scan(&r.HostID, &r.Hostname, &r.Enrolled, &r.Protocol, &r.AuthMethod, &r.DeviceType,
			&r.Overlay, &r.WGAddress, &r.OSName, &r.OSVersion, &r.SSHVersion, &r.Status,
			&r.Policy, &r.AppliedPolicy, &r.AppliedAt, &r.ApplyError, &steps, &r.OpenSSHVersion,
			&r.OpenSSLVersion, &r.SSHDKex, &r.MLKEMCapable, &r.SSHKex, &r.SSHKexAt, &r.OverlayState,
			&r.HasWGPSK, &r.WGPSKSetAt, &r.WGPSKKex); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(steps, &r.ApplySteps)
		if r.ApplySteps == nil {
			r.ApplySteps = []string{}
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// SetHostPQCPolicy records the policy asked for on a host (” = follow Provenance's
// mode). An upsert, so it cannot match nothing.
func (s *Store) SetHostPQCPolicy(ctx context.Context, hostID uuid.UUID, policy string) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO host_pqc (host_id, policy) VALUES ($1, $2)
		ON CONFLICT (host_id) DO UPDATE SET policy = EXCLUDED.policy, updated_at = now()`,
		hostID, policy)
	return err
}

// RecordHostSSHKex records the key exchange Provenance's latest connection to the
// host negotiated. Called by the monitor on every successful probe.
func (s *Store) RecordHostSSHKex(ctx context.Context, hostID uuid.UUID, kex string) error {
	if kex == "" {
		return nil
	}
	_, err := s.pool.Exec(ctx, `
		INSERT INTO host_pqc (host_id, ssh_kex, ssh_kex_at) VALUES ($1, $2, now())
		ON CONFLICT (host_id) DO UPDATE SET ssh_kex = EXCLUDED.ssh_kex, ssh_kex_at = EXCLUDED.ssh_kex_at`,
		hostID, kex)
	return err
}

// PQCProbe is what a probe of the host found, recorded whether or not an apply
// went on to change anything.
type PQCProbe struct {
	OpenSSHVersion string
	OpenSSLVersion string
	SSHDKex        string
	MLKEMCapable   *bool
}

// RecordHostPQCProbe stores what a probe found.
func (s *Store) RecordHostPQCProbe(ctx context.Context, hostID uuid.UUID, p PQCProbe) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO host_pqc (host_id, openssh_version, openssl_version, sshd_kex, mlkem_capable)
		VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT (host_id) DO UPDATE SET
			openssh_version = EXCLUDED.openssh_version,
			openssl_version = EXCLUDED.openssl_version,
			sshd_kex        = EXCLUDED.sshd_kex,
			mlkem_capable   = EXCLUDED.mlkem_capable,
			updated_at      = now()`,
		hostID, p.OpenSSHVersion, p.OpenSSLVersion, p.SSHDKex, p.MLKEMCapable)
	return err
}

// PQCApplyRecord is the outcome of one apply.
type PQCApplyRecord struct {
	// Applied is the policy now configured on the host. Empty with Err set means
	// the apply failed and the host was left as it was.
	Applied      string
	Err          string
	Steps        []string
	OverlayState string // empty leaves the recorded value alone
}

// RecordHostPQCApply stores an apply's outcome. A failed apply keeps the previous
// applied_policy: the host was rolled back to it, so it is still the truth.
func (s *Store) RecordHostPQCApply(ctx context.Context, hostID uuid.UUID, r PQCApplyRecord) error {
	steps, err := json.Marshal(r.Steps)
	if err != nil {
		return err
	}
	if r.Steps == nil {
		steps = []byte("[]")
	}
	tag, err := s.pool.Exec(ctx, `
		INSERT INTO host_pqc (host_id, applied_policy, applied_at, apply_error, apply_steps, overlay_state)
		VALUES ($1, $2, CASE WHEN $3 = '' THEN now() END, $3, $4, $5)
		ON CONFLICT (host_id) DO UPDATE SET
			applied_policy = CASE WHEN EXCLUDED.apply_error = '' THEN EXCLUDED.applied_policy ELSE host_pqc.applied_policy END,
			applied_at     = CASE WHEN EXCLUDED.apply_error = '' THEN now() ELSE host_pqc.applied_at END,
			apply_error    = EXCLUDED.apply_error,
			apply_steps    = EXCLUDED.apply_steps,
			overlay_state  = CASE WHEN EXCLUDED.overlay_state = '' THEN host_pqc.overlay_state ELSE EXCLUDED.overlay_state END,
			updated_at     = now()`,
		hostID, r.Applied, r.Err, steps, r.OverlayState)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("recording the post-quantum apply for host %s matched no row", hostID)
	}
	return nil
}

// GetHostWGPSK returns a host's sealed WireGuard pre-shared key ("" = none).
func (s *Store) GetHostWGPSK(ctx context.Context, hostID uuid.UUID) (string, error) {
	var sealed string
	err := s.pool.QueryRow(ctx, `SELECT wg_psk_sealed FROM host_pqc WHERE host_id=$1`, hostID).Scan(&sealed)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	return sealed, err
}

// SetHostWGPSK records a host's sealed WireGuard pre-shared key, and the key
// exchange of the session that delivered it. An empty sealed value clears it.
func (s *Store) SetHostWGPSK(ctx context.Context, hostID uuid.UUID, sealed, deliveredOverKex string) error {
	tag, err := s.pool.Exec(ctx, `
		INSERT INTO host_pqc (host_id, wg_psk_sealed, wg_psk_set_at, wg_psk_kex, overlay_state)
		VALUES ($1, $2, CASE WHEN $2 = '' THEN NULL ELSE now() END, $3, CASE WHEN $2 = '' THEN 'none' ELSE 'psk' END)
		ON CONFLICT (host_id) DO UPDATE SET
			wg_psk_sealed = EXCLUDED.wg_psk_sealed,
			wg_psk_set_at = EXCLUDED.wg_psk_set_at,
			wg_psk_kex    = EXCLUDED.wg_psk_kex,
			overlay_state = EXCLUDED.overlay_state,
			updated_at    = now()`,
		hostID, sealed, deliveredOverKex)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("recording the WireGuard pre-shared key for host %s matched no row", hostID)
	}
	return nil
}

// SealedWGPSKs returns every stored sealed pre-shared key, for re-sealing under a
// new KDF (provctl fips reseal-secrets).
func (s *Store) SealedWGPSKs(ctx context.Context) (map[uuid.UUID]string, error) {
	rows, err := s.pool.Query(ctx, `SELECT host_id, wg_psk_sealed FROM host_pqc WHERE wg_psk_sealed <> ''`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[uuid.UUID]string{}
	for rows.Next() {
		var id uuid.UUID
		var v string
		if err := rows.Scan(&id, &v); err != nil {
			return nil, err
		}
		out[id] = v
	}
	return out, rows.Err()
}

// ReplaceSealedWGPSK swaps one sealed value for another, only if it is still the
// one that was read (so a concurrent apply's new key is never overwritten).
func (s *Store) ReplaceSealedWGPSK(ctx context.Context, hostID uuid.UUID, old, replacement string) (bool, error) {
	tag, err := s.pool.Exec(ctx,
		`UPDATE host_pqc SET wg_psk_sealed=$3, updated_at=now() WHERE host_id=$1 AND wg_psk_sealed=$2`,
		hostID, old, replacement)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

// GetHostWGPublicKey returns the WireGuard public key enrollment recorded for a host.
func (s *Store) GetHostWGPublicKey(ctx context.Context, hostID uuid.UUID) (string, error) {
	var k string
	err := s.pool.QueryRow(ctx, `SELECT wg_public_key FROM hosts WHERE id=$1`, hostID).Scan(&k)
	return k, err
}

// SetHostOverlayState records what the host's overlay tunnel has, post-quantum-wise
// ("psk", "none", "hybrid-groups", "classical-groups").
func (s *Store) SetHostOverlayState(ctx context.Context, hostID uuid.UUID, state string) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO host_pqc (host_id, overlay_state) VALUES ($1, $2)
		ON CONFLICT (host_id) DO UPDATE SET overlay_state = EXCLUDED.overlay_state, updated_at = now()`,
		hostID, state)
	return err
}
