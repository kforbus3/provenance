package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/kforbus3/provenance/backend/internal/hosttrust"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/kforbus3/provenance/backend/internal/models"
)

const hostCols = `id, hostname, description, environment, owner,
	COALESCE(address,''), COALESCE(host(wg_address),''), COALESCE(overlay,''), ssh_port, ssh_user,
	tags, enrolled, auth_method, credential_id, protocol, rdp_port,
	COALESCE(rdp_options, '{}'::jsonb), COALESCE(host_options, '{}'::jsonb),
	created_at, updated_at, maintenance_until`

func scanHost(row pgx.Row) (*models.Host, error) {
	var h models.Host
	var rdpOpts, hostOpts []byte
	err := row.Scan(&h.ID, &h.Hostname, &h.Description, &h.Environment, &h.Owner,
		&h.Address, &h.WGAddress, &h.Overlay, &h.SSHPort, &h.SSHUser, &h.Tags, &h.Enrolled,
		&h.AuthMethod, &h.CredentialID, &h.Protocol, &h.RDPPort, &rdpOpts, &hostOpts,
		&h.CreatedAt, &h.UpdatedAt, &h.MaintenanceUntil)
	if err != nil {
		return nil, mapNotFound(err)
	}
	if len(rdpOpts) > 0 {
		_ = json.Unmarshal(rdpOpts, &h.RDPOptions)
	}
	if len(hostOpts) > 0 {
		_ = json.Unmarshal(hostOpts, &h.Options)
	}
	// Derived here rather than at each API handler, so no path that returns a host can
	// forget it -- which is the same class of mistake the posture exists to surface.
	p := hosttrust.Assess(h.AuthMethod, h.Protocol, h.WGAddress)
	h.AccessPosture = &p
	return &h, nil
}

// HostInput carries create/update fields for a host.
type HostInput struct {
	Hostname     string
	Description  string
	Environment  string
	Owner        string
	Address      string
	WGAddress    string
	SSHPort      int
	SSHUser      string
	Tags         []string
	AuthMethod   string             // prov_cert (default) | vault_password | vault_ssh_key
	CredentialID *uuid.UUID         // vault secret when AuthMethod is vaulted
	Protocol     string             // ssh (default) | rdp
	RDPPort      int                // RDP port when Protocol is rdp (default 3389)
	RDPOptions   models.RDPOptions  // display/security/clipboard settings for rdp
	Options      models.HostOptions // generic device options (e.g. RouterOS API)
}

// rdpOptionsJSON marshals the RDP options for the jsonb column; on error it falls
// back to an empty object so a host write never fails on option encoding.
func (in HostInput) rdpOptionsJSON() []byte {
	b, err := json.Marshal(in.RDPOptions)
	if err != nil {
		return []byte("{}")
	}
	return b
}

// hostOptionsJSON marshals the generic host options for the jsonb column.
func (in HostInput) hostOptionsJSON() []byte {
	b, err := json.Marshal(in.Options)
	if err != nil {
		return []byte("{}")
	}
	return b
}

func (in HostInput) authMethod() string {
	switch in.AuthMethod {
	case "vault_password", "vault_ssh_key":
		return in.AuthMethod
	default:
		return "prov_cert"
	}
}

func (in HostInput) protocol() string {
	if in.Protocol == "rdp" {
		return "rdp"
	}
	return "ssh"
}

func (in HostInput) rdpPort() int {
	if in.RDPPort <= 0 || in.RDPPort > 65535 {
		return 3389
	}
	return in.RDPPort
}

// CreateHost inserts a host plus empty inventory/status rows.
func (s *Store) CreateHost(ctx context.Context, in HostInput) (*models.Host, error) {
	if in.SSHPort == 0 {
		in.SSHPort = 22
	}
	// Must match the hosts.ssh_user column default (migration 0097). This ran first,
	// so after the rename new hosts still enrolled under the superseded fleet account.
	if in.SSHUser == "" {
		in.SSHUser = "prov"
	}
	if in.Tags == nil {
		in.Tags = []string{}
	}
	var h *models.Host
	err := s.tx(ctx, func(tx pgx.Tx) error {
		row := tx.QueryRow(ctx, `
			INSERT INTO hosts (hostname, description, environment, owner, address, wg_address, ssh_port, ssh_user, tags, auth_method, credential_id, protocol, rdp_port, rdp_options, host_options)
			VALUES ($1,$2,$3,$4,NULLIF($5,''),NULLIF($6,'')::inet,$7,$8,$9,$10,$11,$12,$13,$14,$15)
			RETURNING `+hostCols,
			in.Hostname, in.Description, in.Environment, in.Owner, in.Address, in.WGAddress,
			in.SSHPort, in.SSHUser, in.Tags, in.authMethod(), in.CredentialID, in.protocol(), in.rdpPort(), in.rdpOptionsJSON(), in.hostOptionsJSON())
		var err error
		h, err = scanHost(row)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO host_inventory (host_id) VALUES ($1) ON CONFLICT DO NOTHING`, h.ID); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO host_status (host_id) VALUES ($1) ON CONFLICT DO NOTHING`, h.ID)
		return err
	})
	if err != nil {
		return nil, err
	}
	return h, nil
}

// GetHost loads a host with inventory, status, and groups.
func (s *Store) GetHost(ctx context.Context, id uuid.UUID) (*models.Host, error) {
	h, err := scanHost(s.pool.QueryRow(ctx, `SELECT `+hostCols+` FROM hosts WHERE id=$1`, id))
	if err != nil {
		return nil, err
	}
	s.attachHostDetails(ctx, h)
	return h, nil
}

// HostnamesByIDs resolves a set of host IDs to their hostnames in one query,
// returning a map of only those that exist. Used to make the audit log readable.
func (s *Store) HostnamesByIDs(ctx context.Context, ids []uuid.UUID) (map[uuid.UUID]string, error) {
	out := map[uuid.UUID]string{}
	if len(ids) == 0 {
		return out, nil
	}
	rows, err := s.pool.Query(ctx, `SELECT id, hostname FROM hosts WHERE id = ANY($1)`, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id uuid.UUID
		var name string
		if err := rows.Scan(&id, &name); err != nil {
			return nil, err
		}
		out[id] = name
	}
	return out, rows.Err()
}

// attachHostDetails attaches groups/inventory/status/metrics to a single host. It
// delegates to attachHostDetailsBatch, so GetHost and the list paths share one
// stitching implementation.
func (s *Store) attachHostDetails(ctx context.Context, h *models.Host) {
	s.attachHostDetailsBatch(ctx, []*models.Host{h})
}

// attachHostDetailsBatch attaches groups, inventory, status, and metrics to every
// host in one bounded set of queries — one per detail type using WHERE host_id =
// ANY($1) — instead of ~4 queries per host. This turns the ListHosts / AllHosts
// fan-out from O(4N) round-trips (401 queries for 100 hosts) into a constant 4,
// which is what makes the 30s monitor sweep affordable at thousands of hosts.
//
// It is best-effort like the per-host version it replaces: a detail whose row is
// absent (or fails to scan) is simply left nil on that host, and the output for
// any given host is byte-for-byte identical to the old per-host path.
func (s *Store) attachHostDetailsBatch(ctx context.Context, hosts []*models.Host) {
	if len(hosts) == 0 {
		return
	}
	ids := make([]uuid.UUID, len(hosts))
	byID := make(map[uuid.UUID]*models.Host, len(hosts))
	for i, h := range hosts {
		ids[i] = h.ID
		byID[h.ID] = h
	}

	// 1. Groups (ordered by name, matching the per-host query).
	if rows, err := s.pool.Query(ctx, `
		SELECT hg.host_id, g.name FROM host_groups hg JOIN groups g ON g.id=hg.group_id
		WHERE hg.host_id = ANY($1) ORDER BY hg.host_id, g.name`, ids); err == nil {
		for rows.Next() {
			var hid uuid.UUID
			var name string
			if rows.Scan(&hid, &name) == nil {
				if h := byID[hid]; h != nil {
					h.Groups = append(h.Groups, name)
				}
			}
		}
		rows.Close()
	}

	// 2. Inventory.
	if rows, err := s.pool.Query(ctx, `
		SELECT host_id, os_name, os_version, kernel_version, architecture, ssh_version, cpu_count, memory_mb, collected_at,
			updates_available, security_updates, updates_checked_at, update_packages, obsolete_packages,
			listening_ports, ports_checked_at,
			network_mounts, mounts_checked_at, COALESCE(virtualisation,''),
			containers, containers_checked_at, COALESCE(containers_status,''),
			COALESCE(containers_detail,''),
			reboot_required, reboot_reason, reboot_required_since, newest_kernel, reboot_checked_at,
			apt_sources, apt_sources_checked_at
		FROM host_inventory WHERE host_id = ANY($1)`, ids); err == nil {
		for rows.Next() {
			var hid uuid.UUID
			var inv models.HostInventory
			var updatePkgs, obsoletePkgs, ports, mounts, containers, aptSources []byte
			if rows.Scan(&hid, &inv.OSName, &inv.OSVersion, &inv.KernelVersion, &inv.Architecture,
				&inv.SSHVersion, &inv.CPUCount, &inv.MemoryMB, &inv.CollectedAt,
				&inv.UpdatesAvailable, &inv.SecurityUpdates, &inv.UpdatesCheckedAt, &updatePkgs, &obsoletePkgs,
				&ports, &inv.PortsCheckedAt,
				&mounts, &inv.MountsCheckedAt, &inv.Virtualisation,
				&containers, &inv.ContainersCheckedAt, &inv.ContainersStatus,
				&inv.ContainersDetail,
				&inv.RebootRequired, &inv.RebootReason, &inv.RebootRequiredSince, &inv.NewestKernel,
				&inv.RebootCheckedAt, &aptSources, &inv.AptSourcesCheckedAt) != nil {
				continue
			}
			if len(aptSources) > 0 {
				_ = json.Unmarshal(aptSources, &inv.AptSources)
			}
			if len(mounts) > 0 {
				_ = json.Unmarshal(mounts, &inv.NetworkMounts)
			}
			if len(updatePkgs) > 0 {
				_ = json.Unmarshal(updatePkgs, &inv.UpdatePackages)
			}
			if len(obsoletePkgs) > 0 {
				_ = json.Unmarshal(obsoletePkgs, &inv.ObsoletePackages)
			}
			if len(ports) > 0 {
				_ = json.Unmarshal(ports, &inv.ListeningPorts)
			}
			if len(containers) > 0 {
				_ = json.Unmarshal(containers, &inv.Containers)
			}
			if h := byID[hid]; h != nil {
				h.Inventory = &inv
			}
		}
		rows.Close()
	}

	// 3. Status.
	if rows, err := s.pool.Query(ctx, `
		SELECT host_id, status, ssh_ok, wg_ok, latency_ms, uptime_seconds, last_success_at, last_failure_at, last_error, checked_at
		FROM host_status WHERE host_id = ANY($1)`, ids); err == nil {
		for rows.Next() {
			var hid uuid.UUID
			var st models.HostStatus
			if rows.Scan(&hid, &st.Status, &st.SSHOK, &st.WGOK, &st.LatencyMS, &st.UptimeSeconds,
				&st.LastSuccessAt, &st.LastFailureAt, &st.LastError, &st.CheckedAt) != nil {
				continue
			}
			if h := byID[hid]; h != nil {
				h.Status = &st
			}
		}
		rows.Close()
	}

	// 4. Metrics.
	if rows, err := s.pool.Query(ctx, `
		SELECT host_id, collected_at, disk, min_disk_free_pct, mem_total_mb, mem_available_mb, mem_used_pct,
			load1, load5, load15, load_per_core, network, primary_ip
		FROM host_metrics WHERE host_id = ANY($1)`, ids); err == nil {
		for rows.Next() {
			var hid uuid.UUID
			var m models.HostMetrics
			var disk, netb []byte
			if rows.Scan(&hid, &m.CollectedAt, &disk, &m.MinDiskFreePct, &m.MemTotalMB, &m.MemAvailableMB, &m.MemUsedPct,
				&m.Load1, &m.Load5, &m.Load15, &m.LoadPerCore, &netb, &m.PrimaryIP) != nil {
				continue
			}
			_ = json.Unmarshal(disk, &m.Disk)
			if len(netb) > 0 && string(netb) != "{}" {
				var n models.HostNetwork
				if json.Unmarshal(netb, &n) == nil {
					m.Network = &n
				}
			}
			if h := byID[hid]; h != nil {
				h.Metrics = &m
			}
		}
		rows.Close()
	}
}

// ListHosts returns all hosts with details. Filtering/sorting is applied in the
// handler layer for flexibility; pagination is by limit/offset.
func (s *Store) ListHosts(ctx context.Context, limit, offset int) ([]models.Host, error) {
	// Over the maximum yields the MAXIMUM, not the default.
	//
	// It used to collapse both cases to 100, so a caller asking for 10000 --
	// meaning "everything" -- silently got the first hundred hosts by hostname.
	// FleetView did exactly that (imaging/operations.go), so on a fleet over a
	// hundred hosts, every machine paired with a host later in the alphabet
	// rendered as unpaired: not slow, wrong, and wrong in a way that looks like
	// a pairing bug rather than a pagination one.
	if limit <= 0 {
		limit = 100
	}
	if limit > 1000 {
		limit = 1000
	}
	if offset < 0 {
		offset = 0
	}
	rows, err := s.pool.Query(ctx, `SELECT `+hostCols+` FROM hosts ORDER BY hostname LIMIT $1 OFFSET $2`, limit, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var hosts []models.Host
	for rows.Next() {
		h, err := scanHost(rows)
		if err != nil {
			return nil, err
		}
		hosts = append(hosts, *h)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	ptrs := make([]*models.Host, len(hosts))
	for i := range hosts {
		ptrs[i] = &hosts[i]
	}
	s.attachHostDetailsBatch(ctx, ptrs)
	return hosts, nil
}

// AllHosts returns every host, paging internally so callers that must reach the
// whole fleet (the monitor sweep and KRL distribution) are not silently capped
// at the ListHosts per-call limit. Full host detail is attached, as in ListHosts.
func (s *Store) AllHosts(ctx context.Context) ([]models.Host, error) {
	const page = 500
	var out []models.Host
	for offset := 0; ; offset += page {
		batch, err := s.ListHosts(ctx, page, offset)
		if err != nil {
			return nil, err
		}
		out = append(out, batch...)
		if len(batch) < page {
			return out, nil
		}
	}
}

// SearchHosts returns hosts whose hostname matches q (case-insensitive
// substring), ordered by hostname and capped at limit. Only identity fields
// (id, hostname, environment) are populated — enough for name pickers — so it
// skips the per-host detail/status fan-out that ListHosts does.
func (s *Store) SearchHosts(ctx context.Context, q string, limit int) ([]models.Host, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := s.pool.Query(ctx,
		`SELECT id, hostname, environment FROM hosts
		 WHERE hostname ILIKE '%' || $1 || '%' ESCAPE '\'
		 ORDER BY hostname LIMIT $2`, likeEscape(q), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []models.Host
	for rows.Next() {
		var h models.Host
		if err := rows.Scan(&h.ID, &h.Hostname, &h.Environment); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// AccessibleHostIDs returns the set of host IDs a user can already reach — via
// group, direct grant, or active temporary grant (all hosts for super admins).
// IDs only (no detail fan-out), so it's cheap enough to call on every keystroke
// when filtering pickers.
func (s *Store) AccessibleHostIDs(ctx context.Context, userID uuid.UUID, isSuperAdmin bool) (map[uuid.UUID]bool, error) {
	query := `SELECT id FROM hosts`
	args := []any{}
	if !isSuperAdmin {
		query = `
			SELECT hg.host_id FROM user_groups ug JOIN host_groups hg ON hg.group_id=ug.group_id WHERE ug.user_id=$1
			UNION SELECT host_id FROM host_users WHERE user_id=$1
			UNION SELECT host_id FROM temporary_permissions WHERE user_id=$1 AND revoked_at IS NULL AND expires_at>now() AND host_id IS NOT NULL
			UNION SELECT hg.host_id FROM temporary_permissions tp JOIN host_groups hg ON hg.group_id=tp.group_id WHERE tp.user_id=$1 AND tp.revoked_at IS NULL AND tp.expires_at>now()`
		args = []any{userID}
	}
	rows, err := s.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	set := map[uuid.UUID]bool{}
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		set[id] = true
	}
	return set, rows.Err()
}

// ListAccessibleHosts returns hosts a user may access (group or temp grant), or
// all hosts for super admins.
func (s *Store) ListAccessibleHosts(ctx context.Context, userID uuid.UUID, isSuperAdmin bool) ([]models.Host, error) {
	if isSuperAdmin {
		return s.AllHosts(ctx)
	}
	rows, err := s.pool.Query(ctx, `
		SELECT `+hostCols+` FROM hosts WHERE id IN (
			SELECT hg.host_id FROM user_groups ug JOIN host_groups hg ON hg.group_id=ug.group_id WHERE ug.user_id=$1
			UNION
			SELECT host_id FROM host_users WHERE user_id=$1
			UNION
			SELECT host_id FROM temporary_permissions WHERE user_id=$1 AND revoked_at IS NULL AND expires_at>now() AND host_id IS NOT NULL
			UNION
			SELECT hg.host_id FROM temporary_permissions tp JOIN host_groups hg ON hg.group_id=tp.group_id
			  WHERE tp.user_id=$1 AND tp.revoked_at IS NULL AND tp.expires_at>now()
		) AND id NOT IN (
			SELECT host_id FROM host_access_denials WHERE user_id=$1
		) ORDER BY hostname`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var hosts []models.Host
	for rows.Next() {
		h, err := scanHost(rows)
		if err != nil {
			return nil, err
		}
		hosts = append(hosts, *h)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	ptrs := make([]*models.Host, len(hosts))
	for i := range hosts {
		ptrs[i] = &hosts[i]
	}
	s.attachHostDetailsBatch(ctx, ptrs)
	return hosts, nil
}

// UpdateHost updates editable host fields.
func (s *Store) UpdateHost(ctx context.Context, id uuid.UUID, in HostInput) (*models.Host, error) {
	if in.Tags == nil {
		in.Tags = []string{}
	}
	row := s.pool.QueryRow(ctx, `
		UPDATE hosts SET hostname=$2, description=$3, environment=$4, owner=$5,
			address=NULLIF($6,''), wg_address=NULLIF($7,'')::inet, ssh_port=$8, ssh_user=$9,
			tags=$10, auth_method=$11, credential_id=$12, protocol=$13, rdp_port=$14,
			rdp_options=$15, host_options=$16, updated_at=now()
		WHERE id=$1 RETURNING `+hostCols,
		id, in.Hostname, in.Description, in.Environment, in.Owner, in.Address, in.WGAddress,
		in.SSHPort, in.SSHUser, in.Tags, in.authMethod(), in.CredentialID, in.protocol(), in.rdpPort(), in.rdpOptionsJSON(), in.hostOptionsJSON())
	return scanHost(row)
}

// DeleteHost removes a host.
// DeleteHost removes a host and the SSH host-key pins recorded for it.
//
// The pins are not reachable by a foreign key: ssh_host_keys is keyed by the
// TEXT a host is dialled as — its overlay address, its management address, its
// hostname — because that is what the gateway has in hand when it verifies a
// key. So nothing cascaded, and every deleted host left its pins behind. Nine
// were found on a deployment of forty-three.
//
// That is not merely untidy. An overlay address is allocated by scanning
// hosts.wg_address for what is in use (NextFreeWGAddress), so deleting a host
// RETURNS its address to the pool. The next host enrolled can be handed
// 10.100.0.25, present its own key, be compared against the deleted host's pin,
// and be refused with
//
//	host key for <host> does not match the pinned key
//	(possible MITM, or the host was rebuilt — remove its pin to re-trust)
//
// on a host that was never rebuilt and is not being attacked. The message sends
// whoever reads it looking for an intrusion.
//
// Deleted in the same transaction as the host: a pin outliving its host is the
// bug, and doing it afterwards on a best-effort basis just makes the bug rarer.
func (s *Store) DeleteHost(ctx context.Context, id uuid.UUID) error {
	return s.tx(ctx, func(tx pgx.Tx) error {
		// Read the identities before the row goes; afterwards there is nothing
		// left to say what this host was called.
		var wg, addr, name *string
		if err := tx.QueryRow(ctx, `
			SELECT host(wg_address)::text, NULLIF(address,''), NULLIF(hostname,'')
			  FROM hosts WHERE id=$1`, id).Scan(&wg, &addr, &name); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return nil // already gone
			}
			return err
		}
		var ids []string
		for _, v := range []*string{wg, addr, name} {
			if v != nil && *v != "" {
				ids = append(ids, *v)
			}
		}
		if _, err := tx.Exec(ctx, `DELETE FROM hosts WHERE id=$1`, id); err != nil {
			return err
		}
		// A schedule aimed at this host would otherwise go on firing at nothing: the
		// Windows scan schedule for winserv1 outlived its host by two months, still
		// naming it. Disabled rather than deleted -- what it did, and to what, is
		// history an operator may want -- and flagged in the list (target_missing).
		if err := disableSchedulesTargeting(ctx, tx, "host", id); err != nil {
			return err
		}
		if len(ids) > 0 {
			if _, err := tx.Exec(ctx, `DELETE FROM ssh_host_keys WHERE host = ANY($1)`, ids); err != nil {
				return err
			}
		}
		return nil
	})
}

// CountHostsByStatus returns counts grouped by status for dashboards/metrics.
func (s *Store) CountHostsByStatus(ctx context.Context) (map[string]int, error) {
	rows, err := s.pool.Query(ctx, `SELECT status, count(*) FROM host_status GROUP BY status`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{"online": 0, "offline": 0, "unknown": 0}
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

// AddHostTag appends a tag to a host (no-op if already present). Atomic, so it's
// safe under the concurrent per-host writes a bulk tag action performs.
func (s *Store) AddHostTag(ctx context.Context, id uuid.UUID, tag string) error {
	_, err := s.pool.Exec(ctx,
		`UPDATE hosts SET tags = array_append(tags, $2), updated_at=now()
		 WHERE id=$1 AND NOT ($2 = ANY(tags))`, id, tag)
	return err
}

// RemoveHostTag removes a tag from a host (no-op if absent).
func (s *Store) RemoveHostTag(ctx context.Context, id uuid.UUID, tag string) error {
	_, err := s.pool.Exec(ctx,
		`UPDATE hosts SET tags = array_remove(tags, $2), updated_at=now() WHERE id=$1`, id, tag)
	return err
}

// SetHostMaintenance sets (or clears, with nil) a host's maintenance window.
func (s *Store) SetHostMaintenance(ctx context.Context, hostID uuid.UUID, until *time.Time) error {
	_, err := s.pool.Exec(ctx, `UPDATE hosts SET maintenance_until=$2, updated_at=now() WHERE id=$1`, hostID, until)
	return err
}

// MarkHostFactsStale clears the update-check timestamp so the monitor re-collects a
// host's pending-updates (and, on Windows, software inventory) on its next sweep,
// rather than waiting for the hourly cadence. Used by the "refresh" action after an
// operator patches a host.
func (s *Store) MarkHostFactsStale(ctx context.Context, hostID uuid.UUID) error {
	_, err := s.pool.Exec(ctx, `UPDATE host_inventory SET updates_checked_at=NULL WHERE host_id=$1`, hostID)
	return err
}

// UpsertInventory updates collected facts for a host.
func (s *Store) UpsertInventory(ctx context.Context, hostID uuid.UUID, inv models.HostInventory) error {
	// Marshal the pending-update list only when it was collected this pass; nil is
	// passed through and COALESCE preserves the last-known list.
	var updatePkgs []byte
	if inv.UpdatePackages != nil {
		updatePkgs, _ = json.Marshal(inv.UpdatePackages)
	}
	// Same nil-preserving contract as UpdatePackages: nil (not collected this pass) is
	// COALESCEd to the last-known list; an empty slice marshals to [] ("checked, none").
	var obsoletePkgs []byte
	if inv.ObsoletePackages != nil {
		obsoletePkgs, _ = json.Marshal(inv.ObsoletePackages)
	}
	// nil stays NULL so the COALESCE below keeps the last known list. An empty
	// slice is a real answer -- "asked, nothing listening" -- and must overwrite.
	var ports []byte
	if inv.ListeningPorts != nil {
		ports, _ = json.Marshal(inv.ListeningPorts)
	}
	// Same contract again: nil = this sweep did not ask, [] = asked and there are
	// none. Blanking this one would silently withdraw the evidence behind a storage
	// dependency, so a host that could not be reached keeps what it reported before.
	var mounts []byte
	if inv.NetworkMounts != nil {
		mounts, _ = json.Marshal(inv.NetworkMounts)
	}
	var containers []byte
	if inv.Containers != nil {
		containers, _ = json.Marshal(inv.Containers)
	}
	_, err := s.pool.Exec(ctx, `
		INSERT INTO host_inventory (host_id, os_name, os_version, kernel_version, architecture, ssh_version, cpu_count, memory_mb,
			updates_available, security_updates, updates_checked_at, update_packages, obsolete_packages,
			listening_ports, ports_checked_at,
			network_mounts, mounts_checked_at, virtualisation,
			containers, containers_checked_at, containers_status, containers_detail, collected_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22, now())
		ON CONFLICT (host_id) DO UPDATE SET
			os_name=EXCLUDED.os_name, os_version=EXCLUDED.os_version, kernel_version=EXCLUDED.kernel_version,
			architecture=EXCLUDED.architecture, ssh_version=EXCLUDED.ssh_version, cpu_count=EXCLUDED.cpu_count,
			memory_mb=EXCLUDED.memory_mb,
			-- keep the last-known update counts + package list when a check didn't return one
			updates_available=COALESCE(EXCLUDED.updates_available, host_inventory.updates_available),
			security_updates=COALESCE(EXCLUDED.security_updates, host_inventory.security_updates),
			updates_checked_at=COALESCE(EXCLUDED.updates_checked_at, host_inventory.updates_checked_at),
			update_packages=COALESCE(EXCLUDED.update_packages, host_inventory.update_packages),
			obsolete_packages=COALESCE(EXCLUDED.obsolete_packages, host_inventory.obsolete_packages),
			listening_ports=COALESCE(EXCLUDED.listening_ports, host_inventory.listening_ports),
			ports_checked_at=COALESCE(EXCLUDED.ports_checked_at, host_inventory.ports_checked_at),
			network_mounts=COALESCE(EXCLUDED.network_mounts, host_inventory.network_mounts),
			mounts_checked_at=COALESCE(EXCLUDED.mounts_checked_at, host_inventory.mounts_checked_at),
			virtualisation=COALESCE(NULLIF(EXCLUDED.virtualisation, ''), host_inventory.virtualisation),
			-- Same rule, and it matters more here: a sweep that could not reach the
			-- docker socket must not blank a list collected when it could.
			--
			-- The status is COALESCED on EMPTY rather than written straight through.
			-- It used to be unconditional, which was right while this statement was
			-- the only writer -- "why we cannot see the containers" is current news
			-- even when the list itself is stale. It stopped being right when
			-- containers moved to their own cadence: this path now runs WITHOUT
			-- collecting them, so an hourly inventory refresh whose container check
			-- was not due wrote an empty status over a real one. Seven hosts lost
			-- the reason they were not reporting, and an empty status renders as no
			-- container section at all -- the host simply looked like it had nothing
			-- to say.
			containers=COALESCE(EXCLUDED.containers, host_inventory.containers),
			containers_checked_at=COALESCE(EXCLUDED.containers_checked_at, host_inventory.containers_checked_at),
			containers_status=COALESCE(NULLIF(EXCLUDED.containers_status, ''), host_inventory.containers_status),
			containers_detail=COALESCE(NULLIF(EXCLUDED.containers_detail, ''), host_inventory.containers_detail),
			collected_at=now()`,
		hostID, inv.OSName, inv.OSVersion, inv.KernelVersion, inv.Architecture, inv.SSHVersion, inv.CPUCount, inv.MemoryMB,
		inv.UpdatesAvailable, inv.SecurityUpdates, inv.UpdatesCheckedAt, updatePkgs, obsoletePkgs,
		ports, inv.PortsCheckedAt,
		mounts, inv.MountsCheckedAt, inv.Virtualisation,
		containers, inv.ContainersCheckedAt, inv.ContainersStatus, inv.ContainersDetail)
	return err
}

// UpdateStatus writes a fresh health-check result for a host.
func (s *Store) UpdateStatus(ctx context.Context, hostID uuid.UUID, st models.HostStatus) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO host_status (host_id, status, ssh_ok, wg_ok, latency_ms, uptime_seconds, last_success_at, last_failure_at, last_error, checked_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9, now())
		ON CONFLICT (host_id) DO UPDATE SET
			status=EXCLUDED.status, ssh_ok=EXCLUDED.ssh_ok, wg_ok=EXCLUDED.wg_ok, latency_ms=EXCLUDED.latency_ms,
			uptime_seconds=EXCLUDED.uptime_seconds,
			last_success_at=COALESCE(EXCLUDED.last_success_at, host_status.last_success_at),
			last_failure_at=COALESCE(EXCLUDED.last_failure_at, host_status.last_failure_at),
			last_error=EXCLUDED.last_error, checked_at=now()`,
		hostID, st.Status, st.SSHOK, st.WGOK, st.LatencyMS, st.UptimeSeconds,
		st.LastSuccessAt, st.LastFailureAt, st.LastError)
	return err
}

// SetHostEnrolled marks a host enrolled/unenrolled.
func (s *Store) SetHostEnrolled(ctx context.Context, hostID uuid.UUID, enrolled bool) error {
	_, err := s.pool.Exec(ctx, `UPDATE hosts SET enrolled=$2, updated_at=now() WHERE id=$1`, hostID, enrolled)
	return err
}

// SetHostSSHUser records the login account enrollment actually used.
//
// The host form lets sshUser be empty because enrollment defaults it to "prov"
// -- and it defaulted only the script's variable, never the record. So the
// machine got an account the host row did not name, the monitor
// then connected as no user at all, and the host reported offline forever with
// a working SSH server and a valid certificate. Nothing was broken except a
// field that was never written back.
//
// Only fills a blank. An operator who typed a user meant it.
func (s *Store) SetHostSSHUser(ctx context.Context, hostID uuid.UUID, user string) error {
	_, err := s.pool.Exec(ctx,
		`UPDATE hosts SET ssh_user=$2, updated_at=now()
		 WHERE id=$1 AND (ssh_user IS NULL OR ssh_user='')`, hostID, user)
	return err
}

// ChangeHostSSHUser moves a host onto a different login account.
//
// Deliberately separate from SetHostSSHUser, which only ever fills a blank. That
// one is the right behaviour for enrollment recording what it defaulted to, and
// the wrong behaviour for a migration that has just replaced the account ON the
// host: it matches no rows, Exec reports no error, and the caller is told it
// succeeded while the row still names an account that no longer exists. The host
// then goes offline with a working SSH server and a valid certificate -- the exact
// failure the comment above was written about, reached from the other side.
//
// So this one asserts it changed something. A migration that cannot record itself
// has to fail loudly, because the account it is recording has already been removed.
func (s *Store) ChangeHostSSHUser(ctx context.Context, hostID uuid.UUID, user string) error {
	tag, err := s.pool.Exec(ctx,
		`UPDATE hosts SET ssh_user=$2, updated_at=now() WHERE id=$1`, hostID, user)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("host %s not found", hostID)
	}
	return nil
}

// OverlayModesInUse returns the distinct overlay transports enrolled hosts are
// actually using, ignoring hosts that have not chosen one.
//
// The transport is a PER-HOST column, and the global config value is only the
// default applied when a host has not overridden it. Anything that reasons about
// "which overlay does this deployment use" from the config alone is wrong the
// moment one host differs -- which is the normal case for a deployment that has
// migrated, or one running a FIPS host beside non-FIPS ones.
func (s *Store) OverlayModesInUse(ctx context.Context) ([]string, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT DISTINCT overlay FROM hosts WHERE COALESCE(overlay,'') <> ''`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var m string
		if err := rows.Scan(&m); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// MarkInventoryStale makes the next monitor sweep re-collect a host's facts --
// pending updates included -- and re-check whether it needs a reboot, instead of
// waiting out the hourly and fifteen-minute gates. Used after something changed
// what is installed (an applied fix plan), so the pages stop describing the host
// as it was before.
func (s *Store) MarkInventoryStale(ctx context.Context, hostID uuid.UUID) error {
	tag, err := s.pool.Exec(ctx, `
		UPDATE host_inventory SET collected_at = NULL, reboot_checked_at = NULL
		WHERE host_id = $1`, hostID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("host %s has no inventory row", hostID)
	}
	return nil
}

// UpdateHostAptSources records which package indexes a host's apt reads,
// through its own narrow write and timestamp (see UpdateHostReboot for why).
// A nil list is stored as an empty one: the collection ran and found no apt.
func (s *Store) UpdateHostAptSources(ctx context.Context, hostID uuid.UUID, sources []models.AptSource, at time.Time) error {
	if sources == nil {
		sources = []models.AptSource{}
	}
	raw, err := json.Marshal(sources)
	if err != nil {
		return err
	}
	tag, err := s.pool.Exec(ctx, `
		UPDATE host_inventory SET apt_sources = $2, apt_sources_checked_at = $3
		WHERE host_id = $1`, hostID, raw, at)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("host %s has no inventory row yet", hostID)
	}
	return nil
}

// RebootCheck is one reading of whether a host is waiting for a reboot. See
// models.HostInventory.RebootRequired.
type RebootCheck struct {
	Required     bool
	Reason       string
	Since        *time.Time // nil when the host could not say; the first sighting is kept
	NewestKernel string
	CheckedAt    time.Time
}

// UpdateHostReboot records a reboot check through its own narrow UPDATE, for the
// same reason UpdateHostContainers has one: UpsertInventory pushes collected_at
// forward, and folding this into it would tie a fifteen-minute check to an hourly
// gate. "Since" keeps the first sighting while the reboot stays pending and the
// host cannot date it, and is cleared once the host has rebooted.
//
// It reports a host with no inventory row yet as an error rather than succeeding
// at nothing: the check ran, and a write that lands nowhere must say so.
func (s *Store) UpdateHostReboot(ctx context.Context, hostID uuid.UUID, c RebootCheck) error {
	tag, err := s.pool.Exec(ctx, `
		UPDATE host_inventory SET
			reboot_required = $2,
			reboot_reason = $3,
			reboot_required_since = CASE WHEN $2 THEN COALESCE($4, reboot_required_since, $6) ELSE NULL END,
			newest_kernel = $5,
			reboot_checked_at = $6
		WHERE host_id = $1`,
		hostID, c.Required, c.Reason, c.Since, c.NewestKernel, c.CheckedAt)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("host %s has no inventory row yet", hostID)
	}
	return nil
}

// UpdateHostContainers writes only the container columns for a host.
//
// Narrow on purpose. UpsertInventory overwrites os_name, kernel_version and the
// rest unconditionally and sets collected_at=now(), so routing a container-only
// collection through it would blank the host's facts and — worse — keep pushing
// collected_at forward, so the inventory refresh those facts depend on would
// never come due again.
//
// UPDATE rather than upsert: a host with no inventory row yet has never been
// collected at all, and its first full pass will bring the containers with it.
func (s *Store) UpdateHostContainers(ctx context.Context, hostID uuid.UUID, inv models.HostInventory) error {
	var containers []byte
	if inv.Containers != nil {
		containers, _ = json.Marshal(inv.Containers)
	}
	// Same rule as UpsertInventory: a sweep that could not reach the docker socket
	// must not blank a list collected when it could, but the STATUS is current
	// news either way.
	_, err := s.pool.Exec(ctx, `
		UPDATE host_inventory SET
			containers = COALESCE($2, containers),
			containers_checked_at = COALESCE($3, containers_checked_at),
			containers_status = $4,
			containers_detail = $5
		WHERE host_id = $1`,
		hostID, containers, inv.ContainersCheckedAt, inv.ContainersStatus, inv.ContainersDetail)
	return err
}
