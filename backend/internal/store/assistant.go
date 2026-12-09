package store

import (
	"context"
	"fmt"
	"strings"

	"github.com/google/uuid"

	"github.com/kforbus3/provenance/backend/internal/models"
)

// HostQuery is the validated, structured filter the AI assistant builds from a
// natural-language question. All fields are optional; nil/empty means "no
// constraint". Results are always scoped to hosts the user may access.
type HostQuery struct {
	Status              string // online|offline|unknown
	Environment         string
	OSContains          string
	HostnameContains    string
	DiskFreePctMax      *float64
	DiskFreePctMin      *float64
	MemUsedPctMin       *float64
	LoadPerCoreMin      *float64
	UpdatesAvailableMin *int // hosts with at least this many pending updates
	SecurityUpdatesMin  *int // hosts with at least this many pending security updates
	Group               string
	Tag                 string
	Enrolled            *bool
	WGDown              *bool // tunnel down (wg_ok = false)
	RebootRequired      *bool // true = only hosts waiting for a reboot; false = only hosts that are not
	Limit               int

	UserID       uuid.UUID
	IsSuperAdmin bool
}

// buildHostQueryWhere builds the parameterized WHERE clause + args for a
// HostQuery. Pure (no DB) so it can be unit-tested. Column aliases: h (hosts),
// s (host_status), m (host_metrics), i (host_inventory).
func buildHostQueryWhere(q HostQuery) (string, []any) {
	var conds []string
	var args []any
	add := func(cond string, val any) {
		args = append(args, val)
		conds = append(conds, fmt.Sprintf(cond, len(args)))
	}
	if q.Status != "" {
		add("COALESCE(s.status,'unknown')=$%d", q.Status)
	}
	if q.Environment != "" {
		add("h.environment=$%d", q.Environment)
	}
	if q.OSContains != "" {
		add("i.os_name ILIKE '%%'||$%d||'%%'", q.OSContains)
	}
	if q.HostnameContains != "" {
		add("h.hostname ILIKE '%%'||$%d||'%%'", q.HostnameContains)
	}
	if q.DiskFreePctMax != nil {
		add("m.min_disk_free_pct <= $%d", *q.DiskFreePctMax)
	}
	if q.DiskFreePctMin != nil {
		add("m.min_disk_free_pct >= $%d", *q.DiskFreePctMin)
	}
	if q.MemUsedPctMin != nil {
		add("m.mem_used_pct >= $%d", *q.MemUsedPctMin)
	}
	if q.LoadPerCoreMin != nil {
		add("m.load_per_core >= $%d", *q.LoadPerCoreMin)
	}
	if q.UpdatesAvailableMin != nil {
		add("i.updates_available >= $%d", *q.UpdatesAvailableMin)
	}
	if q.SecurityUpdatesMin != nil {
		add("i.security_updates >= $%d", *q.SecurityUpdatesMin)
	}
	if q.Tag != "" {
		add("$%d = ANY(h.tags)", q.Tag)
	}
	if q.Group != "" {
		add("h.id IN (SELECT hg.host_id FROM host_groups hg JOIN groups g ON g.id=hg.group_id WHERE g.name=$%d)", q.Group)
	}
	if q.Enrolled != nil {
		add("h.enrolled = $%d", *q.Enrolled)
	}
	if q.RebootRequired != nil {
		add("COALESCE(i.reboot_required,false) = $%d", *q.RebootRequired)
	}
	if q.WGDown != nil && *q.WGDown {
		// Only hosts that actually use the WireGuard overlay can have a "down"
		// tunnel; a host with no wg_address (e.g. the jump host itself) is not a
		// WireGuard member and must not be reported as down.
		conds = append(conds, "h.wg_address IS NOT NULL AND COALESCE(s.wg_ok,false) = false")
	}
	// Authorization: non-super-admins only see hosts they can reach.
	if !q.IsSuperAdmin {
		args = append(args, q.UserID)
		conds = append(conds, fmt.Sprintf(`h.id IN (
			SELECT hg.host_id FROM user_groups ug JOIN host_groups hg ON hg.group_id=ug.group_id WHERE ug.user_id=$%[1]d
			UNION SELECT host_id FROM host_users WHERE user_id=$%[1]d
			UNION SELECT host_id FROM temporary_permissions WHERE user_id=$%[1]d AND revoked_at IS NULL AND expires_at>now() AND host_id IS NOT NULL
			UNION SELECT hg.host_id FROM temporary_permissions tp JOIN host_groups hg ON hg.group_id=tp.group_id WHERE tp.user_id=$%[1]d AND tp.revoked_at IS NULL AND tp.expires_at>now())`, len(args)))
	}
	if len(conds) == 0 {
		return "", args
	}
	return "WHERE " + strings.Join(conds, " AND "), args
}

// HostUpdateRow is one pending package update on a host, for the host_updates tool.
type HostUpdateRow struct {
	Hostname   string `json:"hostname"`
	Package    string `json:"package"`
	NewVersion string `json:"newVersion,omitempty"`
	Security   bool   `json:"security,omitempty"`
}

// HostUpdatePackagesForAssistant returns the pending-update package list for accessible
// hosts (optionally narrowed to a hostname substring), security fixes first. Scoped to
// the caller's reachable hosts exactly like query_hosts. This is the focused source for
// "which packages need updating" — it returns just the packages, not a whole host.
func (s *Store) HostUpdatePackagesForAssistant(ctx context.Context, userID uuid.UUID, isSuper bool, hostname string, limit int) ([]HostUpdateRow, error) {
	if limit <= 0 || limit > 1000 {
		limit = 500
	}
	conds := []string{"i.update_packages IS NOT NULL"}
	args := []any{}
	if hostname != "" {
		args = append(args, hostname)
		conds = append(conds, fmt.Sprintf("h.hostname ILIKE '%%'||$%d||'%%'", len(args)))
	}
	if !isSuper {
		args = append(args, userID)
		conds = append(conds, fmt.Sprintf(`h.id IN (
			SELECT hg.host_id FROM user_groups ug JOIN host_groups hg ON hg.group_id=ug.group_id WHERE ug.user_id=$%[1]d
			UNION SELECT host_id FROM host_users WHERE user_id=$%[1]d
			UNION SELECT host_id FROM temporary_permissions WHERE user_id=$%[1]d AND revoked_at IS NULL AND expires_at>now() AND host_id IS NOT NULL
			UNION SELECT hg.host_id FROM temporary_permissions tp JOIN host_groups hg ON hg.group_id=tp.group_id WHERE tp.user_id=$%[1]d AND tp.revoked_at IS NULL AND tp.expires_at>now())`, len(args)))
	}
	args = append(args, limit)
	sql := `
		SELECT h.hostname, COALESCE(pkg->>'package',''), COALESCE(pkg->>'newVersion',''),
			COALESCE((pkg->>'security')::boolean, false)
		FROM hosts h
		JOIN host_inventory i ON i.host_id = h.id
		CROSS JOIN LATERAL jsonb_array_elements(i.update_packages) AS pkg
		WHERE ` + strings.Join(conds, " AND ") + `
		ORDER BY h.hostname, COALESCE((pkg->>'security')::boolean, false) DESC, pkg->>'package'
		LIMIT $` + fmt.Sprint(len(args))
	rows, err := s.pool.Query(ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []HostUpdateRow{}
	for rows.Next() {
		var r HostUpdateRow
		if err := rows.Scan(&r.Hostname, &r.Package, &r.NewVersion, &r.Security); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ActiveSSHSessions returns currently-open SSH sessions for the assistant's
// list_sessions tool (newest first).
func (s *Store) ActiveSSHSessions(ctx context.Context, limit int) ([]models.SSHSession, error) {
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	rows, err := s.pool.Query(ctx,
		`SELECT `+sshSessionCols+` FROM ssh_sessions WHERE status='active' ORDER BY started_at DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []models.SSHSession{}
	for rows.Next() {
		ss, err := scanSSHSession(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *ss)
	}
	return out, rows.Err()
}

// HostByHostname resolves a host by exact hostname and returns it with details
// (inventory, status, metrics) attached.
func (s *Store) HostByHostname(ctx context.Context, hostname string) (*models.Host, error) {
	var id uuid.UUID
	if err := s.pool.QueryRow(ctx, `SELECT id FROM hosts WHERE hostname=$1`, hostname).Scan(&id); err != nil {
		return nil, err
	}
	return s.GetHost(ctx, id)
}

// QueryHostsForAssistant runs a HostQuery and returns compact rows. Single query
// (no per-host fan-out). Limit is clamped to [1,200].
func (s *Store) QueryHostsForAssistant(ctx context.Context, q HostQuery) ([]models.AssistantHostRow, error) {
	if q.Limit <= 0 || q.Limit > 200 {
		q.Limit = 200
	}
	where, args := buildHostQueryWhere(q)
	args = append(args, q.Limit)
	sql := `
		SELECT h.hostname, h.environment, COALESCE(s.status,'unknown'),
			COALESCE(m.primary_ip,''), COALESCE(i.os_name,''), COALESCE(i.os_version,''),
			COALESCE(i.kernel_version,''), COALESCE(i.architecture,''),
			COALESCE(i.cpu_count,0), COALESCE(i.memory_mb,0), COALESCE(i.ssh_version,''),
			s.uptime_seconds, m.min_disk_free_pct, m.mem_used_pct, m.load_per_core,
			s.latency_ms,
			CASE WHEN h.wg_address IS NOT NULL THEN s.wg_ok END,
			s.last_success_at, i.updates_available, i.security_updates,
			i.reboot_required, COALESCE(i.reboot_reason,''), i.reboot_required_since,
			h.owner, h.enrolled,
			COALESCE(h.tags, '{}'),
			COALESCE((SELECT array_agg(g.name ORDER BY g.name) FROM host_groups hg
				JOIN groups g ON g.id=hg.group_id WHERE hg.host_id=h.id), '{}')
		FROM hosts h
		LEFT JOIN host_status s ON s.host_id=h.id
		LEFT JOIN host_metrics m ON m.host_id=h.id
		LEFT JOIN host_inventory i ON i.host_id=h.id
		` + where + `
		ORDER BY h.hostname LIMIT $` + fmt.Sprint(len(args))
	rows, err := s.pool.Query(ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []models.AssistantHostRow{}
	for rows.Next() {
		var r models.AssistantHostRow
		if err := rows.Scan(&r.Hostname, &r.Environment, &r.Status, &r.PrimaryIP, &r.OSName,
			&r.OSVersion, &r.Kernel, &r.Architecture, &r.CPUCount, &r.MemoryTotalMB, &r.SSHVersion,
			&r.UptimeSeconds, &r.MinDiskFreePct, &r.MemUsedPct, &r.LoadPerCore,
			&r.LatencyMS, &r.WGOK, &r.LastSeen, &r.UpdatesAvailable, &r.SecurityUpdates,
			&r.RebootRequired, &r.RebootReason, &r.RebootRequiredSince,
			&r.Owner, &r.Enrolled, &r.Tags, &r.Groups); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
