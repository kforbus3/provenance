package store

import (
	"context"
	"encoding/json"
	"net/netip"
	"sort"
	"strings"

	"github.com/google/uuid"

	"github.com/kforbus3/provenance/backend/internal/models"
)

// HostAddressIndex maps every address a managed host is known by to that host.
//
// A range scan records the IP it found and nothing else, and most hosts have no
// address configured (the LAN path resolves the hostname at scan time), so without
// this a range scan of the gateway listed "10.10.0.1" beside the managed host
// "router" -- the same device twice. The index is what lets the exposure view, a
// host's own page and new range scans recognise the device behind an address.
type HostAddressIndex struct {
	ByAddr map[string]uuid.UUID
	Names  map[uuid.UUID]string
}

// Lookup returns the host an address belongs to, normalising the address first.
func (x HostAddressIndex) Lookup(addr string) (uuid.UUID, bool) {
	a, ok := normNetAddr(addr)
	if !ok {
		return uuid.Nil, false
	}
	id, found := x.ByAddr[a]
	return id, found
}

// AddrsOf returns the addresses indexed for one host, sorted. Never nil.
func (x HostAddressIndex) AddrsOf(id uuid.UUID) []string {
	out := []string{}
	for a, h := range x.ByAddr {
		if h == id {
			out = append(out, a)
		}
	}
	sort.Strings(out)
	return out
}

// hostAddrClaim is one source saying "host H has address A".
type hostAddrClaim struct {
	hostID uuid.UUID
	addr   string
}

// normNetAddr canonicalises an address for matching: CIDR suffix and brackets
// stripped, IPv4-mapped IPv6 unmapped. Addresses that cannot identify a device on
// a network -- loopback, link-local, unspecified, multicast -- and anything that is
// not an IP literal (a hostname) are refused.
func normNetAddr(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '/'); i >= 0 {
		s = s[:i]
	}
	s = strings.Trim(s, "[]")
	a, err := netip.ParseAddr(s)
	if err != nil {
		return "", false
	}
	a = a.Unmap()
	if a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() || a.IsMulticast() || a.IsUnspecified() {
		return "", false
	}
	return a.WithZone("").String(), true
}

// buildAddressIndex turns claims into an index. An address claimed by two
// different hosts is dropped rather than given to either: Docker's 172.17.0.1
// exists on every Docker host, and a stale scan target can name an address DHCP has
// since handed to another device. Leaving such an address unmatched shows it as its
// own entry, which is honest; matching it to the wrong host would merge two
// devices' exposure into one.
func buildAddressIndex(claims []hostAddrClaim) map[string]uuid.UUID {
	owner := map[string]uuid.UUID{}
	ambiguous := map[string]bool{}
	for _, c := range claims {
		a, ok := normNetAddr(c.addr)
		if !ok || ambiguous[a] {
			continue
		}
		if prev, seen := owner[a]; seen && prev != c.hostID {
			delete(owner, a)
			ambiguous[a] = true
			continue
		}
		owner[a] = c.hostID
	}
	return owner
}

// NetScanAddressIndex builds the HostAddressIndex from everything Provenance knows
// about each host's addresses: its configured address and overlay address, the
// primary IP and every interface address the monitor collected, and the address its
// own most recent LAN and overlay scans were run against (the hostname as it
// resolved then -- the only address on record for unmonitored network gear).
func (s *Store) NetScanAddressIndex(ctx context.Context) (HostAddressIndex, error) {
	idx := HostAddressIndex{ByAddr: map[string]uuid.UUID{}, Names: map[uuid.UUID]string{}}
	var claims []hostAddrClaim
	rows, err := s.pool.Query(ctx, `
		SELECT h.id, h.hostname, COALESCE(h.address,''), COALESCE(host(h.wg_address),''),
		       COALESCE(m.primary_ip,''), COALESCE(m.network,'{}'::jsonb)
		FROM hosts h LEFT JOIN host_metrics m ON m.host_id=h.id`)
	if err != nil {
		return idx, err
	}
	for rows.Next() {
		var id uuid.UUID
		var name, addr, wg, primary string
		var network []byte
		if err := rows.Scan(&id, &name, &addr, &wg, &primary, &network); err != nil {
			rows.Close()
			return idx, err
		}
		idx.Names[id] = name
		for _, a := range []string{addr, wg, primary} {
			claims = append(claims, hostAddrClaim{id, a})
		}
		var n models.HostNetwork
		if json.Unmarshal(network, &n) == nil {
			for _, ifc := range n.Interfaces {
				for _, a := range ifc.Addrs {
					claims = append(claims, hostAddrClaim{id, a})
				}
			}
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return idx, err
	}

	rows, err = s.pool.Query(ctx, `
		SELECT DISTINCT ON (host_id, path) host_id, target FROM net_scans
		WHERE host_id IS NOT NULL AND path IN ('lan','overlay')
		ORDER BY host_id, path, created_at DESC`)
	if err != nil {
		return idx, err
	}
	defer rows.Close()
	for rows.Next() {
		var id uuid.UUID
		var target string
		if err := rows.Scan(&id, &target); err != nil {
			return idx, err
		}
		claims = append(claims, hostAddrClaim{id, target})
	}
	if err := rows.Err(); err != nil {
		return idx, err
	}
	idx.ByAddr = buildAddressIndex(claims)
	return idx, nil
}

// LatestNetScansBySource returns the most recent finished scan from every source of
// network exposure, with services and findings: each managed host's latest host scan
// (overlay or LAN -- one, so a host moved onto the overlay stops showing its old LAN
// scan) and the latest range scan of each address. A range address is keyed by the
// address, not the host, so a host a range reached at two addresses keeps both.
// Grouping these into one entry per device is the caller's job (netscan.CombineExposure).
func (s *Store) LatestNetScansBySource(ctx context.Context) ([]models.NetScan, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT `+netScanCols+netScanFrom+`
		WHERE ns.id IN (
			SELECT DISTINCT ON (k) id FROM (
				SELECT n2.id, n2.created_at,
				       CASE WHEN n2.path = 'range' THEN 'r:' || n2.target
				            ELSE 'h:' || COALESCE(n2.host_id::text, n2.target) END AS k
				FROM net_scans n2 WHERE n2.status IN ('completed','unreachable')) x
			ORDER BY k, created_at DESC)
		ORDER BY ns.created_at DESC`)
	if err != nil {
		return nil, err
	}
	scans, err := collectNetScans(rows)
	if err != nil {
		return nil, err
	}
	if err := s.fillNetScans(ctx, scans); err != nil {
		return nil, err
	}
	return scans, nil
}

// fillNetScans loads services and findings for many scans in two queries.
func (s *Store) fillNetScans(ctx context.Context, scans []models.NetScan) error {
	if len(scans) == 0 {
		return nil
	}
	ids := make([]uuid.UUID, len(scans))
	for i := range scans {
		ids[i] = scans[i].ID
		scans[i].Services = []models.NetService{}
		scans[i].Findings = []models.NetFinding{}
	}
	pos := make(map[uuid.UUID]int, len(scans))
	for i, id := range ids {
		pos[id] = i
	}

	rows, err := s.pool.Query(ctx, `
		SELECT scan_id, port, proto, service, product, version, tls, cpes, detections, process, unexpected
		FROM net_services WHERE scan_id = ANY($1) ORDER BY scan_id, proto, port`, ids)
	if err != nil {
		return err
	}
	for rows.Next() {
		var sid uuid.UUID
		var sv models.NetService
		var det []byte
		if err := rows.Scan(&sid, &sv.Port, &sv.Proto, &sv.Service, &sv.Product, &sv.Version, &sv.TLS,
			&sv.CPEs, &det, &sv.Process, &sv.Unexpected); err != nil {
			rows.Close()
			return err
		}
		_ = json.Unmarshal(det, &sv.Detections)
		if i, ok := pos[sid]; ok {
			scans[i].Services = append(scans[i].Services, sv)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}

	rows, err = s.pool.Query(ctx, `
		SELECT scan_id, id, template_id, name, severity, port, proto, matched_at, cves, cwes, cvss_score,
		       cvss_vector, description, remediation, refs, extracted, tags
		FROM net_findings WHERE scan_id = ANY($1)
		ORDER BY scan_id, CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2
		         WHEN 'low' THEN 3 ELSE 4 END, cvss_score DESC, port, template_id`, ids)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var sid uuid.UUID
		var f models.NetFinding
		var refs, ext []byte
		if err := rows.Scan(&sid, &f.ID, &f.TemplateID, &f.Name, &f.Severity, &f.Port, &f.Proto, &f.MatchedAt,
			&f.CVEs, &f.CWEs, &f.CVSSScore, &f.CVSSVector, &f.Description, &f.Remediation,
			&refs, &ext, &f.Tags); err != nil {
			return err
		}
		_ = json.Unmarshal(refs, &f.References)
		_ = json.Unmarshal(ext, &f.Extracted)
		if i, ok := pos[sid]; ok {
			scans[i].Findings = append(scans[i].Findings, f)
		}
	}
	return rows.Err()
}
