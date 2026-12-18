package netscan

import (
	"context"
	"fmt"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/kforbus3/provenance/backend/internal/httpx"
	"github.com/kforbus3/provenance/backend/internal/models"
	"github.com/kforbus3/provenance/backend/internal/store"
)

// The exposure view: one entry per device, whatever scanned it.
//
// A device can be reached by several scans -- its own host scan (overlay or LAN) and
// a range scan of each address it answers on -- and the page used to list each as
// its own row, with a second table listing every port of every scan. The gateway
// appeared as "router" and again as "10.10.0.1"; a switch scanned both ways appeared
// twice with the same five ports. CombineExposure groups the latest scan from every
// source by the device behind it and merges what they saw: each port and finding
// once, with the scans that saw it, so a port reachable on the LAN but not over the
// overlay is still visible as exactly that.

// Sighting is one scan that saw a port or a finding.
type Sighting struct {
	ScanID    uuid.UUID `json:"scanId"`
	Path      string    `json:"path"`
	Target    string    `json:"target"`
	ScannedAt time.Time `json:"scannedAt"`
}

// ExposureSource is one scan that contributed to a device's entry.
type ExposureSource struct {
	ScanID      uuid.UUID `json:"scanId"`
	Path        string    `json:"path"`
	Target      string    `json:"target"`
	Status      string    `json:"status"`
	Reason      string    `json:"reason,omitempty"`
	RangeName   string    `json:"rangeName,omitempty"`
	OpenPorts   int       `json:"openPorts"`
	DurationSec float64   `json:"durationSec"`
	Warnings    []string  `json:"warnings,omitempty"`
	ScannedAt   time.Time `json:"scannedAt"`
}

// ExposurePort is one port as every scan of the device saw it.
type ExposurePort struct {
	models.NetService
	SeenOn        []Sighting `json:"seenOn"`
	Findings      int        `json:"findings"`
	WorstSeverity string     `json:"worstSeverity,omitempty"`
}

// ExposureFinding is one finding, de-duplicated across the device's scans.
type ExposureFinding struct {
	models.NetFinding
	SeenOn []Sighting `json:"seenOn"`
}

// ExposureHost is one device: a managed host, or an address no host claims.
type ExposureHost struct {
	// Key is "host:<id>" for a managed host, "addr:<ip>" otherwise.
	Key       string     `json:"key"`
	HostID    *uuid.UUID `json:"hostId,omitempty"`
	Hostname  string     `json:"hostname,omitempty"`
	Addresses []string   `json:"addresses"`
	Paths     []string   `json:"paths"`
	// Status is "completed" when any source assessed the device, otherwise
	// "unreachable" -- with Reason from the newest source. A device one path reached
	// and another did not is completed; the sources say which.
	Status      string    `json:"status"`
	Reason      string    `json:"reason,omitempty"`
	OpenPorts   int       `json:"openPorts"`
	Total       int       `json:"total"`
	Critical    int       `json:"critical"`
	High        int       `json:"high"`
	Medium      int       `json:"medium"`
	Low         int       `json:"low"`
	Unexpected  int       `json:"unexpected"`
	LastScanned time.Time `json:"lastScanned"`
	// ListenersKnown: a host scan collected the host's own listener list.
	ListenersKnown bool `json:"listenersKnown"`
	// ListeningNotReachable: sockets the host has bound to a non-loopback address
	// that no scan reached -- the firewall doing its job, listed so that absence from
	// the port list is not read as "not listening".
	ListeningNotReachable []models.NetListener `json:"listeningNotReachable"`
	Sources               []ExposureSource     `json:"sources"`
	Ports                 []ExposurePort       `json:"ports"`
	Findings              []ExposureFinding    `json:"findings"`
}

func scannedAt(s *models.NetScan) time.Time {
	if s.FinishedAt != nil {
		return *s.FinishedAt
	}
	return s.CreatedAt
}

func sevRank(sev string) int {
	switch strings.ToLower(sev) {
	case "critical":
		return 0
	case "high":
		return 1
	case "medium":
		return 2
	case "low":
		return 3
	}
	return 4
}

var pathOrder = map[string]int{models.NetPathOverlay: 0, models.NetPathLAN: 1, models.NetPathRange: 2}

// CombineExposure groups scans into one entry per device. A scan belongs to the host
// it is attached to; an unattached one to the host its address is known by (idx);
// anything else stands alone under its address. Pure, so the merge is testable.
func CombineExposure(scans []models.NetScan, idx store.HostAddressIndex) []ExposureHost {
	ordered := make([]*models.NetScan, len(scans))
	for i := range scans {
		ordered[i] = &scans[i]
	}
	// Newest first: where scans disagree about a port's details, the newest wins.
	sort.SliceStable(ordered, func(a, b int) bool { return scannedAt(ordered[a]).After(scannedAt(ordered[b])) })

	type group struct {
		key      string
		hostID   *uuid.UUID
		hostname string
		members  []*models.NetScan
	}
	groups := map[string]*group{}
	var keys []string
	for _, s := range ordered {
		var key, name string
		var hid *uuid.UUID
		switch {
		case s.HostID != nil:
			id := *s.HostID
			hid, key, name = &id, "host:"+id.String(), s.Hostname
		default:
			if id, ok := idx.Lookup(s.Target); ok {
				hid, key, name = &id, "host:"+id.String(), idx.Names[id]
			} else {
				key = "addr:" + s.Target
			}
		}
		g, ok := groups[key]
		if !ok {
			g = &group{key: key, hostID: hid}
			groups[key] = g
			keys = append(keys, key)
		}
		if g.hostname == "" {
			g.hostname = name
		}
		g.members = append(g.members, s)
	}

	out := make([]ExposureHost, 0, len(keys))
	for _, k := range keys {
		g := groups[k]
		out = append(out, mergeDevice(g.key, g.hostID, g.hostname, g.members))
	}
	sort.SliceStable(out, func(a, b int) bool {
		x, y := out[a], out[b]
		if x.Critical != y.Critical {
			return x.Critical > y.Critical
		}
		if x.High != y.High {
			return x.High > y.High
		}
		if x.Medium != y.Medium {
			return x.Medium > y.Medium
		}
		if x.Unexpected != y.Unexpected {
			return x.Unexpected > y.Unexpected
		}
		return deviceLess(x, y)
	})
	return out
}

// deviceLess orders named hosts by name, then bare addresses numerically (so
// 10.10.0.9 comes before 10.10.0.10).
func deviceLess(x, y ExposureHost) bool {
	if (x.Hostname != "") != (y.Hostname != "") {
		return x.Hostname != ""
	}
	if x.Hostname != "" {
		return strings.ToLower(x.Hostname) < strings.ToLower(y.Hostname)
	}
	ax, ex := netip.ParseAddr(first(x.Addresses))
	ay, ey := netip.ParseAddr(first(y.Addresses))
	if ex == nil && ey == nil {
		return ax.Less(ay)
	}
	return first(x.Addresses) < first(y.Addresses)
}

func first(v []string) string {
	if len(v) == 0 {
		return ""
	}
	return v[0]
}

// mergeDevice merges one device's scans, given newest first.
func mergeDevice(key string, hostID *uuid.UUID, hostname string, members []*models.NetScan) ExposureHost {
	d := ExposureHost{
		Key: key, HostID: hostID, Hostname: hostname,
		Addresses: []string{}, Paths: []string{}, Status: models.NetScanUnreachable,
		ListeningNotReachable: []models.NetListener{}, Sources: []ExposureSource{},
		Ports: []ExposurePort{}, Findings: []ExposureFinding{},
	}
	seenAddr, seenPath := map[string]bool{}, map[string]bool{}
	ports := map[string]*ExposurePort{}
	var portKeys []string
	findings := map[string]*ExposureFinding{}
	var findingKeys []string
	var listeners []models.NetListener

	for _, s := range members {
		at := scannedAt(s)
		if at.After(d.LastScanned) {
			d.LastScanned = at
		}
		if !seenAddr[s.Target] {
			seenAddr[s.Target] = true
			d.Addresses = append(d.Addresses, s.Target)
		}
		if !seenPath[s.Path] {
			seenPath[s.Path] = true
			d.Paths = append(d.Paths, s.Path)
		}
		d.Sources = append(d.Sources, ExposureSource{
			ScanID: s.ID, Path: s.Path, Target: s.Target, Status: s.Status, Reason: s.Reason,
			RangeName: s.RangeName, OpenPorts: s.OpenPorts, DurationSec: s.DurationSec,
			Warnings: s.Warnings, ScannedAt: at,
		})
		if s.ListenersKnown && !d.ListenersKnown {
			d.ListenersKnown = true
			listeners = s.Listeners // the newest host scan's view of the host
		}
		if s.Status != models.NetScanCompleted {
			if d.Status != models.NetScanCompleted && d.Reason == "" {
				d.Reason = s.Reason
			}
			continue
		}
		d.Status, d.Reason = models.NetScanCompleted, ""
		sight := Sighting{ScanID: s.ID, Path: s.Path, Target: s.Target, ScannedAt: at}

		for _, sv := range s.Services {
			pk := fmt.Sprintf("%s/%d", sv.Proto, sv.Port)
			p, ok := ports[pk]
			if !ok {
				p = &ExposurePort{NetService: sv, SeenOn: []Sighting{}}
				ports[pk] = p
				portKeys = append(portKeys, pk)
			} else {
				fillService(&p.NetService, sv)
			}
			p.SeenOn = append(p.SeenOn, sight)
		}
		for _, f := range s.Findings {
			fk := fmt.Sprintf("%s|%s/%d", f.TemplateID, f.Proto, f.Port)
			e, ok := findings[fk]
			if !ok {
				e = &ExposureFinding{NetFinding: f, SeenOn: []Sighting{}}
				findings[fk] = e
				findingKeys = append(findingKeys, fk)
			}
			e.SeenOn = append(e.SeenOn, sight)
		}
	}
	// A failure to reach the device on one path, alongside a scan that did reach it,
	// is not a reason for the whole device; the sources carry it.
	if d.Status == models.NetScanCompleted {
		d.Reason = ""
	}
	sort.SliceStable(d.Paths, func(a, b int) bool { return pathOrder[d.Paths[a]] < pathOrder[d.Paths[b]] })

	for _, fk := range findingKeys {
		e := findings[fk]
		d.Findings = append(d.Findings, *e)
		switch strings.ToLower(e.Severity) {
		case "critical":
			d.Critical++
		case "high":
			d.High++
		case "medium":
			d.Medium++
		case "low":
			d.Low++
		}
		if p, ok := ports[fmt.Sprintf("%s/%d", e.Proto, e.Port)]; ok {
			p.Findings++
			if p.WorstSeverity == "" || sevRank(e.Severity) < sevRank(p.WorstSeverity) {
				p.WorstSeverity = e.Severity
			}
		}
	}
	d.Total = len(d.Findings)
	sort.SliceStable(d.Findings, func(a, b int) bool {
		x, y := d.Findings[a], d.Findings[b]
		if sevRank(x.Severity) != sevRank(y.Severity) {
			return sevRank(x.Severity) < sevRank(y.Severity)
		}
		if x.CVSSScore != y.CVSSScore {
			return x.CVSSScore > y.CVSSScore
		}
		if x.Port != y.Port {
			return x.Port < y.Port
		}
		return x.TemplateID < y.TemplateID
	})

	reached := map[string]bool{}
	for _, pk := range portKeys {
		p := ports[pk]
		reached[pk] = true
		if p.Unexpected {
			d.Unexpected++
		}
		d.Ports = append(d.Ports, *p)
	}
	sort.SliceStable(d.Ports, func(a, b int) bool {
		if d.Ports[a].Proto != d.Ports[b].Proto {
			return d.Ports[a].Proto < d.Ports[b].Proto
		}
		return d.Ports[a].Port < d.Ports[b].Port
	})
	d.OpenPorts = len(d.Ports)

	quiet := map[string]bool{}
	for _, l := range listeners {
		k := fmt.Sprintf("%s/%d", l.Proto, l.Port)
		if !l.Exposed || reached[k] || quiet[k] {
			continue
		}
		quiet[k] = true
		d.ListeningNotReachable = append(d.ListeningNotReachable, l)
	}
	return d
}

// fillService completes a port's details from an older scan's view of it. Only
// blanks are filled: the newest scan's own answer stands. A range scan never knows
// the owning process or whether the port is unexpected (it has no listener list), so
// those come from the host scan whenever it has them.
func fillService(dst *models.NetService, src models.NetService) {
	if dst.Service == "" {
		dst.Service = src.Service
	}
	if dst.Product == "" {
		dst.Product = src.Product
	}
	if dst.Version == "" {
		dst.Version = src.Version
	}
	if dst.Process == "" {
		dst.Process = src.Process
	}
	if len(dst.CPEs) == 0 {
		dst.CPEs = src.CPEs
	}
	if len(dst.Detections) == 0 {
		dst.Detections = src.Detections
	}
	dst.TLS = dst.TLS || src.TLS
	dst.Unexpected = dst.Unexpected || src.Unexpected
}

// corroborateExposure marks a managed host's merged findings against its package
// scan, as CorroborateHostScans does for single scans.
func corroborateExposure(ctx context.Context, st *store.Store, d *ExposureHost) {
	if d.HostID == nil || len(d.Findings) == 0 {
		return
	}
	cves, ok, err := st.LatestVulnCVEsForHost(ctx, *d.HostID)
	if err != nil {
		return
	}
	flat := make([]models.NetFinding, len(d.Findings))
	for i := range d.Findings {
		flat[i] = d.Findings[i].NetFinding
	}
	corroborate(flat, cves, ok)
	for i := range d.Findings {
		d.Findings[i].Corroboration = flat[i].Corroboration
	}
}

// exposure is the page's device list: one entry per device, everything merged.
func (h *handler) exposure(w http.ResponseWriter, r *http.Request) {
	scans, err := h.d.Store.LatestNetScansBySource(r.Context())
	if err != nil {
		httpx.WriteError(w, http.StatusInternalServerError, "could not load network scans")
		return
	}
	idx, err := h.d.Store.NetScanAddressIndex(r.Context())
	if err != nil {
		httpx.WriteError(w, http.StatusInternalServerError, "could not match addresses to hosts")
		return
	}
	hosts := CombineExposure(scans, idx)
	for i := range hosts {
		corroborateExposure(r.Context(), h.d.Store, &hosts[i])
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"hosts": hosts})
}
