package netscan

import (
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/kforbus3/provenance/backend/internal/models"
	"github.com/kforbus3/provenance/backend/internal/store"
)

func at(day, hour int) *time.Time {
	t := time.Date(2026, 12, day, hour, 0, 0, 0, time.UTC)
	return &t
}

func scanOf(hostID *uuid.UUID, hostname, target, path, status string, finished *time.Time,
	services []models.NetService, findings []models.NetFinding) models.NetScan {
	return models.NetScan{
		ID: uuid.New(), HostID: hostID, Hostname: hostname, Target: target, Path: path, Status: status,
		FinishedAt: finished, CreatedAt: *finished, Services: services, Findings: findings,
	}
}

func byKey(hosts []ExposureHost) map[string]ExposureHost {
	m := map[string]ExposureHost{}
	for _, h := range hosts {
		m[h.Key] = h
	}
	return m
}

// The bug as reported: the gateway was listed as the managed host "router" and again
// as "10.10.0.1" from the range scan, and the switch scanned on both paths was listed
// twice with the same ports.
func TestCombineExposureOneEntryPerDevice(t *testing.T) {
	router, coreswitch := uuid.New(), uuid.New()
	idx := store.HostAddressIndex{
		ByAddr: map[string]uuid.UUID{"10.10.0.1": router, "10.10.0.111": coreswitch},
		Names:  map[uuid.UUID]string{router: "router", coreswitch: "coreswitch"},
	}
	sshFinding := models.NetFinding{TemplateID: "ssh-weak-algo", Name: "Weak SSH algorithms", Severity: "low", Port: 22, Proto: "tcp"}
	scans := []models.NetScan{
		// coreswitch's own LAN scan, in October: it knows the owning process.
		scanOf(&coreswitch, "coreswitch", "10.10.0.111", models.NetPathLAN, models.NetScanCompleted, at(2, 0),
			[]models.NetService{
				{Port: 22, Proto: "tcp", Service: "ssh", Product: "OpenSSH", Process: "sshd"},
				{Port: 8291, Proto: "tcp", Service: "winbox", Unexpected: true},
			},
			[]models.NetFinding{sshFinding}),
		// The range scan today: unattached, no process, one port the host scan missed.
		scanOf(nil, "", "10.10.0.111", models.NetPathRange, models.NetScanCompleted, at(5, 22),
			[]models.NetService{
				{Port: 22, Proto: "tcp", Service: "ssh", Version: "ROSSSH"},
				{Port: 443, Proto: "tcp", Service: "https", TLS: true},
			},
			[]models.NetFinding{sshFinding, {TemplateID: "expired-ssl", Name: "Expired SSL", Severity: "medium", Port: 443, Proto: "tcp"}}),
		// The router has never had a host scan; only the range found it.
		scanOf(nil, "", "10.10.0.1", models.NetPathRange, models.NetScanCompleted, at(5, 23),
			[]models.NetService{{Port: 53, Proto: "tcp", Service: "dns"}}, nil),
		// An address no host claims stays its own entry.
		scanOf(nil, "", "10.10.0.5", models.NetPathRange, models.NetScanCompleted, at(5, 23),
			[]models.NetService{{Port: 80, Proto: "tcp", Service: "http"}}, nil),
	}
	got := CombineExposure(scans, idx)
	if len(got) != 3 {
		t.Fatalf("got %d entries, want 3 (coreswitch, router, 10.10.0.5): %+v", len(got), got)
	}
	m := byKey(got)

	r, ok := m["host:"+router.String()]
	if !ok || r.Hostname != "router" || r.HostID == nil || *r.HostID != router {
		t.Fatalf("10.10.0.1 was not attributed to router: %+v", got)
	}
	if _, dup := m["addr:10.10.0.1"]; dup {
		t.Fatal("10.10.0.1 listed separately from router")
	}

	c := m["host:"+coreswitch.String()]
	if len(c.Sources) != 2 || len(c.Paths) != 2 || c.Paths[0] != "lan" || c.Paths[1] != "range" {
		t.Fatalf("coreswitch sources/paths = %+v / %v", c.Sources, c.Paths)
	}
	if c.OpenPorts != 3 || len(c.Ports) != 3 {
		t.Fatalf("coreswitch ports = %+v, want 22, 443, 8291 once each", c.Ports)
	}
	p22 := c.Ports[0]
	if p22.Port != 22 || len(p22.SeenOn) != 2 {
		t.Fatalf("port 22 = %+v, want seen on both scans", p22)
	}
	// Newest scan's answer stands; blanks come from the older one.
	if p22.Version != "ROSSSH" || p22.Product != "OpenSSH" || p22.Process != "sshd" {
		t.Errorf("port 22 details = %+v", p22.NetService)
	}
	if p22.Findings != 1 || p22.WorstSeverity != "low" {
		t.Errorf("port 22 findings = %d %q", p22.Findings, p22.WorstSeverity)
	}
	if c.Ports[1].Port != 443 || len(c.Ports[1].SeenOn) != 1 || c.Ports[1].SeenOn[0].Path != "range" {
		t.Errorf("port 443 = %+v, want range only", c.Ports[1])
	}
	if c.Ports[2].Port != 8291 || !c.Ports[2].Unexpected || c.Unexpected != 1 {
		t.Errorf("unexpected port lost in the merge: %+v (count %d)", c.Ports[2], c.Unexpected)
	}
	// The same finding from both scans counts once; severities recounted.
	if c.Total != 2 || c.Medium != 1 || c.Low != 1 || len(c.Findings) != 2 {
		t.Fatalf("coreswitch findings = %+v (total %d)", c.Findings, c.Total)
	}
	if c.Findings[0].TemplateID != "expired-ssl" || len(c.Findings[1].SeenOn) != 2 {
		t.Errorf("findings order/sightings = %+v", c.Findings)
	}
	if c.Status != models.NetScanCompleted || !c.LastScanned.Equal(*at(5, 22)) {
		t.Errorf("status %q last %v", c.Status, c.LastScanned)
	}
	if a := m["addr:10.10.0.5"]; a.HostID != nil || a.Hostname != "" || a.OpenPorts != 1 {
		t.Errorf("unclaimed address = %+v", a)
	}
	// Worst first: coreswitch (a medium) leads.
	if got[0].Key != "host:"+coreswitch.String() {
		t.Errorf("order = %v, %v, %v", got[0].Key, got[1].Key, got[2].Key)
	}
}

func TestCombineExposureReachability(t *testing.T) {
	h := uuid.New()
	idx := store.HostAddressIndex{ByAddr: map[string]uuid.UUID{}, Names: map[uuid.UUID]string{}}
	listeners := []models.NetListener{
		{Proto: "tcp", Port: 22, Exposed: true, Process: "sshd"},
		{Proto: "tcp", Port: 5432, Exposed: true, Process: "postgres"},
		{Proto: "tcp", Port: 5432, Exposed: true, Process: "postgres"}, // v4 and v6 sockets
		{Proto: "tcp", Port: 631, Exposed: false, Process: "cupsd"},
	}
	overlay := scanOf(&h, "db", "10.100.0.9", models.NetPathOverlay, models.NetScanUnreachable, at(5, 10), nil, nil)
	overlay.Reason = "tunnel down"
	lan := scanOf(&h, "db", "10.10.0.9", models.NetPathRange, models.NetScanCompleted, at(5, 9),
		[]models.NetService{{Port: 22, Proto: "tcp"}}, nil)
	older := scanOf(&h, "db", "10.10.0.9", models.NetPathLAN, models.NetScanCompleted, at(1, 9), nil, nil)
	older.Listeners, older.ListenersKnown = listeners, true

	got := CombineExposure([]models.NetScan{overlay, lan, older}, idx)
	if len(got) != 1 {
		t.Fatalf("got %d entries", len(got))
	}
	d := got[0]
	// One path did not answer, another did: the device was assessed.
	if d.Status != models.NetScanCompleted || d.Reason != "" {
		t.Errorf("status %q reason %q, want completed with no device-level reason", d.Status, d.Reason)
	}
	if d.Sources[0].Status != models.NetScanUnreachable || d.Sources[0].Reason != "tunnel down" {
		t.Errorf("the unreachable source must keep its own status and reason: %+v", d.Sources[0])
	}
	if !d.ListenersKnown || len(d.ListeningNotReachable) != 1 || d.ListeningNotReachable[0].Port != 5432 {
		t.Errorf("listening not reachable = %+v", d.ListeningNotReachable)
	}
	if len(d.Addresses) != 2 || d.Addresses[0] != "10.100.0.9" {
		t.Errorf("addresses = %v", d.Addresses)
	}

	// Every source unreachable: not assessed, with the newest reason.
	only := scanOf(&h, "db", "10.100.0.9", models.NetPathOverlay, models.NetScanUnreachable, at(5, 10), nil, nil)
	only.Reason = "tunnel down"
	d2 := CombineExposure([]models.NetScan{only}, idx)[0]
	if d2.Status != models.NetScanUnreachable || d2.Reason != "tunnel down" || d2.OpenPorts != 0 {
		t.Errorf("all-unreachable device = %+v", d2)
	}
	if d2.Ports == nil || d2.Findings == nil || d2.ListeningNotReachable == nil {
		t.Error("empty lists must be non-nil so the API returns [] not null")
	}
}

func TestCombineExposureEmpty(t *testing.T) {
	got := CombineExposure(nil, store.HostAddressIndex{})
	if got == nil || len(got) != 0 {
		t.Fatalf("got %#v, want empty non-nil", got)
	}
}
