package store

import (
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/kforbus3/provenance/backend/internal/models"
)

// The production arrangement behind "router and 10.10.0.1 listed twice": hosts with no
// address configured, known only by the monitor's interface list or by the address
// their own LAN scan resolved to, and range scans that recorded bare IPs.
func TestNetScanAddressIndexMatchesRangeScansToHosts(t *testing.T) {
	s, _, ctx := scheduleTestStore(t)
	n := int(uuid.New()[0])
	ip := func(last int) string { return fmt.Sprintf("10.77.%d.%d", n, last) }
	name := func(p string) string { return p + "-" + uuid.NewString()[:8] }

	// The gateway: no address, but the monitor saw its LAN interface.
	gw, err := s.CreateHost(ctx, HostInput{Hostname: name("gw")})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertMetrics(ctx, gw.ID, models.HostMetrics{
		PrimaryIP: fmt.Sprintf("198.51.100.%d", n%250+1),
		Network: &models.HostNetwork{Interfaces: []models.NetInterface{
			{Name: "eth1", Addrs: []string{fmt.Sprintf("198.51.100.%d/24", n%250+1)}},
			{Name: "br-lan", Addrs: []string{ip(1) + "/24"}},
		}},
	}); err != nil {
		t.Fatal(err)
	}
	// A switch: no address, no metrics, but its own LAN scan resolved to an IP.
	sw, err := s.CreateHost(ctx, HostInput{Hostname: name("sw")})
	if err != nil {
		t.Fatal(err)
	}
	complete := func(id uuid.UUID, ports ...int) {
		t.Helper()
		if err := s.StartNetScan(ctx, id); err != nil {
			t.Fatal(err)
		}
		var svcs []models.NetService
		for _, p := range ports {
			svcs = append(svcs, models.NetService{Port: p, Proto: "tcp", Service: "svc"})
		}
		if err := s.CompleteNetScan(ctx, id, NetScanResult{Status: models.NetScanCompleted,
			OpenPorts: len(ports), Services: svcs}); err != nil {
			t.Fatal(err)
		}
	}
	run := uuid.New()
	swLan, err := s.CreateNetScan(ctx, run, &sw.ID, nil, ip(30), models.NetPathLAN, nil, "test", false)
	if err != nil {
		t.Fatal(err)
	}
	complete(swLan, 22)
	time.Sleep(10 * time.Millisecond)

	// The range scan: three bare addresses, none attached.
	rrun := uuid.New()
	var rangeIDs []uuid.UUID
	for _, last := range []int{1, 30, 99} {
		id, err := s.CreateNetScan(ctx, rrun, nil, nil, ip(last), models.NetPathRange, nil, "test", false)
		if err != nil {
			t.Fatal(err)
		}
		complete(id, 53, 443)
		rangeIDs = append(rangeIDs, id)
	}

	idx, err := s.NetScanAddressIndex(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for addr, want := range map[string]uuid.UUID{ip(1): gw.ID, ip(30): sw.ID} {
		if got, ok := idx.Lookup(addr); !ok || got != want {
			t.Errorf("%s -> %v %v, want %v", addr, got, ok, want)
		}
	}
	if _, ok := idx.Lookup(ip(99)); ok {
		t.Error("an address no host claims was matched")
	}
	if idx.Names[gw.ID] != gw.Hostname {
		t.Errorf("names[gw] = %q", idx.Names[gw.ID])
	}

	// The gateway's own page now shows the range scan of its address, as its own.
	gwScans, err := s.LatestNetScansForHost(ctx, gw.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(gwScans) != 1 || gwScans[0].ID != rangeIDs[0] || gwScans[0].HostID == nil ||
		*gwScans[0].HostID != gw.ID || gwScans[0].Hostname != gw.Hostname || len(gwScans[0].Services) != 2 {
		t.Fatalf("gateway scans = %+v", gwScans)
	}
	// The switch: its host scan and the range scan of the same address.
	swScans, err := s.LatestNetScansForHost(ctx, sw.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(swScans) != 2 || swScans[0].Path != models.NetPathLAN || swScans[1].ID != rangeIDs[1] {
		t.Fatalf("switch scans = %+v", swScans)
	}

	// Every source, services filled in bulk.
	all, err := s.LatestNetScansBySource(ctx)
	if err != nil {
		t.Fatal(err)
	}
	found := map[uuid.UUID]models.NetScan{}
	for _, sc := range all {
		found[sc.ID] = sc
	}
	for _, id := range append([]uuid.UUID{swLan}, rangeIDs...) {
		sc, ok := found[id]
		if !ok {
			t.Fatalf("scan %v missing from LatestNetScansBySource", id)
		}
		if sc.Services == nil || sc.Findings == nil || len(sc.Services) == 0 {
			t.Errorf("scan %v not filled: %+v", id, sc)
		}
	}

	// A newer range scan of the same address replaces the older one; a different
	// address does not.
	time.Sleep(10 * time.Millisecond)
	newer, err := s.CreateNetScan(ctx, uuid.New(), nil, nil, ip(1), models.NetPathRange, nil, "test", false)
	if err != nil {
		t.Fatal(err)
	}
	complete(newer, 53)
	all, err = s.LatestNetScansBySource(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var sawNewer, sawOld bool
	for _, sc := range all {
		sawNewer = sawNewer || sc.ID == newer
		sawOld = sawOld || sc.ID == rangeIDs[0]
	}
	if !sawNewer || sawOld {
		t.Errorf("latest per address: newer=%v old=%v", sawNewer, sawOld)
	}
}
