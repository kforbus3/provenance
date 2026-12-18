package store

import (
	"testing"

	"github.com/google/uuid"
)

func TestNormNetAddr(t *testing.T) {
	cases := map[string]string{
		"10.10.0.1/24":       "10.10.0.1",
		" 10.10.0.1 ":        "10.10.0.1",
		"[2001:db8::1]":      "2001:db8::1",
		"::ffff:10.10.0.162": "10.10.0.162",
		"127.0.0.1":          "",
		"::1":                "",
		"169.254.3.4":        "",
		"fe80::1%eth0":       "",
		"0.0.0.0":            "",
		"224.0.0.251":        "",
		"router":             "",
		"router.example.com": "",
		"":                   "",
	}
	for in, want := range cases {
		got, ok := normNetAddr(in)
		if want == "" {
			if ok {
				t.Errorf("normNetAddr(%q) = %q, want refused", in, got)
			}
			continue
		}
		if !ok || got != want {
			t.Errorf("normNetAddr(%q) = %q, %v; want %q", in, got, ok, want)
		}
	}
}

// The shapes from production: the router known only by its br-lan interface, an
// enrolled host by its overlay address and its LAN interface, and Docker's bridge
// address on every Docker host.
func TestBuildAddressIndex(t *testing.T) {
	router, ai, docker := uuid.New(), uuid.New(), uuid.New()
	idx := buildAddressIndex([]hostAddrClaim{
		{router, "173.64.75.173"}, {router, "173.64.75.173/24"}, {router, "10.10.0.1/24"},
		{ai, "10.100.0.16"}, {ai, "10.10.0.162/24"}, {ai, "172.17.0.1/16"}, {ai, "10.10.0.162"},
		{docker, "10.10.0.132/24"}, {docker, "172.17.0.1/16"}, {docker, "fe80::1/64"},
		{docker, "docker.example.com"},
		// A third claim on an address already found ambiguous must not revive it.
		{router, "172.17.0.1"},
	})
	want := map[string]uuid.UUID{
		"173.64.75.173": router, "10.10.0.1": router,
		"10.100.0.16": ai, "10.10.0.162": ai,
		"10.10.0.132": docker,
	}
	if len(idx) != len(want) {
		t.Fatalf("index = %v, want %v", idx, want)
	}
	for a, id := range want {
		if idx[a] != id {
			t.Errorf("%s -> %v, want %v", a, idx[a], id)
		}
	}
	if _, ok := idx["172.17.0.1"]; ok {
		t.Error("an address two hosts claim must not be given to either")
	}
	x := HostAddressIndex{ByAddr: idx}
	if id, ok := x.Lookup("10.10.0.1/24"); !ok || id != router {
		t.Errorf("Lookup normalises: got %v %v", id, ok)
	}
	if got := x.AddrsOf(ai); len(got) != 2 || got[0] != "10.10.0.162" || got[1] != "10.100.0.16" {
		t.Errorf("AddrsOf(ai) = %v", got)
	}
	if got := x.AddrsOf(uuid.New()); got == nil || len(got) != 0 {
		t.Errorf("AddrsOf(unknown) = %#v, want empty non-nil", got)
	}
}
