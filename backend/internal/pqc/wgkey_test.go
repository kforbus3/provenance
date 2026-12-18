package pqc

import (
	"errors"
	"testing"
)

// Hosts enrolled before migration 0039 (v0.17.0) have an empty wg_public_key.
// Applying a post-quantum policy to them failed with "no recorded WireGuard
// public key ...; re-enroll it" for a key each host was holding all along — nine
// of prod's thirteen overlay hosts on 2026-12-18.
func TestWGHostKey(t *testing.T) {
	const (
		recorded = "UcGJP9i4/YpJctwXzqozDhx52pV0xYb8vxvg0yFiAiE="
		reported = "1UWa6OBLJU2Qv2X1sxgRj4WngJUCIUZHeO13USZIw3c="
	)
	cases := []struct {
		name               string
		recorded, reported string
		want               string
		learned            bool
		err                error
	}{
		{"enrolled before keys were kept: learn the host's own", "", reported, reported, true, nil},
		{"recorded key wins", recorded, reported, recorded, false, nil},
		{"recorded key, host reported nothing", recorded, "", recorded, false, nil},
		{"garbage on record is not a key", "not-a-key", reported, reported, true, nil},
		{"garbage from the host is not a key either", "", "PQC_WG_PUB=", "", false, errNoWGKey},
		{"neither side knows: only re-enrolment helps", "", "", "", false, errNoWGKey},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, learned, err := wgHostKey(c.recorded, c.reported)
			if !errors.Is(err, c.err) || got != c.want || learned != c.learned {
				t.Fatalf("wgHostKey(%q, %q) = %q, %v, %v; want %q, %v, %v",
					c.recorded, c.reported, got, learned, err, c.want, c.learned, c.err)
			}
		})
	}
}

func TestParseProbeReadsWireGuardPublicKey(t *testing.T) {
	out := "PQC_WG=yes\nPQC_WG_PSK=no\nPQC_WG_PUB=UcGJP9i4/YpJctwXzqozDhx52pV0xYb8vxvg0yFiAiE=\nPQC_PROBE_OK\n"
	p := ParseProbe(out)
	if p.WGPublicKey != "UcGJP9i4/YpJctwXzqozDhx52pV0xYb8vxvg0yFiAiE=" || !p.HasWG || !p.OK {
		t.Fatalf("parsed %+v", p)
	}
	if p := ParseProbe("PQC_WG=no\nPQC_PROBE_OK\n"); p.WGPublicKey != "" {
		t.Fatalf("a host without WireGuard reported key %q", p.WGPublicKey)
	}
}
