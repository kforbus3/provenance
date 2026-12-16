package cryptoprofile

import (
	"fmt"
	"slices"
	"strings"

	"golang.org/x/crypto/ssh"
)

// Post-quantum key exchange.
//
// The threat this answers is "harvest now, decrypt later": traffic recorded today
// is decrypted once a large enough quantum computer exists. Authentication cannot
// be attacked retroactively, a forged signature has to exist at the moment it is
// checked, so key exchange is what has to move first. Every choice below is a
// HYBRID: a post-quantum KEM (ML-KEM, FIPS 203) combined with a classical exchange,
// so a session is never weaker than the classical exchange it replaces.
//
// The mode is a live setting (Settings > Security), read at the moment of use, so
// changing it needs no restart:
//
//	off      the library defaults, byte for byte what Provenance did before this
//	         existed. (Go's SSH client already offers ML-KEM first, so most sessions
//	         to a current OpenSSH are hybrid even here; FIPS mode pins classical.)
//	prefer   hybrid first everywhere, classical fallback, including under FIPS.
//	require  hybrid only: a host or jump host that cannot do ML-KEM is refused.
type PQCMode string

const (
	PQCOff     PQCMode = "off"
	PQCPrefer  PQCMode = "prefer"
	PQCRequire PQCMode = "require"
)

// PQCModes is every accepted mode, in increasing strength.
var PQCModes = []PQCMode{PQCOff, PQCPrefer, PQCRequire}

// ParsePQCMode accepts a mode name; empty means off.
func ParsePQCMode(s string) (PQCMode, error) {
	m := PQCMode(strings.ToLower(strings.TrimSpace(s)))
	if m == "" {
		return PQCOff, nil
	}
	if !slices.Contains(PQCModes, m) {
		return PQCOff, fmt.Errorf("unknown post-quantum mode %q (want off, prefer or require)", s)
	}
	return m, nil
}

// ModeOrOff parses s and falls back to off for anything unrecognised. For reading a
// stored value that was validated when it was written.
func ModeOrOff(s string) PQCMode {
	m, err := ParsePQCMode(s)
	if err != nil {
		return PQCOff
	}
	return m
}

// Stronger reports whether m asks for more than other.
func (m PQCMode) Stronger(other PQCMode) bool {
	return slices.Index(PQCModes, m) > slices.Index(PQCModes, other)
}

// SSH key-exchange names.
const (
	// KexMLKEM768X25519 is the only hybrid PQ key exchange golang.org/x/crypto/ssh
	// implements, and OpenSSH's default since 10.0 (supported since 9.9). Every
	// "post-quantum" decision about Provenance's own SSH connections comes down to
	// whether this was negotiated.
	KexMLKEM768X25519 = ssh.KeyExchangeMLKEM768X25519
	// The Streamlined NTRU Prime hybrids are OpenSSH's older PQ exchange (default
	// 9.0 to 9.9). Go cannot speak them, so a host that offers only these is
	// post-quantum to an OpenSSH client and classical to Provenance.
	KexSNTRUP761X25519        = "sntrup761x25519-sha512"
	KexSNTRUP761X25519OpenSSH = "sntrup761x25519-sha512@openssh.com"
)

// pqKexNames are the SSH key exchanges that are post-quantum hybrids. The two NIST
// curve ML-KEM names are the IETF draft's FIPS-friendly hybrids; nothing Provenance
// talks to offers them yet, but a host that does is reported correctly.
var pqKexNames = []string{
	KexMLKEM768X25519,
	KexSNTRUP761X25519,
	KexSNTRUP761X25519OpenSSH,
	"mlkem768nistp256-sha256",
	"mlkem1024nistp384-sha384",
}

// IsPQKex reports whether an SSH key-exchange name is a post-quantum hybrid.
func IsPQKex(name string) bool {
	return slices.Contains(pqKexNames, strings.TrimSpace(name))
}

// HostPQKexOrder is the post-quantum part of an sshd KexAlgorithms list, best first.
// Callers intersect it with what the host's OpenSSH supports (`ssh -Q kex`).
func HostPQKexOrder() []string {
	return []string{KexMLKEM768X25519, KexSNTRUP761X25519, KexSNTRUP761X25519OpenSSH}
}

// SSHKeyExchanges is the client key-exchange list for this profile and mode, best
// first. nil means "leave the library default", which is what off is outside FIPS.
//
// prefer, outside FIPS, spells out exactly the list x/crypto v0.61 uses by default
// (ML-KEM first) rather than leaving it implicit, so a library update that reorders
// or drops the hybrid cannot quietly change what prefer means; a test pins it.
func (p Profile) SSHKeyExchanges(mode PQCMode) []string {
	switch mode {
	case PQCRequire:
		return []string{KexMLKEM768X25519}
	case PQCPrefer:
		if p.fips {
			// ML-KEM is FIPS 203. x/crypto registers the hybrid under fips140=on
			// (the setting Provenance runs with), as Go's own TLS stack allows
			// X25519MLKEM768 under FIPS 140-3.
			return []string{KexMLKEM768X25519, ssh.KeyExchangeECDHP256, ssh.KeyExchangeECDHP384}
		}
		return []string{
			KexMLKEM768X25519,
			ssh.KeyExchangeCurve25519,
			ssh.KeyExchangeECDHP256,
			ssh.KeyExchangeECDHP384,
			ssh.KeyExchangeECDHP521,
			ssh.KeyExchangeDH14SHA256,
			ssh.InsecureKeyExchangeDH14SHA1,
		}
	default:
		if p.fips {
			return []string{ssh.KeyExchangeECDHP256, ssh.KeyExchangeECDHP384}
		}
		return nil
	}
}

// ApplySSHClientConfigPQC is ApplySSHClientConfig plus the post-quantum mode's key
// exchange list. It is what every SSH dial in Provenance goes through.
func (p Profile) ApplySSHClientConfigPQC(c *ssh.ClientConfig, mode PQCMode) {
	if c == nil {
		return
	}
	p.ApplySSHClientConfig(c)
	if kex := p.SSHKeyExchanges(mode); kex != nil {
		c.KeyExchanges = kex
	}
}

// TLS group names as OpenSSL 3.5 spells them, for configs Provenance writes for
// OpenSSL-based daemons (OpenVPN).
const (
	GroupX25519MLKEM768     = "X25519MLKEM768"
	GroupSecP256r1MLKEM768  = "SecP256r1MLKEM768"
	GroupSecP384r1MLKEM1024 = "SecP384r1MLKEM1024"
)

// OpenVPNGroups returns the OpenVPN `tls-groups` value for this profile and mode, and
// whether it names post-quantum groups. Those exist only in OpenSSL 3.5 and later,
// and an older OpenSSL does not skip a name it does not know: OpenVPN exits with
// "Failed to set allowed TLS group list". So a caller writing hybrid groups must
// know the OpenSSL that will read them is new enough; the scripts that write them
// check, and fall back to Classical.
//
// FIPS uses the NIST-curve hybrids and never X25519, matching the classical FIPS
// pin (secp256r1:secp384r1) this replaces.
func (p Profile) OpenVPNGroups(mode PQCMode) (groups string, pq bool) {
	classical := "secp256r1:secp384r1"
	if p.fips {
		switch mode {
		case PQCRequire:
			return GroupSecP256r1MLKEM768 + ":" + GroupSecP384r1MLKEM1024, true
		case PQCPrefer:
			return GroupSecP256r1MLKEM768 + ":" + GroupSecP384r1MLKEM1024 + ":" + classical, true
		}
		return classical, false
	}
	switch mode {
	case PQCRequire:
		return GroupX25519MLKEM768 + ":" + GroupSecP256r1MLKEM768, true
	case PQCPrefer:
		return GroupX25519MLKEM768 + ":" + GroupSecP256r1MLKEM768 + ":" + classical, true
	}
	return classical, false
}

// OpenVPNClassicalGroups is the pre-PQ pin, the fallback for an OpenSSL too old to
// know the hybrid names.
func OpenVPNClassicalGroups() string { return "secp256r1:secp384r1" }
