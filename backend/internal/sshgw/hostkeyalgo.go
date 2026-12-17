package sshgw

import (
	"context"
	"crypto/fips140"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// preferPinnedHostKey returns cfg with the host-key algorithms that can present
// addr's pinned key moved to the front, so the server proves itself with the key
// Provenance already trusts.
//
// A pin is ONE key, but a server usually holds several (ed25519, ECDSA, RSA), and
// the handshake picks the first algorithm in the CLIENT's list that the server
// also has. Go's default list puts ECDSA before ed25519, so a host pinned on its
// ed25519 key that later gains an ECDSA key starts presenting the ECDSA one and
// is refused as a mismatch -- although nothing about the host changed except that
// it now has more keys. That is how the v2.2.22 jump host rebuild cut every host
// off: the new entrypoint generated ECDSA and RSA keys beside the ed25519 key the
// backend had pinned. OpenSSH avoids this the same way: it orders the algorithms
// for key types it already has in known_hosts first.
//
// Only the ORDER changes. Every algorithm stays offered, so a host that really was
// rebuilt (its pinned key gone) still negotiates, still fails the pin check, and
// still gets the error that tells the operator how to re-trust it. An explicit
// list (the FIPS profile's) is reordered within itself and never widened: under
// FIPS an ed25519 pin cannot be asked for, and the list is left as it was.
//
// cfg itself is not modified; it may be shared between dials.
func (g *Gateway) preferPinnedHostKey(addr string, cfg *ssh.ClientConfig) *ssh.ClientConfig {
	if cfg == nil || g.hostKeys == nil || g.cfg == nil || g.cfg.SSHInsecureHostKeys {
		return cfg
	}
	keyType, ok := g.hostKeys.pinnedKeyType(knownhosts.Normalize(addr))
	if !ok {
		return cfg
	}
	base := cfg.HostKeyAlgorithms
	if len(base) == 0 {
		base = defaultHostKeyAlgorithms()
	}
	ordered := pinnedFirst(base, keyType)
	if ordered == nil {
		return cfg
	}
	c := *cfg
	c.HostKeyAlgorithms = ordered
	return &c
}

// pinnedFirst returns algos with those that present a key of keyType first, each
// group in its original order, or nil when none of algos can present such a key.
func pinnedFirst(algos []string, keyType string) []string {
	var match, rest []string
	for _, a := range algos {
		if hostKeyFormat(a) == keyType {
			match = append(match, a)
		} else {
			rest = append(rest, a)
		}
	}
	if len(match) == 0 {
		return nil
	}
	return slices.Concat(match, rest)
}

// hostKeyFormat is the key type a host-key algorithm presents: the RSA signature
// variants all present an ssh-rsa key. A certificate algorithm presents a
// certificate, which never equals a pinned plain key, so it matches nothing.
func hostKeyFormat(algo string) string {
	if strings.Contains(algo, "-cert-") {
		return ""
	}
	switch algo {
	case ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSA:
		return ssh.KeyAlgoRSA
	}
	return algo
}

// defaultHostKeyAlgorithms is the set x/crypto offers when a config names none:
// the supported algorithms plus the SHA-1 RSA ones it still accepts by default,
// which a FIPS 140 module refuses.
func defaultHostKeyAlgorithms() []string {
	algos := slices.Concat(ssh.SupportedAlgorithms().HostKeys, ssh.InsecureAlgorithms().HostKeys)
	if fips140.Enabled() {
		algos = slices.DeleteFunc(algos, func(a string) bool {
			return a == ssh.KeyAlgoRSA || a == ssh.CertAlgoRSAv01
		})
	}
	return algos
}

// pinnedKeyType returns the type of the key pinned for id ("ssh-ed25519", ...).
// It reads the pin without recording anything; check remains the only place a
// key is pinned or enforced.
func (v *hostKeyVerifier) pinnedKeyType(id string) (string, bool) {
	v.mu.Lock()
	line, ok := v.seen[id]
	v.mu.Unlock()
	if !ok {
		if v.store == nil {
			return "", false
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		pin, found, err := v.store.GetHostKey(ctx, id)
		if err != nil || !found {
			// A lookup error changes nothing here: check fails closed on its own.
			return "", false
		}
		line = pin.KeyLine
	}
	f := strings.Fields(line)
	if len(f) == 0 {
		return "", false
	}
	return f[0], true
}
