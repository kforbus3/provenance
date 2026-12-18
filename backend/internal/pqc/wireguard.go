package pqc

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"time"
)

// WireGuard's handshake is Noise over Curve25519 and has no post-quantum mode. What
// it has is the pre-shared key: 32 random bytes mixed into every handshake, which
// the WireGuard paper offers exactly for post-quantum resistance. With one, a
// recording of the tunnel cannot be decrypted by breaking Curve25519 alone.
//
// The key is only as quantum-safe as the channel that delivered it. Provenance
// delivers it over SSH, so a key sent over a classical session protects nothing
// against an adversary who recorded that session; the key exchange it travelled
// over is recorded beside it (host_pqc.wg_psk_kex) and the readiness report says so.

// GeneratePSK returns a new WireGuard pre-shared key, in the form `wg genpsk` prints.
func GeneratePSK() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(b), nil
}

var wgKeyRe = regexp.MustCompile(`^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw480]=$`)

// ValidWGKey reports whether s is a well-formed WireGuard key (public, private or
// pre-shared: all are 32 bytes in base64). Anything interpolated into a root shell
// script is checked against this first.
func ValidWGKey(s string) bool { return wgKeyRe.MatchString(s) }

// errNoWGKey is what is left when neither the database nor the host can name the
// host's WireGuard key. Only re-enrolment fixes that.
var errNoWGKey = errors.New("no recorded WireGuard public key")

// wgHostKey decides which public key a WireGuard change names the host by.
//
// The recorded key wins. Without one, the key the host reports is used, and
// learned says so: hosts enrolled before migration 0039 (v0.17.0) have an empty
// wg_public_key, and refusing them sent every such host to re-enrolment for a key
// it was holding all along. A learned key is not trusted on the host's word
// alone: the jump host's backup step refuses any key its peer file does not
// carry (PQC_JUMP_PEER_KEY_MISMATCH), so it is only kept once both ends agree.
func wgHostKey(recorded, reported string) (key string, learned bool, err error) {
	if ValidWGKey(recorded) {
		return recorded, false, nil
	}
	if ValidWGKey(reported) {
		return reported, true, nil
	}
	return "", false, errNoWGKey
}

// shortKey abbreviates a WireGuard public key for a progress line.
func shortKey(k string) string {
	if len(k) <= 10 {
		return k
	}
	return k[:10] + "…"
}

var ifaceRe = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,15}$`)
var peerNameRe = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,128}$`)

// SecretDeliveryScripts move a secret onto a host without it ever appearing in a
// command line, where every local user could read it from the process list while
// the command runs. The first runs UNprivileged with the secret on stdin and
// prints the temporary path (0600, owned by the login user); the second, run with
// privilege, moves it to dest as root, mode 0600.
func SecretDeliveryScripts(dest string) (unprivileged string, privileged func(tmp string) string) {
	unprivileged = `umask 077 && f=$(mktemp) && cat > "$f" && echo "PQC_TMP=$f"`
	privileged = func(tmp string) string {
		return fmt.Sprintf(`set -e
T=%s
case "$T" in /tmp/*|/var/tmp/*) ;; *) echo PQC_BAD_TMP; exit 1;; esac
mkdir -p "$(dirname %s)"
install -m 600 -o root -g root "$T" %s
rm -f "$T"
echo PQC_DELIVERED`, shq(tmp), shq(dest), shq(dest))
	}
	return
}

func shq(s string) string {
	out := "'"
	for _, r := range s {
		if r == '\'' {
			out += `'\''`
		} else {
			out += string(r)
		}
	}
	return out + "'"
}

// HostPSKChange is the managed-host half of setting (or removing) the pre-shared
// key on an enrolled WireGuard host. The new key, if any, must already be at
// <dir>/psk.new (SecretDeliveryScripts); an absent file means "remove the key".
//
// The apply forces a fresh handshake -- it re-adds the jump peer, which discards
// the current session -- and succeeds only when one completes. A key the hub does
// not share fails that handshake, the runner reverts, and the host is back on its
// old key within seconds; without forcing it, the mismatch would surface at the
// next rekey, up to two minutes later, as an unexplained outage.
func HostPSKChange(token, iface, jumpOverlayIP string, window time.Duration) (backup string, c Change, err error) {
	if !ifaceRe.MatchString(iface) {
		return "", Change{}, fmt.Errorf("invalid WireGuard interface %q", iface)
	}
	c = Change{Token: token, Window: window}
	if err := c.validate(); err != nil {
		return "", Change{}, err
	}
	backup = fmt.Sprintf(`set -e
D=%[1]s
CONF=/etc/wireguard/%[2]s.conf
mkdir -p "$D"; chmod 700 "$D"
[ -f "$CONF" ] || { echo PQC_WG_NO_CONF; exit 1; }
cp -p "$CONF" "$D/conf.bak"
rm -f "$D/psk.new"
echo PQC_BACKED_UP`, c.dir(), iface)

	// Shared by apply (new key from psk.new) and revert (old key from conf.bak).
	readPeer := fmt.Sprintf(`IF=%[1]s
CONF=/etc/wireguard/$IF.conf
JIP=%[2]s
peerval() { sed -n "/^\[Peer\]/,\$ s/^[[:space:]]*$1[[:space:]]*=[[:space:]]*//p" "$CONF" | head -1; }
JPUB=$(peerval PublicKey)
EP=$(peerval Endpoint)
ALLOWED=$(peerval AllowedIPs | tr -d ' ')
KA=$(peerval PersistentKeepalive)
[ -n "$JPUB" ] || { echo PQC_WG_NO_PEER; exit 1; }
wg show "$IF" >/dev/null 2>&1 || { echo PQC_WG_DOWN; exit 1; }
# Re-adding the peer discards its session, so the next packet needs a new handshake
# with whatever key is now configured -- which is the test.
rekey() {
  T0=$(date +%%s)
  wg set "$IF" peer "$JPUB" remove
  if [ -n "$EP" ]; then
    wg set "$IF" peer "$JPUB" preshared-key "$1" endpoint "$EP" allowed-ips "$ALLOWED" persistent-keepalive "${KA:-25}"
  else
    wg set "$IF" peer "$JPUB" preshared-key "$1" allowed-ips "$ALLOWED" persistent-keepalive "${KA:-25}"
  fi
  [ -n "$JIP" ] && ( ping -c 3 -i 0.5 -W 1 "$JIP" >/dev/null 2>&1 & )
  i=0
  while [ "$i" -lt 25 ]; do
    HS=$(wg show "$IF" latest-handshakes 2>/dev/null | awk -v p="$JPUB" '$1==p{print $2}')
    if [ -n "$HS" ] && [ "$HS" -ge "$T0" ] 2>/dev/null; then echo "PQC_WG_HANDSHAKE=$HS"; return 0; fi
    sleep 1
    i=$((i+1))
  done
  echo PQC_WG_NO_HANDSHAKE
  return 1
}
persist() {
  sed -i '/^[[:space:]]*PresharedKey[[:space:]]*=/d' "$CONF"
  if [ -n "$1" ]; then sed -i "/^\[Peer\]/a PresharedKey = $1" "$CONF"; fi
  chmod 600 "$CONF"
}`, iface, jumpOverlayIP)

	c.Apply = fmt.Sprintf(`set -u
D=%[1]s
%[2]s
NEWKEY=""
[ -s "$D/psk.new" ] && NEWKEY=$(cat "$D/psk.new")
if [ -n "$NEWKEY" ]; then KEYFILE="$D/psk.new"; else KEYFILE=/dev/null; fi
touch "$D/touched"
rekey "$KEYFILE" || exit 1
persist "$NEWKEY"
if [ -n "$NEWKEY" ]; then echo PQC_WG_PSK_SET; else echo PQC_WG_PSK_REMOVED; fi`, c.dir(), readPeer)

	c.Revert = fmt.Sprintf(`D=%[1]s
# Nothing to undo if the apply stopped before touching the peer; re-keying anyway
# would drop the session for nothing.
[ -f "$D/touched" ] || { echo PQC_WG_UNTOUCHED; exit 0; }
cp -p "$D/conf.bak" /etc/wireguard/%[3]s.conf
%[2]s
OLDKEY=$(peerval PresharedKey)
if [ -n "$OLDKEY" ]; then printf '%%s' "$OLDKEY" > "$D/psk.old"; chmod 600 "$D/psk.old"; KEYFILE="$D/psk.old"; else KEYFILE=/dev/null; fi
rekey "$KEYFILE" || true
echo PQC_WG_RESTORED`, c.dir(), readPeer, iface)
	return backup, c, nil
}

// JumpPSKChange is the hub half: the jump host's peer entry for the host, live and
// in the persisted fragment it is rebuilt from on restart. It does not force a
// handshake (the host side does); it only changes which key the hub will accept.
func JumpPSKChange(token, iface, peerName, hostPub string, window time.Duration) (backup string, c Change, err error) {
	if !ifaceRe.MatchString(iface) {
		return "", Change{}, fmt.Errorf("invalid WireGuard interface %q", iface)
	}
	if !peerNameRe.MatchString(peerName) {
		return "", Change{}, fmt.Errorf("invalid peer name %q", peerName)
	}
	if !ValidWGKey(hostPub) {
		return "", Change{}, fmt.Errorf("invalid WireGuard public key")
	}
	c = Change{Token: token, Window: window}
	if err := c.validate(); err != nil {
		return "", Change{}, err
	}
	backup = fmt.Sprintf(`set -e
D=%[1]s
F=/etc/wireguard/peers/%[2]s.conf
mkdir -p "$D"; chmod 700 "$D"
[ -f "$F" ] || { echo PQC_JUMP_NO_PEER_FILE; exit 1; }
grep -qF 'PublicKey = %[3]s' "$F" || { echo PQC_JUMP_PEER_KEY_MISMATCH; exit 1; }
cp -p "$F" "$D/peer.bak"
rm -f "$D/psk.new"
echo PQC_BACKED_UP`, c.dir(), peerName, hostPub)

	setFrom := fmt.Sprintf(`IF=%[1]s
F=/etc/wireguard/peers/%[2]s.conf
HPUB='%[3]s'
setkey() {
  wg set "$IF" peer "$HPUB" preshared-key "$1" || return 1
  sed -i '/^[[:space:]]*PresharedKey[[:space:]]*=/d' "$F"
  if [ "$1" != /dev/null ]; then sed -i "/^PublicKey/a PresharedKey = $(cat "$1")" "$F"; fi
  chmod 600 "$F"
}`, iface, peerName, hostPub)

	c.Apply = fmt.Sprintf(`set -u
D=%[1]s
%[2]s
if [ -s "$D/psk.new" ]; then setkey "$D/psk.new" || exit 1; echo PQC_JUMP_PSK_SET
else setkey /dev/null || exit 1; echo PQC_JUMP_PSK_REMOVED; fi`, c.dir(), setFrom)

	c.Revert = fmt.Sprintf(`D=%[1]s
%[2]s
cp -p "$D/peer.bak" "$F"
OLDKEY=$(sed -n 's/^[[:space:]]*PresharedKey[[:space:]]*=[[:space:]]*//p' "$F" | head -1)
if [ -n "$OLDKEY" ]; then printf '%%s' "$OLDKEY" > "$D/psk.old"; chmod 600 "$D/psk.old"; wg set "$IF" peer "$HPUB" preshared-key "$D/psk.old"
else wg set "$IF" peer "$HPUB" preshared-key /dev/null; fi
echo PQC_JUMP_PSK_RESTORED`, c.dir(), setFrom)
	return backup, c, nil
}

// PSKPath is where a change expects its new key (SecretDeliveryScripts' dest).
func PSKPath(token string) string { return stateDir + "/" + token + "/psk.new" }
