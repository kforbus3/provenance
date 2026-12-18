package pqc

import (
	"fmt"
	"strings"
	"time"

	"github.com/kforbus3/provenance/backend/internal/cryptoprofile"
)

// DropIn is the sshd drop-in this package owns. Nothing else is ever edited: on a
// host whose sshd_config has no Include of sshd_config.d, the same directive goes
// in a marked block at the TOP of sshd_config instead (KexAlgorithms is
// first-match-wins, so a block appended at the end would lose to any earlier line,
// and one appended after a Match block would be inside it, where sshd rejects it).
const DropIn = "/etc/ssh/sshd_config.d/00-prov-pqc.conf"

// Probe output keys.
const (
	keyOpenSSH   = "PQC_OPENSSH"
	keyOpenSSL   = "PQC_OPENSSL"
	keyOVPNSSL   = "PQC_OVPN_SSL"
	keySupported = "PQC_KEX_SUPPORTED"
	keySSHDKex   = "PQC_SSHD_KEX"
	keyDirective = "PQC_KEX_DIRECTIVES"
	keyWG        = "PQC_WG"
	keyWGPSK     = "PQC_WG_PSK"
	keyWGPub     = "PQC_WG_PUB"
	keyOVPN      = "PQC_OVPN_CLIENT"
)

// ProbeScript reports what a host can do and how it is configured now. Read-only.
func ProbeScript(wgIface string) string {
	return fmt.Sprintf(`set +e
SSHD=$(command -v sshd 2>/dev/null || echo /usr/sbin/sshd)
echo "%[1]s=$(ssh -V 2>&1 | head -1)"
echo "%[2]s=$(openssl version 2>/dev/null | head -1)"
echo "%[3]s=$(openvpn --version 2>/dev/null | sed -n 's/.*library versions: \(OpenSSL [0-9.]*\).*/\1/p' | head -1)"
echo "%[4]s=$(ssh -Q kex 2>/dev/null | tr '\n' ',' | sed 's/,$//')"
echo "%[5]s=$("$SSHD" -T 2>/dev/null | awk '$1=="kexalgorithms"{print $2; exit}')"
echo "%[6]s=$(grep -HinE '^[[:space:]]*KexAlgorithms' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null | tr '\n' ';')"
if [ -f /etc/wireguard/%[7]s.conf ]; then
  echo "%[8]s=yes"
  if grep -q '^[[:space:]]*PresharedKey' /etc/wireguard/%[7]s.conf; then echo "%[9]s=yes"; else echo "%[9]s=no"; fi
  # The host's own public key, from the interface or, if it is down, derived from
  # the private key in its config. Public, so safe to print; the private key only
  # ever travels down a pipe into wg pubkey.
  echo "%[12]s=$(wg show %[7]s public-key 2>/dev/null || sed -n 's/^[[:space:]]*PrivateKey[[:space:]]*=[[:space:]]*//p' /etc/wireguard/%[7]s.conf | head -1 | wg pubkey 2>/dev/null)"
else
  echo "%[8]s=no"
fi
if [ -f %[11]s ] || grep -q '^# BEGIN prov-pqc$' /etc/ssh/sshd_config 2>/dev/null; then echo PQC_OURS=yes; fi
if [ -f /etc/openvpn/prov/client.ovpn ]; then
  echo "%[10]s=$(sed -n 's/^tls-groups[[:space:]]*//p' /etc/openvpn/prov/client.ovpn | head -1)"
fi
echo PQC_PROBE_OK`,
		keyOpenSSH, keyOpenSSL, keyOVPNSSL, keySupported, keySSHDKex, keyDirective, wgIface, keyWG, keyWGPSK, keyOVPN, DropIn, keyWGPub)
}

// Probe is a parsed ProbeScript.
type Probe struct {
	OpenSSH    string   // "OpenSSH_10.0p2 Debian-7, OpenSSL 3.5.10 ..."
	OpenSSL    string   // "OpenSSL 3.5.10 1 Dec 2026"
	OVPNSSL    string   // the OpenSSL OpenVPN is linked against, if installed
	Supported  []string // ssh -Q kex
	SSHDKex    []string // sshd -T kexalgorithms (the effective list)
	Directives string   // every KexAlgorithms line in the sshd config, file:line:text
	HasWG      bool
	HasWGPSK   bool
	// WGPublicKey is the public key the host's own WireGuard private key yields.
	// It is how a host enrolled before Provenance recorded these keys gets one.
	WGPublicKey string
	OVPNGroups  string // tls-groups in the host's OpenVPN client config
	Ours        bool   // Provenance's directive is present (drop-in or top block)
	OK          bool
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// ParseProbe reads ProbeScript output.
func ParseProbe(out string) Probe {
	return Probe{
		OpenSSH:     Marker(out, keyOpenSSH),
		OpenSSL:     Marker(out, keyOpenSSL),
		OVPNSSL:     Marker(out, keyOVPNSSL),
		Supported:   splitList(Marker(out, keySupported)),
		SSHDKex:     splitList(Marker(out, keySSHDKex)),
		Directives:  Marker(out, keyDirective),
		HasWG:       Marker(out, keyWG) == "yes",
		HasWGPSK:    Marker(out, keyWGPSK) == "yes",
		WGPublicKey: Marker(out, keyWGPub),
		OVPNGroups:  Marker(out, keyOVPN),
		Ours:        Marker(out, "PQC_OURS") == "yes",
		OK:          HasMarker(out, "PQC_PROBE_OK"),
	}
}

// MLKEMCapable reports whether the host's OpenSSH implements the one hybrid Go
// speaks. That, not "any PQ name", decides whether Provenance's sessions with it
// can be post-quantum.
func (p Probe) MLKEMCapable() bool {
	for _, k := range p.Supported {
		if k == cryptoprofile.KexMLKEM768X25519 {
			return true
		}
	}
	return false
}

// SSHDOffersMLKEM reports whether the host's sshd currently offers ML-KEM.
func (p Probe) SSHDOffersMLKEM() bool {
	for _, k := range p.SSHDKex {
		if k == cryptoprofile.KexMLKEM768X25519 {
			return true
		}
	}
	return false
}

// OpenSSLAtLeast35 reports whether a version string ("OpenSSL 3.5.10 ...") is 3.5
// or newer, the first OpenSSL that knows the ML-KEM hybrid TLS groups.
func OpenSSLAtLeast35(v string) bool {
	f := strings.Fields(v)
	for i, w := range f {
		if (w == "OpenSSL" || strings.HasPrefix(w, "OpenSSL_")) && i+1 < len(f) {
			return versionAtLeast(f[i+1], 3, 5)
		}
	}
	return false
}

func versionAtLeast(v string, major, minor int) bool {
	var a, b int
	if _, err := fmt.Sscanf(v, "%d.%d", &a, &b); err != nil {
		return false
	}
	return a > major || (a == major && b >= minor)
}

// sshdApplyScript renders the apply half of an sshd change. Everything that depends
// on the host -- which PQ names its OpenSSH knows, what its effective list is
// without Provenance's directive, whether sshd reads the drop-in directory -- is
// decided ON the host, at apply time, from sshd's own answers, because that is the
// only place it is true.
//
// It exits non-zero (and the runner reverts) unless sshd validates the result AND
// sshd's effective config is what the mode asked for. "The file is written" and
// "sshd will enforce it" are different facts; the second is the one checked.
func sshdApplyScript(mode cryptoprofile.PQCMode) string {
	pq := strings.Join(cryptoprofile.HostPQKexOrder(), " ")
	return fmt.Sprintf(`set -u
MODE=%[1]s
F=%[2]s
MLKEM=%[3]s
SSHD=$(command -v sshd 2>/dev/null || echo /usr/sbin/sshd)
SUP=$(ssh -Q kex 2>/dev/null)
has() { printf '%%s\n' "$SUP" | grep -qx "$1"; }
eff() { "$SSHD" -T 2>/dev/null | awk '$1=="kexalgorithms"{print $2; exit}'; }
if grep -qE '^[[:space:]]*Include[[:space:]]+.*sshd_config\.d' /etc/ssh/sshd_config 2>/dev/null; then DROPIN=1; else DROPIN=0; fi
remove_ours() {
  rm -f "$F"
  if grep -q '^# BEGIN prov-pqc$' /etc/ssh/sshd_config 2>/dev/null; then
    sed -i '/^# BEGIN prov-pqc$/,/^# END prov-pqc$/d' /etc/ssh/sshd_config
  fi
}
write_ours() {
  if [ "$DROPIN" = 1 ]; then
    printf '# Provenance post-quantum key exchange (%%s). Managed by Provenance; do not edit.\nKexAlgorithms %%s\n' "$MODE" "$1" > "$F"
    chmod 644 "$F"
  else
    { printf '# BEGIN prov-pqc\n# Provenance post-quantum key exchange (%%s). Managed by Provenance; do not edit.\nKexAlgorithms %%s\n# END prov-pqc\n' "$MODE" "$1"
      cat /etc/ssh/sshd_config; } > /etc/ssh/sshd_config.prov-pqc.new
    cat /etc/ssh/sshd_config.prov-pqc.new > /etc/ssh/sshd_config
    rm -f /etc/ssh/sshd_config.prov-pqc.new
  fi
}
reload_sshd() {
  ( systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || service ssh reload 2>/dev/null \
    || service sshd reload 2>/dev/null || { [ -s /run/sshd.pid ] && kill -HUP "$(cat /run/sshd.pid)" 2>/dev/null; } \
    || pkill -HUP -x sshd 2>/dev/null ) >/dev/null 2>&1 || true
}
# The PQ hybrids this OpenSSH knows, best first.
PQ=""
for k in %[4]s; do has "$k" && PQ="${PQ:+$PQ,}$k"; done
remove_ours
BASE=$(eff)
if [ -z "$BASE" ]; then
  echo "PQC_SSHD_UNREADABLE"
  "$SSHD" -T 2>&1 | tail -n 3
  exit 1
fi
echo "PQC_SSHD_BASE=$BASE"
WANT=""
case "$MODE" in
  require)
    if ! has "$MLKEM"; then echo "PQC_UNSUPPORTED=$(ssh -V 2>&1 | head -1)"; exit 1; fi
    WANT="$PQ"
    ;;
  prefer)
    if ! has "$MLKEM"; then
      echo "PQC_UNSUPPORTED=$(ssh -V 2>&1 | head -1)"
    elif printf ',%%s,' "$BASE" | grep -q ",$MLKEM,"; then
      echo PQC_SSHD_DEFAULT_OFFERS
    else
      # Something on this host (a hardening baseline, usually) narrowed the list and
      # left ML-KEM out. Put the hybrids in front of exactly that list rather than
      # replacing it, so the rest of the baseline's choice is kept.
      REST=$(printf '%%s' "$BASE" | tr ',' '\n' | grep -vxF "$(printf '%%s' "$PQ" | tr ',' '\n')" | tr '\n' ',' | sed 's/,$//')
      WANT="$PQ${REST:+,$REST}"
    fi
    ;;
  off) ;;
esac
[ -n "$WANT" ] && write_ours "$WANT"
if ! "$SSHD" -t 2>/tmp/prov-pqc-sshd-t.$$; then
  echo PQC_SSHD_REJECTED
  cat /tmp/prov-pqc-sshd-t.$$; rm -f /tmp/prov-pqc-sshd-t.$$
  exit 1
fi
rm -f /tmp/prov-pqc-sshd-t.$$
EFF=$(eff)
echo "PQC_SSHD_EFFECTIVE=$EFF"
ok=1
case "$MODE" in
  require) [ "$EFF" = "$WANT" ] || ok=0 ;;
  prefer)  if has "$MLKEM"; then printf ',%%s,' "$EFF" | grep -q ",$MLKEM," || ok=0; fi ;;
esac
if [ "$ok" != 1 ]; then
  # Another KexAlgorithms line is read before this one (first match wins). Name it;
  # editing someone else's file is not this script's business.
  echo "PQC_SSHD_OVERRIDDEN=$(grep -HinE '^[[:space:]]*KexAlgorithms' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null | grep -v 'prov-pqc' | tr '\n' ';')"
  exit 1
fi
reload_sshd
echo PQC_SSHD_OK`, mode, DropIn, cryptoprofile.KexMLKEM768X25519, pq)
}

// sshdRevertScript restores the sshd config files the apply touched, byte for
// byte, from the copies sshdBackupScript took. Restoring the files rather than
// "removing ours" is deliberate: it is the only undo that is right whatever the
// host had before, including a previous Provenance mode.
func sshdRevertScript(dir string) string {
	return fmt.Sprintf(`D=%[1]s
F=%[2]s
cp -p "$D/sshd_config.bak" /etc/ssh/sshd_config 2>/dev/null
if [ -f "$D/dropin.bak" ]; then cp -p "$D/dropin.bak" "$F"; else rm -f "$F"; fi
SSHD=$(command -v sshd 2>/dev/null || echo /usr/sbin/sshd)
if "$SSHD" -t 2>/dev/null; then
  ( systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || service ssh reload 2>/dev/null \
    || service sshd reload 2>/dev/null || { [ -s /run/sshd.pid ] && kill -HUP "$(cat /run/sshd.pid)" 2>/dev/null; } \
    || pkill -HUP -x sshd 2>/dev/null ) >/dev/null 2>&1 || true
  echo PQC_SSHD_RESTORED
else
  echo PQC_SSHD_RESTORE_INVALID
fi`, dir, DropIn)
}

// sshdBackupScript copies the files an sshd change may touch into the change's
// directory BEFORE it is staged, so the undo has the originals.
func sshdBackupScript(dir string) string {
	return fmt.Sprintf(`set -e
D=%[1]s
mkdir -p "$D"
chmod 700 "$D"
cp -p /etc/ssh/sshd_config "$D/sshd_config.bak"
rm -f "$D/dropin.bak"
[ -f %[2]s ] && cp -p %[2]s "$D/dropin.bak"
echo PQC_BACKED_UP`, dir, DropIn)
}

// SSHDChange builds the commit-confirm change that sets a host's sshd to mode,
// and the script that takes its backup (run first, in the same session).
func SSHDChange(token string, mode cryptoprofile.PQCMode, window time.Duration) (backup string, c Change) {
	c = Change{Token: token, Window: window}
	backup = sshdBackupScript(c.dir())
	c.Apply = sshdApplyScript(mode)
	c.Revert = sshdRevertScript(c.dir())
	return backup, c
}
