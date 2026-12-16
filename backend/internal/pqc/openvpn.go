package pqc

import (
	"fmt"
	"net"
	"regexp"
	"strings"
	"time"

	"github.com/kforbus3/provenance/backend/internal/overlay"
)

var tlsGroupsRe = regexp.MustCompile(`^[A-Za-z0-9:]{1,200}$`)

// OpenVPNClientChange re-keys an enrolled OpenVPN host's control channel: it
// rewrites the client profile's TLS floor and groups to versionMin/groups and
// restarts the client, and succeeds only once the tunnel is back up holding the
// host's overlay address.
//
// The restart drops the tunnel Provenance may be reaching the host through, which
// is why this is a commit-confirm change like the rest: a client that cannot
// connect with its new groups (a jump server that does not offer them) undoes
// itself instead of leaving the host off the overlay for good.
//
// The same OpenSSL guard enrollment uses runs first: hybrid group names reaching an
// OpenSSL older than 3.5 make openvpn exit at start, so a preferring profile falls
// back to the classical groups there and a requiring one is refused before
// anything is touched.
func OpenVPNClientChange(token, versionMin, groups, overlayIP string, window time.Duration) (backup string, c Change, err error) {
	if versionMin != "1.2" && versionMin != "1.3" {
		return "", Change{}, fmt.Errorf("invalid TLS floor %q", versionMin)
	}
	if !tlsGroupsRe.MatchString(groups) {
		return "", Change{}, fmt.Errorf("invalid tls-groups %q", groups)
	}
	if net.ParseIP(overlayIP) == nil {
		return "", Change{}, fmt.Errorf("invalid overlay address %q", overlayIP)
	}
	c = Change{Token: token, Window: window}
	if err := c.validate(); err != nil {
		return "", Change{}, err
	}
	backup = fmt.Sprintf(`set -e
D=%[1]s
mkdir -p "$D"; chmod 700 "$D"
[ -f /etc/openvpn/prov/client.ovpn ] || { echo PQC_OVPN_NO_CLIENT; exit 1; }
cp -p /etc/openvpn/prov/client.ovpn "$D/client.ovpn.bak"
echo PQC_BACKED_UP`, c.dir())

	// restart + wait, shared by apply and revert.
	common := fmt.Sprintf(`P=/etc/openvpn/prov
C=$P/client.ovpn
IP=%[1]s
sync_units() {
  for f in /etc/openvpn/client/prov-overlay.conf /etc/openvpn/prov-overlay.conf; do
    [ -f "$f" ] && cat "$C" > "$f"
  done
  return 0
}
# systemd only if it is actually running. "is-enabled" answers from the unit files
# alone, so on a host (or container) where systemd is installed but not PID 1 it says
# enabled -- enrollment's failed "enable --now" leaves the symlink -- and the
# restart it leads to then fails with "System has not been booted with systemd".
systemd_up() { [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; }
restart_client() {
  if systemd_up && systemctl is-enabled --quiet openvpn-client@prov-overlay 2>/dev/null; then
    systemctl restart openvpn-client@prov-overlay
  elif systemd_up && systemctl is-enabled --quiet openvpn@prov-overlay 2>/dev/null; then
    systemctl restart openvpn@prov-overlay
  else
    for _p in $(pgrep -x openvpn 2>/dev/null); do
      tr '\0' ' ' < "/proc/$_p/cmdline" 2>/dev/null | grep -qF -- "$C" && kill "$_p" 2>/dev/null
    done
    sleep 1
    openvpn --config "$C" --daemon prov-overlay --writepid /run/prov-ovpn-client.pid --log-append "$P/client.log"
  fi
}
client_log() {
  { journalctl -u openvpn-client@prov-overlay -u openvpn@prov-overlay --since "@$1" -o cat --no-pager 2>/dev/null
    tail -n 200 "$P/client.log" 2>/dev/null; }
}
wait_up() {
  i=0
  while [ "$i" -lt 45 ]; do
    if ip -o -4 addr show 2>/dev/null | grep -q " $IP/" && client_log "$1" | grep -q 'Initialization Sequence Completed'; then
      return 0
    fi
    sleep 1
    i=$((i+1))
  done
  return 1
}`, overlayIP)

	check, fallback := overlay.PQGroupsGuard(versionMin == "1.3" && containsMLKEM(groups))
	c.Apply = fmt.Sprintf(`set -u
D=%[1]s
%[2]s
%[3]stouch "$D/touched"
awk -v vmin='%[4]s' -v groups='%[5]s' '
  /^tls-version-min /{print "tls-version-min " vmin; next}
  /^tls-groups /{print "tls-groups " groups; next}
  {print}' "$C" > "$C.pq-new" && cat "$C.pq-new" > "$C" && rm -f "$C.pq-new"
%[6]ssync_units
T0=$(date +%%s)
restart_client || { echo PQC_OVPN_RESTART_FAILED; exit 1; }
if ! wait_up "$T0"; then
  echo PQC_OVPN_NO_TUNNEL
  client_log "$T0" | tail -n 15
  exit 1
fi
echo "PQC_OVPN_GROUP=$(client_log "$T0" | sed -n 's/.*peer temporary key: [0-9]* bits \([A-Za-z0-9]*\).*/\1/p' | tail -1)"
cp "$C" "$P/client.ovpn.active"
echo PQC_OVPN_OK`, c.dir(), common, check, versionMin, groups, fallback("$C"))

	c.Revert = fmt.Sprintf(`D=%[1]s
%[2]s
# Nothing to undo if the apply stopped before touching anything (a refused
# require); restarting the client for nothing would be an outage of its own.
[ -f "$D/touched" ] || { echo PQC_OVPN_UNTOUCHED; exit 0; }
cat "$D/client.ovpn.bak" > "$C"
sync_units
T0=$(date +%%s)
restart_client
if wait_up "$T0"; then cp "$C" "$P/client.ovpn.active"; echo PQC_OVPN_RESTORED; else echo PQC_OVPN_RESTORE_NO_TUNNEL; fi`, c.dir(), common)
	return backup, c, nil
}

func containsMLKEM(groups string) bool { return strings.Contains(groups, "MLKEM") }
