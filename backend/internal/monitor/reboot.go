package monitor

import (
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/kforbus3/provenance/backend/internal/models"
	"github.com/kforbus3/provenance/backend/internal/sshgw"
	"github.com/kforbus3/provenance/backend/internal/store"
)

// rebootTTL bounds how often the reboot check runs.
//
// Its own cadence and its own timestamp, never the inventory gate: a reboot is
// needed the moment an upgrade finishes -- typically by a scheduled playbook --
// and the inventory gate's timestamp is already fresh on every host when this
// ships, so a check folded into it would not run for up to an hour after the
// upgrade (see containersTTL for the time that mistake hid a whole feature).
const rebootTTL = 15 * time.Minute

func rebootStale(inv *models.HostInventory) bool {
	return inv == nil || inv.RebootCheckedAt == nil || time.Since(*inv.RebootCheckedAt) > rebootTTL
}

// rebootScript asks the host three independent questions, because no single
// one is reliable everywhere:
//
//   - /var/run/reboot-required: written by Debian/Ubuntu package hooks
//     (update-notifier, unattended-upgrades) with the packages that asked for it
//     in reboot-required.pkgs. Plain Debian without those packages never writes
//     it, so its absence proves nothing.
//   - the newest kernel in /boot against the running one: true on any distro
//     with kernels in /boot. A Proxmox host may PIN an older kernel on purpose
//     (proxmox-boot-tool kernel pin); the pin is then the kernel it should run.
//   - needs-restarting -r (dnf-utils): RHEL's verdict, which also covers glibc
//     and systemd.
//
// The mtimes date the pending change. DONE marks a complete answer, so a device
// without a POSIX shell (RouterOS) is never recorded as "no reboot needed".
const rebootScript = `
if [ -f /var/run/reboot-required ]; then
  printf 'FLAG|%s|%s\n' "$(stat -c %Y /var/run/reboot-required 2>/dev/null)" \
    "$(tr '\n' ' ' < /var/run/reboot-required.pkgs 2>/dev/null | cut -c1-400)"
fi
newest=$(ls -1 /boot/vmlinuz-* 2>/dev/null | sed 's|^/boot/vmlinuz-||' | grep -v -e rescue -e '\.old$' | sort -V | tail -n 1)
pin=""
for f in /etc/kernel/next-boot-pin /etc/kernel/proxmox-boot-pin; do
  if [ -z "$pin" ] && [ -s "$f" ]; then pin=$(head -n 1 "$f" | tr -d ' \r'); fi
done
if [ -n "$newest" ]; then
  printf 'KERNEL|%s|%s|%s|%s\n' "$(uname -r)" "$newest" "$(stat -c %Y "/boot/vmlinuz-$newest" 2>/dev/null)" "$pin"
fi
if command -v needs-restarting >/dev/null 2>&1; then
  needs-restarting -r >/dev/null 2>&1
  printf 'NR|%s\n' "$?"
fi
echo DONE`

// collectReboot runs rebootScript. ok is false when the host did not give a
// complete answer, in which case nothing is recorded.
func collectReboot(conn *sshgw.Conn) (store.RebootCheck, bool) {
	out, err := runCmd(conn, rebootScript)
	if err != nil && !strings.Contains(out, "DONE") {
		return store.RebootCheck{}, false
	}
	return parseReboot(out, time.Now())
}

// parseReboot turns rebootScript's output into a check. See rebootScript for
// what each line means.
func parseReboot(out string, now time.Time) (store.RebootCheck, bool) {
	c := store.RebootCheck{CheckedAt: now}
	var reasons []string
	var since *time.Time
	earliest := func(sec string) {
		n, err := strconv.ParseInt(strings.TrimSpace(sec), 10, 64)
		if err != nil || n <= 0 {
			return
		}
		t := time.Unix(n, 0).UTC()
		if t.After(now) {
			return
		}
		if since == nil || t.Before(*since) {
			since = &t
		}
	}
	done := false
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		f := strings.Split(line, "|")
		switch {
		case line == "DONE":
			done = true
		case f[0] == "FLAG" && len(f) >= 3:
			c.Required = true
			earliest(f[1])
			if pkgs := strings.Join(strings.Fields(f[2]), ", "); pkgs != "" {
				reasons = append(reasons, "requested by "+pkgs)
			} else {
				reasons = append(reasons, "requested by the package manager")
			}
		case f[0] == "KERNEL" && len(f) >= 5:
			running, newest, pin := strings.TrimSpace(f[1]), strings.TrimSpace(f[2]), strings.TrimSpace(f[4])
			c.NewestKernel = newest
			want := newest
			if pin != "" {
				want = pin
			}
			// Only an installed kernel NEWER than the running one is pending: a host
			// booted into a kernel built elsewhere, or one newer than anything left
			// in /boot, is not waiting for anything.
			if running != "" && want != "" && running != want && versionLess(running, want) {
				c.Required = true
				if pin != "" {
					reasons = append(reasons, "kernel "+want+" is pinned, running "+running)
				} else {
					reasons = append(reasons, "kernel "+want+" installed, running "+running)
					earliest(f[3])
				}
			}
		case f[0] == "NR" && len(f) >= 2:
			if strings.TrimSpace(f[1]) == "1" {
				c.Required = true
				reasons = append(reasons, "needs-restarting reports core libraries updated since boot")
			}
		}
	}
	if !done {
		return store.RebootCheck{}, false
	}
	if c.Required {
		c.Reason = strings.Join(dedupe(reasons), "; ")
		c.Since = since
	}
	return c, true
}

// versionLess orders version strings the way `sort -V` does for kernels:
// runs of digits compare numerically, everything else byte-wise.
// "6.12.48+deb13-amd64" < "6.12.57+deb13-amd64" < "6.12.100+deb13-amd64".
func versionLess(a, b string) bool {
	for a != "" && b != "" {
		ad, bd := unicode.IsDigit(rune(a[0])), unicode.IsDigit(rune(b[0]))
		if ad && bd {
			ai, bi := 0, 0
			for ai < len(a) && unicode.IsDigit(rune(a[ai])) {
				ai++
			}
			for bi < len(b) && unicode.IsDigit(rune(b[bi])) {
				bi++
			}
			an, bn := strings.TrimLeft(a[:ai], "0"), strings.TrimLeft(b[:bi], "0")
			if len(an) != len(bn) {
				return len(an) < len(bn)
			}
			if an != bn {
				return an < bn
			}
			a, b = a[ai:], b[bi:]
			continue
		}
		if a[0] != b[0] {
			return a[0] < b[0]
		}
		a, b = a[1:], b[1:]
	}
	return len(a) < len(b)
}
