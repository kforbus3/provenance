// Package pqc applies Provenance's post-quantum key-exchange policy to managed
// hosts and reports how far the fleet has got.
//
// Every change it makes to a host goes through one mechanism, commit-confirm,
// because every change it makes is to the path Provenance reaches the host by: the
// host's sshd, or the overlay tunnel its SSH sessions travel through. A mistake in
// either does not fail loudly, it makes the host unreachable -- and an unreachable
// host cannot be told to undo it. So a change is staged on the host together with
// its own undo, and the host undoes it by itself unless Provenance proves, from a
// NEW connection, that the host is still reachable the way the change intended,
// and then says so. Losing the connection half way, a backend crash, an sshd that
// rejects the config: each ends with the host back where it was.
package pqc

import (
	"fmt"
	"regexp"
	"strings"
	"time"
)

// stateDir holds every staged change on a host (and on the jump host), one
// directory per change.
const stateDir = "/var/lib/prov/pqc"

// Change states the runner writes to <dir>/state.
const (
	StateRunning   = "running"   // apply.sh still running
	StateApplied   = "applied"   // apply.sh succeeded; waiting to be committed
	StateFailed    = "failed"    // apply.sh failed; revert.sh is running
	StateReverted  = "reverted"  // revert.sh ran (after a failure, a timeout, or a request)
	StateCommitted = "committed" // committed in time; the change stays
)

var tokenRe = regexp.MustCompile(`^[a-z0-9-]{8,64}$`)

// Change is one host-side change and its undo.
type Change struct {
	// Token names the change on the host. It is interpolated into paths and unit
	// names, so it is validated, not trusted.
	Token string
	// Apply makes the change. It runs as root, detached from the SSH session, and
	// must exit non-zero if the change did not take. What it prints is kept in
	// apply.log for the status read.
	Apply string
	// Revert restores exactly what Apply replaced. It runs when Apply fails, when
	// the window passes without a commit, or when asked to.
	Revert string
	// Window is how long the change waits to be committed before reverting itself.
	Window time.Duration
}

func (c Change) dir() string { return stateDir + "/" + c.Token }

func (c Change) validate() error {
	if !tokenRe.MatchString(c.Token) {
		return fmt.Errorf("invalid change token %q", c.Token)
	}
	if c.Window < 10*time.Second || c.Window > 30*time.Minute {
		return fmt.Errorf("commit window %s out of range", c.Window)
	}
	return nil
}

// StageScript writes the change and its undo to the host and starts the runner,
// detached, then returns. Run it with privilege over the session Provenance already
// holds; it prints PQC_STAGED when the runner is launched.
//
// Detached is the whole point. The apply may take down the tunnel this very session
// travels through (a WireGuard key change does, for a moment), and a script running
// in the session would die with it, half way, with nobody left to undo it. Under
// systemd the runner is a transient unit, outside the SSH session's cgroup, so
// neither a closed session nor logind's KillUserProcesses can take it. Elsewhere
// (containers, non-systemd hosts) it is setsid + nohup.
func StageScript(c Change) (string, error) {
	if err := c.validate(); err != nil {
		return "", err
	}
	secs := int(c.Window / time.Second)
	return fmt.Sprintf(`set -e
D=%[1]s
mkdir -p "$D"
chmod 700 %[2]s "$D"
cat > "$D/apply.sh" <<'PQCEOF'
%[3]s
PQCEOF
cat > "$D/revert.sh" <<'PQCEOF'
%[4]s
PQCEOF
cat > "$D/run.sh" <<'PQCEOF'
#!/bin/sh
# Provenance post-quantum change runner. Applies, waits up to %[5]d s for Provenance
# to confirm the host is still reachable, and undoes the change if it does not.
D=%[1]s
echo %[6]s > "$D/state"
if sh "$D/apply.sh" > "$D/apply.log" 2>&1; then
  echo %[7]s > "$D/state"
else
  echo %[8]s > "$D/state"
  sh "$D/revert.sh" > "$D/revert.log" 2>&1
  echo %[9]s > "$D/state"
  exit 0
fi
i=0
while [ "$i" -lt %[5]d ]; do
  if [ -f "$D/commit" ]; then echo %[10]s > "$D/state"; exit 0; fi
  [ -f "$D/revert-now" ] && break
  sleep 1
  i=$((i+1))
done
# One last look: a commit that landed during the final sleep still counts.
if [ -f "$D/commit" ] && [ ! -f "$D/revert-now" ]; then echo %[10]s > "$D/state"; exit 0; fi
sh "$D/revert.sh" > "$D/revert.log" 2>&1
echo %[9]s > "$D/state"
PQCEOF
chmod 700 "$D/apply.sh" "$D/revert.sh" "$D/run.sh"
rm -f "$D/commit" "$D/revert-now" "$D/state"
if [ -d /run/systemd/system ] && command -v systemd-run >/dev/null 2>&1 \
   && systemd-run --quiet --collect --unit="prov-pqc-%[11]s" /bin/sh "$D/run.sh" >/dev/null 2>&1; then
  :
else
  setsid nohup /bin/sh "$D/run.sh" </dev/null >/dev/null 2>&1 &
fi
# Do not return until the runner has started: a status read that found no state
# file could not tell "not started yet" from "never will".
i=0
while [ ! -f "$D/state" ] && [ "$i" -lt 50 ]; do sleep 0.1 2>/dev/null || sleep 1; i=$((i+1)); done
[ -f "$D/state" ] || { echo PQC_STAGE_FAILED; exit 1; }
echo PQC_STAGED`,
		c.dir(), stateDir, strings.TrimRight(c.Apply, "\n"), strings.TrimRight(c.Revert, "\n"), secs,
		StateRunning, StateApplied, StateFailed, StateReverted, StateCommitted, c.Token), nil
}

// StatusScript prints the change's state and the tail of what apply and revert
// said, between markers ParseStatus reads.
func StatusScript(token string) (string, error) {
	if !tokenRe.MatchString(token) {
		return "", fmt.Errorf("invalid change token %q", token)
	}
	return fmt.Sprintf(`D=%s/%s
echo "PQC_STATE=$(cat "$D/state" 2>/dev/null || echo missing)"
echo PQC_APPLY_LOG_BEGIN
tail -n 40 "$D/apply.log" 2>/dev/null
echo PQC_APPLY_LOG_END
echo PQC_REVERT_LOG_BEGIN
tail -n 20 "$D/revert.log" 2>/dev/null
echo PQC_REVERT_LOG_END`, stateDir, token), nil
}

// CommitScript confirms a change. It only commits a change that is still waiting
// (applied); it prints the state it ended in, so a commit that arrived after the
// runner gave up is reported as the revert it was, not as success.
func CommitScript(token string) (string, error) {
	if !tokenRe.MatchString(token) {
		return "", fmt.Errorf("invalid change token %q", token)
	}
	return fmt.Sprintf(`D=%s/%s
S=$(cat "$D/state" 2>/dev/null || echo missing)
if [ "$S" = %s ]; then
  touch "$D/commit"
  i=0
  while [ "$i" -lt 30 ]; do
    S=$(cat "$D/state" 2>/dev/null || echo missing)
    [ "$S" = %s ] && break
    [ "$S" = %s ] && break
    sleep 0.2 2>/dev/null || sleep 1
    i=$((i+1))
  done
fi
echo "PQC_STATE=$S"`, stateDir, token, StateApplied, StateCommitted, StateReverted), nil
}

// RevertNowScript asks a waiting change to undo itself now, and waits for it to.
func RevertNowScript(token string) (string, error) {
	if !tokenRe.MatchString(token) {
		return "", fmt.Errorf("invalid change token %q", token)
	}
	return fmt.Sprintf(`D=%s/%s
touch "$D/revert-now"
i=0
while [ "$i" -lt 150 ]; do
  S=$(cat "$D/state" 2>/dev/null || echo missing)
  case "$S" in %s|%s|missing) break;; esac
  sleep 0.2 2>/dev/null || sleep 1
  i=$((i+1))
done
echo "PQC_STATE=$(cat "$D/state" 2>/dev/null || echo missing)"`, stateDir, token, StateReverted, StateCommitted), nil
}

// CleanupScript removes a finished change's directory. Old ones are harmless but
// they hold the previous config, which is no business of anyone's once committed.
func CleanupScript(token string) (string, error) {
	if !tokenRe.MatchString(token) {
		return "", fmt.Errorf("invalid change token %q", token)
	}
	return fmt.Sprintf(`D=%s/%s
case "$(cat "$D/state" 2>/dev/null)" in %s|%s) rm -rf "$D";; esac
echo PQC_CLEANED`, stateDir, token, StateCommitted, StateReverted), nil
}

// Status is a parsed StatusScript.
type Status struct {
	State     string
	ApplyLog  string
	RevertLog string
}

// ParseStatus reads StatusScript (or CommitScript / RevertNowScript) output.
func ParseStatus(out string) Status {
	var st Status
	var cur *strings.Builder
	var applyB, revertB strings.Builder
	for _, line := range strings.Split(out, "\n") {
		t := strings.TrimRight(line, "\r")
		switch {
		case strings.HasPrefix(t, "PQC_STATE="):
			st.State = strings.TrimSpace(strings.TrimPrefix(t, "PQC_STATE="))
		case t == "PQC_APPLY_LOG_BEGIN":
			cur = &applyB
		case t == "PQC_REVERT_LOG_BEGIN":
			cur = &revertB
		case t == "PQC_APPLY_LOG_END" || t == "PQC_REVERT_LOG_END":
			cur = nil
		default:
			if cur != nil {
				cur.WriteString(t)
				cur.WriteByte('\n')
			}
		}
	}
	st.ApplyLog = applyB.String()
	st.RevertLog = revertB.String()
	return st
}

// Marker returns the value of a KEY=value line in out ("" if absent).
func Marker(out, key string) string {
	for _, line := range strings.Split(out, "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), key+"="); ok {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// HasMarker reports whether out contains a line that is exactly marker, or starts
// with marker followed by '='.
func HasMarker(out, marker string) bool {
	for _, line := range strings.Split(out, "\n") {
		t := strings.TrimSpace(line)
		if t == marker || strings.HasPrefix(t, marker+"=") {
			return true
		}
	}
	return false
}
