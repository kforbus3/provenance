package pqc

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/kforbus3/provenance/backend/internal/cryptoprofile"
)

// These tests run the host-side scripts against REAL OpenSSH builds in throwaway
// containers: Debian 13 (OpenSSH 10.0, ML-KEM) and Debian 12 (OpenSSH 9.2, no
// ML-KEM). A script that edits sshd's config is only proved by sshd: whether the
// directive validates, whether `sshd -T` agrees, whether another file overrides it.
// String checks on the script cannot answer any of those.
//
// Opt-in (they pull images and install packages): PROV_PQC_DOCKER_TEST=1.

type box struct {
	t    *testing.T
	name string
}

func needDocker(t *testing.T) {
	t.Helper()
	if os.Getenv("PROV_PQC_DOCKER_TEST") == "" {
		t.Skip("set PROV_PQC_DOCKER_TEST=1 to run the host-script tests against real OpenSSH in Docker")
	}
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker not available")
	}
}

// testImage builds (once; Docker caches it) a small image on base with the real
// packages the scripts drive: OpenSSH, WireGuard tools, iproute2, ping. Installing
// them per container made every test spend minutes in apt.
func testImage(t *testing.T, base string) string {
	t.Helper()
	tag := "prov-pqc-test:" + strings.ReplaceAll(base, ":", "-")
	df := "FROM " + base + "\nRUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq " +
		"openssh-server openssh-client wireguard-tools iproute2 iputils-ping procps >/dev/null && " +
		"rm -rf /var/lib/apt/lists/* && mkdir -p /run/sshd && ssh-keygen -A\n"
	cmd := exec.Command("docker", "build", "-q", "-t", tag, "-")
	cmd.Stdin = strings.NewReader(df)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build %s: %v: %s", tag, err, out)
	}
	return tag
}

// startBox starts a container running a real sshd (in the background, the way the
// test fabric runs it) with wireguard-tools available.
func startBox(t *testing.T, base string) *box {
	t.Helper()
	image := testImage(t, base)
	name := fmt.Sprintf("prov-pqc-test-%d", time.Now().UnixNano())
	run := exec.Command("docker", "run", "-d", "--rm", "--name", name, image, "sh", "-c",
		"/usr/sbin/sshd && touch /ready && sleep infinity")
	if out, err := run.CombinedOutput(); err != nil {
		t.Fatalf("docker run: %v: %s", err, out)
	}
	b := &box{t: t, name: name}
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", name).Run() })
	deadline := time.Now().Add(4 * time.Minute)
	for time.Now().Before(deadline) {
		if _, err := b.try("test -f /ready"); err == nil {
			return b
		}
		time.Sleep(2 * time.Second)
	}
	t.Fatalf("%s never became ready", image)
	return nil
}

func (b *box) try(script string) (string, error) {
	cmd := exec.Command("docker", "exec", "-i", b.name, "sh", "-s")
	cmd.Stdin = strings.NewReader(script)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	err := cmd.Run()
	return out.String(), err
}

func (b *box) sh(script string) string {
	b.t.Helper()
	out, err := b.try(script)
	if err != nil {
		b.t.Fatalf("script failed: %v\n%s", err, out)
	}
	return out
}

func (b *box) effectiveKex() string {
	b.t.Helper()
	return strings.TrimSpace(b.sh(`/usr/sbin/sshd -T | awk '$1=="kexalgorithms"{print $2}'`))
}

// stageAndWait stages an sshd change and waits for it to leave "running".
func stageAndWait(t *testing.T, b *box, token string, mode cryptoprofile.PQCMode, window time.Duration) Status {
	t.Helper()
	backup, c := SSHDChange(token, mode, window)
	if out := b.sh(backup); !strings.Contains(out, "PQC_BACKED_UP") {
		t.Fatalf("backup: %s", out)
	}
	stage, err := StageScript(c)
	if err != nil {
		t.Fatal(err)
	}
	if out := b.sh(stage); !strings.Contains(out, "PQC_STAGED") {
		t.Fatalf("stage: %s", out)
	}
	return waitState(t, b, token, StateRunning)
}

func waitState(t *testing.T, b *box, token, leave string) Status {
	t.Helper()
	ss, _ := StatusScript(token)
	deadline := time.Now().Add(90 * time.Second)
	for {
		st := ParseStatus(b.sh(ss))
		// "failed" is transient: the revert is still running.
		if st.State != leave && st.State != "missing" && st.State != StateFailed {
			return st
		}
		if time.Now().After(deadline) {
			t.Fatalf("change %s stuck in %q", token, st.State)
		}
		time.Sleep(500 * time.Millisecond)
	}
}

func commit(t *testing.T, b *box, token string) string {
	t.Helper()
	cs, _ := CommitScript(token)
	return ParseStatus(b.sh(cs)).State
}

func TestDockerSSHDRequireOnDebian13(t *testing.T) {
	needDocker(t)
	b := startBox(t, "debian:13")
	before := b.effectiveKex()
	if !strings.HasPrefix(before, cryptoprofile.KexMLKEM768X25519) {
		t.Fatalf("Debian 13's sshd no longer defaults to ML-KEM first (%s); the docs say it does", before)
	}

	st := stageAndWait(t, b, "t-require-1", cryptoprofile.PQCRequire, 2*time.Minute)
	if st.State != StateApplied {
		t.Fatalf("require did not apply: %s\n%s", st.State, st.ApplyLog)
	}
	want := "mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com"
	if got := b.effectiveKex(); got != want {
		t.Fatalf("effective kex after require = %s, want %s", got, want)
	}
	if got := commit(t, b, "t-require-1"); got != StateCommitted {
		t.Fatalf("commit ended in %q", got)
	}
	time.Sleep(2 * time.Second)
	if got := b.effectiveKex(); got != want {
		t.Fatalf("committed change did not stay: %s", got)
	}

	// Back to off: the drop-in goes and the distribution default returns.
	st = stageAndWait(t, b, "t-off-0001", cryptoprofile.PQCOff, 2*time.Minute)
	if st.State != StateApplied {
		t.Fatalf("off did not apply: %s\n%s", st.State, st.ApplyLog)
	}
	commit(t, b, "t-off-0001")
	if got := b.effectiveKex(); got != before {
		t.Fatalf("off left %s, want the default %s", got, before)
	}
	if out, _ := b.try("test -e " + DropIn); out != "" || b.sh("ls /etc/ssh/sshd_config.d/") != "" {
		t.Errorf("off left files behind in sshd_config.d")
	}
}

// The failure the commit window exists for: nobody confirms, so the host undoes
// the change by itself and sshd is back to exactly what it was.
func TestDockerUnconfirmedChangeRevertsItself(t *testing.T) {
	needDocker(t)
	b := startBox(t, "debian:13")
	before := b.effectiveKex()
	cfgBefore := b.sh("sha256sum /etc/ssh/sshd_config")

	st := stageAndWait(t, b, "t-timeout-1", cryptoprofile.PQCRequire, 12*time.Second)
	if st.State != StateApplied {
		t.Fatalf("did not apply: %s %s", st.State, st.ApplyLog)
	}
	if b.effectiveKex() == before {
		t.Fatal("the change never took effect, so a revert would prove nothing")
	}
	st = waitState(t, b, "t-timeout-1", StateApplied)
	if st.State != StateReverted {
		t.Fatalf("unconfirmed change ended in %q, want reverted", st.State)
	}
	if got := b.effectiveKex(); got != before {
		t.Fatalf("after revert effective kex = %s, want %s", got, before)
	}
	if b.sh("sha256sum /etc/ssh/sshd_config") != cfgBefore {
		t.Error("revert did not restore sshd_config byte for byte")
	}
	if _, err := b.try("test -e " + DropIn); err == nil {
		t.Error("revert left the drop-in behind")
	}
	// A commit that arrives after the revert must say so, not report success.
	if got := commit(t, b, "t-timeout-1"); got != StateReverted {
		t.Errorf("late commit reported %q", got)
	}
}

// Another drop-in read first (first match wins) makes ours inert. The apply must
// notice from sshd's own effective config, name the file, and leave sshd as it was.
func TestDockerOverriddenDirectiveIsDetectedAndReverted(t *testing.T) {
	needDocker(t)
	b := startBox(t, "debian:13")
	b.sh(`printf 'KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256\n' > /etc/ssh/sshd_config.d/00-hardening.conf && pkill -HUP -x sshd`)
	time.Sleep(time.Second)
	before := b.effectiveKex()

	st := stageAndWait(t, b, "t-override-1", cryptoprofile.PQCRequire, 2*time.Minute)
	if st.State != StateReverted {
		t.Fatalf("an overridden directive ended in %q, want reverted\n%s", st.State, st.ApplyLog)
	}
	if !strings.Contains(st.ApplyLog, "PQC_SSHD_OVERRIDDEN") || !strings.Contains(st.ApplyLog, "00-hardening.conf") {
		t.Errorf("apply did not name the overriding file:\n%s", st.ApplyLog)
	}
	if got := b.effectiveKex(); got != before {
		t.Errorf("effective kex changed to %s", got)
	}
}

// A hardening baseline read AFTER ours that left ML-KEM out: prefer puts the hybrids
// in front of exactly that list instead of replacing it.
func TestDockerPreferKeepsANarrowedBaseline(t *testing.T) {
	needDocker(t)
	b := startBox(t, "debian:13")
	b.sh(`printf 'KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256\n' > /etc/ssh/sshd_config.d/50-hardening.conf && pkill -HUP -x sshd`)
	time.Sleep(time.Second)

	st := stageAndWait(t, b, "t-prefer-1", cryptoprofile.PQCPrefer, 2*time.Minute)
	if st.State != StateApplied {
		t.Fatalf("prefer did not apply: %s\n%s", st.State, st.ApplyLog)
	}
	want := "mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,curve25519-sha256,ecdh-sha2-nistp256"
	if got := b.effectiveKex(); got != want {
		t.Fatalf("prefer over a narrowed baseline = %s, want %s", got, want)
	}
	commit(t, b, "t-prefer-1")

	// On a stock host prefer has nothing to do and writes nothing.
	b2 := startBox(t, "debian:13")
	st = stageAndWait(t, b2, "t-prefer-2", cryptoprofile.PQCPrefer, 2*time.Minute)
	if st.State != StateApplied || !strings.Contains(st.ApplyLog, "PQC_SSHD_DEFAULT_OFFERS") {
		t.Fatalf("stock host: %s\n%s", st.State, st.ApplyLog)
	}
	if _, err := b2.try("test -e " + DropIn); err == nil {
		t.Error("prefer wrote a drop-in on a host whose default already offers ML-KEM")
	}
}

// A host with no Include of sshd_config.d: the directive must go at the TOP of
// sshd_config (first match wins), and off must take it out again.
func TestDockerNoIncludeHostGetsATopBlock(t *testing.T) {
	needDocker(t)
	b := startBox(t, "debian:13")
	b.sh(`sed -i '/^Include/d' /etc/ssh/sshd_config && printf 'Match User nobody\n  PasswordAuthentication no\n' >> /etc/ssh/sshd_config && pkill -HUP -x sshd`)

	st := stageAndWait(t, b, "t-noinc-1", cryptoprofile.PQCRequire, 2*time.Minute)
	if st.State != StateApplied {
		t.Fatalf("require without Include did not apply: %s\n%s", st.State, st.ApplyLog)
	}
	if first := strings.TrimSpace(b.sh("head -1 /etc/ssh/sshd_config")); first != "# BEGIN prov-pqc" {
		t.Fatalf("block not at the top: %q", first)
	}
	commit(t, b, "t-noinc-1")
	st = stageAndWait(t, b, "t-noinc-off", cryptoprofile.PQCOff, 2*time.Minute)
	commit(t, b, "t-noinc-off")
	if strings.Contains(b.sh("cat /etc/ssh/sshd_config"), "prov-pqc") {
		t.Error("off left the block in sshd_config")
	}
}

// OpenSSH 9.2 has no ML-KEM: require is refused on the host, nothing changes.
func TestDockerRequireRefusedOnDebian12(t *testing.T) {
	needDocker(t)
	b := startBox(t, "debian:12")
	before := b.effectiveKex()
	probe := ParseProbe(b.sh(ProbeScript("wgprov")))
	if probe.MLKEMCapable() || !probe.OK {
		t.Fatalf("probe says Debian 12 is ML-KEM capable: %+v", probe)
	}
	st := stageAndWait(t, b, "t-deb12-1", cryptoprofile.PQCRequire, 2*time.Minute)
	if st.State != StateReverted || !strings.Contains(st.ApplyLog, "PQC_UNSUPPORTED") {
		t.Fatalf("require on OpenSSH 9.2 ended %q:\n%s", st.State, st.ApplyLog)
	}
	if got := b.effectiveKex(); got != before {
		t.Errorf("refused change still altered sshd: %s", got)
	}
}
