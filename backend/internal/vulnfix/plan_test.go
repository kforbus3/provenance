package vulnfix

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/kforbus3/provenance/backend/internal/models"
)

// ai's pending updates on 2026-12-09 (apt list --upgradable), as the monitor
// stores them.
func aiPending() []models.PendingUpdate {
	rows := [][2]string{
		{"ffmpeg", "7:7.1.6-0+deb13u1"}, {"libavcodec61", "7:7.1.6-0+deb13u1"},
		{"libavformat61", "7:7.1.6-0+deb13u1"}, {"libcpupower1", "6.12.121-1"},
		{"linux-cpupower", "6.12.121-1"}, {"linux-headers-amd64", "6.12.121-1"},
		{"linux-image-amd64", "6.12.121-1"}, {"linux-libc-dev", "6.12.121-1"},
		{"wpasupplicant", "2:2.10-24+deb13u1"},
	}
	out := make([]models.PendingUpdate, 0, len(rows))
	for _, r := range rows {
		out = append(out, models.PendingUpdate{Package: r[0], NewVersion: r[1], Security: true})
	}
	return out
}

func aiHost(extra ...models.PendingUpdate) *models.Host {
	checked := time.Now()
	return &models.Host{ID: uuid.New(), Hostname: "ai", Inventory: &models.HostInventory{
		OSName: "Debian GNU/Linux 13", KernelVersion: "6.12.118+deb13-amd64",
		UpdatePackages: append(aiPending(), extra...), UpdatesCheckedAt: &checked,
		ObsoletePackages: []string{"libfoo1"},
	}}
}

func finding(cve, pkg, src, installed, fixed, sev string) models.VulnFinding {
	return models.VulnFinding{CVE: cve, Package: pkg, SourcePackage: src, InstalledVersion: installed,
		FixedVersion: fixed, Severity: sev}
}

func pkgNames(p Plan) map[string]Package {
	m := map[string]Package{}
	for _, pk := range p.Packages {
		m[pk.Name] = pk
	}
	return m
}

func TestAPlanCountsWhatThePendingUpdatesActuallyFix(t *testing.T) {
	findings := []models.VulnFinding{
		// A kernel CVE filed under the cpupower helper, at the helper's version.
		finding("CVE-A", "libcpupower1", "linux", "6.12.118-1", "6.12.120-1", "Critical"),
		// An ffmpeg CVE in two binaries of one source: one CVE, two packages.
		finding("CVE-B", "libavcodec61", "ffmpeg", "7:7.1.5-0+deb13u1", "7:7.1.6-0+deb13u1", "High"),
		finding("CVE-B", "libavformat61", "ffmpeg", "7:7.1.5-0+deb13u1", "7:7.1.6-0+deb13u1", "High"),
		// Pending, but the pending build is older than the fix: not fixed by updating.
		finding("CVE-C", "libavcodec61", "ffmpeg", "7:7.1.5-0+deb13u1", "7:7.1.7-0+deb13u1", "Medium"),
		// Nothing pending at all.
		finding("CVE-D", "openssl", "openssl", "3.5.1-1", "3.5.4-1", "High"),
		// No repository offers it.
		finding("CVE-E", "libfoo1", "foo", "1.0-1", "1.1-1", "Low"),
		// No fix upstream: not "fixable", not counted.
		finding("CVE-F", "bash", "bash", "5.2-1", "", "Low"),
		// One package fixed, another not: the CVE is still there afterwards.
		finding("CVE-G", "libavcodec61", "ffmpeg", "7:7.1.5-0+deb13u1", "7:7.1.6-0+deb13u1", "High"),
		finding("CVE-G", "openssl", "openssl", "3.5.1-1", "3.5.4-1", "High"),
	}
	p := Build(models.VulnScan{ID: uuid.New()}, aiHost(), findings)
	if p.Fixable != 6 || p.FixedByUpdates != 2 || p.KernelCVEs != 1 || p.NotOffered != 3 || p.Orphaned != 1 {
		t.Fatalf("counts: fixable=%d fixed=%d kernel=%d notOffered=%d orphaned=%d",
			p.Fixable, p.FixedByUpdates, p.KernelCVEs, p.NotOffered, p.Orphaned)
	}
	got := pkgNames(p)
	img, ok := got["linux-image-amd64"]
	if !ok || !img.Kernel || img.CVEs != 1 || img.Critical != 1 {
		t.Fatalf("the kernel CVE must be attributed to the kernel image: %+v", got)
	}
	if _, ok := got["libcpupower1"]; !ok {
		t.Fatal("the helper the scanner filed the kernel CVE under must be updated too, or the finding stays")
	}
	if h, ok := got["linux-headers-amd64"]; !ok || h.Companion == "" {
		t.Fatal("a new kernel must bring its headers, or DKMS modules are not rebuilt for it")
	}
	for _, n := range []string{"libavcodec61", "libavformat61"} {
		if got[n].CVEs != 1 || got[n].High != 1 {
			t.Fatalf("%s: %+v", n, got[n])
		}
	}
	for _, n := range []string{"wpasupplicant", "ffmpeg", "linux-libc-dev", "openssl"} {
		if _, ok := got[n]; ok {
			t.Fatalf("%s fixes none of these findings and must not be installed by the plan", n)
		}
	}
	if !p.RebootAfter || p.PackageManager != "apt" || p.Note != "" {
		t.Fatalf("plan: rebootAfter=%v pm=%q note=%q", p.RebootAfter, p.PackageManager, p.Note)
	}
	for _, want := range []string{"apt-get install -y --only-upgrade", "linux-image-amd64", "linux-headers-amd64",
		"libcpupower1", "libavcodec61", "apt-mark showhold", "sudo -n"} {
		if !strings.Contains(p.Command, want) {
			t.Fatalf("command lacks %q:\n%s", want, p.Command)
		}
	}
	if strings.Contains(p.Command, "wpasupplicant") {
		t.Fatal("the command installs a package the plan does not list")
	}
}

// A package name is host-reported data going into a root shell on that host.
func TestAHostilePackageNameNeverReachesTheCommand(t *testing.T) {
	evil := models.PendingUpdate{Package: "libx1;reboot", NewVersion: "2.0-1", Security: true}
	h := aiHost(evil)
	p := Build(models.VulnScan{}, h, []models.VulnFinding{
		finding("CVE-X", "libx1;reboot", "x", "1.0-1", "2.0-1", "High"),
		finding("CVE-B", "libavcodec61", "ffmpeg", "7:7.1.5-0+deb13u1", "7:7.1.6-0+deb13u1", "High"),
	})
	if strings.Contains(p.Command, "reboot") && strings.Contains(p.Command, "libx1") {
		t.Fatalf("a hostile name reached the command:\n%s", p.Command)
	}
	if !strings.Contains(p.Command, "libavcodec61") {
		t.Fatal("the valid package was dropped along with the hostile one")
	}
	for _, bad := range []string{"$(id)", "a b", "../x", "-o", "x`y`", "UPPER"} {
		if validName("apt", bad) {
			t.Errorf("apt accepted %q", bad)
		}
	}
	if !validName("dnf", "kernel-core.x86_64") || !validName("apt", "libstdc++6:amd64") {
		t.Error("a real package name was refused")
	}
}

func TestAnUnknownOSGetsAPlanButNoCommand(t *testing.T) {
	h := aiHost()
	h.Inventory.OSName = "Plan 9"
	p := Build(models.VulnScan{}, h, []models.VulnFinding{
		finding("CVE-B", "libavcodec61", "ffmpeg", "7:7.1.5-0+deb13u1", "7:7.1.6-0+deb13u1", "High"),
	})
	if p.Command != "" || p.Note == "" || p.FixedByUpdates != 1 {
		t.Fatalf("plan = %+v", p)
	}
	p = Build(models.VulnScan{}, aiHost(), nil)
	if p.Command != "" || !strings.Contains(p.Note, "No pending update") || len(p.Packages) != 0 {
		t.Fatalf("empty plan = %+v", p)
	}
}

func TestARHELKernelUpdateIsFoundUnderItsArch(t *testing.T) {
	checked := time.Now()
	h := &models.Host{ID: uuid.New(), Hostname: "alma", Inventory: &models.HostInventory{
		OSName: "AlmaLinux 9.6", UpdatesCheckedAt: &checked,
		UpdatePackages: []models.PendingUpdate{
			{Package: "kernel-core.x86_64", NewVersion: "5.14.0-570.el9", Security: true},
			{Package: "openssl-libs.x86_64", NewVersion: "1:3.2.2-6.el9", Security: true},
		},
	}}
	p := Build(models.VulnScan{}, h, []models.VulnFinding{
		finding("CVE-K", "kernel-core", "kernel", "5.14.0-503.el9", "5.14.0-570.el9", "High"),
		finding("CVE-O", "openssl-libs.x86_64", "openssl", "1:3.2.2-1.el9", "1:3.2.2-6.el9", "High"),
	})
	got := pkgNames(p)
	if !got["kernel-core.x86_64"].Kernel || !p.RebootAfter || p.PackageManager != "dnf" ||
		!strings.Contains(p.Command, "dnf -y upgrade") {
		t.Fatalf("plan = %+v", p)
	}
}

func TestDebCompareFollowsDpkg(t *testing.T) {
	less := [][2]string{
		{"1.0", "1.1"}, {"1.0-1", "1.0-2"}, {"1.0~rc1", "1.0"}, {"1.0", "1.0+deb13u1"},
		{"7:7.1.5-0+deb13u1", "7:7.1.6-0+deb13u1"}, {"2.10-24", "2:2.10-24+deb13u1"},
		{"6.12.118-1", "6.12.121-1"}, {"6.12.9-1", "6.12.10-1"}, {"1.0a", "1.0b"}, {"1:0.1", "2:0.0"},
		{"1.0~~", "1.0~"}, {"3.5.1-1", "3.5.4-1"},
	}
	for _, c := range less {
		if debCompare(c[0], c[1]) >= 0 || debCompare(c[1], c[0]) <= 0 {
			t.Errorf("%s should sort before %s", c[0], c[1])
		}
	}
	for _, v := range []string{"1.0-1", "7:7.1.6-0+deb13u1", "0:1.0"} {
		if debCompare(v, v) != 0 {
			t.Errorf("%s != itself", v)
		}
	}
	if debCompare("0:1.0", "1.0") != 0 {
		t.Error("an explicit zero epoch equals none")
	}
}

// The script's shell logic, run for real against stand-in apt commands: held
// packages are skipped (apt would otherwise fail the whole -y transaction), only
// the named packages are installed, and a host with everything held installs
// nothing.
func TestTheAptScriptSkipsHeldPackagesAndInstallsOnlyThePlan(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs a POSIX shell")
	}
	dir := t.TempDir()
	log := filepath.Join(dir, "calls")
	stub := func(name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	stub("apt-get", `echo "apt-get $*" >> "`+log+`"`)
	stub("apt-mark", `echo linux-image-amd64`)
	run := func(names ...string) string {
		_ = os.Remove(log)
		cmd := exec.Command("/bin/sh", "-c", script("apt", names))
		cmd.Env = append(os.Environ(), "PATH="+dir+":/usr/bin:/bin")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("script failed: %v\n%s", err, out)
		}
		calls, _ := os.ReadFile(log)
		return string(out) + "\n--calls--\n" + string(calls)
	}
	got := run("linux-image-amd64", "libavcodec61", "linux-headers-amd64")
	if !strings.Contains(got, "Skipping held package linux-image-amd64") ||
		!strings.Contains(got, "apt-get update -q") ||
		!strings.Contains(got, "apt-get install -y --only-upgrade -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold libavcodec61 linux-headers-amd64") {
		t.Fatalf("unexpected run:\n%s", got)
	}
	if strings.Contains(got, "only-upgrade -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold linux-image-amd64") {
		t.Fatalf("a held package was installed:\n%s", got)
	}
	got = run("linux-image-amd64")
	if !strings.Contains(got, "Nothing to install.") || strings.Contains(got, "apt-get install") {
		t.Fatalf("everything held still installed:\n%s", got)
	}
	// Both scripts parse.
	for _, pm := range []string{"apt", "dnf"} {
		if out, err := exec.Command("/bin/sh", "-n", "-c", script(pm, []string{"a", "b"})).CombinedOutput(); err != nil {
			t.Fatalf("%s script does not parse: %v %s", pm, err, out)
		}
	}
}
