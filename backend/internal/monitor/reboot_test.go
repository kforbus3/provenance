package monitor

import (
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/kforbus3/provenance/backend/internal/models"
)

var rebootNow = time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)

// The output of rebootScript on devbox and ai, 2026-12-09: running the newest
// installed kernel, no marker file.
const rebootCurrent = "KERNEL|6.12.118+deb13-amd64|6.12.118+deb13-amd64|1795194416|\nDONE\n"

func TestAHostRunningItsNewestKernelNeedsNoReboot(t *testing.T) {
	c, ok := parseReboot(rebootCurrent, rebootNow)
	if !ok || c.Required || c.Reason != "" || c.Since != nil {
		t.Fatalf("got %+v ok=%v, want not required", c, ok)
	}
	if c.NewestKernel != "6.12.118+deb13-amd64" {
		t.Fatalf("newest kernel = %q", c.NewestKernel)
	}
}

// The case nothing could see: the weekly upgrade installs a new kernel, apt's
// pending count drops to zero, and the host keeps running the old one -- with
// every vulnerability the new kernel fixes -- until somebody reboots it.
func TestANewerInstalledKernelIsAPendingReboot(t *testing.T) {
	installed := rebootNow.Add(-50 * time.Hour).Unix()
	out := "KERNEL|6.12.118+deb13-amd64|6.12.121+deb13-amd64|" + unixStr(installed) + "|\nDONE\n"
	c, ok := parseReboot(out, rebootNow)
	if !ok || !c.Required {
		t.Fatalf("got %+v ok=%v, want required", c, ok)
	}
	if c.Reason != "kernel 6.12.121+deb13-amd64 installed, running 6.12.118+deb13-amd64" {
		t.Fatalf("reason = %q", c.Reason)
	}
	if c.Since == nil || c.Since.Unix() != installed {
		t.Fatalf("since = %v, want the new kernel's install time", c.Since)
	}
}

func TestTheMarkerFileNamesItsPackagesAndTheEarliestChangeDatesIt(t *testing.T) {
	flagAt := rebootNow.Add(-3 * time.Hour).Unix()
	kernelAt := rebootNow.Add(-5 * time.Hour).Unix()
	out := "FLAG|" + unixStr(flagAt) + "|libc6 linux-image-6.12.121+deb13-amd64 \n" +
		"KERNEL|6.12.118+deb13-amd64|6.12.121+deb13-amd64|" + unixStr(kernelAt) + "|\nDONE\n"
	c, ok := parseReboot(out, rebootNow)
	if !ok || !c.Required {
		t.Fatalf("got %+v", c)
	}
	if !strings.Contains(c.Reason, "requested by libc6, linux-image-6.12.121+deb13-amd64") ||
		!strings.Contains(c.Reason, "kernel 6.12.121+deb13-amd64 installed") {
		t.Fatalf("reason = %q", c.Reason)
	}
	if c.Since == nil || c.Since.Unix() != kernelAt {
		t.Fatalf("since = %v, want the earlier of the two changes", c.Since)
	}

	// A marker with no package list still counts.
	c, _ = parseReboot("FLAG||\nDONE\n", rebootNow)
	if !c.Required || c.Reason != "requested by the package manager" || c.Since != nil {
		t.Fatalf("bare marker: %+v", c)
	}
}

// A Proxmox host can pin an older kernel on purpose (proxmox-boot-tool kernel
// pin). Running the pinned kernel is where it is meant to be; flagging it would be
// a permanent false alarm on the hypervisor every guest depends on.
func TestAPinnedKernelIsWhatTheHostShouldRun(t *testing.T) {
	out := "KERNEL|6.8.12-4-pve|7.0.14-32-pve|1796236680|6.8.12-4-pve\nDONE\n"
	if c, _ := parseReboot(out, rebootNow); c.Required {
		t.Fatalf("running the pinned kernel was flagged: %+v", c)
	}
	out = "KERNEL|6.8.12-3-pve|7.0.14-32-pve|1796236680|6.8.12-4-pve\nDONE\n"
	c, _ := parseReboot(out, rebootNow)
	if !c.Required || c.Reason != "kernel 6.8.12-4-pve is pinned, running 6.8.12-3-pve" || c.Since != nil {
		t.Fatalf("a newer pin not yet booted: %+v", c)
	}
}

func TestARunningKernelNewerThanAnyInBootIsNotPending(t *testing.T) {
	out := "KERNEL|6.13.2-custom|6.12.121+deb13-amd64|1796236680|\nDONE\n"
	if c, _ := parseReboot(out, rebootNow); c.Required {
		t.Fatalf("a newer running kernel was flagged: %+v", c)
	}
}

func TestNeedsRestartingIsHeard(t *testing.T) {
	c, _ := parseReboot("KERNEL|5.14.0-503.el9.x86_64|5.14.0-503.el9.x86_64|1|\nNR|1\nDONE\n", rebootNow)
	if !c.Required || !strings.Contains(c.Reason, "needs-restarting") {
		t.Fatalf("NR|1: %+v", c)
	}
	if c, _ := parseReboot("NR|0\nDONE\n", rebootNow); c.Required {
		t.Fatalf("NR|0 was flagged: %+v", c)
	}
}

// A device with no POSIX shell answers with an error and nothing else. That is
// not "no reboot needed", and recording it as such would clear a real one.
func TestAnIncompleteAnswerRecordsNothing(t *testing.T) {
	for _, out := range []string{"", "bad command name if (line 1 column 1)\n",
		"KERNEL|6.12.118+deb13-amd64|6.12.121+deb13-amd64|1|\n"} {
		if _, ok := parseReboot(out, rebootNow); ok {
			t.Fatalf("an answer without DONE was accepted: %q", out)
		}
	}
}

func TestVersionLessOrdersKernelsLikeSortV(t *testing.T) {
	ordered := []string{
		"5.14.0-503.el9.x86_64", "6.8.12-4-pve", "6.12.9+deb13-amd64", "6.12.48+deb13-amd64",
		"6.12.118+deb13-amd64", "6.12.121+deb13-amd64", "7.0.14-32-pve",
	}
	for i := 0; i+1 < len(ordered); i++ {
		if !versionLess(ordered[i], ordered[i+1]) || versionLess(ordered[i+1], ordered[i]) {
			t.Errorf("%s should sort before %s", ordered[i], ordered[i+1])
		}
	}
	if versionLess("6.12.118+deb13-amd64", "6.12.118+deb13-amd64") {
		t.Error("a version is not less than itself")
	}
}

// The cadence bug, again, for a new collector: the inventory gate is fresh on
// every host the day this ships, so a reboot check inside it would not run for an
// hour after the upgrade that made the reboot necessary.
func TestTheRebootCheckDoesNotWaitForTheInventoryGate(t *testing.T) {
	now := time.Now()
	fresh := models.HostInventory{CollectedAt: &now}
	if inventoryStale(&fresh) {
		t.Fatal("fixture: inventory should be fresh")
	}
	if !rebootStale(&fresh) {
		t.Error("a host never checked for a pending reboot was treated as current")
	}
	if rebootTTL >= inventoryTTL {
		t.Errorf("rebootTTL (%s) must be shorter than inventoryTTL (%s)", rebootTTL, inventoryTTL)
	}
	recent := now.Add(-rebootTTL / 2)
	if rebootStale(&models.HostInventory{RebootCheckedAt: &recent}) {
		t.Error("re-checked well inside the TTL")
	}
}

func unixStr(n int64) string { return strconv.FormatInt(n, 10) }

func TestAptSourcesAreReadFromIndextargets(t *testing.T) {
	out := "http://repo.example.com/|trixie-security|main|amd64\n" +
		"http://repo.example.com/|trixie|main|amd64\n" +
		"http://repo.example.com/|trixie|main|amd64\n" + // duplicate
		"https://download.docker.com/linux/debian|trixie|stable|amd64\n" + // no trailing slash
		"file:/srv/local|./|main|amd64\n" + // not a mirror
		"DONE\n"
	src, ok := parseAptSources(out)
	if !ok || len(src) != 3 {
		t.Fatalf("sources = %+v ok=%v", src, ok)
	}
	if src[2].URI != "https://download.docker.com/linux/debian/" {
		t.Fatalf("URI not normalised: %q", src[2].URI)
	}
	if got, ok := parseAptSources("DONE\n"); !ok || got == nil || len(got) != 0 {
		t.Fatalf("a host without apt must record an empty list, got %+v ok=%v", got, ok)
	}
	if _, ok := parseAptSources("http://x/|trixie|main|amd64\n"); ok {
		t.Fatal("an answer without DONE was accepted")
	}
}
