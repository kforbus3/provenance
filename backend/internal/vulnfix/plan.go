// Package vulnfix connects a host's vulnerability findings to the pending
// package updates that fix them, and applies those updates.
//
// The Vulnerabilities page could say "1,349 fixable CVEs" and label each finding
// "Update", but not answer the question that follows: which updates, how many of
// those CVEs they clear, and how to install them. A plan answers it from data
// Provenance already has -- the latest scan's findings and the host's pending
// update list -- and Apply runs exactly the plan's packages through the ad-hoc
// command runner, so the run, its output and its audit trail are the ones every
// other command gets.
//
// Two things make the naive join ("the finding's package has a pending update")
// wrong often enough to matter:
//
//   - A pending update is not necessarily a fix. A mirror a day behind can offer
//     a build newer than the installed one and older than the fixed one. On apt
//     hosts the pending version is compared with the fixed version (dpkg order).
//   - Kernel CVEs arrive filed under userspace helpers (libcpupower1,
//     linux-cpupower) built from the kernel's source package, at the helper's
//     version. Updating the helper clears the finding and fixes nothing: the
//     kernel image update does, and only after a reboot. Those CVEs are
//     attributed to the kernel image, the helper is updated alongside it so the
//     scanner stops reporting it, and the kernel's headers come too, because a
//     new kernel without them leaves DKMS modules (NVIDIA's, for one) unbuilt.
package vulnfix

import (
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/kforbus3/provenance/backend/internal/debversion"
	"github.com/kforbus3/provenance/backend/internal/hostexec"
	"github.com/kforbus3/provenance/backend/internal/models"
)

// Package is one pending update the plan installs.
type Package struct {
	Name      string `json:"name"`
	ToVersion string `json:"toVersion"`
	Security  bool   `json:"security"`
	// CVEs is how many distinct CVEs this update takes part in fixing.
	CVEs     int `json:"cves"`
	Critical int `json:"critical"`
	High     int `json:"high"`
	// Kernel marks the kernel image: it takes effect only at the next boot.
	Kernel bool `json:"kernel,omitempty"`
	// Companion says why a package with no CVE of its own is included: the
	// headers that must accompany a new kernel.
	Companion string `json:"companion,omitempty"`
}

// Plan is what installing the host's pending updates would do to its findings.
type Plan struct {
	ScanID    uuid.UUID `json:"scanId"`
	HostID    uuid.UUID `json:"hostId"`
	Hostname  string    `json:"hostname"`
	ScannedAt time.Time `json:"scannedAt"`

	// Fixable counts distinct CVEs with a known fixed version.
	Fixable int `json:"fixable"`
	// FixedByUpdates counts the fixable CVEs every finding of which a pending
	// update reaches.
	FixedByUpdates int `json:"fixedByUpdates"`
	// KernelCVEs is the part of FixedByUpdates that the kernel image fixes, which
	// takes a reboot.
	KernelCVEs int `json:"kernelCves"`
	// NotOffered counts fixable CVEs no pending update reaches: held, no-DSA, the
	// fixed build not on the host's mirror yet, or a release upgrade away.
	NotOffered int `json:"notOffered"`
	// Orphaned counts CVEs on packages no repository offers (remove, don't update).
	Orphaned int `json:"orphaned"`

	Packages []Package `json:"packages"`

	RebootAfter      bool       `json:"rebootAfter"`
	RebootPending    bool       `json:"rebootPending"`
	RebootReason     string     `json:"rebootReason,omitempty"`
	UpdatesCheckedAt *time.Time `json:"updatesCheckedAt,omitempty"`

	// PackageManager is apt or dnf; empty when the host's family is unknown, and
	// then nothing is applied.
	PackageManager string `json:"packageManager"`
	// Command is the script Apply runs (empty when there is nothing to apply).
	Command string `json:"command,omitempty"`
	// Note says why Apply is unavailable, when it is.
	Note string `json:"note,omitempty"`
}

// packageManager infers apt or dnf from the host's OS name.
func packageManager(osName string) string {
	o := strings.ToLower(osName)
	for _, k := range []string{"debian", "ubuntu", "raspbian", "mint", "pop!_os", "kali", "proxmox"} {
		if strings.Contains(o, k) {
			return "apt"
		}
	}
	for _, k := range []string{"red hat", "rhel", "rocky", "alma", "centos", "fedora", "oracle", "amazon"} {
		if strings.Contains(o, k) {
			return "dnf"
		}
	}
	return ""
}

func isKernelPackage(name string) bool {
	n := strings.ToLower(name)
	for _, p := range []string{"linux-image", "kernel-core", "kernel-modules", "kernel-uek"} {
		if strings.HasPrefix(n, p) {
			return true
		}
	}
	return n == "kernel"
}

// kernelImageUpdate picks the pending update that installs a new kernel: the
// Debian flavour metapackage (linux-image-amd64), or an ABI-named image, or
// RHEL's kernel / kernel-core. Debug-symbol and unsigned builds are not it.
func kernelImageUpdate(pending []models.PendingUpdate) *models.PendingUpdate {
	var best *models.PendingUpdate
	for i := range pending {
		n := strings.ToLower(pending[i].Package)
		if strings.HasPrefix(n, "kernel") {
			n = strings.SplitN(n, ".", 2)[0] // dnf reports name.arch: kernel-core.x86_64
		}
		if strings.Contains(n, "-dbg") || strings.HasSuffix(n, "-unsigned") {
			continue
		}
		switch {
		case strings.HasPrefix(n, "linux-image-"), n == "kernel", n == "kernel-core":
		default:
			continue
		}
		// Prefer the metapackage (no digits after the prefix: linux-image-amd64):
		// it is what moves the host to the next kernel and keeps doing so.
		if best == nil || isMeta(n) && !isMeta(strings.ToLower(best.Package)) {
			best = &pending[i]
		}
	}
	return best
}

func isMeta(n string) bool {
	rest := strings.TrimPrefix(n, "linux-image-")
	return rest != n && (rest == "" || !debversion.IsDigit(rest[0]))
}

// headersFor returns the pending headers package matching a Debian kernel image
// update (linux-image-amd64 -> linux-headers-amd64), or "".
func headersFor(image string, pendingByName map[string]models.PendingUpdate) string {
	if !strings.HasPrefix(image, "linux-image-") {
		return ""
	}
	h := "linux-headers-" + strings.TrimPrefix(image, "linux-image-")
	if _, ok := pendingByName[h]; ok {
		return h
	}
	return ""
}

// Build computes the plan for one host from its scan findings and inventory.
// Pure: no database, no clock, so every rule above is testable.
func Build(scan models.VulnScan, host *models.Host, findings []models.VulnFinding) Plan {
	p := Plan{ScanID: scan.ID, HostID: host.ID, Hostname: host.Hostname, ScannedAt: scan.CreatedAt}
	inv := host.Inventory
	if inv == nil {
		inv = &models.HostInventory{}
	}
	p.UpdatesCheckedAt = inv.UpdatesCheckedAt
	p.PackageManager = packageManager(inv.OSName)
	if inv.RebootRequired != nil && *inv.RebootRequired {
		p.RebootPending, p.RebootReason = true, inv.RebootReason
	}

	obsolete := map[string]bool{}
	for _, o := range inv.ObsoletePackages {
		obsolete[o] = true
	}
	pendingByName := map[string]models.PendingUpdate{}
	for _, u := range inv.UpdatePackages {
		pendingByName[u.Package] = u
	}
	kimg := kernelImageUpdate(inv.UpdatePackages)

	reaches := func(u models.PendingUpdate, fixed string) bool {
		if p.PackageManager != "apt" || fixed == "" || u.NewVersion == "" {
			return true // no comparable versions: presence is the best evidence there is
		}
		return debversion.Compare(u.NewVersion, fixed) >= 0
	}

	const (
		stFixed = iota
		stOrphaned
		stNotOffered
	)
	type cveAcc struct {
		status   int
		severity string
		pkgs     map[string]bool
		kernel   bool
	}
	cves := map[string]*cveAcc{}
	for _, f := range findings {
		if strings.TrimSpace(f.FixedVersion) == "" {
			continue
		}
		a := cves[f.CVE]
		if a == nil {
			a = &cveAcc{pkgs: map[string]bool{}, severity: f.Severity}
			cves[f.CVE] = a
		}
		if sevRank(f.Severity) > sevRank(a.severity) {
			a.severity = f.Severity
		}
		var via []string
		kernel := models.IsKernelSourceFinding(f) || isKernelPackage(f.Package)
		status := stNotOffered
		switch {
		case obsolete[f.Package]:
			status = stOrphaned
		case kernel && kimg != nil && reaches(*kimg, f.FixedVersion):
			status = stFixed
			via = append(via, kimg.Package)
			// The helper the scanner filed it under is updated too, or the finding
			// stays on the page after the kernel is fixed.
			if u, ok := pendingByName[f.Package]; ok && u.Package != kimg.Package {
				via = append(via, u.Package)
			}
			a.kernel = true
		default:
			if u, ok := pendingByName[f.Package]; ok && reaches(u, f.FixedVersion) {
				status = stFixed
				via = append(via, u.Package)
			}
		}
		if status > a.status {
			a.status = status
		}
		for _, v := range via {
			a.pkgs[v] = true
		}
	}

	byPkg := map[string]*Package{}
	for _, a := range cves {
		p.Fixable++
		switch a.status {
		case stNotOffered:
			p.NotOffered++
			continue
		case stOrphaned:
			p.Orphaned++
			continue
		}
		p.FixedByUpdates++
		if a.kernel {
			p.KernelCVEs++
		}
		for name := range a.pkgs {
			pk := byPkg[name]
			if pk == nil {
				u := pendingByName[name]
				pk = &Package{Name: name, ToVersion: u.NewVersion, Security: u.Security,
					Kernel: kimg != nil && name == kimg.Package}
				byPkg[name] = pk
			}
			pk.CVEs++
			switch strings.ToLower(a.severity) {
			case "critical":
				pk.Critical++
			case "high":
				pk.High++
			}
		}
	}
	if kimg != nil && byPkg[kimg.Package] != nil {
		p.RebootAfter = true
		if h := headersFor(kimg.Package, pendingByName); h != "" && byPkg[h] == nil {
			u := pendingByName[h]
			byPkg[h] = &Package{Name: h, ToVersion: u.NewVersion, Security: u.Security,
				Companion: "headers for the new kernel, so DKMS modules are rebuilt for it"}
		}
	}
	for _, pk := range byPkg {
		p.Packages = append(p.Packages, *pk)
	}
	sort.Slice(p.Packages, func(i, j int) bool {
		a, b := p.Packages[i], p.Packages[j]
		if a.CVEs != b.CVEs {
			return a.CVEs > b.CVEs
		}
		return a.Name < b.Name
	})
	if p.Packages == nil {
		p.Packages = []Package{}
	}

	switch {
	case len(p.Packages) == 0:
		p.Note = "No pending update fixes any of this scan's findings."
	case p.PackageManager == "":
		p.Note = "This host's package manager could not be identified from its OS (" + inv.OSName + "), so the updates are listed but not applied from here."
	default:
		names := make([]string, 0, len(p.Packages))
		for _, pk := range p.Packages {
			if validName(p.PackageManager, pk.Name) {
				names = append(names, pk.Name)
			}
		}
		if len(names) == 0 {
			p.Note = "None of the package names the host reported are safe to pass to its package manager."
		} else {
			p.Command = hostexec.Privileged(script(p.PackageManager, names))
		}
	}
	return p
}

func sevRank(s string) int {
	switch strings.ToLower(s) {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	}
	return 0
}

// Package names come from the host itself, and go into a root shell on it. They
// are checked against what each package manager allows rather than quoted and
// hoped for.
var (
	debName = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]*(:[a-z0-9]+)?$`)
	rpmName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9+._-]*$`)
)

func validName(pm, n string) bool {
	if len(n) > 200 {
		return false
	}
	if pm == "apt" {
		return debName.MatchString(n)
	}
	return rpmName.MatchString(n)
}

// script is what Apply runs (as root, via hostexec.Privileged). apt refreshes
// its lists first -- the pending list was read from the host's cache, and a
// mirror republished since then would 404 the old builds -- and skips anything
// on hold, which -y would otherwise turn into a failure of the whole transaction.
// Only the plan's packages are named: this is not a full upgrade.
func script(pm string, names []string) string {
	list := strings.Join(names, " ")
	if pm == "dnf" {
		return "set -e\n" +
			"echo 'Upgrading: " + list + "'\n" +
			"dnf -y upgrade " + list + "\n" +
			"if command -v needs-restarting >/dev/null 2>&1 && ! needs-restarting -r >/dev/null 2>&1; then echo 'A reboot is needed to finish applying these updates.'; fi\n"
	}
	return "set -e\n" +
		"export DEBIAN_FRONTEND=noninteractive\n" +
		"apt-get update -q\n" +
		"held=$(apt-mark showhold 2>/dev/null || true)\n" +
		"install=\"\"\n" +
		"for p in " + list + "; do\n" +
		"  if printf '%s\\n' \"$held\" | grep -qxF \"$p\"; then echo \"Skipping held package $p\"; else install=\"$install $p\"; fi\n" +
		"done\n" +
		"if [ -z \"$install\" ]; then echo 'Nothing to install.'; exit 0; fi\n" +
		"echo \"Installing:$install\"\n" +
		"apt-get install -y --only-upgrade -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold $install\n" +
		"if [ -f /var/run/reboot-required ]; then echo \"A reboot is needed to finish applying these updates.\"; fi\n"
}
