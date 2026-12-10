// Package vulnscan runs vulnerability (CVE) scans of managed hosts. The backend
// collects a host's package databases over the SSH gateway and posts them to the
// grype-scanner sidecar, which matches them against a CVE database and returns
// findings with CVSS scores. This is distinct from the OpenSCAP compliance scans
// in internal/scan.
package vulnscan

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"golang.org/x/crypto/ssh"

	"github.com/kforbus3/provenance/backend/internal/config"
	"github.com/kforbus3/provenance/backend/internal/credinject"
	"github.com/kforbus3/provenance/backend/internal/identity"
	"github.com/kforbus3/provenance/backend/internal/models"
	"github.com/kforbus3/provenance/backend/internal/notify"
	"github.com/kforbus3/provenance/backend/internal/sshgw"
	"github.com/kforbus3/provenance/backend/internal/store"
	"github.com/kforbus3/provenance/backend/internal/winrm"
)

// collectScript tars a host's package databases (only the paths that exist, so it
// works with any tar and on both dpkg and rpm systems) and base64-encodes them.
// Requires sudo to read the rpm database; the scan connection is privileged.
// The -h/--dereference flag follows symlinks so the archive holds only regular
// files: /etc/os-release is commonly a symlink (→ /usr/lib/os-release), and
// /var/lib/rpm is a symlink on some distros (openSUSE). The scanner sidecar
// refuses archives containing links (a path-traversal guard), so dereferencing
// here is required for those hosts to scan at all.
//
// A host with neither database says so instead of sending an archive of
// /etc/os-release alone. That archive used to scan "successfully": grype found no
// packages, so it found no vulnerabilities, and an OpenWrt router or a Slackware
// box read as fully patched. See noPackageDBMarker.
const collectScript = `set -e
FILES="etc/os-release"
[ -f /var/lib/dpkg/status ] && FILES="$FILES var/lib/dpkg/status"
[ -d /var/lib/rpm ] && FILES="$FILES var/lib/rpm"
if [ "$FILES" = "etc/os-release" ]; then
  echo "` + noPackageDBMarker + `$( . /etc/os-release 2>/dev/null; echo "${ID:-unknown}")"
  exit 0
fi
sudo tar czhf - -C / $FILES 2>/dev/null | base64 | tr -d '\n'`

// noPackageDBMarker prefixes collectScript's answer on a host with no dpkg or rpm
// database, followed by the os-release ID. It cannot be mistaken for the archive:
// base64 has no colon.
const noPackageDBMarker = "PROV_NO_PKGDB:"

// staleDBAfter is how old the CVE database may be before a scan says its results
// are out of date. Upstream publishes daily and the refresh runs daily, so a healthy
// database is never much more than a day old; this is one missed refresh.
const staleDBAfter = 36 * time.Hour

// decodeCollected turns collectScript's output into the package archive, or into
// the reason there is none.
func decodeCollected(out string) ([]byte, error) {
	out = strings.TrimSpace(out)
	if id, ok := strings.CutPrefix(out, noPackageDBMarker); ok {
		if id == "" {
			id = "unknown"
		}
		return nil, fmt.Errorf("cannot assess this host: it has no dpkg or rpm package database (OS %q). "+
			"Vulnerability scans cover Debian/Ubuntu and RPM-based systems; a result of zero findings here "+
			"would mean nothing was checked, not that nothing is vulnerable", id)
	}
	raw, err := base64.StdEncoding.DecodeString(out)
	if err != nil {
		return nil, fmt.Errorf("decode package archive: %w", err)
	}
	if len(raw) == 0 {
		return nil, fmt.Errorf("no package data collected (unsupported OS?)")
	}
	return raw, nil
}

// staleDBWarning says so when the CVE database a scan used is older than it should
// be. The refresh is its own schedule, and when it fails every scan after it quietly
// matches against old data -- complete, and missing whatever was published since.
func staleDBWarning(built *time.Time, now time.Time) string {
	if built == nil {
		return ""
	}
	age := now.Sub(*built)
	if age <= staleDBAfter {
		return ""
	}
	return fmt.Sprintf("The CVE database this scan used was built %.0f hours ago. The daily refresh "+
		"may be failing, so vulnerabilities published since then are not in these results.", age.Hours())
}

const maxCollectBytes = 128 << 20 // base64 of a host's package DBs; rpm DB can be a few MB

// Service runs vulnerability scans.
type Service struct {
	store  *store.Store
	cfg    *config.Config
	log    *slog.Logger
	gw     *sshgw.Gateway
	issuer *identity.Issuer
	nfy    *notify.Service
	client *http.Client
}

func New(st *store.Store, cfg *config.Config, log *slog.Logger, gw *sshgw.Gateway, issuer *identity.Issuer, nfy *notify.Service) *Service {
	return &Service{store: st, cfg: cfg, log: log, gw: gw, issuer: issuer, nfy: nfy}
}

// scanTimeoutHeader is the limit the scanner applies to this scan: the one in
// effect here, so a limit raised in Settings is not cut short by the scanner's
// own default (GRYPE_SCAN_TIMEOUT). The scanner caps it at GRYPE_SCAN_TIMEOUT_MAX.
func (s *Service) scanTimeoutHeader() string {
	return strconv.Itoa(int(s.cfg.Live().VulnScanTimeout / time.Second))
}

// httpClient is the client for one sidecar request. Its timeout must cover a
// per-host request that queues behind other hosts at the shared grype-scanner
// during a fleet-wide scan (Settings → Infrastructure, or PROV_VULN_SCAN_TIMEOUT);
// the per-scan context in Run uses the same bound. Built per request so a limit
// changed in Settings applies to the next scan. A client set by a test wins.
func (s *Service) httpClient() *http.Client {
	if s.client != nil {
		return s.client
	}
	return &http.Client{Timeout: s.cfg.Live().VulnScanTimeout}
}

// Run performs a scan in the background: collect package DBs over SSH, hand them
// to the sidecar, store the findings. Marks the scan failed on any error.
func (s *Service) Run(parent context.Context, scanID uuid.UUID, h *models.Host) {
	// Cover SSH collection plus the (possibly queued) grype-scanner request. A small
	// margin over the HTTP client timeout so the client timeout surfaces first with a
	// clearer "scanner unreachable" message rather than a bare context cancellation.
	ctx, cancel := context.WithTimeout(parent, s.cfg.Live().VulnScanTimeout+2*time.Minute)
	defer cancel()
	fail := func(msg string) {
		s.log.Warn("vuln scan failed", "host", h.Hostname, "err", msg)
		_ = s.store.FailVulnScan(ctx, scanID, msg)
	}
	if err := s.store.StartVulnScan(ctx, scanID); err != nil {
		fail("start: " + err.Error())
		return
	}

	// Windows (RDP) hosts have no SSH package databases and grype doesn't cover
	// Windows. Instead, a host's vulnerabilities are the CVEs remediated by its
	// missing security updates — collected over WinRM from the Windows Update Agent.
	if h.Protocol == "rdp" {
		findings, warning, err := s.collectWindows(ctx, scanID, h)
		if err != nil {
			fail("collect windows updates: " + err.Error())
			return
		}
		sum, findings := summarize(findings)
		sum.Warning = warning
		if err := s.store.CompleteVulnScan(ctx, scanID, sum, findings, nil); err != nil {
			fail("store findings: " + err.Error())
			return
		}
		s.log.Info("vuln scan completed (windows)", "host", h.Hostname, "total", sum.Total,
			"critical", sum.Critical, "high", sum.High)
		if sum.Warning != "" {
			s.log.Warn("vuln scan incomplete assessment", "host", h.Hostname, "warning", sum.Warning)
		}
		s.notify(ctx, h, sum)
		return
	}

	tarball, inv, err := s.collect(ctx, h)
	if err != nil {
		fail("collect packages: " + err.Error())
		return
	}
	result, err := s.scanSidecar(ctx, tarball)
	if err != nil {
		fail(err.Error())
		return
	}

	sum, findings := summarize(result.Findings)
	var dbBuilt *time.Time
	if t, err := time.Parse(time.RFC3339, result.DBBuilt); err == nil {
		dbBuilt = &t
	}
	sum.Warning = staleDBWarning(dbBuilt, time.Now())
	if err := s.store.CompleteVulnScan(ctx, scanID, sum, findings, dbBuilt); err != nil {
		fail("store findings: " + err.Error())
		return
	}
	// After the findings are stored, so a failure here can never lose a scan.
	if len(inv.Packages) > 0 {
		sbom, n := buildLinuxSBOM(h.Hostname, inv)
		s.saveSBOM(ctx, scanID, h, inv.Format, inv, sbom, n)
	}

	s.log.Info("vuln scan completed", "host", h.Hostname, "total", sum.Total,
		"critical", sum.Critical, "high", sum.High, "maxCvss", sum.MaxCVSS)
	if sum.Warning != "" {
		s.log.Warn("vuln scan incomplete assessment", "host", h.Hostname, "warning", sum.Warning)
	}
	s.notify(ctx, h, sum)
}

// saveSBOM persists a bill of materials for a completed scan.
//
// Every failure is logged and swallowed. The SBOM is a by-product: a scan that
// found vulnerabilities has already done its job, and losing it to a storage
// error should not turn a successful scan into a failed one.
func (s *Service) saveSBOM(ctx context.Context, scanID uuid.UUID, h *models.Host,
	format string, inv inventory, sbom []byte, components int) {
	if len(sbom) == 0 || components == 0 {
		return
	}
	if err := s.store.SaveVulnSBOM(ctx, scanID, h.ID, format,
		inv.OSID, inv.OSVersion, components, sbom); err != nil {
		s.log.Warn("vuln scan: persist sbom", "host", h.Hostname, "err", err)
		return
	}
	s.log.Info("sbom stored", "host", h.Hostname, "format", format,
		"components", components)
}

// collect opens a privileged connection and pulls the host's package databases,
// plus a plain package inventory for the SBOM.
//
// Both come from one connection: a second dial per scan would double the SSH
// load on every host in the fleet for a few kilobytes of text. The inventory is
// best-effort — it is returned empty rather than failing the scan, because the
// vulnerability findings are the primary job and an unusual host that cannot
// answer `dpkg-query` should still get scanned.
func (s *Service) collect(ctx context.Context, h *models.Host) ([]byte, inventory, error) {
	var inv inventory
	signer, err := s.issuer.SystemSigner(ctx, s.issuer.SystemHostPrincipals(h.ID), 24*time.Hour)
	if err != nil {
		return nil, inv, fmt.Errorf("system signer: %w", err)
	}
	var conn *sshgw.Conn
	var lastErr error
	for _, addr := range dedupe([]string{h.WGAddress, h.Address, h.Hostname}) {
		if conn, lastErr = s.gw.DialWithSigner(ctx, signer, addr, h.SSHPort, h.SSHUser); lastErr == nil {
			break
		}
	}
	if conn == nil {
		return nil, inv, fmt.Errorf("dial host: %w", lastErr)
	}
	defer conn.Close()

	b64, err := runCapture(ctx, conn, collectScript)
	if err != nil {
		return nil, inv, err
	}
	raw, err := decodeCollected(b64)
	if err != nil {
		return nil, inv, err
	}

	if out, ierr := runCapture(ctx, conn, inventoryScript); ierr != nil {
		s.log.Debug("vuln scan: inventory collect", "host", h.Hostname, "err", ierr)
	} else {
		if len(out) > maxInventoryBytes {
			out = out[:maxInventoryBytes]
		}
		inv = parseInventory(out)
	}
	return raw, inv, nil
}

// collectWindows scans a Windows host by enumerating its missing security updates
// over WinRM and turning each into vulnerability findings — one per CVE the update
// remediates (the host is exposed to those CVEs until it's installed). Authenticated
// with the host's open-policy vault credential (scans are unattended), tunneled
// through the jump host.
// collectWindows returns the host's findings and, where the assessment could not
// actually be made, a warning describing why the numbers understate it.
func (s *Service) collectWindows(ctx context.Context, scanID uuid.UUID, h *models.Host) ([]models.VulnFinding, string, error) {
	signer, err := s.issuer.SystemSigner(ctx, s.issuer.SystemHostPrincipals(h.ID), 24*time.Hour)
	if err != nil {
		return nil, "", fmt.Errorf("system signer: %w", err)
	}
	jump, err := s.gw.DialJumpWithSigner(ctx, signer)
	if err != nil {
		return nil, "", fmt.Errorf("dial jump host: %w", err)
	}
	defer jump.Close()

	key, err := s.cfg.VaultKey()
	if err != nil {
		return nil, "", fmt.Errorf("vault key: %w", err)
	}
	user, pass, err := credinject.PasswordForSystem(ctx, s.store, key, s.cfg.ExtSecret(), h)
	if err != nil {
		return nil, "", fmt.Errorf("credential: %w", err)
	}
	// The overlay address is only a candidate once the host is on the overlay: an
	// enrollment script assigns one before the host has joined anything, and this
	// path dials cands[0] and never falls back. See winrm.ManagementAddrs.
	cands := winrm.ManagementAddrs(h.WGAddress, h.Address, h.Hostname, h.Enrolled)
	if len(cands) == 0 {
		return nil, "", fmt.Errorf("host has no address")
	}
	dial := func(_ /*network*/, addr string) (net.Conn, error) { return jump.DialContext(ctx, "tcp", addr) }

	updates, err := winrm.CollectUpdates(ctx, dial, cands[0], user, pass, s.cfg.Live().RDPWinRMPorts, 5*time.Minute)
	if err != nil {
		return nil, "", err
	}

	// Look up the missing KBs in the MSRC mapping (if loaded) for authoritative CVE
	// IDs, severity, and CVSS. Falls back to WUA metadata / a KB-only finding when a
	// KB isn't in the mapping (e.g. MSRC data not imported yet).
	kbSet := map[string]bool{}
	for _, u := range updates {
		for _, kb := range splitKBNumbers(u.KB) {
			kbSet[kb] = true
		}
	}
	kbs := make([]string, 0, len(kbSet))
	for kb := range kbSet {
		kbs = append(kbs, kb)
	}
	msrcMap, err := s.store.MSRCByKBs(ctx, kbs)
	if err != nil {
		s.log.Warn("vuln scan: msrc lookup", "host", h.Hostname, "err", err)
		msrcMap = map[string][]models.MSRCEntry{}
	}

	var findings []models.VulnFinding
	// How many security updates the MSRC mapping could not resolve. A KB with no
	// mapping still produces a finding, but with no CVEs and severity Unknown — so a
	// scan whose whole result is unmapped KBs reports zero of every severity, which
	// reads as a healthy host rather than an unassessed one.
	unmapped := 0
	seen := map[string]bool{}
	for _, u := range updates {
		entries := msrcEntriesFor(u, msrcMap)
		if len(entries) == 0 && (u.Security || u.Severity != "" || len(u.CVEs) > 0) {
			unmapped++
		}
		// Only vulnerability-relevant updates: an MSRC mapping, security category, an
		// MSRC severity, or a CVE list. Skip ordinary feature/driver updates.
		if len(entries) == 0 && !u.Security && u.Severity == "" && len(u.CVEs) == 0 {
			continue
		}

		// Preferred path: MSRC gives real CVE + severity + CVSS per KB.
		if len(entries) > 0 {
			for _, e := range entries {
				k := e.CVE + "|" + u.KB
				if seen[k] {
					continue
				}
				seen[k] = true
				findings = append(findings, models.VulnFinding{
					CVE: e.CVE, Package: u.KB, InstalledVersion: "not installed", FixedVersion: u.KB,
					Severity: mapMsrcSeverity(e.Severity), CVSSScore: e.CVSS, CVSSVector: e.Vector,
					DataSource:  "https://msrc.microsoft.com/update-guide/vulnerability/" + e.CVE,
					Description: e.Title,
				})
			}
			continue
		}

		// Fallback: WUA metadata (often sparse) or a KB-only finding.
		base := models.VulnFinding{
			Package: u.KB, InstalledVersion: "not installed", FixedVersion: u.KB,
			Severity: mapMsrcSeverity(u.Severity), Description: u.Title,
		}
		if len(u.CVEs) == 0 {
			id := u.KB
			if id == "" {
				id = "update"
			}
			if seen[id] {
				continue
			}
			seen[id] = true
			f := base
			f.CVE = id
			f.DataSource = kbURL(u.KB)
			findings = append(findings, f)
			continue
		}
		for _, cve := range u.CVEs {
			k := cve + "|" + u.KB
			if seen[k] {
				continue
			}
			seen[k] = true
			f := base
			f.CVE = cve
			f.DataSource = "https://msrc.microsoft.com/update-guide/vulnerability/" + cve
			findings = append(findings, f)
		}
	}

	// Third-party (non-Microsoft) app CVEs: inventory installed software over the
	// same WinRM connection, persist it, map the curated apps to CPEs, and scan the
	// resulting SBOM with grype (NVD). Additive to the MSRC findings; best-effort.
	if sw, serr := winrm.CollectSoftware(ctx, dial, cands[0], user, pass, s.cfg.Live().RDPWinRMPorts, 3*time.Minute); serr == nil {
		items := make([]models.WindowsSoftware, 0, len(sw))
		for _, x := range sw {
			items = append(items, models.WindowsSoftware{Name: x.Name, Version: x.Version, Publisher: x.Publisher})
		}
		if perr := s.store.ReplaceWindowsSoftware(ctx, h.ID, items); perr != nil {
			s.log.Warn("vuln scan: persist software", "host", h.Hostname, "err", perr)
		}
		if sbom, mapped := buildWindowsSBOM(sw); mapped > 0 {
			// Persisted as well as scanned: the same document answers "what is
			// installed" for an auditor, and discarding it after grype has read
			// it would mean collecting the data twice.
			s.saveSBOM(ctx, scanID, h, "windows", inventory{}, sbom, mapped)
			if tp, terr := s.scanSBOM(ctx, sbom); terr == nil {
				findings = append(findings, tp...)
				s.log.Info("windows third-party scan", "host", h.Hostname,
					"installed", len(sw), "mapped", mapped, "findings", len(tp))
			} else {
				s.log.Warn("vuln scan: third-party SBOM scan", "host", h.Hostname, "err", terr)
			}
		} else {
			s.log.Info("windows third-party scan", "host", h.Hostname, "installed", len(sw), "mapped", 0)
		}
	} else {
		s.log.Debug("vuln scan: software collect", "host", h.Hostname, "err", serr)
	}

	return findings, windowsWarning(unmapped), nil
}

// splitKBNumbers turns a WUA KB field ("KB5099536" or "KB5099536;KB123") into its
// bare digit KB numbers, matching how MSRC keys its remediations.
func splitKBNumbers(kb string) []string {
	var out []string
	for _, part := range strings.Split(kb, ";") {
		p := strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(part)), "KB")
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

// msrcEntriesFor collects the distinct MSRC CVE entries for an update's KB(s).
func msrcEntriesFor(u winrm.UpdateInfo, m map[string][]models.MSRCEntry) []models.MSRCEntry {
	var out []models.MSRCEntry
	seen := map[string]bool{}
	for _, kb := range splitKBNumbers(u.KB) {
		for _, e := range m[kb] {
			if !seen[e.CVE] {
				seen[e.CVE] = true
				out = append(out, e)
			}
		}
	}
	return out
}

// kbURL builds the Microsoft support URL for a KB (the first, if several), so the
// finding links somewhere useful when it carries no CVE.
func kbURL(kb string) string {
	if i := strings.IndexByte(kb, ';'); i >= 0 {
		kb = kb[:i]
	}
	num := strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(kb)), "KB")
	if num == "" {
		return ""
	}
	return "https://support.microsoft.com/help/" + num
}

// mapMsrcSeverity maps Microsoft's MSRC severity labels onto the grype-style severity
// buckets the summary and UI use, so Windows and Linux findings rank consistently.
func mapMsrcSeverity(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return "Critical"
	case "important":
		return "High"
	case "moderate":
		return "Medium"
	case "low":
		return "Low"
	default:
		return "Unknown"
	}
}

type sidecarResult struct {
	Findings []models.VulnFinding `json:"findings"`
	DBBuilt  string               `json:"dbBuilt"`
}

// scanSidecar posts the package tarball to the grype-scanner and returns findings.
func (s *Service) scanSidecar(ctx context.Context, tarball []byte) (*sidecarResult, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.url("/scan"), bytes.NewReader(tarball))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/gzip")
	req.Header.Set("X-Scan-Timeout", s.scanTimeoutHeader())
	resp, err := s.httpClient().Do(req)
	if err != nil {
		return nil, fmt.Errorf("scanner unreachable: %w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if resp.StatusCode != http.StatusOK {
		msg := strings.TrimSpace(string(body))
		if strings.Contains(strings.ToLower(msg), "no such") || strings.Contains(strings.ToLower(msg), "database") {
			return nil, fmt.Errorf("scanner error: %s (update or import the vulnerability database first)", truncate(msg, 300))
		}
		return nil, fmt.Errorf("scanner error (%d): %s", resp.StatusCode, truncate(msg, 300))
	}
	var out sidecarResult
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("parse scanner response: %w", err)
	}
	return &out, nil
}

func (s *Service) notify(ctx context.Context, h *models.Host, sum store.VulnSummary) {
	if s.nfy == nil {
		return
	}
	sev := notify.SeverityInfo
	if sum.Critical > 0 || sum.High > 0 {
		sev = notify.SeverityWarning
	}
	s.nfy.Notify(ctx, notify.Event{
		Type: notify.EventScanFindings, Severity: sev,
		Title: fmt.Sprintf("Vulnerability scan: %s", h.Hostname),
		Body: fmt.Sprintf("Scan of %s found %d vulnerabilities (%d critical, %d high, %d medium). Highest CVSS %.1f.",
			h.Hostname, sum.Total, sum.Critical, sum.High, sum.Medium, sum.MaxCVSS),
		DedupeKey: h.ID.String(),
	})
}

func (s *Service) url(p string) string { return strings.TrimRight(s.cfg.GrypeScannerURL, "/") + p }

// --- DB management (proxied to the sidecar) ---

// DBStatus returns the scanner's vulnerability-DB status text.
func (s *Service) DBStatus(ctx context.Context) (string, error) {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, s.url("/db/status"), nil)
	resp, err := s.httpClient().Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return string(b), nil
}

// DBUpdate triggers an online vulnerability-DB update on the sidecar.
func (s *Service) DBUpdate(ctx context.Context) (string, error) {
	return s.dbPost(ctx, "/db/update", nil, "application/json")
}

// DBImport uploads a pre-downloaded DB archive for offline/air-gapped import.
func (s *Service) DBImport(ctx context.Context, archive io.Reader) (string, error) {
	return s.dbPost(ctx, "/db/import", archive, "application/gzip")
}

func (s *Service) dbPost(ctx context.Context, path string, body io.Reader, contentType string) (string, error) {
	// DB operations take minutes -- the grype vulnerability database is hundreds
	// of megabytes and is unpacked after it lands -- so this uses a client with a
	// long timeout.
	//
	// That client was not enough, and for a while this looked like a network
	// fault that was not one. Every route is behind middleware.Timeout(60s)
	// (api/server.go), so the INBOUND request's context is cancelled after a
	// minute and takes the outbound call down with it, whatever the client's own
	// timeout says. An operator got
	//
	//   Online update failed: scanner unreachable: Post ".../db/update":
	//   context deadline exceeded
	//
	// at exactly sixty seconds, every time, with a hint suggesting the scanner
	// could not reach the internet. It could: the download had already started,
	// and it FINISHED -- `/db/status` showed a valid database built that morning.
	// The only thing that failed was telling the operator so.
	//
	// WithoutCancel keeps the values on the context (auth, tracing, tenancy) and
	// drops the inbound deadline, then a deadline of our own bounds it. chi's
	// Timeout middleware writes its 504 in a defer after the handler returns, so
	// a handler that outlives the minute and writes first still wins.
	ctx = context.WithoutCancel(ctx)
	ctx, cancel := context.WithTimeout(ctx, 20*time.Minute)
	defer cancel()

	client := &http.Client{Timeout: 20 * time.Minute}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.url(path), body)
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", contentType)
	resp, err := client.Do(req)
	if err != nil {
		// "unreachable" is the wrong word for a timeout, and the difference
		// decides what an operator does next: retry versus go and find a DB
		// archive to import by hand.
		if errors.Is(err, context.DeadlineExceeded) || os.IsTimeout(err) {
			return "", fmt.Errorf("the scanner did not finish within 20 minutes; "+
				"it may still be working -- check the database status before retrying: %w", err)
		}
		return "", fmt.Errorf("scanner unreachable: %w", err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	var r struct {
		OK     bool   `json:"ok"`
		Output string `json:"output"`
		Error  string `json:"error"`
	}
	_ = json.Unmarshal(b, &r)
	if resp.StatusCode != http.StatusOK || !r.OK {
		msg := r.Error
		if msg == "" {
			msg = r.Output
		}
		return r.Output, fmt.Errorf("db operation failed: %s", truncate(msg, 400))
	}
	return r.Output, nil
}

// --- helpers ---

// summarize rolls findings up into the per-scan summary. It counts each CVE ONCE,
// not once per affected package: a single source package fans out across many binary
// packages (glibc -> libc6, libc-bin, libc-dev-bin, ...), so counting finding rows
// inflated every number — on a stock debian:12, 154 rows for 72 distinct CVEs.
//
// Where a CVE spans several packages, it takes the worst severity/CVSS seen and the
// most actionable fix state seen: if any one package has a fix available, the CVE as
// a whole is actionable. The findings slice is returned unchanged, so the drill-down
// still lists every affected package.
func summarize(findings []models.VulnFinding) (store.VulnSummary, []models.VulnFinding) {
	type agg struct {
		severity string
		cvss     float64
		fixState string
	}
	byCVE := map[string]*agg{}
	var order []string
	for _, f := range findings {
		state := models.FixStateOf(f)
		a, ok := byCVE[f.CVE]
		if !ok {
			byCVE[f.CVE] = &agg{severity: f.Severity, cvss: f.CVSSScore, fixState: state}
			order = append(order, f.CVE)
			continue
		}
		if f.CVSSScore > a.cvss {
			a.cvss = f.CVSSScore
		}
		if severityRank(f.Severity) < severityRank(a.severity) {
			a.severity = f.Severity
		}
		a.fixState = models.MoreActionableFixState(a.fixState, state)
	}

	var sum store.VulnSummary
	sum.Total = len(order)
	for _, cve := range order {
		a := byCVE[cve]
		if a.cvss > sum.MaxCVSS {
			sum.MaxCVSS = a.cvss
		}
		fixable := a.fixState == models.FixStateFixed
		switch a.fixState {
		case models.FixStateFixed:
			sum.Fixable++
			if a.cvss > sum.FixableMaxCVSS {
				sum.FixableMaxCVSS = a.cvss
			}
		case models.FixStateWontFix:
			sum.WontFix++
		}
		// Severity is counted twice: once over everything (the raw exposure) and
		// once over the fixable subset only. A fully-patched host legitimately
		// carries hundreds of unfixed-upstream criticals, so the raw counts cannot
		// be the headline — the fixable ones are the work.
		switch strings.ToLower(a.severity) {
		case "critical":
			sum.Critical++
			if fixable {
				sum.FixableCritical++
			}
		case "high":
			sum.High++
			if fixable {
				sum.FixableHigh++
			}
		case "medium":
			sum.Medium++
			if fixable {
				sum.FixableMedium++
			}
		case "low":
			sum.Low++
		case "negligible":
			sum.Negligible++
		default:
			sum.Unknown++
		}
	}
	return sum, findings
}

// severityRank orders severities worst-first, so merging a CVE's per-package rows
// keeps the most severe rating. Unrecognized labels rank last.
func severityRank(s string) int {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return 0
	case "high":
		return 1
	case "medium":
		return 2
	case "low":
		return 3
	case "negligible":
		return 4
	default:
		return 5
	}
}

func dedupe(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

// runCapture runs a shell script over the connection, capturing bounded stdout,
// and killing the session if ctx is cancelled.
func runCapture(ctx context.Context, conn *sshgw.Conn, script string) (string, error) {
	sess, err := conn.Client.NewSession()
	if err != nil {
		return "", err
	}
	defer sess.Close()
	var buf capBuffer
	buf.limit = maxCollectBytes
	sess.Stdout = &buf
	done := make(chan error, 1)
	go func() { done <- sess.Run(script) }()
	select {
	case <-ctx.Done():
		_ = sess.Signal(ssh.SIGKILL)
		_ = sess.Close()
		return "", ctx.Err()
	case rerr := <-done:
		if buf.truncated {
			return "", fmt.Errorf("package data exceeded %d bytes", maxCollectBytes)
		}
		if rerr != nil {
			return "", fmt.Errorf("collect command failed: %w", rerr)
		}
		return string(buf.buf), nil
	}
}

// capBuffer accumulates output up to limit bytes.
type capBuffer struct {
	limit     int
	buf       []byte
	truncated bool
}

func (b *capBuffer) Write(p []byte) (int, error) {
	if room := b.limit - len(b.buf); room > 0 {
		if len(p) > room {
			b.buf = append(b.buf, p[:room]...)
			b.truncated = true
		} else {
			b.buf = append(b.buf, p...)
		}
	} else if len(p) > 0 {
		b.truncated = true
	}
	return len(p), nil
}

// windowsWarning describes a Windows scan that completed without being able to assess
// what it found.
//
// "0 critical" normally means a host is clean. On a scan whose missing updates could
// not be matched to CVEs it means the question was never answered, and the two are
// indistinguishable in the numbers — so the scan has to say which one it is. The count
// is included because it is what makes the warning checkable: an operator can see
// whether it covers everything found or only part of it.
func windowsWarning(unmapped int) string {
	if unmapped <= 0 {
		return ""
	}
	return fmt.Sprintf("%d missing security update(s) could not be matched to CVEs: the "+
		"MSRC mapping has no entry for them, so their severity is unknown and they are "+
		"NOT counted in the critical/high/medium totals. Import or update the MSRC data "+
		"(Vulnerabilities -> Vulnerability data) and scan again.", unmapped)
}
