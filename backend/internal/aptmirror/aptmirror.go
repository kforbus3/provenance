// Package aptmirror checks that the package mirrors the fleet installs from are
// keeping up with the official archive.
//
// Every "updates available" count Provenance shows is read from the indexes a
// host's mirror serves. A mirror that stops refreshing makes the fleet look
// patched -- nothing is pending because nothing new arrives -- and its sync job
// can go on reporting success throughout: in August a LAN mirror reported
// "synced 12/12" every night for days while its security suite never changed,
// because the CDN behind plain-HTTP deb.debian.org kept serving it stale files.
//
// So the check does not ask the mirror whether it synced. For every mirror suite
// a host reads (apt's own `indextargets`, collected by the monitor), it fetches
// the mirror's package indexes and the official archive's over HTTPS, and lists
// the packages the mirror serves at an older version. Each is remembered with
// when it was first seen behind, so a mirror an ordinary nightly sync away from
// current is not an alarm and one a weekend behind is.
//
// Only mirrors whose Release file says Origin: Debian or Origin: Ubuntu are
// compared -- a third-party repository can use a Debian codename as its suite
// (Docker's does) and has nothing to be compared with. Packages the mirror does
// not carry at all are ignored: a mirror filtered on purpose is not stale.
package aptmirror

import (
	"bufio"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ulikunitz/xz"

	"github.com/kforbus3/provenance/backend/internal/debversion"
	"github.com/kforbus3/provenance/backend/internal/ssrf"
	"github.com/kforbus3/provenance/backend/internal/store"
)

// SettingKey stores Settings.
const SettingKey = "apt_mirror_check"

// Settings are the operator's choices. The zero value checks every mirror it can
// map to an official archive.
type Settings struct {
	Disabled bool `json:"disabled"`
	// Upstreams overrides the official archive a mirror suite is compared with,
	// keyed "<mirror uri>|<suite>". An empty value skips that suite.
	Upstreams map[string]string `json:"upstreams,omitempty"`
}

// Thresholds for how long a package may be behind. A nightly sync leaves a mirror
// up to a day behind by design; 30 hours is "missed a night".
const (
	WarnAfter     = 30 * time.Hour
	CriticalAfter = 72 * time.Hour
	// ErrorAfter is how long checks may keep failing before it is an alert: one
	// failed fetch is a blip, half a day of them is a mirror (or path) that is down.
	ErrorAfter = 12 * time.Hour
	// recheckAfter bounds how long an unchanged pair of Release dates is trusted
	// before the indexes are compared again anyway.
	recheckAfter = 24 * time.Hour
	// behindCap bounds how many outdated packages are stored per suite.
	behindCap = 200
)

// Store is the part of store.Store the checker uses.
type Store interface {
	GetSetting(ctx context.Context, key string) (json.RawMessage, error)
	AptSourcesInUse(ctx context.Context) ([]store.AptSourceUse, error)
	ListAptMirrorChecks(ctx context.Context) ([]store.AptMirrorCheck, error)
	SaveAptMirrorCheck(ctx context.Context, c store.AptMirrorCheck) error
	DeleteAptMirrorCheck(ctx context.Context, mirrorURI, suite string) error
}

// Checker compares mirrors with their upstream archives.
type Checker struct {
	store    Store
	client   *http.Client
	validate func(string) error // ssrf.ValidateURL; tests serving from loopback replace it
	log      *slog.Logger
	now      func() time.Time

	mu      sync.Mutex
	skips   map[string]string // key -> why it was not compared, from the last run
	busy    sync.Mutex
	running atomic.Bool
}

// Running reports whether a check is in progress.
func (c *Checker) Running() bool { return c.running.Load() }

// New builds a checker. The HTTP client refuses loopback and link-local targets:
// mirror URLs are reported by hosts, and a host must not be able to point the
// backend at its own metadata endpoint or local services.
func New(st Store, log *slog.Logger) *Checker {
	return &Checker{store: st, client: ssrf.SafeClient(2 * time.Minute), validate: ssrf.ValidateURL,
		log: log, now: time.Now, skips: map[string]string{}}
}

// Suite is one mirror suite the fleet reads.
type Suite struct {
	MirrorURI  string   `json:"mirrorUri"`
	Suite      string   `json:"suite"`
	Components []string `json:"components"`
	Archs      []string `json:"archs"`
	Hosts      int      `json:"hosts"`
	// Upstream is the archive it is compared with; UpstreamOverridden says it came
	// from Settings rather than the codename.
	Upstream           string `json:"upstream"`
	UpstreamOverridden bool   `json:"upstreamOverridden,omitempty"`
	// Skip says why the suite is not compared, when it is not.
	Skip string `json:"skip,omitempty"`
}

// Key identifies a mirror suite in Settings.Upstreams and the skip map.
func Key(mirrorURI, suite string) string { return mirrorURI + "|" + suite }

// LoadSettings reads the operator's choices.
func (c *Checker) LoadSettings(ctx context.Context) Settings {
	var s Settings
	if raw, err := c.store.GetSetting(ctx, SettingKey); err == nil && len(raw) > 0 {
		_ = json.Unmarshal(raw, &s)
	}
	return s
}

// Suites lists what the fleet reads and how each suite will be checked.
func (c *Checker) Suites(ctx context.Context) ([]Suite, error) {
	uses, err := c.store.AptSourcesInUse(ctx)
	if err != nil {
		return nil, err
	}
	set := c.LoadSettings(ctx)
	c.mu.Lock()
	skips := make(map[string]string, len(c.skips))
	for k, v := range c.skips {
		skips[k] = v
	}
	c.mu.Unlock()
	return planSuites(uses, set, skips), nil
}

func planSuites(uses []store.AptSourceUse, set Settings, skips map[string]string) []Suite {
	type acc struct {
		s     Suite
		comps map[string]bool
		archs map[string]bool
		hosts int
	}
	by := map[string]*acc{}
	var order []string
	for _, u := range uses {
		k := Key(u.URI, u.Suite)
		a := by[k]
		if a == nil {
			a = &acc{s: Suite{MirrorURI: u.URI, Suite: u.Suite}, comps: map[string]bool{}, archs: map[string]bool{}}
			by[k] = a
			order = append(order, k)
		}
		if u.Component != "" {
			a.comps[u.Component] = true
		}
		if u.Arch != "" {
			a.archs[u.Arch] = true
		}
		if u.Hosts > a.hosts {
			a.hosts = u.Hosts // the widest index of the suite is the closest to "hosts reading it"
		}
	}
	out := make([]Suite, 0, len(order))
	for _, k := range order {
		a := by[k]
		s := a.s
		s.Hosts = a.hosts
		s.Components = keys(a.comps)
		s.Archs = keys(a.archs)
		if o, ok := set.Upstreams[k]; ok {
			s.Upstream, s.UpstreamOverridden = strings.TrimRight(strings.TrimSpace(o), "/"), true
			if s.Upstream == "" {
				s.Skip = "skipped in settings"
			}
		} else if official(s.MirrorURI) {
			s.Skip = "the official archive itself"
		} else if up := officialUpstream(s.Suite); up != "" {
			s.Upstream = up
		} else {
			s.Skip = "not a Debian or Ubuntu suite"
		}
		if s.Skip == "" {
			if why := skips[k]; why != "" {
				s.Skip = why
			}
		}
		out = append(out, s)
	}
	return out
}

func keys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

var (
	debianCodenames = map[string]bool{"buster": true, "bullseye": true, "bookworm": true, "trixie": true,
		"forky": true, "duke": true, "sid": true, "unstable": true, "stable": true, "oldstable": true, "testing": true}
	ubuntuCodenames = map[string]bool{"focal": true, "jammy": true, "noble": true, "oracular": true,
		"plucky": true, "questing": true, "resolute": true}
)

// officialUpstream maps a suite name to the official archive that publishes it.
func officialUpstream(suite string) string {
	code, pocket, _ := strings.Cut(suite, "-")
	switch {
	case debianCodenames[code]:
		switch pocket {
		case "security":
			return "https://security.debian.org/debian-security"
		case "", "updates", "backports", "proposed-updates":
			return "https://deb.debian.org/debian"
		}
	case ubuntuCodenames[code]:
		switch pocket {
		case "security":
			return "http://security.ubuntu.com/ubuntu"
		case "", "updates", "backports", "proposed":
			return "http://archive.ubuntu.com/ubuntu"
		}
	}
	return ""
}

func official(uri string) bool {
	u, err := url.Parse(uri)
	if err != nil {
		return false
	}
	h := strings.ToLower(u.Hostname())
	return h == "debian.org" || strings.HasSuffix(h, ".debian.org") ||
		h == "ubuntu.com" || strings.HasSuffix(h, ".ubuntu.com")
}

// Check compares every suite once. It returns an error naming how many suites
// could not be compared, for the background-job status.
func (c *Checker) Check(ctx context.Context) error {
	c.busy.Lock()
	defer c.busy.Unlock()
	c.running.Store(true)
	defer c.running.Store(false)
	if c.LoadSettings(ctx).Disabled {
		return nil
	}
	suites, err := c.Suites(ctx)
	if err != nil {
		return err
	}
	prevList, err := c.store.ListAptMirrorChecks(ctx)
	if err != nil {
		return err
	}
	prev := map[string]store.AptMirrorCheck{}
	for _, p := range prevList {
		prev[Key(p.MirrorURI, p.Suite)] = p
	}
	skips := map[string]string{}
	live := map[string]bool{}
	failed := 0
	for _, s := range suites {
		k := Key(s.MirrorURI, s.Suite)
		if s.Upstream == "" || (s.Skip != "" && !strings.HasPrefix(s.Skip, "not compared:")) {
			continue
		}
		var p *store.AptMirrorCheck
		if v, ok := prev[k]; ok {
			p = &v
		}
		res, skip := c.checkSuite(ctx, s, p)
		if skip != "" {
			skips[k] = "not compared: " + skip
			continue
		}
		live[k] = true
		if res.Error != "" {
			failed++
		}
		if err := c.store.SaveAptMirrorCheck(ctx, res); err != nil {
			failed++
			c.log.Warn("apt mirror check: saving", "mirror", s.MirrorURI, "suite", s.Suite, "err", err)
		}
	}
	c.mu.Lock()
	c.skips = skips
	c.mu.Unlock()
	for k, p := range prev {
		if !live[k] {
			_ = c.store.DeleteAptMirrorCheck(ctx, p.MirrorURI, p.Suite)
		}
	}
	if failed > 0 {
		return fmt.Errorf("%d mirror suite(s) could not be compared with upstream", failed)
	}
	return nil
}

// checkSuite compares one suite. A non-empty skip means it is not a mirror of the
// archive it would be compared with, and nothing is stored.
func (c *Checker) checkSuite(ctx context.Context, s Suite, prev *store.AptMirrorCheck) (store.AptMirrorCheck, string) {
	now := c.now()
	res := store.AptMirrorCheck{MirrorURI: s.MirrorURI, Suite: s.Suite, UpstreamURI: s.Upstream, CheckedAt: now}
	fail := func(err error) (store.AptMirrorCheck, string) {
		res.Error = err.Error()
		res.ErrorSince = &now
		if prev != nil {
			// What was behind is still the best knowledge there is; keep it.
			res.Outdated, res.Behind, res.BehindSince = prev.Outdated, prev.Behind, prev.BehindSince
			res.MirrorDate, res.UpstreamDate, res.Compared = prev.MirrorDate, prev.UpstreamDate, prev.Compared
			if prev.Error != "" && prev.ErrorSince != nil {
				res.ErrorSince = prev.ErrorSince
			}
		}
		return res, ""
	}
	mrel, err := c.fetchRelease(ctx, strings.TrimRight(s.MirrorURI, "/")+"/dists/"+s.Suite)
	if err != nil {
		return fail(fmt.Errorf("mirror: %w", err))
	}
	urel, err := c.fetchRelease(ctx, s.Upstream+"/dists/"+s.Suite)
	if err != nil {
		return fail(fmt.Errorf("upstream: %w", err))
	}
	if !s.UpstreamOverridden && !strings.EqualFold(mrel.Origin, urel.Origin) {
		return res, fmt.Sprintf("its Release says Origin: %q, not %q", mrel.Origin, urel.Origin)
	}
	res.MirrorDate, res.UpstreamDate = mrel.Date, urel.Date

	if prev != nil && prev.Error == "" && sameTime(prev.MirrorDate, mrel.Date) &&
		sameTime(prev.UpstreamDate, urel.Date) && now.Sub(prev.CheckedAt) < recheckAfter && !prev.CheckedAt.IsZero() {
		// Neither side has published since the last comparison: same answer.
		res.Outdated, res.Behind, res.BehindSince = prev.Outdated, prev.Behind, prev.BehindSince
		res.Compared, res.CheckedAt = prev.Compared, prev.CheckedAt
		return res, ""
	}

	mirror, up := map[string]string{}, map[string]string{}
	compared := 0
	for _, comp := range s.Components {
		for _, arch := range s.Archs {
			path := comp + "/binary-" + arch + "/Packages"
			if !mrel.has(path) {
				continue
			}
			upath := path
			if !urel.has(upath) && urel.has("updates/"+path) {
				upath = "updates/" + path
			}
			if !urel.has(upath) {
				continue
			}
			if err := c.fetchIndex(ctx, strings.TrimRight(s.MirrorURI, "/")+"/dists/"+s.Suite, path, mrel, mirror); err != nil {
				return fail(fmt.Errorf("mirror %s: %w", path, err))
			}
			if err := c.fetchIndex(ctx, s.Upstream+"/dists/"+s.Suite, upath, urel, up); err != nil {
				return fail(fmt.Errorf("upstream %s: %w", upath, err))
			}
			compared++
		}
	}
	if compared == 0 {
		return res, "no package index the hosts read is published by both the mirror and upstream"
	}
	res.Outdated, res.Behind, res.BehindSince = compare(now, mirror, up, prev)
	for name := range mirror {
		if _, ok := up[name]; ok {
			res.Compared++
		}
	}
	return res, ""
}

func sameTime(a, b *time.Time) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return a.Equal(*b)
}

// compare lists packages the mirror serves at a lower version than upstream.
// Each keeps the time it was first seen behind across checks, keyed by package:
// a package that is still behind after upstream moved on again has been behind
// since the first time, not since the latest upload.
func compare(now time.Time, mirror, up map[string]string, prev *store.AptMirrorCheck) (int, []store.AptBehind, *time.Time) {
	first := map[string]time.Time{}
	if prev != nil {
		for _, b := range prev.Behind {
			first[b.Package] = b.FirstSeen
		}
	}
	var all []store.AptBehind
	for name, mv := range mirror {
		uv, ok := up[name]
		if !ok || debversion.Compare(uv, mv) <= 0 {
			continue
		}
		fs, ok := first[name]
		if !ok {
			fs = now
		}
		all = append(all, store.AptBehind{Package: name, Mirror: mv, Upstream: uv, FirstSeen: fs})
	}
	sort.Slice(all, func(i, j int) bool {
		if !all[i].FirstSeen.Equal(all[j].FirstSeen) {
			return all[i].FirstSeen.Before(all[j].FirstSeen)
		}
		return all[i].Package < all[j].Package
	})
	if len(all) == 0 {
		return 0, []store.AptBehind{}, nil
	}
	since := all[0].FirstSeen
	n := len(all)
	if len(all) > behindCap {
		all = all[:behindCap]
	}
	return n, all, &since
}

// notFound is a 404: a file the archive does not serve.
type notFound struct{ url string }

func (e notFound) Error() string { return "GET " + e.url + ": 404 Not Found" }

// release is the part of a Release file the check reads.
type release struct {
	Origin string
	Date   *time.Time
	files  map[string]int64
}

func (r release) has(path string) bool {
	for _, ext := range []string{".gz", ".xz", ""} {
		if _, ok := r.files[path+ext]; ok {
			return true
		}
	}
	return false
}

func (c *Checker) get(ctx context.Context, u string, limit int64) (io.ReadCloser, error) {
	if err := c.validate(u); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusNotFound {
		_ = resp.Body.Close()
		return nil, notFound{u}
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		return nil, fmt.Errorf("GET %s: %s", u, resp.Status)
	}
	return struct {
		io.Reader
		io.Closer
	}{io.LimitReader(resp.Body, limit), resp.Body}, nil
}

func (c *Checker) fetchRelease(ctx context.Context, base string) (release, error) {
	body, err := c.get(ctx, base+"/Release", 16<<20)
	if err != nil {
		return release{}, err
	}
	defer body.Close()
	return parseRelease(body)
}

// parseRelease reads Origin, Date and the index file list (from the SHA256 or
// MD5Sum section; both name the same files).
func parseRelease(r io.Reader) (release, error) {
	rel := release{files: map[string]int64{}}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	inFiles := false
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, " ") {
			if inFiles {
				f := strings.Fields(line)
				if len(f) == 3 {
					n, _ := strconv.ParseInt(f[1], 10, 64)
					rel.files[f[2]] = n
				}
			}
			continue
		}
		key, val, _ := strings.Cut(line, ":")
		val = strings.TrimSpace(val)
		inFiles = key == "SHA256" || key == "MD5Sum" || key == "SHA1" || key == "SHA512"
		switch key {
		case "Origin":
			rel.Origin = val
		case "Date":
			for _, layout := range []string{"Mon, _2 Jan 2006 15:04:05 MST", "Mon, 2 Jan 2006 15:04:05 MST",
				"Mon, 02 Jan 2006 15:04:05 -0700", time.RFC1123, time.RFC1123Z} {
				if t, err := time.Parse(layout, val); err == nil {
					t = t.UTC()
					rel.Date = &t
					break
				}
			}
		}
	}
	if err := sc.Err(); err != nil {
		return rel, err
	}
	if len(rel.files) == 0 {
		return rel, fmt.Errorf("the Release file lists no index files")
	}
	return rel, nil
}

// fetchIndex downloads one Packages index and merges its newest version of each
// package into into. A Release file lists every form of an index, including ones
// the archive does not actually serve -- Debian's security and updates suites list
// the uncompressed Packages and serve only Packages.xz -- so each listed form is
// tried in turn, compressed first, until one downloads.
func (c *Checker) fetchIndex(ctx context.Context, base, path string, rel release, into map[string]string) error {
	// The uncompressed size is what says whether the index has content: an empty
	// component is listed at 0 bytes with a compressed form of a few dozen.
	expected, sized := rel.files[path]
	if !sized {
		expected = -1
	}
	var firstErr error
	for _, ext := range []string{".gz", ".xz", ""} {
		if _, listed := rel.files[path+ext]; !listed {
			continue
		}
		err := c.fetchIndexAs(ctx, base+"/"+path+ext, ext, expected, into)
		if err == nil {
			return nil
		}
		// Report a form that downloaded and failed over one that was not there: "parsed
		// to nothing" says more than the 404 of a form listed but never served.
		var nf notFound
		if firstErr == nil || (errors.As(firstErr, &nf) && !errors.As(err, &nf)) {
			firstErr = err
		}
	}
	if firstErr == nil {
		firstErr = fmt.Errorf("%s is not listed in the Release file", path)
	}
	return firstErr
}

func (c *Checker) fetchIndexAs(ctx context.Context, u, ext string, expected int64, into map[string]string) error {
	body, err := c.get(ctx, u, 512<<20)
	if err != nil {
		return err
	}
	defer body.Close()
	var r io.Reader = body
	switch ext {
	case ".gz":
		zr, err := gzip.NewReader(body)
		if err != nil {
			return err
		}
		defer zr.Close()
		r = zr
	case ".xz":
		xr, err := xz.NewReader(body)
		if err != nil {
			return err
		}
		r = xr
	}
	// Merge only a complete parse: a truncated download must not leave half an
	// index looking like a mirror that dropped packages.
	part := map[string]string{}
	if err := parsePackages(io.LimitReader(r, 1<<30), part); err != nil {
		return err
	}
	// An index the Release file says has content and that parses to nothing is a
	// format this code does not understand -- and "nothing to compare" would be
	// reported as "up to date", the one wrong answer this check exists to prevent.
	if len(part) == 0 && expected > 0 {
		return fmt.Errorf("%s parsed to no packages, though the Release file lists it at %d bytes", u, expected)
	}
	for name, v := range part {
		if cur, ok := into[name]; !ok || debversion.Compare(v, cur) > 0 {
			into[name] = v
		}
	}
	return nil
}

// parsePackages reads Package/Version pairs from a Packages index, keeping the
// highest version of each name.
func parsePackages(r io.Reader, into map[string]string) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 256<<10), 4<<20)
	var pkg, ver string
	flush := func() {
		if pkg != "" && ver != "" {
			if cur, ok := into[pkg]; !ok || debversion.Compare(ver, cur) > 0 {
				into[pkg] = ver
			}
		}
		pkg, ver = "", ""
	}
	for sc.Scan() {
		line := sc.Text()
		switch {
		case line == "":
			flush()
		case strings.HasPrefix(line, "Package:"):
			pkg = strings.TrimSpace(line[len("Package:"):])
		case strings.HasPrefix(line, "Version:"):
			ver = strings.TrimSpace(line[len("Version:"):])
		}
	}
	flush()
	return sc.Err()
}

// Run checks on an interval, on the leader only, recording each pass for the
// background-jobs status. The first pass waits for a monitor sweep to have read
// the hosts' apt sources.
func (c *Checker) Run(ctx context.Context, leader func() bool, record func(error)) {
	pass := func() {
		if leader != nil && !leader() {
			return
		}
		err := c.Check(ctx)
		if err != nil {
			c.log.Warn("apt mirror check", "err", err)
		}
		if record != nil {
			record(err)
		}
	}
	select {
	case <-ctx.Done():
		return
	case <-time.After(5 * time.Minute):
		pass()
	}
	// Every three hours: cheap when nothing was republished (two Release files per
	// suite), and often enough that a mirror a night behind is seen the next morning.
	t := time.NewTicker(3 * time.Hour)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			pass()
		}
	}
}

// Status is a check's verdict for the Health page and the alert source.
func Status(now time.Time, c store.AptMirrorCheck) (level, detail string) {
	host := c.MirrorURI
	if u, err := url.Parse(c.MirrorURI); err == nil && u.Host != "" {
		host = u.Host
	}
	name := host + " " + c.Suite
	behind := func() string {
		var names []string
		for i, b := range c.Behind {
			if i == 3 {
				break
			}
			names = append(names, b.Package+" "+b.Mirror+" < "+b.Upstream)
		}
		more := ""
		if c.Outdated > len(names) {
			more = fmt.Sprintf(" and %d more", c.Outdated-len(names))
		}
		return strings.Join(names, ", ") + more
	}
	switch {
	case c.Error != "" && c.ErrorSince != nil && now.Sub(*c.ErrorSince) >= ErrorAfter:
		return "warning", fmt.Sprintf("%s: the comparison with upstream has failed since %s: %s",
			name, c.ErrorSince.UTC().Format("2006-01-02 15:04 MST"), c.Error)
	case c.Outdated > 0 && c.BehindSince != nil && now.Sub(*c.BehindSince) >= CriticalAfter:
		return "critical", fmt.Sprintf("%s: %d package(s) behind upstream for %s: %s", name, c.Outdated,
			humanAge(now.Sub(*c.BehindSince)), behind())
	case c.Outdated > 0 && c.BehindSince != nil && now.Sub(*c.BehindSince) >= WarnAfter:
		return "warning", fmt.Sprintf("%s: %d package(s) behind upstream for %s: %s", name, c.Outdated,
			humanAge(now.Sub(*c.BehindSince)), behind())
	case c.Outdated > 0:
		return "ok", fmt.Sprintf("%s: %d package(s) newer upstream, within a normal sync (%s): %s", name,
			c.Outdated, humanAge(now.Sub(*c.BehindSince)), behind())
	case c.Error != "":
		return "ok", fmt.Sprintf("%s: last comparison failed (retrying): %s", name, c.Error)
	default:
		return "ok", fmt.Sprintf("%s: current with upstream (%d packages compared)", name, c.Compared)
	}
}

func humanAge(d time.Duration) string {
	if d < 48*time.Hour {
		return fmt.Sprintf("%.0f h", d.Hours())
	}
	return fmt.Sprintf("%.0f days", d.Hours()/24)
}
