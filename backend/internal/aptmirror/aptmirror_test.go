package aptmirror

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ulikunitz/xz"

	"github.com/kforbus3/provenance/backend/internal/store"
)

// --- a fake archive -------------------------------------------------------

type archive struct {
	mu       sync.Mutex
	origin   string
	date     string
	packages map[string]string // name -> version
	gz       bool
	xzOnly   bool // list the uncompressed index but serve only .xz, as Debian's security archive does
	fail     bool
	hits     int
}

func (a *archive) set(date string, pkgs map[string]string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.date, a.packages = date, pkgs
}

func (a *archive) index() []byte {
	var b strings.Builder
	for n, v := range a.packages {
		fmt.Fprintf(&b, "Package: %s\nVersion: %s\nArchitecture: amd64\nDescription: x\n long line\n\n", n, v)
	}
	if a.xzOnly {
		var buf bytes.Buffer
		xw, _ := xz.NewWriter(&buf)
		_, _ = xw.Write([]byte(b.String()))
		_ = xw.Close()
		return buf.Bytes()
	}
	if !a.gz {
		return []byte(b.String())
	}
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	_, _ = zw.Write([]byte(b.String()))
	_ = zw.Close()
	return buf.Bytes()
}

func (a *archive) handler(suite string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a.mu.Lock()
		defer a.mu.Unlock()
		a.hits++
		if a.fail {
			http.Error(w, "boom", http.StatusInternalServerError)
			return
		}
		base := "/dists/" + suite + "/"
		idx := "main/binary-amd64/Packages"
		if a.gz {
			idx += ".gz"
		}
		switch r.URL.Path {
		case base + "Release":
			size := 0
			if len(a.packages) > 0 {
				size = 100 * len(a.packages)
			}
			fmt.Fprintf(w, "Origin: %s\nSuite: %s\nDate: %s\nComponents: main\nArchitectures: amd64\nSHA256:\n"+
				" abc %d main/binary-amd64/Packages\n abc 40 main/binary-amd64/Packages.gz\n abc 32 main/binary-amd64/Packages.xz\n",
				a.origin, suite, a.date, size)
			_ = idx
		case base + "main/binary-amd64/Packages.gz":
			if !a.gz || a.xzOnly {
				http.NotFound(w, r) // listed, not served
				return
			}
			_, _ = w.Write(a.index())
		case base + "main/binary-amd64/Packages":
			if a.gz || a.xzOnly {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write(a.index())
		case base + "main/binary-amd64/Packages.xz":
			if !a.xzOnly {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write(a.index())
		default:
			http.NotFound(w, r)
		}
	})
}

// --- a fake store ---------------------------------------------------------

type memStore struct {
	settings []byte
	uses     []store.AptSourceUse
	checks   map[string]store.AptMirrorCheck
}

func (m *memStore) GetSetting(context.Context, string) (json.RawMessage, error) {
	return m.settings, nil
}
func (m *memStore) AptSourcesInUse(context.Context) ([]store.AptSourceUse, error) {
	return m.uses, nil
}
func (m *memStore) ListAptMirrorChecks(context.Context) ([]store.AptMirrorCheck, error) {
	out := []store.AptMirrorCheck{}
	for _, c := range m.checks {
		out = append(out, c)
	}
	return out, nil
}
func (m *memStore) SaveAptMirrorCheck(_ context.Context, c store.AptMirrorCheck) error {
	m.checks[Key(c.MirrorURI, c.Suite)] = c
	return nil
}
func (m *memStore) DeleteAptMirrorCheck(_ context.Context, u, s string) error {
	delete(m.checks, Key(u, s))
	return nil
}

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// setup serves a mirror and an "official" upstream for trixie-security and points
// the checker's upstream at the fake one through a settings override, the way an
// operator would for an archive the codename table does not know.
func setup(t *testing.T) (*Checker, *memStore, *archive, *archive, func(time.Time)) {
	t.Helper()
	mirror := &archive{origin: "Debian", gz: true}
	up := &archive{origin: "Debian"}
	ms := httptest.NewServer(mirror.handler("trixie-security"))
	us := httptest.NewServer(up.handler("trixie-security"))
	t.Cleanup(ms.Close)
	t.Cleanup(us.Close)
	st := &memStore{checks: map[string]store.AptMirrorCheck{}}
	st.uses = []store.AptSourceUse{{URI: ms.URL + "/", Suite: "trixie-security", Component: "main", Arch: "amd64", Hosts: 12}}
	set, _ := json.Marshal(Settings{Upstreams: map[string]string{Key(ms.URL+"/", "trixie-security"): us.URL}})
	st.settings = set
	c := New(st, quiet())
	c.client = http.DefaultClient
	c.validate = func(string) error { return nil }
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	c.now = func() time.Time { return now }
	return c, st, mirror, up, func(t time.Time) { now = t }
}

func only(st *memStore) store.AptMirrorCheck {
	for _, c := range st.checks {
		return c
	}
	return store.AptMirrorCheck{}
}

// The failure this exists for: the mirror's sync "succeeds" while its security
// suite stays where it was, and every host looks patched because nothing new is
// ever pending.
func TestAMirrorBehindUpstreamIsNamedAndDated(t *testing.T) {
	c, st, mirror, up, at := setup(t)
	mirror.set("Wed, 9 Dec 2026 03:02:25 UTC", map[string]string{
		"openssl": "3.5.1-1", "bash": "5.2-1", "only-on-the-mirror": "1.0"})
	up.set("Wed, 09 Dec 2026 08:06:47 UTC", map[string]string{
		"openssl": "3.5.4-1", "bash": "5.2-1", "not-mirrored": "2.0"})
	t0 := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)

	if err := c.Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	r := only(st)
	if r.Outdated != 1 || len(r.Behind) != 1 || r.Behind[0].Package != "openssl" ||
		r.Behind[0].Mirror != "3.5.1-1" || r.Behind[0].Upstream != "3.5.4-1" ||
		r.BehindSince == nil || !r.BehindSince.Equal(t0) || r.Error != "" {
		t.Fatalf("first check: %+v", r)
	}
	if r.MirrorDate == nil || r.MirrorDate.Day() != 9 || r.UpstreamDate == nil {
		t.Fatalf("dates not parsed (one has a single-digit day): %+v %+v", r.MirrorDate, r.UpstreamDate)
	}

	// Nothing republished: the indexes are not downloaded again.
	hits := mirror.hits
	at(t0.Add(3 * time.Hour))
	if err := c.Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	if mirror.hits != hits+1 { // the Release file only
		t.Fatalf("re-downloaded unchanged indexes: %d requests, want 1", mirror.hits-hits)
	}

	// Upstream moves on again while the mirror stays put: still behind since the
	// FIRST sighting, not since the latest upload.
	up.set("Thu, 10 Dec 2026 08:00:00 UTC", map[string]string{"openssl": "3.5.5-1", "bash": "5.2-1"})
	at(t0.Add(24 * time.Hour))
	if err := c.Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	r = only(st)
	if r.Outdated != 1 || r.Behind[0].Upstream != "3.5.5-1" || !r.BehindSince.Equal(t0) {
		t.Fatalf("after upstream moved: %+v", r)
	}

	// The mirror catches up.
	mirror.set("Fri, 11 Dec 2026 03:02:00 UTC", map[string]string{"openssl": "3.5.5-1", "bash": "5.2-1"})
	at(t0.Add(40 * time.Hour))
	if err := c.Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	if r = only(st); r.Outdated != 0 || len(r.Behind) != 0 || r.BehindSince != nil {
		t.Fatalf("after catching up: %+v", r)
	}
}

// Docker publishes its own repository under the suite "trixie". It is not a
// mirror of anything and must not be reported as one that is behind.
func TestARepositoryThatIsNotAMirrorOfUpstreamIsSkipped(t *testing.T) {
	c, st, mirror, up, _ := setup(t)
	// The override in setup vouches for the pair; read the fake upstream's URL out
	// of it and drop it, so the Origin check is what decides.
	var set Settings
	_ = json.Unmarshal(st.settings, &set)
	upstreamURL := set.Upstreams[Key(st.uses[0].URI, "trixie-security")]
	st.settings = nil
	mirror.origin = "Docker"
	mirror.set("Wed, 9 Dec 2026 03:02:25 UTC", map[string]string{"docker-ce": "29.0"})
	up.set("Wed, 9 Dec 2026 03:02:25 UTC", map[string]string{"docker-ce": "30.0"})
	sts := planSuites(st.uses, Settings{}, nil)
	if len(sts) != 1 || sts[0].Upstream != "https://security.debian.org/debian-security" {
		t.Fatalf("plan: %+v", sts)
	}
	// Point the codename's upstream at the fake archive, not vouched for.
	s := sts[0]
	s.Upstream = upstreamURL
	_, skip := c.checkSuite(context.Background(), s, nil)
	if !strings.Contains(skip, `Origin: "Docker"`) {
		t.Fatalf("skip = %q, want the Origin mismatch named", skip)
	}
}

func TestAFailingMirrorKeepsWhatWasKnownAndDatesTheFailure(t *testing.T) {
	c, st, mirror, up, at := setup(t)
	mirror.set("Wed, 9 Dec 2026 03:02:25 UTC", map[string]string{"openssl": "3.5.1-1"})
	up.set("Wed, 09 Dec 2026 08:06:47 UTC", map[string]string{"openssl": "3.5.4-1"})
	t0 := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	if err := c.Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	mirror.fail = true
	at(t0.Add(time.Hour))
	if err := c.Check(context.Background()); err == nil {
		t.Fatal("a failed comparison must surface in the job status")
	}
	at(t0.Add(5 * time.Hour))
	_ = c.Check(context.Background())
	r := only(st)
	if r.Error == "" || r.ErrorSince == nil || !r.ErrorSince.Equal(t0.Add(time.Hour)) {
		t.Fatalf("failure not dated from its start: %+v", r)
	}
	if r.Outdated != 1 || r.BehindSince == nil || !r.BehindSince.Equal(t0) {
		t.Fatalf("a failed check threw away what was known: %+v", r)
	}
}

func TestSuitesAreMappedToTheirOfficialArchive(t *testing.T) {
	uses := []store.AptSourceUse{
		{URI: "http://repo.homenet.com/", Suite: "trixie", Component: "main", Arch: "amd64", Hosts: 14},
		{URI: "http://repo.homenet.com/", Suite: "trixie", Component: "contrib", Arch: "amd64", Hosts: 3},
		{URI: "http://repo.homenet.com/", Suite: "trixie-security", Component: "main", Arch: "amd64", Hosts: 14},
		{URI: "http://repo.homenet.com/", Suite: "trixie-updates", Component: "main", Arch: "arm64", Hosts: 1},
		{URI: "https://deb.debian.org/debian/", Suite: "trixie", Component: "main", Arch: "amd64", Hosts: 1},
		{URI: "https://developer.download.nvidia.com/compute/cuda/repos/debian13/x86_64/", Suite: "/", Hosts: 1},
		{URI: "http://ubuntu-mirror.lan/ubuntu/", Suite: "noble-security", Component: "main", Arch: "amd64", Hosts: 2},
		{URI: "http://repo.homenet.com/", Suite: "trixie-backports", Component: "main", Arch: "amd64", Hosts: 1},
	}
	set := Settings{Upstreams: map[string]string{Key("http://repo.homenet.com/", "trixie-backports"): ""}}
	got := map[string]Suite{}
	for _, s := range planSuites(uses, set, map[string]string{}) {
		got[Key(s.MirrorURI, s.Suite)] = s
	}
	want := map[string]string{
		"http://repo.homenet.com/|trixie":                 "https://deb.debian.org/debian",
		"http://repo.homenet.com/|trixie-security":        "https://security.debian.org/debian-security",
		"http://repo.homenet.com/|trixie-updates":         "https://deb.debian.org/debian",
		"http://ubuntu-mirror.lan/ubuntu/|noble-security": "http://security.ubuntu.com/ubuntu",
	}
	for k, up := range want {
		if got[k].Upstream != up || got[k].Skip != "" {
			t.Errorf("%s: %+v, want upstream %s", k, got[k], up)
		}
	}
	if s := got["http://repo.homenet.com/|trixie"]; s.Hosts != 14 || strings.Join(s.Components, ",") != "contrib,main" {
		t.Errorf("components/hosts not merged: %+v", s)
	}
	if got["https://deb.debian.org/debian/|trixie"].Skip == "" {
		t.Error("the official archive was not skipped")
	}
	if got["https://developer.download.nvidia.com/compute/cuda/repos/debian13/x86_64/|/"].Skip == "" {
		t.Error("a flat third-party repository was not skipped")
	}
	if got["http://repo.homenet.com/|trixie-backports"].Skip != "skipped in settings" {
		t.Error("an empty override must skip the suite")
	}
}

// Debian's security and updates archives list the uncompressed Packages index in
// their Release files and serve only Packages.xz. Taking the listing at its word
// failed every comparison of the one suite this check matters most for.
func TestAnIndexListedButNotServedFallsBackToXZ(t *testing.T) {
	c, st, mirror, up, _ := setup(t)
	up.xzOnly = true
	mirror.set("Wed, 9 Dec 2026 03:02:25 UTC", map[string]string{"openssl": "3.5.1-1"})
	up.set("Wed, 09 Dec 2026 08:06:47 UTC", map[string]string{"openssl": "3.5.4-1"})
	if err := c.Check(context.Background()); err != nil {
		t.Fatalf("check: %v (%+v)", err, only(st))
	}
	if r := only(st); r.Outdated != 1 || r.Error != "" {
		t.Fatalf("xz-only upstream: %+v", r)
	}
}

// "Nothing compared" must never read as "up to date".
func TestAnIndexThatParsesToNothingIsAnError(t *testing.T) {
	c, st, mirror, up, _ := setup(t)
	mirror.set("Wed, 9 Dec 2026 03:02:25 UTC", map[string]string{"openssl": "3.5.1-1"})
	up.set("Wed, 09 Dec 2026 08:06:47 UTC", map[string]string{"": ""}) // listed with content, parses to nothing
	if err := c.Check(context.Background()); err == nil {
		t.Fatalf("an empty parse passed: %+v", only(st))
	}
	if r := only(st); !strings.Contains(r.Error, "parsed to no packages") {
		t.Fatalf("error = %q", r.Error)
	}
	up.set("Thu, 10 Dec 2026 08:06:47 UTC", map[string]string{"openssl": "3.5.1-1", "bash": "5.2-1"})
	if err := c.Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	if r := only(st); r.Compared != 1 || r.Outdated != 0 || r.Error != "" || r.ErrorSince != nil {
		t.Fatalf("recovered check: %+v", r)
	}
}

// An empty component (contrib in a security suite) is listed at 0 bytes. It is a
// real, empty index -- not a parse failure.
func TestAnEmptyComponentIsNotAFailure(t *testing.T) {
	c, st, mirror, up, _ := setup(t)
	up.xzOnly = true
	mirror.set("Wed, 9 Dec 2026 03:02:25 UTC", map[string]string{})
	up.set("Wed, 09 Dec 2026 08:06:47 UTC", map[string]string{})
	if err := c.Check(context.Background()); err != nil {
		t.Fatalf("an empty component failed the check: %v (%+v)", err, only(st))
	}
	if r := only(st); r.Error != "" || r.Compared != 0 {
		t.Fatalf("empty component: %+v", r)
	}
}
