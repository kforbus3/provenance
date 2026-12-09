package backupcopy

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"golang.org/x/crypto/ssh"

	"github.com/kforbus3/provenance/backend/internal/backup"
	"github.com/kforbus3/provenance/backend/internal/models"
)

// --- an SSH server that runs what it is given with /bin/sh ------------------

// startShellServer stands in for the target host: every exec request runs under
// /bin/sh with the session's stdin, stdout and stderr, and its exit status is
// returned -- which is exactly what the copier relies on from a real sshd.
func startShellServer(t *testing.T) string {
	t.Helper()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(priv)
	cfg := &ssh.ServerConfig{NoClientAuth: true}
	cfg.AddHostKey(signer)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			nc, err := ln.Accept()
			if err != nil {
				return
			}
			go func(nc net.Conn) {
				_, chans, reqs, err := ssh.NewServerConn(nc, cfg)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				for nch := range chans {
					ch, creqs, err := nch.Accept()
					if err != nil {
						continue
					}
					go func() {
						for req := range creqs {
							if req.Type != "exec" {
								_ = req.Reply(false, nil)
								continue
							}
							n := binary.BigEndian.Uint32(req.Payload)
							cmdline := string(req.Payload[4 : 4+n])
							_ = req.Reply(true, nil)
							cmd := exec.Command("/bin/sh", "-c", cmdline)
							cmd.Stdin, cmd.Stdout, cmd.Stderr = ch, ch, ch.Stderr()
							code := 0
							if err := cmd.Run(); err != nil {
								var ee *exec.ExitError
								code = 1
								if errors.As(err, &ee) {
									code = ee.ExitCode()
								}
							}
							status := make([]byte, 4)
							binary.BigEndian.PutUint32(status, uint32(code))
							_, _ = ch.SendRequest("exit-status", false, status)
							_ = ch.Close()
							return
						}
					}()
				}
			}(nc)
		}
	}()
	return ln.Addr().String()
}

// --- fakes ---------------------------------------------------------------

type memStore struct {
	settings map[string][]byte
	host     *models.Host
	audits   []models.AuditEvent
}

func (m *memStore) GetSetting(_ context.Context, k string) (json.RawMessage, error) {
	return m.settings[k], nil
}
func (m *memStore) SetSetting(_ context.Context, k string, v any) error {
	b, err := json.Marshal(v)
	m.settings[k] = b
	return err
}
func (m *memStore) GetHost(_ context.Context, id uuid.UUID) (*models.Host, error) {
	if m.host == nil || m.host.ID != id {
		return nil, errors.New("no such host")
	}
	return m.host, nil
}
func (m *memStore) AppendAudit(_ context.Context, e models.AuditEvent) (*models.AuditEvent, error) {
	m.audits = append(m.audits, e)
	return &e, nil
}

type fakeBackups struct {
	dir    string
	policy backup.Policy
}

func (f *fakeBackups) LoadPolicy(context.Context) backup.Policy { return f.policy }
func (f *fakeBackups) Path(name string) (string, error)         { return filepath.Join(f.dir, name), nil }
func (f *fakeBackups) List(context.Context) ([]backup.Info, error) {
	ents, _ := os.ReadDir(f.dir)
	var out []backup.Info
	for _, e := range ents {
		if strings.HasSuffix(e.Name(), backup.FileSuffix) {
			out = append(out, backup.Info{Name: e.Name()})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name > out[j].Name })
	return out, nil
}

func setup(t *testing.T) (*Copier, *memStore, *fakeBackups, string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("needs a POSIX shell")
	}
	// The copier runs as root wherever the account has non-interactive sudo --
	// which a CI runner does. Here the "target host" is this test process, so a
	// sudo that always declines keeps it on the plain-account path: the files stay
	// readable by the test, and PATH shims are not reset by sudo's secure_path.
	noSudo := t.TempDir()
	if err := os.WriteFile(filepath.Join(noSudo, "sudo"), []byte("#!/bin/sh\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", noSudo+":"+os.Getenv("PATH"))
	addr := startShellServer(t)
	local, target := t.TempDir(), filepath.Join(t.TempDir(), "nas", "provenance-backups")
	h := &models.Host{ID: uuid.New(), Hostname: "nas"}
	st := &memStore{settings: map[string][]byte{}, host: h}
	bk := &fakeBackups{dir: local, policy: backup.Policy{RetentionCount: 7,
		Offsite: backup.OffsitePolicy{Enabled: true, HostID: h.ID.String(), Path: target, Keep: 2}}}
	c := &Copier{store: st, backups: bk, log: slog.New(slog.NewTextHandler(io.Discard, nil)), now: time.Now,
		dial: func(context.Context, *models.Host) (*ssh.Client, func(), error) {
			cl, err := ssh.Dial("tcp", addr, &ssh.ClientConfig{User: "prov",
				HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second}) //nolint:gosec // test server
			if err != nil {
				return nil, nil, err
			}
			return cl, func() { _ = cl.Close() }, nil
		}}
	return c, st, bk, target
}

func writeBackup(t *testing.T, dir, stamp string, body []byte) backup.Info {
	t.Helper()
	name := backup.FilePrefix + stamp + backup.FileSuffix
	if err := os.WriteFile(filepath.Join(dir, name), body, 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(dir, name+backup.HMACSuffix), []byte("tag-"+stamp+"\n"), 0o600)
	return backup.Info{Name: name}
}

// The point of the feature: a verified copy on another machine, the tag beside
// it, the target's own retention applied, and the outcome on record.
func TestABackupIsCopiedVerifiedAndThePruneKeepsTheNewest(t *testing.T) {
	c, st, bk, target := setup(t)
	body := make([]byte, 3<<20) // big enough to span many SSH window updates
	_, _ = rand.Read(body)
	var last backup.Info
	for _, stamp := range []string{"20261206-030000", "20261207-030000", "20261208-030000"} {
		last = writeBackup(t, bk.dir, stamp, body)
		if err := c.Copy(context.Background(), last); err != nil {
			t.Fatalf("copy %s: %v", stamp, err)
		}
	}
	got, err := os.ReadFile(filepath.Join(target, last.Name))
	if err != nil {
		t.Fatalf("the copy is not on the target: %v", err)
	}
	sum := sha256.Sum256(body)
	if hex.EncodeToString(sum[:]) != hex.EncodeToString(func() []byte { s := sha256.Sum256(got); return s[:] }()) {
		t.Fatal("the copy's content differs from the backup")
	}
	if tag, _ := os.ReadFile(filepath.Join(target, last.Name+backup.HMACSuffix)); string(tag) != "tag-20261208-030000\n" {
		t.Fatalf("the HMAC tag did not travel with the backup: %q", tag)
	}
	ents, _ := os.ReadDir(target)
	var names []string
	for _, e := range ents {
		names = append(names, e.Name())
	}
	sort.Strings(names)
	want := []string{
		"prov-backup-20261207-030000.sql.enc", "prov-backup-20261207-030000.sql.enc.hmac",
		"prov-backup-20261208-030000.sql.enc", "prov-backup-20261208-030000.sql.enc.hmac",
	}
	if strings.Join(names, ",") != strings.Join(want, ",") {
		t.Fatalf("target holds %v, want the newest two with their tags (no .part files)", names)
	}
	if fi, _ := os.Stat(target); fi.Mode().Perm() != 0o700 {
		t.Fatalf("target directory mode = %v, want 0700", fi.Mode().Perm())
	}
	s := c.LoadStatus(context.Background())
	if s.LastCopied != last.Name || s.LastSHA256 != hex.EncodeToString(sum[:]) || s.Copies != 2 ||
		s.LastError != "" || s.Host != "nas" || s.LastSuccessAt == nil {
		t.Fatalf("status = %+v", s)
	}
	if n := len(st.audits); n != 3 || st.audits[n-1].Action != "backup.offsite_copy" {
		t.Fatalf("audits = %+v", st.audits)
	}
}

// A failure is recorded with when the run of failures began, and clears on the
// next success.
func TestAFailedCopyIsRecordedAndDatedFromItsStart(t *testing.T) {
	c, st, bk, target := setup(t)
	info := writeBackup(t, bk.dir, "20261208-030000", []byte("encrypted"))
	// A regular file where the target directory should be: mkdir -p fails.
	if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, []byte("in the way"), 0o600); err != nil {
		t.Fatal(err)
	}
	t0 := time.Date(2026, 12, 9, 3, 0, 0, 0, time.UTC)
	c.now = func() time.Time { return t0 }
	if err := c.Copy(context.Background(), info); err == nil {
		t.Fatal("a copy into a path that is a file succeeded")
	}
	c.now = func() time.Time { return t0.Add(24 * time.Hour) }
	_ = c.Copy(context.Background(), info)
	s := c.LoadStatus(context.Background())
	if s.LastError == "" || s.ErrorSince == nil || !s.ErrorSince.Equal(t0) || s.LastSuccessAt != nil {
		t.Fatalf("status after two failures = %+v", s)
	}
	if st.audits[len(st.audits)-1].Action != "backup.offsite_copy_failed" {
		t.Fatalf("the failure was not audited: %+v", st.audits)
	}
	_ = os.Remove(target)
	if err := c.Copy(context.Background(), info); err != nil {
		t.Fatalf("copy after clearing the obstacle: %v", err)
	}
	if s = c.LoadStatus(context.Background()); s.LastError != "" || s.ErrorSince != nil || s.LastSuccessAt == nil {
		t.Fatalf("a success did not clear the failure: %+v", s)
	}
}

func TestOnlyBackupNamesArePruned(t *testing.T) {
	listing := "prov-backup-20261208-030000.sql.enc\nprov-backup-20261207-030000.sql.enc\n" +
		"prov-backup-20261206-030000.sql.enc\nprov-backup-x.sql.enc\nimportant.txt\n" +
		"prov-backup-20261205-030000.sql.enc; rm -rf /\n"
	got := toRemove(listing, 2)
	if strings.Join(got, ",") != "prov-backup-20261206-030000.sql.enc" {
		t.Fatalf("would remove %v", got)
	}
	if toRemove(listing, 0) == nil {
		t.Fatal("keep 0 must still keep one")
	}
}

func TestOffsitePathsAreChecked(t *testing.T) {
	for _, bad := range []string{"", "/", "relative/dir", "/mnt/../etc", "/mnt/p03/x y", "/mnt/$(id)", "/a//b"} {
		if backup.ValidateOffsitePath(bad) == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	for _, good := range []string{"/mnt/p03/backups/provenance", "/srv/prov-backups_1"} {
		if err := backup.ValidateOffsitePath(good); err != nil {
			t.Errorf("refused %q: %v", good, err)
		}
	}
}

func TestNothingIsCopiedWhenSwitchedOff(t *testing.T) {
	c, _, bk, target := setup(t)
	bk.policy.Offsite.Enabled = false
	info := writeBackup(t, bk.dir, "20261208-030000", []byte("x"))
	c.AfterCreate(context.Background(), info)
	if _, err := os.Stat(target); !os.IsNotExist(err) {
		t.Fatal("a copy was made with off-box copies switched off")
	}
}

// A copy whose checksum on the target does not match is not a backup: it must
// fail, and must not be left behind looking like one.
func TestACopyThatDoesNotMatchIsRemovedAndFails(t *testing.T) {
	shim := t.TempDir()
	if err := os.WriteFile(filepath.Join(shim, "sha256sum"),
		[]byte("#!/bin/sh\necho 'deadbeef  '\"$1\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", shim+":"+os.Getenv("PATH")) // the "target host" runs the shim
	c, _, bk, target := setup(t)
	info := writeBackup(t, bk.dir, "20261208-030000", []byte("encrypted"))
	err := c.Copy(context.Background(), info)
	if err == nil || !strings.Contains(err.Error(), "SHA-256") {
		t.Fatalf("a mismatched copy: err = %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(target, info.Name)); !os.IsNotExist(statErr) {
		t.Fatal("the mismatched copy was left on the target")
	}
	if s := c.LoadStatus(context.Background()); s.LastSuccessAt != nil || s.LastCopied != "" {
		t.Fatalf("a mismatched copy was recorded as copied: %+v", s)
	}
}

func TestTheVerdictSaysWhetherTheBackupsExistElsewhere(t *testing.T) {
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	ago := func(d time.Duration) *time.Time { t := now.Add(-d); return &t }
	on := backup.Policy{IntervalHours: 24, Offsite: backup.OffsitePolicy{Enabled: true, Path: "/mnt/p03/prov"}}
	newest := &backup.Info{Name: "prov-backup-20261209-030000.sql.enc", CreatedAt: now.Add(-9 * time.Hour)}
	cases := []struct {
		name  string
		pol   backup.Policy
		st    Status
		level string
	}{
		{"off", backup.Policy{}, Status{}, "off"},
		{"never worked", on, Status{LastError: "reaching nas: timeout"}, "critical"},
		{"stale for three intervals", on, Status{LastSuccessAt: ago(80 * time.Hour), LastCopied: "old"}, "critical"},
		{"last attempt failed", on, Status{LastSuccessAt: ago(30 * time.Hour), LastError: "disk full"}, "warning"},
		{"newest not copied", on, Status{LastSuccessAt: ago(30 * time.Hour), LastCopied: "prov-backup-20261208-030000.sql.enc"}, "warning"},
		{"current", on, Status{LastSuccessAt: ago(9 * time.Hour), LastCopied: newest.Name, Host: "nas", Copies: 7}, "ok"},
	}
	for _, c := range cases {
		lv, detail := Verdict(now, c.pol, c.st, newest)
		if lv != c.level || detail == "" {
			t.Errorf("%s: %s (%s), want %s", c.name, lv, detail, c.level)
		}
	}
	if _, d := Verdict(now, on, cases[5].st, newest); !strings.Contains(d, "nas:/mnt/p03/prov") || !strings.Contains(d, "SHA-256 verified") {
		t.Errorf("current detail = %q", d)
	}
}
