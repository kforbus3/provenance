// Package backupcopy puts a copy of every Provenance backup on another machine.
//
// Backups were written to a directory next to the database they protect. On the
// production install both live on the same virtual disk, so whatever loses the
// database -- a disk, a botched restore, the VM -- loses the backups with it, and
// the "7 stored" on the Health page described seven copies of one point of
// failure.
//
// The copy goes to an enrolled host the operator picks (the NAS, typically),
// over the SSH path Provenance already has to every host: no new credential and
// no new protocol. Each file is streamed, its SHA-256 computed on both sides and
// compared, and only a verified copy counts. The target keeps its own retention.
// The files are the encrypted backups exactly as stored locally (with their HMAC
// tags), so the copy holds nothing readable without the backup passphrase.
package backupcopy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"golang.org/x/crypto/ssh"

	"github.com/kforbus3/provenance/backend/internal/backup"
	"github.com/kforbus3/provenance/backend/internal/identity"
	"github.com/kforbus3/provenance/backend/internal/models"
	"github.com/kforbus3/provenance/backend/internal/sshgw"
	"github.com/kforbus3/provenance/backend/internal/store"
)

// StatusKey is where the last copy's outcome is kept.
const StatusKey = "backup_offsite_status"

// Status is the outcome of the most recent copy attempt.
type Status struct {
	LastAttemptAt *time.Time `json:"lastAttemptAt,omitempty"`
	LastSuccessAt *time.Time `json:"lastSuccessAt,omitempty"`
	// LastCopied is the newest backup verified on the target.
	LastCopied string `json:"lastCopied,omitempty"`
	LastSHA256 string `json:"lastSha256,omitempty"`
	Host       string `json:"host,omitempty"`
	Path       string `json:"path,omitempty"`
	// Copies is how many backups the target holds after pruning.
	Copies     int        `json:"copies,omitempty"`
	LastError  string     `json:"lastError,omitempty"`
	ErrorSince *time.Time `json:"errorSince,omitempty"`
}

// Store is the part of store.Store the copier uses.
type Store interface {
	GetSetting(ctx context.Context, key string) (json.RawMessage, error)
	SetSetting(ctx context.Context, key string, value any) error
	GetHost(ctx context.Context, id uuid.UUID) (*models.Host, error)
	AppendAudit(ctx context.Context, e models.AuditEvent) (*models.AuditEvent, error)
}

// Backups is the part of backup.Service the copier uses.
type Backups interface {
	LoadPolicy(ctx context.Context) backup.Policy
	List(ctx context.Context) ([]backup.Info, error)
	Path(name string) (string, error)
}

// Dialer opens a privileged SSH connection to a host.
type Dialer func(ctx context.Context, h *models.Host) (*ssh.Client, func(), error)

// Copier copies backups to the configured host.
type Copier struct {
	store   Store
	backups Backups
	dial    Dialer
	log     *slog.Logger
	now     func() time.Time
	mu      sync.Mutex
}

// New builds a copier that reaches hosts the way the scan and command services
// do: a short-lived system certificate, the overlay address first.
func New(st *store.Store, backups *backup.Service, gw *sshgw.Gateway, issuer *identity.Issuer, log *slog.Logger) *Copier {
	dial := func(ctx context.Context, h *models.Host) (*ssh.Client, func(), error) {
		signer, err := issuer.SystemSigner(ctx, issuer.SystemHostPrincipals(h.ID), time.Hour)
		if err != nil {
			return nil, nil, fmt.Errorf("system signer: %w", err)
		}
		var lastErr error
		seen := map[string]bool{}
		for _, addr := range []string{h.WGAddress, h.Address, h.Hostname} {
			if addr == "" || seen[addr] {
				continue
			}
			seen[addr] = true
			conn, err := gw.DialWithSigner(ctx, signer, addr, h.SSHPort, h.SSHUser)
			if err == nil {
				return conn.Client, conn.Close, nil
			}
			lastErr = err
		}
		if lastErr == nil {
			lastErr = fmt.Errorf("no address to reach %s on", h.Hostname)
		}
		return nil, nil, lastErr
	}
	return &Copier{store: st, backups: backups, dial: dial, log: log, now: time.Now}
}

// LoadStatus returns the last recorded outcome.
func (c *Copier) LoadStatus(ctx context.Context) Status {
	var s Status
	if raw, err := c.store.GetSetting(ctx, StatusKey); err == nil && len(raw) > 0 {
		_ = json.Unmarshal(raw, &s)
	}
	return s
}

// CopyLatest copies the newest local backup (the "Copy now" button, and the
// retry after a failed copy).
func (c *Copier) CopyLatest(ctx context.Context) error {
	items, err := c.backups.List(ctx)
	if err != nil {
		return err
	}
	if len(items) == 0 {
		return fmt.Errorf("there is no backup to copy yet")
	}
	return c.Copy(ctx, items[0])
}

// AfterCreate is backup.Service's hook: copy the backup just written, when
// off-box copies are on.
func (c *Copier) AfterCreate(ctx context.Context, info backup.Info) {
	if !c.backups.LoadPolicy(ctx).Offsite.Enabled {
		return
	}
	if err := c.Copy(ctx, info); err != nil {
		c.log.Warn("off-box backup copy failed", "backup", info.Name, "err", err)
	}
}

var safeName = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

// Copy uploads one backup and its HMAC tag, verifies the upload, prunes the
// target, and records the outcome. Nothing is recorded as copied unless the
// target's checksum matches.
func (c *Copier) Copy(ctx context.Context, info backup.Info) (err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	pol := c.backups.LoadPolicy(ctx)
	off := pol.Offsite
	st := c.LoadStatus(ctx)
	now := c.now()
	st.LastAttemptAt = &now
	defer func() {
		if err != nil {
			if st.LastError == "" || st.ErrorSince == nil {
				st.ErrorSince = &now
			}
			st.LastError = err.Error()
		} else {
			st.LastError, st.ErrorSince = "", nil
		}
		if serr := c.store.SetSetting(ctx, StatusKey, st); serr != nil {
			c.log.Warn("off-box backup copy: recording status", "err", serr)
		}
		c.audit(ctx, info.Name, st, err)
	}()

	if !off.Enabled {
		return fmt.Errorf("off-box copies are switched off")
	}
	if err := backup.ValidateOffsitePath(off.Path); err != nil {
		return err
	}
	if !safeName.MatchString(info.Name) || !strings.HasPrefix(info.Name, backup.FilePrefix) {
		return fmt.Errorf("refusing to copy %q: not a backup file name", info.Name)
	}
	hid, err := uuid.Parse(off.HostID)
	if err != nil {
		return fmt.Errorf("the off-box host is not set")
	}
	host, err := c.store.GetHost(ctx, hid)
	if err != nil {
		return fmt.Errorf("the off-box host no longer exists")
	}
	st.Host, st.Path = host.Hostname, off.Path
	if host.Protocol == "rdp" {
		return fmt.Errorf("%s is a Windows host; choose a Linux host for backup copies", host.Hostname)
	}
	local, err := c.backups.Path(info.Name)
	if err != nil {
		return err
	}

	client, closeConn, err := c.dial(ctx, host)
	if err != nil {
		return fmt.Errorf("reaching %s: %w", host.Hostname, err)
	}
	defer closeConn()

	sum, err := upload(ctx, client, local, off.Path, info.Name)
	if err != nil {
		return fmt.Errorf("copying %s to %s:%s: %w", info.Name, host.Hostname, off.Path, err)
	}
	// The tag travels with the file so the copy can be verified on its own.
	// Best-effort, like writing it locally: an old backup may not have one.
	if _, statErr := os.Stat(local + backup.HMACSuffix); statErr == nil {
		if _, err := upload(ctx, client, local+backup.HMACSuffix, off.Path, info.Name+backup.HMACSuffix); err != nil {
			return fmt.Errorf("copying the HMAC tag: %w", err)
		}
	}
	keep := off.Keep
	if keep <= 0 {
		keep = pol.RetentionCount
	}
	copies, err := prune(ctx, client, off.Path, keep)
	if err != nil {
		return fmt.Errorf("pruning old copies on %s: %w", host.Hostname, err)
	}
	ok := c.now()
	st.LastSuccessAt, st.LastCopied, st.LastSHA256, st.Copies = &ok, info.Name, sum, copies
	return nil
}

func (c *Copier) audit(ctx context.Context, name string, st Status, err error) {
	detail := map[string]any{"backup": name, "host": st.Host, "path": st.Path}
	action := "backup.offsite_copy"
	if err != nil {
		detail["error"] = err.Error()
		action = "backup.offsite_copy_failed"
	} else {
		detail["sha256"] = st.LastSHA256
	}
	_, _ = c.store.AppendAudit(ctx, models.AuditEvent{ActorName: "system", Action: action,
		TargetKind: "backup", TargetID: name, Detail: detail})
}

// rootShell runs script as root where the account has non-interactive sudo, and
// as itself otherwise -- with stdin passed through, which the heredoc form in
// package hostexec cannot do (the heredoc IS the root shell's stdin).
func rootShell(script string) string {
	q := shellQuote(script)
	return `if [ "$(id -u)" -ne 0 ] && command -v sudo >/dev/null 2>&1 && sudo -n true >/dev/null 2>&1; then ` +
		`exec sudo -n /bin/sh -c ` + q + `; else exec /bin/sh -c ` + q + `; fi`
}

func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// uploadScript writes stdin to dir/name through a temporary name, so a broken
// transfer never leaves a truncated file that looks like a backup, and prints
// the stored file's SHA-256. Mode 0600 in a 0700 directory: the files are
// encrypted, and still nobody else's business.
func uploadScript(dir, name string) string {
	return "set -e\numask 077\n" +
		"mkdir -p '" + dir + "'\nchmod 700 '" + dir + "'\n" +
		"cat > '" + dir + "/." + name + ".part'\n" +
		"mv -f '" + dir + "/." + name + ".part' '" + dir + "/" + name + "'\n" +
		"sha256sum '" + dir + "/" + name + "' | cut -d' ' -f1\n"
}

func upload(ctx context.Context, client *ssh.Client, local, dir, name string) (string, error) {
	f, err := os.Open(local)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	out, err := run(ctx, client, rootShell(uploadScript(dir, name)), io.TeeReader(f, h))
	if err != nil {
		return "", fmt.Errorf("%w: %s", err, strings.TrimSpace(out))
	}
	want := hex.EncodeToString(h.Sum(nil))
	got := lastLine(out)
	if got != want {
		_, _ = run(ctx, client, rootShell("rm -f '"+dir+"/"+name+"'"), nil)
		return "", fmt.Errorf("the copy's SHA-256 is %q, the backup's is %s; the copy was removed", got, want)
	}
	return want, nil
}

// pruneScript lists the backups in dir, newest first by the timestamp in their
// names.
func pruneScript(dir string) string {
	return "cd '" + dir + "' && ls -1 | grep -E '^" + regexp.QuoteMeta(backup.FilePrefix) +
		"[0-9]{8}-[0-9]{6}" + regexp.QuoteMeta(backup.FileSuffix) + "$' | sort -r || true\n"
}

// prune keeps the newest keep backups in dir and removes the rest with their
// tags. It only ever deletes names that match the backup pattern exactly.
func prune(ctx context.Context, client *ssh.Client, dir string, keep int) (int, error) {
	out, err := run(ctx, client, rootShell(pruneScript(dir)), nil)
	if err != nil {
		return 0, fmt.Errorf("%w: %s", err, strings.TrimSpace(out))
	}
	names := toRemove(out, keep)
	kept := len(strings.Fields(out)) - len(names)
	if len(names) == 0 {
		return kept, nil
	}
	var b strings.Builder
	b.WriteString("set -e\ncd '" + dir + "'\n")
	for _, n := range names {
		b.WriteString("rm -f -- '" + n + "' '" + n + backup.HMACSuffix + "'\n")
	}
	if out, err := run(ctx, client, rootShell(b.String()), nil); err != nil {
		return 0, fmt.Errorf("%w: %s", err, strings.TrimSpace(out))
	}
	return kept, nil
}

var backupFile = regexp.MustCompile(`^` + regexp.QuoteMeta(backup.FilePrefix) + `[0-9]{8}-[0-9]{6}` +
	regexp.QuoteMeta(backup.FileSuffix) + `$`)

// toRemove returns the backups beyond the newest keep, from a listing. Names
// are re-checked here: the listing came from the remote host.
func toRemove(listing string, keep int) []string {
	var names []string
	for _, n := range strings.Fields(listing) {
		if backupFile.MatchString(n) {
			names = append(names, n)
		}
	}
	sort.Sort(sort.Reverse(sort.StringSlice(names)))
	if keep < 1 {
		keep = 1
	}
	if len(names) <= keep {
		return nil
	}
	return names[keep:]
}

func lastLine(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	return strings.TrimSpace(lines[len(lines)-1])
}

func run(ctx context.Context, client *ssh.Client, cmd string, stdin io.Reader) (string, error) {
	sess, err := client.NewSession()
	if err != nil {
		return "", err
	}
	defer sess.Close()
	// stdout and stderr are copied by separate goroutines; one buffer needs a lock.
	out := &lockedBuffer{}
	sess.Stdout = out
	sess.Stderr = out
	if stdin != nil {
		sess.Stdin = stdin
	}
	done := make(chan error, 1)
	go func() { done <- sess.Run(cmd) }()
	select {
	case <-ctx.Done():
		_ = sess.Signal(ssh.SIGKILL)
		return out.String(), ctx.Err()
	case err := <-done:
		return out.String(), err
	}
}

type lockedBuffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// Run retries on the leader, hourly, when the newest backup has not reached the
// target -- a copy that failed because the target was rebooting for its own
// updates should not wait a whole backup interval for the next chance.
func (c *Copier) Run(ctx context.Context, leader func() bool) {
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if leader != nil && !leader() {
				continue
			}
			if !c.backups.LoadPolicy(ctx).Offsite.Enabled {
				continue
			}
			items, err := c.backups.List(ctx)
			if err != nil || len(items) == 0 {
				continue
			}
			if st := c.LoadStatus(ctx); st.LastCopied == items[0].Name {
				continue
			}
			if err := c.Copy(ctx, items[0]); err != nil {
				c.log.Warn("off-box backup copy (retry) failed", "backup", items[0].Name, "err", err)
			}
		}
	}
}

// Verdict judges the off-box copies for the Health page and the alert source:
// "ok", "warning" (the last attempt failed, or the newest backup is not copied
// two hours after it was made) or "critical" (nothing copied for three backup
// intervals).
func Verdict(now time.Time, pol backup.Policy, st Status, newest *backup.Info) (level, detail string) {
	if !pol.Offsite.Enabled {
		return "off", "off-box copies are switched off; backups share a disk with the database"
	}
	where := pol.Offsite.Path
	if st.Host != "" {
		where = st.Host + ":" + pol.Offsite.Path
	}
	interval := time.Duration(pol.IntervalHours) * time.Hour
	if interval <= 0 {
		interval = 24 * time.Hour
	}
	switch {
	case st.LastSuccessAt == nil && st.LastError != "":
		return "critical", "no backup has been copied to " + where + " yet: " + st.LastError
	case st.LastSuccessAt != nil && now.Sub(*st.LastSuccessAt) > 3*interval:
		return "critical", fmt.Sprintf("the last verified copy on %s is %s old (%s)", where,
			now.Sub(*st.LastSuccessAt).Round(time.Hour), st.LastCopied)
	case st.LastError != "":
		return "warning", "the last copy to " + where + " failed: " + st.LastError
	case newest != nil && newest.Name != st.LastCopied && now.Sub(newest.CreatedAt) > 2*time.Hour:
		return "warning", fmt.Sprintf("the newest backup (%s) has not been copied to %s", newest.Name, where)
	case st.LastSuccessAt == nil:
		return "ok", "waiting for the first backup to copy to " + where
	default:
		return "ok", fmt.Sprintf("%s copied to %s %s ago, SHA-256 verified; %d copies kept there",
			st.LastCopied, where, now.Sub(*st.LastSuccessAt).Round(time.Minute), st.Copies)
	}
}
