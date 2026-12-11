// Package backup creates encrypted logical database backups (pg_dump, gzipped,
// piped through openssl AES-256-CBC/PBKDF2) to a destination directory, optionally on
// a recurring schedule with retention. The standard openssl format means a
// backup can be restored anywhere with a one-line command (see the break-glass /
// disaster-recovery runbook) — no Provenance-specific tooling required.
//
// Because openssl's CBC mode is unauthenticated, each backup also gets a detached
// HMAC-SHA256 tag (<file>.sql.enc.hmac) computed over the ciphertext as it streams —
// an encrypt-then-MAC construction so a tampered or corrupted backup is detectable
// before it is restored. The tag is reproducible with stock openssl (see the runbook),
// preserving the "no Provenance-specific tooling" property.
package backup

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"log/slog"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/kforbus3/provenance/backend/internal/config"
	"github.com/kforbus3/provenance/backend/internal/store"
)

const (
	settingKey = "backup_policy"
	filePrefix = "prov-backup-"
	fileSuffix = ".sql.enc"
	hmacSuffix = ".hmac" // detached HMAC-SHA256 sidecar: <backup>.sql.enc.hmac
)

// Policy is the persisted scheduled-backup configuration.
type Policy struct {
	Enabled        bool `json:"enabled"`
	IntervalHours  int  `json:"intervalHours"`
	RetentionCount int  `json:"retentionCount"`
	// Offsite copies each new backup to another machine (package backupcopy).
	Offsite OffsitePolicy `json:"offsite"`
}

// OffsitePolicy says where backups are copied so they do not share a disk with
// the database they protect. The target is an enrolled host, reached over
// Provenance's own SSH: no new credential, no new protocol.
type OffsitePolicy struct {
	Enabled bool   `json:"enabled"`
	HostID  string `json:"hostId"`
	// Path is an absolute directory on that host.
	Path string `json:"path"`
	// Keep is how many copies to keep there (0 = the local retention count).
	Keep int `json:"keep"`
}

// Info describes a stored backup file.
type Info struct {
	Name      string    `json:"name"`
	Size      int64     `json:"size"`
	CreatedAt time.Time `json:"createdAt"`
}

// Service creates and manages backups.
type Service struct {
	store *store.Store
	cfg   *config.Config
	log   *slog.Logger
	mu    sync.Mutex // serialize backup creation

	afterCreate func(ctx context.Context, info Info)
}

// SetAfterCreate registers what runs once a backup has been written -- the
// off-box copy. It runs in the background, so a manual backup returns as soon as
// the file exists and the copy reports through its own status.
func (s *Service) SetAfterCreate(fn func(ctx context.Context, info Info)) { s.afterCreate = fn }

// FilePrefix and FileSuffix bracket every backup file name; HMACSuffix names its
// detached tag. Exported so a copy elsewhere is recognised (and pruned) by the
// same rule as the local files.
const (
	FilePrefix = filePrefix
	FileSuffix = fileSuffix
	HMACSuffix = hmacSuffix
)

func New(st *store.Store, cfg *config.Config, log *slog.Logger) *Service {
	return &Service{store: st, cfg: cfg, log: log}
}

// pgEnv converts a postgres connection URL into libpq environment variables, so
// pg_dump receives credentials via the environment rather than argv — where the
// password would otherwise be visible to any local user via ps / /proc.
func pgEnv(dbURL string) ([]string, error) {
	u, err := url.Parse(dbURL)
	if err != nil {
		return nil, fmt.Errorf("parse database url: %w", err)
	}
	env := []string{}
	if h := u.Hostname(); h != "" {
		env = append(env, "PGHOST="+h)
	}
	if p := u.Port(); p != "" {
		env = append(env, "PGPORT="+p)
	}
	if user := u.User.Username(); user != "" {
		env = append(env, "PGUSER="+user)
	}
	if pass, ok := u.User.Password(); ok {
		env = append(env, "PGPASSWORD="+pass)
	}
	if db := strings.TrimPrefix(u.Path, "/"); db != "" {
		env = append(env, "PGDATABASE="+db)
	}
	if sslmode := u.Query().Get("sslmode"); sslmode != "" {
		env = append(env, "PGSSLMODE="+sslmode)
	}
	return env, nil
}

func (s *Service) passphrase() string {
	if s.cfg.BackupPassphrase != "" {
		return s.cfg.BackupPassphrase
	}
	return string(s.cfg.CAKeyPassphrase)
}

// LoadPolicy returns the stored policy (sane defaults if unset).
func (s *Service) LoadPolicy(ctx context.Context) Policy {
	p := Policy{Enabled: false, IntervalHours: 24, RetentionCount: 7}
	if raw, err := s.store.GetSetting(ctx, settingKey); err == nil && len(raw) > 0 {
		_ = json.Unmarshal(raw, &p)
	}
	if p.IntervalHours < 1 {
		p.IntervalHours = 24
	}
	if p.RetentionCount < 1 {
		p.RetentionCount = 7
	}
	return p
}

// SavePolicy persists the policy.
func (s *Service) SavePolicy(ctx context.Context, p Policy) error {
	return s.store.SetSetting(ctx, settingKey, p)
}

// Create produces a new encrypted backup, applies retention, and returns its
// metadata.
func (s *Service) Create(ctx context.Context) (*Info, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, err := exec.LookPath("pg_dump"); err != nil {
		return nil, fmt.Errorf("pg_dump not available")
	}
	if _, err := exec.LookPath("openssl"); err != nil {
		return nil, fmt.Errorf("openssl not available")
	}
	pass := s.passphrase()
	if pass == "" {
		return nil, fmt.Errorf("no backup passphrase configured")
	}
	// The backup contains every at-rest secret (CA key, credentials, MFA, OIDC/
	// LDAP/SMTP config). In production it must be encrypted with a passphrase
	// distinct from the CA passphrase, so one leaked secret can't both decrypt the
	// backup and unlock the CA key it carries.
	if s.cfg.IsProduction() && (s.cfg.BackupPassphrase == "" || s.cfg.BackupPassphrase == string(s.cfg.CAKeyPassphrase)) {
		return nil, fmt.Errorf("set a distinct PROV_BACKUP_PASSPHRASE (must differ from the CA passphrase) to create backups in production")
	}
	if err := os.MkdirAll(s.cfg.BackupDir, 0o700); err != nil {
		return nil, fmt.Errorf("create backup dir: %w", err)
	}

	name := filePrefix + time.Now().Format("20060102-150405") + fileSuffix
	tmp := filepath.Join(s.cfg.BackupDir, "."+name+".part")
	final := filepath.Join(s.cfg.BackupDir, name)

	cctx, cancel := context.WithTimeout(ctx, 30*time.Minute)
	defer cancel()

	// Can the role this dump will run as actually read everything? Asked before the
	// work starts, so the answer is a sentence rather than an exit code. See rlsExempt.
	dsn := s.dumpDSN()
	if s.cfg.MultiTenancy {
		exempt, err := s.rlsExempt(cctx, dsn)
		if err != nil {
			return nil, fmt.Errorf("checking whether the backup role can read past row-level security: %w", err)
		}
		if !exempt {
			return nil, fmt.Errorf("multi-tenancy is enabled and this deployment's database role " +
				"is subject to row-level security, so pg_dump cannot read the whole database and " +
				"would either fail or silently dump only one tenant's rows. Set " +
				"PROV_BACKUP_DATABASE_URL to the OWNER role (the one migrations run as) — the " +
				"serving role must stay NOSUPERUSER NOBYPASSRLS, because that is what isolates " +
				"tenants")
		}
	}
	dumpEnv, derr := pgEnv(dsn)
	if derr != nil {
		return nil, derr
	}
	dump := exec.CommandContext(cctx, "pg_dump", "--no-owner", "--clean", "--if-exists", "-Z", dumpCompression)
	dump.Env = append(os.Environ(), dumpEnv...)
	// pg_dump's stderr, kept. Only openssl's was, so every dump failure reported
	// "pg_dump=exit status 1" and nothing else -- including the one that matters here,
	// where pg_dump names the table and the reason in a sentence.
	var dumpErrBuf strings.Builder
	dump.Stderr = &dumpErrBuf
	enc := exec.CommandContext(cctx, "openssl", "enc", "-aes-256-cbc", "-pbkdf2", "-salt", "-pass", "env:PROV_BK_PASS")
	enc.Env = append(os.Environ(), "PROV_BK_PASS="+pass)

	pipe, err := dump.StdoutPipe()
	if err != nil {
		return nil, err
	}
	enc.Stdin = pipe

	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	// Encrypt-then-MAC: HMAC-SHA256 the ciphertext as it streams to disk, so a tampered
	// backup is detectable (openssl's CBC mode is unauthenticated on its own). The MAC is
	// written to a detached <file>.hmac sidecar and verified before a restore. Computed
	// over the same bytes the file receives via a MultiWriter — no re-read.
	mac := hmac.New(sha256.New, backupHMACKey(pass))
	enc.Stdout = io.MultiWriter(out, mac)
	var encErr strings.Builder
	enc.Stderr = &encErr

	if err := enc.Start(); err != nil {
		out.Close()
		os.Remove(tmp)
		return nil, err
	}
	if err := dump.Start(); err != nil {
		out.Close()
		os.Remove(tmp)
		return nil, err
	}
	dumpErr := dump.Wait()
	encWaitErr := enc.Wait()
	out.Close()

	if dumpErr != nil || encWaitErr != nil {
		os.Remove(tmp)
		if why := firstError(dumpErrBuf.String()); why != "" {
			return nil, fmt.Errorf("backup failed: %s", why)
		}
		return nil, fmt.Errorf("backup failed: pg_dump=%v openssl=%v %s",
			dumpErr, encWaitErr, encErr.String())
	}
	if err := os.Rename(tmp, final); err != nil {
		os.Remove(tmp)
		return nil, err
	}
	// Detached authentication tag. Best-effort: a failure here doesn't invalidate the
	// (still openssl-decryptable) backup, so log-and-continue rather than fail the run.
	if werr := os.WriteFile(final+hmacSuffix, []byte(hex.EncodeToString(mac.Sum(nil))+"\n"), 0o600); werr != nil {
		s.log.Warn("backup: could not write HMAC sidecar", "file", name, "err", werr)
	}

	s.applyRetention(ctx)

	fi, err := os.Stat(final)
	if err != nil {
		return nil, err
	}
	s.log.Info("backup created", "name", name, "size", fi.Size())
	info := &Info{Name: name, Size: fi.Size(), CreatedAt: fi.ModTime()}
	if s.afterCreate != nil {
		go s.afterCreate(context.WithoutCancel(ctx), *info)
	}
	return info, nil
}

// List returns stored backups, newest first.
func (s *Service) List(ctx context.Context) ([]Info, error) {
	entries, err := os.ReadDir(s.cfg.BackupDir)
	if err != nil {
		if os.IsNotExist(err) {
			return []Info{}, nil
		}
		return nil, err
	}
	var out []Info
	for _, e := range entries {
		if e.IsDir() || !strings.HasPrefix(e.Name(), filePrefix) || !strings.HasSuffix(e.Name(), fileSuffix) {
			continue
		}
		fi, err := e.Info()
		if err != nil {
			continue
		}
		out = append(out, Info{Name: e.Name(), Size: fi.Size(), CreatedAt: fi.ModTime()})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

// Path resolves a backup file name to an absolute path, rejecting traversal.
func (s *Service) Path(name string) (string, error) {
	if name == "" || strings.ContainsAny(name, "/\\") || !strings.HasPrefix(name, filePrefix) {
		return "", fmt.Errorf("invalid backup name")
	}
	return filepath.Join(s.cfg.BackupDir, name), nil
}

func (s *Service) applyRetention(ctx context.Context) {
	keep := s.LoadPolicy(ctx).RetentionCount
	items, err := s.List(ctx)
	if err != nil {
		return
	}
	for i, it := range items {
		if i < keep {
			continue
		}
		_ = os.Remove(filepath.Join(s.cfg.BackupDir, it.Name))
		_ = os.Remove(filepath.Join(s.cfg.BackupDir, it.Name+hmacSuffix)) // drop the sidecar too
	}
}

// backupHMACKey derives the detached-MAC key from the backup passphrase. Independent of
// the openssl encryption key (openssl derives its own via PBKDF2+salt), so this is a
// proper encrypt-then-MAC construction. Reproducible with stock tools for an offline
// verify (see the disaster-recovery runbook).
func backupHMACKey(pass string) []byte {
	sum := sha256.Sum256([]byte("prov-backup-hmac:" + pass))
	return sum[:]
}

// Run drives the scheduled-backup loop until ctx is cancelled, checking hourly
// whether a backup is due (enabled + older than IntervalHours since the latest).
// Run drives the scheduled-backup loop. leader gates the singleton backup so only the
// leader runs it in a multi-instance (HA) deployment; pass nil for single-instance.
func (s *Service) Run(ctx context.Context, leader func() bool) {
	t := time.NewTimer(2 * time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			t.Reset(time.Hour)
			if leader != nil && !leader() {
				continue
			}
			s.maybeBackup(ctx)
		}
	}
}

func (s *Service) maybeBackup(ctx context.Context) {
	p := s.LoadPolicy(ctx)
	if !p.Enabled {
		return
	}
	items, err := s.List(ctx)
	if err != nil {
		return
	}
	due := len(items) == 0 || time.Since(items[0].CreatedAt) >= time.Duration(p.IntervalHours)*time.Hour
	if !due {
		return
	}
	if _, err := s.Create(ctx); err != nil {
		s.log.Warn("scheduled backup failed", "err", err)
	}
}

// readFile streams a stored backup (used by the download handler).
func (s *Service) Open(name string) (io.ReadCloser, int64, error) {
	path, err := s.Path(name)
	if err != nil {
		return nil, 0, err
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, 0, err
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, 0, err
	}
	return f, fi.Size(), nil
}

// firstError picks the operative line out of a pg_dump transcript.
//
// pg_dump prints the cause and then several lines of context; the first "error:" line
// is the sentence an operator needs, and the "detail:" that follows it usually names
// the way out. Anything else is noise at the moment somebody is reading this because a
// backup did not happen.
func firstError(stderr string) string {
	var cause, detail string
	for _, line := range strings.Split(stderr, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case cause == "" && strings.Contains(line, "error:"):
			cause = line
		case cause != "" && detail == "" && strings.Contains(line, "detail:"):
			detail = line
		}
	}
	if cause == "" {
		return ""
	}
	if detail != "" {
		return cause + " (" + detail + ")"
	}
	return cause
}

// rlsExempt reports whether the role this backup will run as can read past row-level
// security, and is the check that turns an opaque failure into an answer.
//
// It matters only under multi-tenancy, and there it matters completely. Tenant
// isolation REQUIRES the serving role to be NOSUPERUSER NOBYPASSRLS -- the backend
// refuses to start otherwise -- and pg_dump run as such a role does not produce a
// smaller backup, it produces no backup at all:
//
//	pg_dump: error: query failed: ERROR: query would be affected by row-level security
//	policy for table "access_policies"
//
// Since a failed pre-upgrade backup aborts an upgrade, that left a multi-tenant
// deployment unable to back up OR upgrade, with "pg_dump=exit status 1" as the only
// explanation.
//
// --enable-row-security is NOT the fix, and this is the important part: it makes
// pg_dump succeed while dumping only the rows visible under the current tenant, which
// is a partial backup that looks exactly like a complete one. A backup that silently
// omits most of the estate is worse than one that failed.
func (s *Service) rlsExempt(ctx context.Context, dsn string) (bool, error) {
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		return false, err
	}
	defer pool.Close()
	var exempt bool
	err = pool.QueryRow(ctx,
		`SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = current_user`).Scan(&exempt)
	return exempt, err
}

// dumpDSN is the connection the dump runs over.
//
// PROV_BACKUP_DATABASE_URL when set, the serving URL otherwise. They are the same
// thing on a single-tenant deployment and must differ on a multi-tenant one, where the
// serving role is deliberately unable to read past row-level security and therefore
// unable to dump.
func (s *Service) dumpDSN() string {
	if u := strings.TrimSpace(s.cfg.BackupDatabaseURL); u != "" {
		return u
	}
	return s.cfg.DatabaseURL
}
