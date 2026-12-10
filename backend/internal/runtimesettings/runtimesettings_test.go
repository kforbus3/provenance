package runtimesettings

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kforbus3/provenance/backend/internal/config"
)

type memStore struct {
	mu   sync.Mutex
	rows map[string]json.RawMessage
	fail error
}

func (m *memStore) RuntimeSettings(context.Context) (map[string]json.RawMessage, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.fail != nil {
		return nil, m.fail
	}
	out := map[string]json.RawMessage{}
	for k, v := range m.rows {
		out[k] = v
	}
	return out, nil
}

func (m *memStore) SaveRuntimeSettings(_ context.Context, set map[string]json.RawMessage, del []string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.fail != nil {
		return m.fail
	}
	for k, v := range set {
		m.rows[k] = v
	}
	for _, k := range del {
		delete(m.rows, k)
	}
	return nil
}

var sealer = []byte("test-sealer-passphrase-0123456789")

func newSvc(t *testing.T) (*Service, *memStore, *config.Config) {
	t.Helper()
	cfg, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	st := &memStore{rows: map[string]json.RawMessage{}}
	return New(st, cfg, sealer, slog.New(slog.NewTextHandler(io.Discard, nil))), st, cfg
}

func str(s string) *string { return &s }

func view(t *testing.T, s *Service, key string) View {
	t.Helper()
	vs, err := s.List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range vs {
		if v.Key == key {
			return v
		}
	}
	t.Fatalf("no view for %s", key)
	return View{}
}

func TestSaveAppliesStoresAndSealsSecrets(t *testing.T) {
	s, st, cfg := newSvc(t)
	ctx := context.Background()
	var hooked time.Duration
	s.OnChange(func(tu *config.Tunables) { hooked = tu.PlaybookTimeout })

	changes, err := s.Save(ctx, map[string]*string{
		"jobs.playbook_timeout": str("90m"),
		"aldgate.url":           str("http://aldgate:9200"),
		"aldgate.password":      str("hunter2-collector"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Live().PlaybookTimeout != 90*time.Minute || hooked != 90*time.Minute {
		t.Fatalf("not applied: live %v, hook %v", cfg.Live().PlaybookTimeout, hooked)
	}
	if cfg.Live().AldgatePassword != "hunter2-collector" {
		t.Fatal("secret not applied")
	}
	if strings.Contains(string(st.rows["aldgate.password"]), "hunter2") {
		t.Fatalf("secret stored in plain text: %s", st.rows["aldgate.password"])
	}
	if !strings.Contains(string(st.rows["jobs.playbook_timeout"]), `"1h30m"`) {
		t.Fatalf("value stored in its canonical form: %s", st.rows["jobs.playbook_timeout"])
	}
	for _, c := range changes {
		if c.Key == "aldgate.password" && (c.From != "none" || c.To != "set") {
			t.Errorf("secret change described as %s → %s", c.From, c.To)
		}
		if strings.Contains(c.From+c.To, "hunter2") {
			t.Error("a secret reached the change list")
		}
	}

	v := view(t, s, "aldgate.password")
	if v.Value != "" || !v.HasValue || v.Source != SourceSettings {
		t.Errorf("secret view leaks or misreports: %+v", v)
	}
	if v := view(t, s, "jobs.playbook_timeout"); v.Value != "1h30m" || v.Source != SourceSettings {
		t.Errorf("playbook view: %+v", v)
	}

	// A fresh service over the same rows (a restart) unseals and applies them.
	cfg2, _ := config.Load()
	s2 := New(st, cfg2, sealer, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err := s2.Load(ctx); err != nil {
		t.Fatal(err)
	}
	if cfg2.Live().AldgatePassword != "hunter2-collector" || cfg2.Live().PlaybookTimeout != 90*time.Minute {
		t.Fatal("restart lost the stored values")
	}
}

func TestSaveRefusesBadValuesAndWritesNothing(t *testing.T) {
	s, st, cfg := newSvc(t)
	ctx := context.Background()
	for name, ch := range map[string]map[string]*string{
		"out of range": {"monitor.concurrency": str("99"), "jobs.playbook_timeout": str("2h")},
		"unknown key":  {"nope.nope": str("1")},
		"cross-field":  {"certs.user_cert_ttl": str("1h"), "certs.renew_before": str("2h")},
		"bad url":      {"updates.channel_url": str("file:///etc/passwd")},
	} {
		_, err := s.Save(ctx, ch)
		if !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: want ErrInvalid, got %v", name, err)
		}
	}
	if len(st.rows) != 0 {
		t.Fatalf("a refused save wrote rows: %v", st.rows)
	}
	if cfg.Live().PlaybookTimeout != cfg.PlaybookTimeout {
		t.Fatal("a refused save changed a value in effect")
	}
}

// The cross-field rule is checked against what is already stored: setting only
// the renewal window past a lifetime saved earlier is refused too.
func TestSaveChecksAgainstStoredValues(t *testing.T) {
	s, _, _ := newSvc(t)
	ctx := context.Background()
	// Lowering the lifetime alone under the default 3h renewal window is refused.
	if _, err := s.Save(ctx, map[string]*string{"certs.user_cert_ttl": str("2h")}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("lifetime under the default renewal window: %v", err)
	}
	if _, err := s.Save(ctx, map[string]*string{"certs.user_cert_ttl": str("4h")}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Save(ctx, map[string]*string{"certs.renew_before": str("5h")}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("renewal past the stored lifetime: %v", err)
	}
	if _, err := s.Save(ctx, map[string]*string{"certs.renew_before": str("30m")}); err != nil {
		t.Fatalf("a valid renewal window: %v", err)
	}
}

func TestResetFallsBackToEnvironmentThenDefault(t *testing.T) {
	t.Setenv("PROV_PLAYBOOK_TIMEOUT", "45m")
	s, st, cfg := newSvc(t)
	ctx := context.Background()
	if v := view(t, s, "jobs.playbook_timeout"); v.Source != SourceEnvironment || v.EnvValue != "45m" {
		t.Fatalf("before: %+v", v)
	}
	if _, err := s.Save(ctx, map[string]*string{"jobs.playbook_timeout": str("2h")}); err != nil {
		t.Fatal(err)
	}
	if cfg.Live().PlaybookTimeout != 2*time.Hour {
		t.Fatal("settings did not win over the environment")
	}
	if _, err := s.Save(ctx, map[string]*string{"jobs.playbook_timeout": nil}); err != nil {
		t.Fatal(err)
	}
	if _, ok := st.rows["jobs.playbook_timeout"]; ok {
		t.Fatal("reset left the row")
	}
	if cfg.Live().PlaybookTimeout != 45*time.Minute {
		t.Fatalf("reset should fall back to the environment, got %v", cfg.Live().PlaybookTimeout)
	}
	if v := view(t, s, "monitor.concurrency"); v.Source != SourceDefault || v.Value != "6" {
		t.Errorf("an untouched setting: %+v", v)
	}
}

// A row that cannot be opened (sealed under another passphrase) or parsed is
// skipped and reported; the rest still apply.
func TestLoadSkipsBadRowsAndReportsThem(t *testing.T) {
	s, st, cfg := newSvc(t)
	ctx := context.Background()
	other := New(st, cfg, []byte("a-different-passphrase-entirely!"), slog.New(slog.NewTextHandler(io.Discard, nil)))
	if _, err := other.Save(ctx, map[string]*string{"aldgate.password": str("x")}); err != nil {
		t.Fatal(err)
	}
	st.rows["jobs.playbook_timeout"] = json.RawMessage(`{"v":"2h"}`)
	st.rows["monitor.concurrency"] = json.RawMessage(`{"v":"999"}`)
	st.rows["removed.in.a.later.version"] = json.RawMessage(`{"v":"1"}`)
	if err := s.Load(ctx); err != nil {
		t.Fatal(err)
	}
	if cfg.Live().PlaybookTimeout != 2*time.Hour {
		t.Fatal("a good row was not applied")
	}
	if cfg.Live().AldgatePassword != "" {
		t.Fatal("an undecryptable secret was applied")
	}
	if v := view(t, s, "aldgate.password"); !strings.Contains(v.Problem, "decrypted") {
		t.Errorf("problem not reported: %+v", v)
	}
	// An out-of-range stored value does not block an unrelated save.
	if _, err := s.Save(ctx, map[string]*string{"monitor.offline_confirmations": str("4")}); err != nil {
		t.Fatalf("unrelated save failed: %v", err)
	}
}

func TestLoadFailureKeepsTheEnvironment(t *testing.T) {
	t.Setenv("PROV_PLAYBOOK_TIMEOUT", "45m")
	s, st, cfg := newSvc(t)
	st.fail = errors.New("database down")
	if err := s.Load(context.Background()); err == nil {
		t.Fatal("want an error")
	}
	if cfg.Live().PlaybookTimeout != 45*time.Minute {
		t.Fatal("a failed load must leave the environment's values")
	}
}

func TestCopyFromEnvironment(t *testing.T) {
	t.Setenv("PROV_PLAYBOOK_TIMEOUT", "45m")
	t.Setenv("PROV_ALDGATE_PASSWORD", "from-the-env-file")
	t.Setenv("PROV_MONITOR_CONCURRENCY", "40") // above what Settings allows
	t.Setenv("PROV_SESSION_IDLE_TTL", "20m")   // already stored: left alone
	s, st, cfg := newSvc(t)
	ctx := context.Background()
	if _, err := s.Save(ctx, map[string]*string{"auth.session_idle_ttl": str("10m")}); err != nil {
		t.Fatal(err)
	}
	envs, err := s.CopyFromEnvironment(ctx)
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(envs, ",")
	if !strings.Contains(got, "PROV_PLAYBOOK_TIMEOUT") || !strings.Contains(got, "PROV_ALDGATE_PASSWORD") {
		t.Fatalf("copied %v", envs)
	}
	if strings.Contains(got, "PROV_MONITOR_CONCURRENCY") || strings.Contains(got, "PROV_SESSION_IDLE_TTL") {
		t.Fatalf("copied a value it should have left: %v", envs)
	}
	if strings.Contains(string(st.rows["aldgate.password"]), "from-the-env-file") {
		t.Fatal("copied secret stored in plain text")
	}
	if cfg.Live().AuthRateLimitBurst != cfg.AuthRateLimitBurst || cfg.Live().SessionIdleTTL != 10*time.Minute {
		t.Fatal("the copy changed a value in effect")
	}
	// Nothing left to copy the second time.
	if again, _ := s.CopyFromEnvironment(ctx); len(again) != 0 {
		t.Fatalf("second copy: %v", again)
	}
}
