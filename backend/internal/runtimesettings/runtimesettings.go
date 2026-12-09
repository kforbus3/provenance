// Package runtimesettings stores the tunables an administrator edits in Settings
// (config.SettingDefs) and makes them the values in effect.
//
// Each tunable is one row in the settings table under store.RuntimeSettingPrefix,
// holding the same text its environment variable would. A value saved here wins
// over the environment, which wins over the built-in default, so an existing
// deployment's .env keeps working and every value in it can be changed in the UI.
// Secrets are sealed with the CA passphrase, like the Proxmox token, and are never
// returned.
package runtimesettings

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"sync"
	"time"

	"github.com/kforbus3/provenance/backend/internal/config"
	"github.com/kforbus3/provenance/backend/internal/secretbox"
	"github.com/kforbus3/provenance/backend/internal/store"
)

// Store is the slice of *store.Store this package uses.
type Store interface {
	RuntimeSettings(ctx context.Context) (map[string]json.RawMessage, error)
	SaveRuntimeSettings(ctx context.Context, set map[string]json.RawMessage, del []string) error
}

var _ Store = (*store.Store)(nil)

// row is how one tunable is stored: plain text, or sealed for a secret.
type row struct {
	V      *string `json:"v,omitempty"`
	Sealed string  `json:"sealed,omitempty"`
}

// Service loads, saves and applies the tunables.
type Service struct {
	st     Store
	cfg    *config.Config
	sealer []byte
	log    *slog.Logger

	mu      sync.Mutex // serialises saves and reloads
	hooks   []func(*config.Tunables)
	lastErr map[string]string // stored rows that could not be applied, by key
}

// New builds the service. sealer is the passphrase secrets are sealed with.
func New(st Store, cfg *config.Config, sealer []byte, log *slog.Logger) *Service {
	return &Service{st: st, cfg: cfg, sealer: sealer, log: log, lastErr: map[string]string{}}
}

// OnChange registers f to run with the new values after every load or save, for
// the few consumers that hold a value rather than reading Live() when they need
// it (the rate limiters, the log level). It also runs once now.
func (s *Service) OnChange(f func(*config.Tunables)) {
	s.mu.Lock()
	s.hooks = append(s.hooks, f)
	s.mu.Unlock()
	f(s.cfg.Live())
}

// Load reads the stored tunables and applies them. A row that cannot be opened
// or parsed is skipped and logged; the rest still apply. A database error leaves
// the environment's values in effect and is returned.
func (s *Service) Load(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.loadLocked(ctx)
}

func (s *Service) loadLocked(ctx context.Context) error {
	raw, err := s.st.RuntimeSettings(ctx)
	if err != nil {
		s.cfg.ApplyStored(nil)
		return fmt.Errorf("read stored settings: %w", err)
	}
	stored, bad := s.open(raw)
	errs := s.cfg.ApplyStored(stored)
	lastErr := map[string]string{}
	for k, e := range bad {
		lastErr[k] = e
	}
	for _, e := range errs {
		s.log.Warn("stored setting not applied", "err", e)
		lastErr["*"] = e.Error()
	}
	for k, e := range bad {
		s.log.Warn("stored setting not applied", "key", k, "err", e)
	}
	s.lastErr = lastErr
	live := s.cfg.Live()
	for _, f := range s.hooks {
		f(live)
	}
	return nil
}

// open turns stored rows into key → text, unsealing secrets.
func (s *Service) open(raw map[string]json.RawMessage) (map[string]string, map[string]string) {
	out := map[string]string{}
	bad := map[string]string{}
	for k, v := range raw {
		d, ok := config.SettingDefByKey(k)
		if !ok {
			continue // a tunable a later version removed; harmless
		}
		var r row
		if err := json.Unmarshal(v, &r); err != nil {
			bad[k] = "unreadable row"
			continue
		}
		switch {
		case d.Kind == config.KindSecret && r.Sealed != "":
			pt, err := secretbox.Open(s.sealer, r.Sealed)
			if err != nil {
				bad[k] = "cannot be decrypted (was the CA passphrase changed?)"
				continue
			}
			out[k] = string(pt)
		case d.Kind == config.KindSecret && r.V != nil && *r.V == "":
			out[k] = "" // an explicit "none"
		case d.Kind != config.KindSecret && r.V != nil:
			out[k] = *r.V
		default:
			bad[k] = "unreadable row"
		}
	}
	return out, bad
}

// Run reloads every interval, so a change saved on another instance (high
// availability) reaches this one. Stops with ctx.
func (s *Service) Run(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			rctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			if err := s.Load(rctx); err != nil {
				s.log.Warn("reload stored settings", "err", err)
			}
			cancel()
		}
	}
}

// Source says where a tunable's value comes from.
type Source string

const (
	SourceSettings    Source = "settings"
	SourceEnvironment Source = "environment"
	SourceDefault     Source = "default"
)

// View is one tunable as the Settings page shows it. Secrets carry no value.
type View struct {
	config.SettingDef
	Value    string `json:"value"`
	Source   Source `json:"source"`
	EnvSet   bool   `json:"envSet"`
	EnvValue string `json:"envValue,omitempty"`
	HasValue bool   `json:"hasValue"`
	// Problem is why a stored value is not in effect, if it is not.
	Problem string `json:"problem,omitempty"`
}

// List returns every tunable with its value in effect and where it comes from.
func (s *Service) List(ctx context.Context) ([]View, error) {
	raw, err := s.st.RuntimeSettings(ctx)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	lastErr := s.lastErr
	s.mu.Unlock()
	live := s.cfg.Live()
	out := make([]View, 0, len(config.SettingDefs))
	for _, d := range config.SettingDefs {
		v := View{SettingDef: d}
		envText, envSet := d.EnvValue()
		v.EnvSet = envSet
		cur := d.Format(d.Get(live))
		switch {
		case raw[d.Key] != nil:
			v.Source = SourceSettings
		case envSet:
			v.Source = SourceEnvironment
		default:
			v.Source = SourceDefault
		}
		if d.Kind == config.KindSecret {
			v.HasValue = cur != ""
		} else {
			v.Value = cur
			v.HasValue = cur != ""
			if envSet {
				v.EnvValue = envText
			}
		}
		if p, ok := lastErr[d.Key]; ok {
			v.Problem = p
		}
		out = append(out, v)
	}
	return out, nil
}

// Change is one applied change, for the audit log. Secrets are described, not shown.
type Change struct {
	Key  string `json:"key"`
	Env  string `json:"env"`
	From string `json:"from"`
	To   string `json:"to"`
}

// ErrInvalid wraps a change that was refused for its value.
var ErrInvalid = errors.New("invalid setting")

// Save applies changes: key → new text, or nil to remove the stored value (back
// to the environment's or the default). Every change is checked, together with
// the values already stored, before anything is written; then all of them are
// written in one transaction and applied.
func (s *Service) Save(ctx context.Context, changes map[string]*string) ([]Change, error) {
	if len(changes) == 0 {
		return nil, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	raw, err := s.st.RuntimeSettings(ctx)
	if err != nil {
		return nil, err
	}
	stored, _ := s.open(raw)
	// Start from what is stored and still valid. A stored value that no longer
	// parses is not in effect anyway, and must not make every unrelated save fail.
	candidate := map[string]string{}
	for k, v := range stored {
		if d, ok := config.SettingDefByKey(k); ok {
			if _, perr := d.Parse(v); perr == nil {
				candidate[k] = v
			}
		}
	}
	set := map[string]json.RawMessage{}
	var del []string
	keys := make([]string, 0, len(changes))
	for k := range changes {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	before := s.cfg.Live()
	for _, k := range keys {
		d, ok := config.SettingDefByKey(k)
		if !ok {
			return nil, fmt.Errorf("%w: unknown setting %q", ErrInvalid, k)
		}
		v := changes[k]
		if v == nil {
			delete(candidate, k)
			del = append(del, k)
			continue
		}
		parsed, perr := d.Parse(*v)
		if perr != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalid, perr)
		}
		text := d.Format(parsed)
		candidate[k] = text
		r := row{}
		if d.Kind == config.KindSecret && text != "" {
			sealed, serr := secretbox.Seal(s.sealer, []byte(text))
			if serr != nil {
				return nil, fmt.Errorf("seal %s: %w", k, serr)
			}
			r.Sealed = sealed
		} else {
			r.V = &text
		}
		b, _ := json.Marshal(r)
		set[k] = b
	}
	after, cerr := s.cfg.Candidate(candidate)
	if cerr != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalid, cerr)
	}
	if err := s.st.SaveRuntimeSettings(ctx, set, del); err != nil {
		return nil, err
	}
	var applied []Change
	for _, k := range keys {
		d, _ := config.SettingDefByKey(k)
		from, to := d.Format(d.Get(before)), d.Format(d.Get(after))
		if d.Kind == config.KindSecret {
			from, to = describeSecret(from), describeSecret(to)
			if changes[k] != nil && from == to && to == "set" {
				to = "replaced"
			}
		}
		applied = append(applied, Change{Key: k, Env: d.Env, From: from, To: to})
	}
	if err := s.loadLocked(ctx); err != nil {
		return applied, err
	}
	return applied, nil
}

func describeSecret(v string) string {
	if v == "" {
		return "none"
	}
	return "set"
}

// CopyFromEnvironment stores the environment's value for every tunable whose
// variable is set and that has no stored value yet, so the variable can then be
// deleted from .env without anything changing. The values never pass through a
// browser: the server copies what it already holds. Returns the variables copied.
func (s *Service) CopyFromEnvironment(ctx context.Context) ([]string, error) {
	raw, err := s.st.RuntimeSettings(ctx)
	if err != nil {
		return nil, err
	}
	changes := map[string]*string{}
	var envs []string
	for _, d := range config.SettingDefs {
		if raw[d.Key] != nil {
			continue
		}
		text, ok := d.EnvValue()
		if !ok {
			continue
		}
		if _, perr := d.Parse(text); perr != nil {
			// Outside the bounds Settings allows (the environment is not bounded).
			// Leave it where it is rather than refuse the whole copy.
			s.log.Warn("not copying environment value: outside the range Settings allows", "env", d.Env, "err", perr)
			continue
		}
		t := text
		changes[d.Key] = &t
		envs = append(envs, d.Env)
	}
	if len(changes) == 0 {
		return nil, nil
	}
	if _, err := s.Save(ctx, changes); err != nil {
		return nil, err
	}
	return envs, nil
}
