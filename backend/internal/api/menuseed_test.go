package api

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"testing"

	"github.com/kforbus3/provenance/backend/internal/config"
)

type fakeMenuStore struct {
	choices  map[string]bool
	saved    bool
	readErr  error
	usage    map[string]bool
	usageErr error
	seeded   map[string]bool
}

func (f *fakeMenuStore) MenuChoices(context.Context) (map[string]bool, bool, error) {
	return f.choices, f.saved, f.readErr
}
func (f *fakeMenuStore) MenuUsage(context.Context) (map[string]bool, error) {
	return f.usage, f.usageErr
}
func (f *fakeMenuStore) SeedMenuChoices(_ context.Context, c map[string]bool) (bool, error) {
	f.seeded = c
	return true, nil
}

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

func TestSeedMenuFromUsageAndConfiguration(t *testing.T) {
	st := &fakeMenuStore{usage: map[string]bool{"databases": true, "proxmox": true}}
	// A collector, and an image builder nobody has provisioned a machine with:
	// configured is not in use for imaging.
	cfg := &config.Config{AldgateURL: "http://aldgate:9200", BuilderRunnerURL: "http://builder-runner:8000"}
	seedMenu(context.Background(), st, cfg, quiet)
	if st.seeded == nil {
		t.Fatal("nothing seeded on an install with no saved choices")
	}
	for k, want := range map[string]bool{"databases": true, "proxmox": true, "logs": true,
		"imaging": false, "kubernetes": false, "behavior": false} {
		if st.seeded[k] != want {
			t.Errorf("%s = %v, want %v", k, st.seeded[k], want)
		}
	}
}

func TestSeedMenuLeavesSavedChoicesAlone(t *testing.T) {
	st := &fakeMenuStore{saved: true, choices: map[string]bool{"kubernetes": true}, usage: map[string]bool{"databases": true}}
	seedMenu(context.Background(), st, &config.Config{}, quiet)
	if st.seeded != nil {
		t.Fatalf("seeded over saved choices: %v", st.seeded)
	}
}

// A failure must save nothing: a menu chosen from half an answer would stick.
func TestSeedMenuSavesNothingOnFailure(t *testing.T) {
	for name, st := range map[string]*fakeMenuStore{
		"choices unreadable": {readErr: errors.New("db down")},
		"usage unreadable":   {usageErr: errors.New("db down")},
	} {
		seedMenu(context.Background(), st, &config.Config{}, quiet)
		if st.seeded != nil {
			t.Errorf("%s: seeded %v", name, st.seeded)
		}
	}
}
