package api

import (
	"context"
	"log/slog"
	"sort"

	"github.com/kforbus3/provenance/backend/internal/config"
	"github.com/kforbus3/provenance/backend/internal/menu"
	"github.com/kforbus3/provenance/backend/internal/store"
)

// menuStore is the slice of the store seedMenu uses.
type menuStore interface {
	MenuChoices(ctx context.Context) (map[string]bool, bool, error)
	MenuUsage(ctx context.Context) (map[string]bool, error)
	SeedMenuChoices(ctx context.Context, choices map[string]bool) (bool, error)
}

var _ menuStore = (*store.Store)(nil)

// seedMenu chooses the side menu of an install that has never saved one: the
// core entries, plus each optional section the install already uses. A new
// install starts with the core menu; an upgraded one keeps every section it has
// data in. Anything that fails leaves nothing saved, so the next start tries
// again rather than freezing a menu chosen from half an answer.
func seedMenu(ctx context.Context, st menuStore, cfg *config.Config, log *slog.Logger) {
	_, saved, err := st.MenuChoices(ctx)
	if err != nil {
		log.Warn("side menu: could not read the saved choices", "err", err)
		return
	}
	if saved {
		return
	}
	usage, err := st.MenuUsage(ctx)
	if err != nil {
		log.Warn("side menu: could not tell which sections are in use; showing the core menu", "err", err)
		return
	}
	// Two sections are decided by configuration rather than data.
	usage["logs"] = cfg.Live().AldgateURL != ""
	usage["imaging"] = cfg.BuilderRunnerURL != ""
	choices := menu.SeedChoices(usage)
	stored, err := st.SeedMenuChoices(ctx, choices)
	if err != nil {
		log.Warn("side menu: could not save the first choices", "err", err)
		return
	}
	if stored {
		shown := []string{}
		for k, on := range choices {
			if on {
				shown = append(shown, k)
			}
		}
		sort.Strings(shown)
		log.Info("side menu: first choices saved from what this install uses", "shown", shown)
	}
}
