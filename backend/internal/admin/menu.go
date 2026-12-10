package admin

import (
	"encoding/json"
	"net/http"
	"sort"

	"github.com/kforbus3/provenance/backend/internal/httpx"
	"github.com/kforbus3/provenance/backend/internal/menu"
)

// The side menu's optional sections, for Settings → General → Side menu. See
// package menu: the core entries are always shown, the rest only when on.

type menuSectionView struct {
	menu.Section
	Shown bool `json:"shown"`
}

type menuView struct {
	Core     []string          `json:"core"`
	Sections []menuSectionView `json:"sections"`
}

func (h *handler) menuView(r *http.Request) (menuView, error) {
	choices, _, err := h.d.Store.MenuChoices(r.Context())
	if err != nil {
		return menuView{}, err
	}
	shown := menu.Shown(choices)
	v := menuView{Core: menu.Core}
	for _, s := range menu.Sections {
		v.Sections = append(v.Sections, menuSectionView{Section: s, Shown: shown[s.Key]})
	}
	return v, nil
}

func (h *handler) getMenu(w http.ResponseWriter, r *http.Request) {
	v, err := h.menuView(r)
	if err != nil {
		httpx.WriteError(w, http.StatusInternalServerError, "could not load the side menu settings")
		return
	}
	httpx.WriteJSON(w, http.StatusOK, v)
}

// putMenu takes {"sections": {"<key>": true|false, ...}}: only the sections
// named change.
func (h *handler) putMenu(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Sections json.RawMessage `json:"sections"`
	}
	if !httpx.Decode(w, r, &in) {
		return
	}
	changes, err := menu.Parse(in.Sections)
	if err != nil {
		httpx.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	if len(changes) == 0 {
		httpx.WriteError(w, http.StatusBadRequest, "no sections to change")
		return
	}
	before, _, err := h.d.Store.MenuChoices(r.Context())
	if err != nil {
		httpx.WriteError(w, http.StatusInternalServerError, "could not load the side menu settings")
		return
	}
	if _, err := h.d.Store.SaveMenuChoices(r.Context(), changes); err != nil {
		httpx.WriteError(w, http.StatusInternalServerError, "could not save the side menu settings")
		return
	}
	var turnedOn, turnedOff []string
	for k, on := range changes {
		switch {
		case on && !before[k]:
			turnedOn = append(turnedOn, k)
		case !on && before[k]:
			turnedOff = append(turnedOff, k)
		}
	}
	sort.Strings(turnedOn)
	sort.Strings(turnedOff)
	if len(turnedOn)+len(turnedOff) > 0 {
		h.audit(r, "settings.menu", "setting", menu.SettingKey, map[string]any{"shown": turnedOn, "hidden": turnedOff})
	}
	h.getMenu(w, r)
}
