package admin

import (
	"encoding/json"
	"net/http"

	"github.com/go-chi/chi/v5"

	"github.com/kforbus3/provenance/backend/internal/httpx"
	"github.com/kforbus3/provenance/backend/internal/menu"
	"github.com/kforbus3/provenance/backend/internal/store"
)

func (h *handler) listSettings(w http.ResponseWriter, r *http.Request) {
	settings, err := h.d.Store.ListSettings(r.Context())
	if err != nil {
		httpx.WriteError(w, http.StatusInternalServerError, "could not list settings")
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"settings": settings})
}

func (h *handler) getSetting(w http.ResponseWriter, r *http.Request) {
	key := chi.URLParam(r, "key")
	if store.IsRuntimeSettingKey(key) {
		httpx.WriteError(w, http.StatusNotFound, "setting not found")
		return
	}
	value, err := h.d.Store.GetSetting(r.Context(), key)
	if err != nil {
		if err == store.ErrNotFound {
			httpx.WriteError(w, http.StatusNotFound, "setting not found")
			return
		}
		httpx.WriteError(w, http.StatusInternalServerError, "could not load setting")
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"key": key, "value": value})
}

func (h *handler) setSetting(w http.ResponseWriter, r *http.Request) {
	key := chi.URLParam(r, "key")
	if key == "" {
		httpx.WriteError(w, http.StatusBadRequest, "key is required")
		return
	}
	// The tunables are validated, sealed and applied by their own endpoint; a raw
	// write here would skip all three.
	if store.IsRuntimeSettingKey(key) {
		httpx.WriteError(w, http.StatusBadRequest, "this setting is edited in its own Settings card")
		return
	}
	var value json.RawMessage
	if err := json.NewDecoder(r.Body).Decode(&value); err != nil {
		httpx.WriteError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	// The side menu's choices: the same check as their own endpoint, so a raw edit
	// cannot store a section name that hides nothing.
	if key == menu.SettingKey {
		if _, err := menu.Parse(value); err != nil {
			httpx.WriteError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	if key == sessionPolicyKey {
		if msg := validateSessionPolicy(value, httpx.ClientIP(r)); msg != "" {
			httpx.WriteError(w, http.StatusBadRequest, msg)
			return
		}
	}
	if err := h.d.Store.SetSetting(r.Context(), key, value); err != nil {
		httpx.WriteError(w, http.StatusInternalServerError, "could not save setting")
		return
	}
	h.audit(r, "settings.update", "setting", key, nil)
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"key": key, "value": value})
}
