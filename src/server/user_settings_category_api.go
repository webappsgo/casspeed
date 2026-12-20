package server

import (
	"encoding/json"
	"net/http"

	"github.com/casapps/casspeed/src/server/model"
	"github.com/casapps/casspeed/src/server/store"
)

func (s *Server) handleUserPrivacySettingsAPI(w http.ResponseWriter, r *http.Request) {
	s.handleUserSettingsCategoryAPI(w, r, "privacy")
}

func (s *Server) handleUserAppearanceSettingsAPI(w http.ResponseWriter, r *http.Request) {
	s.handleUserSettingsCategoryAPI(w, r, "appearance")
}

func (s *Server) handleUserSettingsCategoryAPI(w http.ResponseWriter, r *http.Request, category string) {
	if s.UserHandler == nil || s.Store == nil {
		writeUserJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "Authentication required"})
		return
	}
	userID := s.UserHandler.CurrentUserID(r)
	if userID == "" {
		writeUserJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "Authentication required"})
		return
	}
	user, err := s.Store.GetUser(r.Context(), userID)
	if err != nil || user == nil {
		writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "Unable to load settings"})
		return
	}
	reader, ok := s.Store.(store.UserSettingsReader)
	if !ok {
		writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": "Settings are unavailable"})
		return
	}
	settingsStore, ok := s.Store.(store.UserSettingsStore)
	if !ok {
		writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": "Settings are unavailable"})
		return
	}
	settings, err := reader.GetUserSettings(r.Context(), userID)
	if err != nil {
		writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "Unable to load settings"})
		return
	}
	write := func(status int) {
		if category == "privacy" {
			writeUserJSON(w, status, model.UserPrivacySettingsEnvelope{OK: true, Data: model.UserPrivacySettings{Visibility: user.Visibility, ShowEmail: settings.ShowEmail}})
			return
		}
		writeUserJSON(w, status, model.UserAppearanceSettingsEnvelope{OK: true, Data: model.UserAppearanceSettings{Theme: settings.Theme, FontSize: settings.FontSize, DateFormat: settings.DateFormat, TimeFormat: settings.TimeFormat, ReduceMotion: settings.ReduceMotion}})
	}
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		write(http.StatusOK)
		return
	}
	if r.Method != http.MethodPatch {
		w.Header().Set("Allow", "GET, PATCH")
		writeUserJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "Method not allowed"})
		return
	}
	if !s.passkeyMutationAllowed(r, userID) {
		writeUserJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "Request failed security validation"})
		return
	}
	var fields map[string]json.RawMessage
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	if decoder.Decode(&fields) != nil || requireJSONEnd(decoder) != nil || len(fields) == 0 {
		writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "Invalid settings document"})
		return
	}
	var allowed map[string]struct{}
	if category == "privacy" {
		allowed = map[string]struct{}{"visibility": {}, "show_email": {}}
	} else {
		allowed = map[string]struct{}{"theme": {}, "font_size": {}, "date_format": {}, "time_format": {}, "reduce_motion": {}}
	}
	for key := range fields {
		if _, ok := allowed[key]; !ok {
			writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "Unknown setting"})
			return
		}
	}
	if category == "privacy" {
		if raw, ok := fields["visibility"]; ok {
			if string(raw) == "null" || json.Unmarshal(raw, &user.Visibility) != nil || user.Visibility != "public" && user.Visibility != "private" {
				writeUserJSON(w, http.StatusUnprocessableEntity, map[string]any{"ok": false, "error": "Invalid visibility"})
				return
			}
		}
		if raw, ok := fields["show_email"]; ok {
			if string(raw) == "null" || json.Unmarshal(raw, &settings.ShowEmail) != nil {
				writeUserJSON(w, http.StatusUnprocessableEntity, map[string]any{"ok": false, "error": "Invalid show_email value"})
				return
			}
		}
		if _, ok := fields["visibility"]; ok {
			if err := s.Store.UpdateUser(r.Context(), user); err != nil {
				writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "Unable to save settings"})
				return
			}
		}
	} else {
		stringTargets := map[string]*string{"theme": &settings.Theme, "font_size": &settings.FontSize, "date_format": &settings.DateFormat, "time_format": &settings.TimeFormat}
		for key, target := range stringTargets {
			if raw, ok := fields[key]; ok && (string(raw) == "null" || json.Unmarshal(raw, target) != nil) {
				writeUserJSON(w, http.StatusUnprocessableEntity, map[string]any{"ok": false, "error": "Invalid appearance setting"})
				return
			}
		}
		if raw, ok := fields["reduce_motion"]; ok {
			if string(raw) == "null" || json.Unmarshal(raw, &settings.ReduceMotion) != nil {
				writeUserJSON(w, http.StatusUnprocessableEntity, map[string]any{"ok": false, "error": "Invalid appearance setting"})
				return
			}
		}
		if settings.Theme != "dark" && settings.Theme != "light" && settings.Theme != "auto" || settings.FontSize != "small" && settings.FontSize != "medium" && settings.FontSize != "large" || settings.DateFormat != "auto" && settings.DateFormat != "YYYY-MM-DD" && settings.DateFormat != "MM/DD/YYYY" && settings.DateFormat != "DD/MM/YYYY" || settings.TimeFormat != "auto" && settings.TimeFormat != "12h" && settings.TimeFormat != "24h" {
			writeUserJSON(w, http.StatusUnprocessableEntity, map[string]any{"ok": false, "error": "Invalid appearance setting"})
			return
		}
	}
	if _, err := settingsStore.GetOrCreateUserSettings(r.Context(), userID); err != nil {
		writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "Unable to save settings"})
		return
	}
	if err := settingsStore.UpdateUserSettings(r.Context(), settings); err != nil {
		writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "Unable to save settings"})
		return
	}
	write(http.StatusOK)
}
