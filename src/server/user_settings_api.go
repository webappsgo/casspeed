package server

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/casapps/casspeed/src/server/model"
)

func (s *Server) handleUserSettingsAPI(w http.ResponseWriter, r *http.Request) {
	s.handleUserAccountSettingsAPI(w, r)
}

func (s *Server) handleUserAccountSettingsAPI(w http.ResponseWriter, r *http.Request) {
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
		writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "Unable to load account settings"})
		return
	}
	write := func(status int) {
		writeUserJSON(w, status, model.UserSettingsEnvelope{OK: true, Data: model.UserSettingsData{DisplayName: user.DisplayName, Bio: user.Bio, Location: user.Location, Website: user.Website, Timezone: nullableTimezone(user.Timezone)}})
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
	allowed := map[string]bool{"display_name": true, "bio": true, "location": true, "website": true, "timezone": true}
	for key := range fields {
		if !allowed[key] {
			writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "Unknown account setting"})
			return
		}
	}
	values := map[string]*string{"display_name": &user.DisplayName, "bio": &user.Bio, "location": &user.Location, "website": &user.Website}
	for key, target := range values {
		if raw, ok := fields[key]; ok {
			if strings.TrimSpace(string(raw)) == "null" || json.Unmarshal(raw, target) != nil {
				writeUserJSON(w, http.StatusUnprocessableEntity, map[string]any{"ok": false, "error": "Invalid account setting"})
				return
			}
			*target = strings.TrimSpace(*target)
		}
	}
	if raw, ok := fields["timezone"]; ok {
		if string(raw) == "null" {
			user.Timezone = ""
		} else if json.Unmarshal(raw, &user.Timezone) != nil {
			writeUserJSON(w, http.StatusUnprocessableEntity, map[string]any{"ok": false, "error": "Invalid timezone"})
			return
		} else if strings.TrimSpace(user.Timezone) == "" {
			writeUserJSON(w, http.StatusUnprocessableEntity, map[string]any{"ok": false, "error": "Use null to select automatic timezone"})
			return
		}
		user.Timezone = strings.TrimSpace(user.Timezone)
		if user.Timezone != "" {
			if _, err := time.LoadLocation(user.Timezone); err != nil {
				writeUserJSON(w, http.StatusUnprocessableEntity, map[string]any{"ok": false, "error": "Invalid timezone"})
				return
			}
		}
	}
	if len([]rune(user.DisplayName)) > 100 || len([]rune(user.Bio)) > 500 || len([]rune(user.Location)) > 100 || len([]rune(user.Website)) > 2048 {
		writeUserJSON(w, http.StatusUnprocessableEntity, map[string]any{"ok": false, "error": "Account setting exceeds its length limit"})
		return
	}
	if user.Website != "" {
		parsed, err := url.ParseRequestURI(user.Website)
		if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil {
			writeUserJSON(w, http.StatusUnprocessableEntity, map[string]any{"ok": false, "error": "Website must be an HTTPS URL or empty"})
			return
		}
	}
	if err := s.Store.UpdateUser(r.Context(), user); err != nil {
		writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "Unable to save account settings"})
		return
	}
	write(http.StatusOK)
}

func nullableTimezone(value string) *string {
	if value == "" {
		return nil
	}
	return &value
}
