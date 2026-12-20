package server

import (
	"encoding/json"
	"net/http"
	"time"

	"github.com/casapps/casspeed/src/auth"
	"github.com/casapps/casspeed/src/server/store"
)

func (s *Server) handleUserPasswordAPI(w http.ResponseWriter, r *http.Request) {
	if s.UserHandler == nil || s.Store == nil {
		writeUserJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "Authentication required"})
		return
	}
	userID := s.UserHandler.CurrentUserID(r)
	if userID == "" {
		writeUserJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "Authentication required"})
		return
	}
	if !s.passkeyMutationAllowed(r, userID) {
		writeUserJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "Request failed security validation"})
		return
	}
	var request struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
		ConfirmPassword string `json:"confirm_password"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&request); err != nil {
		writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "Invalid password request"})
		return
	}
	user, err := s.Store.GetUser(r.Context(), userID)
	if err != nil || user == nil {
		writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "Unable to load account"})
		return
	}
	if !auth.VerifyPassword(request.CurrentPassword, user.PasswordHash) {
		writeUserJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "Current password is invalid"})
		return
	}
	if err := s.validateUserPassword(request.NewPassword); err != nil {
		writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "New password does not meet the password requirements"})
		return
	}
	if request.NewPassword != request.ConfirmPassword {
		writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "Password confirmation does not match"})
		return
	}
	hash, err := auth.HashPassword(request.NewPassword)
	if err != nil {
		writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "Unable to update password"})
		return
	}
	lifecycle, ok := s.Store.(store.PasswordLifecycleStore)
	if !ok {
		writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": "Password history is unavailable"})
		return
	}
	history, err := lifecycle.PasswordHistory(r.Context(), "user", userID)
	if err != nil {
		writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": "Password history is unavailable"})
		return
	}
	if auth.VerifyPassword(request.NewPassword, user.PasswordHash) || passwordMatchesHistory(request.NewPassword, history, false) {
		writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "Password was used recently"})
		return
	}
	if err := lifecycle.ChangeUserPassword(r.Context(), userID, hash, time.Now().UTC(), s.passwordHistoryCount()); err != nil {
		writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "Unable to update password"})
		return
	}
	if err := s.Store.DeleteUserSessions(r.Context(), userID); err != nil {
		writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "Password changed but sessions could not be invalidated"})
		return
	}
	if err := s.createUserNotification(r.Context(), userID, "security", "notifications.password_changed", "notifications.password_changed_message", "/users/security"); err != nil {
		if s.Logger != nil && s.Logger.Server != nil {
			s.Logger.Server.Printf("password change notification failed: %v", err)
		}
	}
	http.SetCookie(w, &http.Cookie{Name: "user_session", Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: r.TLS != nil, SameSite: http.SameSiteStrictMode})
	writeUserJSON(w, http.StatusOK, map[string]any{"ok": true})
}
