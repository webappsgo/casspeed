package server

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"

	"github.com/casapps/casspeed/src/server/model"
	"github.com/casapps/casspeed/src/server/store"
	"github.com/go-chi/chi/v5"
)

func (s *Server) handleUserSessionsAPI(w http.ResponseWriter, r *http.Request) {
	if s.UserHandler == nil || s.Store == nil {
		writeUserJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusUnauthorized)})
		return
	}
	userID := s.UserHandler.CurrentUserID(r)
	if userID == "" {
		writeUserJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusUnauthorized)})
		return
	}
	sessionStore, ok := s.Store.(store.UserSessionStore)
	if !ok {
		writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusServiceUnavailable)})
		return
	}
	if r.Method == http.MethodGet {
		sessions, err := sessionStore.ListUserSessions(r.Context(), userID)
		if err != nil {
			writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
			return
		}
		currentID := ""
		if cookie, err := r.Cookie("user_session"); err == nil {
			digest := sha256.Sum256([]byte(cookie.Value))
			currentID = hex.EncodeToString(digest[:])
		}
		items := make([]model.UserSessionInfo, 0, len(sessions))
		for _, session := range sessions {
			items = append(items, model.UserSessionInfo{
				ID: session.ID, CreatedAt: session.CreatedAt.UTC(),
				ExpiresAt: session.ExpiresAt.UTC(), Current: session.ID == currentID,
			})
		}
		writeUserJSON(w, http.StatusOK, model.UserSessionsEnvelope{OK: true, Data: model.UserSessionsData{Sessions: items}})
		return
	}
	if r.Method != http.MethodDelete {
		w.Header().Set("Allow", "GET, DELETE")
		writeUserJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusMethodNotAllowed)})
		return
	}
	if !s.passkeyMutationAllowed(r, userID) {
		writeUserJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusForbidden)})
		return
	}
	sessionID := chi.URLParam(r, "session_id")
	if sessionID == "" {
		sessionID = r.PathValue("session_id")
	}
	if sessionID == "" {
		writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
		return
	}
	if err := sessionStore.RevokeUserSession(r.Context(), userID, sessionID); err != nil {
		writeUserJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusNotFound)})
		return
	}
	if cookie, err := r.Cookie("user_session"); err == nil && cookie.Value != "" {
		digest := sha256.Sum256([]byte(cookie.Value))
		if sessionID == hex.EncodeToString(digest[:]) {
			http.SetCookie(w, &http.Cookie{Name: "user_session", Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: requestIsHTTPS(r), SameSite: http.SameSiteStrictMode})
		}
	}
	writeUserJSON(w, http.StatusOK, model.RevokeUserSessionEnvelope{OK: true, Data: model.RevokeUserSessionData{Status: "revoked"}})
}
