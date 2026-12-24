package server

import (
	"crypto/subtle"
	"net/http"
	"strconv"
	"strings"

	"github.com/casapps/casspeed/src/server/store"
	"github.com/go-chi/chi/v5"
)

func (s *Server) handleAdminProfileSessionsAPI(w http.ResponseWriter, r *http.Request) {
	identity, ok := r.Context().Value(apiTokenContextKey{}).(apiTokenIdentity)
	if !ok || !identity.Admin || s.Store == nil {
		writeUserJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusUnauthorized)})
		return
	}
	adminID, err := strconv.Atoi(strings.TrimPrefix(identity.ID, "admin-"))
	account, accountErr := s.Store.GetAdminByUsername(r.Context(), chi.URLParam(r, "username"))
	if err != nil || accountErr != nil || account == nil || account.ID != adminID {
		http.NotFound(w, r)
		return
	}
	sessions, ok := s.Store.(store.AdminOwnSessionStore)
	if !ok {
		writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusServiceUnavailable)})
		return
	}
	sessionID := chi.URLParam(r, "id")
	if r.Method == http.MethodGet {
		rows, err := sessions.ListAdminSessions(r.Context(), adminID)
		if err != nil {
			writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
			return
		}
		currentID := ""
		if cookie, err := r.Cookie("admin_session"); err == nil {
			currentID = cookie.Value
		}
		data := make([]map[string]any, 0, len(rows))
		for _, session := range rows {
			data = append(data, map[string]any{"id": session.ID, "created_at": session.CreatedAt, "last_seen_at": session.LastActive, "ip": session.IPAddress, "user_agent": session.UserAgent, "current": session.ID == currentID})
		}
		writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "data": data})
		return
	}
	if r.Method != http.MethodDelete {
		w.Header().Set("Allow", "GET, DELETE")
		writeUserJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusMethodNotAllowed)})
		return
	}
	session, err := s.Store.GetAdminSession(r.Context(), sessionID)
	if err != nil || session == nil || session.AdminID != adminID {
		http.NotFound(w, r)
		return
	}
	if cookie, err := r.Cookie("admin_session"); err == nil && cookie.Value == session.ID {
		writeUserJSON(w, http.StatusConflict, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusConflict)})
		return
	}
	if err := s.Store.DeleteAdminSession(r.Context(), session.ID); err != nil {
		writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
		return
	}
	if s.Logger != nil && s.Logger.Audit != nil {
		s.Logger.AuditLog("admin.session_revoked", map[string]any{"admin_id": adminID, "session_id": session.ID, "revoked_by": account.Username})
	}
	writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]bool{"revoked": true}})
}

func (s *Server) handleAdminProfileSessionRevokePage(w http.ResponseWriter, r *http.Request) {
	account, ok := s.adminMFAIdentity(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	cookie, cookieErr := r.Cookie("admin_session")
	if r.ParseForm() != nil || !sameOriginPageRequest(r) || cookieErr != nil || len(r.FormValue("csrf_token")) != len(cookie.Value) || subtle.ConstantTimeCompare([]byte(r.FormValue("csrf_token")), []byte(cookie.Value)) != 1 {
		http.Error(w, serverAdminText(r, "errors.http_403_message"), http.StatusForbidden)
		return
	}
	sessionID := chi.URLParam(r, "id")
	session, err := s.Store.GetAdminSession(r.Context(), sessionID)
	if err != nil || session == nil || session.AdminID != account.ID || session.ID == cookie.Value {
		http.Error(w, serverAdminText(r, "errors.http_409_message"), http.StatusConflict)
		return
	}
	if err := s.Store.DeleteAdminSession(r.Context(), session.ID); err != nil {
		http.Error(w, serverAdminText(r, "errors.http_500_message"), http.StatusInternalServerError)
		return
	}
	if s.Logger != nil && s.Logger.Audit != nil {
		s.Logger.AuditLog("admin.session_revoked", map[string]any{"admin_id": account.ID, "session_id": session.ID, "revoked_by": account.Username})
	}
	http.Redirect(w, r, "/server/"+configuredAdminPath(s.Config)+"/"+account.Username+"/profile/security", http.StatusSeeOther)
}
