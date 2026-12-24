package server

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/casapps/casspeed/src/server/store"
)

func (s *Server) handleAdminAccountAPI(w http.ResponseWriter, r *http.Request) {
	identity, ok := r.Context().Value(apiTokenContextKey{}).(apiTokenIdentity)
	if !ok || !identity.Admin {
		writeUserJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusUnauthorized)})
		return
	}
	management, ok := s.Store.(store.AdminManagementStore)
	if !ok {
		writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusServiceUnavailable)})
		return
	}
	username := strings.TrimSpace(r.PathValue("username"))
	if username == "" || username == "invite" || username == "count" {
		writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
		return
	}
	if strings.HasSuffix(r.URL.Path, "/disable") || strings.HasSuffix(r.URL.Path, "/enable") {
		actorID := strings.TrimPrefix(identity.ID, "admin-")
		if id, err := strconv.Atoi(actorID); err == nil {
			if target, err := s.Store.GetAdminByUsername(r.Context(), username); err == nil && target != nil && target.ID == id {
				writeUserJSON(w, http.StatusConflict, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusConflict)})
				return
			}
		}
		enabled := strings.HasSuffix(r.URL.Path, "/enable")
		changed, err := management.SetAdminEnabled(r.Context(), username, enabled)
		if err != nil {
			writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
			return
		}
		if !changed {
			writeUserJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusNotFound)})
			return
		}
		s.auditAdminAccountAction(r, identity, "admin_account_status_changed", map[string]any{"target_username": username, "enabled": enabled})
		writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "username": username, "enabled": enabled})
		return
	}
	if r.Method != http.MethodDelete {
		w.Header().Set("Allow", "DELETE, POST")
		writeUserJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusMethodNotAllowed)})
		return
	}
	actorID := strings.TrimPrefix(identity.ID, "admin-")
	if id, err := strconv.Atoi(actorID); err == nil {
		if target, err := s.Store.GetAdminByUsername(r.Context(), username); err == nil && target != nil && target.ID == id {
			writeUserJSON(w, http.StatusConflict, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusConflict)})
			return
		}
	}
	deleted, err := management.DeleteAdmin(r.Context(), username)
	if err != nil {
		writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
		return
	}
	if !deleted {
		writeUserJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusNotFound)})
		return
	}
	s.auditAdminAccountAction(r, identity, "admin_account_deleted", map[string]any{"target_username": username})
	writeUserJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) auditAdminAccountAction(r *http.Request, identity apiTokenIdentity, event string, fields map[string]any) {
	actor := "operator"
	if id, err := strconv.Atoi(strings.TrimPrefix(identity.ID, "admin-")); err == nil {
		if names, ok := s.Store.(store.AdminUsernameStore); ok {
			if username, err := names.GetAdminUsername(r.Context(), id); err == nil && username != "" {
				actor = username
			}
		}
	}
	fields["actor"] = actor
	if s.Logger != nil {
		s.Logger.AuditLog(event, fields)
	}
}
