package server

import (
	"net/http"
	"strings"

	"github.com/casapps/casspeed/src/server/model"
)

func (s *Server) userPermissionMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		permission := requiredUserPermission(r.URL.Path, r.Method)
		if permission == "" {
			next.ServeHTTP(w, r)
			return
		}
		var userID string
		if identity, ok := r.Context().Value(apiTokenContextKey{}).(apiTokenIdentity); ok {
			if identity.Admin {
				next.ServeHTTP(w, r)
				return
			}
			userID = identity.UserID
		} else if identity := pageIdentityFromRequest(r); identity != nil && identity.User != nil {
			userID = model.UserIDString(identity.User.ID)
		}
		if userID == "" {
			next.ServeHTTP(w, r)
			return
		}
		if s.Store == nil {
			writeUserPermissionFailure(w, r, http.StatusServiceUnavailable, "Service unavailable")
			return
		}
		user, err := s.Store.GetUser(r.Context(), userID)
		if err != nil {
			writeUserPermissionFailure(w, r, http.StatusInternalServerError, "Unable to verify user permissions")
			return
		}
		if user == nil {
			writeUserPermissionFailure(w, r, http.StatusUnauthorized, "Authentication required")
			return
		}
		if !s.userRoleAllows(user.Role, permission) {
			if strings.HasPrefix(r.URL.Path, "/api/") {
				writeUserJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusForbidden)})
				return
			}
			writeLocalizedHTTPError(w, r, http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func writeUserPermissionFailure(w http.ResponseWriter, r *http.Request, status int, message string) {
	if strings.HasPrefix(r.URL.Path, "/api/") {
		writeUserJSON(w, status, map[string]any{"ok": false, "error": message})
		return
	}
	http.Error(w, message, status)
}

func requiredUserPermission(path, method string) string {
	path = strings.TrimPrefix(path, "/api/v1")
	if path == "/users/tokens" || strings.HasPrefix(path, "/users/tokens/") {
		return "own_api_tokens"
	}
	if path == "/history" || path == "/users/data/export/download" {
		return "read"
	}
	if path == "/devices" || path == "/users/devices" || strings.HasPrefix(path, "/devices/") || strings.HasPrefix(path, "/users/devices/") {
		if method == http.MethodGet || method == http.MethodHead {
			return "read"
		}
		return "write"
	}
	if strings.HasPrefix(path, "/users/data/") {
		if method == http.MethodGet {
			return "read"
		}
		return "own_profile"
	}
	if path == "/users" || strings.HasPrefix(path, "/users/settings") || strings.HasPrefix(path, "/users/security") || strings.HasPrefix(path, "/users/notifications") {
		if method == http.MethodGet || method == http.MethodHead {
			return "read"
		}
		return "write"
	}
	return ""
}

func (s *Server) userRoleAllows(role, required string) bool {
	if required == "own_profile" || required == "own_api_tokens" {
		return true
	}
	if role == "admin" {
		return true
	}
	if role == "moderator" {
		return required == "read" || required == "write" || required == "moderate"
	}
	if role == "user" {
		return required == "read"
	}
	s.configMu.RLock()
	defer s.configMu.RUnlock()
	permissions := s.Config.Server.Users.Roles.Permissions[role]
	for _, permission := range permissions {
		if permission == required || permission == "admin" {
			return true
		}
		if required == "read" && permission == "own_profile" || required == "write" && permission == "own_profile" {
			return true
		}
	}
	return false
}
