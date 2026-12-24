package server

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/casapps/casspeed/src/server/model"
)

type sessionRotator interface {
	RotateUserSession(context.Context, string, *model.Session) error
	RotateAdminSession(context.Context, string, *model.AdminSession) error
}

func (s *Server) handleWebSessionRefresh(w http.ResponseWriter, r *http.Request) {
	if strings.TrimSpace(r.Header.Get("Authorization")) != "" {
		writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
		return
	}
	rotator, ok := s.Store.(sessionRotator)
	if !ok || s.Store == nil {
		writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusServiceUnavailable)})
		return
	}
	userCookie, userErr := r.Cookie("user_session")
	adminCookie, adminErr := r.Cookie("admin_session")
	if (userErr == nil) == (adminErr == nil) {
		writeUserJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusUnauthorized)})
		return
	}
	now := time.Now().UTC()
	newID, err := randomOIDCSecret()
	if err != nil {
		writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
		return
	}
	var expires time.Time
	var admin bool
	if userErr == nil {
		session, getErr := s.Store.GetSession(r.Context(), userCookie.Value)
		if getErr != nil || session == nil {
			writeUserJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusUnauthorized)})
			return
		}
		policy := sessionPolicy(s.Config, false)
		expires = now.Add(policy.idle)
		if absolute := session.CreatedAt.Add(policy.maxAge); expires.After(absolute) {
			expires = absolute
		}
		if !expires.After(now) {
			writeUserJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusUnauthorized)})
			return
		}
		if err := rotator.RotateUserSession(r.Context(), userCookie.Value, &model.Session{ID: newID, UserID: session.UserID, Data: session.Data, SAMLProvider: session.SAMLProvider, SAMLNameID: session.SAMLNameID, SAMLSessionIndex: session.SAMLSessionIndex, Source: session.Source, IDPSID: session.IDPSID, IDPSub: session.IDPSub, CreatedAt: session.CreatedAt, ExpiresAt: expires}); err != nil {
			writeUserJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusUnauthorized)})
			return
		}
	} else {
		session, getErr := s.Store.GetAdminSession(r.Context(), adminCookie.Value)
		if getErr != nil || session == nil {
			writeUserJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusUnauthorized)})
			return
		}
		policy := sessionPolicy(s.Config, true)
		expires = now.Add(policy.idle)
		if absolute := session.CreatedAt.Add(policy.maxAge); expires.After(absolute) {
			expires = absolute
		}
		if !expires.After(now) {
			writeUserJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusUnauthorized)})
			return
		}
		if err := rotator.RotateAdminSession(r.Context(), adminCookie.Value, &model.AdminSession{ID: newID, AdminID: session.AdminID, AuthMethod: session.AuthMethod, IPAddress: session.IPAddress, UserAgent: session.UserAgent, SAMLProvider: session.SAMLProvider, SAMLNameID: session.SAMLNameID, SAMLSessionIndex: session.SAMLSessionIndex, Source: session.Source, IDPSID: session.IDPSID, IDPSub: session.IDPSub, CreatedAt: session.CreatedAt, ExpiresAt: expires}); err != nil {
			writeUserJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusUnauthorized)})
			return
		}
		admin = true
	}
	s.setSessionCookie(w, r, admin, newID, expires)
	writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]time.Time{"expires_at": expires}})
}
