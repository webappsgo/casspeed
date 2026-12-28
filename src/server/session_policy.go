package server

import (
	"bufio"
	"context"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/casapps/casspeed/src/admin"
	requestutil "github.com/casapps/casspeed/src/common/httputil"
	"github.com/casapps/casspeed/src/config"
	"github.com/casapps/casspeed/src/server/store"
)

type webSessionPolicy struct {
	cookieName string
	maxAge     time.Duration
	idle       time.Duration
	secure     string
	httpOnly   bool
	sameSite   http.SameSite
}

func parseSessionDuration(value string, fallback time.Duration) time.Duration {
	value = strings.TrimSpace(value)
	if value == "" {
		return fallback
	}
	if strings.HasSuffix(value, "d") {
		days := strings.TrimSuffix(value, "d")
		count, err := strconv.Atoi(days)
		if err == nil && count > 0 {
			return time.Duration(count) * 24 * time.Hour
		}
		return fallback
	}
	parsed, err := time.ParseDuration(value)
	if err != nil || parsed <= 0 {
		return fallback
	}
	return parsed
}

func sessionPolicy(cfg *config.Config, admin bool) webSessionPolicy {
	policy := webSessionPolicy{cookieName: "user_session", maxAge: 7 * 24 * time.Hour, idle: 24 * time.Hour, secure: "auto", httpOnly: true, sameSite: http.SameSiteStrictMode}
	if admin {
		policy.cookieName = "admin_session"
		policy.maxAge = 30 * 24 * time.Hour
	}
	if cfg == nil {
		return policy
	}
	shared := cfg.Server.Session
	role := shared.User
	if admin {
		role = shared.Admin
	}
	if strings.TrimSpace(role.CookieName) != "" {
		policy.cookieName = strings.TrimSpace(role.CookieName)
	}
	policy.maxAge = parseSessionDuration(role.MaxAge, policy.maxAge)
	policy.idle = parseSessionDuration(role.IdleTimeout, policy.idle)
	switch strings.ToLower(strings.TrimSpace(shared.Secure)) {
	case "true", "false":
		policy.secure = strings.ToLower(strings.TrimSpace(shared.Secure))
	}
	policy.httpOnly = shared.HTTPOnly
	switch strings.ToLower(strings.TrimSpace(shared.SameSite)) {
	case "lax":
		policy.sameSite = http.SameSiteLaxMode
	case "none":
		policy.sameSite = http.SameSiteNoneMode
	case "strict":
		policy.sameSite = http.SameSiteStrictMode
	}
	return policy
}

func (s *Server) sessionExpiry(admin bool, now time.Time) (time.Time, webSessionPolicy) {
	policy := sessionPolicy(s.Config, admin)
	expires := now.Add(policy.idle)
	if absolute := now.Add(policy.maxAge); absolute.Before(expires) {
		expires = absolute
	}
	return expires, policy
}

func (s *Server) setSessionCookie(w http.ResponseWriter, r *http.Request, admin bool, id string, expires time.Time) {
	policy := sessionPolicy(s.Config, admin)
	secure := requestIsHTTPS(r)
	switch policy.secure {
	case "true":
		secure = true
	case "false":
		secure = false
	}
	maxAge := int(time.Until(expires).Seconds())
	if maxAge < 0 {
		maxAge = 0
	}
	http.SetCookie(w, &http.Cookie{
		Name: policy.cookieName, Value: id, Path: prefixPagePath(requestPathPrefix(r), "/"),
		Expires: expires, MaxAge: maxAge, HttpOnly: policy.httpOnly, Secure: secure, SameSite: policy.sameSite,
	})
}

type sessionActivityStore interface {
	TouchUserSession(context.Context, string, time.Time, time.Time) (bool, error)
	TouchAdminSession(context.Context, string, time.Time, time.Time) (bool, error)
}

type sessionCookieWriter struct {
	http.ResponseWriter
	server  *Server
	request *http.Request
	wrote   bool
	expired bool
}

func (w *sessionCookieWriter) WriteHeader(status int) {
	w.rewriteSessionCookies()
	if w.expired && w.request.Header.Get("Authorization") == "" {
		if status == http.StatusUnauthorized {
			w.Header().Set("X-Session-Expired", "true")
		}
		if status >= http.StatusMultipleChoices && status < http.StatusBadRequest {
			location := w.Header().Get("Location")
			if location != "" {
				if parsed, err := url.Parse(location); err == nil && strings.HasSuffix(parsed.Path, "/server/auth/login") {
					query := parsed.Query()
					query.Set("session_expired", "1")
					if strings.HasPrefix(w.request.URL.Path, "/users/") {
						query.Set("redirect", w.request.URL.Path)
					}
					parsed.RawQuery = query.Encode()
					w.Header().Set("Location", parsed.String())
				}
			}
		}
	}
	w.wrote = true
	w.ResponseWriter.WriteHeader(status)
}

func (w *sessionCookieWriter) Write(body []byte) (int, error) {
	if !w.wrote {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(body)
}

func (w *sessionCookieWriter) Flush() {
	if !w.wrote {
		w.WriteHeader(http.StatusOK)
	}
	if flusher, ok := w.ResponseWriter.(http.Flusher); ok {
		flusher.Flush()
	}
}

func (w *sessionCookieWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hijacker, ok := w.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, http.ErrNotSupported
	}
	return hijacker.Hijack()
}

func (w *sessionCookieWriter) Push(target string, options *http.PushOptions) error {
	pusher, ok := w.ResponseWriter.(http.Pusher)
	if !ok {
		return http.ErrNotSupported
	}
	return pusher.Push(target, options)
}

func (w *sessionCookieWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *sessionCookieWriter) rewriteSessionCookies() {
	header := w.Header()
	values := header.Values("Set-Cookie")
	if len(values) == 0 {
		return
	}
	header.Del("Set-Cookie")
	adminPolicy := sessionPolicy(w.server.Config, true)
	userPolicy := sessionPolicy(w.server.Config, false)
	for _, value := range values {
		parts := strings.Split(value, ";")
		name, _, found := strings.Cut(strings.TrimSpace(parts[0]), "=")
		policy := webSessionPolicy{}
		matched := false
		switch name {
		case "admin_session", adminPolicy.cookieName:
			policy, matched = adminPolicy, true
		case "user_session", userPolicy.cookieName:
			policy, matched = userPolicy, true
		}
		if !matched || !found {
			header.Add("Set-Cookie", value)
			continue
		}
		parts[0] = policy.cookieName + strings.TrimPrefix(strings.TrimSpace(parts[0]), name)
		filtered := parts[:1]
		for _, attribute := range parts[1:] {
			key, _, _ := strings.Cut(strings.TrimSpace(attribute), "=")
			switch strings.ToLower(key) {
			case "secure", "httponly", "samesite":
				continue
			default:
				filtered = append(filtered, strings.TrimSpace(attribute))
			}
		}
		secure := requestIsHTTPS(w.request)
		switch policy.secure {
		case "true":
			secure = true
		case "false":
			secure = false
		}
		if secure {
			filtered = append(filtered, "Secure")
		}
		if policy.httpOnly {
			filtered = append(filtered, "HttpOnly")
		}
		sameSite := map[http.SameSite]string{http.SameSiteStrictMode: "Strict", http.SameSiteLaxMode: "Lax", http.SameSiteNoneMode: "None"}[policy.sameSite]
		if sameSite != "" {
			filtered = append(filtered, "SameSite="+sameSite)
		}
		header.Add("Set-Cookie", strings.Join(filtered, "; "))
	}
}

func (s *Server) sessionActivityMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := s.refreshSetupRecoveryState(r.Context()); err != nil {
			if strings.HasPrefix(r.URL.Path, "/api/") {
				writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusServiceUnavailable)})
			} else {
				http.Error(w, localizedHTTPMessage(r, http.StatusServiceUnavailable), http.StatusServiceUnavailable)
			}
			return
		}
		request := r
		if r.Header.Get("Authorization") == "" {
			request = s.mapSessionCookies(r)
		}
		if s.rejectPrimaryRecoverySession(w, request) {
			return
		}
		pendingStepUp := s.userStepUpPending(request)
		if pendingStepUp && !isUserMFAEnrollmentRoute(request) {
			if userID, needsStepUp := s.newCountrySensitiveUser(request); needsStepUp && s.requireUserStepUp(w, request, userID) {
				s.notifyUserSecurityEvent(request.Context(), userID, "Two-factor verification is required before this sensitive action can continue. Review your account security after verification.", "/users/security")
				return
			}
			if strings.HasPrefix(request.URL.Path, "/api/") {
				writeUserJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusForbidden), "code": "MFA_ENROLLMENT_REQUIRED", "action": "/users/security/2fa"})
			} else {
				http.Redirect(w, request, prefixPagePath(requestPathPrefix(request), "/users/security/2fa"), http.StatusSeeOther)
			}
			return
		}
		if !pendingStepUp {
			if userID, needsStepUp := s.newCountrySensitiveUser(request); needsStepUp && s.requireUserStepUp(w, request, userID) {
				s.notifyUserSecurityEvent(request.Context(), userID, "Two-factor verification is required before this sensitive action can continue. Review your account security after verification.", "/users/security")
				return
			}
		}
		if !pendingStepUp && s.observeUserSession(request) {
			http.SetCookie(w, &http.Cookie{Name: "user_session", Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: request.TLS != nil, SameSite: http.SameSiteLaxMode})
			if strings.HasPrefix(request.URL.Path, "/api/") {
				writeUserJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusUnauthorized), "code": "SESSION_ANOMALY"})
			} else {
				http.Redirect(w, request, prefixPagePath(requestPathPrefix(request), "/server/auth/login"), http.StatusSeeOther)
			}
			return
		}
		writer := &sessionCookieWriter{ResponseWriter: w, server: s, request: request, expired: s.hasExpiredWebSession(request)}
		if !requestutil.IsHeadRequest(request.Context()) {
			s.extendWebSession(writer, request)
		}
		if s.restrictPasswordChangeSession(writer, request) {
			return
		}
		next.ServeHTTP(writer, request)
	})
}

func (s *Server) rejectPrimaryRecoverySession(w http.ResponseWriter, r *http.Request) bool {
	if !admin.SetupRecoveryPending() || s.Store == nil {
		return false
	}
	cookie, err := r.Cookie("admin_session")
	if err != nil || cookie.Value == "" {
		return false
	}
	session, err := s.Store.GetAdminSession(r.Context(), cookie.Value)
	if err != nil || session == nil {
		return false
	}
	accounts, ok := s.Store.(store.AdminPasswordLifecycleStore)
	if !ok {
		return false
	}
	account, err := accounts.GetAdminByID(r.Context(), session.AdminID)
	if err != nil || account == nil || account.Role != "primary" {
		return false
	}
	http.SetCookie(w, &http.Cookie{Name: "admin_session", Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: requestIsHTTPS(r), SameSite: http.SameSiteStrictMode})
	if strings.HasPrefix(r.URL.Path, "/api/") {
		writeUserJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusUnauthorized)})
	} else {
		http.Redirect(w, r, prefixPagePath(requestPathPrefix(r), "/server/auth/login"), http.StatusSeeOther)
	}
	return true
}

func (s *Server) hasExpiredWebSession(r *http.Request) bool {
	if s == nil || s.Store == nil || r == nil || r.Header.Get("Authorization") != "" {
		return false
	}
	if cookie, err := r.Cookie("user_session"); err == nil && cookie.Value != "" {
		session, loadErr := s.Store.GetSession(r.Context(), cookie.Value)
		return loadErr == nil && (session == nil || !session.ExpiresAt.After(time.Now()))
	}
	if cookie, err := r.Cookie("admin_session"); err == nil && cookie.Value != "" {
		session, loadErr := s.Store.GetAdminSession(r.Context(), cookie.Value)
		return loadErr == nil && (session == nil || !session.ExpiresAt.After(time.Now()))
	}
	return false
}

func (s *Server) restrictPasswordChangeSession(w http.ResponseWriter, r *http.Request) bool {
	if s.Store == nil {
		return false
	}
	path := strings.TrimSuffix(r.URL.Path, "/")
	if cookie, err := r.Cookie("user_session"); err == nil && cookie.Value != "" {
		session, loadErr := s.Store.GetSession(r.Context(), cookie.Value)
		if loadErr == nil && session != nil && session.MustChangePassword && !passwordChangeSessionRouteAllowed(path, r.Method) {
			if strings.HasPrefix(path, "/api/") {
				writeUserJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusForbidden), "code": "PASSWORD_CHANGE_REQUIRED"})
			} else {
				http.Redirect(w, r, prefixPagePath(requestPathPrefix(r), "/server/auth/password/change-required"), http.StatusSeeOther)
			}
			return true
		}
	}
	if cookie, err := r.Cookie("admin_session"); err == nil && cookie.Value != "" {
		session, loadErr := s.Store.GetAdminSession(r.Context(), cookie.Value)
		if loadErr == nil && session != nil && session.MustChangePassword && !passwordChangeSessionRouteAllowed(path, r.Method) {
			if strings.HasPrefix(path, "/api/") {
				writeUserJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusForbidden), "code": "PASSWORD_CHANGE_REQUIRED"})
			} else {
				http.Redirect(w, r, prefixPagePath(requestPathPrefix(r), "/server/auth/password/change-required"), http.StatusSeeOther)
			}
			return true
		}
	}
	return false
}

func passwordChangeSessionRouteAllowed(path, method string) bool {
	path = strings.TrimSuffix(path, "/")
	if method == http.MethodPost {
		switch path {
		case "/server/auth/logout", "/server/auth/refresh", "/server/auth/password/change-required":
			return true
		}
		if strings.HasPrefix(path, "/api/") && (strings.HasSuffix(path, "/server/auth/logout") || strings.HasSuffix(path, "/server/auth/refresh") || strings.HasSuffix(path, "/server/auth/password/change-required")) {
			return true
		}
	}
	return method == http.MethodGet && path == "/server/auth/password/change-required"
}

func (s *Server) mapSessionCookies(r *http.Request) *http.Request {
	adminPolicy := sessionPolicy(s.Config, true)
	userPolicy := sessionPolicy(s.Config, false)
	if adminPolicy.cookieName == "admin_session" && userPolicy.cookieName == "user_session" {
		return r
	}
	clone := r.Clone(r.Context())
	clone.Header = r.Header.Clone()
	var cookies []*http.Cookie
	var adminCookie, userCookie *http.Cookie
	for _, cookie := range r.Cookies() {
		switch cookie.Name {
		case adminPolicy.cookieName:
			adminCookie = cookie
		case userPolicy.cookieName:
			userCookie = cookie
		case "admin_session":
			if adminPolicy.cookieName == "admin_session" {
				cookies = append(cookies, cookie)
			}
		case "user_session":
			if userPolicy.cookieName == "user_session" {
				cookies = append(cookies, cookie)
			}
		default:
			cookies = append(cookies, cookie)
		}
	}
	if adminCookie != nil {
		cookies = append(cookies, &http.Cookie{Name: "admin_session", Value: adminCookie.Value})
	}
	if userCookie != nil {
		cookies = append(cookies, &http.Cookie{Name: "user_session", Value: userCookie.Value})
	}
	clone.Header.Del("Cookie")
	for _, cookie := range cookies {
		clone.AddCookie(cookie)
	}
	return clone
}

func (s *Server) extendWebSession(w http.ResponseWriter, r *http.Request) {
	if s.Config == nil || !s.Config.Server.Session.ExtendOnActivity || s.Store == nil {
		return
	}
	activityStore, ok := s.Store.(sessionActivityStore)
	if !ok {
		return
	}
	userCookie, userErr := r.Cookie("user_session")
	adminCookie, adminErr := r.Cookie("admin_session")
	if (userErr == nil) == (adminErr == nil) {
		return
	}
	now := time.Now().UTC()
	if userErr == nil {
		session, err := s.Store.GetSession(r.Context(), userCookie.Value)
		if err != nil || session == nil || !session.ExpiresAt.After(now) {
			return
		}
		policy := sessionPolicy(s.Config, false)
		expires := now.Add(policy.idle)
		if absolute := session.CreatedAt.Add(policy.maxAge); absolute.Before(expires) {
			expires = absolute
		}
		if expires.After(session.ExpiresAt) {
			if touched, touchErr := activityStore.TouchUserSession(r.Context(), userCookie.Value, now, expires); touchErr == nil && touched {
				s.setSessionCookie(w, r, false, userCookie.Value, expires)
			}
		}
		return
	}
	session, err := s.Store.GetAdminSession(r.Context(), adminCookie.Value)
	if err != nil || session == nil || !session.ExpiresAt.After(now) {
		return
	}
	policy := sessionPolicy(s.Config, true)
	expires := now.Add(policy.idle)
	if absolute := session.CreatedAt.Add(policy.maxAge); absolute.Before(expires) {
		expires = absolute
	}
	if expires.After(session.ExpiresAt) {
		if touched, touchErr := activityStore.TouchAdminSession(r.Context(), adminCookie.Value, now, expires); touchErr == nil && touched {
			s.setSessionCookie(w, r, true, adminCookie.Value, expires)
		}
	}
}
