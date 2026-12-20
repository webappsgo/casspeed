package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/casapps/casspeed/src/admin"
	"github.com/casapps/casspeed/src/config"
	"github.com/casapps/casspeed/src/server/model"
	"github.com/casapps/casspeed/src/server/store"
)

func TestSessionExpiryUsesIdleAndAbsoluteBounds(t *testing.T) {
	cfg := config.Default()
	cfg.Server.Session.User.MaxAge = "7d"
	cfg.Server.Session.User.IdleTimeout = "2h"
	s := &Server{Config: cfg}
	now := time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)
	expires, policy := s.sessionExpiry(false, now)
	if got, want := expires.Sub(now), 2*time.Hour; got != want {
		t.Fatalf("idle expiry = %s, want %s", got, want)
	}
	if policy.maxAge != 7*24*time.Hour {
		t.Fatalf("absolute max age = %s, want 168h", policy.maxAge)
	}
	cfg.Server.Session.User.MaxAge = "1h"
	expires, _ = s.sessionExpiry(false, now)
	if got, want := expires.Sub(now), time.Hour; got != want {
		t.Fatalf("absolute expiry cap = %s, want %s", got, want)
	}
}

func TestSessionCookieUsesConfiguredPolicy(t *testing.T) {
	cfg := config.Default()
	cfg.Server.Session.User.CookieName = "custom_session"
	cfg.Server.Session.Secure = "true"
	cfg.Server.Session.HTTPOnly = false
	cfg.Server.Session.SameSite = "lax"
	s := &Server{Config: cfg}
	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "http://example.test/", nil)
	expires := time.Now().Add(time.Hour)
	s.setSessionCookie(response, request, false, "session-id", expires)
	cookies := response.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("cookies = %d, want 1", len(cookies))
	}
	cookie := cookies[0]
	if cookie.Name != "custom_session" || cookie.Value != "session-id" || !cookie.Secure || cookie.HttpOnly || cookie.SameSite != http.SameSiteLaxMode {
		t.Fatalf("session cookie = %#v", cookie)
	}
}

func TestSessionActivityMiddlewareMapsAndExtendsConfiguredCookie(t *testing.T) {
	database, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	cfg := config.Default()
	cfg.Server.Session.User.CookieName = "custom_session"
	cfg.Server.Session.User.IdleTimeout = "2h"
	s := &Server{Config: cfg, Store: database}
	user := &model.User{Username: "activity-user", Email: "activity@example.test", PasswordHash: "hash", CreatedAt: time.Now().UTC()}
	if err := database.CreateUser(t.Context(), user); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	oldExpiry := now.Add(time.Hour)
	session := &model.Session{ID: "activity-session", UserID: model.UserIDString(user.ID), CreatedAt: now.Add(-time.Hour), ExpiresAt: oldExpiry}
	if err := database.CreateSession(t.Context(), session); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "http://example.test/users", nil)
	request.AddCookie(&http.Cookie{Name: "custom_session", Value: session.ID})
	response := httptest.NewRecorder()
	handler := s.sessionActivityMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie("user_session")
		if err != nil || cookie.Value != session.ID {
			t.Errorf("internal cookie mapping = %#v, %v", cookie, err)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	handler.ServeHTTP(response, request)
	var refreshed *http.Cookie
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == "custom_session" {
			refreshed = cookie
		}
	}
	if refreshed == nil || !refreshed.Expires.After(oldExpiry) {
		t.Fatalf("refreshed session cookie = %#v", refreshed)
	}
	loaded, err := database.GetSession(t.Context(), session.ID)
	if err != nil || loaded == nil || !loaded.ExpiresAt.After(oldExpiry) {
		t.Fatalf("stored session after activity = %#v, %v", loaded, err)
	}
}

func TestExpiredSessionSignalsLoginAndBrowserAPI(t *testing.T) {
	database, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	cfg := config.Default()
	s := &Server{Config: cfg, Store: database}
	user := &model.User{Username: "expired-user", Email: "expired@example.test", PasswordHash: "hash", CreatedAt: time.Now().UTC()}
	if err := database.CreateUser(context.Background(), user); err != nil {
		t.Fatal(err)
	}
	session := &model.Session{ID: "expired-session", UserID: model.UserIDString(user.ID), CreatedAt: time.Now().Add(-time.Hour), ExpiresAt: time.Now().Add(-time.Minute)}
	if err := database.CreateSession(context.Background(), session); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "http://example.test/users/settings?tab=security", nil)
	request.AddCookie(&http.Cookie{Name: "user_session", Value: session.ID})
	response := httptest.NewRecorder()
	handler := s.sessionActivityMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
	}))
	handler.ServeHTTP(response, request)
	if got := response.Header().Get("Location"); got != "/server/auth/login?redirect=%2Fusers%2Fsettings&session_expired=1" {
		t.Fatalf("expired session redirect = %q", got)
	}

	request = httptest.NewRequest(http.MethodGet, "http://example.test/api/v1/users/profile", nil)
	request.AddCookie(&http.Cookie{Name: "user_session", Value: session.ID})
	response = httptest.NewRecorder()
	s.sessionActivityMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	})).ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized || response.Header().Get("X-Session-Expired") != "true" {
		t.Fatalf("expired browser API response = %d headers %v", response.Code, response.Header())
	}

	request = httptest.NewRequest(http.MethodGet, "http://example.test/api/v1/users/profile", nil)
	request.Header.Set("Authorization", "Bearer invalid-token")
	request.AddCookie(&http.Cookie{Name: "user_session", Value: session.ID})
	response = httptest.NewRecorder()
	s.sessionActivityMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	})).ServeHTTP(response, request)
	if response.Header().Get("X-Session-Expired") != "" {
		t.Fatalf("token-authenticated 401 was marked as an expired browser session: %v", response.Header())
	}

	account := &model.Admin{Username: "expired-admin", Password: admin.HashPassword("correct horse battery"), Role: "admin", Enabled: true, CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC()}
	if err := database.CreateAdmin(context.Background(), account); err != nil {
		t.Fatal(err)
	}
	adminSession := &model.AdminSession{ID: "expired-admin-session", AdminID: account.ID, CreatedAt: time.Now().Add(-time.Hour), ExpiresAt: time.Now().Add(-time.Minute)}
	if err := database.CreateAdminSession(context.Background(), adminSession); err != nil {
		t.Fatal(err)
	}
	request = httptest.NewRequest(http.MethodGet, "http://example.test/server/administration/settings", nil)
	request.AddCookie(&http.Cookie{Name: "admin_session", Value: adminSession.ID})
	response = httptest.NewRecorder()
	requireAdmin := admin.NewHandler(database).RequireAuth(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	s.sessionActivityMiddleware(requireAdmin).ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/auth/login?session_expired=1" {
		t.Fatalf("expired admin session response = %d location %q", response.Code, response.Header().Get("Location"))
	}
}
