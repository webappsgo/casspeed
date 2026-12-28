package server

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/casapps/casspeed/src/admin"
	"github.com/casapps/casspeed/src/auth"
	"github.com/casapps/casspeed/src/config"
	"github.com/casapps/casspeed/src/mode"
	"github.com/casapps/casspeed/src/server/model"
	"github.com/casapps/casspeed/src/server/store"
)

func TestNewServerRegistersPublicAndAuthenticatedAdminPages(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	dataDir := filepath.Join(root, "data")
	logDir := filepath.Join(root, "logs")
	if err := os.MkdirAll(configDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dataDir, "db"), 0700); err != nil {
		t.Fatal(err)
	}
	secrets := "server:\n  token: adm_0123456789abcdefghijklmnopqrstuv\nsecurity:\n  encryption_key: " + base64.StdEncoding.EncodeToString(make([]byte, 32)) + "\n  encryption_key_version: 1\n"
	if err := os.WriteFile(filepath.Join(configDir, "secrets.yml"), []byte(secrets), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Server.Security.Allowlist = []config.SecurityAllowlistEntry{{CIDR: "192.0.2.1", Description: "test client"}}
	s, err := New(cfg, &mode.State{Mode: mode.AppModeProduction}, configDir, dataDir, logDir, "1.2.3", "abcdef0", "2026-01-01")
	if err != nil {
		t.Fatalf("New server: %v", err)
	}
	if s.i2pManager != nil || s.torManager != nil {
		t.Fatal("overlay child managers started during server initialization")
	}
	t.Cleanup(func() { _ = s.Shutdown() })
	for _, route := range []string{"/", "/server/about", "/server/privacy", "/server/help", "/server/help/mcp", "/server/contact", "/server/terms", "/server/dpo", "/server/security", "/server/security/policy", "/server/security/thanks", "/server/docs/graphql", "/server/docs/swagger", "/server/healthz", "/server/auth/register", "/server/auth/password/forgot", "/server/auth/username/forgot", "/locales/en.json", "/sitemap.xml", "/feed.xml", "/rss.xml", "/robots.txt", "/llms.txt", "/.well-known/llms.txt", "/static/css/common.css", "/static/css/components.css", "/static/css/public.css", "/static/css/admin.css", "/static/css/graphql-theme.css", "/static/js/app.js", "/static/js/docs-graphql.js", "/static/js/swagger-init.js", "/static/vendor/graphiql/graphiql.min.js", "/static/vendor/graphiql/graphiql.min.css", "/static/vendor/graphiql/react.production.min.js", "/static/vendor/graphiql/react-dom.production.min.js", "/static/vendor/swagger-ui/swagger-ui.css", "/static/vendor/swagger-ui/swagger-ui-bundle.js", "/static/vendor/swagger-ui/swagger-ui-standalone-preset.js"} {
		t.Run(route, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "http://casspeed.test"+route, nil)
			response := httptest.NewRecorder()
			s.Router.ServeHTTP(response, request)
			if response.Code != http.StatusOK {
				t.Fatalf("GET %s returned %d: %s", route, response.Code, response.Body.String())
			}
		})
	}
	for route, expected := range map[string]int{"/api/autodiscover": http.StatusOK, "/api/v1/cli/binaries/casspeed-cli-linux-amd64": http.StatusNotFound} {
		response := httptest.NewRecorder()
		s.Router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "http://casspeed.test"+route, nil))
		if response.Code != expected {
			t.Errorf("GET %s returned %d, want %d: %s", route, response.Code, expected, response.Body.String())
		}
	}
	unknownPage := httptest.NewRecorder()
	unknownRequest := httptest.NewRequest(http.MethodGet, "http://casspeed.test/e2e-route-that-does-not-exist", nil)
	unknownRequest.Header.Set("Accept", "text/html")
	s.Router.ServeHTTP(unknownPage, unknownRequest)
	if unknownPage.Code != http.StatusNotFound || !strings.Contains(unknownPage.Header().Get("Content-Type"), "text/html") || !strings.Contains(unknownPage.Body.String(), "<main") || !strings.Contains(unknownPage.Body.String(), "<nav") {
		t.Fatalf("unknown browser route did not render a themed 404: status=%d content-type=%q body=%s", unknownPage.Code, unknownPage.Header().Get("Content-Type"), unknownPage.Body.String())
	}
	openAPIResponse := httptest.NewRecorder()
	openAPIRequest := httptest.NewRequest(http.MethodGet, "http://casspeed.test/api/v1/server/swagger", nil)
	openAPIRequest.Header.Set("Accept", "application/json")
	s.Router.ServeHTTP(openAPIResponse, openAPIRequest)
	if openAPIResponse.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/server/swagger returned %d: %s", openAPIResponse.Code, openAPIResponse.Body.String())
	}
	var openAPIDocument struct {
		Paths map[string]map[string]json.RawMessage `json:"paths"`
	}
	if err := json.Unmarshal(openAPIResponse.Body.Bytes(), &openAPIDocument); err != nil {
		t.Fatalf("decode generated OpenAPI document: %v", err)
	}
	for _, path := range []string{"/server/auth/2fa", "/users/data/export/{id}", "/server/contact"} {
		if _, exists := openAPIDocument.Paths[path]; !exists {
			t.Errorf("generated OpenAPI document is missing registered API route %s", path)
		}
	}
	unauthorized := httptest.NewRecorder()
	s.Router.ServeHTTP(unauthorized, httptest.NewRequest(http.MethodGet, "/server/administration/settings", nil))
	if unauthorized.Code != http.StatusSeeOther {
		t.Fatalf("unauthenticated admin page status = %d", unauthorized.Code)
	}
	admin := &model.Admin{Username: "route-admin", Password: "test-password-hash", Role: "admin", Enabled: true}
	if err := s.Store.CreateAdmin(t.Context(), admin); err != nil {
		t.Fatal(err)
	}
	if err := s.Store.CreateAdminSession(t.Context(), &model.AdminSession{ID: "admin-session", AdminID: admin.ID, IPAddress: "127.0.0.1", ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	adminNames, ok := s.Store.(store.AdminUsernameStore)
	if !ok {
		t.Fatal("store does not expose administrator names")
	}
	adminUsername, err := adminNames.GetAdminUsername(t.Context(), admin.ID)
	if err != nil || adminUsername == "" {
		t.Fatalf("load administrator username: username=%q err=%v", adminUsername, err)
	}
	adminRoutes := []string{"/server/administration", "/server/administration/" + url.PathEscape(adminUsername) + "/profile", "/server/administration/" + url.PathEscape(adminUsername) + "/preferences", "/server/administration/" + url.PathEscape(adminUsername) + "/notifications", "/server/administration/settings", "/server/administration/info", "/server/administration/logs", "/server/administration/logs/settings", "/server/administration/logs/audit", "/server/administration/backup", "/server/administration/updates", "/server/administration/maintenance", "/server/administration/ssl", "/server/administration/email", "/server/administration/scheduler", "/server/administration/metrics", "/server/administration/tracking", "/server/administration/network/tor", "/server/administration/network/i2p", "/server/administration/network/geoip", "/server/administration/security/auth", "/server/administration/security/settings", "/server/administration/security/tokens", "/server/administration/security/firewall", "/server/administration/security/blocked-ips", "/server/administration/security/allowlist", "/server/administration/security/locked-accounts", "/server/administration/privacy", "/server/administration/pages", "/server/administration/users/roles", "/server/administration/users", "/server/administration/users/invites", "/server/administration/moderation/users"}
	for _, route := range adminRoutes {
		t.Run("admin"+route, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "http://casspeed.test"+route, nil)
			request.AddCookie(&http.Cookie{Name: "admin_session", Value: "admin-session"})
			response := httptest.NewRecorder()
			s.Router.ServeHTTP(response, request)
			if response.Code != http.StatusOK {
				t.Fatalf("GET %s returned %d: %s", route, response.Code, response.Body.String())
			}
			if !strings.Contains(response.Body.String(), "<main") {
				t.Fatalf("GET %s did not render the admin page shell", route)
			}
		})
	}
	legacyRoles := httptest.NewRecorder()
	s.Router.ServeHTTP(legacyRoles, httptest.NewRequest(http.MethodGet, "/server/administration/roles", nil))
	if legacyRoles.Code != http.StatusNotFound {
		t.Fatalf("legacy roles page alias status = %d, want 404", legacyRoles.Code)
	}
	for _, route := range []string{"/server/administration/network/i2p", "/server/administration/network/tor/vanity", "/server/administration/network/tor/import", "/server/administration/network/geoip/update", "/server/administration/security/tokens/test-token/revoke", "/server/administration/security/tokens/test-token/rotate"} {
		request := httptest.NewRequest(http.MethodPost, "http://casspeed.test"+route, strings.NewReader(""))
		request.AddCookie(&http.Cookie{Name: "admin_session", Value: "admin-session"})
		response := httptest.NewRecorder()
		s.Router.ServeHTTP(response, request)
		if response.Code == http.StatusNotFound || response.Code == http.StatusMethodNotAllowed {
			t.Errorf("POST %s returned %d; the admin page form route must be registered", route, response.Code)
		}
	}
	baseTokenPost := httptest.NewRecorder()
	baseTokenRequest := httptest.NewRequest(http.MethodPost, "http://casspeed.test/server/administration/security/tokens", strings.NewReader(""))
	baseTokenRequest.AddCookie(&http.Cookie{Name: "admin_session", Value: "admin-session"})
	s.Router.ServeHTTP(baseTokenPost, baseTokenRequest)
	if baseTokenPost.Code != http.StatusNotFound && baseTokenPost.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST /server/administration/security/tokens returned %d; token creation must not be registered", baseTokenPost.Code)
	}
	passwordHash, err := auth.HashPassword("route-user-password")
	if err != nil {
		t.Fatal(err)
	}
	user := &model.User{Username: "route-user", Email: "route-user@example.test", PasswordHash: passwordHash, Approved: true, EmailVerified: true}
	if err := s.Store.CreateUser(t.Context(), user); err != nil {
		t.Fatal(err)
	}
	user, err = s.Store.GetUserByUsername(t.Context(), user.Username)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Store.CreateSession(t.Context(), &model.Session{ID: "user-session", UserID: fmt.Sprintf("%d", user.ID), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	for _, route := range []string{"/users/security/2fa/start", "/users/security/2fa/verify", "/users/security/2fa/disable"} {
		request := httptest.NewRequest(http.MethodPost, "http://casspeed.test"+route, strings.NewReader(""))
		request.AddCookie(&http.Cookie{Name: "user_session", Value: "user-session"})
		response := httptest.NewRecorder()
		s.Router.ServeHTTP(response, request)
		if response.Code == http.StatusNotFound || response.Code == http.StatusMethodNotAllowed {
			t.Errorf("POST %s returned %d; the two-factor form route must be registered", route, response.Code)
		}
	}
	legacyTOTPPost := httptest.NewRecorder()
	legacyTOTPRequest := httptest.NewRequest(http.MethodPost, "http://casspeed.test/users/security/2fa", strings.NewReader(""))
	legacyTOTPRequest.AddCookie(&http.Cookie{Name: "user_session", Value: "user-session"})
	s.Router.ServeHTTP(legacyTOTPPost, legacyTOTPRequest)
	if legacyTOTPPost.Code >= 200 && legacyTOTPPost.Code < 300 {
		t.Errorf("POST /users/security/2fa returned %d; explicit action routes must be used", legacyTOTPPost.Code)
	}
	recoveryAck := httptest.NewRecorder()
	recoveryAckRequest := httptest.NewRequest(http.MethodPost, "http://casspeed.test/users/security/recovery-keys/ack", strings.NewReader(""))
	recoveryAckRequest.AddCookie(&http.Cookie{Name: "user_session", Value: "user-session"})
	s.Router.ServeHTTP(recoveryAck, recoveryAckRequest)
	if recoveryAck.Code == http.StatusNotFound || recoveryAck.Code == http.StatusMethodNotAllowed {
		t.Errorf("POST /users/security/recovery-keys/ack returned %d; recovery-key acknowledgement route must be registered", recoveryAck.Code)
	}
	recoveryRegenerate := httptest.NewRecorder()
	recoveryRegenerateRequest := httptest.NewRequest(http.MethodPost, "http://casspeed.test/users/security/recovery/regenerate", strings.NewReader(""))
	recoveryRegenerateRequest.AddCookie(&http.Cookie{Name: "user_session", Value: "user-session"})
	s.Router.ServeHTTP(recoveryRegenerate, recoveryRegenerateRequest)
	if recoveryRegenerate.Code == http.StatusNotFound || recoveryRegenerate.Code == http.StatusMethodNotAllowed {
		t.Errorf("POST /users/security/recovery/regenerate returned %d; recovery-key regeneration route must be registered", recoveryRegenerate.Code)
	}
	legacyRecoveryRegenerate := httptest.NewRecorder()
	legacyRecoveryRegenerateRequest := httptest.NewRequest(http.MethodPost, "http://casspeed.test/users/security/recovery", strings.NewReader(""))
	legacyRecoveryRegenerateRequest.AddCookie(&http.Cookie{Name: "user_session", Value: "user-session"})
	s.Router.ServeHTTP(legacyRecoveryRegenerate, legacyRecoveryRegenerateRequest)
	if legacyRecoveryRegenerate.Code >= 200 && legacyRecoveryRegenerate.Code < 300 {
		t.Errorf("POST /users/security/recovery returned %d; the exact regeneration action route must be used", legacyRecoveryRegenerate.Code)
	}
	for _, route := range []string{"/users/tokens", "/users/tokens/test-token/delete", "/users/tokens/test-token/rotate"} {
		request := httptest.NewRequest(http.MethodPost, "http://casspeed.test"+route, strings.NewReader(""))
		request.AddCookie(&http.Cookie{Name: "user_session", Value: "user-session"})
		response := httptest.NewRecorder()
		s.Router.ServeHTTP(response, request)
		if response.Code == http.StatusNotFound || response.Code == http.StatusMethodNotAllowed {
			t.Errorf("POST %s returned %d; the user token form route must be registered", route, response.Code)
		}
	}
	for _, route := range []string{"/users/tokens/create", "/users/tokens/test-token/revoke"} {
		request := httptest.NewRequest(http.MethodPost, "http://casspeed.test"+route, strings.NewReader(""))
		request.AddCookie(&http.Cookie{Name: "user_session", Value: "user-session"})
		response := httptest.NewRecorder()
		s.Router.ServeHTTP(response, request)
		if response.Code != http.StatusNotFound && response.Code != http.StatusMethodNotAllowed {
			t.Errorf("POST %s returned %d; legacy user token form route must not be registered", route, response.Code)
		}
	}
	for _, route := range []string{"/users/security/passkeys/registration/start", "/users/security/passkeys/registration/complete"} {
		request := httptest.NewRequest(http.MethodPost, "http://casspeed.test"+route, strings.NewReader(`{}`))
		request.Header.Set("Content-Type", "application/json")
		request.AddCookie(&http.Cookie{Name: "user_session", Value: "user-session"})
		response := httptest.NewRecorder()
		s.Router.ServeHTTP(response, request)
		if response.Code == http.StatusNotFound || response.Code == http.StatusMethodNotAllowed {
			t.Errorf("POST %s returned %d; the browser passkey action must be registered outside the versioned API", route, response.Code)
		}
	}
	request := httptest.NewRequest(http.MethodPost, "http://casspeed.test/users/security/passkeys", strings.NewReader(`{}`))
	response := httptest.NewRecorder()
	s.Router.ServeHTTP(response, request)
	if response.Code != http.StatusNotFound && response.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST /users/security/passkeys returned %d; unlisted generic registration route must not be mounted", response.Code)
	}
	for _, route := range []string{"/users", "/users/route-user", "/users/settings", "/users/settings/email", "/users/settings/privacy", "/users/settings/notifications", "/users/settings/appearance", "/users/security", "/users/security/password", "/users/security/2fa", "/users/security/passkeys", "/users/security/sessions", "/users/notifications", "/users/data/export", "/users/tokens", "/history", "/devices"} {
		t.Run("user"+route, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "http://casspeed.test"+route, nil)
			request.AddCookie(&http.Cookie{Name: "user_session", Value: "user-session"})
			response := httptest.NewRecorder()
			s.Router.ServeHTTP(response, request)
			if response.Code != http.StatusOK {
				t.Fatalf("GET %s returned %d: %s", route, response.Code, response.Body.String())
			}
		})
	}
	operatorToken := "adm_" + strings.Repeat("a", 32)
	s.operatorTokenHash = sha256.Sum256([]byte(operatorToken))
	for _, endpoint := range []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodGet, "/server/administration/network/tor", ""},
		{http.MethodPatch, "/server/administration/network/tor", `{}`},
		{http.MethodPost, "/server/administration/network/tor/validate", `{}`},
		{http.MethodPost, "/server/administration/network/tor/regenerate", `{}`},
		{http.MethodGet, "/server/administration/network/tor/vanity", ""},
		{http.MethodPost, "/server/administration/network/tor/vanity", `{}`},
		{http.MethodDelete, "/server/administration/network/tor/vanity", ""},
		{http.MethodPost, "/server/administration/network/tor/vanity/apply", `{}`},
		{http.MethodPost, "/server/administration/network/tor/import", `{}`},
		{http.MethodGet, "/server/administration/network/i2p", ""},
		{http.MethodPatch, "/server/administration/network/i2p", `{}`},
		{http.MethodPost, "/server/administration/network/i2p/validate", `{}`},
		{http.MethodPost, "/server/administration/network/i2p/regenerate", `{}`},
		{http.MethodPost, "/server/administration/network/i2p/restart", `{}`},
	} {
		t.Run(endpoint.method+" "+endpoint.path, func(t *testing.T) {
			request := httptest.NewRequest(endpoint.method, "http://casspeed.test/api/v1"+endpoint.path, strings.NewReader(endpoint.body))
			request.Header.Set("Authorization", "Bearer "+operatorToken)
			request.Header.Set("Content-Type", "application/json")
			response := httptest.NewRecorder()
			s.Router.ServeHTTP(response, request)
			if response.Code == http.StatusNotFound || response.Code == http.StatusUnauthorized {
				t.Fatalf("admin overlay API returned %d: %s", response.Code, response.Body.String())
			}
		})
	}
}

func TestSharedLoginCreatesScopedAdminAndUserSessions(t *testing.T) {
	st, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	adminPassword := admin.HashPassword("correct-admin-password")
	if err := st.CreateAdmin(t.Context(), &model.Admin{Username: "operator", Password: adminPassword, Role: "primary", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	userPassword, err := auth.HashPassword("correct-user-password")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.CreateUser(t.Context(), &model.User{ID: 0, Username: "member", Email: "member@example.test", PasswordHash: userPassword, Approved: true, EmailVerified: true}); err != nil {
		t.Fatal(err)
	}
	admin.SetSetupComplete(true)
	t.Cleanup(func() { admin.SetSetupComplete(false) })
	s := minimalServer()
	s.Store = st
	s.AdminHandler = admin.NewHandler(st)
	for _, test := range []struct {
		name       string
		identifier string
		password   string
		redirect   string
		want       string
	}{
		{name: "administrator", identifier: "operator", password: "correct-admin-password", want: "/server/administration"},
		{name: "user by email", identifier: "member@example.test", password: "correct-user-password", redirect: "/users/devices", want: "/users/devices"},
	} {
		t.Run(test.name, func(t *testing.T) {
			loginForm := httptest.NewRecorder()
			get := httptest.NewRequest(http.MethodGet, "http://casspeed.test/server/auth/login", nil)
			s.handleSharedLogin(loginForm, get)
			csrfCookie := responseCookie(t, loginForm, loginCSRFCookie)
			form := url.Values{"username": {test.identifier}, "password": {test.password}, "csrf_token": {csrfCookie.Value}, "redirect": {test.redirect}}
			post := httptest.NewRequest(http.MethodPost, "http://casspeed.test/server/auth/login", strings.NewReader(form.Encode()))
			post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			origin, err := url.Parse(BuildURL(post, "/"))
			if err != nil {
				t.Fatal(err)
			}
			post.Header.Set("Origin", origin.Scheme+"://"+origin.Host)
			post.AddCookie(csrfCookie)
			response := httptest.NewRecorder()
			s.handleSharedLogin(response, post)
			if response.Code != http.StatusSeeOther || response.Header().Get("Location") != test.want {
				t.Fatalf("login response = %d location=%q body=%s", response.Code, response.Header().Get("Location"), response.Body.String())
			}
			cookieName := "user_session"
			if test.name == "administrator" {
				cookieName = "admin_session"
			}
			if responseCookie(t, response, cookieName).Value == "" {
				t.Fatalf("login did not issue %s cookie", cookieName)
			}
		})
	}
}

func TestSharedLoginShowsPasswordResetCompletionNotice(t *testing.T) {
	admin.SetSetupComplete(true)
	t.Cleanup(func() { admin.SetSetupComplete(false) })
	server := minimalServer()
	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "https://casspeed.test/server/auth/login?password_reset=complete", nil)
	server.handleSharedLogin(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "Your password was updated and existing sessions were signed out.") {
		t.Fatalf("password reset login notice status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestSharedLoginSubmittersExposeLocalizedLoadingText(t *testing.T) {
	admin.SetSetupComplete(true)
	t.Cleanup(func() { admin.SetSetupComplete(false) })
	server := minimalServer()
	request := httptest.NewRequest(http.MethodGet, "https://casspeed.test/server/auth/login", nil)
	response := httptest.NewRecorder()
	server.handleSharedLogin(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("login page status = %d, want %d", response.Code, http.StatusOK)
	}
	body := response.Body.String()
	for _, expected := range []string{
		`class="btn btn-primary" type="submit" data-loading-text="Loading…"`,
		`class="btn btn-secondary" type="submit" data-loading-text="Loading…"`,
	} {
		if !strings.Contains(body, expected) {
			t.Errorf("login submitter is missing loading text %q", expected)
		}
	}
}

func TestSharedLoginAcceptsOperatorTokenForPrimaryAdmin(t *testing.T) {
	st, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.CreateAdmin(t.Context(), &model.Admin{Username: "primary-admin", Password: admin.HashPassword("password"), Role: "primary", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	admin.SetSetupComplete(true)
	t.Cleanup(func() { admin.SetSetupComplete(false) })
	s := minimalServer()
	s.Store = st
	s.AdminHandler = admin.NewHandler(st)
	operatorToken := "adm_" + strings.Repeat("a", 32)
	s.operatorTokenHash = sha256.Sum256([]byte(operatorToken))
	loginForm := httptest.NewRecorder()
	s.handleSharedLogin(loginForm, httptest.NewRequest(http.MethodGet, "https://casspeed.test/server/auth/login", nil))
	csrfCookie := responseCookie(t, loginForm, loginCSRFCookie)
	form := url.Values{"server_token": {operatorToken}, "csrf_token": {csrfCookie.Value}}
	post := httptest.NewRequest(http.MethodPost, "https://casspeed.test/server/auth/login", strings.NewReader(form.Encode()))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post.Header.Set("Origin", "https://casspeed.test")
	post.AddCookie(csrfCookie)
	response := httptest.NewRecorder()
	s.handleSharedLogin(response, post)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/administration" {
		t.Fatalf("operator-token login = %d location=%q body=%s", response.Code, response.Header().Get("Location"), response.Body.String())
	}
	sessionCookie := responseCookie(t, response, "admin_session")
	session, err := st.GetAdminSession(t.Context(), sessionCookie.Value)
	if err != nil || session == nil || session.AuthMethod != "server_token" {
		t.Fatalf("operator-token session = %#v, %v", session, err)
	}
	if strings.Contains(response.Body.String(), operatorToken) {
		t.Fatal("operator token was echoed in the response")
	}

	ambiguous := url.Values{"username": {"primary-admin"}, "password": {"password"}, "server_token": {operatorToken}, "csrf_token": {csrfCookie.Value}}
	bad := httptest.NewRequest(http.MethodPost, "https://casspeed.test/server/auth/login", strings.NewReader(ambiguous.Encode()))
	bad.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	bad.Header.Set("Origin", "https://casspeed.test")
	bad.AddCookie(csrfCookie)
	badResponse := httptest.NewRecorder()
	s.handleSharedLogin(badResponse, bad)
	if badResponse.Code != http.StatusUnauthorized || strings.Contains(badResponse.Body.String(), operatorToken) {
		t.Fatalf("ambiguous login = %d body=%s", badResponse.Code, badResponse.Body.String())
	}
}

func TestSharedLogoutRequiresPostAndSessionCSRF(t *testing.T) {
	st, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.CreateSession(t.Context(), &model.Session{ID: "logout-session", UserID: "user", ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	s := minimalServer()
	s.Store = st
	get := httptest.NewRecorder()
	s.handleSharedLogout(get, httptest.NewRequest(http.MethodGet, "/server/auth/logout", nil))
	if get.Code != http.StatusMethodNotAllowed || get.Header().Get("Allow") != http.MethodPost {
		t.Fatalf("GET logout status = %d allow=%q", get.Code, get.Header().Get("Allow"))
	}
	bad := httptest.NewRequest(http.MethodPost, "/server/auth/logout", strings.NewReader("csrf_token=wrong"))
	bad.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	bad.AddCookie(&http.Cookie{Name: "user_session", Value: "logout-session"})
	badResponse := httptest.NewRecorder()
	s.handleSharedLogout(badResponse, bad)
	if badResponse.Code != http.StatusForbidden {
		t.Fatalf("invalid logout CSRF status = %d", badResponse.Code)
	}
	good := httptest.NewRequest(http.MethodPost, "/server/auth/logout", strings.NewReader("csrf_token=logout-session"))
	good.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	good.AddCookie(&http.Cookie{Name: "user_session", Value: "logout-session"})
	goodResponse := httptest.NewRecorder()
	s.handleSharedLogout(goodResponse, good)
	if goodResponse.Code != http.StatusSeeOther {
		t.Fatalf("logout response status = %d", goodResponse.Code)
	}
	session, err := st.GetSession(t.Context(), "logout-session")
	if err != nil || session != nil {
		t.Fatalf("logout session remains: %#v, %v", session, err)
	}
}

func responseCookie(t *testing.T, response *httptest.ResponseRecorder, name string) *http.Cookie {
	t.Helper()
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == name {
			return cookie
		}
	}
	t.Fatalf("response did not set %s cookie", name)
	return nil
}
