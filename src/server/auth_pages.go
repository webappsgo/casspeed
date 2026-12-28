package server

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"html/template"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/casapps/casspeed/src/admin"
	"github.com/casapps/casspeed/src/auth"
	"github.com/casapps/casspeed/src/common/i18n"
	"github.com/casapps/casspeed/src/server/model"
	"github.com/casapps/casspeed/src/server/store"
)

const loginCSRFCookie = "casspeed_login_csrf"

var sharedLoginFormTemplate = template.Must(template.New("shared-login-form").Parse(`{{if .Info}}<p class="alert alert-success" role="status">{{.Info}}</p>{{end}}<form class="stack" action="/server/auth/login" method="post"><input type="hidden" name="csrf_token" value="{{.LoginCSRFToken}}"><input type="hidden" name="redirect" value="{{.Redirect}}">{{if .Error}}<p class="alert alert-danger" role="alert">{{.Error}}</p>{{end}}<div class="form-group"><label for="username">{{.Username}}</label><input class="input" id="username" name="username" autocomplete="username"></div><div class="form-group"><label for="password">{{.Password}}</label><input class="input" id="password" name="password" type="password" autocomplete="current-password"></div><div class="form-group"><label class="check"><input type="checkbox" name="remember"> {{.Remember}}</label></div><button class="btn btn-primary" type="submit" data-loading-text="{{.Loading}}">{{.SignIn}}</button></form><p class="separator">{{.Or}}</p><form class="stack" action="/server/auth/login" method="post"><input type="hidden" name="csrf_token" value="{{.LoginCSRFToken}}"><label for="server-token">{{.OperatorToken}}</label><input class="input" id="server-token" name="server_token" type="password" autocomplete="current-password" spellcheck="false"><button class="btn btn-secondary" type="submit" data-loading-text="{{.Loading}}">{{.OperatorLogin}}</button></form><p><a href="/server/auth/passkey">{{.Passkey}}</a></p><p><a href="/server/auth/password/forgot">{{.Forgot}}</a></p><p><a href="/server/auth/username/forgot">{{.ForgotUsername}}</a></p>{{if .LDAPChooser}}<p><a href="/server/auth/ldap">{{.LDAPChooser}}</a></p>{{end}}{{if .SAMLChooser}}<p><a href="/server/auth/saml">{{.SAMLChooser}}</a></p>{{end}}{{if .Register}}<p><a href="/server/auth/register">{{.Register}}</a></p>{{end}}`))

var userStateNoticeTemplate = template.Must(template.New("user-state-notice").Parse(`<aside class="banner banner-warning" role="status"><strong>{{.Title}}</strong><p>{{.Message}}</p></aside>`))

func serverAuthText(r *http.Request, key string) string {
	language, _ := requestLanguage(r)
	catalog, err := i18n.Resolve(language)
	if err != nil {
		catalog, _ = i18n.Resolve("en")
	}
	return catalog.T(key, nil)
}

func serverAuthError(w http.ResponseWriter, r *http.Request, status int, key string) {
	http.Error(w, serverAuthText(r, key), status)
}

func (s *Server) onlyOpenRegistration(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.Config == nil || !s.Config.Server.Users.Enabled || s.Config.Server.Users.Registration.Mode != "open" {
			s.renderPrivatePageError(w, r, http.StatusNotFound)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) handleSharedLogin(w http.ResponseWriter, r *http.Request) {
	if !admin.IsSetupComplete() {
		s.pageShellHandler(http.HandlerFunc(s.AdminHandler.Login)).ServeHTTP(w, r)
		return
	}
	switch r.Method {
	case http.MethodGet:
		s.renderSharedLogin(w, r, http.StatusOK, "")
	case http.MethodPost:
		if !sameOriginPageRequest(r) || !validLoginCSRF(r) {
			s.renderPrivatePageError(w, r, http.StatusForbidden)
			return
		}
		if err := r.ParseForm(); err != nil {
			s.renderSharedLogin(w, r, http.StatusBadRequest, serverAuthText(r, "errors.http_400_message"))
			return
		}
		identifier := strings.TrimSpace(r.FormValue("username"))
		password := r.FormValue("password")
		serverToken := r.FormValue("server_token")
		hasAccountCredentials := identifier != "" && password != ""
		hasPartialAccountCredentials := (identifier == "") != (password == "")
		if hasPartialAccountCredentials || (serverToken != "" && (identifier != "" || password != "")) || (serverToken == "" && !hasAccountCredentials) {
			s.recordFailedLogin(r, identifier)
			s.renderSharedLogin(w, r, http.StatusUnauthorized, serverAuthText(r, "auth.pages.invalid_credentials"))
			return
		}
		if serverToken != "" {
			if s.validOperatorToken(serverToken) {
				if account, ok := s.primaryAdminAccount(r); ok && s.loginAdminAccount(w, r, account, "server_token") {
					return
				}
			}
			s.recordFailedLogin(r, "server-token")
			s.renderSharedLogin(w, r, http.StatusUnauthorized, serverAuthText(r, "auth.pages.invalid_credentials"))
			return
		}
		if s.loginAdmin(w, r, identifier, password) {
			return
		}
		if s.Config != nil && s.Config.Server.Users.Enabled && s.loginUser(w, r, identifier, password) {
			return
		}
		s.recordFailedLogin(r, identifier)
		s.renderSharedLogin(w, r, http.StatusUnauthorized, serverAuthText(r, "auth.pages.invalid_credentials"))
	default:
		w.Header().Set("Allow", "GET, POST")
		s.renderPrivatePageError(w, r, http.StatusMethodNotAllowed)
	}
}

func (s *Server) renderSharedLogin(w http.ResponseWriter, r *http.Request, status int, message string) {
	s.renderSharedLoginWithNotice(w, r, status, message, "")
}

func (s *Server) renderSharedLoginWithNotice(w http.ResponseWriter, r *http.Request, status int, message, notice string) {
	csrfBytes := make([]byte, 32)
	if _, err := rand.Read(csrfBytes); err != nil {
		serverAuthError(w, r, http.StatusInternalServerError, "errors.http_500_message")
		return
	}
	csrfToken := base64.RawURLEncoding.EncodeToString(csrfBytes)
	http.SetCookie(w, &http.Cookie{Name: loginCSRFCookie, Value: csrfToken, Path: prefixPagePath(requestPathPrefix(r), "/server/auth/login"), MaxAge: 600, HttpOnly: false, Secure: requestIsHTTPS(r), SameSite: http.SameSiteStrictMode})
	redirect := safeUserLoginRedirect(r.URL.Query().Get("redirect"))
	sessionExpired := r.URL.Query().Get("session_expired") == "1"
	language, _ := requestLanguage(r)
	catalog, err := i18n.Resolve(language)
	if err != nil {
		serverAuthError(w, r, http.StatusInternalServerError, "errors.http_500_message")
		return
	}
	ldapChooser, samlChooser := "", ""
	s.configMu.RLock()
	if s.Config != nil {
		if configuredExternalProviderEnabled(s.Config, "ldap", "") {
			ldapChooser = "LDAP"
		}
		if configuredExternalProviderEnabled(s.Config, "saml", "") {
			samlChooser = "SAML"
		}
	}
	s.configMu.RUnlock()
	content := executeTemplate(sharedLoginFormTemplate, map[string]any{
		"StateNotice": notice,
		"Loading":        catalog.T("common.loading", nil),
		"LoginCSRFToken": csrfToken, "Redirect": redirect, "Error": message,
		"Info": func() string {
			if r.URL.Query().Get("password_reset") == "complete" {
				return catalog.T("auth.pages.password_updated_message", nil)
			}
			switch r.URL.Query().Get("registered") {
			case "1":
				if s.UserHandler != nil && s.UserHandler.RequiresEmailVerification() {
					return catalog.T("auth.check_email", nil)
				}
				return catalog.T("auth.registration_complete", nil)
			}
			if r.URL.Query().Get("verified") == "1" {
				return catalog.T("auth.email_verified_notice", nil)
			}
			return ""
		}(),
		"Username": catalog.T("auth.username", nil), "Password": catalog.T("auth.password", nil),
		"Remember": catalog.T("auth.remember_me", nil), "SignIn": catalog.T("auth.sign_in", nil),
		"Or": catalog.T("auth.or", nil), "OperatorToken": catalog.T("auth.operator_token", nil), "OperatorLogin": catalog.T("auth.operator_token_login", nil),
		"Forgot": catalog.T("auth.forgot_password", nil), "ForgotUsername": catalog.T("auth.pages.username_forgot_title", nil), "Passkey": catalog.T("auth.passkey_sign_in", nil),
		"LDAPChooser": ldapChooser, "SAMLChooser": samlChooser,
		"Register": func() string {
			if s.Config != nil && s.Config.Server.Users.Enabled && s.Config.Server.Users.Registration.Mode == "open" {
				return catalog.T("auth.register", nil)
			}
			return ""
		}(),
	})
	page := publicPageTemplateData{
		Title: catalog.T("auth.sign_in", nil), Lead: catalog.T("auth.login_lead", nil), NoIndex: true,
		SessionExpired: sessionExpired, SessionExpiryTitle: catalog.T("auth.session_expired_title", nil),
		SessionExpiryMessage: catalog.T("auth.session_expired_message", nil), SessionExpiryLogin: catalog.T("auth.session_expired_login", nil),
		SessionExpiryURL: redirect,
		Sections:         []renderedPageSection{{ID: "sign-in", Title: catalog.T("auth.sign_in", nil), Content: template.HTML(notice + content)}},
	}
	if err := s.preparePageChrome(w, r, &page); err != nil {
		serverAuthError(w, r, http.StatusInternalServerError, "errors.http_500_message")
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	if err := renderPublicPage(w, r, page); err != nil {
		return
	}
}

func renderUserStateNotice(catalog *i18n.Catalog, titleKey, messageKey string) template.HTML {
	if catalog == nil || titleKey == "" || messageKey == "" {
		return ""
	}
	return template.HTML(executeTemplate(userStateNoticeTemplate, map[string]string{
		"Title": catalog.T(titleKey, nil), "Message": catalog.T(messageKey, nil),
	}))
}

func validLoginCSRF(r *http.Request) bool {
	cookie, err := r.Cookie(loginCSRFCookie)
	if err != nil || cookie.Value == "" {
		return false
	}
	provided := r.FormValue("csrf_token")
	return len(provided) == len(cookie.Value) && subtle.ConstantTimeCompare([]byte(provided), []byte(cookie.Value)) == 1
}

func (s *Server) loginAdmin(w http.ResponseWriter, r *http.Request, username, password string) bool {
	account, err := s.Store.GetAdminByUsername(r.Context(), username)
	if err != nil || account == nil || !account.Enabled {
		return false
	}
	if account.Role == "primary" && admin.SetupRecoveryPending() {
		return false
	}
	if !account.LockedUntil.IsZero() && time.Now().Before(account.LockedUntil) {
		return false
	}
	if !admin.VerifyPassword(password, account.Password) {
		attempts := account.FailedAttempts + 1
		_ = s.Store.UpdateAdminFailedAttempts(r.Context(), account.ID, attempts)
		if attempts >= 5 {
			_ = s.Store.LockAdmin(r.Context(), account.ID, time.Now().Add(15*time.Minute))
		}
		return false
	}
	return s.loginAdminAccount(w, r, account, "password")
}

func (s *Server) primaryAdminAccount(r *http.Request) (*model.Admin, bool) {
	directory, ok := s.Store.(store.AdminDirectoryStore)
	if !ok {
		return nil, false
	}
	names, ok := s.Store.(store.AdminUsernameStore)
	if !ok {
		return nil, false
	}
	ids, err := directory.ListEnabledAdminIDs(r.Context())
	if err != nil {
		return nil, false
	}
	for _, id := range ids {
		username, err := names.GetAdminUsername(r.Context(), id)
		if err != nil || username == "" {
			continue
		}
		account, err := s.Store.GetAdminByUsername(r.Context(), username)
		if err == nil && account != nil && account.Enabled && account.Role == "primary" {
			return account, true
		}
	}
	return nil, false
}

func (s *Server) loginAdminAccount(w http.ResponseWriter, r *http.Request, account *model.Admin, authMethod string) bool {
	if account != nil && account.Role == "primary" && admin.SetupRecoveryPending() {
		return false
	}
	if totpStore, ok := s.Store.(store.AdminTOTPStore); ok {
		totp, loadErr := totpStore.GetAdminTOTP(r.Context(), account.ID)
		if loadErr != nil {
			serverAuthError(w, r, http.StatusInternalServerError, "auth.pages.security_verify_failed")
			return true
		}
		if totp != nil && totp.Enabled {
			partialToken, challengeErr := s.createPartialAuthenticationWithMethod(r.Context(), strconv.Itoa(account.ID), "admin", r.FormValue("remember") == "on", authMethod)
			if challengeErr != nil {
				serverAuthError(w, r, http.StatusInternalServerError, "auth.pages.challenge_failed")
				return true
			}
			clearLoginCSRFCookie(w, r)
			http.SetCookie(w, &http.Cookie{Name: "partial_session", Value: partialToken, Path: prefixPagePath(requestPathPrefix(r), "/server/auth"), MaxAge: 300, HttpOnly: true, Secure: requestIsHTTPS(r), SameSite: http.SameSiteStrictMode})
			http.Redirect(w, r, prefixPagePath(requestPathPrefix(r), "/server/auth/2fa"), http.StatusSeeOther)
			return true
		}
	}
	if s.hasActivePasskey(r.Context(), "admin", strconv.Itoa(account.ID)) {
		partialToken, challengeErr := s.createPartialAuthenticationWithMethod(r.Context(), strconv.Itoa(account.ID), "admin", r.FormValue("remember") == "on", authMethod)
		if challengeErr != nil {
			serverAuthError(w, r, http.StatusInternalServerError, "auth.pages.challenge_failed")
			return true
		}
		clearLoginCSRFCookie(w, r)
		http.SetCookie(w, &http.Cookie{Name: "partial_session", Value: partialToken, Path: prefixPagePath(requestPathPrefix(r), "/server/auth"), MaxAge: 300, HttpOnly: true, Secure: requestIsHTTPS(r), SameSite: http.SameSiteStrictMode})
		http.Redirect(w, r, prefixPagePath(requestPathPrefix(r), "/server/auth/2fa"), http.StatusSeeOther)
		return true
	}
	if err := s.Store.UpdateAdminLastLogin(r.Context(), account.ID); err != nil {
		return false
	}
	sessionIDBytes := make([]byte, 32)
	if _, err := rand.Read(sessionIDBytes); err != nil {
		serverAuthError(w, r, http.StatusInternalServerError, "auth.pages.session_create_failed")
		return true
	}
	sessionID := base64.RawURLEncoding.EncodeToString(sessionIDBytes)
	now := time.Now().UTC()
	expires, _ := s.sessionExpiry(true, now)
	changeRequired := account.MustChangePassword || passwordExpired(account.PasswordChangedAt, s.Config.Server.Security.Password.MaxAgeDays, now)
	session := &model.AdminSession{ID: sessionID, AdminID: account.ID, AuthMethod: authMethod, MustChangePassword: changeRequired, IPAddress: peerIP(r.RemoteAddr), UserAgent: r.UserAgent(), CreatedAt: now, ExpiresAt: expires}
	if err := s.Store.CreateAdminSession(r.Context(), session); err != nil {
		serverAuthError(w, r, http.StatusInternalServerError, "auth.pages.session_create_failed")
		return true
	}
	clearLoginCSRFCookie(w, r)
	s.setSessionCookie(w, r, true, sessionID, session.ExpiresAt)
	if err := s.notifyOtherAdminsOfLogin(r.Context(), account.ID); err != nil {
		log.Printf("admin login notification failed: %v", err)
	}
	if changeRequired {
		http.Redirect(w, r, prefixPagePath(requestPathPrefix(r), "/server/auth/password/change-required"), http.StatusSeeOther)
		return true
	}
	adminPath := strings.Trim(s.Config.Server.AdminPath, "/")
	if adminPath == "" {
		adminPath = "administration"
	}
	http.Redirect(w, r, prefixPagePath(requestPathPrefix(r), "/server/"+adminPath), http.StatusSeeOther)
	return true
}

func (s *Server) loginUser(w http.ResponseWriter, r *http.Request, identifier, password string) bool {
	user, err := s.Store.GetUserByUsername(r.Context(), identifier)
	if err != nil {
		return false
	}
	if user == nil && strings.Contains(identifier, "@") {
		user, err = s.Store.GetUserByEmail(r.Context(), identifier)
		if err != nil {
			return false
		}
	}
	if user == nil || !user.Approved || !user.EmailVerified || !auth.VerifyPassword(password, user.PasswordHash) {
		return false
	}
	if user.Disabled {
		language, _ := requestLanguage(r)
		catalog, _ := i18n.Resolve(language)
		notice := renderUserStateNotice(catalog, "notifications.account_suspended", "notifications.account_suspended_message")
		s.renderSharedLoginWithNotice(w, r, http.StatusForbidden, "", string(notice))
		return true
	}
	if totpStore, ok := s.Store.(store.UserTOTPStore); ok {
		userID := model.UserIDString(user.ID)
		totp, loadErr := totpStore.GetUserTOTP(r.Context(), userID)
		if loadErr != nil {
			serverAuthError(w, r, http.StatusInternalServerError, "auth.pages.security_verify_failed")
			return true
		}
		if totp != nil && totp.Enabled {
			partialToken, challengeErr := s.createPartialAuthentication(r.Context(), userID, "user", r.FormValue("remember") == "on")
			if challengeErr != nil {
				serverAuthError(w, r, http.StatusInternalServerError, "auth.pages.challenge_failed")
				return true
			}
			clearLoginCSRFCookie(w, r)
			http.SetCookie(w, &http.Cookie{Name: "partial_session", Value: partialToken, Path: prefixPagePath(requestPathPrefix(r), "/server/auth"), MaxAge: 300, HttpOnly: true, Secure: requestIsHTTPS(r), SameSite: http.SameSiteStrictMode})
			http.Redirect(w, r, prefixPagePath(requestPathPrefix(r), "/server/auth/2fa"), http.StatusSeeOther)
			return true
		}
	}
	if s.hasActivePasskey(r.Context(), "user", model.UserIDString(user.ID)) {
		partialToken, challengeErr := s.createPartialAuthentication(r.Context(), model.UserIDString(user.ID), "user", r.FormValue("remember") == "on")
		if challengeErr != nil {
			serverAuthError(w, r, http.StatusInternalServerError, "auth.pages.challenge_failed")
			return true
		}
		clearLoginCSRFCookie(w, r)
		http.SetCookie(w, &http.Cookie{Name: "partial_session", Value: partialToken, Path: prefixPagePath(requestPathPrefix(r), "/server/auth"), MaxAge: 300, HttpOnly: true, Secure: requestIsHTTPS(r), SameSite: http.SameSiteStrictMode})
		http.Redirect(w, r, prefixPagePath(requestPathPrefix(r), "/server/auth/2fa"), http.StatusSeeOther)
		return true
	}
	userID := model.UserIDString(user.ID)
	session := auth.NewSession(userID, peerIP(r.RemoteAddr), r.UserAgent())
	sessionData, newLogin := s.newUserLoginFingerprint(r.Context(), userID, session.IPAddress, session.UserAgent)
	session.ExpiresAt, _ = s.sessionExpiry(false, session.CreatedAt)
	changeRequired := user.MustChangePassword || passwordExpired(user.PasswordChangedAt, s.Config.Server.Security.Password.MaxAgeDays, time.Now().UTC())
	if err := s.Store.CreateSession(r.Context(), &model.Session{ID: session.ID, UserID: session.UserID, Data: sessionData, MustChangePassword: changeRequired, ExpiresAt: session.ExpiresAt, CreatedAt: session.CreatedAt}); err != nil {
		serverAuthError(w, r, http.StatusInternalServerError, "auth.pages.session_create_failed")
		return true
	}
	if err := s.Store.UpdateUserLastLogin(r.Context(), userID, time.Now().UTC()); err != nil {
		serverAuthError(w, r, http.StatusInternalServerError, "auth.pages.login_complete_failed")
		return true
	}
	s.notifyNewUserLogin(r.Context(), userID, newLogin, session.IPAddress, session.UserAgent)
	clearLoginCSRFCookie(w, r)
	s.setSessionCookie(w, r, false, session.ID, session.ExpiresAt)
	if changeRequired {
		http.Redirect(w, r, prefixPagePath(requestPathPrefix(r), "/server/auth/password/change-required"), http.StatusSeeOther)
		return true
	}
	redirect := safeUserLoginRedirect(r.FormValue("redirect"))
	if redirect == "" {
		redirect = "/users"
	}
	http.Redirect(w, r, prefixPagePath(requestPathPrefix(r), redirect), http.StatusSeeOther)
	return true
}

func clearLoginCSRFCookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{Name: loginCSRFCookie, Value: "", Path: prefixPagePath(requestPathPrefix(r), "/server/auth/login"), MaxAge: -1, HttpOnly: false, Secure: requestIsHTTPS(r), SameSite: http.SameSiteStrictMode})
}

func safeUserLoginRedirect(value string) string {
	if (value == "/users" || strings.HasPrefix(value, "/users/")) && !strings.ContainsAny(value, "\\\r\n") {
		return value
	}
	return ""
}

func (s *Server) handleSharedLogout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		serverAuthError(w, r, http.StatusMethodNotAllowed, "auth.pages.method_not_allowed")
		return
	}
	if err := r.ParseForm(); err != nil {
		serverAuthError(w, r, http.StatusBadRequest, "auth.pages.logout_invalid")
		return
	}
	if cookie, err := r.Cookie("admin_session"); err == nil && cookie.Value != "" {
		if !validSessionCSRF(cookie.Value, r.FormValue("csrf_token")) {
			serverAuthError(w, r, http.StatusForbidden, "auth.pages.csrf_invalid")
			return
		}
		adminSession, _ := s.Store.GetAdminSession(r.Context(), cookie.Value)
		if err := s.Store.DeleteAdminSession(r.Context(), cookie.Value); err != nil {
			serverAuthError(w, r, http.StatusInternalServerError, "auth.pages.session_end_failed")
			return
		}
		if adminSession != nil {
			if err := s.notifyOtherAdminsOfLogout(r.Context(), adminSession.AdminID); err != nil {
				log.Printf("admin logout notification failed: %v", err)
			}
		}
	}
	if cookie, err := r.Cookie("user_session"); err == nil && cookie.Value != "" {
		if !validSessionCSRF(cookie.Value, r.FormValue("csrf_token")) {
			serverAuthError(w, r, http.StatusForbidden, "auth.pages.csrf_invalid")
			return
		}
		if err := s.Store.DeleteSession(r.Context(), cookie.Value); err != nil {
			serverAuthError(w, r, http.StatusInternalServerError, "auth.pages.session_end_failed")
			return
		}
	}
	for _, name := range []string{"admin_session", "user_session"} {
		http.SetCookie(w, &http.Cookie{Name: name, Value: "", Path: prefixPagePath(requestPathPrefix(r), "/"), MaxAge: -1, HttpOnly: true, Secure: requestIsHTTPS(r), SameSite: http.SameSiteStrictMode})
	}
	http.Redirect(w, r, prefixPagePath(requestPathPrefix(r), "/server/auth/login"), http.StatusSeeOther)
}

func validSessionCSRF(sessionID, provided string) bool {
	return len(sessionID) > 0 && len(sessionID) == len(provided) && subtle.ConstantTimeCompare([]byte(sessionID), []byte(provided)) == 1
}
