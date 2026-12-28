package server

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"html/template"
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

var forcedPasswordChangeTemplate = template.Must(template.New("forced-password-change").Parse(`<p>{{.Lead}}</p>{{if .Error}}<p role="alert">{{.Error}}</p>{{end}}<form class="stack" method="post" action="{{.Action}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><div class="form-group"><label for="new-password">{{.NewPassword}}</label><input class="input" id="new-password" name="new_password" type="password" autocomplete="new-password" required></div><button class="btn btn-primary" type="submit" data-loading-text="{{$.Loading}}">{{.Submit}}</button></form>`))

func (s *Server) handlePasswordChangeRequired(w http.ResponseWriter, r *http.Request) {
	if s.Store == nil {
		writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusServiceUnavailable)})
		return
	}
	userCookie, userErr := r.Cookie("user_session")
	adminCookie, adminErr := r.Cookie("admin_session")
	if (userErr == nil) == (adminErr == nil) {
		writeLocalizedHTTPError(w, r, http.StatusUnauthorized)
		return
	}
	isAPI := strings.HasPrefix(r.URL.Path, "/api/")
	if isAPI && r.Method != http.MethodPost || !isAPI && r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		writeLocalizedHTTPError(w, r, http.StatusMethodNotAllowed)
		return
	}
	var userSession *model.Session
	var adminSession *model.AdminSession
	if userErr == nil {
		userSession, _ = s.Store.GetSession(r.Context(), userCookie.Value)
		if userSession == nil || !userSession.MustChangePassword {
			writeLocalizedHTTPError(w, r, http.StatusForbidden)
			return
		}
	} else {
		adminSession, _ = s.Store.GetAdminSession(r.Context(), adminCookie.Value)
		if adminSession == nil || !adminSession.MustChangePassword {
			writeLocalizedHTTPError(w, r, http.StatusForbidden)
			return
		}
	}
	if r.Method == http.MethodGet {
		s.renderForcedPasswordChange(w, r, "")
		return
	}
	if !s.passwordChangeRequestCSRF(r, isAPI) {
		s.passwordChangeError(w, r, isAPI, http.StatusForbidden, "Request failed security validation")
		return
	}
	var newPassword string
	if isAPI || strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		var input struct {
			NewPassword string `json:"new_password"`
		}
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&input); err != nil {
			writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
			return
		}
		newPassword = input.NewPassword
	} else {
		if err := r.ParseForm(); err != nil {
			s.passwordChangeError(w, r, isAPI, http.StatusBadRequest, "Invalid password request")
			return
		}
		newPassword = r.FormValue("new_password")
	}
	if err := s.validateUserPassword(newPassword); err != nil {
		s.passwordChangeError(w, r, isAPI, http.StatusBadRequest, "New password does not meet the password requirements")
		return
	}
	lifecycle, ok := s.Store.(store.PasswordLifecycleStore)
	if !ok {
		s.passwordChangeError(w, r, isAPI, http.StatusServiceUnavailable, "Password history is unavailable")
		return
	}
	now := time.Now().UTC()
	if userSession != nil {
		user, err := s.Store.GetUser(r.Context(), userSession.UserID)
		if err != nil || user == nil {
			s.passwordChangeError(w, r, isAPI, http.StatusServiceUnavailable, "Unable to load account")
			return
		}
		history, err := lifecycle.PasswordHistory(r.Context(), "user", userSession.UserID)
		if err != nil {
			s.passwordChangeError(w, r, isAPI, http.StatusServiceUnavailable, "Password history is unavailable")
			return
		}
		if auth.VerifyPassword(newPassword, user.PasswordHash) || passwordMatchesHistory(newPassword, history, false) {
			s.passwordChangeError(w, r, isAPI, http.StatusBadRequest, "Password was used recently")
			return
		}
		hash, err := auth.HashPassword(newPassword)
		if err != nil {
			s.passwordChangeError(w, r, isAPI, http.StatusInternalServerError, "Unable to update password")
			return
		}
		newID, err := randomSessionID()
		if err != nil {
			s.passwordChangeError(w, r, isAPI, http.StatusInternalServerError, "Unable to rotate session")
			return
		}
		sessionLifecycle, ok := s.Store.(store.PasswordSessionLifecycleStore)
		if !ok {
			s.passwordChangeError(w, r, isAPI, http.StatusServiceUnavailable, "Password session rotation is unavailable")
			return
		}
		replacement := *userSession
		replacement.ID, replacement.MustChangePassword = newID, false
		if err := sessionLifecycle.ChangeUserPasswordAndRotateSession(r.Context(), userSession.UserID, hash, now, s.passwordHistoryCount(), userCookie.Value, &replacement); err != nil {
			s.passwordChangeError(w, r, isAPI, http.StatusInternalServerError, "Unable to rotate session")
			return
		}
		if err := s.createUserNotification(r.Context(), userSession.UserID, "security", "notifications.password_changed", "notifications.password_changed_message", "/users/security"); err != nil && s.Logger != nil && s.Logger.Error != nil {
			s.Logger.Error.Printf("forced user password-change notification failed: %v", err)
		}
		s.setSessionCookie(w, r, false, newID, replacement.ExpiresAt)
	} else {
		accountStore, ok := s.Store.(store.AdminPasswordLifecycleStore)
		if !ok {
			s.passwordChangeError(w, r, isAPI, http.StatusServiceUnavailable, "Administrator password storage is unavailable")
			return
		}
		account, err := accountStore.GetAdminByID(r.Context(), adminSession.AdminID)
		if err != nil || account == nil {
			s.passwordChangeError(w, r, isAPI, http.StatusServiceUnavailable, "Unable to load account")
			return
		}
		accountID := strconv.Itoa(adminSession.AdminID)
		history, err := lifecycle.PasswordHistory(r.Context(), "admin", accountID)
		if err != nil {
			s.passwordChangeError(w, r, isAPI, http.StatusServiceUnavailable, "Password history is unavailable")
			return
		}
		if admin.VerifyPassword(newPassword, account.Password) || passwordMatchesHistory(newPassword, history, true) {
			s.passwordChangeError(w, r, isAPI, http.StatusBadRequest, "Password was used recently")
			return
		}
		hash := admin.HashPassword(newPassword)
		newID, err := randomSessionID()
		if err != nil {
			s.passwordChangeError(w, r, isAPI, http.StatusInternalServerError, "Unable to rotate session")
			return
		}
		sessionLifecycle, ok := s.Store.(store.PasswordSessionLifecycleStore)
		if !ok {
			s.passwordChangeError(w, r, isAPI, http.StatusServiceUnavailable, "Password session rotation is unavailable")
			return
		}
		replacement := *adminSession
		replacement.ID, replacement.MustChangePassword = newID, false
		if err := sessionLifecycle.ChangeAdminPasswordAndRotateSession(r.Context(), adminSession.AdminID, hash, now, s.passwordHistoryCount(), adminCookie.Value, &replacement); err != nil {
			if errors.Is(err, store.ErrAdminPasswordChangedSessionRotationFailed) {
				s.passwordChangeError(w, r, isAPI, http.StatusInternalServerError, "Your password was changed, but this session remains restricted. Log out and sign in with your new password.")
				return
			}
			s.passwordChangeError(w, r, isAPI, http.StatusInternalServerError, "Unable to rotate session")
			return
		}
		if err := s.notifyAdminAccountSecurityEvent(r.Context(), adminSession.AdminID, "password_changed", "Administrator password changed", "Your administrator password was changed.", "/server/"+configuredAdminPath(s.Config)+"/security/reports", nil); err != nil && s.Logger != nil && s.Logger.Error != nil {
			s.Logger.Error.Printf("forced administrator password-change notification failed: %v", err)
		}
		s.setSessionCookie(w, r, true, newID, replacement.ExpiresAt)
	}
	if isAPI {
		writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]bool{"changed": true}})
		return
	}
	location := "/users"
	if adminSession != nil {
		location = "/server/" + configuredAdminPath(s.Config)
	}
	http.Redirect(w, r, prefixPagePath(requestPathPrefix(r), location), http.StatusSeeOther)
}

func (s *Server) passwordChangeRequestCSRF(r *http.Request, api bool) bool {
	provided := r.FormValue("csrf_token")
	if api {
		provided = r.Header.Get("X-CSRF-Token")
	}
	if !api && !sameOriginPageRequest(r) {
		return false
	}
	return validPreferenceCSRFValue(r, provided)
}

func (s *Server) passwordChangeError(w http.ResponseWriter, r *http.Request, api bool, status int, message string) {
	if api {
		writeUserJSON(w, status, map[string]any{"ok": false, "error": message})
		return
	}
	w.WriteHeader(status)
	s.renderForcedPasswordChange(w, r, message)
}

func passwordMatchesHistory(password string, history []string, administrator bool) bool {
	for _, hash := range history {
		if administrator && admin.VerifyPassword(password, hash) || !administrator && auth.VerifyPassword(password, hash) {
			return true
		}
	}
	return false
}

func randomSessionID() (string, error) {
	value := make([]byte, 32)
	if _, err := rand.Read(value); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(value), nil
}

func (s *Server) renderForcedPasswordChange(w http.ResponseWriter, r *http.Request, errorMessage string) {
	language, _ := requestLanguage(r)
	catalog, err := i18n.Resolve(language)
	if err != nil {
		writeLocalizedHTTPError(w, r, http.StatusInternalServerError)
		return
	}
	action := prefixPagePath(requestPathPrefix(r), "/server/auth/password/change-required")
	csrf := s.issuePreferenceCSRF(w, r)
	content := executeTemplate(forcedPasswordChangeTemplate, map[string]string{
		"Lead": catalog.T("auth.password_requirements", nil), "Error": errorMessage,
		"NewPassword": catalog.T("auth.new_password", nil), "Submit": catalog.T("auth.change_password", nil), "Loading": catalog.T("common.loading", nil),
		"CSRF": csrf, "Action": action,
	})
	page := publicPageTemplateData{
		Title: catalog.T("auth.change_password", nil), Lead: catalog.T("auth.security_lead", nil),
		CSRFToken: csrf,
		Sections:  []renderedPageSection{{ID: "password-change-required", Title: catalog.T("auth.change_password", nil), Content: template.HTML(content)}},
	}
	if cookie, err := r.Cookie("user_session"); err == nil {
		if userSession, loadErr := s.Store.GetSession(r.Context(), cookie.Value); loadErr == nil && userSession != nil {
			if user, userErr := s.Store.GetUser(r.Context(), userSession.UserID); userErr == nil && user != nil && user.MustChangePassword {
				notice := renderUserStateNotice(catalog, "notifications.password_reset_required", "notifications.password_reset_required_message")
				page.Sections[0].Content = notice + page.Sections[0].Content
			}
		}
	}
	if err := s.preparePageChrome(w, r, &page); err != nil {
		writeLocalizedHTTPError(w, r, http.StatusInternalServerError)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := renderPublicPage(w, r, page); err != nil {
		return
	}
}
