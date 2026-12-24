package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"html/template"
	"io"
	"net/http"
	"net/mail"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/casapps/casspeed/src/admin"
	"github.com/casapps/casspeed/src/server/model"
	"github.com/casapps/casspeed/src/server/store"
	"github.com/go-chi/chi/v5"
)

var adminProfileEmailTemplate = template.Must(template.New("admin-profile-email").Parse(`<section class="section-card"><h2>{{index .Labels "details_heading"}}</h2>{{if .Message}}<p role="status">{{.Message}}</p>{{end}}{{if .Error}}<p role="alert">{{.Error}}</p>{{end}}<p>{{index .Labels "account_email"}}: {{.Email}} ({{if .EmailVerified}}{{index .Labels "verified"}}{{else}}{{index .Labels "unverified"}}{{end}})</p><p>{{index .Labels "notification_email"}}: {{if .NotificationEmail}}{{.NotificationEmail}} ({{if .NotificationEmailVerified}}{{index .Labels "verified"}}{{else}}{{index .Labels "unverified"}}{{end}}){{else}}{{index .Labels "use_account_email"}}{{end}}</p><form class="stack" method="post" action="{{.Path}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><label for="profile-username">{{index .Labels "username"}}</label><input class="input" id="profile-username" name="username" value="{{.Username}}" minlength="2" maxlength="39" required><label for="account-email">{{index .Labels "account_email"}}</label><input class="input" id="account-email" name="email" type="email" value="{{.Email}}" required><label for="notification-email">{{index .Labels "notification_email"}} ({{index .Labels "email_optional_hint"}})</label><input class="input" id="notification-email" name="notification_email" type="email" value="{{.NotificationEmail}}"><label for="current-password">{{index .Labels "current_password"}}</label><input class="input" id="current-password" name="current_password" type="password" autocomplete="current-password"><label for="totp-code">{{index .Labels "totp_code"}}</label><input class="input" id="totp-code" name="totp_code" inputmode="numeric" autocomplete="one-time-code"><button class="btn btn-primary" type="submit" data-loading-text="{{.Loading}}">{{index .Labels "save_profile"}}</button></form></section>`))

var adminProfileTokenSectionTemplate = template.Must(template.New("admin-profile-token-section").Parse(`<section class="section-card" aria-labelledby="profile-token-title"><h2 id="profile-token-title">{{.Title}}</h2>{{if .Error}}<p role="alert">{{.Error}}</p>{{end}}{{if .OneTimeToken}}<div role="alert"><h3>{{.YourToken}}</h3><p>{{.OneTimeNotice}}</p><div class="copy-block"><code id="profile-one-time-token" class="copy-value">{{.OneTimeToken}}</code><button class="btn btn-secondary copy-btn" type="button" data-copy="profile-one-time-token" data-copy-success="{{.CopySuccess}}" data-copy-failure="{{.CopyFailure}}">{{.CopyButton}}</button><span class="copy-feedback" aria-live="polite"></span></div></div>{{else if .Masked}}<p><code class="copy-value">{{.Masked}}</code></p>{{else}}<p>{{.Missing}}</p>{{end}}<form class="stack" method="post" action="{{.Path}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><label for="profile-token-current-password">{{.CurrentPassword}}</label><input class="input" id="profile-token-current-password" name="current_password" type="password" autocomplete="current-password" required>{{if .TOTPEnabled}}<label for="profile-token-totp">{{.TOTPCode}}</label><input class="input" id="profile-token-totp" name="totp_code" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" maxlength="6" required>{{end}}<button class="btn btn-primary" type="submit" data-loading-text="{{.Loading}}">{{.Action}}</button></form><h3>{{.AdoptTitle}}</h3><form class="stack" method="post" action="{{.AdoptPath}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><label for="profile-token-existing">{{.ExistingToken}}</label><input class="input" id="profile-token-existing" name="existing_token" type="password" autocomplete="off" required><label for="profile-token-adopt-password">{{.CurrentPassword}}</label><input class="input" id="profile-token-adopt-password" name="current_password" type="password" autocomplete="current-password" required>{{if .TOTPEnabled}}<label for="profile-token-adopt-totp">{{.TOTPCode}}</label><input class="input" id="profile-token-adopt-totp" name="totp_code" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" maxlength="6" required>{{end}}<button class="btn btn-secondary" type="submit" data-loading-text="{{.Loading}}">{{.AdoptAction}}</button></form></section>`))

func adminProfileEmailMessage(r *http.Request, key string) string {
	return serverAdminText(r, "admin.profile_email."+key)
}

func adminProfileEmailError(r *http.Request, key string) string {
	return adminProfileEmailMessage(r, "errors."+key)
}

type adminProfileEmailRequest struct {
	Username                  string `json:"username"`
	Email                     string `json:"email"`
	NotificationEmail         string `json:"notification_email"`
	CurrentPassword           string `json:"current_password"`
	TOTPCode                  string `json:"totp_code"`
	usernameProvided          bool
	emailProvided             bool
	notificationEmailProvided bool
}

func validProfileEmail(value string) bool {
	parsed, err := mail.ParseAddress(strings.TrimSpace(value))
	return err == nil && parsed.Address == strings.TrimSpace(value) && len(value) <= 254
}

func validAdminUsername(value string) bool {
	if len(value) < 2 || len(value) > 39 {
		return false
	}
	for _, char := range value {
		if (char >= 'a' && char <= 'z') || (char >= 'A' && char <= 'Z') || (char >= '0' && char <= '9') || char == '_' || char == '-' {
			continue
		}
		return false
	}
	return true
}

func (s *Server) updateAdminProfileEmail(r *http.Request, account *model.Admin, input adminProfileEmailRequest) (int, string, error) {
	newUsername := strings.TrimSpace(input.Username)
	if !input.usernameProvided {
		newUsername = account.Username
	}
	if newUsername != "" && !validAdminUsername(newUsername) {
		return http.StatusBadRequest, adminProfileEmailError(r, "username_invalid"), nil
	}
	newAccountEmail := strings.TrimSpace(input.Email)
	newNotificationEmail := strings.TrimSpace(input.NotificationEmail)
	if !input.emailProvided {
		newAccountEmail = account.Email
	}
	if !input.notificationEmailProvided {
		newNotificationEmail = account.NotificationEmail
	}
	if newAccountEmail == "" {
		return http.StatusBadRequest, adminProfileEmailError(r, "email_required"), nil
	}
	if newAccountEmail != "" && !validProfileEmail(newAccountEmail) || (newNotificationEmail != "" && !validProfileEmail(newNotificationEmail)) {
		return http.StatusBadRequest, adminProfileEmailError(r, "email_invalid"), nil
	}
	accountChanged := newAccountEmail != "" && !strings.EqualFold(newAccountEmail, account.Email)
	notificationChanged := newAccountEmail != "" && !strings.EqualFold(newNotificationEmail, account.NotificationEmail)
	usernameChanged := newUsername != "" && !strings.EqualFold(newUsername, account.Username)
	if accountChanged || notificationChanged {
		if !admin.VerifyPassword(input.CurrentPassword, account.Password) {
			return http.StatusUnauthorized, adminProfileEmailError(r, "password_invalid"), nil
		}
	}
	if usernameChanged {
		if existing, err := s.Store.GetAdminByUsername(r.Context(), newUsername); err != nil {
			return http.StatusInternalServerError, adminProfileEmailError(r, "username_check_failed"), err
		} else if existing != nil && existing.ID != account.ID {
			return http.StatusConflict, adminProfileEmailError(r, "username_taken"), nil
		}
		account.Username = newUsername
	}
	if accountChanged {
		directory, ok := s.Store.(interface {
			GetAdminByEmail(context.Context, string) (*model.Admin, error)
		})
		if !ok {
			return http.StatusServiceUnavailable, adminProfileEmailError(r, "email_lookup_unavailable"), nil
		}
		if existing, err := directory.GetAdminByEmail(r.Context(), newAccountEmail); err != nil {
			return http.StatusInternalServerError, adminProfileEmailError(r, "email_check_failed"), err
		} else if existing != nil && existing.ID != account.ID {
			return http.StatusConflict, adminProfileEmailError(r, "email_taken"), nil
		}
		secret, ok := s.Store.(store.AdminTOTPStore)
		if !ok {
			return http.StatusServiceUnavailable, adminProfileEmailError(r, "totp_status_unavailable"), nil
		}
		state, err := secret.GetAdminTOTP(r.Context(), account.ID)
		if err != nil {
			return http.StatusInternalServerError, adminProfileEmailError(r, "totp_status_failed"), err
		}
		if state != nil && state.Enabled {
			valid, verifyErr := s.verifyAdminTOTP(r.Context(), account.ID, input.TOTPCode)
			if verifyErr != nil || !valid {
				return http.StatusUnauthorized, adminProfileEmailError(r, "totp_required"), verifyErr
			}
		}
	}
	if !accountChanged && !notificationChanged && !usernameChanged {
		return http.StatusOK, adminProfileEmailMessage(r, "profile_unchanged"), nil
	}
	verificationRequired := (accountChanged || notificationChanged) && s.Config != nil && s.Config.Server.Users.Registration.RequireEmailVerification && s.EmailService != nil && s.EmailService.Available()
	tokens, tokenStore := s.Store.(store.EmailVerificationStore)
	if verificationRequired && !tokenStore {
		return http.StatusServiceUnavailable, adminProfileEmailError(r, "verification_unavailable"), nil
	}
	if verificationRequired {
		if usernameChanged {
			profile, ok := s.Store.(store.AdminProfileStore)
			if !ok {
				return http.StatusServiceUnavailable, adminProfileEmailError(r, "profile_store_unavailable"), nil
			}
			if err := profile.UpdateAdminProfile(r.Context(), account); err != nil {
				return http.StatusInternalServerError, adminProfileEmailError(r, "profile_update_failed"), err
			}
		}
		for _, item := range []struct {
			changed        bool
			email, purpose string
		}{{accountChanged, newAccountEmail, "account"}, {notificationChanged && newNotificationEmail != "", newNotificationEmail, "notification"}} {
			if !item.changed {
				continue
			}
			tokenBytes := make([]byte, 32)
			if _, err := rand.Read(tokenBytes); err != nil {
				return http.StatusInternalServerError, adminProfileEmailError(r, "verification_prepare_failed"), err
			}
			value := hex.EncodeToString(tokenBytes)
			digest := sha256.Sum256([]byte(value))
			if err := tokens.CreatePendingAdminEmailVerification(r.Context(), account.ID, hex.EncodeToString(digest[:]), item.email, item.purpose, time.Now().UTC().Add(48*time.Hour)); err != nil {
				return http.StatusInternalServerError, adminProfileEmailError(r, "verification_prepare_failed"), err
			}
			verifyURL := BuildURL(r, "/server/auth/verify/"+url.PathEscape(value))
			templateValue, err := s.loadAdminEmailTemplate("email_verify")
			if err != nil {
				return http.StatusInternalServerError, adminProfileEmailError(r, "verification_template_failed"), err
			}
			values := s.emailSampleData(item.email)
			values["recipient_username"] = account.Username
			values["verify_link"] = verifyURL
			values["app_url"] = BuildURL(r, "/")
			subject := renderAdminEmailText(templateValue.Subject, values)
			body := renderAdminEmailText(templateValue.Body, values)
			if err := s.EmailService.SendMessage(item.email, "", subject, body); err != nil {
				return http.StatusServiceUnavailable, adminProfileEmailError(r, "verification_send_failed"), err
			}
		}
		if notificationChanged && newNotificationEmail == "" {
			account.NotificationEmail, account.NotificationEmailVerified = "", true
			profile, ok := s.Store.(store.AdminProfileStore)
			if !ok {
				return http.StatusServiceUnavailable, adminProfileEmailError(r, "profile_store_unavailable"), nil
			}
			if err := profile.UpdateAdminProfile(r.Context(), account); err != nil {
				return http.StatusInternalServerError, adminProfileEmailError(r, "profile_update_failed"), err
			}
		}
		return http.StatusAccepted, adminProfileEmailMessage(r, "verification_sent"), nil
	}
	if accountChanged {
		account.Email, account.EmailVerified = newAccountEmail, true
	}
	if notificationChanged {
		account.NotificationEmail, account.NotificationEmailVerified = newNotificationEmail, true
	}
	if usernameChanged && !accountChanged && !notificationChanged {
		profile, ok := s.Store.(store.AdminProfileStore)
		if !ok {
			return http.StatusServiceUnavailable, adminProfileEmailError(r, "profile_store_unavailable"), nil
		}
		if err := profile.UpdateAdminProfile(r.Context(), account); err != nil {
			return http.StatusInternalServerError, adminProfileEmailError(r, "profile_update_failed"), err
		}
		return http.StatusOK, adminProfileEmailMessage(r, "username_updated"), nil
	}
	profile, ok := s.Store.(store.AdminProfileStore)
	if !ok {
		return http.StatusServiceUnavailable, adminProfileEmailError(r, "profile_store_unavailable"), nil
	}
	if err := profile.UpdateAdminProfile(r.Context(), account); err != nil {
		return http.StatusInternalServerError, adminProfileEmailError(r, "profile_update_failed"), err
	}
	return http.StatusOK, adminProfileEmailMessage(r, "email_settings_updated"), nil
}

func (s *Server) handleAdminProfileAPI(w http.ResponseWriter, r *http.Request) {
	identity, ok := r.Context().Value(apiTokenContextKey{}).(apiTokenIdentity)
	if !ok || !identity.Admin || s.Store == nil {
		writeUserJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": adminProfileEmailError(r, "authentication_required")})
		return
	}
	account, err := s.Store.GetAdminByUsername(r.Context(), chi.URLParam(r, "username"))
	if err != nil || account == nil || identity.ID != "admin-"+strconv.Itoa(account.ID) {
		http.NotFound(w, r)
		return
	}
	if r.Method == http.MethodGet {
		writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"id": account.ID, "username": account.Username, "email": account.Email, "email_verified": account.EmailVerified, "notification_email": account.NotificationEmail, "notification_email_verified": account.NotificationEmailVerified}})
		return
	}
	if r.Method != http.MethodPatch {
		w.Header().Set("Allow", "GET, PATCH")
		writeUserJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusMethodNotAllowed)})
		return
	}
	input := adminProfileEmailRequest{}
	fields := make(map[string]json.RawMessage)
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10))
	if decoder.Decode(&fields) != nil || decoder.Decode(&struct{}{}) != io.EOF {
		writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": adminProfileEmailError(r, "invalid_request")})
		return
	}
	for key := range fields {
		switch key {
		case "username", "email", "notification_email", "current_password", "totp_code":
		default:
			writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": adminProfileEmailError(r, "invalid_request")})
			return
		}
	}
	encoded, _ := json.Marshal(fields)
	if json.Unmarshal(encoded, &input) != nil {
		writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": adminProfileEmailError(r, "invalid_request")})
		return
	}
	_, input.usernameProvided = fields["username"]
	_, input.emailProvided = fields["email"]
	_, input.notificationEmailProvided = fields["notification_email"]
	status, message, err := s.updateAdminProfileEmail(r, account, input)
	if err != nil && s.Logger != nil && s.Logger.Error != nil {
		s.Logger.Error.Printf("admin profile update failed: %v", err)
	}
	writeUserJSON(w, status, map[string]any{"ok": status < 400, "message": message})
}

func (s *Server) handleAdminProfilePage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	account, ok := s.adminMFAIdentity(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	message, pageError := "", ""
	switch r.URL.Query().Get("status") {
	case "profile_token_adopted":
		message = serverAdminCatalog(r).T("admin.security_tokens.adopted", nil)
	case "profile_updated":
		message = serverAdminCatalog(r).T("admin.profile_email.email_settings_updated", nil)
	}
	if r.Method == http.MethodPost {
		if r.ParseForm() != nil || !sameOriginPageRequest(r) || !validPreferenceCSRF(r) {
			http.Error(w, adminProfileEmailError(r, "security_validation_failed"), http.StatusForbidden)
			return
		}
		status, result, err := s.updateAdminProfileEmail(r, account, adminProfileEmailRequest{Username: r.FormValue("username"), Email: r.FormValue("email"), NotificationEmail: r.FormValue("notification_email"), CurrentPassword: r.FormValue("current_password"), TOTPCode: r.FormValue("totp_code"), usernameProvided: true, emailProvided: true, notificationEmailProvided: true})
		if status >= 400 {
			pageError = result
		} else {
			profilePath := "/server/" + configuredAdminPath(s.Config) + "/" + url.PathEscape(account.Username) + "/profile"
			location := BuildURL(r, profilePath)
			if location == "" {
				location = profilePath
			}
			parsed, err := url.Parse(location)
			if err != nil {
				writeLocalizedHTTPError(w, r, http.StatusInternalServerError)
				return
			}
			query := parsed.Query()
			query.Set("status", "profile_updated")
			parsed.RawQuery = query.Encode()
			http.Redirect(w, r, parsed.String(), http.StatusSeeOther)
			return
		}
		if err != nil && s.Logger != nil && s.Logger.Error != nil {
			s.Logger.Error.Printf("admin profile update failed: %v", err)
		}
	}
	csrf := s.issuePreferenceCSRF(w, r)
	labels := serverAdminLabels(r, "admin.profile_email", "title", "details_heading", "account_email", "notification_email", "verified", "unverified", "use_account_email", "username", "current_password", "totp_code", "save_profile", "email_optional_hint", "loading")
	content := executeTemplate(adminProfileEmailTemplate, map[string]any{"Path": r.URL.Path, "CSRF": csrf, "Message": message, "Error": pageError, "Username": account.Username, "Email": account.Email, "EmailVerified": account.EmailVerified, "NotificationEmail": account.NotificationEmail, "NotificationEmailVerified": account.NotificationEmailVerified, "Labels": labels, "Loading": serverAdminCatalog(r).T("common.loading", nil)})
	if content == "" {
		http.Error(w, adminProfileEmailError(r, "page_unavailable"), http.StatusInternalServerError)
		return
	}
	profileTokenID := ""
	ownerID := strconv.Itoa(account.ID)
	if cookie, err := r.Cookie(adminProfileTokenViewCookie); err == nil && cookie.Value != "" {
		profileTokenID = cookie.Value
	}
	oneTimeToken := consumeUserTokenView(profileTokenID, "admin:"+ownerID, time.Now())
	if profileTokenID != "" {
		http.SetCookie(w, &http.Cookie{Name: adminProfileTokenViewCookie, Value: "", Path: r.URL.Path, MaxAge: -1, Expires: time.Unix(1, 0), HttpOnly: true, Secure: requestIsHTTPS(r), SameSite: http.SameSiteStrictMode})
	}
	var masked string
	tokenError := ""
	tokenCatalog := serverAdminCatalog(r)
	switch r.URL.Query().Get("status") {
	case "profile_token_adopt_error":
		tokenError = tokenCatalog.T("admin.security_tokens.adopt_error", nil)
	case "profile_token_password_error":
		tokenError = tokenCatalog.T("admin.security_tokens.password_error", nil)
	case "profile_token_totp_error":
		tokenError = tokenCatalog.T("admin.security_tokens.totp_error", nil)
	}
	if tokens, ok := s.Store.(store.UnifiedAPITokenStore); ok {
		rows, err := tokens.GetOwnedAPITokens(r.Context(), "admin", ownerID)
		if err != nil {
			tokenError = serverAdminCatalog(r).T("admin.security_tokens.store_error", nil)
		} else {
			for _, token := range rows {
				if token != nil && token.Name == "profile" {
					masked = adminProfileTokenMask(token)
					break
				}
			}
		}
	}
	totpEnabled := false
	if totpStore, ok := s.Store.(store.AdminTOTPStore); ok {
		if state, err := totpStore.GetAdminTOTP(r.Context(), account.ID); err == nil && state != nil {
			totpEnabled = state.Enabled
		}
	}
	tokenContent := executeTemplate(adminProfileTokenSectionTemplate, map[string]any{
		"Title": tokenCatalog.T("admin.security_tokens.profile_title", nil), "Loading": tokenCatalog.T("common.loading", nil), "YourToken": tokenCatalog.T("admin.security_tokens.your_token", nil),
		"OneTimeToken": oneTimeToken, "OneTimeNotice": tokenCatalog.T("admin.security_tokens.one_time_notice", nil), "Masked": masked, "Error": tokenError,
		"Missing": tokenCatalog.T("admin.security_tokens.profile_missing", nil), "Path": r.URL.Path + "/token", "CSRF": csrf,
		"AdoptPath": r.URL.Path + "/token/existing", "AdoptTitle": tokenCatalog.T("admin.security_tokens.adopt_title", nil),
		"ExistingToken": tokenCatalog.T("admin.security_tokens.existing_token", nil), "AdoptAction": tokenCatalog.T("admin.security_tokens.adopt_action", nil),
		"CurrentPassword": tokenCatalog.T("admin.security_tokens.current_password", nil), "TOTPCode": tokenCatalog.T("admin.security_tokens.totp_code", nil),
		"TOTPEnabled": totpEnabled, "Action": tokenCatalog.T("admin.security_tokens.generate_profile", nil),
		"CopyButton": tokenCatalog.T("common.copy", nil), "CopySuccess": tokenCatalog.T("common.copied", nil), "CopyFailure": tokenCatalog.T("common.copy_failed", nil),
	})
	content += tokenContent
	s.AdminHandler.RenderContentPage(w, r, labels["title"], labels["title"], content)
}
