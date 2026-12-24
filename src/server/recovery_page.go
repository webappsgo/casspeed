package server

import (
	"encoding/json"
	"html/template"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"

	"github.com/casapps/casspeed/src/common/i18n"
	"github.com/casapps/casspeed/src/server/store"
)

var userRecoveryPageTemplate = template.Must(template.New("user-recovery-page").Parse(`{{if .Message}}<p role="status">{{.Message}}</p>{{end}}{{if .Error}}<p role="alert">{{.Error}}</p>{{end}}<p>{{.Status}}</p>{{if .Enabled}}<form class="stack" method="post" action="{{.Action}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><div class="form-group"><label for="recovery-password">{{.PasswordLabel}}</label><input class="input" id="recovery-password" name="current_password" type="password" autocomplete="current-password" required></div><div class="form-group"><label for="recovery-totp">{{.CodeLabel}}</label><input class="input" id="recovery-totp" name="totp_code" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" maxlength="6" required></div><button class="btn btn-primary" type="submit" data-loading-text="{{$.Loading}}">{{.Regenerate}}</button></form>{{end}}{{if .Codes}}<section aria-labelledby="recovery-keys-heading"><h2 id="recovery-keys-heading">{{.KeysTitle}}</h2><p>{{.SaveWarning}}</p><ul>{{range .Codes}}<li><code>{{.}}</code></li>{{end}}</ul></section>{{end}}`))

func (s *Server) handleUserRecoveryPage(w http.ResponseWriter, r *http.Request) {
	identity, err := s.userPageIdentity(r)
	if err != nil {
		writeLocalizedPageHTTPError(w, r, http.StatusInternalServerError)
		return
	}
	if identity == nil || identity.User == nil {
		http.Redirect(w, r, prefixPagePath(requestPathPrefix(r), "/server/auth/login?redirect=%2Fusers%2Fsecurity%2Frecovery"), http.StatusSeeOther)
		return
	}
	totpStore, ok := s.Store.(store.UserTOTPStore)
	if !ok {
		writeLocalizedPageHTTPError(w, r, http.StatusServiceUnavailable)
		return
	}
	language, _ := requestLanguage(r)
	catalog, err := i18n.Resolve(language)
	if err != nil {
		writeLocalizedPageHTTPError(w, r, http.StatusInternalServerError)
		return
	}
	message, errorMessage := "", ""
	var codes []string
	if r.Method == http.MethodPost {
		if r.URL.Path != "/users/security/recovery/regenerate" {
			writeLocalizedPageHTTPError(w, r, http.StatusNotFound)
			return
		}
		if r.ParseForm() != nil {
			writeLocalizedPageHTTPError(w, r, http.StatusBadRequest)
			return
		}
		if !sameOriginPageRequest(r) || !validPreferenceCSRF(r) {
			writeLocalizedPageHTTPError(w, r, http.StatusForbidden)
			return
		}
		payload, _ := json.Marshal(map[string]string{
			"current_password": r.FormValue("current_password"),
			"code":             r.FormValue("totp_code"),
		})
		apiRequest := r.Clone(r.Context())
		apiRequest.Body = io.NopCloser(strings.NewReader(string(payload)))
		apiRequest.Header = r.Header.Clone()
		apiRequest.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		s.regenerateUserRecoveryCodes(response, apiRequest, userIDString(identity.User.ID), totpStore)
		var body struct {
			Data struct {
				RecoveryKeys []string `json:"recovery_keys"`
			} `json:"data"`
		}
		if response.Code < http.StatusOK || response.Code >= http.StatusMultipleChoices || json.Unmarshal(response.Body.Bytes(), &body) != nil {
			errorMessage = catalog.T("auth.mfa_setup_failed", nil)
		} else {
			codes = body.Data.RecoveryKeys
			message = catalog.T("auth.recovery_keys_save_now", nil)
		}
	}
	current, err := totpStore.GetUserTOTP(r.Context(), userIDString(identity.User.ID))
	if err != nil {
		writeLocalizedPageHTTPError(w, r, http.StatusInternalServerError)
		return
	}
	enabled := current != nil && current.Enabled
	remaining := 0
	showRecoveryCount := enabled
	if counter, ok := s.Store.(store.RecoveryKeyCountStore); ok {
		remaining, err = counter.CountActiveRecoveryKeys(r.Context(), "user", userIDString(identity.User.ID))
		if err != nil {
			writeLocalizedPageHTTPError(w, r, http.StatusInternalServerError)
			return
		}
		showRecoveryCount = showRecoveryCount || remaining > 0
	}
	status := catalog.T("auth.mfa_disabled", nil)
	if showRecoveryCount {
		status = catalog.T("auth.recovery_keys", nil) + ": " + strconv.Itoa(remaining)
	}
	csrf := s.issuePreferenceCSRF(w, r)
	content := executeTemplate(userRecoveryPageTemplate, map[string]any{
		"Loading": catalog.T("common.loading", nil),
		"CSRF":    csrf, "Enabled": enabled, "Codes": codes, "Status": status,
		"Action":  prefixPagePath(requestPathPrefix(r), "/users/security/recovery/regenerate"),
		"Message": message, "Error": errorMessage,
		"PasswordLabel": catalog.T("auth.current_password", nil),
		"CodeLabel":     catalog.T("auth.authenticator_code", nil),
		"Regenerate":    catalog.T("auth.recovery_keys", nil),
		"KeysTitle":     catalog.T("auth.recovery_keys", nil),
		"SaveWarning":   catalog.T("auth.recovery_keys_save_now", nil),
	})
	title := catalog.T("auth.recovery_keys", nil)
	page := publicPageTemplateData{Title: title, Lead: catalog.T("auth.security_lead", nil), NoIndex: true, CSRFToken: csrf, Sections: []renderedPageSection{{ID: "account-recovery-keys", Title: catalog.T("auth.recovery_keys_settings", nil), Content: template.HTML(content)}}}
	if err := s.preparePageChrome(w, r, &page); err != nil {
		writeLocalizedPageHTTPError(w, r, http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_ = renderPublicPage(w, r, page)
}
