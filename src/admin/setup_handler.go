package admin

import (
	"crypto/subtle"
	"encoding/json"
	"html/template"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"

	"github.com/casapps/casspeed/src/common/i18n"
	"github.com/casapps/casspeed/src/theme"
)

// SetupTokenHandler handles the setup token submission
func (a *AdminHandler) SetupTokenHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, adminText(r, "error.method_not_allowed"), http.StatusMethodNotAllowed)
		return
	}

	// Completed installations only accept a root-issued recovery token.
	recoveryState, recoveryPending := CurrentSetupRecoveryState()
	if IsSetupComplete() && !recoveryPending {
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}

	// Parse form
	if err := r.ParseForm(); err != nil {
		http.Error(w, adminText(r, "setup.error.invalid_form"), http.StatusBadRequest)
		return
	}

	if action := r.FormValue("setup_action"); action != "" {
		a.SetupStepHandler(w, r)
		return
	}
	token := strings.TrimSpace(r.FormValue("setup_token"))
	if token == "" {
		a.renderSetupTokenPage(w, r, adminText(r, "setup.error.token_required"))
		return
	}

	// Validate token
	if !a.validateSetupToken(r.Context(), token) {
		a.renderSetupTokenPage(w, r, adminText(r, "setup.error.token_invalid"))
		return
	}
	if recoveryPending {
		if recoveryState.Scope == "restore" {
			a.settingsMu.Lock()
			stepHandler := a.setupStep
			a.settingsMu.Unlock()
			if stepHandler == nil {
				http.Error(w, adminText(r, "errors.http_503_message"), http.StatusServiceUnavailable)
				return
			}
			verifyResponse := httptest.NewRecorder()
			verifyRequest := r.Clone(r.Context())
			verifyRequest.Header.Set("Authorization", "Bearer "+token)
			stepHandler(verifyResponse, verifyRequest, "verify", nil)
			if verifyResponse.Code < 200 || verifyResponse.Code >= 300 {
				a.renderSetupTokenPage(w, r, adminText(r, "setup.error.token_invalid"))
				return
			}
			http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
			return
		}
		a.renderCredentialsRecoveryForm(w, r, token, "")
		return
	}
	data := a.setupWizardData(r, token, 1, nil)
	a.settingsMu.Lock()
	stepHandler := a.setupStep
	a.settingsMu.Unlock()
	if stepHandler != nil {
		verifyResponse := httptest.NewRecorder()
		verifyRequest := r.Clone(r.Context())
		verifyRequest.Header.Set("Authorization", "Bearer "+token)
		stepHandler(verifyResponse, verifyRequest, "verify", nil)
		var progress struct {
			OK                bool   `json:"ok"`
			CurrentStep       int    `json:"current_step"`
			Username          string `json:"admin_username"`
			Email             string `json:"admin_email"`
			TokenAcknowledged bool   `json:"token_acknowledged"`
		}
		if err := json.Unmarshal(verifyResponse.Body.Bytes(), &progress); err != nil || verifyResponse.Code < 200 || verifyResponse.Code >= 300 || !progress.OK {
			a.renderSetupTokenPage(w, r, adminText(r, "setup.error.token_invalid"))
			return
		}
		data["Username"], data["Email"] = progress.Username, progress.Email
		switch progress.CurrentStep {
		case 0:
			data["Step"] = 1
		case 1:
			data["Step"] = 2
			data = a.issueSetupAPIToken(r, stepHandler, token, data)
		case 2:
			data["Step"] = 3
			if !progress.TokenAcknowledged {
				data["Step"] = 2
				data = a.issueSetupAPIToken(r, stepHandler, token, data)
			}
		case 3:
			data["Step"] = 4
		case 4:
			data["Step"] = 5
		case 5:
			data["Step"] = 6
		default:
			a.renderSetupTokenPage(w, r, adminText(r, "setup.error.token_invalid"))
			return
		}
		step, _ := data["Step"].(int)
		data["SetupStepURL"] = setupStepPath(a.adminRootPath(), step)
	}
	a.renderSetupWizard(w, data)
}

func (a *AdminHandler) issueSetupAPIToken(r *http.Request, stepHandler func(http.ResponseWriter, *http.Request, string, []byte), token string, data map[string]interface{}) map[string]interface{} {
	response := httptest.NewRecorder()
	request := r.Clone(r.Context())
	request.Header.Set("Authorization", "Bearer "+token)
	stepHandler(response, request, "token", nil)
	var result struct {
		OK       bool   `json:"ok"`
		APIToken string `json:"api_token"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &result); err == nil && response.Code >= 200 && response.Code < 300 && result.OK && result.APIToken != "" {
		data["APIToken"] = result.APIToken
		data["Step"] = 2
		data["SetupStepURL"] = setupStepPath(a.adminRootPath(), 3)
		data["TokenSaved"] = false
	}
	return data
}

// SetupWizardHandler handles the setup wizard page
func (a *AdminHandler) SetupWizardHandler(w http.ResponseWriter, r *http.Request) {
	if recovery, pending := CurrentSetupRecoveryState(); IsSetupComplete() && pending && recovery.Scope == "credentials" {
		a.renderSetupTokenPage(w, r, "")
		return
	}
	// Check if setup is already complete
	if IsSetupComplete() {
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	a.renderSetupTokenPage(w, r, "")
}

// SetupRecoveryHandler completes the token-authorized primary-admin credential recovery.
func (a *AdminHandler) SetupRecoveryHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || !setupFormOriginValid(r) || r.ParseForm() != nil {
		http.Error(w, adminText(r, "errors.csrf_invalid"), http.StatusForbidden)
		return
	}
	state, pending := CurrentSetupRecoveryState()
	token := strings.TrimSpace(r.FormValue("setup_token"))
	provided := r.FormValue("csrf_token")
	cookie, cookieErr := r.Cookie("csrf_token")
	if !pending || state.Scope != "credentials" || !a.validateSetupToken(r.Context(), token) || !ValidateSetupCSRF(token, provided) || cookieErr != nil || len(cookie.Value) != len(provided) || subtle.ConstantTimeCompare([]byte(cookie.Value), []byte(provided)) != 1 {
		http.Error(w, adminText(r, "errors.csrf_invalid"), http.StatusForbidden)
		return
	}
	password := r.FormValue("password")
	if password == "" || password != r.FormValue("confirm_password") {
		a.renderCredentialsRecoveryForm(w, r, token, adminText(r, "setup.js.password_mismatch"))
		return
	}
	a.settingsMu.Lock()
	stepHandler := a.setupStep
	a.settingsMu.Unlock()
	if stepHandler == nil {
		http.Error(w, adminText(r, "errors.http_503_message"), http.StatusServiceUnavailable)
		return
	}
	body, _ := json.Marshal(map[string]string{"password": password})
	recoveryResponse := httptest.NewRecorder()
	recoveryRequest := r.Clone(r.Context())
	recoveryRequest.Header.Set("Authorization", "Bearer "+token)
	stepHandler(recoveryResponse, recoveryRequest, "recovery", body)
	if recoveryResponse.Code < 200 || recoveryResponse.Code >= 300 {
		a.renderCredentialsRecoveryForm(w, r, token, adminText(r, "errors.http_500_message"))
		return
	}
	var result struct {
		OK   bool `json:"ok"`
		Data struct {
			Token string `json:"token"`
		} `json:"data"`
	}
	if json.Unmarshal(recoveryResponse.Body.Bytes(), &result) != nil || !result.OK || result.Data.Token == "" {
		http.Error(w, adminText(r, "errors.http_500_message"), http.StatusInternalServerError)
		return
	}
	a.renderCredentialsRecoveryComplete(w, r, result.Data.Token)
}

func (a *AdminHandler) renderCredentialsRecoveryForm(w http.ResponseWriter, r *http.Request, token, errorMsg string) {
	csrf := SetupCSRFToken(token)
	http.SetCookie(w, &http.Cookie{Name: "csrf_token", Value: csrf, Path: a.adminRootPath() + "/setup", MaxAge: 600, HttpOnly: false, Secure: r.TLS != nil, SameSite: http.SameSiteStrictMode})
	catalog, language := adminLocale(r)
	page := `<!doctype html>
<html lang="{{.Lang}}" dir="{{.Direction}}">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>{{.Title}} - casspeed</title><link rel="stylesheet" href="/static/css/common.css"><link rel="stylesheet" href="/static/css/admin.css"></head>
<body class="setup-page"><main class="container container-sm setup-card"><section class="section-card"><h1>{{.Heading}}</h1>{{if .Error}}<p class="alert alert-error" role="alert">{{.Error}}</p>{{end}}<form class="stack" method="post" action="{{.Action}}"><input type="hidden" name="setup_token" value="{{.Token}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><label for="password">{{.NewPassword}}</label><input class="input" id="password" name="password" type="password" autocomplete="new-password" required><label for="confirm-password">{{.ConfirmPassword}}</label><input class="input" id="confirm-password" name="confirm_password" type="password" autocomplete="new-password" required><button class="btn btn-primary" type="submit" data-loading-text="{{.Loading}}">{{.SavePassword}}</button></form></section></main></body></html>`
	t, err := template.New("credentials-recovery").Parse(page)
	if err != nil {
		http.Error(w, adminText(r, "setup.error.template"), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_ = t.Execute(w, map[string]string{
		"Action":          a.adminRootPath() + "/setup/recovery",
		"Token":           token,
		"CSRF":            csrf,
		"Error":           errorMsg,
		"Lang":            language,
		"Direction":       catalog.Meta.Direction,
		"Title":           catalog.T("admin.legacy.setup.credentials_recovery.title", nil),
		"Heading":         catalog.T("admin.legacy.setup.credentials_recovery.heading", nil),
		"NewPassword":     catalog.T("admin.legacy.setup.credentials_recovery.new_password", nil),
		"ConfirmPassword": catalog.T("admin.legacy.setup.credentials_recovery.confirm_password", nil),
		"SavePassword":    catalog.T("admin.legacy.setup.credentials_recovery.save_password", nil),
		"Loading":         catalog.T("common.loading", nil),
	})
}

func (a *AdminHandler) renderCredentialsRecoveryComplete(w http.ResponseWriter, r *http.Request, token string) {
	catalog, language := adminLocale(r)
	page := `<!doctype html>
<html lang="{{.Lang}}" dir="{{.Direction}}">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>{{.Title}} - casspeed</title><link rel="stylesheet" href="/static/css/common.css"><link rel="stylesheet" href="/static/css/admin.css"></head>
<body class="setup-page"><main class="container container-sm setup-card"><section class="section-card"><h1>{{.Heading}}</h1><p>{{.Lead}}</p><label for="profile-token">{{.ProfileTokenLabel}}</label><textarea class="input" id="profile-token" readonly>{{.Token}}</textarea><div><button class="btn btn-secondary" type="button" data-copy="profile-token" data-copy-success="{{.CopySuccess}}" data-copy-failure="{{.CopyFailure}}">{{.CopyToken}}</button><p aria-live="polite"></p></div><p><a class="btn btn-primary" href="/server/auth/login">{{.Continue}}</a></p></section></main><script src="/static/js/app.js" defer></script></body></html>`
	t, err := template.New("credentials-recovery-complete").Parse(page)
	if err != nil {
		http.Error(w, adminText(r, "setup.error.template"), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_ = t.Execute(w, map[string]string{
		"Token":             token,
		"Lang":              language,
		"Direction":         catalog.Meta.Direction,
		"Title":             catalog.T("admin.legacy.setup.credentials_recovery.complete_title", nil),
		"Heading":           catalog.T("admin.legacy.setup.credentials_recovery.complete_title", nil),
		"Lead":              catalog.T("admin.legacy.setup.credentials_recovery.save_token_once", nil),
		"ProfileTokenLabel": catalog.T("admin.legacy.setup.credentials_recovery.profile_token", nil),
		"CopyToken":         catalog.T("admin.legacy.setup.credentials_recovery.copy_token", nil),
		"CopySuccess":       catalog.T("admin.legacy.setup.credentials_recovery.copy_success", nil),
		"CopyFailure":       catalog.T("admin.legacy.setup.credentials_recovery.copy_failure", nil),
		"Continue":          catalog.T("admin.legacy.setup.credentials_recovery.continue", nil),
	})
}

func (a *AdminHandler) setupWizardData(r *http.Request, token string, step int, extra map[string]interface{}) map[string]interface{} {
	themeVal := theme.DetectTheme(r)
	catalog, language := adminLocale(r)
	timezone := strings.TrimSpace(os.Getenv("TZ"))
	if timezone == "" {
		timezone = "America/New_York"
	}
	data := map[string]interface{}{
		"Theme": themeVal, "Step": step,
		"Loading": catalog.T("common.loading", nil),
		"Email":   "", "Timezone": timezone,
		"Secure": r.TLS != nil || strings.EqualFold(r.URL.Scheme, "https"),
		"Lang":   language, "Direction": catalog.Meta.Direction, "AdminRoot": a.adminRootPath(),
		"APIBase": a.apiBasePath(), "SetupToken": token, "SetupCSRF": SetupCSRFToken(token),
		"SetupStepURL": setupStepPath(a.adminRootPath(), step),
		"T":            func(key string) string { return catalog.T("admin.legacy."+key, nil) },
	}
	for key, value := range extra {
		data[key] = value
	}
	return data
}

func setupFormValue(r *http.Request, primary, legacy string) string {
	if value := r.FormValue(primary); value != "" {
		return value
	}
	return r.FormValue(legacy)
}

func (a *AdminHandler) apiBasePath() string {
	a.settingsMu.Lock()
	defer a.settingsMu.Unlock()
	if a.config != nil {
		return a.config.APIBasePath()
	}
	return "/api/v1"
}

func (a *AdminHandler) SetupStepHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || !setupFormOriginValid(r) || r.ParseForm() != nil {
		http.Error(w, i18n.HTTPErrorMessage(r, http.StatusForbidden), http.StatusForbidden)
		return
	}
	setupToken := strings.TrimSpace(r.FormValue("setup_token"))
	provided := r.FormValue("csrf_token")
	cookie, cookieErr := r.Cookie("csrf_token")
	if !a.validateSetupToken(r.Context(), setupToken) || !ValidateSetupCSRF(setupToken, provided) || cookieErr != nil || len(cookie.Value) != len(provided) || subtle.ConstantTimeCompare([]byte(cookie.Value), []byte(provided)) != 1 {
		http.Error(w, i18n.HTTPErrorMessage(r, http.StatusForbidden), http.StatusForbidden)
		return
	}
	a.settingsMu.Lock()
	stepHandler := a.setupStep
	a.settingsMu.Unlock()
	if stepHandler == nil {
		http.Error(w, i18n.HTTPErrorMessage(r, http.StatusServiceUnavailable), http.StatusServiceUnavailable)
		return
	}
	r.Header.Set("Authorization", "Bearer "+setupToken)
	action := r.FormValue("setup_action")
	switch strings.TrimSuffix(r.URL.Path, "/") {
	case a.adminRootPath() + "/setup/account":
		action = "account"
	case a.adminRootPath() + "/setup/token":
		action = "token"
	case a.adminRootPath() + "/setup/config":
		action = "config"
	case a.adminRootPath() + "/setup/security":
		action = "security"
	case a.adminRootPath() + "/setup/services":
		action = "services"
	case a.adminRootPath() + "/setup/complete":
		action = "complete"
	case a.adminRootPath() + "/setup/totp/setup":
		action = "totp_setup"
	case a.adminRootPath() + "/setup/totp/verify":
		action = "totp_enable"
	case a.adminRootPath() + "/setup/totp/recovery-keys/ack":
		action = "recovery_ack"
	}
	if r.FormValue("setup_action") == "token_ack" {
		action = "token_ack"
	}
	if action == "token_ack" {
		if r.FormValue("token_ack") != "1" || strings.TrimSpace(r.FormValue("api_token")) == "" {
			apiToken := r.FormValue("api_token")
			a.renderSetupWizard(w, a.setupWizardData(r, setupToken, 2, map[string]interface{}{"Error": adminText(r, "setup.js.token_save_required"), "APIToken": apiToken}))
			return
		}
		a.renderSetupWizard(w, a.setupWizardData(r, setupToken, 3, map[string]interface{}{"Username": setupFormValue(r, "username", "admin_username"), "APIToken": r.FormValue("api_token"), "TokenSaved": true}))
		return
	}
	inputs := map[string]any{}
	switch action {
	case "account":
		password := setupFormValue(r, "password", "admin_password")
		if password != setupFormValue(r, "confirm_password", "admin_password_confirm") {
			extra := map[string]interface{}{"Error": adminText(r, "setup.js.password_mismatch"), "Username": setupFormValue(r, "username", "admin_username"), "Email": setupFormValue(r, "email", "admin_email")}
			a.renderSetupWizard(w, a.setupWizardData(r, setupToken, 1, extra))
			return
		}
		inputs = map[string]any{"admin_username": setupFormValue(r, "username", "admin_username"), "admin_email": setupFormValue(r, "email", "admin_email"), "admin_password": password}
	case "token", "complete":
	case "totp_setup":
		inputs = map[string]any{"username": setupFormValue(r, "username", "admin_username")}
	case "totp_enable":
		inputs = map[string]any{"username": setupFormValue(r, "username", "admin_username"), "code": r.FormValue("totp_code")}
	case "recovery_ack":
		inputs = map[string]any{"username": setupFormValue(r, "username", "admin_username"), "acknowledgement_id": r.FormValue("acknowledgement_id"), "acknowledged": r.FormValue("recovery_keys_saved") == "on"}
	case "config":
		if r.FormValue("token_ack") != "1" {
			tokenResponse := httptest.NewRecorder()
			stepHandler(tokenResponse, r, "token", nil)
			var replacement struct {
				OK       bool   `json:"ok"`
				Success  bool   `json:"success"`
				APIToken string `json:"api_token"`
			}
			if err := json.Unmarshal(tokenResponse.Body.Bytes(), &replacement); err != nil || tokenResponse.Code < 200 || tokenResponse.Code >= 300 || (!replacement.OK && !replacement.Success) || replacement.APIToken == "" {
				http.Error(w, adminText(r, "setup.js.request_failed"), http.StatusServiceUnavailable)
				return
			}
			extra := map[string]interface{}{"Error": adminText(r, "setup.js.token_save_required"), "APIToken": replacement.APIToken, "TokenSaved": false, "Username": r.FormValue("admin_username")}
			a.renderSetupWizard(w, a.setupWizardData(r, setupToken, 2, extra))
			return
		}
		inputs = map[string]any{"app_name": r.FormValue("app_name"), "domain": r.FormValue("domain"), "mode": r.FormValue("mode"), "timezone": r.FormValue("timezone"), "token_acknowledged": r.FormValue("token_ack") == "1"}
	case "security":
		password := setupFormValue(r, "backup_password", "backup_encryption_password")
		if password != r.FormValue("confirm_password") && (password != "" || r.FormValue("confirm_password") != "") {
			extra := map[string]interface{}{"Error": adminText(r, "setup.js.password_mismatch"), "Username": setupFormValue(r, "username", "admin_username"), "Enable2FA": r.FormValue("two_factor") == "on" || r.FormValue("enable_2fa") == "on"}
			a.renderSetupWizard(w, a.setupWizardData(r, setupToken, 4, extra))
			return
		}
		inputs = map[string]any{"backup_password": password, "confirm_password": r.FormValue("confirm_password"), "two_factor": r.FormValue("two_factor") == "on" || r.FormValue("enable_2fa") == "on"}
	case "services":
		inputs = map[string]any{"enable_ssl": r.FormValue("enable_ssl") == "on", "enable_users": r.FormValue("enable_users") == "on"}
	default:
		http.Error(w, i18n.HTTPErrorMessage(r, http.StatusBadRequest), http.StatusBadRequest)
		return
	}
	body, _ := json.Marshal(inputs)
	recorder := httptest.NewRecorder()
	stepHandler(recorder, r, action, body)
	var response struct {
		OK       bool           `json:"ok"`
		Success  bool           `json:"success"`
		Error    string         `json:"error"`
		Step     int            `json:"current_step"`
		APIToken string         `json:"api_token"`
		Data     map[string]any `json:"data"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil || recorder.Code < 200 || recorder.Code >= 300 || (!response.OK && !response.Success) {
		step := 1
		switch action {
		case "token":
			step = 2
		case "config":
			step = 3
		case "security", "totp_setup", "totp_enable", "recovery_ack":
			step = 4
		case "services":
			step = 5
		}
		extra := map[string]interface{}{"Error": adminText(r, "setup.js.request_failed"), "Username": setupFormValue(r, "username", "admin_username"), "Email": setupFormValue(r, "email", "admin_email"), "APIToken": r.FormValue("api_token"), "TokenSaved": r.FormValue("token_ack") == "1"}
		a.renderSetupWizard(w, a.setupWizardData(r, setupToken, step, extra))
		return
	}
	step := response.Step + 1
	if action == "token" {
		step = 2
	}
	if action == "totp_setup" || action == "totp_enable" || action == "recovery_ack" {
		step = 4
	}
	if action == "complete" {
		for name, values := range recorder.Header() {
			for _, value := range values {
				w.Header().Add(name, value)
			}
		}
		MarkSetupComplete()
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	extra := map[string]interface{}{
		"Username": setupFormValue(r, "username", "admin_username"), "Email": setupFormValue(r, "email", "admin_email"), "APIToken": response.APIToken,
		"TokenSaved": r.FormValue("token_ack") == "1",
		"TOTPSecret": response.Data["secret"], "TOTPQR": response.Data["qr_code"], "RecoveryKeys": response.Data["recovery_keys"], "TOTPAcknowledgementID": response.Data["acknowledgement_id"],
		"Enable2FA": action == "totp_setup" || action == "totp_enable" || action == "recovery_ack" || r.FormValue("enable_2fa") == "on",
	}
	a.renderSetupWizard(w, a.setupWizardData(r, setupToken, step, extra))
}

func setupStepPath(root string, step int) string {
	actions := map[int]string{1: "account", 2: "token", 3: "config", 4: "security", 5: "services", 6: "complete"}
	if action, ok := actions[step]; ok {
		return root + "/setup/" + action
	}
	return root + "/setup/account"
}

func setupFormOriginValid(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		if referer := r.Header.Get("Referer"); referer != "" {
			parsed, err := url.Parse(referer)
			return err == nil && parsed.Host == r.Host && (parsed.Scheme == "https" || parsed.Scheme == "http")
		}
		return false
	}
	parsed, err := url.Parse(origin)
	return err == nil && parsed.Host == r.Host && (parsed.Scheme == "https" || parsed.Scheme == "http")
}

// renderSetupTokenPage renders the setup token entry page
func (a *AdminHandler) renderSetupTokenPage(w http.ResponseWriter, r *http.Request, errorMsg string) {
	themeVal := theme.DetectTheme(r)

	tmpl := `<!DOCTYPE html>
<html lang="{{.Lang}}" dir="{{.Direction}}" class="theme-{{.Theme}}" {{if ne .Theme "auto"}}data-theme="{{.Theme}}"{{end}}>
<head>
	<meta charset="UTF-8">
	<meta name="viewport" content="width=device-width, initial-scale=1.0">
	<title>{{t "setup.title"}} - casspeed</title>
	<link rel="stylesheet" href="/static/css/common.css">
	<link rel="stylesheet" href="/static/css/runtime.css">
	<link rel="stylesheet" href="/static/css/components.css">
	<link rel="stylesheet" href="/static/css/admin.css">
</head>
<body class="setup-page">
	<main id="main-content" class="container container-sm setup-card">
	<section class="section-card" aria-labelledby="setup-title">
		<header class="page-header"><h1 class="page-title" id="setup-title">casspeed {{t "setup.title"}}</h1></header>
		<p class="subtitle">{{t "setup.token_lead"}}</p>
		{{if .Error}}
		<div class="error">{{.Error}}</div>
		{{end}}
		<form method="POST" action="{{.AdminRoot}}/setup" id="setup-token-form">
			<label for="setup-token">{{t "setup.token_label"}}</label>
			<input id="setup-token" type="password" name="setup_token" autocomplete="off" required autofocus>
			<button type="submit" data-loading-text="{{$.Loading}}">{{t "setup.continue"}}</button>
		</form>
	</section>
	</main>
</body>
</html>`

	catalog, language := adminLocale(r)
	t, err := template.New("setup").Funcs(template.FuncMap{"t": func(key string) string { return catalog.T("admin.legacy."+key, nil) }}).Parse(tmpl)
	if err != nil {
		http.Error(w, adminText(r, "setup.error.template"), http.StatusInternalServerError)
		return
	}

	data := map[string]interface{}{
		"Theme":     themeVal,
		"Loading":   catalog.T("common.loading", nil),
		"Error":     errorMsg,
		"Lang":      language,
		"Direction": catalog.Meta.Direction,
		"AdminRoot": a.adminRootPath(),
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	if err := t.Execute(w, data); err != nil {
		return
	}
}

// renderSetupWizard renders the setup wizard page
func (a *AdminHandler) renderSetupWizard(w http.ResponseWriter, data map[string]interface{}) {
	tmpl := `<!DOCTYPE html>
<html lang="{{.Lang}}" dir="{{.Direction}}" class="theme-{{.Theme}}" {{if ne .Theme "auto"}}data-theme="{{.Theme}}"{{end}}>
<head>
	<meta charset="UTF-8">
	<meta name="viewport" content="width=device-width, initial-scale=1.0">
	<title>{{t "setup.wizard_title"}} - casspeed</title>
	<link rel="stylesheet" href="/static/css/common.css">
	<link rel="stylesheet" href="/static/css/runtime.css">
	<link rel="stylesheet" href="/static/css/components.css">
	<link rel="stylesheet" href="/static/css/admin.css">
</head>
<body class="setup-page">
	<main id="main-content" class="container container-md">
	<div class="wizard-container">
		<p id="setup-feedback" class="alert setup-feedback" role="alert" aria-live="polite" hidden></p>{{if .Error}}<p class="alert alert-error" role="alert">{{.Error}}</p>{{end}}
		<header class="page-header">
			<h1 class="page-title">casspeed {{t "setup.title"}}</h1>
			<p>{{t "setup.wizard_lead"}}</p>
		</header>

		<div class="wizard-steps">
			<div class="step {{stepIndicatorClass .Step 1}}" id="step-indicator-1" {{if eq .Step 1}}aria-current="step" {{end}}>
				<div class="step-number">1</div>
				<div class="step-label">{{t "setup.step_admin"}}</div>
			</div>
			<div class="step {{stepIndicatorClass .Step 2}}" id="step-indicator-2" {{if eq .Step 2}}aria-current="step" {{end}}>
				<div class="step-number">2</div>
				<div class="step-label">{{t "setup.step_api_token"}}</div>
			</div>
			<div class="step {{stepIndicatorClass .Step 3}}" id="step-indicator-3" {{if eq .Step 3}}aria-current="step" {{end}}>
				<div class="step-number">3</div>
				<div class="step-label">{{t "setup.step_server"}}</div>
			</div>
			<div class="step {{stepIndicatorClass .Step 4}}" id="step-indicator-4" {{if eq .Step 4}}aria-current="step" {{end}}>
				<div class="step-number">4</div>
				<div class="step-label">{{t "setup.step_security"}}</div>
			</div>
			<div class="step {{stepIndicatorClass .Step 5}}" id="step-indicator-5" {{if eq .Step 5}}aria-current="step" {{end}}>
				<div class="step-number">5</div>
				<div class="step-label">{{t "setup.step_services"}}</div>
			</div>
			<div class="step {{stepIndicatorClass .Step 6}}" id="step-indicator-6" {{if eq .Step 6}}aria-current="step" {{end}}>
				<div class="step-number">6</div>
				<div class="step-label">{{t "setup.step_complete"}}</div>
			</div>
		</div>

		<form method="POST" action="{{.SetupStepURL}}" id="setup-step-form">
		<input type="hidden" name="setup_token" value="{{.SetupToken}}">
		<input type="hidden" name="csrf_token" value="{{.SetupCSRF}}">{{if gt .Step 2}}{{if .TokenSaved}}<input type="hidden" name="token_ack" value="1">{{end}}{{end}}{{if .APIToken}}<input type="hidden" name="api_token" value="{{.APIToken}}">{{end}}
		{{if .Username}}<input type="hidden" name="username" value="{{.Username}}">{{end}}
		<div class="wizard-card">
			<!-- Step 1: Admin Account -->
			<div id="step-1" class="wizard-step {{stepClass .Step 1}}">
				<h2>{{t "setup.create_admin"}}</h2>
				<p>{{t "setup.admin_lead"}}</p>
				<div class="form-group">
					<label for="admin_username">{{t "setup.username"}}</label>
					<input type="text" id="admin_username" name="username" value="{{if .Username}}{{.Username}}{{else}}steward{{end}}" required {{if ne $.Step 1}}disabled{{end}}>
					<div class="form-hint">{{t "setup.username_hint"}}</div>
				</div>
				<div class="form-group">
					<label for="admin_email">{{t "setup.email"}}</label>
					<input type="email" id="admin_email" name="email" autocomplete="email" value="{{.Email}}" required {{if ne $.Step 1}}disabled{{end}}>
				</div>
				<div class="form-group">
					<label for="admin_password">{{t "setup.password"}}</label>
					<input type="password" id="admin_password" name="password" required minlength="8" {{if ne $.Step 1}}disabled{{end}}>
					<div class="form-hint">{{t "setup.password_hint"}}</div>
				</div>
				<div class="form-group">
					<label for="admin_password_confirm">{{t "setup.confirm_password"}}</label>
					<input type="password" id="admin_password_confirm" name="confirm_password" required {{if ne $.Step 1}}disabled{{end}}>
				</div>
				<div class="btn-group">
					<button type="submit" name="setup_action" value="account" class="btn btn-primary" data-loading-text="{{$.Loading}}">{{t "setup.next"}}</button>
				</div>
			</div>

			<!-- Step 2: API Token -->
			<div id="step-2" class="wizard-step {{stepClass .Step 2}}">
				<h2>{{t "setup.api_token"}}</h2>
				<p>{{t "setup.token_once"}}</p>
				<div class="api-token" id="api-token-display">
					<span id="api-token">{{if .APIToken}}{{.APIToken}}{{else}}{{t "setup.generating"}}{{end}}</span>
				</div>
				<button type="button" class="btn btn-secondary copy-btn" data-setup-copy>{{t "setup.copy_token"}}</button>
				<div class="warning">
					<strong>{{t "setup.important"}}</strong> {{t "setup.token_warning"}}
				</div>
				<label><input type="checkbox" id="token-saved" name="token_ack" value="1"> {{t "setup.token_saved_label"}}</label>
				<div class="btn-group">
					<button type="button" class="btn btn-secondary" data-setup-prev="2">{{t "setup.back"}}</button>
					{{if .APIToken}}<button type="submit" formaction="{{.AdminRoot}}/setup/config" name="setup_action" value="token_ack" class="btn btn-primary" data-loading-text="{{$.Loading}}">{{t "setup.next"}}</button>{{else}}<button type="submit" name="setup_action" value="token" class="btn btn-primary" data-loading-text="{{$.Loading}}">{{t "setup.next"}}</button>{{end}}
				</div>
			</div>

			<!-- Step 3: Server Configuration -->
			<div id="step-3" class="wizard-step {{stepClass .Step 3}}">
				<h2>{{t "setup.server_configuration"}}</h2>
				<div class="form-group">
					<label for="app_name">{{t "setup.application_name"}}</label>
					<input type="text" id="app_name" name="app_name" value="casspeed">
				</div>
				<div class="form-group">
					<label for="domain">{{t "setup.domain"}}</label>
					<input type="text" id="domain" name="domain" placeholder="speedtest.example.com">
					<div class="form-hint">{{t "setup.domain_hint"}}</div>
				</div>
				<div class="form-group">
					<label for="mode">{{t "mode"}}</label>
					<select id="mode" name="mode">
						<option value="production">{{t "production"}}</option>
						<option value="development">{{t "development"}}</option>
					</select>
				</div>
				<div class="form-group">
					<label for="timezone">{{t "setup.timezone"}}</label>
					<input type="text" id="timezone" value="{{.Timezone}}" readonly>
				</div>
				<div class="btn-group">
					<button type="button" class="btn btn-secondary" data-setup-prev="3">{{t "setup.back"}}</button>
					<button type="submit" name="setup_action" value="config" class="btn btn-primary" data-loading-text="{{$.Loading}}">{{t "setup.next"}}</button>
				</div>
			</div>

			<!-- Step 4: Security Settings -->
			<div id="step-4" class="wizard-step {{stepClass .Step 4}}">
				<h2>{{t "setup.security_settings"}}</h2>
				<div class="form-group">
					<label for="backup_password">{{t "setup.backup_password"}}</label>
					<input type="password" id="backup_password" name="backup_password" autocomplete="new-password">
					<div class="form-hint">{{t "setup.backup_password_hint"}}</div>
				</div>
				<div class="form-group">
					<label for="backup_password_confirm">{{t "setup.confirm_password"}}</label>
					<input type="password" id="backup_password_confirm" name="confirm_password" autocomplete="new-password">
				</div>
				<div class="form-group checkbox-group">
					<input type="checkbox" id="enable_2fa" name="two_factor" {{if .Enable2FA}}checked{{end}}>
					<label for="enable_2fa">{{t "setup.enable_2fa"}}</label>
				</div>
				<div id="totp-panel" class="hidden">
					<p>{{t "setup.totp_scan_instructions"}}</p>
					<img id="totp-qr" alt="{{t "setup.totp_qr_alt"}}">
					<div class="api-token"><span id="totp-secret"></span></div>
					<label for="totp-code">{{t "setup.totp_code_label"}}</label>
					<input id="totp-code" inputmode="numeric" autocomplete="one-time-code" maxlength="6">
					<div id="recovery-panel" class="hidden">
						<p>{{t "setup.recovery_keys_instructions"}}</p>
						<div class="api-token" id="recovery-keys"></div>
						<label><input type="checkbox" id="recovery-saved"> {{t "setup.recovery_keys_saved_label"}}</label>
					</div>
				</div>
				{{if .TOTPSecret}}<div><p>Authenticator secret: <span class="api-token">{{.TOTPSecret}}</span></p><img alt="{{t "setup.totp_qr_alt"}}" src="data:image/png;base64,{{.TOTPQR}}"></div>{{end}}
				{{if .RecoveryKeys}}<input type="hidden" name="acknowledgement_id" value="{{.TOTPAcknowledgementID}}"><div class="api-token">{{range .RecoveryKeys}}{{.}}<br>{{end}}</div><label><input type="checkbox" name="recovery_keys_saved"> {{t "setup.recovery_keys_saved_label"}}</label>{{end}}
				<div class="btn-group">
					<button type="button" class="btn btn-secondary" data-setup-prev="4">{{t "setup.back"}}</button>
					<button type="submit" formaction="{{.AdminRoot}}/setup/totp/setup" name="setup_action" value="totp_setup" class="btn btn-secondary" data-loading-text="{{$.Loading}}">{{t "setup.totp_start"}}</button>
					<input type="text" name="totp_code" inputmode="numeric" maxlength="6" placeholder="6-digit code">
					<button type="submit" formaction="{{.AdminRoot}}/setup/totp/verify" name="setup_action" value="totp_enable" class="btn btn-secondary" data-loading-text="{{$.Loading}}">{{t "setup.totp_verify"}}</button>
					<button type="submit" formaction="{{.AdminRoot}}/setup/totp/recovery-keys/ack" name="setup_action" value="recovery_ack" class="btn btn-secondary" data-loading-text="{{$.Loading}}">{{t "setup.recovery_acknowledge"}}</button>
					<button type="submit" name="setup_action" value="security" class="btn btn-primary" data-loading-text="{{$.Loading}}">{{t "setup.next"}}</button>
				</div>
			</div>

			<!-- Step 5: Complete -->
			<div id="step-5" class="wizard-step {{stepClass .Step 5}}">
				<div class="form-group checkbox-group"><input type="checkbox" id="enable-ssl" name="enable_ssl"><label for="enable-ssl">{{t "setup.configure_https"}}</label></div>
				<div class="form-group checkbox-group"><input type="checkbox" id="enable-users" name="enable_users"><label for="enable-users">{{t "setup.enable_users"}}</label></div>
				<div class="btn-group"><button type="button" class="btn btn-secondary" data-setup-prev="5">{{t "setup.back"}}</button><button type="submit" name="setup_action" value="services" class="btn btn-primary" data-loading-text="{{$.Loading}}">{{t "setup.next"}}</button></div>
			</div>
			<div id="step-6" class="wizard-step {{stepClass .Step 6}}">
				<div class="success">
					<h2>{{t "setup.complete_title"}}</h2>
					<p>{{t "setup.complete_lead"}}</p>
				</div>
				<div class="btn-group">
					<button type="submit" name="setup_action" value="complete" class="btn btn-primary" data-loading-text="{{$.Loading}}">{{t "setup.go_dashboard"}}</button>
				</div>
			</div>
		</div>
		</form>
	</div>
	</main>
	<script src="/static/js/setup.js" data-api="{{.APIBase}}{{.AdminRoot}}/setup" data-token="{{.SetupToken}}" data-step="{{.Step}}" data-finish="/server/auth/login" data-password-mismatch="{{t "setup.js.password_mismatch"}}" data-token-save-required="{{t "setup.js.token_save_required"}}" data-totp-code-required="{{t "setup.js.totp_code_required"}}" data-recovery-save-required="{{t "setup.js.recovery_save_required"}}" data-copy-manually="{{t "setup.js.copy_manually"}}" data-request-failed="{{t "setup.js.request_failed"}}" data-totp-code-prompt="{{t "setup.js.totp_code_prompt"}}" data-recovery-save-prompt="{{t "setup.js.recovery_save_prompt"}}" data-saving="{{t "setup.js.saving"}}" defer></script>
</body>
</html>`

	lang, _ := data["Lang"].(string)
	direction, _ := data["Direction"].(string)
	tFunc, _ := data["T"].(func(string) string)
	data["Lang"] = lang
	data["Direction"] = direction
	parsed, err := template.New("setup-wizard").Funcs(template.FuncMap{
		"t": tFunc,
		"stepClass": func(current, item int) string {
			if current == item {
				return ""
			}
			return "hidden"
		},
		"stepIndicatorClass": func(current, item int) string {
			if current == item {
				return "active"
			}
			if current > item {
				return "completed"
			}
			return ""
		},
	}).Parse(tmpl)
	if err != nil {
		http.Error(w, tFunc("setup.error.template"), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	if csrf, ok := data["SetupCSRF"].(string); ok && csrf != "" {
		secure, _ := data["Secure"].(bool)
		http.SetCookie(w, &http.Cookie{Name: "csrf_token", Value: csrf, Path: a.adminRootPath() + "/setup", Secure: secure, SameSite: http.SameSiteStrictMode})
	}
	if err := parsed.Execute(w, data); err != nil {
		return
	}
}
