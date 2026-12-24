package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/casapps/casspeed/src/common/i18n"
	"github.com/casapps/casspeed/src/config"
)

var adminAuthSettingsTemplate = template.Must(template.New("admin-auth-settings").Parse(`<nav aria-label="{{index .Labels "providers_nav"}}"><ul><li><a href="{{.OIDCPath}}">{{index .Labels "oidc_providers"}} ({{.OIDCCount}})</a></li><li><a href="{{.LDAPPath}}">{{index .Labels "ldap_providers"}} ({{.LDAPCount}})</a></li><li><a href="{{.SAMLPath}}">{{index .Labels "saml_providers"}} ({{.SAMLCount}})</a></li></ul></nav><form class="stack" method="post" action="{{.Path}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><fieldset><legend>{{index .Labels "external_legend"}}</legend><label><input type="checkbox" name="oidc_enabled" {{if .OIDCEnabled}}checked{{end}}> {{index .Labels "oidc_enable"}}</label><label><input type="checkbox" name="ldap_enabled" {{if .LDAPEnabled}}checked{{end}}> {{index .Labels "ldap_enable"}}</label><label><input type="checkbox" name="saml_enabled" {{if .SAMLEnabled}}checked{{end}}> {{index .Labels "saml_enable"}}</label></fieldset><fieldset><legend>{{index .Labels "session_legend"}}</legend><label for="session-timeout">{{index .Labels "session_timeout"}}</label><input class="input" id="session-timeout" name="session_timeout" value="{{.SessionTimeout}}" required><label><input type="checkbox" name="session_extend_on_activity" {{if .ExtendOnActivity}}checked{{end}}> {{index .Labels "session_extend"}}</label></fieldset><fieldset><legend>{{index .Labels "password_legend"}}</legend><label for="password-min-length">{{index .Labels "password_min"}}</label><input class="input" id="password-min-length" name="password_min_length" type="number" min="8" max="128" value="{{.Settings.PasswordMinLength}}" required><label><input type="checkbox" name="password_require_uppercase" {{if .Settings.PasswordRequireUppercase}}checked{{end}}> {{index .Labels "password_upper"}}</label><label><input type="checkbox" name="password_require_number" {{if .Settings.PasswordRequireNumber}}checked{{end}}> {{index .Labels "password_number"}}</label><label><input type="checkbox" name="password_require_special" {{if .Settings.PasswordRequireSpecial}}checked{{end}}> {{index .Labels "password_special"}}</label></fieldset><fieldset><legend>{{index .Labels "two_factor_legend"}}</legend><label><input type="checkbox" name="allow_2fa" {{if .Settings.Allow2FA}}checked{{end}}> {{index .Labels "allow_2fa"}}</label><label><input type="checkbox" name="require_2fa" {{if .Settings.Require2FA}}checked{{end}}> {{index .Labels "require_2fa"}}</label></fieldset><button class="btn btn-primary" type="submit" data-loading-text="{{$.Loading}}">{{index .Labels "save"}}</button></form>{{if .Status}}<p role="status">{{.Status}}</p>{{end}}{{if .Error}}<p role="alert">{{.Error}}</p>{{end}}`))

func validUserAuthSettings(settings config.UserAuthConfig) error {
	if settings.PasswordMinLength < 8 || settings.PasswordMinLength > 128 {
		return fmt.Errorf("minimum password length must be between 8 and 128")
	}
	if settings.Require2FA && !settings.Allow2FA {
		return fmt.Errorf("two-factor authentication cannot be required while disabled")
	}
	return nil
}

func (s *Server) handleAdminAuthSettingsAPI(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		s.configMu.RLock()
		settings := s.Config.Server.Users.Auth
		externalAuth := s.Config.Server.Auth
		sessionSettings := s.Config.Server.Session
		s.configMu.RUnlock()
		providers := make(map[string][]any, 3)
		for _, kind := range []string{"oidc", "ldap", "saml"} {
			items, err := s.externalAuthProviders(kind)
			if err != nil {
				writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
				return
			}
			providers[kind] = items
		}
		writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "settings": settings, "session": map[string]any{"timeout": sessionSettings.User.IdleTimeout, "extend_on_activity": sessionSettings.ExtendOnActivity}, "external_auth": map[string]bool{"oidc_enabled": externalAuth.OIDC.Enabled, "ldap_enabled": externalAuth.LDAP.Enabled, "saml_enabled": externalAuth.SAML.Enabled}, "providers": providers})
	case http.MethodPatch:
		var patch map[string]json.RawMessage
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10))
		if decoder.Decode(&patch) != nil || patch == nil || decoder.Decode(&struct{}{}) != io.EOF {
			writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
			return
		}
		externalAuthEnabled := map[string]bool{}
		var sessionPatch *struct {
			Timeout          *string `json:"timeout"`
			ExtendOnActivity *bool   `json:"extend_on_activity"`
		}
		for key, value := range patch {
			switch key {
			case "require_2fa", "allow_2fa", "password_min_length", "password_require_uppercase", "password_require_number", "password_require_special":
			case "session":
				decoder := json.NewDecoder(bytes.NewReader(value))
				decoder.DisallowUnknownFields()
				var decoded struct {
					Timeout          *string `json:"timeout"`
					ExtendOnActivity *bool   `json:"extend_on_activity"`
				}
				if decoder.Decode(&decoded) != nil || decoded.Timeout == nil && decoded.ExtendOnActivity == nil || decoder.Decode(&struct{}{}) != io.EOF {
					writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
					return
				}
				if decoded.Timeout != nil && parseSessionDuration(*decoded.Timeout, 0) <= 0 {
					writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
					return
				}
				sessionPatch = &decoded
			case "oidc_enabled", "ldap_enabled", "saml_enabled":
				var enabled bool
				if json.Unmarshal(value, &enabled) != nil {
					writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
					return
				}
				externalAuthEnabled[key] = enabled
			default:
				writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
				return
			}
		}
		s.configMu.Lock()
		previous := s.Config.Server.Users.Auth
		previousExternalAuth := s.Config.Server.Auth
		previousSession := s.Config.Server.Session
		encoded, _ := json.Marshal(previous)
		var merged map[string]json.RawMessage
		_ = json.Unmarshal(encoded, &merged)
		for key, value := range patch {
			if _, isProviderToggle := externalAuthEnabled[key]; isProviderToggle || key == "session" {
				continue
			}
			merged[key] = value
		}
		encoded, _ = json.Marshal(merged)
		var updated config.UserAuthConfig
		strict := json.NewDecoder(bytes.NewReader(encoded))
		strict.DisallowUnknownFields()
		if strict.Decode(&updated) != nil || validUserAuthSettings(updated) != nil {
			s.configMu.Unlock()
			writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
			return
		}
		s.Config.Server.Users.Auth = updated
		if sessionPatch != nil {
			if sessionPatch.Timeout != nil {
				timeout := strings.TrimSpace(*sessionPatch.Timeout)
				s.Config.Server.Session.Admin.IdleTimeout = timeout
				s.Config.Server.Session.User.IdleTimeout = timeout
			}
			if sessionPatch.ExtendOnActivity != nil {
				s.Config.Server.Session.ExtendOnActivity = *sessionPatch.ExtendOnActivity
			}
		}
		if value, ok := externalAuthEnabled["oidc_enabled"]; ok {
			s.Config.Server.Auth.OIDC.Enabled = value
		}
		if value, ok := externalAuthEnabled["ldap_enabled"]; ok {
			s.Config.Server.Auth.LDAP.Enabled = value
		}
		if value, ok := externalAuthEnabled["saml_enabled"]; ok {
			s.Config.Server.Auth.SAML.Enabled = value
		}
		if err := config.Save(s.Config, s.ConfigPath); err != nil {
			s.Config.Server.Users.Auth = previous
			s.Config.Server.Auth = previousExternalAuth
			s.Config.Server.Session = previousSession
			s.configMu.Unlock()
			writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
			return
		}
		s.configMu.Unlock()
		s.auditNetworkSecurity(r, "security.auth_settings_updated", map[string]any{"updated_by": s.adminNetworkActor(r)})
		s.configMu.RLock()
		sessionSettings := s.Config.Server.Session
		s.configMu.RUnlock()
		writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "settings": updated, "session": map[string]any{"timeout": sessionSettings.User.IdleTimeout, "extend_on_activity": sessionSettings.ExtendOnActivity}, "external_auth": externalAuthEnabled})
	default:
		w.Header().Set("Allow", "GET, PATCH")
		writeUserJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusMethodNotAllowed)})
	}
}

func (s *Server) handleAdminAuthSettingsPage(w http.ResponseWriter, r *http.Request) {
	catalog := serverAdminCatalog(r)
	path := "/server/" + configuredAdminPath(s.Config) + "/security/auth"
	status, pageError := "", ""
	if r.Method == http.MethodPost {
		if !sameOriginPageRequest(r) || r.ParseForm() != nil || !validPreferenceCSRF(r) {
			http.Error(w, catalog.T("admin.auth_settings.invalid_request", nil), http.StatusForbidden)
			return
		}
		length, err := strconv.Atoi(r.FormValue("password_min_length"))
		updated := config.UserAuthConfig{PasswordMinLength: length, PasswordRequireUppercase: r.FormValue("password_require_uppercase") == "on", PasswordRequireNumber: r.FormValue("password_require_number") == "on", PasswordRequireSpecial: r.FormValue("password_require_special") == "on", Allow2FA: r.FormValue("allow_2fa") == "on", Require2FA: r.FormValue("require_2fa") == "on"}
		sessionTimeout := strings.TrimSpace(r.FormValue("session_timeout"))
		if sessionTimeout == "" || parseSessionDuration(sessionTimeout, 0) <= 0 {
			err = fmt.Errorf("session timeout must be a positive duration")
			pageError = catalog.T("admin.auth_settings.invalid_session", nil)
		}
		if err == nil {
			err = validUserAuthSettings(updated)
		}
		if err != nil {
			pageError = catalog.T("admin.auth_settings.invalid_policy", nil)
		}
		if err == nil {
			s.configMu.Lock()
			previous := s.Config.Server.Users.Auth
			previousExternalAuth := s.Config.Server.Auth
			previousSession := s.Config.Server.Session
			s.Config.Server.Users.Auth = updated
			s.Config.Server.Session.Admin.IdleTimeout = sessionTimeout
			s.Config.Server.Session.User.IdleTimeout = sessionTimeout
			s.Config.Server.Session.ExtendOnActivity = r.FormValue("session_extend_on_activity") == "on"
			s.Config.Server.Auth.OIDC.Enabled = r.FormValue("oidc_enabled") == "on"
			s.Config.Server.Auth.LDAP.Enabled = r.FormValue("ldap_enabled") == "on"
			s.Config.Server.Auth.SAML.Enabled = r.FormValue("saml_enabled") == "on"
			if saveErr := config.Save(s.Config, s.ConfigPath); saveErr != nil {
				s.Config.Server.Users.Auth = previous
				s.Config.Server.Auth = previousExternalAuth
				s.Config.Server.Session = previousSession
				err = saveErr
				pageError = catalog.T("admin.auth_settings.save_failed", nil)
			}
			s.configMu.Unlock()
		}
		if err == nil {
			status = catalog.T("admin.auth_settings.saved", nil)
			s.auditNetworkSecurity(r, "security.auth_settings_updated", map[string]any{"updated_by": s.adminNetworkActor(r)})
		}
	}
	s.configMu.RLock()
	settings := s.Config.Server.Users.Auth
	externalAuth := s.Config.Server.Auth
	sessionSettings := s.Config.Server.Session
	s.configMu.RUnlock()
	data := struct {
		Path, CSRF, Status, Error, Loading    string
		SessionTimeout                        string
		OIDCPath, LDAPPath, SAMLPath          string
		OIDCCount, LDAPCount, SAMLCount       int
		OIDCEnabled, LDAPEnabled, SAMLEnabled bool
		ExtendOnActivity                      bool
		Labels                                map[string]string
		Settings                              config.UserAuthConfig
	}{Path: path, CSRF: s.issuePreferenceCSRF(w, r), Status: status, Error: pageError, Loading: catalog.T("common.loading", nil), Settings: settings,
		SessionTimeout: sessionSettings.User.IdleTimeout, ExtendOnActivity: sessionSettings.ExtendOnActivity,
		OIDCEnabled: externalAuth.OIDC.Enabled, LDAPEnabled: externalAuth.LDAP.Enabled, SAMLEnabled: externalAuth.SAML.Enabled, Labels: adminAuthSettingsPageLabels(catalog)}
	data.OIDCPath, data.LDAPPath, data.SAMLPath = path+"/oidc", path+"/ldap", path+"/saml"
	for _, entry := range []struct {
		kind  string
		count *int
	}{{"oidc", &data.OIDCCount}, {"ldap", &data.LDAPCount}, {"saml", &data.SAMLCount}} {
		providers, err := s.externalAuthProviders(entry.kind)
		if err == nil {
			*entry.count = len(providers)
		}
	}
	var content bytes.Buffer
	if err := adminAuthSettingsTemplate.Execute(&content, data); err != nil {
		http.Error(w, catalog.T("admin.auth_settings.unavailable", nil), http.StatusInternalServerError)
		return
	}
	s.AdminHandler.RenderContentPage(w, r, catalog.T("admin.auth_settings.title", nil), catalog.T("admin.auth_settings.description", nil), content.String())
}

func adminAuthSettingsPageLabels(catalog *i18n.Catalog) map[string]string {
	keys := []string{"providers_nav", "oidc_providers", "ldap_providers", "saml_providers", "external_legend", "oidc_enable", "ldap_enable", "saml_enable", "session_legend", "session_timeout", "session_extend", "password_legend", "password_min", "password_upper", "password_number", "password_special", "two_factor_legend", "allow_2fa", "require_2fa", "save"}
	labels := make(map[string]string, len(keys))
	for _, key := range keys {
		labels[key] = catalog.T("admin.auth_settings."+key, nil)
	}
	return labels
}
