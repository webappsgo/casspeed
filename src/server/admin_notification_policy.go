package server

import (
	"html/template"
	"net/http"
	"sort"
	"strconv"
	"strings"

	"github.com/casapps/casspeed/src/config"
)

type notificationPolicyData struct {
	Path, CSRF, Status string
	Policy             config.NotificationConfig
	EmailEvents        []notificationEmailEvent
	Labels             map[string]string
}

type notificationEmailEvent struct {
	Key, Label string
	Enabled    bool
}

var adminNotificationEmailEventLabels = map[string]string{
	"agent_connected": "notifications.admin_event_agent_connected", "agent_disconnected": "notifications.admin_event_agent_disconnected",
	"startup": "notifications.admin_event_server_startup", "shutdown": "notifications.admin_event_server_shutdown",
	"backup_complete": "notifications.admin_event_backup_complete", "backup_failed": "notifications.admin_event_backup_failed",
	"ssl_expiring": "notifications.admin_event_ssl_expiring", "ssl_renewed": "notifications.admin_event_ssl_renewed",
	"ssl_renewal_failed": "notifications.admin_event_ssl_renewal_failed", "login_alert": "notifications.admin_event_login_alert",
	"security_alert": "notifications.admin_event_security_alert", "scheduler_error": "notifications.admin_event_scheduler_error",
	"password_changed": "notifications.admin_event_password_changed", "token_regenerated": "notifications.admin_event_token_regenerated",
	"two_factor_changed": "notifications.admin_event_two_factor_changed",
	"recovery_key_used":  "notifications.admin_event_recovery_key_used", "recovery_keys_low": "notifications.admin_event_recovery_keys_low",
	"update_available": "notifications.admin_event_update_available", "update_installed": "notifications.admin_event_update_installed",
	"update_failed": "notifications.admin_event_update_failed", "update_staged": "notifications.admin_event_update_staged",
	"welcome": "notifications.admin_event_welcome",
}

var notificationPolicyTemplate = template.Must(template.New("notification-policy").Funcs(template.FuncMap{"selected": func(value, selected int) bool { return value == selected }}).Parse(`<section class="section-card" aria-labelledby="notification-policy-title"><h2 id="notification-policy-title">{{index .Labels "heading"}}</h2>{{if .Status}}<p role="status">{{.Status}}</p>{{end}}<form class="stack" method="post" action="{{.Path}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><fieldset class="stack"><legend>{{index .Labels "legend"}}</legend><label class="check"><input type="hidden" name="backup_success" value="false"><input type="checkbox" name="backup_success" value="true" {{if .Policy.BackupSuccess}}checked{{end}}> {{index .Labels "backup_success"}}</label><label class="check"><input type="hidden" name="backup_failure" value="false"><input type="checkbox" name="backup_failure" value="true" {{if .Policy.BackupFailure}}checked{{end}}> {{index .Labels "backup_failure"}}</label><label class="check"><input type="hidden" name="ssl_expiring" value="false"><input type="checkbox" name="ssl_expiring" value="true" {{if .Policy.SSLExpiring}}checked{{end}}> {{index .Labels "ssl_expiring"}}</label><label for="ssl-expiring-days">{{index .Labels "ssl_expiring_days"}}</label><select class="input" id="ssl-expiring-days" name="ssl_expiring_days" required><option value="7" {{if selected .Policy.SSLExpiringDays 7}}selected{{end}}>7</option><option value="3" {{if selected .Policy.SSLExpiringDays 3}}selected{{end}}>3</option><option value="1" {{if selected .Policy.SSLExpiringDays 1}}selected{{end}}>1</option></select><label class="check"><input type="hidden" name="ssl_renewal_failure" value="false"><input type="checkbox" name="ssl_renewal_failure" value="true" {{if .Policy.SSLRenewalFailure}}checked{{end}}> {{index .Labels "ssl_renewal_failure"}}</label><label class="check"><input type="hidden" name="security_alerts" value="false"><input type="checkbox" name="security_alerts" value="true" {{if .Policy.SecurityAlerts}}checked{{end}}> {{index .Labels "security_alerts"}}</label><label class="check"><input type="hidden" name="update_available" value="false"><input type="checkbox" name="update_available" value="true" {{if .Policy.UpdateAvailable}}checked{{end}}> {{index .Labels "update_available"}}</label></fieldset><button class="btn btn-primary" type="submit" data-loading-text="{{index $.Labels "loading"}}">{{index .Labels "save"}}</button></form></section>`))

var notificationEmailPolicyTemplate = template.Must(template.New("notification-email-policy").Parse(`<section class="section-card" aria-labelledby="notification-email-policy-title"><h2 id="notification-email-policy-title">{{index .Labels "email_events"}}</h2><form class="stack" method="post" action="{{.Path}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><fieldset class="stack"><legend>{{index .Labels "email_events"}}</legend>{{range .EmailEvents}}<label class="check"><input type="hidden" name="email_event_{{.Key}}" value="false"><input type="checkbox" name="email_event_{{.Key}}" value="true" {{if .Enabled}}checked{{end}}> {{.Label}}</label>{{end}}</fieldset><button class="btn btn-primary" type="submit" data-loading-text="{{index $.Labels "loading"}}">{{index .Labels "save"}}</button></form></section>`))

func (s *Server) handleAdminNotificationPolicyPage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		methodNotAllowed(w, r, "GET, POST")
		return
	}
	if r.Method == http.MethodPost {
		if !sameOriginPageRequest(r) || r.ParseForm() != nil || !validPreferenceCSRF(r) {
			s.renderPrivatePageError(w, r, http.StatusForbidden)
			return
		}
		policy, err := notificationPolicyFromForm(r)
		if err != nil {
			s.renderPrivatePageError(w, r, http.StatusBadRequest)
			return
		}
		s.configMu.Lock()
		previous := *s.Config
		s.Config.Server.Notifications.BackupSuccess = policy.BackupSuccess
		s.Config.Server.Notifications.BackupFailure = policy.BackupFailure
		s.Config.Server.Notifications.SSLExpiring = policy.SSLExpiring
		s.Config.Server.Notifications.SSLExpiringDays = policy.SSLExpiringDays
		s.Config.Server.Notifications.SSLRenewalFailure = policy.SSLRenewalFailure
		s.Config.Server.Notifications.SecurityAlerts = policy.SecurityAlerts
		s.Config.Server.Notifications.UpdateAvailable = policy.UpdateAvailable
		s.Config.Server.Notifications.Email.Events = policy.Email.Events
		if err := s.Config.Validate(); err != nil {
			*s.Config = previous
			s.configMu.Unlock()
			s.renderPrivatePageError(w, r, http.StatusBadRequest)
			return
		}
		if err := config.Save(s.Config, s.ConfigPath); err != nil {
			*s.Config = previous
			s.configMu.Unlock()
			s.renderPrivatePageError(w, r, http.StatusInternalServerError)
			return
		}
		s.configMu.Unlock()
		http.Redirect(w, r, r.URL.Path+"?saved=1", http.StatusSeeOther)
		return
	}
	s.configMu.RLock()
	policy := s.Config.Server.Notifications
	s.configMu.RUnlock()
	csrf := s.issuePreferenceCSRF(w, r)
	labels := serverAdminLabels(r, "admin.notification_policy", "title", "description", "heading", "legend", "backup_success", "backup_failure", "ssl_expiring", "ssl_expiring_days", "ssl_renewal_failure", "security_alerts", "update_available", "email_events", "save", "saved")
	catalog := serverAdminCatalog(r)
	labels["loading"] = catalog.T("common.loading", nil)
	events := make([]notificationEmailEvent, 0)
	for key, enabled := range effectiveEmailEventPolicies(policy.Email.Events) {
		events = append(events, notificationEmailEvent{Key: key, Label: catalog.T(adminNotificationEmailEventLabels[key], nil), Enabled: enabled})
	}
	sort.Slice(events, func(i, j int) bool { return events[i].Key < events[j].Key })
	data := notificationPolicyData{Path: r.URL.Path, CSRF: csrf, Policy: policy, EmailEvents: events, Labels: labels}
	if r.URL.Query().Get("saved") == "1" {
		data.Status = labels["saved"]
	}
	var content strings.Builder
	if err := notificationPolicyTemplate.Execute(&content, data); err != nil {
		writeLocalizedPageHTTPError(w, r, http.StatusInternalServerError)
		return
	}
	if err := notificationEmailPolicyTemplate.Execute(&content, data); err != nil {
		writeLocalizedPageHTTPError(w, r, http.StatusInternalServerError)
		return
	}
	s.AdminHandler.RenderContentPage(w, r, labels["title"], labels["description"], content.String())
}

func effectiveEmailEventPolicies(configured map[string]bool) map[string]bool {
	effective := config.DefaultEmailEventPolicies()
	for key, enabled := range configured {
		if _, supported := effective[key]; supported {
			effective[key] = enabled
		}
	}
	return effective
}

func notificationPolicyFromForm(r *http.Request) (config.NotificationConfig, error) {
	days, err := strconv.Atoi(r.FormValue("ssl_expiring_days"))
	if err != nil || !config.ValidSSLExpiringDays(days) {
		return config.NotificationConfig{}, strconv.ErrSyntax
	}
	boolean := func(key string) bool {
		values := r.Form[key]
		return len(values) > 0 && values[len(values)-1] == "true"
	}
	emailEvents := make(map[string]bool)
	for key := range config.DefaultEmailEventPolicies() {
		emailEvents[key] = boolean("email_event_" + key)
	}
	return config.NotificationConfig{BackupSuccess: boolean("backup_success"), BackupFailure: boolean("backup_failure"), SSLExpiring: boolean("ssl_expiring"), SSLExpiringDays: days, SSLRenewalFailure: boolean("ssl_renewal_failure"), SecurityAlerts: boolean("security_alerts"), UpdateAvailable: boolean("update_available"), Email: config.EmailNotificationConfig{Events: emailEvents}}, nil
}

func (s *Server) handleAdminNotificationPolicyAPI(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		s.configMu.RLock()
		policy := s.Config.Server.Notifications
		s.configMu.RUnlock()
		writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"backup_success": policy.BackupSuccess, "backup_failure": policy.BackupFailure, "ssl_expiring": policy.SSLExpiring, "ssl_expiring_days": policy.SSLExpiringDays, "ssl_renewal_failure": policy.SSLRenewalFailure, "security_alerts": policy.SecurityAlerts, "update_available": policy.UpdateAvailable, "email_events": effectiveEmailEventPolicies(policy.Email.Events)}})
	case http.MethodPatch:
		var patch struct {
			BackupSuccess     *bool           `json:"backup_success"`
			BackupFailure     *bool           `json:"backup_failure"`
			SSLExpiring       *bool           `json:"ssl_expiring"`
			SSLExpiringDays   *int            `json:"ssl_expiring_days"`
			SSLRenewalFailure *bool           `json:"ssl_renewal_failure"`
			SecurityAlerts    *bool           `json:"security_alerts"`
			UpdateAvailable   *bool           `json:"update_available"`
			EmailEvents       map[string]bool `json:"email_events"`
		}
		if err := decodeAdminPatch(w, r, &patch); err != nil || patch.BackupSuccess == nil && patch.BackupFailure == nil && patch.SSLExpiring == nil && patch.SSLExpiringDays == nil && patch.SSLRenewalFailure == nil && patch.SecurityAlerts == nil && patch.UpdateAvailable == nil && patch.EmailEvents == nil {
			writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "VALIDATION_FAILED", "message": localizedHTTPMessage(r, http.StatusBadRequest),})
			return
		}
		s.configMu.Lock()
		previous := *s.Config
		policy := &s.Config.Server.Notifications
		policy.Email.Events = effectiveEmailEventPolicies(policy.Email.Events)
		if patch.BackupSuccess != nil {
			policy.BackupSuccess = *patch.BackupSuccess
		}
		if patch.BackupFailure != nil {
			policy.BackupFailure = *patch.BackupFailure
		}
		if patch.SSLExpiring != nil {
			policy.SSLExpiring = *patch.SSLExpiring
		}
		if patch.SSLExpiringDays != nil {
			policy.SSLExpiringDays = *patch.SSLExpiringDays
		}
		if patch.SSLRenewalFailure != nil {
			policy.SSLRenewalFailure = *patch.SSLRenewalFailure
		}
		if patch.SecurityAlerts != nil {
			policy.SecurityAlerts = *patch.SecurityAlerts
		}
		if patch.UpdateAvailable != nil {
			policy.UpdateAvailable = *patch.UpdateAvailable
		}
		if patch.EmailEvents != nil {
			allowed := config.DefaultEmailEventPolicies()
			for key := range patch.EmailEvents {
				if _, ok := allowed[key]; !ok {
					*s.Config = previous
					s.configMu.Unlock()
					writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "VALIDATION_FAILED", "message": localizedHTTPMessage(r, http.StatusBadRequest),})
					return
				}
			}
			for key, enabled := range patch.EmailEvents {
				policy.Email.Events[key] = enabled
			}
		}
		if !config.ValidSSLExpiringDays(policy.SSLExpiringDays) {
			*s.Config = previous
			s.configMu.Unlock()
			writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "VALIDATION_FAILED", "message": localizedHTTPMessage(r, http.StatusBadRequest),})
			return
		}
		if err := s.Config.Validate(); err != nil {
			*s.Config = previous
			s.configMu.Unlock()
			writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "VALIDATION_FAILED", "message": localizedHTTPMessage(r, http.StatusBadRequest),})
			return
		}
		if err := config.Save(s.Config, s.ConfigPath); err != nil {
			*s.Config = previous
			s.configMu.Unlock()
			writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "SERVER_ERROR", "message": localizedHTTPMessage(r, http.StatusInternalServerError),})
			return
		}
		updated := map[string]any{"backup_success": policy.BackupSuccess, "backup_failure": policy.BackupFailure, "ssl_expiring": policy.SSLExpiring, "ssl_expiring_days": policy.SSLExpiringDays, "ssl_renewal_failure": policy.SSLRenewalFailure, "security_alerts": policy.SecurityAlerts, "update_available": policy.UpdateAvailable, "email_events": effectiveEmailEventPolicies(policy.Email.Events)}
		s.configMu.Unlock()
		writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "data": updated})
	default:
		methodNotAllowed(w, r, "GET, PATCH")
	}
}
