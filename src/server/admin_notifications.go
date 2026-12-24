package server

import (
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/casapps/casspeed/src/admin"
	"github.com/casapps/casspeed/src/common/i18n"
	"github.com/casapps/casspeed/src/config"
	"github.com/casapps/casspeed/src/server/model"
	"github.com/casapps/casspeed/src/server/store"
	"github.com/go-chi/chi/v5"
)

type adminNotificationView struct {
	ID           string
	Icon         string
	Title        string
	Message      string
	Link         string
	CreatedAt    string
	CreatedAtISO string
	HeadingTime  string
	Unread       bool
}

type adminNotificationPreferenceView struct {
	Key, Label             string
	WebUI, Email           bool
	EmailEnabled, Required bool
}

var adminNotificationsTemplate = template.Must(template.New("admin-notifications").Parse(`<section class="section-card" aria-labelledby="admin-notifications-title"><h2 id="admin-notifications-title">{{.Title}}</h2>{{if .Status}}<p role="status">{{.Status}}</p>{{end}}{{if .Items}}<form class="stack" method="post" action="{{.ReadAllPath}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><button class="btn btn-secondary" type="submit" data-loading-text="{{$.Loading}}">{{.MarkAllRead}}</button></form><div class="notification-list">{{range .Items}}<article class="notification-item {{if .Unread}}unread{{end}}"><span class="notification-icon" aria-hidden="true">{{.Icon}}</span><div class="notification-content"><h3 class="notification-title">{{.Title}} <time datetime="{{.CreatedAtISO}}">{{.HeadingTime}}</time></h3><p class="notification-message">{{.Message}}</p><time class="notification-time">{{.CreatedAt}}</time><a class="btn btn-secondary" href="{{.Link}}">{{$.Open}}</a>{{if .Unread}}<form class="stack" method="post" action="{{$.Path}}/{{.ID}}/read"><input type="hidden" name="csrf_token" value="{{$.CSRF}}"><input type="hidden" name="next" value="{{$.Path}}"><button class="btn btn-secondary" type="submit" data-loading-text="{{$.Loading}}">{{$.MarkRead}}</button></form>{{end}}</div></article>{{end}}</div>{{else}}<p class="empty-state">{{.Empty}}</p>{{end}}<form class="stack" method="get" action="{{.Path}}"><input type="hidden" name="confirm_clear" value="1"><button class="btn btn-danger" type="submit" data-loading-text="{{$.Loading}}">{{.ClearAll}}</button></form>{{if .ConfirmClear}}<dialog open aria-labelledby="clear-admin-notifications-title"><h2 id="clear-admin-notifications-title">{{.ClearAll}}</h2><p>{{.ClearWarning}}</p><form class="stack" method="post" action="{{.ClearPath}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><button class="btn btn-secondary" type="submit" name="cancel" value="1" data-loading-text="{{$.Loading}}">{{.Cancel}}</button><button class="btn btn-danger" type="submit" data-loading-text="{{$.Loading}}">{{.Confirm}}</button></form></dialog>{{end}}</section>`))

var adminNotificationPreferencesTemplate = template.Must(template.New("admin-notification-preferences").Parse(`<section class="section-card" aria-labelledby="admin-notification-preferences-title"><h2 id="admin-notification-preferences-title">{{.Title}}</h2>{{if .Status}}<p role="status">{{.Status}}</p>{{end}}<form class="stack" method="post" action="{{.Path}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}">{{range .Events}}<fieldset><legend>{{.Label}}</legend><label><input type="checkbox" name="webui_{{.Key}}" value="true" {{if .WebUI}}checked{{end}} {{if .Required}}disabled{{end}}> {{$.WebUILabel}}</label>{{if .EmailEnabled}}<label><input type="checkbox" name="email_{{.Key}}" value="true" {{if .Email}}checked{{end}} {{if .Required}}disabled{{end}}> {{$.EmailLabel}}</label>{{end}}{{if .Required}}<input type="hidden" name="required_{{.Key}}" value="true">{{end}}</fieldset>{{end}}<button class="btn btn-primary" type="submit" data-loading-text="{{$.Loading}}">{{.Save}}</button></form></section>`))

var adminNotificationPreferenceDefaults = model.AdminNotificationPreferences{
	"login_alert":          {WebUI: true, Email: true},
	"security_alert":       {WebUI: true, Email: true},
	"password_changed":     {WebUI: true, Email: true},
	"recovery_key_used":    {WebUI: true, Email: true},
	"recovery_keys_low":    {WebUI: true, Email: true},
	"2fa_enabled":          {WebUI: true, Email: true},
	"2fa_disabled":         {WebUI: true, Email: true},
	"token_regenerated":    {WebUI: true, Email: true},
	"ssl_expiring":         {WebUI: true, Email: true},
	"ssl_renewed":          {WebUI: true, Email: false},
	"ssl_renewal_failed":   {WebUI: true, Email: true},
	"update_available":     {WebUI: true, Email: false},
	"update_installed":     {WebUI: true, Email: true},
	"update_failed":        {WebUI: true, Email: true},
	"update_staged":        {WebUI: true, Email: true},
	"disk_low":             {WebUI: true, Email: true},
	"database_error":       {WebUI: true, Email: true},
	"geoip_outdated":       {WebUI: true, Email: false},
	"backup_complete":      {WebUI: true, Email: false},
	"backup_failed":        {WebUI: true, Email: true},
	"scheduler_error":      {WebUI: true, Email: true},
	"scheduler_manual_run": {WebUI: true, Email: false},
	"admin_login":          {WebUI: true, Email: false},
	"admin_logout":         {WebUI: false, Email: false},
	"agent_connected":      {WebUI: true, Email: false},
	"agent_disconnected":   {WebUI: true, Email: false},
}

var adminNotificationPreferenceLabels = map[string]string{
	"agent_connected": "notifications.admin_event_agent_connected", "agent_disconnected": "notifications.admin_event_agent_disconnected",
	"login_alert": "notifications.admin_event_login_alert", "password_changed": "notifications.admin_event_password_changed",
	"security_alert":    "notifications.admin_event_security_alert",
	"recovery_key_used": "notifications.recovery_key_used", "recovery_keys_low": "notifications.recovery_keys_low",
	"2fa_enabled": "notifications.admin_event_2fa_enabled", "2fa_disabled": "notifications.admin_event_2fa_disabled",
	"token_regenerated": "notifications.admin_event_token_regenerated", "ssl_expiring": "notifications.admin_event_ssl_expiring",
	"ssl_renewed": "notifications.admin_event_ssl_renewed", "ssl_renewal_failed": "notifications.admin_event_ssl_renewal_failed",
	"update_available": "notifications.admin_event_update_available", "disk_low": "notifications.admin_event_disk_low",
	"update_installed": "notifications.admin_event_update_installed", "update_failed": "notifications.admin_event_update_failed", "update_staged": "notifications.admin_event_update_staged",
	"database_error": "notifications.admin_event_database_error", "geoip_outdated": "notifications.admin_event_geoip_outdated",
	"backup_complete": "notifications.admin_event_backup_complete", "backup_failed": "notifications.admin_event_backup_failed",
	"scheduler_error": "notifications.admin_event_scheduler_error", "scheduler_manual_run": "notifications.admin_event_scheduler_manual_run",
	"admin_login": "notifications.admin_event_admin_login", "admin_logout": "notifications.admin_event_admin_logout",
}

func (s *Server) adminNotificationOwner(w http.ResponseWriter, r *http.Request, api bool) (int, string, bool) {
	adminID, ok := admin.AdminIDFromContext(r.Context())
	if !ok && api {
		identity, hasIdentity := r.Context().Value(apiTokenContextKey{}).(apiTokenIdentity)
		if hasIdentity && identity.Admin && strings.HasPrefix(identity.Owner, "admin:") {
			adminID, _ = strconv.Atoi(strings.TrimPrefix(identity.Owner, "admin:"))
			ok = adminID > 0
		}
	}
	if !ok || s.Store == nil {
		if api {
			s.writeBearerError(w, r, http.StatusUnauthorized, "invalid_token")
		} else {
			http.Error(w, serverAdminCatalog(r).T("errors.http_401_message", nil), http.StatusUnauthorized)
		}
		return 0, "", false
	}
	usernameStore, ok := s.Store.(store.AdminUsernameStore)
	if !ok {
		if api {
			writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": "SERVICE_UNAVAILABLE", "message": localizedHTTPMessage(r, http.StatusServiceUnavailable)})
		} else {
			http.Error(w, serverAdminCatalog(r).T("errors.http_503_message", nil), http.StatusServiceUnavailable)
		}
		return 0, "", false
	}
	username, err := usernameStore.GetAdminUsername(r.Context(), adminID)
	if err != nil || username == "" || !strings.EqualFold(username, chi.URLParam(r, "username")) {
		http.NotFound(w, r)
		return 0, "", false
	}
	return adminID, username, true
}

func (s *Server) handleAdminNotificationsAPI(w http.ResponseWriter, r *http.Request) {
	adminID, _, ok := s.adminNotificationOwner(w, r, true)
	if !ok {
		return
	}
	notifications, ok := s.Store.(store.AdminNotificationStore)
	if !ok {
		writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": "SERVICE_UNAVAILABLE", "message": localizedHTTPMessage(r, http.StatusServiceUnavailable)})
		return
	}
	switch r.Method {
	case http.MethodGet:
		unreadOnly := false
		if raw := r.URL.Query().Get("unread"); raw != "" {
			parsed, err := config.ParseBool(raw, false)
			if err != nil {
				writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "INVALID_REQUEST", "message": localizedHTTPMessage(r, http.StatusBadRequest)})
				return
			}
			unreadOnly = parsed
		}
		limit := 50
		if raw := r.URL.Query().Get("limit"); raw != "" {
			parsed, err := strconv.Atoi(raw)
			if err != nil || parsed < 1 || parsed > 100 {
				writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "INVALID_REQUEST", "message": localizedHTTPMessage(r, http.StatusBadRequest)})
				return
			}
			limit = parsed
		}
		items, err := notifications.GetAdminNotifications(r.Context(), adminID, limit, unreadOnly)
		if err != nil {
			writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "SERVER_ERROR", "message": localizedHTTPMessage(r, http.StatusInternalServerError)})
			return
		}
		unreadCount, err := notifications.CountUnreadAdminNotifications(r.Context(), adminID)
		if err != nil {
			writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "SERVER_ERROR", "message": localizedHTTPMessage(r, http.StatusInternalServerError)})
			return
		}
		writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"items": items, "count": len(items), "unread_count": unreadCount}})
	case http.MethodDelete:
		if err := notifications.ClearAdminNotifications(r.Context(), adminID); err != nil {
			writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "SERVER_ERROR", "message": localizedHTTPMessage(r, http.StatusInternalServerError)})
			return
		}
		writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]string{"status": "cleared"}})
	default:
		w.Header().Set("Allow", "GET, DELETE")
		writeUserJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "METHOD_NOT_ALLOWED", "message": localizedHTTPMessage(r, http.StatusMethodNotAllowed)})
	}
}

func (s *Server) handleAdminNotificationReadAPI(w http.ResponseWriter, r *http.Request) {
	adminID, _, ok := s.adminNotificationOwner(w, r, true)
	if !ok {
		return
	}
	notifications, ok := s.Store.(store.AdminNotificationStore)
	if !ok {
		writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": "SERVICE_UNAVAILABLE", "message": localizedHTTPMessage(r, http.StatusServiceUnavailable)})
		return
	}
	now := time.Now().UTC()
	updated, err := notifications.MarkAdminNotificationRead(r.Context(), adminID, chi.URLParam(r, "notificationID"), now)
	if err != nil {
		writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "SERVER_ERROR", "message": localizedHTTPMessage(r, http.StatusInternalServerError)})
		return
	}
	if !updated {
		writeUserJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "NOT_FOUND", "message": localizedHTTPMessage(r, http.StatusNotFound)})
		return
	}
	writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"id": chi.URLParam(r, "notificationID"), "read_at": now}})
}

func (s *Server) handleAdminNotificationReadAllAPI(w http.ResponseWriter, r *http.Request) {
	adminID, _, ok := s.adminNotificationOwner(w, r, true)
	if !ok {
		return
	}
	notifications, ok := s.Store.(store.AdminNotificationStore)
	if !ok {
		writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": "SERVICE_UNAVAILABLE", "message": localizedHTTPMessage(r, http.StatusServiceUnavailable)})
		return
	}
	if err := notifications.MarkAllAdminNotificationsRead(r.Context(), adminID, time.Now().UTC()); err != nil {
		writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "SERVER_ERROR", "message": localizedHTTPMessage(r, http.StatusInternalServerError)})
		return
	}
	writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]string{"status": "read"}})
}

func (s *Server) handleAdminNotificationsPage(w http.ResponseWriter, r *http.Request) {
	adminID, username, ok := s.adminNotificationOwner(w, r, false)
	if !ok {
		return
	}
	notifications, ok := s.Store.(store.AdminNotificationStore)
	if !ok {
		http.Error(w, serverAdminCatalog(r).T("errors.http_503_message", nil), http.StatusServiceUnavailable)
		return
	}
	path := s.adminNotificationPath(r, username)
	status := ""
	items, err := notifications.GetAdminNotifications(r.Context(), adminID, 100, false)
	if err != nil {
		http.Error(w, serverAdminCatalog(r).T("errors.http_500_message", nil), http.StatusInternalServerError)
		return
	}
	language, _ := requestLanguage(r)
	catalog, _ := i18n.Resolve(language)
	views := make([]adminNotificationView, 0, len(items))
	headingTimes := make(map[string]int, len(items))
	for _, item := range items {
		title := catalog.T(item.Title, nil)
		headingTime := formatRequestTime(r, item.CreatedAt)
		headingKey := title + "\x00" + headingTime
		headingTimes[headingKey]++
		if headingTimes[headingKey] > 1 {
			headingTime = fmt.Sprintf("%s (%d)", headingTime, headingTimes[headingKey])
		}
		views = append(views, adminNotificationView{ID: item.ID, Icon: notificationIcon(item.Type), Title: title, Message: catalog.T(item.Message, nil), Link: safeAdminNotificationLink(item.Link, path), CreatedAt: relativeNotificationTime(catalog, time.Since(item.CreatedAt)), CreatedAtISO: item.CreatedAt.UTC().Format(time.RFC3339), HeadingTime: headingTime, Unread: item.ReadAt == nil})
	}
	csrf := s.issuePreferenceCSRF(w, r)
	content := executeTemplate(adminNotificationsTemplate, map[string]any{
		"Loading": catalog.T("common.loading", nil),
		"Path":    path, "ReadAllPath": path + "/read-all", "ClearPath": path + "/clear",
		"CSRF": csrf, "Title": catalog.T("notifications.history", nil), "Items": views, "Empty": catalog.T("notifications.empty", nil),
		"MarkAllRead": catalog.T("notifications.mark_all_read", nil), "MarkRead": catalog.T("notifications.mark_read", nil), "Open": catalog.T("notifications.open_notification", nil), "ClearAll": catalog.T("notifications.clear_all", nil),
		"Confirm": catalog.T("common.confirm", nil), "Cancel": catalog.T("common.cancel", nil), "ClearWarning": catalog.T("notifications.clear_warning", nil),
		"ConfirmClear": r.URL.Query().Get("confirm_clear") == "1", "Status": status,
	})
	s.AdminHandler.RenderContentPage(w, r, catalog.T("notifications.title", nil), catalog.T("notifications.history", nil), content)
}

func (s *Server) handleAdminNotificationUnreadCount(w http.ResponseWriter, r *http.Request) {
	adminID, _, ok := s.adminNotificationOwner(w, r, false)
	if !ok {
		return
	}
	notifications, ok := s.Store.(store.AdminNotificationStore)
	if !ok {
		writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": "SERVICE_UNAVAILABLE", "message": localizedHTTPMessage(r, http.StatusServiceUnavailable)})
		return
	}
	count, err := notifications.CountUnreadAdminNotifications(r.Context(), adminID)
	if err != nil {
		writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "SERVER_ERROR", "message": localizedHTTPMessage(r, http.StatusInternalServerError)})
		return
	}
	writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]int{"unread_count": count}})
}

func (s *Server) handleAdminNotificationReadPage(w http.ResponseWriter, r *http.Request) {
	adminID, username, ok := s.adminNotificationOwner(w, r, false)
	if !ok {
		return
	}
	if !sameOriginPageRequest(r) || r.ParseForm() != nil || !validPreferenceCSRF(r) {
		http.Error(w, serverAdminCatalog(r).T("errors.http_403_message", nil), http.StatusForbidden)
		return
	}
	notifications, ok := s.Store.(store.AdminNotificationStore)
	if !ok {
		http.Error(w, serverAdminCatalog(r).T("errors.http_503_message", nil), http.StatusServiceUnavailable)
		return
	}
	updated, err := notifications.MarkAdminNotificationRead(r.Context(), adminID, chi.URLParam(r, "notificationID"), time.Now().UTC())
	if err != nil || !updated {
		http.NotFound(w, r)
		return
	}
	s.redirectAdminNotification(w, r, safeAdminNotificationLink(r.FormValue("next"), s.adminNotificationPath(r, username)))
}

func (s *Server) handleAdminNotificationReadAllPage(w http.ResponseWriter, r *http.Request) {
	adminID, username, ok := s.adminNotificationOwner(w, r, false)
	if !ok {
		return
	}
	if !sameOriginPageRequest(r) || r.ParseForm() != nil || !validPreferenceCSRF(r) {
		http.Error(w, serverAdminCatalog(r).T("errors.http_403_message", nil), http.StatusForbidden)
		return
	}
	notifications, ok := s.Store.(store.AdminNotificationStore)
	if !ok {
		http.Error(w, serverAdminCatalog(r).T("errors.http_503_message", nil), http.StatusServiceUnavailable)
		return
	}
	if err := notifications.MarkAllAdminNotificationsRead(r.Context(), adminID, time.Now().UTC()); err != nil {
		http.Error(w, serverAdminCatalog(r).T("errors.http_500_message", nil), http.StatusInternalServerError)
		return
	}
	s.redirectAdminNotification(w, r, s.adminNotificationPath(r, username))
}

func (s *Server) handleAdminNotificationClearPage(w http.ResponseWriter, r *http.Request) {
	adminID, username, ok := s.adminNotificationOwner(w, r, false)
	if !ok {
		return
	}
	if !sameOriginPageRequest(r) || r.ParseForm() != nil || !validPreferenceCSRF(r) {
		http.Error(w, serverAdminCatalog(r).T("errors.http_403_message", nil), http.StatusForbidden)
		return
	}
	if r.FormValue("cancel") == "1" {
		s.redirectAdminNotification(w, r, s.adminNotificationPath(r, username))
		return
	}
	notifications, ok := s.Store.(store.AdminNotificationStore)
	if !ok {
		http.Error(w, serverAdminCatalog(r).T("errors.http_503_message", nil), http.StatusServiceUnavailable)
		return
	}
	if err := notifications.ClearAdminNotifications(r.Context(), adminID); err != nil {
		http.Error(w, serverAdminCatalog(r).T("errors.http_500_message", nil), http.StatusInternalServerError)
		return
	}
	s.redirectAdminNotification(w, r, s.adminNotificationPath(r, username))
}

func (s *Server) adminNotificationPreferences(w http.ResponseWriter, r *http.Request, api bool) {
	adminID, username, ok := s.adminNotificationOwner(w, r, api)
	if !ok {
		return
	}
	storeAdapter, ok := s.Store.(store.AdminNotificationStore)
	if !ok {
		if api {
			writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": "SERVICE_UNAVAILABLE", "message": localizedHTTPMessage(r, http.StatusServiceUnavailable)})
		} else {
			http.Error(w, serverAdminCatalog(r).T("errors.http_503_message", nil), http.StatusServiceUnavailable)
		}
		return
	}
	path := s.adminNotificationPath(r, username) + "/preferences"
	preferences, err := storeAdapter.GetAdminNotificationPreferences(r.Context(), adminID)
	if err != nil {
		if api {
			writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "SERVER_ERROR", "message": localizedHTTPMessage(r, http.StatusInternalServerError)})
		} else {
			http.Error(w, serverAdminCatalog(r).T("errors.http_500_message", nil), http.StatusInternalServerError)
		}
		return
	}
	preferences = mergeAdminNotificationPreferences(preferences)
	if api {
		if r.Method == http.MethodGet {
			writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"events": preferences}})
			return
		}
		if r.Method != http.MethodPatch {
			w.Header().Set("Allow", "GET, PATCH")
			writeUserJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "METHOD_NOT_ALLOWED", "message": localizedHTTPMessage(r, http.StatusMethodNotAllowed)})
			return
		}
		var body struct {
			Events model.AdminNotificationPreferences `json:"events"`
		}
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&body) != nil || body.Events == nil || decoder.Decode(&struct{}{}) != io.EOF {
			writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "INVALID_REQUEST", "message": localizedHTTPMessage(r, http.StatusBadRequest)})
			return
		}
		updated, err := validateAdminNotificationPreferences(body.Events, preferences)
		if err == nil {
			err = storeAdapter.UpdateAdminNotificationPreferences(r.Context(), adminID, updated)
		}
		if err != nil {
			writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "INVALID_REQUEST", "message": localizedHTTPMessage(r, http.StatusBadRequest)})
			return
		}
		writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"events": updated}})
		return
	}
	status := ""
	if r.Method == http.MethodPost {
		if !sameOriginPageRequest(r) || r.ParseForm() != nil || !validPreferenceCSRF(r) {
			http.Error(w, serverAdminCatalog(r).T("errors.http_403_message", nil), http.StatusForbidden)
			return
		}
		form := model.AdminNotificationPreferences{}
		for key := range adminNotificationPreferenceDefaults {
			form[key] = model.AdminNotificationPreference{WebUI: r.FormValue("webui_"+key) == "true", Email: adminNotificationEmailEnabled(key) && r.FormValue("email_"+key) == "true"}
		}
		updated, err := validateAdminNotificationPreferences(form, preferences)
		if err == nil {
			err = storeAdapter.UpdateAdminNotificationPreferences(r.Context(), adminID, updated)
		}
		if err != nil {
			http.Error(w, serverAdminCatalog(r).T("errors.http_400_message", nil), http.StatusBadRequest)
			return
		}
		preferences = updated
		status = serverAdminCatalog(r).T("notifications.preferences_saved", nil)
	}
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, serverAdminCatalog(r).T("errors.http_400_message", nil), http.StatusMethodNotAllowed)
		return
	}
	catalog := serverAdminCatalog(r)
	events := make([]adminNotificationPreferenceView, 0, len(adminNotificationPreferenceDefaults))
	for key, preference := range preferences {
		label := catalog.T(adminNotificationPreferenceLabels[key], nil)
		events = append(events, adminNotificationPreferenceView{Key: key, Label: label, WebUI: preference.WebUI, Email: preference.Email, EmailEnabled: adminNotificationEmailEnabled(key), Required: isRequiredAdminNotification(key)})
	}
	sort.Slice(events, func(i, j int) bool { return events[i].Key < events[j].Key })
	content := executeTemplate(adminNotificationPreferencesTemplate, map[string]any{
		"Loading": catalog.T("common.loading", nil),
		"Title":   catalog.T("notifications.preferences_title", nil), "Events": events, "CSRF": s.issuePreferenceCSRF(w, r), "Path": path,
		"Status": status, "Save": catalog.T("common.save", nil), "WebUILabel": catalog.T("notifications.webui", nil), "EmailLabel": catalog.T("notifications.email", nil),
	})
	s.AdminHandler.RenderContentPage(w, r, catalog.T("notifications.preferences_title", nil), catalog.T("notifications.preferences_description", nil), content)
}

func (s *Server) handleAdminNotificationPreferencesPage(w http.ResponseWriter, r *http.Request) {
	s.adminNotificationPreferences(w, r, false)
}

func (s *Server) handleAdminNotificationPreferencesAPI(w http.ResponseWriter, r *http.Request) {
	s.adminNotificationPreferences(w, r, true)
}

func mergeAdminNotificationPreferences(stored model.AdminNotificationPreferences) model.AdminNotificationPreferences {
	merged := make(model.AdminNotificationPreferences, len(adminNotificationPreferenceDefaults))
	for key, preference := range adminNotificationPreferenceDefaults {
		merged[key] = preference
	}
	for key, preference := range stored {
		if _, ok := adminNotificationPreferenceDefaults[key]; ok {
			merged[key] = preference
		}
	}
	for key := range merged {
		if isRequiredAdminNotification(key) {
			merged[key] = model.AdminNotificationPreference{WebUI: true, Email: true}
		}
	}
	return merged
}

func validateAdminNotificationPreferences(updated, current model.AdminNotificationPreferences) (model.AdminNotificationPreferences, error) {
	if len(updated) != len(adminNotificationPreferenceDefaults) {
		return nil, fmt.Errorf("notification preference event set is incomplete")
	}
	result := make(model.AdminNotificationPreferences, len(updated))
	for key := range adminNotificationPreferenceDefaults {
		preference, ok := updated[key]
		if !ok {
			return nil, fmt.Errorf("unknown or missing event")
		}
		if isRequiredAdminNotification(key) {
			preference = model.AdminNotificationPreference{WebUI: true, Email: true}
		}
		if !adminNotificationEmailEnabled(key) {
			preference.Email = false
		}
		result[key] = preference
	}
	for key := range updated {
		if _, ok := adminNotificationPreferenceDefaults[key]; !ok {
			return nil, fmt.Errorf("unknown event")
		}
	}
	_ = current
	return result, nil
}

func isRequiredAdminNotification(event string) bool {
	switch event {
	case "login_alert", "password_changed", "2fa_enabled", "2fa_disabled", "token_regenerated", "recovery_key_used", "recovery_keys_low":
		return true
	default:
		return false
	}
}

func adminNotificationEmailEnabled(event string) bool {
	switch event {
	case "admin_login", "admin_logout", "scheduler_manual_run", "geoip_outdated":
		return false
	default:
		return true
	}
}

func (s *Server) adminNotificationPath(r *http.Request, username string) string {
	return prefixPagePath(requestPathPrefix(r), "/server/"+configuredAdminPath(s.Config)+"/"+url.PathEscape(username)+"/notifications")
}

func safeAdminNotificationLink(value, fallback string) string {
	if strings.HasPrefix(value, "/") && !strings.HasPrefix(value, "//") && !strings.ContainsAny(value, "\\\r\n") {
		return value
	}
	return fallback
}

func (s *Server) redirectAdminNotification(w http.ResponseWriter, r *http.Request, target string) {
	http.Redirect(w, r, target, http.StatusSeeOther)
}
