package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	adminauth "github.com/casapps/casspeed/src/admin"
	"github.com/casapps/casspeed/src/server/model"
	"github.com/casapps/casspeed/src/server/store"
	"github.com/go-chi/chi/v5"
)

func newAdminNotificationAPITestServer(t *testing.T) (*Server, int) {
	t.Helper()
	database, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatalf("open notification test database: %v", err)
	}
	t.Cleanup(func() { _ = database.Close() })
	scheduler, err := store.NewSchedulerSQLiteStore(":memory:")
	if err != nil {
		t.Fatalf("open notification scheduler database: %v", err)
	}
	t.Cleanup(func() { _ = scheduler.Close() })
	account := &model.Admin{Username: "notification-admin", Password: adminauth.HashPassword("correct horse battery"), Role: "admin", Enabled: true}
	if err := database.CreateAdmin(t.Context(), account); err != nil {
		t.Fatalf("create notification test admin: %v", err)
	}
	s := minimalServer()
	s.Store = database
	s.SchedulerStore = scheduler
	return s, account.ID
}

func TestMaintenanceNotificationsUseConfiguredAdministratorPipeline(t *testing.T) {
	server, adminID := newAdminNotificationAPITestServer(t)
	server.Config.Server.Notifications.SecurityAlerts = true
	server.notifyMaintenance("Database connection problem", "The database connection failed.")

	notifications, ok := server.Store.(store.AdminNotificationStore)
	if !ok {
		t.Fatal("administrator notification storage is unavailable")
	}
	items, err := notifications.GetAdminNotifications(t.Context(), adminID, 10, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || items[0].Title != "Database connection problem" {
		t.Fatalf("maintenance notifications = %#v, want one configured database alert", items)
	}
}

func adminNotificationAPIRequest(t *testing.T, adminID int, method, path, body string, params map[string]string) *http.Request {
	t.Helper()
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	ctx := context.WithValue(r.Context(), apiTokenContextKey{}, apiTokenIdentity{Admin: true, Owner: fmt.Sprintf("admin:%d", adminID)})
	rctx := chi.NewRouteContext()
	for key, value := range params {
		rctx.URLParams.Add(key, value)
	}
	ctx = context.WithValue(ctx, chi.RouteCtxKey, rctx)
	return r.WithContext(ctx)
}

func adminNotificationSessionRequest(method, path, username, sessionID string) *http.Request {
	r := httptest.NewRequest(method, path, nil)
	r.AddCookie(&http.Cookie{Name: "admin_session", Value: sessionID})
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("username", username)
	return r.WithContext(context.WithValue(r.Context(), chi.RouteCtxKey, rctx))
}

func TestAdminNotificationSessionPagesAndUnreadCount(t *testing.T) {
	t.Setenv("DOMAIN", "casspeed.example.com")
	s, adminID := newAdminNotificationAPITestServer(t)
	s.AdminHandler = adminauth.NewHandler(s.Store)
	const sessionID = "notification-session"
	if err := s.Store.CreateAdminSession(t.Context(), &model.AdminSession{ID: sessionID, AdminID: adminID, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatalf("create administrator session: %v", err)
	}
	notifications := s.Store.(store.AdminNotificationStore)
	if err := notifications.CreateAdminNotification(t.Context(), &model.AdminNotification{ID: "session-notice", AdminID: adminID, Type: "security", Title: "Security event", Message: "Review this event", Link: "https://attacker.example/", CreatedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	request := adminNotificationSessionRequest(http.MethodGet, "/server/administration/notification-admin/notifications/unread-count", "notification-admin", sessionID)
	w := httptest.NewRecorder()
	s.AdminHandler.RequireAuth(s.handleAdminNotificationUnreadCount)(w, request)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"unread_count":1`) {
		t.Fatalf("unread count response = %d %s", w.Code, w.Body)
	}
	request = adminNotificationSessionRequest(http.MethodGet, "/server/administration/notification-admin/notifications", "notification-admin", sessionID)
	w = httptest.NewRecorder()
	s.AdminHandler.RequireAuth(s.handleAdminNotificationsPage)(w, request)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "Review this event") || !strings.Contains(w.Body.String(), "/notifications") || !strings.Contains(w.Body.String(), `aria-labelledby="admin-notifications-title"`) {
		t.Fatalf("notification page response = %d", w.Code)
	}
	const csrfMarker = `name="csrf_token" value="`
	csrfStart := strings.LastIndex(w.Body.String(), csrfMarker)
	if csrfStart < 0 {
		t.Fatal("notification page omitted its CSRF token")
	}
	csrfStart += len(csrfMarker)
	csrfEnd := strings.IndexByte(w.Body.String()[csrfStart:], '"')
	if csrfEnd < 0 {
		t.Fatal("notification page CSRF token is unterminated")
	}
	csrfToken := w.Body.String()[csrfStart : csrfStart+csrfEnd]
	post := func(handler http.HandlerFunc, path string) *httptest.ResponseRecorder {
		t.Helper()
		form := url.Values{"csrf_token": {csrfToken}}
		req := httptest.NewRequest(http.MethodPost, "http://casspeed.test"+path, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", BuildURL(req, "/"))
		req.AddCookie(&http.Cookie{Name: "admin_session", Value: sessionID})
		for _, cookie := range w.Result().Cookies() {
			req.AddCookie(cookie)
		}
		rctx := chi.NewRouteContext()
		rctx.URLParams.Add("username", "notification-admin")
		rctx.URLParams.Add("notificationID", "session-notice")
		req = req.WithContext(context.WithValue(req.Context(), chi.RouteCtxKey, rctx))
		if !sameOriginPageRequest(req) || !validPreferenceCSRF(req) {
			cookie, cookieErr := req.Cookie(preferenceCSRFCookie)
			t.Fatalf("notification action request failed origin or CSRF validation: origin=%q expected=%q csrf_cookie=%v csrf_matches=%t", req.Header.Get("Origin"), BuildURL(req, "/"), cookieErr == nil && cookie.Value != "", validPreferenceCSRF(req))
		}
		response := httptest.NewRecorder()
		s.AdminHandler.RequireAuth(handler)(response, req)
		return response
	}
	if response := post(s.handleAdminNotificationReadPage, "/server/administration/notification-admin/notifications/session-notice/read"); response.Code != http.StatusSeeOther {
		t.Fatalf("read page action status = %d, body=%s", response.Code, response.Body)
	}
	if response := post(s.handleAdminNotificationReadAllPage, "/server/administration/notification-admin/notifications/read-all"); response.Code != http.StatusSeeOther {
		t.Fatalf("read-all page action status = %d, body=%s", response.Code, response.Body)
	}
	if response := post(s.handleAdminNotificationClearPage, "/server/administration/notification-admin/notifications/clear"); response.Code != http.StatusSeeOther {
		t.Fatalf("clear page action status = %d, body=%s", response.Code, response.Body)
	}
	request = adminNotificationSessionRequest(http.MethodGet, "/server/administration/notification-admin/notifications/preferences", "notification-admin", sessionID)
	w = httptest.NewRecorder()
	s.AdminHandler.RequireAuth(s.handleAdminNotificationPreferencesPage)(w, request)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "Notification preferences") || !strings.Contains(w.Body.String(), "login_alert") || !strings.Contains(w.Body.String(), `aria-labelledby="admin-notification-preferences-title"`) {
		t.Fatalf("notification preferences page response = %d body=%s", w.Code, w.Body.String())
	}
	request = adminNotificationSessionRequest(http.MethodDelete, "/server/administration/notification-admin/notifications/preferences", "notification-admin", sessionID)
	w = httptest.NewRecorder()
	s.AdminHandler.RequireAuth(s.handleAdminNotificationPreferencesPage)(w, request)
	if w.Code != http.StatusMethodNotAllowed || w.Header().Get("Allow") != "GET, POST" {
		t.Fatalf("unsupported preferences page method response = %d, Allow=%q", w.Code, w.Header().Get("Allow"))
	}
	if got := safeAdminNotificationLink("/local/safe", "/fallback"); got != "/local/safe" {
		t.Fatalf("safe notification link = %q", got)
	}
	for _, unsafe := range []string{"https://attacker.example/", "//attacker.example/", "/\\attacker", "/local\rforged"} {
		if got := safeAdminNotificationLink(unsafe, "/fallback"); got != "/fallback" {
			t.Errorf("unsafe notification link %q returned %q", unsafe, got)
		}
	}
}

func TestAdminNotificationAPILifecycleAndOwnerScoping(t *testing.T) {
	s, adminID := newAdminNotificationAPITestServer(t)
	notifications := s.Store.(store.AdminNotificationStore)
	if err := notifications.CreateAdminNotification(t.Context(), &model.AdminNotification{ID: "notice-1", AdminID: adminID, Type: "security", Title: "Security event", Message: "A security event was recorded", CreatedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	call := func(handler http.HandlerFunc, method, path, body string, params map[string]string) *httptest.ResponseRecorder {
		t.Helper()
		w := httptest.NewRecorder()
		handler(w, adminNotificationAPIRequest(t, adminID, method, path, body, params))
		return w
	}
	base := "/api/v1/server/administration/notification-admin/notifications"
	if response := call(s.handleAdminNotificationsAPI, http.MethodGet, base+"?unread=invalid", "", map[string]string{"username": "notification-admin"}); response.Code != http.StatusBadRequest {
		t.Fatalf("invalid unread filter status = %d", response.Code)
	}
	if response := call(s.handleAdminNotificationsAPI, http.MethodGet, base+"?unread=true&limit=500", "", map[string]string{"username": "notification-admin"}); response.Code != http.StatusBadRequest {
		t.Fatalf("oversized notification limit status = %d", response.Code)
	}
	if response := call(s.handleAdminNotificationsAPI, http.MethodGet, base+"?unread=true&limit=100", "", map[string]string{"username": "notification-admin"}); response.Code != http.StatusOK {
		t.Fatalf("notification list status = %d, body=%s", response.Code, response.Body)
	}
	if response := call(s.handleAdminNotificationReadAPI, http.MethodPost, base+"/notice-1/read", "", map[string]string{"username": "notification-admin", "notificationID": "notice-1"}); response.Code != http.StatusOK {
		t.Fatalf("read notification status = %d, body=%s", response.Code, response.Body)
	}
	if response := call(s.handleAdminNotificationReadAPI, http.MethodPost, base+"/missing/read", "", map[string]string{"username": "notification-admin", "notificationID": "missing"}); response.Code != http.StatusNotFound {
		t.Fatalf("missing notification status = %d", response.Code)
	}
	if response := call(s.handleAdminNotificationReadAllAPI, http.MethodPost, base+"/read-all", "", map[string]string{"username": "notification-admin"}); response.Code != http.StatusOK {
		t.Fatalf("read all status = %d, body=%s", response.Code, response.Body)
	}
	if response := call(s.handleAdminNotificationsAPI, http.MethodDelete, base, "", map[string]string{"username": "notification-admin"}); response.Code != http.StatusOK {
		t.Fatalf("clear notifications status = %d, body=%s", response.Code, response.Body)
	}
	if response := call(s.handleAdminNotificationsAPI, http.MethodGet, base, "", map[string]string{"username": "another-admin"}); response.Code != http.StatusNotFound {
		t.Fatalf("cross-owner notification read status = %d", response.Code)
	}
	if response := call(s.handleAdminNotificationsAPI, http.MethodPost, base, "", map[string]string{"username": "notification-admin"}); response.Code != http.StatusMethodNotAllowed {
		t.Fatalf("unsupported notification method status = %d", response.Code)
	}
}

func TestAdminNotificationPreferenceAPIRequiresCompleteValidEvents(t *testing.T) {
	s, adminID := newAdminNotificationAPITestServer(t)
	path := "/api/v1/server/administration/notification-admin/notifications/preferences"
	request := func(method, body string) *httptest.ResponseRecorder {
		t.Helper()
		w := httptest.NewRecorder()
		r := adminNotificationAPIRequest(t, adminID, method, path, body, map[string]string{"username": "notification-admin"})
		s.handleAdminNotificationPreferencesAPI(w, r)
		return w
	}
	if response := request(http.MethodGet, ""); response.Code != http.StatusOK {
		t.Fatalf("preferences GET status = %d, body=%s", response.Code, response.Body)
	}
	if response := request(http.MethodPatch, `{}`); response.Code != http.StatusBadRequest {
		t.Fatalf("empty preferences PATCH status = %d", response.Code)
	}
	preferences := mergeAdminNotificationPreferences(nil)
	preferences["admin_login"] = model.AdminNotificationPreference{WebUI: true, Email: true}
	preferences["login_alert"] = model.AdminNotificationPreference{WebUI: false, Email: false}
	body, err := json.Marshal(map[string]any{"events": preferences})
	if err != nil {
		t.Fatal(err)
	}
	if response := request(http.MethodPatch, string(body)); response.Code != http.StatusOK {
		t.Fatalf("valid preferences PATCH status = %d, body=%s", response.Code, response.Body)
	}
	stored, err := s.Store.(store.AdminNotificationStore).GetAdminNotificationPreferences(t.Context(), adminID)
	if err != nil {
		t.Fatal(err)
	}
	if stored["login_alert"].WebUI != true || stored["login_alert"].Email != true {
		t.Fatalf("required security preferences were not enforced: %#v", stored["login_alert"])
	}
	if stored["admin_login"].Email {
		t.Fatalf("disabled email preference was accepted: %#v", stored["admin_login"])
	}
	if response := request(http.MethodDelete, ""); response.Code != http.StatusMethodNotAllowed {
		t.Fatalf("unsupported preferences method status = %d", response.Code)
	}
}

func TestAdminLoginAndLogoutEventsReachOtherEnabledAdmins(t *testing.T) {
	s, actorID := newAdminNotificationAPITestServer(t)
	recipient := &model.Admin{Username: "notification-recipient", Password: adminauth.HashPassword("another correct horse battery"), Role: "admin", Enabled: true}
	if err := s.Store.CreateAdmin(t.Context(), recipient); err != nil {
		t.Fatalf("create notification recipient: %v", err)
	}
	notifications := s.Store.(store.AdminNotificationStore)
	preferences := mergeAdminNotificationPreferences(nil)
	preferences["admin_logout"] = model.AdminNotificationPreference{WebUI: true}
	if err := notifications.UpdateAdminNotificationPreferences(t.Context(), recipient.ID, preferences); err != nil {
		t.Fatalf("enable logout notifications: %v", err)
	}
	if err := s.notifyOtherAdminsOfLogin(t.Context(), actorID); err != nil {
		t.Fatalf("notify administrator login: %v", err)
	}
	if err := s.notifyOtherAdminsOfLogout(t.Context(), actorID); err != nil {
		t.Fatalf("notify administrator logout: %v", err)
	}
	items, err := notifications.GetAdminNotifications(t.Context(), recipient.ID, 10, false)
	if err != nil || len(items) != 2 {
		t.Fatalf("recipient notifications = %#v, err=%v", items, err)
	}
	links := map[string]bool{}
	for _, item := range items {
		links[item.Link] = true
	}
	if !links["/server/administration"] || !links["/server/administration/notification-recipient/notifications"] {
		t.Fatalf("login/logout notification links = %#v", links)
	}
	actorItems, err := notifications.GetAdminNotifications(t.Context(), actorID, 10, false)
	if err != nil || len(actorItems) != 0 {
		t.Fatalf("actor received own login/logout notifications: %#v, err=%v", actorItems, err)
	}
}

func TestAdminNotificationHistoryUsesUniqueTimedHeadingsAndLargeLinks(t *testing.T) {
	t.Setenv("DOMAIN", "casspeed.example.com")
	t.Setenv("TZ", "UTC")
	s, adminID := newAdminNotificationAPITestServer(t)
	s.AdminHandler = adminauth.NewHandler(s.Store)
	const sessionID = "notification-heading-session"
	if err := s.Store.CreateAdminSession(t.Context(), &model.AdminSession{ID: sessionID, AdminID: adminID, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatalf("create administrator session: %v", err)
	}
	createdAt := time.Date(2026, time.December, 4, 22, 30, 45, 0, time.UTC)
	notifications := s.Store.(store.AdminNotificationStore)
	for _, id := range []string{"notice-one", "notice-two"} {
		if err := notifications.CreateAdminNotification(t.Context(), &model.AdminNotification{ID: id, AdminID: adminID, Type: "scheduler_error", Title: "Scheduled task failed", Message: "The scheduled task healthcheck_self failed.", Link: "/server/administration/scheduler/healthcheck_self", CreatedAt: createdAt}); err != nil {
			t.Fatalf("create notification %s: %v", id, err)
		}
	}
	request := adminNotificationSessionRequest(http.MethodGet, "/server/administration/notification-admin/notifications", "notification-admin", sessionID)
	response := httptest.NewRecorder()
	s.AdminHandler.RequireAuth(s.handleAdminNotificationsPage)(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("notification history status = %d", response.Code)
	}
	headingTime := formatRequestTime(request, createdAt)
	if !strings.Contains(response.Body.String(), "Scheduled task failed <time datetime=\"2026-12-04T22:30:45Z\">"+headingTime+"</time>") || !strings.Contains(response.Body.String(), "Scheduled task failed <time datetime=\"2026-12-04T22:30:45Z\">"+headingTime+" (2)</time>") {
		t.Fatalf("notification headings do not distinguish repeated events: %s", response.Body.String())
	}
	if !strings.Contains(response.Body.String(), `class="btn btn-secondary" href="/server/administration/scheduler/healthcheck_self"`) {
		t.Fatalf("notification link does not use the large button hit target: %s", response.Body.String())
	}
}
