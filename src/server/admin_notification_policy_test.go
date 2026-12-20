package server

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/casapps/casspeed/src/admin"
)

func TestAdminNotificationPolicyAPIReadsAndUpdatesPolicy(t *testing.T) {
	s := minimalServer()
	s.ConfigPath = filepath.Join(t.TempDir(), "server.yml")
	get := httptest.NewRecorder()
	s.handleAdminNotificationPolicyAPI(get, httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/notifications", nil))
	if get.Code != http.StatusOK || !strings.Contains(get.Body.String(), `"ssl_expiring_days":7`) {
		t.Fatalf("GET notification policy = %d %s", get.Code, get.Body.String())
	}
	patch := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/notifications", strings.NewReader(`{"backup_success":true,"ssl_expiring_days":3}`))
	patch.Header.Set("Content-Type", "application/json")
	updated := httptest.NewRecorder()
	s.handleAdminNotificationPolicyAPI(updated, patch)
	if updated.Code != http.StatusOK || !strings.Contains(updated.Body.String(), `"backup_success":true`) {
		t.Fatalf("PATCH notification policy = %d %s", updated.Code, updated.Body.String())
	}
	invalid := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/notifications", strings.NewReader(`{"ssl_expiring_days":0}`))
	invalid.Header.Set("Content-Type", "application/json")
	rejected := httptest.NewRecorder()
	s.handleAdminNotificationPolicyAPI(rejected, invalid)
	if rejected.Code != http.StatusBadRequest {
		t.Fatalf("invalid notification policy status = %d, want 400", rejected.Code)
	}
	if s.Config.Server.Notifications.SSLExpiringDays != 3 {
		t.Fatalf("invalid patch changed configured expiry days to %d", s.Config.Server.Notifications.SSLExpiringDays)
	}
	unsupported := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/notifications", strings.NewReader(`{"ssl_expiring_days":14}`))
	unsupported.Header.Set("Content-Type", "application/json")
	unsupportedResponse := httptest.NewRecorder()
	s.handleAdminNotificationPolicyAPI(unsupportedResponse, unsupported)
	if unsupportedResponse.Code != http.StatusBadRequest {
		t.Fatalf("unsupported SSL expiry rung status = %d, want 400", unsupportedResponse.Code)
	}
}

func TestNotifyAdminEventHonorsServerWidePolicy(t *testing.T) {
	s := minimalServer()
	if err := s.NotifyAdminEvent(t.Context(), "backup_complete", "success", "Backup completed", "Complete", "/backup"); err != nil {
		t.Fatalf("disabled server-wide backup success notification returned an error: %v", err)
	}
	if err := s.NotifyAdminEvent(t.Context(), "backup_failed", "error", "Backup failed", "Failed", "/backup"); err == nil {
		t.Fatal("enabled backup failure notification should reach storage and report unavailable storage")
	}
}

func TestAdminNotificationPolicyPageRendersControlsAndNavigation(t *testing.T) {
	s := minimalServer()
	s.Config.Server.Notifications.Email.Events = nil
	s.AdminHandler = admin.NewHandler(nil)
	response := httptest.NewRecorder()
	s.handleAdminNotificationPolicyPage(response, httptest.NewRequest(http.MethodGet, "/server/administration/notifications", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("GET notification policy page = %d: %s", response.Code, response.Body.String())
	}
	for _, expected := range []string{`name="backup_success"`, `name="ssl_expiring_days"`, `name="email_event_update_available"`, `name="email_event_welcome"`, `value="7"`, `value="3"`, `value="1"`, `name="csrf_token"`, `Email event delivery`, `Notification policy`} {
		if !strings.Contains(response.Body.String(), expected) {
			t.Errorf("notification policy page missing %q", expected)
		}
	}
}

func TestAdminNotificationPolicyAPIUpdatesEmailDefaultsWithoutExposingSMTPSecrets(t *testing.T) {
	s := minimalServer()
	s.ConfigPath = filepath.Join(t.TempDir(), "server.yml")
	s.Config.Server.Notifications.Email.SMTP.Password = "smtp-secret-must-not-leak"
	s.Config.Server.Notifications.Email.Events = nil
	get := httptest.NewRecorder()
	s.handleAdminNotificationPolicyAPI(get, httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/notifications", nil))
	if get.Code != http.StatusOK || !strings.Contains(get.Body.String(), `"email_events"`) || !strings.Contains(get.Body.String(), `"backup_failed":true`) || !strings.Contains(get.Body.String(), `"update_available":false`) || strings.Contains(get.Body.String(), "smtp-secret-must-not-leak") {
		t.Fatalf("GET notification email policy leaked data or omitted events: %d %s", get.Code, get.Body.String())
	}
	patch := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/notifications", strings.NewReader(`{"email_events":{"update_available":true}}`))
	patch.Header.Set("Content-Type", "application/json")
	updated := httptest.NewRecorder()
	s.handleAdminNotificationPolicyAPI(updated, patch)
	if updated.Code != http.StatusOK || !s.Config.Server.Notifications.Email.Events["update_available"] {
		t.Fatalf("PATCH notification email policy = %d %s, policy=%v", updated.Code, updated.Body.String(), s.Config.Server.Notifications.Email.Events)
	}
	if strings.Contains(updated.Body.String(), "smtp-secret-must-not-leak") {
		t.Fatal("PATCH notification policy response exposed the SMTP password")
	}
	invalid := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/notifications", strings.NewReader(`{"email_events":{"not_an_event":true}}`))
	invalid.Header.Set("Content-Type", "application/json")
	rejected := httptest.NewRecorder()
	s.handleAdminNotificationPolicyAPI(rejected, invalid)
	if rejected.Code != http.StatusBadRequest || !s.Config.Server.Notifications.Email.Events["update_available"] {
		t.Fatalf("invalid event map changed policy: %d %s", rejected.Code, rejected.Body.String())
	}
}
