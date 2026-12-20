package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
)

func TestAdminEmailAPIPatchesSettingsWithoutReturningPassword(t *testing.T) {
	server := newAdminEmailAPITestServer(t)
	server.Config.Server.Notifications.Email.SMTP.Password = "stored-smtp-secret"

	get := httptest.NewRecorder()
	server.handleAdminEmailAPI(get, httptest.NewRequest(http.MethodGet, "/email", nil))
	if get.Code != http.StatusOK || !strings.Contains(get.Body.String(), `"password_configured":true`) || strings.Contains(get.Body.String(), "stored-smtp-secret") {
		t.Fatalf("email settings GET exposed a secret or omitted its configured state: %d %s", get.Code, get.Body.String())
	}

	patch := httptest.NewRecorder()
	server.handleAdminEmailAPI(patch, adminEmailAPIRequest(http.MethodPatch, "/email", `{"smtp":{"host":"smtp.example.test","port":2525,"password":"new-smtp-secret","tls":"STARTTLS"},"from":{"name":"Speed Team","email":"sender@example.test"}}`, ""))
	if patch.Code != http.StatusOK || !strings.Contains(patch.Body.String(), `"enabled":false`) || strings.Contains(patch.Body.String(), "new-smtp-secret") {
		t.Fatalf("email settings PATCH = %d %s", patch.Code, patch.Body.String())
	}
	if got := server.Config.Server.Notifications.Email.SMTP.TLS; got != "starttls" {
		t.Fatalf("normalized SMTP TLS mode = %q", got)
	}
	if _, err := os.Stat(server.ConfigPath); err != nil {
		t.Fatalf("updated settings were not persisted: %v", err)
	}

	before := server.Config.Server.Notifications.Email.SMTP.Host
	invalid := httptest.NewRecorder()
	server.handleAdminEmailAPI(invalid, adminEmailAPIRequest(http.MethodPatch, "/email", `{"smtp":{"port":70000}}`, ""))
	if invalid.Code != http.StatusBadRequest || server.Config.Server.Notifications.Email.SMTP.Host != before {
		t.Fatalf("invalid email settings did not roll back: status=%d config=%#v", invalid.Code, server.Config.Server.Notifications.Email.SMTP)
	}

	unknownField := httptest.NewRecorder()
	server.handleAdminEmailAPI(unknownField, adminEmailAPIRequest(http.MethodPatch, "/email", `{"smtp":{"host":"smtp.example.test","unexpected":true}}`, ""))
	if unknownField.Code != http.StatusBadRequest {
		t.Fatalf("unknown SMTP field status = %d %s", unknownField.Code, unknownField.Body.String())
	}

	trailingJSON := httptest.NewRecorder()
	server.handleAdminEmailAPI(trailingJSON, adminEmailAPIRequest(http.MethodPatch, "/email", `{"from":{"email":"sender@example.test"}} {}`, ""))
	if trailingJSON.Code != http.StatusBadRequest {
		t.Fatalf("trailing JSON status = %d %s", trailingJSON.Code, trailingJSON.Body.String())
	}
}

func TestBreachNotificationTemplateIncludesRequiredRecipientAndIncidentFields(t *testing.T) {
	server := newAdminEmailAPITestServer(t)
	templateValue, ok := defaultAdminEmailTemplates["breach_notification"]
	if !ok {
		t.Fatal("breach notification template is not registered")
	}
	if err := validateAdminEmailTemplate("breach_notification", templateValue); err != nil {
		t.Fatalf("validate breach notification template: %v", err)
	}
	body := renderAdminEmailText(templateValue.Body, server.emailSampleData("person@example.test"))
	for _, expected := range []string{"person@example.test", "sampleuser", "br_sample", "Sample security incident", "email, profile", "WHAT YOU SHOULD DO"} {
		if !strings.Contains(strings.ToLower(body), strings.ToLower(expected)) {
			t.Errorf("breach notification body is missing %q", expected)
		}
	}
	if strings.Contains(body, "{breach_") || strings.Contains(body, "{affected_data}") {
		t.Fatalf("breach notification retained unresolved fields: %s", body)
	}
}

func TestAdministratorPasswordResetTemplateIsDistinctAndValid(t *testing.T) {
	server := newAdminEmailAPITestServer(t)
	value, ok := defaultAdminEmailTemplates["password_reset_admin"]
	if !ok {
		t.Fatal("administrator password reset template is not registered")
	}
	if err := validateAdminEmailTemplate("password_reset_admin", value); err != nil {
		t.Fatalf("validate administrator password reset template: %v", err)
	}
	values := server.emailSampleData("j***n@example.test")
	values["recipient_username"] = "sample-user"
	values["reset_link"] = "https://example.test/server/auth/password/reset/one-time-secret"
	values["expires"] = "1 hour"
	body := renderAdminEmailText(value.Body, values)
	for _, expected := range []string{"sample-user", "one-time-secret", "1 hour", "never sees this link", "ignore this email"} {
		if !strings.Contains(strings.ToLower(body), strings.ToLower(expected)) {
			t.Errorf("administrator reset template is missing %q", expected)
		}
	}
	if strings.Contains(body, "{reset_link}") || strings.Contains(body, "{expires}") {
		t.Fatalf("administrator reset template retained unresolved fields: %s", body)
	}
}

func TestAdminEmailTemplateAPIListUpdatePreviewAndReset(t *testing.T) {
	server := newAdminEmailAPITestServer(t)

	list := httptest.NewRecorder()
	server.handleAdminEmailTemplatesAPI(list, adminEmailAPIRequest(http.MethodGet, "/email/templates", "", ""))
	if list.Code != http.StatusOK || !strings.Contains(list.Body.String(), `"name":"welcome"`) || !strings.Contains(list.Body.String(), `"custom":false`) {
		t.Fatalf("email template list = %d %s", list.Code, list.Body.String())
	}

	server.Config.Server.Branding.Title = "Speed Example"
	server.Config.Server.FQDN = "speed.example.test"
	value := `{"subject":"Welcome to {app_name}","body":"Hello {recipient_email} at {app_url}"}`
	updated := httptest.NewRecorder()
	server.handleAdminEmailTemplatesAPI(updated, adminEmailAPIRequest(http.MethodPut, "/email/templates/welcome", value, "welcome"))
	if updated.Code != http.StatusOK || !strings.Contains(updated.Body.String(), `"custom":true`) {
		t.Fatalf("update email template = %d %s", updated.Code, updated.Body.String())
	}
	templatePath := server.adminEmailTemplatePath("welcome")
	info, err := os.Stat(templatePath)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("custom template permissions = %v, err=%v", info, err)
	}

	preview := httptest.NewRecorder()
	server.handleAdminEmailTemplateActionAPI(preview, adminEmailAPIRequest(http.MethodPost, "/email/templates/welcome/preview", `{"to":"person@example.test"}`, "welcome"))
	if preview.Code != http.StatusOK || !strings.Contains(preview.Body.String(), "Welcome to Speed Example") || !strings.Contains(preview.Body.String(), "Hello person@example.test at https://speed.example.test") {
		t.Fatalf("rendered email template preview = %d %s", preview.Code, preview.Body.String())
	}

	badTemplate := httptest.NewRecorder()
	server.handleAdminEmailTemplatesAPI(badTemplate, adminEmailAPIRequest(http.MethodPut, "/email/templates/welcome", `{"subject":"Welcome","body":"Hello {unknown_value}"}`, "welcome"))
	if badTemplate.Code != http.StatusBadRequest {
		t.Fatalf("unknown email variable status = %d %s", badTemplate.Code, badTemplate.Body.String())
	}

	reset := httptest.NewRecorder()
	server.handleAdminEmailTemplateActionAPI(reset, adminEmailAPIRequest(http.MethodPost, "/email/templates/welcome/reset", "", "welcome"))
	if reset.Code != http.StatusOK || !strings.Contains(reset.Body.String(), `"custom":false`) {
		t.Fatalf("reset email template = %d %s", reset.Code, reset.Body.String())
	}
	if _, err := os.Stat(templatePath); !os.IsNotExist(err) {
		t.Fatalf("reset template override still exists: %v", err)
	}

	unknown := httptest.NewRecorder()
	server.handleAdminEmailTemplatesAPI(unknown, adminEmailAPIRequest(http.MethodGet, "/email/templates/not_a_real_template", "", "not_a_real_template"))
	if unknown.Code != http.StatusNotFound {
		t.Fatalf("unknown email template status = %d", unknown.Code)
	}
}

func TestAdminEmailTemplateTestAPIValidatesRecipientAndSMTP(t *testing.T) {
	server := newAdminEmailAPITestServer(t)
	invalid := httptest.NewRecorder()
	server.handleAdminEmailTemplateActionAPI(invalid, adminEmailAPIRequest(http.MethodPost, "/email/templates/welcome/test", `{"to":"invalid"}`, "welcome"))
	if invalid.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid template test recipient status = %d, body=%s", invalid.Code, invalid.Body.String())
	}
	unavailable := httptest.NewRecorder()
	server.handleAdminEmailTemplateActionAPI(unavailable, adminEmailAPIRequest(http.MethodPost, "/email/templates/welcome/test", `{"to":"admin@example.test"}`, "welcome"))
	if unavailable.Code != http.StatusServiceUnavailable {
		t.Fatalf("template test without SMTP status = %d, body=%s", unavailable.Code, unavailable.Body.String())
	}
}

func TestAdminEmailTestAPIValidatesRecipientAndSMTPAvailability(t *testing.T) {
	server := newAdminEmailAPITestServer(t)
	invalid := httptest.NewRecorder()
	server.handleAdminEmailTestAPI(invalid, adminEmailAPIRequest(http.MethodPost, "/email/test", `{"to":"bad\r\nBcc:attacker@example.test"}`, ""))
	if invalid.Code != http.StatusBadRequest {
		t.Fatalf("invalid test email recipient status = %d %s", invalid.Code, invalid.Body.String())
	}

	unavailable := httptest.NewRecorder()
	server.handleAdminEmailTestAPI(unavailable, adminEmailAPIRequest(http.MethodPost, "/email/test", `{"to":"person@example.test"}`, ""))
	if unavailable.Code != http.StatusServiceUnavailable {
		t.Fatalf("test email without SMTP = %d %s", unavailable.Code, unavailable.Body.String())
	}
}

func TestAdminEmailValidationAndTemplateVariableSafety(t *testing.T) {
	if validEmailAddress("person@example.test\r\nBcc: other@example.test") {
		t.Fatal("email address containing header injection was accepted")
	}
	if err := validateAdminEmailTemplate("welcome", adminEmailTemplate{Subject: "Hi {app_name}", Body: "Hello {recipient_email}"}); err != nil {
		t.Fatalf("valid account template rejected: %v", err)
	}
	for name, value := range map[string]adminEmailTemplate{
		"unknown variable":  {Subject: "Hi", Body: "Hello {unknown_value}"},
		"invalid braces":    {Subject: "Hi", Body: "Hello {recipient_email"},
		"missing recipient": {Subject: "Hi", Body: "Welcome to {app_name}"},
		"multiline subject": {Subject: "Hi\r\nBcc: victim@example.test", Body: "Hello {recipient_email}"},
	} {
		if err := validateAdminEmailTemplate("welcome", value); err == nil {
			t.Errorf("%s template was accepted", name)
		}
	}
}

func newAdminEmailAPITestServer(t *testing.T) *Server {
	t.Helper()
	configDir := t.TempDir()
	server := minimalServer()
	server.ConfigPath = filepath.Join(configDir, "server.yml")
	return server
}

func adminEmailAPIRequest(method, path, body, name string) *http.Request {
	request := httptest.NewRequest(method, path, strings.NewReader(body))
	if name != "" {
		routeContext := chi.NewRouteContext()
		routeContext.URLParams.Add("name", name)
		request = request.WithContext(context.WithValue(request.Context(), chi.RouteCtxKey, routeContext))
	}
	return request
}
