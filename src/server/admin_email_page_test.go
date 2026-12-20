package server

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/casapps/casspeed/src/common/i18n"
)

func TestAdminEmailTemplatePageSavePreviewAndReset(t *testing.T) {
	server := newRouteDriftServer(t)
	server.ConfigPath = filepath.Join(t.TempDir(), "server.yml")
	path := "/server/administration/email/templates"
	call := func(values url.Values) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodPost, "http://casspeed.test"+path, strings.NewReader(values.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.Header.Set("Origin", "http://casspeed.test")
		request.AddCookie(&http.Cookie{Name: preferenceCSRFCookie, Value: "email-template-csrf"})
		response := httptest.NewRecorder()
		server.handleAdminEmailTemplatesPage(response, request)
		return response
	}
	base := url.Values{"csrf_token": {"email-template-csrf"}, "name": {"welcome"}, "subject": {"Welcome to {app_name}"}, "body": {"Hello {recipient_email}"}}
	preview := cloneEmailTemplateValues(base)
	preview.Set("action", "preview")
	preview.Set("to", "invalid")
	previewResponse := call(preview)
	if previewResponse.Code != http.StatusOK || !strings.Contains(previewResponse.Body.String(), "Rendered preview") || !strings.Contains(previewResponse.Body.String(), "user@example.com") {
		t.Fatalf("preview status=%d body=%s", previewResponse.Code, previewResponse.Body.String())
	}

	save := cloneEmailTemplateValues(base)
	save.Set("action", "save")
	saveResponse := call(save)
	if saveResponse.Code != http.StatusSeeOther {
		t.Fatalf("save status=%d body=%s", saveResponse.Code, saveResponse.Body.String())
	}
	templatePath := server.adminEmailTemplatePath("welcome")
	info, err := os.Stat(templatePath)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("saved template mode=%v err=%v", info, err)
	}
	loaded, err := server.loadAdminEmailTemplate("welcome")
	if err != nil || loaded.Subject != base.Get("subject") || loaded.Body != base.Get("body") {
		t.Fatalf("loaded template=%+v err=%v", loaded, err)
	}

	reset := cloneEmailTemplateValues(base)
	reset.Set("action", "reset")
	confirmation := call(reset)
	if confirmation.Code != http.StatusOK || !strings.Contains(confirmation.Body.String(), "Confirm reset") {
		t.Fatalf("reset confirmation status=%d body=%s", confirmation.Code, confirmation.Body.String())
	}
	reset.Set("confirm_reset", "yes")
	resetResponse := call(reset)
	if resetResponse.Code != http.StatusSeeOther {
		t.Fatalf("confirmed reset status=%d body=%s", resetResponse.Code, resetResponse.Body.String())
	}
	if _, err := os.Stat(templatePath); !os.IsNotExist(err) {
		t.Fatalf("custom template still exists after reset: %v", err)
	}
}

func TestAdminEmailTemplatePageLocalizesAccessibleNoScriptFlow(t *testing.T) {
	server := newRouteDriftServer(t)
	for _, locale := range []string{"ar", "de", "en", "es", "fr", "it"} {
		t.Run(locale, func(t *testing.T) {
			catalog, err := i18n.Resolve(locale)
			if err != nil {
				t.Fatalf("load %s locale: %v", locale, err)
			}
			request := httptest.NewRequest(http.MethodGet, "http://casspeed.test/server/administration/email/templates?name=welcome&saved=1&lang="+locale, nil)
			request = request.WithContext(contextWithLanguage(request, locale))
			response := httptest.NewRecorder()
			server.handleAdminEmailTemplatesPage(response, request)
			body := response.Body.String()
			for _, expected := range []string{
				catalog.T("admin.email_templates.subject", nil),
				catalog.T("admin.email_templates.body", nil),
				catalog.T("admin.email_templates.preview_button", nil),
				catalog.T("admin.email_templates.send_test", nil),
				"<caption>" + catalog.T("admin.email_templates.templates_heading", nil) + "</caption>",
				"aria-describedby=\"test-email-help\"", "role=\"status\"",
			} {
				if !strings.Contains(body, expected) {
					t.Errorf("%s email template page is missing %q", locale, expected)
				}
			}
			if strings.Count(body, `method="post"`) < 4 {
				t.Errorf("%s email template actions do not remain available as ordinary POST forms", locale)
			}
			if strings.Contains(body, "{{index .Labels") || strings.Contains(body, "onclick=") || strings.Contains(body, "style=") {
				t.Errorf("%s email template page leaked a template expression or inline behavior", locale)
			}
			values := url.Values{"csrf_token": {"email-template-csrf"}, "name": {"welcome"}, "subject": {""}, "body": {"Hello {recipient_email}"}, "action": {"save"}}
			invalid := httptest.NewRequest(http.MethodPost, "http://casspeed.test/server/administration/email/templates?lang="+locale, strings.NewReader(values.Encode()))
			invalid.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			invalid.Header.Set("Origin", "http://casspeed.test")
			invalid.AddCookie(&http.Cookie{Name: preferenceCSRFCookie, Value: "email-template-csrf"})
			invalid = invalid.WithContext(contextWithLanguage(invalid, locale))
			errorResponse := httptest.NewRecorder()
			server.handleAdminEmailTemplatesPage(errorResponse, invalid)
			if !strings.Contains(errorResponse.Body.String(), "role=\"alert\"") || !strings.Contains(errorResponse.Body.String(), catalog.T("admin.email_templates.subject_required", nil)) {
				t.Errorf("%s email template validation error is not localized and announced", locale)
			}
		})
	}
}

func cloneEmailTemplateValues(values url.Values) url.Values {
	clone := make(url.Values, len(values))
	for key, value := range values {
		clone[key] = append([]string(nil), value...)
	}
	return clone
}

func TestAdminEmailTemplatePageRejectsInvalidRequestsAndRendersStatuses(t *testing.T) {
	server := newRouteDriftServer(t)
	path := "/server/administration/email/templates"
	for _, test := range []struct {
		name   string
		method string
		body   string
		origin string
		csrf   string
		status int
	}{
		{"unsupported method", http.MethodPut, "", "", "", http.StatusMethodNotAllowed},
		{"invalid origin", http.MethodPost, "csrf_token=csrf&name=welcome&action=save", "https://other.test", "csrf", http.StatusForbidden},
		{"invalid csrf", http.MethodPost, "csrf_token=csrf&name=welcome&action=save", "http://casspeed.test", "different", http.StatusForbidden},
		{"unknown template", http.MethodPost, "csrf_token=csrf&name=missing&action=save", "http://casspeed.test", "csrf", http.StatusNotFound},
		{"unknown action", http.MethodPost, "csrf_token=csrf&name=welcome&action=unknown", "http://casspeed.test", "csrf", http.StatusBadRequest},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(test.method, "http://casspeed.test"+path, strings.NewReader(test.body))
			request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			if test.origin != "" {
				request.Header.Set("Origin", test.origin)
			}
			if test.csrf != "" {
				request.AddCookie(&http.Cookie{Name: preferenceCSRFCookie, Value: test.csrf})
			}
			response := httptest.NewRecorder()
			server.handleAdminEmailTemplatesPage(response, request)
			if response.Code != test.status {
				t.Fatalf("status=%d want=%d body=%s", response.Code, test.status, response.Body.String())
			}
		})
	}
	get := httptest.NewRecorder()
	server.handleAdminEmailTemplatesPage(get, httptest.NewRequest(http.MethodGet, "http://casspeed.test"+path+"?name=welcome&saved=1", nil))
	if get.Code != http.StatusOK || !strings.Contains(get.Body.String(), "Template saved.") {
		t.Fatalf("saved template page status=%d body=%s", get.Code, get.Body.String())
	}
}

func TestSaveAdminEmailTemplateRequiresConfigPathAndCleansFailedWrites(t *testing.T) {
	server := &Server{}
	if err := server.saveAdminEmailTemplate("welcome", adminEmailTemplate{Subject: "Subject", Body: "Body"}); err == nil {
		t.Fatal("save succeeded without a configuration path")
	}
	server.ConfigPath = filepath.Join(t.TempDir(), "missing", "server.yml")
	if err := server.saveAdminEmailTemplate("welcome", adminEmailTemplate{Subject: "Welcome {app_name}", Body: "Hello {recipient_email}"}); err != nil {
		t.Fatalf("save template: %v", err)
	}
	entries, err := os.ReadDir(filepath.Join(filepath.Dir(server.ConfigPath), "template", "email"))
	if err != nil || len(entries) != 1 || strings.HasPrefix(entries[0].Name(), ".email-template-") {
		t.Fatalf("email template directory entries=%v err=%v", entries, err)
	}
}
