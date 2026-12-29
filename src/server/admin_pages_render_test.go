package server

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/casapps/casspeed/src/common/i18n"
)

func TestAdminConfigurationPagesRender(t *testing.T) {
	server := newRouteDriftServer(t)
	tests := []struct {
		name    string
		path    string
		handler http.HandlerFunc
	}{
		{"authentication settings", "/server/administration/security/auth", server.handleAdminAuthSettingsPage},
		{"blocklists", "/server/administration/network/blocklists", server.handleAdminBlocklistsPage},
		{"email templates", "/server/administration/email/templates", server.handleAdminEmailTemplatesPage},
		{"web settings", "/server/administration/web", server.handleAdminWebPage},
		{"web robots", "/server/administration/web/robots", server.handleAdminWebPage},
		{"web security", "/server/administration/web/security", server.handleAdminWebPage},
		{"web well-known", "/server/administration/web/well-known", server.handleAdminWebPage},
		{"SSL", "/server/administration/ssl", server.handleAdminSSLPage},
		{"external OIDC", "/server/administration/auth/oidc", server.handleAdminExternalAuthPage("oidc")},
		{"external LDAP", "/server/administration/auth/ldap", server.handleAdminExternalAuthPage("ldap")},
		{"external SAML", "/server/administration/auth/saml", server.handleAdminExternalAuthPage("saml")},
		{"security policy", "/server/administration/security/policy", server.handleAdminSecurityPolicyPage},
		{"security acknowledgments", "/server/administration/security/thanks", server.handleAdminSecurityThanksPage},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "http://casspeed.test"+test.path, nil)
			if test.name == "blocklists" {
				catalog, err := i18n.Resolve("en")
				if err != nil {
					t.Fatal(err)
				}
				data := server.adminBlocklistsPageData(request, test.path, "csrf", catalog, "", "")
				if _, err := executeAdminBlocklistsPage(data); err != nil {
					t.Fatalf("execute blocklist page template: %v", err)
				}
			}
			response := httptest.NewRecorder()
			test.handler(response, request)
			if response.Code != http.StatusOK {
				t.Fatalf("GET %s returned %d: %s", test.path, response.Code, response.Body.String())
			}
			if response.Body.Len() == 0 {
				t.Fatalf("GET %s returned an empty page", test.path)
			}
			if test.name == "blocklists" {
				for _, label := range []string{"IP address list", "Domain list"} {
					if !strings.Contains(response.Body.String(), label) {
						t.Errorf("blocklist page is missing translated source type %q", label)
					}
				}
			}
		})
	}
}

func TestSecurityDisclosureAdminPagesUseSelectedLocale(t *testing.T) {
	server := newRouteDriftServer(t)
	tests := []struct {
		path        string
		handler     http.HandlerFunc
		want        string
		cardHeading string
	}{
		{"/server/administration/security/policy", server.handleAdminSecurityPolicyPage, "Politique de divulgation de sécurité", "Contenu de la politique"},
		{"/server/administration/security/thanks", server.handleAdminSecurityThanksPage, "Remerciements de sécurité", "Remerciements publiés"},
	}
	for _, test := range tests {
		t.Run(test.path, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "http://casspeed.test"+test.path, nil)
			request.Header.Set("Accept-Language", "fr")
			request = request.WithContext(contextWithLanguage(request, "fr"))
			response := httptest.NewRecorder()
			test.handler(response, request)
			if response.Code != http.StatusOK {
				t.Fatalf("GET returned %d: %s", response.Code, response.Body.String())
			}
			if !strings.Contains(response.Body.String(), test.want) {
				t.Errorf("page did not use French translation %q", test.want)
			}
			if !strings.Contains(response.Body.String(), test.cardHeading) || !strings.Contains(response.Body.String(), `class="section-card" aria-labelledby=`) {
				t.Errorf("page is missing its translated, labelled card heading %q", test.cardHeading)
			}
			if strings.Contains(response.Body.String(), "Public policy Markdown") || strings.Contains(response.Body.String(), "No disclosed acknowledgments.") {
				t.Error("page contains hardcoded English disclosure text")
			}
		})
	}
}

func TestSecurityThanksTemplateLabelsTableHeaders(t *testing.T) {
	catalog, err := i18n.Resolve("en")
	if err != nil {
		t.Fatal(err)
	}
	var output strings.Builder
	err = securityThanksDisclosureAdminTemplate.Execute(&output, map[string]any{
		"Path": "/server/administration/security/thanks", "Items": []securityThanksAdminItem{{TrackingID: "report-test", Credit: "Researcher", Date: "2026-11-30"}},
		"Labels": securityDisclosureLabels(catalog),
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(output.String(), `<th scope="col">`) != 6 {
		t.Fatalf("rendered acknowledgment table headers do not all declare column scope: %s", output.String())
	}
}

func TestAdminLogsPageUsesLabelledEntriesCard(t *testing.T) {
	server := newRouteDriftServer(t)
	request := httptest.NewRequest(http.MethodGet, "http://casspeed.test/server/administration/logs", nil)
	response := httptest.NewRecorder()
	server.handleAdminLogsPage(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("GET returned %d: %s", response.Code, response.Body.String())
	}
	if !strings.Contains(response.Body.String(), `<section class="section-card" aria-labelledby="log-entries-heading"><h2 id="log-entries-heading">Logs</h2>`) {
		t.Fatal("admin logs page is missing its translated, labelled entries card")
	}
}

func TestAdminLogsPageAutoRefreshPreservesFiltersAndCanBeDisabled(t *testing.T) {
	server := newRouteDriftServer(t)
	request := httptest.NewRequest(http.MethodGet, "http://casspeed.test/server/administration/logs?type=access&q=denied", nil)
	response := httptest.NewRecorder()
	server.handleAdminLogsPage(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("GET returned %d: %s", response.Code, response.Body.String())
	}
	for _, want := range []string{`href="/server/administration/logs?q=denied&amp;refresh=30&amp;type=access"`, "Auto-refresh: ON"} {
		if !strings.Contains(response.Body.String(), want) {
			t.Errorf("manual-refresh page is missing %q", want)
		}
	}
	if strings.Contains(response.Body.String(), `<meta http-equiv="refresh"`) {
		t.Fatal("auto-refresh meta tag rendered while auto-refresh was off")
	}

	request = httptest.NewRequest(http.MethodGet, "http://casspeed.test/server/administration/logs?type=access&q=denied&refresh=30", nil)
	response = httptest.NewRecorder()
	server.handleAdminLogsPage(response, request)
	for _, want := range []string{`<meta http-equiv="refresh" content="30">`, `href="/server/administration/logs?q=denied&amp;type=access"`, "Auto-refresh: OFF"} {
		if !strings.Contains(response.Body.String(), want) {
			t.Errorf("auto-refresh page is missing %q", want)
		}
	}
	if metaIndex, headEnd := strings.Index(response.Body.String(), `<meta http-equiv="refresh"`), strings.Index(response.Body.String(), `</head>`); metaIndex < 0 || metaIndex > headEnd {
		t.Fatal("auto-refresh meta tag was not rendered in the document head")
	}
}

func TestAdminLogsSettingsPageRendersOnGet(t *testing.T) {
	server := newRouteDriftServer(t)
	request := httptest.NewRequest(http.MethodGet, "http://casspeed.test/server/administration/logs/settings", nil)
	response := httptest.NewRecorder()
	server.handleAdminLogsPage(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("GET returned %d: %s", response.Code, response.Body.String())
	}
	if !strings.Contains(response.Body.String(), `action="/server/administration/logs/settings"`) {
		t.Fatal("log settings page did not render its POST form")
	}
}

func TestAdminLogsPageErrorsUseSharedLocalizedShell(t *testing.T) {
	server := newRouteDriftServer(t)
	request := httptest.NewRequest(http.MethodPut, "http://casspeed.test/server/administration/logs", nil)
	request = request.WithContext(contextWithLanguage(request, "fr"))
	response := httptest.NewRecorder()
	server.handleAdminLogsPage(response, request)
	if response.Code != http.StatusMethodNotAllowed {
		t.Fatalf("PUT returned %d: %s", response.Code, response.Body.String())
	}
	if !strings.Contains(response.Body.String(), `lang="fr"`) || !strings.Contains(response.Body.String(), `role="alert"`) {
		t.Fatal("method error did not render in the localized shared page shell")
	}
}

func TestSecurityPolicyAdminSavePersistsToCurrentConfigOwner(t *testing.T) {
	server := newRouteDriftServer(t)
	path := "/server/administration/security/policy"
	get := httptest.NewRequest(http.MethodGet, "http://casspeed.test"+path, nil)
	get = get.WithContext(contextWithLanguage(get, "en"))
	getResponse := httptest.NewRecorder()
	server.handleAdminSecurityPolicyPage(getResponse, get)
	if getResponse.Code != http.StatusOK {
		t.Fatalf("GET returned %d: %s", getResponse.Code, getResponse.Body.String())
	}
	const marker = `name="csrf_token" value="`
	start := strings.Index(getResponse.Body.String(), marker)
	if start < 0 {
		t.Fatal("policy editor omitted its CSRF token")
	}
	start += len(marker)
	end := strings.IndexByte(getResponse.Body.String()[start:], '"')
	if end < 0 {
		t.Fatal("policy editor CSRF token is unterminated")
	}
	token := getResponse.Body.String()[start : start+end]
	values := url.Values{"csrf_token": {token}, "content": {"## Revised policy\n\nReport safely."}}
	post := httptest.NewRequest(http.MethodPost, "http://casspeed.test"+path, strings.NewReader(values.Encode()))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post.Header.Set("Origin", "http://casspeed.test")
	for _, cookie := range getResponse.Result().Cookies() {
		post.AddCookie(cookie)
	}
	postResponse := httptest.NewRecorder()
	server.handleAdminSecurityPolicyPage(postResponse, post)
	if postResponse.Code != http.StatusOK {
		t.Fatalf("POST returned %d: %s", postResponse.Code, postResponse.Body.String())
	}
	area, err := os.ReadFile(server.ConfigPath)
	if err != nil {
		t.Fatalf("read server config: %v", err)
	}
	if !strings.Contains(string(area), "Revised policy") {
		t.Fatalf("saved server config does not contain the policy: %s", area)
	}
	resetValues := url.Values{"csrf_token": {token}}
	reset := httptest.NewRequest(http.MethodPost, "http://casspeed.test"+path+"/reset", strings.NewReader(resetValues.Encode()))
	reset.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reset.Header.Set("Origin", "http://casspeed.test")
	for _, cookie := range getResponse.Result().Cookies() {
		reset.AddCookie(cookie)
	}
	resetResponse := httptest.NewRecorder()
	server.handleAdminSecurityPolicyPage(resetResponse, reset)
	if resetResponse.Code != http.StatusOK || !strings.Contains(resetResponse.Body.String(), "Security policy reset to the built-in default.") {
		t.Fatalf("reset POST returned %d: %s", resetResponse.Code, resetResponse.Body.String())
	}
	if strings.TrimSpace(server.Config.Server.Pages.SecurityPolicy) != "" || !strings.Contains(resetResponse.Body.String(), `action="`+path+`/reset"`) {
		t.Fatal("policy reset did not clear the override or retain the canonical reset action")
	}
}
