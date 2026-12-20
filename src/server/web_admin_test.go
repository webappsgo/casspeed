package server

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/casapps/casspeed/src/common/i18n"
	"github.com/casapps/casspeed/src/config"
)

func TestWebAdminLabelsAndPagesAreLocalized(t *testing.T) {
	languages, err := i18n.Supported()
	if err != nil {
		t.Fatalf("load supported locales: %v", err)
	}
	for _, language := range languages {
		t.Run(language.Language, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "https://speed.example/server/administration/web", nil)
			request.Header.Set("Accept-Language", language.Language)
			labels := webAdminLabels(request)
			for key, value := range labels {
				if value == "" || strings.Contains(value, "web_admin.") {
					t.Errorf("label %q was not translated: %q", key, value)
				}
			}
			for _, section := range []string{"overview", "robots", "security", "well-known", "preview"} {
				title, description := webAdminPageTitle(request, section)
				if title == "" || description == "" || strings.Contains(title, "web_admin.") || strings.Contains(description, "web_admin.") {
					t.Errorf("page copy for section %q is untranslated: title=%q description=%q", section, title, description)
				}
			}
			server := minimalServer()
			for _, entry := range server.localizedWellKnownEntries(request) {
				if entry.Source == "" || entry.Source == "generated configuration" || strings.Contains(entry.Source, "web_admin.") {
					t.Errorf("well-known source was not localized: %#v", entry)
				}
			}
			for _, section := range []string{"overview", "robots", "security", "well-known"} {
				data := map[string]any{
					"Section": section, "Action": "/server/administration/web", "CSRF": "csrf",
					"Labels": labels, "RootHealthz": true, "CORS": "https://client.example",
					"Allow": "/", "Deny": "/private", "ReportURL": "https://example.test/report",
					"Expires": "1y", "Keyservers": "keys.openpgp.org", "Preview": "preview",
					"Entries": []wellKnownEntry{{Name: "security.txt", Path: "/.well-known/security.txt", Required: true, Enabled: true, Source: "generated configuration", MediaType: "text/plain"}},
				}
				rendered := executeTemplate(webAdminForm, data)
				if strings.Contains(rendered, "web_admin.") || strings.Contains(rendered, "<nil>") {
					t.Errorf("%s template contains an untranslated key or empty field: %s", section, rendered)
				}
			}
		})
	}
}

func TestRobotsSettingsValidationAndRendering(t *testing.T) {
	if err := validateRobotsConfig([]string{"/", "/api"}, []string{"/server/administration"}, "administration"); err != nil {
		t.Fatalf("valid robots rules rejected: %v", err)
	}
	for _, denied := range [][]string{{"//evil.test"}, {"/private"}} {
		if err := validateRobotsConfig([]string{"/"}, denied, "administration"); err == nil {
			t.Errorf("invalid or unsafe deny rules accepted: %#v", denied)
		}
	}
	s := minimalServer()
	s.Config.Web.Robots = config.WebRobotsConfig{Allow: []string{"/", "/api"}, Deny: []string{"/private"}}
	request := httptest.NewRequest(http.MethodGet, "https://speed.example/robots.txt", nil)
	body := renderRobotsTxt(s, request)
	for _, expected := range []string{"Allow: /", "Allow: /api", "Disallow: /private", "Sitemap: https://speed.example/sitemap.xml"} {
		if !containsText(body, expected) {
			t.Errorf("robots.txt missing %q: %s", expected, body)
		}
	}
}

func TestWebSecuritySettingsValidation(t *testing.T) {
	if err := validateWebSecurity("https://github.com/example/project/security/advisories/new", "1y", []string{"keys.openpgp.org"}); err != nil {
		t.Fatalf("valid security.txt settings rejected: %v", err)
	}
	for _, tc := range []struct {
		report, expires string
		keys            []string
	}{
		{report: "http://example.test/report", expires: "1y", keys: []string{"keys.openpgp.org"}},
		{report: "https://example.test/report", expires: "forever", keys: []string{"keys.openpgp.org"}},
		{report: "https://example.test/report", expires: "1y", keys: []string{"keys.openpgp.org/path"}},
	} {
		if err := validateWebSecurity(tc.report, tc.expires, tc.keys); err == nil {
			t.Errorf("invalid security.txt settings accepted: %#v", tc)
		}
	}
}

func TestSitemapIncludesOnlyPathsAllowedByRobots(t *testing.T) {
	s := minimalServer()
	s.Config.Web.Robots = config.WebRobotsConfig{Allow: []string{"/"}, Deny: []string{"/server/about", "/server/docs"}}
	response := httptest.NewRecorder()
	s.handleSitemap(response, httptest.NewRequest(http.MethodGet, "https://speed.example/sitemap.xml", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("sitemap returned %d: %s", response.Code, response.Body.String())
	}
	for _, forbidden := range []string{"https://speed.example/server/about", "https://speed.example/server/docs/swagger", "https://speed.example/server/contact"} {
		if strings.Contains(response.Body.String(), forbidden) {
			t.Errorf("sitemap contains disallowed or excluded path %q", forbidden)
		}
	}
	if !strings.Contains(response.Body.String(), "https://speed.example/") {
		t.Error("sitemap lost the allowed homepage")
	}
}

func TestSitemapUsesRegisteredPublicPagePriorities(t *testing.T) {
	server := minimalServer()
	request := httptest.NewRequest(http.MethodGet, "https://speed.example/sitemap.xml", nil)
	response := httptest.NewRecorder()
	server.handleSitemap(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("sitemap returned %d: %s", response.Code, response.Body.String())
	}

	for _, page := range server.PageRegistry() {
		if page.SitemapPriority <= 0 || (page.Enabled != nil && !page.Enabled(server)) {
			continue
		}
		loc := BuildURL(request, page.Path)
		if !strings.Contains(response.Body.String(), "<loc>"+loc+"</loc>") {
			t.Errorf("registered sitemap page %q is missing", page.Path)
		}
		priority := fmt.Sprintf("<priority>%v</priority>", page.SitemapPriority)
		if !strings.Contains(response.Body.String(), priority) {
			t.Errorf("registered sitemap page %q has no priority %s", page.Path, priority)
		}
	}
	if strings.Contains(response.Body.String(), "https://speed.example/server/preferences") {
		t.Error("sitemap contains the cookie preference page")
	}
	if server.publicSEORoute("/server/preferences") {
		t.Error("cookie preference page is marked indexable")
	}
}

func TestAdminWellKnownAPIReturnsMetadataAndRejectsWrites(t *testing.T) {
	s := minimalServer()
	s.ConfigPath = filepath.Join(t.TempDir(), "server.yml")
	initialReportURL := s.Config.Web.Security.ReportURL
	initialSecurityExpires := s.Config.Web.Security.Expires
	initialSecurityEmail := s.Config.Server.Contact.Security.Email
	path := "/api/v1/server/administration/web/well-known"
	get := httptest.NewRecorder()
	s.handleAdminWebAPI(get, httptest.NewRequest(http.MethodGet, path, nil))
	if get.Code != http.StatusOK || !strings.Contains(get.Body.String(), `"entries"`) || strings.Contains(get.Body.String(), `"security"`) || strings.Contains(get.Body.String(), `"llms"`) {
		t.Fatalf("GET did not return read-only well-known metadata: %d %s", get.Code, get.Body.String())
	}
	patch := httptest.NewRecorder()
	s.handleAdminWebAPI(patch, httptest.NewRequest(http.MethodPatch, path, bytes.NewBufferString(`{"contact":["https://security.example/report"]}`)))
	if patch.Code != http.StatusMethodNotAllowed {
		t.Fatalf("well-known PATCH should be rejected: %d %s", patch.Code, patch.Body.String())
	}
	if s.Config.Web.Security.ReportURL != initialReportURL || s.Config.Web.Security.Expires != initialSecurityExpires || s.Config.Server.Contact.Security.Email != initialSecurityEmail {
		t.Fatalf("read-only well-known endpoint changed security inputs: security=%+v email=%q", s.Config.Web.Security, s.Config.Server.Contact.Security.Email)
	}
}

func TestAdminWebSettingsAPIsAndPreviews(t *testing.T) {
	s := minimalServer()
	s.ConfigPath = filepath.Join(t.TempDir(), "server.yml")
	base := "/api/v1/server/administration/web"
	call := func(method, path, body string) *httptest.ResponseRecorder {
		t.Helper()
		w := httptest.NewRecorder()
		s.handleAdminWebAPI(w, httptest.NewRequest(method, path, strings.NewReader(body)))
		return w
	}
	if response := call(http.MethodGet, base, ""); response.Code != http.StatusOK {
		t.Fatalf("web settings GET = %d, %s", response.Code, response.Body)
	}
	if response := call(http.MethodPatch, base, `{"cors":"https://portal.example.test"}`); response.Code != http.StatusOK {
		t.Fatalf("web settings PATCH = %d, %s", response.Code, response.Body)
	}
	if s.Config.Web.CORS != "https://portal.example.test" {
		t.Fatalf("CORS setting = %q", s.Config.Web.CORS)
	}
	if response := call(http.MethodPatch, base, `{}`); response.Code != http.StatusBadRequest {
		t.Fatalf("empty web settings PATCH = %d", response.Code)
	}
	robotsPath := base + "/robots"
	if response := call(http.MethodGet, robotsPath, ""); response.Code != http.StatusOK {
		t.Fatalf("robots GET = %d, %s", response.Code, response.Body)
	}
	if response := call(http.MethodPatch, robotsPath, `{"allow":["/","/healthz"],"deny":["/server/administration"]}`); response.Code != http.StatusOK {
		t.Fatalf("robots PATCH = %d, %s", response.Code, response.Body)
	}
	if response := call(http.MethodPatch, robotsPath, `{"deny":["//evil.example"]}`); response.Code != http.StatusBadRequest {
		t.Fatalf("invalid robots PATCH = %d", response.Code)
	}
	securityPath := base + "/security"
	if response := call(http.MethodPatch, securityPath, `{"report_url":"https://security.example.test/report","expires":"1y","keyservers":["keys.openpgp.org"]}`); response.Code != http.StatusOK {
		t.Fatalf("security.txt PATCH = %d, %s", response.Code, response.Body)
	}
	if response := call(http.MethodPatch, securityPath, `{"expires":"forever"}`); response.Code != http.StatusBadRequest {
		t.Fatalf("invalid security.txt PATCH = %d", response.Code)
	}
	if response := call(http.MethodGet, base+"/robots/preview", ""); response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "Disallow: /server/administration") {
		t.Fatalf("robots preview = %d, %s", response.Code, response.Body)
	}
	if response := call(http.MethodGet, base+"/security/preview", ""); response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "Contact:") {
		t.Fatalf("security.txt preview = %d, %s", response.Code, response.Body)
	}
	if response := call(http.MethodGet, base+"/well-known/preview/security.txt", ""); response.Code != http.StatusOK {
		t.Fatalf("well-known preview = %d, %s", response.Code, response.Body)
	}
	if response := call(http.MethodGet, base+"/well-known/preview/unknown", ""); response.Code != http.StatusNotFound {
		t.Fatalf("unknown well-known preview = %d", response.Code)
	}
	if response := call(http.MethodPost, robotsPath, ""); response.Code != http.StatusMethodNotAllowed {
		t.Fatalf("unsupported robots method = %d", response.Code)
	}
}

func containsText(value, fragment string) bool {
	for i := 0; i+len(fragment) <= len(value); i++ {
		if value[i:i+len(fragment)] == fragment {
			return true
		}
	}
	return false
}
