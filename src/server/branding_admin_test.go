package server

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/casapps/casspeed/src/admin"
	"github.com/casapps/casspeed/src/config"
)

func TestBrandingAdminAPIReadsAndPersistsBrandingAndSEO(t *testing.T) {
	s := minimalServer()
	s.Config = config.Default()
	s.AdminHandler = admin.NewHandler(nil)
	s.AdminHandler.ConfigureChrome(nil, nil)
	s.ConfigPath = filepath.Join(t.TempDir(), "server.yml")
	s.DataDir = t.TempDir()
	get := httptest.NewRecorder()
	s.handleBrandingAdminAPI(get, httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/branding", nil))
	if get.Code != http.StatusOK || !strings.Contains(get.Body.String(), "branding") || !strings.Contains(get.Body.String(), "seo") {
		t.Fatalf("branding GET returned %d: %s", get.Code, get.Body.String())
	}
	patch := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/branding", strings.NewReader(`{"branding":{"title":"Test Service","tagline":"API tagline"},"seo":{"author":"Test Org","keywords":["speed","network"],"canonical":"https://example.test"}}`))
	patch.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	s.handleBrandingAdminAPI(response, patch)
	if response.Code != http.StatusOK {
		t.Fatalf("branding PATCH returned %d: %s", response.Code, response.Body.String())
	}
	if s.Config.Server.Branding.Title != "Test Service" || s.Config.Server.Branding.Tagline != "API tagline" || s.Config.Server.SEO.Author != "Test Org" || len(s.Config.Server.SEO.Keywords) != 2 {
		t.Fatal("branding PATCH was not applied")
	}
	if _, err := config.Load(s.ConfigPath); err != nil {
		t.Fatalf("saved branding config could not be loaded: %v", err)
	}
	clearTagline := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/branding", strings.NewReader(`{"branding":{"tagline":""}}`))
	clearTagline.Header.Set("Content-Type", "application/json")
	cleared := httptest.NewRecorder()
	s.handleBrandingAdminAPI(cleared, clearTagline)
	if cleared.Code != http.StatusOK || s.Config.Server.Branding.Tagline != "" {
		t.Fatalf("explicit empty tagline was not saved: %d %s", cleared.Code, cleared.Body.String())
	}
}

func TestBrandingAPIPatchRejectsUnknownKeysAndKeepsDataURIsInline(t *testing.T) {
	s := minimalServer()
	s.Config = config.Default()
	s.Config.Server.Branding.Tagline = "Keep this tagline"
	s.ConfigPath = filepath.Join(t.TempDir(), "server.yml")
	s.DataDir = t.TempDir()
	unknown := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/branding", strings.NewReader(`{"branding":{"theme":"light"}}`))
	unknown.Header.Set("Content-Type", "application/json")
	unknownResponse := httptest.NewRecorder()
	s.handleBrandingAdminAPI(unknownResponse, unknown)
	if unknownResponse.Code != http.StatusBadRequest {
		t.Fatalf("unknown branding field status=%d, body=%s", unknownResponse.Code, unknownResponse.Body.String())
	}
	invalid := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/branding", strings.NewReader(`{"branding":{"title":null}}`))
	invalid.Header.Set("Content-Type", "application/json")
	invalidResponse := httptest.NewRecorder()
	s.handleBrandingAdminAPI(invalidResponse, invalid)
	if invalidResponse.Code != http.StatusUnprocessableEntity {
		t.Fatalf("null branding value status=%d, body=%s", invalidResponse.Code, invalidResponse.Body.String())
	}
	dataURI := "data:image/png;base64," + base64.StdEncoding.EncodeToString([]byte("image bytes"))
	patch := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/branding", strings.NewReader(`{"branding":{"logo":"`+dataURI+`"}}`))
	patch.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	s.handleBrandingAdminAPI(response, patch)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), dataURI) || s.Config.Server.Branding.Tagline != "Keep this tagline" || s.Config.Server.Branding.Logo != dataURI {
		t.Fatalf("partial data URI patch response=%d tagline=%q body=%s", response.Code, s.Config.Server.Branding.Tagline, response.Body.String())
	}
	if _, err := os.Stat(filepath.Join(s.DataDir, "assets")); !os.IsNotExist(err) {
		t.Fatalf("data URI unexpectedly created an asset directory: %v", err)
	}
}

func TestBrandingAPIPatchRejectsOversizedDataURI(t *testing.T) {
	s := minimalServer()
	s.Config = config.Default()
	s.ConfigPath = filepath.Join(t.TempDir(), "server.yml")
	s.DataDir = t.TempDir()
	dataURI := "data:image/png;base64," + base64.StdEncoding.EncodeToString(make([]byte, 256<<10+1))
	patch := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/branding", strings.NewReader(`{"branding":{"logo":"`+dataURI+`"}}`))
	patch.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	s.handleBrandingAdminAPI(response, patch)
	if response.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized data URI status=%d, body=%s", response.Code, response.Body.String())
	}
}

func TestBrandingPageUsesDocumentedUploadFieldNames(t *testing.T) {
	s := minimalServer()
	s.Config = config.Default()
	s.AdminHandler = admin.NewHandler(nil)
	s.AdminHandler.ConfigureChrome(nil, nil)
	response := httptest.NewRecorder()
	s.handleBrandingAdminPage(response, httptest.NewRequest(http.MethodGet, "http://example.test/server/administration/branding", nil))
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `name="logo_file"`) || !strings.Contains(response.Body.String(), `name="favicon_file"`) || !strings.Contains(response.Body.String(), `name="og_image_file"`) || strings.Contains(response.Body.String(), `name="logo_upload"`) || strings.Contains(response.Body.String(), `name="favicon_upload"`) {
		t.Fatalf("branding upload fields do not match the API contract: %d %s", response.Code, response.Body.String())
	}
}

func TestBrandingAdminUsesValidColorInputAndLocalizedLabels(t *testing.T) {
	s := minimalServer()
	s.Config = config.Default()
	s.AdminHandler = admin.NewHandler(nil)
	s.AdminHandler.ConfigureChrome(nil, nil)
	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "http://example.test/server/administration/branding", nil)
	request = request.WithContext(contextWithLanguage(request, "fr"))
	s.handleBrandingAdminPage(response, request)
	body := response.Body.String()
	if !strings.Contains(body, `type="color" name="accent_color" value="#000000"`) || !strings.Contains(body, `name="builtin_palette" value="true" checked`) {
		t.Fatalf("unset accent color did not render a valid built-in palette selector: %s", body)
	}
	for _, expected := range []string{"Image de marque", "Utiliser la palette intégrée", "Enregistrer les modifications"} {
		if !strings.Contains(body, expected) {
			t.Errorf("French branding page is missing %q", expected)
		}
	}
}

func TestBrandingAdminRejectsInvalidSettings(t *testing.T) {
	s := minimalServer()
	s.Config = config.Default()
	s.ConfigPath = filepath.Join(t.TempDir(), "server.yml")
	if err := s.saveBranding(config.Branding{Title: "Bad", Theme: "neon"}, config.SEO{}); err == nil {
		t.Fatal("unsupported theme was accepted")
	}
	if err := s.saveBranding(config.Branding{Title: "Bad", Theme: "dark", AccentColor: "javascript:alert(1)"}, config.SEO{}); err == nil {
		t.Fatal("invalid accent color was accepted")
	}
}

func TestPublicPageRendersConfiguredSEOAndFailsClosedOnPrivateRoutes(t *testing.T) {
	s := minimalServer()
	s.Config.Server.Branding.Title = `Example <Service>`
	s.Config.Server.Branding.Tagline = "Private test service"
	s.Config.Server.Branding.Description = "Search description"
	s.Config.Server.SEO.TitleSeparator = " | "
	s.Config.Server.SEO.Keywords = []string{"speed", "network"}
	s.Config.Server.SEO.Author = "Example Org"
	s.Config.Server.SEO.Canonical = "https://canonical.example"
	s.Config.Server.SEO.OGImage = "https://canonical.example/social.png"
	s.Config.Server.SEO.MetaTags = map[string]string{"theme-color": "#ffffff", "robots": "index,follow", "bad tag": "ignored"}
	public := httptest.NewRecorder()
	s.handlePublicPage(public, httptest.NewRequest(http.MethodGet, "https://service.example/server/about", nil))
	for _, expected := range []string{`<title>Example &lt;Service&gt; | Private test service</title>`, `name="description" content="Search description"`, `name="keywords" content="speed, network"`, `name="author" content="Example Org"`, `href="https://canonical.example/server/about"`, `property="og:image" content="https://canonical.example/social.png"`, `name="theme-color" content="#ffffff"`, `application/ld+json`} {
		if !strings.Contains(public.Body.String(), expected) {
			t.Errorf("public SEO head missing %q", expected)
		}
	}
	if public.Header().Get("X-Robots-Tag") == "noindex, nofollow" || strings.Contains(public.Body.String(), `name="bad tag"`) {
		t.Fatal("public SEO indexability or custom meta validation was incorrect")
	}
	private := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "https://service.example/server/preferences", nil)
	page := publicPageTemplateData{Title: "Preferences", Lead: "Private", Sections: []renderedPageSection{}}
	if err := s.preparePageChrome(private, request, &page); err != nil {
		t.Fatal(err)
	}
	if !page.NoIndex || private.Header().Get("X-Robots-Tag") != "noindex, nofollow" {
		t.Fatal("private server page was not marked noindex")
	}
}
