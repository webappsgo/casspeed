package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/casapps/casspeed/src/config"
)

func TestConfiguredTrackingProviders(t *testing.T) {
	tests := []struct {
		name       string
		config     config.TrackingConfig
		want, body bool
	}{
		{"disabled", config.TrackingConfig{Type: "none"}, false, false},
		{"google ga4", config.TrackingConfig{Type: "google", ID: "G-ABC123"}, true, true},
		{"matomo", config.TrackingConfig{Type: "matomo", ID: "1", URL: "https://metrics.example"}, true, true},
		{"owa", config.TrackingConfig{Type: "owa", ID: "site", URL: "https://metrics.example"}, true, true},
		{"fathom", config.TrackingConfig{Type: "fathom", ID: "site"}, true, false},
		{"plausible", config.TrackingConfig{Type: "plausible", ID: "example.org"}, true, false},
		{"umami", config.TrackingConfig{Type: "umami", ID: "12345678-1234-1234-1234-123456789abc", URL: "https://metrics.example"}, true, false},
		{"simple", config.TrackingConfig{Type: "simple"}, true, false},
		{"cloudflare", config.TrackingConfig{Type: "cloudflare", ID: "token"}, true, false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := configuredTracking(test.config)
			if (got.tags != "") != test.want {
				t.Fatalf("provider markup presence = %t, want %t", got.tags != "", test.want)
			}
			if (got.body != "") != test.body {
				t.Fatalf("same-origin script presence = %t, want %t", got.body != "", test.body)
			}
			if got.body != "" && strings.Contains(got.body, "</script>") {
				t.Fatal("generated JavaScript contains a closing script tag")
			}
		})
	}
}

func TestTrackingNoscriptFollowsToastRegionInBodyChrome(t *testing.T) {
	baseTemplate, err := templateFS.ReadFile("template/layout/base.tmpl")
	if err != nil {
		t.Fatal(err)
	}
	publicLayout, err := templateFS.ReadFile("template/layout/public.tmpl")
	if err != nil {
		t.Fatal(err)
	}
	base := string(baseTemplate)
	toast := strings.Index(base, `{{template "toast" .}}`)
	noscript := strings.Index(base, `{{.TrackingNoscript}}`)
	dialog := strings.Index(base, `{{template "confirm_dialog" .}}`)
	body := strings.Index(base, `{{template "body" .}}`)
	if body < 0 || toast < 0 || noscript < 0 || dialog < 0 || body > toast || toast > noscript || noscript > dialog {
		t.Fatalf("tracking noscript is outside the required body-chrome position: body=%d toast=%d noscript=%d dialog=%d", body, toast, noscript, dialog)
	}
	if !strings.Contains(string(publicLayout), `{{template "public/footer" .}}`) {
		t.Fatal("public page body does not render its footer before the shared tracking noscript")
	}
	if strings.Count(base, `{{.TrackingNoscript}}`) != 1 {
		t.Fatal("shared page template must render the tracking noscript once")
	}
}

func TestTrackingRequiresAnalyticsConsentAndAvoidsOverlayNetworks(t *testing.T) {
	cfg := config.Default()
	cfg.Server.Tracking = config.TrackingConfig{Type: "google", ID: "G-ABC123"}
	s := &Server{Config: cfg}
	r := httptest.NewRequest("GET", "https://example.org/", nil)
	if s.trackingAllowed(r) {
		t.Fatal("tracking allowed without consent")
	}
	r.AddCookie(&http.Cookie{Name: "cookie_consent", Value: `%7B%22analytics%22%3Atrue%2C%22timestamp%22%3A1%7D`})
	if !s.trackingAllowed(r) {
		t.Fatal("tracking not allowed after analytics consent")
	}
	r.Host = "example.onion"
	if s.trackingAllowed(r) {
		t.Fatal("tracking allowed on onion host")
	}
	r.Host = "example.i2p"
	if s.trackingAllowed(r) {
		t.Fatal("tracking allowed on I2P host")
	}
}

func TestTrackingMarkupAndScriptRouteAreFirstPartyAndConsentGated(t *testing.T) {
	cfg := config.Default()
	cfg.Server.Tracking = config.TrackingConfig{Type: "google", ID: "G-ABC123"}
	cfg.Server.Privacy.Cookies.Analytics.Enabled = true
	s := &Server{Config: cfg}
	request := httptest.NewRequest(http.MethodGet, "https://example.org/", nil)
	request.AddCookie(&http.Cookie{Name: "cookie_consent", Value: `%7B%22analytics%22%3Atrue%2C%22timestamp%22%3A1%7D`})
	markup := string(s.trackingPageMarkup(request))
	if !strings.Contains(markup, `src="/server/tracking.js"`) || !strings.Contains(markup, `https://www.googletagmanager.com/gtag/js`) {
		t.Fatalf("consented tracking markup is incomplete: %s", markup)
	}
	if strings.Contains(markup, "gtag('config'") {
		t.Fatal("provider initialization must not be emitted as executable inline page code")
	}
	page := httptest.NewRecorder()
	pageRequest := httptest.NewRequest(http.MethodGet, "https://example.org/", nil)
	pageRequest.AddCookie(&http.Cookie{Name: "cookie_consent", Value: `%7B%22analytics%22%3Atrue%2C%22timestamp%22%3A1%7D`})
	securityHeaders(s)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})).ServeHTTP(page, pageRequest)
	policy := page.Header().Get("Content-Security-Policy")
	if !strings.Contains(policy, "script-src 'self' https://www.googletagmanager.com") || strings.Contains(policy, "script-src 'self' 'unsafe-inline'") {
		t.Fatalf("tracking must retain the strict script policy with only the provider host added: %s", policy)
	}

	denied := httptest.NewRecorder()
	s.trackingScriptHandler(denied, httptest.NewRequest(http.MethodGet, "https://example.org/server/tracking.js", nil))
	if denied.Code != http.StatusNotFound {
		t.Fatalf("tracking script without consent status = %d, want %d", denied.Code, http.StatusNotFound)
	}

	allowedRequest := httptest.NewRequest(http.MethodGet, "https://example.org/server/tracking.js", nil)
	allowedRequest.AddCookie(&http.Cookie{Name: "cookie_consent", Value: `%7B%22analytics%22%3Atrue%2C%22timestamp%22%3A1%7D`})
	allowed := httptest.NewRecorder()
	s.trackingScriptHandler(allowed, allowedRequest)
	if allowed.Code != http.StatusOK || allowed.Header().Get("Content-Type") != "application/javascript; charset=utf-8" || !strings.Contains(allowed.Header().Get("Cache-Control"), "no-store") {
		t.Fatalf("consented script response status=%d content-type=%q cache-control=%q", allowed.Code, allowed.Header().Get("Content-Type"), allowed.Header().Get("Cache-Control"))
	}
	if !strings.Contains(allowed.Body.String(), "gtag('config'") {
		t.Fatal("same-origin script response is missing provider initialization")
	}
}

func TestAPIVersionMiddlewareMapsConfiguredPrefix(t *testing.T) {
	cfg := config.Default()
	cfg.Server.APIVersion = "v2"
	s := &Server{Config: cfg}
	handler := s.apiVersionMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/resource" {
			t.Errorf("internal path = %q", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"user_content":"/api/v1/resource"}`))
	}))
	request := httptest.NewRequest("GET", "/api/v2/resource", nil)
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("v2 response status = %d", recorder.Code)
	}
	if got := recorder.Body.String(); !strings.Contains(got, `"user_content":"/api/v1/resource"`) {
		t.Fatalf("API middleware changed arbitrary response content: %s", got)
	}
	wrongVersion := httptest.NewRecorder()
	handler.ServeHTTP(wrongVersion, httptest.NewRequest("GET", "/api/v1/resource", nil))
	if wrongVersion.Code != http.StatusNotFound {
		t.Fatalf("unconfigured version status = %d, want 404", wrongVersion.Code)
	}
}
