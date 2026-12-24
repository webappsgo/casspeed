package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/casapps/casspeed/src/common/i18n"
	"github.com/casapps/casspeed/src/mode"
	"github.com/go-chi/chi/v5"
)

func TestDebugHandlersReturnSanitizedDiagnostics(t *testing.T) {
	s := minimalServer()
	s.Mode = &mode.State{Mode: mode.AppModeProduction, Debug: true}
	s.Router = chi.NewRouter()
	s.Router.Get("/health", s.handleHealth)

	tests := []struct {
		name        string
		handler     http.HandlerFunc
		status      int
		contentType string
		contains    string
	}{
		{"config", s.handleDebugConfig, http.StatusOK, "application/json", `"debug": true`},
		{"routes", s.handleDebugRoutes, http.StatusOK, "application/json", `"route": "/health"`},
		{"memory", s.handleDebugMemory, http.StatusOK, "application/json", `"goroutines"`},
		{"goroutines", s.handleDebugGoroutines, http.StatusOK, "text/plain; charset=utf-8", "goroutine"},
		{"cache", s.handleDebugCache, http.StatusOK, "application/json", `"enabled": false`},
		{"database", s.handleDebugDB, http.StatusOK, "application/json", "store does not expose db stats"},
		{"scheduler", s.handleDebugScheduler, http.StatusServiceUnavailable, "application/json", "Scheduler is unavailable"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			request := httptest.NewRequest(http.MethodGet, "/debug/"+test.name, nil)
			test.handler(recorder, request)
			if recorder.Code != test.status {
				t.Fatalf("status = %d, want %d: %s", recorder.Code, test.status, recorder.Body.String())
			}
			if got := recorder.Header().Get("Content-Type"); got != test.contentType {
				t.Errorf("Content-Type = %q, want %q", got, test.contentType)
			}
			wantContains := test.contains
			if test.name == "scheduler" {
				wantContains = localizedHTTPMessage(request, test.status)
			}
			if !strings.Contains(recorder.Body.String(), wantContains) {
				t.Errorf("response does not contain %q: %s", wantContains, recorder.Body.String())
			}
			if strings.HasSuffix(test.contentType, "json") && !json.Valid(recorder.Body.Bytes()) {
				t.Errorf("response is not valid JSON: %s", recorder.Body.String())
			}
		})
	}
}

func TestDebugRouteRegistrationRequiresDebugMode(t *testing.T) {
	for _, debug := range []bool{false, true} {
		t.Run(map[bool]string{false: "disabled", true: "enabled"}[debug], func(t *testing.T) {
			cfg := minimalServer()
			cfg.Mode = &mode.State{Mode: mode.AppModeProduction, Debug: debug}
			router := chi.NewRouter()
			cfg.registerDebugRoutes(router)
			response := httptest.NewRecorder()
			router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/debug/config", nil))
			want := http.StatusNotFound
			if debug {
				want = http.StatusUnauthorized
			}
			if response.Code != want {
				t.Fatalf("debug=%t status = %d, want %d", debug, response.Code, want)
			}
		})
	}
}

func TestDebugComponentGalleryUsesRequestLanguageAndThemeMetadata(t *testing.T) {
	s := minimalServer()
	request := httptest.NewRequest(http.MethodGet, "/debug/components", nil)
	request.AddCookie(&http.Cookie{Name: "lang", Value: "ar"})
	request.AddCookie(&http.Cookie{Name: "theme", Value: "light"})
	response := httptest.NewRecorder()
	s.handleDebugComponents(response, request)
	body := response.Body.String()
	if !strings.Contains(body, `<html lang="ar" dir="rtl" data-theme="light">`) {
		t.Fatalf("gallery document metadata does not match preferences: %s", body[:min(len(body), 500)])
	}
	catalog, err := i18n.Resolve("ar")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(body, `class="speed-test"`) || !strings.Contains(body, catalog.T("home.title", nil)) || strings.Contains(body, "Test Your Speed") {
		t.Error("component gallery must include the localized speed-test component sample")
	}

	autoRequest := httptest.NewRequest(http.MethodGet, "/debug/components", nil)
	autoRequest.AddCookie(&http.Cookie{Name: "theme", Value: "auto"})
	autoResponse := httptest.NewRecorder()
	s.handleDebugComponents(autoResponse, autoRequest)
	if !strings.Contains(autoResponse.Body.String(), `<html lang="en" dir="ltr" >`) {
		t.Fatal("auto theme must leave data-theme unset so CSS follows the system preference")
	}
}
