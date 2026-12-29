package server

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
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

func TestDebugRoutesMatchDeclaredMethods(t *testing.T) {
	server := minimalServer()
	server.Mode = &mode.State{Mode: mode.AppModeProduction, Debug: true}
	operatorToken := "adm_" + strings.Repeat("a", 32)
	server.operatorTokenHash = sha256.Sum256([]byte(operatorToken))
	registry := &routeRegistry{apiBasePath: "/api/v1", adminPath: "administration"}
	root := chi.NewRouter()
	server.Router = newRouteRecorder(root, registry, "")
	server.routeRegistry = registry
	server.registerDebugRoutes(server.Router)

	getOnly := []string{
		"/debug/pprof", "/debug/pprof/heap", "/debug/pprof/goroutine", "/debug/pprof/allocs",
		"/debug/pprof/block", "/debug/pprof/mutex", "/debug/pprof/threadcreate", "/debug/pprof/cmdline",
		"/debug/pprof/profile", "/debug/pprof/trace", "/debug/vars", "/debug/config", "/debug/routes",
		"/debug/cache", "/debug/db", "/debug/scheduler", "/debug/memory", "/debug/goroutines",
		"/debug/error500", "/debug/components",
	}
	for _, path := range getOnly {
		route, ok := registry.Match(http.MethodGet, path)
		if !ok || !route.Internal {
			t.Errorf("GET %s is missing from internal route inventory: %#v, matched=%t", path, route, ok)
		}
		if _, ok := registry.Match(http.MethodPost, path); ok {
			t.Errorf("POST %s is unexpectedly registered", path)
		}
		request := httptest.NewRequest(http.MethodPost, path, nil)
		request.Header.Set("Authorization", "Bearer "+operatorToken)
		response := httptest.NewRecorder()
		root.ServeHTTP(response, request)
		if response.Code != http.StatusMethodNotAllowed {
			t.Errorf("POST %s status = %d, want %d", path, response.Code, http.StatusMethodNotAllowed)
		}
	}
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		if _, ok := registry.Match(method, "/debug/pprof/symbol"); !ok {
			t.Errorf("%s /debug/pprof/symbol is missing from route inventory", method)
		}
	}
}

func TestDebugProcessArgumentsAreNotExposed(t *testing.T) {
	originalArgs := os.Args
	os.Args = []string{"casspeed", "debug-credential-marker"}
	defer func() { os.Args = originalArgs }()

	server := minimalServer()
	commandResponse := httptest.NewRecorder()
	server.handleDebugCmdline(commandResponse, httptest.NewRequest(http.MethodGet, "/debug/pprof/cmdline", nil))
	if commandResponse.Body.String() != "casspeed" {
		t.Fatalf("sanitized cmdline response = %q, want executable name only", commandResponse.Body.String())
	}

	varsResponse := httptest.NewRecorder()
	server.handleDebugVars(varsResponse, httptest.NewRequest(http.MethodGet, "/debug/vars", nil))
	if !json.Valid(varsResponse.Body.Bytes()) {
		t.Fatalf("debug vars response is invalid JSON: %s", varsResponse.Body.String())
	}
	if strings.Contains(varsResponse.Body.String(), "debug-credential-marker") || strings.Contains(varsResponse.Body.String(), `"cmdline"`) {
		t.Fatalf("debug vars exposed process arguments: %s", varsResponse.Body.String())
	}
}

type failFirstWriteResponseWriter struct {
	header    http.Header
	status    int
	body      strings.Builder
	failFirst bool
}

func (w *failFirstWriteResponseWriter) Header() http.Header {
	if w.header == nil {
		w.header = make(http.Header)
	}
	return w.header
}

func (w *failFirstWriteResponseWriter) WriteHeader(status int) {
	w.status = status
}

func (w *failFirstWriteResponseWriter) Write(body []byte) (int, error) {
	if w.failFirst {
		w.failFirst = false
		return 0, errors.New("response write failed")
	}
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.body.Write(body)
}

func TestDebugVarsWriteFailureUsesRequestLanguage(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "/debug/vars?lang=es", nil)
	request = request.WithContext(contextWithLanguage(request, "es"))
	response := &failFirstWriteResponseWriter{failFirst: true}
	minimalServer().handleDebugVars(response, request)

	catalog, err := i18n.Resolve("es")
	if err != nil {
		t.Fatal(err)
	}
	want := catalog.T("errors.http_500_message", nil)
	var payload map[string]string
	if err := json.Unmarshal([]byte(response.body.String()), &payload); err != nil {
		t.Fatalf("debug vars write failure response is not JSON: %s", response.body.String())
	}
	if response.status != http.StatusInternalServerError || payload["error"] != want {
		t.Fatalf("debug vars write failure = status %d, error %q; want localized %q", response.status, payload["error"], want)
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
	if strings.Contains(body, `<form class="theme-toggle-form">`) {
		t.Fatal("debug theme-toggle sample must not render a form without an action")
	}

	autoRequest := httptest.NewRequest(http.MethodGet, "/debug/components", nil)
	autoRequest.AddCookie(&http.Cookie{Name: "theme", Value: "auto"})
	autoResponse := httptest.NewRecorder()
	s.handleDebugComponents(autoResponse, autoRequest)
	if !strings.Contains(autoResponse.Body.String(), `<html lang="en" dir="ltr" >`) {
		t.Fatal("auto theme must leave data-theme unset so CSS follows the system preference")
	}
}
