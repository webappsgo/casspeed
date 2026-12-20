package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/casapps/casspeed/src/config"
)

func TestFrontendNegotiationUsesAPIForExplicitJSON(t *testing.T) {
	server := &Server{Config: config.Default()}
	handler := server.frontendNegotiationMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(r.URL.Path))
	}))
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.Header.Set("Accept", "application/json")
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Body.String() != "/api/v1" {
		t.Fatalf("JSON request path = %q, want /api/v1", recorder.Body.String())
	}
}

func TestFrontendNegotiationKeepsNotificationPollingOnCookieRoute(t *testing.T) {
	server := &Server{Config: config.Default()}
	called := false
	handler := server.frontendNegotiationMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		if r.URL.Path != "/users/notifications" {
			t.Errorf("notification poll path = %q, want cookie-authenticated page route", r.URL.Path)
		}
		if _, err := r.Cookie("user_session"); err != nil {
			t.Errorf("notification poll lost user session cookie: %v", err)
		}
		w.WriteHeader(http.StatusOK)
	}))
	request := httptest.NewRequest(http.MethodGet, "/users/notifications?limit=5", nil)
	request.Header.Set("Accept", "application/json")
	request.AddCookie(&http.Cookie{Name: "user_session", Value: "test-session"})
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK || !called {
		t.Fatalf("cookie notification poll = status %d, next handler called %t", recorder.Code, called)
	}
}

func TestOwnerTokenPreferencePageRejectsJSONNegotiation(t *testing.T) {
	server := &Server{Config: config.Default()}
	called := false
	handler := server.frontendNegotiationMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	}))
	request := httptest.NewRequest(http.MethodGet, "/server/preferences/tokens", nil)
	request.Header.Set("Accept", "application/json")
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusNotAcceptable || called {
		t.Fatalf("owner-token JSON negotiation = status %d, next handler called %t", recorder.Code, called)
	}
}

func TestFrontendNegotiationConvertsHTTPToolsAndKeepsAdminHTML(t *testing.T) {
	server := &Server{Config: config.Default()}
	called := ""
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = r.URL.Path
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte("<html><body><h1>Home</h1><p>Readable page</p></body></html>"))
	})
	handler := server.frontendNegotiationMiddleware(next)
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.Header.Set("User-Agent", "curl/8.0")
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Header().Get("Content-Type") != "text/plain; charset=utf-8" || !strings.Contains(recorder.Body.String(), "Readable page") {
		t.Fatalf("HTTP tool response = %q %q", recorder.Header().Get("Content-Type"), recorder.Body.String())
	}
	request = httptest.NewRequest(http.MethodGet, "/server/administration", nil)
	request.Header.Set("User-Agent", "curl/8.0")
	recorder = httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if called != "/server/administration" || !strings.HasPrefix(recorder.Header().Get("Content-Type"), "text/html") {
		t.Fatalf("admin request was negotiated: path=%q type=%q", called, recorder.Header().Get("Content-Type"))
	}
}

func TestFrontendNegotiationBuildsSeparateTextBrowserAdminHTML(t *testing.T) {
	server := &Server{Config: config.Default()}
	handler := server.frontendNegotiationMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<html><head><title>Admin Settings</title><script>bad()</script></head><body><main id="main-content"><h1>Admin Settings</h1><form method="post"><button>Save</button></form></main></body></html>`))
	}))
	request := httptest.NewRequest(http.MethodGet, "/server/administration/settings", nil)
	request.Header.Set("User-Agent", "Lynx/2.9.0")
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	body := recorder.Body.String()
	if recorder.Header().Get("Content-Type") != "text/html; charset=utf-8" || !strings.Contains(body, "Admin navigation") || !strings.Contains(body, "method=\"post\"") {
		t.Fatalf("text browser admin alternative missing structure: type=%q body=%q", recorder.Header().Get("Content-Type"), body)
	}
	if strings.Contains(body, "<script") || !strings.Contains(body, "Admin Settings") {
		t.Fatalf("text browser admin response retained scripts or lost page content: %s", body)
	}
}
