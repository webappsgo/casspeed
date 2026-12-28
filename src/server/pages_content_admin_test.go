package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
)

func TestPrivacyPageContentAPIReadsUpdatesAndRejectsInvalidInput(t *testing.T) {
	server := newRouteDriftServer(t)
	call := func(method, body string) *httptest.ResponseRecorder {
		t.Helper()
		request := httptest.NewRequest(method, "/server/administration/pages/privacy", strings.NewReader(body))
		if body != "" {
			request.Header.Set("Content-Type", "application/json")
		}
		response := httptest.NewRecorder()
		server.handlePrivacyPageContentAPI(response, request)
		return response
	}
	if response := call(http.MethodGet, ""); response.Code != http.StatusOK {
		t.Fatalf("privacy content GET = %d: %s", response.Code, response.Body.String())
	}
	if response := call(http.MethodPatch, `{"content":"Updated privacy terms"}`); response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "Updated privacy terms") {
		t.Fatalf("privacy content PATCH = %d: %s", response.Code, response.Body.String())
	}
	for _, body := range []string{`{`, `{"content":3}`, `{"content":"valid","extra":true}`} {
		if response := call(http.MethodPatch, body); response.Code != http.StatusBadRequest {
			t.Errorf("invalid privacy content %s returned %d", body, response.Code)
		}
	}
	if response := call(http.MethodDelete, ""); response.Code != http.StatusMethodNotAllowed || response.Header().Get("Allow") != "GET, PATCH" {
		t.Fatalf("unsupported privacy content method = %d Allow=%q", response.Code, response.Header().Get("Allow"))
	}
}

func TestAdminPagePreviewSanitizesAndValidatesMarkdown(t *testing.T) {
	server := minimalServer()
	call := func(page, body string) *httptest.ResponseRecorder {
		t.Helper()
		request := httptest.NewRequest(http.MethodPost, "/server/administration/pages/"+page+"/preview", strings.NewReader(body))
		routeContext := chi.NewRouteContext()
		routeContext.URLParams.Add("page", page)
		request = request.WithContext(context.WithValue(request.Context(), chi.RouteCtxKey, routeContext))
		response := httptest.NewRecorder()
		server.handleAdminPagePreviewAPI(response, request)
		return response
	}
	if response := call("privacy", `{"content":"# Privacy\n\n<script>alert(1)</script>"}`); response.Code != http.StatusOK || strings.Contains(response.Body.String(), "<script>") {
		t.Fatalf("preview failed to render safe Markdown: %d %s", response.Code, response.Body.String())
	}
	if response := call("unknown", `{"content":"text"}`); response.Code != http.StatusNotFound {
		t.Fatalf("unknown page preview returned %d", response.Code)
	}
	if response := call("about", `{`); response.Code != http.StatusBadRequest {
		t.Fatalf("malformed page preview returned %d", response.Code)
	}
}

func TestResetAdminPageContentPersistsKnownSections(t *testing.T) {
	server := newRouteDriftServer(t)
	server.Config.Server.Branding.Content.About = "Custom about"
	response := httptest.NewRecorder()
	server.resetAdminPageContent(response, httptest.NewRequest(http.MethodDelete, "/server/administration/pages/about", nil), "about")
	if response.Code != http.StatusOK || server.Config.Server.Branding.Content.About != "" {
		t.Fatalf("reset about = %d %s, content=%q", response.Code, response.Body.String(), server.Config.Server.Branding.Content.About)
	}
	missing := httptest.NewRecorder()
	server.resetAdminPageContent(missing, httptest.NewRequest(http.MethodDelete, "/server/administration/pages/unknown", nil), "unknown")
	if missing.Code != http.StatusNotFound {
		t.Fatalf("unknown content reset returned %d", missing.Code)
	}
}

func TestHelpAdminFormHasExplicitAction(t *testing.T) {
	var body strings.Builder
	err := helpAdminPageTemplate.Execute(&body, map[string]any{
		"Action": "/server/administration/pages/help", "CSRF": "csrf", "Loading": "Saving...",
		"Labels": map[string]string{"help_markdown": "Help", "preview_public_page": "Preview", "save_page_settings": "Save"},
	})
	if err != nil {
		t.Fatalf("render help admin form: %v", err)
	}
	if !strings.Contains(body.String(), `method="post" action="/server/administration/pages/help"`) {
		t.Fatalf("help admin form has no explicit action: %s", body.String())
	}
}
