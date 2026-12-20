package server

import (
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/casapps/casspeed/src/config"
)

func TestExternalAuthPageUsesSharedPublicShell(t *testing.T) {
	server := &Server{Config: config.Default()}
	request := httptest.NewRequest("GET", "https://casspeed.test/server/auth/external/username", nil)
	response := httptest.NewRecorder()
	server.renderExternalAuthPage(response, request, 401, "Sign in", "Continue signing in.", "external-login", "Account", `<form method="post"><input type="hidden" name="csrf_token" value="token"><button type="submit">Continue</button></form>`)
	body := response.Body.String()
	if response.Code != 401 {
		t.Fatalf("status = %d, want 401", response.Code)
	}
	for _, expected := range []string{`class="site-header"`, `<main id="main-content"`, `<h1 class="page-title">Sign in</h1>`, `class="section-card"`, `name="csrf_token"`, `class="site-footer"`} {
		if !strings.Contains(body, expected) {
			t.Errorf("response missing %q", expected)
		}
	}
	if strings.Count(body, `<main id="main-content"`) != 1 || strings.Count(body, `<h1 class="page-title">`) != 1 {
		t.Fatalf("response does not contain exactly one shared main and page title")
	}
	if response.Header().Get("Cache-Control") != "no-store" || !strings.Contains(response.Header().Get("X-Robots-Tag"), "noindex") {
		t.Fatalf("private auth page headers = %v", response.Header())
	}
}

func TestExternalAuthFailuresPreserveLocalizedPageAndAPIContracts(t *testing.T) {
	server := &Server{Config: config.Default()}
	pageRequest := httptest.NewRequest("GET", "https://casspeed.test/server/auth/external/callback", nil)
	pageRequest = pageRequest.WithContext(contextWithLanguage(pageRequest, "fr"))
	pageResponse := httptest.NewRecorder()
	server.renderExternalAuthFailure(pageResponse, pageRequest, 403, false)
	if pageResponse.Code != 403 || !strings.Contains(pageResponse.Body.String(), `lang="fr"`) || !strings.Contains(pageResponse.Body.String(), `role="alert"`) {
		t.Fatalf("localized browser failure = %d: %s", pageResponse.Code, pageResponse.Body.String())
	}

	apiRequest := httptest.NewRequest("POST", "https://casspeed.test/api/v1/server/auth/external/oidc", nil)
	apiRequest = apiRequest.WithContext(contextWithLanguage(apiRequest, "fr"))
	apiResponse := httptest.NewRecorder()
	server.renderExternalAuthFailure(apiResponse, apiRequest, 503, true)
	if apiResponse.Code != 503 || !strings.Contains(apiResponse.Header().Get("Content-Type"), "application/json") || !strings.Contains(apiResponse.Body.String(), `"ok":false`) {
		t.Fatalf("localized API failure = %d: %s", apiResponse.Code, apiResponse.Body.String())
	}
}
