package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/casapps/casspeed/src/config"
)

func TestLLMSDiscoveryDocumentAndMethods(t *testing.T) {
	s := minimalServer()
	s.Config.Server.Branding.Title = "CasSpeed"
	s.Config.Server.Branding.Description = "Private speed tests"
	request := httptest.NewRequest(http.MethodGet, "http://casspeed.example/.well-known/llms.txt", nil)
	response := httptest.NewRecorder()
	s.handleLLMS(response, request)
	body := response.Body.String()
	if response.Code != http.StatusOK || response.Header().Get("Content-Type") != "text/plain; charset=utf-8" {
		t.Fatalf("GET llms response = %d %q", response.Code, response.Header().Get("Content-Type"))
	}
	for _, expected := range []string{"# CasSpeed", "> Private speed tests", "Base URL: http://casspeed.example/api/v1", "Authentication: owner Bearer token (create via POST http://casspeed.example/api/v1/users/tokens)", "GET /server/healthz - Health status (none)", "POST /server/mcp - MCP JSON-RPC endpoint", "## Capabilities", "## Contact"} {
		if !strings.Contains(body, expected) {
			t.Errorf("llms.txt omitted %q", expected)
		}
	}
	for _, forbidden := range []string{"/server/administration", "/server/metrics", "/debug/", "admin@"} {
		if strings.Contains(body, forbidden) {
			t.Errorf("llms.txt exposed forbidden content %q", forbidden)
		}
	}

	head := httptest.NewRecorder()
	s.handleLLMS(head, httptest.NewRequest(http.MethodHead, "/llms.txt", nil))
	if head.Code != http.StatusOK || head.Body.Len() != 0 {
		t.Fatalf("HEAD llms response = %d with %d body bytes", head.Code, head.Body.Len())
	}
	post := httptest.NewRecorder()
	s.handleLLMS(post, httptest.NewRequest(http.MethodPost, "/llms.txt", nil))
	if post.Code != http.StatusMethodNotAllowed || post.Header().Get("Allow") != "GET, HEAD" {
		t.Fatalf("POST llms response = %d Allow=%q", post.Code, post.Header().Get("Allow"))
	}
}

func TestLLMSConfigurationAndCustomSectionValidation(t *testing.T) {
	s := minimalServer()
	s.Config.Web.LLMS.IncludeEndpoints = false
	s.Config.Web.LLMS.IncludeSchemas = true
	s.Config.Web.LLMS.CustomSections = []config.LLMSCustomSection{
		{Title: "Safe links", Content: "See [the docs](/docs) and [the site](https://example.test/docs)."},
		{Title: "Unsafe links", Content: "[bad](javascript:alert(1)) <script>alert(1)</script>"},
		{Title: strings.Repeat("x", 81), Content: "skip this section"},
	}
	body := string(s.llmsDocument(httptest.NewRequest(http.MethodGet, "http://example.test/llms.txt", nil)))
	if strings.Contains(body, "## Endpoints") || !strings.Contains(body, "## Safe links") || !strings.Contains(body, "[the docs](/docs)") || !strings.Contains(body, "[the site](https://example.test/docs)") {
		t.Fatalf("valid custom section or endpoint toggle was not respected: %s", body)
	}
	if strings.Contains(body, "javascript:") || strings.Contains(body, "<script>") || strings.Contains(body, "skip this section") {
		t.Fatalf("unsafe or invalid custom section was rendered: %s", body)
	}
}

func TestLLMSOperationsExcludeInternalAndAdminRoutes(t *testing.T) {
	s := minimalServer()
	s.Config.Server.AdminPath = "ops"
	userAgentMetricsListed := false
	for _, operation := range s.llmsOperations() {
		if operation.Internal || operation.OperatorOnly || strings.HasPrefix(operation.Path, "/server/ops") || strings.HasPrefix(operation.Path, "/server/{adminPath}/agents/") || operation.Path == "/server/metrics" {
			t.Errorf("internal or admin operation was listed: %#v", operation)
		}
		if operation.Path == "/users/agents/{name}/metrics" {
			userAgentMetricsListed = true
		}
	}
	if !userAgentMetricsListed {
		t.Error("authenticated user agent metrics endpoint was omitted")
	}
}
