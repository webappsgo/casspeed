package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
)

func TestAdminLogsAPIListsReadsAndDownloadsAllowlistedLogs(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "server.log"), []byte("one\ntwo\nthree\n"), 0600); err != nil {
		t.Fatal(err)
	}
	s := &Server{LogDir: dir}

	request := httptest.NewRequest(http.MethodGet, "/logs", nil)
	response := httptest.NewRecorder()
	s.handleAdminLogsAPI(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"type": "server"`) {
		t.Fatalf("list response = %d %s", response.Code, response.Body.String())
	}

	request = httptest.NewRequest(http.MethodGet, "/logs/server?limit=2", nil)
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("type", "server")
	request = request.WithContext(withAdminLogRouteParam(request, rctx))
	response = httptest.NewRecorder()
	s.handleAdminLogsAPI(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"two"`) || !strings.Contains(response.Body.String(), `"three"`) {
		t.Fatalf("entry response = %d %s", response.Code, response.Body.String())
	}

	request = httptest.NewRequest(http.MethodGet, "/logs/server/download", nil)
	rctx = chi.NewRouteContext()
	rctx.URLParams.Add("type", "server")
	request = request.WithContext(withAdminLogRouteParam(request, rctx))
	response = httptest.NewRecorder()
	s.handleAdminLogsAPI(response, request)
	if response.Code != http.StatusOK || response.Body.String() != "one\ntwo\nthree\n" {
		t.Fatalf("download response = %d %q", response.Code, response.Body.String())
	}
	if !strings.Contains(response.Header().Get("Content-Disposition"), "server.log") {
		t.Fatalf("download disposition = %q", response.Header().Get("Content-Disposition"))
	}

	request = httptest.NewRequest(http.MethodGet, "/logs/../../secrets", nil)
	rctx = chi.NewRouteContext()
	rctx.URLParams.Add("type", "../../secrets")
	request = request.WithContext(withAdminLogRouteParam(request, rctx))
	response = httptest.NewRecorder()
	s.handleAdminLogsAPI(response, request)
	if response.Code != http.StatusNotFound {
		t.Fatalf("unallowlisted log status = %d", response.Code)
	}
}

func TestAdminLogSettingsAndFail2BanEndpoints(t *testing.T) {
	server := minimalServer()
	settings := httptest.NewRecorder()
	server.handleAdminLogSettingsAPI(settings, httptest.NewRequest(http.MethodGet, "/logs/settings", nil))
	if settings.Code != http.StatusOK || !strings.Contains(settings.Body.String(), `"allowed_types"`) || !strings.Contains(settings.Body.String(), `"access"`) {
		t.Fatalf("settings response = %d %s", settings.Code, settings.Body.String())
	}
	rules := httptest.NewRecorder()
	server.handleAdminFail2BanAPI(rules, httptest.NewRequest(http.MethodGet, "/logs/security/fail2ban", nil))
	if rules.Code != http.StatusOK || !strings.Contains(rules.Body.String(), `"install_to": "/etc/fail2ban/filter.d/"`) {
		t.Fatalf("Fail2ban response = %d %s", rules.Code, rules.Body.String())
	}
	part := httptest.NewRecorder()
	server.handleAdminFail2BanAPI(part, httptest.NewRequest(http.MethodGet, "/logs/security/fail2ban?part=jail", nil))
	if part.Code != http.StatusOK || !strings.Contains(part.Header().Get("Content-Disposition"), ".local") || !strings.Contains(part.Body.String(), "security.log") {
		t.Fatalf("Fail2ban jail response = %d %s", part.Code, part.Body.String())
	}
}

func TestAdminLogFormatTestAndFilteredExport(t *testing.T) {
	server := minimalServer()
	request := httptest.NewRequest(http.MethodPost, "/logs/test-format", strings.NewReader(`{"kind":"access","type":"custom","custom":"{remote_ip} {method} {request_id}"}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	server.handleAdminLogFormatTestAPI(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "192.0.2.1") {
		t.Fatalf("format test response = %d %s", response.Code, response.Body.String())
	}
	var decoded map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &decoded); err != nil {
		t.Fatalf("decode format test response: %v", err)
	}

	dir := t.TempDir()
	content := "{\"time\":\"2026-12-20T01:00:00Z\",\"level\":\"INFO\",\"msg\":\"first match\"}\n{\"time\":\"2026-12-20T02:00:00Z\",\"level\":\"INFO\",\"msg\":\"second match\"}\n"
	if err := os.WriteFile(filepath.Join(dir, "server.log"), []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	server.LogDir = dir
	route := chi.NewRouteContext()
	route.URLParams.Add("type", "server")
	exportRequest := httptest.NewRequest(http.MethodGet, "/logs/server/export?format=json&q=match&limit=1", nil)
	exportRequest = exportRequest.WithContext(withAdminLogRouteParam(exportRequest, route))
	export := httptest.NewRecorder()
	server.handleAdminLogExportAPI(export, exportRequest)
	if export.Code != http.StatusOK || export.Header().Get("X-Export-Truncated") != "true" || !strings.Contains(export.Body.String(), "second match") {
		t.Fatalf("export response = %d headers=%v body=%s", export.Code, export.Header(), export.Body.String())
	}
}

func TestAdminLogsAPIClearRefusesAuditAndTruncatesOtherLogs(t *testing.T) {
	dir := t.TempDir()
	for name, content := range map[string]string{"server.log": "server entry\n", "audit.log": "audit entry\n"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	s := &Server{LogDir: dir}

	request := httptest.NewRequest(http.MethodDelete, "/logs/server", nil)
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("type", "server")
	request = request.WithContext(withAdminLogRouteParam(request, rctx))
	response := httptest.NewRecorder()
	s.handleAdminLogsAPI(response, request)
	if response.Code != http.StatusNoContent || response.Body.Len() != 0 {
		t.Fatalf("clear server log status = %d, body=%s", response.Code, response.Body.String())
	}
	serverLog, err := os.ReadFile(filepath.Join(dir, "server.log"))
	if err != nil || len(serverLog) != 0 {
		t.Fatalf("server log after clear = %q, err=%v", serverLog, err)
	}
	if err := os.WriteFile(filepath.Join(dir, "server.log"), []byte("second entry\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	request = httptest.NewRequest(http.MethodDelete, "/logs/server", nil)
	rctx = chi.NewRouteContext()
	rctx.URLParams.Add("type", "server")
	request = request.WithContext(withAdminLogRouteParam(request, rctx))
	response = httptest.NewRecorder()
	s.handleAdminLogsAPI(response, request)
	if response.Code != http.StatusNoContent || response.Body.Len() != 0 {
		t.Fatalf("delete server log status = %d, body=%s", response.Code, response.Body.String())
	}

	request = httptest.NewRequest(http.MethodDelete, "/logs/audit", nil)
	rctx = chi.NewRouteContext()
	rctx.URLParams.Add("type", "audit")
	request = request.WithContext(withAdminLogRouteParam(request, rctx))
	response = httptest.NewRecorder()
	s.handleAdminLogsAPI(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("clear audit log status = %d", response.Code)
	}
	auditLog, err := os.ReadFile(filepath.Join(dir, "audit.log"))
	if err != nil || string(auditLog) != "audit entry\n" {
		t.Fatalf("audit log after rejected clear = %q, err=%v", auditLog, err)
	}
}

func TestAdminLogsPageClearRequiresTypedConfirmationAndRefusesAudit(t *testing.T) {
	dir := t.TempDir()
	for name, content := range map[string]string{"server.log": "server entry\n", "audit.log": "audit entry\n"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	s := minimalServer()
	s.LogDir = dir
	post := func(logType, confirmation string) *httptest.ResponseRecorder {
		form := url.Values{"csrf_token": {"csrf-token"}, "confirm": {confirmation}}
		path := "/server/administration/logs/" + logType + "/clear"
		request := httptest.NewRequest(http.MethodPost, "http://casspeed.test"+path, strings.NewReader(form.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.Header.Set("Referer", "http://casspeed.test"+path)
		request.AddCookie(&http.Cookie{Name: preferenceCSRFCookie, Value: "csrf-token"})
		route := chi.NewRouteContext()
		route.URLParams.Add("type", logType)
		request = request.WithContext(withAdminLogRouteParam(request, route))
		response := httptest.NewRecorder()
		s.handleAdminLogsPage(response, request)
		return response
	}
	if response := post("server", "clear"); response.Code != http.StatusBadRequest {
		t.Fatalf("wrong confirmation status = %d", response.Code)
	}
	serverLog, err := os.ReadFile(filepath.Join(dir, "server.log"))
	if err != nil || string(serverLog) != "server entry\n" {
		t.Fatalf("server log changed after wrong confirmation: %q, %v", serverLog, err)
	}
	if response := post("server", "CLEAR"); response.Code != http.StatusSeeOther {
		t.Fatalf("clear confirmation status = %d, body=%s", response.Code, response.Body.String())
	}
	serverLog, err = os.ReadFile(filepath.Join(dir, "server.log"))
	if err != nil || len(serverLog) != 0 {
		t.Fatalf("server log after confirmed clear = %q, %v", serverLog, err)
	}
	if response := post("audit", "CLEAR"); response.Code != http.StatusForbidden {
		t.Fatalf("audit clear status = %d", response.Code)
	}
	auditLog, err := os.ReadFile(filepath.Join(dir, "audit.log"))
	if err != nil || string(auditLog) != "audit entry\n" {
		t.Fatalf("audit log after rejected clear = %q, %v", auditLog, err)
	}
}

func TestAdminLogsPageFilterFormHasExplicitAction(t *testing.T) {
	var body strings.Builder
	data := map[string]any{
		"Action": "/server/administration/logs", "Type": "access", "Types": []string{"access"},
		"LogType": "Log type", "Search": "Search", "Filter": "Filter", "Loading": "Loading",
		"ClearPath": "/server/administration/logs/access/clear", "CSRF": "csrf", "Clear": "Clear",
		"Download": "Download", "Entries": "Entries", "NoLogs": "No logs",
	}
	if err := adminLogsPageTemplate.Execute(&body, data); err != nil {
		t.Fatalf("render admin logs page: %v", err)
	}
	if !strings.Contains(body.String(), `method="get" action="/server/administration/logs"`) {
		t.Fatalf("admin logs filter form has no explicit action: %s", body.String())
	}
}

func withAdminLogRouteParam(request *http.Request, route *chi.Context) context.Context {
	ctx := chi.NewRouteContext()
	ctx.URLParams = route.URLParams
	return context.WithValue(request.Context(), chi.RouteCtxKey, ctx)
}
