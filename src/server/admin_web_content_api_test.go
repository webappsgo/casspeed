package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/casapps/casspeed/src/config"
)

func TestAdminFooterAPIStoresAndSanitizesContent(t *testing.T) {
	configDir := t.TempDir()
	server := &Server{Config: config.Default(), ConfigPath: filepath.Join(configDir, "server.yml")}
	patch := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/footer", strings.NewReader(`{"html":"<p>Service notice</p><script>alert(1)</script>"}`))
	patch.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	server.handleAdminFooterAPI(response, patch)
	var patchBody struct {
		HTML             string `json:"html"`
		SanitizedPreview string `json:"sanitized_preview"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &patchBody); err != nil || response.Code != http.StatusOK || !strings.Contains(patchBody.HTML, "<script>") || strings.Contains(patchBody.SanitizedPreview, "<script>") || !strings.Contains(patchBody.SanitizedPreview, "Service notice") {
		t.Fatalf("footer PATCH = %d %s", response.Code, response.Body.String())
	}
	if server.Config.Server.Branding.Content.Footer != "<p>Service notice</p><script>alert(1)</script>" {
		t.Fatal("footer source HTML was not retained for editing")
	}
	branding, err := os.ReadFile(server.ConfigPath)
	if err != nil || !strings.Contains(string(branding), "Service notice") {
		t.Fatalf("footer was not persisted to server.yml: %s, %v", branding, err)
	}
	get := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/footer", nil)
	getResponse := httptest.NewRecorder()
	server.handleAdminFooterAPI(getResponse, get)
	var getBody struct {
		SanitizedPreview string `json:"sanitized_preview"`
	}
	if err := json.Unmarshal(getResponse.Body.Bytes(), &getBody); err != nil || getResponse.Code != http.StatusOK || strings.Contains(getBody.SanitizedPreview, "<script>") {
		t.Fatalf("footer GET = %d %s", getResponse.Code, getResponse.Body.String())
	}
}

func TestSanitizeFooterHTMLUsesTheAIAllowlist(t *testing.T) {
	source := `<h1>Heading is not allowed</h1><h2 id="notice" onclick="alert(1)">Safe heading</h2><p style="color:red">Text <a href="https://example.test" target="_blank">link</a> <a href="javascript:alert(1)">unsafe</a></p><img src="data:image/svg+xml,<svg/>" alt="unsafe"><script>alert(1)</script>`
	sanitized := SanitizeFooterHTML(source)
	for _, expected := range []string{`<h2 id="notice">Safe heading</h2>`, `href="https://example.test"`, `rel="noreferrer noopener"`, "Text"} {
		if !strings.Contains(sanitized, expected) {
			t.Errorf("sanitized footer does not contain %q: %s", expected, sanitized)
		}
	}
	for _, forbidden := range []string{"<h1", "onclick", "style=", "javascript:", "data:image", "<script"} {
		if strings.Contains(sanitized, forbidden) {
			t.Errorf("sanitized footer contains forbidden %q: %s", forbidden, sanitized)
		}
	}
	if got := SanitizeFooterHTML(" \n\t "); got != "" {
		t.Fatalf("whitespace-only branding rendered as %q", got)
	}
	if _, err := ValidateFooterHTML(`<script>alert(1)</script>`); err == nil {
		t.Fatal("footer content containing only disallowed markup was accepted")
	}
}

func TestAdminAnnouncementsAPIPersistsAndValidatesWholeList(t *testing.T) {
	configDir := t.TempDir()
	server := &Server{Config: config.Default(), ConfigPath: filepath.Join(configDir, "server.yml")}
	valid := `{"web":{"announcements":{"enabled":true,"messages":[{"id":"maintenance-01","type":"warning","title":"Maintenance","message":"Restart soon","start":"2026-12-01T00:00:00Z","end":"2026-12-03T00:00:00Z","dismissible":true}]}}}`
	patch := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/announcements", strings.NewReader(valid))
	patch.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	server.handleAdminAnnouncementsAPI(response, patch)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "maintenance-01") {
		t.Fatalf("announcements PATCH = %d %s", response.Code, response.Body.String())
	}
	serverConfig, err := os.ReadFile(filepath.Join(configDir, "server.yml"))
	if err != nil || !strings.Contains(string(serverConfig), "maintenance-01") {
		t.Fatalf("announcements were not persisted: %s, %v", serverConfig, err)
	}
	invalid := strings.Replace(valid, "2026-12-03T00:00:00Z", "2026-11-30T00:00:00Z", 1)
	badRequest := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/announcements", strings.NewReader(invalid))
	badRequest.Header.Set("Content-Type", "application/json")
	badResponse := httptest.NewRecorder()
	server.handleAdminAnnouncementsAPI(badResponse, badRequest)
	if badResponse.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid announcement range status = %d body=%s", badResponse.Code, badResponse.Body.String())
	}
}

func TestSiteAnnouncementsRenderDismissalFormsWithoutJavaScript(t *testing.T) {
	server := &Server{Config: config.Default()}
	now := time.Now().UTC()
	start, end := now.Add(-time.Hour).Format(time.RFC3339), now.Add(time.Hour).Format(time.RFC3339)
	futureStart, futureEnd := now.Add(2*time.Hour).Format(time.RFC3339), now.Add(3*time.Hour).Format(time.RFC3339)
	server.Config.Web.Announcements = config.WebAnnouncementsConfig{Enabled: true, Messages: []config.WebAnnouncement{
		{ID: "visible", Type: "info", Title: "<Notice>", Message: "Details", Start: start, End: end, Dismissible: true},
		{ID: "dismissed", Type: "success", Message: "Hidden", Start: start, End: end, Dismissible: true},
		{ID: "future", Type: "warning", Message: "Not yet", Start: futureStart, End: futureEnd, Dismissible: false},
	}}
	request := httptest.NewRequest(http.MethodGet, "https://casspeed.test/", nil)
	request.AddCookie(&http.Cookie{Name: "dismissed_announcements", Value: "dismissed"})
	page := server.renderSiteAnnouncements(request, "csrf-value", "Dismiss")
	if !strings.Contains(string(page), `data-announcement-id="visible"`) || !strings.Contains(string(page), `name="csrf_token" value="csrf-value"`) || strings.Contains(string(page), "dismissed") || strings.Contains(string(page), "Not yet") || !strings.Contains(string(page), "&lt;Notice&gt;") {
		t.Fatalf("unexpected site announcement markup: %s", page)
	}
}
