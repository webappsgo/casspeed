package server

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/casapps/casspeed/src/admin"
)

func TestAdminFooterPageSavesSanitizedPreviewSourceWithoutJavaScript(t *testing.T) {
	server := minimalServer()
	server.AdminHandler = admin.NewHandler(nil)
	server.AdminHandler.ConfigureChrome(nil, nil)
	server.ConfigPath = filepath.Join(t.TempDir(), "server.yml")
	path := "https://casspeed.test/server/administration/footer"
	get := httptest.NewRecorder()
	server.handleAdminFooterPage(get, httptest.NewRequest(http.MethodGet, path, nil))
	if get.Code != http.StatusOK || !strings.Contains(get.Body.String(), "Sanitized preview") || !strings.Contains(get.Body.String(), "name=\"html\"") {
		t.Fatalf("footer page GET = %d %s", get.Code, get.Body.String())
	}
	csrf := cookieValue(get.Result().Cookies(), preferenceCSRFCookie)
	if csrf == "" {
		t.Fatal("footer page did not issue a CSRF cookie")
	}
	values := url.Values{"csrf_token": {csrf}, "html": {"<p>Footer</p><script>alert(1)</script>"}}
	request := httptest.NewRequest(http.MethodPost, path, strings.NewReader(values.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Origin", "https://casspeed.test")
	request.AddCookie(&http.Cookie{Name: preferenceCSRFCookie, Value: csrf})
	post := httptest.NewRecorder()
	server.handleAdminFooterPage(post, request)
	if post.Code != http.StatusSeeOther || server.Config.Server.Branding.Content.Footer != "<p>Footer</p><script>alert(1)</script>" {
		t.Fatalf("footer page POST = %d, config=%q body=%s", post.Code, server.Config.Server.Branding.Content.Footer, post.Body.String())
	}
}

func TestAdminAnnouncementsPageSavesUTCRowsWithoutJavaScript(t *testing.T) {
	server := minimalServer()
	server.AdminHandler = admin.NewHandler(nil)
	server.AdminHandler.ConfigureChrome(nil, nil)
	server.ConfigPath = filepath.Join(t.TempDir(), "server.yml")
	path := "https://casspeed.test/server/administration/announcements"
	get := httptest.NewRecorder()
	server.handleAdminAnnouncementsPage(get, httptest.NewRequest(http.MethodGet, path, nil))
	if get.Code != http.StatusOK || !strings.Contains(get.Body.String(), "Start (UTC)") || !strings.Contains(get.Body.String(), "class=\"table-wrapper announcement-table-wrapper\"") || !strings.Contains(get.Body.String(), "aria-label=\"Announcement messages use UTC times\"") || !strings.Contains(get.Body.String(), "name=\"add_row\"") || !strings.Contains(get.Body.String(), "popovertarget=\"announcement-delete-") || !strings.Contains(get.Body.String(), "Delete announcement?") {
		t.Fatalf("announcements page GET = %d %s", get.Code, get.Body.String())
	}
	csrf := cookieValue(get.Result().Cookies(), preferenceCSRFCookie)
	if csrf == "" {
		t.Fatal("announcements page did not issue a CSRF cookie")
	}
	values := url.Values{
		"csrf_token": {csrf}, "enabled": {"true"}, "id": {"maintenance-01"}, "type": {"warning"},
		"title": {"Maintenance"}, "message": {"Restart soon"}, "start": {"2026-12-01T00:00"},
		"end": {"2026-12-03T00:00"}, "dismissible": {"true"}, "save": {"1"},
	}
	request := httptest.NewRequest(http.MethodPost, path, strings.NewReader(values.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Origin", "https://casspeed.test")
	request.AddCookie(&http.Cookie{Name: preferenceCSRFCookie, Value: csrf})
	post := httptest.NewRecorder()
	server.handleAdminAnnouncementsPage(post, request)
	if post.Code != http.StatusSeeOther || !server.Config.Web.Announcements.Enabled || len(server.Config.Web.Announcements.Messages) != 1 {
		t.Fatalf("announcements page POST = %d, messages=%#v body=%s", post.Code, server.Config.Web.Announcements.Messages, post.Body.String())
	}
	if server.Config.Web.Announcements.Messages[0].Start != "2026-12-01T00:00:00Z" || server.Config.Web.Announcements.Messages[0].End != "2026-12-03T00:00:00Z" {
		t.Fatalf("UTC schedule = %#v", server.Config.Web.Announcements.Messages[0])
	}
}

func cookieValue(cookies []*http.Cookie, name string) string {
	for _, cookie := range cookies {
		if cookie.Name == name {
			return cookie.Value
		}
	}
	return ""
}
