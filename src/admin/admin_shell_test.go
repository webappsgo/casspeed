package admin

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRenderContentPageShowsPendingRestartReasons(t *testing.T) {
	handler := NewHandler(nil)
	handler.ConfigureRestartNotice(func(context.Context) ([]string, error) {
		return []string{"server.port", "server.database.*"}, nil
	})
	recorder := httptest.NewRecorder()
	handler.RenderContentPage(recorder, httptest.NewRequest("GET", "/server/administration", nil), "Dashboard", "", "")
	for _, expected := range []string{"role=\"alert\"", "Restart server", "server.port", "server.database.*", "Settings"} {
		if !strings.Contains(recorder.Body.String(), expected) {
			t.Errorf("admin shell does not contain %q", expected)
		}
	}
}

func TestRenderContentPageOmitsRestartNoticeWhenClear(t *testing.T) {
	handler := NewHandler(nil)
	handler.ConfigureRestartNotice(func(context.Context) ([]string, error) { return nil, nil })
	recorder := httptest.NewRecorder()
	handler.RenderContentPage(recorder, httptest.NewRequest("GET", "/server/administration", nil), "Dashboard", "", "")
	if strings.Contains(recorder.Body.String(), "Restart server") {
		t.Fatal("admin shell showed a restart notice with no pending settings")
	}
}

func TestRenderContentPageUsesThemeCookieAndHidesAdminActionsWithoutSession(t *testing.T) {
	handler := NewHandler(nil)
	request := httptest.NewRequest("GET", "/server/administration", nil)
	request.AddCookie(&http.Cookie{Name: "theme", Value: "light"})
	recorder := httptest.NewRecorder()
	handler.RenderContentPage(recorder, request, "Dashboard", "", "")
	body := recorder.Body.String()
	for _, expected := range []string{
		`class="theme-light" data-theme="light"`,
	} {
		if !strings.Contains(body, expected) {
			t.Errorf("admin shell is missing server-rendered theme control %q", expected)
		}
	}
	if strings.Contains(body, `class="admin-logout"`) || strings.Contains(body, `class="theme-toggle"`) {
		t.Fatal("unauthenticated admin shell exposed authenticated controls")
	}
}

func TestRenderContentPageBuildsGroupedAdminNavigation(t *testing.T) {
	handler := NewHandler(nil)
	recorder := httptest.NewRecorder()
	handler.RenderContentPage(recorder, httptest.NewRequest("GET", "/server/administration/network/tor", nil), "Tor", "", "")
	body := recorder.Body.String()
	for _, expected := range []string{
		`<details id="admin-nav-server" class="admin-nav__group" data-nav-group`,
		`<details id="admin-nav-security" class="admin-nav__group" data-nav-group`,
		`<details id="admin-nav-network" class="admin-nav__group" data-nav-group open`,
		`<details id="admin-nav-users" class="admin-nav__group" data-nav-group`,
		`<details id="admin-nav-help" class="admin-nav__group" data-nav-group`,
		`href="/server/administration/network/tor" aria-current="page" class="active"`,
		`href="/server/administration/network/blocklists"`,
		`href="/server/administration/users/invites"`,
		`href="https://casapps-casspeed.readthedocs.io"`,
		`data-collapse-all`,
		`/static/js/app.js`,
	} {
		if !strings.Contains(body, expected) {
			t.Errorf("admin navigation does not contain %q", expected)
		}
	}
}

func TestRenderContentPageMarksDashboardAsCurrent(t *testing.T) {
	handler := NewHandler(nil)
	recorder := httptest.NewRecorder()
	handler.RenderContentPage(recorder, httptest.NewRequest("GET", "/server/administration/", nil), "Dashboard", "", "")
	if !strings.Contains(recorder.Body.String(), `href="/server/administration/" aria-current="page" class="active"`) {
		t.Fatal("admin dashboard link is not marked as the current page")
	}
}
