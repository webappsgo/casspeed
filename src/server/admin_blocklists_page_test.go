package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/casapps/casspeed/src/config"
	"github.com/go-chi/chi/v5"
)

func TestBlocklistPageFormsUseImmutableSourcePathIDs(t *testing.T) {
	data := adminBlocklistsPageData{
		Path: "/server/admin/network/blocklists",
		CSRF: "csrf-token",
		Rows: []adminBlocklistRow{{
			ID: "partner_feed", Type: "domain", Format: "plain", URL: "https://feeds.example.org/list",
		}},
		T: func(key string) string { return key },
	}
	content, err := executeAdminBlocklistsPage(data)
	if err != nil {
		t.Fatalf("render blocklist page: %v", err)
	}
	for _, action := range []string{
		`action="/server/admin/network/blocklists/sources"`,
		`action="/server/admin/network/blocklists/sources/partner_feed"`,
		`action="/server/admin/network/blocklists/sources/partner_feed/remove"`,
		`action="/server/admin/network/blocklists/update"`,
		`action="/server/admin/network/blocklists/update/partner_feed"`,
	} {
		if !strings.Contains(content, action) {
			t.Errorf("blocklist page does not contain form action %s", action)
		}
	}
	for _, action := range []string{
		"/server/admin/network/blocklists/sources/partner_feed",
		"/server/admin/network/blocklists/sources/partner_feed/remove",
	} {
		form := blocklistFormForAction(t, content, action)
		if strings.Contains(form, `name="id"`) {
			t.Errorf("form %s submits an editable source ID", action)
		}
	}
	if form := blocklistFormForAction(t, content, "/server/admin/network/blocklists/sources"); !strings.Contains(form, `name="id"`) {
		t.Fatal("source creation form must submit its initial ID")
	}
	if !strings.Contains(content, `name="confirm"`) {
		t.Fatal("source removal form must ask for typed confirmation")
	}
}

func blocklistFormForAction(t *testing.T, content, action string) string {
	t.Helper()
	start := strings.Index(content, `action="`+action+`"`)
	if start < 0 {
		t.Fatalf("form action %s not found", action)
	}
	start = strings.LastIndex(content[:start], "<form")
	if start < 0 {
		t.Fatalf("form start for action %s not found", action)
	}
	end := strings.Index(content[start:], "</form>")
	if end < 0 {
		t.Fatalf("form end for action %s not found", action)
	}
	return content[start : start+end]
}

func TestBlocklistPageSourceRoutesUsePathIDAndRejectBodyID(t *testing.T) {
	server := &Server{Config: config.Default(), ConfigPath: filepath.Join(t.TempDir(), "server.yml"), DataDir: t.TempDir()}
	server.Config.Server.AdminPath = "admin"
	server.Config.Server.Security.Blocklists.ExtraSources = []config.BlocklistSource{{
		ID: "path_source", Type: "domain", URL: "https://feeds.example.org/list", Format: "plain", Enabled: true,
	}}
	server.Config.Server.Security.Blocklists.Enabled = true

	bodyID := newBlocklistPagePost("/server/admin/network/blocklists/sources/other_source", url.Values{
		"id": {"path_source"}, "url": {"https://feeds.example.org/list"}, "type": {"domain"}, "format": {"plain"},
		"enabled": {"1"},
	})
	response := httptest.NewRecorder()
	server.handleAdminBlocklistSourcePage(response, withBlocklistPathID(bodyID, "path_source"))
	if response.Code != http.StatusForbidden {
		t.Fatalf("source update with body ID status = %d, want 403", response.Code)
	}
	if got := server.Config.Server.Security.Blocklists.ExtraSources[0].ID; got != "path_source" {
		t.Fatalf("source ID changed after body ID submission: %q", got)
	}

	remove := newBlocklistPagePost("/server/admin/network/blocklists/sources/path_source/remove", url.Values{"confirm": {"path_source"}})
	response = httptest.NewRecorder()
	server.handleAdminBlocklistSourceRemovePage(response, withBlocklistPathID(remove, "path_source"))
	if response.Code != http.StatusSeeOther {
		t.Fatalf("path-ID source removal status = %d, want 303: %s", response.Code, response.Body.String())
	}
	if len(server.Config.Server.Security.Blocklists.ExtraSources) != 0 {
		t.Fatalf("source named by path was not removed: %#v", server.Config.Server.Security.Blocklists.ExtraSources)
	}
}

func TestBlocklistPageUpdateRouteUsesPathID(t *testing.T) {
	server := &Server{Config: config.Default(), ConfigPath: filepath.Join(t.TempDir(), "server.yml"), DataDir: t.TempDir()}
	server.Config.Server.AdminPath = "admin"
	server.Config.Server.Security.Blocklists.Enabled = true
	request := newBlocklistPagePost("/server/admin/network/blocklists/update/missing_source", url.Values{})
	response := httptest.NewRecorder()
	server.handleAdminBlocklistUpdatePage(response, withBlocklistPathID(request, "missing_source"))
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/admin/network/blocklists?status=error" {
		t.Fatalf("missing path-ID update response = %d, location %q", response.Code, response.Header().Get("Location"))
	}
}

func newBlocklistPagePost(path string, form url.Values) *http.Request {
	form.Set("csrf_token", "csrf-token")
	request := httptest.NewRequest(http.MethodPost, "https://example.test"+path, strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Origin", "https://example.test")
	request.AddCookie(&http.Cookie{Name: preferenceCSRFCookie, Value: "csrf-token"})
	return request
}

func withBlocklistPathID(request *http.Request, id string) *http.Request {
	routeContext := chi.NewRouteContext()
	routeContext.URLParams.Add("id", id)
	return request.WithContext(context.WithValue(request.Context(), chi.RouteCtxKey, routeContext))
}

func TestBlocklistPageSettingsAndSourceLifecycle(t *testing.T) {
	configDir := t.TempDir()
	s := &Server{Config: config.Default(), ConfigPath: filepath.Join(configDir, "server.yml"), DataDir: t.TempDir()}
	settings := httptest.NewRequest("POST", "/settings", nil)
	settings.Form = url.Values{
		"enabled":        {"on"},
		"auto_update":    {"on"},
		"block_action":   {"drop"},
		"reject_message": {"Blocked by policy"},
		"log_blocked":    {"on"},
	}
	if err := s.saveBlocklistPageSettings(settings); err != nil {
		t.Fatalf("save settings: %v", err)
	}
	got := s.Config.Server.Security.Blocklists
	if !got.Enabled || !got.AutoUpdate || got.Action != "drop" || got.RejectMessage != "Blocked by policy" || !got.LogBlocked {
		t.Fatalf("saved blocklist settings = %#v", got)
	}
	add := httptest.NewRequest("POST", "/settings", nil)
	add.Form = url.Values{"id": {"partner_feed"}, "type": {"domain"}, "url": {"https://lists.example.test/domains"}, "source_enabled": {"on"}}
	if err := s.mutateBlocklistPageSource(add, "add"); err != nil {
		t.Fatalf("add source: %v", err)
	}
	if len(s.Config.Server.Security.Blocklists.ExtraSources) != 1 || s.Config.Server.Security.Blocklists.ExtraSources[0].ID != "partner_feed" {
		t.Fatalf("sources after add = %#v", s.Config.Server.Security.Blocklists.ExtraSources)
	}
	if err := s.mutateBlocklistPageSource(add, "add"); !errors.Is(err, http.ErrBodyNotAllowed) {
		t.Fatalf("duplicate source error = %v", err)
	}
	toggle := httptest.NewRequest("POST", "/settings", nil)
	toggle.Form = url.Values{"id": {"partner_feed"}}
	if err := s.mutateBlocklistPageSource(toggle, "toggle"); err != nil {
		t.Fatalf("toggle source off: %v", err)
	}
	if s.Config.Server.Security.Blocklists.ExtraSources[0].Enabled {
		t.Fatal("source remained enabled after toggle")
	}
	directory := s.blocklistDirectory()
	if err := os.MkdirAll(directory, 0700); err != nil {
		t.Fatal(err)
	}
	for _, suffix := range []string{".txt", ".last_updated"} {
		if err := os.WriteFile(filepath.Join(directory, "partner_feed"+suffix), []byte("cached"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	remove := httptest.NewRequest("POST", "/settings", nil)
	remove.Form = url.Values{"id": {"partner_feed"}, "confirm_id": {"partner_feed"}}
	if err := s.mutateBlocklistPageSource(remove, "remove"); err != nil {
		t.Fatalf("remove source: %v", err)
	}
	if len(s.Config.Server.Security.Blocklists.ExtraSources) != 0 {
		t.Fatalf("sources after removal = %#v", s.Config.Server.Security.Blocklists.ExtraSources)
	}
	for _, suffix := range []string{".txt", ".last_updated"} {
		if _, err := os.Stat(filepath.Join(directory, "partner_feed"+suffix)); !os.IsNotExist(err) {
			t.Fatalf("removed source file %q still exists: %v", suffix, err)
		}
	}
}

func TestBlocklistPageMutationRejectsProtectedAndUnconfirmedSources(t *testing.T) {
	s := &Server{Config: config.Default(), ConfigPath: filepath.Join(t.TempDir(), "server.yml"), DataDir: t.TempDir()}
	for _, tc := range []struct {
		name string
		form url.Values
	}{
		{"empty ID", url.Values{}},
		{"built-in source", url.Values{"id": {"firehol_level1"}}},
		{"mismatched removal confirmation", url.Values{"id": {"external_feed"}, "confirm_id": {"other_feed"}}},
		{"missing source", url.Values{"id": {"missing_feed"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest("POST", "/settings", nil)
			r.Form = tc.form
			action := "toggle"
			if tc.name == "mismatched removal confirmation" {
				action = "remove"
			}
			if err := s.mutateBlocklistPageSource(r, action); err == nil {
				t.Fatal("invalid source mutation succeeded")
			}
		})
	}
}
