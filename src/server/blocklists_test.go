package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/casapps/casspeed/src/config"
	"github.com/go-chi/chi/v5"
)

func TestParseBlocklistDocumentDropsInvalidAndProtectedRanges(t *testing.T) {
	entries, skipped, err := parseBlocklistDocument(strings.NewReader("# comment\n10.1.0.0/16\n192.0.2.5\ninvalid\n"), "ip")
	if err != nil {
		t.Fatal(err)
	}
	if skipped != 2 || len(entries) != 1 || entries[0] != "192.0.2.5/32" {
		t.Fatalf("entries/skipped = %#v/%d, want one documentation prefix and two skipped", entries, skipped)
	}
}

func TestBlocklistFormatsSelectLineSyntax(t *testing.T) {
	for _, test := range []struct {
		name    string
		format  string
		body    string
		entries []string
	}{
		{name: "plain", format: "plain", body: "192.0.2.1\n", entries: []string{"192.0.2.1/32"}},
		{name: "cidr", format: "cidr", body: "192.0.2.0/24\n", entries: []string{"192.0.2.0/24"}},
		{name: "hosts", format: "hosts", body: "192.0.2.5 blocked.example\n", entries: []string{"192.0.2.5/32"}},
		{name: "auto hosts", format: "auto", body: "192.0.2.6 blocked.example\n", entries: []string{"192.0.2.6/32"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			entries, skipped, err := parseBlocklistDocumentFormat(strings.NewReader(test.body), "ip", test.format)
			if err != nil || skipped != 0 || strings.Join(entries, ",") != strings.Join(test.entries, ",") {
				t.Fatalf("format parse = %#v skipped=%d err=%v", entries, skipped, err)
			}
		})
	}
	if _, _, err := parseBlocklistDocumentFormat(strings.NewReader("192.0.2.1\n"), "ip", "cidr"); err == nil {
		t.Fatal("cidr format accepted a bare address")
	}
}

func TestBlocklistHealthTreatsMissingDataAsDegraded(t *testing.T) {
	server := &Server{DataDir: t.TempDir(), Config: config.Default()}
	checks, _ := server.blocklistHealthChecks()
	if checks["blocklist_firehol_level1"] != "degraded" {
		t.Fatalf("never-loaded built-in blocklist health = %q, want degraded", checks["blocklist_firehol_level1"])
	}
}

func TestBlocklistAdminSettingsAndSourceAPIs(t *testing.T) {
	t.Run("settings", func(t *testing.T) {
		s := &Server{DataDir: t.TempDir(), ConfigPath: filepath.Join(t.TempDir(), "server.yml"), Config: config.Default()}
		get := httptest.NewRecorder()
		s.handleAdminBlocklistsAPI(get, httptest.NewRequest(http.MethodGet, "/", nil))
		if get.Code != http.StatusOK || !strings.Contains(get.Body.String(), `"total_rules"`) {
			t.Fatalf("GET status/body = %d/%s", get.Code, get.Body.String())
		}

		invalid := httptest.NewRecorder()
		s.handleAdminBlocklistsAPI(invalid, httptest.NewRequest(http.MethodPatch, "/", strings.NewReader(`{"action":"invalid"}`)))
		if invalid.Code != http.StatusBadRequest || s.Config.Server.Security.Blocklists.Action != "reject" {
			t.Fatalf("invalid PATCH status/action = %d/%q", invalid.Code, s.Config.Server.Security.Blocklists.Action)
		}

		updated := httptest.NewRecorder()
		s.handleAdminBlocklistsAPI(updated, httptest.NewRequest(http.MethodPatch, "/", strings.NewReader(`{"enabled":false,"action":"drop"}`)))
		if updated.Code != http.StatusOK || s.Config.Server.Security.Blocklists.Enabled || s.Config.Server.Security.Blocklists.Action != "drop" {
			t.Fatalf("valid PATCH status/settings = %d/%+v: %s", updated.Code, s.Config.Server.Security.Blocklists, updated.Body.String())
		}
		if _, err := os.Stat(s.ConfigPath); err != nil {
			t.Fatalf("configuration was not persisted: %v", err)
		}

		method := httptest.NewRecorder()
		s.handleAdminBlocklistsAPI(method, httptest.NewRequest(http.MethodPost, "/", nil))
		if method.Code != http.StatusMethodNotAllowed || method.Header().Get("Allow") != "GET, PATCH" {
			t.Fatalf("unsupported method status/allow = %d/%q", method.Code, method.Header().Get("Allow"))
		}
	})

	t.Run("sources", func(t *testing.T) {
		s := &Server{DataDir: t.TempDir(), ConfigPath: filepath.Join(t.TempDir(), "server.yml"), Config: config.Default()}
		post := func(body string) *httptest.ResponseRecorder {
			response := httptest.NewRecorder()
			s.handleAdminBlocklistSourceAPI(response, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body)))
			return response
		}
		if response := post(`{"id":"test_list","type":"ip","url":"https://203.0.113.10/list.txt","enabled":true}`); response.Code != http.StatusCreated {
			t.Fatalf("create status/body = %d/%s", response.Code, response.Body.String())
		}
		if response := post(`{"id":"hyphen-feed","type":"ip","url":"https://203.0.113.10/blocks","format":"cidr"}`); response.Code != http.StatusCreated {
			t.Fatalf("hyphenated source create status/body = %d/%s", response.Code, response.Body.String())
		}
		if got := s.Config.Server.Security.Blocklists.ExtraSources[1]; got.ID != "hyphen-feed" || got.Format != "cidr" || !got.Enabled {
			t.Fatalf("source defaults/format = %+v", got)
		}
		if response := post(`{"id":"test_list","type":"ip","url":"https://203.0.113.10/list.txt"}`); response.Code != http.StatusConflict {
			t.Fatalf("duplicate create status/body = %d/%s", response.Code, response.Body.String())
		}
		if response := post(`{"id":"unsafe","type":"ip","url":"http://127.0.0.1/list"}`); response.Code != http.StatusBadRequest {
			t.Fatalf("unsafe URL status/body = %d/%s", response.Code, response.Body.String())
		}
		if response := post(`{"type":"ip","url":"https://203.0.113.10/list.txt"}`); response.Code != http.StatusUnprocessableEntity {
			t.Fatalf("missing source id status/body = %d/%s", response.Code, response.Body.String())
		}

		request := httptest.NewRequest(http.MethodPatch, "/", strings.NewReader(`{"enabled":false}`))
		cached := filepath.Join(s.blocklistDirectory(), "test_list.txt")
		if err := os.MkdirAll(filepath.Dir(cached), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(cached, []byte("203.0.113.0/24\n"), 0600); err != nil {
			t.Fatal(err)
		}
		invalidFormat := httptest.NewRecorder()
		invalidFormatRequest := withBlocklistID(httptest.NewRequest(http.MethodPatch, "/", strings.NewReader(`{"format":"hosts"}`)), "test_list")
		s.handleAdminBlocklistSourceAPI(invalidFormat, invalidFormatRequest)
		if invalidFormat.Code != http.StatusBadRequest || s.Config.Server.Security.Blocklists.ExtraSources[0].Format == "hosts" {
			t.Fatalf("cache-invalidating format update = %d %s source=%+v", invalidFormat.Code, invalidFormat.Body.String(), s.Config.Server.Security.Blocklists.ExtraSources[0])
		}
		immutableID := httptest.NewRecorder()
		s.handleAdminBlocklistSourceAPI(immutableID, withBlocklistID(httptest.NewRequest(http.MethodPatch, "/", strings.NewReader(`{"id":"renamed","enabled":false}`)), "test_list"))
		if immutableID.Code != http.StatusUnprocessableEntity || !strings.Contains(immutableID.Body.String(), `"error":"VALIDATION_FAILED"`) || s.Config.Server.Security.Blocklists.ExtraSources[0].ID != "test_list" {
			t.Fatalf("PATCH id mutation status/body = %d/%s", immutableID.Code, immutableID.Body.String())
		}
		nullID := httptest.NewRecorder()
		s.handleAdminBlocklistSourceAPI(nullID, withBlocklistID(httptest.NewRequest(http.MethodPatch, "/", strings.NewReader(`{"id":null}`)), "test_list"))
		if nullID.Code != http.StatusUnprocessableEntity {
			t.Fatalf("PATCH null id status/body = %d/%s", nullID.Code, nullID.Body.String())
		}
		response := httptest.NewRecorder()
		s.handleAdminBlocklistSourceAPI(response, withBlocklistID(request, "test_list"))
		if response.Code != http.StatusOK || s.Config.Server.Security.Blocklists.ExtraSources[0].Enabled {
			t.Fatalf("update status/source = %d/%+v: %s", response.Code, s.Config.Server.Security.Blocklists.ExtraSources, response.Body.String())
		}

		builtin := httptest.NewRecorder()
		s.handleAdminBlocklistSourceAPI(builtin, withBlocklistID(httptest.NewRequest(http.MethodDelete, "/", nil), "firehol_level1"))
		if builtin.Code != http.StatusForbidden {
			t.Fatalf("built-in source delete status = %d", builtin.Code)
		}
		missing := httptest.NewRecorder()
		s.handleAdminBlocklistSourceAPI(missing, withBlocklistID(httptest.NewRequest(http.MethodDelete, "/", nil), "missing"))
		if missing.Code != http.StatusNotFound {
			t.Fatalf("missing source delete status = %d", missing.Code)
		}
		cachedPath := filepath.Join(s.blocklistDirectory(), "test_list.txt")
		if err := os.MkdirAll(filepath.Dir(cachedPath), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(cachedPath, []byte("203.0.113.0/24\n"), 0600); err != nil {
			t.Fatal(err)
		}
		deleted := httptest.NewRecorder()
		s.handleAdminBlocklistSourceAPI(deleted, withBlocklistID(httptest.NewRequest(http.MethodDelete, "/", nil), "test_list"))
		if deleted.Code != http.StatusNoContent || len(s.Config.Server.Security.Blocklists.ExtraSources) != 1 || s.Config.Server.Security.Blocklists.ExtraSources[0].ID != "hyphen-feed" {
			t.Fatalf("delete status/sources = %d/%+v", deleted.Code, s.Config.Server.Security.Blocklists.ExtraSources)
		}
		if _, err := os.Stat(cachedPath); err != nil {
			t.Fatalf("source deletion removed cached rules: %v", err)
		}
	})
}

func TestBlocklistAdminStatsCheckAndUpdateAPIs(t *testing.T) {
	dataDir := t.TempDir()
	configDir := t.TempDir()
	s := &Server{DataDir: dataDir, ConfigPath: filepath.Join(configDir, "server.yml"), Config: config.Default()}
	s.Config.Server.Security.Blocklists.ExtraSources = []config.BlocklistSource{{ID: "coverage", Type: "ip", URL: "https://lists.example.test/list.txt", Enabled: true}}
	listPath := filepath.Join(s.blocklistDirectory(), "coverage.txt")
	if err := os.MkdirAll(filepath.Dir(listPath), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(listPath, []byte("203.0.113.0/24\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(s.blocklistDirectory(), "coverage.last_updated"), []byte(time.Now().UTC().Format(time.RFC3339)), 0600); err != nil {
		t.Fatal(err)
	}

	stats := httptest.NewRecorder()
	s.handleAdminBlocklistStatsAPI(stats, httptest.NewRequest(http.MethodGet, "/", nil))
	if stats.Code != http.StatusOK || !json.Valid(stats.Body.Bytes()) || !strings.Contains(stats.Body.String(), `"active_sources":2`) {
		t.Fatalf("stats status/body = %d/%s", stats.Code, stats.Body.String())
	}

	check := func(ip string) *httptest.ResponseRecorder {
		response := httptest.NewRecorder()
		request := httptest.NewRequest(http.MethodGet, "/", nil)
		chiCtx := chi.NewRouteContext()
		chiCtx.URLParams.Add("ip", ip)
		s.handleAdminBlocklistCheckAPI(response, request.WithContext(context.WithValue(request.Context(), chi.RouteCtxKey, chiCtx)))
		return response
	}
	if response := check("invalid"); response.Code != http.StatusBadRequest {
		t.Fatalf("invalid IP status/body = %d/%s", response.Code, response.Body.String())
	}
	if response := check("203.0.113.4"); response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"blocked":true`) || !strings.Contains(response.Body.String(), `"source":"coverage"`) {
		t.Fatalf("matched IP status/body = %d/%s", response.Code, response.Body.String())
	}

	method := httptest.NewRecorder()
	s.handleAdminBlocklistUpdateAPI(method, httptest.NewRequest(http.MethodGet, "/", nil))
	if method.Code != http.StatusMethodNotAllowed {
		t.Fatalf("update method status = %d", method.Code)
	}

	disabled := *s.Config
	disabled.Server.Security.Blocklists.Enabled = false
	s.Config = &disabled
	updated := httptest.NewRecorder()
	s.handleAdminBlocklistUpdateAPI(updated, httptest.NewRequest(http.MethodPost, "/", nil))
	if updated.Code != http.StatusOK || !strings.Contains(updated.Body.String(), `"ok":true`) {
		t.Fatalf("disabled update status/body = %d/%s", updated.Code, updated.Body.String())
	}

	s.Config.Server.Security.Blocklists.Enabled = true
	brokenDir := filepath.Join(t.TempDir(), "not-a-directory")
	if err := os.WriteFile(brokenDir, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	s.DataDir = brokenDir
	unavailable := check("203.0.113.4")
	if unavailable.Code != http.StatusServiceUnavailable {
		t.Fatalf("unavailable check status/body = %d/%s", unavailable.Code, unavailable.Body.String())
	}
}

func TestBlocklistURLAndDailyCountHelpers(t *testing.T) {
	for _, test := range []struct {
		url   string
		valid bool
	}{{"https://example.test/list", true}, {"http://example.test/list", false}, {"https:///missing-host", false}, {"https://user:pass@example.test/list", false}, {"https://example.test/list#fragment", false}} { // trufflehog:ignore -- synthetic invalid credential fixture
		if err := parseBlocklistURL(test.url); (err == nil) != test.valid {
			t.Errorf("parseBlocklistURL(%q) error = %v, want valid=%t", test.url, err, test.valid)
		}
	}
	for _, target := range []string{"https://127.0.0.1/list", "https://10.0.0.1/list", "https://[::1]/list"} {
		if err := validateBlocklistURLTarget(context.Background(), target); err == nil {
			t.Errorf("unsafe blocklist destination %q was accepted", target)
		}
	}
	for _, test := range []struct {
		id    string
		valid bool
	}{{"valid_source_1", true}, {"valid-source-1", true}, {"Uppercase", false}, {"_leading", false}, {"firehol_level1", false}, {strings.Repeat("a", 65), false}} {
		source := config.BlocklistSource{ID: test.id, Type: "ip", URL: "https://example.test/list", Enabled: true}
		if got := validBlocklistSource(source); got != test.valid {
			t.Errorf("validBlocklistSource(%q) = %t, want %t", test.id, got, test.valid)
		}
	}
	if validBlocklistFormat("domain", "hosts") || validBlocklistFormat("domain", "cidr") || !validBlocklistFormat("domain", "auto") || !validBlocklistFormat("ip", "hosts") {
		t.Fatal("blocklist type and format compatibility is incorrect")
	}
	for _, address := range []string{"127.0.0.1", "10.0.0.1", "169.254.1.1", "::1", "fd00::1"} {
		if !unsafeBlocklistAddress(netip.MustParseAddr(address)) {
			t.Errorf("unsafe blocklist target %q was accepted", address)
		}
	}
	if unsafeBlocklistAddress(netip.MustParseAddr("203.0.113.1")) {
		t.Error("public blocklist target was rejected")
	}
	if got := firstString(nil); got != "" {
		t.Errorf("firstString(empty) = %q, want empty", got)
	}
	if got := firstString([]string{"first", "second"}); got != "first" {
		t.Errorf("firstString(values) = %q, want first", got)
	}

	now := time.Now().UTC()
	if count := recordBlockedRequest(now); count < 1 {
		t.Fatalf("recorded count = %d", count)
	}
	if count := blockedRequestsToday(); count < 1 {
		t.Fatalf("today count = %d, want positive", count)
	}
}

func TestBlocklistSettingsAPIRejectsUnknownOversizedAndTrailingJSON(t *testing.T) {
	longMessage := strings.Repeat("x", 513)
	tests := []struct {
		name   string
		body   string
		status int
	}{
		{name: "unknown field", body: `{"unknown":true}`, status: http.StatusBadRequest},
		{name: "overlong reject message", body: `{"reject_message":"` + longMessage + `"}`, status: http.StatusBadRequest},
		{name: "oversized body", body: strings.Repeat(" ", (16<<10)+1), status: http.StatusRequestEntityTooLarge},
		{name: "trailing JSON", body: `{} {}`, status: http.StatusBadRequest},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			server := &Server{DataDir: t.TempDir(), ConfigPath: filepath.Join(t.TempDir(), "server.yml"), Config: config.Default()}
			response := httptest.NewRecorder()
			server.handleAdminBlocklistsAPI(response, httptest.NewRequest(http.MethodPatch, "/", strings.NewReader(test.body)))
			if response.Code != test.status {
				t.Fatalf("status/body = %d/%s, want %d", response.Code, response.Body.String(), test.status)
			}
			if server.Config.Server.Security.Blocklists.RejectMessage != "" {
				t.Fatalf("invalid request changed reject message to %q", server.Config.Server.Security.Blocklists.RejectMessage)
			}
		})
	}
}

func TestBlocklistUpdateAPIReportsSanitizedFailureAndMissingSource(t *testing.T) {
	server := &Server{DataDir: t.TempDir(), Config: config.Default()}
	server.Config.Server.Security.Blocklists.ExtraSources = []config.BlocklistSource{{ID: "unsafe_source", Type: "ip", URL: "https://127.0.0.1:1/list", Enabled: true}}
	if err := os.MkdirAll(server.blocklistDirectory(), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(server.blocklistDirectory(), "unsafe_source.last_updated"), []byte(time.Now().UTC().Format(time.RFC3339)), 0600); err != nil {
		t.Fatal(err)
	}
	request := withBlocklistID(httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{}`)), "unsafe_source")
	skipped := httptest.NewRecorder()
	server.handleAdminBlocklistUpdateAPI(skipped, request)
	if skipped.Code != http.StatusOK || !strings.Contains(skipped.Body.String(), `"status":"skipped"`) || !strings.Contains(skipped.Body.String(), `"error_code":"UPDATE_THROTTLED"`) {
		t.Fatalf("recent update status/body = %d/%s", skipped.Code, skipped.Body.String())
	}
	request = withBlocklistID(httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"force":true}`)), "unsafe_source")
	response := httptest.NewRecorder()
	server.handleAdminBlocklistUpdateAPI(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("update status/body = %d/%s", response.Code, response.Body.String())
	}
	var result struct {
		OK   bool `json:"ok"`
		Data struct {
			Results []struct {
				Name      string `json:"name"`
				Status    string `json:"status"`
				ErrorCode string `json:"error_code"`
				Message   string `json:"message"`
			} `json:"results"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if !result.OK || len(result.Data.Results) != 1 || result.Data.Results[0].Name != "unsafe_source" || result.Data.Results[0].Status != "error" || result.Data.Results[0].ErrorCode != "UPDATE_FAILED" {
		t.Fatalf("update result = %+v", result)
	}
	if strings.Contains(response.Body.String(), "127.0.0.1") || strings.Contains(response.Body.String(), ":1/") {
		t.Fatalf("update response exposed target details: %s", response.Body.String())
	}

	missing := httptest.NewRecorder()
	server.handleAdminBlocklistUpdateAPI(missing, withBlocklistID(httptest.NewRequest(http.MethodPost, "/", nil), "missing"))
	if missing.Code != http.StatusNotFound || !strings.Contains(missing.Body.String(), `"error":"NOT_FOUND"`) || !strings.Contains(missing.Body.String(), `"ok":false`) {
		t.Fatalf("missing source response = %d/%s", missing.Code, missing.Body.String())
	}
}

func withBlocklistID(request *http.Request, id string) *http.Request {
	chiCtx := chi.NewRouteContext()
	chiCtx.URLParams.Add("id", id)
	return request.WithContext(context.WithValue(request.Context(), chi.RouteCtxKey, chiCtx))
}

func TestParseBlocklistDocumentNormalizesDomainsAndRejectsWildcardSuffix(t *testing.T) {
	entries, skipped, err := parseBlocklistDocument(strings.NewReader("EXAMPLE.test.\n*.example.test\n*.com\nhttp://bad.example\n"), "domain")
	if err != nil {
		t.Fatal(err)
	}
	if skipped != 2 || len(entries) != 2 || entries[0] != "example.test" || entries[1] != "*.example.test" {
		t.Fatalf("entries/skipped = %#v/%d", entries, skipped)
	}
}

func TestBlocklistDomainMatchUsesOriginAndSubmittedURLAndRestoresBody(t *testing.T) {
	s := &Server{DataDir: t.TempDir(), Config: config.Default()}
	s.Config.Server.Security.Blocklists.ExtraSources = []config.BlocklistSource{{ID: "domain_test", Type: "domain", URL: "https://lists.example.test/domains", Enabled: true}}
	path := filepath.Join(s.blocklistDirectory(), "domain_test.txt")
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("*.blocked.example\n"), 0600); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest("POST", "/submit", strings.NewReader(`{"target_url":"https://store.blocked.example/item?token=secret"}`))
	request.Header.Set("Content-Type", "application/json")
	request.Host = "blocked.example"
	source, blocked, err := s.blocklistDomainMatch(request)
	if err != nil || !blocked || source != "domain_test" {
		t.Fatalf("match = %q, %t, %v", source, blocked, err)
	}
	body := make([]byte, request.ContentLength)
	if _, err := request.Body.Read(body); err != nil && len(body) > 0 {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), "token=secret") {
		t.Fatalf("request body was not restored: %s", body)
	}
	noTarget := httptest.NewRequest("GET", "https://blocked.example/", nil)
	_, blocked, err = s.blocklistDomainMatch(noTarget)
	if err != nil || blocked {
		t.Fatalf("Host header was treated as a domain target: blocked=%t err=%v", blocked, err)
	}
}

func TestBlocklistIPMatchLoadsConfiguredSource(t *testing.T) {
	s := &Server{DataDir: t.TempDir(), Config: config.Default()}
	s.Config.Server.Security.Blocklists.ExtraSources = []config.BlocklistSource{{ID: "ip_test", Type: "ip", URL: "https://lists.example.test/ip", Enabled: true}}
	path := filepath.Join(s.blocklistDirectory(), "ip_test.txt")
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("198.51.100.0/24\n"), 0600); err != nil {
		t.Fatal(err)
	}
	source, blocked, err := s.blocklistIPMatch(netip.MustParseAddr("198.51.100.9"))
	if err != nil || !blocked || source != "ip_test" {
		t.Fatalf("match = %q, %t, %v", source, blocked, err)
	}
}
