package server

import (
	"crypto/sha256"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/casapps/casspeed/src/common/i18n"
	"github.com/casapps/casspeed/src/config"
)

func TestAdminGeoIPAndMetricsPagesRenderFunctionalControls(t *testing.T) {
	server := newRouteDriftServer(t)
	tests := []struct {
		name, path string
		handler    http.HandlerFunc
		required   []string
	}{
		{name: "GeoIP", path: "/server/administration/network/geoip", handler: server.handleAdminGeoIPPage, required: []string{"name=\"deny_countries\"", "name=\"allow_countries\"", "content_restrictions", "presets", "geoip_update", "0 3 * * 0", `action="/server/administration/network/geoip/update"`, "Update now", "Build time (UTC)", "Size (bytes)", "Last updated", "<table"}},
		{name: "metrics", path: "/server/administration/metrics", handler: server.handleAdminMetricsPage, required: []string{"name=\"enabled\"", "name=\"root_enabled\"", "include_system", "include_runtime", "allow_unauthenticated", "/server/metrics/prometheus", `value="xxxxx"`}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "http://casspeed.test"+test.path, nil)
			response := httptest.NewRecorder()
			test.handler(response, request)
			if response.Code != http.StatusOK {
				t.Fatalf("GET page returned %d: %s", response.Code, response.Body.String())
			}
			body := response.Body.String()
			for _, fragment := range test.required {
				if !strings.Contains(body, fragment) {
					t.Errorf("page is missing %q", fragment)
				}
			}
			if !strings.Contains(body, `<main id="main-content"`) || !strings.Contains(body, `class="section-card"`) {
				t.Fatal("page did not render inside the shared admin shell")
			}
		})
	}
}

func TestGeoIPAdminLastUpdatedFormatsOnlyValidMarkers(t *testing.T) {
	directory := t.TempDir()
	request := httptest.NewRequest(http.MethodGet, "https://casspeed.test/", nil)
	notAvailable := "not available"
	if got := geoIPAdminLastUpdated(request, directory, "country", notAvailable); got != notAvailable {
		t.Fatalf("missing marker = %q, want %q", got, notAvailable)
	}
	marker := "2026-12-01T03:00:00-05:00"
	if err := os.WriteFile(filepath.Join(directory, "country.last_updated"), []byte(marker), 0600); err != nil {
		t.Fatal(err)
	}
	updatedAt, err := time.Parse(time.RFC3339, marker)
	if err != nil {
		t.Fatal(err)
	}
	want := i18n.FormatTimeInZone(updatedAt.In(requestTimeZone(request)), "en", requestTimeZone(request))
	if got := geoIPAdminLastUpdated(request, directory, "country", notAvailable); got != want {
		t.Fatalf("formatted marker = %q, want localized value %q", got, want)
	}
	if err := os.WriteFile(filepath.Join(directory, "country.last_updated"), []byte("yesterday"), 0600); err != nil {
		t.Fatal(err)
	}
	if got := geoIPAdminLastUpdated(request, directory, "country", notAvailable); got != notAvailable {
		t.Fatalf("malformed marker = %q, want %q", got, notAvailable)
	}
}

func TestAdminGeoIPPagePersistsValidatedCountryRulesAndPresets(t *testing.T) {
	server := newRouteDriftServer(t)
	path := "/server/administration/network/geoip"
	post := httptest.NewRequest(http.MethodPost, "http://casspeed.test"+path, strings.NewReader(url.Values{
		"csrf_token":           {"page-csrf"},
		"deny_countries":       {"cn, ru"},
		"allow_countries":      {""},
		"unknown_behavior":     {"allow"},
		"tor_behavior":         {"block"},
		"content_restrictions": {`{"US":["speedtest:test-1"],"UNKNOWN":["speedtest:test-2"]}`},
		"presets":              {"sample: us,ca"},
	}.Encode()))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post.Header.Set("Origin", "http://casspeed.test")
	post.AddCookie(&http.Cookie{Name: preferenceCSRFCookie, Value: "page-csrf"})
	response := httptest.NewRecorder()
	server.handleAdminGeoIPPage(response, post)
	if response.Code != http.StatusSeeOther {
		t.Fatalf("GeoIP save returned %d: %s", response.Code, response.Body.String())
	}
	if strings.Join(server.Config.Server.GeoIP.DenyCountries, ",") != "CN,RU" || server.Config.Server.GeoIP.TorBehavior != "block" {
		t.Fatalf("saved GeoIP policy = %#v", server.Config.Server.GeoIP)
	}
	if !geoIPContentIsRestricted(server.Config.Server.GeoIP.ContentRestrictions, "us", "speedtest:test-1") || len(server.Config.Server.GeoIP.Presets["sample"]) != 2 {
		t.Fatalf("content restrictions or presets were not saved: %#v", server.Config.Server.GeoIP)
	}
	if _, err := config.Load(server.ConfigPath); err != nil {
		t.Fatalf("saved GeoIP settings could not be loaded: %v", err)
	}
}

func TestAdminGeoIPPresetSaveAndLoadPrefillsWithoutApplying(t *testing.T) {
	server := newRouteDriftServer(t)
	server.Config.Server.GeoIP.DenyCountries = []string{"CA"}
	server.Config.Server.GeoIP.Presets = map[string][]string{"north-america": {"US", "CA"}}
	path := "/server/administration/network/geoip"

	postPreset := httptest.NewRequest(http.MethodPost, "http://casspeed.test"+path, strings.NewReader(url.Values{
		"csrf_token":           {"page-csrf"},
		"deny_countries":       {"de, fr"},
		"allow_countries":      {""},
		"unknown_behavior":     {"allow"},
		"tor_behavior":         {"allow"},
		"content_restrictions": {"{}"},
		"presets":              {"north-america: US,CA"},
		"preset_name":          {"europe"},
		"preset_source":        {"deny"},
	}.Encode()))
	postPreset.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	postPreset.Header.Set("Origin", "http://casspeed.test")
	postPreset.AddCookie(&http.Cookie{Name: preferenceCSRFCookie, Value: "page-csrf"})
	response := httptest.NewRecorder()
	server.handleAdminGeoIPPage(response, postPreset)
	if response.Code != http.StatusSeeOther {
		t.Fatalf("preset save returned %d: %s", response.Code, response.Body.String())
	}
	if got := strings.Join(server.Config.Server.GeoIP.DenyCountries, ","); got != "DE,FR" {
		t.Fatalf("saving preset did not save the submitted deny policy: %#v", server.Config.Server.GeoIP.DenyCountries)
	}
	if got := strings.Join(server.Config.Server.GeoIP.Presets["europe"], ","); got != "DE,FR" {
		t.Fatalf("saved preset countries = %q", got)
	}

	getPreset := httptest.NewRequest(http.MethodGet, "http://casspeed.test"+path+"?preset_source=allow&preset_name=north-america", nil)
	getResponse := httptest.NewRecorder()
	server.handleAdminGeoIPPage(getResponse, getPreset)
	if getResponse.Code != http.StatusOK || !strings.Contains(getResponse.Body.String(), `name="deny_countries"`) {
		t.Fatalf("preset selection page returned %d: %s", getResponse.Code, getResponse.Body.String())
	}
	if !strings.Contains(getResponse.Body.String(), ">US, CA</textarea>") || strings.Join(server.Config.Server.GeoIP.AllowCountries, ",") != "" {
		t.Fatal("loading preset did not prefill the allow list without applying it")
	}
}

func TestGeoIPPresetsRoundTripEmptyCountryList(t *testing.T) {
	presets := map[string][]string{"allow-all": {}}
	encoded := formatGeoIPPresets(presets)
	decoded, err := parseGeoIPPresets(encoded)
	if err != nil {
		t.Fatalf("parse empty GeoIP preset: %v", err)
	}
	if values, exists := decoded["allow-all"]; !exists || len(values) != 0 {
		t.Fatalf("empty GeoIP preset round trip = %#v, want named empty list", decoded)
	}
}

func TestGeoIPContentRestrictionMatchesOnlyExactStableResourceID(t *testing.T) {
	restrictions := map[string][]string{"US": {"speedtest:result-1"}, "UNKNOWN": {"speedtest:result-2"}}
	if !geoIPContentIsRestricted(restrictions, "us", "speedtest:result-1") {
		t.Fatal("configured country content restriction did not match")
	}
	for _, test := range []struct{ country, id string }{{"CA", "speedtest:result-1"}, {"US", "speedtest:result-10"}, {"US", "result-1"}} {
		if geoIPContentIsRestricted(restrictions, test.country, test.id) {
			t.Errorf("unexpected content restriction for country=%q id=%q", test.country, test.id)
		}
	}
}

func TestAdminMetricsPagePersistsConfigAndRefreshesPrometheus(t *testing.T) {
	server := newRouteDriftServer(t)
	server.Config.Server.Metrics.IncludeSystem = false
	post := httptest.NewRequest(http.MethodPost, "http://casspeed.test/server/administration/metrics", strings.NewReader(url.Values{
		"csrf_token":            {"page-csrf"},
		"enabled":               {"true"},
		"root_enabled":          {"false"},
		"include_runtime":       {"true"},
		"allow_unauthenticated": {""},
	}.Encode()))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post.Header.Set("Origin", "http://casspeed.test")
	post.AddCookie(&http.Cookie{Name: preferenceCSRFCookie, Value: "page-csrf"})
	response := httptest.NewRecorder()
	server.handleAdminMetricsPage(response, post)
	if response.Code != http.StatusSeeOther {
		t.Fatalf("metrics save returned %d: %s", response.Code, response.Body.String())
	}
	if !server.Config.Server.Metrics.IncludeRuntime || server.Config.Server.Metrics.IncludeSystem || server.Config.Server.Metrics.Auth.AllowUnauthenticated || server.Config.Server.Metrics.Root.Enabled {
		t.Fatalf("metrics settings were not saved: %#v", server.Config.Server.Metrics)
	}
	if _, exists := server.routeRegistry.Match(http.MethodGet, "/metrics"); exists {
		t.Fatal("disabled root metrics alias remained registered")
	}
	if _, err := config.Load(server.ConfigPath); err != nil {
		t.Fatalf("saved metrics settings could not be loaded: %v", err)
	}
}

func TestAdminMetricsPageRotatesOnlyBlankServiceToken(t *testing.T) {
	server := newRouteDriftServer(t)
	server.SecretsPath = filepath.Join(t.TempDir(), "secrets.yml")
	if err := os.WriteFile(server.SecretsPath, []byte("server:\n  metrics:\n    auth:\n      tokens:\n        prometheus: mtr_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n"), 0600); err != nil {
		t.Fatal(err)
	}
	server.metricsTokenHashes = map[string][32]byte{
		"prometheus": sha256.Sum256([]byte("mtr_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")),
		"grafana":    sha256.Sum256([]byte("mtr_BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB")),
		"loki":       sha256.Sum256([]byte("mtr_CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC")),
	}
	post := httptest.NewRequest(http.MethodPost, "http://casspeed.test/server/administration/metrics", strings.NewReader(url.Values{
		"csrf_token":            {"page-csrf"},
		"enabled":               {"true"},
		"root_enabled":          {"true"},
		"include_system":        {"true"},
		"include_runtime":       {"true"},
		"allow_unauthenticated": {""},
		"token_prometheus":      {""},
		"token_grafana":         {"xxxxx"},
		"token_loki":            {"xxxxx"},
	}.Encode()))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post.Header.Set("Origin", "http://casspeed.test")
	post.AddCookie(&http.Cookie{Name: preferenceCSRFCookie, Value: "page-csrf"})
	response := httptest.NewRecorder()
	server.handleAdminMetricsPage(response, post)
	if response.Code != http.StatusSeeOther {
		t.Fatalf("metrics token rotation returned %d: %s", response.Code, response.Body.String())
	}
	secrets, err := config.LoadOrCreateSecrets(server.SecretsPath)
	if err != nil {
		t.Fatal(err)
	}
	if secrets.MetricsTokens["prometheus"] == "mtr_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" || server.metricsTokenHashes["prometheus"] != sha256.Sum256([]byte(secrets.MetricsTokens["prometheus"])) {
		t.Fatal("blank Prometheus token was not rotated and activated")
	}
	if server.metricsTokenHashes["grafana"] != sha256.Sum256([]byte("mtr_BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB")) || server.metricsTokenHashes["loki"] != sha256.Sum256([]byte("mtr_CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC")) {
		t.Fatal("masked Grafana or Loki token changed unexpectedly")
	}
	if strings.Contains(response.Body.String(), secrets.MetricsTokens["prometheus"]) {
		t.Fatal("metrics page exposed the rotated bearer token")
	}
}
