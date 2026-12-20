package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/casapps/casspeed/src/cache"
	"github.com/casapps/casspeed/src/config"
)

func TestAdminNetworkAPIsExposeCurrentConfiguration(t *testing.T) {
	server := minimalServer()
	server.DataDir = t.TempDir()

	for _, test := range []struct {
		name    string
		path    string
		handler http.HandlerFunc
		fields  []string
	}{
		{name: "network", path: "/api/v1/server/administration/network", handler: server.handleAdminNetworkAPI, fields: []string{"address", "port", "protocol", "tls", "trusted_proxies", "tor", "i2p"}},
		{name: "geoip", path: "/api/v1/server/administration/network/geoip", handler: server.handleAdminGeoIPAPI, fields: []string{"deny_countries", "allow_countries", "unknown_behavior", "tor_behavior", "content_restrictions", "presets", "databases"}},
		{name: "privacy", path: "/api/v1/server/administration/privacy", handler: server.handlePrivacyAdminAPI, fields: []string{"consent", "retention", "cookies"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			response := httptest.NewRecorder()
			test.handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, test.path, nil))
			if response.Code != http.StatusOK {
				t.Fatalf("GET status = %d: %s", response.Code, response.Body.String())
			}
			var payload map[string]any
			if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
				t.Fatal(err)
			}
			data, ok := payload["data"].(map[string]any)
			if !ok {
				t.Fatalf("response has no data object: %#v", payload)
			}
			for _, field := range test.fields {
				if _, ok := data[field]; !ok {
					t.Errorf("response is missing %q: %#v", field, data)
				}
			}
			if test.name == "geoip" {
				if len(data) != 7 {
					t.Errorf("GeoIP data fields = %v, want exactly the seven policy/database fields", data)
				}
				if _, exists := data["action"]; exists {
					t.Error("GeoIP response must expose unknown_behavior and tor_behavior without the legacy action field")
				}
				rows, ok := data["databases"].([]any)
				if !ok {
					t.Fatalf("GeoIP databases are not an array: %#v", data["databases"])
				}
				wantTypes := map[string]string{"origin-asn.mmdb": "ASN (compat=GeoLite2-ASN)", "user-country.mmdb": "Country (compat=GeoLite2-Country)", "dbip-city-ipv4.mmdb": "city ipv4", "dbip-city-ipv6.mmdb": "city ipv6"}
				for _, row := range rows {
					database, ok := row.(map[string]any)
					if !ok {
						t.Errorf("GeoIP database row has unexpected type: %#v", row)
						continue
					}
					file, _ := database["file"].(string)
					if got, exists := wantTypes[file]; exists && database["database_type"] != got {
						t.Errorf("GeoIP database %s type = %#v, want %q", file, database["database_type"], got)
					}
					for _, key := range []string{"build_epoch", "size"} {
						if _, ok := database[key]; !ok {
							t.Errorf("GeoIP database %s omits %q metadata", file, key)
						}
					}
					delete(wantTypes, file)
				}
				if len(wantTypes) != 0 {
					t.Errorf("GeoIP response is missing database types: %#v", wantTypes)
				}
			}
		})
	}
}

func TestGeoIPMetadataCacheContainsOnlyDatabaseMetadata(t *testing.T) {
	server := minimalServer()
	server.DataDir = t.TempDir()
	client, err := cache.New(config.CacheConfig{Type: "memory"}, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	server.Cache = client
	if err := server.refreshGeoIPMetadataCache(context.Background()); err != nil {
		t.Fatal(err)
	}
	value, err := client.Get(context.Background(), "geoip:info")
	if err != nil {
		t.Fatal(err)
	}
	var metadata struct {
		Databases []map[string]any `json:"databases"`
	}
	if err := json.Unmarshal([]byte(value), &metadata); err != nil {
		t.Fatal(err)
	}
	if len(metadata.Databases) != 4 {
		t.Fatalf("cached GeoIP database count = %d, want 4", len(metadata.Databases))
	}
	for _, database := range metadata.Databases {
		for _, field := range []string{"file", "database_type", "build_epoch", "size"} {
			if _, exists := database[field]; !exists {
				t.Errorf("cached database metadata %#v omits %q", database, field)
			}
		}
		if _, exists := database["data"]; exists {
			t.Errorf("cached GeoIP metadata unexpectedly includes a database payload")
		}
	}
}

func TestAdminGeoIPAPIRejectsLegacyActionField(t *testing.T) {
	server := minimalServer()
	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/network/geoip", strings.NewReader(`{"action":"block"}`))
	server.handleAdminGeoIPAPI(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("legacy action field returned %d: %s", response.Code, response.Body.String())
	}
}

func TestAdminGeoIPAPIUsesUnprocessableEntityForInvalidValues(t *testing.T) {
	tooManyCountries := make([]string, 251)
	for index := range tooManyCountries {
		tooManyCountries[index] = "US"
	}
	tooManyPresets, err := json.Marshal(map[string]any{"presets": map[string][]string{"large": tooManyCountries}})
	if err != nil {
		t.Fatal(err)
	}
	for _, body := range []string{`{"unknown_behavior":"deny"}`, `{"unknown_behavior":""}`, `{"unknown_behavior":null}`, `{"deny_countries":null}`, `{"presets":{"Invalid":["US"]}}`, `{"presets":{"empty":null}}`, string(tooManyPresets)} {
		server := minimalServer()
		response := httptest.NewRecorder()
		request := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/network/geoip", strings.NewReader(body))
		server.handleAdminGeoIPAPI(response, request)
		if response.Code != http.StatusUnprocessableEntity {
			t.Errorf("invalid GeoIP value response for %s = %d: %s", body, response.Code, response.Body.String())
		}
	}
}

func TestAdminMetricsAPIReadsAndUpdatesSettingsWithoutReturningTokens(t *testing.T) {
	server := minimalServer()
	configDir := t.TempDir()
	server.ConfigPath = filepath.Join(configDir, "server.yml")
	server.SecretsPath = filepath.Join(configDir, "secrets.yml")
	server.metricsTokenHashes = make(map[string][32]byte)

	get := httptest.NewRecorder()
	server.handleAdminMetricsAPI(get, httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/metrics", nil))
	if get.Code != http.StatusOK {
		t.Fatalf("GET status = %d: %s", get.Code, get.Body.String())
	}
	var initial map[string]any
	if err := json.Unmarshal(get.Body.Bytes(), &initial); err != nil {
		t.Fatal(err)
	}
	data, ok := initial["data"].(map[string]any)
	if !ok {
		t.Fatalf("GET response has no data object: %#v", initial)
	}
	for _, field := range []string{"enabled", "root_enabled", "include_system", "include_runtime", "allow_unauthenticated", "token_prometheus", "token_grafana", "token_loki"} {
		if _, exists := data[field]; !exists {
			t.Errorf("GET response omits %q: %#v", field, data)
		}
	}
	for _, field := range []string{"token_prometheus", "token_grafana", "token_loki"} {
		if data[field] != "xxxxx" {
			t.Errorf("GET %s = %#v, want masked value", field, data[field])
		}
	}

	patch := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/metrics", strings.NewReader(`{"include_system":false,"include_runtime":true,"allow_unauthenticated":false,"token_prometheus":"mtr_12345678901234567890123456789012"}`))
	patch.Header.Set("Content-Type", "application/json")
	updated := httptest.NewRecorder()
	server.handleAdminMetricsAPI(updated, patch)
	if updated.Code != http.StatusOK {
		t.Fatalf("PATCH status = %d: %s", updated.Code, updated.Body.String())
	}
	if !server.Config.Server.Metrics.Enabled || !server.Config.Server.Metrics.Root.Enabled || server.Config.Server.Metrics.IncludeSystem || !server.Config.Server.Metrics.IncludeRuntime {
		t.Fatalf("metrics settings were not applied: %#v", server.Config.Server.Metrics)
	}
	secrets, err := config.ReadSecrets(server.SecretsPath)
	if err != nil {
		t.Fatal(err)
	}
	if secrets.MetricsTokens["prometheus"] != "mtr_12345678901234567890123456789012" {
		t.Fatal("metrics token was not persisted")
	}
	if strings.Contains(updated.Body.String(), secrets.MetricsTokens["prometheus"]) {
		t.Fatal("metrics token leaked in PATCH response")
	}
}
