package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/casapps/casspeed/src/config"
)

func TestAdminSSLAPIExposesOnlyWritableSettingsAndMetadata(t *testing.T) {
	cfg := config.Default()
	cfg.Server.SSL = config.SSLConfig{Enabled: true, Cert: "/etc/certs/server.pem", Key: "/etc/certs/server.key", MinVersion: "TLS1.2"}
	s := &Server{Config: cfg, ConfigPath: filepath.Join(t.TempDir(), "server.yml"), encryptionKey: []byte("0123456789abcdef0123456789abcdef")}
	get := httptest.NewRecorder()
	s.handleAdminSSLAPI(get, httptest.NewRequest(http.MethodGet, "/", nil))
	if get.Code != http.StatusOK || !strings.Contains(get.Body.String(), `"certificate_source":"none"`) || strings.Contains(get.Body.String(), "server.key") || strings.Contains(get.Body.String(), `"key"`) {
		t.Fatalf("GET status/body = %d %s", get.Code, get.Body.String())
	}
	patch := httptest.NewRequest(http.MethodPatch, "/", strings.NewReader(`{"enabled":false,"key":"********"}`))
	updated := httptest.NewRecorder()
	s.handleAdminSSLAPI(updated, patch)
	if updated.Code != http.StatusBadRequest {
		t.Fatalf("PATCH accepted an unsupported private-key field: %d %s", updated.Code, updated.Body.String())
	}
	patch = httptest.NewRequest(http.MethodPatch, "/", strings.NewReader(`{"enabled":false,"letsencrypt":{"domains":["www.example.com"]}}`))
	updated = httptest.NewRecorder()
	s.handleAdminSSLAPI(updated, patch)
	if updated.Code != http.StatusAccepted {
		t.Fatalf("valid PATCH status/body = %d %s", updated.Code, updated.Body.String())
	}
	if s.Config.Server.SSL.Key != "/etc/certs/server.key" || s.Config.Server.SSL.Enabled || len(s.Config.Server.SSL.LetsEncrypt.Domains) != 1 {
		t.Fatalf("PATCH did not preserve private key or apply writable values: %+v", s.Config.Server.SSL)
	}
	for _, secret := range []string{"server.key", "server.pem", "dns_credentials", "private_key"} {
		if strings.Contains(updated.Body.String(), secret) {
			t.Fatalf("PATCH response disclosed %q: %s", secret, updated.Body.String())
		}
	}
}

func TestValidateSSLSettings(t *testing.T) {
	valid := config.SSLConfig{MinVersion: "TLS 1.3"}
	if err := validateSSLSettings(valid); err != nil {
		t.Fatalf("valid settings rejected: %v", err)
	}
	for name, settings := range map[string]config.SSLConfig{
		"unsupported TLS":       {MinVersion: "TLS1.1"},
		"unpaired certificate":  {MinVersion: "TLS1.2", Cert: "/etc/cert.pem"},
		"missing contact email": {MinVersion: "TLS1.2", LetsEncrypt: config.LetsEncryptConfig{Enabled: true}},
		"unsupported challenge": {MinVersion: "TLS1.2", LetsEncrypt: config.LetsEncryptConfig{Challenge: "http"}},
		"duplicate domains":     {MinVersion: "TLS1.2", LetsEncrypt: config.LetsEncryptConfig{Challenge: "dns-01", Domains: []string{"example.com", "EXAMPLE.COM."}}},
		"wildcard without dns":  {MinVersion: "TLS1.2", LetsEncrypt: config.LetsEncryptConfig{Challenge: "http-01", Domains: []string{"*.example.com"}}},
		"private domain":        {MinVersion: "TLS1.2", LetsEncrypt: config.LetsEncryptConfig{Challenge: "dns-01", Domains: []string{"example.local"}}},
	} {
		t.Run(name, func(t *testing.T) {
			if err := validateSSLSettings(settings); err == nil {
				t.Fatal("invalid SSL settings accepted")
			}
		})
	}
	tooMany := make([]string, 101)
	for index := range tooMany {
		tooMany[index] = fmt.Sprintf("node%d.example.com", index)
	}
	if err := validateSSLSettings(config.SSLConfig{MinVersion: "TLS1.2", LetsEncrypt: config.LetsEncryptConfig{Challenge: "dns-01", Domains: tooMany}}); err == nil {
		t.Fatal("more than 100 ACME domains were accepted")
	}
}

func TestValidateSSLAPIPatchTypesRejectNullAndUnsupportedFields(t *testing.T) {
	for _, patch := range []map[string]json.RawMessage{
		{"enabled": json.RawMessage("null")},
		{"letsencrypt": json.RawMessage(`null`)},
		{"letsencrypt": json.RawMessage(`{"domains":null}`)},
		{"letsencrypt": json.RawMessage(`{"staging":true}`)},
	} {
		if err := validateSSLAPIPatchTypes(patch); err == nil {
			t.Errorf("invalid SSL patch types accepted: %#v", patch)
		}
	}
}

func TestAdminSSLSettingsPersistenceFailureRestoresRuntimeConfig(t *testing.T) {
	directory := t.TempDir()
	cfg := config.Default()
	cfg.Server.SSL.Enabled = true
	s := &Server{Config: cfg, ConfigPath: directory}
	request := httptest.NewRequest(http.MethodPatch, "/", strings.NewReader(`{"enabled":false}`))
	response := httptest.NewRecorder()
	s.handleAdminSSLAPI(response, request)
	if response.Code != http.StatusInternalServerError {
		t.Fatalf("PATCH status = %d, want persistence failure: %s", response.Code, response.Body.String())
	}
	if !s.Config.Server.SSL.Enabled {
		t.Fatal("runtime SSL settings changed despite failed persistence")
	}
}

func TestSSLSettingsSaveKeepsCredentialSecretsUnchanged(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	secretsPath := filepath.Join(directory, "secrets.yml")
	secrets := "server:\n  ssl:\n    letsencrypt:\n      dns_credentials:\n        CF_DNS_API_TOKEN: enc:v1:opaque\n"
	if err := os.WriteFile(secretsPath, []byte(secrets), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Server.SSL.LetsEncrypt.DNSCredentials = map[string]string{"CF_DNS_API_TOKEN": "enc:v1:opaque"}
	if err := saveSSLSettingsConfig(cfg, configPath); err != nil {
		t.Fatal(err)
	}
	if cfg.Server.SSL.LetsEncrypt.DNSCredentials["CF_DNS_API_TOKEN"] != "enc:v1:opaque" {
		t.Fatal("settings save did not restore in-memory DNS credentials")
	}
	storedSecrets, err := os.ReadFile(secretsPath)
	if err != nil || string(storedSecrets) != secrets {
		t.Fatalf("settings save changed DNS secrets: %q, %v", storedSecrets, err)
	}
	storedConfig, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(storedConfig), "CF_DNS_API_TOKEN") || strings.Contains(string(storedConfig), "enc:v1:opaque") {
		t.Fatal("settings save wrote DNS credentials to server.yml")
	}
}
