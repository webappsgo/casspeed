package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/casapps/casspeed/src/config"
)

func TestPublicExternalAuthProvidersShowsOnlyEnabledProviders(t *testing.T) {
	cfg := config.Default()
	cfg.Server.Auth.LDAP.Enabled = true
	cfg.Server.Auth.LDAP.Providers = []config.LDAPProviderConfig{
		{Name: "active", DisplayName: "Directory", Enabled: true},
		{Name: "inactive", DisplayName: "Disabled Directory"},
	}
	server := &Server{Config: cfg}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/auth/ldap", nil)
	response := httptest.NewRecorder()
	server.handlePublicExternalAuthProviders("ldap")(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("provider list status = %d, body %s", response.Code, response.Body.String())
	}
	var payload struct {
		OK   bool `json:"ok"`
		Data []struct {
			Name        string `json:"name"`
			DisplayName string `json:"display_name"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode provider list: %v", err)
	}
	if !payload.OK || len(payload.Data) != 1 || payload.Data[0].Name != "active" || payload.Data[0].DisplayName != "Directory" {
		t.Fatalf("provider list = %#v", payload)
	}
}

func TestPublicExternalAuthProvidersHidesFamilyWhenDisabled(t *testing.T) {
	cfg := config.Default()
	cfg.Server.Auth.SAML.Providers = []config.SAMLProviderConfig{{Name: "active", Enabled: true}}
	server := &Server{Config: cfg}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/auth/saml", nil)
	response := httptest.NewRecorder()
	server.handlePublicExternalAuthProviders("saml")(response, request)
	if response.Code != http.StatusOK || response.Body.String() != "{\"data\":[],\"ok\":true}\n" {
		t.Fatalf("disabled family response = %d %s", response.Code, response.Body.String())
	}
}

func TestSAMLProviderChooserIsServerRenderedAndUnavailableWhenDisabled(t *testing.T) {
	cfg := config.Default()
	cfg.Server.Auth.SAML.Enabled = true
	cfg.Server.Auth.SAML.Providers = []config.SAMLProviderConfig{
		{Name: "active", DisplayName: "Example Identity", Enabled: true},
		{Name: "inactive", DisplayName: "Disabled Identity"},
	}
	server := &Server{Config: cfg}
	request := httptest.NewRequest(http.MethodGet, "/server/auth/saml", nil)
	response := httptest.NewRecorder()
	server.handleSAMLLoginChooser(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `href="/server/auth/saml/active"`) || strings.Contains(response.Body.String(), "inactive") {
		t.Fatalf("SAML chooser response = %d %s", response.Code, response.Body.String())
	}

	cfg.Server.Auth.SAML.Enabled = false
	response = httptest.NewRecorder()
	server.handleSAMLLoginChooser(response, request)
	if response.Code != http.StatusNotFound {
		t.Fatalf("disabled SAML chooser status = %d, want 404", response.Code)
	}
}

func TestSharedLoginLinksEnabledExternalProviderChoosers(t *testing.T) {
	cfg := config.Default()
	cfg.Server.Auth.LDAP.Enabled = true
	cfg.Server.Auth.LDAP.Providers = []config.LDAPProviderConfig{{Name: "ldap", Enabled: true}}
	cfg.Server.Auth.SAML.Enabled = true
	cfg.Server.Auth.SAML.Providers = []config.SAMLProviderConfig{{Name: "saml", Enabled: true}}
	server := &Server{Config: cfg}
	response := httptest.NewRecorder()
	server.renderSharedLogin(response, httptest.NewRequest(http.MethodGet, "/server/auth/login", nil), http.StatusOK, "")
	for _, path := range []string{"/server/auth/ldap", "/server/auth/saml"} {
		if !strings.Contains(response.Body.String(), `href="`+path+`"`) {
			t.Errorf("shared login is missing external provider chooser %s", path)
		}
	}
}
