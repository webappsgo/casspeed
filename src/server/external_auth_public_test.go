package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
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
