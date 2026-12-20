package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/casapps/casspeed/src/config"
	"github.com/casapps/casspeed/src/logging"
)

func TestAdminSecurityPolicyAPIUpdatesAndResetsPolicy(t *testing.T) {
	directory := t.TempDir()
	logger, err := logging.New(filepath.Join(directory, "logs"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := logger.Close(context.Background()); err != nil {
			t.Errorf("close audit logger: %v", err)
		}
	}()
	cfg := config.Default()
	cfg.Server.Branding.Title = "Speed Lab"
	cfg.Server.FQDN = "speed.example.test"
	s := &Server{Config: cfg, ConfigPath: filepath.Join(directory, "server.yml"), Logger: logger}

	put := httptest.NewRequest(http.MethodPut, "/api/v1/server/administration/security/policy", strings.NewReader(`{"policy":"## {app_name} at {fqdn}"}`))
	putResponse := httptest.NewRecorder()
	s.handleAdminSecurityPolicyAPI(putResponse, put)
	var body struct {
		OK   bool                             `json:"ok"`
		Data securityDisclosurePolicyResponse `json:"data"`
	}
	if err := json.Unmarshal(putResponse.Body.Bytes(), &body); err != nil || putResponse.Code != http.StatusOK || !body.OK || body.Data.IsDefault || body.Data.Policy != "## Speed Lab at speed.example.test" {
		t.Fatalf("PUT policy = %d %s, err=%v", putResponse.Code, putResponse.Body.String(), err)
	}
	if strings.Contains(string(mustReadFile(t, s.ConfigPath)), "{app_name}") == false {
		t.Fatal("persisted policy should retain placeholders for runtime expansion")
	}

	get := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/security/policy", nil)
	getResponse := httptest.NewRecorder()
	s.handleAdminSecurityPolicyAPI(getResponse, get)
	if err := json.Unmarshal(getResponse.Body.Bytes(), &body); err != nil || getResponse.Code != http.StatusOK || body.Data.Policy != "## Speed Lab at speed.example.test" || body.Data.IsDefault {
		t.Fatalf("GET policy = %d %s, err=%v", getResponse.Code, getResponse.Body.String(), err)
	}

	delete := httptest.NewRequest(http.MethodDelete, "/api/v1/server/administration/security/policy", nil)
	deleteResponse := httptest.NewRecorder()
	s.handleAdminSecurityPolicyAPI(deleteResponse, delete)
	if err := json.Unmarshal(deleteResponse.Body.Bytes(), &body); err != nil || deleteResponse.Code != http.StatusOK || !body.Data.IsDefault || strings.TrimSpace(s.Config.Server.Pages.SecurityPolicy) != "" {
		t.Fatalf("DELETE policy = %d %s, err=%v", deleteResponse.Code, deleteResponse.Body.String(), err)
	}
}

func TestAdminSecurityPolicyAPIRejectsInvalidPolicy(t *testing.T) {
	s := &Server{Config: config.Default(), ConfigPath: filepath.Join(t.TempDir(), "server.yml")}
	for _, payload := range []string{
		`{"policy":"valid","unexpected":true}`,
		`{"policy":"` + strings.Repeat("x", securityDisclosurePolicyLimit+1) + `"}`,
		`{"policy":null}`,
	} {
		request := httptest.NewRequest(http.MethodPut, "/api/v1/server/administration/security/policy", strings.NewReader(payload))
		response := httptest.NewRecorder()
		s.handleAdminSecurityPolicyAPI(response, request)
		if response.Code != http.StatusUnprocessableEntity {
			t.Errorf("invalid PUT status = %d, want %d: %s", response.Code, http.StatusUnprocessableEntity, response.Body.String())
		}
	}
}

func mustReadFile(t *testing.T, path string) []byte {
	t.Helper()
	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return contents
}
