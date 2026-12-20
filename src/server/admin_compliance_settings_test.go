package server

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/casapps/casspeed/src/config"
)

func TestAdminComplianceStandardUpdatePersistsCanonicalSetting(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "server.d"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "server.d", "privacy.yml"), []byte("server:\n  privacy:\n    hash_report_ips: true\n"), 0600); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(dir, "server.yml")
	loaded, err := config.Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{ConfigPath: configPath, Config: loaded}
	request := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/compliance/standards", strings.NewReader(`{"standard":"gdpr","enabled":true}`))
	response := httptest.NewRecorder()
	s.handleAdminComplianceAPI(response, request)
	if response.Code != http.StatusOK || !s.Config.Server.Compliance["gdpr"] {
		t.Fatalf("compliance update = %d %s; config=%v", response.Code, response.Body.String(), s.Config.Server.Compliance)
	}
	data, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"compliance:", "gdpr: true"} {
		if !strings.Contains(string(data), expected) {
			t.Errorf("saved base config lacks %q: %s", expected, data)
		}
	}
	data, err = os.ReadFile(filepath.Join(dir, "server.d", "privacy.yml"))
	if err != nil || !strings.Contains(string(data), "hash_report_ips: true") {
		t.Fatalf("privacy drop-in changed unexpectedly: %s, %v", data, err)
	}
}

func TestAdminComplianceStandardUpdateRejectsUnknownAndMalformed(t *testing.T) {
	s := &Server{ConfigPath: filepath.Join(t.TempDir(), "server.yml"), Config: &config.Config{}}
	for _, body := range []string{`{"standard":"unknown","enabled":true}`, `{"standard":"gdpr"}`, `{"standard":"gdpr","enabled":true,"extra":1}`} {
		request := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/compliance/standards", strings.NewReader(body))
		response := httptest.NewRecorder()
		s.handleAdminComplianceAPI(response, request)
		if response.Code != http.StatusUnprocessableEntity {
			t.Errorf("body %s returned %d: %s", body, response.Code, response.Body.String())
		}
	}
}
