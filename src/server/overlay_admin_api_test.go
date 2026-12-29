package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/casapps/casspeed/src/config"
	"github.com/casapps/casspeed/src/server/model"
)

func TestTorAdminAPIRendersValidatesAndPersistsConfiguration(t *testing.T) {
	s := minimalServer()
	s.ConfigPath = filepath.Join(t.TempDir(), "config", "server.yml")
	s.DataDir = filepath.Join(t.TempDir(), "data")
	s.LogDir = filepath.Join(t.TempDir(), "logs")
	candidate := s.Config.Server.Tor
	encoded, err := json.Marshal(candidate)
	if err != nil {
		t.Fatal(err)
	}
	call := func(handler http.HandlerFunc, method, body string) *httptest.ResponseRecorder {
		t.Helper()
		request := httptest.NewRequest(method, "/api/v1/server/administration/network/tor", strings.NewReader(body))
		if body != "" {
			request.Header.Set("Content-Type", "application/json")
		}
		response := httptest.NewRecorder()
		handler(response, request)
		return response
	}
	if response := call(s.handleTorAdminAPI, http.MethodGet, ""); response.Code != http.StatusOK {
		t.Fatalf("Tor config GET returned %d", response.Code)
	} else {
		body := response.Body.String()
		for _, field := range []string{`"binary_version"`, `"onion_address"`, `"binary_path"`, `"circuits_active"`} {
			if !strings.Contains(body, field) {
				t.Errorf("Tor status response is missing %s: %s", field, body)
			}
		}
		for _, obsolete := range []string{`"version"`, `"hostname"`, `"running"`} {
			if strings.Contains(body, obsolete) {
				t.Errorf("Tor status response contains obsolete key %s: %s", obsolete, body)
			}
		}
	}
	if response := call(s.handleTorAdminValidate, http.MethodPost, string(encoded)); response.Code != http.StatusOK {
		t.Fatalf("valid Tor config validation returned %d: %s", response.Code, response.Body.String())
	}
	if response := call(s.handleTorAdminValidate, http.MethodPost, `{}`); response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"valid":false`) || !strings.Contains(response.Body.String(), `"errors"`) {
		t.Fatalf("invalid Tor config validation returned %d: %s", response.Code, response.Body.String())
	}
	candidate.MaxCircuits = 0
	candidate.BandwidthRate = "1 MB"
	candidate.BandwidthBurst = "2 KB"
	invalidConfig, err := json.Marshal(candidate)
	if err != nil {
		t.Fatal(err)
	}
	var invalidResponse model.TorValidationEnvelope
	response := call(s.handleTorAdminValidate, http.MethodPost, string(invalidConfig))
	if response.Code != http.StatusOK {
		t.Fatalf("multi-error Tor config validation returned %d: %s", response.Code, response.Body.String())
	}
	if err := json.Unmarshal(response.Body.Bytes(), &invalidResponse); err != nil {
		t.Fatalf("decode Tor validation response: %v", err)
	}
	fields := make(map[string]bool, len(invalidResponse.Data.Errors))
	for _, validationError := range invalidResponse.Data.Errors {
		fields[validationError.Field] = true
	}
	if invalidResponse.Data.Valid || !fields["max_circuits"] || !fields["bandwidth_burst"] {
		t.Fatalf("Tor validation errors = %#v, want max_circuits and bandwidth_burst", invalidResponse.Data.Errors)
	}
	if response := call(s.handleTorAdminAPI, http.MethodPatch, `{}`); response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"valid":false`) || !strings.Contains(response.Body.String(), `"errors"`) {
		t.Fatalf("invalid Tor config PATCH returned %d: %s", response.Code, response.Body.String())
	}
	if response := call(s.handleTorAdminAPI, http.MethodPatch, string(encoded)); response.Code != http.StatusOK {
		t.Fatalf("Tor config PATCH returned %d: %s", response.Code, response.Body.String())
	} else if !strings.Contains(response.Body.String(), `"success":true`) || !strings.Contains(response.Body.String(), `"message":"Configuration saved. Tor restarting..."`) || !strings.Contains(response.Body.String(), `"state":"restarting"`) {
		t.Fatalf("Tor config PATCH returned an unexpected success envelope: %s", response.Body.String())
	}
	if response := call(s.handleTorAdminAPI, http.MethodPatch, `{`); response.Code != http.StatusBadRequest {
		t.Fatalf("malformed Tor config returned %d", response.Code)
	}
	if response := call(s.handleTorAdminAPI, http.MethodPost, ""); response.Code != http.StatusMethodNotAllowed {
		t.Fatalf("unsupported Tor config method returned %d", response.Code)
	}
}

func TestI2PAdminAPIRendersValidatesAndPersistsConfiguration(t *testing.T) {
	s := minimalServer()
	s.ConfigPath = filepath.Join(t.TempDir(), "config", "server.yml")
	s.DataDir = filepath.Join(t.TempDir(), "data")
	s.LogDir = filepath.Join(t.TempDir(), "logs")
	candidate := s.Config.Server.I2P
	encoded, err := json.Marshal(candidate)
	if err != nil {
		t.Fatal(err)
	}
	call := func(handler http.HandlerFunc, method, body string) *httptest.ResponseRecorder {
		t.Helper()
		request := httptest.NewRequest(method, "/api/v1/server/administration/network/i2p", strings.NewReader(body))
		if body != "" {
			request.Header.Set("Content-Type", "application/json")
		}
		response := httptest.NewRecorder()
		handler(response, request)
		return response
	}
	if response := call(s.handleI2PAdminAPI, http.MethodGet, ""); response.Code != http.StatusOK {
		t.Fatalf("I2P config GET returned %d", response.Code)
	}
	if response := call(s.handleI2PAdminValidate, http.MethodPost, string(encoded)); response.Code != http.StatusOK {
		t.Fatalf("valid I2P config validation returned %d: %s", response.Code, response.Body.String())
	}
	if response := call(s.handleI2PAdminValidate, http.MethodPost, `{}`); response.Code != http.StatusBadRequest {
		t.Fatalf("invalid I2P config validation returned %d", response.Code)
	}
	if response := call(s.handleI2PAdminAPI, http.MethodPatch, string(encoded)); response.Code != http.StatusOK {
		t.Fatalf("I2P config PATCH returned %d: %s", response.Code, response.Body.String())
	}
	if response := call(s.handleI2PAdminAPI, http.MethodPatch, `{`); response.Code != http.StatusBadRequest {
		t.Fatalf("malformed I2P config returned %d", response.Code)
	}
	if response := call(s.handleI2PAdminAPI, http.MethodPost, ""); response.Code != http.StatusMethodNotAllowed {
		t.Fatalf("unsupported I2P config method returned %d", response.Code)
	}
	if config.Default().Server.I2P.VirtualPort != candidate.VirtualPort {
		t.Fatal("test fixture no longer matches the default I2P port")
	}
}

func TestOverlayAdminCardsHaveAccessibleHeadings(t *testing.T) {
	s := newRouteDriftServer(t)
	for _, test := range []struct {
		name    string
		handler http.HandlerFunc
		labels  []string
	}{
		{name: "Tor", handler: s.handleTorAdminPage, labels: []string{"tor-runtime-title", "tor-configuration-title"}},
		{name: "I2P", handler: s.handleI2PAdminPage, labels: []string{"i2p-runtime-title", "i2p-configuration-title"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			response := httptest.NewRecorder()
			test.handler(response, httptest.NewRequest(http.MethodGet, "/server/administration/network/"+strings.ToLower(test.name), nil))
			if response.Code != http.StatusOK {
				t.Fatalf("page GET returned %d: %s", response.Code, response.Body.String())
			}
			for _, label := range test.labels {
				if !strings.Contains(response.Body.String(), `aria-labelledby="`+label+`"`) || !strings.Contains(response.Body.String(), `id="`+label+`"`) {
					t.Errorf("page is missing accessible section heading %q", label)
				}
			}
			if strings.Contains(response.Body.String(), `data-loading-text="overlay_admin.`) || !strings.Contains(response.Body.String(), `data-loading-text="Loading…"`) {
				t.Error("page submit controls are missing a translated loading label")
			}
		})
	}
}

func TestTorAddressReadyPageUsesToastWithoutNotificationCenterEvent(t *testing.T) {
	s := newRouteDriftServer(t)
	request := httptest.NewRequest(http.MethodGet, "/server/administration/network/tor?address_ready=1", nil)
	response := httptest.NewRecorder()
	s.handleTorAdminPage(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("Tor page GET returned %d: %s", response.Code, response.Body.String())
	}
	body := response.Body.String()
	if !strings.Contains(body, `data-toast-message="The new onion address is ready."`) || !strings.Contains(body, `data-toast-type="success"`) {
		t.Fatal("Tor address-ready page did not render the localized success toast payload")
	}
}
