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

func TestAdminRateLimitAPIRejectsMalformedAndUnsupportedPatches(t *testing.T) {
	server := minimalServer()
	server.ConfigPath = filepath.Join(t.TempDir(), "server.yml")
	original := server.Config.Server.RateLimit
	tests := []struct {
		name   string
		method string
		body   string
		status int
		allow  string
	}{
		{name: "unsupported method", method: http.MethodPut, status: http.StatusMethodNotAllowed, allow: "GET, PATCH"},
		{name: "malformed JSON", method: http.MethodPatch, body: `{"read":`, status: http.StatusBadRequest},
		{name: "trailing JSON", method: http.MethodPatch, body: `{"read":{"requests":42,"window":60}} {}`, status: http.StatusBadRequest},
		{name: "unknown setting", method: http.MethodPatch, body: `{"other":{}}`, status: http.StatusBadRequest},
		{name: "unknown nested setting", method: http.MethodPatch, body: `{"read":{"requests":42,"window":60,"burst":2}}`, status: http.StatusBadRequest},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			response := httptest.NewRecorder()
			request := httptest.NewRequest(test.method, "/", strings.NewReader(test.body))
			server.handleAdminRateLimitAPI(response, request)
			if response.Code != test.status {
				t.Fatalf("response status = %d, want %d: %s", response.Code, test.status, response.Body.String())
			}
			if test.allow != "" && response.Header().Get("Allow") != test.allow {
				t.Fatalf("Allow header = %q, want %q", response.Header().Get("Allow"), test.allow)
			}
			if server.Config.Server.RateLimit != original {
				t.Fatalf("rejected request changed rate limits: %+v", server.Config.Server.RateLimit)
			}
		})
	}
}

func TestAdminRateLimitAPIRollsBackWhenPersistenceFails(t *testing.T) {
	server := minimalServer()
	blockedPath := filepath.Join(t.TempDir(), "server.yml")
	if err := os.Mkdir(blockedPath, 0700); err != nil {
		t.Fatal(err)
	}
	server.ConfigPath = blockedPath
	original := server.Config.Server.RateLimit
	request := httptest.NewRequest(http.MethodPatch, "/", strings.NewReader(`{"read":{"requests":42,"window":60}}`))
	response := httptest.NewRecorder()
	server.handleAdminRateLimitAPI(response, request)
	if response.Code != http.StatusInternalServerError {
		t.Fatalf("persistence failure status = %d, want %d: %s", response.Code, http.StatusInternalServerError, response.Body.String())
	}
	if server.Config.Server.RateLimit != original {
		t.Fatalf("failed persistence retained changed limits: %+v", server.Config.Server.RateLimit)
	}
}

func TestValidateRateLimitBoundsEveryClass(t *testing.T) {
	valid := config.Default().Server.RateLimit
	if err := validateRateLimit(valid); err != nil {
		t.Fatalf("default limits rejected: %v", err)
	}
	invalid := []config.RateLimit{valid, valid, valid, valid, valid, valid, valid, valid, valid}
	invalid[0].Read.Requests = 1_000_001
	invalid[1].Read.Window = 0
	invalid[2].Write.Requests = 0
	invalid[3].Health.Window = 31_536_001
	invalid[4].Strict.Requests = -1
	invalid[5].AuthFailures.Window = 0
	invalid[6].Auth.Login.Requests = 0
	invalid[7].Auth.PasswordReset.Window = 0
	invalid[8].Auth.Registration.Requests = 0
	for index, limits := range invalid {
		if err := validateRateLimit(limits); err == nil {
			t.Errorf("invalid rate limit case %d was accepted", index)
		}
	}
	zeroBurst := valid
	zeroBurst.GlobalBurst = 0
	if err := validateRateLimit(zeroBurst); err == nil {
		t.Fatal("zero global burst was accepted")
	}
}
