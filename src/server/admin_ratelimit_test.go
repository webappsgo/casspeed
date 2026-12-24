package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/casapps/casspeed/src/config"
)

func TestAdminRateLimitAPIReadsUpdatesAndRejectsInvalidSettings(t *testing.T) {
	s := &Server{Config: config.Default(), ConfigPath: filepath.Join(t.TempDir(), "server.yml")}
	get := httptest.NewRecorder()
	s.handleAdminRateLimitAPI(get, httptest.NewRequest(http.MethodGet, "/", nil))
	if get.Code != http.StatusOK {
		t.Fatalf("GET status = %d, want %d: %s", get.Code, http.StatusOK, get.Body.String())
	}
	var response struct {
		Settings config.RateLimit `json:"settings"`
	}
	if err := json.Unmarshal(get.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if response.Settings.Read.Requests != 120 || response.Settings.Auth.Login.Window != 900 {
		t.Fatalf("GET settings did not include rate-limit defaults: %+v", response.Settings)
	}

	patch := httptest.NewRequest(http.MethodPatch, "/", bytes.NewBufferString(`{"read":{"requests":42,"window":60}}`))
	updated := httptest.NewRecorder()
	s.handleAdminRateLimitAPI(updated, patch)
	if updated.Code != http.StatusOK {
		t.Fatalf("PATCH status = %d, want %d: %s", updated.Code, http.StatusOK, updated.Body.String())
	}
	if s.Config.Server.RateLimit.Read.Requests != 42 || s.Config.Server.RateLimit.Write.Requests != 10 {
		t.Fatalf("PATCH did not merge settings: %+v", s.Config.Server.RateLimit)
	}

	invalid := httptest.NewRequest(http.MethodPatch, "/", bytes.NewBufferString(`{"read":{"requests":0,"window":60}}`))
	rejected := httptest.NewRecorder()
	s.handleAdminRateLimitAPI(rejected, invalid)
	if rejected.Code != http.StatusBadRequest {
		t.Fatalf("invalid PATCH status = %d, want %d", rejected.Code, http.StatusBadRequest)
	}
	if s.Config.Server.RateLimit.Read.Requests != 42 {
		t.Fatal("invalid PATCH changed active rate limit")
	}
}

func TestParseAdminRateLimitFormRequiresValidAllAlwaysOnLimits(t *testing.T) {
	request := httptest.NewRequest(http.MethodPost, "/", bytes.NewBufferString("read_requests=120&read_window=60&write_requests=10&write_window=60&health_requests=120&health_window=60&strict_requests=10&strict_window=900&auth_failures_requests=5&auth_failures_window=900&auth_login_requests=5&auth_login_window=900&auth_password_reset_requests=3&auth_password_reset_window=3600&auth_registration_requests=5&auth_registration_window=3600&global_burst=240"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if err := request.ParseForm(); err != nil {
		t.Fatal(err)
	}
	limits, err := parseAdminRateLimitForm(request)
	if err != nil {
		t.Fatal(err)
	}
	if limits.GlobalBurst != 240 || limits.Auth.PasswordReset.Window != 3600 {
		t.Fatalf("parsed settings = %+v", limits)
	}
	request.Form.Set("read_requests", "1000001")
	if _, err := parseAdminRateLimitForm(request); err == nil {
		t.Fatal("out-of-range request count was accepted")
	}
}

func TestAdminRateLimitPageUsesLocalizedCopyAndAccessibleControls(t *testing.T) {
	data := adminRateLimitPageData{
		Path: "/server/administration/security/ratelimit",
		Labels: map[string]string{
			"lead": "Localized lead", "general_limits": "Localized general limits", "requests": "Localized requests",
			"window_seconds": "Localized window", "global_burst": "Localized burst", "auth_limits": "Localized auth limits", "save": "Localized save", "loading": "Localized saving",
		},
		Limits:      []adminRateLimitField{{Name: "read", Label: "Localized read", Requests: 10, Window: 60}},
		AuthLimits:  []adminRateLimitField{{Name: "login", Label: "Localized login", Requests: 5, Window: 30}},
		GlobalBurst: 20,
		Status:      "Saved",
		Error:       "Invalid value",
	}
	var content bytes.Buffer
	if err := adminRateLimitTemplate.Execute(&content, data); err != nil {
		t.Fatalf("render rate-limit page: %v", err)
	}
	rendered := content.String()
	for _, expected := range []string{"Localized lead", "Localized general limits", "Localized auth limits", "Localized save", `class="input"`, `class="btn btn-primary"`, `role="status"`, `role="alert"`} {
		if !strings.Contains(rendered, expected) {
			t.Errorf("rate-limit page is missing %q", expected)
		}
	}
	if strings.Contains(rendered, "Rate limiting is always on") {
		t.Fatal("rate-limit page rendered hardcoded English copy")
	}
}

func TestStrictTokenRateLimitIsSharedByOwner(t *testing.T) {
	s := minimalServer()
	s.fallbackRates = make(map[string][]time.Time)
	limit := config.RateWindowLimit{Requests: 1, Window: 900}
	request := func(tokenID string) *http.Request {
		r := httptest.NewRequest(http.MethodPost, "/api/v1/users/tokens", nil)
		identity := apiTokenIdentity{ID: tokenID, Owner: "user:42"}
		return r.WithContext(context.WithValue(r.Context(), apiTokenContextKey{}, identity))
	}
	if allowed, _ := s.allowRateClass(request("token-one"), "strict", limit); !allowed {
		t.Fatal("first strict action was rejected")
	}
	if allowed, _ := s.allowRateClass(request("token-two"), "strict", limit); allowed {
		t.Fatal("a second token for the same owner bypassed the strict limit")
	}
	if allowed, _ := s.allowRateClass(request("token-one"), "write", limit); !allowed {
		t.Fatal("write rate class did not remain scoped to the first token")
	}
	if allowed, _ := s.allowRateClass(request("token-two"), "write", limit); !allowed {
		t.Fatal("write rate class was incorrectly combined by owner")
	}
}
