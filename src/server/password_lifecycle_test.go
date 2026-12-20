package server

import (
	"net/http"
	"testing"
	"time"

	"github.com/casapps/casspeed/src/config"
)

func TestPasswordExpiredTreatsUnsetTimestampAsExpiredOnlyWhenEnabled(t *testing.T) {
	now := time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)
	if passwordExpired(nil, 0, now) {
		t.Fatal("password expired while password expiry was disabled")
	}
	if !passwordExpired(nil, 90, now) {
		t.Fatal("password with no change timestamp was not expired")
	}
	changed := now.Add(-90 * 24 * time.Hour)
	if !passwordExpired(&changed, 90, now) {
		t.Fatal("password at its maximum age was not expired")
	}
	changed = now.Add(-89 * 24 * time.Hour)
	if passwordExpired(&changed, 90, now) {
		t.Fatal("password expired before its maximum age")
	}
}

func TestPasswordChangeSessionAllowedRoutes(t *testing.T) {
	allowed := []struct{ path, method string }{
		{"/server/auth/password/change-required", http.MethodGet},
		{"/server/auth/password/change-required", http.MethodPost},
		{"/api/v2/server/auth/password/change-required", http.MethodPost},
		{"/server/auth/logout", http.MethodPost},
		{"/api/v2/server/auth/refresh", http.MethodPost},
	}
	for _, test := range allowed {
		if !passwordChangeSessionRouteAllowed(test.path, test.method) {
			t.Errorf("restricted session rejected %s %s", test.method, test.path)
		}
	}
	blocked := []struct{ path, method string }{
		{"/server/auth/password/change-required", http.MethodPut},
		{"/api/v2/server/users", http.MethodGet},
		{"/server/auth/refresh", http.MethodGet},
	}
	for _, test := range blocked {
		if passwordChangeSessionRouteAllowed(test.path, test.method) {
			t.Errorf("restricted session allowed %s %s", test.method, test.path)
		}
	}
}

func TestAPITokenOwnerPasswordChangePolicyNeedsConfiguredExpiry(t *testing.T) {
	server := &Server{Config: config.Default()}
	if server.apiTokenOwnerRequiresPasswordChange(t.Context(), apiTokenIdentity{Owner: "admin:operator", Admin: true}) {
		t.Fatal("operator token was treated as a password account")
	}
}
