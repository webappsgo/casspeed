package server

import (
	"testing"
	"time"

	"github.com/casapps/casspeed/src/config"
)

func TestTokenExpiryPolicyDefaultsAndRotationCap(t *testing.T) {
	server := &Server{Config: config.Default()}
	now := time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)
	defaultExpiry := server.defaultTokenExpiry(now)
	if defaultExpiry != nil {
		t.Fatalf("default token expiry = %v, want never", defaultExpiry)
	}
	server.Config.Server.Security.Tokens.DefaultExpiry = "12h"
	server.Config.Server.Security.Tokens.MaxExpiry = "24h"
	defaultExpiry = server.defaultTokenExpiry(now)
	if defaultExpiry == nil || !defaultExpiry.Equal(now.Add(12*time.Hour)) {
		t.Fatalf("configured default token expiry = %v, want %v", defaultExpiry, now.Add(12*time.Hour))
	}
	expiring := now.Add(72 * time.Hour)
	rotated := server.rotatedTokenExpiry("profile", &expiring, now)
	if rotated == nil || !rotated.Equal(now.Add(24*time.Hour)) {
		t.Fatalf("capped rotation expiry = %v, want %v", rotated, now.Add(24*time.Hour))
	}
	nearExpiry := now.Add(6 * time.Hour)
	rotated = server.rotatedTokenExpiry("profile", &nearExpiry, now)
	if rotated == nil || !rotated.Equal(nearExpiry) {
		t.Fatalf("rotation extended remaining lifetime: got %v, want %v", rotated, nearExpiry)
	}
	if rotated = server.rotatedTokenExpiry("profile", nil, now); rotated != nil {
		t.Fatalf("non-expiring token gained expiry during rotation: %v", rotated)
	}
	loginExpiry := now.Add(72 * time.Hour)
	rotated = server.rotatedTokenExpiry("login-1234abcd", &loginExpiry, now)
	if rotated == nil || !rotated.Equal(loginExpiry) {
		t.Fatalf("login-token rotation applied max_expiry: got %v, want %v", rotated, loginExpiry)
	}
}
