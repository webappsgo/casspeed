package tui

import (
	"errors"
	"strings"
	"testing"
)

func TestSetupModelValidatesConnectionAndOptionalToken(t *testing.T) {
	called := false
	model := setupModel{serverURL: []rune("https://speed.example.test"), token: []rune("usr_secret"), validator: func(serverURL, token string) (string, error) {
		called = true
		if serverURL != "https://speed.example.test" || token != "usr_secret" {
			return "", errors.New("unexpected validator args")
		}
		return "Connected to casspeed version 1.2.3. Token verified (user).", nil
	}}
	status, err := model.validate()
	if err != nil {
		t.Fatal(err)
	}
	if !called {
		t.Fatal("connection validator was not called")
	}
	if !strings.Contains(status, "version 1.2.3") || !strings.Contains(status, "user") {
		t.Fatalf("validated setup status = %q", status)
	}
}

func TestSetupModelShowsValidationFailureAndMasksToken(t *testing.T) {
	model := setupModel{serverURL: []rune("https://speed.example.test"), token: []rune("usr_secret"), validator: func(string, string) (string, error) {
		return "", errors.New("token rejected")
	}}
	if _, err := model.validate(); err == nil || err.Error() != "token rejected" {
		t.Fatalf("validation error = %v", err)
	}
	view := model.View()
	if strings.Contains(view, "usr_secret") || !strings.Contains(view, "••••••••••") {
		t.Fatalf("setup view did not mask token: %q", view)
	}
}

func TestSetupModelRequiresServerURL(t *testing.T) {
	model := setupModel{validator: func(string, string) (string, error) { return "", nil }}
	if _, err := model.validate(); err == nil || err.Error() != "server URL is required" {
		t.Fatalf("empty URL validation error = %v", err)
	}
}
