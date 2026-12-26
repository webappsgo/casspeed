package tui

import (
	"errors"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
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

func TestSetupModelKeyboardFlowTestsThenConnects(t *testing.T) {
	validationCalls := 0
	model := setupModel{
		serverURL: []rune("https://speed.example.test"),
		token:     []rune("usr_secret"),
		validator: func(serverURL, token string) (string, error) {
			validationCalls++
			if serverURL != "https://speed.example.test" || token != "usr_secret" {
				return "", errors.New("unexpected validator args")
			}
			return "Connected to CasSpeed 1.2.3.", nil
		},
	}
	for _, key := range []tea.KeyType{tea.KeyTab, tea.KeyTab, tea.KeyTab, tea.KeyEnter, tea.KeyTab, tea.KeyEnter, tea.KeyTab, tea.KeyEnter} {
		updated, _ := model.Update(tea.KeyMsg{Type: key})
		var ok bool
		model, ok = updated.(setupModel)
		if !ok {
			t.Fatalf("keyboard update returned %T, want setupModel", updated)
		}
	}
	if validationCalls != 2 || !model.connected || !model.done || model.cancelled {
		t.Fatalf("setup state after test and connect = calls:%d connected:%t done:%t cancelled:%t", validationCalls, model.connected, model.done, model.cancelled)
	}
	if !strings.Contains(model.status, "Connected to CasSpeed 1.2.3.") {
		t.Fatalf("setup status = %q", model.status)
	}
}

func TestSetupModelSaveAndDefaultOptionsStayConsistent(t *testing.T) {
	model := setupModel{saveConfig: true, setDefault: true, focus: 2}
	updated, _ := model.Update(tea.KeyMsg{Type: tea.KeyEnter})
	model = updated.(setupModel)
	if model.saveConfig || model.setDefault {
		t.Fatalf("disabling config save left save=%t default=%t", model.saveConfig, model.setDefault)
	}
	model.focus = 3
	updated, _ = model.Update(tea.KeyMsg{Type: tea.KeyEnter})
	model = updated.(setupModel)
	if model.setDefault {
		t.Fatal("default server selection was enabled while config saving was disabled")
	}
}

func TestSetupModelEscapeCancelsWizard(t *testing.T) {
	model := setupModel{}
	updated, command := model.Update(tea.KeyMsg{Type: tea.KeyEsc})
	model = updated.(setupModel)
	if !model.cancelled || model.done || command == nil {
		t.Fatalf("escape state = cancelled:%t done:%t command:%v", model.cancelled, model.done, command)
	}
}

func TestSetupModelEditsFieldsAndNavigatesBackward(t *testing.T) {
	model := setupModel{}
	for _, key := range []tea.KeyMsg{
		{Type: tea.KeyRunes, Runes: []rune("https://speed.example.test")},
		{Type: tea.KeyTab},
		{Type: tea.KeyRunes, Runes: []rune("usr_secret")},
		{Type: tea.KeyShiftTab},
		{Type: tea.KeyBackspace},
	} {
		updated, _ := model.Update(key)
		model = updated.(setupModel)
	}
	if got := string(model.serverURL); got != "https://speed.example.tes" {
		t.Fatalf("server URL after backward navigation and delete = %q", got)
	}
	if got := string(model.token); got != "usr_secret" {
		t.Fatalf("token after backward navigation = %q", got)
	}
	if model.focus != 0 {
		t.Fatalf("focus after Shift+Tab = %d, want server URL field", model.focus)
	}
}
