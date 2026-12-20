package tui

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/casapps/casspeed/src/common/terminal"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

func TestNewAndInit(t *testing.T) {
	model := New("https://speed.example.com")
	if model.serverURL != "https://speed.example.com" {
		t.Fatalf("serverURL = %q, want configured URL", model.serverURL)
	}
	if cmd := model.Init(); cmd != nil {
		t.Fatalf("Init() = %v, want nil", cmd)
	}
}

func TestUpdateWindowSize(t *testing.T) {
	model := New("http://localhost:64580")
	updated, cmd := model.Update(tea.WindowSizeMsg{Width: 100, Height: 40})
	if cmd != nil {
		t.Fatalf("Update(WindowSizeMsg) command = %v, want nil", cmd)
	}
	got, ok := updated.(Model)
	if !ok {
		t.Fatalf("Update(WindowSizeMsg) returned %T, want Model", updated)
	}
	if got.width != 100 || got.height != 40 {
		t.Errorf("window size = %dx%d, want 100x40", got.width, got.height)
	}
	if got.sizeMode != terminal.SizeModeStandard {
		t.Errorf("window size mode = %v, want standard", got.sizeMode)
	}
}

func TestUpdateQuitKeys(t *testing.T) {
	for _, key := range []tea.KeyMsg{
		{Type: tea.KeyCtrlC},
		{Type: tea.KeyRunes, Runes: []rune{'q'}},
	} {
		_, cmd := New("http://localhost:64580").Update(key)
		if cmd == nil {
			t.Errorf("Update(%q) command = nil, want quit command", key.String())
		}
	}
}

func TestUpdateMenuNavigationAndSelection(t *testing.T) {
	called := ""
	model := NewInteractive("https://speed.example.com", []Action{{Name: "health", Label: "Health", Key: "h"}}, func(_ context.Context, name, argument string, progress func(string)) (string, error) {
		called = name + ":" + argument
		progress("Checking health")
		return "healthy", nil
	})
	updated, _ := model.Update(tea.KeyMsg{Type: tea.KeyDown})
	model = updated.(Model)
	updated, command := model.Update(tea.KeyMsg{Type: tea.KeyEnter})
	model = updated.(Model)
	if command == nil || called != "" || !model.busy {
		t.Fatalf("selection should dispatch asynchronously: command=%v called=%q busy=%v", command, called, model.busy)
	}
	message := command()
	batch, ok := message.(tea.BatchMsg)
	if !ok || len(batch) == 0 {
		t.Fatalf("selection command returned %T, want batched command", message)
	}
	result := batch[0]()
	updated, _ = model.Update(spinnerTickMsg(time.Now()))
	model = updated.(Model)
	if model.status != "Checking health" {
		t.Fatalf("action progress = %q, want live status", model.status)
	}
	updated, _ = model.Update(result)
	model = updated.(Model)
	if called != "health:" || model.mode != resultView || model.output != "healthy" || model.statusErr {
		t.Fatalf("action result = called:%q mode:%v output:%q error:%v", called, model.mode, model.output, model.statusErr)
	}
}

func TestPromptActionMasksInputAndEscapeCancels(t *testing.T) {
	model := NewInteractive("https://speed.example.com", []Action{{Name: "login", Label: "Login", Key: "l", Prompt: "API token", Secret: true}}, func(context.Context, string, string, func(string)) (string, error) {
		return "", nil
	})
	updated, _ := model.Update(tea.KeyMsg{Type: tea.KeyEnter})
	model = updated.(Model)
	updated, command := model.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("secret-token?q")})
	model = updated.(Model)
	if command != nil || strings.Contains(model.View(), "secret-token") || !strings.Contains(model.View(), "••••••••••••••") {
		t.Fatal("secret prompt input must be masked in the rendered view")
	}
	updated, _ = model.Update(tea.KeyMsg{Type: tea.KeyEsc})
	model = updated.(Model)
	if model.mode != menuView || len(model.input) != 0 {
		t.Fatal("Escape should cancel the prompt and clear secret input")
	}
}

func TestViewNarrowTerminalIsDeterministic(t *testing.T) {
	model := New("https://speed.example.com")
	model.width, model.height = 30, 7
	model.sizeMode = terminal.SizeModeMicro
	model.actions = []Action{{Name: "health", Label: "Health", Key: "h"}}
	if got := model.View(); strings.Contains(got, "too narrow") || !strings.Contains(got, "Health") || strings.Contains(got, "Server:") {
		t.Fatalf("micro terminal should show a compact usable menu: %q", got)
	}
}

func TestSearchFiltersActionsAndHelpIsKeyboardDismissable(t *testing.T) {
	model := NewInteractive("server", []Action{
		{Name: "health", Label: "Health status", Key: "h"},
		{Name: "history", Label: "Test history", Key: "r"},
	}, nil)
	updated, _ := model.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'/'}})
	model = updated.(Model)
	if model.mode != searchView {
		t.Fatal("slash should open action search")
	}
	updated, _ = model.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("history")})
	model = updated.(Model)
	if got := model.filteredActionIndexes(); len(got) != 1 || got[0] != 1 {
		t.Fatalf("search results = %v, want only history", got)
	}
	updated, _ = model.Update(tea.KeyMsg{Type: tea.KeyEnter})
	model = updated.(Model)
	updated, _ = model.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'?'}})
	model = updated.(Model)
	if model.mode != helpView || !strings.Contains(model.View(), "Keyboard help") {
		t.Fatal("question mark should open the keyboard help screen")
	}
	updated, _ = model.Update(tea.KeyMsg{Type: tea.KeyEsc})
	model = updated.(Model)
	if model.mode != menuView {
		t.Fatal("Escape should close keyboard help")
	}
}

func TestMenuScrollsSelectionWithinShortWindowAndKeepsWideWidth(t *testing.T) {
	model := NewInteractive("server", []Action{
		{Name: "one", Label: "One"}, {Name: "two", Label: "Two"},
		{Name: "three", Label: "Three"}, {Name: "four", Label: "Four"},
	}, nil)
	model.width, model.height = 30, 5
	model.sizeMode = terminal.SizeModeMicro
	model.selected = 3
	if start, end := model.visibleActionRange(); start != 1 || end != 4 {
		t.Fatalf("short-window range = %d:%d, want 1:4", start, end)
	}
	model.width, model.height = 400, 80
	model.sizeMode = terminal.SizeModeMassive
	view := model.View()
	if lipgloss.Width(view) < 300 {
		t.Fatalf("massive view width = %d, want uncapped wide layout", lipgloss.Width(view))
	}
}

func TestMenuSupportsTabNavigationAndEscapeFromResult(t *testing.T) {
	model := NewInteractive("https://speed.example.com", []Action{
		{Name: "health", Label: "Health", Key: "h"},
		{Name: "history", Label: "History", Key: "r"},
	}, func(context.Context, string, string, func(string)) (string, error) { return "ready", nil })
	updated, _ := model.Update(tea.KeyMsg{Type: tea.KeyTab})
	model = updated.(Model)
	if model.selected != 1 {
		t.Fatalf("Tab selected action %d, want 1", model.selected)
	}
	updated, _ = model.Update(tea.KeyMsg{Type: tea.KeyEnter})
	model = updated.(Model)
	updated, command := model.Update(actionResultMsg{output: "ready"})
	model = updated.(Model)
	if command != nil || model.mode != resultView {
		t.Fatalf("action result state = mode %v, command %v", model.mode, command)
	}
	updated, _ = model.Update(tea.KeyMsg{Type: tea.KeyEsc})
	model = updated.(Model)
	if model.mode != menuView || model.output != "" {
		t.Fatal("Escape should close result view and return to the menu")
	}
}

func TestUpdateUnknownMessage(t *testing.T) {
	model := New("http://localhost:64580")
	updated, cmd := model.Update(struct{}{})
	if cmd != nil {
		t.Fatalf("Update(unknown message) command = %v, want nil", cmd)
	}
	if got, ok := updated.(Model); !ok || got.serverURL != model.serverURL || got.width != model.width || got.height != model.height || got.selected != model.selected {
		t.Errorf("Update(unknown message) = %#v, want unchanged Model state", updated)
	}
}

type memoryDraftStore struct {
	draft Draft
}

func (s *memoryDraftStore) Load() (Draft, error) { return s.draft, nil }
func (s *memoryDraftStore) Save(draft Draft) error {
	s.draft = draft
	return nil
}
func (s *memoryDraftStore) Clear() error {
	s.draft = Draft{}
	return nil
}

func TestInvalidTokenDraftSurvivesRelogin(t *testing.T) {
	store := &memoryDraftStore{}
	actions := []Action{
		{Name: "share", Label: "Share", Key: "s", Prompt: "Test ID"},
		{Name: "login", Label: "Login", Key: "l", Prompt: "API token", Secret: true},
	}
	model := NewInteractiveWithDraftStore("https://speed.example.com", actions, nil, store)
	model.draft, model.draftAction = "test-123", "share"
	updated, cmd := model.Update(actionResultMsg{err: ErrTokenInvalid})
	model = updated.(Model)
	if cmd != nil || model.mode != authView || !strings.Contains(model.View(), "Please log in again") {
		t.Fatalf("invalid-token result = mode %v, command %v, view %q", model.mode, cmd, model.View())
	}
	if store.draft != (Draft{Action: "share", Argument: "test-123"}) {
		t.Fatalf("persisted draft = %#v", store.draft)
	}
	updated, cmd = model.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'r'}})
	model = updated.(Model)
	if cmd != nil || model.mode != inputView || model.prompt != "API token" || !model.secret {
		t.Fatalf("re-login choice = mode %v, prompt %q, secret %t", model.mode, model.prompt, model.secret)
	}
	updated, cmd = model.Update(actionResultMsg{})
	model = updated.(Model)
	if cmd != nil || model.mode != inputView || string(model.input) != "test-123" || model.prompt != "Test ID" {
		t.Fatalf("successful re-login did not restore the draft: mode=%v prompt=%q input=%q", model.mode, model.prompt, string(model.input))
	}
}

func TestInvalidTokenDraftSurvivesQuitAndTUIRestart(t *testing.T) {
	store := &memoryDraftStore{}
	actions := []Action{
		{Name: "share", Label: "Share", Key: "s", Prompt: "Test ID"},
		{Name: "login", Label: "Login", Key: "l", Prompt: "API token", Secret: true},
	}
	model := NewInteractiveWithDraftStore("https://speed.example.com", actions, nil, store)
	model.draft, model.draftAction = "test-456", "share"
	updated, _ := model.Update(actionResultMsg{err: ErrTokenInvalid})
	model = updated.(Model)
	updated, cmd := model.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'q'}})
	if cmd == nil || updated.(Model).mode != authView {
		t.Fatal("quit choice did not leave the auth modal")
	}

	restarted := NewInteractiveWithDraftStore("https://speed.example.com", actions, nil, store)
	if restarted.mode != inputView || restarted.prompt != "Test ID" || string(restarted.input) != "test-456" {
		t.Fatalf("restart did not restore saved draft: mode=%v prompt=%q input=%q", restarted.mode, restarted.prompt, string(restarted.input))
	}
}

func TestRejectedReloginNeverPersistsTokenAsDraft(t *testing.T) {
	store := &memoryDraftStore{}
	actions := []Action{
		{Name: "share", Label: "Share", Key: "s", Prompt: "Test ID"},
		{Name: "login", Label: "Login", Key: "l", Prompt: "API token", Secret: true},
	}
	model := NewInteractiveWithDraftStore("https://speed.example.com", actions, nil, store)
	model.draft, model.draftAction = "test-789", "share"
	updated, _ := model.Update(actionResultMsg{err: ErrTokenInvalid})
	model = updated.(Model)
	updated, _ = model.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'r'}})
	model = updated.(Model)
	model.input = []rune("usr_sensitive")
	updated, _ = model.runSelected()
	model = updated.(Model)
	updated, _ = model.Update(actionResultMsg{err: ErrTokenInvalid})
	model = updated.(Model)
	if model.mode != authView || store.draft != (Draft{Action: "share", Argument: "test-789"}) {
		t.Fatalf("rejected login changed saved draft: mode=%v draft=%#v", model.mode, store.draft)
	}
}

func TestViewDisplaysServerAndHelp(t *testing.T) {
	model := NewInteractive("https://speed.example.com", []Action{{Name: "test", Label: "Run test", Key: "t"}}, nil)
	model.width, model.height, model.sizeMode = 80, 24, terminal.SizeModeStandard
	view := model.View()
	for _, want := range []string{"CasSpeed", "Server: https://speed.example.com", "Run test", "Enter select", "q quit"} {
		if !strings.Contains(view, want) {
			t.Errorf("View() does not contain %q", want)
		}
	}
}

func TestColoredViewUsesStyledServerAndHelpText(t *testing.T) {
	model := New("https://speed.example.com")
	model.width, model.height, model.sizeMode = 80, 24, terminal.SizeModeStandard
	model.color = true
	view := model.View()
	for _, want := range []string{"CasSpeed", "Server: https://speed.example.com", "Enter select", "q quit"} {
		if !strings.Contains(view, want) {
			t.Errorf("colored View() does not contain %q", want)
		}
	}
}

func TestViewUsesASCIIAndUnicodeSymbolsFromPreference(t *testing.T) {
	model := New("https://speed.example.com")
	model.width, model.height, model.sizeMode = 80, 24, terminal.SizeModeStandard
	model.unicode = true
	unicodeView := model.View()
	if !strings.Contains(unicodeView, "• CasSpeed") {
		t.Fatalf("Unicode view does not use Unicode symbols: %q", unicodeView)
	}
	model.unicode = false
	asciiView := model.View()
	if !strings.Contains(asciiView, "* CasSpeed") {
		t.Fatalf("ASCII view does not use ASCII symbols: %q", asciiView)
	}
}

func TestResolveThemePreference(t *testing.T) {
	for _, test := range []struct {
		name       string
		preference string
		colorfgbg  string
		want       string
	}{
		{name: "explicit light", preference: "light", colorfgbg: "0;0", want: "light"},
		{name: "explicit dark", preference: "dark", colorfgbg: "7;15", want: "dark"},
		{name: "system light background", preference: "system", colorfgbg: "0;15", want: "light"},
		{name: "system dark background", preference: "system", colorfgbg: "15;0", want: "dark"},
		{name: "system unknown defaults dark", preference: "system", want: "dark"},
		{name: "auto follows system", preference: "auto", colorfgbg: "0;15", want: "light"},
		{name: "unknown preference defaults dark", preference: "unexpected", colorfgbg: "0;15", want: "dark"},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := resolveTheme(test.preference, test.colorfgbg); got != test.want {
				t.Errorf("resolveTheme(%q, %q) = %q, want %q", test.preference, test.colorfgbg, got, test.want)
			}
		})
	}
}

func TestStylesForThemeReturnsIndependentStyles(t *testing.T) {
	darkModel := New("server")
	darkModel.color = true
	darkTitle, darkStatus, _, _ := darkModel.styles()
	lightModel := New("server")
	lightModel.color = true
	lightModel.theme = "light"
	lightTitle, lightStatus, _, _ := lightModel.styles()
	if darkTitle.GetForeground() == lightTitle.GetForeground() {
		t.Fatal("dark and light title styles use the same foreground")
	}
	if darkStatus.GetForeground() == lightStatus.GetForeground() {
		t.Fatal("dark and light status styles use the same foreground")
	}
}
