package tui

import (
	"errors"
	"fmt"
	"strings"

	tea "github.com/charmbracelet/bubbletea"
)

// ErrSetupCancelled reports that the user exited the setup wizard.
var ErrSetupCancelled = errors.New("setup cancelled")

// SetupResult contains the connection options accepted by the setup wizard.
type SetupResult struct {
	ServerURL  string
	Token      string
	SaveConfig bool
	SetDefault bool
}

// SetupValidator checks the server URL and optional token and describes the validated connection.
type SetupValidator func(serverURL, token string) (string, error)

type setupModel struct {
	serverURL  []rune
	token      []rune
	focus      int
	saveConfig bool
	setDefault bool
	status     string
	connected  bool
	done       bool
	cancelled  bool
	validator  SetupValidator
}

// RunSetupWizard opens the terminal setup form and returns its validated choices.
func RunSetupWizard(validate SetupValidator) (SetupResult, error) {
	model := setupModel{saveConfig: true, validator: validate}
	program := tea.NewProgram(model, tea.WithAltScreen())
	final, err := program.Run()
	if err != nil {
		return SetupResult{}, err
	}
	result, ok := final.(setupModel)
	if !ok {
		return SetupResult{}, errors.New("setup wizard returned an invalid state")
	}
	if result.cancelled || !result.done {
		return SetupResult{}, ErrSetupCancelled
	}
	return SetupResult{ServerURL: strings.TrimSpace(string(result.serverURL)), Token: string(result.token), SaveConfig: result.saveConfig, SetDefault: result.setDefault}, nil
}

func (m setupModel) Init() tea.Cmd { return nil }

func (m setupModel) Update(message tea.Msg) (tea.Model, tea.Cmd) {
	switch value := message.(type) {
	case tea.WindowSizeMsg:
		return m, nil
	case tea.KeyMsg:
		key := value.String()
		if key == "ctrl+c" || key == "esc" {
			m.cancelled = true
			return m, tea.Quit
		}
		if key == "tab" || key == "right" {
			m.focus = (m.focus + 1) % 6
			return m, nil
		}
		if key == "shift+tab" || key == "left" {
			m.focus = (m.focus + 5) % 6
			return m, nil
		}
		if m.focus == 2 && (key == " " || key == "enter") {
			m.saveConfig = !m.saveConfig
			if !m.saveConfig {
				m.setDefault = false
			}
			return m, nil
		}
		if m.focus == 3 && (key == " " || key == "enter") {
			if m.saveConfig {
				m.setDefault = !m.setDefault
			}
			return m, nil
		}
		if key == "enter" && (m.focus == 4 || m.focus == 5) {
			status, err := m.validate()
			if err != nil {
				m.status, m.connected = err.Error(), false
				return m, nil
			}
			m.status, m.connected = status, true
			if m.focus == 5 {
				m.done = true
				return m, tea.Quit
			}
			return m, nil
		}
		if m.focus < 2 {
			target := &m.serverURL
			if m.focus == 1 {
				target = &m.token
			}
			switch value.Type {
			case tea.KeyBackspace, tea.KeyDelete:
				if len(*target) > 0 {
					*target = (*target)[:len(*target)-1]
				}
			case tea.KeyRunes:
				*target = append(*target, value.Runes...)
			}
			m.connected = false
			return m, nil
		}
	}
	return m, nil
}

func (m setupModel) validate() (string, error) {
	serverURL := strings.TrimSpace(string(m.serverURL))
	if serverURL == "" {
		return "", errors.New("server URL is required")
	}
	if m.validator == nil {
		return "", errors.New("server connection validation is unavailable")
	}
	return m.validator(serverURL, string(m.token))
}

func (m setupModel) View() string {
	server := string(m.serverURL)
	if server == "" {
		server = "https://"
	}
	token := strings.Repeat("•", len(m.token))
	if m.focus == 0 {
		server += "▏"
	}
	if m.focus == 1 {
		token += "▏"
	}
	check := func(index int, label string, selected bool) string {
		mark := " "
		if selected {
			mark = "x"
		}
		prefix := "  "
		if m.focus == index {
			prefix = "> "
		}
		return fmt.Sprintf("%s[%s] %s", prefix, mark, label)
	}
	var view strings.Builder
	view.WriteString("CasSpeed CLI Setup\n\nConnect to a CasSpeed server\n\n")
	focus := "  "
	if m.focus == 0 {
		focus = "> "
	}
	fmt.Fprintf(&view, "%sServer URL: %s\n", focus, server)
	focus = "  "
	if m.focus == 1 {
		focus = "> "
	}
	fmt.Fprintf(&view, "%sAPI token (optional): %s\n\n", focus, token)
	view.WriteString(check(2, "Save to configuration", m.saveConfig) + "\n")
	view.WriteString(check(3, "Set as default server", m.setDefault) + "\n")
	view.WriteString(check(4, "Test connection", m.connected) + "\n")
	if m.focus == 5 {
		view.WriteString("> [Connect]\n")
	} else {
		view.WriteString("  [Connect]\n")
	}
	if m.status != "" {
		view.WriteString("\n" + m.status + "\n")
	}
	view.WriteString("\nTab/Shift+Tab navigate · Enter select · Esc cancel")
	return view.String()
}
