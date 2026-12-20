package display

import (
	"os"
	"strings"

	"golang.org/x/term"
)

type DisplayMode string

const (
	DisplayModeHeadless DisplayMode = "headless"
	DisplayModeCLI      DisplayMode = "cli"
	DisplayModeTUI      DisplayMode = "tui"
	DisplayModeGUI      DisplayMode = "gui"

	ModeHeadless = DisplayModeHeadless
	ModeCLI      = DisplayModeCLI
	ModeTUI      = DisplayModeTUI
	ModeGUI      = DisplayModeGUI
)

type DisplayEnv struct {
	Mode         DisplayMode
	HasDisplay   bool
	DisplayType  string
	IsTerminal   bool
	IsSSH        bool
	IsMosh       bool
	IsScreen     bool
	IsContainer  bool
	TerminalType string
	Cols         int
	Rows         int
}

type Environment = DisplayEnv
type Mode = DisplayMode

func (e DisplayEnv) IsAutoDetectDisplayModeGUI() bool      { return e.Mode == DisplayModeGUI }
func (e DisplayEnv) IsAutoDetectDisplayModeTUI() bool      { return e.Mode == DisplayModeTUI }
func (e DisplayEnv) IsAutoDetectDisplayModeCLI() bool      { return e.Mode == DisplayModeCLI }
func (e DisplayEnv) IsAutoDetectDisplayModeHeadless() bool { return e.Mode == DisplayModeHeadless }
func (e DisplayEnv) IsDumbTerminal() bool                  { return e.TerminalType == "dumb" }

func DetectDisplayEnv() DisplayEnv {
	return detectDisplayEnv(os.Getenv, fileExists, func() (bool, int, int) {
		terminal := term.IsTerminal(int(os.Stdout.Fd()))
		if !terminal {
			return false, 0, 0
		}
		cols, rows, _ := term.GetSize(int(os.Stdout.Fd()))
		return true, cols, rows
	})
}

func DetectDisplayEnvWith(getenv func(string) string, terminal func() bool, exists ...func(string) bool) DisplayEnv {
	fileCheck := fileExists
	if len(exists) > 0 && exists[0] != nil {
		fileCheck = exists[0]
	}
	return detectDisplayEnv(getenv, fileCheck, func() (bool, int, int) {
		return terminal(), 0, 0
	})
}

func detectDisplayEnv(getenv func(string) string, exists func(string) bool, terminal func() (bool, int, int)) DisplayEnv {
	isTerminal, cols, rows := terminal()
	env := DisplayEnv{
		DisplayType:  "none",
		IsTerminal:   isTerminal,
		IsSSH:        getenv("SSH_CLIENT") != "" || getenv("SSH_TTY") != "" || getenv("SSH_CONNECTION") != "",
		IsMosh:       getenv("MOSH") != "" || strings.Contains(strings.ToLower(getenv("TERM")), "mosh"),
		IsScreen:     getenv("STY") != "" || getenv("TMUX") != "",
		IsContainer:  exists("/.dockerenv") || getenv("container") == "incus" || getenv("container") == "lxc" || getenv("container") == "podman",
		TerminalType: getenv("TERM"),
		Cols:         cols,
		Rows:         rows,
	}
	env.DisplayType = detectPlatformDisplay(getenv, env.IsSSH)
	env.HasDisplay = env.DisplayType != "" && env.DisplayType != "none"
	env.Mode = env.autoDetectDisplayMode()
	return env
}

func (e DisplayEnv) autoDetectDisplayMode() DisplayMode {
	if !e.IsTerminal && !e.HasDisplay {
		return DisplayModeHeadless
	}
	if e.IsDumbTerminal() {
		return DisplayModeCLI
	}
	if e.HasDisplay && !e.IsSSH && !e.IsMosh {
		return DisplayModeGUI
	}
	if e.IsTerminal {
		return DisplayModeTUI
	}
	return DisplayModeCLI
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}
