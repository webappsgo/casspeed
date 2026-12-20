package display

import "testing"

func TestDetectDisplayEnvWithPrioritizesRemoteAndTerminalModes(t *testing.T) {
	tests := []struct {
		name      string
		env       map[string]string
		terminal  bool
		container bool
		want      Mode
	}{
		{name: "local display", env: map[string]string{"DISPLAY": ":0"}, terminal: true, want: ModeGUI},
		{name: "container with forwarded display", env: map[string]string{"DISPLAY": ":0"}, terminal: true, container: true, want: ModeGUI},
		{name: "ssh with forwarded display", env: map[string]string{"SSH_TTY": "/dev/pts/0", "DISPLAY": ":10"}, terminal: true, want: ModeTUI},
		{name: "mosh without terminal", env: map[string]string{"MOSH": "1"}, want: ModeHeadless},
		{name: "mosh terminal type", env: map[string]string{"TERM": "screen-mosh", "DISPLAY": ":10"}, terminal: true, want: ModeTUI},
		{name: "dumb terminal", env: map[string]string{"DISPLAY": ":0", "TERM": "dumb"}, terminal: true, want: ModeCLI},
		{name: "headless", want: ModeHeadless},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			getenv := func(key string) string { return test.env[key] }
			exists := func(path string) bool { return test.container && path == "/.dockerenv" }
			got := DetectDisplayEnvWith(getenv, func() bool { return test.terminal }, exists)
			if got.Mode != test.want {
				t.Fatalf("mode = %q, want %q", got.Mode, test.want)
			}
			if test.container && (!got.IsContainer || !got.HasDisplay) {
				t.Fatalf("container display metadata = %#v", got)
			}
		})
	}
}

func TestDetectDisplayEnvIncludesTerminalMetadata(t *testing.T) {
	getenv := func(key string) string {
		return map[string]string{"TERM": "screen-256color", "TMUX": "/tmp/tmux.sock"}[key]
	}
	env := DetectDisplayEnvWith(getenv, func() bool { return true }, func(string) bool { return false })
	if !env.IsScreen || env.TerminalType != "screen-256color" || !env.IsAutoDetectDisplayModeTUI() {
		t.Fatalf("terminal metadata = %#v", env)
	}
	if env.IsAutoDetectDisplayModeGUI() || env.IsAutoDetectDisplayModeCLI() || env.IsAutoDetectDisplayModeHeadless() {
		t.Fatalf("display mode helpers disagree with TUI mode: %#v", env)
	}
}
