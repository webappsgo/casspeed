package main

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/casapps/casspeed/src/common/display"
	"golang.org/x/term"
)

func TestSelectClientDisplayMode(t *testing.T) {
	localGUI := display.Environment{HasDisplay: true, IsTerminal: true, Mode: display.ModeGUI}
	remoteTUI := display.Environment{HasDisplay: true, IsTerminal: true, IsSSH: true, Mode: display.ModeTUI}
	noDisplay := display.Environment{Mode: display.ModeHeadless}
	for _, test := range []struct {
		name        string
		configured  string
		tuiEnabled  bool
		hasCommand  bool
		environment display.Environment
		want        display.Mode
		wantError   string
	}{
		{name: "default desktop uses static TUI", configured: "auto", tuiEnabled: true, environment: localGUI, want: display.ModeTUI},
		{name: "remote uses TUI", configured: "auto", tuiEnabled: true, environment: remoteTUI, want: display.ModeTUI},
		{name: "command overrides display", configured: "gui", tuiEnabled: true, hasCommand: true, environment: noDisplay, want: display.ModeCLI},
		{name: "GUI build unavailable", configured: "gui", tuiEnabled: true, environment: localGUI, wantError: "gui_unavailable"},
		{name: "forced GUI without display", configured: "gui", tuiEnabled: true, environment: noDisplay, wantError: "gui_unavailable"},
		{name: "forced TUI without terminal", configured: "tui", tuiEnabled: true, environment: noDisplay, wantError: "interactive terminal"},
		{name: "forced TUI overrides disabled auto TUI", configured: "tui", tuiEnabled: false, environment: remoteTUI, want: display.ModeTUI},
		{name: "TUI disabled", configured: "auto", tuiEnabled: false, environment: localGUI, want: display.ModeCLI},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := selectClientDisplayMode(test.configured, test.tuiEnabled, test.hasCommand, test.environment)
			if test.wantError != "" {
				if err == nil || !strings.Contains(err.Error(), test.wantError) {
					t.Fatalf("mode selection error = %v, want substring %q", err, test.wantError)
				}
				return
			}
			if err != nil || got != test.want {
				t.Fatalf("mode selection = %q, %v; want %q", got, err, test.want)
			}
		})
	}
}

func TestResolveClientDisplayPreferenceUsesConfig(t *testing.T) {
	if got := resolveClientDisplayPreference("TUI"); got != "tui" {
		t.Fatalf("display preference = %q, want normalized config", got)
	}
}

func TestRunHelpListsProjectCommands(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"--help"}, &stdout, &stderr); code != 0 {
		t.Fatalf("run --help exit code = %d, stderr=%q", code, stderr.String())
	}
	for _, command := range []string{"test", "health", "history", "share", "login", "api"} {
		if !strings.Contains(stdout.String(), command) {
			t.Errorf("help output does not list %q: %s", command, stdout.String())
		}
	}
	if !strings.Contains(stdout.String(), "--user NAME") {
		t.Fatalf("help output does not document user context: %s", stdout.String())
	}
}

func TestClientTUIActionHandlerRunsExistingHealthCommand(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/server/healthz":
			_, _ = w.Write([]byte(`{"status":"ok"}`))
		case "/api/healthz":
			_, _ = w.Write([]byte("{\"ok\":true,\"data\":{\"status\":\"healthy\"}}\n"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	handler := clientTUIActionHandler(clientOptions{serverURL: server.URL, output: "json"})
	output, err := handler(context.Background(), "health", "", nil)
	if err != nil {
		t.Fatalf("health action failed: %v", err)
	}
	if !strings.Contains(output, "healthy") {
		t.Fatalf("health action output = %q, want health response", output)
	}
}

func TestClientTUIActionHandlerRunsAPICommand(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/server/about" || r.Method != http.MethodGet {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"data":{"name":"casspeed"}}`))
	}))
	defer server.Close()

	handler := clientTUIActionHandler(clientOptions{serverURL: server.URL, output: "json", apiVersion: "v1"})
	output, err := handler(context.Background(), "api", "GET /api/v1/server/about", nil)
	if err != nil {
		t.Fatalf("API action failed: %v", err)
	}
	if !strings.Contains(output, "casspeed") {
		t.Fatalf("API action output = %q, want about response", output)
	}
}

func TestTruthyRecognizesDocumentedBooleanValues(t *testing.T) {
	for _, value := range []string{"1", "true", "YES", " on ", "yup", "affirmative", "oui"} {
		if !truthy(value) {
			t.Errorf("truthy(%q) = false, want true", value)
		}
	}
	for _, value := range []string{"", "0", "false", "no", "off", "nein", "reject", "unexpected", "none"} {
		if truthy(value) {
			t.Errorf("truthy(%q) = true, want false", value)
		}
	}
}

func TestRunRejectsInvalidOutputFormat(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"--output", "yaml", "health"}, &stdout, &stderr); code != 2 {
		t.Fatalf("invalid output exit code = %d, want 2", code)
	}
	if !strings.Contains(stderr.String(), "output format must be table, json, or plain") {
		t.Fatalf("unexpected error: %s", stderr.String())
	}
}

func TestRunHelpIncludesSharedFlags(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"--help"}, &stdout, &stderr); code != 0 {
		t.Fatalf("run --help exit code = %d, stderr=%q", code, stderr.String())
	}
	for _, flag := range []string{"--shell", "--debug", "--color", "--lang", "--admin"} {
		if !strings.Contains(stdout.String(), flag) {
			t.Errorf("help output does not list %q", flag)
		}
	}
}

func TestNormalizeUpdateArgumentDefaultsOptionalActionToYes(t *testing.T) {
	for _, test := range []struct {
		args []string
		want []string
	}{
		{args: []string{"--update"}, want: []string{"--update=yes"}},
		{args: []string{"--update", "health"}, want: []string{"--update=yes", "health"}},
		{args: []string{"--update", "check"}, want: []string{"--update", "check"}},
		{args: []string{"--update=yes"}, want: []string{"--update=yes"}},
	} {
		got := normalizeUpdateArgument(test.args)
		if len(got) != len(test.want) {
			t.Fatalf("normalizeUpdateArgument(%q) = %q, want %q", test.args, got, test.want)
		}
		for index := range got {
			if got[index] != test.want[index] {
				t.Fatalf("normalizeUpdateArgument(%q) = %q, want %q", test.args, got, test.want)
			}
		}
	}
}

func TestRunShellInitAndCommandHelp(t *testing.T) {
	for _, test := range []struct {
		args []string
		want string
	}{
		{args: []string{"--shell", "init", "dash"}, want: "# Shell has no programmable completions"},
		{args: []string{"--shell", "--help"}, want: "Shell integration"},
		{args: []string{"--shell", "completions", "powershell"}, want: "Register-ArgumentCompleter"},
	} {
		var stdout, stderr bytes.Buffer
		if code := run(test.args, &stdout, &stderr); code != 0 {
			t.Errorf("run(%q) exit code = %d, stderr=%q", test.args, code, stderr.String())
		}
		if !strings.Contains(stdout.String(), test.want) {
			t.Errorf("run(%q) output %q does not contain %q", test.args, stdout.String(), test.want)
		}
	}
}

func TestRunShellCompletionsCoverClientFlags(t *testing.T) {
	for _, shell := range []string{"bash", "zsh", "fish", "powershell", "pwsh"} {
		t.Run(shell, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			if code := run([]string{"--shell", "completions", shell}, &stdout, &stderr); code != 0 {
				t.Fatalf("completion exit code = %d: %s", code, stderr.String())
			}
			for _, flag := range []string{"config", "server", "output", "update", "api"} {
				if !strings.Contains(stdout.String(), flag) {
					t.Errorf("%s completions omit %s", shell, flag)
				}
			}
		})
	}
}

func TestRunRequiresExplicitServerAddress(t *testing.T) {
	root := t.TempDir()
	t.Setenv("HOME", root)
	if runtime.GOOS == "windows" {
		t.Setenv("USERPROFILE", root)
		t.Setenv("APPDATA", filepath.Join(root, "Roaming"))
		t.Setenv("LOCALAPPDATA", filepath.Join(root, "Local"))
	} else {
		t.Setenv("XDG_CONFIG_HOME", filepath.Join(root, "config"))
		t.Setenv("XDG_CACHE_HOME", filepath.Join(root, "cache"))
	}
	t.Setenv("CASSPEED_SERVER_PRIMARY", "")
	var stdout, stderr bytes.Buffer
	if code := run([]string{"health"}, &stdout, &stderr); code != 2 {
		t.Fatalf("run without server exit code = %d, want 2", code)
	}
	if !strings.Contains(stderr.String(), "server URL is required") {
		t.Fatalf("unexpected error: %q", stderr.String())
	}
}

func TestRunWithoutCommandRequiresInteractiveTerminal(t *testing.T) {
	if term.IsTerminal(int(os.Stdout.Fd())) && term.IsTerminal(int(os.Stdin.Fd())) && os.Getenv("TERM") != "dumb" {
		t.Skip("test requires noninteractive standard streams")
	}
	var stdout, stderr bytes.Buffer
	if code := run(nil, &stdout, &stderr); code != 2 {
		t.Fatalf("run without command exit code = %d, want 2", code)
	}
	if !strings.Contains(stderr.String(), "no command was provided") {
		t.Fatalf("missing headless usage error: %q", stderr.String())
	}
}

func TestClientConfigPreferenceValidation(t *testing.T) {
	var config cliConfig
	config.Output.Format = "plain"
	config.Output.Color = "auto"
	config.Output.Pager = "never"
	config.TUI.Theme = "light"
	config.Logging.Level = "warn"
	config.Server.Timeout = "60s"
	config.Server.RetryDelay = "1s"
	config.Cache.TTL = "5m"
	if err := validateClientPreferences(config); err != nil {
		t.Fatalf("valid preferences rejected: %v", err)
	}
	config.Output.Pager = "sometimes"
	if err := validateClientPreferences(config); err == nil {
		t.Fatal("invalid pager mode was accepted")
	}
}
