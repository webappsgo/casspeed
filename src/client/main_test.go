package main

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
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

func TestRunInlineSetupWizardChecksAndPersistsSelectedServer(t *testing.T) {
	root := t.TempDir()
	profilePath := filepath.Join(root, "profile.yml")
	defaultPath := filepath.Join(root, "default.yml")
	setupToken := "usr_" + strings.Repeat("a", 32)
	serverChecks, tokenChecks := 0, 0
	var output bytes.Buffer
	result, err := runInlineSetupWizard(
		bufio.NewReader(strings.NewReader("http://127.0.0.1:8080\ny\ny\n")),
		&output, profilePath, defaultPath, true, "v1",
		func(server string) (cliServerInfo, error) {
			serverChecks++
			if server != "http://127.0.0.1:8080" {
				return cliServerInfo{}, fmt.Errorf("checked server URL = %q", server)
			}
			return cliServerInfo{Name: "casspeed", Version: "1.2.3"}, nil
		},
		func(server, token, version string) (string, error) {
			tokenChecks++
			if server != "http://127.0.0.1:8080" || token != setupToken || version != "v1" {
				return "", fmt.Errorf("token check args = %q, %q, %q", server, token, version)
			}
			return "user", nil
		},
		func() (string, error) { return setupToken, nil },
	)
	if err != nil {
		t.Fatal(err)
	}
	if serverChecks != 1 || tokenChecks != 1 || !result.saveConfig || !result.setDefault {
		t.Fatalf("wizard checks or choices = server:%d token:%d save:%t default:%t", serverChecks, tokenChecks, result.saveConfig, result.setDefault)
	}
	if !strings.Contains(output.String(), "Connected to casspeed version 1.2.3.") || !strings.Contains(output.String(), "Token verified (user).") {
		t.Fatalf("inline setup omitted server or token information: %q", output.String())
	}
	if err := result.persist(); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{profilePath, defaultPath} {
		config, err := loadCLIConfig(path)
		if err != nil {
			t.Fatalf("load saved setup %s: %v", path, err)
		}
		if config.Server.Primary != "http://127.0.0.1:8080" || config.Auth.Token != setupToken {
			t.Fatalf("saved setup %s = server %q token %q", path, config.Server.Primary, config.Auth.Token)
		}
	}
}

func TestClientHelpShowsCompiledOfficialSiteAsServerDefault(t *testing.T) {
	previous := OfficialSite
	OfficialSite = "https://speed.example"
	t.Cleanup(func() { OfficialSite = previous })
	var output bytes.Buffer
	writeClientUsage(&output, "casspeed-cli")
	if !strings.Contains(output.String(), "(default: https://speed.example)") {
		t.Fatalf("help omitted compiled server default: %q", output.String())
	}
}

func TestRunInlineSetupWizardDoesNotPersistWhenDeclined(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cli.yml")
	result, err := runInlineSetupWizard(
		bufio.NewReader(strings.NewReader("https://speed.example.test\nn\ny\n")),
		&bytes.Buffer{}, path, path, false, "v1",
		func(string) (cliServerInfo, error) { return cliServerInfo{Name: "casspeed", Version: "1.2.3"}, nil },
		func(string, string, string) (string, error) { return "", nil },
		func() (string, error) { return "", nil },
	)
	if err != nil {
		t.Fatal(err)
	}
	if result.setDefault || result.saveConfig {
		t.Fatalf("declined save left save=%t default=%t", result.saveConfig, result.setDefault)
	}
	if err := result.persist(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("declined setup config stat error = %v", err)
	}
}

func TestValidateCLIWizardTokenCallsVersionedAuthCheck(t *testing.T) {
	var gotAuthorization string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/ignored/api/v2/server/auth/check" {
			t.Errorf("token check path = %q", r.URL.Path)
		}
		gotAuthorization = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"kind":"user"}`))
	}))
	defer server.Close()
	setupToken := "usr_" + strings.Repeat("a", 32)
	kind, err := validateCLIWizardToken(server.URL+"/ignored", setupToken, "v2")
	if err != nil {
		t.Fatal(err)
	}
	if kind != "user" {
		t.Fatalf("token kind = %q, want user", kind)
	}
	if gotAuthorization != "Bearer "+setupToken {
		t.Fatalf("token check authorization = %q", gotAuthorization)
	}
}

func TestDiscoverCLIProjectServerPreservesBaseURLPrefix(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/casspeed/api/autodiscover" {
			t.Errorf("discovery path = %q", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"data":{"name":"casspeed","version":"1.2.3"}}`))
	}))
	defer server.Close()
	info, err := discoverCLIProjectServer(server.URL + "/casspeed/")
	if err != nil {
		t.Fatal(err)
	}
	if info.Name != "casspeed" || info.Version != "1.2.3" {
		t.Fatalf("server info = %#v", info)
	}
}

func TestValidateCLIWizardTokenReportsUnauthorizedToken(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer server.Close()
	_, err := validateCLIWizardToken(server.URL, "usr_"+strings.Repeat("a", 32), "v1")
	if err == nil || !strings.Contains(err.Error(), "invalid token") {
		t.Fatalf("unauthorized token error = %v", err)
	}
}

func TestDiscoverCLIProjectServerReturnsNameAndVersion(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/autodiscover" {
			t.Errorf("discovery path = %q", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"data":{"name":"casspeed","version":"1.2.3"}}`))
	}))
	defer server.Close()
	info, err := discoverCLIProjectServer(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	if info.Name != "casspeed" || info.Version != "1.2.3" {
		t.Fatalf("server info = %#v", info)
	}
}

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

func TestInlineFirstRunSetupCanCompleteInCLIOnlyTerminal(t *testing.T) {
	mode, err := selectClientDisplayMode("auto", true, false, display.Environment{IsTerminal: true, Mode: display.ModeCLI})
	if err != nil || mode != display.ModeCLI {
		t.Fatalf("CLI-only terminal mode = %q, %v", mode, err)
	}
	if shouldShowNoCommandError(0, "", false, mode, true) {
		t.Fatal("completed inline first-run setup was rejected as a missing command")
	}
	if !shouldShowNoCommandError(0, "", false, mode, false) {
		t.Fatal("configured CLI-only invocation without a command was accepted")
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
	for _, usage := range []string{"share TEST_ID", "login [TOKEN]", "api METHOD PATH [JSON]"} {
		if !strings.Contains(stdout.String(), usage) {
			t.Errorf("help output does not include %q: %s", usage, stdout.String())
		}
	}
	if !strings.Contains(stdout.String(), "--user NAME") {
		t.Fatalf("help output does not document user context: %s", stdout.String())
	}
}

func TestClientTUIActionInventoryCoversCLICommands(t *testing.T) {
	want := map[string]bool{"test": true, "health": true, "history": true, "share": true, "login": true, "api": true, "admin-config": true, "update": true}
	for _, action := range clientTUIActions() {
		if !want[action.Name] {
			t.Errorf("unexpected TUI action %q", action.Name)
		}
		delete(want, action.Name)
	}
	for missing := range want {
		t.Errorf("CLI command %q has no TUI action", missing)
	}
}

func TestClientTUIAdminConfigActionUsesAdminCommand(t *testing.T) {
	var gotPath, gotBody string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/server/healthz" {
			_, _ = w.Write([]byte(`{"ok":true,"data":{"cluster":{"nodes":[]}}}`))
			return
		}
		if r.Method != http.MethodPatch {
			t.Errorf("admin request method = %s", r.Method)
		}
		gotPath = r.URL.Path
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatal(err)
		}
		gotBody = string(body)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer server.Close()
	handler := clientTUIActionHandler(clientOptions{serverURL: server.URL, token: "adm_" + strings.Repeat("a", 32), adminPath: "administration", output: "json"})
	output, err := handler(context.Background(), "admin-config", "branding.title My server", nil)
	if err != nil {
		t.Fatal(err)
	}
	if gotPath != "/api/v1/server/administration/branding" || !strings.Contains(gotBody, `"title":"My server"`) || !strings.Contains(output, "Updated branding.title") {
		t.Fatalf("TUI admin action request = %q %q, output=%q", gotPath, gotBody, output)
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
	if code := run([]string{"--format", "yaml", "health"}, &stdout, &stderr); code != 2 {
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
			for _, flag := range []string{"--shell complete"} {
				if !strings.Contains(stdout.String(), flag) {
					t.Errorf("%s completions omit %s", shell, flag)
				}
			}
		})
	}
}

func TestClientCompletionOrderValuesAndNoRepeats(t *testing.T) {
	for _, shell := range []string{"bash", "zsh", "fish", "powershell", "pwsh"} {
		t.Run(shell, func(t *testing.T) {
			complete := func(words []string) []string {
				args := []string{"--shell", "complete", "--"}
				args = append(args, words...)
				var stdout, stderr bytes.Buffer
				if code := run(args, &stdout, &stderr); code != 0 {
					t.Fatalf("completion for %q exited %d: %s", words, code, stderr.String())
				}
				return strings.Fields(stdout.String())
			}
			for _, words := range [][]string{{"test", "--fo"}, {"--fo"}} {
				got := strings.Join(complete(words), " ")
				if !strings.Contains(got, "--format") {
					t.Errorf("%s completion for %q omitted --format: %q", shell, words, got)
				}
			}
			for _, words := range [][]string{{"--format", "j"}, {"test", "--format", "j"}} {
				got := strings.Join(complete(words), " ")
				if got != "json" {
					t.Errorf("%s completion for %q = %q, want json", shell, words, got)
				}
			}
			got := complete([]string{"--format", "json", "test", "--fo"})
			if strings.Contains(strings.Join(got, " "), "--format") {
				t.Errorf("%s offered a repeated flag: %q", shell, got)
			}
			got = complete([]string{"api", "H"})
			if strings.Join(got, ",") != "HEAD" {
				t.Errorf("%s API method completion = %q, want HEAD", shell, got)
			}
		})
	}
}

func TestClientCompletionDynamicShellsAndProfiles(t *testing.T) {
	root := t.TempDir()
	if runtime.GOOS == "windows" {
		t.Setenv("APPDATA", filepath.Join(root, "Roaming"))
	} else {
		t.Setenv("XDG_CONFIG_HOME", root)
	}
	configPath, err := cliConfigPath("")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(configPath), 0700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"cli.yml", "dev.yml", "staging.yaml", "ignored.json"} {
		if err := os.WriteFile(filepath.Join(filepath.Dir(configPath), name), nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	nestedConfigDir := filepath.Join(filepath.Dir(configPath), "testing")
	if err := os.MkdirAll(nestedConfigDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nestedConfigDir, "qa.yml"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	profiles := clientCompletionCandidates([]string{"--config", "s"})
	if strings.Join(profiles, ",") != "staging,staging.yaml" {
		t.Fatalf("dynamic profile and path completion = %q, want staging profiles and files", profiles)
	}
	nestedProfiles := clientCompletionCandidates([]string{"--config", filepath.Join("testing", "q")})
	wantNestedProfiles := []string{filepath.Join("testing", "qa"), filepath.Join("testing", "qa.yml")}
	if strings.Join(nestedProfiles, ",") != strings.Join(wantNestedProfiles, ",") {
		t.Fatalf("nested profile completion = %q, want nested profile and file", nestedProfiles)
	}
	shells := clientCompletionCandidates([]string{"--shell", "completions", "p"})
	if strings.Join(shells, ",") != "powershell,pwsh" {
		t.Fatalf("dynamic shell completion = %q, want PowerShell shells", shells)
	}
	pathPrefix := filepath.Join(root, "asset")
	if err := os.WriteFile(pathPrefix+"-file", nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(pathPrefix+"-dir", 0700); err != nil {
		t.Fatal(err)
	}
	paths := clientPathCandidates(pathPrefix)
	wantPaths := []string{pathPrefix + "-dir" + string(filepath.Separator), pathPrefix + "-file"}
	if strings.Join(paths, ",") != strings.Join(wantPaths, ",") {
		t.Fatalf("path completion = %q, want files and directories", paths)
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

func TestResolveCLIOutputSettingsHonorsPrecedence(t *testing.T) {
	for _, test := range []struct {
		name       string
		flag       string
		flagSet    bool
		env        string
		configured string
		fallback   string
		want       string
	}{
		{name: "explicit flag", flag: "plain", flagSet: true, env: "json", configured: "table", fallback: "table", want: "plain"},
		{name: "explicit auto overrides configured color", flag: "auto", flagSet: true, env: "false", configured: "true", fallback: "auto", want: "auto"},
		{name: "environment", env: "json", configured: "plain", fallback: "table", want: "json"},
		{name: "config", configured: "plain", fallback: "table", want: "plain"},
		{name: "fallback", fallback: "table", want: "table"},
	} {
		t.Run(test.name, func(t *testing.T) {
			got := resolveCLIStringSetting(test.flag, test.flagSet, test.env, test.configured, test.fallback)
			if got != test.want {
				t.Fatalf("resolved setting = %q, want %q", got, test.want)
			}
		})
	}
}
