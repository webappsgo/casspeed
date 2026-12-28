package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/casapps/casspeed/src/admin"
	"github.com/casapps/casspeed/src/common/i18n"
	"github.com/casapps/casspeed/src/config"
	"github.com/casapps/casspeed/src/mode"
	"github.com/casapps/casspeed/src/paths"
	"github.com/casapps/casspeed/src/server/model"
	"github.com/casapps/casspeed/src/server/store"
	serviceManager "github.com/casapps/casspeed/src/svcmgr"
)

// captureStdout captures stdout output during f() execution
func captureStdout(f func()) string {
	old := os.Stdout
	r, w, _ := os.Pipe()
	os.Stdout = w

	f()

	_ = w.Close()
	os.Stdout = old

	var buf bytes.Buffer
	_, _ = io.Copy(&buf, r)
	return buf.String()
}

func TestCLIStatusTimeZoneUsesConfiguredZone(t *testing.T) {
	t.Setenv("TZ", "Europe/Berlin")
	if got := cliTimeZone(); got.String() != "Europe/Berlin" {
		t.Fatalf("cliTimeZone() = %q, want Europe/Berlin", got)
	}
	t.Setenv("TZ", "Not/A_Real_Zone")
	if got := cliTimeZone(); got != time.Local {
		t.Fatalf("cliTimeZone() = %p, want system zone %p", got, time.Local)
	}
}

func TestBackupTestCandidatesIncludeLatestFullAndCurrentIncrementals(t *testing.T) {
	directory := t.TempDir()
	for _, name := range []string{
		"casspeed_backup_2026-11-30.tar.gz.enc",
		"casspeed_backup_2026-12-01.tar.gz.enc",
		"casspeed-daily.tar.gz.enc",
		"casspeed-hourly.tar.gz",
	} {
		if err := os.WriteFile(filepath.Join(directory, name), []byte("archive"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	candidates, err := backupTestCandidates(directory, "")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		filepath.Join(directory, "casspeed_backup_2026-12-01.tar.gz.enc"),
		filepath.Join(directory, "casspeed-daily.tar.gz.enc"),
		filepath.Join(directory, "casspeed-hourly.tar.gz"),
	}
	if len(candidates) != len(want) {
		t.Fatalf("backupTestCandidates() = %#v, want %#v", candidates, want)
	}
	for index := range want {
		if candidates[index] != want[index] {
			t.Errorf("candidate[%d] = %q, want %q", index, candidates[index], want[index])
		}
	}
}

func captureOutput(f func()) (string, string) {
	oldStdout, oldStderr := os.Stdout, os.Stderr
	stdoutRead, stdoutWrite, _ := os.Pipe()
	stderrRead, stderrWrite, _ := os.Pipe()
	os.Stdout, os.Stderr = stdoutWrite, stderrWrite
	f()
	_ = stdoutWrite.Close()
	_ = stderrWrite.Close()
	os.Stdout, os.Stderr = oldStdout, oldStderr
	var stdout, stderr bytes.Buffer
	_, _ = io.Copy(&stdout, stdoutRead)
	_, _ = io.Copy(&stderr, stderrRead)
	return stdout.String(), stderr.String()
}

func TestResolveColorMode(t *testing.T) {
	tests := []struct {
		name     string
		flag     string
		noColor  string
		wantBool bool
	}{
		{name: "yes", flag: "yes", wantBool: true},
		{name: "Yes", flag: "Yes", wantBool: true},
		{name: "on", flag: "on", wantBool: true},
		{name: "1", flag: "1", wantBool: true},
		{name: "true", flag: "true", wantBool: true},
		{name: "no", flag: "no", wantBool: false},
		{name: "No", flag: "No", wantBool: false},
		{name: "off", flag: "off", wantBool: false},
		{name: "0", flag: "0", wantBool: false},
		{name: "false", flag: "false", wantBool: false},
		{name: "auto-no-color", flag: "auto", noColor: "1", wantBool: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.noColor != "" {
				t.Setenv("NO_COLOR", tt.noColor)
			} else {
				t.Setenv("NO_COLOR", "")
			}
			got := resolveColorMode(tt.flag)
			if got != tt.wantBool {
				t.Errorf("resolveColorMode(%q) = %v, want %v", tt.flag, got, tt.wantBool)
			}
		})
	}
}

func TestShowVersionInfo(t *testing.T) {
	Version = "1.2.3"
	CommitID = "abc1234"
	BuildDate = "Mon Jan 01, 2025 at 00:00:00 UTC"

	out := captureStdout(func() {
		showVersionInfo("casspeed", true)
	})

	if !strings.Contains(out, "1.2.3") {
		t.Errorf("version output missing version: %q", out)
	}
	if !strings.Contains(out, "abc1234") {
		t.Errorf("version output missing commit: %q", out)
	}
}

func TestShowHelpText(t *testing.T) {
	out := captureStdout(func() {
		showHelpText("casspeed")
	})

	if !strings.Contains(out, "--help") {
		t.Errorf("help text missing --help flag: %q", out)
	}
	if !strings.Contains(out, "--version") {
		t.Errorf("help text missing --version flag: %q", out)
	}
	if !strings.Contains(out, "--port") {
		t.Errorf("help text missing --port flag: %q", out)
	}
	if !strings.Contains(out, "--mode {production|development|debug}") {
		t.Errorf("help text missing all application modes: %q", out)
	}
	if !strings.Contains(out, "--shell") {
		t.Errorf("help text missing --shell flag: %q", out)
	}
	if !strings.Contains(out, "--color") {
		t.Errorf("help text missing --color flag: %q", out)
	}
}

func TestHandleShellCompletions_Bash(t *testing.T) {
	out := captureStdout(func() {
		handleShellCompletions("casspeed", "bash")
	})

	if !strings.Contains(out, "casspeed") {
		t.Errorf("bash completions missing binary name: %q", out)
	}
	if !strings.Contains(out, "complete") || !strings.Contains(out, "production development debug") {
		t.Errorf("bash completions missing registration or mode values: %q", out)
	}
	command := exec.Command("bash", "-n")
	command.Stdin = strings.NewReader(out)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("bash completion syntax is invalid: %v: %s", err, output)
	}
}

func TestHandleShellCompletions_Zsh(t *testing.T) {
	out := captureStdout(func() {
		handleShellCompletions("casspeed", "zsh")
	})

	if !strings.Contains(out, "#compdef") || !strings.Contains(out, "production development debug") {
		t.Errorf("zsh completions missing registration or mode values: %q", out)
	}
	if strings.Contains(out, "%!(EXTRA") {
		t.Fatalf("zsh completions contain formatting artifacts: %q", out)
	}
}

func TestHandleShellCompletions_Fish(t *testing.T) {
	out := captureStdout(func() {
		handleShellCompletions("casspeed", "fish")
	})

	if !strings.Contains(out, "complete -c casspeed") || !strings.Contains(out, "production development debug") {
		t.Errorf("fish completions missing complete command or mode values: %q", out)
	}
	if strings.Contains(out, "%!(EXTRA") {
		t.Errorf("fish completions contain formatting artifacts: %q", out)
	}
}

func TestHandleShellInit_Bash(t *testing.T) {
	out := captureStdout(func() {
		handleShellInit("casspeed", "bash")
	})
	if !strings.Contains(out, "completions bash") {
		t.Errorf("bash init missing completions reference: %q", out)
	}
}

func TestHandleShellInit_Zsh(t *testing.T) {
	out := captureStdout(func() {
		handleShellInit("casspeed", "zsh")
	})
	if !strings.Contains(out, "completions zsh") {
		t.Errorf("zsh init missing completions reference: %q", out)
	}
}

func TestHandleShellInit_Fish(t *testing.T) {
	out := captureStdout(func() {
		handleShellInit("casspeed", "fish")
	})
	if !strings.Contains(out, "fish") {
		t.Errorf("fish init missing fish reference: %q", out)
	}
}

func TestHandleShellCompletions_PowerShell(t *testing.T) {
	out := captureStdout(func() {
		handleShellCompletions("casspeed", "powershell")
	})
	if !strings.Contains(out, "Register-ArgumentCompleter") || !strings.Contains(out, "--maintenance") || !strings.Contains(out, "production','development','debug") {
		t.Fatalf("PowerShell completions are incomplete: %q", out)
	}
	if strings.Contains(out, "%!(EXTRA") {
		t.Fatalf("PowerShell completions contain formatting artifacts: %q", out)
	}
}

func TestHandleShellInit_PowerShellAndPosixShells(t *testing.T) {
	for _, shell := range []string{"powershell", "pwsh", "sh", "dash", "ksh"} {
		t.Run(shell, func(t *testing.T) {
			out := captureStdout(func() { handleShellInit("casspeed", shell) })
			if shell == "sh" || shell == "dash" || shell == "ksh" {
				if out != "# Shell has no programmable completions\n" {
					t.Fatalf("init output = %q, want safe no-op comment", out)
				}
				return
			}
			if !strings.Contains(out, "Invoke-Expression") || !strings.Contains(out, "completions "+shell) {
				t.Fatalf("PowerShell init output is incomplete: %q", out)
			}
		})
	}
}

func TestHandleShellHelp(t *testing.T) {
	out := captureStdout(func() {
		handleShell("casspeed", "help", nil)
	})
	if !strings.Contains(out, "completions") {
		t.Errorf("shell help missing completions: %q", out)
	}
	if !strings.Contains(out, "init") {
		t.Errorf("shell help missing init: %q", out)
	}
	if !strings.Contains(out, "powershell") || !strings.Contains(out, "dash") {
		t.Errorf("shell help is missing supported shell guidance: %q", out)
	}
}

// ---- handleService tests (non-exit branches) ----------------------------

func TestHandleService_Start(t *testing.T) {
	old := runServiceAction
	runServiceAction = func(_ *serviceManager.Manager, _ string) error { return nil }
	t.Cleanup(func() { runServiceAction = old })
	if code := handleService("casspeed", "start"); code != 0 {
		t.Fatalf("handleService start exit = %d", code)
	}
}

func TestRunCLIServiceStartDoesNotRunApplicationStartup(t *testing.T) {
	previousAction := runServiceAction
	previousAppRunner := runAppWithConfigLoader
	defer func() {
		runServiceAction = previousAction
		runAppWithConfigLoader = previousAppRunner
	}()
	started := false
	runServiceAction = func(_ *serviceManager.Manager, command string) error {
		started = command == "start"
		return nil
	}
	runAppWithConfigLoader = func(context.Context, config.RuntimeInfo, config.StartupSettings, func() (*config.Config, error)) error {
		t.Fatal("service start entered application startup")
		return nil
	}
	if code := runCLI([]string{"--service", "start"}); code != 0 {
		t.Fatalf("runCLI(--service start) = %d, want 0", code)
	}
	if !started {
		t.Fatal("service start command was not dispatched")
	}
}

func TestHandleService_Stop(t *testing.T) {
	old := runServiceAction
	runServiceAction = func(_ *serviceManager.Manager, _ string) error { return nil }
	t.Cleanup(func() { runServiceAction = old })
	if code := handleService("casspeed", "stop"); code != 0 {
		t.Fatalf("handleService stop exit = %d", code)
	}
}

func TestHandleService_Restart(t *testing.T) {
	old := runServiceAction
	runServiceAction = func(_ *serviceManager.Manager, _ string) error { return nil }
	t.Cleanup(func() { runServiceAction = old })
	if code := handleService("casspeed", "restart"); code != 0 {
		t.Fatalf("handleService restart exit = %d", code)
	}
}

func TestHandleService_Reload(t *testing.T) {
	old := runServiceAction
	runServiceAction = func(_ *serviceManager.Manager, _ string) error { return nil }
	t.Cleanup(func() { runServiceAction = old })
	if code := handleService("casspeed", "reload"); code != 0 {
		t.Fatalf("handleService reload exit = %d", code)
	}
}

func TestHandleService_Install(t *testing.T) {
	old := runServiceAction
	runServiceAction = func(_ *serviceManager.Manager, _ string) error { return nil }
	t.Cleanup(func() { runServiceAction = old })
	if code := handleService("casspeed", "--install"); code != 0 {
		t.Fatalf("handleService install exit = %d", code)
	}
}

func TestHandleService_Uninstall(t *testing.T) {
	oldStdin := os.Stdin
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	_ = writer.Close()
	os.Stdin = reader
	t.Cleanup(func() { os.Stdin = oldStdin; _ = reader.Close() })
	out := captureStdout(func() { handleService("casspeed", "--uninstall") })
	if out == "" {
		t.Error("uninstall service output should not be empty")
	}
}

func TestHandleService_Help(t *testing.T) {
	out := captureStdout(func() { handleService("casspeed", "--help") })
	if !strings.Contains(out, "start") {
		t.Errorf("service help missing 'start': %q", out)
	}
}

func TestNormalizeServiceValuePreservesLeadingOptionValue(t *testing.T) {
	got := normalizeServiceValue([]string{"--service", "--install"})
	if len(got) != 1 || got[0] != "--service=--install" {
		t.Fatalf("normalizeServiceValue() = %#v", got)
	}
}

// ---- handleMaintenance tests (non-exit branches) -------------------------

func TestLatestFullBackupSkipsIncrementalFiles(t *testing.T) {
	directory := t.TempDir()
	for _, name := range []string{"casspeed_backup_2026-11-28.tar.gz.enc", "casspeed_backup_2026-11-29.tar.gz.enc", "casspeed-daily.tar.gz.enc", "casspeed-hourly.tar.gz.enc"} {
		if err := os.WriteFile(filepath.Join(directory, name), []byte("archive"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	got, err := latestFullBackup(directory)
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Base(got) != "casspeed_backup_2026-11-29.tar.gz.enc" {
		t.Fatalf("latest full backup = %q", got)
	}
}

func TestLatestFullBackupReportsEmptyDirectory(t *testing.T) {
	if _, err := latestFullBackup(t.TempDir()); err == nil {
		t.Fatal("latestFullBackup succeeded with no backups")
	}
}

func TestHandleMaintenanceHelpDocumentsBackupVerification(t *testing.T) {
	output := captureStdout(func() { handleMaintenance("casspeed", "help", nil, "") })
	if !strings.Contains(output, "backup test [file]") {
		t.Fatalf("maintenance help missing backup test command: %s", output)
	}
	if !strings.Contains(output, "setup-token") {
		t.Fatalf("maintenance help missing setup-token command: %s", output)
	}
}

func TestHandleMaintenance_Update(t *testing.T) {
	out := captureStdout(func() { handleMaintenance("casspeed", "update", nil, "") })
	if out == "" {
		t.Error("maintenance update output should not be empty")
	}
}

func TestSetConfiguredMaintenanceMode(t *testing.T) {
	for _, selectedMode := range []string{"production", "development", "debug"} {
		t.Run(selectedMode, func(t *testing.T) {
			configPath := filepath.Join(t.TempDir(), "server.yml")
			if err := setConfiguredMaintenanceMode(configPath, selectedMode); err != nil {
				t.Fatalf("setConfiguredMaintenanceMode: %v", err)
			}
			cfg, err := config.Load(configPath)
			if err != nil {
				t.Fatalf("config.Load: %v", err)
			}
			if cfg.Server.Mode != selectedMode {
				t.Errorf("server.mode = %q, want %q", cfg.Server.Mode, selectedMode)
			}
		})
	}
	if err := setConfiguredMaintenanceMode(filepath.Join(t.TempDir(), "server.yml"), "staging"); err == nil {
		t.Fatal("invalid application mode was accepted")
	}
}

func TestDetectConfiguredModePriority(t *testing.T) {
	t.Setenv("DEBUG", "")
	t.Run("CLI overrides environment and config", func(t *testing.T) {
		t.Setenv("MODE", "debug")
		state, err := detectConfiguredMode("production", "development", "")
		if err != nil || state.Mode != mode.AppModeProduction || state.Debug {
			t.Fatalf("resolved state = %#v, %v; want production without debug", state, err)
		}
	})
	t.Run("environment overrides config", func(t *testing.T) {
		t.Setenv("MODE", "development")
		state, err := detectConfiguredMode("", "debug", "")
		if err != nil || state.Mode != mode.AppModeDevelopment || state.Debug {
			t.Fatalf("resolved state = %#v, %v; want development without debug", state, err)
		}
	})
	t.Run("config supplies explicit debug mode", func(t *testing.T) {
		t.Setenv("MODE", "")
		state, err := detectConfiguredMode("", "debug", "")
		if err != nil || state.Mode != mode.AppModeDebug || !state.Debug {
			t.Fatalf("resolved state = %#v, %v; want debug mode with diagnostics", state, err)
		}
	})
	t.Run("DEBUG overrides debug mode default", func(t *testing.T) {
		t.Setenv("MODE", "")
		t.Setenv("DEBUG", "false")
		state, err := detectConfiguredMode("", "debug", "")
		if err != nil || state.Mode != mode.AppModeDebug || state.Debug {
			t.Fatalf("resolved state = %#v, %v; want debug mode without diagnostics", state, err)
		}
	})
}

func TestRunCLIExplicitDebugFalseOverridesDebugModeDefault(t *testing.T) {
	t.Setenv("MODE", "")
	t.Setenv("DEBUG", "true")
	previous := runAppWithConfigLoader
	t.Cleanup(func() { runAppWithConfigLoader = previous })
	var loaded *config.Config
	runAppWithConfigLoader = func(_ context.Context, _ config.RuntimeInfo, _ config.StartupSettings, loader func() (*config.Config, error)) error {
		var err error
		loaded, err = loader()
		return err
	}
	if code := runCLI([]string{"--config", t.TempDir(), "--mode", "debug", "--debug=false"}); code != 0 {
		t.Fatalf("runCLI(--mode debug --debug=false) = %d, want 0", code)
	}
	if loaded == nil {
		t.Fatal("configuration loader was not called")
	}
	if loaded.Server.Mode != "debug" || loaded.Runtime.Debug {
		t.Fatalf("loaded mode/debug = %q/%t, want debug/false", loaded.Server.Mode, loaded.Runtime.Debug)
	}
}

func TestCanChangeMaintenanceMode(t *testing.T) {
	tests := []struct {
		name       string
		elevated   bool
		currentUID string
		serviceUID string
		want       bool
	}{
		{name: "root", elevated: true, currentUID: "0", want: true},
		{name: "service account", currentUID: "230", serviceUID: "230", want: true},
		{name: "random user", currentUID: "1000", serviceUID: "230", want: false},
		{name: "unknown identity", currentUID: "1000", want: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := canChangeMaintenanceMode(test.elevated, test.currentUID, test.serviceUID); got != test.want {
				t.Errorf("canChangeMaintenanceMode() = %t, want %t", got, test.want)
			}
		})
	}
}

func TestHandleMaintenanceGuidanceCommands(t *testing.T) {
	tests := []struct {
		name string
		cmd  string
		args []string
		want []string
	}{
		{name: "help", cmd: "help", want: []string{"backup test", "setup-token", "mode <production|development|debug>"}},
		{name: "update", cmd: "update", want: []string{"Server update:", "Download latest binary"}},
		{name: "setup", cmd: "setup", want: []string{"First-run setup state initialized"}},
		{name: "production mode", cmd: "mode", args: []string{"production"}, want: []string{"Configured application mode as production", "Restart the server"}},
		{name: "debug mode", cmd: "mode", args: []string{"debug"}, want: []string{"Configured application mode as debug", "Restart the server"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			output := captureStdout(func() {
				handleMaintenance("casspeed", test.cmd, test.args, t.TempDir())
			})
			for _, expected := range test.want {
				if !strings.Contains(output, expected) {
					t.Errorf("maintenance %s output %q does not contain %q", test.cmd, output, expected)
				}
			}
		})
	}
}

func TestHandleMaintenance_Setup(t *testing.T) {
	out := captureStdout(func() { handleMaintenance("casspeed", "setup", nil, "") })
	if out == "" {
		t.Error("maintenance setup output should not be empty")
	}
}

func TestMaintenanceSetupCredentialsWritesOnlyRecoveryMarker(t *testing.T) {
	for _, name := range []string{"DATABASE_URL", "DB_TYPE", "DB_HOST", "DB_PORT", "DB_NAME", "DB_USER", "DB_PASSWORD", "DATABASE_DRIVER", "CACHE_URL", "CACHE_TYPE", "CACHE_HOST", "CACHE_PORT", "CACHE_DB", "CACHE_USER", "CACHE_PASSWORD"} {
		t.Setenv(name, "")
	}
	if !runningAsRoot() {
		t.Skip("root-only recovery CLI")
	}
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	dbDir := filepath.Join(root, "db")
	logDir := filepath.Join(root, "log")
	if err := os.MkdirAll(configDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dbDir, 0700); err != nil {
		t.Fatal(err)
	}
	database, err := store.NewSQLiteStore(filepath.Join(dbDir, "users.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err := database.CreateAdmin(t.Context(), &model.Admin{Username: "cli-recovery-primary", Password: admin.HashPassword("Current-Primary-Password-2026!"), Role: "primary", Enabled: true}); err != nil {
		_ = database.Close()
		t.Fatal(err)
	}
	if err := database.SetSetupComplete(t.Context(), true); err != nil {
		_ = database.Close()
		t.Fatal(err)
	}
	if err := database.Close(); err != nil {
		t.Fatal(err)
	}
	appPaths := &paths.Paths{Config: configDir, DB: dbDir, Log: logDir}
	args := []string{"credentials", "--confirm", maintenanceSetupConfirmation("credentials")}
	if err := handleMaintenanceSetup(appPaths, args); err != nil {
		t.Fatal(err)
	}
	state, err := admin.ReadSetupRecoveryState(filepath.Join(configDir, "setup_token.txt"))
	if err != nil || state.Scope != "credentials" || state.ReplacesRestore {
		t.Fatalf("CLI recovery marker = %#v, err=%v", state, err)
	}
	if _, err := os.Stat(filepath.Join(configDir, "server.yml")); !os.IsNotExist(err) {
		t.Fatalf("setup recovery unexpectedly wrote server.yml: %v", err)
	}
}

func TestMaintenanceRestoreRecoveryTokenWritesRestoreMarker(t *testing.T) {
	admin.SetSetupComplete(false)
	t.Cleanup(func() { admin.SetSetupComplete(false) })
	configDir := t.TempDir()
	tokenPath := filepath.Join(configDir, "setup_token.txt")
	token, err := createMaintenanceSetupRecoveryToken(t.Context(), config.Default(), nil, configDir, tokenPath, "restore")
	if err != nil {
		t.Fatal(err)
	}
	state, err := admin.ReadSetupRecoveryState(tokenPath)
	if err != nil || state.Scope != "restore" || !admin.ValidateSetupToken(token) {
		t.Fatalf("CLI restore recovery marker = %#v, token_valid=%t, err=%v", state, admin.ValidateSetupToken(token), err)
	}
}

func TestClusterSetupRecoveryTokenRotationPreservesScopeAndRestoreLink(t *testing.T) {
	admin.SetSetupComplete(false)
	t.Cleanup(func() { admin.SetSetupComplete(false) })
	database := &clusterSetupRecoveryTestStore{values: make(map[string]string)}
	restoreToken, err := createClusterSetupRecoveryToken(t.Context(), database, "restore")
	if err != nil {
		t.Fatal(err)
	}
	credentialsToken, err := createClusterSetupRecoveryToken(t.Context(), database, "credentials")
	if err != nil {
		t.Fatal(err)
	}
	stateStore := store.ClusterStateStore(database)
	encoded, err := stateStore.GetClusterState(t.Context(), "recovery.marker")
	if err != nil {
		t.Fatal(err)
	}
	var marker struct {
		Scope           string `json:"scope"`
		ReplacesRestore bool   `json:"replaces_restore"`
	}
	if err := json.Unmarshal([]byte(encoded), &marker); err != nil || marker.Scope != "credentials" || !marker.ReplacesRestore {
		t.Fatalf("cluster recovery marker = %#v, err=%v", marker, err)
	}
	rotatedToken, err := rotateClusterSetupToken(t.Context(), database)
	if err != nil {
		t.Fatal(err)
	}
	if admin.ValidateSetupToken(restoreToken) || admin.ValidateSetupToken(credentialsToken) || !admin.ValidateSetupToken(rotatedToken) {
		t.Fatal("cluster recovery token rotation did not invalidate prior tokens")
	}
	encoded, err = stateStore.GetClusterState(t.Context(), "recovery.marker")
	if err != nil || json.Unmarshal([]byte(encoded), &marker) != nil || marker.Scope != "credentials" || !marker.ReplacesRestore {
		t.Fatalf("rotated cluster recovery marker = %#v, err=%v", marker, err)
	}
}

type clusterSetupRecoveryTestStore struct {
	store.Store
	values map[string]string
}

func (s *clusterSetupRecoveryTestStore) GetClusterState(_ context.Context, key string) (string, error) {
	return s.values[key], nil
}

func (s *clusterSetupRecoveryTestStore) SetClusterState(_ context.Context, key, value string, _ *string) error {
	s.values[key] = value
	return nil
}

func (s *clusterSetupRecoveryTestStore) CompareAndSwapClusterState(_ context.Context, key, expected, value string, _ *string) (bool, error) {
	if s.values[key] != expected {
		return false, nil
	}
	s.values[key] = value
	return true, nil
}

func (*clusterSetupRecoveryTestStore) EnsureClusterID(context.Context) (string, error) {
	return "cluster_recovery_test", nil
}

func TestVerifyMaintenanceRestoreAdmin(t *testing.T) {
	dbDir := t.TempDir()
	database, err := store.NewSQLiteStore(filepath.Join(dbDir, "users.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err := database.CreateAdmin(t.Context(), &model.Admin{
		Username: "restore-admin",
		Password: admin.HashPassword("correct horse battery staple"),
		Role:     "primary",
		Enabled:  true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := database.Close(); err != nil {
		t.Fatal(err)
	}

	if err := verifyMaintenanceRestoreAdmin(dbDir, "restore-admin", "correct horse battery staple"); err != nil {
		t.Fatalf("valid administrator credentials rejected: %v", err)
	}
	if err := verifyMaintenanceRestoreAdmin(dbDir, "restore-admin", "incorrect password"); err == nil {
		t.Fatal("invalid administrator password was accepted")
	}
	if err := verifyMaintenanceRestoreAdmin(dbDir, "missing-admin", "correct horse battery staple"); err == nil {
		t.Fatal("missing administrator was accepted")
	}
}

// ---- handleUpdate tests (non-exit branches) ------------------------------

func TestHandleUpdate_BranchStable(t *testing.T) {
	configDir := newMainTestDir(t)
	out := captureStdout(func() { handleUpdate("casspeed", "branch", []string{"stable"}, configDir, "", "") })
	if !strings.Contains(out, "stable") {
		t.Errorf("update branch output missing 'stable': %q", out)
	}
	assertServerUpdateBranch(t, configDir, "stable")
}

func TestHandleUpdate_BranchBeta(t *testing.T) {
	configDir := newMainTestDir(t)
	out := captureStdout(func() { handleUpdate("casspeed", "branch", []string{"beta"}, configDir, "", "") })
	if !strings.Contains(out, "beta") {
		t.Errorf("update branch output missing 'beta': %q", out)
	}
	assertServerUpdateBranch(t, configDir, "beta")
}

func TestHandleUpdate_BranchDaily(t *testing.T) {
	configDir := newMainTestDir(t)
	out := captureStdout(func() { handleUpdate("casspeed", "branch", []string{"daily"}, configDir, "", "") })
	if !strings.Contains(out, "devel") {
		t.Errorf("update branch output missing canonical 'devel': %q", out)
	}
	assertServerUpdateBranch(t, configDir, "devel")
}

func TestHandleUpdate_BranchNoArgs(t *testing.T) {
	configDir := newMainTestDir(t)
	out := captureStdout(func() { handleUpdate("casspeed", "branch", nil, configDir, "", "") })
	if !strings.Contains(out, "Current branch: stable") {
		t.Errorf("update branch output missing default: %q", out)
	}
}

func assertServerUpdateBranch(t *testing.T, configDir, want string) {
	t.Helper()
	loaded, err := config.Load(filepath.Join(configDir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Server.Update.Branch != want {
		t.Fatalf("persisted update branch = %q, want %q", loaded.Server.Update.Branch, want)
	}
}

func newMainTestDir(t *testing.T) string {
	t.Helper()
	return t.TempDir()
}

// ---- showStatusInfo test (server not running — graceful error path) -----

func TestShowStatusInfo_NotRunning(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Port = 1
	var status int
	stdout, stderr := captureOutput(func() { status = showStatusInfo("casspeed", cfg, t.TempDir()) })
	if stdout != "" {
		t.Errorf("unhealthy status must not be written to stdout: %q", stdout)
	}
	if !strings.Contains(stderr, "not responding") {
		t.Errorf("status error output missing reason: %q", stderr)
	}
	if status != 1 {
		t.Errorf("unhealthy status exit code = %d, want 1", status)
	}
}

func TestShowStatusInfoHealthyServerAndOverlayStates(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/server/healthz" {
			t.Errorf("health request path = %q", r.URL.Path)
		}
		if r.Header.Get("Accept") != "application/json" {
			t.Errorf("health request Accept = %q, want application/json", r.Header.Get("Accept"))
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"status":"healthy","mode":"production","features":{"tor":{"enabled":true,"running":true,"status":"starting","hostname":"casspeed.onion"},"i2p":{"enabled":true,"running":true,"status":"starting","hostname":"casspeed.b32.i2p","provider":"sam"}}}`)
	}))
	defer server.Close()
	host, portText, err := net.SplitHostPort(strings.TrimPrefix(server.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{}
	cfg.Server.Address = host
	cfg.Server.Port = port
	var status int
	stdout, stderr := captureOutput(func() { status = showStatusInfo("casspeed", cfg, t.TempDir()) })
	if status != 0 || stderr != "" {
		t.Fatalf("healthy status result = %d, stderr=%q", status, stderr)
	}
	for _, expected := range []string{"Health: healthy", "Mode: production", "Tor Hidden Service: Connected", "casspeed.onion", "I2P Eepsite: Running (sam)", "casspeed.b32.i2p"} {
		if !strings.Contains(stdout, expected) {
			t.Errorf("status output is missing %q: %s", expected, stdout)
		}
	}
}

func TestPrintPersistedUpdateStatusUsesFreshnessAndVersion(t *testing.T) {
	databaseDir := t.TempDir()
	stateStore, err := store.NewSchedulerSQLiteStore(filepath.Join(databaseDir, "server.db"))
	if err != nil {
		t.Fatal(err)
	}
	checkedAt := time.Now().UTC().Add(-time.Hour)
	if err := stateStore.SaveUpdateCheckState(t.Context(), store.UpdateCheckState{
		ID: "server", Channel: "stable", CurrentVersion: "1.2.3", LatestVersion: "1.2.4", Available: true, CheckedAt: checkedAt,
	}); err != nil {
		t.Fatal(err)
	}
	if err := stateStore.Close(); err != nil {
		t.Fatal(err)
	}
	zone, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Fatal(err)
	}
	output := captureStdout(func() { printPersistedUpdateStatus(databaseDir, "1.2.3", "en", zone) })
	if !strings.Contains(output, "Update: available") || !strings.Contains(output, i18n.FormatTimeInZone(checkedAt, "en", zone)) {
		t.Fatalf("fresh update status = %q", output)
	}
	output = captureStdout(func() { printPersistedUpdateStatus(databaseDir, "1.2.5", "de", time.UTC) })
	if !strings.Contains(output, "Update: unknown") {
		t.Fatalf("version-mismatched update status = %q", output)
	}
}

func TestRecordManualUpdateCheckUsesConfiguredDatabaseDirectory(t *testing.T) {
	databaseDir := filepath.Join(t.TempDir(), "custom-db")
	if err := recordManualUpdateCheck(&paths.Paths{DB: databaseDir}, "stable", "1.2.3", nil); err != nil {
		t.Fatal(err)
	}
	stateStore, err := store.OpenSchedulerSQLiteStoreReadOnly(filepath.Join(databaseDir, "server.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = stateStore.Close() }()
	state, err := stateStore.GetUpdateCheckState(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if state.LatestVersion != "1.2.3" || state.Available {
		t.Fatalf("manual check state = %#v", state)
	}
}

func TestCLIBackupSourcesIncludesDatabaseSnapshotFiles(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	dataDir := filepath.Join(root, "data")
	databaseDir := filepath.Join(root, "db")
	for _, directory := range []string{configDir, dataDir, databaseDir} {
		if err := os.MkdirAll(directory, 0700); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"users.db", "server.db", "speedtest.db"} {
		if err := os.WriteFile(filepath.Join(databaseDir, name), []byte("database snapshot"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(databaseDir, "ignored.db"), 0700); err != nil {
		t.Fatal(err)
	}
	sources := cliBackupSources(configDir, dataDir, databaseDir)
	if len(sources) != 5 {
		t.Fatalf("backup sources = %#v, want config, data, and three database files", sources)
	}
	if sources[0].ArchivePath != "config" || !sources[0].SanitizeSecrets {
		t.Errorf("config backup source = %#v", sources[0])
	}
	if sources[1].ArchivePath != "data" || len(sources[1].ExcludePaths) != 1 || sources[1].ExcludePaths[0] != "db" {
		t.Errorf("data backup source = %#v", sources[1])
	}
	if sources[4].ArchivePath != "db/speedtest.db.legacy" || !sources[4].SQLite {
		t.Errorf("legacy database backup source = %#v", sources[4])
	}
}

func TestRunCLIHandlesNonServerCommandsAndConfigurationErrors(t *testing.T) {
	withTestAppRunner(t)
	t.Setenv("NO_COLOR", "1")
	tests := []struct {
		name string
		args []string
		want int
		text string
	}{
		{name: "help", args: []string{"--help"}, text: "--version"},
		{name: "version", args: []string{"--version"}, text: Version},
		{name: "shell help", args: []string{"--shell", "help"}, text: "completions"},
		{name: "service help", args: []string{"--service", "--help"}, text: "start"},
		{name: "maintenance mode", args: []string{"--maintenance", "mode", "development"}, text: "development"},
		{name: "update branch", args: []string{"--update", "branch", "beta"}, text: "beta"},
		{name: "invalid mode", args: []string{"--config", t.TempDir(), "--mode", "unknown"}, want: 1, text: "Error:"},
		{name: "unknown flag", args: []string{"--unknown"}, want: 2, text: "flag provided but not defined"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if test.name == "maintenance mode" {
				test.args = []string{"--config", t.TempDir(), "--maintenance", "mode", "development"}
			}
			stdout, stderr := captureOutput(func() {
				if code := runCLI(test.args); code != test.want {
					t.Errorf("runCLI() = %d, want %d", code, test.want)
				}
			})
			output := stdout + stderr
			if test.text != "" && !strings.Contains(output, test.text) {
				t.Errorf("CLI output %q does not contain %q", output, test.text)
			}
		})
	}
}

func TestRunCLIPassesDaemonFlagToStartup(t *testing.T) {
	previous := runAppWithConfigLoader
	defer func() { runAppWithConfigLoader = previous }()
	var startup config.StartupSettings
	runAppWithConfigLoader = func(_ context.Context, _ config.RuntimeInfo, settings config.StartupSettings, _ func() (*config.Config, error)) error {
		startup = settings
		return nil
	}
	if code := runCLI([]string{"--daemon", "--config", t.TempDir()}); code != 0 {
		t.Fatalf("runCLI(--daemon) = %d, want 0 after successful child launch", code)
	}
	if !startup.Daemonize {
		t.Fatalf("startup daemon request = %#v, want true", startup)
	}
}

func TestLoadCLIConfigUsesDefaultsWhenMalformed(t *testing.T) {
	configDir := t.TempDir()
	configPath := filepath.Join(configDir, "server.yml")
	if err := os.WriteFile(configPath, []byte("server: [invalid\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(configPath)
	if err != nil {
		t.Fatalf("Load malformed config: %v", err)
	}
	if cfg.Server.Mode != config.Default().Server.Mode {
		t.Fatalf("malformed config mode = %q, want default %q", cfg.Server.Mode, config.Default().Server.Mode)
	}
}

func TestRunCLIReportsPathAndConfigValidationFailures(t *testing.T) {
	withTestAppRunner(t)
	makeArgs := func(root string, pidPath string) []string {
		return []string{
			"--config", filepath.Join(root, "config"),
			"--data", filepath.Join(root, "data"),
			"--cache", filepath.Join(root, "cache"),
			"--log", filepath.Join(root, "log"),
			"--backup", filepath.Join(root, "backup"),
			"--pid", pidPath,
		}
	}
	t.Run("directory creation failure", func(t *testing.T) {
		root := t.TempDir()
		blocked := filepath.Join(root, "blocked")
		if err := os.WriteFile(blocked, []byte("file"), 0600); err != nil {
			t.Fatal(err)
		}
		_, stderr := captureOutput(func() {
			if code := runCLI(makeArgs(root, filepath.Join(blocked, "server.pid"))); code != 1 {
				t.Errorf("runCLI() = %d, want 1", code)
			}
		})
		if !strings.Contains(stderr, "Error creating directories:") {
			t.Fatalf("path creation error = %q", stderr)
		}
	})
	t.Run("configuration validation failure", func(t *testing.T) {
		root := t.TempDir()
		configDir := filepath.Join(root, "config")
		if err := os.MkdirAll(configDir, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("server:\n  mode: invalid\n"), 0600); err != nil {
			t.Fatal(err)
		}
		_, stderr := captureOutput(func() {
			if code := runCLI(makeArgs(root, filepath.Join(root, "run", "server.pid"))); code != 1 {
				t.Errorf("runCLI() = %d, want 1", code)
			}
		})
		if !strings.Contains(stderr, "Configuration error:") {
			t.Fatalf("configuration validation error = %q", stderr)
		}
	})
}

func TestRunCLIReportsPIDWriteFailureAfterStartupValidation(t *testing.T) {
	withTestAppRunner(t)
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	if err := os.MkdirAll(configDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := config.Save(config.Default(), filepath.Join(configDir, "server.yml")); err != nil {
		t.Fatal(err)
	}
	dataDir := filepath.Join(root, "data")
	if err := os.MkdirAll(dataDir, 0700); err != nil {
		t.Fatal(err)
	}
	args := []string{
		"--config", configDir,
		"--data", dataDir,
		"--cache", filepath.Join(root, "cache"),
		"--log", filepath.Join(root, "log"),
		"--backup", filepath.Join(root, "backup"),
		"--pid", dataDir,
	}
	t.Setenv("NO_COLOR", "1")
	_, stderr := captureOutput(func() {
		if code := runCLI(args); code != 1 {
			t.Errorf("runCLI() = %d, want 1", code)
		}
	})
	if !strings.Contains(stderr, "PID file error:") {
		t.Fatalf("PID error = %q", stderr)
	}
}

func withTestAppRunner(t *testing.T) {
	t.Helper()
	previous := runAppWithConfigLoader
	runAppWithConfigLoader = func(_ context.Context, runtimeInfo config.RuntimeInfo, startup config.StartupSettings, loader func() (*config.Config, error)) error {
		appPaths, err := paths.Detect(runtimeInfo.ConfigDir, runtimeInfo.DataDir, runtimeInfo.CacheDir, runtimeInfo.LogDir, runtimeInfo.BackupDir)
		if err != nil {
			return fmt.Errorf("detect paths: %w", err)
		}
		if runtimeInfo.DBDir != "" {
			appPaths.DB = runtimeInfo.DBDir
		}
		if runtimeInfo.PIDFile != "" {
			appPaths.PID = runtimeInfo.PIDFile
		}
		if err := appPaths.Ensure(); err != nil {
			return fmt.Errorf("create directories: %w", err)
		}
		loaded, err := loader()
		if err != nil {
			return fmt.Errorf("load configuration: %w", err)
		}
		if err := loaded.Validate(); err != nil {
			return fmt.Errorf("validate configuration: %w", err)
		}
		if startup.PIDFile {
			return fmt.Errorf("write PID file: test startup runner")
		}
		return nil
	}
	t.Cleanup(func() { runAppWithConfigLoader = previous })
}
