package main

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestNormalizeAgentUpdateArgument(t *testing.T) {
	for _, test := range []struct {
		name string
		args []string
		want []string
	}{
		{name: "flag at end", args: []string{"--update"}, want: []string{"--update=yes"}},
		{name: "flag before another flag", args: []string{"--update", "--lang", "fr"}, want: []string{"--update=yes", "--lang", "fr"}},
		{name: "explicit value", args: []string{"--update", "check"}, want: []string{"--update", "check"}},
		{name: "equals form", args: []string{"--update=no"}, want: []string{"--update=no"}},
		{name: "empty args", args: nil, want: nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			original := append([]string(nil), test.args...)
			got := normalizeAgentUpdateArgument(test.args)
			if !reflect.DeepEqual(got, test.want) {
				t.Fatalf("normalizeAgentUpdateArgument(%v) = %v, want %v", test.args, got, test.want)
			}
			if !reflect.DeepEqual(test.args, original) {
				t.Fatalf("normalizeAgentUpdateArgument mutated input: got %v, want %v", test.args, original)
			}
		})
	}
}

func TestRunHandlesHelpVersionAndInvalidArguments(t *testing.T) {
	for _, test := range []struct {
		name string
		args []string
		want int
		text string
	}{
		{name: "help", args: []string{"--help"}, want: 0, text: "Usage:"},
		{name: "version", args: []string{"--version"}, want: 0, text: "built"},
		{name: "invalid color", args: []string{"--color=invalid"}, want: 2, text: "color"},
		{name: "invalid mode", args: []string{"--mode=invalid"}, want: 2, text: "mode"},
		{name: "invalid update action", args: []string{"--update=invalid"}, want: 2, text: "update"},
		{name: "unknown command", args: []string{"unknown"}, want: 2, text: "unknown"},
		{name: "unsupported shell", args: []string{"--shell=unknown"}, want: 2, text: "shell"},
	} {
		t.Run(test.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			if got := run(test.args, &stdout, &stderr); got != test.want {
				t.Fatalf("run(%v) exit = %d; stdout=%q stderr=%q; want %d", test.args, got, stdout.String(), stderr.String(), test.want)
			}
			if !strings.Contains(strings.ToLower(stdout.String()+stderr.String()), strings.ToLower(test.text)) {
				t.Fatalf("run(%v) output = stdout %q, stderr %q; want %q", test.args, stdout.String(), stderr.String(), test.text)
			}
		})
	}
}

func TestAgentColorOverrideUsesSharedBooleanValues(t *testing.T) {
	for _, test := range []struct {
		value string
		want  *bool
		bad   bool
	}{
		{value: "auto"},
		{value: "YES", want: boolPointer(true)},
		{value: "on", want: boolPointer(true)},
		{value: "no", want: boolPointer(false)},
		{value: "off", want: boolPointer(false)},
		{value: "none", want: boolPointer(false)},
	} {
		got, err := agentColorOverride(test.value)
		if (err != nil) != test.bad {
			t.Errorf("agentColorOverride(%q) error = %v, want error %v", test.value, err, test.bad)
			continue
		}
		if test.bad {
			continue
		}
		if test.want == nil && got != nil || test.want != nil && (got == nil || *got != *test.want) {
			t.Errorf("agentColorOverride(%q) = %v, want %v", test.value, got, test.want)
		}
	}
}

func boolPointer(value bool) *bool { return &value }

func TestRunRejectsMissingTokenAfterCreatingUserScopedStorage(t *testing.T) {
	root := t.TempDir()
	previousLogger := agentLogger
	t.Cleanup(func() { agentLogger = previousLogger })
	var stdout, stderr bytes.Buffer
	args := []string{
		"--server=http://127.0.0.1:1",
		"--config=" + filepath.Join(root, "config"),
		"--data=" + filepath.Join(root, "data"),
		"--log=" + filepath.Join(root, "logs"),
	}
	if code := run(args, &stdout, &stderr); code != 78 {
		t.Fatalf("run() exit = %d; stdout=%q stderr=%q; want missing-token exit 78", code, stdout.String(), stderr.String())
	}
	if !strings.Contains(strings.ToLower(stderr.String()), "token") {
		t.Fatalf("run() stderr = %q; want missing-token message", stderr.String())
	}
	for _, path := range []string{filepath.Join(root, "config"), filepath.Join(root, "data"), filepath.Join(root, "logs")} {
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm()&0077 != 0 {
			t.Fatalf("user storage %q mode = %v, stat error = %v; want private directory", path, info, err)
		}
	}
}

func TestResolvedAgentModeUsesProductionDefault(t *testing.T) {
	if got := resolvedAgentMode(runtimeConfig{}); got != "production" {
		t.Fatalf("default agent mode = %q, want production", got)
	}
	for _, mode := range []string{"development", "debug", "custom"} {
		if got := resolvedAgentMode(runtimeConfig{config: config{Mode: mode}}); got != mode {
			t.Errorf("resolvedAgentMode(%q) = %q", mode, got)
		}
	}
}

func TestPrintHelpLocalizesAndInterpolatesNameAndVersion(t *testing.T) {
	previousVersion := Version
	Version = "2.3.4"
	t.Cleanup(func() { Version = previousVersion })
	for _, test := range []struct {
		name     string
		language string
		want     []string
	}{
		{name: "english", language: "en", want: []string{"casspeed-agent 2.3.4 - CasSpeed Agent", "Usage: casspeed-agent"}},
		{name: "french", language: "fr", want: []string{"casspeed-agent 2.3.4 - Agent CasSpeed", "Utilisation : casspeed-agent"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			var output bytes.Buffer
			if err := printHelp(&output, "casspeed-agent", test.language); err != nil {
				t.Fatalf("printHelp() error = %v", err)
			}
			for _, want := range test.want {
				if !strings.Contains(output.String(), want) {
					t.Errorf("help output missing %q: %q", want, output.String())
				}
			}
		})
	}
}

func TestSaveConfigCreatesPrivateFileAndRoundTrips(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "config", "agent.yml")
	value := defaultConfig()
	value.Server.Primary = "https://speed.example"
	value.Auth.Token = "usr_test-token-not-a-secret"
	value.Identity.Hostname = "workstation"
	if err := saveConfig(path, value); err != nil {
		t.Fatalf("saveConfig(): %v", err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("saved config mode = %v, stat error = %v; want 0600", info, err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var decoded config
	if err := yaml.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("decode saved config: %v", err)
	}
	if decoded.Server.Primary != value.Server.Primary || decoded.Auth.Token != value.Auth.Token || decoded.Identity.Hostname != value.Identity.Hostname || decoded.Collection.BatchSize != value.Collection.BatchSize {
		t.Fatalf("saved config round trip = %#v, want %#v", decoded, value)
	}
}

func TestSaveConfigReturnsFilesystemErrors(t *testing.T) {
	root := t.TempDir()
	parentFile := filepath.Join(root, "not-a-directory")
	if err := os.WriteFile(parentFile, []byte("file"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := saveConfig(filepath.Join(parentFile, "agent.yml"), defaultConfig()); err == nil {
		t.Fatal("saveConfig() succeeded beneath a regular file")
	}
}

func TestSecureConfigPermissionsChecksFileTypeAndMode(t *testing.T) {
	root := t.TempDir()
	missing := filepath.Join(root, "missing.yml")
	if err := secureConfigPermissions(missing); err != nil {
		t.Fatalf("missing config error = %v", err)
	}

	path := filepath.Join(root, "agent.yml")
	if err := os.WriteFile(path, []byte("server: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := secureConfigPermissions(path); err != nil {
		t.Fatalf("private config error = %v", err)
	}
	if err := os.Chmod(path, 0640); err != nil {
		t.Fatal(err)
	}
	if err := secureConfigPermissions(path); err == nil || !strings.Contains(err.Error(), "accessible by group or others") {
		t.Fatalf("insecure config mode error = %v", err)
	}
	if err := secureConfigPermissions(root); err == nil || !strings.Contains(err.Error(), "regular non-symlink") {
		t.Fatalf("directory config error = %v", err)
	}

	if runtime.GOOS != "windows" {
		link := filepath.Join(root, "agent-link.yml")
		if err := os.Symlink(path, link); err != nil {
			t.Fatal(err)
		}
		if err := secureConfigPermissions(link); err == nil || !strings.Contains(err.Error(), "regular non-symlink") {
			t.Fatalf("symlink config error = %v", err)
		}
	}
}
