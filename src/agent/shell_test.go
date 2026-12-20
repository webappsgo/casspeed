package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestPrintShellIntegrationSupportsCompletionAndInitShells(t *testing.T) {
	for _, shell := range completionShells {
		t.Run("completions/"+shell, func(t *testing.T) {
			var output bytes.Buffer
			if err := printShellIntegration(&output, "completions", []string{"/usr/bin/" + shell}); err != nil {
				t.Fatalf("printShellIntegration() error = %v", err)
			}
			if output.Len() == 0 {
				t.Fatal("completion output is empty")
			}
		})
	}
	for _, shell := range initShells {
		t.Run("init/"+shell, func(t *testing.T) {
			var output bytes.Buffer
			if err := printShellIntegration(&output, "init", []string{shell}); err != nil {
				t.Fatalf("printShellIntegration() error = %v", err)
			}
			if output.Len() == 0 {
				t.Fatal("shell initialization output is empty")
			}
			if (shell == "sh" || shell == "dash" || shell == "ksh") && !strings.Contains(output.String(), "no programmable completion") {
				t.Fatalf("portable shell init did not explain no-op behavior: %q", output.String())
			}
		})
	}
}

func TestPrintShellIntegrationRejectsUnsupportedActionsAndShells(t *testing.T) {
	for _, test := range []struct {
		name   string
		action string
		args   []string
		want   string
	}{
		{name: "unknown action", action: "install", args: []string{"bash"}, want: "shell action must be completions or init"},
		{name: "unsupported completion shell", action: "completions", args: []string{"fishy"}, want: "unsupported completions shell"},
		{name: "unsupported init shell", action: "init", args: []string{"nushell"}, want: "unsupported init shell"},
	} {
		t.Run(test.name, func(t *testing.T) {
			var output bytes.Buffer
			err := printShellIntegration(&output, test.action, test.args)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("printShellIntegration() error = %v, want %q", err, test.want)
			}
			if output.Len() != 0 {
				t.Fatalf("invalid shell request produced output: %q", output.String())
			}
		})
	}
}

func TestDetectedShellNormalizesPowerShellExecutable(t *testing.T) {
	t.Setenv("SHELL", "/usr/local/bin/pwsh.exe")
	if got := detectedShell(); got != "pwsh" {
		t.Fatalf("detectedShell() = %q, want pwsh", got)
	}
	t.Setenv("SHELL", "")
	if got := detectedShell(); got != "bash" {
		t.Fatalf("detectedShell() with no SHELL = %q, want bash", got)
	}
	if !containsString([]string{"bash", "zsh"}, "zsh") || containsString([]string{"bash", "zsh"}, "fish") {
		t.Fatal("containsString did not distinguish present and absent values")
	}
}

func TestPrintShellHelpUsesSelectedLanguage(t *testing.T) {
	var output bytes.Buffer
	if err := printShellHelp(&output, "fr"); err != nil {
		t.Fatalf("printShellHelp() error = %v", err)
	}
	if !strings.Contains(output.String(), "Intégration du shell") || !strings.Contains(output.String(), "powershell") {
		t.Fatalf("localized shell help = %q", output.String())
	}
}
