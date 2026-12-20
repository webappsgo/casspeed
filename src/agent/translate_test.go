package main

import (
	"strings"
	"testing"
)

func TestAgentLanguageNormalizesExplicitAndEnvironmentValues(t *testing.T) {
	t.Setenv("LANG", "fr_FR.UTF-8")
	if got := agentLanguage(""); got != "fr" {
		t.Fatalf("agentLanguage() = %q, want fr from LANG", got)
	}
	if got := agentLanguage("de_DE.UTF-8"); got != "de" {
		t.Fatalf("agentLanguage() = %q, want de", got)
	}
	if got := agentLanguage("unsupported-locale"); got != "en" {
		t.Fatalf("unsupported language = %q, want en", got)
	}
}

func TestAgentLanguageFromArgsSupportsBothFlagForms(t *testing.T) {
	t.Setenv("LANG", "en_US.UTF-8")
	for _, test := range []struct {
		name string
		args []string
		want string
	}{
		{name: "separate value", args: []string{"--lang", "es_MX"}, want: "es"},
		{name: "equals value", args: []string{"status", "--lang=it-IT"}, want: "it"},
		{name: "missing value falls back to environment", args: []string{"--lang"}, want: "en"},
		{name: "no flag falls back to environment", args: []string{"status"}, want: "en"},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := agentLanguageFromArgs(test.args); got != test.want {
				t.Fatalf("agentLanguageFromArgs(%v) = %q, want %q", test.args, got, test.want)
			}
		})
	}
}

func TestAgentTextInterpolatesAndFallsBackToEnglish(t *testing.T) {
	if got := agentText("fr", "agent.update.required", map[string]string{"required": "2.0.0", "current": "1.0.0"}); !strings.Contains(got, "2.0.0") || !strings.Contains(got, "1.0.0") || got == "agent.update.required" {
		t.Fatalf("translated update message = %q", got)
	}
	if got := agentText("invalid-language", "agent.connection_success", nil); got != "Connection successful." {
		t.Fatalf("fallback message = %q", got)
	}
	if got := agentText("en", "agent.not_a_real_key", nil); got != "agent.not_a_real_key" {
		t.Fatalf("unknown translation key = %q", got)
	}
}
