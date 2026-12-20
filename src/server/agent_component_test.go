package server

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/casapps/casspeed/src/common/i18n"
)

func TestAgentComponentActivationMatchesIDEA(t *testing.T) {
	data, err := os.ReadFile("../../IDEA.md")
	if err != nil {
		t.Fatalf("read IDEA.md: %v", err)
	}
	lines := strings.Split(string(data), "\n")
	section := false
	markers := 0
	for _, line := range lines {
		if line == "### Product scope & non-goals" {
			section = true
			continue
		}
		if section && strings.HasPrefix(line, "### ") {
			break
		}
		if section && line == "Component: agent" {
			markers++
		}
	}
	if agentComponentEnabled != (markers == 1) {
		t.Fatalf("agent component build switch = %t, IDEA.md declares it %d times", agentComponentEnabled, markers)
	}
}

func TestAgentPageFormsUseRequestLocale(t *testing.T) {
	catalog, err := i18n.Resolve("es")
	if err != nil {
		t.Fatal(err)
	}
	labels := agentPageLabels(catalog)
	for _, key := range []string{"machine_name", "create_credential", "edit_machine", "save_changes"} {
		if labels[key] == "" {
			t.Errorf("localized agent page labels omitted %q", key)
		}
	}
	dashboard := executeTemplate(agentDashboardTemplate, map[string]any{
		"Items":   []agentDashboardItem{},
		"Path":    "/users/agents",
		"Labels":  labels,
		"Summary": "",
	})
	if empty := catalog.T("agent_pages.empty", nil); !strings.Contains(dashboard, empty) {
		t.Fatalf("localized dashboard omitted its empty state %q: %s", empty, dashboard)
	}
	form := executeTemplate(agentEnrollmentForm, map[string]any{
		"Action": "/users/agents",
		"CSRF":   "csrf",
		"Labels": agentActionLabels(catalog),
	})
	for _, key := range []string{"machine_name", "create_credential"} {
		if want := catalog.T("agent_pages."+key, nil); !strings.Contains(form, want) {
			t.Errorf("localized enrollment form omitted %q: %s", want, form)
		}
	}
}

func TestAgentBinaryPlatformAcceptsOnlySupportedTargets(t *testing.T) {
	for _, tc := range []struct {
		os, arch string
		want     bool
	}{
		{os: "linux", arch: "amd64", want: true},
		{os: "windows", arch: "arm64", want: true},
		{os: "plan9", arch: "amd64"},
		{os: "linux", arch: "386"},
		{os: "../linux", arch: "amd64"},
	} {
		if got := validAgentBinaryPlatform(tc.os, tc.arch); got != tc.want {
			t.Errorf("validAgentBinaryPlatform(%q, %q) = %t, want %t", tc.os, tc.arch, got, tc.want)
		}
	}
}

func TestAgentDashboardFormatsConnectionTimeAndSpeedChartChronologically(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	if got := formatAgentDuration(now.Add(-2*time.Hour-15*time.Minute), now); got != "2 hours, 15 minutes" {
		t.Fatalf("connection duration = %q", got)
	}
	rows := []map[string]any{
		{"CustomMetrics": map[string]any{"download_mbps": 20.0}},
		{"CustomMetrics": map[string]any{"download_mbps": 10.0}},
	}
	if got := agentSpeedPoints(rows, "download_mbps", agentSpeedScale(rows)); got != "0,85 600,20" {
		t.Fatalf("download chart points = %q", got)
	}
}
