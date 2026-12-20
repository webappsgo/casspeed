package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAgentLoggerUsesPlainTextForConsoleAndFile(t *testing.T) {
	config := runtimeConfig{config: defaultConfig()}
	config.Logging.File = filepath.Join(t.TempDir(), "agent.log")
	var console strings.Builder
	logger, err := newAgentLogger(config, t.TempDir(), &console)
	if err != nil {
		t.Fatal(err)
	}
	logger.Info("agent ready", "host", "node-one")

	fileOutput, err := os.ReadFile(config.Logging.File)
	if err != nil {
		t.Fatal(err)
	}
	for name, output := range map[string]string{"console": console.String(), "file": string(fileOutput)} {
		if strings.HasPrefix(output, "{") || !strings.Contains(output, "level=INFO") || !strings.Contains(output, `msg="agent ready"`) || !strings.Contains(output, `host=node-one`) {
			t.Errorf("%s log output = %q, want plain text fields", name, output)
		}
	}
}
