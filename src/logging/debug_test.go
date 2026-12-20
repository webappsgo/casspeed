package logging

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/casapps/casspeed/src/config"
)

func TestConfiguredDebugLoggerWritesOnlyDebugFile(t *testing.T) {
	logDir := t.TempDir()
	enabled := true
	logs := config.Default().Server.Logs
	logs.Debug.Enabled = &enabled
	logs.Debug.Format = "json"
	logger, err := NewWithConfig(logDir, t.TempDir(), logs, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := logger.Close(context.Background()); err != nil {
			t.Errorf("close logger: %v", err)
		}
	}()
	logger.Debug.Printf("request path=%q", "/test")

	data, err := os.ReadFile(filepath.Join(logDir, "debug.log"))
	if err != nil {
		t.Fatal(err)
	}
	var entry map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(string(data))), &entry); err != nil {
		t.Fatalf("debug log is not JSON: %v; data=%q", err, data)
	}
	if !strings.Contains(entry["msg"].(string), "request path") {
		t.Fatalf("debug entry = %#v", entry)
	}
	for _, name := range []string{"server.log", "error.log"} {
		contents, err := os.ReadFile(filepath.Join(logDir, name))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(contents), "request path") {
			t.Fatalf("debug event duplicated into %s: %q", name, contents)
		}
	}
}
