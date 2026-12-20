package server

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestReadAdminPublicReportsReappliesSanitization(t *testing.T) {
	logDir := t.TempDir()
	record := map[string]any{
		"event": "security.csp_violation", "type": "csp", "timestamp": time.Now().UTC().Format(time.RFC3339Nano),
		"source_ip": "198.51.100.7", "origin": "https://public.example/path?token=secret",
		"reports": []any{map[string]any{"blocked-uri": "https://cdn.example/app.js?access_token=secret", "script-sample": "<script>", "user_id": "private"}},
	}
	encoded, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(logDir, "security.log"), append([]byte("[SECURITY] 2026/11/27 12:00:00 "), append(encoded, '\n')...), 0600); err != nil {
		t.Fatal(err)
	}
	entries := readAdminPublicReports(logDir)
	if len(entries) != 1 {
		t.Fatalf("got %d entries, want 1", len(entries))
	}
	entry := entries[0]
	if entry.SourceIP != "[redacted]" {
		t.Fatalf("raw source IP was not redacted: %q", entry.SourceIP)
	}
	if strings.Contains(entry.Origin, "secret") || strings.Contains(entry.Report, "secret") || strings.Contains(entry.Report, "user_id") || strings.Contains(entry.Report, "198.51.100.7") {
		t.Fatalf("admin report view contains unsanitized data: %#v", entry)
	}
}

func TestParseAdminReportTime(t *testing.T) {
	if _, err := parseAdminReportTime("2026-11-27T12:00:00Z"); err != nil {
		t.Fatalf("RFC3339 timestamp rejected: %v", err)
	}
	if _, err := parseAdminReportTime("not-a-time"); err == nil {
		t.Fatal("invalid time was accepted")
	}
}
