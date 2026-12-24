package server

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestSecurityDatasetHealth(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "dataset")
	dataPath := filepath.Join(directory, "nvd.json")
	markerPath := filepath.Join(directory, ".last_updated")
	if status := securityDatasetHealth(dataPath, markerPath); status != "error" {
		t.Fatalf("missing dataset status = %q, want error", status)
	}
	if err := os.MkdirAll(directory, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dataPath, []byte(`[{"id":"CVE-2026-0001"}]`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(markerPath, []byte(time.Now().UTC().Add(-73*time.Hour).Format(time.RFC3339)), 0600); err != nil {
		t.Fatal(err)
	}
	if status := securityDatasetHealth(dataPath, markerPath); status != "degraded" {
		t.Fatalf("stale dataset status = %q, want degraded", status)
	}
	if err := os.WriteFile(markerPath, []byte(time.Now().UTC().Format(time.RFC3339)), 0600); err != nil {
		t.Fatal(err)
	}
	if status := securityDatasetHealth(dataPath, markerPath); status != "ok" {
		t.Fatalf("fresh dataset status = %q, want ok", status)
	}
	errorPath := filepath.Join(directory, ".last_error")
	if err := os.WriteFile(errorPath, []byte("transient\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if status := securityDatasetHealth(dataPath, markerPath, errorPath); status != "degraded" {
		t.Fatalf("transient failure status = %q, want degraded", status)
	}
	if err := os.WriteFile(errorPath, []byte("gone\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if status := securityDatasetHealth(dataPath, markerPath, errorPath); status != "error" {
		t.Fatalf("gone source status = %q, want error", status)
	}
	if err := os.Remove(errorPath); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dataPath, []byte(`[{"description":"no id"}]`), 0600); err != nil {
		t.Fatal(err)
	}
	if status := securityDatasetHealth(dataPath, markerPath); status != "error" {
		t.Fatalf("invalid dataset status = %q, want error", status)
	}
}
