//go:build windows

package update

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestWindowsUpdateAttemptMarkerIsSingleUse(t *testing.T) {
	dataDir := t.TempDir()
	stageDir := filepath.Join(dataDir, "update")
	if err := os.Mkdir(stageDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := writeWindowsAttemptMarker(stageDir, "v2.3.4"); err != nil {
		t.Fatalf("write attempt marker: %v", err)
	}
	consumed, err := consumeWindowsAttemptMarker(dataDir, "v2.3.4")
	if err != nil || !consumed {
		t.Fatalf("first consume = %t, %v; want true, nil", consumed, err)
	}
	consumed, err = consumeWindowsAttemptMarker(dataDir, "v2.3.4")
	if err != nil || consumed {
		t.Fatalf("second consume = %t, %v; want false, nil", consumed, err)
	}
	for _, name := range []string{"v2.3.4.attempt", "v2.3.4.attempt.consumed"} {
		info, err := os.Lstat(filepath.Join(stageDir, name))
		if err != nil {
			t.Fatalf("inspect marker %s: %v", name, err)
		}
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			t.Fatalf("marker %s is not a regular non-symlink file", name)
		}
	}
}

func TestWindowsUpdateAttemptMarkerRejectsVersionMismatch(t *testing.T) {
	dataDir := t.TempDir()
	stageDir := filepath.Join(dataDir, "update")
	if err := os.Mkdir(stageDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := writeWindowsAttemptMarker(stageDir, "v2.3.4"); err != nil {
		t.Fatalf("write attempt marker: %v", err)
	}
	if _, err := consumeWindowsAttemptMarker(dataDir, "v2.3.5"); err == nil {
		t.Fatal("consuming a mismatched attempt marker succeeded")
	}
}

func TestWindowsProcessStartupConsumesOnlyMatchingCandidateMarker(t *testing.T) {
	root := t.TempDir()
	dataDir := filepath.Join(root, "data")
	stageDir := filepath.Join(dataDir, "update")
	if err := os.MkdirAll(stageDir, 0700); err != nil {
		t.Fatal(err)
	}
	installPath := filepath.Join(root, "casspeed.exe")
	if err := os.WriteFile(installPath, []byte("candidate"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := writeWindowsAttemptMarker(stageDir, "v2.3.4"); err != nil {
		t.Fatalf("write attempt marker: %v", err)
	}
	pending := pendingRecord{PreviousVersion: "v2.3.3", AttemptedVersion: "v2.3.4", Attempt: "v2.3.4", InstallPath: installPath}
	encoded, err := json.Marshal(pending)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(installPath+".update-pending.json", append(encoded, '\n'), 0600); err != nil {
		t.Fatal(err)
	}
	service := NewService(&Config{RepoName: "casspeed", CurrentVer: "v2.3.4", BinaryPath: installPath})
	result, err := service.ProcessStartup(context.Background(), dataDir, 0, false)
	if err != nil {
		t.Fatalf("ProcessStartup() error = %v", err)
	}
	if !result.Attempted || result.AttemptedVersion != "v2.3.4" {
		t.Fatalf("ProcessStartup() result = %#v; want matching candidate attempt", result)
	}
}
