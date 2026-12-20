//go:build linux || darwin || freebsd || openbsd || netbsd

package app

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestVerifyBackupDirectoryReturnsOneDiagnosticAndCleansProbe(t *testing.T) {
	directory := t.TempDir()
	if err := verifyBackupDirectory(directory, "casspeed"); err != nil {
		t.Fatalf("writable backup directory probe failed: %v", err)
	}
	entries, err := os.ReadDir(directory)
	if err != nil || len(entries) != 0 {
		t.Fatalf("backup probe left entries behind: %#v err=%v", entries, err)
	}
	file := filepath.Join(directory, "not-a-directory")
	if err := os.WriteFile(file, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	probeErr := verifyBackupDirectory(file, "casspeed")
	if probeErr == nil {
		t.Fatal("file path unexpectedly passed the directory write probe")
	}
	for _, expected := range []string{file, "casspeed", "owner", "mode"} {
		if !strings.Contains(probeErr.Error(), expected) {
			t.Errorf("backup probe diagnostic %q missing %q", probeErr, expected)
		}
	}
}
