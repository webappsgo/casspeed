package logging

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPrepareAuditPermissionsIgnoresGroupInUserMode(t *testing.T) {
	directory := t.TempDir()
	if err := os.Chmod(directory, 0700); err != nil {
		t.Fatal(err)
	}
	group, err := PrepareAuditPermissions(directory, "audit.log", "unneeded-group", false)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(directory)
	if err != nil {
		t.Fatal(err)
	}
	if group != "" || info.Mode().Perm() != 0700 {
		t.Fatalf("user-mode group=%q directory mode=%04o; want empty and 0700", group, info.Mode().Perm())
	}
	if _, err := os.Lstat(filepath.Join(directory, "audit.log")); !os.IsNotExist(err) {
		t.Fatalf("user-mode preparation created audit.log: %v", err)
	}
}
