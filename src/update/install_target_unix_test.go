//go:build !windows

package update

import (
	"os"
	"path/filepath"
	"testing"
)

func TestValidateUnixInstallOwnershipRequiresOwnerAndWritableDirectory(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "casspeed")
	if err := os.WriteFile(path, []byte("binary"), 0700); err != nil {
		t.Fatal(err)
	}
	fileInfo, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	dirInfo, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	uid := uint32(os.Geteuid())
	if err := validateUnixInstallOwnership(fileInfo, dirInfo, uid); err != nil {
		t.Fatalf("current owner was rejected: %v", err)
	}
	if err := validateUnixInstallOwnership(fileInfo, dirInfo, uid+1); err == nil {
		t.Fatal("different effective user was accepted")
	}
	if err := os.Chmod(dir, 0500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0700) })
	dirInfo, err = os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := validateUnixInstallOwnership(fileInfo, dirInfo, uid); err == nil {
		t.Fatal("non-writable executable directory was accepted")
	}
}
