package store

import (
	"os"
	"path/filepath"
	"testing"
)

func TestNewSQLiteStoreWithPathsUsesConfiguredDatabaseFiles(t *testing.T) {
	dir := t.TempDir()
	serverPath := filepath.Join(dir, "server.db")
	userPath := filepath.Join(dir, "users.db")
	store, err := NewSQLiteStoreWithPaths(serverPath, userPath, 1)
	if err != nil {
		t.Fatalf("open SQLite store with configured paths: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	if !store.ownsServerDatabase || store.serverDB == store.db {
		t.Fatal("configured SQLite store must keep separate server and user databases")
	}
	if filepath.Clean(store.serverPath) != filepath.Clean(serverPath) {
		t.Fatalf("server database path = %q, want %q", store.serverPath, serverPath)
	}
	for _, path := range []string{serverPath, userPath} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatalf("stat database %q: %v", path, err)
		}
		if info.Mode().Perm() != 0600 {
			t.Errorf("database %q permissions = %04o, want 0600", path, info.Mode().Perm())
		}
	}
}
