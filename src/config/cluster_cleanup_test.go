package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRemoveClusterConnectionSecretsScrubsFilesAndPersistsMarker(t *testing.T) {
	configDir := t.TempDir()
	secretsPath := filepath.Join(configDir, "secrets.yml")
	serverPath := filepath.Join(configDir, "server.yml")
	if err := os.WriteFile(secretsPath, []byte("server:\n  database:\n    url: mysql://admin:private@db.example.test/app\n    password: private\nsecurity:\n  encryption_key: private-key\n  encryption_key_version: 1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(serverPath, []byte("server:\n  cluster:\n    id: cluster-1\n  database:\n    url: mysql://admin:private@db.example.test/app\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := RemoveClusterConnectionSecrets(secretsPath, serverPath); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{secretsPath, serverPath} {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(data), "private") || strings.Contains(string(data), "cluster-1") {
			t.Fatalf("cluster secrets remain in %s", filepath.Base(path))
		}
	}
	if !IsClusterRemoved(serverPath) {
		t.Fatal("cluster removal marker was not persisted")
	}
}
