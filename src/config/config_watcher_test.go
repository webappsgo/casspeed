package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestConfigWatcherReloadsAndKeepsLastGoodConfig(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  port: 8081\n"), 0600); err != nil {
		t.Fatal(err)
	}
	initial, err := Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if initial.Server.Port != 8081 {
		t.Fatalf("initial server port = %d, want 8081", initial.Server.Port)
	}

	reloads := make(chan *Config, 2)
	watcher, err := Watch(configPath, func(cfg *Config) { reloads <- cfg })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = watcher.Close() })

	if err := os.WriteFile(configPath, []byte("server:\n  port: 8082\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if cfg := awaitConfigReload(t, reloads); cfg.Server.Port != 8082 {
		t.Fatalf("reloaded server port = %d, want 8082", cfg.Server.Port)
	}

	if err := os.WriteFile(configPath, []byte("server: [\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if cfg := awaitConfigReload(t, reloads); cfg.Server.Port != 8082 {
		t.Fatalf("invalid edit changed active server port to %d, want last good value 8082", cfg.Server.Port)
	}
}

func awaitConfigReload(t *testing.T, reloads <-chan *Config) *Config {
	t.Helper()
	select {
	case cfg := <-reloads:
		return cfg
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for configuration reload")
		return nil
	}
}
