package server

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/casapps/casspeed/src/config"
	"gopkg.in/yaml.v3"
)

func TestStartupReadOnlyFallbackRestoresHandEditedAreaFiles(t *testing.T) {
	configDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(configDir, "server.d"), 0700); err != nil {
		t.Fatal(err)
	}
	lastSynced := map[string]string{"branding.title": `"Last Synced"`}
	if err := config.WriteSharedConfig(configDir, lastSynced); err != nil {
		t.Fatal(err)
	}
	s := &Server{
		Config:                  config.Default(),
		ConfigPath:              filepath.Join(configDir, "server.yml"),
		startupReadOnlyFallback: true,
		startupSharedConfig:     lastSynced,
	}
	if err := config.WriteSharedConfig(configDir, map[string]string{"branding.title": `"Hand Edit"`}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ApplyWatchedConfig(config.Default()); err == nil {
		t.Fatal("hand edit was accepted while the shared database was unavailable")
	}
	restored, err := config.ReadSharedConfig(configDir)
	if err != nil {
		t.Fatal(err)
	}
	if restored["branding.title"] != lastSynced["branding.title"] {
		t.Fatalf("area-file value = %s, want last-synced %s", restored["branding.title"], lastSynced["branding.title"])
	}
	if err := os.WriteFile(filepath.Join(configDir, "server.d", "branding.yml"), []byte("branding: [\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := s.ReconcileSharedConfig(context.Background(), time.Now()); err != nil {
		t.Fatalf("periodic fallback repair failed: %v", err)
	}
	restored, err = config.ReadSharedConfig(configDir)
	if err != nil {
		t.Fatal(err)
	}
	if restored["branding.title"] != lastSynced["branding.title"] {
		t.Fatalf("invalid area-file edit was not restored: %#v", restored)
	}
	if !s.Config.Runtime.ConfigDegraded {
		t.Fatal("read-only fallback did not retain degraded configuration health")
	}
}

func TestStartupRecoverySignalsOneControlledRestart(t *testing.T) {
	attempts := 0
	s := &Server{
		startupReadOnlyFallback: true,
		startupRecovery: func(context.Context) error {
			attempts++
			return nil
		},
	}
	if !s.attemptStartupRecovery(context.Background()) {
		t.Fatal("successful recovery did not request a normal-startup restart")
	}
	if s.attemptStartupRecovery(context.Background()) {
		t.Fatal("successful recovery requested more than one restart")
	}
	if attempts != 1 {
		t.Fatalf("recovery attempts = %d, want 1 after restart was requested", attempts)
	}
}

func TestStartupDatabaseRecoveryReloadsCorrectedSavedConfiguration(t *testing.T) {
	root := t.TempDir()
	configPath := filepath.Join(root, "config", "server.yml")
	if err := os.MkdirAll(filepath.Dir(configPath), 0700); err != nil {
		t.Fatal(err)
	}
	corrected := config.Default()
	corrected.Server.Database.Driver = "sqlite"
	data, err := yaml.Marshal(corrected)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configPath, data, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "data", "db"), 0700); err != nil {
		t.Fatal(err)
	}
	stale := config.Default()
	stale.Server.Database.Driver = "postgres"
	stale.Server.Database.URL = "postgres://unavailable.invalid/app"
	s := &Server{Config: stale, ConfigPath: configPath, DataDir: filepath.Join(root, "data"), startupReadOnlyFallback: true}
	if err := s.recoverStartupDatabase(context.Background()); err != nil {
		t.Fatalf("recover with corrected saved SQLite configuration: %v", err)
	}
	if got := s.Config.Server.Database.Driver; got != "sqlite" {
		t.Fatalf("recovery retained stale database driver %q", got)
	}
}
