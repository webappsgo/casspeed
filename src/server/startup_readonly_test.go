package server

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/casapps/casspeed/src/config"
	"github.com/casapps/casspeed/src/logging"
	"github.com/google/uuid"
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

func TestStartupRecoveryRetriesWithBackoffBeforeRestart(t *testing.T) {
	attempts := 0
	server := &Server{
		startupReadOnlyFallback: true,
		startupRecovery: func(context.Context) error {
			attempts++
			if attempts < 3 {
				return errors.New("database is not ready")
			}
			return nil
		},
	}
	if !server.attemptStartupRecovery(context.Background()) {
		t.Fatal("successful third recovery attempt did not request a restart")
	}
	if attempts != 3 {
		t.Fatalf("database recovery attempts = %d, want 3", attempts)
	}
}

func TestDatabaseAnomalyCanExitMaintenanceAfterIntegrityRecovery(t *testing.T) {
	server := newRouteDriftServer(t)
	server.observeMaintenance("database_anomaly")
	if !server.maintenanceDatabaseReady(context.Background()) {
		t.Fatal("healthy database and integrity checks did not recover maintenance")
	}
	if maintenance := server.observeMaintenance(""); maintenance != nil {
		t.Fatalf("maintenance remained active after database integrity recovered: %#v", maintenance)
	}
}

func TestMaintenanceSelfHealingAttemptLimitStopsImmediately(t *testing.T) {
	server := newMaintenanceRetryTestServer(1)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	server.startMaintenanceMonitor(ctx)
	server.observeMaintenance("database_connection")

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		server.maintenanceMu.Lock()
		attempts := server.maintenanceAttempts
		exhausted := server.maintenanceExhausted
		nextTry := server.maintenanceNextTry
		server.maintenanceMu.Unlock()
		if exhausted {
			if attempts != 1 || !nextTry.IsZero() {
				t.Fatalf("one failed attempt left healing active: attempts=%d exhausted=%t next=%s", attempts, exhausted, nextTry)
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("self-healing did not make its first retry")
}

func TestMaintenanceExhaustionWritesAuditAndMissingContactError(t *testing.T) {
	logDir := t.TempDir()
	logger, err := logging.New(logDir)
	if err != nil {
		t.Fatal(err)
	}
	defer logger.Close(context.Background())
	configuration := config.Default()
	configuration.Server.Contact.Admin.Email = ""
	server := &Server{Config: configuration, Logger: logger, maintenanceReason: "database_connection"}
	server.recordMaintenanceExhausted(4, true)
	audit, err := os.ReadFile(filepath.Join(logDir, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"server.self_healing_exhausted", "database_connection", "\"attempts\":4"} {
		if !strings.Contains(string(audit), expected) {
			t.Errorf("exhaustion audit omitted %q: %s", expected, audit)
		}
	}
	errorLog, err := os.ReadFile(filepath.Join(logDir, "error.log"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(errorLog), "contact.admin.email is unavailable") {
		t.Errorf("missing-contact exhaustion was not logged: %s", errorLog)
	}
}

func TestMaintenanceEpisodeIsPersistedBeforeEntryIsReported(t *testing.T) {
	dataDir := t.TempDir()
	server := &Server{Config: config.Default(), DataDir: dataDir}
	maintenance := server.observeMaintenance("database_connection")
	if maintenance == nil || maintenance.Reason != "database_connection" {
		t.Fatalf("maintenance response = %#v", maintenance)
	}
	episode, err := readMaintenanceEpisode(dataDir)
	if err != nil {
		t.Fatalf("read durable maintenance episode: %v", err)
	}
	id, err := uuid.Parse(episode.EpisodeID)
	if err != nil || id.Version() != uuid.Version(7) {
		t.Fatalf("episode ID = %q, error = %v; want UUIDv7", episode.EpisodeID, err)
	}
	if episode.Reason != maintenance.Reason || episode.Phase != "open" {
		t.Fatalf("persisted episode = %#v", episode)
	}
	info, err := os.Stat(maintenanceStatePath(dataDir))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("maintenance state permissions = %04o, want 0600", info.Mode().Perm())
	}
}

func TestMaintenanceExitAuditLookupFindsEpisodeID(t *testing.T) {
	logDir := t.TempDir()
	logger, err := logging.New(logDir)
	if err != nil {
		t.Fatal(err)
	}
	defer logger.Close(context.Background())
	if err := logger.AuditLogError("server.maintenance_exited", map[string]interface{}{"episode_id": "episode-123"}); err != nil {
		t.Fatal(err)
	}
	recorded, err := maintenanceExitRecorded(logDir, "audit.log", "episode-123")
	if err != nil || !recorded {
		t.Fatalf("maintenance exit lookup = %t, error = %v", recorded, err)
	}
	recorded, err = maintenanceExitRecorded(logDir, "audit.log", "episode-456")
	if err != nil || recorded {
		t.Fatalf("unrelated maintenance exit lookup = %t, error = %v", recorded, err)
	}
}

func TestMaintenanceRecoveryPersistsPhaseBeforeRemovingEpisode(t *testing.T) {
	dataDir := t.TempDir()
	logDir := t.TempDir()
	logger, err := logging.New(logDir)
	if err != nil {
		t.Fatal(err)
	}
	defer logger.Close(context.Background())
	cfg := config.Default()
	cfg.Server.Maintenance.Notify.OnExit = false
	server := &Server{Config: cfg, DataDir: dataDir, LogDir: logDir, Logger: logger}
	if maintenance := server.observeMaintenance("database_connection"); maintenance == nil {
		t.Fatal("maintenance entry was not reported")
	}
	episodeID := server.maintenanceEpisodeID
	if maintenance := server.observeMaintenance(""); maintenance != nil {
		t.Fatalf("maintenance remained active after recovery: %#v", maintenance)
	}
	if _, err := os.Stat(maintenanceStatePath(dataDir)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("maintenance state remains after recovery: %v", err)
	}
	recorded, err := maintenanceExitRecorded(logDir, "audit.log", episodeID)
	if err != nil || !recorded {
		t.Fatalf("maintenance exit was not recorded: recorded=%t error=%v", recorded, err)
	}
}

func TestRestoreMaintenanceEpisodeDoesNotRetryTerminalNotification(t *testing.T) {
	dataDir := t.TempDir()
	id, err := uuid.NewV7()
	if err != nil {
		t.Fatal(err)
	}
	episode := maintenanceEpisode{
		EpisodeID: id.String(), Reason: "database_connection", Since: time.Now().UTC(),
		Phase: "notification_attempted", Cause: "operator_restart",
	}
	if err := writeMaintenanceEpisode(dataDir, episode); err != nil {
		t.Fatal(err)
	}
	server := &Server{DataDir: dataDir}
	if err := restoreMaintenanceEpisode(server, true); err != nil {
		t.Fatalf("restore terminal maintenance state: %v", err)
	}
	if !server.maintenanceSince.IsZero() || server.maintenanceEpisodeID != "" {
		t.Fatalf("terminal episode was restored as active: %#v", server)
	}
	if _, err := os.Stat(maintenanceStatePath(dataDir)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("terminal maintenance state was not removed: %v", err)
	}
}

func TestMaintenanceDoesNotExitWhenDurableStateCannotBeWritten(t *testing.T) {
	server := &Server{Config: config.Default()}
	if maintenance := server.observeMaintenance("filesystem_failure"); maintenance == nil {
		t.Fatal("maintenance entry was not reported")
	}
	maintenance := server.observeMaintenance("")
	if maintenance == nil || maintenance.Reason != "filesystem_failure" {
		t.Fatalf("maintenance exited without durable state: %#v", maintenance)
	}
}

func TestMaintenanceSelfHealingUnlimitedAttemptsContinue(t *testing.T) {
	server := newMaintenanceRetryTestServer(0)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	server.startMaintenanceMonitor(ctx)
	server.observeMaintenance("database_connection")

	deadline := time.Now().Add(3500 * time.Millisecond)
	for time.Now().Before(deadline) {
		server.maintenanceMu.Lock()
		attempts := server.maintenanceAttempts
		exhausted := server.maintenanceExhausted
		server.maintenanceMu.Unlock()
		if exhausted {
			t.Fatal("unlimited self-healing attempts became exhausted")
		}
		if attempts >= 2 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("unlimited self-healing did not continue to a second retry")
}

func newMaintenanceRetryTestServer(maxAttempts int) *Server {
	cfg := config.Default()
	cfg.Server.Maintenance.SelfHealing.RetryInterval = "1s"
	cfg.Server.Maintenance.SelfHealing.MaxAttempts = maxAttempts
	return &Server{
		Config:                  cfg,
		startupReadOnlyFallback: true,
		startupRecovery: func(context.Context) error {
			return errors.New("database is unavailable")
		},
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
