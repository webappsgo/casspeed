package server

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/casapps/casspeed/src/config"
)

func TestMaintenanceCleanupRemovesOnlyExpiredScopedFiles(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	cutoff := now.Add(-7 * 24 * time.Hour)
	logs := t.TempDir()
	oldLog := filepath.Join(logs, "server.log.2026-11-01")
	activeLog := filepath.Join(logs, "server.log")
	recentLog := filepath.Join(logs, "access.log.2026-11-30")
	for path, contents := range map[string]string{oldLog: "expired", activeLog: "active", recentLog: "recent"} {
		if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
	}
	oldTime := now.Add(-30 * 24 * time.Hour)
	if err := os.Chtimes(oldLog, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(logs, "security.log.link")
	if err := os.Symlink(oldLog, link); err != nil {
		t.Fatal(err)
	}
	freed, err := removeExpiredRotatedLogs(logs, cutoff)
	if err != nil {
		t.Fatal(err)
	}
	if freed != int64(len("expired")) {
		t.Fatalf("freed log bytes = %d, want %d", freed, len("expired"))
	}
	for _, path := range []string{activeLog, recentLog, link} {
		if _, err := os.Lstat(path); err != nil {
			t.Errorf("preserved log entry %s: %v", filepath.Base(path), err)
		}
	}
	if _, err := os.Lstat(oldLog); !os.IsNotExist(err) {
		t.Errorf("expired rotated log remains: %v", err)
	}

	tempDir := filepath.Join(t.TempDir(), "tmp")
	if err := os.Mkdir(tempDir, 0700); err != nil {
		t.Fatal(err)
	}
	oldTemp := filepath.Join(tempDir, "casspeed-old.tmp")
	recentTemp := filepath.Join(tempDir, "casspeed-recent.tmp")
	unrelatedTemp := filepath.Join(tempDir, "old.tmp")
	nestedDir := filepath.Join(tempDir, "nested")
	if err := os.Mkdir(nestedDir, 0700); err != nil {
		t.Fatal(err)
	}
	nestedTemp := filepath.Join(nestedDir, "casspeed-nested.tmp")
	if err := os.WriteFile(oldTemp, []byte("temporary"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(recentTemp, []byte("recent"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(unrelatedTemp, []byte("operator data"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(nestedTemp, []byte("nested"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(oldTemp, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(unrelatedTemp, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(nestedTemp, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}
	tempLink := filepath.Join(tempDir, "casspeed-link.tmp")
	if err := os.Symlink(oldTemp, tempLink); err != nil {
		t.Fatal(err)
	}
	outsideDir := t.TempDir()
	outsideTemp := filepath.Join(outsideDir, "casspeed-outside.tmp")
	if err := os.WriteFile(outsideTemp, []byte("outside"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(outsideTemp, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}
	directoryLink := filepath.Join(nestedDir, "linked")
	if err := os.Symlink(outsideDir, directoryLink); err != nil {
		t.Fatal(err)
	}
	freed, err = removeExpiredFiles(tempDir, now.Add(-24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if want := int64(len("temporary") + len("nested")); freed != want {
		t.Fatalf("freed temporary bytes = %d, want %d", freed, want)
	}
	for _, path := range []string{oldTemp, nestedTemp} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Errorf("expired scoped temp file remains at %s: %v", path, err)
		}
	}
	for _, path := range []string{recentTemp, unrelatedTemp, tempLink, directoryLink, outsideTemp} {
		if _, err := os.Lstat(path); err != nil {
			t.Errorf("recent, unrelated, or symlink entry was removed at %s: %v", path, err)
		}
	}
}

func TestMaintenanceCleanupRejectsSymlinkedTempDirectory(t *testing.T) {
	root := t.TempDir()
	target := t.TempDir()
	link := filepath.Join(root, "tmp")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, err := removeExpiredFiles(link, time.Now()); err == nil {
		t.Fatal("symlinked temp directory was accepted")
	}
}

func TestRunMaintenanceCleanupUsesConfiguredRetentionAndCooldown(t *testing.T) {
	root := t.TempDir()
	logDir := filepath.Join(root, "logs")
	dataDir := filepath.Join(root, "data")
	cacheDir := filepath.Join(root, "cache")
	backupDir := filepath.Join(root, "backups")
	for _, directory := range []string{logDir, filepath.Join(dataDir, "tmp"), filepath.Join(cacheDir, "tmp"), backupDir} {
		if err := os.MkdirAll(directory, 0700); err != nil {
			t.Fatal(err)
		}
	}
	cfg := config.Default()
	cfg.Runtime.BackupDir = backupDir
	cfg.Runtime.CacheDir = cacheDir
	cfg.Server.Backup.Retention.MaxBackups = 1
	cfg.Server.Backup.Retention.KeepWeekly = 0
	cfg.Server.Backup.Retention.KeepMonthly = 0
	cfg.Server.Backup.Retention.KeepYearly = 0
	s := &Server{Config: cfg, DataDir: dataDir, LogDir: logDir}
	old := time.Date(2026, 11, 20, 0, 0, 0, 0, time.UTC)
	oldBackup := filepath.Join(backupDir, "backup-20261110-000000.tar.gz")
	middleBackup := filepath.Join(backupDir, "backup-20261120-000000.tar.gz")
	latestBackup := filepath.Join(backupDir, "backup-20261130-000000.tar.gz")
	for _, path := range []string{oldBackup, middleBackup, latestBackup, filepath.Join(logDir, "server.log.2026-11-01"), filepath.Join(cacheDir, "tmp", "casspeed-old.tmp"), filepath.Join(dataDir, "tmp", "casspeed-outside-cache.tmp")} {
		if err := os.WriteFile(path, []byte("temporary data"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chtimes(oldBackup, old, old); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(filepath.Join(logDir, "server.log.2026-11-01"), old, old); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(filepath.Join(cacheDir, "tmp", "casspeed-old.tmp"), old, old); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(filepath.Join(dataDir, "tmp", "casspeed-outside-cache.tmp"), old, old); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	if err := s.runMaintenanceCleanup(now); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(oldBackup); !os.IsNotExist(err) {
		t.Errorf("backup outside configured retention remains: %v", err)
	}
	for _, path := range []string{middleBackup, latestBackup} {
		if _, err := os.Stat(path); err != nil {
			t.Errorf("backup within configured retention was removed: %v", err)
		}
	}
	for _, path := range []string{filepath.Join(logDir, "server.log.2026-11-01"), filepath.Join(cacheDir, "tmp", "casspeed-old.tmp")} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Errorf("expired cleanup file remains at %s: %v", path, err)
		}
	}
	if _, err := os.Stat(filepath.Join(dataDir, "tmp", "casspeed-outside-cache.tmp")); err != nil {
		t.Errorf("temporary file outside cache directory was removed: %v", err)
	}
	newOldFile := filepath.Join(cacheDir, "tmp", "casspeed-cooldown.tmp")
	if err := os.WriteFile(newOldFile, []byte("preserve during cooldown"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(newOldFile, old, old); err != nil {
		t.Fatal(err)
	}
	if err := s.runMaintenanceCleanup(now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(newOldFile); err != nil {
		t.Fatalf("cleanup cooldown did not preserve later file: %v", err)
	}
}

func TestRequiredFilesystemWriteProbeCleansItsProbeFiles(t *testing.T) {
	root := t.TempDir()
	configDir, dataDir, logDir := filepath.Join(root, "config"), filepath.Join(root, "data"), filepath.Join(root, "logs")
	for _, directory := range []string{configDir, dataDir, logDir} {
		if err := os.MkdirAll(directory, 0700); err != nil {
			t.Fatal(err)
		}
	}
	s := &Server{ConfigPath: filepath.Join(configDir, "server.yml"), DataDir: dataDir, LogDir: logDir}
	if err := s.checkRequiredFilesystemWrites(); err != nil {
		t.Fatal(err)
	}
	for _, directory := range []string{configDir, dataDir, logDir} {
		entries, err := os.ReadDir(directory)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 0 {
			t.Errorf("filesystem probe left entries in %s: %#v", filepath.Base(directory), entries)
		}
	}
	missingLogDir := filepath.Join(root, "missing", "logs")
	s.LogDir = missingLogDir
	if err := s.checkRequiredFilesystemWrites(); err != nil {
		t.Fatalf("required missing directory was not recreated: %v", err)
	}
	entries, err := os.ReadDir(missingLogDir)
	if err != nil || len(entries) != 0 {
		t.Fatalf("filesystem probe left temporary entries after recreating a directory: entries=%v err=%v", entries, err)
	}
	blocked := filepath.Join(root, "not-a-directory")
	if err := os.WriteFile(blocked, []byte("file"), 0600); err != nil {
		t.Fatal(err)
	}
	s.LogDir = blocked
	if err := s.checkRequiredFilesystemWrites(); err == nil {
		t.Fatal("filesystem probe accepted an unusable required path")
	}
}

func TestMaintenanceCleanupFailureDoesNotStartCooldown(t *testing.T) {
	root := t.TempDir()
	blocked := filepath.Join(root, "not-a-directory")
	if err := os.WriteFile(blocked, []byte("file"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Runtime.CacheDir = blocked
	server := &Server{Config: cfg}
	now := time.Now().UTC()
	if err := server.runMaintenanceCleanup(now); err == nil {
		t.Fatal("cleanup unexpectedly accepted a cache path that is a file")
	}
	server.maintenanceMu.Lock()
	cooldownStarted := !server.maintenanceCleanupAt.IsZero()
	server.maintenanceMu.Unlock()
	if cooldownStarted {
		t.Fatal("failed cleanup prevented remediation on the next maintenance attempt")
	}
}

func TestMaintenanceCleanupRejectsSymlinkedBackupDirectory(t *testing.T) {
	root := t.TempDir()
	target, link := filepath.Join(root, "real-backups"), filepath.Join(root, "backups")
	if err := os.Mkdir(target, 0700); err != nil {
		t.Fatal(err)
	}
	backup := filepath.Join(target, "backup-20261110-000000.tar.gz")
	if err := os.WriteFile(backup, []byte("preserve"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Runtime.BackupDir = link
	s := &Server{Config: cfg}
	if err := s.runMaintenanceCleanup(time.Now().UTC()); err == nil {
		t.Fatal("symlinked backup directory was accepted")
	}
	if _, err := os.Stat(backup); err != nil {
		t.Fatalf("backup behind the symlink was modified: %v", err)
	}
}
