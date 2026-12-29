package backup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// ---- NewService tests ----------------------------------------------------

func TestNewService_StoresConfig(t *testing.T) {
	cfg := &Config{
		Enabled:    true,
		BackupDir:  filepath.Join(t.TempDir(), "backups"),
		MaxBackups: 5,
	}
	svc := NewService(cfg)
	if svc == nil {
		t.Fatal("NewService returned nil")
	}
	if svc.config != cfg {
		t.Error("config not stored")
	}
}

func TestCreateSnapshotIncludesConfigUploadsAndConsistentDatabase(t *testing.T) {
	root := t.TempDir()
	databasePath := filepath.Join(root, "server.db")
	db, err := sql.Open("sqlite", databasePath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE snapshot_value (value TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO snapshot_value(value) VALUES ('saved')`); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(root, "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  mode: production\n"), 0600); err != nil {
		t.Fatal(err)
	}
	uploads := filepath.Join(root, "uploads")
	if err := os.Mkdir(uploads, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(uploads, "avatar.bin"), []byte("avatar"), 0600); err != nil {
		t.Fatal(err)
	}
	backupDir := filepath.Join(root, "backups")
	snapshotAt := time.Date(2026, 11, 30, 2, 0, 0, 0, time.UTC)
	service := NewService(&Config{BackupDir: backupDir, OptionalEncryption: true, MaxBackups: 5, AppVersion: "2.0.0", DiskThreshold: 100})
	path, err := service.CreateSnapshot([]SnapshotSource{
		{ArchivePath: "db/server.db", SourcePath: databasePath, SQLite: true},
		{ArchivePath: "config/server.yml", SourcePath: configPath},
		{ArchivePath: "uploads", SourcePath: uploads},
	}, snapshotAt)
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := service.archiveManifest(path, "")
	if err != nil {
		t.Fatal(err)
	}
	if manifest.SnapshotAt != snapshotAt.Format(time.RFC3339Nano) {
		t.Fatalf("snapshot time = %q, want %q", manifest.SnapshotAt, snapshotAt.Format(time.RFC3339Nano))
	}
	for _, name := range []string{"db/server.db", "config/server.yml", "uploads/avatar.bin"} {
		found := false
		for _, entry := range manifest.Files {
			if entry.Path == name {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("snapshot manifest is missing %q", name)
		}
	}
}

func TestCreateSnapshotSanitizesOperatorSecrets(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	if err := os.Mkdir(configDir, 0700); err != nil {
		t.Fatal(err)
	}
	secrets := "server:\n  token: adm_sensitive-token\n  backup:\n    encryption_password: encrypted-sensitive-value\n  security:\n    encryption_key: preserved-key\n"
	if err := os.WriteFile(filepath.Join(configDir, "secrets.yml"), []byte(secrets), 0600); err != nil {
		t.Fatal(err)
	}
	legacy := "server:\n  token: legacy-sensitive-token\n  backup:\n    encryption_password: legacy-encrypted-sensitive-value\n"
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte(legacy), 0600); err != nil {
		t.Fatal(err)
	}
	dropInDir := filepath.Join(configDir, "server.d")
	if err := os.Mkdir(dropInDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dropInDir, "legacy.yaml"), []byte(legacy), 0600); err != nil {
		t.Fatal(err)
	}
	service := NewService(&Config{BackupDir: filepath.Join(root, "backups"), OptionalEncryption: true, MaxBackups: 3, DiskThreshold: 100})
	archive, err := service.CreateSnapshot([]SnapshotSource{{ArchivePath: "config", SourcePath: configDir, SanitizeSecrets: true}}, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	archiveBytes, err := service.readArchiveFile(archive)
	if err != nil {
		t.Fatal(err)
	}
	extracted := filepath.Join(root, "extracted")
	if err := os.Mkdir(extracted, 0700); err != nil {
		t.Fatal(err)
	}
	if err := service.extractArchiveReader(bytes.NewReader(archiveBytes), extracted); err != nil {
		t.Fatal(err)
	}
	contents, err := os.ReadFile(filepath.Join(extracted, "config", "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"adm_sensitive-token", "encrypted-sensitive-value"} {
		if bytes.Contains(contents, []byte(secret)) {
			t.Errorf("backup secrets contain %q", secret)
		}
	}
	if !bytes.Contains(contents, []byte("preserved-key")) {
		t.Fatalf("installation secret was not preserved in sanitized backup: %s", contents)
	}
	for _, path := range []string{"config/server.yml", "config/server.d/legacy.yaml"} {
		contents, err := os.ReadFile(filepath.Join(extracted, filepath.FromSlash(path)))
		if err != nil {
			t.Fatal(err)
		}
		for _, secret := range []string{"legacy-sensitive-token", "legacy-encrypted-sensitive-value"} {
			if bytes.Contains(contents, []byte(secret)) {
				t.Errorf("backup config %s contains %q", path, secret)
			}
		}
	}
}

func TestGeneratedSnapshotContentIsIncludedAndReadable(t *testing.T) {
	service := NewService(&Config{BackupDir: filepath.Join(t.TempDir(), "backups"), OptionalEncryption: true, DiskThreshold: 100})
	want := []byte(`[{"name":"installation_secret_previous","value":"secret","version":2}]`)
	archive, err := service.CreateSnapshot([]SnapshotSource{{ArchivePath: "app_secrets.json", Content: want}}, time.Now().UTC())
	if err != nil {
		t.Fatalf("create generated-content backup: %v", err)
	}
	got, err := service.ReadBackupContent(archive, "", "app_secrets.json")
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("read generated backup content = %q, error=%v", got, err)
	}
}

func TestBackupDatabaseDriverProvenanceAndLegacyUnknown(t *testing.T) {
	root := t.TempDir()
	data := filepath.Join(root, "data")
	if err := os.Mkdir(data, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(data, "value.txt"), []byte("value"), 0600); err != nil {
		t.Fatal(err)
	}
	service := NewService(&Config{BackupDir: filepath.Join(root, "backups"), OptionalEncryption: true, DatabaseDriver: " SQLite ", DiskThreshold: 100})
	archive, err := service.CreateSnapshot([]SnapshotSource{{ArchivePath: "data", SourcePath: data}}, time.Now().UTC())
	if err != nil {
		t.Fatalf("create provenance backup: %v", err)
	}
	driver, err := service.ReadBackupDatabaseDriver(archive, "")
	if err != nil || driver != "sqlite" {
		t.Fatalf("verified source driver = %q, error=%v", driver, err)
	}
	manifestContent, err := service.ReadBackupContent(archive, "", "manifest.json")
	if err != nil || !bytes.Contains(manifestContent, []byte(`"source_driver":"sqlite"`)) || bytes.Contains(manifestContent, []byte(`"database_driver"`)) {
		t.Fatalf("manifest source driver field = %s, error=%v", manifestContent, err)
	}

	legacy := NewService(&Config{BackupDir: filepath.Join(root, "legacy"), OptionalEncryption: true, DiskThreshold: 100})
	legacyArchive, err := legacy.CreateSnapshot([]SnapshotSource{{ArchivePath: "data", SourcePath: data}}, time.Now().UTC())
	if err != nil {
		t.Fatalf("create legacy-style backup: %v", err)
	}
	driver, err = legacy.ReadBackupDatabaseDriver(legacyArchive, "")
	if err != nil || driver != "" {
		t.Fatalf("legacy source driver = %q, error=%v; want unknown", driver, err)
	}
	legacySQLiteArchive, err := NewService(&Config{BackupDir: filepath.Join(root, "legacy-sqlite"), OptionalEncryption: true, DiskThreshold: 100}).CreateSnapshot([]SnapshotSource{
		{ArchivePath: "server.db", Content: []byte("server snapshot")},
		{ArchivePath: "users.db", Content: []byte("user snapshot")},
	}, time.Now().UTC())
	if err != nil {
		t.Fatalf("create legacy SQLite-style backup: %v", err)
	}
	driver, err = service.ReadBackupDatabaseDriver(legacySQLiteArchive, "")
	if err != nil || driver != "sqlite" {
		t.Fatalf("legacy source driver = %q, error=%v; want sqlite when both database snapshots are listed", driver, err)
	}

}

func TestBackupDatabaseDriverAliasesCanonicalize(t *testing.T) {
	tests := []struct {
		input string
		want  string
	}{
		{input: "file", want: "sqlite"},
		{input: "sqlite", want: "sqlite"},
		{input: "sqlite2", want: "sqlite"},
		{input: "sqlite3", want: "sqlite"},
		{input: " PostgreSQL ", want: "postgres"},
		{input: "pgsql", want: "postgres"},
		{input: "mariadb", want: "mysql"},
		{input: "turso", want: "libsql"},
		{input: "sqlserver", want: "mssql"},
		{input: "unknown-driver", want: "unknown-driver"},
	}
	for _, test := range tests {
		if got := normalizeBackupDatabaseDriver(test.input); got != test.want {
			t.Errorf("normalizeBackupDatabaseDriver(%q) = %q; want %q", test.input, got, test.want)
		}
	}
}

func TestSnapshotConvenienceMethodsStageAndVerifyIncrementalChanges(t *testing.T) {
	root := t.TempDir()
	dataDir := filepath.Join(root, "data")
	if err := os.MkdirAll(dataDir, 0700); err != nil {
		t.Fatal(err)
	}
	stateFile := filepath.Join(dataDir, "state.txt")
	if err := os.WriteFile(stateFile, []byte("before"), 0600); err != nil {
		t.Fatal(err)
	}
	backupDir := filepath.Join(root, "backups")
	service := NewService(&Config{BackupDir: backupDir, OptionalEncryption: true, ProjectName: "casspeed", AppVersion: "1.0.0", DiskThreshold: 100})
	sources := []SnapshotSource{{ArchivePath: "data", SourcePath: dataDir}}
	basePath, err := service.CreateSnapshotWithTimestamp(sources, time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("CreateSnapshotWithTimestamp() error: %v", err)
	}
	if err := os.WriteFile(stateFile, []byte("after"), 0600); err != nil {
		t.Fatal(err)
	}
	incrementalPath := filepath.Join(backupDir, "casspeed-daily.tar.gz")
	if err := service.CreateIncrementalSnapshot(sources, basePath, incrementalPath, time.Date(2026, 12, 1, 13, 0, 0, 0, time.UTC)); err != nil {
		t.Fatalf("CreateIncrementalSnapshot() error: %v", err)
	}
	manifest, err := service.archiveManifest(incrementalPath, "")
	if err != nil {
		t.Fatalf("read incremental manifest: %v", err)
	}
	if manifest.Type != "incremental" || manifest.BaseBackup != filepath.Base(basePath) || len(manifest.Files) != 1 || manifest.Files[0].Path != "data/state.txt" {
		t.Fatalf("incremental manifest = %#v", manifest)
	}
}

func TestRestoreBackupToPathsRestoresEveryRootTogether(t *testing.T) {
	root := t.TempDir()
	archiveDir := filepath.Join(root, "archives")
	configSource := filepath.Join(root, "source-config")
	dataSource := filepath.Join(root, "source-data")
	dbSource := filepath.Join(root, "source-db")
	for _, dir := range []string{configSource, dataSource, dbSource} {
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	for path, value := range map[string]string{
		filepath.Join(configSource, "server.yml"): "restored-config",
		filepath.Join(dataSource, "upload.bin"):   "restored-data",
		filepath.Join(dbSource, "users.db"):       "restored-db",
	} {
		if err := os.WriteFile(path, []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	service := NewService(&Config{BackupDir: archiveDir, OptionalEncryption: true, DiskThreshold: 100, MaxBackups: 3})
	archive, err := service.CreateSnapshot([]SnapshotSource{
		{ArchivePath: "config", SourcePath: configSource},
		{ArchivePath: "data", SourcePath: dataSource},
		{ArchivePath: "db", SourcePath: dbSource},
	}, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	configTarget := filepath.Join(root, "live-config")
	dataTarget := filepath.Join(root, "live-data")
	dbTarget := filepath.Join(dataTarget, "db")
	for _, dir := range []string{configTarget, dataTarget, dbTarget} {
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "old.txt"), []byte("old"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := service.RestoreBackupToPaths(archive, "", map[string]string{
		"config": configTarget,
		"data":   dataTarget,
		"db":     dbTarget,
	}); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]string{
		filepath.Join(configTarget, "server.yml"): "restored-config",
		filepath.Join(dataTarget, "upload.bin"):   "restored-data",
		filepath.Join(dbTarget, "users.db"):       "restored-db",
	} {
		got, err := os.ReadFile(path)
		if err != nil || string(got) != want {
			t.Errorf("restored %s = %q, %v; want %q", path, got, err, want)
		}
	}
	for _, dir := range []string{configTarget, dataTarget, dbTarget} {
		if _, err := os.Stat(filepath.Join(dir, "old.txt")); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("old contents remain in %s: %v", dir, err)
		}
	}
}

func TestRestoreBackupToPathsRollsBackEarlierRootsWhenLaterRootCannotBePreserved(t *testing.T) {
	root := t.TempDir()
	sourceA := filepath.Join(root, "source-a")
	sourceB := filepath.Join(root, "source-b")
	for _, dir := range []string{sourceA, sourceB} {
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	for path, value := range map[string]string{
		filepath.Join(sourceA, "value.txt"): "restored-a",
		filepath.Join(sourceB, "value.txt"): "restored-b",
	} {
		if err := os.WriteFile(path, []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	service := NewService(&Config{BackupDir: filepath.Join(root, "backups"), OptionalEncryption: true, DiskThreshold: 100})
	archive, err := service.CreateSnapshot([]SnapshotSource{
		{ArchivePath: "a", SourcePath: sourceA},
		{ArchivePath: "b", SourcePath: sourceB},
	}, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	destinationA := filepath.Join(root, "live-a")
	destinationB := filepath.Join(root, "live-b-long")
	for _, destination := range []string{destinationA, destinationB} {
		if err := os.Mkdir(destination, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(destination, "old.txt"), []byte("old"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(destinationB+".casspeed-restore-previous", []byte("occupied"), 0600); err != nil {
		t.Fatal(err)
	}
	err = service.RestoreBackupToPaths(archive, "", map[string]string{"a": destinationA, "b": destinationB})
	if err == nil || !strings.Contains(err.Error(), "rollback path already exists") {
		t.Fatalf("RestoreBackupToPaths() error = %v, want rollback-path collision", err)
	}
	for _, destination := range []string{destinationA, destinationB} {
		contents, err := os.ReadFile(filepath.Join(destination, "old.txt"))
		if err != nil || string(contents) != "old" {
			t.Errorf("old root at %s = %q, %v; want preserved contents", destination, contents, err)
		}
	}
	if _, err := os.Stat(filepath.Join(destinationA, "value.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("first restored root remained installed after rollback: %v", err)
	}
}

// ---- CreateBackup tests --------------------------------------------------

func TestCreateBackup_EmptyDataDir(t *testing.T) {
	backupDir := t.TempDir()
	dataDir := t.TempDir()

	cfg := &Config{
		Enabled:       true,
		BackupDir:     backupDir,
		MaxBackups:    3,
		EncryptionKey: "12345678901234567890123456789012",
		DiskThreshold: 100,
	}
	svc := NewService(cfg)

	backupFile, err := svc.CreateBackup(dataDir)
	if err != nil {
		t.Fatalf("CreateBackup error: %v", err)
	}
	if backupFile == "" {
		t.Error("expected backup file path, got empty")
	}
	if _, statErr := os.Stat(backupFile); os.IsNotExist(statErr) {
		t.Errorf("backup file %q does not exist", backupFile)
	}
}

func TestCreateBackup_WithFiles(t *testing.T) {
	backupDir := t.TempDir()
	dataDir := t.TempDir()

	// Create a test file to back up.
	if err := os.WriteFile(filepath.Join(dataDir, "test.txt"), []byte("hello"), 0644); err != nil {
		t.Fatalf("write test file: %v", err)
	}

	cfg := &Config{
		Enabled:       true,
		BackupDir:     backupDir,
		MaxBackups:    3,
		EncryptionKey: "abcdefghijklmnopqrstuvwxyz012345",
		DiskThreshold: 100,
	}
	svc := NewService(cfg)

	backupFile, err := svc.CreateBackup(dataDir)
	if err != nil {
		t.Fatalf("CreateBackup error: %v", err)
	}
	info, err := os.Stat(backupFile)
	if err != nil {
		t.Fatalf("stat backup file: %v", err)
	}
	if info.Size() == 0 {
		t.Error("backup file should not be empty")
	}
	if info.Mode().Perm() != 0600 {
		t.Errorf("backup permissions = %04o, want 0600", info.Mode().Perm())
	}
}

func TestBackupManifestVerifiesContentAndRejectsTampering(t *testing.T) {
	dataDir, archivePath, extractedDir := t.TempDir(), filepath.Join(t.TempDir(), "archive.tar.gz"), t.TempDir()
	if err := os.WriteFile(filepath.Join(dataDir, "config.yml"), []byte("value: original\n"), 0600); err != nil {
		t.Fatal(err)
	}
	service := NewService(&Config{OptionalEncryption: true, AppVersion: "9.8.7"})
	if err := service.createArchive(dataDir, archivePath); err != nil {
		t.Fatal(err)
	}
	if err := service.extractArchive(archivePath, extractedDir); err != nil {
		t.Fatal(err)
	}
	if err := verifyManifest(extractedDir); err != nil {
		t.Fatalf("valid manifest rejected: %v", err)
	}
	manifestBody, err := os.ReadFile(filepath.Join(extractedDir, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	var manifest backupManifest
	if err := json.Unmarshal(manifestBody, &manifest); err != nil || manifest.AppVersion != "9.8.7" {
		t.Fatalf("manifest app_version = %q, err=%v", manifest.AppVersion, err)
	}
	if err := os.WriteFile(filepath.Join(extractedDir, "config.yml"), []byte("value: changed\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := verifyManifest(extractedDir); err == nil {
		t.Fatal("manifest accepted modified content")
	}
}

func TestCreateBackupEmitsCompletionMetadata(t *testing.T) {
	backupDir, dataDir := t.TempDir(), t.TempDir()
	var notifiedFile string
	var notifiedSize int64
	svc := NewService(&Config{
		BackupDir: backupDir, EncryptionKey: "12345678901234567890123456789012",
		DiskThreshold: 100,
		OnComplete:    func(filename string, size int64) { notifiedFile, notifiedSize = filename, size },
	})
	path, err := svc.CreateBackup(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if notifiedFile != filepath.Base(path) || notifiedSize != info.Size() || notifiedSize == 0 {
		t.Fatalf("completion callback = %q %d; expected %q %d", notifiedFile, notifiedSize, filepath.Base(path), info.Size())
	}
}

func TestCreateBackupEmitsFailure(t *testing.T) {
	backupDir := t.TempDir()
	var notified error
	svc := NewService(&Config{
		BackupDir: backupDir, EncryptionKey: "12345678901234567890123456789012",
		OnFailure: func(err error) { notified = err },
	})
	_, err := svc.CreateBackup(filepath.Join(t.TempDir(), "missing"))
	if err == nil || notified == nil || notified.Error() != err.Error() {
		t.Fatalf("CreateBackup error/callback = %v / %v", err, notified)
	}
}

func TestCreateBackupRejectsNonexistentDataDirWithoutLeavingPartialArchive(t *testing.T) {
	backupDir := t.TempDir()
	dataDir := filepath.Join(t.TempDir(), "missing")
	svc := NewService(&Config{
		Enabled:       true,
		BackupDir:     backupDir,
		MaxBackups:    3,
		EncryptionKey: "12345678901234567890123456789012",
	})

	if _, err := svc.CreateBackup(dataDir); err == nil {
		t.Fatal("CreateBackup succeeded with a nonexistent data directory")
	}
	entries, err := os.ReadDir(backupDir)
	if err != nil {
		t.Fatalf("read backup directory: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("failed backup left partial files: %v", entries)
	}
}

func TestBackupRestoreRoundTripAndAuthentication(t *testing.T) {
	dataDir, backupDir, restoredDir := t.TempDir(), t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(dataDir, "settings.yml"), []byte("listen: 127.0.0.1"), 0600); err != nil {
		t.Fatal(err)
	}
	service := NewService(&Config{BackupDir: backupDir, MaxBackups: 5, EncryptionKey: "12345678901234567890123456789012", DiskThreshold: 100})
	backupPath, err := service.CreateBackup(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := service.RestoreBackup(backupPath, restoredDir); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(restoredDir, "settings.yml"))
	if err != nil || string(got) != "listen: 127.0.0.1" {
		t.Fatalf("restored file = %q, %v", got, err)
	}
	info, err := os.Stat(filepath.Join(restoredDir, "settings.yml"))
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("restored settings permissions = %v, %v; want 0600", info, err)
	}
	wrongKey := NewService(&Config{EncryptionKey: "abcdefghijklmnopqrstuvwxyz012345"})
	if err := wrongKey.RestoreBackup(backupPath, t.TempDir()); err == nil {
		t.Fatal("backup authenticated with the wrong key")
	}
}

func TestRestoreExtractionFailureLeavesDestinationUntouched(t *testing.T) {
	destination := filepath.Join(t.TempDir(), "data")
	if err := os.Mkdir(destination, 0700); err != nil {
		t.Fatal(err)
	}
	original := filepath.Join(destination, "existing.txt")
	if err := os.WriteFile(original, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	service := NewService(&Config{})
	if err := service.installRestoredArchive([]byte("not a gzip archive"), destination); err == nil {
		t.Fatal("installRestoredArchive() accepted invalid archive data")
	}
	data, err := os.ReadFile(original)
	if err != nil || string(data) != "keep" {
		t.Fatalf("existing destination file = %q, %v; want unchanged content", data, err)
	}
}

func TestVerifyBackupEnforcesRestoreLimits(t *testing.T) {
	dataDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dataDir, "entry.txt"), []byte("content"), 0600); err != nil {
		t.Fatal(err)
	}
	archivePath := filepath.Join(t.TempDir(), "archive.tar.gz")
	creator := NewService(&Config{OptionalEncryption: true})
	if err := creator.createArchive(dataDir, archivePath); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name   string
		config Config
	}{
		{name: "archive size", config: Config{MaxArchiveSize: 1}},
		{name: "expanded size", config: Config{MaxExpandedSize: 1}},
		{name: "file count", config: Config{MaxFiles: 1}},
		{name: "path length", config: Config{MaxPathLength: 3}},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			if err := NewService(&test.config).VerifyBackup(archivePath, ""); err == nil {
				t.Fatal("VerifyBackup() accepted an archive beyond configured limits")
			}
		})
	}
}

func TestPasswordEncryptedBackupRoundTrip(t *testing.T) {
	dataDir, backupDir, restoredDir := t.TempDir(), t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(dataDir, "settings.yml"), []byte("listen: 127.0.0.1"), 0600); err != nil {
		t.Fatal(err)
	}
	service := NewService(&Config{BackupDir: backupDir, EncryptionPassword: "correct horse battery staple", DiskThreshold: 100})
	backupPath, err := service.CreateBackup(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := service.VerifyBackup(backupPath, "correct horse battery staple"); err != nil {
		t.Fatalf("VerifyBackup() error = %v", err)
	}
	if err := service.VerifyBackup(backupPath, "wrong password"); err == nil {
		t.Fatal("VerifyBackup() accepted a wrong password")
	}
	if err := service.RestoreBackupWithPassword(backupPath, restoredDir, "correct horse battery staple"); err != nil {
		t.Fatalf("RestoreBackupWithPassword() error = %v", err)
	}
	data, err := os.ReadFile(filepath.Join(restoredDir, "settings.yml"))
	if err != nil || string(data) != "listen: 127.0.0.1" {
		t.Fatalf("restored password-encrypted file = %q, %v", data, err)
	}
	if err := service.RestoreBackupWithPassword(backupPath, t.TempDir(), "wrong password"); err == nil {
		t.Fatal("password-encrypted backup accepted the wrong password")
	}
}

func TestDailySnapshotUsesOneInstantAndDetectsPasswordChanges(t *testing.T) {
	backupDir, sourceDir := t.TempDir(), t.TempDir()
	stateFile := filepath.Join(sourceDir, "state.txt")
	if err := os.WriteFile(stateFile, []byte("before"), 0600); err != nil {
		t.Fatal(err)
	}
	service := NewService(&Config{BackupDir: backupDir, EncryptionPassword: "backup password", ProjectName: "casspeed", DiskThreshold: 100})
	basePath, err := service.CreateSnapshot([]SnapshotSource{{ArchivePath: "data", SourcePath: sourceDir}}, time.Date(2026, 11, 30, 2, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	if compatible, reason := service.IncrementalBaseStatus(basePath); !compatible || reason != "" {
		t.Fatalf("current-password base status = %t, %q", compatible, reason)
	}
	if err := os.WriteFile(stateFile, []byte("after"), 0600); err != nil {
		t.Fatal(err)
	}
	snapshotAt := time.Date(2026, 12, 1, 2, 0, 0, 0, time.UTC)
	incremental := filepath.Join(backupDir, "casspeed-daily.tar.gz.enc")
	fullPath, createdIncremental, skipReason, err := service.CreateDailySnapshot(
		[]SnapshotSource{{ArchivePath: "data", SourcePath: sourceDir}}, basePath, incremental, snapshotAt,
	)
	if err != nil {
		t.Fatal(err)
	}
	if !createdIncremental || skipReason != "" {
		t.Fatalf("daily snapshot incremental status = %t, %q", createdIncremental, skipReason)
	}
	fullManifest, err := service.archiveManifest(fullPath, "backup password")
	if err != nil {
		t.Fatal(err)
	}
	incrementalManifest, err := service.archiveManifest(incremental, "backup password")
	if err != nil {
		t.Fatal(err)
	}
	if fullManifest.SnapshotAt != incrementalManifest.SnapshotAt || fullManifest.SnapshotAt != snapshotAt.Format(time.RFC3339Nano) {
		t.Fatalf("daily backup snapshot instants differ: full=%q incremental=%q", fullManifest.SnapshotAt, incrementalManifest.SnapshotAt)
	}
	changedPassword := NewService(&Config{BackupDir: backupDir, EncryptionPassword: "new backup password", DiskThreshold: 100})
	if compatible, reason := changedPassword.IncrementalBaseStatus(fullPath); compatible || reason != "password_changed" {
		t.Fatalf("changed-password base status = %t, %q", compatible, reason)
	}
}

func TestPasswordEncryptedIncrementalHeaderBindsBaseName(t *testing.T) {
	archivePath := filepath.Join(t.TempDir(), "incremental.tar.gz.enc")
	service := NewService(&Config{})
	plaintext := []byte("incremental archive payload")
	if err := service.encryptBytesWithPasswordBase(plaintext, archivePath, "archive password", "full-2026-12-01.tar.gz.enc"); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(archivePath)
	if err != nil {
		t.Fatal(err)
	}
	baseLength := int(data[53])<<8 | int(data[54])
	if baseLength != len("full-2026-12-01.tar.gz.enc") || string(data[55:55+baseLength]) != "full-2026-12-01.tar.gz.enc" {
		t.Fatalf("encrypted header base metadata = length %d, name %q", baseLength, data[55:55+baseLength])
	}
	decoded, err := service.decryptBytesWithPassword(data, "archive password")
	if err != nil || string(decoded) != string(plaintext) {
		t.Fatalf("decrypt incremental archive = %q, %v", decoded, err)
	}
	tampered := append([]byte(nil), data...)
	tampered[55] ^= 1
	if _, err := service.decryptBytesWithPassword(tampered, "archive password"); err == nil {
		t.Fatal("decryption accepted a base name changed outside the authenticated header")
	}
	if err := service.encryptBytesWithPasswordBase(plaintext, filepath.Join(t.TempDir(), "invalid.enc"), "archive password", "../full.tar.gz.enc"); err == nil {
		t.Fatal("encryption accepted a base name containing a path")
	}
}

func TestCreateIncrementalBackupRecordsCumulativeDelta(t *testing.T) {
	backupDir, dataDir := t.TempDir(), t.TempDir()
	unchanged := filepath.Join(dataDir, "unchanged.txt")
	modified := filepath.Join(dataDir, "modified.txt")
	removed := filepath.Join(dataDir, "removed.txt")
	if err := os.WriteFile(unchanged, []byte("same"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(modified, []byte("before"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(removed, []byte("gone"), 0600); err != nil {
		t.Fatal(err)
	}
	service := NewService(&Config{BackupDir: backupDir, EncryptionPassword: "backup password", AppVersion: "2.3.4", DiskThreshold: 100})
	basePath, err := service.CreateBackup(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(modified, []byte("after"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(removed); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dataDir, "new.txt"), []byte("new"), 0600); err != nil {
		t.Fatal(err)
	}
	snapshotAt := time.Date(2026, time.December, 1, 7, 0, 0, 0, time.UTC)
	incrementalPath := filepath.Join(backupDir, "casspeed-daily.tar.gz.enc")
	if err := service.CreateIncrementalBackup(dataDir, basePath, incrementalPath, snapshotAt); err != nil {
		t.Fatal(err)
	}
	manifest, err := service.archiveManifest(incrementalPath, "backup password")
	if err != nil {
		t.Fatal(err)
	}
	if manifest.Type != "incremental" || manifest.BaseBackup != filepath.Base(basePath) || manifest.SHA256 == "" || manifest.SnapshotAt != snapshotAt.Format(time.RFC3339) {
		t.Fatalf("incremental manifest metadata = %#v", manifest)
	}
	if len(manifest.Files) != 2 || manifest.Files[0].Path != "modified.txt" || manifest.Files[1].Path != "new.txt" {
		t.Fatalf("incremental files = %#v; want only changed and new paths", manifest.Files)
	}
	if len(manifest.Deleted) != 1 || manifest.Deleted[0] != "removed.txt" {
		t.Fatalf("incremental deleted paths = %#v", manifest.Deleted)
	}
	if err := service.VerifyBackup(incrementalPath, "backup password"); err != nil {
		t.Fatalf("VerifyBackup() incremental error = %v", err)
	}
	restoredDir := filepath.Join(t.TempDir(), "restored")
	if err := service.RestoreBackupWithPassword(incrementalPath, restoredDir, "backup password"); err != nil {
		t.Fatalf("RestoreBackupWithPassword() incremental error = %v", err)
	}
	for name, want := range map[string]string{"unchanged.txt": "same", "modified.txt": "after", "new.txt": "new"} {
		got, err := os.ReadFile(filepath.Join(restoredDir, name))
		if err != nil || string(got) != want {
			t.Errorf("restored %s = %q, %v; want %q", name, got, err, want)
		}
	}
	if _, err := os.Stat(filepath.Join(restoredDir, "removed.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("deleted path remains after restore: stat error = %v", err)
	}
}

func TestOptionalUnencryptedBackupCanBeRestored(t *testing.T) {
	dataDir, backupDir, restoredDir := t.TempDir(), t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(dataDir, "public.yml"), []byte("mode: public"), 0600); err != nil {
		t.Fatal(err)
	}
	service := NewService(&Config{BackupDir: backupDir, OptionalEncryption: true, DiskThreshold: 100})
	backupPath, err := service.CreateBackup(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Ext(backupPath) != ".gz" {
		t.Fatalf("optional unencrypted backup path = %q", backupPath)
	}
	if err := service.RestoreBackupWithPassword(backupPath, restoredDir, ""); err != nil {
		t.Fatalf("RestoreBackupWithPassword() unencrypted archive error = %v", err)
	}
	data, err := os.ReadFile(filepath.Join(restoredDir, "public.yml"))
	if err != nil || string(data) != "mode: public" {
		t.Fatalf("restored unencrypted file = %q, %v", data, err)
	}
}

func TestCreateBackupRejectsUnreadableEncryptionPassword(t *testing.T) {
	service := NewService(&Config{BackupDir: t.TempDir(), PasswordUnreadable: true})
	if _, err := service.CreateBackup(t.TempDir()); err == nil {
		t.Fatal("CreateBackup() accepted an unreadable encryption password")
	}
}

func TestBackupRejectsInvalidKeysAndTampering(t *testing.T) {
	service := NewService(&Config{BackupDir: t.TempDir(), MaxBackups: 1, EncryptionKey: "short"})
	if _, err := service.CreateBackup(t.TempDir()); err == nil {
		t.Fatal("backup accepted a short encryption key")
	}
	if err := service.decryptFile(filepath.Join(t.TempDir(), "missing"), filepath.Join(t.TempDir(), "out")); err == nil {
		t.Fatal("decrypt accepted a missing ciphertext")
	}
	service.config.EncryptionKey = "12345678901234567890123456789012"
	invalid := filepath.Join(t.TempDir(), "invalid.enc")
	if err := os.WriteFile(invalid, []byte("short"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := service.decryptFile(invalid, filepath.Join(t.TempDir(), "out")); err == nil {
		t.Fatal("decrypt accepted a truncated ciphertext")
	}
	service.config.EncryptionKey = "abcdefghijklmnopqrstuvwxyz012345"
	if err := service.decryptFile(invalid, filepath.Join(t.TempDir(), "out")); err == nil {
		t.Fatal("decrypt accepted tampered ciphertext")
	}
}

func TestExtractArchiveRejectsTraversal(t *testing.T) {
	archivePath := filepath.Join(t.TempDir(), "malicious.tar.gz")
	file, err := os.Create(archivePath)
	if err != nil {
		t.Fatal(err)
	}
	compressed := gzip.NewWriter(file)
	archive := tar.NewWriter(compressed)
	if err := archive.WriteHeader(&tar.Header{Name: "../escaped.txt", Mode: 0600, Size: 4}); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(archive, "evil"); err != nil {
		t.Fatal(err)
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
	if err := compressed.Close(); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	service := NewService(&Config{})
	destination := t.TempDir()
	if err := service.extractArchive(archivePath, destination); err == nil {
		t.Fatal("archive traversal path was accepted")
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(destination), "escaped.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("traversal created an outside file: %v", err)
	}
}

func TestCleanOldBackupsHonorsLimit(t *testing.T) {
	directory := t.TempDir()
	for _, name := range []string{"backup-1.tar.gz.enc", "backup-2.tar.gz.enc", "backup-3.tar.gz.enc"} {
		if err := os.WriteFile(filepath.Join(directory, name), []byte("backup"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	service := NewService(&Config{BackupDir: directory, MaxBackups: 1})
	if err := service.cleanOldBackups(); err != nil {
		t.Fatal(err)
	}
	remaining, err := filepath.Glob(filepath.Join(directory, "backup-*.tar.gz.enc"))
	if err != nil || len(remaining) != 1 {
		t.Fatalf("remaining backups = %v, %v", remaining, err)
	}
}

func TestNewestFullBackupUsesFilenameDateAndModificationTimeTieBreaker(t *testing.T) {
	directory := t.TempDir()
	old := filepath.Join(directory, "casspeed_backup_2026-01-02.tar.gz.enc")
	newest := filepath.Join(directory, "casspeed_backup_2026-01-03.tar.gz.enc")
	newestTie := filepath.Join(directory, "casspeed_backup_2026-01-03_010203.tar.gz.enc")
	daily := filepath.Join(directory, "casspeed-daily.tar.gz.enc")
	for _, path := range []string{old, newest, newestTie, daily} {
		if err := os.WriteFile(path, []byte("archive"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	service := NewService(&Config{BackupDir: directory})
	got, err := service.NewestFullBackup()
	if err != nil {
		t.Fatal(err)
	}
	if got != newestTie {
		t.Fatalf("newest full = %q, want %q", got, newestTie)
	}
}
