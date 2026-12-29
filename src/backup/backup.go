package backup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/casapps/casspeed/src/config"
	"golang.org/x/crypto/argon2"
	"gopkg.in/yaml.v3"
	_ "modernc.org/sqlite"
)

// Config holds backup configuration
type Config struct {
	Enabled            bool
	BackupDir          string
	MaxBackups         int
	KeepWeekly         int
	KeepMonthly        int
	KeepYearly         int
	MaxTotalSizeBytes  int64
	MaxTotalSize       string
	ProjectName        string
	Schedule           string
	AppVersion         string
	DatabaseDriver     string
	EncryptionKey      string
	EncryptionPassword string
	PasswordUnreadable bool
	OptionalEncryption bool
	MaxArchiveSize     int64
	MaxExpandedSize    int64
	MaxFiles           int64
	MaxPathLength      int
	DiskThreshold      int
	OnComplete         func(filename string, size int64)
	OnFailure          func(error)
}

const (
	defaultMaxArchiveSize  int64 = 20 * 1024 * 1024 * 1024
	defaultMaxExpandedSize int64 = 50 * 1024 * 1024 * 1024
	defaultMaxFiles        int64 = 1_000_000
	defaultMaxPathLength         = 4096
)

// Service manages backup operations
type Service struct {
	config *Config
}

type manifestFile struct {
	Path   string `json:"path"`
	Size   int64  `json:"size"`
	Mtime  int64  `json:"mtime"`
	SHA256 string `json:"sha256"`
}

type backupManifest struct {
	Version          string         `json:"version"`
	CreatedAt        string         `json:"created_at"`
	CreatedBy        string         `json:"created_by"`
	AppVersion       string         `json:"app_version"`
	SourceDriver     string         `json:"source_driver,omitempty"`
	LegacyDriver     string         `json:"database_driver,omitempty"`
	Contents         []string       `json:"contents"`
	Encrypted        bool           `json:"encrypted"`
	EncryptionMethod string         `json:"encryption_method,omitempty"`
	Type             string         `json:"type"`
	SnapshotAt       string         `json:"snapshot_at"`
	Files            []manifestFile `json:"files"`
	SHA256           string         `json:"sha256"`
	BaseBackup       string         `json:"base_backup,omitempty"`
	BaseSHA256       string         `json:"base_sha256,omitempty"`
	Deleted          []string       `json:"deleted,omitempty"`
}

type archiveOptions struct {
	Type       string
	SnapshotAt time.Time
	DateOnly   bool
	BaseBackup string
	BaseSHA256 string
	Deleted    []string
	Include    map[string]struct{}
}

// SnapshotSource maps a file or directory into the archive at ArchivePath.
// SQLite databases should set SQLite so the snapshot uses VACUUM INTO.
type SnapshotSource struct {
	ArchivePath     string
	SourcePath      string
	Content         []byte
	SourceError     error
	SQLite          bool
	ExcludePaths    []string
	SanitizeSecrets bool
}

// NewService creates a new backup service
func NewService(cfg *Config) *Service {
	return &Service{config: cfg}
}

// CreateBackup creates an encrypted backup
func (s *Service) CreateBackup(dataDir string) (filename string, resultErr error) {
	return s.createBackup(dataDir, archiveOptions{Type: "full", SnapshotAt: time.Now().UTC()})
}

// CreateSnapshot builds one verified archive from configured data, config, and
// upload sources. SQLite files use a consistent VACUUM INTO snapshot.
func (s *Service) CreateSnapshot(sources []SnapshotSource, snapshotAt time.Time) (string, error) {
	return s.createSnapshot(sources, snapshotAt, true)
}

// CreateDailySnapshot creates the incremental and full archives from one
// staged source tree so both manifests describe the same snapshot instant.
func (s *Service) CreateDailySnapshot(sources []SnapshotSource, baseBackup, incrementalPath string, snapshotAt time.Time) (string, bool, string, error) {
	if len(sources) == 0 {
		return "", false, "", fmt.Errorf("backup snapshot requires at least one source")
	}
	if snapshotAt.IsZero() {
		snapshotAt = time.Now().UTC()
	}
	workspace, err := newTempWorkspace("casspeed-backup-daily-")
	if err != nil {
		return "", false, "", fmt.Errorf("creating snapshot workspace: %w", err)
	}
	defer func() { _ = os.RemoveAll(workspace) }()
	for _, source := range sources {
		if err := stageSnapshotSource(workspace, source); err != nil {
			return "", false, "", err
		}
	}
	incrementalCreated := false
	skipReason := ""
	if baseBackup != "" {
		compatible, reason := s.IncrementalBaseStatus(baseBackup)
		if !compatible {
			skipReason = reason
		} else {
			if err := s.CreateIncrementalBackup(workspace, baseBackup, incrementalPath, snapshotAt.UTC()); err != nil {
				return "", false, "", fmt.Errorf("creating daily incremental: %w", err)
			}
			incrementalCreated = true
		}
	}
	full, err := s.createBackup(workspace, archiveOptions{Type: "full", SnapshotAt: snapshotAt.UTC(), DateOnly: true})
	return full, incrementalCreated, skipReason, err
}

// IncrementalBaseStatus verifies a full backup and reports whether the current
// encryption password can create an incremental pair with it.
func (s *Service) IncrementalBaseStatus(baseBackup string) (bool, string) {
	if strings.HasSuffix(baseBackup, ".enc") {
		data, err := s.readArchiveFile(baseBackup)
		if err != nil || len(data) < 55 || string(data[:5]) != "BKUP1" {
			return false, "corrupt_base"
		}
		memoryKiB := binary.BigEndian.Uint32(data[21:25])
		iterations := binary.BigEndian.Uint32(data[25:29])
		parallelism := binary.BigEndian.Uint32(data[29:33])
		baseLength := binary.BigEndian.Uint16(data[53:55])
		if memoryKiB < 8192 || memoryKiB > 1048576 || iterations < 1 || iterations > 10 || parallelism < 1 || parallelism > 16 || memoryKiB < 8*parallelism || baseLength > 255 || len(data) < 55+int(baseLength) {
			return false, "corrupt_base"
		}
		key := argon2.IDKey([]byte(s.config.EncryptionPassword), data[5:21], iterations, memoryKiB, uint8(parallelism), 32)
		mac := hmac.New(sha256.New, key)
		_, _ = mac.Write([]byte("key-id"))
		keyID := hex.EncodeToString(mac.Sum(nil)[:4])
		if subtle.ConstantTimeCompare([]byte(keyID), data[45:53]) != 1 {
			return false, "password_changed"
		}
	}
	manifest, err := s.archiveManifest(baseBackup, s.config.EncryptionPassword)
	if err != nil || manifest.Type != "full" {
		return false, "corrupt_base"
	}
	return true, ""
}

// CreateSnapshotWithTimestamp creates an operator-triggered full backup whose
// filename remains unique when more than one is created on the same day.
func (s *Service) CreateSnapshotWithTimestamp(sources []SnapshotSource, snapshotAt time.Time) (string, error) {
	return s.createSnapshot(sources, snapshotAt, false)
}

// CreateSnapshotWithPassword creates one snapshot using the supplied archive password.
func (s *Service) CreateSnapshotWithPassword(sources []SnapshotSource, snapshotAt time.Time, password string) (string, error) {
	if strings.TrimSpace(password) == "" {
		return "", fmt.Errorf("backup password is empty")
	}
	config := *s.config
	config.EncryptionPassword = password
	config.PasswordUnreadable = false
	return NewService(&config).createSnapshot(sources, snapshotAt, false)
}

func (s *Service) createSnapshot(sources []SnapshotSource, snapshotAt time.Time, dateOnly bool) (string, error) {
	if len(sources) == 0 {
		return "", fmt.Errorf("backup snapshot requires at least one source")
	}
	if snapshotAt.IsZero() {
		snapshotAt = time.Now().UTC()
	}
	workspace, err := newTempWorkspace("casspeed-backup-snapshot-")
	if err != nil {
		return "", fmt.Errorf("creating snapshot workspace: %w", err)
	}
	defer func() { _ = os.RemoveAll(workspace) }()
	for _, source := range sources {
		if err := stageSnapshotSource(workspace, source); err != nil {
			return "", err
		}
	}
	return s.createBackup(workspace, archiveOptions{Type: "full", SnapshotAt: snapshotAt.UTC(), DateOnly: dateOnly})
}

// CreateIncrementalSnapshot stages configured sources and writes a verified
// cumulative incremental against the supplied full backup.
func (s *Service) CreateIncrementalSnapshot(sources []SnapshotSource, baseBackup, destination string, snapshotAt time.Time) error {
	if len(sources) == 0 {
		return fmt.Errorf("incremental snapshot requires at least one source")
	}
	workspace, err := newTempWorkspace("casspeed-backup-incremental-")
	if err != nil {
		return fmt.Errorf("creating incremental workspace: %w", err)
	}
	defer func() { _ = os.RemoveAll(workspace) }()
	for _, source := range sources {
		if err := stageSnapshotSource(workspace, source); err != nil {
			return err
		}
	}
	return s.CreateIncrementalBackup(workspace, baseBackup, destination, snapshotAt.UTC())
}

func (s *Service) createBackup(dataDir string, archiveOpts archiveOptions) (filename string, resultErr error) {
	defer func() {
		if resultErr != nil {
			if s.config.OnFailure != nil {
				s.config.OnFailure(resultErr)
			}
			return
		}
		if s.config.OnComplete != nil {
			info, err := os.Stat(filename)
			if err == nil {
				s.config.OnComplete(filepath.Base(filename), info.Size())
			}
		}
	}()
	if s.config.PasswordUnreadable {
		return "", fmt.Errorf("backup encryption password is unreadable")
	}
	timestamp := time.Now().UTC().Format("20060102-150405")
	extension := ".tar.gz.enc"
	if s.config.OptionalEncryption && s.config.EncryptionPassword == "" {
		extension = ".tar.gz"
	}
	backupName := "backup-" + timestamp
	if s.config.ProjectName != "" {
		snapshotAt := archiveOpts.SnapshotAt
		if snapshotAt.IsZero() {
			snapshotAt = time.Now().UTC()
		}
		backupName = s.config.ProjectName + "_backup_" + snapshotAt.UTC().Format("2006-01-02")
		if !archiveOpts.DateOnly {
			backupName += "_" + snapshotAt.UTC().Format("150405")
		}
	}
	filename = filepath.Join(s.config.BackupDir, backupName+extension)

	// Create backup directory if it doesn't exist
	if err := os.MkdirAll(s.config.BackupDir, 0700); err != nil {
		return "", fmt.Errorf("creating backup directory: %w", err)
	}
	if err := s.CheckDiskSpace(); err != nil {
		return "", err
	}

	encrypted := !s.config.OptionalEncryption || s.config.EncryptionPassword != ""
	if encrypted {
		archive, err := s.createArchiveBytesWithOptions(dataDir, archiveOpts)
		if err != nil {
			return "", fmt.Errorf("creating archive: %w", err)
		}
		if s.config.EncryptionPassword != "" {
			err = s.encryptBytesWithPassword(archive, filename, s.config.EncryptionPassword)
		} else {
			err = s.encryptBytes(archive, filename)
		}
		if err != nil {
			return "", fmt.Errorf("encrypting backup: %w", err)
		}
	} else {
		// An unencrypted archive is staged privately so the final file can be installed exclusively.
		tmpDir, err := os.MkdirTemp(s.config.BackupDir, ".casspeed-backup-")
		if err != nil {
			return "", fmt.Errorf("creating backup workspace: %w", err)
		}
		defer func() { _ = os.RemoveAll(tmpDir) }()
		tmpFile := filepath.Join(tmpDir, "archive.tar.gz")
		if err := s.createArchiveWithOptions(dataDir, tmpFile, archiveOpts); err != nil {
			return "", fmt.Errorf("creating archive: %w", err)
		}
		if err := copyFile(tmpFile, filename); err != nil {
			return "", fmt.Errorf("installing backup archive: %w", err)
		}
	}
	if err := s.VerifyBackup(filename, s.config.EncryptionPassword); err != nil {
		_ = os.Remove(filename)
		return "", fmt.Errorf("verifying backup archive: %w", err)
	}

	// Clean old backups after creating the requested archive.
	if err := s.cleanOldBackups(); err != nil {
		return "", fmt.Errorf("cleaning old backups: %w", err)
	}

	return filename, nil
}

// CreateIncrementalBackup creates a cumulative delta against a verified full archive.
func (s *Service) CreateIncrementalBackup(dataDir, baseBackup, incrementalPath string, snapshotAt time.Time) error {
	if s.config.PasswordUnreadable {
		return fmt.Errorf("backup encryption password is unreadable")
	}
	basePath, err := filepath.Abs(baseBackup)
	if err != nil {
		return fmt.Errorf("resolving base backup: %w", err)
	}
	outputPath, err := filepath.Abs(incrementalPath)
	if err != nil {
		return fmt.Errorf("resolving incremental destination: %w", err)
	}
	if filepath.Dir(basePath) != filepath.Dir(outputPath) || basePath == outputPath {
		return fmt.Errorf("base and incremental backups must be different files in the same directory")
	}
	baseManifest, err := s.archiveManifest(basePath, s.config.EncryptionPassword)
	if err != nil {
		return fmt.Errorf("verifying base backup: %w", err)
	}
	if baseManifest.Type != "full" {
		return fmt.Errorf("incremental base must be a full backup")
	}
	if s.config.EncryptionPassword == "" && !s.config.OptionalEncryption {
		return fmt.Errorf("incremental backups require password encryption or unencrypted archives")
	}
	if err := os.MkdirAll(filepath.Dir(outputPath), 0700); err != nil {
		return fmt.Errorf("creating incremental backup directory: %w", err)
	}

	baseFiles := make(map[string]manifestFile, len(baseManifest.Files))
	for _, file := range baseManifest.Files {
		baseFiles[file.Path] = file
	}
	currentFiles := make(map[string]manifestFile, len(baseFiles))
	changed := make(map[string]struct{})
	err = filepath.Walk(dataDir, func(path string, info os.FileInfo, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if info.IsDir() {
			return nil
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("backup source contains a non-regular file")
		}
		rel, err := filepath.Rel(dataDir, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		file, err := hashManifestFile(path, rel, info)
		if err != nil {
			return err
		}
		currentFiles[rel] = file
		baseFile, exists := baseFiles[rel]
		if !exists || baseFile.Size != file.Size || baseFile.Mtime != file.Mtime || baseFile.SHA256 != file.SHA256 {
			changed[rel] = struct{}{}
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("scanning incremental source: %w", err)
	}
	deleted := make([]string, 0)
	for path := range baseFiles {
		if _, exists := currentFiles[path]; !exists {
			deleted = append(deleted, path)
		}
	}
	sort.Strings(deleted)
	archive, err := s.createArchiveBytesWithOptions(dataDir, archiveOptions{
		Type: "incremental", SnapshotAt: snapshotAt, BaseBackup: filepath.Base(basePath),
		BaseSHA256: baseManifest.SHA256, Deleted: deleted, Include: changed,
	})
	if err != nil {
		return fmt.Errorf("creating incremental archive: %w", err)
	}
	if s.config.EncryptionPassword != "" {
		return s.replaceBackupArchive(outputPath, func(path string) error {
			return s.encryptBytesWithPasswordBase(archive, path, s.config.EncryptionPassword, filepath.Base(basePath))
		})
	}
	if !s.config.OptionalEncryption {
		return fmt.Errorf("incremental backups require password encryption or unencrypted archives")
	}
	return s.replaceBackupArchive(outputPath, func(path string) error { return writeExclusive(path, archive) })
}

func hashManifestFile(path, relativePath string, info os.FileInfo) (manifestFile, error) {
	file, err := os.Open(path)
	if err != nil {
		return manifestFile{}, err
	}
	hash := sha256.New()
	size, copyErr := io.Copy(hash, file)
	closeErr := file.Close()
	if err := errors.Join(copyErr, closeErr); err != nil {
		return manifestFile{}, err
	}
	return manifestFile{Path: relativePath, Size: size, Mtime: info.ModTime().Unix(), SHA256: hex.EncodeToString(hash.Sum(nil))}, nil
}

func (s *Service) replaceBackupArchive(destination string, write func(string) error) error {
	directory := filepath.Dir(destination)
	name := filepath.Base(destination)
	extension := filepath.Ext(name)
	prefix := strings.TrimSuffix(name, extension)
	stageFile, err := os.CreateTemp(directory, "."+prefix+"-*.stage"+extension)
	if err != nil {
		return err
	}
	stagePath := stageFile.Name()
	if err := stageFile.Chmod(0600); err != nil {
		_ = stageFile.Close()
		_ = os.Remove(stagePath)
		return err
	}
	if err := stageFile.Close(); err != nil {
		_ = os.Remove(stagePath)
		return err
	}
	_ = os.Remove(stagePath)
	if err := write(stagePath); err != nil {
		_ = os.Remove(stagePath)
		return err
	}
	if err := s.VerifyBackup(stagePath, s.config.EncryptionPassword); err != nil {
		_ = os.Remove(stagePath)
		return fmt.Errorf("verifying incremental archive: %w", err)
	}
	previousPath := ""
	if _, err := os.Lstat(destination); err == nil {
		previous, err := os.CreateTemp(directory, ".casspeed-incremental-previous-*.tmp")
		if err != nil {
			_ = os.Remove(stagePath)
			return err
		}
		previousPath = previous.Name()
		if err := errors.Join(previous.Close(), os.Remove(previousPath)); err != nil {
			_ = os.Remove(stagePath)
			return err
		}
		if err := os.Rename(destination, previousPath); err != nil {
			_ = os.Remove(stagePath)
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		_ = os.Remove(stagePath)
		return err
	}
	if err := os.Rename(stagePath, destination); err != nil {
		if previousPath != "" {
			return errors.Join(err, os.Rename(previousPath, destination))
		}
		return err
	}
	if previousPath != "" {
		if err := os.Remove(previousPath); err != nil {
			return fmt.Errorf("removing replaced incremental backup: %w", err)
		}
	}
	return nil
}

// RestoreBackup restores from an encrypted backup
func (s *Service) RestoreBackup(backupFile, dataDir string) error {
	return s.RestoreBackupWithPassword(backupFile, dataDir, s.config.EncryptionPassword)
}

// RestoreBackupWithPassword restores encrypted archives using the password supplied for this restore.
func (s *Service) RestoreBackupWithPassword(backupFile, dataDir, password string) error {
	tmpDir, err := newTempWorkspace("casspeed-restore-")
	if err != nil {
		return fmt.Errorf("creating restore verification directory: %w", err)
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()
	archive, err := s.readArchiveFile(backupFile)
	if err != nil {
		return fmt.Errorf("reading backup: %w", err)
	}
	if strings.HasSuffix(backupFile, ".enc") {
		archive, err = s.decryptBytesWithPassword(archive, password)
		if err != nil {
			return fmt.Errorf("decrypting backup: %w", err)
		}
	}
	verifiedDir := filepath.Join(tmpDir, "verified")
	if err := os.Mkdir(verifiedDir, 0700); err != nil {
		return err
	}
	if err := s.extractArchiveReader(bytes.NewReader(archive), verifiedDir); err != nil {
		return fmt.Errorf("extracting backup for verification: %w", err)
	}
	if err := verifyManifest(verifiedDir); err != nil {
		return fmt.Errorf("verifying backup: %w", err)
	}
	var manifest backupManifest
	manifestBody, err := os.ReadFile(filepath.Join(verifiedDir, "manifest.json"))
	if err != nil {
		return err
	}
	if err := json.Unmarshal(manifestBody, &manifest); err != nil {
		return fmt.Errorf("reading backup manifest: %w", err)
	}
	if manifest.Type == "incremental" {
		archive, err = s.expandIncrementalBackup(backupFile, archive, manifest, tmpDir, password)
		if err != nil {
			return err
		}
	}

	return s.installRestoredArchive(archive, dataDir)
}

// ReadBackupContent returns a verified file from a full or incremental archive.
func (s *Service) ReadBackupContent(backupFile, password, archivePath string) ([]byte, error) {
	if archivePath == "" || !filepath.IsLocal(filepath.FromSlash(archivePath)) || strings.Contains(archivePath, "\\") {
		return nil, errors.New("invalid backup content path")
	}
	workspace, err := newTempWorkspace("casspeed-backup-content-")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(workspace) }()
	archive, err := s.readArchiveFile(backupFile)
	if err != nil {
		return nil, fmt.Errorf("reading backup: %w", err)
	}
	if strings.HasSuffix(backupFile, ".enc") {
		archive, err = s.decryptBytesWithPassword(archive, password)
		if err != nil {
			return nil, fmt.Errorf("decrypting backup: %w", err)
		}
	}
	directory := filepath.Join(workspace, "archive")
	if err := os.Mkdir(directory, 0700); err != nil {
		return nil, err
	}
	if err := s.extractArchiveReader(bytes.NewReader(archive), directory); err != nil {
		return nil, err
	}
	if err := verifyManifest(directory); err != nil {
		return nil, err
	}
	manifestBody, err := os.ReadFile(filepath.Join(directory, "manifest.json"))
	if err != nil {
		return nil, err
	}
	var manifest backupManifest
	if err := json.Unmarshal(manifestBody, &manifest); err != nil {
		return nil, err
	}
	if manifest.Type == "incremental" {
		archive, err = s.expandIncrementalBackup(backupFile, archive, manifest, workspace, password)
		if err != nil {
			return nil, err
		}
		directory = filepath.Join(workspace, "expanded")
		if err := os.Mkdir(directory, 0700); err != nil {
			return nil, err
		}
		if err := s.extractArchiveReader(bytes.NewReader(archive), directory); err != nil {
			return nil, err
		}
		if err := verifyManifest(directory); err != nil {
			return nil, err
		}
	}
	path := filepath.Join(directory, filepath.FromSlash(archivePath))
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("backup content %q: %w", archivePath, err)
	}
	return data, nil
}

// ReadBackupDatabaseDriver returns verified source-driver provenance. An empty
// value means the archive predates provenance metadata or its origin is unknown.
func (s *Service) ReadBackupDatabaseDriver(backupFile, password string) (string, error) {
	if err := s.VerifyBackup(backupFile, password); err != nil {
		return "", err
	}
	archive, err := s.readArchiveFile(backupFile)
	if err != nil {
		return "", fmt.Errorf("reading backup: %w", err)
	}
	if strings.HasSuffix(backupFile, ".enc") {
		archive, err = s.decryptBytesWithPassword(archive, password)
		if err != nil {
			return "", fmt.Errorf("decrypting backup: %w", err)
		}
	}
	workspace, err := newTempWorkspace("casspeed-backup-metadata-")
	if err != nil {
		return "", err
	}
	defer func() { _ = os.RemoveAll(workspace) }()
	if err := s.extractArchiveReader(bytes.NewReader(archive), workspace); err != nil {
		return "", fmt.Errorf("extracting backup metadata: %w", err)
	}
	if err := verifyManifest(workspace); err != nil {
		return "", err
	}
	body, err := os.ReadFile(filepath.Join(workspace, "manifest.json"))
	if err != nil {
		return "", err
	}
	var manifest backupManifest
	if err := json.Unmarshal(body, &manifest); err != nil {
		return "", fmt.Errorf("reading backup manifest: %w", err)
	}
	if manifest.SourceDriver != "" {
		return manifest.SourceDriver, nil
	}
	contents := make(map[string]struct{}, len(manifest.Contents))
	for _, item := range manifest.Contents {
		contents[item] = struct{}{}
	}
	if _, hasServer := contents["server.db"]; hasServer {
		if _, hasUsers := contents["users.db"]; hasUsers {
			return "sqlite", nil
		}
	}
	return "", nil
}

func (s *Service) expandIncrementalBackup(incrementalPath string, incrementalArchive []byte, incremental backupManifest, workspace, password string) ([]byte, error) {
	basePath := filepath.Join(filepath.Dir(incrementalPath), incremental.BaseBackup)
	baseArchive, err := s.readArchiveFile(basePath)
	if err != nil {
		return nil, fmt.Errorf("ERR_BASE_MISSING: %w", err)
	}
	if strings.HasSuffix(basePath, ".enc") {
		baseArchive, err = s.decryptBytesWithPassword(baseArchive, password)
		if err != nil {
			return nil, fmt.Errorf("ERR_BASE_CORRUPT: decrypting base backup: %w", err)
		}
	}
	baseDir := filepath.Join(workspace, "base")
	if err := os.Mkdir(baseDir, 0700); err != nil {
		return nil, err
	}
	if err := s.extractArchiveReader(bytes.NewReader(baseArchive), baseDir); err != nil {
		return nil, fmt.Errorf("ERR_BASE_CORRUPT: extracting base backup: %w", err)
	}
	if err := verifyManifest(baseDir); err != nil {
		return nil, fmt.Errorf("ERR_BASE_CORRUPT: verifying base backup: %w", err)
	}
	baseBody, err := os.ReadFile(filepath.Join(baseDir, "manifest.json"))
	if err != nil {
		return nil, err
	}
	var base backupManifest
	if err := json.Unmarshal(baseBody, &base); err != nil || base.Type != "full" || base.SHA256 != incremental.BaseSHA256 {
		return nil, fmt.Errorf("ERR_BASE_CORRUPT: base manifest does not match incremental")
	}
	if err := os.Remove(filepath.Join(baseDir, "manifest.json")); err != nil {
		return nil, fmt.Errorf("removing base manifest before merge: %w", err)
	}
	combinedSize := int64(0)
	combinedCount := int64(0)
	maxPath := 0
	for _, manifest := range []backupManifest{base, incremental} {
		for _, file := range manifest.Files {
			combinedSize += file.Size
			combinedCount++
			if len(file.Path) > maxPath {
				maxPath = len(file.Path)
			}
		}
	}
	maxExpanded := s.config.MaxExpandedSize
	if maxExpanded <= 0 {
		maxExpanded = defaultMaxExpandedSize
	}
	maxFiles := s.config.MaxFiles
	if maxFiles <= 0 {
		maxFiles = defaultMaxFiles
	}
	maxPathLength := s.config.MaxPathLength
	if maxPathLength <= 0 {
		maxPathLength = defaultMaxPathLength
	}
	if combinedSize > maxExpanded || combinedCount > maxFiles || maxPath > maxPathLength {
		return nil, errors.New("ERR_RESTORE_LIMIT: combined incremental expansion exceeds configured limits")
	}
	deltaDir := filepath.Join(workspace, "incremental")
	if err := os.Mkdir(deltaDir, 0700); err != nil {
		return nil, err
	}
	if err := s.extractArchiveReader(bytes.NewReader(incrementalArchive), deltaDir); err != nil {
		return nil, fmt.Errorf("extracting incremental backup: %w", err)
	}
	if err := verifyManifest(deltaDir); err != nil {
		return nil, fmt.Errorf("verifying incremental backup: %w", err)
	}
	for _, file := range incremental.Files {
		source := filepath.Join(deltaDir, filepath.FromSlash(file.Path))
		destination := filepath.Join(baseDir, filepath.FromSlash(file.Path))
		if err := os.MkdirAll(filepath.Dir(destination), 0700); err != nil {
			return nil, err
		}
		if err := os.Remove(destination); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		if err := copyFile(source, destination); err != nil {
			return nil, fmt.Errorf("applying incremental file %q: %w", file.Path, err)
		}
	}
	for _, deleted := range incremental.Deleted {
		if err := os.Remove(filepath.Join(baseDir, filepath.FromSlash(deleted))); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("deleting incremental path %q: %w", deleted, err)
		}
	}
	fullArchive, err := s.createArchiveBytes(baseDir)
	if err != nil {
		return nil, fmt.Errorf("building restored full archive: %w", err)
	}
	return fullArchive, nil
}

// installRestoredArchive stages the complete replacement beside the destination
// so installation is an atomic directory rename and extraction errors cannot
// leave a partially restored live tree.
func (s *Service) installRestoredArchive(archive []byte, dataDir string) error {
	destination, err := filepath.Abs(dataDir)
	if err != nil {
		return fmt.Errorf("resolving restore destination: %w", err)
	}
	parent := filepath.Dir(destination)
	if err := os.MkdirAll(parent, 0700); err != nil {
		return fmt.Errorf("creating restore destination parent: %w", err)
	}
	stage, err := os.MkdirTemp(parent, ".casspeed-restore-stage-")
	if err != nil {
		return fmt.Errorf("creating restore staging directory: %w", err)
	}
	defer func() { _ = os.RemoveAll(stage) }()
	if err := s.extractArchiveReader(bytes.NewReader(archive), stage); err != nil {
		return fmt.Errorf("extracting archive: %w", err)
	}
	if err := verifyManifest(stage); err != nil {
		return fmt.Errorf("verifying staged restore: %w", err)
	}

	backup := ""
	if _, err := os.Lstat(destination); err == nil {
		backup, err = os.MkdirTemp(parent, ".casspeed-restore-previous-")
		if err != nil {
			return fmt.Errorf("creating restore rollback directory: %w", err)
		}
		if err := os.Remove(backup); err != nil {
			return fmt.Errorf("preparing restore rollback path: %w", err)
		}
		if err := os.Rename(destination, backup); err != nil {
			return fmt.Errorf("preserving current data before restore: %w", err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("checking restore destination: %w", err)
	}
	if err := os.Rename(stage, destination); err != nil {
		if backup != "" {
			if rollbackErr := os.Rename(backup, destination); rollbackErr != nil {
				return errors.Join(fmt.Errorf("installing restored data: %w", err), fmt.Errorf("restoring previous data: %w", rollbackErr))
			}
		}
		return fmt.Errorf("installing restored data: %w", err)
	}
	if backup != "" {
		if err := os.RemoveAll(backup); err != nil {
			return fmt.Errorf("removing previous data after successful restore: %w", err)
		}
	}
	return nil
}

func (s *Service) encryptBytesWithPassword(plaintext []byte, destFile, password string) error {
	return s.encryptBytesWithPasswordBase(plaintext, destFile, password, "")
}

func (s *Service) encryptBytesWithPasswordBase(plaintext []byte, destFile, password, baseBackup string) error {
	const memoryKiB, iterations, parallelism = 65536, 3, 4
	baseName := []byte(baseBackup)
	if len(baseName) > 255 || (baseBackup != "" && (!utf8.Valid(baseName) || filepath.Base(baseBackup) != baseBackup || strings.ContainsAny(baseBackup, `/\\`))) {
		return fmt.Errorf("incremental base backup name is invalid")
	}
	salt := make([]byte, 16)
	nonce := make([]byte, 12)
	if _, err := rand.Read(salt); err != nil {
		return err
	}
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	key := argon2.IDKey([]byte(password), salt, iterations, memoryKiB, parallelism, 32)
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte("key-id"))
	keyID := []byte(hex.EncodeToString(mac.Sum(nil)[:4]))
	header := make([]byte, 55+len(baseName))
	copy(header[:5], "BKUP1")
	copy(header[5:21], salt)
	binary.BigEndian.PutUint32(header[21:25], memoryKiB)
	binary.BigEndian.PutUint32(header[25:29], iterations)
	binary.BigEndian.PutUint32(header[29:33], parallelism)
	copy(header[33:45], nonce)
	copy(header[45:53], keyID)
	binary.BigEndian.PutUint16(header[53:55], uint16(len(baseName)))
	copy(header[55:], baseName)
	block, err := aes.NewCipher(key)
	if err != nil {
		return err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}
	ciphertext := aead.Seal(nil, nonce, plaintext, header)
	return writeExclusive(destFile, append(header, ciphertext...))
}

func (s *Service) decryptBytesWithPassword(data []byte, password string) ([]byte, error) {
	if len(data) < 5 {
		return nil, fmt.Errorf("truncated backup encryption header")
	}
	if string(data[:5]) != "BKUP1" {
		if len(data) >= 2 && data[0] == 0x1f && data[1] == 0x8b && password == "" {
			return data, nil
		}
		if password != "" {
			return nil, fmt.Errorf("archive does not use password encryption")
		}
		return s.decryptBytes(data)
	}
	if len(data) < 55 {
		return nil, fmt.Errorf("truncated backup encryption header")
	}
	header := data[:55]
	salt := header[5:21]
	memoryKiB := binary.BigEndian.Uint32(header[21:25])
	iterations := binary.BigEndian.Uint32(header[25:29])
	parallelism := binary.BigEndian.Uint32(header[29:33])
	nonce := header[33:45]
	baseLen := binary.BigEndian.Uint16(header[53:55])
	if memoryKiB < 8192 || memoryKiB > 1048576 || iterations < 1 || iterations > 10 || parallelism < 1 || parallelism > 16 || memoryKiB < 8*parallelism || baseLen > 255 {
		return nil, fmt.Errorf("backup encryption header contains invalid parameters")
	}
	if len(data) < 55+int(baseLen) {
		return nil, fmt.Errorf("truncated backup encryption header")
	}
	baseName := data[55 : 55+int(baseLen)]
	if baseLen != 0 && (!utf8.Valid(baseName) || filepath.Base(string(baseName)) != string(baseName) || strings.ContainsAny(string(baseName), `/\\`)) {
		return nil, fmt.Errorf("backup encryption header contains an invalid base name")
	}
	header = data[:55+int(baseLen)]
	key := argon2.IDKey([]byte(password), salt, iterations, memoryKiB, uint8(parallelism), 32)
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte("key-id"))
	expectedID := []byte(hex.EncodeToString(mac.Sum(nil)[:4]))
	if subtle.ConstantTimeCompare(expectedID, header[45:53]) != 1 {
		return nil, fmt.Errorf("backup password is incorrect")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	plaintext, err := aead.Open(nil, nonce, data[len(header):], header)
	if err != nil {
		return nil, fmt.Errorf("backup authentication failed: %w", err)
	}
	return plaintext, nil
}

// createArchive creates a tar.gz archive of the data directory
func (s *Service) createArchive(srcDir, destFile string) (returnErr error) {
	return s.createArchiveWithOptions(srcDir, destFile, archiveOptions{Type: "full", SnapshotAt: time.Now().UTC()})
}

func (s *Service) createArchiveWithOptions(srcDir, destFile string, options archiveOptions) (returnErr error) {
	file, err := os.OpenFile(destFile, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer func() { returnErr = errors.Join(returnErr, file.Close()) }()
	return s.writeArchiveWithOptions(srcDir, file, options)
}

func (s *Service) createArchiveBytes(srcDir string) ([]byte, error) {
	return s.createArchiveBytesWithOptions(srcDir, archiveOptions{})
}

func (s *Service) createArchiveBytesWithOptions(srcDir string, options archiveOptions) ([]byte, error) {
	var archive bytes.Buffer
	if err := s.writeArchiveWithOptions(srcDir, &archive, options); err != nil {
		return nil, err
	}
	return archive.Bytes(), nil
}

func (s *Service) writeArchiveWithOptions(srcDir string, output io.Writer, options archiveOptions) (returnErr error) {
	gzipWriter := gzip.NewWriter(output)
	defer func() { returnErr = errors.Join(returnErr, gzipWriter.Close()) }()

	tarWriter := tar.NewWriter(gzipWriter)
	defer func() { returnErr = errors.Join(returnErr, tarWriter.Close()) }()

	files := make([]manifestFile, 0)
	contents := make([]string, 0)
	err := filepath.Walk(srcDir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}

		// Skip directories
		if info.IsDir() {
			return nil
		}

		header, err := tar.FileInfoHeader(info, "")
		if err != nil {
			return err
		}

		relPath, err := filepath.Rel(srcDir, path)
		if err != nil {
			return err
		}
		header.Name = relPath
		relPath = filepath.ToSlash(relPath)
		header.Name = relPath
		if options.Include != nil {
			if _, include := options.Include[relPath]; !include {
				return nil
			}
		}

		if err := tarWriter.WriteHeader(header); err != nil {
			return err
		}

		f, err := os.Open(path)
		if err != nil {
			return err
		}
		h := sha256.New()
		written, copyErr := io.Copy(io.MultiWriter(tarWriter, h), f)
		closeErr := f.Close()
		if err := errors.Join(copyErr, closeErr); err != nil {
			return err
		}
		files = append(files, manifestFile{Path: relPath, Size: written, Mtime: info.ModTime().Unix(), SHA256: hex.EncodeToString(h.Sum(nil))})
		contents = append(contents, relPath)
		return nil
	})
	if err != nil {
		return err
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })
	sort.Strings(contents)
	databaseDriver := normalizeBackupDatabaseDriver(s.config.DatabaseDriver)
	checksum := manifestChecksum(files)
	snapshotAt := options.SnapshotAt
	if snapshotAt.IsZero() {
		snapshotAt = time.Now().UTC()
	}
	now := snapshotAt.UTC().Format(time.RFC3339)
	appVersion := s.config.AppVersion
	if appVersion == "" {
		appVersion = "devel"
	}
	backupType := options.Type
	if backupType == "" {
		backupType = "full"
	}
	manifest := backupManifest{
		Version: "1.0.0", CreatedAt: time.Now().UTC().Format(time.RFC3339), CreatedBy: "casspeed",
		AppVersion: appVersion, SourceDriver: databaseDriver, Contents: contents, Encrypted: !s.config.OptionalEncryption || s.config.EncryptionPassword != "",
		Type: backupType, SnapshotAt: now, Files: files, SHA256: checksum,
		BaseBackup: options.BaseBackup, BaseSHA256: options.BaseSHA256, Deleted: append([]string(nil), options.Deleted...),
	}
	if manifest.Encrypted {
		manifest.EncryptionMethod = "AES-256-GCM"
	}
	body, err := json.Marshal(manifest)
	if err != nil {
		return err
	}
	if err := tarWriter.WriteHeader(&tar.Header{Name: "manifest.json", Mode: 0600, Size: int64(len(body)), ModTime: time.Now().UTC(), Typeflag: tar.TypeReg}); err != nil {
		return err
	}
	if _, err := tarWriter.Write(body); err != nil {
		return err
	}
	return nil
}

func normalizeBackupDatabaseDriver(driver string) string {
	return config.NormalizeDatabaseDriver(driver)
}

func manifestChecksum(files []manifestFile) string {
	ordered := append([]manifestFile(nil), files...)
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].Path < ordered[j].Path })
	h := sha256.New()
	for _, file := range ordered {
		_, _ = fmt.Fprintf(h, "%s  %s\n", file.SHA256, file.Path)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func legacyManifestChecksum(files []manifestFile, databaseDriver string) string {
	h := sha256.New()
	ordered := append([]manifestFile(nil), files...)
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].Path < ordered[j].Path })
	for _, file := range ordered {
		_, _ = fmt.Fprintf(h, "%s  %s\n", file.SHA256, file.Path)
	}
	_, _ = fmt.Fprintf(h, "database_driver  %s\n", databaseDriver)
	return hex.EncodeToString(h.Sum(nil))
}

func verifyManifest(root string) error {
	manifestPath := filepath.Join(root, "manifest.json")
	body, err := os.ReadFile(manifestPath)
	if err != nil {
		return fmt.Errorf("manifest is missing: %w", err)
	}
	var manifest backupManifest
	if err := json.Unmarshal(body, &manifest); err != nil {
		return fmt.Errorf("manifest is invalid: %w", err)
	}
	if manifest.Version == "" || manifest.AppVersion == "" || manifest.CreatedBy == "" || manifest.SHA256 == "" || (manifest.Type != "full" && manifest.Type != "incremental") {
		return errors.New("manifest is missing required fields")
	}
	if manifest.Type == "incremental" {
		if manifest.BaseBackup == "" || filepath.Base(manifest.BaseBackup) != manifest.BaseBackup || strings.ContainsAny(manifest.BaseBackup, `/\\`) || len(manifest.BaseSHA256) != sha256.Size*2 {
			return errors.New("incremental manifest base metadata is invalid")
		}
		if _, err := hex.DecodeString(manifest.BaseSHA256); err != nil || strings.ToLower(manifest.BaseSHA256) != manifest.BaseSHA256 {
			return errors.New("incremental manifest base checksum is invalid")
		}
	} else if manifest.BaseBackup != "" || manifest.BaseSHA256 != "" || len(manifest.Deleted) != 0 {
		return errors.New("full manifest contains incremental metadata")
	}
	if _, err := time.Parse(time.RFC3339, manifest.CreatedAt); err != nil {
		return errors.New("manifest created_at is invalid")
	}
	if _, err := time.Parse(time.RFC3339, manifest.SnapshotAt); err != nil {
		return errors.New("manifest snapshot_at is invalid")
	}
	if manifest.Encrypted && manifest.EncryptionMethod != "AES-256-GCM" {
		return errors.New("manifest encryption method is invalid")
	}
	if manifest.SourceDriver != "" {
		switch manifest.SourceDriver {
		case "sqlite", "postgres", "mysql", "libsql", "mssql":
		default:
			return errors.New("manifest source driver is invalid")
		}
	}
	checksumMatches := manifestChecksum(manifest.Files) == manifest.SHA256
	if !checksumMatches && manifest.SourceDriver == "" && manifest.LegacyDriver != "" {
		checksumMatches = legacyManifestChecksum(manifest.Files, manifest.LegacyDriver) == manifest.SHA256
	}
	if !checksumMatches {
		return errors.New("manifest checksum does not match")
	}
	listed := make(map[string]manifestFile, len(manifest.Files))
	filePaths := make([]string, 0, len(manifest.Files))
	for _, entry := range manifest.Files {
		cleanPath := filepath.ToSlash(filepath.Clean(filepath.FromSlash(entry.Path)))
		if !filepath.IsLocal(filepath.FromSlash(entry.Path)) || cleanPath != entry.Path || strings.Contains(entry.Path, "\\") || entry.Path == "manifest.json" || entry.Size < 0 || len(entry.SHA256) != sha256.Size*2 {
			return fmt.Errorf("manifest contains unsafe path %q", entry.Path)
		}
		if _, err := hex.DecodeString(entry.SHA256); err != nil || strings.ToLower(entry.SHA256) != entry.SHA256 {
			return fmt.Errorf("manifest contains invalid SHA-256 for %q", entry.Path)
		}
		if _, exists := listed[entry.Path]; exists {
			return fmt.Errorf("manifest contains duplicate path %q", entry.Path)
		}
		listed[entry.Path] = entry
		filePaths = append(filePaths, entry.Path)
	}
	deleted := make(map[string]struct{}, len(manifest.Deleted))
	for _, path := range manifest.Deleted {
		cleanPath := filepath.ToSlash(filepath.Clean(filepath.FromSlash(path)))
		if !filepath.IsLocal(filepath.FromSlash(path)) || cleanPath != path || strings.Contains(path, "\\") || path == "manifest.json" {
			return fmt.Errorf("manifest contains unsafe deleted path %q", path)
		}
		if _, exists := deleted[path]; exists {
			return fmt.Errorf("manifest contains duplicate deleted path %q", path)
		}
		deleted[path] = struct{}{}
	}
	contents := append([]string(nil), manifest.Contents...)
	sort.Strings(contents)
	sort.Strings(filePaths)
	if len(contents) != len(listed) {
		return errors.New("manifest contents do not match its file list")
	}
	for index, path := range contents {
		if path != filePaths[index] {
			return errors.New("manifest contents do not match its file list")
		}
	}
	actual := make(map[string]struct{}, len(listed))
	err = filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() || path == manifestPath {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		entry, ok := listed[rel]
		if !ok {
			return fmt.Errorf("unlisted archive file %q", rel)
		}
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		h := sha256.New()
		size, copyErr := io.Copy(h, f)
		closeErr := f.Close()
		if err := errors.Join(copyErr, closeErr); err != nil {
			return err
		}
		if size != entry.Size || hex.EncodeToString(h.Sum(nil)) != entry.SHA256 {
			return fmt.Errorf("checksum mismatch for %q", rel)
		}
		actual[rel] = struct{}{}
		return nil
	})
	if err != nil {
		return err
	}
	if len(actual) != len(listed) {
		return errors.New("manifest references missing files")
	}
	return nil
}

// VerifyBackup authenticates, extracts, and verifies every file in an archive without changing live data.
func (s *Service) VerifyBackup(path, password string) error {
	manifest, err := s.archiveManifest(path, password)
	if err != nil {
		return err
	}
	if manifest.Type != "incremental" {
		return nil
	}
	basePath := filepath.Join(filepath.Dir(path), manifest.BaseBackup)
	base, err := s.archiveManifest(basePath, password)
	if err != nil {
		return fmt.Errorf("incremental base missing or invalid: %w", err)
	}
	if base.Type != "full" || base.SHA256 != manifest.BaseSHA256 {
		return fmt.Errorf("incremental base checksum does not match")
	}
	if strings.HasSuffix(path, ".enc") {
		baseName, err := readEncryptedBaseName(path)
		if err != nil {
			return err
		}
		if baseName != manifest.BaseBackup {
			return fmt.Errorf("incremental encryption header base does not match its manifest")
		}
	}
	return nil
}

// DependentIncrementals returns retained delta archives that name path as their full base.
func (s *Service) DependentIncrementals(path string) ([]string, error) {
	directory := filepath.Dir(path)
	baseName := filepath.Base(path)
	entries, err := os.ReadDir(directory)
	if errors.Is(err, os.ErrNotExist) {
		return []string{}, nil
	}
	if err != nil {
		return nil, err
	}
	dependents := make([]string, 0)
	for _, entry := range entries {
		if entry.IsDir() || entry.Name() == baseName || (!strings.HasSuffix(entry.Name(), ".tar.gz") && !strings.HasSuffix(entry.Name(), ".tar.gz.enc")) {
			continue
		}
		archivePath := filepath.Join(directory, entry.Name())
		if strings.HasSuffix(entry.Name(), ".enc") {
			name, err := readEncryptedBaseName(archivePath)
			if err == nil && name == baseName {
				dependents = append(dependents, entry.Name())
			}
			continue
		}
		manifest, err := s.archiveManifest(archivePath, "")
		if err == nil && manifest.Type == "incremental" && manifest.BaseBackup == baseName {
			dependents = append(dependents, entry.Name())
		}
	}
	sort.Strings(dependents)
	return dependents, nil
}

// NewestFullBackup selects the newest full backup by its UTC filename date.
// File modification time breaks ties; encrypted manifests are never opened.
func (s *Service) NewestFullBackup() (string, error) {
	entries, err := os.ReadDir(s.config.BackupDir)
	if err != nil {
		return "", err
	}
	type candidate struct {
		path string
		date time.Time
		mod  time.Time
	}
	var candidates []candidate
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		if !strings.HasSuffix(entry.Name(), ".tar.gz") && !strings.HasSuffix(entry.Name(), ".tar.gz.enc") {
			continue
		}
		date, ok := backupFilenameDate(entry.Name())
		if !ok {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			return "", fmt.Errorf("inspect backup %s: %w", entry.Name(), err)
		}
		candidates = append(candidates, candidate{path: filepath.Join(s.config.BackupDir, entry.Name()), date: date, mod: info.ModTime()})
	}
	if len(candidates) == 0 {
		return "", os.ErrNotExist
	}
	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].date.Equal(candidates[j].date) {
			return candidates[i].mod.After(candidates[j].mod)
		}
		return candidates[i].date.After(candidates[j].date)
	})
	return candidates[0].path, nil
}

// CheckDiskSpace enforces the configured disk threshold and two-times-last-full
// free-space reserve before writing a backup.
func (s *Service) CheckDiskSpace() error {
	total, free, err := filesystemSpace(s.config.BackupDir)
	if err != nil {
		return fmt.Errorf("checking free space for backup directory %s: %w", s.config.BackupDir, err)
	}
	threshold := s.config.DiskThreshold
	if threshold <= 0 || threshold > 100 {
		threshold = 90
	}
	usedPercent := 0.0
	if total > 0 {
		if free < total {
			usedPercent = float64(total-free) * 100 / float64(total)
		}
	}
	var recentSize int64
	if path, err := s.NewestFullBackup(); err == nil {
		if info, statErr := os.Stat(path); statErr == nil {
			recentSize = info.Size()
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("selecting most recent full backup: %w", err)
	}
	required := uint64(0)
	if recentSize > 0 {
		required = uint64(recentSize) * 2
	}
	if free < required || usedPercent > float64(threshold) {
		return fmt.Errorf("backup.skipped_disk_full: free=%d required=%d usage=%.1f%% threshold=%d%%", free, required, usedPercent, threshold)
	}
	return nil
}

func backupFilenameDate(name string) (time.Time, bool) {
	base := strings.TrimSuffix(strings.TrimSuffix(name, ".enc"), ".tar.gz")
	if strings.HasSuffix(base, "-daily") || strings.HasSuffix(base, "-hourly") {
		return time.Time{}, false
	}
	if strings.HasPrefix(base, "backup-") {
		if parsed, err := time.ParseInLocation("20060102-150405", strings.TrimPrefix(base, "backup-"), time.UTC); err == nil {
			return parsed, true
		}
	}
	marker := strings.LastIndex(base, "_backup_")
	if marker < 0 {
		return time.Time{}, false
	}
	datePart := base[marker+len("_backup_"):]
	for _, layout := range []string{"2006-01-02_150405", "2006-01-02"} {
		if parsed, err := time.ParseInLocation(layout, datePart, time.UTC); err == nil {
			return parsed, true
		}
	}
	return time.Time{}, false
}

func (s *Service) archiveManifest(path, password string) (backupManifest, error) {
	tmpDir, err := newTempWorkspace("casspeed-backup-verify-")
	if err != nil {
		return backupManifest{}, err
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()
	archive, err := s.readArchiveFile(path)
	if err != nil {
		return backupManifest{}, err
	}
	if strings.HasSuffix(path, ".enc") {
		archive, err = s.decryptBytesWithPassword(archive, password)
		if err != nil {
			return backupManifest{}, err
		}
	}
	dest := filepath.Join(tmpDir, "contents")
	if err := os.Mkdir(dest, 0700); err != nil {
		return backupManifest{}, err
	}
	if err := s.extractArchiveReader(bytes.NewReader(archive), dest); err != nil {
		return backupManifest{}, err
	}
	if err := verifyManifest(dest); err != nil {
		return backupManifest{}, err
	}
	body, err := os.ReadFile(filepath.Join(dest, "manifest.json"))
	if err != nil {
		return backupManifest{}, err
	}
	var manifest backupManifest
	if err := json.Unmarshal(body, &manifest); err != nil {
		return backupManifest{}, err
	}
	return manifest, nil
}

func readEncryptedBaseName(path string) (baseName string, returnErr error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer func() { returnErr = errors.Join(returnErr, file.Close()) }()
	header := make([]byte, 55)
	if _, err := io.ReadFull(file, header); err != nil {
		return "", fmt.Errorf("reading incremental encryption header: %w", err)
	}
	if string(header[:5]) != "BKUP1" {
		return "", fmt.Errorf("incremental archive is missing its authenticated encryption header")
	}
	baseLength := binary.BigEndian.Uint16(header[53:55])
	if baseLength == 0 || baseLength > 255 {
		return "", fmt.Errorf("incremental encryption header has no valid base name")
	}
	base := make([]byte, baseLength)
	if _, err := io.ReadFull(file, base); err != nil {
		return "", fmt.Errorf("reading incremental base name: %w", err)
	}
	if !utf8.Valid(base) || filepath.Base(string(base)) != string(base) || strings.ContainsAny(string(base), `/\\`) {
		return "", fmt.Errorf("incremental encryption header contains an invalid base name")
	}
	return string(base), nil
}

func (s *Service) readArchiveFile(path string) (archive []byte, returnErr error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { returnErr = errors.Join(returnErr, file.Close()) }()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	limit := s.config.MaxArchiveSize
	if limit <= 0 {
		limit = defaultMaxArchiveSize
	}
	if info.Size() > limit {
		return nil, fmt.Errorf("archive exceeds maximum size of %d bytes", limit)
	}
	archive, err = io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(archive)) > limit {
		return nil, fmt.Errorf("archive exceeds maximum size of %d bytes", limit)
	}
	return archive, nil
}

func newTempWorkspace(prefix string) (string, error) {
	root := os.Getenv("PROJECT_TMP_DIR")
	if root == "" {
		base := os.Getenv("TMPDIR")
		if base == "" {
			home, err := os.UserHomeDir()
			if err != nil {
				return "", fmt.Errorf("resolve home directory for temporary workspace: %w", err)
			}
			base = filepath.Join(home, ".local", "tmp")
		}
		root = filepath.Join(base, "casapps", "casspeed")
	}
	runs := filepath.Join(root, "runs")
	if err := os.MkdirAll(runs, 0700); err != nil {
		return "", err
	}
	return os.MkdirTemp(runs, prefix)
}

func stageSnapshotSource(workspace string, source SnapshotSource) error {
	archivePath := filepath.Clean(filepath.FromSlash(strings.TrimSpace(source.ArchivePath)))
	if source.ArchivePath == "" || !filepath.IsLocal(archivePath) || archivePath == "." || archivePath == "manifest.json" || strings.Contains(source.ArchivePath, "\\") {
		return fmt.Errorf("invalid snapshot archive path %q", source.ArchivePath)
	}
	if source.SourceError != nil {
		return fmt.Errorf("snapshot source %q: %w", source.ArchivePath, source.SourceError)
	}
	if source.Content != nil {
		destination := filepath.Join(workspace, archivePath)
		if err := os.MkdirAll(filepath.Dir(destination), 0700); err != nil {
			return fmt.Errorf("create snapshot directory: %w", err)
		}
		if err := os.WriteFile(destination, source.Content, 0600); err != nil {
			return fmt.Errorf("write snapshot content %q: %w", source.ArchivePath, err)
		}
		return nil
	}
	if strings.TrimSpace(source.SourcePath) == "" {
		return fmt.Errorf("snapshot source %q has no source path", source.ArchivePath)
	}
	info, err := os.Lstat(source.SourcePath)
	if err != nil {
		return fmt.Errorf("inspect snapshot source %s: %w", source.SourcePath, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("snapshot source %s is a symlink", source.SourcePath)
	}
	destination := filepath.Join(workspace, archivePath)
	if source.SQLite {
		if !info.Mode().IsRegular() {
			return fmt.Errorf("SQLite snapshot source %s is not a regular file", source.SourcePath)
		}
		if info.Size() == 0 {
			return fmt.Errorf("SQLite snapshot source %s is empty", source.SourcePath)
		}
		if err := os.MkdirAll(filepath.Dir(destination), 0700); err != nil {
			return fmt.Errorf("create SQLite snapshot directory: %w", err)
		}
		if err := sqliteSnapshot(source.SourcePath, destination); err != nil {
			return fmt.Errorf("snapshot SQLite database %s: %w", source.SourcePath, err)
		}
		return nil
	}
	if info.IsDir() {
		if err := copySnapshotTree(source.SourcePath, destination, source.ExcludePaths); err != nil {
			return err
		}
		if source.SanitizeSecrets {
			return sanitizeBackupConfigSecrets(destination)
		}
		return nil
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("snapshot source %s is not a regular file or directory", source.SourcePath)
	}
	if err := os.MkdirAll(filepath.Dir(destination), 0700); err != nil {
		return fmt.Errorf("create snapshot directory: %w", err)
	}
	if err := copyFile(source.SourcePath, destination); err != nil {
		return err
	}
	if source.SanitizeSecrets {
		if err := sanitizeBackupSecrets(destination); err != nil {
			return err
		}
	}
	return os.Chtimes(destination, info.ModTime(), info.ModTime())
}

func sanitizeBackupConfigSecrets(root string) error {
	return filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return nil
		}
		extension := strings.ToLower(filepath.Ext(entry.Name()))
		if extension != ".yml" && extension != ".yaml" {
			return nil
		}
		return sanitizeBackupSecrets(path)
	})
}

func sanitizeBackupSecrets(path string) error {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read backup secrets: %w", err)
	}
	var values map[string]any
	if err := yaml.Unmarshal(data, &values); err != nil {
		return fmt.Errorf("parse backup secrets: %w", err)
	}
	server, ok := values["server"].(map[string]any)
	if !ok {
		return nil
	}
	server["token"] = ""
	if backup, ok := server["backup"].(map[string]any); ok {
		backup["encryption_password"] = ""
	}
	clean, err := yaml.Marshal(values)
	if err != nil {
		return fmt.Errorf("serialize sanitized backup secrets: %w", err)
	}
	if err := os.WriteFile(path, clean, 0600); err != nil {
		return fmt.Errorf("write sanitized backup secrets: %w", err)
	}
	return nil
}

func copySnapshotTree(sourceRoot, destinationRoot string, excludedPaths []string) error {
	excluded := make(map[string]struct{}, len(excludedPaths))
	for _, path := range excludedPaths {
		clean := filepath.Clean(filepath.FromSlash(path))
		if path == "" || !filepath.IsLocal(clean) || clean == "." || strings.Contains(path, "\\") {
			return fmt.Errorf("invalid excluded snapshot path %q", path)
		}
		excluded[clean] = struct{}{}
	}
	return filepath.WalkDir(sourceRoot, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		relative, err := filepath.Rel(sourceRoot, path)
		if err != nil {
			return err
		}
		if relative == "." {
			return os.MkdirAll(destinationRoot, 0700)
		}
		if _, skip := excluded[relative]; skip {
			if entry.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		destination := filepath.Join(destinationRoot, relative)
		if entry.Type()&os.ModeSymlink != 0 || !info.IsDir() && !info.Mode().IsRegular() {
			return fmt.Errorf("snapshot source contains unsupported file %s", path)
		}
		if info.IsDir() {
			return os.MkdirAll(destination, 0700)
		}
		if err := os.MkdirAll(filepath.Dir(destination), 0700); err != nil {
			return err
		}
		if err := copyFile(path, destination); err != nil {
			return err
		}
		return os.Chtimes(destination, info.ModTime(), info.ModTime())
	})
}

func sqliteSnapshot(sourcePath, destinationPath string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	db, err := sql.Open("sqlite", sourcePath)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	db.SetMaxOpenConns(1)
	if err := checkSQLiteIntegrity(ctx, db); err != nil {
		return fmt.Errorf("source integrity check: %w", err)
	}
	quotedPath := strings.ReplaceAll(destinationPath, "'", "''")
	if _, err := db.ExecContext(ctx, "VACUUM INTO '"+quotedPath+"'"); err != nil {
		return fmt.Errorf("VACUUM INTO failed: %w", err)
	}
	if err := os.Chmod(destinationPath, 0600); err != nil {
		return err
	}
	snapshot, err := sql.Open("sqlite", destinationPath)
	if err != nil {
		return err
	}
	defer func() { _ = snapshot.Close() }()
	return checkSQLiteIntegrity(ctx, snapshot)
}

func checkSQLiteIntegrity(ctx context.Context, db *sql.DB) error {
	rows, err := db.QueryContext(ctx, "PRAGMA integrity_check")
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	count := 0
	for rows.Next() {
		var result string
		if err := rows.Scan(&result); err != nil {
			return err
		}
		count++
		if result != "ok" {
			return fmt.Errorf("SQLite integrity check: %s", result)
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if count == 0 {
		return fmt.Errorf("SQLite integrity check returned no result")
	}
	return nil
}

func copyFile(src, dst string) (returnErr error) {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer func() { returnErr = errors.Join(returnErr, in.Close()) }()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer func() {
		returnErr = errors.Join(returnErr, out.Close())
		if returnErr != nil {
			_ = os.Remove(dst)
		}
	}()
	_, copyErr := io.Copy(out, in)
	return copyErr
}

// extractArchive extracts a tar.gz archive
func (s *Service) extractArchive(srcFile, destDir string) (returnErr error) {
	file, err := os.Open(srcFile)
	if err != nil {
		return err
	}
	defer func() { returnErr = errors.Join(returnErr, file.Close()) }()
	return s.extractArchiveReader(file, destDir)
}

func (s *Service) extractArchiveReader(source io.Reader, destDir string) (returnErr error) {

	gzipReader, err := gzip.NewReader(source)
	if err != nil {
		return err
	}
	defer func() { returnErr = errors.Join(returnErr, gzipReader.Close()) }()

	tarReader := tar.NewReader(gzipReader)
	maxExpanded := s.config.MaxExpandedSize
	if maxExpanded <= 0 {
		maxExpanded = defaultMaxExpandedSize
	}
	maxFiles := s.config.MaxFiles
	if maxFiles <= 0 {
		maxFiles = defaultMaxFiles
	}
	maxPathLength := s.config.MaxPathLength
	if maxPathLength <= 0 {
		maxPathLength = defaultMaxPathLength
	}
	var expandedSize, fileCount int64

	for {
		header, err := tarReader.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		fileCount++
		if fileCount > maxFiles {
			return fmt.Errorf("archive exceeds maximum file count of %d", maxFiles)
		}
		if len(header.Name) > maxPathLength {
			return fmt.Errorf("archive path exceeds maximum length of %d bytes", maxPathLength)
		}
		if header.Size < 0 || header.Size > maxExpanded-expandedSize {
			return fmt.Errorf("archive exceeds maximum expanded size of %d bytes", maxExpanded)
		}
		expandedSize += header.Size
		if !filepath.IsLocal(header.Name) {
			return fmt.Errorf("unsafe archive path: %q", header.Name)
		}
		if header.Typeflag != tar.TypeReg && header.Typeflag != tar.TypeDir {
			return fmt.Errorf("unsupported archive entry type for %q", header.Name)
		}
		if header.Typeflag == tar.TypeDir {
			continue
		}

		path := filepath.Join(destDir, header.Name)

		// Create directory if needed
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			return err
		}

		// Extract file
		mode := os.FileMode(header.Mode)&0100 | 0600
		f, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, mode)
		if err != nil {
			return err
		}

		_, copyErr := io.Copy(f, tarReader)
		if err := errors.Join(copyErr, f.Close()); err != nil {
			return err
		}
	}

	return nil
}

// encryptBytes encrypts an archive using AES-256-GCM.
func (s *Service) encryptBytes(plaintext []byte, destFile string) error {
	key := []byte(s.config.EncryptionKey)
	if len(key) != 32 {
		return fmt.Errorf("encryption key must be 32 bytes")
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return err
	}

	ciphertext := gcm.Seal(nonce, nonce, plaintext, nil)
	return writeExclusive(destFile, ciphertext)
}

// decryptFile decrypts an AES-256-GCM encrypted file
func (s *Service) decryptFile(srcFile, destFile string) error {
	ciphertext, err := os.ReadFile(srcFile)
	if err != nil {
		return err
	}

	plaintext, err := s.decryptBytes(ciphertext)
	if err != nil {
		return err
	}
	return os.WriteFile(destFile, plaintext, 0600)
}

func (s *Service) decryptBytes(ciphertext []byte) ([]byte, error) {
	key := []byte(s.config.EncryptionKey)
	if len(key) != 32 {
		return nil, fmt.Errorf("encryption key must be 32 bytes")
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	nonceSize := gcm.NonceSize()
	if len(ciphertext) < nonceSize {
		return nil, fmt.Errorf("ciphertext too short")
	}

	nonce, ciphertext := ciphertext[:nonceSize], ciphertext[nonceSize:]

	plaintext, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, err
	}
	return plaintext, nil
}

func writeExclusive(path string, contents []byte) (returnErr error) {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer func() {
		returnErr = errors.Join(returnErr, file.Close())
		if returnErr != nil {
			_ = os.Remove(path)
		}
	}()
	_, returnErr = file.Write(contents)
	return returnErr
}

// cleanOldBackups applies the configured retention policy.
func (s *Service) cleanOldBackups() error { return s.PruneBackups() }

// PruneBackups applies mutually exclusive yearly, monthly, weekly, and daily
// retention categories while preserving full backups used by retained deltas.
func (s *Service) PruneBackups() error {
	maxBackups := s.config.MaxBackups
	if maxBackups < 1 {
		maxBackups = 1
	}
	entries, err := os.ReadDir(s.config.BackupDir)
	if err != nil {
		return err
	}
	type backupFile struct {
		path     string
		name     string
		date     time.Time
		mod      time.Time
		category string
	}
	ordered := make([]backupFile, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".tar.gz") && !strings.HasSuffix(entry.Name(), ".tar.gz.enc") {
			continue
		}
		date, ok := backupFilenameDate(entry.Name())
		if !ok {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			return fmt.Errorf("stat backup %s: %w", entry.Name(), err)
		}
		category := "daily"
		if date.Month() == time.January && date.Day() == 1 {
			category = "yearly"
		} else if date.Day() == 1 {
			category = "monthly"
		} else if date.Weekday() == time.Sunday {
			category = "weekly"
		}
		ordered = append(ordered, backupFile{path: filepath.Join(s.config.BackupDir, entry.Name()), name: entry.Name(), date: date, mod: info.ModTime(), category: category})
	}
	if len(ordered) == 0 {
		return s.pruneLegacyBackups(maxBackups)
	}
	sort.Slice(ordered, func(i, j int) bool {
		if ordered[i].date.Equal(ordered[j].date) {
			return ordered[i].mod.After(ordered[j].mod)
		}
		return ordered[i].date.After(ordered[j].date)
	})
	limits := map[string]int{"daily": maxBackups, "weekly": s.config.KeepWeekly, "monthly": s.config.KeepMonthly, "yearly": s.config.KeepYearly}
	counts := make(map[string]int)
	keep := make(map[string]struct{})
	for index, file := range ordered {
		if index >= maxBackups {
			break
		}
		keep[file.path] = struct{}{}
	}
	for _, file := range ordered {
		if _, retained := keep[file.path]; retained {
			continue
		}
		if counts[file.category] < limits[file.category] {
			keep[file.path] = struct{}{}
			counts[file.category]++
		}
	}
	for index := len(ordered) - 1; index >= 0; index-- {
		file := ordered[index]
		if _, retained := keep[file.path]; retained {
			continue
		}
		dependents, err := s.DependentIncrementals(file.path)
		if err != nil {
			return fmt.Errorf("inspect incremental dependencies for %s: %w", file.name, err)
		}
		if len(dependents) != 0 {
			continue
		}
		if err := os.Remove(file.path); err != nil {
			return fmt.Errorf("removing old backup %s: %w", file.name, err)
		}
	}
	return s.pruneSizeCap()
}

func (s *Service) pruneSizeCap() error {
	capBytes, err := s.maxTotalSizeBytes()
	if err != nil {
		return err
	}
	if capBytes <= 0 {
		return nil
	}
	for {
		entries, err := os.ReadDir(s.config.BackupDir)
		if err != nil {
			return err
		}
		type sizedBackup struct {
			path string
			name string
			size int64
			mod  time.Time
		}
		var files []sizedBackup
		var total int64
		for _, entry := range entries {
			if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".tar.gz") && !strings.HasSuffix(entry.Name(), ".tar.gz.enc") || !s.isApplicationBackupName(entry.Name()) {
				continue
			}
			info, err := entry.Info()
			if err != nil {
				return fmt.Errorf("stat backup %s: %w", entry.Name(), err)
			}
			files = append(files, sizedBackup{path: filepath.Join(s.config.BackupDir, entry.Name()), name: entry.Name(), size: info.Size(), mod: info.ModTime()})
			total += info.Size()
		}
		if total <= capBytes {
			return nil
		}
		sort.Slice(files, func(i, j int) bool { return files[i].mod.Before(files[j].mod) })
		deleted := false
		for _, file := range files {
			dependents, err := s.DependentIncrementals(file.path)
			if err != nil {
				return fmt.Errorf("inspect incremental dependencies for %s: %w", file.name, err)
			}
			if len(dependents) != 0 {
				continue
			}
			if err := os.Remove(file.path); err != nil {
				return fmt.Errorf("removing backup %s to enforce size cap: %w", file.name, err)
			}
			deleted = true
			break
		}
		if !deleted {
			return nil
		}
	}
}

func (s *Service) maxTotalSizeBytes() (int64, error) {
	if s.config.MaxTotalSizeBytes > 0 {
		return s.config.MaxTotalSizeBytes, nil
	}
	value := strings.TrimSpace(strings.ToLower(s.config.MaxTotalSize))
	if value == "" || value == "0" || value == "off" || value == "disabled" || value == "false" || value == "no" || value == "none" {
		return 0, nil
	}
	if strings.HasSuffix(value, "%") {
		percentage, err := strconv.ParseFloat(strings.TrimSuffix(value, "%"), 64)
		if err != nil || percentage <= 0 || percentage > 100 {
			return 0, fmt.Errorf("invalid backup size cap %q", value)
		}
		total, _, err := filesystemSpace(s.config.BackupDir)
		if err != nil {
			return 0, fmt.Errorf("resolve backup size cap: %w", err)
		}
		return int64(float64(total) * percentage / 100), nil
	}
	unit := int64(1)
	for suffix, multiplier := range map[string]int64{"tb": 1 << 40, "tib": 1 << 40, "t": 1 << 40, "gb": 1 << 30, "gib": 1 << 30, "g": 1 << 30, "mb": 1 << 20, "mib": 1 << 20, "m": 1 << 20, "kb": 1 << 10, "kib": 1 << 10, "k": 1 << 10, "b": 1} {
		if strings.HasSuffix(value, suffix) {
			unit = multiplier
			value = strings.TrimSuffix(value, suffix)
			break
		}
	}
	amount, err := strconv.ParseFloat(value, 64)
	if err != nil || amount < 0 || amount*float64(unit) > float64(int64(^uint64(0)>>1)) {
		return 0, fmt.Errorf("invalid backup size cap %q", s.config.MaxTotalSize)
	}
	return int64(amount * float64(unit)), nil
}

func (s *Service) isApplicationBackupName(name string) bool {
	if _, ok := backupFilenameDate(name); ok {
		return true
	}
	if s.config.ProjectName == "" {
		return false
	}
	return name == s.config.ProjectName+"-daily.tar.gz" || name == s.config.ProjectName+"-daily.tar.gz.enc" ||
		name == s.config.ProjectName+"-hourly.tar.gz" || name == s.config.ProjectName+"-hourly.tar.gz.enc"
}

func (s *Service) pruneLegacyBackups(maxBackups int) error {
	files, err := filepath.Glob(filepath.Join(s.config.BackupDir, "backup-*.tar.gz.enc"))
	if err != nil || len(files) == 0 {
		return err
	}
	type fileInfo struct {
		path string
		mod  time.Time
	}
	ordered := make([]fileInfo, 0, len(files))
	for _, path := range files {
		info, err := os.Stat(path)
		if err != nil {
			return fmt.Errorf("stat backup %s: %w", filepath.Base(path), err)
		}
		ordered = append(ordered, fileInfo{path: path, mod: info.ModTime()})
	}
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].mod.Before(ordered[j].mod) })
	toDelete := len(ordered) - maxBackups
	for _, file := range ordered {
		if toDelete <= 0 {
			break
		}
		dependents, err := s.DependentIncrementals(file.path)
		if err != nil {
			return fmt.Errorf("inspect incremental dependencies for %s: %w", filepath.Base(file.path), err)
		}
		if len(dependents) != 0 {
			continue
		}
		if err := os.Remove(file.path); err != nil {
			return fmt.Errorf("removing old backup %s: %w", filepath.Base(file.path), err)
		}
		toDelete--
	}
	return nil
}
