package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/casapps/casspeed/src/backup"
	"github.com/casapps/casspeed/src/config"
	"github.com/casapps/casspeed/src/scheduler"
	"github.com/casapps/casspeed/src/server/store"
	"github.com/go-chi/chi/v5"
)

type adminBackupFile struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Size      int64     `json:"size"`
	CreatedAt time.Time `json:"created_at"`
}

type adminBackupSettings struct {
	Backup struct {
		Enabled       bool   `json:"enabled"`
		HourlyEnabled bool   `json:"hourly_enabled"`
		Schedule      string `json:"schedule"`
		Retention     struct {
			MaxBackups   int    `json:"max_backups"`
			KeepWeekly   int    `json:"keep_weekly"`
			KeepMonthly  int    `json:"keep_monthly"`
			KeepYearly   int    `json:"keep_yearly"`
			MaxTotalSize string `json:"max_total_size"`
		} `json:"retention"`
		Encryption struct {
			Enabled bool `json:"enabled"`
		} `json:"encryption"`
	} `json:"backup"`
}

func (s *Server) adminBackupDirectory() string {
	if s.Config != nil && s.Config.Runtime.BackupDir != "" {
		return s.Config.Runtime.BackupDir
	}
	return filepath.Join(filepath.Dir(s.ConfigPath), "backups")
}

func (s *Server) adminBackupService(backupTypes ...string) *backup.Service {
	backupType := "auto"
	if len(backupTypes) > 0 && (backupTypes[0] == "manual" || backupTypes[0] == "pre_update") {
		backupType = backupTypes[0]
	}
	maxArchiveSize, _ := config.ParseRestoreSize(s.Config.Server.Restore.MaxArchiveSize)
	maxExpandedSize, _ := config.ParseRestoreSize(s.Config.Server.Restore.MaxExpandedSize)
	retention := s.Config.Server.Backup.Retention
	return backup.NewService(&backup.Config{
		Enabled: true, BackupDir: s.adminBackupDirectory(), MaxBackups: retention.MaxBackups,
		KeepWeekly: retention.KeepWeekly, KeepMonthly: retention.KeepMonthly, KeepYearly: retention.KeepYearly,
		MaxTotalSize: retention.MaxTotalSize, ProjectName: "casspeed", AppVersion: s.version,
		DatabaseDriver: config.NormalizeDatabaseDriver(s.Config.Server.Database.Driver),
		EncryptionKey:  string(s.currentEncryptionKey()), EncryptionPassword: s.Config.Server.Backup.Encryption.Password,
		PasswordUnreadable: s.Config.Server.Backup.Encryption.PasswordUnreadable, OptionalEncryption: true,
		DiskThreshold:  s.Config.Server.Maintenance.Cleanup.DiskThreshold,
		MaxArchiveSize: maxArchiveSize, MaxExpandedSize: maxExpandedSize,
		MaxFiles: s.Config.Server.Restore.MaxFiles, MaxPathLength: s.Config.Server.Restore.MaxPathLength,
		OnComplete: func(filename string, size int64) {
			if err := s.saveBackupMetadata(filename, backupType); err != nil && s.Logger != nil && s.Logger.Error != nil {
				s.Logger.Error.Printf("backup.metadata_save_failed filename=%q size=%d error=%q", filepath.Base(filename), size, err.Error())
			}
			if s.Logger != nil && backupType == "auto" {
				s.Logger.AuditLog("backup.created", map[string]interface{}{"source": "scheduler", "filename": filepath.Base(filename), "size": size, "encrypted": strings.HasSuffix(filename, ".enc"), "verified": true, "created_by": "system"})
			}
			_ = s.NotifyAdminEvent(context.Background(), "backup_complete", "success", "Backup completed", fmt.Sprintf("Backup %s completed (%d bytes).", filepath.Base(filename), size), "/server/"+configuredAdminPath(s.Config)+"/backup")
		},
		OnFailure: func(failure error) {
			if s.Logger != nil && backupType == "auto" {
				s.Logger.AuditLog("backup.failed", map[string]interface{}{"source": "scheduler", "error": failure.Error()})
			}
			_ = s.NotifyAdminEvent(context.Background(), "backup_failed", "error", "Backup failed", "A backup could not be completed. Review the server logs for details.", "/server/"+configuredAdminPath(s.Config)+"/backup")
		},
	})
}

func (s *Server) adminBackupSources() []backup.SnapshotSource {
	dbDir := s.Config.Runtime.DBDir
	if dbDir == "" {
		dbDir = filepath.Join(s.DataDir, "db")
	}
	sources := []backup.SnapshotSource{
		{ArchivePath: "config", SourcePath: filepath.Dir(s.ConfigPath), SanitizeSecrets: true},
		{ArchivePath: "data", SourcePath: s.DataDir, ExcludePaths: []string{"db"}},
	}
	secretsSource := backup.SnapshotSource{ArchivePath: "app_secrets.json"}
	if appSecrets, ok := s.Store.(interface {
		ListAppSecrets(context.Context) ([]store.AppSecret, error)
	}); ok {
		secrets, err := appSecrets.ListAppSecrets(context.Background())
		if err != nil {
			secretsSource.SourceError = fmt.Errorf("export application secrets: %w", err)
		} else if secretsSource.Content, err = json.Marshal(secrets); err != nil {
			secretsSource.SourceError = fmt.Errorf("encode application secrets: %w", err)
		}
	} else {
		secretsSource.SourceError = errors.New("application secret backup is unavailable")
	}
	sources = append(sources, secretsSource)
	for _, name := range []string{"users.db", "server.db", "speedtest.db"} {
		path := filepath.Join(dbDir, name)
		if info, err := os.Stat(path); err == nil && info.Mode().IsRegular() {
			archiveName := name
			if name == "speedtest.db" {
				archiveName = "speedtest.db.legacy"
			}
			sources = append(sources, backup.SnapshotSource{ArchivePath: "db/" + archiveName, SourcePath: path, SQLite: true})
		}
	}
	return sources
}

func (s *Server) adminBackupList() ([]adminBackupFile, error) {
	dir := s.adminBackupDirectory()
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return []adminBackupFile{}, nil
	}
	if err != nil {
		return nil, err
	}
	files := make([]adminBackupFile, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || !validAdminBackupID(entry.Name()) {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			return nil, err
		}
		files = append(files, adminBackupFile{ID: entry.Name(), Name: entry.Name(), Size: info.Size(), CreatedAt: info.ModTime().UTC()})
	}
	sort.Slice(files, func(i, j int) bool { return files[i].CreatedAt.After(files[j].CreatedAt) })
	return files, nil
}

func (s *Server) handleAdminBackups(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		files, err := s.adminBackupList()
		if err != nil {
			writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
			return
		}
		writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "backups": files})
	case http.MethodPost:
		if len(s.currentEncryptionKey()) != 32 {
			writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusServiceUnavailable)})
			return
		}
		var input struct {
			Password string `json:"password"`
		}
		if r.Body != nil && r.Body != http.NoBody {
			if err := decodeAdminBackupJSON(w, r, &input); err != nil || len(input.Password) > 1024 {
				writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
				return
			}
		}
		service := s.adminBackupService("manual")
		var path string
		var err error
		if input.Password == "" {
			path, err = service.CreateSnapshotWithTimestamp(s.adminBackupSources(), time.Now().UTC())
		} else {
			path, err = service.CreateSnapshotWithPassword(s.adminBackupSources(), time.Now().UTC(), input.Password)
		}
		if err != nil {
			writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
			return
		}
		s.auditAdminBackup(r, "created", filepath.Base(path))
		info, err := os.Stat(path)
		if err != nil {
			writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
			return
		}
		writeUserJSON(w, http.StatusCreated, map[string]any{"ok": true, "backup": adminBackupFile{ID: filepath.Base(path), Name: filepath.Base(path), Size: info.Size(), CreatedAt: info.ModTime().UTC()}})
	default:
		writeUserJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusMethodNotAllowed)})
	}
}

func (s *Server) handleAdminBackup(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !validAdminBackupID(id) {
		writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
		return
	}
	path := filepath.Join(s.adminBackupDirectory(), id)
	info, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		writeUserJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusNotFound)})
		return
	}
	if err != nil || !info.Mode().IsRegular() {
		writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
		return
	}
	switch r.Method {
	case http.MethodGet:
		writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "backup": adminBackupFile{ID: id, Name: id, Size: info.Size(), CreatedAt: info.ModTime().UTC()}})
	case http.MethodDelete:
		dependents, err := s.adminBackupService().DependentIncrementals(path)
		if err != nil {
			writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
			return
		}
		if len(dependents) > 0 {
			if s.Logger != nil {
				s.Logger.AuditLog("backup.delete_rejected", map[string]interface{}{"source": "api", "actor_id": adminBackupActorID(r), "target_type": "backup", "target_id": id, "dependents": dependents, "ip": resolveClientIP(r, trustedProxyConfig(r)), "reason": "base_in_use"})
			}
			writeUserJSON(w, http.StatusConflict, map[string]any{"ok": false, "error": "BACKUP_BASE_IN_USE", "message": localizedHTTPMessage(r, http.StatusConflict), "dependents": dependents})
			return
		}
		if err := os.Remove(path); err != nil {
			writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
			return
		}
		if err := s.removeBackupMetadata(id); err != nil && s.Logger != nil && s.Logger.Error != nil {
			s.Logger.Error.Printf("backup.metadata_delete_failed filename=%q error=%q", id, err.Error())
		}
		s.auditAdminBackup(r, "deleted", id)
		writeUserJSON(w, http.StatusOK, map[string]any{"ok": true})
	default:
		writeUserJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusMethodNotAllowed)})
	}
}

func (s *Server) handleAdminBackupDownload(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !validAdminBackupID(id) {
		s.recordFileAccessAnomaly(r, adminBackupActorID(r), id)
		writeLocalizedHTTPError(w, r, http.StatusBadRequest)
		return
	}
	path := filepath.Join(s.adminBackupDirectory(), id)
	info, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		s.recordFileAccessAnomaly(r, adminBackupActorID(r), id)
		http.NotFound(w, r)
		return
	}
	if err != nil || !info.Mode().IsRegular() {
		writeLocalizedHTTPError(w, r, http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="`+id+`"`)
	http.ServeFile(w, r, path)
}

func (s *Server) handleAdminBackupRestore(w http.ResponseWriter, r *http.Request) {
	var input struct {
		BackupFile              string `json:"backup_file"`
		Password                string `json:"password"`
		ScheduledBackupPassword string `json:"scheduled_backup_password"`
		Confirm                 string `json:"confirm"`
	}
	if err := decodeAdminBackupJSON(w, r, &input); err != nil || input.BackupFile != "" && !validAdminBackupID(input.BackupFile) {
		writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
		return
	}
	if input.Confirm != "RESTORE" {
		writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "VALIDATION_FAILED", "message": localizedHTTPMessage(r, http.StatusBadRequest)})
		return
	}
	if !s.restoreInProgress.CompareAndSwap(false, true) {
		writeUserJSON(w, http.StatusConflict, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusConflict)})
		return
	}
	accepted := false
	defer func() {
		if !accepted {
			s.restoreInProgress.Store(false)
		}
	}()
	path := ""
	var err error
	if input.BackupFile == "" {
		path, err = s.adminBackupService().NewestFullBackup()
	} else {
		path = filepath.Join(s.adminBackupDirectory(), input.BackupFile)
	}
	if err != nil {
		writeUserJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusNotFound)})
		return
	}
	if info, err := os.Stat(path); err != nil || !info.Mode().IsRegular() {
		writeUserJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusNotFound)})
		return
	}
	if len(s.currentEncryptionKey()) != 32 {
		writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusServiceUnavailable)})
		return
	}
	encrypted := strings.HasSuffix(path, ".enc")
	if encrypted && (input.Password == "" || input.ScheduledBackupPassword == "") {
		code := "VALIDATION_FAILED"
		message := "archive password is required"
		if input.Password != "" {
			code = "SCHEDULED_BACKUP_PASSWORD_REQUIRED"
			message = "scheduled backup password is required"
		}
		writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": code, "message": message})
		return
	}
	if err := s.adminBackupService().VerifyBackup(path, input.Password); err != nil {
		writeUserJSON(w, http.StatusUnprocessableEntity, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusUnprocessableEntity)})
		return
	}
	sourceDatabaseDriver, err := s.adminBackupService().ReadBackupDatabaseDriver(path, input.Password)
	if err != nil {
		writeUserJSON(w, http.StatusUnprocessableEntity, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusUnprocessableEntity)})
		return
	}
	backupID := input.BackupFile
	actorID, clientIP := adminBackupAuditContext(r)
	accepted = true
	s.restartStarted.Store(true)
	writeUserJSON(w, http.StatusAccepted, map[string]any{"ok": true, "status": "restoring"})
	go s.runAdminBackupRestore(path, backupID, actorID, clientIP, input.Password, input.ScheduledBackupPassword, encrypted, sourceDatabaseDriver)
}

func (s *Server) runAdminBackupRestore(path, backupID, actorID, clientIP, archivePassword, scheduledPassword string, encrypted bool, sourceDatabaseDriver string) {
	if s.restartDone != nil {
		defer close(s.restartDone)
	}
	time.Sleep(250 * time.Millisecond)
	if s.Scheduler != nil {
		s.Scheduler.Stop()
	}
	shutdown := s.shutdownServer
	if shutdown == nil {
		shutdown = s.Shutdown
	}
	if err := shutdown(); err != nil {
		s.logBackupRestoreFailure("server shutdown failed")
		return
	}
	previousPassword := s.Config.Server.Backup.Encryption.Password
	if encrypted {
		if err := config.SaveBackupEncryptionPassword(filepath.Join(filepath.Dir(s.ConfigPath), "secrets.yml"), s.currentEncryptionKey(), scheduledPassword); err != nil {
			s.logBackupRestoreFailure("saving scheduled backup password failed")
			s.restartAfterBackupRestore()
			return
		}
	}
	installedRemoteSecrets, err := s.restoreBackupAppSecrets(path, archivePassword)
	if err != nil {
		s.logBackupRestoreFailure("restoring application secrets failed")
		s.restartAfterBackupRestore()
		return
	}
	var preservedRemotePGP map[string]backupRestoreFile
	var skippedRemotePGP map[string][]byte
	keptLiveRemoteSecrets := config.NormalizeDatabaseDriver(s.Config.Server.Database.Driver) != "sqlite" && !installedRemoteSecrets
	if keptLiveRemoteSecrets {
		preservedRemotePGP, skippedRemotePGP, err = s.captureRemotePGPRestoreFiles(path, archivePassword)
		if err != nil {
			s.logBackupRestoreFailure("staging skipped remote PGP files failed")
			s.restartAfterBackupRestore()
			return
		}
	}
	dbDir := s.Config.Runtime.DBDir
	if dbDir == "" {
		dbDir = filepath.Join(s.DataDir, "db")
	}
	destinations := map[string]string{
		"config": filepath.Dir(s.ConfigPath),
		"data":   s.DataDir,
		"db":     dbDir,
	}
	if err := s.adminBackupService().RestoreBackupToPaths(path, archivePassword, destinations); err != nil {
		if encrypted {
			_ = config.SaveBackupEncryptionPassword(filepath.Join(filepath.Dir(s.ConfigPath), "secrets.yml"), s.currentEncryptionKey(), previousPassword)
		}
		s.logBackupRestoreFailure("restore failed")
		s.restartAfterBackupRestore()
		return
	}
	if keptLiveRemoteSecrets {
		report, err := s.finishRemotePGPRestore(preservedRemotePGP, skippedRemotePGP)
		if err != nil {
			s.logBackupRestoreFailure("installing skipped remote PGP files failed")
			s.restartAfterBackupRestore()
			return
		}
		if err := s.markRestoreRecoveryPending(context.Background()); err != nil {
			s.logBackupRestoreFailure("marking primary administrator restore verification failed")
			s.restartAfterBackupRestore()
			return
		}
		s.auditAdminBackupRestoreEvent(backupID, actorID, clientIP, report)
		s.restartAfterBackupRestore()
		return
	}
	if sourceDatabaseDriver == "sqlite" {
		if seeder, ok := s.Store.(store.RemoteRestoreSeeder); ok {
			serverPath := filepath.Join(dbDir, "server.db")
			userPath := filepath.Join(dbDir, "users.db")
			if _, err := seeder.SeedFromSQLiteSnapshots(context.Background(), serverPath, userPath); err != nil {
				s.logBackupRestoreFailure("seeding restored SQLite snapshots into an empty remote database failed")
				s.restartAfterBackupRestore()
				return
			}
		}
	}
	if installedRemoteSecrets {
		stateStore, ok := s.Store.(store.ClusterStateStore)
		if !ok {
			s.logBackupRestoreFailure("resetting cluster keyserver state is unavailable")
			s.restartAfterBackupRestore()
			return
		}
		if err := deleteClusterKeyserverState(context.Background(), stateStore); err != nil {
			s.logBackupRestoreFailure("resetting cluster keyserver state failed")
			s.restartAfterBackupRestore()
			return
		}
	}
	if encrypted {
		restoredSecrets, err := config.LoadOrCreateSecrets(filepath.Join(filepath.Dir(s.ConfigPath), "secrets.yml"))
		if err != nil || restoredSecrets.SecretsUnreadable {
			s.logBackupRestoreFailure("reading restored backup secrets failed")
			s.restartAfterBackupRestore()
			return
		}
		if err := config.SaveBackupEncryptionPassword(filepath.Join(filepath.Dir(s.ConfigPath), "secrets.yml"), restoredSecrets.EncryptionKey, scheduledPassword); err != nil {
			s.logBackupRestoreFailure("saving restored scheduled backup password failed")
			s.restartAfterBackupRestore()
			return
		}
		s.Config.Server.Backup.Encryption.Password = scheduledPassword
		s.Config.Server.Backup.Encryption.PasswordUnreadable = false
	}
	if err := s.markRestoreRecoveryPending(context.Background()); err != nil {
		s.logBackupRestoreFailure("marking primary administrator restore verification failed")
		s.restartAfterBackupRestore()
		return
	}
	s.auditAdminBackupEvent("restored", backupID, actorID, clientIP)
	s.restartAfterBackupRestore()
}

type backupRestoreFile struct {
	data []byte
	mode os.FileMode
}

type backupRestoreReport struct {
	directory string
	files     []string
}

func (s *Server) captureRemotePGPRestoreFiles(path, password string) (map[string]backupRestoreFile, map[string][]byte, error) {
	configDirectory := filepath.Join(filepath.Dir(s.ConfigPath), "security")
	preserved := make(map[string]backupRestoreFile)
	for _, name := range []string{"pgp.priv.asc.enc", "pgp.pub.asc", "keyservers.state"} {
		filePath := filepath.Join(configDirectory, name)
		info, err := os.Lstat(filePath)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			return nil, nil, fmt.Errorf("live remote key file %s is not a regular file", name)
		}
		data, err := os.ReadFile(filePath)
		if err != nil {
			return nil, nil, fmt.Errorf("read live remote key file %s: %w", name, err)
		}
		preserved[name] = backupRestoreFile{data: data, mode: info.Mode().Perm()}
	}
	skipped := make(map[string][]byte)
	service := s.adminBackupService()
	for _, name := range []string{"pgp.priv.asc.enc", "pgp.pub.asc"} {
		content, err := service.ReadBackupContent(path, password, "config/security/"+name)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, nil, fmt.Errorf("read archived PGP file %s: %w", name, err)
		}
		skipped[name] = content
	}
	return preserved, skipped, nil
}

func (s *Server) finishRemotePGPRestore(preserved map[string]backupRestoreFile, skipped map[string][]byte) (backupRestoreReport, error) {
	configDirectory := filepath.Join(filepath.Dir(s.ConfigPath), "security")
	if err := os.MkdirAll(configDirectory, 0700); err != nil {
		return backupRestoreReport{}, fmt.Errorf("create security key directory: %w", err)
	}
	for _, name := range []string{"pgp.priv.asc.enc", "pgp.pub.asc", "keyservers.state"} {
		filePath := filepath.Join(configDirectory, name)
		if file, ok := preserved[name]; ok {
			if err := writePrivateFile(filePath, file.data); err != nil {
				return backupRestoreReport{}, fmt.Errorf("restore live remote key file %s: %w", name, err)
			}
			if err := os.Chmod(filePath, file.mode); err != nil {
				return backupRestoreReport{}, fmt.Errorf("restore live remote key file mode %s: %w", name, err)
			}
			continue
		}
		if err := os.Remove(filePath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return backupRestoreReport{}, fmt.Errorf("remove archived PGP file %s: %w", name, err)
		}
	}
	if len(skipped) == 0 {
		return backupRestoreReport{}, nil
	}
	stamp := time.Now().UTC().Format("20060102T150405.000000000Z")
	relative := filepath.Join("restore-skipped", stamp)
	directory := filepath.Join(s.DataDir, relative)
	if err := os.MkdirAll(filepath.Dir(directory), 0700); err != nil {
		return backupRestoreReport{}, fmt.Errorf("create skipped PGP parent directory: %w", err)
	}
	if err := os.Mkdir(directory, 0700); err != nil {
		return backupRestoreReport{}, fmt.Errorf("create skipped PGP directory: %w", err)
	}
	if err := os.Chmod(directory, 0700); err != nil {
		return backupRestoreReport{}, fmt.Errorf("secure skipped PGP directory: %w", err)
	}
	report := backupRestoreReport{directory: filepath.ToSlash(relative)}
	for _, name := range []string{"pgp.priv.asc.enc", "pgp.pub.asc"} {
		data, ok := skipped[name]
		if !ok {
			continue
		}
		if err := writePrivateFile(filepath.Join(directory, name), data); err != nil {
			return backupRestoreReport{}, fmt.Errorf("save skipped PGP file %s: %w", name, err)
		}
		report.files = append(report.files, "config/security/"+name)
	}
	return report, nil
}

func (s *Server) auditAdminBackupRestoreEvent(id, actorID, clientIP string, report backupRestoreReport) {
	if s.Logger == nil {
		return
	}
	fields := map[string]interface{}{"source": "api", "actor_id": actorID, "target_type": "backup", "target_id": id, "ip": clientIP}
	if report.directory != "" {
		fields["restore_skipped_dir"] = report.directory
	}
	if len(report.files) > 0 {
		fields["skipped_pgp_files"] = report.files
	}
	s.Logger.AuditLog("backup.restored", fields)
}

func (s *Server) restoreBackupAppSecrets(path, password string) (bool, error) {
	content, err := s.adminBackupService().ReadBackupContent(path, password, "app_secrets.json")
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	var secrets []store.AppSecret
	if err := json.Unmarshal(content, &secrets); err != nil {
		return false, fmt.Errorf("decode backup application secrets: %w", err)
	}
	backupStore, ok := s.Store.(interface {
		RestoreAppSecrets(context.Context, []store.AppSecret, bool) (bool, error)
	})
	if !ok {
		return false, errors.New("application secret restore is unavailable")
	}
	replace := config.NormalizeDatabaseDriver(s.Config.Server.Database.Driver) == "sqlite"
	installed, err := backupStore.RestoreAppSecrets(context.Background(), secrets, replace)
	if err != nil {
		return false, fmt.Errorf("install backup application secrets: %w", err)
	}
	shared, ok := s.Store.(store.SharedClusterNodeStore)
	return installed && !replace && ok && shared.IsSharedClusterStore(), nil
}

func (s *Server) restartAfterBackupRestore() {
	restart := s.restartProcess
	if restart == nil {
		restart = restartSelf
	}
	if err := restart(); err != nil {
		s.logBackupRestoreFailure("server restart failed")
	}
}

func (s *Server) logBackupRestoreFailure(message string) {
	if s.Logger != nil && s.Logger.Error != nil {
		s.Logger.Error.Printf("backup restore %s", message)
	}
}

func (s *Server) handleAdminBackupTest(w http.ResponseWriter, r *http.Request) {
	var input struct {
		BackupFile string `json:"backup_file"`
		Password   string `json:"password"`
	}
	if err := decodeAdminBackupJSON(w, r, &input); err != nil {
		return
	}
	if len(s.currentEncryptionKey()) != 32 {
		writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusServiceUnavailable)})
		return
	}
	if input.BackupFile != "" {
		if validAdminBackupID(input.BackupFile) {
			input.BackupFile = filepath.Join(s.adminBackupDirectory(), input.BackupFile)
		} else {
			path, pathErr := filepath.Abs(input.BackupFile)
			root, rootErr := filepath.Abs(s.adminBackupDirectory())
			if pathErr != nil || rootErr != nil || filepath.Dir(path) != root || !validAdminBackupID(filepath.Base(path)) {
				writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
				return
			}
			input.BackupFile = path
		}
	}
	paths, err := s.adminBackupTestPaths(input.BackupFile)
	if err != nil {
		writeUserJSON(w, http.StatusNotFound, map[string]any{"ok": false, "valid": false, "error": localizedHTTPMessage(r, http.StatusNotFound)})
		return
	}
	type result struct {
		BackupFile string `json:"backup_file"`
		Valid      bool   `json:"valid"`
		Error      string `json:"error,omitempty"`
	}
	results := make([]result, 0, len(paths))
	valid := true
	service := s.adminBackupService()
	for _, path := range paths {
		item := result{BackupFile: filepath.Base(path)}
		if err := service.VerifyBackup(path, input.Password); err != nil {
			valid = false
			item.Error = "backup verification failed"
			if strings.HasSuffix(path, ".enc") && (strings.Contains(err.Error(), "password is incorrect") || strings.Contains(err.Error(), "backup authentication failed")) {
				item.Error = "password_mismatch"
			}
		} else {
			item.Valid = true
		}
		results = append(results, item)
	}
	status := http.StatusOK
	if !valid {
		status = http.StatusUnprocessableEntity
	}
	writeUserJSON(w, status, map[string]any{"ok": valid, "valid": valid, "results": results})
}

func (s *Server) adminBackupTestPaths(backupFile string) ([]string, error) {
	root, err := filepath.Abs(s.adminBackupDirectory())
	if err != nil {
		return nil, err
	}
	if backupFile != "" {
		if validAdminBackupID(backupFile) {
			backupFile = filepath.Join(root, backupFile)
		}
		path, err := filepath.Abs(backupFile)
		if err != nil || filepath.Dir(path) != root || !validAdminBackupID(filepath.Base(path)) {
			return nil, errors.New("backup file must be in the backup directory")
		}
		return []string{path}, nil
	}
	full, err := s.adminBackupService().NewestFullBackup()
	if err != nil {
		return nil, err
	}
	paths := []string{full}
	for _, name := range []string{"casspeed-daily.tar.gz", "casspeed-daily.tar.gz.enc", "casspeed-hourly.tar.gz", "casspeed-hourly.tar.gz.enc"} {
		path := filepath.Join(root, name)
		if info, err := os.Stat(path); err == nil && info.Mode().IsRegular() {
			paths = append(paths, path)
		}
	}
	return paths, nil
}

func (s *Server) handleAdminBackupSettings(w http.ResponseWriter, r *http.Request) {
	s.configMu.RLock()
	retention := s.Config.Server.Backup.Retention
	daily := s.Config.Server.Scheduler.Tasks["backup_daily"]
	hourly := s.Config.Server.Scheduler.Tasks["backup_hourly"]
	settings := adminBackupSettings{}
	settings.Backup.Enabled = daily.Enabled
	settings.Backup.HourlyEnabled = hourly.Enabled
	settings.Backup.Schedule = daily.Schedule
	settings.Backup.Retention.MaxBackups = retention.MaxBackups
	settings.Backup.Retention.KeepWeekly = retention.KeepWeekly
	settings.Backup.Retention.KeepMonthly = retention.KeepMonthly
	settings.Backup.Retention.KeepYearly = retention.KeepYearly
	settings.Backup.Retention.MaxTotalSize = retention.MaxTotalSize
	settings.Backup.Encryption.Enabled = s.Config.Server.Backup.Encryption.Password != "" || s.Config.Server.Backup.Encryption.PasswordUnreadable
	s.configMu.RUnlock()
	if r.Method == http.MethodGet {
		writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "settings": settings})
		return
	}
	var input map[string]json.RawMessage
	if err := decodeAdminBackupJSON(w, r, &input); err != nil || len(input) == 0 {
		writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
		return
	}
	backupFields, ok := rawObject(input["backup"])
	if !ok || len(input) != 1 {
		writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
		return
	}
	for key, raw := range backupFields {
		switch key {
		case "enabled", "hourly_enabled":
			var value bool
			if json.Unmarshal(raw, &value) != nil {
				writeUserJSON(w, http.StatusUnprocessableEntity, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusUnprocessableEntity)})
				return
			}
			if key == "enabled" {
				settings.Backup.Enabled = value
			} else {
				settings.Backup.HourlyEnabled = value
			}
		case "schedule":
			var value string
			if json.Unmarshal(raw, &value) != nil || !validBackupSchedule(value) {
				writeUserJSON(w, http.StatusUnprocessableEntity, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusUnprocessableEntity)})
				return
			}
			settings.Backup.Schedule = strings.TrimSpace(value)
		case "retention":
			retentionFields, valid := rawObject(raw)
			if !valid {
				writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
				return
			}
			for key := range retentionFields {
				if key != "max_backups" && key != "keep_weekly" && key != "keep_monthly" && key != "keep_yearly" && key != "max_total_size" {
					writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
					return
				}
			}
			if !applyBackupRetentionFields(&settings, retentionFields) {
				writeUserJSON(w, http.StatusUnprocessableEntity, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusUnprocessableEntity)})
				return
			}
		case "encryption":
			encryptionFields, valid := rawObject(raw)
			if !valid || len(encryptionFields) != 1 {
				writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
				return
			}
			if _, exists := encryptionFields["enabled"]; exists {
				writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "backup.encryption.enabled is read-only"})
				return
			}
			writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
			return
		default:
			writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
			return
		}
	}
	if err := s.saveAdminBackupSettings(settings); err != nil {
		writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
		return
	}
	s.auditAdminBackup(r, "settings_updated", "")
	writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "settings": settings})
}

func rawObject(raw json.RawMessage) (map[string]json.RawMessage, bool) {
	var value map[string]json.RawMessage
	if len(raw) == 0 || json.Unmarshal(raw, &value) != nil || value == nil {
		return nil, false
	}
	return value, true
}

func applyBackupRetentionFields(settings *adminBackupSettings, fields map[string]json.RawMessage) bool {
	for key, raw := range fields {
		if key == "max_total_size" {
			var value string
			if json.Unmarshal(raw, &value) != nil || strings.TrimSpace(value) == "" || len(value) > 32 || !validBackupTotalSize(value) {
				return false
			}
			settings.Backup.Retention.MaxTotalSize = strings.TrimSpace(value)
			continue
		}
		var value int
		if json.Unmarshal(raw, &value) != nil {
			return false
		}
		max := 0
		switch key {
		case "max_backups":
			max = 365
		case "keep_weekly":
			max = 52
		case "keep_monthly":
			max = 12
		case "keep_yearly":
			max = 10
		default:
			return false
		}
		if value < 0 || value > max || key == "max_backups" && value < 1 {
			return false
		}
		switch key {
		case "max_backups":
			settings.Backup.Retention.MaxBackups = value
		case "keep_weekly":
			settings.Backup.Retention.KeepWeekly = value
		case "keep_monthly":
			settings.Backup.Retention.KeepMonthly = value
		case "keep_yearly":
			settings.Backup.Retention.KeepYearly = value
		}
	}
	return true
}

func validBackupTotalSize(value string) bool {
	value = strings.TrimSpace(value)
	if value == "0" {
		return true
	}
	if strings.HasSuffix(value, "%") {
		number, err := strconv.Atoi(strings.TrimSuffix(value, "%"))
		return err == nil && number > 0 && number <= 100
	}
	_, err := config.ParseRestoreSize(value)
	return err == nil
}

func validBackupSchedule(value string) bool {
	return len(strings.Fields(value)) == 5 && len(value) <= 128 && scheduler.ValidateSchedule(value) == nil
}

func validAdminBackupID(id string) bool {
	return id != "" && filepath.Base(id) == id && !strings.ContainsAny(id, `/\\`) && (strings.HasSuffix(id, ".tar.gz.enc") || strings.HasSuffix(id, ".tar.gz"))
}

func decodeAdminBackupJSON(w http.ResponseWriter, r *http.Request, target any) error {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	decoder := json.NewDecoder(r.Body)
	if err := decoder.Decode(target); err != nil {
		return err
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return errors.New("request contains trailing JSON")
	}
	return nil
}

func (s *Server) auditAdminBackup(r *http.Request, action, id string) {
	actorID, clientIP := adminBackupAuditContext(r)
	s.auditAdminBackupEvent(action, id, actorID, clientIP)
}

func (s *Server) auditAdminBackupEvent(action, id, actorID, clientIP string) {
	if s.Logger == nil {
		return
	}
	s.Logger.AuditLog("backup."+action, map[string]interface{}{"source": "api", "actor_id": actorID, "target_type": "backup", "target_id": id, "ip": clientIP})
}

func adminBackupActorID(r *http.Request) string {
	adminID, ok := adminIDFromRequest(r)
	if !ok {
		return ""
	}
	return fmt.Sprint(adminID)
}

func adminBackupAuditContext(r *http.Request) (string, string) {
	return adminBackupActorID(r), resolveClientIP(r, trustedProxyConfig(r))
}
