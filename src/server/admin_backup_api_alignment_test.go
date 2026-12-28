package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/casapps/casspeed/src/admin"
	"github.com/casapps/casspeed/src/backup"
	"github.com/casapps/casspeed/src/config"
	"github.com/casapps/casspeed/src/server/store"
	"github.com/go-chi/chi/v5"
)

func TestManualBackupRejectsNewJobsAfterShutdownBegins(t *testing.T) {
	server := &Server{manualBackupShuttingDown: true}
	request := httptest.NewRequest(http.MethodPost, "/server/administration/backup", nil)
	err := server.createAdminBackupFromForm(request)
	refusal, ok := err.(backupWebError)
	if !ok || refusal.Status != http.StatusServiceUnavailable {
		t.Fatalf("backup start after shutdown = %#v, want service unavailable", err)
	}
}

func TestAdminBackupAPICreateListDownloadAndDelete(t *testing.T) {
	server, dataDir, backupDir := newAdminBackupAPITestServer(t)
	if err := os.WriteFile(filepath.Join(dataDir, "sample.txt"), []byte("backup payload"), 0600); err != nil {
		t.Fatal(err)
	}

	created := httptest.NewRecorder()
	server.handleAdminBackups(created, httptest.NewRequest(http.MethodPost, "/backup", nil))
	if created.Code != http.StatusCreated {
		t.Fatalf("create backup status = %d, body=%s", created.Code, created.Body.String())
	}
	var createdEnvelope struct {
		Backup adminBackupFile `json:"backup"`
	}
	if err := json.Unmarshal(created.Body.Bytes(), &createdEnvelope); err != nil {
		t.Fatal(err)
	}
	if !validAdminBackupID(createdEnvelope.Backup.ID) || !strings.HasSuffix(createdEnvelope.Backup.ID, ".tar.gz") || createdEnvelope.Backup.Size <= 0 {
		t.Fatalf("created backup metadata = %#v", createdEnvelope.Backup)
	}
	metadata, err := server.SchedulerStore.ListBackupMetadata(context.Background(), 10)
	if err != nil || len(metadata) != 1 || metadata[0].Filename != createdEnvelope.Backup.ID || metadata[0].Type != "manual" || metadata[0].Checksum == "" {
		t.Fatalf("persisted backup metadata = %#v, err %v", metadata, err)
	}

	listed := httptest.NewRecorder()
	server.handleAdminBackups(listed, httptest.NewRequest(http.MethodGet, "/backup", nil))
	var listedEnvelope struct {
		Backups []adminBackupFile `json:"backups"`
	}
	if listed.Code != http.StatusOK || json.Unmarshal(listed.Body.Bytes(), &listedEnvelope) != nil || len(listedEnvelope.Backups) != 1 || listedEnvelope.Backups[0].ID != createdEnvelope.Backup.ID {
		t.Fatalf("backup inventory = %d %s", listed.Code, listed.Body.String())
	}

	id := createdEnvelope.Backup.ID
	detail := httptest.NewRecorder()
	server.handleAdminBackup(detail, adminBackupAPIRequest(http.MethodGet, "/backup/"+id, "", id))
	if detail.Code != http.StatusOK || !strings.Contains(detail.Body.String(), id) {
		t.Fatalf("backup detail = %d %s", detail.Code, detail.Body.String())
	}

	download := httptest.NewRecorder()
	server.handleAdminBackupDownload(download, adminBackupAPIRequest(http.MethodGet, "/backup/"+id+"/download", "", id))
	if download.Code != http.StatusOK || download.Header().Get("Content-Type") != "application/octet-stream" || !strings.Contains(download.Header().Get("Content-Disposition"), id) || download.Body.Len() != int(createdEnvelope.Backup.Size) {
		t.Fatalf("backup download = %d headers=%v bytes=%d", download.Code, download.Header(), download.Body.Len())
	}

	deleted := httptest.NewRecorder()
	server.handleAdminBackup(deleted, adminBackupAPIRequest(http.MethodDelete, "/backup/"+id, "", id))
	if deleted.Code != http.StatusOK {
		t.Fatalf("delete backup = %d %s", deleted.Code, deleted.Body.String())
	}
	metadata, err = server.SchedulerStore.ListBackupMetadata(context.Background(), 10)
	if err != nil || len(metadata) != 0 {
		t.Fatalf("backup metadata after deletion = %#v, err %v", metadata, err)
	}
	if _, err := os.Stat(filepath.Join(backupDir, id)); !os.IsNotExist(err) {
		t.Fatalf("deleted backup still exists: %v", err)
	}
}

func TestUnrequestedBackupDownloadIsBlockedAndDetected(t *testing.T) {
	server, _, _ := newAdminBackupAPITestServer(t)
	routeContext := chi.NewRouteContext()
	routeContext.URLParams.Add("id", "missing-backup.tar.gz")
	request := httptest.NewRequest(http.MethodGet, "/backup/missing-backup.tar.gz/download", nil)
	request.RemoteAddr = "192.0.2.30:4567"
	request = request.WithContext(context.WithValue(request.Context(), chi.RouteCtxKey, routeContext))
	response := httptest.NewRecorder()
	server.handleAdminBackupDownload(response, request)
	if response.Code != http.StatusNotFound {
		t.Fatalf("unrequested backup download status = %d, want 404", response.Code)
	}
	if len(server.securityBreaches.triggered) != 1 {
		t.Fatalf("unrequested backup access detection entries = %d, want one", len(server.securityBreaches.triggered))
	}
}

func TestAdminBackupAPIDeleteRejectsRetainedIncrementalBase(t *testing.T) {
	server, dataDir, backupDir := newAdminBackupAPITestServer(t)
	filePath := filepath.Join(dataDir, "state.txt")
	if err := os.WriteFile(filePath, []byte("base state"), 0600); err != nil {
		t.Fatal(err)
	}
	service := server.adminBackupService()
	base, err := service.CreateBackup(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filePath, []byte("updated state"), 0600); err != nil {
		t.Fatal(err)
	}
	incremental := filepath.Join(backupDir, "casspeed-daily.tar.gz")
	if err := service.CreateIncrementalBackup(dataDir, base, incremental, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	baseID := filepath.Base(base)
	response := httptest.NewRecorder()
	server.handleAdminBackup(response, adminBackupAPIRequest(http.MethodDelete, "/backup/"+baseID, "", baseID))
	if response.Code != http.StatusConflict || !strings.Contains(response.Body.String(), "BACKUP_BASE_IN_USE") || !strings.Contains(response.Body.String(), filepath.Base(incremental)) {
		t.Fatalf("delete protected backup = %d %s", response.Code, response.Body.String())
	}
	if _, err := os.Stat(base); err != nil {
		t.Fatalf("protected base was removed: %v", err)
	}
}

func TestAdminBackupAPIRestoreVerificationAndGuards(t *testing.T) {
	server, dataDir, backupDir := newAdminBackupAPITestServer(t)
	original := filepath.Join(dataDir, "sample.txt")
	if err := os.WriteFile(original, []byte("original data"), 0600); err != nil {
		t.Fatal(err)
	}
	backupPath, err := server.adminBackupService().CreateSnapshot([]backup.SnapshotSource{
		{ArchivePath: "config", SourcePath: filepath.Dir(server.ConfigPath), SanitizeSecrets: true},
		{ArchivePath: "data", SourcePath: dataDir},
	}, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	id := filepath.Base(backupPath)
	t.Setenv("TMPDIR", filepath.Join(t.TempDir(), "private-tmp"))

	verified := httptest.NewRecorder()
	server.handleAdminBackupTest(verified, adminBackupAPIRequest(http.MethodPost, "/backup/test", `{"backup_file":"`+backupPath+`"}`, ""))
	if verified.Code != http.StatusOK || !strings.Contains(verified.Body.String(), `"valid":true`) {
		t.Fatalf("backup verification = %d %s", verified.Code, verified.Body.String())
	}
	if content, err := os.ReadFile(original); err != nil || string(content) != "original data" {
		t.Fatalf("verification changed live data: content=%q err=%v", content, err)
	}
	verificationDirs, err := filepath.Glob(filepath.Join(os.Getenv("TMPDIR"), "casapps", "casspeed", "runs", "casspeed-backup-verify-*"))
	if err != nil {
		t.Fatalf("find verification scratch directories: %v", err)
	}
	if len(verificationDirs) != 0 {
		t.Fatalf("verification scratch data was not cleaned: %v", verificationDirs)
	}

	if err := os.WriteFile(original, []byte("modified data"), 0600); err != nil {
		t.Fatal(err)
	}
	badConfirmation := httptest.NewRecorder()
	server.handleAdminBackupRestore(badConfirmation, adminBackupAPIRequest(http.MethodPost, "/backup/restore", `{"backup_file":"`+id+`","confirm":"NO"}`, ""))
	if badConfirmation.Code != http.StatusBadRequest {
		t.Fatalf("invalid restore confirmation = %d %s", badConfirmation.Code, badConfirmation.Body.String())
	}

	restarted := make(chan struct{}, 1)
	server.shutdownServer = func() error { return nil }
	server.restartProcess = func() error { restarted <- struct{}{}; return nil }
	restored := httptest.NewRecorder()
	server.handleAdminBackupRestore(restored, adminBackupAPIRequest(http.MethodPost, "/backup/restore", `{"backup_file":"`+id+`","confirm":"RESTORE"}`, ""))
	if restored.Code != http.StatusAccepted {
		t.Fatalf("restore backup = %d %s", restored.Code, restored.Body.String())
	}
	select {
	case <-restarted:
	case <-time.After(5 * time.Second):
		t.Fatal("restore workflow did not reach its restart step")
	}
	server.restoreInProgress.Store(false)
	recoveryState, recoveryErr := admin.ReadSetupRecoveryState(filepath.Join(filepath.Dir(server.ConfigPath), "setup_token.txt"))
	if recoveryErr != nil || recoveryState.Scope != "restore" {
		t.Fatalf("restore recovery marker = %#v, err=%v", recoveryState, recoveryErr)
	}
	if content, err := os.ReadFile(original); err != nil || string(content) != "original data" {
		t.Fatalf("restored data = %q, err=%v", content, err)
	}

	traversal := httptest.NewRecorder()
	server.handleAdminBackup(traversal, adminBackupAPIRequest(http.MethodGet, "/backup/../outside.tar.gz", "", "../outside.tar.gz"))
	if traversal.Code != http.StatusBadRequest {
		t.Fatalf("traversal backup id status = %d", traversal.Code)
	}

	withoutKey := minimalServer()
	withoutKey.ConfigPath = server.ConfigPath
	withoutKey.Config.Runtime.BackupDir = backupDir
	withoutKey.DataDir = dataDir
	blocked := httptest.NewRecorder()
	withoutKey.handleAdminBackups(blocked, httptest.NewRequest(http.MethodPost, "/backup", nil))
	if blocked.Code != http.StatusServiceUnavailable {
		t.Fatalf("backup without encryption key = %d %s", blocked.Code, blocked.Body.String())
	}
}

func TestAdminBackupTestWithoutNameVerifiesNewestFullAndIncremental(t *testing.T) {
	server, dataDir, backupDir := newAdminBackupAPITestServer(t)
	state := filepath.Join(dataDir, "state.txt")
	if err := os.WriteFile(state, []byte("base"), 0600); err != nil {
		t.Fatal(err)
	}
	service := server.adminBackupService()
	full, err := service.CreateSnapshot([]backup.SnapshotSource{{ArchivePath: "data", SourcePath: dataDir}}, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(state, []byte("changed"), 0600); err != nil {
		t.Fatal(err)
	}
	daily := filepath.Join(backupDir, "casspeed-daily.tar.gz")
	if err := service.CreateIncrementalBackup(dataDir, full, daily, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}

	response := httptest.NewRecorder()
	server.handleAdminBackupTest(response, adminBackupAPIRequest(http.MethodPost, "/backup/test", `{}`, ""))
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"valid":true`) || !strings.Contains(response.Body.String(), filepath.Base(full)) || !strings.Contains(response.Body.String(), filepath.Base(daily)) {
		t.Fatalf("default backup verification = %d %s", response.Code, response.Body.String())
	}
}

func TestAdminBackupRestoreRequiresAndStoresSeparateScheduledPassword(t *testing.T) {
	server, dataDir, _ := newAdminBackupAPITestServer(t)
	server.Config.Server.Backup.Encryption.Password = "archive-password"
	if err := os.WriteFile(filepath.Join(dataDir, "snapshot.txt"), []byte("snapshot"), 0600); err != nil {
		t.Fatal(err)
	}
	backupPath, err := server.adminBackupService().CreateSnapshot([]backup.SnapshotSource{
		{ArchivePath: "config", SourcePath: filepath.Dir(server.ConfigPath), SanitizeSecrets: true},
		{ArchivePath: "data", SourcePath: dataDir},
	}, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	id := filepath.Base(backupPath)

	missingScheduledPassword := httptest.NewRecorder()
	server.handleAdminBackupRestore(missingScheduledPassword, adminBackupAPIRequest(http.MethodPost, "/backup/restore", `{"backup_file":"`+id+`","password":"archive-password","confirm":"RESTORE"}`, ""))
	if missingScheduledPassword.Code != http.StatusBadRequest || !strings.Contains(missingScheduledPassword.Body.String(), "SCHEDULED_BACKUP_PASSWORD_REQUIRED") {
		t.Fatalf("restore without scheduled password = %d %s", missingScheduledPassword.Code, missingScheduledPassword.Body.String())
	}

	restarted := make(chan struct{}, 1)
	server.shutdownServer = func() error { return nil }
	server.restartProcess = func() error { restarted <- struct{}{}; return nil }
	accepted := httptest.NewRecorder()
	server.handleAdminBackupRestore(accepted, adminBackupAPIRequest(http.MethodPost, "/backup/restore", `{"backup_file":"`+id+`","password":"archive-password","scheduled_backup_password":"next-password","confirm":"RESTORE"}`, ""))
	if accepted.Code != http.StatusAccepted {
		t.Fatalf("encrypted restore = %d %s", accepted.Code, accepted.Body.String())
	}
	select {
	case <-restarted:
	case <-time.After(5 * time.Second):
		t.Fatal("encrypted restore did not restart")
	}
	server.restoreInProgress.Store(false)
	if got := server.Config.Server.Backup.Encryption.Password; got != "next-password" {
		t.Fatalf("scheduled backup password = %q, want updated password", got)
	}
	secretFile, err := os.ReadFile(filepath.Join(filepath.Dir(server.ConfigPath), "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(secretFile), "next-password") {
		t.Fatal("scheduled backup password was written in plaintext")
	}
}

func TestAdminBackupSettingsAPIPersistsValidatedValues(t *testing.T) {
	server, _, _ := newAdminBackupAPITestServer(t)

	get := httptest.NewRecorder()
	server.handleAdminBackupSettings(get, httptest.NewRequest(http.MethodGet, "/backup/settings", nil))
	if get.Code != http.StatusOK || !strings.Contains(get.Body.String(), `"max_backups":1`) || !strings.Contains(get.Body.String(), `"encryption":{"enabled":false}`) {
		t.Fatalf("default backup settings = %d %s", get.Code, get.Body.String())
	}

	patch := httptest.NewRecorder()
	server.handleAdminBackupSettings(patch, adminBackupAPIRequest(http.MethodPatch, "/backup/settings", `{"backup":{"enabled":true,"hourly_enabled":true,"schedule":"0 3 * * *","retention":{"max_backups":8,"keep_weekly":4,"keep_monthly":6,"keep_yearly":2}}}`, ""))
	if patch.Code != http.StatusOK || !strings.Contains(patch.Body.String(), `"hourly_enabled":true`) || !strings.Contains(patch.Body.String(), `"schedule":"0 3 * * *"`) {
		t.Fatalf("update backup settings = %d %s", patch.Code, patch.Body.String())
	}
	settingsPath := server.ConfigPath
	info, err := os.Stat(settingsPath)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("server configuration permissions = %v, err=%v", info, err)
	}

	invalid := httptest.NewRecorder()
	server.handleAdminBackupSettings(invalid, adminBackupAPIRequest(http.MethodPatch, "/backup/settings", `{"backup":{"retention":{"unknown":4}}}`, ""))
	if invalid.Code != http.StatusBadRequest {
		t.Fatalf("unknown backup setting status = %d %s", invalid.Code, invalid.Body.String())
	}
	readOnly := httptest.NewRecorder()
	server.handleAdminBackupSettings(readOnly, adminBackupAPIRequest(http.MethodPatch, "/backup/settings", `{"backup":{"encryption":{"enabled":true}}}`, ""))
	if readOnly.Code != http.StatusBadRequest {
		t.Fatalf("derived encryption setting status = %d %s", readOnly.Code, readOnly.Body.String())
	}
	invalidSchedule := httptest.NewRecorder()
	server.handleAdminBackupSettings(invalidSchedule, adminBackupAPIRequest(http.MethodPatch, "/backup/settings", `{"backup":{"schedule":"not a cron"}}`, ""))
	if invalidSchedule.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid schedule status = %d %s", invalidSchedule.Code, invalidSchedule.Body.String())
	}
	get = httptest.NewRecorder()
	server.handleAdminBackupSettings(get, httptest.NewRequest(http.MethodGet, "/backup/settings", nil))
	if !strings.Contains(get.Body.String(), `"max_backups":8`) {
		t.Fatalf("invalid settings changed persisted value: %s", get.Body.String())
	}
}

func TestAdminBackupSettingsAPIUsesSchedulerTaskState(t *testing.T) {
	server, _, _ := newAdminBackupAPITestServer(t)
	patch := httptest.NewRecorder()
	server.handleAdminBackupSettings(patch, adminBackupAPIRequest(http.MethodPatch, "/backup/settings", `{"backup":{"enabled":false,"schedule":"15 4 * * MON","hourly_enabled":true}}`, ""))
	if patch.Code != http.StatusOK {
		t.Fatalf("backup task settings update = %d %s", patch.Code, patch.Body.String())
	}
	daily := server.Config.Server.Scheduler.Tasks["backup_daily"]
	hourly := server.Config.Server.Scheduler.Tasks["backup_hourly"]
	if daily.Enabled || daily.Schedule != "15 4 * * MON" || !hourly.Enabled {
		t.Fatalf("persisted backup task settings = daily %#v hourly %#v", daily, hourly)
	}
}

func TestBackupSnapshotCanUseOneShotPassword(t *testing.T) {
	server, dataDir, _ := newAdminBackupAPITestServer(t)
	if err := os.WriteFile(filepath.Join(dataDir, "one-shot.txt"), []byte("protected"), 0600); err != nil {
		t.Fatal(err)
	}
	path, err := server.adminBackupService("manual").CreateSnapshotWithPassword(server.adminBackupSources(), time.Now().UTC(), "one-shot password")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(path, ".tar.gz.enc") {
		t.Fatalf("encrypted backup path = %q", path)
	}
	if err := server.adminBackupService().VerifyBackup(path, "wrong password"); err == nil {
		t.Fatal("backup verified with the wrong password")
	}
	if err := server.adminBackupService().VerifyBackup(path, "one-shot password"); err != nil {
		t.Fatalf("verify one-shot encrypted backup: %v", err)
	}
}

func TestAdminBackupAPIUsesOneShotPasswordWithoutPersistingIt(t *testing.T) {
	server, dataDir, _ := newAdminBackupAPITestServer(t)
	if err := os.WriteFile(filepath.Join(dataDir, "one-shot-api.txt"), []byte("protected"), 0600); err != nil {
		t.Fatal(err)
	}
	created := httptest.NewRecorder()
	server.handleAdminBackups(created, adminBackupAPIRequest(http.MethodPost, "/backup", `{"password":"one-shot password"}`, ""))
	if created.Code != http.StatusCreated || !strings.Contains(created.Body.String(), `.tar.gz.enc`) {
		t.Fatalf("one-shot backup create = %d %s", created.Code, created.Body.String())
	}
	if server.Config.Server.Backup.Encryption.Password != "" {
		t.Fatal("one-shot archive password replaced the scheduled backup password")
	}
	secretFile, err := os.ReadFile(filepath.Join(filepath.Dir(server.ConfigPath), "secrets.yml"))
	if err == nil && strings.Contains(string(secretFile), "one-shot password") {
		t.Fatal("one-shot archive password was persisted")
	}
	var envelope struct {
		Backup adminBackupFile `json:"backup"`
	}
	if err := json.Unmarshal(created.Body.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	verified := httptest.NewRecorder()
	server.handleAdminBackupTest(verified, adminBackupAPIRequest(http.MethodPost, "/backup/test", `{"backup_file":"`+envelope.Backup.ID+`","password":"one-shot password"}`, ""))
	if verified.Code != http.StatusOK || !strings.Contains(verified.Body.String(), `"valid":true`) {
		t.Fatalf("one-shot encrypted backup verification = %d %s", verified.Code, verified.Body.String())
	}
}

func TestAdminBackupPageRendersNoJavaScriptContract(t *testing.T) {
	server := minimalServer()
	server.Config = config.Default()
	server.ConfigPath = filepath.Join(t.TempDir(), "config", "server.yml")
	server.Config.Runtime.BackupDir = filepath.Join(t.TempDir(), "backups")
	server.AdminHandler = admin.NewHandler(nil)
	server.AdminHandler.ConfigureChrome(nil, nil)
	if err := os.MkdirAll(server.Config.Runtime.BackupDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(server.Config.Runtime.BackupDir, "casspeed-test.tar.gz"), []byte("archive"), 0600); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "http://example.test/server/administration/backup", nil)
	response := httptest.NewRecorder()
	server.renderAdminBackupPage(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("backup page status = %d, body=%s", response.Code, response.Body.String())
	}
	for _, expected := range []string{"backup.enabled", "backup.hourly_enabled", "backup.schedule", "backup.retention.max_backups", `name="password"`, "confirm_password", "/backup/test", "/backup/restore", "/backup/", `class="table-wrapper" role="region" aria-labelledby="backup-inventory-title" tabindex="0"`} {
		if !strings.Contains(response.Body.String(), expected) {
			t.Errorf("backup page does not render %q", expected)
		}
	}
	startedRequest := httptest.NewRequest(http.MethodGet, "http://example.test/server/administration/backup?started=1", nil)
	startedResponse := httptest.NewRecorder()
	server.renderAdminBackupPage(startedResponse, startedRequest)
	if !strings.Contains(startedResponse.Body.String(), `data-toast-message="Backup started."`) || !strings.Contains(startedResponse.Body.String(), `data-toast-type="info"`) {
		t.Fatal("backup start flash did not render the toast-only success payload")
	}
}

func newAdminBackupAPITestServer(t *testing.T) (*Server, string, string) {
	t.Helper()
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	dataDir := filepath.Join(root, "data")
	backupDir := filepath.Join(root, "backups")
	for _, directory := range []string{configDir, dataDir} {
		if err := os.MkdirAll(directory, 0700); err != nil {
			t.Fatal(err)
		}
	}
	server := minimalServer()
	server.ConfigPath = filepath.Join(configDir, "server.yml")
	schedulerStore, err := store.NewSchedulerSQLiteStore(filepath.Join(root, "server.db"))
	if err != nil {
		t.Fatal(err)
	}
	server.SchedulerStore = schedulerStore
	t.Cleanup(func() { _ = server.SchedulerStore.Close() })
	userStore, err := store.NewSQLiteStore(filepath.Join(root, "users.db"))
	if err != nil {
		t.Fatal(err)
	}
	server.Store = userStore
	t.Cleanup(func() { _ = userStore.Close() })
	server.Config.Runtime.BackupDir = backupDir
	server.DataDir = dataDir
	server.Config.Server.Maintenance.Cleanup.DiskThreshold = 100
	server.encryptionKey = make([]byte, 32)
	return server, dataDir, backupDir
}

func adminBackupAPIRequest(method, path, body, id string) *http.Request {
	request := httptest.NewRequest(method, path, strings.NewReader(body))
	if id != "" {
		routeContext := chi.NewRouteContext()
		routeContext.URLParams.Add("id", id)
		request = request.WithContext(context.WithValue(request.Context(), chi.RouteCtxKey, routeContext))
	}
	return request
}

func TestAdminBackupActorIDUsesAuthenticatedAdminContext(t *testing.T) {
	request := httptest.NewRequest(http.MethodDelete, "/backup/item.tar.gz", nil)
	ctx := context.WithValue(request.Context(), apiTokenContextKey{}, apiTokenIdentity{Admin: true, Owner: "admin:42"})
	ctx = context.WithValue(ctx, trustedProxyContextKey{}, config.TrustedProxyConfig{Additional: []string{"192.0.2.10"}, ClientIPHeader: "X-Forwarded-For"})
	request = request.WithContext(ctx)
	request.RemoteAddr = "192.0.2.10:443"
	request.Header.Set("X-Forwarded-For", "203.0.113.8, 192.0.2.10")
	actorID, clientIP := adminBackupAuditContext(request)
	if actorID != "42" || clientIP != "203.0.113.8" {
		t.Fatalf("backup audit context = actor %q, client IP %q; want actor 42 and resolved client IP 203.0.113.8", actorID, clientIP)
	}
}
