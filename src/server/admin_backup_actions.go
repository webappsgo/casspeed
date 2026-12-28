package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/casapps/casspeed/src/config"
	"github.com/casapps/casspeed/src/scheduler"
	"github.com/go-chi/chi/v5"
)

func (s *Server) handleAdminBackupWeb(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		s.renderAdminBackupPage(w, r)
		return
	}
	if r.Method != http.MethodPost || !sameOriginPageRequest(r) || r.ParseForm() != nil || !validPreferenceCSRF(r) {
		s.renderPrivatePageError(w, r, http.StatusForbidden)
		return
	}
	path := strings.TrimSuffix(r.URL.Path, "/")
	var err error
	switch {
	case strings.HasSuffix(path, "/backup"):
		err = s.createAdminBackupFromForm(r)
	case strings.HasSuffix(path, "/backup/settings"):
		err = s.saveAdminBackupSettingsFromForm(r)
	case strings.HasSuffix(path, "/backup/password"):
		err = s.setAdminBackupPasswordFromForm(r)
	case strings.HasSuffix(path, "/backup/password/remove"):
		err = s.removeAdminBackupPasswordFromForm(r)
	case strings.HasSuffix(path, "/backup/test"):
		err = s.testAdminBackupFromForm(r)
	case strings.HasSuffix(path, "/backup/restore"):
		err = s.restoreAdminBackupFromForm(r)
	case strings.HasSuffix(path, "/delete") && strings.Contains(path, "/backup/"):
		err = s.deleteAdminBackupFromForm(r)
	default:
		s.renderPrivatePageError(w, r, http.StatusNotFound)
		return
	}
	if err != nil {
		var refusal backupWebError
		if errors.As(err, &refusal) {
			request := r.Clone(context.WithValue(r.Context(), backupWebResultContextKey{}, backupWebResult{Status: refusal.Status, Error: refusal.Message}))
			s.renderAdminBackupPage(w, request)
			return
		}
	}
	if err == nil && strings.HasSuffix(path, "/backup/restore") {
		request := r.Clone(context.WithValue(r.Context(), backupWebResultContextKey{}, backupWebResult{Status: http.StatusAccepted, Message: "restoring"}))
		s.renderAdminBackupPage(w, request)
		return
	}
	query := "saved=1"
	if strings.HasSuffix(path, "/backup") {
		query = "started=1"
	}
	if err != nil {
		query = "error=1"
	}
	page := strings.SplitN(path, "/backup", 2)[0] + "/backup"
	http.Redirect(w, r, page+"?"+query, http.StatusSeeOther)
}

func (s *Server) createAdminBackupFromForm(r *http.Request) error {
	s.manualBackupMu.Lock()
	shuttingDown := s.manualBackupShuttingDown
	s.manualBackupMu.Unlock()
	if shuttingDown {
		return backupWebError{Status: http.StatusServiceUnavailable, Message: "server is shutting down"}
	}
	if len(s.currentEncryptionKey()) != 32 {
		return errBackupUnavailable
	}
	password := r.FormValue("password")
	if len(password) > 1024 {
		return errBackupSettingsInvalid
	}
	service := s.adminBackupService("manual")
	sources := s.adminBackupSources()
	actorID, clientIP := adminBackupAuditContext(r)
	s.manualBackupMu.Lock()
	if s.manualBackupShuttingDown {
		s.manualBackupMu.Unlock()
		return backupWebError{Status: http.StatusServiceUnavailable, Message: "server is shutting down"}
	}
	if s.manualBackupRunning {
		s.manualBackupMu.Unlock()
		return backupWebError{Status: http.StatusConflict, Message: "backup already running"}
	}
	done := make(chan struct{})
	s.manualBackupRunning = true
	s.manualBackupDone = done
	s.manualBackupMu.Unlock()
	s.auditAdminBackupEvent("started", "", actorID, clientIP)
	go func() {
		defer func() {
			s.manualBackupMu.Lock()
			s.manualBackupRunning = false
			s.manualBackupDone = nil
			s.manualBackupMu.Unlock()
			close(done)
		}()
		var path string
		var err error
		if password == "" {
			path, err = service.CreateSnapshotWithTimestamp(sources, time.Now().UTC())
		} else {
			path, err = service.CreateSnapshotWithPassword(sources, time.Now().UTC(), password)
		}
		if err != nil {
			s.auditAdminBackupEvent("failed", "", actorID, clientIP)
			if s.Logger != nil && s.Logger.Error != nil {
				s.Logger.Error.Printf("manual backup failed: %v", err)
			}
			return
		}
		s.auditAdminBackupEvent("created", filepath.Base(path), actorID, clientIP)
	}()
	return nil
}

func (s *Server) saveAdminBackupSettingsFromForm(r *http.Request) error {
	settings := s.adminBackupSettingsSnapshot()
	settings.Backup.Enabled = formCheckboxValue(r, "backup.enabled")
	settings.Backup.HourlyEnabled = formCheckboxValue(r, "backup.hourly_enabled")
	if value, ok := r.Form["backup.schedule"]; ok {
		settings.Backup.Schedule = strings.TrimSpace(strings.Join(value, ""))
	}
	if !validBackupSchedule(settings.Backup.Schedule) {
		return errBackupSettingsInvalid
	}
	for key, target := range map[string]*int{
		"backup.retention.max_backups":  &settings.Backup.Retention.MaxBackups,
		"backup.retention.keep_weekly":  &settings.Backup.Retention.KeepWeekly,
		"backup.retention.keep_monthly": &settings.Backup.Retention.KeepMonthly,
		"backup.retention.keep_yearly":  &settings.Backup.Retention.KeepYearly,
	} {
		if value := r.FormValue(key); value != "" {
			parsed, err := strconv.Atoi(value)
			if err != nil {
				return errBackupSettingsInvalid
			}
			*target = parsed
		}
	}
	if value := strings.TrimSpace(r.FormValue("backup.retention.max_total_size")); value != "" {
		if !validBackupTotalSize(value) {
			return errBackupSettingsInvalid
		}
		settings.Backup.Retention.MaxTotalSize = value
	}
	if err := s.saveAdminBackupSettings(settings); err != nil {
		return backupWebError{Status: http.StatusInternalServerError, Message: "settings save failed"}
	}
	s.auditAdminBackup(r, "settings_updated", "")
	return nil
}

func formCheckboxValue(r *http.Request, name string) bool {
	values := r.Form[name]
	return len(values) > 0 && values[len(values)-1] == "true"
}

func (s *Server) adminBackupSettingsSnapshot() adminBackupSettings {
	s.configMu.RLock()
	defer s.configMu.RUnlock()
	settings := adminBackupSettings{}
	daily := s.Config.Server.Scheduler.Tasks["backup_daily"]
	hourly := s.Config.Server.Scheduler.Tasks["backup_hourly"]
	retention := s.Config.Server.Backup.Retention
	settings.Backup.Enabled = daily.Enabled
	settings.Backup.HourlyEnabled = hourly.Enabled
	settings.Backup.Schedule = daily.Schedule
	settings.Backup.Retention.MaxBackups = retention.MaxBackups
	settings.Backup.Retention.KeepWeekly = retention.KeepWeekly
	settings.Backup.Retention.KeepMonthly = retention.KeepMonthly
	settings.Backup.Retention.KeepYearly = retention.KeepYearly
	settings.Backup.Retention.MaxTotalSize = retention.MaxTotalSize
	settings.Backup.Encryption.Enabled = s.Config.Server.Backup.Encryption.Password != "" || s.Config.Server.Backup.Encryption.PasswordUnreadable
	return settings
}

func (s *Server) saveAdminBackupSettings(settings adminBackupSettings) error {
	if s.Config == nil {
		return errBackupUnavailable
	}
	retention := settings.Backup.Retention
	if retention.MaxBackups < 1 || retention.MaxBackups > 365 || retention.KeepWeekly < 0 || retention.KeepWeekly > 52 || retention.KeepMonthly < 0 || retention.KeepMonthly > 12 || retention.KeepYearly < 0 || retention.KeepYearly > 10 || !validBackupTotalSize(retention.MaxTotalSize) || !validBackupSchedule(settings.Backup.Schedule) {
		return errBackupSettingsInvalid
	}
	s.configMu.Lock()
	previous := *s.Config
	previousDaily := s.Config.Server.Scheduler.Tasks["backup_daily"]
	previousHourly := s.Config.Server.Scheduler.Tasks["backup_hourly"]
	s.Config.Server.Backup.Retention.MaxBackups = settings.Backup.Retention.MaxBackups
	s.Config.Server.Backup.Retention.KeepWeekly = settings.Backup.Retention.KeepWeekly
	s.Config.Server.Backup.Retention.KeepMonthly = settings.Backup.Retention.KeepMonthly
	s.Config.Server.Backup.Retention.KeepYearly = settings.Backup.Retention.KeepYearly
	s.Config.Server.Backup.Retention.MaxTotalSize = settings.Backup.Retention.MaxTotalSize
	daily := s.Config.Server.Scheduler.Tasks["backup_daily"]
	daily.Enabled, daily.Schedule = settings.Backup.Enabled, settings.Backup.Schedule
	s.Config.Server.Scheduler.Tasks["backup_daily"] = daily
	hourly := s.Config.Server.Scheduler.Tasks["backup_hourly"]
	hourly.Enabled = settings.Backup.HourlyEnabled
	s.Config.Server.Scheduler.Tasks["backup_hourly"] = hourly
	if err := s.Config.Validate(); err != nil {
		*s.Config = previous
		s.Config.Server.Scheduler.Tasks["backup_daily"] = previousDaily
		s.Config.Server.Scheduler.Tasks["backup_hourly"] = previousHourly
		s.configMu.Unlock()
		return err
	}
	if s.Scheduler != nil {
		dailySchedule, dailyEnabled := settings.Backup.Schedule, settings.Backup.Enabled
		if _, err := s.Scheduler.UpdateTask("backup_daily", scheduler.TaskUpdate{Schedule: &dailySchedule, Enabled: &dailyEnabled}); err != nil {
			*s.Config = previous
			s.Config.Server.Scheduler.Tasks["backup_daily"] = previousDaily
			s.Config.Server.Scheduler.Tasks["backup_hourly"] = previousHourly
			s.configMu.Unlock()
			return err
		}
		hourlyEnabled := settings.Backup.HourlyEnabled
		if _, err := s.Scheduler.UpdateTask("backup_hourly", scheduler.TaskUpdate{Enabled: &hourlyEnabled}); err != nil {
			_, _ = s.Scheduler.UpdateTask("backup_daily", scheduler.TaskUpdate{Schedule: &previousDaily.Schedule, Enabled: &previousDaily.Enabled})
			*s.Config = previous
			s.Config.Server.Scheduler.Tasks["backup_daily"] = previousDaily
			s.Config.Server.Scheduler.Tasks["backup_hourly"] = previousHourly
			s.configMu.Unlock()
			return err
		}
	}
	if err := config.Save(s.Config, s.ConfigPath); err != nil {
		*s.Config = previous
		s.Config.Server.Scheduler.Tasks["backup_daily"] = previousDaily
		s.Config.Server.Scheduler.Tasks["backup_hourly"] = previousHourly
		if s.Scheduler != nil {
			_, _ = s.Scheduler.UpdateTask("backup_daily", scheduler.TaskUpdate{Schedule: &previousDaily.Schedule, Enabled: &previousDaily.Enabled})
			_, _ = s.Scheduler.UpdateTask("backup_hourly", scheduler.TaskUpdate{Enabled: &previousHourly.Enabled})
		}
		s.configMu.Unlock()
		return err
	}
	s.configMu.Unlock()
	return nil
}

func (s *Server) setAdminBackupPasswordFromForm(r *http.Request) error {
	if !s.verifyAdminCurrentPassword(r, r.FormValue("current_password")) {
		return errBackupPasswordInvalid
	}
	password, confirmation := r.FormValue("password"), r.FormValue("confirm_password")
	if password == "" || len(password) > 1024 {
		return errBackupPasswordInvalid
	}
	if len(s.currentEncryptionKey()) != 32 {
		return backupWebError{Status: http.StatusServiceUnavailable, Message: "backup encryption is unavailable"}
	}
	if password != confirmation {
		return backupWebError{Status: http.StatusUnprocessableEntity, Message: "password confirmation failed"}
	}
	if err := config.SaveBackupEncryptionPassword(filepath.Join(filepath.Dir(s.ConfigPath), "secrets.yml"), s.currentEncryptionKey(), password); err != nil {
		return backupWebError{Status: http.StatusInternalServerError, Message: "password save failed"}
	}
	s.configMu.Lock()
	s.Config.Server.Backup.Encryption.Password = password
	s.Config.Server.Backup.Encryption.PasswordUnreadable = false
	s.configMu.Unlock()
	s.auditAdminBackup(r, "password_changed", "")
	return nil
}

func (s *Server) removeAdminBackupPasswordFromForm(r *http.Request) error {
	if !s.verifyAdminCurrentPassword(r, r.FormValue("current_password")) {
		return errBackupPasswordInvalid
	}
	if anyComplianceStandardEnabled(s.Config.Server.Compliance) {
		return errBackupEncryptionRequired
	}
	if err := config.SaveBackupEncryptionPassword(filepath.Join(filepath.Dir(s.ConfigPath), "secrets.yml"), s.currentEncryptionKey(), ""); err != nil {
		return backupWebError{Status: http.StatusInternalServerError, Message: "password removal failed"}
	}
	s.configMu.Lock()
	s.Config.Server.Backup.Encryption.Password = ""
	s.Config.Server.Backup.Encryption.PasswordUnreadable = false
	s.configMu.Unlock()
	s.auditAdminBackup(r, "password_removed", "")
	return nil
}

func anyComplianceStandardEnabled(standards map[string]bool) bool {
	for _, enabled := range standards {
		if enabled {
			return true
		}
	}
	return false
}

func (s *Server) testAdminBackupFromForm(r *http.Request) error {
	request := backupJSONRequest(r, map[string]string{"backup_file": r.FormValue("backup_file"), "password": r.FormValue("password")})
	response := httptest.NewRecorder()
	s.handleAdminBackupTest(response, request)
	return backupWebResponse(response)
}

func (s *Server) restoreAdminBackupFromForm(r *http.Request) error {
	request := backupJSONRequest(r, map[string]string{"backup_file": r.FormValue("backup_file"), "password": r.FormValue("password"), "scheduled_backup_password": r.FormValue("scheduled_backup_password"), "confirm": r.FormValue("confirm")})
	response := httptest.NewRecorder()
	s.handleAdminBackupRestore(response, request)
	return backupWebResponse(response)
}

func (s *Server) deleteAdminBackupFromForm(r *http.Request) error {
	id := chi.URLParam(r, "id")
	if !validAdminBackupID(id) || r.FormValue("confirm") != id {
		return backupWebError{Status: http.StatusBadRequest, Message: "backup confirmation failed"}
	}
	response := httptest.NewRecorder()
	request := r.Clone(r.Context())
	routeContext := chi.NewRouteContext()
	routeContext.URLParams.Add("id", id)
	request = request.WithContext(context.WithValue(request.Context(), chi.RouteCtxKey, routeContext))
	s.handleAdminBackup(response, request)
	return backupWebResponse(response)
}

func backupJSONRequest(r *http.Request, values map[string]string) *http.Request {
	body, _ := json.Marshal(values)
	request := r.Clone(r.Context())
	request.Body = io.NopCloser(bytes.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	return request
}

func backupWebResponse(response *httptest.ResponseRecorder) error {
	if response.Code >= 200 && response.Code < 300 {
		return nil
	}
	return backupWebError{Status: response.Code, Message: "backup action was refused"}
}

type backupWebResultContextKey struct{}

type backupWebResult struct {
	Status  int
	Message string
	Error   string
}

type backupWebError struct {
	Status  int
	Message string
}

func (e backupWebError) Error() string { return e.Message }

var (
	errBackupUnavailable        = backupWebError{Status: http.StatusServiceUnavailable, Message: "backup service is unavailable"}
	errBackupSettingsInvalid    = backupWebError{Status: http.StatusUnprocessableEntity, Message: "backup settings are invalid"}
	errBackupPasswordInvalid    = backupWebError{Status: http.StatusForbidden, Message: "backup password authentication or confirmation failed"}
	errBackupEncryptionRequired = backupWebError{Status: http.StatusConflict, Message: "compliance requires backup encryption"}
)
