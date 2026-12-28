package server

import (
	"html/template"
	"net/http"
	"strconv"
	"strings"

	templateengine "github.com/casapps/casspeed/src/server/template"
)

type adminBackupPageData struct {
	Path               string
	CSRF               string
	Backups            []adminBackupFile
	BackupListError    string
	Message            string
	ToastMessage       string
	Error              string
	DailyEnabled       bool
	HourlyEnabled      bool
	DailySchedule      string
	MaxBackups         int
	KeepWeekly         int
	KeepMonthly        int
	KeepYearly         int
	MaxTotalSize       string
	EncryptionActive   bool
	PasswordUnreadable bool
	Text               func(string) string
}

var adminBackupPageTemplate = template.Must(template.New("admin-backup-page").Funcs(template.FuncMap{"backupSize": formatBackupSize}).ParseFS(templateengine.FS, "admin/backup.tmpl"))

func (s *Server) renderAdminBackupPage(w http.ResponseWriter, r *http.Request) {
	if s.AdminHandler == nil || s.Config == nil {
		s.renderPrivatePageError(w, r, http.StatusServiceUnavailable)
		return
	}
	data := adminBackupPageData{
		Path: prefixPagePath(requestPathPrefix(r), "/server/"+configuredAdminPath(s.Config)+"/backup"),
		CSRF: s.issuePreferenceCSRF(w, r),
		Text: backupPageText(r),
	}
	if s.Config != nil {
		s.configMu.RLock()
		data.DailyEnabled = s.Config.Server.Scheduler.Tasks["backup_daily"].Enabled
		data.HourlyEnabled = s.Config.Server.Scheduler.Tasks["backup_hourly"].Enabled
		data.DailySchedule = s.Config.Server.Scheduler.Tasks["backup_daily"].Schedule
		retention := s.Config.Server.Backup.Retention
		data.MaxBackups = retention.MaxBackups
		data.KeepWeekly = retention.KeepWeekly
		data.KeepMonthly = retention.KeepMonthly
		data.KeepYearly = retention.KeepYearly
		data.MaxTotalSize = retention.MaxTotalSize
		data.EncryptionActive = s.Config.Server.Backup.Encryption.Password != "" || s.Config.Server.Backup.Encryption.PasswordUnreadable
		data.PasswordUnreadable = s.Config.Server.Backup.Encryption.PasswordUnreadable
		s.configMu.RUnlock()
	}
	if data.DailySchedule == "" {
		data.DailySchedule = "0 2 * * *"
	}
	if data.MaxBackups < 1 {
		data.MaxBackups = 1
	}
	if data.MaxTotalSize == "" {
		data.MaxTotalSize = "10%"
	}
	backups, err := s.adminBackupList()
	if err != nil {
		data.BackupListError = data.Text("backup_list_unavailable")
	} else {
		data.Backups = backups
	}
	if data.Backups == nil {
		data.Backups = []adminBackupFile{}
	}
	if r.URL.Query().Get("saved") == "1" {
		data.Message = data.Text("saved")
	}
	if r.URL.Query().Get("created") == "1" {
		data.Message = data.Text("created")
	}
	if r.URL.Query().Get("started") == "1" {
		data.ToastMessage = data.Text("backup_started")
	}
	if r.URL.Query().Get("error") != "" {
		data.Error = data.Text("action_failed")
	}
	if result, ok := r.Context().Value(backupWebResultContextKey{}).(backupWebResult); ok {
		if result.Error != "" {
			data.Error = data.Text("action_failed")
		}
		if result.Message == "restoring" {
			data.Message = data.Text("restoring")
		}
		if result.Status != 0 {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("X-Robots-Tag", "noindex, nofollow")
			w.WriteHeader(result.Status)
		}
	}
	var content strings.Builder
	if err := adminBackupPageTemplate.ExecuteTemplate(&content, "backup.tmpl", data); err != nil {
		s.renderPrivatePageError(w, r, http.StatusInternalServerError)
		return
	}
	s.AdminHandler.RenderContentPage(w, r, data.Text("title"), data.Text("description"), content.String())
}

func backupPageText(r *http.Request) func(string) string {
	catalog := serverAdminCatalog(r)
	return func(key string) string {
		value := catalog.T("admin.backup_page."+key, nil)
		if value != "admin.backup_page."+key {
			return value
		}
		if fallback, ok := backupPageEnglish[key]; ok {
			return fallback
		}
		return key
	}
}

var backupPageEnglish = map[string]string{
	"title":                   "Backups",
	"description":             "Create, verify, restore, and manage server backups.",
	"saved":                   "Backup settings saved.",
	"created":                 "Backup created successfully.",
	"backup_started":          "Backup started.",
	"restoring":               "The restore has started. The server is restarting.",
	"action_failed":           "The backup action could not be completed. Review the submitted values and server logs.",
	"settings":                "Backup schedule and retention",
	"daily_enabled":           "Enable scheduled daily backups",
	"hourly_enabled":          "Enable hourly incremental backups",
	"daily_schedule":          "Daily backup schedule (five-field cron)",
	"max_backups":             "Daily full backups to keep",
	"keep_weekly":             "Weekly backups to keep",
	"keep_monthly":            "Monthly backups to keep",
	"keep_yearly":             "Yearly backups to keep",
	"max_total_size":          "Maximum total backup size",
	"save_settings":           "Save settings",
	"encryption":              "Backup encryption",
	"encryption_enabled":      "Encrypted backups are enabled.",
	"encryption_disabled":     "Backups are not encrypted.",
	"password_unreadable":     "The stored encryption password cannot be read. Set a new password before creating encrypted backups.",
	"current_password":        "Current admin password",
	"new_password":            "New backup encryption password",
	"confirm_password":        "Confirm backup encryption password",
	"set_password":            "Set or change encryption password",
	"remove_password":         "Remove encryption password",
	"remove_password_confirm": "Confirm password removal with your current admin password",
	"manual_backup":           "Create a backup now",
	"optional_password":       "Optional archive password (leave blank to use the scheduled backup password)",
	"create_backup":           "Create backup",
	"inventory":               "Available backups",
	"empty":                   "No backups are available yet.",
	"name":                    "File",
	"created_at":              "Created",
	"size":                    "Size",
	"actions":                 "Actions",
	"download":                "Download",
	"test":                    "Verify backup",
	"archive_password":        "Archive password, if encrypted",
	"restore":                 "Restore backup",
	"scheduled_password":      "New scheduled-backup password for an encrypted restore",
	"restore_confirmation":    "Type RESTORE to replace live server data",
	"delete_confirmation":     "Type the backup file name to delete this backup",
	"delete":                  "Delete backup",
	"loading":                 "Working…",
	"backup_list_unavailable": "The backup inventory could not be loaded.",
}

func formatBackupSize(size int64) string {
	if size < 1024 {
		return strconv.FormatInt(size, 10) + " B"
	}
	units := []string{"KiB", "MiB", "GiB", "TiB"}
	value := float64(size)
	for _, unit := range units {
		value /= 1024
		if value < 1024 || unit == units[len(units)-1] {
			return strings.TrimRight(strings.TrimRight(strconv.FormatFloat(value, 'f', 1, 64), "0"), ".") + " " + unit
		}
	}
	return strconv.FormatInt(size, 10) + " B"
}
