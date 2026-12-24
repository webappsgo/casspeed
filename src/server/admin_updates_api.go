package server

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"runtime"
	"strings"
	"time"

	"github.com/casapps/casspeed/src/config"
	"github.com/casapps/casspeed/src/server/store"
	serviceManager "github.com/casapps/casspeed/src/svcmgr"
	"github.com/casapps/casspeed/src/update"
)

var serverStartedElevated = serviceManager.StartedElevated
var restartForStagedUpdate = func(s *Server) { s.RequestUpdateRestart() }

func (s *Server) handleAdminUpdatesAPI(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimSuffix(r.URL.Path, "/")
	switch {
	case strings.HasSuffix(path, "/updates/check"):
		if r.Method != http.MethodPost {
			methodNotAllowed(w, r, http.MethodPost)
			return
		}
		state, err := s.checkAdminUpdates(r.Context(), false)
		if err != nil {
			writeUserJSON(w, http.StatusBadGateway, map[string]any{"ok": false, "error": "UPDATE_CHECK_FAILED", "message": localizedHTTPMessage(r, http.StatusBadGateway),})
			return
		}
		writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"current": state.CurrentVersion, "latest": state.LatestVersion, "channel": state.Channel, "update_available": state.Available}})
	case strings.HasSuffix(path, "/updates/apply"):
		if r.Method != http.MethodPost {
			methodNotAllowed(w, r, http.MethodPost)
			return
		}
		s.applyAdminUpdate(w, r, true)
	case strings.HasSuffix(path, "/updates/dismiss"):
		if r.Method != http.MethodPost {
			methodNotAllowed(w, r, http.MethodPost)
			return
		}
		s.dismissAdminUpdate(w, r, true)
	case strings.HasSuffix(path, "/updates"):
		s.adminUpdateSettingsAPI(w, r)
	default:
		http.NotFound(w, r)
	}
}

func (s *Server) adminUpdateSettingsAPI(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		if s.Config == nil {
			writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": "UPDATE_SETTINGS_UNAVAILABLE", "message": localizedHTTPMessage(r, http.StatusServiceUnavailable),})
			return
		}
		s.configMu.RLock()
		settings := s.Config.Server.Update
		channel := settings.Branch
		s.configMu.RUnlock()
		var state *store.UpdateCheckState
		var stateErr error
		stateUnavailable := s.SchedulerStore == nil
		if s.SchedulerStore != nil {
			state, stateErr = s.SchedulerStore.GetUpdateCheckState(r.Context())
			if errors.Is(stateErr, sql.ErrNoRows) {
				stateErr = nil
			}
			stateUnavailable = stateErr != nil
		}
		if channel == "" {
			channel = "stable"
		}
		stagedVersion, stagedErr := update.StagedVersion(s.DataDir, "casspeed")
		rollout, rolloutErr := s.getClusterUpdateRollout(r.Context())
		if stateErr != nil {
			state = nil
		}
		var checkState map[string]any
		if state != nil {
			checkState = map[string]any{
				"channel": state.Channel, "current_version": state.CurrentVersion,
				"latest_version": state.LatestVersion, "available": state.Available,
				"checked_at": state.CheckedAt.UTC().Format(time.RFC3339),
			}
		}
		writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{
			"branch": channel, "auto_install": settings.AutoInstall, "defer_days": settings.DeferDays,
			"cli_min_version": settings.CLIMinVersion, "agent_min_version": settings.AgentMinVersion,
			"current_version": s.version, "channel": channel, "staged_version": stagedVersion,
			"pending_update": stagedVersion != "", "check_state": checkState, "state_error": stateUnavailable, "staged_error": stagedErr != nil,
			"cluster_rollout": rollout, "cluster_rollout_error": rolloutErr != nil,
		}})
	case http.MethodPatch:
		var patch struct {
			Branch          *string `json:"branch"`
			AutoInstall     *bool   `json:"auto_install"`
			DeferDays       *int    `json:"defer_days"`
			CLIMinVersion   *string `json:"cli_min_version"`
			AgentMinVersion *string `json:"agent_min_version"`
		}
		if decodeAdminPatch(w, r, &patch) != nil || patch.Branch == nil && patch.AutoInstall == nil && patch.DeferDays == nil && patch.CLIMinVersion == nil && patch.AgentMinVersion == nil {
			writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "VALIDATION_FAILED", "message": localizedHTTPMessage(r, http.StatusBadRequest),})
			return
		}
		if s.Config == nil {
			writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": "UPDATE_SETTINGS_UNAVAILABLE", "message": localizedHTTPMessage(r, http.StatusServiceUnavailable),})
			return
		}
		s.configMu.Lock()
		previous := *s.Config
		settings := &s.Config.Server.Update
		if patch.Branch != nil {
			settings.Branch = strings.TrimSpace(*patch.Branch)
		}
		if patch.AutoInstall != nil {
			settings.AutoInstall = *patch.AutoInstall
		}
		if patch.DeferDays != nil {
			settings.DeferDays = *patch.DeferDays
		}
		if patch.CLIMinVersion != nil {
			settings.CLIMinVersion = strings.TrimSpace(*patch.CLIMinVersion)
		}
		if patch.AgentMinVersion != nil {
			settings.AgentMinVersion = strings.TrimSpace(*patch.AgentMinVersion)
		}
		if (settings.Branch != "stable" && settings.Branch != "beta" && settings.Branch != "devel") || settings.DeferDays < 0 || settings.DeferDays > 365 || len(settings.CLIMinVersion) > 64 || len(settings.AgentMinVersion) > 64 || update.ValidateMinimumVersion(settings.Branch, settings.CLIMinVersion) != nil {
			*s.Config = previous
			s.configMu.Unlock()
			writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "VALIDATION_FAILED", "message": localizedHTTPMessage(r, http.StatusBadRequest),})
			return
		}
		if update.ValidateAgentMinimumVersion(settings.Branch, settings.AgentMinVersion) != nil {
			*s.Config = previous
			s.configMu.Unlock()
			writeUserJSON(w, http.StatusUnprocessableEntity, map[string]any{"ok": false, "error": "VALIDATION_FAILED", "message": localizedHTTPMessage(r, http.StatusUnprocessableEntity),})
			return
		}
		if err := s.Config.Validate(); err != nil {
			*s.Config = previous
			s.configMu.Unlock()
			writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "VALIDATION_FAILED", "message": localizedHTTPMessage(r, http.StatusBadRequest),})
			return
		}
		if err := config.Save(s.Config, s.ConfigPath); err != nil {
			*s.Config = previous
			s.configMu.Unlock()
			writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "UPDATE_SETTINGS_SAVE_FAILED", "message": localizedHTTPMessage(r, http.StatusInternalServerError),})
			return
		}
		updated := s.Config.Server.Update
		s.configMu.Unlock()
		writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{
			"branch": updated.Branch, "auto_install": updated.AutoInstall, "defer_days": updated.DeferDays,
			"cli_min_version": updated.CLIMinVersion, "agent_min_version": updated.AgentMinVersion,
		}})
	default:
		methodNotAllowed(w, r, "GET, PATCH")
	}
}

func (s *Server) checkAdminUpdates(ctx context.Context, scheduled bool) (*store.UpdateCheckState, error) {
	if s.SchedulerStore == nil || s.Config == nil {
		return nil, errors.New("update check persistence is unavailable")
	}
	s.configMu.RLock()
	branch := s.Config.Server.Update.Branch
	deferDays := s.Config.Server.Update.DeferDays
	buildEpoch := parseBuildEpoch(s.Config.Runtime.BuildEpoch)
	s.configMu.RUnlock()
	if branch == "" {
		branch = "stable"
	}
	checker := newScheduledUpdateChecker(&update.Config{Enabled: true, RepoOwner: "casapps", RepoName: "casspeed", Branch: branch, CurrentVer: s.version, BuildEpoch: buildEpoch})
	checkedAt := time.Now().UTC()
	release, err := checker.CheckForUpdatesForChannelContext(ctx, branch, deferDays, scheduled, checkedAt)
	if err != nil {
		return nil, err
	}
	latestVersion := s.version
	available := release != nil && release.Eligible && !release.Deferred && release.Version != ""
	if available {
		latestVersion = release.Version
	}
	state := &store.UpdateCheckState{ID: "server", Channel: branch, CurrentVersion: s.version, LatestVersion: latestVersion, Available: available, CheckedAt: checkedAt}
	if err := s.SchedulerStore.SaveUpdateCheckState(ctx, *state); err != nil {
		return nil, err
	}
	return state, nil
}

func (s *Server) applyAdminUpdate(w http.ResponseWriter, r *http.Request, api bool) {
	confirm := r.FormValue("confirm")
	if api {
		var body struct {
			Confirm string `json:"confirm"`
		}
		if decodeAdminPatch(w, r, &body) != nil {
			writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "VALIDATION_FAILED", "message": localizedHTTPMessage(r, http.StatusBadRequest),})
			return
		}
		confirm = body.Confirm
	}
	if confirm != "UPDATE" {
		s.writeAdminUpdateResult(w, r, api, http.StatusBadRequest, "CONFIRMATION_REQUIRED", nil)
		return
	}
	if !serverStartedElevated() || runtime.GOOS == "windows" {
		manual := "Run sudo casspeed --update yes to apply this system update."
		if runtime.GOOS == "windows" {
			manual = "Run casspeed --update yes from an elevated prompt to apply this update."
		}
		s.writeAdminUpdateResult(w, r, api, http.StatusConflict, "NOT_ELEVATED", map[string]string{"manual_command": manual})
		return
	}
	state, err := s.checkAdminUpdates(r.Context(), false)
	if err != nil || state == nil || !state.Available {
		s.writeAdminUpdateResult(w, r, api, http.StatusConflict, "NO_UPDATE_AVAILABLE", nil)
		return
	}
	s.configMu.RLock()
	branch := s.Config.Server.Update.Branch
	if branch == "" {
		branch = "stable"
	}
	buildEpoch := parseBuildEpoch(s.Config.Runtime.BuildEpoch)
	s.configMu.RUnlock()
	checker := newScheduledUpdateChecker(&update.Config{Enabled: true, RepoOwner: "casapps", RepoName: "casspeed", Branch: branch, CurrentVer: s.version, BuildEpoch: buildEpoch})
	checkedAt := time.Now().UTC()
	release, err := checker.CheckForUpdatesForChannelContext(r.Context(), branch, 0, false, checkedAt)
	if err != nil || release == nil || !release.Eligible || release.Version != state.LatestVersion {
		s.writeAdminUpdateResult(w, r, api, http.StatusBadGateway, "UPDATE_RELEASE_UNAVAILABLE", nil)
		return
	}
	stager, ok := checker.(scheduledUpdateStager)
	if !ok || s.DataDir == "" {
		s.writeAdminUpdateResult(w, r, api, http.StatusServiceUnavailable, "UPDATE_STAGING_UNAVAILABLE", nil)
		return
	}
	if err := stager.StageUpdate(r.Context(), release, s.DataDir); err != nil {
		s.writeAdminUpdateResult(w, r, api, http.StatusBadGateway, "UPDATE_STAGE_FAILED", nil)
		return
	}
	if s.Logger != nil {
		s.Logger.AuditLog("update.staged", map[string]interface{}{"version": release.Version})
	}
	s.writeAdminUpdateResult(w, r, api, http.StatusAccepted, "", map[string]string{"status": "staged", "version": release.Version})
	restartForStagedUpdate(s)
}

func (s *Server) dismissAdminUpdate(w http.ResponseWriter, r *http.Request, api bool) {
	version := r.FormValue("version")
	if api {
		var body struct {
			Version string `json:"version"`
		}
		if decodeAdminPatch(w, r, &body) != nil {
			writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "VALIDATION_FAILED", "message": localizedHTTPMessage(r, http.StatusBadRequest),})
			return
		}
		version = body.Version
	}
	if s.SchedulerStore == nil {
		s.writeAdminUpdateResult(w, r, api, http.StatusServiceUnavailable, "UPDATE_STATE_UNAVAILABLE", nil)
		return
	}
	state, err := s.SchedulerStore.GetUpdateCheckState(r.Context())
	if err != nil || state == nil || !state.Available || version != state.LatestVersion {
		s.writeAdminUpdateResult(w, r, api, http.StatusConflict, "UPDATE_VERSION_MISMATCH", nil)
		return
	}
	adminID, ok := adminIDFromRequest(r)
	if !ok {
		s.writeAdminUpdateResult(w, r, api, http.StatusUnauthorized, "ADMIN_ID_REQUIRED", nil)
		return
	}
	preferences, ok := s.Store.(store.AdminPreferenceStore)
	if !ok {
		s.writeAdminUpdateResult(w, r, api, http.StatusServiceUnavailable, "ADMIN_PREFERENCES_UNAVAILABLE", nil)
		return
	}
	if err := preferences.SetAdminPreference(r.Context(), adminID, "update_dismissed_version", version); err != nil {
		s.writeAdminUpdateResult(w, r, api, http.StatusInternalServerError, "ADMIN_PREFERENCE_SAVE_FAILED", nil)
		return
	}
	s.writeAdminUpdateResult(w, r, api, http.StatusOK, "", map[string]string{"dismissed_version": version})
}

func (s *Server) writeAdminUpdateResult(w http.ResponseWriter, r *http.Request, api bool, status int, errorCode string, data any) {
	if api {
		if errorCode != "" {
			body := map[string]any{"ok": false, "error": errorCode}
			if extra, ok := data.(map[string]string); ok {
				for key, value := range extra {
					body[key] = value
				}
			}
			writeUserJSON(w, status, body)
			return
		}
		writeUserJSON(w, status, map[string]any{"ok": true, "data": data})
		return
	}
	if errorCode != "" {
		if errorCode == "NOT_ELEVATED" && s.AdminHandler != nil {
			catalog := serverAdminCatalog(r)
			pageData := adminUpdatesPageData{
				Path: strings.TrimSuffix(r.URL.Path, "/apply"), CurrentVersion: s.version,
				UpdateStatus:  catalog.T("admin.updates_page.unknown", nil),
				CheckedAt:     catalog.T("admin.updates_page.never", nil),
				LatestVersion: catalog.T("admin.updates_page.unknown", nil),
				TaskStatus:    catalog.T("admin.updates_page.no_scheduled_check", nil),
				Error:         catalog.T("admin.updates_page.not_elevated", nil),
				Text:          func(key string) string { return catalog.T("admin.updates_page."+key, nil) },
			}
			if extra, ok := data.(map[string]string); ok {
				pageData.ManualCommand = extra["manual_command"]
			}
			pageData.CSRF = s.issuePreferenceCSRF(w, r)
			var content strings.Builder
			if err := adminUpdatesPageTemplate.Execute(&content, pageData); err == nil {
				w.WriteHeader(status)
				s.AdminHandler.RenderContentPage(w, r, pageData.Text("title"), pageData.Text("description"), content.String())
				return
			}
		}
		switch status {
		case http.StatusBadRequest:
			s.renderPrivatePageError(w, r, status)
		case http.StatusUnauthorized, http.StatusForbidden:
			s.renderPrivatePageError(w, r, http.StatusForbidden)
		case http.StatusConflict:
			s.renderPrivatePageError(w, r, status)
		default:
			s.renderPrivatePageError(w, r, http.StatusServiceUnavailable)
		}
		return
	}
	if strings.HasSuffix(r.URL.Path, "/apply") {
		http.Redirect(w, r, strings.TrimSuffix(r.URL.Path, "/apply"), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, strings.TrimSuffix(r.URL.Path, "/dismiss"), http.StatusSeeOther)
}
