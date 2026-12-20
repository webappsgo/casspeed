package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/casapps/casspeed/src/admin"
	"github.com/casapps/casspeed/src/config"
	"github.com/casapps/casspeed/src/server/model"
	"github.com/casapps/casspeed/src/server/store"
	"github.com/casapps/casspeed/src/update"
)

type updateApplyServiceFake struct {
	release    *update.Release
	checkCount int
	staged     string
}

func (fake *updateApplyServiceFake) CheckForUpdatesForChannelContext(_ context.Context, _ string, _ int, _ bool, _ time.Time) (*update.Release, error) {
	fake.checkCount++
	return fake.release, nil
}

func (fake *updateApplyServiceFake) StageUpdate(_ context.Context, release *update.Release, dataDir string) error {
	fake.staged = release.Version + "@" + dataDir
	return nil
}

func TestAdminUpdatesPageChecksAndPersistsManualResult(t *testing.T) {
	stateStore, err := store.NewSchedulerSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = stateStore.Close() })
	cfg := config.Default()
	cfg.Server.Update.Branch = "beta"
	cfg.Server.Update.DeferDays = 30
	s := minimalServer()
	s.Config = cfg
	s.SchedulerStore = stateStore
	s.version = "1.2.3"
	s.AdminHandler = admin.NewHandler(nil)
	s.AdminHandler.ConfigureChrome(nil, nil)
	called := false
	newScheduledUpdateChecker = func(*update.Config) scheduledUpdateChecker {
		return scheduledUpdateCheckerFunc(func(branch string, deferDays int, scheduled bool, _ time.Time) (*update.Release, error) {
			called = true
			if branch != "beta" || deferDays != 30 || scheduled {
				t.Fatalf("manual check parameters = %q, %d, %t", branch, deferDays, scheduled)
			}
			return &update.Release{Version: "1.2.4", Eligible: true}, nil
		})
	}
	defer func() {
		newScheduledUpdateChecker = func(cfg *update.Config) scheduledUpdateChecker { return update.NewService(cfg) }
	}()

	csrf := strings.Repeat("c", 43)
	form := url.Values{"csrf_token": {csrf}}
	req := httptest.NewRequest(http.MethodPost, "http://example.test/server/administration/updates/check", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "http://example.test")
	req.AddCookie(&http.Cookie{Name: preferenceCSRFCookie, Value: csrf})
	recorder := httptest.NewRecorder()
	s.handleAdminUpdatesPage(recorder, req)
	if !called || recorder.Code != http.StatusSeeOther || recorder.Header().Get("Location") != "/server/administration/updates?update_check=success" {
		t.Fatalf("manual update check response = %d, called=%t, body=%s", recorder.Code, called, recorder.Body.String())
	}
	state, err := stateStore.GetUpdateCheckState(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if state.Channel != "beta" || state.CurrentVersion != "1.2.3" || state.LatestVersion != "1.2.4" || !state.Available {
		t.Fatalf("persisted update check = %#v", state)
	}
	page := httptest.NewRecorder()
	s.handleAdminUpdatesPage(page, httptest.NewRequest(http.MethodGet, "http://example.test"+recorder.Header().Get("Location"), nil))
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "Update check completed successfully") || !strings.Contains(page.Body.String(), "An update is available.") {
		t.Fatalf("manual update check redirect target = %d, %s", page.Code, page.Body.String())
	}
}

func TestAdminUpdatesPageRejectsInvalidCSRF(t *testing.T) {
	s := minimalServer()
	requestForm := url.Values{"csrf_token": {strings.Repeat("a", 43)}}
	req := httptest.NewRequest(http.MethodPost, "http://example.test/server/administration/updates/check", strings.NewReader(requestForm.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "http://example.test")
	req.AddCookie(&http.Cookie{Name: preferenceCSRFCookie, Value: strings.Repeat("b", 43)})
	recorder := httptest.NewRecorder()
	s.handleAdminUpdatesPage(recorder, req)
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("invalid CSRF status = %d, want %d", recorder.Code, http.StatusForbidden)
	}
}

func TestAdminUpdatesPageKeepsAvailableBannerUntilVersionOrChannelChanges(t *testing.T) {
	stateStore, err := store.NewSchedulerSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = stateStore.Close() })
	s := minimalServer()
	s.Config.Server.Update.Branch = "stable"
	s.SchedulerStore = stateStore
	s.AdminHandler = admin.NewHandler(nil)
	s.AdminHandler.ConfigureChrome(nil, nil)
	s.version = "1.2.3"
	if err := stateStore.SaveUpdateCheckState(context.Background(), store.UpdateCheckState{
		ID: "server", Channel: "stable", CurrentVersion: "1.2.3", LatestVersion: "1.2.4",
		Available: true, CheckedAt: time.Now().UTC().Add(-72 * time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	s.handleAdminUpdatesPage(response, httptest.NewRequest(http.MethodGet, "/server/administration/updates", nil))
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `aria-labelledby="update-available-heading"`) {
		t.Fatalf("stale available update banner = %d, body=%s", response.Code, response.Body.String())
	}
	state := store.UpdateCheckState{
		ID: "server", Channel: "beta", CurrentVersion: "1.2.3", LatestVersion: "1.2.4",
		Available: true, CheckedAt: time.Now().UTC(),
	}
	if err := stateStore.SaveUpdateCheckState(context.Background(), state); err != nil {
		t.Fatal(err)
	}
	response = httptest.NewRecorder()
	s.handleAdminUpdatesPage(response, httptest.NewRequest(http.MethodGet, "/server/administration/updates", nil))
	if strings.Contains(response.Body.String(), `aria-labelledby="update-available-heading"`) {
		t.Fatal("banner remained visible for a different release channel")
	}
}

func TestAdminUpdateNotElevatedPageShowsManualCommand(t *testing.T) {
	s := minimalServer()
	s.AdminHandler = admin.NewHandler(nil)
	s.AdminHandler.ConfigureChrome(nil, nil)
	req := httptest.NewRequest(http.MethodPost, "/server/administration/updates/apply", nil)
	response := httptest.NewRecorder()
	s.writeAdminUpdateResult(response, req, false, http.StatusConflict, "NOT_ELEVATED", map[string]string{"manual_command": "sudo casspeed --update yes"})
	if response.Code != http.StatusConflict || !strings.Contains(response.Body.String(), "sudo casspeed --update yes") || !strings.Contains(response.Body.String(), "permission to replace its installation") {
		t.Fatalf("not-elevated update response = %d, %s", response.Code, response.Body.String())
	}
}

func TestAdminUpdateApplyStagesReleaseAndRequestsRestart(t *testing.T) {
	stateStore, err := store.NewSchedulerSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = stateStore.Close() })
	s := minimalServer()
	s.SchedulerStore = stateStore
	s.Config.Server.Update.Branch = "stable"
	s.version = "1.2.3"
	s.DataDir = t.TempDir()
	fake := &updateApplyServiceFake{release: &update.Release{Version: "1.2.4", Eligible: true}}
	previousChecker := newScheduledUpdateChecker
	previousElevated := serverStartedElevated
	previousRestart := restartForStagedUpdate
	newScheduledUpdateChecker = func(*update.Config) scheduledUpdateChecker { return fake }
	serverStartedElevated = func() bool { return true }
	restarted := false
	restartForStagedUpdate = func(*Server) { restarted = true }
	t.Cleanup(func() {
		newScheduledUpdateChecker = previousChecker
		serverStartedElevated = previousElevated
		restartForStagedUpdate = previousRestart
	})
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/updates/apply", strings.NewReader(`{"confirm":"UPDATE"}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	s.handleAdminUpdatesAPI(response, request)
	if response.Code != http.StatusAccepted || fake.checkCount != 2 || fake.staged != "1.2.4@"+s.DataDir || !restarted {
		t.Fatalf("apply result = status %d, checks=%d, staged=%q, restarted=%t, body=%s", response.Code, fake.checkCount, fake.staged, restarted, response.Body.String())
	}
	if !strings.Contains(response.Body.String(), `"status":"staged"`) || !strings.Contains(response.Body.String(), `"version":"1.2.4"`) {
		t.Fatalf("apply response does not report staged release: %s", response.Body.String())
	}
}

func TestAdminUpdateApplyRejectsNonElevatedProcess(t *testing.T) {
	s := minimalServer()
	previousElevated := serverStartedElevated
	serverStartedElevated = func() bool { return false }
	t.Cleanup(func() { serverStartedElevated = previousElevated })
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/updates/apply", strings.NewReader(`{"confirm":"UPDATE"}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	s.handleAdminUpdatesAPI(response, request)
	if response.Code != http.StatusConflict || !strings.Contains(response.Body.String(), `"error":"NOT_ELEVATED"`) || !strings.Contains(response.Body.String(), `"manual_command"`) {
		t.Fatalf("non-elevated apply result = %d, %s", response.Code, response.Body.String())
	}
}

func TestAdminUpdatesAPISupportsSettingsStatusAndChecks(t *testing.T) {
	stateStore, err := store.NewSchedulerSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = stateStore.Close() })
	s := minimalServer()
	s.Config.Server.Update.Branch = "stable"
	s.ConfigPath = t.TempDir() + "/server.yml"
	s.DataDir = t.TempDir()
	s.SchedulerStore = stateStore
	s.version = "1.2.3"
	patch := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/updates", strings.NewReader(`{"branch":"beta","auto_install":true,"defer_days":20}`))
	patch.Header.Set("Content-Type", "application/json")
	patchResponse := httptest.NewRecorder()
	s.handleAdminUpdatesAPI(patchResponse, patch)
	if patchResponse.Code != http.StatusOK || s.Config.Server.Update.Branch != "beta" || !s.Config.Server.Update.AutoInstall || s.Config.Server.Update.DeferDays != 20 {
		t.Fatalf("update settings patch = %d, %+v, %s", patchResponse.Code, s.Config.Server.Update, patchResponse.Body.String())
	}
	if !strings.Contains(patchResponse.Body.String(), `"branch":"beta"`) {
		t.Fatalf("update settings response does not use the documented JSON field names: %s", patchResponse.Body.String())
	}
	invalidMinimum := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/updates", strings.NewReader(`{"cli_min_version":"1.2.3"}`))
	invalidMinimum.Header.Set("Content-Type", "application/json")
	invalidMinimumResponse := httptest.NewRecorder()
	s.handleAdminUpdatesAPI(invalidMinimumResponse, invalidMinimum)
	if invalidMinimumResponse.Code != http.StatusBadRequest || s.Config.Server.Update.CLIMinVersion != "" {
		t.Fatalf("invalid channel minimum accepted: status=%d min=%q body=%s", invalidMinimumResponse.Code, s.Config.Server.Update.CLIMinVersion, invalidMinimumResponse.Body.String())
	}
	getResponse := httptest.NewRecorder()
	s.handleAdminUpdatesAPI(getResponse, httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/updates", nil))
	if getResponse.Code != http.StatusOK || !strings.Contains(getResponse.Body.String(), `"channel":"beta"`) || !strings.Contains(getResponse.Body.String(), `"pending_update":false`) || !strings.Contains(getResponse.Body.String(), `"state_error":false`) {
		t.Fatalf("update settings GET = %d, %s", getResponse.Code, getResponse.Body.String())
	}
	called := false
	newScheduledUpdateChecker = func(*update.Config) scheduledUpdateChecker {
		return scheduledUpdateCheckerFunc(func(branch string, deferDays int, scheduled bool, _ time.Time) (*update.Release, error) {
			called = true
			if branch != "beta" || deferDays != 20 || scheduled {
				t.Fatalf("manual API check arguments = %q, %d, %t", branch, deferDays, scheduled)
			}
			return &update.Release{Version: "1.2.4", Eligible: true}, nil
		})
	}
	defer func() {
		newScheduledUpdateChecker = func(cfg *update.Config) scheduledUpdateChecker { return update.NewService(cfg) }
	}()
	checkResponse := httptest.NewRecorder()
	s.handleAdminUpdatesAPI(checkResponse, httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/updates/check", nil))
	if !called || checkResponse.Code != http.StatusOK || !strings.Contains(checkResponse.Body.String(), `"update_available":true`) {
		t.Fatalf("update check API = %d, called=%t, %s", checkResponse.Code, called, checkResponse.Body.String())
	}
	state, err := stateStore.GetUpdateCheckState(context.Background())
	if err != nil || state.LatestVersion != "1.2.4" || !state.Available {
		t.Fatalf("persisted manual API check = %#v, %v", state, err)
	}
	getAfterCheck := httptest.NewRecorder()
	s.handleAdminUpdatesAPI(getAfterCheck, httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/updates", nil))
	if !strings.Contains(getAfterCheck.Body.String(), `"check_state":{"available":true`) || strings.Contains(getAfterCheck.Body.String(), `"check_state":{"ID"`) {
		t.Fatalf("persisted update check JSON fields are not canonical: %s", getAfterCheck.Body.String())
	}
	database, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	account := &model.Admin{Username: "update-preference-admin", Password: admin.HashPassword("correct horse battery"), Role: "admin", Enabled: true}
	if err := database.CreateAdmin(context.Background(), account); err != nil {
		t.Fatal(err)
	}
	s.Store = database
	dismissRequest := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/updates/dismiss", strings.NewReader(`{"version":"1.2.4"}`))
	dismissRequest.Header.Set("Content-Type", "application/json")
	identity := apiTokenIdentity{ID: "admin-" + strconv.Itoa(account.ID), Owner: "admin:" + strconv.Itoa(account.ID), Admin: true, Scope: "global"}
	dismissRequest = dismissRequest.WithContext(context.WithValue(dismissRequest.Context(), apiTokenContextKey{}, identity))
	dismissResponse := httptest.NewRecorder()
	s.handleAdminUpdatesAPI(dismissResponse, dismissRequest)
	if dismissResponse.Code != http.StatusOK {
		t.Fatalf("admin update dismiss API = %d, %s", dismissResponse.Code, dismissResponse.Body.String())
	}
	if dismissed, err := database.GetAdminPreference(context.Background(), account.ID, "update_dismissed_version"); err != nil || dismissed != "1.2.4" {
		t.Fatalf("persisted per-admin dismissal = %q, %v", dismissed, err)
	}
}

func TestAdminUpdatesAPIRejectsDevelAgentMinimum(t *testing.T) {
	s := minimalServer()
	s.Config.Server.Update.Branch = "devel"
	request := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/updates", strings.NewReader(`{"agent_min_version":"abcdef0"}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	s.handleAdminUpdatesAPI(response, request)
	if response.Code != http.StatusUnprocessableEntity || s.Config.Server.Update.AgentMinVersion != "" {
		t.Fatalf("devel agent minimum accepted: status=%d min=%q body=%s", response.Code, s.Config.Server.Update.AgentMinVersion, response.Body.String())
	}
}
