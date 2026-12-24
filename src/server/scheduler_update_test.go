package server

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/casapps/casspeed/src/config"
	"github.com/casapps/casspeed/src/server/store"
	"github.com/casapps/casspeed/src/update"
)

type scheduledUpdateCheckerFunc func(string, int, bool, time.Time) (*update.Release, error)

func (f scheduledUpdateCheckerFunc) CheckForUpdatesForChannelContext(_ context.Context, channel string, deferDays int, scheduled bool, now time.Time) (*update.Release, error) {
	return f(channel, deferDays, scheduled, now)
}

type scheduledUpdateCheckerWithStage struct {
	scheduledUpdateCheckerFunc
	stageErr error
	staged   int
}

func (c *scheduledUpdateCheckerWithStage) StageUpdate(_ context.Context, _ *update.Release, _ string) error {
	c.staged++
	return c.stageErr
}

func TestScheduledUpdateCheckPersistsSuccessfulCurrentResult(t *testing.T) {
	stateStore, err := store.NewSchedulerSQLiteStore(filepath.Join(t.TempDir(), "server.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = stateStore.Close() })
	cfg := config.Default()
	cfg.Server.Update.Branch = "beta"
	cfg.Server.Update.DeferDays = 12
	server := &Server{Config: cfg, SchedulerStore: stateStore, version: "1.2.3"}
	var gotChannel string
	newScheduledUpdateChecker = func(*update.Config) scheduledUpdateChecker {
		return scheduledUpdateCheckerFunc(func(channel string, deferDays int, scheduled bool, _ time.Time) (*update.Release, error) {
			gotChannel = channel
			if deferDays != 12 || !scheduled {
				t.Fatalf("check parameters defer_days=%d scheduled=%t", deferDays, scheduled)
			}
			return nil, nil
		})
	}
	defer func() {
		newScheduledUpdateChecker = func(cfg *update.Config) scheduledUpdateChecker { return update.NewService(cfg) }
	}()
	if err := server.runScheduledUpdateCheck(context.Background()); err != nil {
		t.Fatal(err)
	}
	if gotChannel != "beta" {
		t.Fatalf("checked channel = %q, want beta", gotChannel)
	}
	state, err := stateStore.GetUpdateCheckState(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if state.Channel != "beta" || state.CurrentVersion != "1.2.3" || state.LatestVersion != "1.2.3" || state.Available || state.CheckedAt.IsZero() {
		t.Fatalf("persisted update state = %#v", state)
	}
}

func TestScheduledUpdateCheckFailureDoesNotReplaceSuccessfulState(t *testing.T) {
	stateStore, err := store.NewSchedulerSQLiteStore(filepath.Join(t.TempDir(), "server.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = stateStore.Close() })
	ctx := context.Background()
	previous := store.UpdateCheckState{ID: "server", Channel: "stable", CurrentVersion: "1.2.3", LatestVersion: "1.2.3", CheckedAt: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)}
	if err := stateStore.SaveUpdateCheckState(ctx, previous); err != nil {
		t.Fatal(err)
	}
	server := &Server{Config: config.Default(), SchedulerStore: stateStore, version: "1.2.3"}
	checkErr := errors.New("network unavailable")
	newScheduledUpdateChecker = func(*update.Config) scheduledUpdateChecker {
		return scheduledUpdateCheckerFunc(func(string, int, bool, time.Time) (*update.Release, error) { return nil, checkErr })
	}
	defer func() {
		newScheduledUpdateChecker = func(cfg *update.Config) scheduledUpdateChecker { return update.NewService(cfg) }
	}()
	if err := server.runScheduledUpdateCheck(ctx); !errors.Is(err, checkErr) {
		t.Fatalf("scheduled update error = %v, want %v", err, checkErr)
	}
	got, err := stateStore.GetUpdateCheckState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !got.CheckedAt.Equal(previous.CheckedAt) || got.LatestVersion != previous.LatestVersion {
		t.Fatalf("failed check replaced successful state: %#v", got)
	}
}

func TestScheduledUpdateNotificationFailureRetriesWithoutDuplicateSuccess(t *testing.T) {
	stateStore, err := store.NewSchedulerSQLiteStore(filepath.Join(t.TempDir(), "server.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = stateStore.Close() })
	applicationStore, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = applicationStore.Close() })
	cfg := config.Default()
	cfg.Server.Notifications.UpdateAvailable = true
	server := &Server{Config: cfg, Store: applicationStore, SchedulerStore: stateStore, version: "1.2.3"}
	previousChecker := newScheduledUpdateChecker
	previousNotifier := notifyScheduledUpdateAvailable
	newScheduledUpdateChecker = func(*update.Config) scheduledUpdateChecker {
		return scheduledUpdateCheckerFunc(func(string, int, bool, time.Time) (*update.Release, error) {
			return &update.Release{Version: "1.2.4", Eligible: true}, nil
		})
	}
	t.Cleanup(func() {
		newScheduledUpdateChecker = previousChecker
		notifyScheduledUpdateAvailable = previousNotifier
	})
	checkErr := errors.New("notification database unavailable")
	notifyCalls := 0
	notifyScheduledUpdateAvailable = func(_ *Server, _ context.Context, _, _ string) error {
		notifyCalls++
		if notifyCalls == 1 {
			return checkErr
		}
		return nil
	}
	ctx := context.Background()
	if err := server.runScheduledUpdateCheck(ctx); !errors.Is(err, checkErr) {
		t.Fatalf("first scheduled check error = %v, want notification error", err)
	}
	if marker, err := stateStore.GetUpdateCheckState(ctx); err != nil || marker.NotifiedVersion != "" {
		t.Fatalf("failed notification marker=%q err=%v", marker.NotifiedVersion, err)
	}
	if err := server.runScheduledUpdateCheck(ctx); err != nil {
		t.Fatalf("retry scheduled check: %v", err)
	}
	if err := server.runScheduledUpdateCheck(ctx); err != nil {
		t.Fatalf("subsequent scheduled check: %v", err)
	}
	if notifyCalls != 2 {
		t.Fatalf("update notification calls = %d, want retry once then suppress", notifyCalls)
	}
	if marker, err := stateStore.GetUpdateCheckState(ctx); err != nil || marker.NotifiedVersion != "1.2.4" {
		t.Fatalf("successful notification marker=%q err=%v", marker.NotifiedVersion, err)
	}
}

func TestScheduledUpdateCheckDoesNotConsumeNotificationWhileGloballyDisabled(t *testing.T) {
	stateStore, err := store.NewSchedulerSQLiteStore(filepath.Join(t.TempDir(), "server.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = stateStore.Close() })
	applicationStore, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = applicationStore.Close() })
	cfg := config.Default()
	server := &Server{Config: cfg, Store: applicationStore, SchedulerStore: stateStore, version: "1.2.3"}
	previousChecker := newScheduledUpdateChecker
	previousNotifier := notifyScheduledUpdateAvailable
	newScheduledUpdateChecker = func(*update.Config) scheduledUpdateChecker {
		return scheduledUpdateCheckerFunc(func(string, int, bool, time.Time) (*update.Release, error) {
			return &update.Release{Version: "1.2.4", Eligible: true}, nil
		})
	}
	notifyCalls := 0
	notifyScheduledUpdateAvailable = func(*Server, context.Context, string, string) error {
		notifyCalls++
		return nil
	}
	t.Cleanup(func() {
		newScheduledUpdateChecker = previousChecker
		notifyScheduledUpdateAvailable = previousNotifier
	})
	ctx := context.Background()
	if err := server.runScheduledUpdateCheck(ctx); err != nil {
		t.Fatal(err)
	}
	if marker, err := stateStore.GetUpdateCheckState(ctx); err != nil || marker.NotifiedVersion != "" || notifyCalls != 0 {
		t.Fatalf("disabled update notification was consumed: marker=%q calls=%d err=%v", marker.NotifiedVersion, notifyCalls, err)
	}
	cfg.Server.Notifications.UpdateAvailable = true
	if err := server.runScheduledUpdateCheck(ctx); err != nil {
		t.Fatal(err)
	}
	if marker, err := stateStore.GetUpdateCheckState(ctx); err != nil || marker.NotifiedVersion != "1.2.4" || notifyCalls != 1 {
		t.Fatalf("enabled update notification was not delivered once: marker=%q calls=%d err=%v", marker.NotifiedVersion, notifyCalls, err)
	}
}

func TestScheduledUpdateStageFailureIsRecordedAndNotRetriedForSameVersion(t *testing.T) {
	stateStore, err := store.NewSchedulerSQLiteStore(filepath.Join(t.TempDir(), "server.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = stateStore.Close() })
	applicationStore, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = applicationStore.Close() })
	stageErr := errors.New("disk full")
	checker := &scheduledUpdateCheckerWithStage{
		scheduledUpdateCheckerFunc: func(string, int, bool, time.Time) (*update.Release, error) {
			return &update.Release{TagName: "v1.2.4", Version: "1.2.4", Eligible: true}, nil
		},
		stageErr: stageErr,
	}
	previousChecker := newScheduledUpdateChecker
	newScheduledUpdateChecker = func(*update.Config) scheduledUpdateChecker { return checker }
	previousElevated := scheduledUpdateStartedElevated
	scheduledUpdateStartedElevated = func() bool { return true }
	t.Cleanup(func() {
		newScheduledUpdateChecker = previousChecker
		scheduledUpdateStartedElevated = previousElevated
	})
	cfg := config.Default()
	cfg.Server.Update.AutoInstall = true
	server := &Server{Config: cfg, Store: applicationStore, SchedulerStore: stateStore, DataDir: t.TempDir(), version: "1.2.3"}
	if err := server.runScheduledUpdateCheck(context.Background()); !errors.Is(err, stageErr) {
		t.Fatalf("scheduled update error = %v, want %v", err, stageErr)
	}
	if checker.staged != 1 {
		t.Fatalf("stage calls = %d, want 1", checker.staged)
	}
	if !update.VersionPreviouslyFailed(server.DataDir, "1.2.4") {
		t.Fatal("failed staged version was not recorded for retry suppression")
	}
	state, err := stateStore.GetUpdateCheckState(context.Background())
	if err != nil || !state.Available || state.LatestVersion != "1.2.4" {
		t.Fatalf("successful release check was not preserved after staging failure: state=%#v err=%v", state, err)
	}
	if server.updateRestart.Load() {
		t.Fatal("server requested restart after staging failed")
	}
	if err := server.runScheduledUpdateCheck(context.Background()); err != nil {
		t.Fatalf("repeat check after failed stage: %v", err)
	}
	if checker.staged != 1 {
		t.Fatalf("same failed version staged %d times, want one", checker.staged)
	}
}

func TestSchedulerRegistersUpdateCheck(t *testing.T) {
	server := newRouteDriftServer(t)
	if err := server.initializeScheduler("UTC"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(server.Scheduler.Stop)
	task, err := server.Scheduler.GetTask("update_check")
	if err != nil {
		t.Fatal(err)
	}
	if task.Schedule != "0 6 * * *" || !task.Enabled {
		t.Fatalf("update check task = %#v", task)
	}
	for taskID, schedule := range map[string]string{
		"privacy_request_worker":  "*/1 * * * *",
		"privacy_request_cleanup": "45 3 * * *",
	} {
		registered, err := server.Scheduler.GetTask(taskID)
		if err != nil {
			t.Fatalf("get %s task: %v", taskID, err)
		}
		if registered.Schedule != schedule || !registered.Enabled {
			t.Errorf("%s task = %#v, want enabled schedule %q", taskID, registered, schedule)
		}
	}
	if _, err := server.Scheduler.GetTask("data_deletion"); err == nil {
		t.Fatal("obsolete combined data_deletion task remains registered")
	}
}
