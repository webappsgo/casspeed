package scheduler

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

type testPersistence struct {
	loaded     []PersistedTask
	history    []RunRecord
	loadErr    error
	saveErr    error
	historyErr error
	saved      []PersistedTask
}

func (p *testPersistence) LoadTasks(context.Context) ([]PersistedTask, error) {
	return p.loaded, p.loadErr
}

func (p *testPersistence) SaveTask(_ context.Context, task PersistedTask) error {
	p.saved = append(p.saved, task)
	return p.saveErr
}

func (*testPersistence) DeleteTask(context.Context, string) error { return nil }

func (*testPersistence) BeginRun(context.Context, string, time.Time) (string, error) {
	return "run-id", nil
}

func (*testPersistence) FinishRun(context.Context, string, string, string, time.Time, int64) error {
	return nil
}

func (p *testPersistence) ListHistory(context.Context, string, int) ([]RunRecord, error) {
	return p.history, p.historyErr
}

// noopHandler is a task handler that always succeeds immediately.
func noopHandler(_ context.Context) error { return nil }

// failHandler is a task handler that always returns an error.
func failHandler(_ context.Context) error { return errors.New("task failed") }

// ---- New tests -----------------------------------------------------------

func TestNew_ValidTimezone(t *testing.T) {
	s, err := New("UTC")
	if err != nil {
		t.Fatalf("New(UTC) error: %v", err)
	}
	if s == nil {
		t.Fatal("New returned nil")
	}
	s.Stop()
}

func TestNew_InvalidTimezoneUsesDefault(t *testing.T) {
	var warnings strings.Builder
	load := func(name string) (*time.Location, error) {
		if name == "America/New_York" {
			return time.FixedZone("America/New_York", -5*60*60), nil
		}
		return nil, errors.New("unknown timezone")
	}
	s, err := newWithLocation("Invalid/Timezone", load, func(message string) { warnings.WriteString(message + "\n") })
	if err != nil {
		t.Fatalf("unexpected error for invalid timezone: %v", err)
	}
	if s == nil {
		t.Fatal("New returned nil for invalid timezone")
	}
	defer s.Stop()
	if s.timezone.String() != "America/New_York" {
		t.Fatalf("fallback timezone = %q, want America/New_York", s.timezone)
	}
	if got := warnings.String(); strings.Count(got, "invalid server.scheduler.timezone") != 1 || !strings.Contains(got, "using default America/New_York") {
		t.Fatalf("timezone fallback warnings = %q", got)
	}
}

func TestNew_DefaultTimezoneFailureWarnsAndUsesUTC(t *testing.T) {
	var warnings strings.Builder
	load := func(string) (*time.Location, error) { return nil, errors.New("timezone data unavailable") }
	s, err := newWithLocation("Invalid/Timezone", load, func(message string) { warnings.WriteString(message + "\n") })
	if err != nil {
		t.Fatal(err)
	}
	defer s.Stop()
	if s.timezone != time.UTC {
		t.Fatalf("final fallback timezone = %q, want UTC", s.timezone)
	}
	if got := warnings.String(); strings.Count(got, "\n") != 2 || strings.Count(got, "server.scheduler.timezone") != 2 || !strings.Contains(got, "using UTC") {
		t.Fatalf("UTC fallback warnings = %q", got)
	}
}

func TestPersistenceLoadsAndRestoresTaskState(t *testing.T) {
	s, err := New("UTC")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Stop()
	lastRun := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	data := &testPersistence{loaded: []PersistedTask{{
		ID: "restored", Name: "Saved task", TaskType: "maintenance", Enabled: false,
		Schedule: "@daily", RetryOnFail: true, RetryDelay: time.Minute,
		LastRun: &lastRun, LastStatus: "failed", LastError: "redacted",
		RunCount: 7, FailCount: 2,
	}}}
	if err := s.SetPersistence(context.Background(), data); err != nil {
		t.Fatalf("SetPersistence() error = %v", err)
	}
	if err := s.AddTask(&Task{ID: "restored", Handler: noopHandler}); err != nil {
		t.Fatalf("AddTask() error = %v", err)
	}
	task, err := s.GetTask("restored")
	if err != nil {
		t.Fatal(err)
	}
	if task.Name != "Saved task" || task.TaskType != "maintenance" || task.Schedule != "@daily" ||
		!task.RetryOnFail || task.RetryDelay != time.Minute || !task.LastRun.Equal(lastRun) ||
		task.LastStatus != "failed" || task.LastError != "redacted" || task.RunCount != 7 || task.FailCount != 2 {
		t.Fatalf("restored task = %#v", task)
	}
	if len(data.saved) != 1 || data.saved[0].ID != "restored" {
		t.Fatalf("persisted restored task = %#v", data.saved)
	}
}

func TestPersistenceValidationAndHistory(t *testing.T) {
	s, err := New("UTC")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Stop()
	if err := s.SetPersistence(context.Background(), nil); err == nil {
		t.Fatal("SetPersistence(nil) unexpectedly succeeded")
	}
	if _, err := s.History(context.Background(), "task", 10); err == nil {
		t.Fatal("History without persistence unexpectedly succeeded")
	}
	loadFailure := &testPersistence{loadErr: errors.New("storage unavailable")}
	if err := s.SetPersistence(context.Background(), loadFailure); err == nil {
		t.Fatal("SetPersistence() ignored load error")
	}
	data := &testPersistence{history: []RunRecord{{ID: "run", TaskID: "task", Status: "success"}}}
	if err := s.SetPersistence(context.Background(), data); err != nil {
		t.Fatal(err)
	}
	if err := s.AddTask(&Task{ID: "task", Schedule: "@hourly", Handler: noopHandler}); err != nil {
		t.Fatal(err)
	}
	if err := s.SetPersistence(context.Background(), data); err == nil {
		t.Fatal("SetPersistence after AddTask unexpectedly succeeded")
	}
	history, err := s.History(context.Background(), "task", 10)
	if err != nil || len(history) != 1 || history[0].ID != "run" {
		t.Fatalf("History() = %#v, %v", history, err)
	}
}

func TestUpdateTaskValidationAndPersistenceRollback(t *testing.T) {
	s, err := New("UTC")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Stop()
	data := &testPersistence{}
	if err := s.SetPersistence(context.Background(), data); err != nil {
		t.Fatal(err)
	}
	if err := s.AddTask(&Task{ID: "update", Schedule: "@hourly", Handler: noopHandler, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.UpdateTask("missing", TaskUpdate{}); err == nil {
		t.Fatal("UpdateTask() for missing task unexpectedly succeeded")
	}
	for name, update := range map[string]TaskUpdate{
		"empty schedule":   {Schedule: stringPointer("")},
		"invalid schedule": {Schedule: stringPointer("not a cron schedule")},
		"negative retry":   {RetryDelay: durationPointer(-time.Second)},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := s.UpdateTask("update", update); err == nil {
				t.Fatal("UpdateTask() unexpectedly accepted invalid values")
			}
		})
	}
	s.tasks["update"].Running = true
	if _, err := s.UpdateTask("update", TaskUpdate{}); err == nil {
		t.Fatal("UpdateTask() changed a running task")
	}
	s.tasks["update"].Running = false
	data.saveErr = errors.New("storage unavailable")
	disabled := false
	if _, err := s.UpdateTask("update", TaskUpdate{Enabled: &disabled}); err == nil {
		t.Fatal("UpdateTask() ignored persistence failure")
	}
	current, err := s.GetTask("update")
	if err != nil || !current.Enabled {
		t.Fatalf("task state after failed update = %#v, %v", current, err)
	}
}

func stringPointer(value string) *string { return &value }

func durationPointer(value time.Duration) *time.Duration { return &value }

// ---- AddTask tests -------------------------------------------------------

func TestAddTask_Success(t *testing.T) {
	s, _ := New("UTC")
	defer s.Stop()

	task := &Task{
		ID:       "t1",
		Name:     "Test Task",
		Schedule: "@hourly",
		Handler:  noopHandler,
		Enabled:  true,
	}
	if err := s.AddTask(task); err != nil {
		t.Fatalf("AddTask error: %v", err)
	}
}

func TestAddTask_Duplicate(t *testing.T) {
	s, _ := New("UTC")
	defer s.Stop()

	task := &Task{ID: "t1", Schedule: "@hourly", Handler: noopHandler, Enabled: false}
	if err := s.AddTask(task); err != nil {
		t.Fatal(err)
	}
	err := s.AddTask(task)
	if err == nil {
		t.Error("expected error when adding duplicate task ID")
	}
}

func TestRunObserverReceivesFailure(t *testing.T) {
	scheduler, err := New("UTC")
	if err != nil {
		t.Fatal(err)
	}
	defer scheduler.Stop()
	observed := make(chan RunRecord, 1)
	scheduler.SetRunObserver(func(record RunRecord) { observed <- record })
	task := &Task{ID: "maintenance", Name: "Maintenance", Schedule: "@hourly", Handler: failHandler, Enabled: true}
	if err := scheduler.AddTask(task); err != nil {
		t.Fatal(err)
	}
	scheduler.runTask(scheduler.tasks[task.ID])
	select {
	case record := <-observed:
		if record.TaskID != task.ID || record.Status != "failed" || record.Error == "" || record.FinishedAt == nil {
			t.Fatalf("run observer record = %#v", record)
		}
	case <-time.After(time.Second):
		t.Fatal("run observer was not called")
	}
}

func TestFreshScheduledRunResetsRetryBudget(t *testing.T) {
	instance, err := New("UTC")
	if err != nil {
		t.Fatal(err)
	}
	defer instance.Stop()
	attempts := 0
	task := &Task{
		ID: "retry-budget", Schedule: "@hourly", Enabled: true, RetryOnFail: true,
		MaxRetries: 4, RetryDelay: 5 * time.Minute,
		Handler: func(context.Context) error {
			attempts++
			return errors.New("transient failure")
		},
	}
	if err := instance.AddTask(task); err != nil {
		t.Fatal(err)
	}
	task = instance.tasks[task.ID]
	instance.runTaskAttempt(task, false)
	if task.FailCount != 1 {
		t.Fatalf("first run FailCount = %d, want 1", task.FailCount)
	}
	instance.runTaskAttempt(task, false)
	if task.FailCount != 1 || attempts != 2 {
		t.Fatalf("second scheduled run FailCount = %d after %d attempts, want 1", task.FailCount, attempts)
	}
}

func TestAddTask_InvalidSchedule(t *testing.T) {
	s, _ := New("UTC")
	defer s.Stop()

	task := &Task{
		ID:       "bad",
		Schedule: "not-a-cron-expr",
		Handler:  noopHandler,
		Enabled:  true,
	}
	if err := s.AddTask(task); err == nil {
		t.Error("expected error for invalid cron schedule")
	}
}

func TestNextScheduledTimeSupportsCronFieldsAndAliases(t *testing.T) {
	location := time.UTC
	after := time.Date(2026, time.January, 5, 9, 4, 0, 0, location)
	got, err := nextScheduledTime("*/15 9-10 * JAN,MAR MON-FRI", after, location)
	if err != nil {
		t.Fatal(err)
	}
	want := time.Date(2026, time.January, 5, 9, 15, 0, 0, location)
	if !got.Equal(want) {
		t.Fatalf("next cron occurrence = %s, want %s", got, want)
	}
	got, err = nextScheduledTime("@daily", after, location)
	if err != nil {
		t.Fatal(err)
	}
	want = time.Date(2026, time.January, 6, 0, 0, 0, 0, location)
	if !got.Equal(want) {
		t.Fatalf("next @daily occurrence = %s, want %s", got, want)
	}
}

func TestNextScheduledTimeHandlesDSTGapsAndOverlaps(t *testing.T) {
	location, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Fatal(err)
	}
	t.Run("spring gap runs at first valid instant", func(t *testing.T) {
		after := time.Date(2026, time.March, 8, 6, 59, 0, 0, time.UTC)
		got, err := nextScheduledTime("30 2 * * *", after, location)
		if err != nil {
			t.Fatal(err)
		}
		want := time.Date(2026, time.March, 8, 7, 0, 0, 0, time.UTC)
		if !got.Equal(want) {
			t.Fatalf("spring-gap occurrence = %s, want first valid instant %s", got, want)
		}
		got, err = nextScheduledTime("0,30 2 * * *", after, location)
		if err != nil {
			t.Fatal(err)
		}
		if !got.Equal(want) {
			t.Fatalf("multiple spring-gap occurrences = %s, want one run at %s", got, want)
		}
		next, err := nextScheduledTime("0,30 2 * * *", want, location)
		if err != nil {
			t.Fatal(err)
		}
		wantNextDay := time.Date(2026, time.March, 9, 6, 0, 0, 0, time.UTC)
		if !next.Equal(wantNextDay) {
			t.Fatalf("occurrence after spring-gap run = %s, want next day %s", next, wantNextDay)
		}
	})
	t.Run("fall overlap runs only at first occurrence", func(t *testing.T) {
		beforeFirst := time.Date(2026, time.November, 1, 5, 0, 0, 0, time.UTC)
		first, err := nextScheduledTime("30 1 * * *", beforeFirst, location)
		if err != nil {
			t.Fatal(err)
		}
		wantFirst := time.Date(2026, time.November, 1, 5, 30, 0, 0, time.UTC)
		if !first.Equal(wantFirst) {
			t.Fatalf("first fall-overlap occurrence = %s, want %s", first, wantFirst)
		}
		afterFirst := time.Date(2026, time.November, 1, 5, 45, 0, 0, time.UTC)
		next, err := nextScheduledTime("30 1 * * *", afterFirst, location)
		if err != nil {
			t.Fatal(err)
		}
		wantNextDay := time.Date(2026, time.November, 2, 6, 30, 0, 0, time.UTC)
		if !next.Equal(wantNextDay) {
			t.Fatalf("occurrence after first fall-overlap run = %s, want %s", next, wantNextDay)
		}
	})
}

func TestNewFallsBackForUnknownTimezone(t *testing.T) {
	var warning string
	scheduler, err := newWithLocation("Mars/Olympus_Mons", time.LoadLocation, func(message string) { warning = message })
	if err != nil {
		t.Fatalf("New returned an error instead of using the documented default timezone: %v", err)
	}
	defer scheduler.Stop()
	if scheduler.timezone.String() != "America/New_York" {
		t.Fatalf("timezone = %q, want America/New_York", scheduler.timezone)
	}
	if !strings.Contains(warning, `server.scheduler.timezone "Mars/Olympus_Mons"`) || !strings.Contains(warning, "default America/New_York") {
		t.Fatalf("unknown-timezone warning = %q", warning)
	}
}

func TestNextScheduledTimeValidatesIntervalsAndCronFields(t *testing.T) {
	for _, expression := range []string{"@every 5s", "60 * * * *", "0 0 31 FEB *", "*/0 * * * *"} {
		if _, err := nextScheduledTime(expression, time.Now(), time.UTC); err == nil {
			t.Errorf("nextScheduledTime(%q) unexpectedly succeeded", expression)
		}
	}
	interval := 30 * time.Second
	after := time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)
	got, err := nextScheduledTime("@every 30s", after, time.UTC)
	if err != nil {
		t.Fatal(err)
	}
	if want := after.Add(interval); !got.Equal(want) {
		t.Fatalf("next interval occurrence = %s, want %s", got, want)
	}
}

func TestDispatchDueRunsTaskAndAdvancesSchedule(t *testing.T) {
	instance, err := New("UTC")
	if err != nil {
		t.Fatal(err)
	}
	defer instance.Stop()
	ran := make(chan struct{}, 1)
	task := &Task{ID: "due", Schedule: "@every 10s", Enabled: true, Handler: func(context.Context) error {
		ran <- struct{}{}
		return nil
	}}
	if err := instance.AddTask(task); err != nil {
		t.Fatal(err)
	}
	registered := instance.tasks[task.ID]
	registered.NextRun = time.Now().Add(-time.Second)
	instance.dispatchDue()
	select {
	case <-ran:
	case <-time.After(time.Second):
		t.Fatal("due task did not run")
	}
	if !registered.NextRun.After(time.Now()) {
		t.Fatalf("next run was not advanced: %s", registered.NextRun)
	}
}

func TestStartRunsMissedTaskInsideCatchUpWindow(t *testing.T) {
	instance, err := New("UTC")
	if err != nil {
		t.Fatal(err)
	}
	defer instance.Stop()
	ran := make(chan struct{}, 1)
	task := &Task{ID: "missed", Schedule: "@every 10s", Enabled: true, Handler: func(context.Context) error {
		ran <- struct{}{}
		return nil
	}}
	if err := instance.AddTask(task); err != nil {
		t.Fatal(err)
	}
	instance.tasks[task.ID].NextRun = time.Now().Add(-30 * time.Second)
	instance.Start()
	select {
	case <-ran:
	case <-time.After(time.Second):
		t.Fatal("missed scheduled task did not run during startup catch-up")
	}
	if !instance.Started() {
		t.Fatal("scheduler did not report started after recovery")
	}
}

func TestRecordSkippedPersistsMissedTaskHistoryAndState(t *testing.T) {
	instance, err := New("UTC")
	if err != nil {
		t.Fatal(err)
	}
	defer instance.Stop()
	persistence := &testPersistence{}
	if err := instance.SetPersistence(context.Background(), persistence); err != nil {
		t.Fatal(err)
	}
	instance.tasks["expired"] = &Task{ID: "expired", LastStatus: "skipped"}
	scheduled := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	finished := scheduled.Add(time.Hour)
	instance.recordSkipped("expired", scheduled, finished, "outside catch-up window")
	if len(persistence.saved) != 1 || persistence.saved[0].ID != "expired" || persistence.saved[0].LastStatus != "skipped" {
		t.Fatalf("persisted skipped task state = %#v", persistence.saved)
	}
}

func TestAddTask_DisabledSkipsCronRegistration(t *testing.T) {
	s, _ := New("UTC")
	defer s.Stop()

	// Even with invalid schedule, disabled task should not parse the schedule.
	task := &Task{
		ID:       "disabled",
		Schedule: "not-a-valid-schedule",
		Handler:  noopHandler,
		Enabled:  false,
	}
	if err := s.AddTask(task); err != nil {
		t.Errorf("disabled task with invalid schedule should not fail: %v", err)
	}
}

// ---- RemoveTask tests ----------------------------------------------------

func TestRemoveTask_Success(t *testing.T) {
	s, _ := New("UTC")
	defer s.Stop()

	task := &Task{ID: "t1", Schedule: "@hourly", Handler: noopHandler, Enabled: false}
	if err := s.AddTask(task); err != nil {
		t.Fatal(err)
	}

	if err := s.RemoveTask("t1"); err != nil {
		t.Fatalf("RemoveTask error: %v", err)
	}
	if _, err := s.GetTask("t1"); err == nil {
		t.Error("task should be gone after removal")
	}
}

func TestRemoveTask_NotFound(t *testing.T) {
	s, _ := New("UTC")
	defer s.Stop()

	if err := s.RemoveTask("nonexistent"); err == nil {
		t.Error("expected error removing nonexistent task")
	}
}

// ---- GetTask tests -------------------------------------------------------

func TestGetTask_Found(t *testing.T) {
	s, _ := New("UTC")
	defer s.Stop()

	task := &Task{ID: "t1", Name: "My Task", Schedule: "@hourly", Handler: noopHandler, Enabled: false}
	if err := s.AddTask(task); err != nil {
		t.Fatal(err)
	}

	got, err := s.GetTask("t1")
	if err != nil {
		t.Fatalf("GetTask error: %v", err)
	}
	if got.Name != "My Task" {
		t.Errorf("Name = %q, want 'My Task'", got.Name)
	}
}

func TestGetTask_NotFound(t *testing.T) {
	s, _ := New("UTC")
	defer s.Stop()

	_, err := s.GetTask("missing")
	if err == nil {
		t.Error("expected error for missing task")
	}
}

// ---- GetAllTasks tests ---------------------------------------------------

func TestGetAllTasks_Empty(t *testing.T) {
	s, _ := New("UTC")
	defer s.Stop()

	tasks := s.GetAllTasks()
	if len(tasks) != 0 {
		t.Errorf("GetAllTasks() = %d, want 0", len(tasks))
	}
}

func TestGetAllTasks_MultipleTasksReturned(t *testing.T) {
	s, _ := New("UTC")
	defer s.Stop()

	for _, id := range []string{"a", "b", "c"} {
		if err := s.AddTask(&Task{ID: id, Schedule: "@hourly", Handler: noopHandler, Enabled: false}); err != nil {
			t.Fatal(err)
		}
	}
	tasks := s.GetAllTasks()
	if len(tasks) != 3 {
		t.Errorf("GetAllTasks() returned %d tasks, want 3", len(tasks))
	}
}

// ---- EnableTask / DisableTask tests --------------------------------------

func TestEnableTask_Success(t *testing.T) {
	s, _ := New("UTC")
	defer s.Stop()

	if err := s.AddTask(&Task{ID: "t1", Schedule: "@hourly", Handler: noopHandler, Enabled: false}); err != nil {
		t.Fatal(err)
	}
	if err := s.EnableTask("t1"); err != nil {
		t.Fatalf("EnableTask error: %v", err)
	}
	task, _ := s.GetTask("t1")
	if !task.Enabled {
		t.Error("task should be enabled after EnableTask")
	}
}

func TestDisableTask_Success(t *testing.T) {
	s, _ := New("UTC")
	defer s.Stop()

	if err := s.AddTask(&Task{ID: "t1", Schedule: "@hourly", Handler: noopHandler, Enabled: false}); err != nil {
		t.Fatal(err)
	}
	if err := s.EnableTask("t1"); err != nil {
		t.Fatal(err)
	}
	if err := s.DisableTask("t1"); err != nil {
		t.Fatalf("DisableTask error: %v", err)
	}
	task, _ := s.GetTask("t1")
	if task.Enabled {
		t.Error("task should be disabled after DisableTask")
	}
}

func TestRunTaskRecoversPanicAndRecordsFailure(t *testing.T) {
	s, err := New("UTC")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Stop()
	task := &Task{ID: "panic", Schedule: "@hourly", Enabled: true, Handler: func(context.Context) error { panic("task failure") }}
	if err := s.AddTask(task); err != nil {
		t.Fatal(err)
	}
	registeredTask := s.tasks[task.ID]
	s.runTask(registeredTask)
	if registeredTask.LastStatus != "failed" || !strings.Contains(registeredTask.LastError, "task panicked") || registeredTask.FailCount != 1 {
		t.Fatalf("panic state = status %q, error %q, failures %d", registeredTask.LastStatus, registeredTask.LastError, registeredTask.FailCount)
	}
}

func TestEnableTask_NotFound(t *testing.T) {
	s, _ := New("UTC")
	defer s.Stop()

	if err := s.EnableTask("missing"); err == nil {
		t.Error("expected error enabling nonexistent task")
	}
}

func TestDisableTask_NotFound(t *testing.T) {
	s, _ := New("UTC")
	defer s.Stop()

	if err := s.DisableTask("missing"); err == nil {
		t.Error("expected error disabling nonexistent task")
	}
}

// ---- RunTaskNow tests ----------------------------------------------------

func TestRunTaskNow_Success(t *testing.T) {
	s, _ := New("UTC")
	defer s.Stop()

	ran := make(chan struct{}, 1)
	task := &Task{
		ID:       "t1",
		Schedule: "@hourly",
		Enabled:  true,
		Handler: func(_ context.Context) error {
			ran <- struct{}{}
			return nil
		},
	}
	if err := s.AddTask(task); err != nil {
		t.Fatal(err)
	}

	if err := s.RunTaskNow("t1"); err != nil {
		t.Fatalf("RunTaskNow error: %v", err)
	}

	select {
	case <-ran:
		// success
	case <-time.After(2 * time.Second):
		t.Error("task handler was not called within timeout")
	}
}

func TestRunTaskNow_NotFound(t *testing.T) {
	s, _ := New("UTC")
	defer s.Stop()

	if err := s.RunTaskNow("missing"); err == nil {
		t.Error("expected error for nonexistent task")
	}
}

// ---- GetStatus tests -----------------------------------------------------

func TestGetStatus_ContainsTimezoneAndTasks(t *testing.T) {
	s, _ := New("UTC")
	defer s.Stop()

	if err := s.AddTask(&Task{ID: "t1", Name: "status-test", Schedule: "@hourly", Handler: noopHandler, Enabled: false}); err != nil {
		t.Fatal(err)
	}

	status := s.GetStatus()
	if _, ok := status["timezone"]; !ok {
		t.Error("GetStatus() missing 'timezone' key")
	}
	if _, ok := status["tasks"]; !ok {
		t.Error("GetStatus() missing 'tasks' key")
	}
}

// ---- runTask sets LastStatus on success/failure --------------------------

func TestRunTask_SuccessUpdatesStatus(t *testing.T) {
	s, _ := New("UTC")
	defer s.Stop()

	done := make(chan struct{}, 1)
	task := &Task{
		ID:       "t1",
		Schedule: "@hourly",
		Enabled:  true,
		Handler: func(_ context.Context) error {
			return nil
		},
	}
	if err := s.AddTask(task); err != nil {
		t.Fatal(err)
	}
	registeredTask := s.tasks[task.ID]

	go func() {
		s.runTask(registeredTask)
		done <- struct{}{}
	}()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("runTask timed out")
	}

	if registeredTask.LastStatus != "success" {
		t.Errorf("LastStatus = %q, want 'success'", registeredTask.LastStatus)
	}
	if registeredTask.RunCount != 1 {
		t.Errorf("RunCount = %d, want 1", registeredTask.RunCount)
	}
}

func TestRunTask_FailureUpdatesStatus(t *testing.T) {
	s, _ := New("UTC")
	defer s.Stop()

	done := make(chan struct{}, 1)
	task := &Task{
		ID:       "t2",
		Schedule: "@hourly",
		Enabled:  true,
		Handler:  failHandler,
	}
	if err := s.AddTask(task); err != nil {
		t.Fatal(err)
	}
	registeredTask := s.tasks[task.ID]

	go func() {
		s.runTask(registeredTask)
		done <- struct{}{}
	}()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("runTask timed out")
	}

	if registeredTask.LastStatus != "failed" {
		t.Errorf("LastStatus = %q, want 'failed'", registeredTask.LastStatus)
	}
	if registeredTask.FailCount != 1 {
		t.Errorf("FailCount = %d, want 1", registeredTask.FailCount)
	}
}
