package scheduler

import (
	"context"
	"testing"
	"time"
)

func TestScheduleUpdatePersistsAndHistoryUsesCurrentTaskRow(t *testing.T) {
	persistence := newClusterLockTestPersistence()
	instance, err := New("UTC")
	if err != nil {
		t.Fatal(err)
	}
	defer instance.Stop()
	if err := instance.SetPersistence(context.Background(), persistence); err != nil {
		t.Fatal(err)
	}
	if err := instance.AddTask(&Task{ID: "schedule-update", TaskType: "global", Enabled: true, Schedule: "@hourly", Handler: func(context.Context) error { return nil }}); err != nil {
		t.Fatal(err)
	}
	updatedSchedule := "@daily"
	if _, err := instance.UpdateTask("schedule-update", TaskUpdate{Schedule: &updatedSchedule}); err != nil {
		t.Fatalf("update task schedule: %v", err)
	}
	if persisted := persistence.tasks["schedule-update"]; persisted.Schedule != updatedSchedule {
		t.Fatalf("persisted schedule = %q, want %q", persisted.Schedule, updatedSchedule)
	}
	instance.runTask(instance.tasks["schedule-update"])
	records, err := instance.History(context.Background(), "schedule-update", 10)
	if err != nil || len(records) != 1 || records[0].Status != "success" || records[0].TaskID != "schedule-update" {
		t.Fatalf("schedule update run history = %#v, %v", records, err)
	}
}

func TestCatchUpOutsideWindowDoesNotRunTask(t *testing.T) {
	persistence := newClusterLockTestPersistence()
	missed := time.Now().UTC().Add(-5 * time.Minute)
	persistence.tasks["stale-task"] = PersistedTask{ID: "stale-task", Name: "Stale", Enabled: true, Schedule: "@hourly", NextRun: &missed}
	instance, err := New("UTC")
	if err != nil {
		t.Fatal(err)
	}
	defer instance.Stop()
	if err := instance.SetCatchUpWindow(time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := instance.SetPersistence(context.Background(), persistence); err != nil {
		t.Fatal(err)
	}
	var ran bool
	if err := instance.AddTask(&Task{ID: "stale-task", Enabled: true, Schedule: "@hourly", Handler: func(context.Context) error {
		ran = true
		return nil
	}}); err != nil {
		t.Fatal(err)
	}
	instance.Start()
	if ran {
		t.Fatal("task outside the catch-up window ran on startup")
	}
	if task := instance.tasks["stale-task"]; task.LastStatus != "skipped" {
		t.Fatalf("stale task status = %q, want skipped", task.LastStatus)
	}
}
