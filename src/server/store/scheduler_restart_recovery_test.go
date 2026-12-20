package store

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	"github.com/casapps/casspeed/src/scheduler"
)

func TestSchedulerRestartPreservesActiveLeaseAndRecoversExpiredRows(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "server.db")
	state, err := NewSchedulerSQLiteStore(path)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, time.December, 3, 12, 0, 0, 0, time.UTC)
	for _, id := range []string{"active-task", "legacy-running-task"} {
		if err := state.SaveTask(ctx, scheduler.PersistedTask{ID: id, Name: id, TaskType: "global", Enabled: true, Schedule: "@hourly", LastStatus: "running"}); err != nil {
			t.Fatal(err)
		}
	}
	if acquired, err := state.AcquireTaskLock(ctx, "active-task", "node-1", now, time.Hour); err != nil || !acquired {
		t.Fatalf("initial task lock = %t, %v", acquired, err)
	}
	if err := state.Close(); err != nil {
		t.Fatal(err)
	}
	restarted, err := NewSchedulerSQLiteStore(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = restarted.Close() })
	if acquired, err := restarted.AcquireTaskLock(ctx, "active-task", "node-2", now.Add(30*time.Minute), time.Hour); err != nil || acquired {
		t.Fatalf("active lease after restart = %t, %v, want held", acquired, err)
	}
	if acquired, err := restarted.AcquireTaskLock(ctx, "active-task", "node-2", now.Add(61*time.Minute), time.Hour); err != nil || !acquired {
		t.Fatalf("expired lease after restart = %t, %v, want acquired", acquired, err)
	}
	rows, err := restarted.LoadTasks(ctx)
	if err != nil {
		t.Fatal(err)
	}
	statuses := make(map[string]string, len(rows))
	for _, row := range rows {
		statuses[row.ID] = row.LastStatus
	}
	if statuses["legacy-running-task"] != "interrupted" || statuses["active-task"] != "interrupted" {
		t.Fatalf("recovered task statuses = %#v", statuses)
	}
}

func TestSchedulerRecoveryPrunesHistoryInBoundedBatches(t *testing.T) {
	ctx := context.Background()
	state, err := NewSchedulerSQLiteStore(filepath.Join(t.TempDir(), "server.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = state.Close() })
	if err := state.SaveTask(ctx, scheduler.PersistedTask{ID: "history-task", Name: "history-task", Enabled: true, Schedule: "@hourly"}); err != nil {
		t.Fatal(err)
	}
	if err := state.db.Write(ctx, func(tx *sql.Tx) error {
		for i := 0; i < 650; i++ {
			if _, err := tx.ExecContext(ctx, `INSERT INTO scheduler_history(task_id,started_at,status) VALUES(?,?,'success')`, "history-task", i); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := state.LoadTasks(ctx); err != nil {
		t.Fatal(err)
	}
	records, err := state.ListHistory(ctx, "history-task", 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 100 {
		t.Fatalf("retained history count = %d, want 100", len(records))
	}
	if records[0].StartedAt.Unix() != 649 || records[len(records)-1].StartedAt.Unix() != 550 {
		t.Fatalf("retained history count/range = %d, %v..%v; want 100, 649..550", len(records), records[0].StartedAt.Unix(), records[len(records)-1].StartedAt.Unix())
	}
}
