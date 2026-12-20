package scheduler

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

func TestScheduledTaskRetriesTransientFailureAndRecovers(t *testing.T) {
	scheduler, err := New("UTC")
	if err != nil {
		t.Fatal(err)
	}
	defer scheduler.Stop()
	var attempts atomic.Int32
	recovered := make(chan struct{}, 1)
	scheduler.SetRunObserver(func(record RunRecord) {
		if record.TaskID == "transient-retry" && record.Status == "success" {
			recovered <- struct{}{}
		}
	})
	task := &Task{
		ID: "transient-retry", Schedule: "@hourly", Enabled: true, RetryOnFail: true,
		RetryDelay: time.Millisecond, MaxRetries: 3,
		Handler: func(context.Context) error {
			if attempts.Add(1) == 1 {
				return errors.New("temporary failure")
			}
			return nil
		},
	}
	if err := scheduler.AddTask(task); err != nil {
		t.Fatal(err)
	}
	scheduler.runTask(scheduler.tasks[task.ID])
	select {
	case <-recovered:
	case <-time.After(time.Second):
		t.Fatal("scheduled retry did not recover the task")
	}
	scheduler.mu.RLock()
	defer scheduler.mu.RUnlock()
	got := scheduler.tasks[task.ID]
	if attempts.Load() != 2 || got.LastStatus != "success" || got.FailCount != 0 || got.LastError != "" {
		t.Fatalf("retried task state = attempts:%d status:%q fail_count:%d error:%q", attempts.Load(), got.LastStatus, got.FailCount, got.LastError)
	}
}
