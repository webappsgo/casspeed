package scheduler

import (
	"context"
	"testing"
	"time"
)

func TestPersistedMissedTaskRunsWithinCatchUpWindow(t *testing.T) {
	persistence := newClusterLockTestPersistence()
	missed := time.Now().UTC().Add(-30 * time.Second)
	persistence.tasks["catchup-task"] = PersistedTask{ID: "catchup-task", Name: "Catch-up", Enabled: true, Schedule: "@hourly", NextRun: &missed}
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
	if err := instance.SetClusterExecution(true, "node-catchup"); err != nil {
		t.Fatal(err)
	}
	run := make(chan struct{}, 1)
	if err := instance.AddTask(&Task{ID: "catchup-task", Enabled: true, Schedule: "@hourly", Handler: func(context.Context) error {
		run <- struct{}{}
		return nil
	}}); err != nil {
		t.Fatal(err)
	}
	instance.Start()
	select {
	case <-run:
	case <-time.After(time.Second):
		t.Fatal("missed task inside catch-up window did not run")
	}
}
