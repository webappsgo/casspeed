package store

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/casapps/casspeed/src/scheduler"
)

func TestSchedulerClusterLockHasOneWinnerAndExpires(t *testing.T) {
	ctx := context.Background()
	database, err := NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	state, err := NewSchedulerSQLiteStoreFromSQLiteStore(database)
	if err != nil {
		t.Fatal(err)
	}
	if err := state.SaveTask(ctx, scheduler.PersistedTask{ID: "global_task", Name: "Global task", TaskType: "global", Enabled: true, Schedule: "@hourly"}); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, time.December, 3, 12, 0, 0, 0, time.UTC)
	const contenders = 20
	var group sync.WaitGroup
	var mu sync.Mutex
	winners := 0
	for contender := 0; contender < contenders; contender++ {
		group.Add(1)
		go func(index int) {
			defer group.Done()
			acquired, err := state.AcquireTaskLock(ctx, "global_task", string(rune('a'+index)), now, 10*time.Minute)
			if err != nil {
				t.Errorf("acquire lock: %v", err)
				return
			}
			if acquired {
				mu.Lock()
				winners++
				mu.Unlock()
			}
		}(contender)
	}
	group.Wait()
	if winners != 1 {
		t.Fatalf("lock winners = %d, want 1", winners)
	}
	if acquired, err := state.AcquireTaskLock(ctx, "global_task", "node-recovery", now.Add(11*time.Minute), 10*time.Minute); err != nil || !acquired {
		t.Fatalf("stale lock recovery = %t, %v", acquired, err)
	}
	if err := state.ReleaseTaskLock(ctx, "global_task", "node-recovery"); err != nil {
		t.Fatalf("release recovered lock: %v", err)
	}
}
