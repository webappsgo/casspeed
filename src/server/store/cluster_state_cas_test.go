package store

import (
	"context"
	"fmt"
	"sync"
	"testing"
)

func TestClusterStateCompareAndSwapHasSingleConcurrentWinner(t *testing.T) {
	database := newSharedTestStore(t)
	ctx := context.Background()
	initial := `{"status":"pending"}`
	won, err := database.CompareAndSwapClusterState(ctx, "update.rollout", "", initial, nil)
	if err != nil || !won {
		t.Fatalf("initialize cluster state: won=%t err=%v", won, err)
	}
	const contenders = 16
	results := make(chan bool, contenders)
	var workers sync.WaitGroup
	for index := 0; index < contenders; index++ {
		workers.Add(1)
		go func(index int) {
			defer workers.Done()
			updated, err := database.CompareAndSwapClusterState(ctx, "update.rollout", initial, fmt.Sprintf(`{"target":"node-%d"}`, index), nil)
			if err != nil {
				t.Errorf("compare-and-swap contender %d: %v", index, err)
			}
			results <- updated
		}(index)
	}
	workers.Wait()
	close(results)
	winners := 0
	for updated := range results {
		if updated {
			winners++
		}
	}
	if winners != 1 {
		t.Fatalf("concurrent cluster state CAS winners=%d, want 1", winners)
	}
}
