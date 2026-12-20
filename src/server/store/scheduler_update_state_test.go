package store

import (
	"context"
	"testing"
	"time"
)

func TestSchedulerUpdateCheckStatePersistsOnlySuccessfulResults(t *testing.T) {
	stateStore, err := NewSchedulerSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = stateStore.Close() })
	ctx := context.Background()
	checkedAt := time.Date(2026, time.November, 30, 14, 5, 6, 0, time.FixedZone("offset", -5*60*60))
	want := UpdateCheckState{ID: "server", Channel: "stable", CurrentVersion: "1.2.3", LatestVersion: "1.2.4", Available: true, CheckedAt: checkedAt}
	if err := stateStore.SaveUpdateCheckState(ctx, want); err != nil {
		t.Fatal(err)
	}
	got, err := stateStore.GetUpdateCheckState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != want.ID || got.Channel != want.Channel || got.CurrentVersion != want.CurrentVersion || got.LatestVersion != want.LatestVersion || got.Available != want.Available || !got.CheckedAt.Equal(checkedAt) {
		t.Fatalf("persisted update state = %#v, want %#v", got, want)
	}
	if err := stateStore.SaveUpdateCheckState(ctx, UpdateCheckState{ID: "server", Channel: "stable", CurrentVersion: "1.2.3", LatestVersion: "1.2.3", Available: true, CheckedAt: checkedAt.Add(time.Hour)}); err == nil {
		t.Fatal("inconsistent update availability was accepted")
	}
	got, err = stateStore.GetUpdateCheckState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got.LatestVersion != want.LatestVersion || !got.CheckedAt.Equal(checkedAt) {
		t.Fatalf("invalid update state replaced last successful result: %#v", got)
	}
}

func TestSchedulerUpdateCheckStateRequiresSuccessfulCheckTime(t *testing.T) {
	stateStore, err := NewSchedulerSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = stateStore.Close() })
	err = stateStore.SaveUpdateCheckState(context.Background(), UpdateCheckState{ID: "server", Channel: "stable", CurrentVersion: "1.2.3", LatestVersion: "1.2.3"})
	if err == nil {
		t.Fatal("state without a successful check time was accepted")
	}
}

func TestSchedulerUpdateCheckStateAllowsRollingDevelWithoutTagChange(t *testing.T) {
	stateStore, err := NewSchedulerSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = stateStore.Close() })
	state := UpdateCheckState{
		ID: "server", Channel: "devel", CurrentVersion: "devel", LatestVersion: "devel",
		Available: true, CheckedAt: time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC),
	}
	if err := stateStore.SaveUpdateCheckState(context.Background(), state); err != nil {
		t.Fatalf("save rolling devel update: %v", err)
	}
	got, err := stateStore.GetUpdateCheckState(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !got.Available || got.Channel != "devel" || got.LatestVersion != got.CurrentVersion {
		t.Fatalf("rolling devel state = %#v", got)
	}
}
