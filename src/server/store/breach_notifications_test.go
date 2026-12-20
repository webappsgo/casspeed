package store

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"
	"time"
)

func TestBreachNotificationQueueIsUniqueAndAggregateOnly(t *testing.T) {
	database, err := NewSQLiteStore(filepath.Join(t.TempDir(), "users.db"))
	if err != nil {
		t.Fatalf("open SQLite store: %v", err)
	}
	t.Cleanup(func() { _ = database.Close() })
	queue := BreachNotificationStore(database)
	ctx := context.Background()
	queuedAt := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	queued, err := queue.QueueBreachNotifications(ctx, "br_test", []string{"1", "2"}, queuedAt)
	if err != nil || queued != 2 {
		t.Fatalf("initial queue = %d, %v", queued, err)
	}
	breachIDs, err := queue.ListBreachNotificationBreachIDs(ctx, "", 100)
	if err != nil || len(breachIDs) != 1 || breachIDs[0] != "br_test" {
		t.Fatalf("queued breach IDs = %#v, %v", breachIDs, err)
	}
	queued, err = queue.QueueBreachNotifications(ctx, "br_test", []string{"1", "2"}, queuedAt.Add(time.Minute))
	if err != nil || queued != 0 {
		t.Fatalf("duplicate queue = %d, %v", queued, err)
	}
	items, err := queue.ListQueuedBreachNotifications(ctx, "br_test", 10)
	if err != nil || len(items) != 2 {
		t.Fatalf("queued entries = %d, %v", len(items), err)
	}
	if err := queue.UpdateBreachNotification(ctx, "br_test", items[0].UserID, "sent", queuedAt.Add(time.Minute), ""); err != nil {
		t.Fatalf("mark notification sent: %v", err)
	}
	if err := queue.UpdateBreachNotification(ctx, "br_test", items[1].UserID, "failed", time.Time{}, "delivery_failed"); err != nil {
		t.Fatalf("mark notification failed: %v", err)
	}
	counts, err := queue.CountBreachNotifications(ctx, "br_test")
	if err != nil || counts["queued"] != 0 || counts["sent"] != 1 || counts["failed"] != 1 {
		t.Fatalf("notification aggregate = %#v, %v", counts, err)
	}
}

func TestBreachNotificationQueueBatchesLargeSnapshots(t *testing.T) {
	database, err := NewSQLiteStore(filepath.Join(t.TempDir(), "users.db"))
	if err != nil {
		t.Fatalf("open SQLite store: %v", err)
	}
	t.Cleanup(func() { _ = database.Close() })
	userIDs := make([]string, 501)
	for index := range userIDs {
		userIDs[index] = fmt.Sprint(index + 1)
	}
	queued, err := database.QueueBreachNotifications(context.Background(), "br_batch", userIDs, time.Now().UTC())
	if err != nil || queued != len(userIDs) {
		t.Fatalf("large snapshot queue = %d, %v; want %d rows", queued, err, len(userIDs))
	}
	items, err := database.ListQueuedBreachNotifications(context.Background(), "br_batch", 1000)
	if err != nil || len(items) != len(userIDs) {
		t.Fatalf("large snapshot entries = %d, %v; want %d rows", len(items), err, len(userIDs))
	}
}
