package server

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/casapps/casspeed/src/logging"
	"github.com/casapps/casspeed/src/server/model"
	"github.com/casapps/casspeed/src/server/store"
)

func TestBreachNotificationWorkerSerializesOverlappingRuns(t *testing.T) {
	ctx := context.Background()
	database, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	user := &model.User{Username: "breach-recipient", Email: "recipient@example.test", PasswordHash: "hash", Approved: true, EmailVerified: true}
	if err := database.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	server := minimalServer()
	server.Store = database
	server.ConfigPath = filepath.Join(t.TempDir(), "server.yml")
	server.Logger, err = logging.New(filepath.Join(t.TempDir(), "logs"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Logger.Close(context.Background()) })
	server.encryptionKey = []byte("0123456789abcdef0123456789abcdef")
	breachID := "br_worker_lock"
	if err := server.saveAdminBreaches(adminBreachStore{Breaches: []adminBreach{{ID: breachID, Status: "notifying", DiscoveredAt: time.Now().UTC(), NotificationSnapshotAudited: true}}}); err != nil {
		t.Fatal(err)
	}
	if _, err := database.QueueBreachNotifications(ctx, breachID, []string{model.UserIDString(user.ID)}, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	var group sync.WaitGroup
	errors := make(chan error, 2)
	for worker := 0; worker < 2; worker++ {
		group.Add(1)
		go func() {
			defer group.Done()
			errors <- server.processBreachNotifications(ctx)
		}()
	}
	group.Wait()
	close(errors)
	for err := range errors {
		if err != nil {
			t.Fatalf("overlapping worker run: %v", err)
		}
	}
	counts, err := database.CountBreachNotifications(ctx, breachID)
	if err != nil || counts["queued"] != 0 || counts["failed"] != 1 || counts["sent"] != 0 {
		t.Fatalf("worker outcome after overlapping runs = %#v, %v", counts, err)
	}
}

func TestBreachNotificationWorkerRetriesAfterStatusPersistenceFailure(t *testing.T) {
	ctx := context.Background()
	database, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	user := &model.User{Username: "breach-recipient", Email: "recipient@example.test", PasswordHash: "hash", Approved: true, EmailVerified: true}
	if err := database.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	breachID := "br_worker_retry"
	if _, err := database.QueueBreachNotifications(ctx, breachID, []string{model.UserIDString(user.ID)}, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	server := minimalServer()
	server.Store = &breachNotificationFailOnceStore{Store: database, BreachNotificationStore: database}
	server.ConfigPath = filepath.Join(t.TempDir(), "server.yml")
	server.Logger, err = logging.New(filepath.Join(t.TempDir(), "logs"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Logger.Close(context.Background()) })
	server.encryptionKey = []byte("0123456789abcdef0123456789abcdef")
	if err := server.saveAdminBreaches(adminBreachStore{Breaches: []adminBreach{{ID: breachID, Status: "notifying", DiscoveredAt: time.Now().UTC(), NotificationSnapshotAudited: true}}}); err != nil {
		t.Fatal(err)
	}
	if err := server.processBreachNotifications(ctx); err == nil {
		t.Fatal("worker succeeded despite a notification status persistence failure")
	}
	counts, err := database.CountBreachNotifications(ctx, breachID)
	if err != nil || counts["queued"] != 1 || counts["failed"] != 0 {
		t.Fatalf("notification after failed status write = %#v, %v", counts, err)
	}
	if err := server.processBreachNotifications(ctx); err != nil {
		t.Fatalf("worker retry after status persistence recovered: %v", err)
	}
	counts, err = database.CountBreachNotifications(ctx, breachID)
	if err != nil || counts["queued"] != 0 || counts["failed"] != 1 {
		t.Fatalf("notification after retry = %#v, %v", counts, err)
	}
}

type breachNotificationFailOnceStore struct {
	store.Store
	store.BreachNotificationStore
	failed bool
}

func (s *breachNotificationFailOnceStore) UpdateBreachNotification(ctx context.Context, breachID, userID, status string, sentAt time.Time, errorCode string) error {
	if !s.failed {
		s.failed = true
		return errors.New("injected notification status write failure")
	}
	return s.BreachNotificationStore.UpdateBreachNotification(ctx, breachID, userID, status, sentAt, errorCode)
}
