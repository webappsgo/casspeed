package store

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
)

func TestSQLiteMaintenanceWriteProbes(t *testing.T) {
	database, err := NewSQLiteStore(filepath.Join(t.TempDir(), "users.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = database.Close() }()
	if err := database.ProbeWrite(context.Background()); err != nil {
		t.Fatalf("user and server database write probe failed: %v", err)
	}
	if err := database.Close(); err != nil {
		t.Fatal(err)
	}
	if err := database.ProbeWrite(context.Background()); err == nil {
		t.Fatal("write probe succeeded after database close")
	}

	scheduler, err := NewSchedulerSQLiteStore(filepath.Join(t.TempDir(), "server.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = scheduler.Close() }()
	if err := scheduler.ProbeWrite(context.Background()); err != nil {
		t.Fatalf("scheduler database write probe failed: %v", err)
	}
}

func TestSchedulerSQLiteStoreSharesServerDatabaseOwnership(t *testing.T) {
	database, err := NewSQLiteStore(filepath.Join(t.TempDir(), "users.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = database.Close() }()

	scheduler, err := NewSchedulerSQLiteStoreFromSQLiteStore(database)
	if err != nil {
		t.Fatal(err)
	}
	if scheduler.db != database.server() {
		t.Fatal("scheduler store did not reuse the server database connection pool")
	}
	if err := scheduler.ProbeWrite(context.Background()); err != nil {
		t.Fatalf("scheduler write probe failed: %v", err)
	}
	if err := scheduler.Close(); err != nil {
		t.Fatalf("closing borrowed scheduler store failed: %v", err)
	}
	if err := database.ProbeWrite(context.Background()); err != nil {
		t.Fatalf("closing borrowed scheduler store closed the server database: %v", err)
	}
}

func TestCriticalSQLiteWriteFailureClassification(t *testing.T) {
	tests := []struct {
		name  string
		query string
		err   error
		want  bool
	}{
		{name: "disk full write", query: "INSERT INTO users(username) VALUES(?)", err: errors.New("database or disk is full"), want: true},
		{name: "read only write", query: "UPDATE users SET username = ?", err: errors.New("attempt to write a readonly database"), want: true},
		{name: "constraint error", query: "INSERT INTO users(username) VALUES(?)", err: errors.New("UNIQUE constraint failed: users.username")},
		{name: "read failure", query: "SELECT * FROM users", err: errors.New("database or disk is full")},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := isWriteQuery(test.query) && isCriticalSQLiteWriteError(test.err)
			if got != test.want {
				t.Fatalf("critical write classification = %t, want %t", got, test.want)
			}
		})
	}
}

func TestInstrumentedSQLiteReportsCriticalWriteFailure(t *testing.T) {
	database, err := NewSQLiteStore(filepath.Join(t.TempDir(), "users.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = database.Close() }()
	var reported error
	database.SetWriteFailureHandler(func(err error) { reported = err })
	err = writeStoreTransaction(context.Background(), database.db, func(sqlTransaction) error {
		return errors.New("attempt to write a readonly database")
	})
	if err == nil {
		t.Fatal("read-only write failure was not returned")
	}
	if reported == nil || !isCriticalSQLiteWriteError(reported) {
		t.Fatalf("critical write failure callback = %v, want a read-only database error", reported)
	}
}
