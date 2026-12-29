package store

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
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
	if err := database.CheckDatabaseIntegrity(context.Background()); err != nil {
		t.Fatalf("SQLite integrity and foreign-key checks failed: %v", err)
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
		{name: "message-only disk error", query: "INSERT INTO users(username) VALUES(?)", err: errors.New("database or disk is full")},
		{name: "message-only read-only error", query: "UPDATE users SET username = ?", err: errors.New("attempt to write a readonly database")},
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

func TestSQLiteCriticalCodeClassification(t *testing.T) {
	for _, code := range []int{8, 10, 11, 13, 14, 26, 10 | (2 << 8), 11 | (1 << 8), 13 | (1 << 8), 26 | (1 << 8)} {
		if !isCriticalSQLiteCode(code) {
			t.Errorf("SQLite result code %d was not classified as critical", code)
		}
	}
	for _, code := range []int{1, 5, 19, 5 | (1 << 8)} {
		if isCriticalSQLiteCode(code) {
			t.Errorf("SQLite result code %d was classified as critical", code)
		}
	}
}

func TestPostgresCriticalSQLStateClassification(t *testing.T) {
	for _, code := range []string{"08006", "53100", "XX000", "XX001", "58000", "58P01"} {
		if !isCriticalPostgresWriteError(&pgconn.PgError{Code: code}) {
			t.Errorf("PostgreSQL SQLSTATE %s was not classified as critical", code)
		}
	}
	for _, code := range []string{"23505", "40001"} {
		if isCriticalPostgresWriteError(&pgconn.PgError{Code: code}) {
			t.Errorf("PostgreSQL SQLSTATE %s was classified as critical", code)
		}
	}
	if isCriticalPostgresWriteError(errors.New("XX000 data corruption")) {
		t.Fatal("PostgreSQL-looking error text was classified without a typed driver error")
	}
}

func TestSchemaExpectedColumnsIgnoreNestedDefinitions(t *testing.T) {
	got := schemaExpectedColumns(`CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, name TEXT NOT NULL DEFAULT ('a,b'), profile TEXT CHECK (length(profile) > 0), CONSTRAINT users_unique UNIQUE(name));`)
	want := []string{"id", "name", "profile"}
	columns := got["users"]
	if len(columns) != len(want) {
		t.Fatalf("schema columns = %#v, want %#v", columns, want)
	}
	for index := range want {
		if columns[index] != want[index] {
			t.Fatalf("schema columns = %#v, want %#v", columns, want)
		}
	}
}

func TestSchemaExpectedColumnsIgnoreInlineUniqueConstraint(t *testing.T) {
	got := schemaExpectedColumns(`CREATE TABLE IF NOT EXISTS tokens (id INTEGER PRIMARY KEY, owner_type TEXT NOT NULL, owner_id INTEGER NOT NULL, name TEXT NOT NULL, UNIQUE(owner_type, owner_id, name));`)
	want := []string{"id", "owner_type", "owner_id", "name"}
	columns := got["tokens"]
	if len(columns) != len(want) {
		t.Fatalf("schema columns = %#v, want %#v", columns, want)
	}
	for index := range want {
		if columns[index] != want[index] {
			t.Fatalf("schema columns = %#v, want %#v", columns, want)
		}
	}
}

func TestInstrumentedSQLiteDoesNotParseErrorMessages(t *testing.T) {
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
	if reported != nil {
		t.Fatalf("message-only write error triggered critical failure callback: %v", reported)
	}
}

func TestSQLiteReadOnlyWriteFailureTriggersMaintenanceObserver(t *testing.T) {
	database, err := NewSQLiteStore(filepath.Join(t.TempDir(), "users.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = database.Close() }()
	serverDatabase := database.server()
	serverDatabase.DB.SetMaxOpenConns(1)
	if _, err := serverDatabase.ExecContext(context.Background(), `PRAGMA query_only=ON`); err != nil {
		t.Fatal(err)
	}
	var reported error
	database.SetWriteFailureHandler(func(err error) { reported = err })
	err = writeStoreTransaction(context.Background(), serverDatabase, func(tx sqlTransaction) error {
		_, err := tx.ExecContext(context.Background(), `INSERT INTO maintenance_probe(id,nonce) VALUES(1,'rejected')`)
		return err
	})
	if err == nil {
		t.Fatal("read-only SQLite write unexpectedly succeeded")
	}
	if reported == nil {
		t.Fatalf("critical SQLite write failure did not reach the maintenance observer: %v", err)
	}
}
