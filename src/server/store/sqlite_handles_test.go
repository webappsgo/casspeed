package store

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/casapps/casspeed/src/server/model"
)

func TestSQLiteHandlesUseWALAndReadOnlyReader(t *testing.T) {
	handles, err := openSQLiteHandles(filepath.Join(t.TempDir(), "concurrency.db"), 4)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = handles.close() })
	var journal string
	if err := handles.write.QueryRow(`PRAGMA journal_mode`).Scan(&journal); err != nil || !strings.EqualFold(journal, "wal") {
		t.Fatalf("journal mode = %q, error = %v", journal, err)
	}
	if _, err := handles.write.Exec(`CREATE TABLE handle_probe(id INTEGER PRIMARY KEY)`); err != nil {
		t.Fatal(err)
	}
	if _, err := handles.read.Exec(`INSERT INTO handle_probe(id) VALUES(1)`); err == nil {
		t.Fatal("query-only reader accepted a write")
	}
}

func TestSQLiteWriteRetriesBusyCallback(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := db.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	}()
	var calls int
	err = sqliteWrite(context.Background(), db, func(*sql.Tx) error {
		calls++
		if calls == 1 {
			return errors.New("SQLITE_BUSY")
		}
		return nil
	})
	if err != nil || calls != 2 {
		t.Fatalf("write retry calls = %d, error = %v", calls, err)
	}
}

func TestInstrumentedSQLiteBeginTxRemainsUsableUntilCommit(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := db.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	}()
	instrumented := &instrumentedDB{DB: db}
	transaction, err := instrumented.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := transaction.ExecContext(context.Background(), `CREATE TABLE transaction_probe(id INTEGER PRIMARY KEY)`); err != nil {
		_ = transaction.Rollback()
		t.Fatalf("execute before commit: %v", err)
	}
	if err := transaction.Commit(); err != nil {
		t.Fatalf("commit active transaction: %v", err)
	}
}

func TestSQLiteCleanupDeletesInBoundedBatches(t *testing.T) {
	handles, err := openSQLiteHandles(filepath.Join(t.TempDir(), "cleanup.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = handles.close() })
	database := &instrumentedDB{DB: handles.write, readDB: handles.read}
	if _, err := database.Exec(`CREATE TABLE cleanup_probe(id INTEGER PRIMARY KEY)`); err != nil {
		t.Fatal(err)
	}
	transaction, err := handles.write.Begin()
	if err != nil {
		t.Fatal(err)
	}
	for id := 1; id <= 1100; id++ {
		if _, err := transaction.Exec(`INSERT INTO cleanup_probe(id) VALUES(?)`, id); err != nil {
			_ = transaction.Rollback()
			t.Fatal(err)
		}
	}
	if err := transaction.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := deleteSQLiteRowsInBatches(context.Background(), database, "cleanup_probe", `id > ?`, 0); err != nil {
		t.Fatal(err)
	}
	var remaining int
	if err := database.QueryRow(`SELECT COUNT(*) FROM cleanup_probe`).Scan(&remaining); err != nil || remaining != 0 {
		t.Fatalf("remaining cleanup rows = %d, error = %v", remaining, err)
	}
}

func TestTokenLastUsedIsQueuedAndFlushedOncePerMinute(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()
	user := &model.User{Username: "hot-user", Email: "hot@example.test", PasswordHash: "hash"}
	if err := store.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	rawToken := "usr_0123456789abcdefghijklmnopqrstuv"
	token := &model.APIToken{ID: "hot-token-id", UserID: model.UserIDString(user.ID), Name: "test", Token: tokenHash(rawToken), TokenPrefix: rawToken[:8], TokenLast4: rawToken[len(rawToken)-4:], Scope: "global"}
	if err := store.CreateAPIToken(ctx, token); err != nil {
		t.Fatal(err)
	}
	if _, err := store.GetAPITokenByToken(ctx, rawToken); err != nil {
		t.Fatal(err)
	}
	var lastUsed sql.NullTime
	if err := store.db.QueryRow(`SELECT last_used_at FROM tokens WHERE id=?`, token.ID).Scan(&lastUsed); err != nil || lastUsed.Valid {
		t.Fatalf("lookup wrote last_used_at immediately: value=%v error=%v", lastUsed, err)
	}
	if err := store.FlushHotCounters(ctx); err != nil {
		t.Fatal(err)
	}
	if err := store.db.QueryRow(`SELECT last_used_at FROM tokens WHERE id=?`, token.ID).Scan(&lastUsed); err != nil || !lastUsed.Valid {
		t.Fatalf("hot-counter flush did not persist last_used_at: value=%v error=%v", lastUsed, err)
	}
	if _, err := store.GetAPITokenByToken(ctx, rawToken); err != nil {
		t.Fatal(err)
	}
	store.hotTokenUseMu.Lock()
	pending := len(store.hotTokenUses)
	store.hotTokenUseMu.Unlock()
	if pending != 0 {
		t.Fatalf("recent token use queued a redundant write: %d pending writes", pending)
	}
}

func TestSQLiteConcurrentReadersAndWriters(t *testing.T) {
	handles, err := openSQLiteHandles(filepath.Join(t.TempDir(), "concurrent.db"), 8)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = handles.close() })
	if _, err := handles.write.Exec(`CREATE TABLE counter(id INTEGER PRIMARY KEY, value INTEGER NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	if _, err := handles.write.Exec(`INSERT INTO counter(id, value) VALUES(1, 0)`); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var group sync.WaitGroup
	var errorMu sync.Mutex
	var failures []error
	addFailure := func(err error) {
		if err == nil {
			return
		}
		errorMu.Lock()
		failures = append(failures, err)
		errorMu.Unlock()
	}
	for worker := 0; worker < 20; worker++ {
		group.Add(1)
		go func() {
			defer group.Done()
			for ctx.Err() == nil {
				err := sqliteWrite(ctx, handles.write, func(tx *sql.Tx) error {
					_, err := tx.ExecContext(ctx, `UPDATE counter SET value=value+1 WHERE id=1`)
					return err
				})
				if err != nil && ctx.Err() == nil {
					addFailure(err)
				}
			}
		}()
	}
	for worker := 0; worker < 20; worker++ {
		group.Add(1)
		go func() {
			defer group.Done()
			for ctx.Err() == nil {
				var value int
				if err := handles.read.QueryRowContext(ctx, `SELECT value FROM counter WHERE id=1`).Scan(&value); err != nil && ctx.Err() == nil {
					addFailure(err)
				}
			}
		}()
	}
	<-ctx.Done()
	group.Wait()
	if len(failures) > 0 {
		t.Fatalf("concurrent SQLite operations had %d errors; first: %v", len(failures), failures[0])
	}
}
