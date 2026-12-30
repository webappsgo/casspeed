package store

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/casapps/casspeed/src/metrics"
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

func TestSQLiteReadQueryTimeoutClasses(t *testing.T) {
	for _, test := range []struct {
		name  string
		query string
		want  time.Duration
	}{
		{name: "simple select", query: `SELECT id FROM users WHERE id=?`, want: 5 * time.Second},
		{name: "join select", query: `SELECT u.id FROM users u JOIN tokens t ON t.owner_id=u.id`, want: 15 * time.Second},
		{name: "bulk operation", query: `SELECT id FROM bulk_import_rows`, want: time.Minute},
		{name: "report aggregation", query: `SELECT COUNT(*) FROM security_reports`, want: 2 * time.Minute},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := databaseReadTimeout(test.query); got != test.want {
				t.Fatalf("query timeout = %s, want %s", got, test.want)
			}
		})
	}
	querier := sqliteReadQuerier{ctx: context.Background()}
	for _, test := range []struct {
		query string
		want  time.Duration
	}{
		{query: `SELECT id FROM users`, want: 5 * time.Second},
		{query: `SELECT u.id FROM users u JOIN tokens t ON t.owner_id=u.id`, want: 15 * time.Second},
		{query: `SELECT id FROM bulk_import_rows`, want: time.Minute},
		{query: `SELECT COUNT(*) FROM security_reports`, want: 2 * time.Minute},
	} {
		ctx, cancel := querier.queryContext(context.Background(), test.query)
		deadline, ok := ctx.Deadline()
		cancel()
		if !ok || time.Until(deadline) > test.want || time.Until(deadline) < test.want-100*time.Millisecond {
			t.Fatalf("query %q deadline = %s, want approximately %s", test.query, deadline, test.want)
		}
	}
}

func TestSQLiteWriteWaitObservability(t *testing.T) {
	before, err := metrics.ExportPrometheus()
	if err != nil {
		t.Fatal(err)
	}
	count := func(body string) int {
		for _, line := range strings.Split(body, "\n") {
			if strings.HasPrefix(line, "casspeed_db_write_wait_seconds_count ") {
				value, _ := strconv.Atoi(strings.TrimPrefix(line, "casspeed_db_write_wait_seconds_count "))
				return value
			}
		}
		return 0
	}
	var logs bytes.Buffer
	previousLogger := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(previousLogger) })

	recordSQLiteWriteWait(time.Second, "test.caller")
	if logs.Len() != 0 {
		t.Fatalf("write wait at threshold logged unexpectedly: %s", logs.String())
	}

	recordSQLiteWriteWait(1200*time.Millisecond, "test.caller")
	if log := logs.String(); !strings.Contains(log, "level=WARN") || !strings.Contains(log, "msg=db.busy") || !strings.Contains(log, "wait_ms=1200") || !strings.Contains(log, "caller=test.caller") {
		t.Fatalf("write wait warning missing required fields: %s", log)
	}

	body, err := metrics.ExportPrometheus()
	if err != nil {
		t.Fatal(err)
	}
	if got, want := count(body), count(before)+1; got != want {
		t.Fatalf("write wait was not exported as a metric: %s", body)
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

func TestSQLiteWriteCallbackFailureLeavesWriterUsable(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = db.Close() })
	if _, err := db.Exec(`CREATE TABLE callback_failure_probe(id INTEGER PRIMARY KEY)`); err != nil {
		t.Fatal(err)
	}

	wantErr := errors.New("callback failed")
	if err := sqliteWrite(context.Background(), db, func(tx *sql.Tx) error {
		if _, err := tx.Exec(`INSERT INTO callback_failure_probe(id) VALUES(1)`); err != nil {
			return err
		}
		return wantErr
	}); !errors.Is(err, wantErr) {
		t.Fatalf("failed callback error = %v, want %v", err, wantErr)
	}
	if err := sqliteWrite(context.Background(), db, func(tx *sql.Tx) error {
		_, err := tx.Exec(`INSERT INTO callback_failure_probe(id) VALUES(2)`)
		return err
	}); err != nil {
		t.Fatalf("write after callback failure: %v", err)
	}
	var count int
	if err := db.QueryRow(`SELECT COUNT(*) FROM callback_failure_probe`).Scan(&count); err != nil || count != 1 {
		t.Fatalf("callback rollback left %d rows, error = %v", count, err)
	}
}

func TestSQLiteWriteCommitFailureLeavesWriterUsable(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = db.Close() })
	for _, query := range []string{
		`PRAGMA foreign_keys = ON`,
		`CREATE TABLE commit_failure_parent(id INTEGER PRIMARY KEY)`,
		`CREATE TABLE commit_failure_child(parent_id INTEGER REFERENCES commit_failure_parent(id) DEFERRABLE INITIALLY DEFERRED)`,
	} {
		if _, err := db.Exec(query); err != nil {
			t.Fatal(err)
		}
	}

	err = sqliteWrite(context.Background(), db, func(tx *sql.Tx) error {
		_, err := tx.Exec(`INSERT INTO commit_failure_child(parent_id) VALUES(7)`)
		return err
	})
	if err == nil {
		t.Fatal("commit with a deferred foreign key violation succeeded")
	}
	if err := sqliteWrite(context.Background(), db, func(tx *sql.Tx) error {
		_, err := tx.Exec(`INSERT INTO commit_failure_parent(id) VALUES(7)`)
		return err
	}); err != nil {
		t.Fatalf("write after commit failure: %v", err)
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

func TestSQLiteSessionCleanupUsesBoundedBatches(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()
	user := &model.User{Username: "session-cleanup-user", Email: "session-cleanup@example.test", PasswordHash: "hash"}
	if err := store.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	if err := store.WriteUser(ctx, func(tx sqlTransaction) error {
		for id := 1; id <= 501; id++ {
			if _, err := tx.ExecContext(ctx, `INSERT INTO sessions(id,user_id,data,expires_at) VALUES(?,?,?,?)`, fmt.Sprintf("session-%d", id), user.ID, "{}", time.Now().UTC().Add(time.Hour)); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.WriteServer(ctx, func(tx sqlTransaction) error {
		for id := 1; id <= 501; id++ {
			if _, err := tx.ExecContext(ctx, `INSERT INTO admin_sessions(id,admin_id,auth_method,must_change_password,ip_address,source,expires_at) VALUES(?,1,'password',0,'127.0.0.1','local',?)`, fmt.Sprintf("admin-session-%d", id), time.Now().UTC().Add(time.Hour).Unix()); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.DeleteUserSessions(ctx, model.UserIDString(user.ID)); err != nil {
		t.Fatal(err)
	}
	if err := store.DeleteAdminSessionsByAdminID(ctx, 1); err != nil {
		t.Fatal(err)
	}
	for _, database := range []*instrumentedDB{store.db, store.server()} {
		var remaining int
		table := "sessions"
		if database == store.server() {
			table = "admin_sessions"
		}
		if err := database.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+table).Scan(&remaining); err != nil || remaining != 0 {
			t.Fatalf("remaining %s rows = %d, error = %v", table, remaining, err)
		}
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

func TestSQLiteHotCounterFlushKeepsDatabaseBatchesIndependent(t *testing.T) {
	store, err := NewSQLiteStore(filepath.Join(t.TempDir(), "users.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	ctx := context.Background()
	user := &model.User{Username: "hot-failure-user", Email: "hot-failure@example.test", PasswordHash: "hash"}
	if err := store.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	rawToken := "usr_0123456789abcdefghijklmnopqrstuv"
	token := &model.APIToken{ID: "hot-failure-token", UserID: model.UserIDString(user.ID), Name: "test", Token: tokenHash(rawToken), TokenPrefix: rawToken[:8], TokenLast4: rawToken[len(rawToken)-4:], Scope: "global"}
	if err := store.CreateAPIToken(ctx, token); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateAdminSession(ctx, &model.AdminSession{ID: "hot-failure-session", AdminID: 1, ExpiresAt: time.Now().UTC().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.server().ExecContext(ctx, `UPDATE admin_sessions SET last_active=0 WHERE id=?`, "hot-failure-session"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.ExecContext(ctx, `CREATE TRIGGER reject_hot_token_update BEFORE UPDATE OF last_used_at ON tokens BEGIN SELECT RAISE(ABORT,'test token flush failure'); END`); err != nil {
		t.Fatal(err)
	}
	store.queueTokenLastUsed("user", "id", token.ID, nil)
	if err := store.UpdateAdminSessionActivity(ctx, "hot-failure-session"); err != nil {
		t.Fatal(err)
	}
	if err := store.FlushHotCounters(ctx); err == nil {
		t.Fatal("flush succeeded despite the user database failure")
	}
	var lastActive int64
	if err := store.server().QueryRowContext(ctx, `SELECT last_active FROM admin_sessions WHERE id=?`, "hot-failure-session").Scan(&lastActive); err != nil || lastActive == 0 {
		t.Fatalf("server database batch was blocked: last_active=%d error=%v", lastActive, err)
	}
	store.hotTokenUseMu.Lock()
	_, tokenStillQueued := store.hotTokenUses["user:id:"+token.ID]
	store.hotTokenUseMu.Unlock()
	if !tokenStillQueued {
		t.Fatal("failed user database batch was removed from the hot-counter queue")
	}
	store.hotSessionUseMu.Lock()
	_, sessionStillQueued := store.hotSessionUses["hot-failure-session"]
	store.hotSessionUseMu.Unlock()
	if sessionStillQueued {
		t.Fatal("successful server database batch remained in the hot-counter queue")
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
