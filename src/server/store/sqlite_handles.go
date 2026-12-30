package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"math/rand"
	"net/url"
	"os"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/casapps/casspeed/src/metrics"
	pathutils "github.com/casapps/casspeed/src/paths"
)

var sqliteIdentifier = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]*$`)
var sqliteJoinPattern = regexp.MustCompile(`(?i)\bJOIN\b`)

type ReadQuerier interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

type sqliteReadQuerier struct {
	database *instrumentedDB
	ctx      context.Context
	queries  *sqliteReadQueryContexts
}

type sqliteReadQueryContexts struct {
	mu      sync.Mutex
	cancels []context.CancelFunc
}

func (q *sqliteReadQueryContexts) track(cancel context.CancelFunc) {
	q.mu.Lock()
	q.cancels = append(q.cancels, cancel)
	q.mu.Unlock()
}

func (q *sqliteReadQueryContexts) cancelAll() {
	q.mu.Lock()
	cancels := q.cancels
	q.cancels = nil
	q.mu.Unlock()
	for _, cancel := range cancels {
		cancel()
	}
}

func (q sqliteReadQuerier) QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
	queryContext, cancel := q.queryContext(ctx, query)
	q.queries.track(cancel)
	rows, err := q.database.QueryContext(queryContext, query, args...)
	if err != nil {
		cancel()
	}
	return rows, err
}

func (q sqliteReadQuerier) QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row {
	queryContext, cancel := q.queryContext(ctx, query)
	q.queries.track(cancel)
	return q.database.QueryRowContext(queryContext, query, args...)
}

func (q sqliteReadQuerier) queryContext(ctx context.Context, query string) (context.Context, context.CancelFunc) {
	merged, cancelMerged := mergeSQLiteReadContext(q.ctx, ctx)
	queryContext, cancelQuery := context.WithTimeout(merged, databaseReadTimeout(query))
	return queryContext, func() {
		cancelQuery()
		cancelMerged()
	}
}

func databaseReadTimeout(query string) time.Duration {
	query = strings.ToLower(query)
	switch {
	case strings.Contains(query, "report"):
		return 2 * time.Minute
	case strings.Contains(query, "bulk"), strings.Contains(query, "import"), strings.Contains(query, "integrity_check"):
		return time.Minute
	case sqliteJoinPattern.MatchString(query):
		return 15 * time.Second
	default:
		return 5 * time.Second
	}
}

func mergeSQLiteReadContext(deadline, requested context.Context) (context.Context, context.CancelFunc) {
	if requested == nil {
		requested = context.Background()
	}
	until, ok := deadline.Deadline()
	if !ok {
		return requested, func() {}
	}
	if requestedUntil, hasDeadline := requested.Deadline(); hasDeadline && !requestedUntil.After(until) {
		return requested, func() {}
	}
	merged, cancel := context.WithDeadline(requested, until)
	stopDeadline := context.AfterFunc(deadline, cancel)
	return merged, func() {
		stopDeadline()
		cancel()
	}
}

type sqliteHandles struct {
	write *sql.DB
	read  *sql.DB
}

func openSQLiteHandles(path string, readers int) (*sqliteHandles, error) {
	if readers < 1 {
		readers = 1
	}
	if path == ":memory:" {
		database, err := sql.Open("sqlite", ":memory:")
		if err != nil {
			return nil, err
		}
		database.SetMaxOpenConns(1)
		database.SetMaxIdleConns(1)
		if _, err := database.Exec(`PRAGMA busy_timeout=10000`); err != nil {
			_ = database.Close()
			return nil, err
		}
		return &sqliteHandles{write: database, read: database}, nil
	}
	absolute, err := pathutils.ResolvePath(path)
	if err != nil {
		return nil, fmt.Errorf("resolve SQLite path: %w", err)
	}
	base := (&url.URL{Scheme: "file", Path: absolute}).String() + "?_pragma=busy_timeout(10000)&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=foreign_keys(1)"
	write, err := sql.Open("sqlite", base+"&_txlock=immediate")
	if err != nil {
		return nil, err
	}
	write.SetMaxOpenConns(1)
	write.SetMaxIdleConns(1)
	write.SetConnMaxLifetime(0)
	var journal string
	if err := write.QueryRow(`PRAGMA journal_mode`).Scan(&journal); err != nil {
		_ = write.Close()
		return nil, fmt.Errorf("checking SQLite journal mode for %s: %w", absolute, err)
	}
	if !strings.EqualFold(journal, "wal") {
		_ = write.Close()
		return nil, fmt.Errorf("SQLite database %s requires WAL journal mode, got %q", absolute, journal)
	}
	if err := os.Chmod(absolute, 0600); err != nil {
		_ = write.Close()
		return nil, fmt.Errorf("secure SQLite database %s: %w", absolute, err)
	}
	read, err := sql.Open("sqlite", base+"&_pragma=query_only(1)")
	if err != nil {
		_ = write.Close()
		return nil, err
	}
	read.SetMaxOpenConns(readers)
	read.SetMaxIdleConns(readers)
	read.SetConnMaxLifetime(0)
	return &sqliteHandles{write: write, read: read}, nil
}

func openSQLiteReadHandle(path string, readers int) (*sql.DB, error) {
	if readers < 1 {
		readers = 1
	}
	absolute, err := pathutils.ResolvePath(path)
	if err != nil {
		return nil, err
	}
	base := (&url.URL{Scheme: "file", Path: absolute}).String() + "?mode=ro&_pragma=busy_timeout(10000)&_pragma=query_only(1)"
	database, err := sql.Open("sqlite", base)
	if err != nil {
		return nil, err
	}
	database.SetMaxOpenConns(readers)
	database.SetMaxIdleConns(readers)
	database.SetConnMaxLifetime(0)
	if err := database.Ping(); err != nil {
		_ = database.Close()
		return nil, err
	}
	return database, nil
}

func (h *sqliteHandles) close() error {
	if h == nil {
		return nil
	}
	if h.read == nil || h.read == h.write {
		return h.write.Close()
	}
	return errors.Join(h.read.Close(), h.write.Close())
}

func sqliteWrite(ctx context.Context, db *sql.DB, fn func(*sql.Tx) error) error {
	return sqliteWriteWithTimeout(ctx, db, 10*time.Second, fn)
}

func sqliteWriteWithTimeout(ctx context.Context, db *sql.DB, timeout time.Duration, fn func(*sql.Tx) error) error {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var err error
	var waited time.Duration
	for attempt := 0; attempt < 5; attempt++ {
		var attemptWait time.Duration
		attemptWait, err = sqliteWriteOnce(ctx, db, fn)
		waited += attemptWait
		if !isSQLiteBusy(err) {
			if waited > time.Second {
				metrics.RecordDatabaseWriteWait(waited.Seconds())
				slog.Warn("db.busy", "wait_ms", waited.Milliseconds(), "caller", sqliteWriteCaller())
			}
			return err
		}
		metrics.RecordDatabaseBusy()
		wait := time.Duration(25<<attempt)*time.Millisecond + time.Duration(rand.Intn(25))*time.Millisecond
		waited += wait
		select {
		case <-time.After(wait):
		case <-ctx.Done():
			recordSQLiteWriteWait(waited, sqliteWriteCaller())
			return ctx.Err()
		}
	}
	if waited > time.Second {
		metrics.RecordDatabaseWriteWait(waited.Seconds())
		slog.Warn("db.busy", "wait_ms", waited.Milliseconds(), "caller", sqliteWriteCaller())
	}
	return err
}

func sqliteWriteCaller() string {
	return sqliteCallerAt(3)
}

func sqliteCallerAt(depth int) string {
	programCounter, _, _, ok := runtime.Caller(depth)
	if !ok {
		return "unknown"
	}
	if function := runtime.FuncForPC(programCounter); function != nil {
		return function.Name()
	}
	return "unknown"
}

func recordSQLiteWriteWait(waited time.Duration, caller string) {
	if waited <= time.Second {
		return
	}
	metrics.RecordDatabaseWriteWait(waited.Seconds())
	slog.Warn("db.busy", "wait_ms", waited.Milliseconds(), "caller", caller)
}

func sqliteExecWithBusyRetry(ctx context.Context, execute func(context.Context) (sql.Result, error)) (sql.Result, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var result sql.Result
	var err error
	var waited time.Duration
	for attempt := 0; attempt < 5; attempt++ {
		started := time.Now()
		result, err = execute(ctx)
		waited += time.Since(started)
		if !isSQLiteBusy(err) {
			recordSQLiteWriteWait(waited, sqliteCallerAt(3))
			return result, err
		}
		metrics.RecordDatabaseBusy()
		if attempt == 4 {
			break
		}
		backoff := time.Duration(25<<attempt)*time.Millisecond + time.Duration(rand.Intn(25))*time.Millisecond
		waited += backoff
		select {
		case <-time.After(backoff):
		case <-ctx.Done():
			recordSQLiteWriteWait(waited, sqliteCallerAt(3))
			return nil, ctx.Err()
		}
	}
	recordSQLiteWriteWait(waited, sqliteCallerAt(3))
	return result, err
}

func sqliteBeginWithBusyRetry(ctx context.Context, begin func(context.Context) (*sql.Tx, error)) (*sql.Tx, context.CancelFunc, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	var transaction *sql.Tx
	var err error
	var waited time.Duration
	for attempt := 0; attempt < 5; attempt++ {
		started := time.Now()
		transaction, err = begin(ctx)
		waited += time.Since(started)
		if !isSQLiteBusy(err) {
			recordSQLiteWriteWait(waited, sqliteCallerAt(3))
			if err != nil {
				cancel()
				return nil, nil, err
			}
			return transaction, cancel, nil
		}
		metrics.RecordDatabaseBusy()
		if attempt == 4 {
			break
		}
		backoff := time.Duration(25<<attempt)*time.Millisecond + time.Duration(rand.Intn(25))*time.Millisecond
		waited += backoff
		select {
		case <-time.After(backoff):
		case <-ctx.Done():
			recordSQLiteWriteWait(waited, sqliteCallerAt(3))
			err := ctx.Err()
			cancel()
			return nil, nil, err
		}
	}
	recordSQLiteWriteWait(waited, sqliteCallerAt(3))
	cancel()
	return nil, nil, err
}

func (db *instrumentedDB) Read(ctx context.Context, fn func(ReadQuerier) error) error {
	if db == nil || db.DB == nil {
		return errors.New("SQLite read database is unavailable")
	}
	if fn == nil {
		return errors.New("SQLite read callback is required")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	queries := &sqliteReadQueryContexts{}
	defer queries.cancelAll()
	return fn(sqliteReadQuerier{database: db, ctx: ctx, queries: queries})
}

func (db *instrumentedDB) Write(ctx context.Context, fn func(*sql.Tx) error) error {
	if db == nil || db.DB == nil {
		return errors.New("SQLite write database is unavailable")
	}
	err := sqliteWrite(ctx, db.DB, fn)
	if err != nil {
		db.reportCriticalWriteFailure(err)
	}
	return err
}

func sqliteWriteOnce(ctx context.Context, db *sql.DB, fn func(*sql.Tx) error) (time.Duration, error) {
	started := time.Now()
	connection, err := db.Conn(ctx)
	if err != nil {
		return time.Since(started), err
	}
	defer func() { _ = connection.Close() }()
	tx, err := connection.BeginTx(ctx, nil)
	if err != nil {
		return time.Since(started), err
	}
	waited := time.Since(started)
	if err := fn(tx); err != nil {
		if rollbackErr := tx.Rollback(); rollbackErr != nil {
			return waited, errors.Join(err, fmt.Errorf("roll back failed SQLite write: %w", rollbackErr), rollbackSQLiteConnection(ctx, connection))
		}
		return waited, err
	}
	if err := tx.Commit(); err != nil {
		return waited, errors.Join(err, rollbackSQLiteConnection(ctx, connection))
	}
	return waited, nil
}

func rollbackSQLiteConnection(ctx context.Context, connection *sql.Conn) error {
	rollbackContext, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
	defer cancel()
	if _, err := connection.ExecContext(rollbackContext, `ROLLBACK`); err != nil {
		return fmt.Errorf("recover SQLite connection after failed transaction: %w", err)
	}
	return nil
}

func isSQLiteBusy(err error) bool {
	if err == nil {
		return false
	}
	message := strings.ToLower(err.Error())
	return strings.Contains(message, "sqlite_busy") || strings.Contains(message, "sqlite_locked") || strings.Contains(message, "database is locked") || strings.Contains(message, "database is busy")
}

func deleteSQLiteRowsInBatches(ctx context.Context, db *instrumentedDB, table, predicate string, args ...any) error {
	_, err := deleteSQLiteRowsInBatchesCount(ctx, db, table, predicate, args...)
	return err
}

func deleteSQLiteRowsInBatchesCount(ctx context.Context, db *instrumentedDB, table, predicate string, args ...any) (int64, error) {
	if db == nil || db.DB == nil || !sqliteIdentifier.MatchString(table) || strings.TrimSpace(predicate) == "" {
		return 0, errors.New("invalid database cleanup statement")
	}
	if db.dialect != nil {
		result, err := db.ExecContext(ctx, `DELETE FROM `+table+` WHERE `+predicate, args...)
		if err != nil {
			return 0, err
		}
		return result.RowsAffected()
	}
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	query := `DELETE FROM ` + table + ` WHERE rowid IN (SELECT rowid FROM ` + table + ` WHERE ` + predicate + ` LIMIT 500)`
	var total int64
	for {
		result, err := db.ExecContext(ctx, query, args...)
		if err != nil {
			return total, err
		}
		count, err := result.RowsAffected()
		if err != nil {
			return total, err
		}
		if count == 0 {
			return total, nil
		}
		total += count
		select {
		case <-ctx.Done():
			return total, ctx.Err()
		case <-time.After(10 * time.Millisecond):
		}
	}
}
