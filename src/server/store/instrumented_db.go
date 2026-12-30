package store

import (
	"context"
	"database/sql"
	"errors"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/casapps/casspeed/src/metrics"
	"github.com/jackc/pgx/v5/pgconn"
	sqlitedriver "modernc.org/sqlite"
)

var sqlTableName = regexp.MustCompile(`(?i)\b(?:FROM|INTO|UPDATE|JOIN|TABLE)\s+([a-z_][a-z0-9_]*)`)

type instrumentedDB struct {
	*sql.DB
	readDB              *sql.DB
	handlerMu           sync.RWMutex
	writeFailureHandler func(error)
	dialect             queryDialect
}

type sqlTransaction interface {
	Exec(string, ...any) (sql.Result, error)
	ExecContext(context.Context, string, ...any) (sql.Result, error)
	Query(string, ...any) (*sql.Rows, error)
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRow(string, ...any) *sql.Row
	QueryRowContext(context.Context, string, ...any) *sql.Row
	Commit() error
	Rollback() error
}

type instrumentedTx struct {
	*sql.Tx
	database *instrumentedDB
	wrote    atomic.Bool
	cancel   context.CancelFunc
}

func (db *instrumentedDB) Begin() (*instrumentedTx, error) {
	return db.BeginTx(context.Background(), nil)
}

func (db *instrumentedDB) BeginTx(ctx context.Context, options *sql.TxOptions) (*instrumentedTx, error) {
	var tx *sql.Tx
	var cancel context.CancelFunc
	var err error
	if db.dialect == nil {
		tx, cancel, err = sqliteBeginWithBusyRetry(ctx, func(ctx context.Context) (*sql.Tx, error) { return db.DB.BeginTx(ctx, options) })
	} else {
		tx, err = db.DB.BeginTx(ctx, options)
	}
	if err != nil {
		return nil, err
	}
	return &instrumentedTx{Tx: tx, database: db, cancel: cancel}, nil
}

func (tx *instrumentedTx) Exec(query string, args ...any) (sql.Result, error) {
	return tx.ExecContext(context.Background(), query, args...)
}

func (tx *instrumentedTx) ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	started := time.Now()
	query, args, err := tx.database.prepare(query, args)
	if err != nil {
		return nil, err
	}
	if isWriteQuery(query) {
		tx.wrote.Store(true)
	}
	var result sql.Result
	if tx.database.isPostgres() && postgresInsertReturnsID(query) {
		var id int64
		err = tx.Tx.QueryRowContext(ctx, strings.TrimSpace(query)+" RETURNING id", args...).Scan(&id)
		if errors.Is(err, sql.ErrNoRows) {
			result = postgresResult{rowsAffected: 0}
			err = nil
		} else if err == nil {
			result = postgresResult{lastID: id, rowsAffected: 1}
		}
	} else if tx.database.isMSSQL() && mssqlInsertReturnsID(query) {
		var id int64
		err = tx.Tx.QueryRowContext(ctx, mssqlInsertOutputID(query), args...).Scan(&id)
		if errors.Is(err, sql.ErrNoRows) {
			result = mssqlResult{rowsAffected: 0}
			err = nil
		} else if err == nil {
			result = mssqlResult{lastID: id, rowsAffected: 1}
		}
	} else if tx.database.dialect == nil {
		result, err = sqliteExecWithBusyRetry(ctx, func(ctx context.Context) (sql.Result, error) { return tx.Tx.ExecContext(ctx, query, args...) })
	} else {
		result, err = tx.Tx.ExecContext(ctx, query, args...)
	}
	recordDatabaseCall(query, started, err)
	tx.database.reportWriteFailure(query, err)
	return result, err
}

func (tx *instrumentedTx) Query(query string, args ...any) (*sql.Rows, error) {
	return tx.QueryContext(context.Background(), query, args...)
}

func (tx *instrumentedTx) QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
	started := time.Now()
	query, args, err := tx.database.prepare(query, args)
	if err != nil {
		return nil, err
	}
	queryContext, cancel := databaseReadContext(ctx, query)
	if !isWriteQuery(query) {
		context.AfterFunc(queryContext, cancel)
	}
	if isWriteQuery(query) {
		tx.wrote.Store(true)
	}
	rows, err := tx.Tx.QueryContext(queryContext, query, args...)
	if err != nil {
		cancel()
	}
	recordDatabaseCall(query, started, err)
	tx.database.reportWriteFailure(query, err)
	return rows, err
}

func (tx *instrumentedTx) QueryRow(query string, args ...any) *sql.Row {
	return tx.QueryRowContext(context.Background(), query, args...)
}

func (tx *instrumentedTx) QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row {
	started := time.Now()
	query, args, err := tx.database.prepare(query, args)
	if err != nil {
		return tx.Tx.QueryRowContext(ctx, `SELECT missing_sql_dialect_translation`)
	}
	queryContext, cancel := databaseReadContext(ctx, query)
	if !isWriteQuery(query) {
		context.AfterFunc(queryContext, cancel)
	}
	if isWriteQuery(query) {
		tx.wrote.Store(true)
	}
	row := tx.Tx.QueryRowContext(queryContext, query, args...)
	recordDatabaseCall(query, started, row.Err())
	tx.database.reportWriteFailure(query, row.Err())
	return row
}

func (tx *instrumentedTx) Commit() error {
	if tx.cancel != nil {
		defer tx.cancel()
	}
	err := tx.Tx.Commit()
	if err != nil && tx.wrote.Load() {
		tx.database.reportCriticalWriteFailure(err)
	}
	return err
}

func (tx *instrumentedTx) Rollback() error {
	if tx.cancel != nil {
		defer tx.cancel()
	}
	return tx.Tx.Rollback()
}

func (db *instrumentedDB) SetWriteFailureHandler(handler func(error)) {
	db.handlerMu.Lock()
	db.writeFailureHandler = handler
	db.handlerMu.Unlock()
}

func (db *instrumentedDB) ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	started := time.Now()
	query, args, err := db.prepare(query, args)
	if err != nil {
		return nil, err
	}
	var result sql.Result
	if db.isPostgres() && postgresInsertReturnsID(query) {
		var id int64
		err = db.DB.QueryRowContext(ctx, strings.TrimSpace(query)+" RETURNING id", args...).Scan(&id)
		if errors.Is(err, sql.ErrNoRows) {
			result = postgresResult{rowsAffected: 0}
			err = nil
		} else if err == nil {
			result = postgresResult{lastID: id, rowsAffected: 1}
		}
	} else if db.isMSSQL() && mssqlInsertReturnsID(query) {
		var id int64
		err = db.DB.QueryRowContext(ctx, mssqlInsertOutputID(query), args...).Scan(&id)
		if errors.Is(err, sql.ErrNoRows) {
			result = mssqlResult{rowsAffected: 0}
			err = nil
		} else if err == nil {
			result = mssqlResult{lastID: id, rowsAffected: 1}
		}
	} else if db.dialect == nil && isSQLiteTransactionalWrite(query) {
		result, err = sqliteExecThroughWrite(ctx, db.DB, query, args...)
	} else if db.dialect == nil {
		result, err = sqliteExecWithBusyRetry(ctx, func(ctx context.Context) (sql.Result, error) { return db.DB.ExecContext(ctx, query, args...) })
	} else {
		result, err = db.DB.ExecContext(ctx, query, args...)
	}
	recordDatabaseCall(query, started, err)
	db.reportWriteFailure(query, err)
	return result, err
}

func isSQLiteTransactionalWrite(query string) bool {
	if !isWriteQuery(query) {
		return false
	}
	fields := strings.Fields(strings.TrimSpace(query))
	if len(fields) == 0 {
		return false
	}
	switch strings.ToLower(strings.Trim(fields[0], "(;")) {
	case "pragma", "vacuum", "attach", "detach":
		return false
	default:
		return true
	}
}

func sqliteExecThroughWrite(ctx context.Context, database *sql.DB, query string, args ...any) (sql.Result, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var result sql.Result
	err := sqliteWrite(ctx, database, func(tx *sql.Tx) error {
		var err error
		result, err = tx.ExecContext(ctx, query, args...)
		return err
	})
	return result, err
}

func (db *instrumentedDB) Exec(query string, args ...any) (sql.Result, error) {
	return db.ExecContext(context.Background(), query, args...)
}

func (db *instrumentedDB) reportWriteFailure(query string, err error) {
	if !isWriteQuery(query) {
		return
	}
	db.reportCriticalWriteFailure(err)
}

func (db *instrumentedDB) reportCriticalWriteFailure(err error) {
	if err == nil {
		return
	}
	critical := false
	if db.dialect == nil {
		critical = isCriticalSQLiteWriteError(err)
	} else if _, postgres := db.dialect.(postgresQueryDialect); postgres {
		critical = isCriticalPostgresWriteError(err)
	} else if _, mysql := db.dialect.(mysqlQueryDialect); mysql {
		critical = isCriticalMySQLWriteError(err)
	} else if _, mssql := db.dialect.(mssqlQueryDialect); mssql {
		critical = isCriticalMSSQLWriteError(err)
	}
	if !critical {
		return
	}
	db.handlerMu.RLock()
	handler := db.writeFailureHandler
	db.handlerMu.RUnlock()
	if handler != nil {
		handler(err)
	}
}

func isCriticalPostgresWriteError(err error) bool {
	var databaseError *pgconn.PgError
	if !errors.As(err, &databaseError) {
		return false
	}
	return strings.HasPrefix(databaseError.Code, "08") || strings.HasPrefix(databaseError.Code, "53") || strings.HasPrefix(databaseError.Code, "58") || strings.HasPrefix(databaseError.Code, "XX")
}

func isWriteQuery(query string) bool {
	fields := strings.Fields(strings.TrimSpace(query))
	if len(fields) == 0 {
		return false
	}
	if strings.EqualFold(strings.Trim(fields[0], "(;"), "BEGIN") && strings.Contains(strings.ToUpper(query), "TRY") {
		return regexp.MustCompile(`(?i)\b(INSERT|UPDATE|DELETE|MERGE)\b`).MatchString(query)
	}
	switch strings.ToLower(strings.Trim(fields[0], "(;")) {
	case "insert", "update", "delete", "replace", "create", "alter", "drop", "vacuum", "reindex":
		return true
	default:
		return false
	}
}

func isCriticalSQLiteWriteError(err error) bool {
	var databaseError *sqlitedriver.Error
	return errors.As(err, &databaseError) && isCriticalSQLiteCode(databaseError.Code())
}

func isCriticalSQLiteCode(code int) bool {
	switch code & 0xff {
	case 8, 10, 11, 13, 14, 26:
		return true
	default:
		return false
	}
}

func (db *instrumentedDB) QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
	started := time.Now()
	query, args, err := db.prepare(query, args)
	if err != nil {
		return nil, err
	}
	queryContext, cancel := databaseReadContext(ctx, query)
	if !isWriteQuery(query) {
		context.AfterFunc(queryContext, cancel)
	}
	reader := db.DB
	if db.readDB != nil {
		reader = db.readDB
	}
	rows, err := reader.QueryContext(queryContext, query, args...)
	if err != nil {
		cancel()
	}
	recordDatabaseCall(query, started, err)
	return rows, err
}

func (db *instrumentedDB) Query(query string, args ...any) (*sql.Rows, error) {
	return db.QueryContext(context.Background(), query, args...)
}

func (db *instrumentedDB) QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row {
	started := time.Now()
	query, args, err := db.prepare(query, args)
	if err != nil {
		return db.DB.QueryRowContext(ctx, `SELECT $1 WHERE FALSE`, err.Error())
	}
	queryContext, cancel := databaseReadContext(ctx, query)
	if !isWriteQuery(query) {
		context.AfterFunc(queryContext, cancel)
	}
	reader := db.DB
	if db.readDB != nil {
		reader = db.readDB
	}
	row := reader.QueryRowContext(queryContext, query, args...)
	recordDatabaseCall(query, started, row.Err())
	return row
}

func databaseReadContext(ctx context.Context, query string) (context.Context, context.CancelFunc) {
	if ctx == nil {
		ctx = context.Background()
	}
	if isWriteQuery(query) {
		return ctx, func() {}
	}
	queryContext, cancel := context.WithTimeout(ctx, databaseReadTimeout(query))
	return queryContext, cancel
}

func (db *instrumentedDB) QueryRow(query string, args ...any) *sql.Row {
	return db.QueryRowContext(context.Background(), query, args...)
}

func (db *instrumentedDB) prepare(query string, args []any) (string, []any, error) {
	dialect := db.dialect
	if dialect == nil {
		dialect = sqliteQueryDialect{}
	}
	return dialect.prepare(query, args)
}

func (db *instrumentedDB) isPostgres() bool {
	_, postgres := db.dialect.(postgresQueryDialect)
	return postgres
}

func (db *instrumentedDB) isMySQL() bool {
	_, mysql := db.dialect.(mysqlQueryDialect)
	return mysql
}

func (db *instrumentedDB) isMSSQL() bool {
	_, mssql := db.dialect.(mssqlQueryDialect)
	return mssql
}

func recordDatabaseCall(query string, started time.Time, err error) {
	operation := "other"
	if fields := strings.Fields(query); len(fields) > 0 {
		operation = strings.ToLower(strings.Trim(fields[0], "(;"))
	}
	table := "unknown"
	if match := sqlTableName.FindStringSubmatch(query); len(match) == 2 {
		table = strings.ToLower(match[1])
	}
	errorType := ""
	if err != nil {
		errorType = "other"
		if isSQLiteBusy(err) {
			errorType = "busy"
		}
	}
	duration := time.Since(started).Seconds()
	metrics.RecordDatabase(operation, table, errorType, duration)
}
