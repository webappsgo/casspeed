package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

func writeStoreTransaction(ctx context.Context, database *instrumentedDB, fn func(sqlTransaction) error) error {
	timeout := 30 * time.Second
	if database != nil && database.dialect == nil {
		timeout = 10 * time.Second
	}
	return writeStoreTransactionWithTimeout(ctx, database, timeout, fn)
}

func writeStoreTransactionWithTimeout(ctx context.Context, database *instrumentedDB, timeout time.Duration, fn func(sqlTransaction) error) error {
	if database == nil || database.DB == nil || fn == nil {
		return errors.New("database write callback is unavailable")
	}
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if database.dialect == nil {
		err := sqliteWriteWithTimeout(ctx, database.DB, timeout, func(tx *sql.Tx) error {
			return fn(contextBoundTransaction{sqlTransaction: tx, ctx: ctx})
		})
		if err != nil {
			database.reportCriticalWriteFailure(err)
		}
		return err
	}
	tx, err := database.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if err := fn(contextBoundTransaction{sqlTransaction: tx, ctx: ctx}); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

type contextBoundTransaction struct {
	sqlTransaction
	ctx context.Context
}

func (tx contextBoundTransaction) Exec(query string, args ...any) (sql.Result, error) {
	return tx.ExecContext(tx.ctx, query, args...)
}

func (tx contextBoundTransaction) ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	queryContext, cancel := mergeSQLiteReadContext(tx.ctx, ctx)
	defer cancel()
	return tx.sqlTransaction.ExecContext(queryContext, query, args...)
}

func (tx contextBoundTransaction) Query(query string, args ...any) (*sql.Rows, error) {
	return tx.QueryContext(tx.ctx, query, args...)
}

func (tx contextBoundTransaction) QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
	queryContext, cancel := mergeSQLiteReadContext(tx.ctx, ctx)
	rows, err := tx.sqlTransaction.QueryContext(queryContext, query, args...)
	if err != nil {
		cancel()
	}
	return rows, err
}

func (tx contextBoundTransaction) QueryRow(query string, args ...any) *sql.Row {
	return tx.QueryRowContext(tx.ctx, query, args...)
}

func (tx contextBoundTransaction) QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row {
	queryContext, _ := mergeSQLiteReadContext(tx.ctx, ctx)
	return tx.sqlTransaction.QueryRowContext(queryContext, query, args...)
}

func writeStoreExecWithTimeout(ctx context.Context, database *instrumentedDB, timeout time.Duration, query string, args ...any) (sql.Result, error) {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var result sql.Result
	err := writeStoreTransactionWithTimeout(ctx, database, timeout, func(tx sqlTransaction) error {
		var err error
		result, err = tx.ExecContext(ctx, query, args...)
		return err
	})
	return result, err
}
