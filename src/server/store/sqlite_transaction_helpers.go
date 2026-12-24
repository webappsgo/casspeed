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
	if database.dialect == nil {
		err := sqliteWriteWithTimeout(ctx, database.DB, timeout, func(tx *sql.Tx) error { return fn(tx) })
		if err != nil {
			database.reportCriticalWriteFailure(err)
		}
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	tx, err := database.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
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
