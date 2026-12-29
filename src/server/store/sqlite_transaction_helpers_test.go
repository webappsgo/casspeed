package store

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"testing"
	"time"
)

type deadlineProbeDriver struct {
	deadline chan time.Time
}

func (d deadlineProbeDriver) Open(string) (driver.Conn, error) {
	return deadlineProbeConn(d), nil
}

type deadlineProbeConn struct {
	deadline chan time.Time
}

func (c deadlineProbeConn) Prepare(string) (driver.Stmt, error) { return nil, driver.ErrSkip }
func (c deadlineProbeConn) Close() error                        { return nil }
func (c deadlineProbeConn) Begin() (driver.Tx, error)           { return deadlineProbeTx{}, nil }
func (c deadlineProbeConn) BeginTx(context.Context, driver.TxOptions) (driver.Tx, error) {
	return deadlineProbeTx{}, nil
}
func (c deadlineProbeConn) ExecContext(ctx context.Context, _ string, _ []driver.NamedValue) (driver.Result, error) {
	deadline, ok := ctx.Deadline()
	if !ok {
		return nil, context.DeadlineExceeded
	}
	c.deadline <- deadline
	return driver.RowsAffected(1), nil
}

type deadlineProbeTx struct{}

func (deadlineProbeTx) Commit() error   { return nil }
func (deadlineProbeTx) Rollback() error { return nil }

func TestWriteStoreTransactionWithTimeoutBoundsStatementContext(t *testing.T) {
	deadline := make(chan time.Time, 1)
	database := sql.OpenDB(deadlineProbeConnector{driver: deadlineProbeDriver{deadline: deadline}})
	t.Cleanup(func() { _ = database.Close() })
	storeDB := &instrumentedDB{DB: database, dialect: mysqlQueryDialect{}}

	started := time.Now()
	const timeout = 2 * time.Second
	err := writeStoreTransactionWithTimeout(context.Background(), storeDB, timeout, func(tx sqlTransaction) error {
		_, err := tx.ExecContext(context.Background(), "UPDATE probe SET value = 1")
		return err
	})
	if err != nil {
		t.Fatalf("writeStoreTransactionWithTimeout() error = %v", err)
	}
	statementDeadline := <-deadline
	if remaining := time.Until(statementDeadline); remaining <= 0 || remaining > timeout+100*time.Millisecond || statementDeadline.After(started.Add(timeout+100*time.Millisecond)) {
		t.Fatalf("statement context deadline = %s, outside transaction timeout", statementDeadline)
	}
}

type deadlineProbeConnector struct {
	driver deadlineProbeDriver
}

func (c deadlineProbeConnector) Connect(context.Context) (driver.Conn, error) {
	return c.driver.Open("")
}
func (c deadlineProbeConnector) Driver() driver.Driver { return c.driver }
