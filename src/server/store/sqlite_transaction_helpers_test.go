package store

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"io"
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
func (c deadlineProbeConn) QueryContext(ctx context.Context, _ string, _ []driver.NamedValue) (driver.Rows, error) {
	deadline, ok := ctx.Deadline()
	if !ok {
		return nil, context.DeadlineExceeded
	}
	c.deadline <- deadline
	return &deadlineProbeRows{}, nil
}

type deadlineProbeRows struct{ returned bool }

func (*deadlineProbeRows) Columns() []string { return []string{"value"} }
func (*deadlineProbeRows) Close() error      { return nil }
func (rows *deadlineProbeRows) Next(values []driver.Value) error {
	if rows.returned {
		return io.EOF
	}
	rows.returned = true
	values[0] = int64(1)
	return nil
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

func TestInstrumentedDBDirectReadsHaveQueryDeadlines(t *testing.T) {
	deadline := make(chan time.Time, 4)
	database := sql.OpenDB(deadlineProbeConnector{driver: deadlineProbeDriver{deadline: deadline}})
	t.Cleanup(func() { _ = database.Close() })
	storeDB := &instrumentedDB{DB: database, dialect: mysqlQueryDialect{}}
	for _, test := range []struct {
		name    string
		query   string
		timeout time.Duration
	}{
		{name: "simple select", query: "SELECT id FROM users", timeout: 5 * time.Second},
		{name: "join select", query: "SELECT u.id FROM users u JOIN tokens t ON t.owner_id=u.id", timeout: 15 * time.Second},
		{name: "bulk select", query: "SELECT id FROM bulk_import_rows", timeout: time.Minute},
		{name: "report select", query: "SELECT COUNT(*) FROM security_reports", timeout: 2 * time.Minute},
	} {
		t.Run(test.name, func(t *testing.T) {
			started := time.Now()
			var value int64
			if err := storeDB.QueryRowContext(context.Background(), test.query).Scan(&value); err != nil {
				t.Fatalf("direct query row: %v", err)
			}
			if value != 1 {
				t.Fatalf("query row value = %d, want 1", value)
			}
			deadline := <-deadline
			remaining := time.Until(deadline)
			if remaining < test.timeout-100*time.Millisecond || remaining > test.timeout+100*time.Millisecond || deadline.After(started.Add(test.timeout+100*time.Millisecond)) {
				t.Fatalf("direct query deadline = %s, want approximately %s", deadline, test.timeout)
			}
		})
	}
}

func TestInstrumentedDBQueryContextPreservesEarlierDeadline(t *testing.T) {
	deadline := make(chan time.Time, 1)
	database := sql.OpenDB(deadlineProbeConnector{driver: deadlineProbeDriver{deadline: deadline}})
	t.Cleanup(func() { _ = database.Close() })
	storeDB := &instrumentedDB{DB: database, dialect: mysqlQueryDialect{}}
	parent, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	started := time.Now()
	rows, err := storeDB.QueryContext(parent, "SELECT id FROM users")
	if err != nil {
		t.Fatalf("direct query: %v", err)
	}
	defer rows.Close()
	queryDeadline := <-deadline
	if remaining := time.Until(queryDeadline); remaining <= 0 || remaining > 200*time.Millisecond || queryDeadline.After(started.Add(200*time.Millisecond)) {
		t.Fatalf("direct query ignored parent deadline: %s", queryDeadline)
	}
}

func TestInstrumentedTransactionReadsHaveQueryDeadlines(t *testing.T) {
	deadline := make(chan time.Time, 1)
	database := sql.OpenDB(deadlineProbeConnector{driver: deadlineProbeDriver{deadline: deadline}})
	t.Cleanup(func() { _ = database.Close() })
	storeDB := &instrumentedDB{DB: database, dialect: mysqlQueryDialect{}}
	transaction, err := storeDB.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatalf("begin transaction: %v", err)
	}
	defer transaction.Rollback()
	started := time.Now()
	var value int64
	query := "SELECT u.id FROM users u JOIN tokens t ON t.owner_id=u.id"
	if err := transaction.QueryRowContext(context.Background(), query).Scan(&value); err != nil {
		t.Fatalf("transaction query row: %v", err)
	}
	if value != 1 {
		t.Fatalf("transaction query row value = %d, want 1", value)
	}
	queryDeadline := <-deadline
	if remaining := time.Until(queryDeadline); remaining < 15*time.Second-100*time.Millisecond || remaining > 15*time.Second+100*time.Millisecond || queryDeadline.After(started.Add(15*time.Second+100*time.Millisecond)) {
		t.Fatalf("transaction query deadline = %s, want approximately 15s", queryDeadline)
	}
}

type deadlineProbeConnector struct {
	driver deadlineProbeDriver
}

func (c deadlineProbeConnector) Connect(context.Context) (driver.Conn, error) {
	return c.driver.Open("")
}
func (c deadlineProbeConnector) Driver() driver.Driver { return c.driver }
