package store

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"sync/atomic"
	"testing"
)

type integrityCheckResponse struct {
	columns []string
	values  [][]driver.Value
}

type integrityCheckDriver struct {
	respond func(query string) (integrityCheckResponse, error)
}

func (d integrityCheckDriver) Open(string) (driver.Conn, error) {
	return integrityCheckConn(d), nil
}

type integrityCheckConn struct {
	respond func(query string) (integrityCheckResponse, error)
}

func (c integrityCheckConn) Prepare(string) (driver.Stmt, error) {
	return nil, errors.New("prepared statements are not supported")
}

func (integrityCheckConn) Close() error { return nil }

func (integrityCheckConn) Begin() (driver.Tx, error) {
	return nil, errors.New("transactions are not supported")
}

func (c integrityCheckConn) QueryContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Rows, error) {
	response, err := c.respond(query)
	if err != nil {
		return nil, err
	}
	return &integrityCheckRows{columns: response.columns, values: response.values}, nil
}

type integrityCheckRows struct {
	columns []string
	values  [][]driver.Value
	index   int
}

func (r *integrityCheckRows) Columns() []string { return r.columns }

func (*integrityCheckRows) Close() error { return nil }

func (r *integrityCheckRows) Next(destination []driver.Value) error {
	if r.index >= len(r.values) {
		return io.EOF
	}
	copy(destination, r.values[r.index])
	r.index++
	return nil
}

var integrityCheckDriverID atomic.Uint64

func openIntegrityCheckDB(t *testing.T, respond func(string) (integrityCheckResponse, error)) *instrumentedDB {
	t.Helper()
	name := fmt.Sprintf("casspeed-integrity-check-%d", integrityCheckDriverID.Add(1))
	sql.Register(name, integrityCheckDriver{respond: respond})
	database, err := sql.Open(name, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	return &instrumentedDB{DB: database}
}

func TestCheckMySQLIntegrityChecksEveryTable(t *testing.T) {
	var checks int
	database := openIntegrityCheckDB(t, func(query string) (integrityCheckResponse, error) {
		switch query {
		case "SELECT table_name FROM information_schema.tables WHERE table_schema=DATABASE() AND table_type='BASE TABLE' ORDER BY table_name":
			return integrityCheckResponse{columns: []string{"table_name"}, values: [][]driver.Value{{"users"}, {"server-config"}}}, nil
		case "CHECK TABLE `users`", "CHECK TABLE `server-config`":
			checks++
			return integrityCheckResponse{columns: []string{"Table", "Op", "Msg_type", "Msg_text"}, values: [][]driver.Value{{"table", "check", "status", "OK"}}}, nil
		default:
			return integrityCheckResponse{}, fmt.Errorf("unexpected query %q", query)
		}
	})
	if err := checkMySQLIntegrity(context.Background(), database); err != nil {
		t.Fatalf("MySQL integrity check failed: %v", err)
	}
	if checks != 2 {
		t.Fatalf("CHECK TABLE count = %d, want 2", checks)
	}
}

func TestCheckMySQLIntegrityRejectsNonOKStatus(t *testing.T) {
	database := openIntegrityCheckDB(t, func(query string) (integrityCheckResponse, error) {
		if query == "SELECT table_name FROM information_schema.tables WHERE table_schema=DATABASE() AND table_type='BASE TABLE' ORDER BY table_name" {
			return integrityCheckResponse{columns: []string{"table_name"}, values: [][]driver.Value{{"users"}}}, nil
		}
		return integrityCheckResponse{columns: []string{"Table", "Op", "Msg_type", "Msg_text"}, values: [][]driver.Value{{"users", "check", "error", "corrupt"}}}, nil
	})
	if err := checkMySQLIntegrity(context.Background(), database); err == nil {
		t.Fatal("MySQL non-OK CHECK TABLE status was accepted")
	}
}

func TestCheckMSSQLIntegrityRejectsStructuredErrorRows(t *testing.T) {
	for _, test := range []struct {
		name string
		code driver.Value
		want bool
	}{
		{name: "clean", code: int64(0)},
		{name: "database consistency error", code: int64(824), want: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			database := openIntegrityCheckDB(t, func(query string) (integrityCheckResponse, error) {
				if query != "DBCC CHECKDB WITH TABLERESULTS, NO_INFOMSGS" {
					return integrityCheckResponse{}, fmt.Errorf("unexpected query %q", query)
				}
				return integrityCheckResponse{columns: []string{"Error"}, values: [][]driver.Value{{test.code}}}, nil
			})
			err := checkMSSQLIntegrity(context.Background(), database)
			if (err != nil) != test.want {
				t.Fatalf("SQL Server integrity error = %v, want error %t", err, test.want)
			}
		})
	}
}
