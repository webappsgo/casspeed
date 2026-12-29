package main

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	_ "github.com/go-sql-driver/mysql"
	_ "github.com/jackc/pgx/v5/stdlib"
	_ "github.com/microsoft/go-mssqldb"
	"github.com/tursodatabase/libsql-client-go/libsql"
	_ "modernc.org/sqlite"
)

type database struct {
	name  string
	kind  string
	dsn   string
	query string
}

var values = []struct {
	epoch int64
	text  string
}{
	{2147483647, "2038-01-19T03:14:07Z"},
	{2147483648, "2038-01-19T03:14:08Z"},
	{2208988800, "2040-01-01T00:00:00Z"},
	{253402300799, "9999-12-31T23:59:59Z"},
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println("PASS: database timestamp mappings and round trips")
}

func run() error {
	root := os.Getenv("CASSPEED_DB_COMPAT_DIR")
	if root == "" {
		return errors.New("database compatibility temp directory is required")
	}
	port := func(name string) string { return os.Getenv("CASSPEED_DB_" + name + "_PORT") }
	mssql := (&url.URL{
		Scheme: "sqlserver",
		User:   url.UserPassword("sa", os.Getenv("CASSPEED_DB_MSSQL_PASSWORD")),
		Host:   net.JoinHostPort("127.0.0.1", port("MSSQL")),
		RawQuery: url.Values{
			"database": {"master"}, "encrypt": {"disable"},
		}.Encode(),
	}).String()
	databases := []database{
		{name: "SQLite", kind: "sqlite", dsn: filepath.Join(root, "sqlite.db"), query: "CREATE TABLE casspeed_timestamp_compat (id INTEGER PRIMARY KEY, epoch_seconds INTEGER NOT NULL, timestamp_value TIMESTAMP NOT NULL, text_timestamp TEXT NOT NULL)"},
		{name: "PostgreSQL", kind: "postgres", dsn: "postgres://postgres@127.0.0.1:" + port("POSTGRES") + "/postgres?sslmode=disable", query: "CREATE TABLE casspeed_timestamp_compat (id BIGINT PRIMARY KEY, epoch_seconds BIGINT NOT NULL, timestamp_value TIMESTAMPTZ NOT NULL, text_timestamp TEXT NOT NULL)"},
		{name: "MySQL", kind: "mysql", dsn: "root@tcp(127.0.0.1:" + port("MYSQL") + ")/casspeed?parseTime=true&loc=UTC", query: "CREATE TABLE casspeed_timestamp_compat (id BIGINT PRIMARY KEY, epoch_seconds BIGINT NOT NULL, timestamp_value DATETIME NOT NULL, text_timestamp TEXT NOT NULL)"},
		{name: "MariaDB", kind: "mysql", dsn: "root@tcp(127.0.0.1:" + port("MARIADB") + ")/casspeed?parseTime=true&loc=UTC", query: "CREATE TABLE casspeed_timestamp_compat (id BIGINT PRIMARY KEY, epoch_seconds BIGINT NOT NULL, timestamp_value DATETIME NOT NULL, text_timestamp TEXT NOT NULL)"},
		{name: "MSSQL", kind: "mssql", dsn: mssql, query: "CREATE TABLE casspeed_timestamp_compat (id BIGINT PRIMARY KEY, epoch_seconds BIGINT NOT NULL, timestamp_value DATETIME2 NOT NULL, text_timestamp NVARCHAR(MAX) NOT NULL)"},
		{name: "libSQL", kind: "libsql", dsn: "http://127.0.0.1:" + port("LIBSQL"), query: "CREATE TABLE casspeed_timestamp_compat (id INTEGER PRIMARY KEY, epoch_seconds INTEGER NOT NULL, timestamp_value TIMESTAMP NOT NULL, text_timestamp TEXT NOT NULL)"},
	}
	for _, value := range databases {
		if err := checkDatabase(value); err != nil {
			return err
		}
	}
	return nil
}

func checkDatabase(value database) error {
	var db *sql.DB
	var err error
	if value.kind == "libsql" {
		connector, connectorErr := libsql.NewConnector(value.dsn)
		err = connectorErr
		if err == nil {
			db = sql.OpenDB(connector)
		}
	} else {
		driverName := map[string]string{"sqlite": "sqlite", "postgres": "pgx", "mysql": "mysql", "mssql": "sqlserver"}[value.kind]
		db, err = sql.Open(driverName, value.dsn)
	}
	if err != nil || db == nil {
		return fmt.Errorf("%s: driver setup failed", value.name)
	}
	defer func() { _ = db.Close() }()
	if err := pingUntilReady(db); err != nil {
		return fmt.Errorf("%s: database startup failed", value.name)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if _, err := db.ExecContext(ctx, "DROP TABLE IF EXISTS casspeed_timestamp_compat"); err != nil {
		return fmt.Errorf("%s: compatibility table reset failed", value.name)
	}
	if _, err := db.ExecContext(ctx, value.query); err != nil {
		return fmt.Errorf("%s: schema mapping creation failed", value.name)
	}
	if err := checkColumnTypes(ctx, db, value.kind); err != nil {
		return fmt.Errorf("%s: schema mapping verification failed", value.name)
	}
	for index, fixture := range values {
		instant, err := time.Parse(time.RFC3339, fixture.text)
		if err != nil || instant.Unix() != fixture.epoch {
			return errors.New("invalid timestamp fixture")
		}
		insert := "INSERT INTO casspeed_timestamp_compat (id, epoch_seconds, timestamp_value, text_timestamp) VALUES (" + placeholders(value.kind, 4) + ")"
		if _, err := db.ExecContext(ctx, insert, index+1, fixture.epoch, instant.UTC(), fixture.text); err != nil {
			return fmt.Errorf("%s: direct value bind failed", value.name)
		}
		selectSQL := "SELECT epoch_seconds, timestamp_value, text_timestamp FROM casspeed_timestamp_compat WHERE id = " + placeholder(value.kind, 1)
		var epoch int64
		var timestamp driver.Value
		var textTimestamp string
		if err := db.QueryRowContext(ctx, selectSQL, index+1).Scan(&epoch, &timestamp, &textTimestamp); err != nil {
			return fmt.Errorf("%s: stored value read failed", value.name)
		}
		parsedTimestamp, ok := parseTimestamp(timestamp)
		if !ok || epoch != fixture.epoch || parsedTimestamp.UTC().Unix() != fixture.epoch {
			return fmt.Errorf("%s: numeric or date/time round trip changed a value", value.name)
		}
		parsedText, err := time.Parse(time.RFC3339Nano, textTimestamp)
		if err != nil || parsedText.UTC().Unix() != fixture.epoch || textTimestamp != fixture.text {
			return fmt.Errorf("%s: text timestamp parser round trip changed a value", value.name)
		}
	}
	return nil
}

func pingUntilReady(db *sql.DB) error {
	deadline := time.Now().Add(5 * time.Minute)
	for time.Now().Before(deadline) {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		err := db.PingContext(ctx)
		cancel()
		if err == nil {
			return nil
		}
		time.Sleep(2 * time.Second)
	}
	return errors.New("connection timed out")
}

func checkColumnTypes(ctx context.Context, db *sql.DB, kind string) error {
	types := map[string]string{}
	if kind == "sqlite" || kind == "libsql" {
		rows, err := db.QueryContext(ctx, "PRAGMA table_info(casspeed_timestamp_compat)")
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var ordinal, notNull, primary int
			var name, declaredType string
			var defaultValue sql.NullString
			if err := rows.Scan(&ordinal, &name, &declaredType, &notNull, &defaultValue, &primary); err != nil {
				return err
			}
			if name == "epoch_seconds" || name == "timestamp_value" || name == "text_timestamp" {
				types[name] = strings.ToUpper(declaredType)
			}
		}
		if err := rows.Err(); err != nil {
			return err
		}
	} else {
		query := "SELECT column_name, data_type FROM information_schema.columns WHERE table_name = " + placeholder(kind, 1) + " AND column_name IN (" + placeholder(kind, 2) + ", " + placeholder(kind, 3) + ", " + placeholder(kind, 4) + ")"
		switch kind {
		case "postgres":
			query = strings.Replace(query, "WHERE table_name", "WHERE table_schema = current_schema() AND table_name", 1)
		case "mysql":
			query = strings.Replace(query, "WHERE table_name", "WHERE table_schema = DATABASE() AND table_name", 1)
		case "mssql":
			query = strings.Replace(query, "WHERE table_name", "WHERE table_schema = SCHEMA_NAME() AND table_name", 1)
		}
		rows, err := db.QueryContext(ctx, query, "casspeed_timestamp_compat", "epoch_seconds", "timestamp_value", "text_timestamp")
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var name, declaredType string
			if err := rows.Scan(&name, &declaredType); err != nil {
				return err
			}
			types[name] = strings.ToLower(declaredType)
		}
		if err := rows.Err(); err != nil {
			return err
		}
	}
	want := map[string]map[string]string{
		"sqlite":   {"epoch_seconds": "INTEGER", "timestamp_value": "TIMESTAMP"},
		"libsql":   {"epoch_seconds": "INTEGER", "timestamp_value": "TIMESTAMP"},
		"postgres": {"epoch_seconds": "bigint", "timestamp_value": "timestamp with time zone"},
		"mysql":    {"epoch_seconds": "bigint", "timestamp_value": "datetime"},
		"mssql":    {"epoch_seconds": "bigint", "timestamp_value": "datetime2"},
	}[kind]
	if len(types) != 3 {
		return errors.New("required columns are missing")
	}
	for column, expected := range want {
		if types[column] != expected {
			return errors.New("numeric or date/time column type mismatch")
		}
	}
	textType := types["text_timestamp"]
	if kind == "mssql" {
		if textType != "nvarchar" {
			return errors.New("text timestamp column type mismatch")
		}
	} else {
		textType = strings.ToLower(textType)
		if kind == "sqlite" || kind == "libsql" {
			textType = strings.ToUpper(types["text_timestamp"])
			if textType != "TEXT" {
				return errors.New("text timestamp column type mismatch")
			}
		} else if textType != "text" {
			return errors.New("text timestamp column type mismatch")
		}
	}
	return nil
}

func placeholders(kind string, count int) string {
	values := make([]string, count)
	for index := range values {
		values[index] = placeholder(kind, index+1)
	}
	return strings.Join(values, ", ")
}

func placeholder(kind string, index int) string {
	switch kind {
	case "postgres":
		return "$" + strconv.Itoa(index)
	case "mssql":
		return "@p" + strconv.Itoa(index)
	default:
		return "?"
	}
}

func parseTimestamp(value driver.Value) (time.Time, bool) {
	if instant, ok := value.(time.Time); ok {
		return instant, true
	}
	var text string
	switch instant := value.(type) {
	case string:
		text = instant
	case []byte:
		text = string(instant)
	default:
		return time.Time{}, false
	}
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02 15:04:05.999999999Z07:00", "2006-01-02 15:04:05.999999999", time.DateTime} {
		if parsed, err := time.Parse(layout, text); err == nil {
			return parsed.UTC(), true
		}
	}
	return time.Time{}, false
}
