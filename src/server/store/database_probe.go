package store

import (
	"context"
	"database/sql"
	"errors"
	"net/url"
	"strings"
	"time"

	"github.com/casapps/casspeed/src/config"
	"github.com/tursodatabase/libsql-client-go/libsql"
)

// TestDatabaseConnection opens and pings a database without applying schema
// migrations or writing application data.
func TestDatabaseConnection(ctx context.Context, database config.Database) error {
	if ctx == nil {
		ctx = context.Background()
	}
	probeCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	candidate := config.Default()
	candidate.Server.Database = database
	if err := candidate.ValidateDatabase(); err != nil {
		return errors.New("database connection settings are invalid")
	}
	database = candidate.Server.Database
	driver := strings.ToLower(strings.TrimSpace(database.Driver))
	if driver == "" {
		driver = "sqlite"
	}
	if driver == "file" || driver == "sqlite" || driver == "sqlite2" || driver == "sqlite3" {
		return probeSQLiteDatabase(probeCtx, database)
	}
	if driver == "libsql" || driver == "turso" {
		return probeLibSQLDatabase(probeCtx, database)
	}

	var sqlDriver, dsn string
	var err error
	switch driver {
	case "postgres", "pgsql", "postgresql":
		database.Driver = "postgres"
		sqlDriver = "pgx"
		dsn, err = PostgresDSNFromConfig(database)
	case "mysql", "mariadb":
		database.Driver = "mysql"
		sqlDriver = "mysql"
		dsn, err = MySQLDSNFromConfig(database)
	case "mssql", "sqlserver":
		database.Driver = "mssql"
		sqlDriver = "sqlserver"
		dsn, err = MSSQLDSNFromConfig(database)
	default:
		return errors.New("database connection settings are invalid")
	}
	if err != nil {
		return errors.New("database connection settings are invalid")
	}
	connection, err := sql.Open(sqlDriver, dsn)
	if err != nil {
		return errors.New("database connection failed")
	}
	defer func() { _ = connection.Close() }()
	if err := connection.PingContext(probeCtx); err != nil {
		return errors.New("database connection failed")
	}
	return nil
}

func probeSQLiteDatabase(ctx context.Context, database config.Database) error {
	path, isSQLite, err := config.SQLiteDatabasePath(database.URL)
	if err != nil || !isSQLite || strings.TrimSpace(path) == "" {
		return errors.New("SQLite database path is required")
	}
	fileURL := (&url.URL{Scheme: "file", Path: path}).String()
	connection, err := sql.Open("sqlite", fileURL+"?mode=ro&_pragma=query_only(1)&_pragma=busy_timeout(10000)")
	if err != nil {
		return errors.New("database connection failed")
	}
	defer func() { _ = connection.Close() }()
	if err := connection.PingContext(ctx); err != nil {
		return errors.New("database connection failed")
	}
	return nil
}

func probeLibSQLDatabase(ctx context.Context, database config.Database) error {
	connectionURL, token, err := libSQLConnection(database)
	if err != nil {
		return errors.New("database connection settings are invalid")
	}
	options := []libsql.Option{}
	if token != "" {
		options = append(options, libsql.WithAuthToken(token))
	}
	connector, err := libsql.NewConnector(connectionURL, options...)
	if err != nil {
		return errors.New("database connection failed")
	}
	connection := sql.OpenDB(connector)
	defer func() { _ = connection.Close() }()
	if err := connection.PingContext(ctx); err != nil {
		return errors.New("database connection failed")
	}
	return nil
}
