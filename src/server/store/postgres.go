package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/casapps/casspeed/src/config"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

// PostgresStore provides the complete Store contract over a shared PostgreSQL database.
type PostgresStore struct {
	*SQLiteStore
}

var (
	_ Store                         = (*PostgresStore)(nil)
	_ SharedClusterNodeStore        = (*PostgresStore)(nil)
	_ UserRoleStore                 = (*PostgresStore)(nil)
	_ UserDataRequestStore          = (*PostgresStore)(nil)
	_ UserDataStatusCapabilityStore = (*PostgresStore)(nil)
)

// NewPostgresStore opens a PostgreSQL database and applies the current server schema.
// The DSN must use TLS for remote endpoints; local socket connections are accepted.
func NewPostgresStore(dsn string) (*PostgresStore, error) {
	database, err := openPostgresDB(dsn)
	if err != nil {
		return nil, err
	}
	dialect := postgresQueryDialect{}
	seedCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	populated, seedErr := restoreSeedRemoteHasApplicationRows(seedCtx, database.DB, dialect)
	cancel()
	if seedErr != nil {
		return nil, errors.Join(fmt.Errorf("inspect PostgreSQL database before migration: %w", seedErr), database.Close())
	}
	base := &SQLiteStore{db: database, serverDB: database, dialect: dialect, remoteRestoreSeedEligible: !populated, adminNotificationRetentionDays: 30}
	if err := base.migrate(); err != nil {
		return nil, errors.Join(fmt.Errorf("migrate PostgreSQL database: %w", err), base.closeDatabases())
	}
	if err := base.captureRemoteRestoreSeedBaseline(); err != nil {
		return nil, errors.Join(err, base.closeDatabases())
	}
	return &PostgresStore{SQLiteStore: base}, nil
}

func openPostgresDB(dsn string) (*instrumentedDB, error) {
	if strings.TrimSpace(dsn) == "" {
		return nil, errors.New("PostgreSQL connection string is required")
	}
	connection, err := pgx.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("parse PostgreSQL connection string: %w", err)
	}
	if connection.RuntimeParams == nil {
		connection.RuntimeParams = make(map[string]string)
	}
	connection.RuntimeParams["statement_timeout"] = "10000"
	connection.RuntimeParams["idle_in_transaction_session_timeout"] = "30000"
	if connection.ConnectTimeout <= 0 || connection.ConnectTimeout > 10*time.Second {
		connection.ConnectTimeout = 10 * time.Second
	}
	host := strings.ToLower(strings.Trim(connection.Host, "[]"))
	if connection.TLSConfig == nil && postgresHostRequiresTLS(host) {
		return nil, errors.New("TLS is required for remote PostgreSQL connections")
	}
	db := stdlib.OpenDB(*connection)
	db.SetMaxOpenConns(20)
	db.SetMaxIdleConns(10)
	db.SetConnMaxLifetime(30 * time.Minute)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := db.PingContext(ctx); err != nil {
		return nil, errors.Join(fmt.Errorf("connect to PostgreSQL: %w", err), db.Close())
	}
	return &instrumentedDB{DB: db, dialect: postgresQueryDialect{}}, nil
}

func postgresHostRequiresTLS(host string) bool {
	host = strings.ToLower(strings.TrimSpace(strings.Trim(host, "[]")))
	if host == "" || host == "localhost" || host == "127.0.0.1" || host == "::1" {
		return false
	}
	return !path.IsAbs(host)
}

// NewPostgresStoreFromConfig builds a PostgreSQL connection from the server database settings.
func NewPostgresStoreFromConfig(database config.Database) (*PostgresStore, error) {
	dsn, err := PostgresDSNFromConfig(database)
	if err != nil {
		return nil, err
	}
	remote, err := NewPostgresStore(dsn)
	if err != nil {
		return nil, err
	}
	configureDatabasePool(remote.SQLiteStore.server().DB, database)
	return remote, nil
}

// PostgresDSNFromConfig validates and encodes the PostgreSQL connection settings.
func PostgresDSNFromConfig(database config.Database) (string, error) {
	if database.Driver != "postgres" {
		return "", fmt.Errorf("unsupported remote database driver %q", database.Driver)
	}
	if rawURL := strings.TrimSpace(database.URL); rawURL != "" {
		connection, err := url.Parse(rawURL)
		if err != nil || connection == nil || strings.Trim(connection.Path, "/") == "" {
			return "", errors.New("PostgreSQL URL must include a database name")
		}
		if scheme := strings.ToLower(connection.Scheme); scheme != "postgres" && scheme != "postgresql" {
			return "", fmt.Errorf("unsupported PostgreSQL URL scheme %q", connection.Scheme)
		}
		query := connection.Query()
		if connection.Hostname() == "" {
			socketPaths := query["host"]
			if len(socketPaths) != 1 || !strings.HasPrefix(socketPaths[0], "/") {
				return "", errors.New("PostgreSQL URL must include a host or an absolute Unix socket path")
			}
		}
		if query.Get("sslmode") == "" {
			query.Set("sslmode", "disable")
			connection.RawQuery = query.Encode()
		}
		return connection.String(), nil
	}
	database.Host = strings.Trim(strings.TrimSpace(database.Host), "[]")
	if database.Host == "" || database.Name == "" || database.Username == "" {
		return "", errors.New("PostgreSQL host, database name and username are required")
	}
	if database.Port < 0 || database.Port > 65535 {
		return "", errors.New("PostgreSQL port is outside the valid range")
	}
	if database.Port == 0 {
		database.Port = 5432
	}
	if database.SSLMode == "" {
		if strings.TrimSpace(database.SSLCA) != "" {
			database.SSLMode = "verify-full"
		} else {
			database.SSLMode = "disable"
		}
	}
	connection := &url.URL{
		Scheme: "postgres",
		User:   url.UserPassword(database.Username, database.Password),
		Host:   net.JoinHostPort(database.Host, strconv.Itoa(database.Port)),
		Path:   "/" + database.Name,
	}
	query := connection.Query()
	query.Set("sslmode", database.SSLMode)
	connection.RawQuery = query.Encode()
	return connection.String(), nil
}

// IsSharedClusterStore marks this store as shared across server nodes.
func (*PostgresStore) IsSharedClusterStore() bool { return true }

func (s *SQLiteStore) migratePostgres(schema string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return fmt.Errorf("begin PostgreSQL schema migration: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := migratePostgresTableNames(tx); err != nil {
		return err
	}
	statements := strings.Split(schema, ";")
	for _, statement := range statements {
		statement = strings.TrimSpace(statement)
		if statement == "" {
			continue
		}
		if strings.Contains(strings.ToUpper(statement), "CREATE TRIGGER") {
			continue
		}
		if _, err := tx.Exec(postgresSchemaStatement(statement)); err != nil {
			return fmt.Errorf("apply PostgreSQL base schema: %w", err)
		}
	}
	if err := migratePostgresAdditiveColumns(tx); err != nil {
		return err
	}
	for _, role := range builtInUserRoles {
		permissions, err := marshalRolePermissions(role.Permissions)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(`INSERT OR IGNORE INTO server_roles(id,name,permissions_json,builtin) VALUES(?,?,?,1)`, role.ID, role.Name, permissions); err != nil {
			return fmt.Errorf("seed PostgreSQL built-in role %q: %w", role.Name, err)
		}
	}
	if _, err := tx.Exec(`UPDATE users SET role_id=(SELECT id FROM server_roles WHERE name=users.role) WHERE role_id IS NULL`); err != nil {
		return fmt.Errorf("backfill PostgreSQL user role identifiers: %w", err)
	}
	if _, err := tx.Exec(`ALTER TABLE users ALTER COLUMN role_id SET NOT NULL`); err != nil {
		return fmt.Errorf("require PostgreSQL user role identifiers: %w", err)
	}
	for _, table := range []string{"server_roles", "users", "user_login_failures", "user_activity", "user_preferences", "admins", "invites", "tokens"} {
		var sequence int64
		remoteTable := postgresRemoteTableName(table)
		query := fmt.Sprintf(`SELECT setval(pg_get_serial_sequence('%s','id'), COALESCE(MAX(id),1), MAX(id) IS NOT NULL) FROM %s`, remoteTable, table)
		if err := tx.QueryRow(query).Scan(&sequence); err != nil {
			return fmt.Errorf("advance PostgreSQL %s identifier sequence: %w", table, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit PostgreSQL schema migration: %w", err)
	}
	return nil
}

func postgresRemoteTableName(table string) string {
	if prefix, ok := postgresTablePrefixes[table]; ok {
		return prefix + table
	}
	return table
}

func marshalRolePermissions(permissions []string) (string, error) {
	encoded, err := json.Marshal(permissions)
	if err != nil {
		return "", err
	}
	return string(encoded), nil
}
