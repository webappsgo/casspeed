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
			if strings.TrimSpace(database.SSLCA) != "" || query.Get("sslrootcert") != "" {
				query.Set("sslmode", "verify-full")
			} else if strings.TrimSpace(database.SSLCert) != "" || strings.TrimSpace(database.SSLKey) != "" || query.Get("sslcert") != "" || query.Get("sslkey") != "" {
				query.Set("sslmode", "require")
			} else {
				query.Set("sslmode", "disable")
			}
		}
		if err := applyPostgresTLSFiles(query, database); err != nil {
			return "", err
		}
		connection.RawQuery = query.Encode()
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
		} else if strings.TrimSpace(database.SSLCert) != "" || strings.TrimSpace(database.SSLKey) != "" {
			database.SSLMode = "require"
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
	if err := applyPostgresTLSFiles(query, database); err != nil {
		return "", err
	}
	connection.RawQuery = query.Encode()
	return connection.String(), nil
}

func applyPostgresTLSFiles(query url.Values, database config.Database) error {
	ca, cert, key := strings.TrimSpace(database.SSLCA), strings.TrimSpace(database.SSLCert), strings.TrimSpace(database.SSLKey)
	for _, entry := range []struct {
		queryKey   string
		configured *string
	}{{"sslrootcert", &ca}, {"sslcert", &cert}, {"sslkey", &key}} {
		fromURL := strings.TrimSpace(query.Get(entry.queryKey))
		if fromURL != "" && *entry.configured != "" && fromURL != *entry.configured {
			return fmt.Errorf("PostgreSQL URL %s conflicts with its configured certificate path", entry.queryKey)
		}
		if fromURL != "" {
			*entry.configured = fromURL
		}
	}
	if (cert == "") != (key == "") {
		return errors.New("PostgreSQL client certificate and key must be configured together")
	}
	mode := strings.ToLower(strings.TrimSpace(query.Get("sslmode")))
	if mode == "disable" && (ca != "" || cert != "") {
		return errors.New("PostgreSQL sslmode=disable cannot be used with ssl_ca, ssl_cert or ssl_key")
	}
	for _, entry := range []struct{ key, value string }{{"sslrootcert", ca}, {"sslcert", cert}, {"sslkey", key}} {
		if entry.value == "" {
			continue
		}
		if existing := query.Get(entry.key); existing != "" && existing != entry.value {
			return fmt.Errorf("PostgreSQL URL %s conflicts with its configured certificate path", entry.key)
		}
		query.Set(entry.key, entry.value)
	}
	return nil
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
	tables, indexes, other := postgresSchemaStatementsByPhase(schema)
	for _, statement := range tables {
		if _, err := tx.Exec(postgresSchemaStatement(statement)); err != nil {
			return fmt.Errorf("apply PostgreSQL base schema: %w", err)
		}
	}
	if _, err := tx.Exec(`CREATE TABLE IF NOT EXISTS schema_migrations (name TEXT PRIMARY KEY, applied_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP)`); err != nil {
		return fmt.Errorf("create PostgreSQL schema migration table: %w", err)
	}
	if err := migratePostgresAdditiveColumns(tx); err != nil {
		return err
	}
	if err := migratePostgresAppSecretTimestamps(context.Background(), tx); err != nil {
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
	for _, statement := range indexes {
		if _, err := tx.Exec(postgresSchemaStatement(statement)); err != nil {
			return fmt.Errorf("apply PostgreSQL schema index: %w", err)
		}
	}
	for _, statement := range postgresAdditiveIndexes {
		if _, err := tx.Exec(statement); err != nil {
			return fmt.Errorf("apply PostgreSQL additive schema index: %w", err)
		}
	}
	for _, statement := range other {
		if strings.Contains(strings.ToUpper(statement), "CREATE TRIGGER") {
			continue
		}
		if _, err := tx.Exec(postgresSchemaStatement(statement)); err != nil {
			return fmt.Errorf("apply PostgreSQL schema statement: %w", err)
		}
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

var postgresAdditiveIndexes = []string{
	`CREATE UNIQUE INDEX IF NOT EXISTS idx_cluster_join_tokens_hostname_active ON cluster_join_tokens(hostname) WHERE used_at IS NULL`,
	`CREATE UNIQUE INDEX IF NOT EXISTS idx_users_source_external_id ON users(source, external_id) WHERE source <> 'local' AND external_id IS NOT NULL AND external_id <> ''`,
	`CREATE UNIQUE INDEX IF NOT EXISTS idx_admins_source_external_id ON admins(source, external_id) WHERE source <> 'local' AND external_id IS NOT NULL AND external_id <> ''`,
}

func postgresSchemaStatementsByPhase(schema string) (tables, indexes, other []string) {
	for _, statement := range strings.Split(schema, ";") {
		statement = strings.TrimSpace(statement)
		if statement == "" {
			continue
		}
		upper := strings.ToUpper(statement)
		switch {
		case strings.HasPrefix(upper, "CREATE TABLE"):
			tables = append(tables, statement)
		case strings.HasPrefix(upper, "CREATE INDEX"), strings.HasPrefix(upper, "CREATE UNIQUE INDEX"):
			indexes = append(indexes, statement)
		default:
			other = append(other, statement)
		}
	}
	return tables, indexes, other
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
