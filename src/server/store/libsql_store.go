package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/casapps/casspeed/src/config"
	"github.com/tursodatabase/libsql-client-go/libsql"
)

// LibSQLStore provides the application Store contract over a remote libSQL server.
type LibSQLStore struct {
	*SQLiteStore
}

var (
	_ Store = (*LibSQLStore)(nil)
)

// NewLibSQLStoreFromConfig connects to a remote libSQL database and applies the application schema.
func NewLibSQLStoreFromConfig(database config.Database) (*LibSQLStore, error) {
	connectionURL, token, err := libSQLConnection(database)
	if err != nil {
		return nil, err
	}
	connectorOptions := []libsql.Option{}
	if token != "" {
		connectorOptions = append(connectorOptions, libsql.WithAuthToken(token))
	}
	connector, err := libsql.NewConnector(connectionURL, connectorOptions...)
	if err != nil {
		return nil, errors.New("configure libSQL connection")
	}
	connection := sql.OpenDB(connector)
	configureDatabasePool(connection, database)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := connection.PingContext(ctx); err != nil {
		return nil, errors.Join(fmt.Errorf("connect to libSQL database: %w", sanitizeLibSQLError(err)), connection.Close())
	}
	dialect := libSQLQueryDialect{}
	databaseHandle := &instrumentedDB{DB: connection, dialect: dialect}
	populated, seedErr := restoreSeedRemoteHasApplicationRows(ctx, connection, dialect)
	if seedErr != nil {
		return nil, errors.Join(fmt.Errorf("inspect libSQL database before migration: %w", sanitizeLibSQLError(seedErr)), connection.Close())
	}
	base := &SQLiteStore{db: databaseHandle, serverDB: databaseHandle, dialect: dialect, remoteRestoreSeedEligible: !populated, adminNotificationRetentionDays: 30}
	if err := base.migrate(); err != nil {
		return nil, errors.Join(fmt.Errorf("migrate libSQL database: %w", sanitizeLibSQLError(err)), base.closeDatabases())
	}
	if err := base.captureRemoteRestoreSeedBaseline(); err != nil {
		return nil, errors.Join(err, base.closeDatabases())
	}
	return &LibSQLStore{SQLiteStore: base}, nil
}

func libSQLConnection(database config.Database) (string, string, error) {
	if !strings.EqualFold(strings.TrimSpace(database.Driver), "libsql") && !strings.EqualFold(strings.TrimSpace(database.Driver), "turso") {
		return "", "", fmt.Errorf("unsupported libSQL driver %q", database.Driver)
	}
	parsed, err := url.Parse(strings.TrimSpace(database.URL))
	if err != nil || parsed == nil || parsed.Hostname() == "" {
		return "", "", errors.New("libSQL requires a valid remote database URL")
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "libsql" && scheme != "https" && scheme != "http" {
		return "", "", fmt.Errorf("unsupported libSQL URL scheme %q", scheme)
	}
	if scheme == "http" {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		addresses, lookupErr := net.DefaultResolver.LookupNetIP(ctx, "ip", parsed.Hostname())
		cancel()
		if lookupErr != nil || len(addresses) == 0 {
			return "", "", errors.New("plain HTTP libSQL is restricted to loopback and private-network hosts")
		}
		for _, address := range addresses {
			if !privateLibSQLAddress(address) {
				return "", "", errors.New("plain HTTP libSQL is restricted to loopback and private-network hosts")
			}
		}
	}
	query := parsed.Query()
	token := strings.TrimSpace(database.Token)
	for _, key := range []string{"authToken", "auth_token", "jwt", "token", "tls"} {
		if _, exists := query[key]; exists {
			return "", "", fmt.Errorf("libSQL URL must not contain the %s query parameter", key)
		}
	}
	if len(query) != 0 {
		return "", "", fmt.Errorf("unsupported libSQL URL option %q", firstURLQueryKey(query))
	}
	parsed.RawQuery = ""
	parsed.ForceQuery = false
	if token == "" {
		return "", "", errors.New("libSQL authentication token is required")
	}
	return parsed.String(), token, nil
}

func privateLibSQLAddress(address netip.Addr) bool {
	address = address.Unmap()
	if address.IsLoopback() {
		return true
	}
	if address.Is4() {
		return netip.MustParsePrefix("10.0.0.0/8").Contains(address) || netip.MustParsePrefix("172.16.0.0/12").Contains(address) || netip.MustParsePrefix("192.168.0.0/16").Contains(address)
	}
	return address.Is6() && netip.MustParsePrefix("fc00::/7").Contains(address)
}

func firstURLQueryKey(query url.Values) string {
	for key := range query {
		return key
	}
	return ""
}

func sanitizeLibSQLError(err error) error {
	if err == nil {
		return nil
	}
	return errors.New("remote database operation failed")
}

type libSQLQueryDialect struct{}

func (libSQLQueryDialect) prepare(query string, args []any) (string, []any, error) {
	return query, args, nil
}
