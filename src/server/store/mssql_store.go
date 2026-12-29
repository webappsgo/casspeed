package store

import (
	"context"
	"crypto/tls"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/casapps/casspeed/src/config"
	mssql "github.com/microsoft/go-mssqldb"
	"github.com/microsoft/go-mssqldb/msdsn"
)

// MSSQLStore provides the server Store contract over a shared SQL Server database.
type MSSQLStore struct {
	*SQLiteStore
}

var (
	_ Store                         = (*MSSQLStore)(nil)
	_ SharedClusterNodeStore        = (*MSSQLStore)(nil)
	_ UserDataRequestStore          = (*MSSQLStore)(nil)
	_ UserDataStatusCapabilityStore = (*MSSQLStore)(nil)
)

// NewMSSQLStoreFromConfig connects to SQL Server and applies the current schema.
func NewMSSQLStoreFromConfig(database config.Database) (*MSSQLStore, error) {
	dsn, err := MSSQLDSNFromConfig(database)
	if err != nil {
		return nil, err
	}
	connection, err := openMSSQLDB(dsn)
	if err != nil {
		return nil, err
	}
	configureDatabasePool(connection.DB, database)
	dialect := mssqlQueryDialect{}
	seedCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	populated, seedErr := restoreSeedRemoteHasApplicationRows(seedCtx, connection.DB, dialect)
	cancel()
	if seedErr != nil {
		return nil, errors.Join(fmt.Errorf("inspect SQL Server database before migration: %w", seedErr), connection.Close())
	}
	base := &SQLiteStore{db: connection, serverDB: connection, dialect: dialect, remoteRestoreSeedEligible: !populated, adminNotificationRetentionDays: 30}
	if err := base.migrate(); err != nil {
		return nil, errors.Join(fmt.Errorf("migrate MSSQL database: %w", err), base.closeDatabases())
	}
	if err := base.captureRemoteRestoreSeedBaseline(); err != nil {
		return nil, errors.Join(err, base.closeDatabases())
	}
	return &MSSQLStore{SQLiteStore: base}, nil
}

// MSSQLDSNFromConfig validates and encodes SQL Server connection settings.
func MSSQLDSNFromConfig(database config.Database) (string, error) {
	if !strings.EqualFold(strings.TrimSpace(database.Driver), "mssql") {
		return "", fmt.Errorf("unsupported SQL Server driver %q", database.Driver)
	}
	if rawURL := strings.TrimSpace(database.URL); rawURL != "" {
		connection, err := url.Parse(rawURL)
		if err != nil || connection.Hostname() == "" {
			return "", errors.New("SQL Server URL must include a host")
		}
		if scheme := strings.ToLower(connection.Scheme); scheme != "sqlserver" && scheme != "mssql" {
			return "", fmt.Errorf("unsupported SQL Server URL scheme %q", connection.Scheme)
		}
		query := connection.Query()
		if databaseName := strings.Trim(strings.TrimSpace(connection.Path), "/"); databaseName != "" {
			if existing := query.Get("database"); existing != "" && existing != databaseName {
				return "", errors.New("SQL Server URL path conflicts with its database parameter")
			}
			query.Set("database", databaseName)
		}
		if query.Get("database") == "" {
			return "", errors.New("SQL Server URL must include a database name")
		}
		if connection.Port() == "" {
			connection.Host = net.JoinHostPort(connection.Hostname(), "1433")
		}
		if query.Get("connection timeout") == "" {
			query.Set("connection timeout", "10")
		}
		if query.Get("encrypt") == "" {
			mode := strings.ToLower(strings.TrimSpace(query.Get("sslmode")))
			if mode == "" && strings.TrimSpace(database.SSLCA) != "" {
				mode = "verify-full"
			} else if mode == "" && strings.TrimSpace(database.SSLCert) != "" {
				mode = "require"
			}
			switch mode {
			case "true", "require", "verify-ca", "verify-full":
				query.Set("encrypt", "true")
			case "", "false", "disable":
				query.Set("encrypt", "disable")
			case "skip-verify":
				query.Set("encrypt", "true")
				query.Set("TrustServerCertificate", "true")
			default:
				return "", fmt.Errorf("unsupported SQL Server URL TLS mode %q", mode)
			}
		}
		query.Del("sslmode")
		if err := applyMSSQLTLSFiles(query, database); err != nil {
			return "", err
		}
		connection.RawQuery = query.Encode()
		return connection.String(), nil
	}
	host := strings.Trim(strings.TrimSpace(database.Host), "[]")
	if host == "" || database.Name == "" || database.Username == "" {
		return "", errors.New("SQL Server host, database name and username are required")
	}
	if database.Port < 0 || database.Port > 65535 {
		return "", errors.New("SQL Server port is outside the valid range")
	}
	if database.Port == 0 {
		database.Port = 1433
	}
	connection := &url.URL{
		Scheme: "sqlserver",
		User:   url.UserPassword(database.Username, database.Password),
		Host:   net.JoinHostPort(host, strconv.Itoa(database.Port)),
	}
	query := connection.Query()
	query.Set("database", database.Name)
	query.Set("connection timeout", "10")
	mode := strings.ToLower(strings.TrimSpace(database.SSLMode))
	if mode == "" && strings.TrimSpace(database.SSLCA) != "" {
		mode = "verify-full"
	} else if mode == "" && strings.TrimSpace(database.SSLCert) != "" {
		mode = "require"
	}
	switch mode {
	case "true", "require", "verify-ca", "verify-full":
		query.Set("encrypt", "true")
	case "", "false", "disable":
		query.Set("encrypt", "disable")
	case "skip-verify":
		query.Set("encrypt", "true")
		query.Set("TrustServerCertificate", "true")
	default:
		return "", fmt.Errorf("unsupported SQL Server TLS mode %q", database.SSLMode)
	}
	if err := applyMSSQLTLSFiles(query, database); err != nil {
		return "", err
	}
	connection.RawQuery = query.Encode()
	return connection.String(), nil
}

func applyMSSQLTLSFiles(query url.Values, database config.Database) error {
	ca, cert, key := strings.TrimSpace(database.SSLCA), strings.TrimSpace(database.SSLCert), strings.TrimSpace(database.SSLKey)
	for _, entry := range []struct {
		parameter string
		target    *string
	}{{"certificate", &ca}, {"ssl_ca", &ca}, {"casspeed_client_cert", &cert}, {"ssl_cert", &cert}, {"casspeed_client_key", &key}, {"ssl_key", &key}} {
		if values, ok := query[entry.parameter]; ok {
			if len(values) != 1 || strings.TrimSpace(values[0]) == "" {
				return fmt.Errorf("SQL Server URL parameter %q must have one non-empty value", entry.parameter)
			}
			if *entry.target != "" && *entry.target != values[0] {
				return fmt.Errorf("SQL Server URL parameter %q conflicts with configured certificate path", entry.parameter)
			}
			*entry.target = values[0]
			if entry.parameter == "ssl_ca" || entry.parameter == "ssl_cert" || entry.parameter == "ssl_key" {
				query.Del(entry.parameter)
			}
		}
	}
	if (cert == "") != (key == "") {
		return errors.New("SQL Server client certificate and key must be configured together")
	}
	if strings.EqualFold(query.Get("encrypt"), "disable") && (ca != "" || cert != "") {
		return errors.New("SQL Server TLS files cannot be used when encryption is disabled")
	}
	if ca != "" {
		if existing := query.Get("certificate"); existing != "" && existing != ca {
			return errors.New("SQL Server URL certificate conflicts with configured ssl_ca")
		}
		query.Set("certificate", ca)
	}
	if cert != "" {
		query.Set("casspeed_client_cert", cert)
		query.Set("casspeed_client_key", key)
	}
	return nil
}

func openMSSQLDB(dsn string) (*instrumentedDB, error) {
	connectionURL, err := url.Parse(dsn)
	if err != nil {
		return nil, errors.New("parse SQL Server connection configuration")
	}
	query := connectionURL.Query()
	clientCertificate, clientKey := query.Get("casspeed_client_cert"), query.Get("casspeed_client_key")
	query.Del("casspeed_client_cert")
	query.Del("casspeed_client_key")
	connectionURL.RawQuery = query.Encode()
	configuration, err := msdsn.Parse(connectionURL.String())
	if err != nil {
		return nil, fmt.Errorf("parse SQL Server connection settings: %w", err)
	}
	if clientCertificate != "" {
		if configuration.TLSConfig == nil {
			return nil, errors.New("SQL Server client certificate requires TLS")
		}
		pair, err := tls.LoadX509KeyPair(clientCertificate, clientKey)
		if err != nil {
			return nil, errors.New("load SQL Server client certificate and key")
		}
		configuration.TLSConfig = configuration.TLSConfig.Clone()
		configuration.TLSConfig.Certificates = []tls.Certificate{pair}
	}
	database := sql.OpenDB(mssql.NewConnectorConfig(configuration))
	database.SetMaxOpenConns(20)
	database.SetMaxIdleConns(10)
	database.SetConnMaxLifetime(30 * time.Minute)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := database.PingContext(ctx); err != nil {
		return nil, errors.Join(fmt.Errorf("connect to SQL Server: %w", err), database.Close())
	}
	return &instrumentedDB{DB: database, dialect: mssqlQueryDialect{}}, nil
}

// IsSharedClusterStore marks this store as shared across server nodes.
func (*MSSQLStore) IsSharedClusterStore() bool { return true }

func isCriticalMSSQLWriteError(err error) bool {
	var databaseError mssql.Error
	if !errors.As(err, &databaseError) {
		return false
	}
	switch databaseError.Number {
	case 823, 824, 825, 1101, 1105, 9002, 40197, 40501, 40613:
		return true
	default:
		return false
	}
}
