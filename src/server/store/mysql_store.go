package store

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/casapps/casspeed/src/config"
	"github.com/go-sql-driver/mysql"
)

// MySQLStore provides the server Store contract over a shared MySQL or MariaDB database.
type MySQLStore struct {
	*SQLiteStore
}

var (
	_ Store                         = (*MySQLStore)(nil)
	_ SharedClusterNodeStore        = (*MySQLStore)(nil)
	_ UserDataRequestStore          = (*MySQLStore)(nil)
	_ UserDataStatusCapabilityStore = (*MySQLStore)(nil)
)

// NewMySQLStoreFromConfig connects to MySQL/MariaDB and applies the current schema.
func NewMySQLStoreFromConfig(database config.Database) (*MySQLStore, error) {
	dsn, err := MySQLDSNFromConfig(database)
	if err != nil {
		return nil, err
	}
	connection, err := openMySQLDB(dsn)
	if err != nil {
		return nil, err
	}
	configureDatabasePool(connection.DB, database)
	dialect := mysqlQueryDialect{}
	seedCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	populated, seedErr := restoreSeedRemoteHasApplicationRows(seedCtx, connection.DB, dialect)
	cancel()
	if seedErr != nil {
		return nil, errors.Join(fmt.Errorf("inspect MySQL database before migration: %w", seedErr), connection.Close())
	}
	base := &SQLiteStore{db: connection, serverDB: connection, dialect: dialect, remoteRestoreSeedEligible: !populated, adminNotificationRetentionDays: 30}
	if err := base.migrate(); err != nil {
		return nil, errors.Join(fmt.Errorf("migrate MySQL database: %w", err), base.closeDatabases())
	}
	if err := base.captureRemoteRestoreSeedBaseline(); err != nil {
		return nil, errors.Join(err, base.closeDatabases())
	}
	return &MySQLStore{SQLiteStore: base}, nil
}

// MySQLDSNFromConfig validates MySQL/MariaDB connection settings.
func MySQLDSNFromConfig(database config.Database) (string, error) {
	driver := strings.ToLower(strings.TrimSpace(database.Driver))
	if driver != "mysql" && driver != "mariadb" {
		return "", fmt.Errorf("unsupported MySQL driver %q", database.Driver)
	}
	connection := mysql.NewConfig()
	connection.ParseTime = true
	connection.Params = map[string]string{"charset": "utf8mb4", "collation": "utf8mb4_unicode_ci"}
	if rawURL := strings.TrimSpace(database.URL); rawURL != "" {
		parsed, err := url.Parse(rawURL)
		if err != nil || parsed.Hostname() == "" || parsed.Path == "/" || parsed.Path == "" {
			return "", errors.New("MySQL URL must include a host and database name")
		}
		if scheme := strings.ToLower(parsed.Scheme); scheme != "mysql" && scheme != "mariadb" {
			return "", fmt.Errorf("unsupported MySQL URL scheme %q", parsed.Scheme)
		}
		connection.Net = "tcp"
		port := 3306
		if parsed.Port() != "" {
			port, err = strconv.Atoi(parsed.Port())
			if err != nil || port < 1 || port > 65535 {
				return "", errors.New("MySQL URL port is outside the valid range")
			}
		}
		connection.Addr = net.JoinHostPort(strings.Trim(parsed.Hostname(), "[]"), strconv.Itoa(port))
		connection.DBName = strings.TrimPrefix(parsed.Path, "/")
		if parsed.User != nil {
			connection.User = parsed.User.Username()
			connection.Passwd, _ = parsed.User.Password()
		}
		query := parsed.Query()
		for _, entry := range []struct {
			parameter string
			target    *string
		}{{"ssl_ca", &database.SSLCA}, {"ssl_cert", &database.SSLCert}, {"ssl_key", &database.SSLKey}} {
			if values, ok := query[entry.parameter]; ok {
				if len(values) != 1 || strings.TrimSpace(values[0]) == "" {
					return "", fmt.Errorf("MySQL URL parameter %q must have one non-empty value", entry.parameter)
				}
				if *entry.target != "" && *entry.target != values[0] {
					return "", fmt.Errorf("MySQL URL parameter %q conflicts with configured certificate path", entry.parameter)
				}
				*entry.target = values[0]
				delete(query, entry.parameter)
			}
		}
		tls := query.Get("tls")
		if tls == "" {
			tls = query.Get("sslmode")
		}
		if tls == "" {
			tls = query.Get("ssl")
		}
		if tls == "" && strings.TrimSpace(database.SSLCA) != "" {
			tls = "verify-full"
		} else if tls == "" && strings.TrimSpace(database.SSLCert) != "" {
			tls = "require"
		}
		connection.TLSConfig = mysqlTLSMode(tls)
		if connection.TLSConfig == "unsupported" {
			return "", fmt.Errorf("unsupported MySQL URL TLS mode %q", tls)
		}
		if err := configureMySQLTLS(connection, tls, database, parsed.Hostname()); err != nil {
			return "", err
		}
		if parseTime := query.Get("parseTime"); parseTime != "" {
			connection.ParseTime, err = config.ParseBool(parseTime, false)
			if err != nil {
				return "", errors.New("MySQL URL parseTime must be true or false")
			}
		}
		for key, values := range query {
			if key == "tls" || key == "sslmode" || key == "ssl" || key == "parseTime" {
				continue
			}
			if len(values) != 1 {
				return "", fmt.Errorf("MySQL URL parameter %q must appear once", key)
			}
			switch key {
			case "charset", "collation":
				connection.Params[key] = values[0]
			case "timeout":
				connection.Timeout, err = time.ParseDuration(values[0])
			case "readTimeout":
				connection.ReadTimeout, err = time.ParseDuration(values[0])
			case "writeTimeout":
				connection.WriteTimeout, err = time.ParseDuration(values[0])
			default:
				return "", fmt.Errorf("unsupported MySQL URL parameter %q", key)
			}
			if err != nil {
				return "", fmt.Errorf("invalid MySQL URL parameter %q", key)
			}
		}
	} else {
		host := strings.Trim(strings.TrimSpace(database.Host), "[]")
		if host == "" || database.Name == "" || database.Username == "" {
			return "", errors.New("MySQL host, database name and username are required")
		}
		if database.Port < 0 || database.Port > 65535 {
			return "", errors.New("MySQL port is outside the valid range")
		}
		if database.Port == 0 {
			database.Port = 3306
		}
		connection.User = database.Username
		connection.Passwd = database.Password
		connection.Net = "tcp"
		connection.Addr = net.JoinHostPort(host, strconv.Itoa(database.Port))
		connection.DBName = database.Name
		mode := database.SSLMode
		if strings.TrimSpace(mode) == "" && strings.TrimSpace(database.SSLCA) != "" {
			mode = "verify-full"
		} else if strings.TrimSpace(mode) == "" && strings.TrimSpace(database.SSLCert) != "" {
			mode = "require"
		}
		connection.TLSConfig = mysqlTLSMode(mode)
		if connection.TLSConfig == "unsupported" {
			return "", fmt.Errorf("unsupported MySQL TLS mode %q", database.SSLMode)
		}
		if err := configureMySQLTLS(connection, mode, database, host); err != nil {
			return "", err
		}
	}
	return connection.FormatDSN(), nil
}

func configureMySQLTLS(connection *mysql.Config, mode string, database config.Database, host string) error {
	ca, cert, key := strings.TrimSpace(database.SSLCA), strings.TrimSpace(database.SSLCert), strings.TrimSpace(database.SSLKey)
	if (cert == "") != (key == "") {
		return errors.New("MySQL client certificate and key must be configured together")
	}
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode == "" {
		mode = "require"
	}
	if (ca != "" || cert != "") && (mode == "disable" || mode == "false") {
		return errors.New("MySQL TLS files cannot be used when TLS is disabled")
	}
	if ca == "" && cert == "" && mode != "verify-ca" && mode != "verify-full" {
		return nil
	}
	configuration := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: host}
	if ca != "" {
		pem, err := os.ReadFile(ca)
		if err != nil {
			return errors.New("read MySQL CA certificate")
		}
		roots := x509.NewCertPool()
		if !roots.AppendCertsFromPEM(pem) {
			return errors.New("MySQL CA certificate contains no valid certificates")
		}
		configuration.RootCAs = roots
	}
	if cert != "" {
		pair, err := tls.LoadX509KeyPair(cert, key)
		if err != nil {
			return errors.New("load MySQL client certificate and key")
		}
		configuration.Certificates = []tls.Certificate{pair}
	}
	if mode == "skip-verify" || mode == "require" || mode == "true" {
		configuration.InsecureSkipVerify = true
	}
	if mode == "verify-ca" {
		configuration.InsecureSkipVerify = true
		configuration.VerifyConnection = func(state tls.ConnectionState) error {
			if len(state.PeerCertificates) == 0 {
				return errors.New("MySQL server supplied no certificate")
			}
			intermediates := x509.NewCertPool()
			for _, certificate := range state.PeerCertificates[1:] {
				intermediates.AddCert(certificate)
			}
			_, err := state.PeerCertificates[0].Verify(x509.VerifyOptions{Roots: configuration.RootCAs, Intermediates: intermediates, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
			return err
		}
	}
	name := fmt.Sprintf("casspeed-%x", sha256.Sum256([]byte(host+"\x00"+ca+"\x00"+cert+"\x00"+key+"\x00"+mode)))
	if err := mysql.RegisterTLSConfig(name, configuration); err != nil {
		return fmt.Errorf("register MySQL TLS configuration: %w", err)
	}
	connection.TLSConfig = name
	return nil
}

func mysqlTLSMode(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "", "false", "disable", "disabled":
		return "false"
	case "true", "require", "required":
		return "true"
	case "verify-ca", "verify-full":
		return strings.ToLower(strings.TrimSpace(value))
	case "prefer", "preferred", "optional":
		return "preferred"
	case "skip-verify":
		return "skip-verify"
	default:
		return "unsupported"
	}
}

func configureDatabasePool(database *sql.DB, configuration config.Database) {
	maxOpen, maxIdle := configuration.MaxOpen, configuration.MaxIdle
	if maxOpen <= 0 {
		maxOpen = 20
	}
	if maxIdle < 0 {
		maxIdle = 0
	}
	if maxIdle == 0 && configuration.MaxOpen == 0 {
		maxIdle = 10
	}
	if maxIdle > maxOpen {
		maxIdle = maxOpen
	}
	database.SetMaxOpenConns(maxOpen)
	database.SetMaxIdleConns(maxIdle)
	if lifetime, err := time.ParseDuration(strings.TrimSpace(configuration.MaxLife)); err == nil && lifetime > 0 {
		database.SetConnMaxLifetime(lifetime)
	} else {
		database.SetConnMaxLifetime(30 * time.Minute)
	}
}

func openMySQLDB(dsn string) (*instrumentedDB, error) {
	database, err := sql.Open("mysql", dsn)
	if err != nil {
		return nil, fmt.Errorf("open MySQL database: %w", err)
	}
	database.SetMaxOpenConns(20)
	database.SetMaxIdleConns(10)
	database.SetConnMaxLifetime(30 * time.Minute)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := database.PingContext(ctx); err != nil {
		return nil, errors.Join(fmt.Errorf("connect to MySQL: %w", err), database.Close())
	}
	return &instrumentedDB{DB: database, dialect: mysqlQueryDialect{}}, nil
}

// IsSharedClusterStore marks this store as shared across server nodes.
func (*MySQLStore) IsSharedClusterStore() bool { return true }

func isCriticalMySQLWriteError(err error) bool {
	var mysqlError *mysql.MySQLError
	if !errors.As(err, &mysqlError) {
		return false
	}
	switch mysqlError.Number {
	case 1030, 1194, 1195:
		return true
	default:
		return false
	}
}
