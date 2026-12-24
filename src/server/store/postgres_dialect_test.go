package store

import (
	"strings"
	"testing"

	"github.com/casapps/casspeed/src/config"
)

func TestPostgresDialectConvertsStoreQueries(t *testing.T) {
	dialect := postgresQueryDialect{}
	query, args, err := dialect.prepare(`INSERT OR IGNORE INTO security_thanks(tracking_id, visible) VALUES(?, ?)`, []any{"case-1", true})
	if err != nil {
		t.Fatal(err)
	}
	if query != `INSERT INTO srv_security_thanks(tracking_id, visible) VALUES($1, $2) ON CONFLICT DO NOTHING` {
		t.Fatalf("converted query = %q", query)
	}
	if len(args) != 2 || args[1] != true {
		t.Fatalf("converted args = %#v; PostgreSQL boolean argument must remain boolean", args)
	}

	query, args, err = dialect.prepare(`UPDATE admins SET enabled=? WHERE id=?`, []any{true, 9})
	if err != nil {
		t.Fatal(err)
	}
	if query != `UPDATE usr_admins SET enabled=$1 WHERE id=$2` {
		t.Fatalf("converted update = %q", query)
	}
	if args[0] != int64(1) {
		t.Fatalf("integer-backed boolean argument = %#v, want int64(1)", args[0])
	}
}

func TestPostgresDSNFromConfigAcceptsConnectionURL(t *testing.T) {
	dsn, err := PostgresDSNFromConfig(config.Database{Driver: "postgres", URL: "postgresql://app:secret@db.example.test:5433/casspeed?sslmode=require"})
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"postgresql://app:secret@db.example.test:5433/casspeed", "sslmode=require"} {
		if !strings.Contains(dsn, expected) {
			t.Errorf("DSN does not contain %q", expected)
		}
	}
}

func TestPostgresDSNFromConfigAcceptsUnixSocketURL(t *testing.T) {
	dsn, err := PostgresDSNFromConfig(config.Database{
		Driver: "postgres",
		URL:    "postgresql://app:secret@/casspeed?host=/run/postgresql",
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"postgresql://app:secret@/casspeed", "host=%2Frun%2Fpostgresql", "sslmode=disable"} {
		if !strings.Contains(dsn, expected) {
			t.Errorf("DSN does not contain %q", expected)
		}
	}
}

func TestPostgresDSNFromConfigDefaultsTLSOff(t *testing.T) {
	dsn, err := PostgresDSNFromConfig(config.Database{
		Driver:   "postgres",
		Host:     "db.example.test",
		Name:     "casspeed",
		Username: "app",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(dsn, "sslmode=disable") {
		t.Fatalf("DSN = %q, want TLS disabled by default", dsn)
	}
}

func TestPostgresDSNFromConfigVerifiesWhenCACertificateIsConfigured(t *testing.T) {
	dsn, err := PostgresDSNFromConfig(config.Database{
		Driver:   "postgres",
		Host:     "db.example.test",
		Name:     "casspeed",
		Username: "app",
		SSLCA:    "ca.pem",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(dsn, "sslmode=verify-full") {
		t.Fatalf("DSN = %q, want certificate verification when a CA is configured", dsn)
	}
}

func TestPostgresDSNFromConfigAddsTLSCertificatePathsToURLAndSplitSettings(t *testing.T) {
	for _, database := range []config.Database{
		{Driver: "postgres", URL: "postgresql://db.example.test/casspeed?sslmode=verify-full", SSLCA: "/config/ssl/ca.pem", SSLCert: "/config/ssl/client.pem", SSLKey: "/config/ssl/client.key"},
		{Driver: "postgres", Host: "db.example.test", Name: "casspeed", Username: "app", SSLCA: "/config/ssl/ca.pem", SSLCert: "/config/ssl/client.pem", SSLKey: "/config/ssl/client.key"},
	} {
		dsn, err := PostgresDSNFromConfig(database)
		if err != nil {
			t.Fatal(err)
		}
		for _, expected := range []string{"sslrootcert=%2Fconfig%2Fssl%2Fca.pem", "sslcert=%2Fconfig%2Fssl%2Fclient.pem", "sslkey=%2Fconfig%2Fssl%2Fclient.key"} {
			if !strings.Contains(dsn, expected) {
				t.Errorf("DSN %q does not contain %q", dsn, expected)
			}
		}
	}
}

func TestPostgresDSNFromConfigRejectsPartialOrDisabledClientTLS(t *testing.T) {
	for _, database := range []config.Database{
		{Driver: "postgres", Host: "db.example.test", Name: "casspeed", Username: "app", SSLCert: "client.pem"},
		{Driver: "postgres", URL: "postgresql://db.example.test/casspeed?sslmode=disable", SSLCA: "ca.pem"},
	} {
		if _, err := PostgresDSNFromConfig(database); err == nil {
			t.Errorf("expected invalid TLS configuration to be rejected: %#v", database)
		}
	}
}

func TestPostgresHostRequiresTLSOnlyForRemoteHosts(t *testing.T) {
	for host, want := range map[string]bool{
		"/run/postgresql":       false,
		"localhost":             false,
		"127.0.0.1":             false,
		"::1":                   false,
		"database.example.test": true,
	} {
		if got := postgresHostRequiresTLS(host); got != want {
			t.Errorf("postgresHostRequiresTLS(%q) = %t, want %t", host, got, want)
		}
	}
}

func TestPostgresDialectPreservesQuestionMarksInSQLLiteralsAndComments(t *testing.T) {
	query, args, err := (postgresQueryDialect{}).prepare(`SELECT '?' AS literal, name FROM users -- ? ignored
WHERE email=?`, []any{"person@example.test"})
	if err != nil {
		t.Fatal(err)
	}
	want := `SELECT '?' AS literal, name FROM usr_users -- ? ignored
WHERE email=$1`
	if query != want {
		t.Fatalf("converted query = %q, want %q", query, want)
	}
	if len(args) != 1 || args[0] != "person@example.test" {
		t.Fatalf("converted args = %#v", args)
	}
}

func TestPostgresDialectConvertsSchemaAndSQLiteExpressions(t *testing.T) {
	query, _, err := (postgresQueryDialect{}).prepare(`CREATE TABLE events(id INTEGER PRIMARY KEY AUTOINCREMENT, body BLOB, created_at INTEGER DEFAULT (strftime('%s', 'now'))); CREATE INDEX idx_events ON events(created_at COLLATE NOCASE)`, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"id BIGSERIAL PRIMARY KEY", "body BYTEA", "FLOOR(EXTRACT(EPOCH FROM CURRENT_TIMESTAMP))::BIGINT", "LOWER(created_at)"} {
		if !strings.Contains(query, expected) {
			t.Errorf("converted schema %q does not contain %q", query, expected)
		}
	}
}

func TestPostgresDialectPreservesTimestampColumnName(t *testing.T) {
	query, _, err := (postgresQueryDialect{}).prepare(`CREATE TABLE speed_tests(id TEXT PRIMARY KEY, timestamp TIMESTAMP NOT NULL, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)`, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := `CREATE TABLE usr_speed_tests(id TEXT PRIMARY KEY, timestamp TIMESTAMPTZ NOT NULL, created_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP)`
	if query != want {
		t.Fatalf("converted schema = %q, want %q", query, want)
	}
}

func TestPostgresDialectProvidesGeneratedIDsForStoreInserts(t *testing.T) {
	query, _, err := (postgresQueryDialect{}).prepare(`INSERT INTO users(username) VALUES(?)`, []any{"alice"})
	if err != nil {
		t.Fatal(err)
	}
	if !postgresInsertReturnsID(query) {
		t.Fatalf("generated-ID user insert was not recognized: %q", query)
	}
	query, _, err = (postgresQueryDialect{}).prepare(`INSERT INTO user_notifications(id, user_id) VALUES(?, ?)`, []any{"n1", 1})
	if err != nil {
		t.Fatal(err)
	}
	if postgresInsertReturnsID(query) {
		t.Fatalf("caller-ID insert must not request a generated integer ID: %q", query)
	}
}
