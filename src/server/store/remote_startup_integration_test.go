package store

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"fmt"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/casapps/casspeed/src/config"
)

const remoteStartupTestPassword = "Casspeed-Test-Only-2026!"

type remoteStartupFixture struct {
	name            string
	admin           func() (*instrumentedDB, error)
	openRaw         func(string) (*instrumentedDB, error)
	create          func(*instrumentedDB, string) error
	drop            func(*instrumentedDB, string) error
	open            func(string) (*SQLiteStore, error)
	previousDDL     string
	previousRow     string
	previousIndexes []string
	checkTable      string
	checkLegacy     string
	checkColumn     func(string) string
	checkIndex      string
	checkRow        string
}

func TestRemoteDatabaseStartupFromEmptyAndPreviousRelease(t *testing.T) {
	if os.Getenv("CASSPEED_REMOTE_DB_INTEGRATION") != "1" {
		t.Skip("remote database startup integration runs in the isolated make test sidecar tier")
	}

	for _, fixture := range remoteStartupFixtures() {
		t.Run(fixture.name, func(t *testing.T) {
			t.Run("empty", func(t *testing.T) {
				store := openRemoteStartupStore(t, fixture)
				assertRemoteStartupSchema(t, fixture, store, false)
			})
			t.Run("previous_release_admin_sessions", func(t *testing.T) {
				admin := openRemoteStartupAdmin(t, fixture)
				databaseName := createRemoteStartupDatabase(t, fixture, admin)
				seedPreviousAdminSessions(t, fixture, databaseName)
				store, err := fixture.open(databaseName)
				if err != nil {
					t.Fatalf("start store on previous-release schema: %v", err)
				}
				if err := store.migrate(); err != nil {
					_ = store.Close()
					t.Fatalf("rerun %s schema migration on previous-release schema: %v", fixture.name, err)
				}
				t.Cleanup(func() {
					if err := store.Close(); err != nil {
						t.Errorf("close migrated store: %v", err)
					}
				})
				assertRemoteStartupSchema(t, fixture, store, true)
				assertRemoteAppSecretTimestamps(t, fixture, store)
			})
		})
	}
}

func remoteStartupFixtures() []remoteStartupFixture {
	return []remoteStartupFixture{
		{
			name: "postgres",
			admin: func() (*instrumentedDB, error) {
				return openPostgresDB(remotePostgresURL("postgres"))
			},
			openRaw: func(name string) (*instrumentedDB, error) {
				return openPostgresDB(remotePostgresURL(name))
			},
			create: func(database *instrumentedDB, name string) error {
				_, err := database.Exec(`CREATE DATABASE "` + name + `"`)
				return err
			},
			drop: func(database *instrumentedDB, name string) error {
				_, err := database.Exec(`DROP DATABASE IF EXISTS "` + name + `"`)
				return err
			},
			open: func(name string) (*SQLiteStore, error) {
				store, err := NewPostgresStore(remotePostgresURL(name))
				if err != nil {
					return nil, err
				}
				return store.SQLiteStore, nil
			},
			previousDDL:     `CREATE TABLE admin_sessions (id TEXT PRIMARY KEY, admin_id INTEGER NOT NULL, ip_address TEXT NOT NULL, user_agent TEXT, created_at BIGINT NOT NULL DEFAULT (EXTRACT(EPOCH FROM CURRENT_TIMESTAMP)::BIGINT), expires_at BIGINT NOT NULL, last_active BIGINT NOT NULL DEFAULT (EXTRACT(EPOCH FROM CURRENT_TIMESTAMP)::BIGINT))`,
			previousRow:     `INSERT INTO admin_sessions(id,admin_id,ip_address,user_agent,created_at,expires_at,last_active) VALUES('legacy-session',1,'127.0.0.1','old-browser',1700000000,1900000000,1700000100)`,
			previousIndexes: []string{`CREATE INDEX idx_admin_sessions_admin ON admin_sessions(admin_id)`, `CREATE INDEX idx_admin_sessions_expires ON admin_sessions(expires_at)`},
			checkTable:      `SELECT COUNT(*) FROM information_schema.tables WHERE table_schema=current_schema() AND table_name='srv_admin_sessions'`,
			checkLegacy:     `SELECT COUNT(*) FROM information_schema.tables WHERE table_schema=current_schema() AND table_name='admin_sessions'`,
			checkColumn: func(name string) string {
				return `SELECT COUNT(*) FROM information_schema.columns WHERE table_schema=current_schema() AND table_name='srv_admin_sessions' AND column_name='` + name + `'`
			},
			checkIndex: `SELECT COUNT(*) FROM pg_indexes WHERE schemaname=current_schema() AND tablename='srv_admin_sessions' AND indexname='idx_admin_sessions_expires'`,
			checkRow:   `SELECT COUNT(*) FROM srv_admin_sessions WHERE id='legacy-session' AND admin_id=1 AND ip_address='127.0.0.1'`,
		},
		{
			name: "mysql",
			admin: func() (*instrumentedDB, error) {
				dsn, err := MySQLDSNFromConfig(config.Database{Driver: "mysql", URL: remoteMySQLURL("mysql")})
				if err != nil {
					return nil, err
				}
				return openMySQLDB(dsn)
			},
			openRaw: func(name string) (*instrumentedDB, error) {
				dsn, err := MySQLDSNFromConfig(config.Database{Driver: "mysql", URL: remoteMySQLURL(name)})
				if err != nil {
					return nil, err
				}
				return openMySQLDB(dsn)
			},
			create: func(database *instrumentedDB, name string) error {
				_, err := database.Exec("CREATE DATABASE `" + name + "`")
				return err
			},
			drop: func(database *instrumentedDB, name string) error {
				_, err := database.Exec("DROP DATABASE IF EXISTS `" + name + "`")
				return err
			},
			open: func(name string) (*SQLiteStore, error) {
				store, err := NewMySQLStoreFromConfig(config.Database{Driver: "mysql", URL: remoteMySQLURL(name)})
				if err != nil {
					return nil, err
				}
				return store.SQLiteStore, nil
			},
			previousDDL:     `CREATE TABLE admin_sessions (id VARCHAR(255) PRIMARY KEY, admin_id INTEGER NOT NULL, ip_address TEXT NOT NULL, user_agent TEXT, created_at BIGINT NOT NULL DEFAULT (UNIX_TIMESTAMP()), expires_at BIGINT NOT NULL, last_active BIGINT NOT NULL DEFAULT (UNIX_TIMESTAMP()))`,
			previousRow:     `INSERT INTO admin_sessions(id,admin_id,ip_address,user_agent,created_at,expires_at,last_active) VALUES('legacy-session',1,'127.0.0.1','old-browser',1700000000,1900000000,1700000100)`,
			previousIndexes: []string{`CREATE INDEX idx_admin_sessions_admin ON admin_sessions(admin_id)`, `CREATE INDEX idx_admin_sessions_expires ON admin_sessions(expires_at)`},
			checkTable:      `SELECT COUNT(*) FROM information_schema.tables WHERE table_schema=DATABASE() AND table_name='srv_admin_sessions'`,
			checkLegacy:     `SELECT COUNT(*) FROM information_schema.tables WHERE table_schema=DATABASE() AND table_name='admin_sessions'`,
			checkColumn: func(name string) string {
				return `SELECT COUNT(*) FROM information_schema.columns WHERE table_schema=DATABASE() AND table_name='srv_admin_sessions' AND column_name='` + name + `'`
			},
			checkIndex: `SELECT COUNT(*) FROM information_schema.statistics WHERE table_schema=DATABASE() AND table_name='srv_admin_sessions' AND index_name='idx_admin_sessions_expires'`,
			checkRow:   `SELECT COUNT(*) FROM srv_admin_sessions WHERE id='legacy-session' AND admin_id=1 AND ip_address='127.0.0.1'`,
		},
		{
			name: "mssql",
			admin: func() (*instrumentedDB, error) {
				return openMSSQLDB(remoteMSSQLURL("master"))
			},
			openRaw: func(name string) (*instrumentedDB, error) {
				dsn, err := MSSQLDSNFromConfig(config.Database{Driver: "mssql", URL: remoteMSSQLURL(name)})
				if err != nil {
					return nil, err
				}
				return openMSSQLDB(dsn)
			},
			create: func(database *instrumentedDB, name string) error {
				_, err := database.Exec("CREATE DATABASE [" + name + "]")
				return err
			},
			drop: func(database *instrumentedDB, name string) error {
				_, err := database.Exec("IF DB_ID(N'" + name + "') IS NOT NULL BEGIN ALTER DATABASE [" + name + "] SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE [" + name + "]; END")
				return err
			},
			open: func(name string) (*SQLiteStore, error) {
				store, err := NewMSSQLStoreFromConfig(config.Database{Driver: "mssql", URL: remoteMSSQLURL(name)})
				if err != nil {
					return nil, err
				}
				return store.SQLiteStore, nil
			},
			previousDDL:     `CREATE TABLE dbo.admin_sessions (id NVARCHAR(255) PRIMARY KEY, admin_id INT NOT NULL, ip_address NVARCHAR(MAX) NOT NULL, user_agent NVARCHAR(MAX), created_at BIGINT NOT NULL DEFAULT (DATEDIFF_BIG(SECOND,'1970-01-01',SYSUTCDATETIME())), expires_at BIGINT NOT NULL, last_active BIGINT NOT NULL DEFAULT (DATEDIFF_BIG(SECOND,'1970-01-01',SYSUTCDATETIME())))`,
			previousRow:     `INSERT INTO dbo.admin_sessions(id,admin_id,ip_address,user_agent,created_at,expires_at,last_active) VALUES('legacy-session',1,'127.0.0.1','old-browser',1700000000,1900000000,1700000100)`,
			previousIndexes: []string{`CREATE INDEX idx_admin_sessions_admin ON dbo.admin_sessions(admin_id)`, `CREATE INDEX idx_admin_sessions_expires ON dbo.admin_sessions(expires_at)`},
			checkTable:      `SELECT CASE WHEN OBJECT_ID(N'dbo.srv_admin_sessions',N'U') IS NULL THEN 0 ELSE 1 END`,
			checkLegacy:     `SELECT CASE WHEN OBJECT_ID(N'dbo.admin_sessions',N'U') IS NULL THEN 0 ELSE 1 END`,
			checkColumn: func(name string) string {
				return `SELECT CASE WHEN COL_LENGTH(N'dbo.srv_admin_sessions',N'` + name + `') IS NULL THEN 0 ELSE 1 END`
			},
			checkIndex: `SELECT COUNT(*) FROM sys.indexes WHERE object_id=OBJECT_ID(N'dbo.srv_admin_sessions') AND name=N'idx_admin_sessions_expires'`,
			checkRow:   `SELECT COUNT(*) FROM dbo.srv_admin_sessions WHERE id='legacy-session' AND admin_id=1 AND ip_address='127.0.0.1'`,
		},
	}
}

func remotePostgresURL(database string) string {
	connection := &url.URL{Scheme: "postgres", Host: remoteStartupHost("CASSPEED_TEST_POSTGRES_HOST", "postgres") + ":5432", Path: "/" + database, User: url.UserPassword("casspeed_test", remoteStartupTestPassword)}
	query := connection.Query()
	query.Set("sslmode", "require")
	connection.RawQuery = query.Encode()
	return connection.String()
}

func remoteMySQLURL(database string) string {
	connection := &url.URL{Scheme: "mysql", Host: remoteStartupHost("CASSPEED_TEST_MYSQL_HOST", "mysql") + ":3306", Path: "/" + database, User: url.UserPassword("root", remoteStartupTestPassword)}
	return connection.String()
}

func remoteMSSQLURL(database string) string {
	connection := &url.URL{Scheme: "sqlserver", Host: remoteStartupHost("CASSPEED_TEST_MSSQL_HOST", "mssql") + ":1433", User: url.UserPassword("sa", remoteStartupTestPassword)}
	query := connection.Query()
	query.Set("database", database)
	query.Set("encrypt", "disable")
	connection.RawQuery = query.Encode()
	return connection.String()
}

func remoteStartupHost(environmentName, fallback string) string {
	if host := strings.TrimSpace(os.Getenv(environmentName)); host != "" {
		return host
	}
	return fallback
}

func openRemoteStartupAdmin(t *testing.T, fixture remoteStartupFixture) *instrumentedDB {
	t.Helper()
	admin, err := fixture.admin()
	if err != nil {
		t.Fatalf("connect to isolated %s test sidecar: %v", fixture.name, err)
	}
	t.Cleanup(func() {
		if err := admin.Close(); err != nil {
			t.Errorf("close %s test sidecar connection: %v", fixture.name, err)
		}
	})
	return admin
}

func openRemoteStartupStore(t *testing.T, fixture remoteStartupFixture) *SQLiteStore {
	t.Helper()
	admin := openRemoteStartupAdmin(t, fixture)
	databaseName := createRemoteStartupDatabase(t, fixture, admin)
	store, err := fixture.open(databaseName)
	if err != nil {
		t.Fatalf("start %s store on empty database: %v", fixture.name, err)
	}
	if err := store.migrate(); err != nil {
		_ = store.Close()
		t.Fatalf("rerun %s schema migration on empty-start database: %v", fixture.name, err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Errorf("close %s store: %v", fixture.name, err)
		}
	})
	return store
}

func createRemoteStartupDatabase(t *testing.T, fixture remoteStartupFixture, admin *instrumentedDB) string {
	t.Helper()
	var suffix [8]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		t.Fatalf("generate isolated database name: %v", err)
	}
	name := "casspeed_it_" + hex.EncodeToString(suffix[:])
	if err := fixture.create(admin, name); err != nil {
		t.Fatalf("create isolated %s database: %v", fixture.name, err)
	}
	t.Cleanup(func() {
		if err := fixture.drop(admin, name); err != nil {
			t.Errorf("drop isolated %s database: %v", fixture.name, err)
		}
	})
	return name
}

func seedPreviousAdminSessions(t *testing.T, fixture remoteStartupFixture, databaseName string) {
	t.Helper()
	database, err := fixture.openRaw(databaseName)
	if err != nil {
		t.Fatalf("open isolated %s previous-release database: %v", fixture.name, err)
	}
	if _, err := database.DB.Exec(fixture.previousDDL); err != nil {
		_ = database.Close()
		t.Fatalf("create previous-release %s admin_sessions table: %v", fixture.name, err)
	}
	for _, statement := range fixture.previousIndexes {
		if _, err := database.DB.Exec(statement); err != nil {
			_ = database.Close()
			t.Fatalf("create previous-release %s admin_sessions index: %v", fixture.name, err)
		}
	}
	if _, err := database.DB.Exec(fixture.previousRow); err != nil {
		_ = database.Close()
		t.Fatalf("insert previous-release %s admin session: %v", fixture.name, err)
	}
	for _, statement := range legacyRemoteAppSecretTimestampStatements(fixture.name) {
		if _, err := database.DB.Exec(statement); err != nil {
			_ = database.Close()
			t.Fatalf("seed previous-release %s app secret timestamp schema: %v", fixture.name, err)
		}
	}
	if err := database.Close(); err != nil {
		t.Fatalf("close previous-release %s schema connection: %v", fixture.name, err)
	}
}

func legacyRemoteAppSecretTimestampStatements(driver string) []string {
	switch driver {
	case "postgres":
		return []string{
			`CREATE TABLE app_secrets(name TEXT PRIMARY KEY,value TEXT NOT NULL,version BIGINT NOT NULL DEFAULT 1,updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP)`,
			`CREATE TABLE app_secret_revocations(name TEXT NOT NULL,version BIGINT NOT NULL,node_id TEXT NOT NULL,revoked_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,PRIMARY KEY(name,version,node_id))`,
			`INSERT INTO app_secrets(name,value,version,updated_at) VALUES('legacy-secret','preserved',1,'2040-01-01T00:00:00.123456Z')`,
			`INSERT INTO app_secret_revocations(name,version,node_id,revoked_at) VALUES('legacy-secret',1,'legacy-node','2040-01-01T00:00:00.123456Z')`,
		}
	case "mysql":
		return []string{
			`CREATE TABLE app_secrets(name VARCHAR(191) PRIMARY KEY,value LONGTEXT NOT NULL,version BIGINT NOT NULL DEFAULT 1,updated_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6))`,
			`CREATE TABLE app_secret_revocations(name VARCHAR(191) NOT NULL,version BIGINT NOT NULL,node_id VARCHAR(191) NOT NULL,revoked_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),PRIMARY KEY(name,version,node_id))`,
			`INSERT INTO app_secrets(name,value,version,updated_at) VALUES('legacy-secret','preserved',1,'2040-01-01 00:00:00.123456')`,
			`INSERT INTO app_secret_revocations(name,version,node_id,revoked_at) VALUES('legacy-secret',1,'legacy-node','2040-01-01 00:00:00.123456')`,
		}
	case "mssql":
		return []string{
			`CREATE TABLE dbo.app_secrets(name NVARCHAR(191) PRIMARY KEY,value NVARCHAR(MAX) NOT NULL,version BIGINT NOT NULL DEFAULT 1,updated_at DATETIME2(6) NOT NULL DEFAULT SYSUTCDATETIME())`,
			`CREATE TABLE dbo.app_secret_revocations(name NVARCHAR(191) NOT NULL,version BIGINT NOT NULL,node_id NVARCHAR(191) NOT NULL,revoked_at DATETIME2(6) NOT NULL DEFAULT SYSUTCDATETIME(),PRIMARY KEY(name,version,node_id))`,
			`INSERT INTO dbo.app_secrets(name,value,version,updated_at) VALUES('legacy-secret','preserved',1,'2040-01-01T00:00:00.123456')`,
			`INSERT INTO dbo.app_secret_revocations(name,version,node_id,revoked_at) VALUES('legacy-secret',1,'legacy-node','2040-01-01T00:00:00.123456')`,
		}
	default:
		return nil
	}
}

func assertRemoteAppSecretTimestamps(t *testing.T, fixture remoteStartupFixture, database *SQLiteStore) {
	t.Helper()
	for _, entry := range []struct{ table, column string }{{"app_secrets", "updated_at"}, {"app_secret_revocations", "revoked_at"}} {
		var dataType string
		var defaultValue sql.NullString
		switch fixture.name {
		case "postgres":
			if err := database.db.QueryRow(`SELECT data_type,column_default FROM information_schema.columns WHERE table_schema=current_schema() AND table_name=? AND column_name=?`, "srv_"+entry.table, entry.column).Scan(&dataType, &defaultValue); err != nil {
				t.Fatalf("inspect PostgreSQL %s.%s: %v", entry.table, entry.column, err)
			}
			if dataType != "text" {
				t.Errorf("PostgreSQL %s.%s type = %q, want text", entry.table, entry.column, dataType)
			}
		case "mysql":
			if err := database.db.QueryRow(`SELECT data_type,column_default FROM information_schema.columns WHERE table_schema=DATABASE() AND table_name=? AND column_name=?`, "srv_"+entry.table, entry.column).Scan(&dataType, &defaultValue); err != nil {
				t.Fatalf("inspect MySQL %s.%s: %v", entry.table, entry.column, err)
			}
			if dataType != "longtext" {
				t.Errorf("MySQL %s.%s type = %q, want longtext", entry.table, entry.column, dataType)
			}
		case "mssql":
			var maxLength int
			if err := database.db.QueryRow(`SELECT types.name,columns.max_length,defaults.definition FROM sys.columns columns JOIN sys.types types ON columns.user_type_id=types.user_type_id LEFT JOIN sys.default_constraints defaults ON columns.default_object_id=defaults.object_id WHERE columns.object_id=OBJECT_ID(?) AND columns.name=?`, "dbo.srv_"+entry.table, entry.column).Scan(&dataType, &maxLength, &defaultValue); err != nil {
				t.Fatalf("inspect SQL Server %s.%s: %v", entry.table, entry.column, err)
			}
			if dataType != "nvarchar" || maxLength != -1 {
				t.Errorf("SQL Server %s.%s type = %s/%d, want nvarchar(max)", entry.table, entry.column, dataType, maxLength)
			}
		}
		if defaultValue.Valid {
			t.Errorf("%s %s.%s retains default %q", fixture.name, entry.table, entry.column, defaultValue.String)
		}
		var stored string
		query := fmt.Sprintf(`SELECT %s FROM %s WHERE name=?`, entry.column, "srv_"+entry.table)
		if fixture.name == "mssql" {
			query = fmt.Sprintf(`SELECT %s FROM dbo.%s WHERE name=?`, entry.column, "srv_"+entry.table)
		}
		if err := database.db.QueryRow(query, "legacy-secret").Scan(&stored); err != nil {
			t.Fatalf("read converted %s %s.%s: %v", fixture.name, entry.table, entry.column, err)
		}
		want := "2040-01-01T00:00:00.123456Z"
		if fixture.name == "mssql" {
			want = "2040-01-01T00:00:00.1234560Z"
		}
		if stored != want {
			t.Errorf("converted %s %s.%s = %q, want UTC RFC3339 text", fixture.name, entry.table, entry.column, stored)
		}
	}
}

func assertRemoteStartupSchema(t *testing.T, fixture remoteStartupFixture, database *SQLiteStore, previous bool) {
	t.Helper()
	for name, query := range map[string]string{"admin_sessions table": fixture.checkTable, "legacy table removed after prefix migration": fixture.checkLegacy, "expiry index": fixture.checkIndex} {
		var count int
		if err := database.db.QueryRow(query).Scan(&count); err != nil {
			t.Errorf("inspect %s %s: %v", fixture.name, name, err)
			continue
		}
		want := 1
		if name == "legacy table removed after prefix migration" {
			want = 0
		}
		if count != want {
			t.Errorf("%s %s count = %d, want %d", fixture.name, name, count, want)
		}
	}
	for _, column := range []string{"id", "admin_id", "auth_method", "must_change_password", "ip_address", "user_agent", "saml_provider", "saml_name_id", "saml_session_index", "created_at", "expires_at", "last_active"} {
		var count int
		if err := database.db.QueryRow(fixture.checkColumn(column)).Scan(&count); err != nil {
			t.Errorf("inspect %s admin_sessions.%s: %v", fixture.name, column, err)
			continue
		}
		if count != 1 {
			t.Errorf("%s admin_sessions.%s count = %d, want 1", fixture.name, column, count)
		}
	}
	if previous {
		var count int
		if err := database.db.QueryRow(fixture.checkRow).Scan(&count); err != nil {
			t.Fatalf("read preserved previous-release %s admin session: %v", fixture.name, err)
		}
		if count != 1 {
			t.Errorf("preserved previous-release %s admin sessions = %d, want 1", fixture.name, count)
		}
	}
}
