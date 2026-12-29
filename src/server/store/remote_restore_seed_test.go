package store

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"testing"
)

func TestRestoreSeedRemoteIdentifiersPreserveOwnerAcrossDialects(t *testing.T) {
	tests := []struct {
		name       string
		driver     string
		remoteName string
		quotedName string
		quotedID   string
	}{
		{name: "postgres", driver: "postgres", remoteName: "usr_users", quotedName: `"usr_users"`, quotedID: `"id"`},
		{name: "mysql", driver: "mysql", remoteName: "usr_users", quotedName: "`usr_users`", quotedID: "`id`"},
		{name: "mssql", driver: "mssql", remoteName: "usr_users", quotedName: "[dbo].[usr_users]", quotedID: "[id]"},
		{name: "libsql", driver: "libsql", remoteName: "users", quotedName: `"users"`, quotedID: `"id"`},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			remoteName := postgresRemoteTableName("users")
			if test.driver == "libsql" {
				remoteName = "users"
			}
			if remoteName != test.remoteName {
				t.Fatalf("remote table = %q, want %q", remoteName, test.remoteName)
			}
			if got := restoreSeedQuoteTable(test.driver, remoteName); got != test.quotedName {
				t.Errorf("quoted remote table = %q, want %q", got, test.quotedName)
			}
			if got := restoreSeedQuoteColumn(test.driver, "id"); got != test.quotedID {
				t.Errorf("quoted identity column = %q, want %q", got, test.quotedID)
			}
		})
	}
}

func TestSeedFromSQLiteSnapshotsImportsSplitFilesIntoEmptyRemote(t *testing.T) {
	ctx := context.Background()
	remotePath := filepath.Join(t.TempDir(), "remote.db")
	remote := openRestoreSeedTestDatabase(t, remotePath)
	defer func() { _ = remote.Close() }()
	for _, statement := range []string{
		`CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT NOT NULL)`,
		`CREATE TABLE rate_limit_counters (id INTEGER PRIMARY KEY, counter_key TEXT NOT NULL, count INTEGER NOT NULL)`,
		`CREATE TABLE schema_migrations (name TEXT PRIMARY KEY, applied_at TEXT NOT NULL)`,
		`INSERT INTO schema_migrations(name,applied_at) VALUES('initial','now')`,
		`CREATE TABLE app_secrets (name TEXT PRIMARY KEY, value TEXT NOT NULL)`,
		`INSERT INTO app_secrets(name,value) VALUES('installation_secret','existing')`,
	} {
		if _, err := remote.ExecContext(ctx, statement); err != nil {
			t.Fatal(err)
		}
	}
	baseline, err := restoreSeedRemoteRowCounts(ctx, remote, libSQLQueryDialect{})
	if err != nil {
		t.Fatalf("capture migrated remote baseline: %v", err)
	}

	serverPath := filepath.Join(t.TempDir(), "server.db")
	serverSnapshot := openRestoreSeedTestDatabase(t, serverPath)
	if _, err := serverSnapshot.ExecContext(ctx, `CREATE TABLE rate_limit_counters (id INTEGER PRIMARY KEY, counter_key TEXT NOT NULL, count INTEGER NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	if _, err := serverSnapshot.ExecContext(ctx, `INSERT INTO rate_limit_counters(id,counter_key,count) VALUES(7,'login',4)`); err != nil {
		t.Fatal(err)
	}
	_ = serverSnapshot.Close()

	userPath := filepath.Join(t.TempDir(), "users.db")
	userSnapshot := openRestoreSeedTestDatabase(t, userPath)
	for _, statement := range []string{
		`CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT NOT NULL)`,
		`CREATE TABLE rate_limit_counters (id INTEGER PRIMARY KEY, counter_key TEXT NOT NULL, count INTEGER NOT NULL)`,
	} {
		if _, err := userSnapshot.ExecContext(ctx, statement); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := userSnapshot.ExecContext(ctx, `INSERT INTO users(id,username) VALUES(42,'restored-user')`); err != nil {
		t.Fatal(err)
	}
	if _, err := userSnapshot.ExecContext(ctx, `INSERT INTO rate_limit_counters(id,counter_key,count) VALUES(8,'wrong-owner',99)`); err != nil {
		t.Fatal(err)
	}
	_ = userSnapshot.Close()
	serverLink := filepath.Join(t.TempDir(), "server-link.db")
	if err := os.Symlink(serverPath, serverLink); err != nil {
		t.Skipf("create SQLite snapshot symlink: %v", err)
	}

	store := &SQLiteStore{
		db:                        &instrumentedDB{DB: remote, dialect: libSQLQueryDialect{}},
		serverDB:                  &instrumentedDB{DB: remote, dialect: libSQLQueryDialect{}},
		dialect:                   libSQLQueryDialect{},
		remoteRestoreSeedEligible: true,
		remoteRestoreSeedBaseline: baseline,
	}
	seeded, err := store.SeedFromSQLiteSnapshots(ctx, serverLink, userPath)
	if err != nil {
		t.Fatalf("SeedFromSQLiteSnapshots() error = %v", err)
	}
	if !seeded {
		t.Fatal("SeedFromSQLiteSnapshots() did not import into the empty remote")
	}
	var username, counterKey string
	var counter int
	if err := remote.QueryRowContext(ctx, `SELECT username FROM users WHERE id=42`).Scan(&username); err != nil || username != "restored-user" {
		t.Fatalf("restored user = %q, error = %v", username, err)
	}
	if err := remote.QueryRowContext(ctx, `SELECT counter_key,count FROM rate_limit_counters WHERE id=7`).Scan(&counterKey, &counter); err != nil || counterKey != "login" || counter != 4 {
		t.Fatalf("restored server row = (%q,%d), error = %v", counterKey, counter, err)
	}
	var count int
	if err := remote.QueryRowContext(ctx, `SELECT COUNT(*) FROM rate_limit_counters WHERE counter_key='wrong-owner'`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("wrong-owner row count = %d, error = %v", count, err)
	}
}

func TestSeedFromSQLiteSnapshotsLeavesPopulatedRemoteUntouched(t *testing.T) {
	ctx := context.Background()
	remote := openRestoreSeedTestDatabase(t, filepath.Join(t.TempDir(), "remote.db"))
	defer func() { _ = remote.Close() }()
	for _, statement := range []string{
		`CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT NOT NULL)`,
		`CREATE TABLE rate_limit_counters (id INTEGER PRIMARY KEY, counter_key TEXT NOT NULL, count INTEGER NOT NULL)`,
	} {
		if _, err := remote.ExecContext(ctx, statement); err != nil {
			t.Fatal(err)
		}
	}
	baseline, err := restoreSeedRemoteRowCounts(ctx, remote, libSQLQueryDialect{})
	if err != nil {
		t.Fatalf("capture migrated remote baseline: %v", err)
	}
	if _, err := remote.ExecContext(ctx, `INSERT INTO users(id,username) VALUES(1,'existing')`); err != nil {
		t.Fatal(err)
	}
	serverPath := filepath.Join(t.TempDir(), "server.db")
	serverSnapshot := openRestoreSeedTestDatabase(t, serverPath)
	for _, statement := range []string{
		`CREATE TABLE rate_limit_counters (id INTEGER PRIMARY KEY, counter_key TEXT NOT NULL, count INTEGER NOT NULL)`,
		`INSERT INTO rate_limit_counters(id,counter_key,count) VALUES(7,'must-not-import',4)`,
	} {
		if _, err := serverSnapshot.ExecContext(ctx, statement); err != nil {
			t.Fatal(err)
		}
	}
	_ = serverSnapshot.Close()

	store := &SQLiteStore{
		db:                        &instrumentedDB{DB: remote, dialect: libSQLQueryDialect{}},
		serverDB:                  &instrumentedDB{DB: remote, dialect: libSQLQueryDialect{}},
		dialect:                   libSQLQueryDialect{},
		remoteRestoreSeedEligible: true,
		remoteRestoreSeedBaseline: baseline,
	}
	seeded, err := store.SeedFromSQLiteSnapshots(ctx, serverPath, "")
	if err != nil {
		t.Fatalf("SeedFromSQLiteSnapshots() error = %v", err)
	}
	if seeded {
		t.Fatal("SeedFromSQLiteSnapshots() imported into a populated remote")
	}
	var count int
	if err := remote.QueryRowContext(ctx, `SELECT COUNT(*) FROM rate_limit_counters`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("server table row count after skipped seed = %d, error = %v", count, err)
	}
	var username string
	if err := remote.QueryRowContext(ctx, `SELECT username FROM users WHERE id=1`).Scan(&username); err != nil || username != "existing" {
		t.Fatalf("existing remote row = %q, error = %v", username, err)
	}
}

func TestSeedFromSQLiteSnapshotsRejectsPopulatedBaseline(t *testing.T) {
	ctx := context.Background()
	remote := openRestoreSeedTestDatabase(t, filepath.Join(t.TempDir(), "remote.db"))
	defer func() { _ = remote.Close() }()
	for _, statement := range []string{
		`CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT NOT NULL)`,
		`CREATE TABLE rate_limit_counters (id INTEGER PRIMARY KEY, counter_key TEXT NOT NULL, count INTEGER NOT NULL)`,
		`INSERT INTO users(id,username) VALUES(1,'existing')`,
	} {
		if _, err := remote.ExecContext(ctx, statement); err != nil {
			t.Fatal(err)
		}
	}
	baseline, err := restoreSeedRemoteRowCounts(ctx, remote, libSQLQueryDialect{})
	if err != nil {
		t.Fatalf("capture populated baseline: %v", err)
	}
	serverPath := filepath.Join(t.TempDir(), "server.db")
	snapshot := openRestoreSeedTestDatabase(t, serverPath)
	for _, statement := range []string{
		`CREATE TABLE rate_limit_counters (id INTEGER PRIMARY KEY, counter_key TEXT NOT NULL, count INTEGER NOT NULL)`,
		`INSERT INTO rate_limit_counters(id,counter_key,count) VALUES(7,'must-not-import',4)`,
	} {
		if _, err := snapshot.ExecContext(ctx, statement); err != nil {
			t.Fatal(err)
		}
	}
	if err := snapshot.Close(); err != nil {
		t.Fatal(err)
	}
	store := &SQLiteStore{
		db:                        &instrumentedDB{DB: remote, dialect: libSQLQueryDialect{}},
		serverDB:                  &instrumentedDB{DB: remote, dialect: libSQLQueryDialect{}},
		dialect:                   libSQLQueryDialect{},
		remoteRestoreSeedEligible: true,
		remoteRestoreSeedBaseline: baseline,
	}
	seeded, err := store.SeedFromSQLiteSnapshots(ctx, serverPath, "")
	if err != nil {
		t.Fatalf("SeedFromSQLiteSnapshots() error = %v", err)
	}
	if seeded {
		t.Fatal("restore seed imported data when its matching baseline already contained application data")
	}
	var count int
	if err := remote.QueryRowContext(ctx, `SELECT COUNT(*) FROM rate_limit_counters`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("remote table row count after rejected seed = %d, error = %v", count, err)
	}
	var username string
	if err := remote.QueryRowContext(ctx, `SELECT username FROM users WHERE id=1`).Scan(&username); err != nil || username != "existing" {
		t.Fatalf("existing remote row = %q, error = %v", username, err)
	}
}

func TestRestoreSeedRemoteRowCountsIncludeUnmappedTables(t *testing.T) {
	ctx := context.Background()
	remote := openRestoreSeedTestDatabase(t, filepath.Join(t.TempDir(), "remote.db"))
	defer func() { _ = remote.Close() }()
	if _, err := remote.ExecContext(ctx, `CREATE TABLE extension_records (id INTEGER PRIMARY KEY, value TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	populated, err := restoreSeedRemoteHasRows(ctx, remote, libSQLQueryDialect{})
	if err != nil || populated {
		t.Fatalf("empty unmapped table populated=%t error=%v, want empty", populated, err)
	}
	baseline, err := restoreSeedRemoteRowCounts(ctx, remote, libSQLQueryDialect{})
	if err != nil {
		t.Fatalf("capture remote baseline: %v", err)
	}
	if _, err := remote.ExecContext(ctx, `INSERT INTO extension_records(id,value) VALUES(1,'existing')`); err != nil {
		t.Fatal(err)
	}
	current, err := restoreSeedRemoteRowCounts(ctx, remote, libSQLQueryDialect{})
	if err != nil {
		t.Fatalf("read populated remote counts: %v", err)
	}
	if sameRestoreSeedCounts(current, baseline) {
		t.Fatal("unmapped remote application data was absent from the seed baseline")
	}
	populated, err = restoreSeedRemoteHasRows(ctx, remote, libSQLQueryDialect{})
	if err != nil || !populated {
		t.Fatalf("populated unmapped table populated=%t error=%v, want populated", populated, err)
	}
}

func TestCaptureRemoteRestoreSeedBaselineRejectsDataAddedDuringMigration(t *testing.T) {
	ctx := context.Background()
	remote := openRestoreSeedTestDatabase(t, filepath.Join(t.TempDir(), "remote.db"))
	defer func() { _ = remote.Close() }()
	for _, statement := range []string{
		`CREATE TABLE schema_migrations (name TEXT PRIMARY KEY, applied_at TEXT NOT NULL)`,
		`INSERT INTO schema_migrations(name,applied_at) VALUES('initial','now')`,
		`CREATE TABLE server_roles (id INTEGER PRIMARY KEY, name TEXT NOT NULL, builtin INTEGER NOT NULL)`,
		`CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT NOT NULL)`,
		`CREATE TABLE app_secrets (name TEXT PRIMARY KEY, value TEXT NOT NULL)`,
		`INSERT INTO app_secrets(name,value) VALUES('installation_secret','existing')`,
	} {
		if _, err := remote.ExecContext(ctx, statement); err != nil {
			t.Fatal(err)
		}
	}
	for _, role := range builtInUserRoles {
		if _, err := remote.ExecContext(ctx, `INSERT INTO server_roles(id,name,builtin) VALUES(?,?,1)`, role.ID, role.Name); err != nil {
			t.Fatal(err)
		}
	}
	populated, err := restoreSeedRemoteHasApplicationRows(ctx, remote, libSQLQueryDialect{})
	if err != nil {
		t.Fatalf("inspect remote with migration-owned rows: %v", err)
	}
	if populated {
		t.Fatal("migration bookkeeping, built-in roles, or app_secrets counted as application data")
	}
	store := &SQLiteStore{
		db:                        &instrumentedDB{DB: remote, dialect: libSQLQueryDialect{}},
		dialect:                   libSQLQueryDialect{},
		remoteRestoreSeedEligible: true,
	}
	if err := store.captureRemoteRestoreSeedBaseline(); err != nil {
		t.Fatalf("capture baseline with migration-owned rows: %v", err)
	}
	if !store.remoteRestoreSeedEligible {
		t.Fatal("migration bookkeeping, built-in roles, or app_secrets disabled restore seeding")
	}
	if _, err := remote.ExecContext(ctx, `INSERT INTO users(id,username) VALUES(1,'concurrent-user')`); err != nil {
		t.Fatal(err)
	}
	store.remoteRestoreSeedEligible = true
	if err := store.captureRemoteRestoreSeedBaseline(); err != nil {
		t.Fatalf("verify baseline after concurrent application insert: %v", err)
	}
	if store.remoteRestoreSeedEligible {
		t.Fatal("restore seeding remained eligible after an application row appeared during migration")
	}
}

func TestRestoreSeedDoesNotTreatCustomRolesAsMigrationRows(t *testing.T) {
	ctx := context.Background()
	remote := openRestoreSeedTestDatabase(t, filepath.Join(t.TempDir(), "remote.db"))
	defer func() { _ = remote.Close() }()
	if _, err := remote.ExecContext(ctx, `CREATE TABLE server_roles (id INTEGER PRIMARY KEY, name TEXT NOT NULL, builtin INTEGER NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	for index, name := range []string{"custom-a", "custom-b", "custom-c"} {
		if _, err := remote.ExecContext(ctx, `INSERT INTO server_roles(id,name,builtin) VALUES(?,?,0)`, index+1, name); err != nil {
			t.Fatal(err)
		}
	}
	populated, err := restoreSeedRemoteHasApplicationRows(ctx, remote, libSQLQueryDialect{})
	if err != nil {
		t.Fatalf("inspect remote custom roles: %v", err)
	}
	if !populated {
		t.Fatal("three custom role rows were treated as migration-owned built-in roles")
	}
}

func openRestoreSeedTestDatabase(t *testing.T, path string) *sql.DB {
	t.Helper()
	database, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatalf("open test database: %v", err)
	}
	if err := database.Ping(); err != nil {
		_ = database.Close()
		t.Fatalf("ping test database: %v", err)
	}
	return database
}
