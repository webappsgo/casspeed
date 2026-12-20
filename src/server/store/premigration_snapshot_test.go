package store

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func newPremigrationTestStore(t *testing.T, dialect queryDialect) *SQLiteStore {
	t.Helper()
	directory := t.TempDir()
	databasePath := filepath.Join(directory, "users.db")
	database, err := sql.Open("sqlite", databasePath)
	if err != nil {
		t.Fatal(err)
	}
	database.SetMaxOpenConns(1)
	if _, err := database.Exec(`CREATE TABLE users(id INTEGER PRIMARY KEY, name TEXT NOT NULL); INSERT INTO users(id,name) VALUES(1,'before')`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	return &SQLiteStore{
		db:                    &instrumentedDB{DB: database, dialect: dialect},
		dialect:               dialect,
		databasePath:          databasePath,
		premigrationBackupDir: filepath.Join(directory, "backups"),
	}
}

func TestSQLiteSchemaTablesColumnsAndIndexesRunInPhases(t *testing.T) {
	database, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = database.Close() }()
	storeDB := &instrumentedDB{DB: database}
	schema := `CREATE TABLE IF NOT EXISTS sample(id INTEGER PRIMARY KEY); CREATE INDEX IF NOT EXISTS idx_sample_new ON sample(new_column)`
	if err := executeSQLiteSchemaTables(storeDB, schema, nil); err != nil {
		t.Fatalf("phase 1 tables: %v", err)
	}
	if _, err := database.Exec(`ALTER TABLE sample ADD COLUMN new_column TEXT NOT NULL DEFAULT ''`); err != nil {
		t.Fatalf("phase 2 columns: %v", err)
	}
	if err := executeSQLiteSchemaIndexes(storeDB, schema, nil); err != nil {
		t.Fatalf("phase 4 indexes after phase 2 and 3: %v", err)
	}
	var found int
	if err := database.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name='idx_sample_new'`).Scan(&found); err != nil {
		t.Fatal(err)
	}
	if found != 1 {
		t.Fatalf("schema index count = %d, want 1", found)
	}
}

func TestSQLiteGlobalColumnPhaseRepairsSeveralPreviousShapes(t *testing.T) {
	database, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = database.Close() }()
	if _, err := database.Exec(`
CREATE TABLE users(id INTEGER PRIMARY KEY, username TEXT, email TEXT, password_hash TEXT);
CREATE TABLE speed_tests(id TEXT PRIMARY KEY);
CREATE TABLE user_preferences(id INTEGER PRIMARY KEY, user_id INTEGER);
CREATE TABLE passkeys(id TEXT PRIMARY KEY, created_at TIMESTAMP, active INTEGER);
CREATE TABLE email_verifications(token_hash TEXT PRIMARY KEY, user_id INTEGER, expires_at TIMESTAMP, created_at TIMESTAMP);
CREATE TABLE app_secrets(id TEXT PRIMARY KEY, secret_enc BLOB);`); err != nil {
		t.Fatal(err)
	}
	store := &SQLiteStore{db: &instrumentedDB{DB: database}}
	if err := store.addSQLiteCanonicalColumns(); err != nil {
		t.Fatalf("phase 2 on previous schema shapes: %v", err)
	}
	if err := store.addSQLiteCanonicalColumns(); err != nil {
		t.Fatalf("repeat phase 2: %v", err)
	}
	for _, want := range []struct{ table, column string }{
		{"users", "role_id"}, {"users", "avatar_type"}, {"users", "saml_name_id"}, {"speed_tests", "owner_token_hash"},
		{"user_preferences", "notification_email_json"}, {"passkeys", "pending_expires_at"},
		{"email_verifications", "user_type"}, {"email_verifications", "pending_email"}, {"app_secrets", "version"},
	} {
		var count int
		query := `SELECT COUNT(*) FROM pragma_table_info(?) WHERE name=?`
		if err := database.QueryRow(query, want.table, want.column).Scan(&count); err != nil {
			t.Fatalf("inspect %s.%s: %v", want.table, want.column, err)
		}
		if count != 1 {
			t.Errorf("phase 2 omitted %s.%s", want.table, want.column)
		}
	}
}

func TestPremigrationSQLiteSnapshotIsPrivateAndVerified(t *testing.T) {
	store := newPremigrationTestStore(t, nil)
	if err := store.snapshotTableBeforeRebuild("users"); err != nil {
		t.Fatalf("take verified snapshot: %v", err)
	}
	entries, err := os.ReadDir(filepath.Join(store.premigrationBackupDir, "premigration"))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("snapshot count = %d, want 1", len(entries))
	}
	info, err := entries[0].Info()
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("snapshot mode = %04o, want 0600", info.Mode().Perm())
	}
	if err := verifySQLiteSnapshot(filepath.Join(store.premigrationBackupDir, "premigration", entries[0].Name()), "users", 1); err != nil {
		t.Fatalf("verify snapshot contents: %v", err)
	}
}

func TestPremigrationSnapshotFailureStopsWithoutChangingSource(t *testing.T) {
	store := newPremigrationTestStore(t, nil)
	if err := os.WriteFile(store.premigrationBackupDir, []byte("not a directory"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := store.snapshotTableBeforeRebuild("users"); err == nil {
		t.Fatal("snapshot succeeded with an unusable backup directory")
	}
	var name string
	if err := store.db.QueryRowContext(context.Background(), `SELECT name FROM users WHERE id=1`).Scan(&name); err != nil {
		t.Fatalf("source table changed after snapshot failure: %v", err)
	}
	if name != "before" {
		t.Fatalf("source row = %q, want before", name)
	}
}

func TestRebuildStopsWhenPremigrationSnapshotFails(t *testing.T) {
	directory := t.TempDir()
	database, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = database.Close() }()
	if _, err := database.Exec(`CREATE TABLE users(id TEXT PRIMARY KEY, username TEXT NOT NULL); INSERT INTO users(id,username) VALUES('opaque-id','legacy')`); err != nil {
		t.Fatal(err)
	}
	backupPath := filepath.Join(directory, "backup-target")
	if err := os.WriteFile(backupPath, []byte("not a directory"), 0600); err != nil {
		t.Fatal(err)
	}
	store := &SQLiteStore{
		db:                    &instrumentedDB{DB: database},
		databasePath:          filepath.Join(directory, "users.db"),
		premigrationBackupDir: backupPath,
	}
	if err := store.migrateUserPrimaryKey(); err == nil {
		t.Fatal("user primary-key rebuild continued after snapshot failure")
	}
	var idType string
	if err := database.QueryRow(`SELECT type FROM pragma_table_info('users') WHERE name='id'`).Scan(&idType); err != nil {
		t.Fatal(err)
	}
	if idType != "TEXT" {
		t.Fatalf("user key type after blocked rebuild = %q, want TEXT", idType)
	}
	var username string
	if err := database.QueryRow(`SELECT username FROM users WHERE id='opaque-id'`).Scan(&username); err != nil || username != "legacy" {
		t.Fatalf("source user after blocked rebuild = %q, err=%v", username, err)
	}
}

func TestPremigrationLibSQLSnapshotHasUniqueTimestampedTable(t *testing.T) {
	store := newPremigrationTestStore(t, libSQLQueryDialect{})
	for range 2 {
		if err := store.snapshotTableBeforeRebuild("users"); err != nil {
			t.Fatalf("take libSQL-style snapshot: %v", err)
		}
	}
	rows, err := store.db.QueryContext(context.Background(), `SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'users_premigration_%' ORDER BY name`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var names []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatal(err)
		}
		names = append(names, name)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if len(names) != 2 || names[0] == names[1] {
		t.Fatalf("libSQL snapshot tables = %v, want two unique tables", names)
	}
	for _, name := range names {
		if !premigrationLibSQLName.MatchString(name) {
			t.Errorf("libSQL snapshot name %q does not have the required UTC stamp", name)
		}
		count, err := tableRowCount(store.db, name)
		if err != nil || count != 1 {
			t.Errorf("snapshot %q has %d rows, err=%v; want one row", name, count, err)
		}
	}
}

func TestPremigrationCleanupRemovesOnlyExpiredMatchingSnapshots(t *testing.T) {
	store := newPremigrationTestStore(t, nil)
	directory := filepath.Join(store.premigrationBackupDir, "premigration")
	if err := os.MkdirAll(directory, 0700); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, time.December, 20, 12, 0, 0, 0, time.UTC)
	oldName := "users.db." + now.Add(-8*24*time.Hour).Format("20060102T150405.000000000Z") + ".db"
	newName := "users.db." + now.Add(-time.Hour).Format("20060102T150405.000000000Z") + ".db"
	otherName := "other.db." + now.Add(-9*24*time.Hour).Format("20060102T150405.000000000Z") + ".db"
	for _, name := range []string{oldName, newName, otherName, "users.db.not-a-timestamp.db"} {
		if err := os.WriteFile(filepath.Join(directory, name), []byte("snapshot"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.CleanupPremigrationSnapshots(context.Background(), now); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{oldName, newName, otherName, "users.db.not-a-timestamp.db"} {
		_, err := os.Stat(filepath.Join(directory, name))
		removed := os.IsNotExist(err)
		if (name == oldName) != removed {
			t.Errorf("snapshot %q removed=%t, want %t (stat err=%v)", name, removed, name == oldName, err)
		}
	}
}

func TestPremigrationLibSQLCleanupDropsOnlyOldNamedSnapshots(t *testing.T) {
	store := newPremigrationTestStore(t, libSQLQueryDialect{})
	old := "users_premigration_20261211T000000Z"
	new := "users_premigration_20261220T110000Z"
	lookalike := "users_premigration_20261211T000000Z_extra"
	for _, name := range []string{old, new, lookalike, "unrelated_20261211T000000Z"} {
		if _, err := store.db.ExecContext(context.Background(), `CREATE TABLE "`+name+`"(id INTEGER)`); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.CleanupPremigrationSnapshots(context.Background(), time.Date(2026, time.December, 20, 12, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{old, new, lookalike, "unrelated_20261211T000000Z"} {
		var found int
		if err := store.db.QueryRowContext(context.Background(), `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?`, name).Scan(&found); err != nil {
			t.Fatal(err)
		}
		if (name == old) != (found == 0) {
			t.Errorf("table %q remains=%t, want %t", name, found == 1, name != old)
		}
	}
}

func TestPremigrationSnapshotTableNameRejectsSQL(t *testing.T) {
	store := newPremigrationTestStore(t, nil)
	if err := store.snapshotTableBeforeRebuild(`users"; DROP TABLE users;--`); err == nil || !strings.Contains(err.Error(), "invalid") {
		t.Fatalf("unsafe table name error = %v", err)
	}
}
