package store

import (
	"database/sql"
	"path/filepath"
	"testing"
)

func TestSchedulerSchemaUpgradeAddsColumnsBeforeIndexes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.db")
	database, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	database.SetMaxOpenConns(1)
	for _, statement := range []string{
		`CREATE TABLE audit_log(id INTEGER PRIMARY KEY,timestamp INTEGER,category TEXT,action TEXT)`,
		`INSERT INTO audit_log(id,timestamp,category,action) VALUES(1,10,'legacy','started')`,
		`CREATE TABLE backups(id INTEGER PRIMARY KEY,filename TEXT,filepath TEXT,size_bytes INTEGER,created_at INTEGER)`,
		`CREATE TABLE scheduler_tasks(task_id TEXT PRIMARY KEY,task_name TEXT,enabled INTEGER,schedule TEXT)`,
		`CREATE TABLE scheduler_history(id INTEGER PRIMARY KEY,task_id TEXT,ran_at INTEGER,status TEXT)`,
	} {
		if _, err := database.Exec(statement); err != nil {
			_ = database.Close()
			t.Fatalf("prepare previous-release scheduler schema: %v", err)
		}
	}
	if err := database.Close(); err != nil {
		t.Fatal(err)
	}
	state, err := NewSchedulerSQLiteStore(path)
	if err != nil {
		t.Fatalf("upgrade previous-release scheduler schema: %v", err)
	}
	t.Cleanup(func() { _ = state.Close() })
	if err := state.migrate(); err != nil {
		t.Fatalf("rerun scheduler migration: %v", err)
	}
	for _, indexName := range []string{"idx_audit_actor", "idx_backups_created", "idx_scheduler_tasks_id", "idx_scheduler_history_started", "idx_webhook_outbox_due"} {
		var found int
		if err := state.db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name=?`, indexName).Scan(&found); err != nil || found != 1 {
			t.Errorf("scheduler migration index %s count = %d, err=%v", indexName, found, err)
		}
	}
	var actorType, actorID string
	if err := state.db.QueryRow(`SELECT category,action FROM audit_log WHERE id=1`).Scan(&actorType, &actorID); err != nil {
		t.Fatalf("read preserved audit row after migration: %v", err)
	}
	if actorType != "legacy" || actorID != "started" {
		t.Fatalf("audit row changed across schema upgrade: %q/%q", actorType, actorID)
	}
}

func TestSchedulerDialectSchemaMigrationUsesSharedWriteHelper(t *testing.T) {
	state, err := NewSchedulerSQLiteStore(filepath.Join(t.TempDir(), "server.db"))
	if err != nil {
		t.Fatalf("open scheduler store: %v", err)
	}
	t.Cleanup(func() { _ = state.Close() })

	state.db.dialect = sqliteQueryDialect{}
	if err := state.migrate(); err != nil {
		t.Fatalf("run dialect-backed scheduler migration: %v", err)
	}
	var found int
	if err := state.db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='scheduler_tasks'`).Scan(&found); err != nil {
		t.Fatalf("check scheduler schema after migration: %v", err)
	}
	if found != 1 {
		t.Fatalf("scheduler_tasks table count = %d, want 1", found)
	}
}
