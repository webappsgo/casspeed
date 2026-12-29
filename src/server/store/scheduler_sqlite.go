package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/casapps/casspeed/src/config"
	"github.com/casapps/casspeed/src/scheduler"
	"github.com/google/uuid"
)

// SchedulerSQLiteStore persists scheduler state in server.db.
type SchedulerSQLiteStore struct {
	db       *instrumentedDB
	ownedDB  bool
	readOnly bool
}

// NewSchedulerSQLiteStore opens server.db and applies its additive schema migration.
func NewSchedulerSQLiteStore(path string) (*SchedulerSQLiteStore, error) {
	handles, err := openSQLiteHandles(path, 8)
	if err != nil {
		return nil, fmt.Errorf("opening scheduler database: %w", err)
	}
	store := &SchedulerSQLiteStore{db: &instrumentedDB{DB: handles.write, readDB: handles.read}, ownedDB: true}
	if err := store.migrate(); err != nil {
		_ = store.Close()
		return nil, fmt.Errorf("migrating scheduler database: %w", err)
	}
	return store, nil
}

// NewSchedulerSQLiteStoreFromSQLiteStore shares the server database connection pool.
func NewSchedulerSQLiteStoreFromSQLiteStore(database *SQLiteStore) (*SchedulerSQLiteStore, error) {
	if database == nil || database.server() == nil || database.server().DB == nil {
		return nil, errors.New("SQLite server database is unavailable")
	}
	store := &SchedulerSQLiteStore{db: database.server()}
	if err := store.migrate(); err != nil {
		return nil, fmt.Errorf("migrating shared scheduler database: %w", err)
	}
	return store, nil
}

// NewPostgresSchedulerStore opens the PostgreSQL scheduler database and applies its schema.
func NewPostgresSchedulerStore(dsn string) (*SchedulerSQLiteStore, error) {
	database, err := openPostgresDB(dsn)
	if err != nil {
		return nil, err
	}
	store := &SchedulerSQLiteStore{db: database, ownedDB: true}
	if err := store.migrate(); err != nil {
		return nil, errors.Join(fmt.Errorf("migrating PostgreSQL scheduler database: %w", err), database.Close())
	}
	return store, nil
}

// NewPostgresSchedulerStoreFromConfig opens the configured remote scheduler database.
func NewPostgresSchedulerStoreFromConfig(database config.Database) (*SchedulerSQLiteStore, error) {
	dsn, err := PostgresDSNFromConfig(database)
	if err != nil {
		return nil, err
	}
	return NewPostgresSchedulerStore(dsn)
}

// NewMySQLSchedulerStoreFromMySQLStore shares the remote MySQL database pool.
func NewMySQLSchedulerStoreFromMySQLStore(database *MySQLStore) (*SchedulerSQLiteStore, error) {
	if database == nil || database.server() == nil || database.server().DB == nil {
		return nil, errors.New("MySQL server database is unavailable")
	}
	store := &SchedulerSQLiteStore{db: database.server()}
	if err := store.migrate(); err != nil {
		return nil, fmt.Errorf("migrating shared MySQL scheduler database: %w", err)
	}
	return store, nil
}

// NewMSSQLSchedulerStoreFromMSSQLStore shares the remote SQL Server pool.
func NewMSSQLSchedulerStoreFromMSSQLStore(database *MSSQLStore) (*SchedulerSQLiteStore, error) {
	if database == nil || database.server() == nil || database.server().DB == nil {
		return nil, errors.New("SQL Server database is unavailable")
	}
	store := &SchedulerSQLiteStore{db: database.server()}
	if err := store.migrate(); err != nil {
		return nil, fmt.Errorf("migrating shared SQL Server scheduler database: %w", err)
	}
	return store, nil
}

// NewLibSQLSchedulerStoreFromLibSQLStore shares the remote libSQL database pool.
func NewLibSQLSchedulerStoreFromLibSQLStore(database *LibSQLStore) (*SchedulerSQLiteStore, error) {
	if database == nil || database.server() == nil || database.server().DB == nil {
		return nil, errors.New("libSQL server database is unavailable")
	}
	store := &SchedulerSQLiteStore{db: database.server()}
	if err := store.migrate(); err != nil {
		return nil, fmt.Errorf("migrating shared libSQL scheduler database: %w", err)
	}
	return store, nil
}

// OpenSchedulerSQLiteStoreReadOnly opens an existing scheduler database without running migrations.
func OpenSchedulerSQLiteStoreReadOnly(path string) (*SchedulerSQLiteStore, error) {
	if _, err := os.Stat(path); err != nil {
		return nil, fmt.Errorf("checking scheduler database: %w", err)
	}
	db, err := openSQLiteReadHandle(path, 8)
	if err != nil {
		return nil, fmt.Errorf("opening scheduler database read-only: %w", err)
	}
	return &SchedulerSQLiteStore{db: &instrumentedDB{DB: db, readDB: db}, ownedDB: true, readOnly: true}, nil
}

// Close releases the scheduler database connection.
func (s *SchedulerSQLiteStore) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	if !s.ownedDB {
		return nil
	}
	if s.db.dialect != nil {
		return s.db.Close()
	}
	if s.readOnly {
		return s.db.Close()
	}
	return closeSQLiteDatabase(s.db)
}

// Ping verifies that the scheduler database is available within the caller's deadline.
func (s *SchedulerSQLiteStore) Ping(ctx context.Context) error {
	if s == nil || s.db == nil {
		return fmt.Errorf("scheduler database is unavailable")
	}
	return s.db.PingContext(ctx)
}

// ProbeWrite verifies that the scheduler database accepts and commits a write.
func (s *SchedulerSQLiteStore) ProbeWrite(ctx context.Context) error {
	if s == nil || s.db == nil {
		return fmt.Errorf("scheduler database is unavailable")
	}
	return writeStoreTransaction(ctx, s.db, func(tx sqlTransaction) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO maintenance_probe(id,nonce) VALUES(1,?) ON CONFLICT(id) DO UPDATE SET nonce=excluded.nonce`, time.Now().UTC().Format(time.RFC3339Nano))
		return err
	})
}

func (s *SchedulerSQLiteStore) migrate() error {
	if s.db.dialect == nil {
		return s.migrateSQLite()
	}
	return writeStoreTransactionWithTimeout(context.Background(), s.db, 5*time.Minute, func(tx sqlTransaction) error {
		if s.db.isPostgres() {
			if err := migratePostgresTableNames(tx); err != nil {
				return err
			}
		}
		statements := []string{
			`CREATE TABLE IF NOT EXISTS app_secrets (
			name TEXT PRIMARY KEY,
			value TEXT NOT NULL,
			version INTEGER NOT NULL DEFAULT 1,
			updated_at TEXT NOT NULL
		)`,
			`CREATE TABLE IF NOT EXISTS maintenance_probe (
			id INTEGER PRIMARY KEY CHECK (id = 1),
			nonce TEXT NOT NULL
		)`,
			`CREATE TABLE IF NOT EXISTS audit_log (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			timestamp INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
			level TEXT NOT NULL DEFAULT 'info',
			category TEXT NOT NULL,
			action TEXT NOT NULL,
			actor_type TEXT,
			actor_id TEXT,
			actor_ip TEXT,
			target_type TEXT,
			target_id TEXT,
			details TEXT,
			success INTEGER NOT NULL DEFAULT 1
		)`,
			`CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_log(timestamp)`,
			`CREATE INDEX IF NOT EXISTS idx_audit_category ON audit_log(category)`,
			`CREATE INDEX IF NOT EXISTS idx_audit_actor ON audit_log(actor_type, actor_id)`,
			`CREATE TABLE IF NOT EXISTS backups (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			filename TEXT NOT NULL UNIQUE,
			filepath TEXT NOT NULL,
			size_bytes INTEGER NOT NULL,
			type TEXT NOT NULL DEFAULT 'auto',
			created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
			checksum TEXT,
			notes TEXT
		)`,
			`CREATE INDEX IF NOT EXISTS idx_backups_created ON backups(created_at)`,
			`CREATE TABLE IF NOT EXISTS scheduler_tasks (
			id TEXT PRIMARY KEY,
			name TEXT NOT NULL,
			task_type TEXT NOT NULL DEFAULT 'global',
			enabled INTEGER NOT NULL DEFAULT 1,
			schedule TEXT NOT NULL,
			last_run INTEGER,
			next_run INTEGER,
			last_status TEXT,
			last_error TEXT,
			run_count INTEGER NOT NULL DEFAULT 0,
			fail_count INTEGER NOT NULL DEFAULT 0,
			retry_on_fail INTEGER NOT NULL DEFAULT 0,
			retry_delay TEXT NOT NULL DEFAULT '',
			locked_by TEXT,
			locked_at INTEGER
		)`,
			`CREATE TABLE IF NOT EXISTS scheduler_history (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			task_id TEXT NOT NULL,
			started_at INTEGER NOT NULL,
			finished_at INTEGER,
			status TEXT NOT NULL,
			error TEXT,
			duration_ms INTEGER
		)`,
			`CREATE TABLE IF NOT EXISTS update_check_state (
			id TEXT PRIMARY KEY,
			channel TEXT NOT NULL,
			current_version TEXT NOT NULL,
			latest_version TEXT NOT NULL,
			available INTEGER NOT NULL,
			checked_at INTEGER NOT NULL,
			notified_version TEXT NOT NULL DEFAULT ''
		)`,
			`CREATE TABLE IF NOT EXISTS ssl_certificate_reminders (
			certificate_fingerprint TEXT NOT NULL,
			rung_days INTEGER NOT NULL CHECK (rung_days IN (30,14,7,3,1)),
			notified_at INTEGER NOT NULL,
			PRIMARY KEY (certificate_fingerprint, rung_days)
		)`,
			`CREATE TABLE IF NOT EXISTS webhook_outbox (
			id TEXT PRIMARY KEY,
			role TEXT NOT NULL CHECK (role IN ('admin','security','abuse','general')),
			transport TEXT NOT NULL,
			event TEXT NOT NULL,
			payload TEXT NOT NULL,
			attempts INTEGER NOT NULL DEFAULT 0,
			next_attempt INTEGER NOT NULL,
			status TEXT NOT NULL CHECK (status IN ('pending','delivered','failed')),
			last_error TEXT NOT NULL DEFAULT '',
			created_at INTEGER NOT NULL,
			updated_at INTEGER NOT NULL,
			locked_until INTEGER
		)`,
		}
		if _, mssql := s.db.dialect.(mssqlQueryDialect); mssql {
			if err := migrateMSSQLScheduler(tx, statements); err != nil {
				return err
			}
			return nil
		}
		if _, mysql := s.db.dialect.(mysqlQueryDialect); mysql {
			if err := migrateMySQLScheduler(tx, statements); err != nil {
				return err
			}
			return nil
		}
		for _, statement := range statements {
			if _, err := tx.Exec(statement); err != nil {
				return fmt.Errorf("creating scheduler table: %w", err)
			}
		}
		if s.db.isPostgres() {
			if err := migratePostgresScheduler(tx); err != nil {
				return err
			}
			return nil
		}
		for _, rename := range []struct {
			table string
			old   string
			new   string
		}{
			{table: "scheduler_tasks", old: "task_id", new: "id"},
			{table: "scheduler_tasks", old: "task_name", new: "name"},
			{table: "scheduler_history", old: "ran_at", new: "started_at"},
		} {
			if err := renameSchedulerColumn(tx, rename.table, rename.old, rename.new); err != nil {
				return err
			}
		}
		for _, column := range []struct {
			table string
			name  string
			type_ string
		}{
			{"scheduler_tasks", "id", "TEXT"},
			{"scheduler_tasks", "name", "TEXT NOT NULL DEFAULT ''"},
			{"scheduler_tasks", "task_type", "TEXT NOT NULL DEFAULT 'global'"},
			{"scheduler_tasks", "enabled", "INTEGER NOT NULL DEFAULT 1"},
			{"scheduler_tasks", "schedule", "TEXT NOT NULL DEFAULT ''"},
			{"scheduler_tasks", "last_run", "INTEGER"},
			{"scheduler_tasks", "next_run", "INTEGER"},
			{"scheduler_tasks", "last_status", "TEXT"},
			{"scheduler_tasks", "last_error", "TEXT"},
			{"scheduler_tasks", "run_count", "INTEGER NOT NULL DEFAULT 0"},
			{"scheduler_tasks", "fail_count", "INTEGER NOT NULL DEFAULT 0"},
			{"scheduler_tasks", "retry_on_fail", "INTEGER NOT NULL DEFAULT 0"},
			{"scheduler_tasks", "retry_delay", "TEXT NOT NULL DEFAULT ''"},
			{"scheduler_tasks", "locked_by", "TEXT"},
			{"scheduler_tasks", "locked_at", "INTEGER"},
			{"scheduler_history", "id", "INTEGER"},
			{"scheduler_history", "task_id", "TEXT NOT NULL DEFAULT ''"},
			{"scheduler_history", "started_at", "INTEGER NOT NULL DEFAULT 0"},
			{"scheduler_history", "finished_at", "INTEGER"},
			{"scheduler_history", "status", "TEXT NOT NULL DEFAULT 'interrupted'"},
			{"scheduler_history", "error", "TEXT"},
			{"scheduler_history", "duration_ms", "INTEGER"},
		} {
			if err := ensureSchedulerColumn(tx, column.table, column.name, column.type_); err != nil {
				return err
			}
		}
		for _, statement := range []string{
			`CREATE UNIQUE INDEX IF NOT EXISTS idx_scheduler_tasks_id ON scheduler_tasks(id)`,
			`CREATE INDEX IF NOT EXISTS idx_scheduler_history_task ON scheduler_history(task_id)`,
			`CREATE INDEX IF NOT EXISTS idx_scheduler_history_started ON scheduler_history(started_at)`,
		} {
			if _, err := tx.Exec(statement); err != nil {
				return fmt.Errorf("creating scheduler index: %w", err)
			}
		}
		return nil
	})
}

func (s *SchedulerSQLiteStore) migrateSQLite() error {
	statements := []string{
		`CREATE TABLE IF NOT EXISTS app_secrets (name TEXT PRIMARY KEY,value TEXT NOT NULL,version INTEGER NOT NULL DEFAULT 1,updated_at TEXT NOT NULL)`,
		`CREATE TABLE IF NOT EXISTS maintenance_probe (id INTEGER PRIMARY KEY CHECK (id = 1),nonce TEXT NOT NULL)`,
		`CREATE TABLE IF NOT EXISTS audit_log (id INTEGER PRIMARY KEY AUTOINCREMENT,timestamp INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),level TEXT NOT NULL DEFAULT 'info',category TEXT NOT NULL,action TEXT NOT NULL,actor_type TEXT,actor_id TEXT,actor_ip TEXT,target_type TEXT,target_id TEXT,details TEXT,success INTEGER NOT NULL DEFAULT 1)`,
		`CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_log(timestamp)`,
		`CREATE INDEX IF NOT EXISTS idx_audit_category ON audit_log(category)`,
		`CREATE INDEX IF NOT EXISTS idx_audit_actor ON audit_log(actor_type, actor_id)`,
		`CREATE TABLE IF NOT EXISTS backups (id INTEGER PRIMARY KEY AUTOINCREMENT,filename TEXT NOT NULL UNIQUE,filepath TEXT NOT NULL,size_bytes INTEGER NOT NULL,type TEXT NOT NULL DEFAULT 'auto',created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),checksum TEXT,notes TEXT)`,
		`CREATE INDEX IF NOT EXISTS idx_backups_created ON backups(created_at)`,
		`CREATE TABLE IF NOT EXISTS scheduler_tasks (id TEXT PRIMARY KEY,name TEXT NOT NULL,task_type TEXT NOT NULL DEFAULT 'global',enabled INTEGER NOT NULL DEFAULT 1,schedule TEXT NOT NULL,last_run INTEGER,next_run INTEGER,last_status TEXT,last_error TEXT,run_count INTEGER NOT NULL DEFAULT 0,fail_count INTEGER NOT NULL DEFAULT 0,retry_on_fail INTEGER NOT NULL DEFAULT 0,retry_delay TEXT NOT NULL DEFAULT '',locked_by TEXT,locked_at INTEGER)`,
		`CREATE TABLE IF NOT EXISTS scheduler_history (id INTEGER PRIMARY KEY AUTOINCREMENT,task_id TEXT NOT NULL,started_at INTEGER NOT NULL,finished_at INTEGER,status TEXT NOT NULL,error TEXT,duration_ms INTEGER)`,
		`CREATE TABLE IF NOT EXISTS update_check_state (id TEXT PRIMARY KEY,channel TEXT NOT NULL,current_version TEXT NOT NULL,latest_version TEXT NOT NULL,available INTEGER NOT NULL,checked_at INTEGER NOT NULL,notified_version TEXT NOT NULL DEFAULT '')`,
		`CREATE TABLE IF NOT EXISTS ssl_certificate_reminders (certificate_fingerprint TEXT NOT NULL,rung_days INTEGER NOT NULL CHECK (rung_days IN (30,14,7,3,1)),notified_at INTEGER NOT NULL,PRIMARY KEY (certificate_fingerprint, rung_days))`,
		`CREATE TABLE IF NOT EXISTS webhook_outbox (id TEXT PRIMARY KEY,role TEXT NOT NULL CHECK (role IN ('admin','security','abuse','general')),transport TEXT NOT NULL,event TEXT NOT NULL,payload TEXT NOT NULL,attempts INTEGER NOT NULL DEFAULT 0,next_attempt INTEGER NOT NULL,status TEXT NOT NULL CHECK (status IN ('pending','delivered','failed')),last_error TEXT NOT NULL DEFAULT '',created_at INTEGER NOT NULL,updated_at INTEGER NOT NULL,locked_until INTEGER)`,
	}
	if err := writeStoreTransactionWithTimeout(context.Background(), s.db, 5*time.Minute, func(tx sqlTransaction) error {
		for _, statement := range statements {
			if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(statement)), "CREATE INDEX") || strings.HasPrefix(strings.ToUpper(strings.TrimSpace(statement)), "CREATE UNIQUE INDEX") {
				continue
			}
			if _, err := tx.Exec(statement); err != nil {
				return fmt.Errorf("creating scheduler table: %w", err)
			}
		}
		for _, rename := range []struct{ table, old, current string }{
			{"scheduler_tasks", "task_id", "id"}, {"scheduler_tasks", "task_name", "name"}, {"scheduler_history", "ran_at", "started_at"},
		} {
			if err := renameSchedulerColumn(tx, rename.table, rename.old, rename.current); err != nil {
				return err
			}
		}
		for _, column := range []struct{ table, name, type_ string }{
			{"audit_log", "timestamp", "INTEGER NOT NULL DEFAULT 0"},
			{"audit_log", "level", "TEXT NOT NULL DEFAULT 'info'"},
			{"audit_log", "category", "TEXT NOT NULL DEFAULT ''"},
			{"audit_log", "action", "TEXT NOT NULL DEFAULT ''"},
			{"audit_log", "actor_type", "TEXT"},
			{"audit_log", "actor_id", "TEXT"},
			{"audit_log", "actor_ip", "TEXT"},
			{"audit_log", "target_type", "TEXT"},
			{"audit_log", "target_id", "TEXT"},
			{"audit_log", "details", "TEXT"},
			{"audit_log", "success", "INTEGER NOT NULL DEFAULT 1"},
			{"backups", "filename", "TEXT NOT NULL DEFAULT ''"},
			{"backups", "filepath", "TEXT NOT NULL DEFAULT ''"},
			{"backups", "size_bytes", "INTEGER NOT NULL DEFAULT 0"},
			{"backups", "type", "TEXT NOT NULL DEFAULT 'auto'"},
			{"backups", "created_at", "INTEGER NOT NULL DEFAULT 0"},
			{"backups", "checksum", "TEXT"},
			{"backups", "notes", "TEXT"},
			{"scheduler_tasks", "id", "TEXT"}, {"scheduler_tasks", "name", "TEXT NOT NULL DEFAULT ''"}, {"scheduler_tasks", "task_type", "TEXT NOT NULL DEFAULT 'global'"},
			{"scheduler_tasks", "enabled", "INTEGER NOT NULL DEFAULT 1"}, {"scheduler_tasks", "schedule", "TEXT NOT NULL DEFAULT ''"}, {"scheduler_tasks", "last_run", "INTEGER"}, {"scheduler_tasks", "next_run", "INTEGER"},
			{"scheduler_tasks", "last_status", "TEXT"}, {"scheduler_tasks", "last_error", "TEXT"}, {"scheduler_tasks", "run_count", "INTEGER NOT NULL DEFAULT 0"}, {"scheduler_tasks", "fail_count", "INTEGER NOT NULL DEFAULT 0"},
			{"scheduler_tasks", "retry_on_fail", "INTEGER NOT NULL DEFAULT 0"}, {"scheduler_tasks", "retry_delay", "TEXT NOT NULL DEFAULT ''"}, {"scheduler_tasks", "locked_by", "TEXT"}, {"scheduler_tasks", "locked_at", "INTEGER"},
			{"scheduler_history", "id", "INTEGER"}, {"scheduler_history", "task_id", "TEXT NOT NULL DEFAULT ''"}, {"scheduler_history", "started_at", "INTEGER NOT NULL DEFAULT 0"}, {"scheduler_history", "finished_at", "INTEGER"},
			{"scheduler_history", "status", "TEXT NOT NULL DEFAULT 'interrupted'"}, {"scheduler_history", "error", "TEXT"}, {"scheduler_history", "duration_ms", "INTEGER"},
			{"update_check_state", "notified_version", "TEXT NOT NULL DEFAULT ''"},
		} {
			if err := ensureSchedulerColumn(tx, column.table, column.name, column.type_); err != nil {
				return err
			}
		}
		for _, statement := range []string{
			`CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_log(timestamp)`,
			`CREATE INDEX IF NOT EXISTS idx_audit_category ON audit_log(category)`,
			`CREATE INDEX IF NOT EXISTS idx_audit_actor ON audit_log(actor_type, actor_id)`,
			`CREATE INDEX IF NOT EXISTS idx_backups_created ON backups(created_at)`,
			`CREATE UNIQUE INDEX IF NOT EXISTS idx_scheduler_tasks_id ON scheduler_tasks(id)`,
			`CREATE INDEX IF NOT EXISTS idx_scheduler_history_task ON scheduler_history(task_id)`,
			`CREATE INDEX IF NOT EXISTS idx_scheduler_history_started ON scheduler_history(started_at)`,
			`CREATE INDEX IF NOT EXISTS idx_webhook_outbox_due ON webhook_outbox(status,next_attempt,locked_until)`,
		} {
			if _, err := tx.Exec(statement); err != nil {
				return fmt.Errorf("creating scheduler index: %w", err)
			}
		}
		return nil
	}); err != nil {
		return err
	}
	return ensureSQLiteAppSecretsTextSchema(s.db)
}

// UpdateCheckState is the last successfully persisted release-channel check.
type UpdateCheckState struct {
	ID              string
	Channel         string
	CurrentVersion  string
	LatestVersion   string
	Available       bool
	CheckedAt       time.Time
	NotifiedVersion string
}

// SaveUpdateCheckState atomically replaces the singleton successful check.
func (s *SchedulerSQLiteStore) SaveUpdateCheckState(ctx context.Context, state UpdateCheckState) error {
	if state.ID != "server" || strings.TrimSpace(state.Channel) == "" || strings.TrimSpace(state.CurrentVersion) == "" || strings.TrimSpace(state.LatestVersion) == "" {
		return fmt.Errorf("update check state requires server id, channel, and versions")
	}
	if !state.Available && state.LatestVersion != state.CurrentVersion {
		return fmt.Errorf("a current update check must persist matching versions")
	}
	if state.Available && state.LatestVersion == state.CurrentVersion && state.Channel != "devel" {
		return fmt.Errorf("only the rolling devel channel may update without changing its version tag")
	}
	if state.CheckedAt.IsZero() {
		return fmt.Errorf("update check state requires a successful check time")
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO update_check_state(id,channel,current_version,latest_version,available,checked_at,notified_version)
		VALUES(?,?,?,?,?,?,'')
		ON CONFLICT(id) DO UPDATE SET channel=excluded.channel,current_version=excluded.current_version,latest_version=excluded.latest_version,available=excluded.available,checked_at=excluded.checked_at`,
		state.ID, state.Channel, state.CurrentVersion, state.LatestVersion, boolInt(state.Available), state.CheckedAt.UTC().Unix())
	if err != nil {
		return fmt.Errorf("saving successful update check: %w", err)
	}
	return nil
}

// GetUpdateCheckState returns the last successful release-channel check.
func (s *SchedulerSQLiteStore) GetUpdateCheckState(ctx context.Context) (*UpdateCheckState, error) {
	var state UpdateCheckState
	var available int
	var checkedAt int64
	err := s.db.QueryRowContext(ctx, `SELECT id,channel,current_version,latest_version,available,checked_at,notified_version FROM update_check_state WHERE id=?`, "server").Scan(
		&state.ID, &state.Channel, &state.CurrentVersion, &state.LatestVersion, &available, &checkedAt, &state.NotifiedVersion)
	if err != nil {
		return nil, err
	}
	state.Available = available != 0
	state.CheckedAt = time.Unix(checkedAt, 0).UTC()
	return &state, nil
}

func (s *SchedulerSQLiteStore) SetUpdateNotifiedVersion(ctx context.Context, version string) error {
	result, err := s.db.ExecContext(ctx, `UPDATE update_check_state SET notified_version=? WHERE id='server'`, version)
	if err != nil {
		return fmt.Errorf("persisting update notification state: %w", err)
	}
	if rows, err := result.RowsAffected(); err != nil {
		return err
	} else if rows != 1 {
		return sql.ErrNoRows
	}
	return nil
}

func renameSchedulerColumn(tx sqlTransaction, table, old, current string) error {
	columns, err := schedulerColumns(tx, table)
	if err != nil {
		return err
	}
	if columns[current] || !columns[old] {
		return nil
	}
	if _, err := tx.Exec(`ALTER TABLE ` + table + ` RENAME COLUMN ` + old + ` TO ` + current); err != nil {
		return fmt.Errorf("renaming %s.%s to %s: %w", table, old, current, err)
	}
	return nil
}

func ensureSchedulerColumn(tx sqlTransaction, table, name, definition string) error {
	columns, err := schedulerColumns(tx, table)
	if err != nil {
		return err
	}
	if columns[name] {
		return nil
	}
	if _, err := tx.Exec(`ALTER TABLE ` + table + ` ADD COLUMN ` + name + ` ` + definition); err != nil {
		return fmt.Errorf("adding scheduler column %s.%s: %w", table, name, err)
	}
	return nil
}

func schedulerColumns(tx sqlTransaction, table string) (map[string]bool, error) {
	rows, err := tx.Query(`PRAGMA table_info(` + table + `)`)
	if err != nil {
		return nil, fmt.Errorf("reading scheduler columns for %s: %w", table, err)
	}
	defer func() { _ = rows.Close() }()
	columns := make(map[string]bool)
	for rows.Next() {
		var cid int
		var name, columnType string
		var notNull, primaryKey int
		var defaultValue any
		if err := rows.Scan(&cid, &name, &columnType, &notNull, &defaultValue, &primaryKey); err != nil {
			return nil, fmt.Errorf("reading scheduler column for %s: %w", table, err)
		}
		columns[name] = true
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("reading scheduler columns for %s: %w", table, err)
	}
	return columns, nil
}

// LoadTasks recovers interrupted executions before returning persisted task state.
func (s *SchedulerSQLiteStore) LoadTasks(ctx context.Context) ([]scheduler.PersistedTask, error) {
	now := time.Now().UTC().Unix()
	if err := writeStoreTransaction(ctx, s.db, func(tx sqlTransaction) error {
		if _, err := tx.ExecContext(ctx, `UPDATE scheduler_history SET status = 'interrupted', finished_at = ?, error = COALESCE(error, 'process stopped during task execution'), duration_ms = MAX(0, (? - started_at) * 1000) WHERE status = 'running'`, now, now); err != nil {
			return fmt.Errorf("recovering interrupted scheduler runs: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE scheduler_tasks SET last_status = 'interrupted', last_error = COALESCE(last_error, 'process stopped during task execution'), locked_by = NULL, locked_at = NULL WHERE last_status = 'running' AND (locked_by IS NULL OR locked_at IS NULL)`); err != nil {
			return fmt.Errorf("recovering interrupted scheduler tasks: %w", err)
		}
		return nil
	}); err != nil {
		return nil, fmt.Errorf("recovering scheduler state: %w", err)
	}
	if err := deleteSQLiteRowsInBatches(ctx, s.db, "scheduler_history", `id IN (
		SELECT id FROM (
			SELECT id, ROW_NUMBER() OVER (PARTITION BY task_id ORDER BY started_at DESC, id DESC) AS run_rank
			FROM scheduler_history
		) WHERE run_rank > 100
	)`); err != nil {
		return nil, fmt.Errorf("pruning scheduler history during recovery: %w", err)
	}
	tasks := make([]scheduler.PersistedTask, 0)
	err := s.db.Read(ctx, func(query ReadQuerier) error {
		rows, err := query.QueryContext(ctx, `SELECT id, name, task_type, enabled, schedule, retry_on_fail, retry_delay, last_run, next_run, last_status, last_error, run_count, fail_count FROM scheduler_tasks ORDER BY id`)
		if err != nil {
			return fmt.Errorf("loading scheduler tasks: %w", err)
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var task scheduler.PersistedTask
			var enabled, retryOnFail int
			var retryDelay string
			var lastRun, nextRun sql.NullInt64
			var lastStatus, lastError sql.NullString
			if err := rows.Scan(&task.ID, &task.Name, &task.TaskType, &enabled, &task.Schedule, &retryOnFail, &retryDelay, &lastRun, &nextRun, &lastStatus, &lastError, &task.RunCount, &task.FailCount); err != nil {
				return fmt.Errorf("scanning scheduler task: %w", err)
			}
			task.Enabled = enabled != 0
			task.RetryOnFail = retryOnFail != 0
			if retryDelay != "" {
				parsedDelay, parseErr := time.ParseDuration(retryDelay)
				if parseErr == nil && parsedDelay >= 0 {
					task.RetryDelay = parsedDelay
				}
			}
			if lastRun.Valid {
				value := time.Unix(lastRun.Int64, 0).UTC()
				task.LastRun = &value
			}
			if nextRun.Valid {
				value := time.Unix(nextRun.Int64, 0).UTC()
				task.NextRun = &value
			}
			if lastStatus.Valid {
				task.LastStatus = lastStatus.String
			}
			if lastError.Valid {
				task.LastError = lastError.String
			}
			tasks = append(tasks, task)
		}
		if err := rows.Err(); err != nil {
			return fmt.Errorf("iterating scheduler tasks: %w", err)
		}
		if err := rows.Close(); err != nil {
			return fmt.Errorf("closing scheduler task rows: %w", err)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return tasks, nil
}

// SaveTask stores the current state of one scheduled task.
func (s *SchedulerSQLiteStore) SaveTask(ctx context.Context, task scheduler.PersistedTask) error {
	if task.TaskType == "" {
		task.TaskType = "global"
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO scheduler_tasks (id, name, task_type, enabled, schedule, retry_on_fail, retry_delay, last_run, next_run, last_status, last_error, run_count, fail_count, locked_by, locked_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL)
		ON CONFLICT(id) DO UPDATE SET name=excluded.name, task_type=excluded.task_type, enabled=excluded.enabled, schedule=excluded.schedule, retry_on_fail=excluded.retry_on_fail, retry_delay=excluded.retry_delay, last_run=excluded.last_run, next_run=excluded.next_run, last_status=excluded.last_status, last_error=excluded.last_error, run_count=excluded.run_count, fail_count=excluded.fail_count`,
		task.ID, task.Name, task.TaskType, boolInt(task.Enabled), task.Schedule, boolInt(task.RetryOnFail), task.RetryDelay.String(), unixTime(task.LastRun), unixTime(task.NextRun), nullString(task.LastStatus), nullString(task.LastError), task.RunCount, task.FailCount)
	if err != nil {
		return fmt.Errorf("saving scheduler task %s: %w", task.ID, err)
	}
	return nil
}

// DeleteTask removes persisted state when a task is unregistered.
func (s *SchedulerSQLiteStore) DeleteTask(ctx context.Context, taskID string) error {
	if _, err := s.db.ExecContext(ctx, `DELETE FROM scheduler_tasks WHERE id = ?`, taskID); err != nil {
		return fmt.Errorf("deleting scheduler task %s: %w", taskID, err)
	}
	return nil
}

func (s *SchedulerSQLiteStore) AcquireTaskLock(ctx context.Context, taskID, nodeID string, now time.Time, lease time.Duration) (bool, error) {
	if strings.TrimSpace(taskID) == "" || strings.TrimSpace(nodeID) == "" || lease <= 0 {
		return false, fmt.Errorf("task lock requires a task ID, node ID, and positive lease")
	}
	now = now.UTC()
	staleBefore := now.Add(-lease).Unix()
	acquired := false
	err := writeStoreTransaction(ctx, s.db, func(tx sqlTransaction) error {
		acquired = false
		result, err := tx.ExecContext(ctx, `UPDATE scheduler_tasks SET
		last_error=CASE WHEN last_status='running' THEN COALESCE(last_error,'previous task lock lease expired') ELSE last_error END,
		last_status=CASE WHEN last_status='running' THEN 'interrupted' ELSE last_status END,
		locked_by=?,locked_at=?
		WHERE id=? AND (locked_by IS NULL OR locked_at IS NULL OR locked_at<=?)`, nodeID, now.Unix(), taskID, staleBefore)
		if err != nil {
			return fmt.Errorf("acquiring task lock %s: %w", taskID, err)
		}
		changed, err := result.RowsAffected()
		if err != nil {
			return fmt.Errorf("checking task lock %s acquisition: %w", taskID, err)
		}
		acquired = changed != 0
		return nil
	})
	if err != nil {
		return false, fmt.Errorf("acquiring scheduler task lock %s: %w", taskID, err)
	}
	return acquired, nil
}

func (s *SchedulerSQLiteStore) ReleaseTaskLock(ctx context.Context, taskID, nodeID string) error {
	return writeStoreTransaction(ctx, s.db, func(tx sqlTransaction) error {
		result, err := tx.ExecContext(ctx, `UPDATE scheduler_tasks SET locked_by=NULL,locked_at=NULL WHERE id=? AND locked_by=?`, taskID, nodeID)
		if err != nil {
			return fmt.Errorf("releasing task lock %s: %w", taskID, err)
		}
		changed, err := result.RowsAffected()
		if err != nil {
			return fmt.Errorf("checking task lock %s release: %w", taskID, err)
		}
		if changed != 1 {
			return fmt.Errorf("task lock %s is no longer owned by node %s", taskID, nodeID)
		}
		return nil
	})
}

// BeginRun inserts an execution record with running status.
func (s *SchedulerSQLiteStore) BeginRun(ctx context.Context, taskID string, startedAt time.Time) (string, error) {
	startedAt = startedAt.UTC()
	if !s.db.isPostgres() && schedulerHistoryUsesTextID(s.db.DB) {
		id := uuid.NewString()
		_, err := s.db.ExecContext(ctx, `INSERT INTO scheduler_history (id, task_id, started_at, status) VALUES (?, ?, ?, 'running')`, id, taskID, startedAt.Unix())
		if err != nil {
			return "", fmt.Errorf("recording scheduler run for %s: %w", taskID, err)
		}
		return id, nil
	}
	result, err := s.db.ExecContext(ctx, `INSERT INTO scheduler_history (task_id, started_at, status) VALUES (?, ?, 'running')`, taskID, startedAt.Unix())
	if err != nil {
		return "", fmt.Errorf("recording scheduler run for %s: %w", taskID, err)
	}
	id, err := result.LastInsertId()
	if err != nil {
		return "", fmt.Errorf("reading scheduler run ID for %s: %w", taskID, err)
	}
	return fmt.Sprint(id), nil
}

// FinishRun records an execution result and enforces the 100-run history limit.
func (s *SchedulerSQLiteStore) FinishRun(ctx context.Context, id, status, errorMessage string, finishedAt time.Time, durationMS int64) error {
	if status != "success" && status != "failed" && status != "interrupted" && status != "skipped" {
		return fmt.Errorf("invalid scheduler run status %q", status)
	}
	if err := writeStoreTransaction(ctx, s.db, func(tx sqlTransaction) error {
		result, err := tx.ExecContext(ctx, `UPDATE scheduler_history SET finished_at = ?, status = ?, error = ?, duration_ms = ? WHERE CAST(id AS TEXT) = ?`, finishedAt.UTC().Unix(), status, nullString(errorMessage), durationMS, id)
		if err != nil {
			return fmt.Errorf("finishing scheduler run %s: %w", id, err)
		}
		updated, err := result.RowsAffected()
		if err != nil {
			return fmt.Errorf("checking scheduler run %s update: %w", id, err)
		}
		if updated != 1 {
			return fmt.Errorf("scheduler run %s not found", id)
		}
		return nil
	}); err != nil {
		return err
	}
	if err := deleteSQLiteRowsInBatches(ctx, s.db, "scheduler_history", `task_id = (SELECT task_id FROM scheduler_history WHERE CAST(id AS TEXT) = ?)
		AND id NOT IN (SELECT id FROM scheduler_history WHERE task_id = (SELECT task_id FROM scheduler_history WHERE CAST(id AS TEXT) = ?) ORDER BY started_at DESC, id DESC LIMIT 100)`, id, id); err != nil {
		return fmt.Errorf("pruning scheduler history for run %s: %w", id, err)
	}
	return nil
}

// ListHistory returns the newest executions for one task, capped at 100 rows.
func (s *SchedulerSQLiteStore) ListHistory(ctx context.Context, taskID string, limit int) ([]scheduler.RunRecord, error) {
	if limit < 1 || limit > 100 {
		limit = 100
	}
	rows, err := s.db.QueryContext(ctx, `SELECT CAST(id AS TEXT), task_id, started_at, finished_at, status, error, duration_ms FROM scheduler_history WHERE task_id = ? ORDER BY started_at DESC, id DESC LIMIT ?`, taskID, limit)
	if err != nil {
		return nil, fmt.Errorf("loading scheduler history for %s: %w", taskID, err)
	}
	defer func() { _ = rows.Close() }()
	records := make([]scheduler.RunRecord, 0)
	for rows.Next() {
		var record scheduler.RunRecord
		var startedAt int64
		var finishedAt, durationMS sql.NullInt64
		var errorMessage sql.NullString
		if err := rows.Scan(&record.ID, &record.TaskID, &startedAt, &finishedAt, &record.Status, &errorMessage, &durationMS); err != nil {
			return nil, fmt.Errorf("scanning scheduler history: %w", err)
		}
		record.StartedAt = time.Unix(startedAt, 0).UTC()
		if finishedAt.Valid {
			value := time.Unix(finishedAt.Int64, 0).UTC()
			record.FinishedAt = &value
		}
		if errorMessage.Valid {
			record.Error = errorMessage.String
		}
		if durationMS.Valid {
			record.DurationMS = durationMS.Int64
		}
		records = append(records, record)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterating scheduler history: %w", err)
	}
	return records, nil
}

func schedulerHistoryUsesTextID(db *sql.DB) bool {
	rows, err := db.Query(`PRAGMA table_info(scheduler_history)`)
	if err != nil {
		return false
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var cid, notNull, primaryKey int
		var name, columnType string
		var defaultValue any
		if err := rows.Scan(&cid, &name, &columnType, &notNull, &defaultValue, &primaryKey); err == nil && name == "id" {
			return !strings.Contains(strings.ToUpper(columnType), "INT")
		}
	}
	return false
}

func unixTime(value *time.Time) any {
	if value == nil || value.IsZero() {
		return nil
	}
	return value.UTC().Unix()
}

func nullString(value string) any {
	if strings.TrimSpace(value) == "" {
		return nil
	}
	return value
}

func boolInt(value bool) int {
	if value {
		return 1
	}
	return 0
}
