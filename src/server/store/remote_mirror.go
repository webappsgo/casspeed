package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// MirrorTable describes the standard-schema identity of a table mirrored from
// a remote primary. Columns and keys are explicit migration facts; no SQL
// parsing is used to infer them at runtime.
type MirrorTable struct {
	Name             string
	PrimaryKey       []string
	UpdatedAt        string
	SensitiveColumns []string
}

// RemoteMirrorTables is the canonical mirror allowlist. Rate-limit counters
// are intentionally omitted because they are process-local state.
var RemoteMirrorTables = []MirrorTable{
	{Name: "server_roles", PrimaryKey: []string{"id"}, UpdatedAt: "updated_at"},
	{Name: "users", PrimaryKey: []string{"id"}, UpdatedAt: "updated_at", SensitiveColumns: []string{"email", "notification_email", "password_hash", "saml_name_id", "saml_session_index"}},
	{Name: "schema_migrations", PrimaryKey: []string{"name"}},
	{Name: "user_audit_subjects", PrimaryKey: []string{"user_id"}},
	{Name: "user_login_failures", PrimaryKey: []string{"id"}},
	{Name: "api_login_fingerprints", PrimaryKey: []string{"user_id", "ip_hash", "device_hash"}, SensitiveColumns: []string{"ip_hash", "device_hash"}},
	{Name: "user_activity", PrimaryKey: []string{"id"}},
	{Name: "user_api_daily_activity", PrimaryKey: []string{"user_id", "activity_date"}},
	{Name: "user_account_lockouts", PrimaryKey: []string{"user_id"}},
	{Name: "devices", PrimaryKey: []string{"id"}},
	{Name: "speed_tests", PrimaryKey: []string{"id"}, SensitiveColumns: []string{"owner_token_hash"}},
	{Name: "tokens", PrimaryKey: []string{"id"}, SensitiveColumns: []string{"token_hash"}},
	{Name: "sessions", PrimaryKey: []string{"id"}, SensitiveColumns: []string{"data"}},
	{Name: "external_auth_transactions", PrimaryKey: []string{"request_id_hash"}, SensitiveColumns: []string{"state_hash", "nonce_ciphertext", "pkce_verifier_ciphertext", "result_ciphertext"}},
	{Name: "totp_secrets", PrimaryKey: []string{"id"}, UpdatedAt: "updated_at", SensitiveColumns: []string{"secret"}},
	{Name: "partial_sessions", PrimaryKey: []string{"token_hash"}, SensitiveColumns: []string{"token_hash"}},
	{Name: "passkeys", PrimaryKey: []string{"id"}, SensitiveColumns: []string{"public_key"}},
	{Name: "recovery_keys", PrimaryKey: []string{"id"}, SensitiveColumns: []string{"key_hash"}},
	{Name: "recovery_acknowledgements", PrimaryKey: []string{"id_hash"}, SensitiveColumns: []string{"id_hash"}},
	{Name: "webauthn_challenges", PrimaryKey: []string{"id"}, SensitiveColumns: []string{"session_data"}},
	{Name: "reauth_proofs", PrimaryKey: []string{"id"}, SensitiveColumns: []string{"proof_hash"}},
	{Name: "user_notifications", PrimaryKey: []string{"id"}},
	{Name: "user_data_requests", PrimaryKey: []string{"id"}, UpdatedAt: "updated_at"},
	{Name: "user_data_status_capabilities", PrimaryKey: []string{"request_id"}, SensitiveColumns: []string{"token_hash"}},
	{Name: "admin_notifications", PrimaryKey: []string{"id"}},
	{Name: "admin_notification_preferences", PrimaryKey: []string{"admin_id"}, UpdatedAt: "updated_at"},
	{Name: "breach_notifications", PrimaryKey: []string{"breach_id", "user_id"}},
	{Name: "compliance_breaches", PrimaryKey: []string{"id"}, UpdatedAt: "updated_at", SensitiveColumns: []string{"metadata_json"}},
	{Name: "compliance_breach_events", PrimaryKey: []string{"id"}},
	{Name: "compliance_reports", PrimaryKey: []string{"id"}, UpdatedAt: "updated_at", SensitiveColumns: []string{"snapshot"}},
	{Name: "compliance_state_meta", PrimaryKey: []string{"id"}},
	{Name: "admin_preferences", PrimaryKey: []string{"admin_id", "preference_key"}, UpdatedAt: "updated_at"},
	{Name: "user_preferences", PrimaryKey: []string{"id"}, UpdatedAt: "updated_at"},
	{Name: "user_consents", PrimaryKey: []string{"id"}},
	{Name: "admins", PrimaryKey: []string{"id"}, UpdatedAt: "updated_at", SensitiveColumns: []string{"email", "password_hash"}},
	{Name: "admin_sessions", PrimaryKey: []string{"id"}, SensitiveColumns: []string{"data"}},
	{Name: "password_history", PrimaryKey: []string{"id"}, SensitiveColumns: []string{"password_hash"}},
	{Name: "invites", PrimaryKey: []string{"id"}, SensitiveColumns: []string{"code_hash"}},
	{Name: "system_settings", PrimaryKey: []string{"key"}, UpdatedAt: "updated_at"},
	{Name: "maintenance_probe", PrimaryKey: []string{"id"}},
	{Name: "app_secrets", PrimaryKey: []string{"name"}, UpdatedAt: "updated_at", SensitiveColumns: []string{"value"}},
	{Name: "app_secret_revocations", PrimaryKey: []string{"name", "version", "node_id"}},
	{Name: "cluster_nodes", PrimaryKey: []string{"id"}, UpdatedAt: "last_heartbeat", SensitiveColumns: []string{"api_key_hash"}},
	{Name: "cluster_join_tokens", PrimaryKey: []string{"id"}, SensitiveColumns: []string{"token_hash"}},
	{Name: "cluster_state", PrimaryKey: []string{"key"}, UpdatedAt: "updated_at"},
	{Name: "learned_origins", PrimaryKey: []string{"host"}},
	{Name: "config", PrimaryKey: []string{"key"}, UpdatedAt: "updated_at"},
	{Name: "config_meta", PrimaryKey: []string{"id"}, UpdatedAt: "updated_at"},
	{Name: "audit_log", PrimaryKey: []string{"id"}},
	{Name: "backups", PrimaryKey: []string{"id"}},
	{Name: "scheduler_tasks", PrimaryKey: []string{"id"}},
	{Name: "scheduler_history", PrimaryKey: []string{"id"}},
	{Name: "update_check_state", PrimaryKey: []string{"id"}},
	{Name: "ssl_certificate_reminders", PrimaryKey: []string{"certificate_fingerprint", "rung_days"}},
	{Name: "webhook_outbox", PrimaryKey: []string{"id"}, UpdatedAt: "updated_at", SensitiveColumns: []string{"payload"}},
	{Name: "password_reset_tokens", PrimaryKey: []string{"user_id"}, SensitiveColumns: []string{"token_hash"}},
	{Name: "email_verifications", PrimaryKey: []string{"token_hash"}, SensitiveColumns: []string{"token_hash", "email"}},
	{Name: "user_activations", PrimaryKey: []string{"id"}, SensitiveColumns: []string{"token_hash"}},
	{Name: "security_reports", PrimaryKey: []string{"tracking_id"}, UpdatedAt: "updated_at", SensitiveColumns: []string{"body_enc", "contact_enc", "token_hash"}},
	{Name: "captcha_challenges", PrimaryKey: []string{"id"}, SensitiveColumns: []string{"answer_hash"}},
	{Name: "security_thanks", PrimaryKey: []string{"tracking_id"}},
	{Name: "security_keypair_metadata", PrimaryKey: []string{"id"}, SensitiveColumns: []string{"public_key"}},
	{Name: "agents", PrimaryKey: []string{"id"}, UpdatedAt: "updated_at", SensitiveColumns: []string{"ip_address"}},
	{Name: "agent_metrics", PrimaryKey: []string{"id"}},
}

type MirrorMeta struct {
	TableName string
	SyncedAt  time.Time
	Watermark sql.NullString
}

type MirrorJournalEntry struct {
	Seq           int64
	TableName     string
	RowKey        json.RawMessage
	Operation     string
	RowData       json.RawMessage
	BaseUpdatedAt sql.NullString
	BaseRow       json.RawMessage
	WrittenAt     time.Time
}

type MirrorRow struct {
	Columns []string
	Values  []any
}

type MirrorSnapshot struct {
	TableName string
	Rows      []MirrorRow
	SyncedAt  time.Time
	Watermark sql.NullString
}

type RemoteMirror struct {
	db     *sql.DB
	path   string
	closed bool
}

func MirrorTableCatalog() []MirrorTable {
	result := make([]MirrorTable, len(RemoteMirrorTables))
	for i, table := range RemoteMirrorTables {
		result[i] = table
		result[i].PrimaryKey = append([]string(nil), table.PrimaryKey...)
		result[i].SensitiveColumns = append([]string(nil), table.SensitiveColumns...)
	}
	return result
}

func mirrorTable(name string) (MirrorTable, bool) {
	for _, table := range RemoteMirrorTables {
		if table.Name == name {
			return table, true
		}
	}
	return MirrorTable{}, false
}

// OpenRemoteMirror creates or opens the private local SQLite mirror file.
func OpenRemoteMirror(ctx context.Context, path string) (*RemoteMirror, error) {
	if strings.TrimSpace(path) == "" || path == ":memory:" {
		return nil, errors.New("mirror path must name a persistent SQLite file")
	}
	absolute, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("resolve mirror path: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(absolute), 0700); err != nil {
		return nil, fmt.Errorf("create mirror directory: %w", err)
	}
	if err := os.Chmod(filepath.Dir(absolute), 0700); err != nil {
		return nil, fmt.Errorf("secure mirror directory: %w", err)
	}
	if info, err := os.Lstat(absolute); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("mirror path must not be a symbolic link")
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("inspect mirror path: %w", err)
	}
	if file, err := os.OpenFile(absolute, os.O_CREATE|os.O_RDWR, 0600); err != nil {
		return nil, fmt.Errorf("create mirror file: %w", err)
	} else {
		if err := file.Chmod(0600); err != nil {
			_ = file.Close()
			return nil, fmt.Errorf("secure mirror file: %w", err)
		}
		if err := file.Close(); err != nil {
			return nil, fmt.Errorf("close mirror file: %w", err)
		}
	}
	dsn := (&url.URL{Scheme: "file", Path: absolute}).String() + "?_pragma=busy_timeout(10000)&_pragma=journal_mode(WAL)&_pragma=synchronous(FULL)&_pragma=foreign_keys(1)&_txlock=immediate"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open mirror SQLite database: %w", err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("ping mirror SQLite database: %w", err)
	}
	if _, err := db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS cache_meta (table_name TEXT PRIMARY KEY, synced_at TEXT NOT NULL, watermark TEXT)`); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("create mirror metadata: %w", err)
	}
	if _, err := db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS mirror_journal (seq INTEGER PRIMARY KEY AUTOINCREMENT, table_name TEXT NOT NULL, row_key TEXT NOT NULL, op TEXT NOT NULL CHECK(op IN ('insert','update','delete')), row_data TEXT NOT NULL, base_updated_at TEXT, base_row TEXT NOT NULL DEFAULT 'null', written_at TEXT NOT NULL)`); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("create mirror journal: %w", err)
	}
	columns, err := tableColumns(ctx, db, "mirror_journal")
	if err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("inspect mirror journal schema: %w", err)
	}
	if !contains(columns, "base_row") {
		if _, err := db.ExecContext(ctx, `ALTER TABLE mirror_journal ADD COLUMN base_row TEXT NOT NULL DEFAULT 'null'`); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("add mirror journal base row: %w", err)
		}
	}
	if _, err := db.ExecContext(ctx, `CREATE INDEX IF NOT EXISTS idx_mirror_journal_table_seq ON mirror_journal(table_name, seq)`); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("index mirror journal: %w", err)
	}
	return &RemoteMirror{db: db, path: absolute}, nil
}

func (m *RemoteMirror) Path() string {
	if m == nil {
		return ""
	}
	return m.path
}

func (m *RemoteMirror) DB() *sql.DB {
	if m == nil {
		return nil
	}
	return m.db
}

func (m *RemoteMirror) Close() error {
	if m == nil || m.db == nil || m.closed {
		return nil
	}
	m.closed = true
	return m.db.Close()
}

func (m *RemoteMirror) Cleanup(ctx context.Context) error {
	if m == nil {
		return nil
	}
	count, err := m.JournalCount(ctx)
	if err != nil {
		return fmt.Errorf("check mirror journal before cleanup: %w", err)
	}
	if count != 0 {
		return fmt.Errorf("refusing to remove mirror with %d pending journal entries", count)
	}
	if err := m.Close(); err != nil {
		return err
	}
	if m.path == "" {
		return nil
	}
	for _, path := range []string{m.path + "-wal", m.path + "-shm", m.path} {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove mirror file %s: %w", filepath.Base(path), err)
		}
	}
	return nil
}

func (m *RemoteMirror) Meta(ctx context.Context, table string) (MirrorMeta, bool, error) {
	if _, ok := mirrorTable(table); !ok {
		return MirrorMeta{}, false, fmt.Errorf("table %q is not in mirror catalog", table)
	}
	var meta MirrorMeta
	var synced string
	err := m.db.QueryRowContext(ctx, `SELECT table_name, synced_at, watermark FROM cache_meta WHERE table_name=?`, table).Scan(&meta.TableName, &synced, &meta.Watermark)
	if errors.Is(err, sql.ErrNoRows) {
		return MirrorMeta{}, false, nil
	}
	if err != nil {
		return MirrorMeta{}, false, err
	}
	meta.SyncedAt, err = time.Parse(time.RFC3339Nano, synced)
	return meta, err == nil, err
}

func (m *RemoteMirror) Fresh(ctx context.Context, table string, now time.Time, maxAge time.Duration) (bool, error) {
	meta, ok, err := m.Meta(ctx, table)
	if err != nil || !ok {
		return false, err
	}
	return maxAge >= 0 && !now.UTC().Before(meta.SyncedAt) && now.UTC().Sub(meta.SyncedAt) <= maxAge, nil
}

func validMirrorIdent(value string) bool {
	if value == "" {
		return false
	}
	for i, r := range value {
		letter := r == '_' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z'
		digit := i > 0 && r >= '0' && r <= '9'
		if !letter && !digit {
			return false
		}
	}
	return true
}

func quotedMirrorIdent(value string) (string, error) {
	if !validMirrorIdent(value) {
		return "", fmt.Errorf("invalid SQLite identifier %q", value)
	}
	return `"` + value + `"`, nil
}

func (m *RemoteMirror) ReplaceSnapshot(ctx context.Context, snapshot MirrorSnapshot) error {
	table, ok := mirrorTable(snapshot.TableName)
	if !ok {
		return fmt.Errorf("table %q is not in mirror catalog", snapshot.TableName)
	}
	if snapshot.SyncedAt.IsZero() {
		return errors.New("snapshot sync time is required")
	}
	name, _ := quotedMirrorIdent(table.Name)
	tx, err := m.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `DELETE FROM `+name); err != nil {
		return fmt.Errorf("clear mirror table %s: %w", table.Name, err)
	}
	columns := []string(nil)
	for index, row := range snapshot.Rows {
		if index == 0 {
			columns = append([]string(nil), row.Columns...)
		}
		if len(row.Columns) == 0 || len(row.Columns) != len(row.Values) || !sameStrings(columns, row.Columns) {
			return fmt.Errorf("inconsistent row columns for mirror table %s", table.Name)
		}
		if !hasEveryPrimaryKey(row.Columns, table.PrimaryKey) {
			return fmt.Errorf("row for mirror table %s omits a primary key", table.Name)
		}
		quoted := make([]string, len(row.Columns))
		for i, column := range row.Columns {
			quoted[i], err = quotedMirrorIdent(column)
			if err != nil {
				return err
			}
		}
		marks := strings.TrimSuffix(strings.Repeat("?,", len(row.Columns)), ",")
		if _, err := tx.ExecContext(ctx, `INSERT INTO `+name+` (`+strings.Join(quoted, ",")+") VALUES ("+marks+")", row.Values...); err != nil {
			return fmt.Errorf("insert mirror row into %s: %w", table.Name, err)
		}
	}
	if len(snapshot.Rows) == 0 {
		columns, err = tableColumns(ctx, tx, table.Name)
		if err != nil {
			return err
		}
	}
	if table.UpdatedAt != "" && snapshot.Watermark.Valid && !contains(columns, table.UpdatedAt) {
		return fmt.Errorf("snapshot watermark supplied for %s without %s", table.Name, table.UpdatedAt)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO cache_meta(table_name,synced_at,watermark) VALUES(?,?,?) ON CONFLICT(table_name) DO UPDATE SET synced_at=excluded.synced_at,watermark=excluded.watermark`, table.Name, snapshot.SyncedAt.UTC().Format(time.RFC3339Nano), nullableString(snapshot.Watermark)); err != nil {
		return fmt.Errorf("update mirror metadata: %w", err)
	}
	return tx.Commit()
}

type mirrorQueryer interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

func tableColumns(ctx context.Context, q mirrorQueryer, table string) ([]string, error) {
	name, _ := quotedMirrorIdent(table)
	rows, err := q.QueryContext(ctx, `PRAGMA table_info(`+name+")")
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var result []string
	for rows.Next() {
		var cid, notnull, pk int
		var col, typ string
		var dflt any
		if err := rows.Scan(&cid, &col, &typ, &notnull, &dflt, &pk); err != nil {
			return nil, err
		}
		result = append(result, col)
	}
	return result, rows.Err()
}

func hasEveryPrimaryKey(columns, keys []string) bool {
	for _, key := range keys {
		if !contains(columns, key) {
			return false
		}
	}
	return true
}
func contains(values []string, value string) bool {
	for _, item := range values {
		if item == value {
			return true
		}
	}
	return false
}
func sameStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
func nullableString(v sql.NullString) any {
	if v.Valid {
		return v.String
	}
	return nil
}

// WithJournaledWrite commits a caller's mirror row mutation and all journal
// records in the same local SQLite transaction.
func (m *RemoteMirror) WithJournaledWrite(ctx context.Context, write func(*sql.Tx) error, entries []MirrorJournalEntry) error {
	if write == nil || len(entries) == 0 {
		return errors.New("mirror write and journal entries are required")
	}
	tx, err := m.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := write(tx); err != nil {
		return err
	}
	for _, entry := range entries {
		if _, ok := mirrorTable(entry.TableName); !ok {
			return fmt.Errorf("table %q is not in mirror catalog", entry.TableName)
		}
		if entry.Operation != "insert" && entry.Operation != "update" && entry.Operation != "delete" {
			return fmt.Errorf("invalid journal operation %q", entry.Operation)
		}
		if !json.Valid(entry.RowKey) || !json.Valid(entry.RowData) {
			return errors.New("journal row key and row data must be valid JSON")
		}
		baseRow := entry.BaseRow
		if len(baseRow) == 0 {
			baseRow = json.RawMessage("null")
		}
		if !json.Valid(baseRow) {
			return errors.New("journal base row must be valid JSON")
		}
		if entry.Operation != "insert" {
			if string(baseRow) == "null" {
				return fmt.Errorf("journal %s on %s requires its base row", entry.Operation, entry.TableName)
			}
			if _, err := decodeMirrorObject(baseRow); err != nil {
				return fmt.Errorf("journal base row for %s is invalid: %w", entry.TableName, err)
			}
		}
		written := entry.WrittenAt
		if written.IsZero() {
			written = time.Now().UTC()
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO mirror_journal(table_name,row_key,op,row_data,base_updated_at,base_row,written_at) VALUES(?,?,?,?,?,?,?)`, entry.TableName, string(entry.RowKey), entry.Operation, string(entry.RowData), nullableString(entry.BaseUpdatedAt), string(baseRow), written.UTC().Format(time.RFC3339Nano)); err != nil {
			return fmt.Errorf("append mirror journal entry: %w", err)
		}
	}
	return tx.Commit()
}

func (m *RemoteMirror) Journal(ctx context.Context, limit int) ([]MirrorJournalEntry, error) {
	if limit < 1 {
		limit = 100
	}
	rows, err := m.db.QueryContext(ctx, `SELECT seq,table_name,row_key,op,row_data,base_updated_at,base_row,written_at FROM mirror_journal ORDER BY seq LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var result []MirrorJournalEntry
	for rows.Next() {
		var e MirrorJournalEntry
		var key, data, base, written string
		if err := rows.Scan(&e.Seq, &e.TableName, &key, &e.Operation, &data, &e.BaseUpdatedAt, &base, &written); err != nil {
			return nil, err
		}
		e.RowKey = json.RawMessage(key)
		e.RowData = json.RawMessage(data)
		e.BaseRow = json.RawMessage(base)
		e.WrittenAt, err = time.Parse(time.RFC3339Nano, written)
		if err != nil {
			return nil, err
		}
		result = append(result, e)
	}
	return result, rows.Err()
}

func (m *RemoteMirror) AckJournal(ctx context.Context, seq int64) error {
	if seq < 1 {
		return errors.New("journal sequence must be positive")
	}
	var oldest int64
	if err := m.db.QueryRowContext(ctx, `SELECT seq FROM mirror_journal ORDER BY seq LIMIT 1`).Scan(&oldest); err != nil {
		return err
	}
	if oldest != seq {
		return fmt.Errorf("journal sequence %d is not the oldest pending entry (%d)", seq, oldest)
	}
	result, err := m.db.ExecContext(ctx, `DELETE FROM mirror_journal WHERE seq=?`, seq)
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if count != 1 {
		return fmt.Errorf("journal sequence %d was not pending", seq)
	}
	return nil
}

func (m *RemoteMirror) JournalCount(ctx context.Context) (int64, error) {
	var count int64
	err := m.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM mirror_journal`).Scan(&count)
	return count, err
}
