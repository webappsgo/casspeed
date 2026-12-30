package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	requestutil "github.com/casapps/casspeed/src/common/httputil"
	"github.com/casapps/casspeed/src/server/model"
	_ "modernc.org/sqlite"
)

type SQLiteStore struct {
	db                             *instrumentedDB
	serverDB                       *instrumentedDB
	ownsServerDatabase             bool
	dialect                        queryDialect
	serverPath                     string
	databasePath                   string
	premigrationBackupDir          string
	deferSchemaIndexes             bool
	schemaIndexQueue               []deferredSQLiteIndex
	remoteRestoreSeedEligible      bool
	remoteRestoreSeedBaseline      map[string]int64
	remoteRestoreSeedMu            sync.Mutex
	adminNotificationRetentionMu   sync.RWMutex
	adminNotificationRetentionDays int
	hotTokenUseMu                  sync.Mutex
	hotTokenUses                   map[string]pendingTokenUse
	hotSessionUseMu                sync.Mutex
	hotSessionUses                 map[string]time.Time
}

var ErrDatabaseSchemaAnomaly = errors.New("required database schema is missing")

type pendingTokenUse struct {
	ownerType string
	column    string
	value     string
	usedAt    time.Time
}

func tokenHash(token string) string {
	hash := sha256.Sum256([]byte(token))
	return hex.EncodeToString(hash[:])
}

func NewSQLiteStore(dbPath string) (*SQLiteStore, error) {
	return NewSQLiteStoreWithPool(dbPath, 0)
}

func NewSQLiteStoreWithPool(dbPath string, readers int) (*SQLiteStore, error) {
	handles, err := openSQLiteHandles(dbPath, readers)
	if err != nil {
		return nil, fmt.Errorf("opening database: %w", err)
	}
	userDB := &instrumentedDB{DB: handles.write, readDB: handles.read}
	serverDB := userDB
	ownsServerDatabase := filepath.Base(dbPath) == "users.db"
	serverPath := ""
	if ownsServerDatabase {
		serverPath, err = filepath.Abs(filepath.Join(filepath.Dir(dbPath), "server.db"))
		if err != nil {
			return nil, errors.Join(fmt.Errorf("resolving server database path: %w", err), handles.close())
		}
		serverHandles, openErr := openSQLiteHandles(serverPath, readers)
		if openErr != nil {
			return nil, errors.Join(fmt.Errorf("opening server database: %w", openErr), handles.close())
		}
		serverDB = &instrumentedDB{DB: serverHandles.write, readDB: serverHandles.read}
	}
	databasePath := dbPath
	if dbPath != ":memory:" {
		databasePath, err = filepath.Abs(dbPath)
		if err != nil {
			return nil, errors.Join(fmt.Errorf("resolving database path: %w", err), handles.close())
		}
	}
	premigrationBackupDir := ""
	if databasePath != ":memory:" {
		premigrationBackupDir = filepath.Join(filepath.Dir(databasePath), "backups")
	}
	store := &SQLiteStore{db: userDB, serverDB: serverDB, ownsServerDatabase: ownsServerDatabase, serverPath: serverPath, databasePath: databasePath, premigrationBackupDir: premigrationBackupDir, adminNotificationRetentionDays: 30, hotTokenUses: make(map[string]pendingTokenUse), hotSessionUses: make(map[string]time.Time)}
	if err := store.migrate(); err != nil {
		return nil, errors.Join(fmt.Errorf("migrating database: %w", err), store.closeDatabases())
	}

	return store, nil
}

func (s *SQLiteStore) server() *instrumentedDB {
	if s.serverDB != nil {
		return s.serverDB
	}
	return s.db
}

func (s *SQLiteStore) Read(ctx context.Context, fn func(ReadQuerier) error) error {
	if s == nil || s.db == nil {
		return errors.New("SQLite database is unavailable")
	}
	return s.db.Read(ctx, fn)
}

func (s *SQLiteStore) Write(ctx context.Context, fn func(*sql.Tx) error) error {
	if s == nil || s.db == nil {
		return errors.New("SQLite database is unavailable")
	}
	return s.db.Write(ctx, fn)
}

func (s *SQLiteStore) WriteUser(ctx context.Context, fn func(sqlTransaction) error) error {
	if s == nil || s.db == nil {
		return errors.New("SQLite database is unavailable")
	}
	return writeStoreTransaction(ctx, s.db, fn)
}

func (s *SQLiteStore) ReadServer(ctx context.Context, fn func(ReadQuerier) error) error {
	if s == nil || s.server() == nil {
		return errors.New("SQLite server database is unavailable")
	}
	return s.server().Read(ctx, fn)
}

func (s *SQLiteStore) WriteServer(ctx context.Context, fn func(sqlTransaction) error) error {
	if s == nil || s.server() == nil {
		return errors.New("SQLite server database is unavailable")
	}
	return writeStoreTransaction(ctx, s.server(), fn)
}

func (s *SQLiteStore) serverTable(table string) string {
	if s.ownsServerDatabase {
		return "server." + table
	}
	return table
}

// AcknowledgeRecoveryKeys consumes an acknowledgement and activates its
// credential and recovery-key set in one database transaction.
func (s *SQLiteStore) AcknowledgeRecoveryKeys(ctx context.Context, userType, userID, idHash string, now time.Time) (string, error) {
	if (userType != "user" && userType != "admin") || userID == "" || idHash == "" {
		return "", sql.ErrNoRows
	}
	credentialKind := ""
	err := s.WriteUser(ctx, func(tx sqlTransaction) error {
		var credentialID, setID string
		var expiresAt int64
		if err := tx.QueryRowContext(ctx, `SELECT credential_kind,credential_id,set_id,expires_at FROM recovery_acknowledgements WHERE id_hash=? AND user_type=? AND user_id=? AND used_at IS NULL`, idHash, userType, userID).Scan(&credentialKind, &credentialID, &setID, &expiresAt); err != nil {
			return err
		}
		if expiresAt <= now.UTC().Unix() || setID == "" {
			return sql.ErrNoRows
		}
		result, err := tx.ExecContext(ctx, `UPDATE recovery_acknowledgements SET used_at=? WHERE id_hash=? AND user_type=? AND user_id=? AND used_at IS NULL AND expires_at>?`, now.UTC().Unix(), idHash, userType, userID, now.UTC().Unix())
		if err != nil {
			return err
		}
		if count, err := result.RowsAffected(); err != nil || count != 1 {
			if err != nil {
				return err
			}
			return sql.ErrNoRows
		}
		switch credentialKind {
		case "totp":
			id, parseErr := strconv.ParseInt(credentialID, 10, 64)
			if parseErr != nil {
				return sql.ErrNoRows
			}
			result, err = tx.ExecContext(ctx, `UPDATE totp_secrets SET state='active',pending_expires_at=NULL WHERE id=? AND user_type=? AND user_id=? AND state='pending_ack' AND pending_expires_at>?`, id, userType, userID, now.UTC().Unix())
		case "passkey":
			result, err = tx.ExecContext(ctx, `UPDATE passkeys SET state='active',active=1,pending_expires_at=NULL WHERE id=? AND user_type=? AND user_id=? AND state='pending_ack' AND pending_expires_at>?`, credentialID, userType, userID, now.UTC().Unix())
		default:
			return sql.ErrNoRows
		}
		if err != nil {
			return err
		}
		if count, err := result.RowsAffected(); err != nil || count != 1 {
			if err != nil {
				return err
			}
			return sql.ErrNoRows
		}
		var keyCount int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM recovery_keys WHERE user_type=? AND user_id=? AND set_id=? AND state='pending_ack' AND used_at IS NULL`, userType, userID, setID).Scan(&keyCount); err != nil {
			return err
		}
		if keyCount != 10 {
			return fmt.Errorf("recovery key set must contain exactly ten unused keys")
		}
		if _, err := tx.ExecContext(ctx, `UPDATE recovery_keys SET state='active' WHERE user_type=? AND user_id=? AND set_id=? AND state='pending_ack'`, userType, userID, setID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM recovery_keys WHERE user_type=? AND user_id=? AND set_id<>?`, userType, userID, setID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM recovery_acknowledgements WHERE user_type=? AND user_id=? AND id_hash<>?`, userType, userID, idHash); err != nil {
			return err
		}
		return nil
	})
	return credentialKind, err
}

func (s *SQLiteStore) closeDatabases() error {
	if s == nil || s.db == nil {
		return nil
	}
	if s.serverDB == nil || s.serverDB == s.db {
		return closeSQLiteDatabase(s.db)
	}
	return errors.Join(closeSQLiteDatabase(s.db), closeSQLiteDatabase(s.serverDB))
}

func closeSQLiteDatabase(database *instrumentedDB) error {
	if database == nil {
		return nil
	}
	if database.dialect != nil {
		return database.Close()
	}
	var journal string
	checkpointErr := database.QueryRow(`PRAGMA journal_mode`).Scan(&journal)
	if checkpointErr == nil && strings.EqualFold(journal, "wal") {
		_, checkpointErr = database.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`)
	}
	var readerErr error
	if database.readDB != nil && database.readDB != database.DB {
		readerErr = database.readDB.Close()
	}
	return errors.Join(checkpointErr, readerErr, database.Close())
}

func (s *SQLiteStore) migrate() error {
	s.schemaIndexQueue = nil
	schema := `
CREATE TABLE IF NOT EXISTS server_roles (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	name TEXT NOT NULL UNIQUE,
	permissions_json TEXT NOT NULL DEFAULT '[]',
	builtin INTEGER NOT NULL DEFAULT 0,
	created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
	updated_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now'))
);

CREATE TABLE IF NOT EXISTS users (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	username TEXT UNIQUE NOT NULL,
	email TEXT UNIQUE NOT NULL,
	display_name TEXT,
	bio TEXT,
	location TEXT,
	website TEXT,
	avatar_url TEXT,
	avatar_type TEXT NOT NULL DEFAULT 'gravatar' CHECK (avatar_type IN ('gravatar', 'upload')),
	email_verified INTEGER NOT NULL DEFAULT 1,
	notification_email TEXT,
	notification_email_verified INTEGER NOT NULL DEFAULT 1,
	timezone TEXT,
	language TEXT NOT NULL DEFAULT 'en',
	visibility TEXT NOT NULL DEFAULT 'public',
	org_visibility INTEGER NOT NULL DEFAULT 1,
	password_hash TEXT NOT NULL,
	password_changed_at TIMESTAMP,
	must_change_password INTEGER NOT NULL DEFAULT 0,
	account_status TEXT NOT NULL DEFAULT 'active',
	role TEXT NOT NULL DEFAULT 'user',
	role_id INTEGER NOT NULL DEFAULT 3 REFERENCES server_roles(id),
	source TEXT NOT NULL DEFAULT 'local',
	external_id TEXT,
	saml_name_id TEXT,
	saml_session_index TEXT,
	groups TEXT NOT NULL DEFAULT '[]',
	last_sync TIMESTAMP,
	approved INTEGER NOT NULL DEFAULT 1,
	disabled INTEGER NOT NULL DEFAULT 0,
	share_show_username INTEGER DEFAULT 0,
	created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
	updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
	last_login TIMESTAMP
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_users_username_casefold ON users(username COLLATE NOCASE);
CREATE UNIQUE INDEX IF NOT EXISTS idx_users_email_casefold ON users(email COLLATE NOCASE);

CREATE TABLE IF NOT EXISTS privacy_subjects (
	subject_ref TEXT PRIMARY KEY,
	user_id INTEGER NOT NULL UNIQUE,
	created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS user_login_failures (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	user_id INTEGER NOT NULL,
	failed_at TIMESTAMP NOT NULL,
	FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_user_login_failures_window ON user_login_failures(user_id, failed_at);

CREATE TABLE IF NOT EXISTS api_login_fingerprints (
	user_id TEXT NOT NULL,
	ip_hash TEXT NOT NULL,
	device_hash TEXT NOT NULL,
	created_at TIMESTAMP NOT NULL,
	PRIMARY KEY (user_id, ip_hash, device_hash)
);
CREATE INDEX IF NOT EXISTS idx_api_login_fingerprints_created_at ON api_login_fingerprints(created_at);

CREATE TABLE IF NOT EXISTS user_activity (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	event_type TEXT NOT NULL CHECK (event_type = 'login'),
	occurred_at TIMESTAMP NOT NULL,
	result TEXT NOT NULL CHECK (result IN ('success', 'failure'))
);
CREATE INDEX IF NOT EXISTS idx_user_activity_user_time ON user_activity(user_id, occurred_at DESC);

CREATE TABLE IF NOT EXISTS user_api_daily_activity (
	user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	activity_date TEXT NOT NULL,
	request_count INTEGER NOT NULL CHECK (request_count >= 0),
	PRIMARY KEY (user_id, activity_date)
);
CREATE INDEX IF NOT EXISTS idx_user_api_daily_activity_date ON user_api_daily_activity(activity_date);

CREATE TABLE IF NOT EXISTS user_account_lockouts (
	user_id INTEGER PRIMARY KEY,
	lock_type TEXT NOT NULL,
	locked_at TIMESTAMP NOT NULL,
	locked_until TIMESTAMP,
	failed_attempts INTEGER NOT NULL,
	FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_user_account_lockouts_until ON user_account_lockouts(locked_until);

CREATE TABLE IF NOT EXISTS rate_limit_counters (
	key TEXT PRIMARY KEY,
	events_json TEXT NOT NULL,
	updated_at TIMESTAMP NOT NULL
);

CREATE TABLE IF NOT EXISTS devices (
	id TEXT PRIMARY KEY,
	user_id INTEGER NOT NULL,
	name TEXT NOT NULL,
	last_seen TIMESTAMP,
	created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
	FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS speed_tests (
	id TEXT PRIMARY KEY,
	user_id INTEGER,
	device_id TEXT,
	timestamp TIMESTAMP NOT NULL,
	download_mbps REAL NOT NULL,
	upload_mbps REAL NOT NULL,
	ping_ms REAL NOT NULL,
	jitter_ms REAL NOT NULL,
	packet_loss REAL NOT NULL,
	client_ip_hash TEXT NOT NULL,
	user_agent TEXT,
	server_id TEXT,
	share_code TEXT UNIQUE,
	share_views INTEGER DEFAULT 0,
	owner_token_hash TEXT,
	created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
	FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL,
	FOREIGN KEY (device_id) REFERENCES devices(id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS tokens (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	owner_type TEXT NOT NULL CHECK(owner_type IN ('admin', 'user', 'org')),
	owner_id INTEGER NOT NULL,
	name TEXT NOT NULL,
	token_hash TEXT NOT NULL UNIQUE,
	token_prefix TEXT NOT NULL,
	token_last4 TEXT NOT NULL DEFAULT '',
	scope TEXT NOT NULL DEFAULT 'global',
	agent_id TEXT,
	expires_at TIMESTAMP,
	last_used_at TIMESTAMP,
	created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
	UNIQUE(owner_type, owner_id, name)
);
CREATE INDEX IF NOT EXISTS idx_tokens_hash ON tokens(token_hash);
CREATE INDEX IF NOT EXISTS idx_tokens_owner ON tokens(owner_type, owner_id);

CREATE TABLE IF NOT EXISTS sessions (
	id TEXT PRIMARY KEY,
	user_id INTEGER NOT NULL,
	data TEXT NOT NULL,
	must_change_password INTEGER NOT NULL DEFAULT 0,
	saml_provider TEXT,
	saml_name_id TEXT,
	saml_session_index TEXT,
	expires_at TIMESTAMP NOT NULL,
	created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
	FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS external_auth_transactions (
	request_id_hash TEXT PRIMARY KEY,
	provider_kind TEXT NOT NULL,
	provider_name TEXT NOT NULL,
	state_hash TEXT NOT NULL DEFAULT '',
	nonce_ciphertext TEXT NOT NULL DEFAULT '',
	pkce_verifier_ciphertext TEXT NOT NULL DEFAULT '',
	status TEXT NOT NULL CHECK(status IN ('pending', 'completed', 'failed')),
	code_hash TEXT NOT NULL DEFAULT '',
	result_ciphertext TEXT NOT NULL DEFAULT '',
	created_at TIMESTAMP NOT NULL,
	expires_at TIMESTAMP NOT NULL,
	completed_at TIMESTAMP,
	failed_at TIMESTAMP,
	consumed_at TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_external_auth_transactions_expires ON external_auth_transactions(expires_at);
CREATE INDEX IF NOT EXISTS idx_external_auth_transactions_provider ON external_auth_transactions(provider_kind, provider_name, status);

CREATE TABLE IF NOT EXISTS totp_secrets (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	user_type TEXT NOT NULL CHECK (user_type IN ('admin', 'user')),
	user_id INTEGER NOT NULL,
	secret TEXT NOT NULL,
	state TEXT NOT NULL DEFAULT 'pending_setup' CHECK (state IN ('pending_setup', 'pending_ack', 'active')),
	pending_expires_at INTEGER,
	created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
	updated_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
	last_used INTEGER,
	UNIQUE (user_type, user_id)
);

CREATE TABLE IF NOT EXISTS partial_sessions (
	token_hash TEXT PRIMARY KEY,
	user_id TEXT NOT NULL,
	user_type TEXT NOT NULL DEFAULT 'user',
	auth_method TEXT NOT NULL DEFAULT 'password',
	remember INTEGER NOT NULL DEFAULT 0,
	expires_at TIMESTAMP NOT NULL,
	created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS passkeys (
	id TEXT PRIMARY KEY,
	user_type TEXT NOT NULL CHECK(user_type IN ('admin', 'user')),
	user_id INTEGER NOT NULL,
	name TEXT NOT NULL,
	public_key TEXT NOT NULL,
	sign_count INTEGER NOT NULL DEFAULT 0,
	transports TEXT NOT NULL DEFAULT '[]',
	aaguid TEXT,
	created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
	last_used TIMESTAMP,
	active INTEGER NOT NULL DEFAULT 1,
	state TEXT NOT NULL DEFAULT 'active' CHECK (state IN ('pending_ack', 'active')),
	pending_expires_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_passkeys_user ON passkeys(user_type, user_id);

CREATE TABLE IF NOT EXISTS recovery_keys (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	user_type TEXT NOT NULL CHECK(user_type IN ('admin','user')),
	user_id INTEGER NOT NULL,
	set_id TEXT NOT NULL,
	key_hash TEXT NOT NULL UNIQUE,
	state TEXT NOT NULL DEFAULT 'pending_ack' CHECK(state IN ('pending_ack','active')),
	used_at INTEGER,
	created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now'))
);
CREATE INDEX IF NOT EXISTS idx_recovery_keys_user ON recovery_keys(user_type,user_id,set_id);
CREATE TABLE IF NOT EXISTS recovery_acknowledgements (
	id_hash TEXT PRIMARY KEY,
	user_type TEXT NOT NULL CHECK(user_type IN ('admin','user')),
	user_id INTEGER NOT NULL,
	credential_kind TEXT NOT NULL CHECK(credential_kind IN ('totp','passkey')),
	credential_id TEXT NOT NULL,
	set_id TEXT NOT NULL,
	expires_at INTEGER NOT NULL,
	used_at INTEGER
);

CREATE TABLE IF NOT EXISTS webauthn_challenges (
	id TEXT PRIMARY KEY,
	user_type TEXT NOT NULL CHECK(user_type IN ('admin', 'user')),
	user_id INTEGER NOT NULL,
	session_data TEXT NOT NULL,
	purpose TEXT NOT NULL DEFAULT '',
	fingerprint TEXT NOT NULL DEFAULT '',
	origin TEXT NOT NULL DEFAULT '',
	rp_id TEXT NOT NULL DEFAULT '',
	expires_at TIMESTAMP NOT NULL,
	created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_webauthn_challenges_expires ON webauthn_challenges(expires_at);

CREATE TABLE IF NOT EXISTS reauth_proofs (
	id TEXT PRIMARY KEY,
	user_id INTEGER NOT NULL,
	fingerprint TEXT NOT NULL,
	expires_at TIMESTAMP NOT NULL,
	created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
	used_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_reauth_owner ON reauth_proofs(user_id,fingerprint,expires_at);

CREATE TABLE IF NOT EXISTS user_notifications (
	 id TEXT PRIMARY KEY,
	 user_id INTEGER NOT NULL,
	 type TEXT NOT NULL,
	 title TEXT NOT NULL,
	 message TEXT NOT NULL,
	 link TEXT NOT NULL,
	 read_at TIMESTAMP,
	 created_at TIMESTAMP NOT NULL,
	 FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS privacy_requests (
	id TEXT PRIMARY KEY,
	kind TEXT NOT NULL CHECK(kind IN ('export', 'delete')),
	user_id INTEGER,
	subject_ref TEXT NOT NULL,
	status TEXT NOT NULL CHECK(status IN ('queued', 'processing', 'ready', 'completed', 'failed', 'cancelled', 'expired')),
	active_key TEXT NOT NULL UNIQUE,
	attempts INTEGER NOT NULL DEFAULT 0 CHECK(attempts >= 0),
	claimed_at INTEGER,
	claimed_by TEXT,
	error_code TEXT,
	file_path TEXT,
	file_size INTEGER,
	run_after INTEGER NOT NULL,
	status_hash TEXT,
	status_expires_at INTEGER,
	status_used_at INTEGER,
	created_at INTEGER NOT NULL,
	updated_at INTEGER NOT NULL,
	finished_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_privacy_requests_user ON privacy_requests(user_id, created_at);
CREATE INDEX IF NOT EXISTS idx_privacy_requests_claim ON privacy_requests(status, run_after);

CREATE TABLE IF NOT EXISTS privacy_cleanup_outbox (
	id TEXT PRIMARY KEY,
	request_id TEXT NOT NULL,
	subject_ref TEXT NOT NULL,
	target_kind TEXT NOT NULL CHECK(target_kind IN ('database', 'file', 'provider')),
	target TEXT NOT NULL,
	action TEXT NOT NULL,
	reference_enc TEXT NOT NULL,
	attempts INTEGER NOT NULL DEFAULT 0 CHECK(attempts >= 0),
	next_attempt_at INTEGER NOT NULL,
	last_error_code TEXT,
	created_at INTEGER NOT NULL,
	updated_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_privacy_cleanup_outbox_due ON privacy_cleanup_outbox(next_attempt_at);
CREATE INDEX IF NOT EXISTS idx_privacy_cleanup_outbox_request ON privacy_cleanup_outbox(request_id);

CREATE TABLE IF NOT EXISTS breach_notifications (
	breach_id TEXT NOT NULL,
	user_id INTEGER NOT NULL,
	status TEXT NOT NULL CHECK (status IN ('queued', 'sent', 'failed')),
	queued_at TIMESTAMP NOT NULL,
	sent_at TIMESTAMP,
	error TEXT NOT NULL DEFAULT '',
	PRIMARY KEY (breach_id, user_id)
);
CREATE INDEX IF NOT EXISTS idx_breach_notifications_queue ON breach_notifications(status, queued_at);

CREATE TABLE IF NOT EXISTS compliance_breaches (
	id TEXT PRIMARY KEY,
	status TEXT NOT NULL DEFAULT 'detected',
	severity TEXT NOT NULL,
	type TEXT NOT NULL,
	summary TEXT NOT NULL,
	description TEXT NOT NULL,
	occurred_at INTEGER NOT NULL,
	discovered_at INTEGER NOT NULL,
	detected_by TEXT NOT NULL,
	detection_method TEXT NOT NULL,
	affected_data TEXT NOT NULL DEFAULT '[]',
	affected_count INTEGER NOT NULL DEFAULT 0,
	containment TEXT NOT NULL DEFAULT '',
	root_cause TEXT NOT NULL DEFAULT '',
	remediation TEXT NOT NULL DEFAULT '',
	contained_at INTEGER,
	notified_at INTEGER,
	resolved_at INTEGER,
	compliance TEXT NOT NULL DEFAULT '[]',
	notify_deadline INTEGER NOT NULL,
	created_at INTEGER NOT NULL,
	updated_at INTEGER NOT NULL,
	metadata_json TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_compliance_breaches_status ON compliance_breaches(status, discovered_at);

CREATE TABLE IF NOT EXISTS compliance_breach_events (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	breach_id TEXT NOT NULL,
	at INTEGER NOT NULL,
	event TEXT NOT NULL,
	actor TEXT NOT NULL,
	details TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_compliance_breach_events_breach ON compliance_breach_events(breach_id, at);

CREATE TABLE IF NOT EXISTS compliance_reports (
	id TEXT PRIMARY KEY,
	standard TEXT,
	state TEXT NOT NULL DEFAULT 'queued',
	requested_by TEXT NOT NULL,
	created_at INTEGER NOT NULL,
	started_at INTEGER,
	ready_at INTEGER,
	expires_at INTEGER,
	snapshot TEXT,
	sha256 TEXT,
	error TEXT,
	updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS compliance_state_meta (
	id INTEGER PRIMARY KEY CHECK (id = 1),
	revision INTEGER NOT NULL DEFAULT 0,
	legacy_migrated INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS user_preferences (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	user_id INTEGER NOT NULL UNIQUE,
	show_email INTEGER NOT NULL DEFAULT 0,
	show_activity INTEGER NOT NULL DEFAULT 1,
	show_orgs INTEGER NOT NULL DEFAULT 1,
	searchable INTEGER NOT NULL DEFAULT 1,
	notification_webui_json TEXT NOT NULL DEFAULT '{"api_token_created":true,"api_token_revoked":true,"profile_updated":true}',
	notification_email_json TEXT NOT NULL DEFAULT '{"password_changed":true,"two_factor_changed":true,"login_alert":true}',
	email_security INTEGER NOT NULL DEFAULT 1,
	email_session INTEGER NOT NULL DEFAULT 1,
	email_mentions INTEGER NOT NULL DEFAULT 1,
	email_updates INTEGER NOT NULL DEFAULT 1,
	email_newsletter INTEGER NOT NULL DEFAULT 0,
	email_digest TEXT NOT NULL DEFAULT 'weekly',
	push_enabled INTEGER NOT NULL DEFAULT 0,
	push_mentions INTEGER NOT NULL DEFAULT 1,
	theme TEXT NOT NULL DEFAULT 'dark',
	font_size TEXT NOT NULL DEFAULT 'medium',
	reduce_motion INTEGER NOT NULL DEFAULT 0,
	date_format TEXT NOT NULL DEFAULT 'auto',
	time_format TEXT NOT NULL DEFAULT 'auto',
	created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
	updated_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
	FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS user_consents (
	id TEXT PRIMARY KEY,
	user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	category TEXT NOT NULL CHECK (category IN ('essential', 'preferences', 'analytics')),
	granted INTEGER NOT NULL CHECK (granted IN (0, 1)),
	policy_version TEXT NOT NULL,
	source TEXT NOT NULL CHECK (source IN ('account_update', 'user_import', 'web_consent')),
	occurred_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_user_consents_user_time ON user_consents(user_id, occurred_at);

CREATE INDEX IF NOT EXISTS idx_speed_tests_user ON speed_tests(user_id);
CREATE INDEX IF NOT EXISTS idx_speed_tests_device ON speed_tests(device_id);
CREATE INDEX IF NOT EXISTS idx_speed_tests_share ON speed_tests(share_code);
CREATE INDEX IF NOT EXISTS idx_speed_tests_timestamp ON speed_tests(timestamp);
CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires_at);
CREATE INDEX IF NOT EXISTS idx_user_notifications_user_created ON user_notifications(user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_user_notifications_unread ON user_notifications(user_id, read_at);

CREATE TABLE IF NOT EXISTS admins (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	username TEXT NOT NULL UNIQUE,
	password TEXT NOT NULL,
	password_changed_at INTEGER,
	must_change_password INTEGER NOT NULL DEFAULT 0,
	email TEXT,
	email_verified INTEGER NOT NULL DEFAULT 1,
	notification_email TEXT,
	notification_email_verified INTEGER NOT NULL DEFAULT 1,
	role TEXT NOT NULL DEFAULT 'admin',
	enabled INTEGER NOT NULL DEFAULT 1,
	api_token_hash TEXT,
	created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
	updated_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
	last_login INTEGER,
	failed_attempts INTEGER NOT NULL DEFAULT 0,
	locked_until INTEGER,
	source TEXT NOT NULL DEFAULT 'local',
	external_id TEXT,
	saml_name_id TEXT,
	saml_session_index TEXT,
	groups TEXT,
	last_sync INTEGER
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_admins_username ON admins(username);
CREATE UNIQUE INDEX IF NOT EXISTS idx_admins_username_ci ON admins(username COLLATE NOCASE);
CREATE UNIQUE INDEX IF NOT EXISTS idx_admins_email_ci ON admins(email COLLATE NOCASE) WHERE email IS NOT NULL AND email <> '';

CREATE TABLE IF NOT EXISTS admin_notifications (
	id TEXT PRIMARY KEY,
	admin_id INTEGER NOT NULL,
	type TEXT NOT NULL,
	title TEXT NOT NULL,
	message TEXT NOT NULL,
	link TEXT NOT NULL,
	read_at TIMESTAMP,
	created_at TIMESTAMP NOT NULL,
	FOREIGN KEY (admin_id) REFERENCES admins(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_admin_notifications_owner_created ON admin_notifications(admin_id, created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_admin_notifications_unread ON admin_notifications(admin_id, read_at);

CREATE TABLE IF NOT EXISTS admin_notification_preferences (
	admin_id INTEGER PRIMARY KEY,
	preferences_json TEXT NOT NULL DEFAULT '{}',
	updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
	FOREIGN KEY (admin_id) REFERENCES admins(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS admin_preferences (
	admin_id INTEGER NOT NULL,
	preference_key TEXT NOT NULL,
	preference_value TEXT NOT NULL,
	updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
	PRIMARY KEY (admin_id, preference_key),
	FOREIGN KEY (admin_id) REFERENCES admins(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS admin_sessions (
	id TEXT PRIMARY KEY,
	admin_id INTEGER NOT NULL,
	auth_method TEXT NOT NULL DEFAULT 'password' CHECK (auth_method IN ('password', 'server_token')),
	must_change_password INTEGER NOT NULL DEFAULT 0,
	ip_address TEXT NOT NULL,
	user_agent TEXT,
	saml_provider TEXT,
	saml_name_id TEXT,
	saml_session_index TEXT,
	created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
	expires_at INTEGER NOT NULL,
	last_active INTEGER NOT NULL DEFAULT (strftime('%s', 'now'))
);

CREATE INDEX IF NOT EXISTS idx_admin_sessions_admin ON admin_sessions(admin_id);
CREATE INDEX IF NOT EXISTS idx_admin_sessions_expires ON admin_sessions(expires_at);

CREATE TABLE IF NOT EXISTS password_history (
	account_kind TEXT NOT NULL CHECK (account_kind IN ('admin', 'user')),
	account_id TEXT NOT NULL,
	hash TEXT NOT NULL,
	created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_password_history_owner ON password_history(account_kind, account_id, created_at DESC);

CREATE TABLE IF NOT EXISTS invites (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	kind TEXT NOT NULL CHECK (kind IN ('user', 'server_admin')),
	code_hash TEXT NOT NULL UNIQUE,
	username TEXT,
	role TEXT NOT NULL,
	max_uses INTEGER NOT NULL CHECK (max_uses>=0),
	use_count INTEGER NOT NULL DEFAULT 0 CHECK (use_count>=0),
	status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'used', 'revoked', 'expired')),
	revoked_at INTEGER,
	expires_at INTEGER NOT NULL,
	created_by INTEGER NOT NULL,
	created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
	CHECK ((kind='user' AND ((username IS NOT NULL AND username<>'' AND max_uses=1) OR (username IS NULL AND status='revoked'))) OR (kind='server_admin' AND username IS NULL))
);
CREATE INDEX IF NOT EXISTS idx_invites_kind_status_expiry ON invites(kind,status,expires_at);

CREATE TABLE IF NOT EXISTS system_settings (
	key TEXT PRIMARY KEY,
	value TEXT NOT NULL,
	updated_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now'))
);

CREATE TABLE IF NOT EXISTS maintenance_probe (
	id INTEGER PRIMARY KEY CHECK (id = 1),
	nonce TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS app_secrets (
	name TEXT PRIMARY KEY,
	value TEXT NOT NULL,
	version INTEGER NOT NULL DEFAULT 1,
	updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS app_secret_revocations (
	name TEXT NOT NULL,
	version INTEGER NOT NULL,
	node_id TEXT NOT NULL,
	revoked_at TEXT NOT NULL,
	PRIMARY KEY(name, version, node_id)
);

CREATE TABLE IF NOT EXISTS password_reset_tokens (
	user_id INTEGER PRIMARY KEY,
	token_hash TEXT NOT NULL UNIQUE,
	expires_at TIMESTAMP NOT NULL,
	created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
	FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS email_verifications (
	token_hash TEXT PRIMARY KEY,
	user_type TEXT NOT NULL DEFAULT 'user',
	user_id INTEGER NOT NULL,
	purpose TEXT NOT NULL DEFAULT 'registration',
	email TEXT,
	pending_email TEXT,
	expires_at TIMESTAMP NOT NULL,
	created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS user_activations (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	token_hash TEXT NOT NULL UNIQUE,
	user_id INTEGER NOT NULL,
	created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
	expires_at TIMESTAMP NOT NULL,
	used_at TIMESTAMP,
	FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_user_activations_user ON user_activations(user_id);
CREATE INDEX IF NOT EXISTS idx_user_activations_expires ON user_activations(expires_at);

CREATE INDEX IF NOT EXISTS idx_password_reset_expiry ON password_reset_tokens(expires_at);

CREATE TABLE IF NOT EXISTS security_reports (
	tracking_id TEXT PRIMARY KEY,
	id_window INTEGER NOT NULL,
	severity TEXT NOT NULL,
	component TEXT NOT NULL,
	status TEXT NOT NULL DEFAULT 'received',
	body_enc BLOB NOT NULL,
	body_alg TEXT NOT NULL,
	contact_enc BLOB,
	credit_pref TEXT NOT NULL DEFAULT 'no',
	credit_name TEXT,
	researcher_comment TEXT NOT NULL DEFAULT '',
	disclosure_date DATE,
	cve_requested INTEGER NOT NULL DEFAULT 0,
	token_hash TEXT NOT NULL,
	token_last_used DATE,
	created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
	updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
	closed_at TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_security_reports_status ON security_reports(status, created_at);

CREATE TABLE IF NOT EXISTS captcha_challenges (
	id VARCHAR(32) PRIMARY KEY,
	answer_hash VARCHAR(64) NOT NULL,
	expires_at TIMESTAMP NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_captcha_challenges_expires ON captcha_challenges(expires_at);

CREATE TABLE IF NOT EXISTS security_thanks (
	tracking_id TEXT PRIMARY KEY,
	credit TEXT NOT NULL,
	handle TEXT,
	visible BOOLEAN NOT NULL DEFAULT TRUE,
	severity TEXT NOT NULL,
	disclosed_on DATE NOT NULL
);

CREATE TABLE IF NOT EXISTS security_keypair_metadata (
	id INTEGER PRIMARY KEY CHECK (id = 1),
	fingerprint TEXT NOT NULL,
	created_at TIMESTAMP NOT NULL,
	expires_at TIMESTAMP NOT NULL,
	last_rotated_at TIMESTAMP,
	keyservers_published TEXT NOT NULL DEFAULT '[]',
	revoked INTEGER NOT NULL DEFAULT 0
);
`

	if _, postgres := s.dialect.(postgresQueryDialect); postgres {
		if err := s.migrateRemoteConfigSchema("postgres"); err != nil {
			return err
		}
		if err := s.migratePostgres(schema); err != nil {
			return err
		}
		if err := s.migrateInviteLifecycle(); err != nil {
			return err
		}
		if err := s.migrateManagedAgents(); err != nil {
			return err
		}
		return s.checkRequiredSchema(context.Background(), schema)
	}
	if _, mysql := s.dialect.(mysqlQueryDialect); mysql {
		if err := s.migrateRemoteConfigSchema("mysql"); err != nil {
			return err
		}
		if err := s.migrateMySQL(schema); err != nil {
			return err
		}
		if err := s.migrateInviteLifecycle(); err != nil {
			return err
		}
		if err := s.migrateManagedAgents(); err != nil {
			return err
		}
		return s.checkRequiredSchema(context.Background(), schema)
	}
	if _, mssql := s.dialect.(mssqlQueryDialect); mssql {
		if err := s.migrateRemoteConfigSchema("mssql"); err != nil {
			return err
		}
		if err := s.migrateMSSQL(schema); err != nil {
			return err
		}
		if err := s.migrateInviteLifecycle(); err != nil {
			return err
		}
		if err := s.migrateManagedAgents(); err != nil {
			return err
		}
		return s.checkRequiredSchema(context.Background(), schema)
	}
	var err error
	schema, err = sqliteSchemaForStoredUserKey(s.db, schema)
	if err != nil {
		return fmt.Errorf("adapt SQLite reference columns to stored user key type: %w", err)
	}
	s.deferSchemaIndexes = true
	defer func() { s.deferSchemaIndexes = false }()
	if err := executeSQLiteSchemaTables(s.db, schema, nil); err != nil {
		return err
	}
	if err := s.migrateLegacyUserActivationTokens(); err != nil {
		return err
	}
	if s.ownsServerDatabase {
		if err := executeServerSchema(s.server(), schema); err != nil {
			return err
		}
	}
	if err := s.migrateManagedAgents(); err != nil {
		return err
	}
	// Phase 2 adds every canonical column before any data migration can read it.
	if err := s.addSQLiteCanonicalColumns(); err != nil {
		return fmt.Errorf("adding canonical SQLite columns: %w", err)
	}
	if err := s.migrateInviteLifecycle(); err != nil {
		return err
	}
	for _, role := range builtInUserRoles {
		permissions, err := json.Marshal(role.Permissions)
		if err != nil {
			return err
		}
		if _, err := writeStoreExecWithTimeout(context.Background(), s.db, 5*time.Minute, `INSERT OR IGNORE INTO server_roles(id,name,permissions_json,builtin) VALUES(?,?,?,1)`, role.ID, role.Name, string(permissions)); err != nil {
			return err
		}
	}
	if err := s.migrateRemoteConfigSchema("sqlite"); err != nil {
		return err
	}
	if err := s.migrateAppSecrets(s.db); err != nil {
		return err
	}
	if s.ownsServerDatabase {
		if err := s.migrateAppSecrets(s.server()); err != nil {
			return fmt.Errorf("migrating server application secrets: %w", err)
		}
	}
	if err := s.migrateUserSettings(); err != nil {
		return err
	}
	if err := s.migrateAPITokenStorage(); err != nil {
		return err
	}
	if err := s.migrateAPITokenPolicy(); err != nil {
		return err
	}
	if err := s.migrateSessionStorage(); err != nil {
		return err
	}
	if err := s.migratePasskeys(); err != nil {
		return err
	}
	columns, err := s.db.Query(`SELECT owner_token_hash FROM speed_tests LIMIT 0`)
	if err != nil {
		if _, migrateErr := writeStoreExecWithTimeout(context.Background(), s.db, 5*time.Minute, `ALTER TABLE speed_tests ADD COLUMN owner_token_hash TEXT`); migrateErr != nil {
			return migrateErr
		}
	} else {
		if err := columns.Close(); err != nil {
			return fmt.Errorf("closing speed-test column query: %w", err)
		}
	}
	preferenceRows, err := s.db.Query(`PRAGMA table_info(user_preferences)`)
	if err != nil {
		return err
	}
	preferenceColumns := make(map[string]bool)
	for preferenceRows.Next() {
		var index, notNull, primaryKey int
		var name, dataType string
		var defaultValue any
		if err := preferenceRows.Scan(&index, &name, &dataType, &notNull, &defaultValue, &primaryKey); err != nil {
			return errors.Join(err, preferenceRows.Close())
		}
		preferenceColumns[name] = true
	}
	if err := preferenceRows.Close(); err != nil {
		return err
	}
	for _, column := range []struct{ name, definition string }{{"email_session", "INTEGER NOT NULL DEFAULT 1"}, {"email_newsletter", "INTEGER NOT NULL DEFAULT 0"}, {"notification_webui_json", `TEXT NOT NULL DEFAULT '{"api_token_created":true,"api_token_revoked":true,"profile_updated":true}'`}, {"notification_email_json", `TEXT NOT NULL DEFAULT '{"password_changed":true,"two_factor_changed":true,"login_alert":true}'`}} {
		if !preferenceColumns[column.name] {
			if _, err := writeStoreExecWithTimeout(context.Background(), s.db, 5*time.Minute, `ALTER TABLE user_preferences ADD COLUMN `+column.name+` `+column.definition); err != nil {
				return err
			}
		}
	}
	if err := s.migrateUserPrimaryKey(); err != nil {
		return err
	}
	if err := s.addSQLiteCanonicalColumns(); err != nil {
		return fmt.Errorf("restoring canonical SQLite columns after user ID conversion: %w", err)
	}
	if err := s.migratePasskeys(); err != nil {
		return fmt.Errorf("migrating passkeys after user ID conversion: %w", err)
	}
	if err := s.migrateTOTPStorage(); err != nil {
		return err
	}
	if err := s.migrateSharedRecoveryKeys(); err != nil {
		return err
	}
	if err := s.migrateReauthenticationProofs(); err != nil {
		return err
	}
	if err := s.migrateUnifiedTokenStore(); err != nil {
		return err
	}
	if err := ensureSQLiteColumns(s.db, "tokens", []struct{ name, definition string }{{"token_last4", "TEXT NOT NULL DEFAULT ''"}}); err != nil {
		return err
	}
	if err := s.migrateExternalIdentity(); err != nil {
		return err
	}
	if err := ensureSQLiteColumns(s.db, "admin_sessions", []struct{ name, definition string }{{"auth_method", "TEXT NOT NULL DEFAULT 'password' CHECK (auth_method IN ('password', 'server_token'))"}}); err != nil {
		return err
	}
	if err := ensureSQLiteColumns(s.db, "partial_sessions", []struct{ name, definition string }{{"auth_method", "TEXT NOT NULL DEFAULT 'password'"}}); err != nil {
		return err
	}
	if err := ensureSQLiteColumns(s.db, "users", []struct{ name, definition string }{{"password_changed_at", "TIMESTAMP"}, {"must_change_password", "INTEGER NOT NULL DEFAULT 0"}, {"account_status", "TEXT NOT NULL DEFAULT 'active'"}}); err != nil {
		return err
	}
	if err := ensureSQLiteColumns(s.db, "users", []struct{ name, definition string }{
		{"avatar_type", "TEXT NOT NULL DEFAULT 'gravatar'"}, {"role", "TEXT NOT NULL DEFAULT 'user'"},
		{"source", "TEXT NOT NULL DEFAULT 'local'"}, {"external_id", "TEXT"}, {"saml_name_id", "TEXT"},
		{"saml_session_index", "TEXT"}, {"groups", "TEXT NOT NULL DEFAULT '[]'"}, {"last_sync", "TIMESTAMP"},
		{"approved", "INTEGER NOT NULL DEFAULT 1"}, {"disabled", "INTEGER NOT NULL DEFAULT 0"},
		{"updated_at", "TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP"},
	}); err != nil {
		return err
	}
	if err := ensureSQLiteColumns(s.db, "users", []struct{ name, definition string }{{"role_id", "INTEGER REFERENCES server_roles(id)"}}); err != nil {
		return err
	}
	if _, err := writeStoreExecWithTimeout(context.Background(), s.db, 5*time.Minute, `UPDATE users SET role_id=(SELECT id FROM server_roles WHERE name=users.role) WHERE role_id IS NULL AND role IN ('admin','moderator','user')`); err != nil {
		return err
	}
	if err := ensureSQLiteColumns(s.db, "admins", []struct{ name, definition string }{{"password_changed_at", "INTEGER"}, {"must_change_password", "INTEGER NOT NULL DEFAULT 0"}, {"email_verified", "INTEGER NOT NULL DEFAULT 1"}, {"notification_email", "TEXT"}, {"notification_email_verified", "INTEGER NOT NULL DEFAULT 1"}}); err != nil {
		return err
	}
	if err := ensureSQLiteColumns(s.db, "sessions", []struct{ name, definition string }{{"must_change_password", "INTEGER NOT NULL DEFAULT 0"}}); err != nil {
		return err
	}
	if err := ensureSQLiteColumns(s.db, "admin_sessions", []struct{ name, definition string }{{"must_change_password", "INTEGER NOT NULL DEFAULT 0"}}); err != nil {
		return err
	}
	if err := ensureSQLiteColumns(s.db, "webauthn_challenges", []struct{ name, definition string }{{"purpose", "TEXT NOT NULL DEFAULT ''"}, {"fingerprint", "TEXT NOT NULL DEFAULT ''"}, {"origin", "TEXT NOT NULL DEFAULT ''"}, {"rp_id", "TEXT NOT NULL DEFAULT ''"}}); err != nil {
		return err
	}
	if err := s.migrateUserDataAuditSubjects(); err != nil {
		return err
	}
	if s.ownsServerDatabase {
		if err := ensureSQLiteColumns(s.server(), "admin_sessions", []struct{ name, definition string }{
			{"auth_method", "TEXT NOT NULL DEFAULT 'password' CHECK (auth_method IN ('password', 'server_token'))"},
			{"must_change_password", "INTEGER NOT NULL DEFAULT 0"},
			{"saml_provider", "TEXT"}, {"saml_name_id", "TEXT"}, {"saml_session_index", "TEXT"},
		}); err != nil {
			return err
		}
		if err := ensureSQLiteColumns(s.server(), "security_thanks", []struct{ name, definition string }{
			{"handle", "TEXT"}, {"visible", "BOOLEAN NOT NULL DEFAULT TRUE"},
		}); err != nil {
			return err
		}
		if err := s.moveLegacyServerTables(); err != nil {
			return fmt.Errorf("moving server-owned tables from users database: %w", err)
		}
	}
	userTables := schemaTablesExcept(schema, nil)
	if s.ownsServerDatabase {
		userTables = schemaTablesExcept(schema, serverOwnedSQLiteTables)
	}
	if err := executeSQLiteSchemaIndexes(s.db, schema, userTables); err != nil {
		return err
	}
	if s.ownsServerDatabase {
		if err := executeSQLiteSchemaIndexes(s.server(), schema, serverOwnedSQLiteTables); err != nil {
			return err
		}
	}
	if err := s.flushDeferredSchemaIndexes(); err != nil {
		return err
	}
	for _, statement := range []string{
		`CREATE TRIGGER IF NOT EXISTS users_role_id_required_insert BEFORE INSERT ON users WHEN NEW.role_id IS NULL BEGIN SELECT RAISE(ABORT,'user role is required'); END`,
		`CREATE TRIGGER IF NOT EXISTS users_role_id_required_update BEFORE UPDATE OF role_id ON users WHEN NEW.role_id IS NULL BEGIN SELECT RAISE(ABORT,'user role is required'); END`,
	} {
		if _, err := writeStoreExecWithTimeout(context.Background(), s.db, 5*time.Minute, statement); err != nil {
			return fmt.Errorf("creating user-role constraint: %w", err)
		}
	}
	return s.checkRequiredSchema(context.Background(), schema)
}

func (s *SQLiteStore) checkRequiredSchema(ctx context.Context, schema string) error {
	expected := schemaExpectedColumns(schema)
	for table, expectedColumns := range expected {
		lookupTable := table
		if s.dialect != nil {
			lookupTable = postgresRemoteTableName(table)
		}
		database := s.db
		if s.ownsServerDatabase {
			if _, serverOwned := serverOwnedSQLiteTables[table]; serverOwned {
				database = s.server()
			}
		}
		if database == nil {
			return fmt.Errorf("required database schema table %s is unavailable", table)
		}
		columns := make(map[string]struct{})
		var rows *sql.Rows
		var err error
		if database.dialect == nil {
			quoted := `"` + strings.ReplaceAll(lookupTable, `"`, `""`) + `"`
			rows, err = database.QueryContext(ctx, `PRAGMA table_info(`+quoted+`)`)
		} else if _, postgres := database.dialect.(postgresQueryDialect); postgres {
			rows, err = database.QueryContext(ctx, `SELECT column_name FROM information_schema.columns WHERE table_schema=current_schema() AND table_name=?`, lookupTable)
		} else if _, mysql := database.dialect.(mysqlQueryDialect); mysql {
			rows, err = database.QueryContext(ctx, `SELECT column_name FROM information_schema.columns WHERE table_schema=DATABASE() AND table_name=?`, lookupTable)
		} else {
			rows, err = database.QueryContext(ctx, `SELECT column_name FROM information_schema.columns WHERE table_schema=SCHEMA_NAME() AND table_name=?`, lookupTable)
		}
		if err != nil {
			return err
		}
		for rows.Next() {
			var name string
			if database.dialect == nil {
				var ordinal int
				var kind string
				var notNull, primaryKey int
				var defaultValue any
				if err := rows.Scan(&ordinal, &name, &kind, &notNull, &defaultValue, &primaryKey); err != nil {
					_ = rows.Close()
					return err
				}
			} else if err := rows.Scan(&name); err != nil {
				_ = rows.Close()
				return err
			}
			columns[strings.ToLower(name)] = struct{}{}
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return err
		}
		if err := rows.Close(); err != nil {
			return err
		}
		for _, column := range expectedColumns {
			if _, exists := columns[strings.ToLower(column)]; !exists {
				return fmt.Errorf("%w: %s.%s", ErrDatabaseSchemaAnomaly, table, column)
			}
		}
	}
	return nil
}

func schemaExpectedColumns(schema string) map[string][]string {
	result := make(map[string][]string)
	for _, statement := range strings.Split(schema, ";") {
		upper := strings.ToUpper(strings.TrimSpace(statement))
		if !strings.HasPrefix(upper, "CREATE TABLE IF NOT EXISTS") {
			continue
		}
		table := schemaStatementTable(statement)
		start := strings.Index(statement, "(")
		if table == "" || start < 0 {
			continue
		}
		depth, quote, end := 0, byte(0), -1
		for index := start; index < len(statement); index++ {
			char := statement[index]
			if quote != 0 {
				if char == quote && (index+1 >= len(statement) || statement[index+1] != quote) {
					quote = 0
				} else if char == quote && index+1 < len(statement) {
					index++
				}
				continue
			}
			if char == '\'' || char == '"' || char == '`' {
				quote = char
				continue
			}
			if char == '(' {
				depth++
			} else if char == ')' {
				depth--
				if depth == 0 {
					end = index
					break
				}
			}
		}
		if end < 0 {
			continue
		}
		for _, definition := range splitSchemaColumns(statement[start+1 : end]) {
			fields := strings.Fields(strings.TrimSpace(definition))
			if len(fields) == 0 {
				continue
			}
			name := strings.Trim(fields[0], "`\"[]")
			upperName := strings.ToUpper(name)
			if strings.HasPrefix(upperName, "CONSTRAINT") || strings.HasPrefix(upperName, "PRIMARY") || strings.HasPrefix(upperName, "UNIQUE") || strings.HasPrefix(upperName, "CHECK") || strings.HasPrefix(upperName, "FOREIGN") {
				continue
			}
			result[table] = append(result[table], name)
		}
	}
	return result
}

func splitSchemaColumns(definition string) []string {
	parts := make([]string, 0)
	start, depth, quote := 0, 0, byte(0)
	for index := 0; index < len(definition); index++ {
		char := definition[index]
		if quote != 0 {
			if char == quote {
				if index+1 < len(definition) && definition[index+1] == quote {
					index++
				} else {
					quote = 0
				}
			}
			continue
		}
		if char == '\'' || char == '"' || char == '`' {
			quote = char
		} else if char == '(' {
			depth++
		} else if char == ')' {
			depth--
		} else if char == ',' && depth == 0 {
			parts = append(parts, definition[start:index])
			start = index + 1
		}
	}
	return append(parts, definition[start:])
}

func (s *SQLiteStore) addSQLiteCanonicalColumns() error {
	userColumns := map[string][]struct{ name, definition string }{
		"users": {
			{"display_name", "TEXT"}, {"bio", "TEXT"}, {"location", "TEXT"}, {"website", "TEXT"}, {"avatar_url", "TEXT"},
			{"avatar_type", "TEXT NOT NULL DEFAULT 'gravatar' CHECK (avatar_type IN ('gravatar', 'upload'))"},
			{"email_verified", "INTEGER NOT NULL DEFAULT 1"}, {"notification_email", "TEXT"}, {"notification_email_verified", "INTEGER NOT NULL DEFAULT 1"},
			{"timezone", "TEXT"}, {"language", "TEXT NOT NULL DEFAULT 'en'"}, {"visibility", "TEXT NOT NULL DEFAULT 'public'"},
			{"org_visibility", "INTEGER NOT NULL DEFAULT 1"}, {"password_changed_at", "TIMESTAMP"}, {"must_change_password", "INTEGER NOT NULL DEFAULT 0"}, {"account_status", "TEXT NOT NULL DEFAULT 'active'"},
			{"role", "TEXT NOT NULL DEFAULT 'user'"}, {"role_id", "INTEGER REFERENCES server_roles(id)"}, {"source", "TEXT NOT NULL DEFAULT 'local'"},
			{"external_id", "TEXT"}, {"saml_name_id", "TEXT"}, {"saml_session_index", "TEXT"}, {"groups", "TEXT NOT NULL DEFAULT '[]'"},
			{"last_sync", "TIMESTAMP"}, {"approved", "INTEGER NOT NULL DEFAULT 1"}, {"disabled", "INTEGER NOT NULL DEFAULT 0"},
			{"share_show_username", "INTEGER DEFAULT 0"}, {"updated_at", "TIMESTAMP"}, {"last_login", "TIMESTAMP"},
		},
		"admins": {
			{"password_changed_at", "INTEGER"}, {"must_change_password", "INTEGER NOT NULL DEFAULT 0"}, {"email_verified", "INTEGER NOT NULL DEFAULT 1"},
			{"notification_email", "TEXT"}, {"notification_email_verified", "INTEGER NOT NULL DEFAULT 1"}, {"source", "TEXT NOT NULL DEFAULT 'local'"},
			{"external_id", "TEXT"}, {"saml_name_id", "TEXT"}, {"saml_session_index", "TEXT"}, {"groups", "TEXT NOT NULL DEFAULT '[]'"}, {"last_sync", "INTEGER"},
		},
		"speed_tests": {{"owner_token_hash", "TEXT"}},
		"user_preferences": {
			{"email_session", "INTEGER NOT NULL DEFAULT 1"}, {"email_newsletter", "INTEGER NOT NULL DEFAULT 0"},
			{"notification_webui_json", `TEXT NOT NULL DEFAULT '{"api_token_created":true,"api_token_revoked":true,"profile_updated":true}'`},
			{"notification_email_json", `TEXT NOT NULL DEFAULT '{"password_changed":true,"two_factor_changed":true,"login_alert":true}'`},
		},
		"sessions":            {{"must_change_password", "INTEGER NOT NULL DEFAULT 0"}, {"saml_provider", "TEXT"}, {"saml_name_id", "TEXT"}, {"saml_session_index", "TEXT"}, {"source", "TEXT NOT NULL DEFAULT 'local'"}, {"idp_sid", "TEXT"}, {"idp_sub", "TEXT"}},
		"partial_sessions":    {{"auth_method", "TEXT NOT NULL DEFAULT 'password'"}},
		"passkeys":            {{"active", "INTEGER NOT NULL DEFAULT 1"}, {"state", "TEXT NOT NULL DEFAULT 'active' CHECK (state IN ('pending_ack','active'))"}, {"pending_expires_at", "INTEGER"}},
		"tokens":              {{"token_last4", "TEXT NOT NULL DEFAULT ''"}},
		"email_verifications": {{"user_type", "TEXT NOT NULL DEFAULT 'user'"}, {"purpose", "TEXT NOT NULL DEFAULT 'registration'"}, {"email", "TEXT"}, {"pending_email", "TEXT"}},
		"webauthn_challenges": {{"purpose", "TEXT NOT NULL DEFAULT ''"}, {"fingerprint", "TEXT NOT NULL DEFAULT ''"}, {"origin", "TEXT NOT NULL DEFAULT ''"}, {"rp_id", "TEXT NOT NULL DEFAULT ''"}},
	}
	if !s.ownsServerDatabase {
		userColumns["admin_sessions"] = []struct{ name, definition string }{{"auth_method", "TEXT NOT NULL DEFAULT 'password' CHECK (auth_method IN ('password', 'server_token'))"}, {"must_change_password", "INTEGER NOT NULL DEFAULT 0"}, {"saml_provider", "TEXT"}, {"saml_name_id", "TEXT"}, {"saml_session_index", "TEXT"}, {"source", "TEXT NOT NULL DEFAULT 'local'"}, {"idp_sid", "TEXT"}, {"idp_sub", "TEXT"}}
		userColumns["security_thanks"] = []struct{ name, definition string }{{"handle", "TEXT"}, {"visible", "BOOLEAN NOT NULL DEFAULT TRUE"}}
		userColumns["app_secrets"] = []struct{ name, definition string }{{"version", "INTEGER NOT NULL DEFAULT 1"}}
	}
	for table, columns := range userColumns {
		exists, err := s.sqliteTableExists(table)
		if err != nil {
			return fmt.Errorf("checking table %s: %w", table, err)
		}
		if !exists {
			continue
		}
		if err := ensureSQLiteColumns(s.db, table, columns); err != nil {
			return fmt.Errorf("table %s: %w", table, err)
		}
	}
	if s.ownsServerDatabase {
		for table, columns := range map[string][]struct{ name, definition string }{
			"admin_sessions":  {{"auth_method", "TEXT NOT NULL DEFAULT 'password' CHECK (auth_method IN ('password', 'server_token'))"}, {"must_change_password", "INTEGER NOT NULL DEFAULT 0"}, {"saml_provider", "TEXT"}, {"saml_name_id", "TEXT"}, {"saml_session_index", "TEXT"}, {"source", "TEXT NOT NULL DEFAULT 'local'"}, {"idp_sid", "TEXT"}, {"idp_sub", "TEXT"}},
			"security_thanks": {{"handle", "TEXT"}, {"visible", "BOOLEAN NOT NULL DEFAULT TRUE"}},
			"app_secrets":     {{"version", "INTEGER NOT NULL DEFAULT 1"}},
		} {
			exists, err := s.sqliteTableExistsIn(s.server(), table)
			if err != nil {
				return fmt.Errorf("checking server table %s: %w", table, err)
			}
			if !exists {
				continue
			}
			if err := ensureSQLiteColumns(s.server(), table, columns); err != nil {
				return fmt.Errorf("server table %s: %w", table, err)
			}
		}
	}
	var userIDType string
	if err := s.db.QueryRow(`SELECT type FROM pragma_table_info('users') WHERE name='id'`).Scan(&userIDType); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if strings.ToUpper(userIDType) != "INTEGER" {
		if err := ensureSQLiteColumns(s.db, "users", []struct{ name, definition string }{{"totp_secret", "TEXT NOT NULL DEFAULT ''"}, {"totp_enabled", "INTEGER NOT NULL DEFAULT 0"}}); err != nil {
			return fmt.Errorf("legacy user TOTP columns: %w", err)
		}
	}
	for _, table := range []string{"user_totp_secrets", "admin_totp_secrets"} {
		exists, err := s.sqliteTableExists(table)
		if err != nil {
			return err
		}
		if exists {
			if err := ensureSQLiteColumns(s.db, table, []struct{ name, definition string }{{"acknowledgement_id", "TEXT NOT NULL DEFAULT ''"}}); err != nil {
				return fmt.Errorf("legacy TOTP table %s: %w", table, err)
			}
		}
	}
	return nil
}

var serverOwnedSQLiteTables = map[string]struct{}{
	"rate_limit_counters":            {},
	"admin_notifications":            {},
	"admin_notification_preferences": {},
	"breach_notifications":           {},
	"compliance_breaches":            {},
	"compliance_breach_events":       {},
	"compliance_reports":             {},
	"compliance_state_meta":          {},
	"admin_preferences":              {},
	"admin_sessions":                 {},
	"maintenance_probe":              {},
	"system_settings":                {},
	"app_secrets":                    {},
	"app_secret_revocations":         {},
	"security_reports":               {},
	"captcha_challenges":             {},
	"security_thanks":                {},
	"security_keypair_metadata":      {},
}

func executeServerSchema(database *instrumentedDB, schema string) error {
	for _, statement := range strings.Split(schema, ";") {
		statement = strings.TrimSpace(statement)
		if statement == "" || !strings.HasPrefix(strings.ToUpper(statement), "CREATE TABLE IF NOT EXISTS") {
			continue
		}
		table := schemaStatementTable(statement)
		if _, serverOwned := serverOwnedSQLiteTables[table]; !serverOwned {
			continue
		}
		statement = sqliteCrossDatabaseForeignKey.ReplaceAllString(statement, "")
		if _, err := writeStoreExecWithTimeout(context.Background(), database, 5*time.Minute, statement); err != nil {
			return fmt.Errorf("creating server table schema for %s with statement %q: %w", table, statement, err)
		}
	}
	return nil
}

func executeSQLiteSchemaTables(database *instrumentedDB, schema string, selected map[string]struct{}) error {
	for _, statement := range strings.Split(schema, ";") {
		statement = strings.TrimSpace(statement)
		if statement == "" || !strings.HasPrefix(strings.ToUpper(statement), "CREATE TABLE IF NOT EXISTS") {
			continue
		}
		table := schemaStatementTable(statement)
		if selected != nil {
			if _, found := selected[table]; !found {
				continue
			}
		}
		statement = sqliteCrossDatabaseForeignKey.ReplaceAllString(statement, "")
		if _, err := writeStoreExecWithTimeout(context.Background(), database, 5*time.Minute, statement); err != nil {
			return fmt.Errorf("creating table schema for %s with statement %q: %w", table, statement, err)
		}
	}
	return nil
}

func executeSQLiteSchemaIndexes(database *instrumentedDB, schema string, selected map[string]struct{}) error {
	for _, statement := range strings.Split(schema, ";") {
		statement = strings.TrimSpace(statement)
		upper := strings.ToUpper(statement)
		if statement == "" || (!strings.HasPrefix(upper, "CREATE INDEX") && !strings.HasPrefix(upper, "CREATE UNIQUE INDEX")) {
			continue
		}
		table := schemaStatementTable(statement)
		if selected != nil {
			if _, found := selected[table]; !found {
				continue
			}
		}
		if _, err := writeStoreExecWithTimeout(context.Background(), database, 5*time.Minute, statement); err != nil {
			return fmt.Errorf("creating schema index on %s with statement %q: %w", table, statement, err)
		}
	}
	return nil
}

func schemaTablesExcept(schema string, excluded map[string]struct{}) map[string]struct{} {
	tables := make(map[string]struct{})
	for _, statement := range strings.Split(schema, ";") {
		statement = strings.TrimSpace(statement)
		if statement == "" || !strings.HasPrefix(strings.ToUpper(statement), "CREATE TABLE IF NOT EXISTS") {
			continue
		}
		table := schemaStatementTable(statement)
		if _, omit := excluded[table]; !omit {
			tables[table] = struct{}{}
		}
	}
	return tables
}

var sqliteCrossDatabaseForeignKey = regexp.MustCompile(`(?is),?\s*FOREIGN KEY\s*\([^)]*\)\s*REFERENCES\s+(?:admins|users)\s*\([^)]*\)(?:\s+ON DELETE\s+(?:CASCADE|SET NULL|NO ACTION|RESTRICT))?`)

func schemaStatementTable(statement string) string {
	fields := strings.Fields(statement)
	for index := range fields {
		if strings.EqualFold(strings.Trim(fields[index], "`\""), "TABLE") {
			if index+1 < len(fields) && strings.EqualFold(strings.Trim(fields[index+1], "`\""), "IF") {
				return strings.Trim(fields[index+4], "`\"()")
			}
			if index+1 < len(fields) {
				return strings.Trim(fields[index+1], "`\"()")
			}
		}
		if strings.EqualFold(strings.Trim(fields[index], "`\""), "ON") && index+1 < len(fields) {
			table := strings.Trim(fields[index+1], "`\"")
			if name, _, found := strings.Cut(table, "("); found {
				table = name
			}
			return strings.Trim(table, "`\"")
		}
	}
	return ""
}

func (s *SQLiteStore) moveLegacyServerTables() error {
	rows, err := s.db.Query(`PRAGMA database_list`)
	if err != nil {
		return err
	}
	attached := false
	for rows.Next() {
		var sequence int
		var name, path string
		if err := rows.Scan(&sequence, &name, &path); err != nil {
			return errors.Join(err, rows.Close())
		}
		if name == "server" && filepath.Clean(path) == filepath.Clean(s.serverPath) {
			attached = true
		}
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if !attached {
		if _, err := s.db.Exec(`ATTACH DATABASE ? AS server`, s.serverPath); err != nil {
			return fmt.Errorf("attaching server database for ownership migration: %w", err)
		}
	}

	err = writeStoreTransactionWithTimeout(context.Background(), s.db, 5*time.Minute, func(tx sqlTransaction) error {
		tables := make([]string, 0, len(serverOwnedSQLiteTables))
		for table := range serverOwnedSQLiteTables {
			tables = append(tables, table)
		}
		sort.Strings(tables)
		for _, table := range tables {
			var exists int
			if err := tx.QueryRow(`SELECT COUNT(*) FROM main.sqlite_master WHERE type='table' AND name=?`, table).Scan(&exists); err != nil {
				return err
			}
			if exists == 0 {
				continue
			}
			columns, err := sqliteTableColumns(tx, "main", table)
			if err != nil {
				return err
			}
			if len(columns) == 0 {
				return fmt.Errorf("server table %s has no columns", table)
			}
			serverColumns, err := sqliteTableColumns(tx, "server", table)
			if err != nil {
				return err
			}
			if !containsAllColumns(serverColumns, columns) {
				return fmt.Errorf("server table %s has incompatible legacy columns", table)
			}
			quotedColumns := make([]string, len(columns))
			for index, column := range columns {
				quotedColumns[index] = `"` + strings.ReplaceAll(column, `"`, `""`) + `"`
			}
			columnList := strings.Join(quotedColumns, ",")
			if _, err := tx.Exec(`INSERT OR IGNORE INTO server."` + table + `" (` + columnList + `) SELECT ` + columnList + ` FROM main."` + table + `"`); err != nil {
				return fmt.Errorf("copying legacy server table %s: %w", table, err)
			}
			var missing int
			query := `SELECT COUNT(*) FROM (SELECT ` + columnList + ` FROM main."` + table + `" EXCEPT SELECT ` + columnList + ` FROM server."` + table + `")`
			if err := tx.QueryRow(query).Scan(&missing); err != nil {
				return fmt.Errorf("verifying server table %s copy: %w", table, err)
			}
			if missing != 0 {
				return fmt.Errorf("server table %s copy did not preserve %d legacy rows", table, missing)
			}
			if _, err := tx.Exec(`DROP TABLE main."` + table + `"`); err != nil {
				return fmt.Errorf("removing legacy server table %s: %w", table, err)
			}
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("running ownership migration: %w", err)
	}
	return nil
}

func containsAllColumns(available, requested []string) bool {
	set := make(map[string]struct{}, len(available))
	for _, column := range available {
		set[column] = struct{}{}
	}
	for _, column := range requested {
		if _, ok := set[column]; !ok {
			return false
		}
	}
	return true
}

func sqliteTableColumns(tx interface {
	Query(string, ...any) (*sql.Rows, error)
}, database, table string) ([]string, error) {
	if database != "main" && database != "server" {
		return nil, fmt.Errorf("invalid database alias %q", database)
	}
	rows, err := tx.Query(`PRAGMA ` + database + `.table_info("` + strings.ReplaceAll(table, `"`, `""`) + `")`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var columns []string
	for rows.Next() {
		var ordinal, notNull, primaryKey int
		var name, dataType string
		var defaultValue any
		if err := rows.Scan(&ordinal, &name, &dataType, &notNull, &defaultValue, &primaryKey); err != nil {
			return nil, err
		}
		columns = append(columns, name)
	}
	return columns, rows.Err()
}

func (s *SQLiteStore) migrateUserDataAuditSubjects() error {
	return s.migratePrivacyRequestStorage()
}

func (s *SQLiteStore) migrateAppSecrets(database *instrumentedDB) error {
	rows, err := database.Query(`PRAGMA table_info(app_secrets)`)
	if err != nil {
		return err
	}
	hasVersion := false
	for rows.Next() {
		var index, notNull, primaryKey int
		var name, dataType string
		var defaultValue any
		if err := rows.Scan(&index, &name, &dataType, &notNull, &defaultValue, &primaryKey); err != nil {
			return errors.Join(err, rows.Close())
		}
		if name == "version" {
			hasVersion = true
		}
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if !hasVersion {
		if _, err := writeStoreExecWithTimeout(context.Background(), database, 5*time.Minute, `ALTER TABLE app_secrets ADD COLUMN version INTEGER NOT NULL DEFAULT 1`); err != nil {
			return err
		}
	}
	return ensureSQLiteAppSecretsTextSchema(database)
}

func ensureSQLiteAppSecretsTextSchema(database *instrumentedDB) error {
	rows, err := database.Query(`PRAGMA table_info(app_secrets)`)
	if err != nil {
		return err
	}
	updatedAtIsText, updatedAtHasDefault := false, false
	for rows.Next() {
		var index, notNull, primaryKey int
		var name, dataType string
		var defaultValue sql.NullString
		if err := rows.Scan(&index, &name, &dataType, &notNull, &defaultValue, &primaryKey); err != nil {
			return errors.Join(err, rows.Close())
		}
		if name == "updated_at" {
			updatedAtIsText = strings.EqualFold(dataType, "TEXT")
			updatedAtHasDefault = defaultValue.Valid
		}
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if updatedAtIsText && !updatedAtHasDefault {
		return nil
	}
	return writeStoreTransactionWithTimeout(context.Background(), database, 5*time.Minute, func(tx sqlTransaction) error {
		if _, err := tx.Exec(`CREATE TABLE app_secrets_timestamp_rebuild (name TEXT PRIMARY KEY,value TEXT NOT NULL,version INTEGER NOT NULL DEFAULT 1,updated_at TEXT NOT NULL)`); err != nil {
			return fmt.Errorf("create text timestamp secret table: %w", err)
		}
		if _, err := tx.Exec(`INSERT INTO app_secrets_timestamp_rebuild(name,value,version,updated_at) SELECT name,value,version,updated_at FROM app_secrets`); err != nil {
			return fmt.Errorf("copy application secret rows: %w", err)
		}
		var sourceCount, rebuiltCount int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM app_secrets`).Scan(&sourceCount); err != nil {
			return fmt.Errorf("count application secret rows: %w", err)
		}
		if err := tx.QueryRow(`SELECT COUNT(*) FROM app_secrets_timestamp_rebuild`).Scan(&rebuiltCount); err != nil {
			return fmt.Errorf("count rebuilt application secret rows: %w", err)
		}
		if rebuiltCount != sourceCount {
			return fmt.Errorf("application secret row count changed during timestamp conversion")
		}
		if _, err := tx.Exec(`DROP TABLE app_secrets`); err != nil {
			return fmt.Errorf("replace application secret table: %w", err)
		}
		if _, err := tx.Exec(`ALTER TABLE app_secrets_timestamp_rebuild RENAME TO app_secrets`); err != nil {
			return fmt.Errorf("install text timestamp secret table: %w", err)
		}
		return nil
	})
}

func (s *SQLiteStore) migratePasskeys() error {
	rows, err := s.db.Query(`PRAGMA table_info(passkeys)`)
	if err != nil {
		return err
	}
	hasActive, hasState, hasPendingExpiry := false, false, false
	for rows.Next() {
		var index, notNull, primary int
		var name, dataType string
		var defaultValue any
		if err := rows.Scan(&index, &name, &dataType, &notNull, &defaultValue, &primary); err != nil {
			return errors.Join(err, rows.Close())
		}
		if name == "active" {
			hasActive = true
		}
		if name == "state" {
			hasState = true
		}
		if name == "pending_expires_at" {
			hasPendingExpiry = true
		}
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if !hasActive {
		if _, err := writeStoreExecWithTimeout(context.Background(), s.db, 5*time.Minute, `ALTER TABLE passkeys ADD COLUMN active INTEGER NOT NULL DEFAULT 1`); err != nil {
			return err
		}
	}
	if !hasState {
		if _, err := writeStoreExecWithTimeout(context.Background(), s.db, 5*time.Minute, `ALTER TABLE passkeys ADD COLUMN state TEXT NOT NULL DEFAULT 'active' CHECK (state IN ('pending_ack','active'))`); err != nil {
			return err
		}
		if _, err := writeStoreExecWithTimeout(context.Background(), s.db, 5*time.Minute, `UPDATE passkeys SET state=CASE WHEN active=1 THEN 'active' ELSE 'pending_ack' END`); err != nil {
			return err
		}
	}
	if !hasPendingExpiry {
		if _, err := writeStoreExecWithTimeout(context.Background(), s.db, 5*time.Minute, `ALTER TABLE passkeys ADD COLUMN pending_expires_at INTEGER`); err != nil {
			return err
		}
		if _, err := writeStoreExecWithTimeout(context.Background(), s.db, 5*time.Minute, `UPDATE passkeys SET pending_expires_at=CAST(strftime('%s',created_at) AS INTEGER)+900 WHERE active=0`); err != nil {
			return err
		}
	}
	return nil
}

func (s *SQLiteStore) migrateExternalIdentity() error {
	rows, err := s.db.Query(`PRAGMA table_info(admins)`)
	if err != nil {
		return err
	}
	columns := make(map[string]bool)
	for rows.Next() {
		var index, notNull, primaryKey int
		var name, dataType string
		var defaultValue any
		if err := rows.Scan(&index, &name, &dataType, &notNull, &defaultValue, &primaryKey); err != nil {
			return errors.Join(err, rows.Close())
		}
		columns[name] = true
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, column := range []struct{ name, definition string }{
		{"source", "TEXT NOT NULL DEFAULT 'local'"},
		{"external_id", "TEXT"},
		{"saml_name_id", "TEXT"},
		{"saml_session_index", "TEXT"},
		{"groups", "TEXT NOT NULL DEFAULT '[]'"},
		{"last_sync", "INTEGER"},
	} {
		if !columns[column.name] {
			if _, err := writeStoreExecWithTimeout(context.Background(), s.db, 5*time.Minute, `ALTER TABLE admins ADD COLUMN `+column.name+` `+column.definition); err != nil {
				return err
			}
		}
	}
	rows, err = s.db.Query(`PRAGMA table_info(users)`)
	if err != nil {
		return err
	}
	userColumns := make(map[string]bool)
	for rows.Next() {
		var index, notNull, primaryKey int
		var name, dataType string
		var defaultValue any
		if err := rows.Scan(&index, &name, &dataType, &notNull, &defaultValue, &primaryKey); err != nil {
			return errors.Join(err, rows.Close())
		}
		userColumns[name] = true
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, column := range []struct{ name, definition string }{{"saml_name_id", "TEXT"}, {"saml_session_index", "TEXT"}} {
		if !userColumns[column.name] {
			if _, err := writeStoreExecWithTimeout(context.Background(), s.db, 5*time.Minute, `ALTER TABLE users ADD COLUMN `+column.name+` `+column.definition); err != nil {
				return err
			}
		}
	}
	for _, table := range []string{"sessions", "admin_sessions"} {
		if err := ensureSQLiteColumns(s.db, table, []struct{ name, definition string }{
			{"saml_provider", "TEXT"}, {"saml_name_id", "TEXT"}, {"saml_session_index", "TEXT"},
		}); err != nil {
			return err
		}
	}
	if err := ensureSQLiteColumns(s.db, "security_thanks", []struct{ name, definition string }{
		{"handle", "TEXT"}, {"visible", "BOOLEAN NOT NULL DEFAULT TRUE"},
	}); err != nil {
		return err
	}
	for _, index := range []string{
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_users_source_external_id ON users(source, external_id) WHERE source <> 'local' AND external_id IS NOT NULL AND external_id <> ''`,
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_admins_source_external_id ON admins(source, external_id) WHERE source <> 'local' AND external_id IS NOT NULL AND external_id <> ''`,
	} {
		if err := s.createSchemaIndex(s.db, index); err != nil {
			return fmt.Errorf("create external identity index: %w", err)
		}
	}
	return nil
}

func ensureSQLiteColumns(db *instrumentedDB, table string, definitions []struct{ name, definition string }) error {
	if table != "users" && table != "admins" && table != "sessions" && table != "admin_sessions" && table != "partial_sessions" && table != "privacy_requests" && table != "security_thanks" && table != "webauthn_challenges" && table != "tokens" && table != "cluster_join_tokens" && table != "speed_tests" && table != "user_preferences" && table != "passkeys" && table != "api_tokens" && table != "app_secrets" && table != "email_verifications" && table != "user_totp_secrets" && table != "admin_totp_secrets" {
		return fmt.Errorf("unsupported SQLite migration table")
	}
	ctx := context.Background()
	rows, err := db.QueryContext(ctx, `PRAGMA table_info(`+table+`)`)
	if err != nil {
		return err
	}
	columns := make(map[string]bool)
	for rows.Next() {
		var index, notNull, primaryKey int
		var name, dataType string
		var defaultValue any
		if err := rows.Scan(&index, &name, &dataType, &notNull, &defaultValue, &primaryKey); err != nil {
			return errors.Join(err, rows.Close())
		}
		columns[name] = true
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, column := range definitions {
		if !columns[column.name] {
			statement := `ALTER TABLE ` + table + ` ADD COLUMN ` + column.name + ` ` + column.definition
			_, err := writeStoreExecWithTimeout(ctx, db, 5*time.Minute, statement)
			if err != nil {
				return fmt.Errorf("migrating table %s with statement %q: %w", table, statement, err)
			}
		}
	}
	return nil
}

func (s *SQLiteStore) migrateUserPrimaryKey() error {
	if _, err := writeStoreExecWithTimeout(context.Background(), s.db, 5*time.Minute, `CREATE TABLE IF NOT EXISTS schema_migrations (name TEXT PRIMARY KEY, applied_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP)`); err != nil {
		return err
	}
	var idType string
	if err := s.db.QueryRow(`SELECT type FROM pragma_table_info('users') WHERE name='id'`).Scan(&idType); err != nil {
		return fmt.Errorf("inspect stored users.id key type: %w", err)
	}
	var applied int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM schema_migrations WHERE name='preserve_user_key_type'`).Scan(&applied); err != nil {
		return err
	}
	if applied != 0 {
		return nil
	}
	if strings.TrimSpace(idType) == "" {
		return errors.New("users.id has no stored key type")
	}
	_, err := writeStoreExecWithTimeout(context.Background(), s.db, 5*time.Minute, `INSERT INTO schema_migrations(name) VALUES('preserve_user_key_type')`)
	return err
}

func sqliteSchemaForStoredUserKey(database *instrumentedDB, schema string) (string, error) {
	var storedType string
	err := database.QueryRow(`SELECT type FROM pragma_table_info('users') WHERE name='id'`).Scan(&storedType)
	if errors.Is(err, sql.ErrNoRows) {
		return schema, nil
	}
	if err != nil {
		return "", err
	}
	storedType = strings.TrimSpace(storedType)
	if storedType == "" || strings.EqualFold(storedType, "INTEGER") {
		return schema, nil
	}
	pattern := regexp.MustCompile(`(?i)\b(user_id|owner_id)\s+INTEGER\b`)
	return pattern.ReplaceAllString(schema, "$1 "+storedType), nil
}

func (s *SQLiteStore) migrateUserSettings() error {
	for _, table := range []string{"user_totp_secrets", "admin_totp_secrets"} {
		exists, err := s.sqliteTableExists(table)
		if err != nil {
			return err
		}
		if !exists {
			continue
		}
		if _, err := writeStoreExecWithTimeout(context.Background(), s.db, 5*time.Minute, `ALTER TABLE `+table+` ADD COLUMN acknowledgement_id TEXT NOT NULL DEFAULT ''`); err != nil && !strings.Contains(strings.ToLower(err.Error()), "duplicate column") {
			return fmt.Errorf("ensure legacy TOTP acknowledgement column: %w", err)
		}
	}
	rows, err := s.db.Query(`PRAGMA table_info(users)`)
	if err != nil {
		return err
	}
	columns := make(map[string]bool)
	userIDType := ""
	for rows.Next() {
		var index int
		var name, dataType string
		var notNull, primaryKey int
		var defaultValue any
		if err := rows.Scan(&index, &name, &dataType, &notNull, &defaultValue, &primaryKey); err != nil {
			_ = rows.Close()
			return err
		}
		columns[name] = true
		if name == "id" {
			userIDType = strings.ToUpper(dataType)
		}
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if userIDType != "INTEGER" {
		for _, column := range []struct{ name, definition string }{{"totp_secret", "TEXT NOT NULL DEFAULT ''"}, {"totp_enabled", "INTEGER NOT NULL DEFAULT 0"}} {
			if columns[column.name] {
				continue
			}
			if _, err := writeStoreExecWithTimeout(context.Background(), s.db, 5*time.Minute, `ALTER TABLE users ADD COLUMN `+column.name+` `+column.definition); err != nil {
				return fmt.Errorf("prepare legacy users TOTP migration: %w", err)
			}
			columns[column.name] = true
		}
	}
	for _, column := range []struct{ name, definition string }{
		{"display_name", "TEXT"}, {"bio", "TEXT"}, {"location", "TEXT"}, {"website", "TEXT"}, {"avatar_url", "TEXT"}, {"avatar_type", "TEXT NOT NULL DEFAULT 'gravatar' CHECK (avatar_type IN ('gravatar', 'upload'))"}, {"email_verified", "INTEGER NOT NULL DEFAULT 1"}, {"notification_email", "TEXT"}, {"notification_email_verified", "INTEGER NOT NULL DEFAULT 1"},
		{"timezone", "TEXT"}, {"language", "TEXT NOT NULL DEFAULT 'en'"},
		{"visibility", "TEXT NOT NULL DEFAULT 'public'"}, {"org_visibility", "INTEGER NOT NULL DEFAULT 1"},
		{"role", "TEXT NOT NULL DEFAULT 'user'"}, {"source", "TEXT NOT NULL DEFAULT 'local'"}, {"external_id", "TEXT"},
		{"groups", "TEXT NOT NULL DEFAULT '[]'"}, {"last_sync", "TIMESTAMP"}, {"approved", "INTEGER NOT NULL DEFAULT 1"},
		{"disabled", "INTEGER NOT NULL DEFAULT 0"},
		{"updated_at", "TIMESTAMP"}, {"last_login", "TIMESTAMP"},
	} {
		if columns[column.name] {
			continue
		}
		if _, err := writeStoreExecWithTimeout(context.Background(), s.db, 5*time.Minute, `ALTER TABLE users ADD COLUMN `+column.name+` `+column.definition); err != nil {
			return err
		}
	}
	if _, err := writeStoreExecWithTimeout(context.Background(), s.db, 5*time.Minute, `UPDATE users SET avatar_type='upload' WHERE avatar_url LIKE '/uploads/avatars/%' AND avatar_type='gravatar'`); err != nil {
		return err
	}
	if _, err := writeStoreExecWithTimeout(context.Background(), s.db, 5*time.Minute, `UPDATE users SET avatar_type=CASE WHEN avatar_url LIKE '/uploads/avatars/%' THEN 'upload' ELSE 'gravatar' END, avatar_url=CASE WHEN avatar_url LIKE '/uploads/avatars/%' THEN avatar_url ELSE '' END WHERE avatar_type='url'`); err != nil {
		return err
	}
	if _, err := writeStoreExecWithTimeout(context.Background(), s.db, 5*time.Minute, `UPDATE users SET updated_at = CURRENT_TIMESTAMP WHERE updated_at IS NULL`); err != nil {
		return err
	}
	return s.migrateEmailVerifications()
}

func (s *SQLiteStore) migrateEmailVerifications() error {
	columns := map[string]bool{}
	userIDType := "INTEGER"
	rows, err := s.db.Query(`PRAGMA table_info(email_verifications)`)
	if err != nil {
		return err
	}
	for rows.Next() {
		var cid, notNull, primary int
		var name, typ string
		var defaultValue any
		if err := rows.Scan(&cid, &name, &typ, &notNull, &defaultValue, &primary); err != nil {
			return errors.Join(err, rows.Close())
		}
		columns[name] = true
		if name == "user_id" && strings.TrimSpace(typ) != "" {
			userIDType = typ
		}
	}
	if err := rows.Close(); err != nil {
		return err
	}
	legacyFK := false
	fks, err := s.db.Query(`PRAGMA foreign_key_list(email_verifications)`)
	if err != nil {
		return err
	}
	for fks.Next() {
		var id, seq int
		var table, from, to, onUpdate, onDelete, match string
		if err := fks.Scan(&id, &seq, &table, &from, &to, &onUpdate, &onDelete, &match); err != nil {
			return errors.Join(err, fks.Close())
		}
		if table == "users" {
			legacyFK = true
		}
	}
	if err := fks.Close(); err != nil {
		return err
	}
	if !columns["user_type"] || !columns["email"] || legacyFK {
		if err := s.snapshotTableBeforeRebuild("email_verifications"); err != nil {
			return fmt.Errorf("snapshot before rebuilding email_verifications: %w", err)
		}
		err = writeStoreTransactionWithTimeout(context.Background(), s.db, 5*time.Minute, func(tx sqlTransaction) error {
			if _, err := tx.Exec(`ALTER TABLE email_verifications RENAME TO email_verifications_legacy`); err != nil {
				return err
			}
			if _, err := tx.Exec(`CREATE TABLE email_verifications (token_hash TEXT PRIMARY KEY,user_type TEXT NOT NULL DEFAULT 'user',user_id ` + userIDType + ` NOT NULL,purpose TEXT NOT NULL DEFAULT 'registration',email TEXT,pending_email TEXT,expires_at TIMESTAMP NOT NULL,created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP)`); err != nil {
				return err
			}
			pendingExpr := `NULL`
			if columns["pending_email"] {
				pendingExpr = `pending_email`
			}
			purposeExpr := `'registration'`
			if columns["purpose"] {
				purposeExpr = `purpose`
			}
			createdExpr := `CURRENT_TIMESTAMP`
			if columns["created_at"] {
				createdExpr = `created_at`
			}
			if _, err := tx.Exec(`INSERT INTO email_verifications(token_hash,user_type,user_id,purpose,email,pending_email,expires_at,created_at) SELECT token_hash,'user',user_id,` + purposeExpr + `,` + pendingExpr + `,` + pendingExpr + `,expires_at,` + createdExpr + ` FROM email_verifications_legacy`); err != nil {
				return err
			}
			if _, err := tx.Exec(`DROP TABLE email_verifications_legacy`); err != nil {
				return err
			}
			return nil
		})
		if err != nil {
			return err
		}
	}
	return s.createSchemaIndex(s.db, `CREATE INDEX IF NOT EXISTS idx_email_verifications_expires ON email_verifications(expires_at)`)
}

// CreateCaptchaChallenge persists only the hashed answer and its expiry.
func (s *SQLiteStore) CreateCaptchaChallenge(ctx context.Context, id, answerHash string, expiresAt time.Time) error {
	_, err := s.server().ExecContext(ctx, `INSERT INTO captcha_challenges (id, answer_hash, expires_at) VALUES (?, ?, ?)`, id, answerHash, expiresAt.UTC())
	return err
}

// ConsumeCaptchaChallenge atomically deletes and returns a challenge, making every proof single-use.
func (s *SQLiteStore) ConsumeCaptchaChallenge(ctx context.Context, id string) (string, time.Time, error) {
	var answerHash string
	var expiresAt time.Time
	err := s.WriteUser(ctx, func(tx sqlTransaction) error {
		answerHash = ""
		expiresAt = time.Time{}
		if err := tx.QueryRowContext(ctx, `SELECT answer_hash, expires_at FROM captcha_challenges WHERE id = ?`, id).Scan(&answerHash, &expiresAt); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM captcha_challenges WHERE id = ?`, id)
		return err
	})
	if err != nil {
		return "", time.Time{}, err
	}
	return answerHash, expiresAt, nil
}

// DeleteExpiredCaptchaChallenges removes expired one-use challenge records.
func (s *SQLiteStore) DeleteExpiredCaptchaChallenges(ctx context.Context, now time.Time) error {
	return deleteSQLiteRowsInBatches(ctx, s.server(), "captcha_challenges", `expires_at <= ?`, now.UTC())
}

func (s *SQLiteStore) migrateSessionStorage() error {
	if _, err := writeStoreExecWithTimeout(context.Background(), s.db, 5*time.Minute, `CREATE TABLE IF NOT EXISTS schema_migrations (name TEXT PRIMARY KEY, applied_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP)`); err != nil {
		return err
	}
	var applied int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM schema_migrations WHERE name = 'session_token_hashes'`).Scan(&applied); err != nil {
		return err
	}
	if applied > 0 {
		return nil
	}
	err := writeStoreTransactionWithTimeout(context.Background(), s.db, 5*time.Minute, func(tx sqlTransaction) error {
		rows, err := tx.Query(`SELECT id FROM sessions`)
		if err != nil {
			return err
		}
		var ids []string
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				_ = rows.Close()
				return err
			}
			ids = append(ids, id)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return err
		}
		if err := rows.Close(); err != nil {
			return err
		}
		for _, id := range ids {
			hash := sha256.Sum256([]byte(id))
			if _, err := tx.Exec(`UPDATE sessions SET id = ? WHERE id = ?`, hex.EncodeToString(hash[:]), id); err != nil {
				return err
			}
		}
		_, err = tx.Exec(`INSERT INTO schema_migrations (name) VALUES ('session_token_hashes')`)
		return err
	})
	return err
}

func (s *SQLiteStore) migrateAPITokenStorage() error {
	legacyTable, err := s.sqliteTableExists("api_tokens")
	if err != nil || !legacyTable {
		return err
	}
	rows, err := s.db.Query(`SELECT id, user_id, token_hash FROM api_tokens LIMIT 0`)
	if err == nil {
		if err := rows.Close(); err != nil {
			return err
		}
		return s.createSchemaIndex(s.db, `CREATE INDEX IF NOT EXISTS idx_api_tokens_hash ON api_tokens(token_hash)`)
	}
	legacyRows, err := s.db.Query(`SELECT id, user_id, token, name, last_used, created_at FROM api_tokens`)
	if err != nil {
		return err
	}
	type legacyToken struct {
		id, userID, token, name string
		lastUsed, createdAt     sql.NullTime
	}
	var tokens []legacyToken
	for legacyRows.Next() {
		var token legacyToken
		if err := legacyRows.Scan(&token.id, &token.userID, &token.token, &token.name, &token.lastUsed, &token.createdAt); err != nil {
			return errors.Join(err, legacyRows.Close())
		}
		tokens = append(tokens, token)
	}
	if err := legacyRows.Err(); err != nil {
		return errors.Join(err, legacyRows.Close())
	}
	if err := legacyRows.Close(); err != nil {
		return err
	}
	if err := s.snapshotTableBeforeRebuild("api_tokens"); err != nil {
		return fmt.Errorf("snapshot before rebuilding api_tokens: %w", err)
	}
	apiTokenSchema, err := sqliteSchemaForStoredUserKey(s.db, `CREATE TABLE api_tokens_migrated (
		id INTEGER PRIMARY KEY,
		user_id INTEGER NOT NULL,
		token_hash TEXT UNIQUE NOT NULL,
		token_prefix TEXT NOT NULL,
		name TEXT,
		scope TEXT NOT NULL DEFAULT 'global',
		expires_at TIMESTAMP,
		last_used TIMESTAMP,
		created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
		FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
		)`)
	if err != nil {
		return fmt.Errorf("adapt api_tokens user ID type: %w", err)
	}
	err = writeStoreTransactionWithTimeout(context.Background(), s.db, 5*time.Minute, func(tx sqlTransaction) error {
		if _, err := tx.Exec(apiTokenSchema); err != nil {
			return err
		}
		for _, token := range tokens {
			hash := sha256.Sum256([]byte(token.token))
			prefix := token.token
			if len(prefix) > 8 {
				prefix = prefix[:8]
			}
			if _, err := tx.Exec(`INSERT INTO api_tokens_migrated (user_id, token_hash, token_prefix, name, last_used, created_at) VALUES (?, ?, ?, ?, ?, ?)`, token.userID, hex.EncodeToString(hash[:]), prefix, token.name, token.lastUsed, token.createdAt); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(`DROP TABLE api_tokens`); err != nil {
			return err
		}
		_, err := tx.Exec(`ALTER TABLE api_tokens_migrated RENAME TO api_tokens`)
		return err
	})
	if err != nil {
		return err
	}
	if err := s.createSchemaIndex(s.db, `CREATE INDEX IF NOT EXISTS idx_api_tokens_hash ON api_tokens(token_hash)`); err != nil {
		return err
	}
	return s.migrateAPITokenPolicy()
}

func (s *SQLiteStore) migrateAPITokenPolicy() error {
	legacyTable, err := s.sqliteTableExists("api_tokens")
	if err != nil || !legacyTable {
		return err
	}
	rows, err := s.db.Query(`PRAGMA table_info(api_tokens)`)
	if err != nil {
		return err
	}
	columns := map[string]bool{}
	for rows.Next() {
		var cid int
		var name, dataType string
		var notNull, primaryKey int
		var defaultValue any
		if err := rows.Scan(&cid, &name, &dataType, &notNull, &defaultValue, &primaryKey); err != nil {
			_ = rows.Close()
			return err
		}
		columns[name] = true
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if !columns["scope"] {
		if _, err := writeStoreExecWithTimeout(context.Background(), s.db, 5*time.Minute, `ALTER TABLE api_tokens ADD COLUMN scope TEXT NOT NULL DEFAULT 'global'`); err != nil {
			return err
		}
	}
	if !columns["expires_at"] {
		if _, err := writeStoreExecWithTimeout(context.Background(), s.db, 5*time.Minute, `ALTER TABLE api_tokens ADD COLUMN expires_at TIMESTAMP`); err != nil {
			return err
		}
	}
	return nil
}

func (s *SQLiteStore) sqliteTableExists(name string) (bool, error) {
	return s.sqliteTableExistsIn(s.db, name)
}

func (s *SQLiteStore) sqliteTableExistsIn(database *instrumentedDB, name string) (bool, error) {
	var exists int
	err := database.QueryRow(`SELECT 1 FROM sqlite_master WHERE type='table' AND name=?`, name).Scan(&exists)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

// migrateUnifiedTokenStore moves legacy user/admin tokens into the canonical owner-scoped table.
func (s *SQLiteStore) migrateUnifiedTokenStore() error {
	tokenSchema, err := sqliteSchemaForStoredUserKey(s.db, `CREATE TABLE IF NOT EXISTS tokens (
		id INTEGER PRIMARY KEY,
		owner_type TEXT NOT NULL CHECK(owner_type IN ('admin', 'user', 'org')),
		owner_id INTEGER NOT NULL,
		name TEXT NOT NULL,
		token_hash TEXT NOT NULL UNIQUE,
		token_prefix TEXT NOT NULL,
		token_last4 TEXT NOT NULL DEFAULT '',
		scope TEXT NOT NULL DEFAULT 'global',
		agent_id TEXT,
		expires_at TIMESTAMP,
		last_used_at TIMESTAMP,
		created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
		UNIQUE(owner_type, owner_id, name)
	)`)
	if err != nil {
		return err
	}
	if _, err := writeStoreExecWithTimeout(context.Background(), s.db, 5*time.Minute, tokenSchema); err != nil {
		return err
	}
	if _, err := writeStoreExecWithTimeout(context.Background(), s.db, 5*time.Minute, `CREATE TABLE IF NOT EXISTS schema_migrations (name TEXT PRIMARY KEY, applied_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP)`); err != nil {
		return err
	}
	var migrated int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM schema_migrations WHERE name='unified_api_tokens'`).Scan(&migrated); err != nil {
		return err
	}
	if migrated > 0 {
		return nil
	}
	userTokens, err := s.sqliteTableExists("api_tokens")
	if err != nil {
		return err
	}
	if userTokens {
		if _, err := writeStoreExecWithTimeout(context.Background(), s.db, 5*time.Minute, `INSERT OR IGNORE INTO tokens(owner_type, owner_id, name, token_hash, token_prefix, scope, expires_at, last_used_at, created_at)
			SELECT 'user', a.user_id,
				CASE WHEN EXISTS(SELECT 1 FROM tokens t WHERE t.owner_type='user' AND t.owner_id=a.user_id AND t.name=COALESCE(NULLIF(a.name, ''), 'default'))
				THEN COALESCE(NULLIF(a.name, ''), 'legacy') || ' (legacy-' || a.id || ')' ELSE COALESCE(NULLIF(a.name, ''), 'default') END,
				a.token_hash, a.token_prefix, COALESCE(NULLIF(a.scope, ''), 'global'), a.expires_at, a.last_used, COALESCE(a.created_at, CURRENT_TIMESTAMP) FROM api_tokens a`); err != nil {
			return fmt.Errorf("migrating user API tokens: %w", err)
		}
	}
	adminTokens, err := s.sqliteTableExists("admin_api_tokens")
	if err != nil {
		return err
	}
	if adminTokens {
		if _, err := writeStoreExecWithTimeout(context.Background(), s.db, 5*time.Minute, `INSERT OR IGNORE INTO tokens(owner_type, owner_id, name, token_hash, token_prefix, scope, expires_at, last_used_at, created_at)
			SELECT 'admin', CAST(a.admin_id AS INTEGER),
				CASE WHEN EXISTS(SELECT 1 FROM tokens t WHERE t.owner_type='admin' AND t.owner_id=CAST(a.admin_id AS INTEGER) AND t.name=COALESCE(NULLIF(a.name, ''), 'default'))
				THEN COALESCE(NULLIF(a.name, ''), 'legacy') || ' (legacy-' || a.id || ')' ELSE COALESCE(NULLIF(a.name, ''), 'default') END,
				a.token_hash, a.token_prefix, COALESCE(NULLIF(a.scope, ''), 'global'), a.expires_at, a.last_used, COALESCE(a.created_at, CURRENT_TIMESTAMP) FROM admin_api_tokens a`); err != nil {
			return fmt.Errorf("migrating administrator API tokens: %w", err)
		}
	}
	if _, err := writeStoreExecWithTimeout(context.Background(), s.db, 5*time.Minute, `INSERT OR IGNORE INTO tokens(owner_type, owner_id, name, token_hash, token_prefix, scope, created_at)
		SELECT 'admin', id, 'default', api_token_hash, 'adm_legacy', 'global', COALESCE(created_at, CURRENT_TIMESTAMP)
		FROM admins WHERE api_token_hash IS NOT NULL AND api_token_hash <> ''`); err != nil {
		return fmt.Errorf("migrating legacy administrator login tokens: %w", err)
	}
	if _, err := writeStoreExecWithTimeout(context.Background(), s.db, 5*time.Minute, `UPDATE admins SET api_token_hash=NULL WHERE api_token_hash IS NOT NULL AND api_token_hash <> ''`); err != nil {
		return fmt.Errorf("clearing migrated administrator login tokens: %w", err)
	}
	if _, err := writeStoreExecWithTimeout(context.Background(), s.db, 5*time.Minute, `INSERT OR IGNORE INTO schema_migrations(name) VALUES('unified_api_tokens')`); err != nil {
		return err
	}
	return nil
}

func (s *SQLiteStore) Close() error {
	return s.closeDatabases()
}

// Ping verifies that the SQLite connection is available within the caller's deadline.
func (s *SQLiteStore) Ping(ctx context.Context) error {
	if s == nil || s.db == nil || s.db.DB == nil {
		return fmt.Errorf("SQLite database is unavailable")
	}
	return s.db.PingContext(ctx)
}

// ProbeWrite verifies that the user database accepts and commits a write.
func (s *SQLiteStore) ProbeWrite(ctx context.Context) error {
	for _, probe := range []struct {
		db *instrumentedDB
	}{{s.db}, {s.server()}} {
		if err := writeStoreTransaction(ctx, probe.db, func(tx sqlTransaction) error {
			_, err := tx.ExecContext(ctx, `INSERT INTO maintenance_probe(id,nonce) VALUES(1,?) ON CONFLICT(id) DO UPDATE SET nonce=excluded.nonce`, time.Now().UTC().Format(time.RFC3339Nano))
			return err
		}); err != nil {
			return err
		}
	}
	return nil
}

// CheckDatabaseIntegrity runs the active engine's scheduled integrity signals.
func (s *SQLiteStore) CheckDatabaseIntegrity(ctx context.Context) error {
	if s == nil || s.db == nil {
		return errors.New("database integrity check is unavailable")
	}
	if s.dialect == nil {
		databases := []*instrumentedDB{s.db}
		if s.ownsServerDatabase && s.server() != nil {
			databases = append(databases, s.server())
		}
		for _, database := range databases {
			if err := checkSQLiteIntegrity(ctx, database); err != nil {
				return err
			}
		}
		return nil
	}
	if _, postgres := s.dialect.(postgresQueryDialect); postgres {
		return nil
	}
	if _, mysql := s.dialect.(mysqlQueryDialect); mysql {
		return checkMySQLIntegrity(ctx, s.db)
	}
	if _, mssql := s.dialect.(mssqlQueryDialect); mssql {
		return checkMSSQLIntegrity(ctx, s.db)
	}
	return nil
}

func checkSQLiteIntegrity(ctx context.Context, database *instrumentedDB) error {
	rows, err := database.QueryContext(ctx, `PRAGMA integrity_check`)
	if err != nil {
		return err
	}
	valid := false
	for rows.Next() {
		var result string
		if err := rows.Scan(&result); err != nil {
			_ = rows.Close()
			return err
		}
		if result == "ok" {
			valid = true
		} else {
			_ = rows.Close()
			return errors.New("SQLite integrity check returned a non-ok result")
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if !valid {
		return errors.New("SQLite integrity check returned no result")
	}
	fkRows, err := database.QueryContext(ctx, `PRAGMA foreign_key_check`)
	if err != nil {
		return err
	}
	if fkRows.Next() {
		_ = fkRows.Close()
		return errors.New("SQLite foreign-key check returned a violation")
	}
	if err := fkRows.Err(); err != nil {
		_ = fkRows.Close()
		return err
	}
	return fkRows.Close()
}

func checkMySQLIntegrity(ctx context.Context, database *instrumentedDB) error {
	rows, err := database.QueryContext(ctx, `SELECT table_name FROM information_schema.tables WHERE table_schema=DATABASE() AND table_type='BASE TABLE' ORDER BY table_name`)
	if err != nil {
		return err
	}
	var tables []string
	for rows.Next() {
		var table string
		if err := rows.Scan(&table); err != nil {
			_ = rows.Close()
			return err
		}
		tables = append(tables, table)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, table := range tables {
		quoted := "`" + strings.ReplaceAll(table, "`", "``") + "`"
		checkRows, err := database.QueryContext(ctx, `CHECK TABLE `+quoted)
		if err != nil {
			return err
		}
		for checkRows.Next() {
			var name, operation, kind, status string
			if err := checkRows.Scan(&name, &operation, &kind, &status); err != nil {
				_ = checkRows.Close()
				return err
			}
			if !strings.EqualFold(kind, "status") || !strings.EqualFold(status, "OK") {
				_ = checkRows.Close()
				return errors.New("MySQL table integrity check returned a non-ok structured status")
			}
		}
		if err := checkRows.Err(); err != nil {
			_ = checkRows.Close()
			return err
		}
		if err := checkRows.Close(); err != nil {
			return err
		}
	}
	return nil
}

func checkMSSQLIntegrity(ctx context.Context, database *instrumentedDB) error {
	rows, err := database.QueryContext(ctx, `DBCC CHECKDB WITH TABLERESULTS, NO_INFOMSGS`)
	if err != nil {
		return err
	}
	columns, err := rows.Columns()
	if err != nil {
		_ = rows.Close()
		return err
	}
	errorColumn := -1
	for index, column := range columns {
		if strings.EqualFold(column, "Error") {
			errorColumn = index
			break
		}
	}
	for rows.Next() {
		values := make([]any, len(columns))
		destinations := make([]any, len(columns))
		for index := range values {
			destinations[index] = &values[index]
		}
		if err := rows.Scan(destinations...); err != nil {
			_ = rows.Close()
			return err
		}
		if errorColumn >= 0 {
			value := values[errorColumn]
			var code int64
			switch typed := value.(type) {
			case int64:
				code = typed
			case []byte:
				code, _ = strconv.ParseInt(string(typed), 10, 64)
			case string:
				code, _ = strconv.ParseInt(typed, 10, 64)
			}
			if code != 0 {
				_ = rows.Close()
				return errors.New("SQL Server integrity check returned a structured error row")
			}
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	return rows.Close()
}

// SetWriteFailureHandler observes critical failures from direct SQL writes.
func (s *SQLiteStore) SetWriteFailureHandler(handler func(error)) {
	if s == nil {
		return
	}
	if s.db != nil {
		s.db.SetWriteFailureHandler(handler)
	}
	if s.serverDB != nil && s.serverDB != s.db {
		s.serverDB.SetWriteFailureHandler(handler)
	}
}

func (s *SQLiteStore) ListClusterNodes(ctx context.Context, now time.Time) ([]ClusterNode, error) {
	rows, err := s.server().QueryContext(ctx, `SELECT id,hostname,ip_address,public_url,display_name,version,commit_hash,status,last_heartbeat,joined_at,system_info,installation_secret_version,server_security_encryption_key_version,cookie_signing_key_version,csrf_token_secret_version,learned_origins_version FROM cluster_nodes ORDER BY joined_at,id`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	nodes := make([]ClusterNode, 0)
	for rows.Next() {
		node, err := scanClusterNode(rows)
		if err != nil {
			return nil, err
		}
		node.Status = clusterNodeStatus(node.LastHeartbeat, now)
		nodes = append(nodes, *node)
	}
	return nodes, rows.Err()
}

func (s *SQLiteStore) GetClusterNode(ctx context.Context, id string, now time.Time) (*ClusterNode, error) {
	node, err := scanClusterNode(s.server().QueryRowContext(ctx, `SELECT id,hostname,ip_address,public_url,display_name,version,commit_hash,status,last_heartbeat,joined_at,system_info,installation_secret_version,server_security_encryption_key_version,cookie_signing_key_version,csrf_token_secret_version,learned_origins_version FROM cluster_nodes WHERE id=? OR hostname=?`, id, id))
	if err != nil || node == nil {
		return node, err
	}
	node.Status = clusterNodeStatus(node.LastHeartbeat, now)
	return node, nil
}

func (s *SQLiteStore) UpsertClusterNode(ctx context.Context, node ClusterNode) error {
	if node.ID == "" || node.Hostname == "" {
		return errors.New("cluster node identity is incomplete")
	}
	if node.JoinedAt.IsZero() {
		node.JoinedAt = time.Now().UTC()
	}
	if node.LastHeartbeat.IsZero() {
		node.LastHeartbeat = node.JoinedAt
	}
	if node.SystemInfo == "" {
		node.SystemInfo = "{}"
	}
	_, err := s.server().ExecContext(ctx, `INSERT INTO cluster_nodes(id,hostname,ip_address,public_url,display_name,version,commit_hash,status,last_heartbeat,joined_at,system_info,installation_secret_version,server_security_encryption_key_version,cookie_signing_key_version,csrf_token_secret_version,learned_origins_version)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(hostname) DO UPDATE SET id=excluded.id,ip_address=excluded.ip_address,public_url=excluded.public_url,display_name=excluded.display_name,version=excluded.version,commit_hash=excluded.commit_hash,status=excluded.status,last_heartbeat=excluded.last_heartbeat,system_info=excluded.system_info,installation_secret_version=excluded.installation_secret_version,server_security_encryption_key_version=excluded.server_security_encryption_key_version,cookie_signing_key_version=excluded.cookie_signing_key_version,csrf_token_secret_version=excluded.csrf_token_secret_version,learned_origins_version=excluded.learned_origins_version`,
		node.ID, node.Hostname, node.IPAddress, node.PublicURL, node.DisplayName, node.Version, node.CommitHash, node.Status, node.LastHeartbeat.UTC(), node.JoinedAt.UTC(), node.SystemInfo, node.InstallationSecretVersion, node.EncryptionKeyVersion, node.CookieSigningKeyVersion, node.CSRFTokenSecretVersion, nullableTime(node.LearnedOriginsVersion))
	return err
}

func (s *SQLiteStore) UpdateClusterNodeHeartbeat(ctx context.Context, node ClusterNode) (bool, error) {
	if node.ID == "" || node.Hostname == "" {
		return false, errors.New("cluster node identity is incomplete")
	}
	if node.LastHeartbeat.IsZero() {
		return false, errors.New("cluster heartbeat timestamp is required")
	}
	if node.SystemInfo == "" {
		node.SystemInfo = "{}"
	}
	result, err := s.server().ExecContext(ctx, `UPDATE cluster_nodes SET hostname=?,ip_address=?,public_url=?,display_name=?,version=?,commit_hash=?,status=?,last_heartbeat=?,system_info=?,installation_secret_version=?,server_security_encryption_key_version=?,cookie_signing_key_version=?,csrf_token_secret_version=?,learned_origins_version=? WHERE id=?`,
		node.Hostname, node.IPAddress, node.PublicURL, node.DisplayName, node.Version, node.CommitHash, node.Status, node.LastHeartbeat.UTC(), node.SystemInfo, node.InstallationSecretVersion, node.EncryptionKeyVersion, node.CookieSigningKeyVersion, node.CSRFTokenSecretVersion, nullableTime(node.LearnedOriginsVersion), node.ID)
	if err != nil {
		return false, err
	}
	rows, err := result.RowsAffected()
	return rows > 0, err
}

func (s *SQLiteStore) DeleteClusterNode(ctx context.Context, id string) (bool, error) {
	result, err := s.server().ExecContext(ctx, `DELETE FROM cluster_nodes WHERE id=?`, id)
	if err != nil {
		return false, err
	}
	count, err := result.RowsAffected()
	return count > 0, err
}

func (s *SQLiteStore) CreateClusterJoinToken(ctx context.Context, token ClusterJoinToken) error {
	hostname := strings.ToLower(strings.TrimSpace(token.Hostname))
	if hostname == "" {
		return errors.New("cluster join hostname is required")
	}
	if err := deleteSQLiteRowsInBatches(ctx, s.server(), "cluster_join_tokens", `LOWER(hostname)=LOWER(?) AND used_at IS NULL AND expires_at<=?`, hostname, token.CreatedAt.UTC()); err != nil {
		return err
	}
	return s.WriteServer(ctx, func(transaction sqlTransaction) error {
		var pending int
		if err := transaction.QueryRowContext(ctx, `SELECT COUNT(*) FROM cluster_join_tokens WHERE LOWER(hostname)=LOWER(?) AND used_at IS NULL`, hostname).Scan(&pending); err != nil {
			return err
		}
		if pending != 0 {
			return ErrClusterJoinTokenPending
		}
		if _, err := transaction.ExecContext(ctx, `INSERT INTO cluster_join_tokens(id,token_hash,created_by,hostname,label,created_at,expires_at) VALUES(?,?,?,?,?,?,?)`, token.ID, token.TokenHash, token.CreatedBy, hostname, token.Label, token.CreatedAt.UTC(), token.ExpiresAt.UTC()); err != nil {
			if clusterJoinHostnameConflict(err) {
				return ErrClusterJoinTokenPending
			}
			return err
		}
		return nil
	})
}

func (s *SQLiteStore) ConsumeClusterJoinToken(ctx context.Context, tokenHash, nodeID, hostname, version, localVersion string, now time.Time) (string, error) {
	outcome := ""
	err := s.WriteServer(ctx, func(tx sqlTransaction) error {
		outcome = ""
		var expiresAt time.Time
		var boundHostname string
		var usedAt, lockoutUntil sql.NullTime
		if err := tx.QueryRowContext(ctx, `SELECT expires_at,used_at,lockout_until,hostname FROM cluster_join_tokens WHERE token_hash=?`, tokenHash).Scan(&expiresAt, &usedAt, &lockoutUntil, &boundHostname); errors.Is(err, sql.ErrNoRows) {
			outcome = "invalid"
			return nil
		} else if err != nil {
			return err
		}
		if !strings.EqualFold(strings.TrimSpace(boundHostname), strings.TrimSpace(hostname)) {
			outcome = "invalid"
			return nil
		}
		if version != "" && version != localVersion {
			outcome = "version_mismatch"
			return nil
		}
		if now.After(expiresAt) {
			outcome = "expired"
			return nil
		}
		if lockoutUntil.Valid && now.Before(lockoutUntil.Time) {
			outcome = "locked"
			return nil
		}
		if usedAt.Valid {
			outcome = "used"
			return nil
		}
		var exists int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM cluster_nodes WHERE LOWER(hostname)=LOWER(?)`, hostname).Scan(&exists); err != nil {
			return err
		}
		if exists > 0 {
			outcome = "hostname_exists"
			return nil
		}
		lockout := now.UTC().Add(90 * 24 * time.Hour)
		result, err := tx.ExecContext(ctx, `UPDATE cluster_join_tokens SET used_at=?,used_by=NULLIF(?,''),lockout_until=? WHERE token_hash=? AND used_at IS NULL AND expires_at>?`, now.UTC(), nodeID, lockout, tokenHash, now.UTC())
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if count != 1 {
			outcome = "used"
			return nil
		}
		outcome = "ok"
		return nil
	})
	return outcome, err
}

func (s *SQLiteStore) ValidateClusterJoinToken(ctx context.Context, tokenHash, hostname, version, localVersion string, now time.Time) (string, error) {
	var expiresAt time.Time
	var boundHostname string
	var usedAt, lockoutUntil sql.NullTime
	err := s.server().QueryRowContext(ctx, `SELECT expires_at,used_at,lockout_until,hostname FROM cluster_join_tokens WHERE token_hash=?`, tokenHash).Scan(&expiresAt, &usedAt, &lockoutUntil, &boundHostname)
	if errors.Is(err, sql.ErrNoRows) {
		return "invalid", nil
	}
	if err != nil {
		return "", err
	}
	if !strings.EqualFold(strings.TrimSpace(boundHostname), strings.TrimSpace(hostname)) {
		return "invalid", nil
	}
	if version != "" && version != localVersion {
		return "version_mismatch", nil
	}
	if now.After(expiresAt) {
		return "expired", nil
	}
	if lockoutUntil.Valid && now.Before(lockoutUntil.Time) {
		return "locked", nil
	}
	if usedAt.Valid {
		return "used", nil
	}
	var exists int
	if err := s.server().QueryRowContext(ctx, `SELECT COUNT(*) FROM cluster_nodes WHERE LOWER(hostname)=LOWER(?)`, hostname).Scan(&exists); err != nil {
		return "", err
	}
	if exists > 0 {
		return "hostname_exists", nil
	}
	return "ok", nil
}

func (s *SQLiteStore) GetConsumedClusterJoinTokenID(ctx context.Context, tokenHash string) (string, error) {
	var id string
	err := s.server().QueryRowContext(ctx, `SELECT id FROM cluster_join_tokens WHERE token_hash=? AND used_at IS NOT NULL`, tokenHash).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return id, err
}

func (s *SQLiteStore) CompleteClusterJoin(ctx context.Context, tokenID string, node ClusterNode) error {
	if tokenID == "" || !validStoredClusterNodeID(node.ID) || node.Hostname == "" || node.DisplayName == "" || node.PublicURL == "" {
		return errors.New("cluster join identity is incomplete")
	}
	if node.JoinedAt.IsZero() {
		node.JoinedAt = time.Now().UTC()
	}
	if node.LastHeartbeat.IsZero() {
		node.LastHeartbeat = node.JoinedAt
	}
	if node.Status == "" {
		node.Status = "healthy"
	}
	if node.SystemInfo == "" {
		node.SystemInfo = "{}"
	}
	return s.WriteServer(ctx, func(tx sqlTransaction) error {
		var usedAt sql.NullTime
		var usedBy sql.NullString
		if err := tx.QueryRowContext(ctx, `SELECT used_at,used_by FROM cluster_join_tokens WHERE id=?`, tokenID).Scan(&usedAt, &usedBy); err != nil {
			return err
		}
		if !usedAt.Valid || usedBy.Valid {
			return errors.New("cluster join token is not awaiting node registration")
		}
		var duplicate int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM cluster_nodes WHERE id=? OR LOWER(hostname)=LOWER(?)`, node.ID, node.Hostname).Scan(&duplicate); err != nil {
			return err
		}
		if duplicate != 0 {
			return errors.New("cluster node identity already exists")
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO cluster_nodes(id,hostname,ip_address,public_url,display_name,version,commit_hash,status,last_heartbeat,joined_at,system_info,installation_secret_version,server_security_encryption_key_version,cookie_signing_key_version,csrf_token_secret_version,learned_origins_version) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, node.ID, node.Hostname, node.IPAddress, node.PublicURL, node.DisplayName, node.Version, node.CommitHash, node.Status, node.LastHeartbeat.UTC(), node.JoinedAt.UTC(), node.SystemInfo, node.InstallationSecretVersion, node.EncryptionKeyVersion, node.CookieSigningKeyVersion, node.CSRFTokenSecretVersion, nullableTime(node.LearnedOriginsVersion)); err != nil {
			return err
		}
		result, err := tx.ExecContext(ctx, `UPDATE cluster_join_tokens SET used_by=? WHERE id=? AND used_at IS NOT NULL AND used_by IS NULL`, node.ID, tokenID)
		if err != nil {
			return err
		}
		changed, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if changed != 1 {
			return errors.New("cluster join token was registered concurrently")
		}
		return nil
	})
}

func (s *SQLiteStore) RollbackClusterJoinRegistration(ctx context.Context, tokenID, nodeID string) error {
	if tokenID == "" || nodeID == "" {
		return errors.New("cluster join rollback identity is incomplete")
	}
	return s.WriteServer(ctx, func(tx sqlTransaction) error {
		result, err := tx.ExecContext(ctx, `DELETE FROM cluster_nodes WHERE id=?`, nodeID)
		if err != nil {
			return err
		}
		deleted, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if deleted != 1 {
			return errors.New("cluster node registration no longer exists")
		}
		result, err = tx.ExecContext(ctx, `UPDATE cluster_join_tokens SET used_by=NULL WHERE id=? AND used_by=? AND used_at IS NOT NULL`, tokenID, nodeID)
		if err != nil {
			return err
		}
		changed, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if changed != 1 {
			return errors.New("cluster join token registration no longer exists")
		}
		return nil
	})
}

func validStoredClusterNodeID(value string) bool {
	if len(value) < 1 || len(value) > 63 {
		return false
	}
	for index, char := range value {
		if char >= 'a' && char <= 'z' || char >= '0' && char <= '9' || char == '-' && index > 0 && index < len(value)-1 {
			continue
		}
		return false
	}
	return true
}

func scanClusterNode(scanner interface{ Scan(...any) error }) (*ClusterNode, error) {
	var node ClusterNode
	var learnedOrigins sql.NullTime
	err := scanner.Scan(&node.ID, &node.Hostname, &node.IPAddress, &node.PublicURL, &node.DisplayName, &node.Version, &node.CommitHash, &node.Status, &node.LastHeartbeat, &node.JoinedAt, &node.SystemInfo, &node.InstallationSecretVersion, &node.EncryptionKeyVersion, &node.CookieSigningKeyVersion, &node.CSRFTokenSecretVersion, &learnedOrigins)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	node.LastHeartbeat = node.LastHeartbeat.UTC()
	node.JoinedAt = node.JoinedAt.UTC()
	if learnedOrigins.Valid {
		node.LearnedOriginsVersion = learnedOrigins.Time.UTC()
	}
	return &node, nil
}

func clusterNodeStatus(lastHeartbeat, now time.Time) string {
	age := now.Sub(lastHeartbeat)
	switch {
	case age < 90*time.Second:
		return "healthy"
	case age <= 5*time.Minute:
		return "degraded"
	default:
		return "offline"
	}
}

func (s *SQLiteStore) LoadRateCounters(ctx context.Context) (map[string][]time.Time, error) {
	counters := make(map[string][]time.Time)
	err := s.ReadServer(ctx, func(query ReadQuerier) error {
		rows, err := query.QueryContext(ctx, `SELECT key, events_json FROM rate_limit_counters`)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var key, encoded string
			if err := rows.Scan(&key, &encoded); err != nil {
				return err
			}
			var events []time.Time
			if err := json.Unmarshal([]byte(encoded), &events); err != nil {
				return fmt.Errorf("decode rate-limit counter: %w", err)
			}
			counters[key] = events
		}
		return rows.Err()
	})
	return counters, err
}

func (s *SQLiteStore) SaveRateCounters(ctx context.Context, counters map[string][]time.Time) error {
	encodedCounters := make(map[string]string, len(counters))
	for key, events := range counters {
		encoded, err := json.Marshal(events)
		if err != nil {
			return err
		}
		encodedCounters[key] = string(encoded)
	}
	updatedAt := time.Now().UTC()
	return s.WriteServer(ctx, func(tx sqlTransaction) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM rate_limit_counters`); err != nil {
			return err
		}
		for key, encoded := range encodedCounters {
			if _, err := tx.ExecContext(ctx, `INSERT INTO rate_limit_counters(key, events_json, updated_at) VALUES(?, ?, ?)`, key, encoded, updatedAt); err != nil {
				return err
			}
		}
		return nil
	})
}

// DBStats returns the underlying sql.DB connection pool statistics.
func (s *SQLiteStore) DBStats() sql.DBStats {
	return s.db.Stats()
}

func (s *SQLiteStore) CreateUser(ctx context.Context, user *model.User) error {
	query := `INSERT INTO users (username, email, display_name, bio, location, website, avatar_url, avatar_type, email_verified, notification_email, notification_email_verified, timezone, language, visibility, password_hash, password_changed_at, must_change_password, account_status, role, role_id, source, external_id, saml_name_id, saml_session_index, groups, last_sync, approved, disabled, share_show_username, created_at, updated_at, last_login)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
	language, visibility := user.Language, user.Visibility
	if language == "" {
		language = "en"
	}
	if visibility == "" {
		visibility = "public"
	}
	role, source := user.Role, user.Source
	if role == "" {
		role = "user"
	}
	if source == "" {
		source = "local"
	}
	if user.AvatarType == "" {
		user.AvatarType = "gravatar"
	}
	approved := user.Approved || source == "local"
	groups, err := json.Marshal(user.Groups)
	if err != nil {
		return fmt.Errorf("encode user groups: %w", err)
	}
	if user.Groups == nil {
		groups = []byte("[]")
	}
	var externalID any
	if user.ExternalID != "" {
		externalID = user.ExternalID
	}
	updatedAt := user.UpdatedAt
	if updatedAt.IsZero() {
		updatedAt = time.Now().UTC()
	}
	roleID, err := s.userRoleID(ctx, s.db, role)
	if err != nil {
		return fmt.Errorf("resolving user role %q: %w", role, err)
	}
	accountStatus := user.AccountStatus
	if accountStatus == "" {
		accountStatus = "active"
	}
	result, err := s.db.ExecContext(ctx, query, user.Username, user.Email, user.DisplayName, user.Bio, user.Location, user.Website, user.AvatarURL, user.AvatarType, user.EmailVerified, user.NotificationEmail, user.NotificationEmailVerified, user.Timezone, language, visibility, user.PasswordHash, user.PasswordChangedAt, user.MustChangePassword, accountStatus, role, roleID, source, externalID, nullableUserString(user.SAMLNameID), nullableUserString(user.SAMLSessionIndex), string(groups), user.LastSync, approved, user.Disabled, user.ShareShowUsername, user.CreatedAt, updatedAt, user.LastLogin)
	if err != nil {
		return err
	}
	id, err := result.LastInsertId()
	if err == nil {
		user.ID = id
		user.RoleID = roleID
		user.AccountStatus = accountStatus
	}
	return err
}

type rowScanner interface{ Scan(...any) error }

const userSelectColumns = `id,username,email,display_name,bio,location,website,avatar_url,avatar_type,email_verified,notification_email,notification_email_verified,timezone,language,visibility,password_hash,password_changed_at,must_change_password,account_status,(SELECT name FROM server_roles WHERE id=users.role_id),role_id,source,external_id,saml_name_id,saml_session_index,groups,last_sync,approved,disabled,'' AS totp_secret,EXISTS(SELECT 1 FROM totp_secrets WHERE user_type='user' AND user_id=users.id AND state='active') AS totp_enabled,share_show_username,created_at,updated_at,last_login`

func scanUser(row rowScanner) (*model.User, error) {
	user := &model.User{}
	var storedID any
	var displayName, bio, location, website, avatarURL, avatarType, notificationEmail, timezone sql.NullString
	var externalID, samlNameID, samlSessionIndex, groups sql.NullString
	var lastSync, lastLogin, passwordChangedAt sql.NullTime
	err := row.Scan(&storedID, &user.Username, &user.Email, &displayName, &bio, &location, &website, &avatarURL, &avatarType,
		&user.EmailVerified, &notificationEmail, &user.NotificationEmailVerified, &timezone, &user.Language, &user.Visibility,
		&user.PasswordHash, &passwordChangedAt, &user.MustChangePassword, &user.AccountStatus, &user.Role, &user.RoleID, &user.Source, &externalID, &samlNameID, &samlSessionIndex, &groups, &lastSync, &user.Approved, &user.Disabled, &user.TOTPSecret, &user.TOTPEnabled,
		&user.ShareShowUsername, &user.CreatedAt, &user.UpdatedAt, &lastLogin)
	if err != nil {
		return nil, err
	}
	user.ID = storedID
	if id, ok := storedID.([]byte); ok {
		user.ID = string(id)
	}
	user.DisplayName, user.Bio, user.Location = displayName.String, bio.String, location.String
	user.Website, user.AvatarURL, user.AvatarType, user.NotificationEmail, user.Timezone = website.String, avatarURL.String, avatarType.String, notificationEmail.String, timezone.String
	if externalID.Valid {
		user.ExternalID = externalID.String
	}
	user.SAMLNameID, user.SAMLSessionIndex = samlNameID.String, samlSessionIndex.String
	if groups.Valid && groups.String != "" {
		if err := json.Unmarshal([]byte(groups.String), &user.Groups); err != nil {
			return nil, fmt.Errorf("decode user groups: %w", err)
		}
	}
	if user.Groups == nil {
		user.Groups = []string{}
	}
	if lastSync.Valid {
		user.LastSync = &lastSync.Time
	}
	if lastLogin.Valid {
		user.LastLogin = &lastLogin.Time
	}
	if passwordChangedAt.Valid {
		user.PasswordChangedAt = &passwordChangedAt.Time
	}
	return user, nil
}

func (s *SQLiteStore) GetUser(ctx context.Context, id string) (*model.User, error) {
	user, err := scanUser(s.db.QueryRowContext(ctx, `SELECT `+userSelectColumns+` FROM users WHERE id = ?`, id))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return user, err
}

func (s *SQLiteStore) CreateUserNotification(ctx context.Context, notification *model.Notification) error {
	if notification == nil || notification.ID == "" || notification.UserID == "" || notification.Type == "" || notification.Title == "" || notification.Message == "" {
		return fmt.Errorf("invalid user notification")
	}
	createdAt := notification.CreatedAt.UTC()
	if createdAt.IsZero() {
		createdAt = time.Now().UTC()
	}
	retentionCutoff := createdAt.Add(-time.Duration(s.adminNotificationRetentionDaysValue()) * 24 * time.Hour)
	if err := deleteSQLiteRowsInBatches(ctx, s.db, "user_notifications", `user_id = ? AND created_at < ?`, notification.UserID, retentionCutoff); err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, `INSERT INTO user_notifications (id, user_id, type, title, message, link, read_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		notification.ID, notification.UserID, notification.Type, notification.Title, notification.Message, notification.Link, notification.ReadAt, createdAt); err != nil {
		return err
	}
	return deleteSQLiteRowsInBatches(ctx, s.db, "user_notifications", `user_id = ? AND id NOT IN (SELECT id FROM user_notifications WHERE user_id = ? ORDER BY created_at DESC, id DESC LIMIT 100)`, notification.UserID, notification.UserID)
}

func (s *SQLiteStore) GetUserNotifications(ctx context.Context, userID string, limit int) ([]*model.Notification, error) {
	if limit < 1 || limit > 100 {
		limit = 50
	}
	if err := deleteSQLiteRowsInBatches(ctx, s.db, "user_notifications", `user_id = ? AND created_at < ?`, userID, time.Now().UTC().Add(-time.Duration(s.adminNotificationRetentionDaysValue())*24*time.Hour)); err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id, user_id, type, title, message, link, read_at, created_at FROM user_notifications WHERE user_id = ? ORDER BY created_at DESC, id DESC LIMIT ?`, userID, limit)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	notifications := make([]*model.Notification, 0)
	for rows.Next() {
		item := &model.Notification{}
		var readAt sql.NullTime
		if err := rows.Scan(&item.ID, &item.UserID, &item.Type, &item.Title, &item.Message, &item.Link, &readAt, &item.CreatedAt); err != nil {
			return nil, err
		}
		if readAt.Valid {
			item.ReadAt = &readAt.Time
		}
		notifications = append(notifications, item)
	}
	return notifications, rows.Err()
}

func (s *SQLiteStore) CountUnreadUserNotifications(ctx context.Context, userID string) (int, error) {
	var count int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM user_notifications WHERE user_id = ? AND read_at IS NULL`, userID).Scan(&count)
	return count, err
}

func (s *SQLiteStore) MarkUserNotificationRead(ctx context.Context, userID, notificationID string, readAt time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE user_notifications SET read_at = ? WHERE id = ? AND user_id = ? AND read_at IS NULL`, readAt, notificationID, userID)
	return err
}

func (s *SQLiteStore) MarkAllUserNotificationsRead(ctx context.Context, userID string, readAt time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE user_notifications SET read_at = ? WHERE user_id = ? AND read_at IS NULL`, readAt, userID)
	return err
}

func (s *SQLiteStore) ClearUserNotifications(ctx context.Context, userID string) error {
	return deleteSQLiteRowsInBatches(ctx, s.db, "user_notifications", `user_id = ?`, userID)
}

func (s *SQLiteStore) SetAdminNotificationRetentionDays(days int) {
	if days < 1 || days > 3650 {
		return
	}
	s.adminNotificationRetentionMu.Lock()
	s.adminNotificationRetentionDays = days
	s.adminNotificationRetentionMu.Unlock()
}

func (s *SQLiteStore) adminNotificationRetentionDaysValue() int {
	s.adminNotificationRetentionMu.RLock()
	days := s.adminNotificationRetentionDays
	s.adminNotificationRetentionMu.RUnlock()
	if days < 1 || days > 3650 {
		return 30
	}
	return days
}

func (s *SQLiteStore) CreateAdminNotification(ctx context.Context, notification *model.AdminNotification) error {
	if notification == nil || notification.AdminID < 1 || notification.ID == "" || notification.Type == "" || notification.Title == "" || notification.Message == "" {
		return fmt.Errorf("invalid administrator notification")
	}
	createdAt := notification.CreatedAt.UTC()
	if createdAt.IsZero() {
		createdAt = time.Now().UTC()
	}
	retentionCutoff := createdAt.Add(-time.Duration(s.adminNotificationRetentionDaysValue()) * 24 * time.Hour)
	if err := deleteSQLiteRowsInBatches(ctx, s.server(), "admin_notifications", `admin_id = ? AND created_at < ?`, notification.AdminID, retentionCutoff); err != nil {
		return err
	}
	if err := writeStoreTransaction(ctx, s.server(), func(tx sqlTransaction) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO admin_notifications (id,admin_id,type,title,message,link,read_at,created_at) VALUES (?,?,?,?,?,?,?,?)`,
			notification.ID, notification.AdminID, notification.Type, notification.Title, notification.Message, notification.Link, notification.ReadAt, createdAt)
		return err
	}); err != nil {
		return err
	}
	return deleteSQLiteRowsInBatches(ctx, s.server(), "admin_notifications", `admin_id = ? AND id NOT IN (SELECT id FROM admin_notifications WHERE admin_id = ? ORDER BY created_at DESC, id DESC LIMIT 100)`, notification.AdminID, notification.AdminID)
}

func (s *SQLiteStore) GetAdminNotifications(ctx context.Context, adminID, limit int, unreadOnly bool) ([]*model.AdminNotification, error) {
	if adminID < 1 {
		return nil, fmt.Errorf("invalid administrator ID")
	}
	if limit < 1 || limit > 100 {
		limit = 50
	}
	if err := deleteSQLiteRowsInBatches(ctx, s.server(), "admin_notifications", `admin_id = ? AND created_at < ?`, adminID, time.Now().UTC().Add(-time.Duration(s.adminNotificationRetentionDaysValue())*24*time.Hour)); err != nil {
		return nil, err
	}
	query := `SELECT id,admin_id,type,title,message,link,read_at,created_at FROM admin_notifications WHERE admin_id = ?`
	if unreadOnly {
		query += ` AND read_at IS NULL`
	}
	query += ` ORDER BY created_at DESC, id DESC LIMIT ?`
	rows, err := s.server().QueryContext(ctx, query, adminID, limit)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	items := make([]*model.AdminNotification, 0)
	for rows.Next() {
		item := &model.AdminNotification{}
		var readAt sql.NullTime
		if err := rows.Scan(&item.ID, &item.AdminID, &item.Type, &item.Title, &item.Message, &item.Link, &readAt, &item.CreatedAt); err != nil {
			return nil, err
		}
		if readAt.Valid {
			readAtTime := readAt.Time.UTC()
			item.ReadAt = &readAtTime
		}
		item.CreatedAt = item.CreatedAt.UTC()
		items = append(items, item)
	}
	return items, rows.Err()
}

func (s *SQLiteStore) CountUnreadAdminNotifications(ctx context.Context, adminID int) (int, error) {
	if adminID < 1 {
		return 0, fmt.Errorf("invalid administrator ID")
	}
	if err := deleteSQLiteRowsInBatches(ctx, s.server(), "admin_notifications", `admin_id = ? AND created_at < ?`, adminID, time.Now().UTC().Add(-time.Duration(s.adminNotificationRetentionDaysValue())*24*time.Hour)); err != nil {
		return 0, err
	}
	var count int
	err := s.server().QueryRowContext(ctx, `SELECT COUNT(*) FROM admin_notifications WHERE admin_id = ? AND read_at IS NULL`, adminID).Scan(&count)
	return count, err
}

func (s *SQLiteStore) MarkAdminNotificationRead(ctx context.Context, adminID int, notificationID string, readAt time.Time) (bool, error) {
	if adminID < 1 || notificationID == "" {
		return false, nil
	}
	result, err := s.server().ExecContext(ctx, `UPDATE admin_notifications SET read_at = ? WHERE admin_id = ? AND id = ? AND read_at IS NULL`, readAt.UTC(), adminID, notificationID)
	if err != nil {
		return false, err
	}
	updated, err := result.RowsAffected()
	return updated > 0, err
}

func (s *SQLiteStore) MarkAllAdminNotificationsRead(ctx context.Context, adminID int, readAt time.Time) error {
	if adminID < 1 {
		return fmt.Errorf("invalid administrator ID")
	}
	_, err := s.server().ExecContext(ctx, `UPDATE admin_notifications SET read_at = ? WHERE admin_id = ? AND read_at IS NULL`, readAt.UTC(), adminID)
	return err
}

func (s *SQLiteStore) ClearAdminNotifications(ctx context.Context, adminID int) error {
	if adminID < 1 {
		return fmt.Errorf("invalid administrator ID")
	}
	return deleteSQLiteRowsInBatches(ctx, s.server(), "admin_notifications", `admin_id = ?`, adminID)
}

func (s *SQLiteStore) GetAdminNotificationPreferences(ctx context.Context, adminID int) (model.AdminNotificationPreferences, error) {
	if adminID < 1 {
		return nil, fmt.Errorf("invalid administrator ID")
	}
	var encoded string
	err := s.server().QueryRowContext(ctx, `SELECT preferences_json FROM admin_notification_preferences WHERE admin_id = ?`, adminID).Scan(&encoded)
	if err == sql.ErrNoRows {
		return model.AdminNotificationPreferences{}, nil
	}
	if err != nil {
		return nil, err
	}
	preferences := model.AdminNotificationPreferences{}
	if err := json.Unmarshal([]byte(encoded), &preferences); err != nil {
		return nil, fmt.Errorf("decode administrator notification preferences: %w", err)
	}
	return preferences, nil
}

func (s *SQLiteStore) UpdateAdminNotificationPreferences(ctx context.Context, adminID int, preferences model.AdminNotificationPreferences) error {
	if adminID < 1 || preferences == nil {
		return fmt.Errorf("invalid administrator notification preferences")
	}
	encoded, err := json.Marshal(preferences)
	if err != nil {
		return fmt.Errorf("encode administrator notification preferences: %w", err)
	}
	_, err = s.server().ExecContext(ctx, `INSERT INTO admin_notification_preferences(admin_id,preferences_json,updated_at) VALUES(?,?,?) ON CONFLICT(admin_id) DO UPDATE SET preferences_json=excluded.preferences_json, updated_at=excluded.updated_at`, adminID, string(encoded), time.Now().UTC())
	return err
}

func (s *SQLiteStore) GetAdminPreference(ctx context.Context, adminID int, key string) (string, error) {
	if adminID < 1 || !validAdminPreferenceKey(key) {
		return "", fmt.Errorf("invalid administrator preference")
	}
	var value string
	err := s.server().QueryRowContext(ctx, `SELECT preference_value FROM admin_preferences WHERE admin_id=? AND preference_key=?`, adminID, key).Scan(&value)
	if err == sql.ErrNoRows {
		return "", nil
	}
	return value, err
}

func (s *SQLiteStore) SetAdminPreference(ctx context.Context, adminID int, key, value string) error {
	if adminID < 1 || !validAdminPreferenceKey(key) || len(value) > 256 || strings.ContainsRune(value, '\x00') {
		return fmt.Errorf("invalid administrator preference")
	}
	_, err := s.server().ExecContext(ctx, `INSERT INTO admin_preferences(admin_id,preference_key,preference_value,updated_at) VALUES(?,?,?,?) ON CONFLICT(admin_id,preference_key) DO UPDATE SET preference_value=excluded.preference_value,updated_at=excluded.updated_at`, adminID, key, value, time.Now().UTC())
	return err
}

func validAdminPreferenceKey(key string) bool {
	if key == "" || len(key) > 64 {
		return false
	}
	for _, character := range key {
		if character != '_' && (character < 'a' || character > 'z') && (character < '0' || character > '9') {
			return false
		}
	}
	return true
}

func (s *SQLiteStore) GetOrCreateUserSettings(ctx context.Context, userID string) (*model.UserSettings, error) {
	if !requestutil.IsHeadRequest(ctx) {
		if _, err := s.db.ExecContext(ctx, `INSERT INTO user_preferences (user_id, date_format, time_format) VALUES (?, 'auto', 'auto') ON CONFLICT(user_id) DO NOTHING`, userID); err != nil {
			return nil, err
		}
	}
	return s.GetUserSettings(ctx, userID)
}

func (s *SQLiteStore) GetUserSettings(ctx context.Context, userID string) (*model.UserSettings, error) {
	settings := &model.UserSettings{
		UserID: userID,
		Theme:  "dark", FontSize: "medium", DateFormat: "auto", TimeFormat: "auto",
	}
	var webuiJSON, emailJSON string
	err := s.db.QueryRowContext(ctx, `SELECT show_email, notification_webui_json, notification_email_json, theme, font_size, reduce_motion, date_format, time_format FROM user_preferences WHERE user_id = ?`, userID).Scan(
		&settings.ShowEmail,
		&webuiJSON, &emailJSON, &settings.Theme, &settings.FontSize,
		&settings.ReduceMotion, &settings.DateFormat, &settings.TimeFormat,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			settings.NotificationWebUI = userNotificationWebUIDefaults()
			settings.NotificationEmail = userNotificationEmailDefaults()
			return settings, nil
		}
		return nil, err
	}
	settings.NotificationWebUI = userNotificationWebUIDefaults()
	settings.NotificationEmail = userNotificationEmailDefaults()
	if err := json.Unmarshal([]byte(webuiJSON), &settings.NotificationWebUI); err != nil {
		return nil, fmt.Errorf("decode user WebUI notification preferences: %w", err)
	}
	if err := json.Unmarshal([]byte(emailJSON), &settings.NotificationEmail); err != nil {
		return nil, fmt.Errorf("decode user email notification preferences: %w", err)
	}
	settings.NotificationWebUI = cloneUserNotificationPreferences(settings.NotificationWebUI, userNotificationWebUIDefaults())
	settings.NotificationEmail = cloneUserNotificationPreferences(settings.NotificationEmail, userNotificationEmailDefaults())
	for event := range requiredUserNotificationEvents {
		settings.NotificationWebUI[event] = true
	}
	for event := range requiredUserNotificationEmailEvents {
		settings.NotificationEmail[event] = true
	}
	return settings, nil
}

func (s *SQLiteStore) UpdateUserSettings(ctx context.Context, settings *model.UserSettings) error {
	webui := cloneUserNotificationPreferences(settings.NotificationWebUI, userNotificationWebUIDefaults())
	email := cloneUserNotificationPreferences(settings.NotificationEmail, userNotificationEmailDefaults())
	for event := range requiredUserNotificationEvents {
		delete(webui, event)
	}
	for event := range requiredUserNotificationEmailEvents {
		delete(email, event)
	}
	webuiJSON, err := json.Marshal(webui)
	if err != nil {
		return err
	}
	emailJSON, err := json.Marshal(email)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `UPDATE user_preferences SET show_email=?, notification_webui_json=?, notification_email_json=?, theme=?, font_size=?, reduce_motion=?, date_format=?, time_format=?, updated_at=strftime('%s','now') WHERE user_id=?`,
		settings.ShowEmail,
		string(webuiJSON), string(emailJSON), settings.Theme, settings.FontSize, settings.ReduceMotion,
		settings.DateFormat, settings.TimeFormat, settings.UserID)
	return err
}

var requiredUserNotificationEvents = map[string]struct{}{"password_changed": {}, "two_factor_changed": {}, "login_alert": {}, "recovery_key_used": {}, "recovery_keys_low": {}}
var requiredUserNotificationEmailEvents = map[string]struct{}{"password_changed": {}, "two_factor_changed": {}, "login_alert": {}, "recovery_key_used": {}, "recovery_keys_low": {}}

func userNotificationWebUIDefaults() map[string]bool {
	return map[string]bool{"password_changed": true, "two_factor_changed": true, "login_alert": true, "recovery_key_used": true, "recovery_keys_low": true, "api_token_created": true, "api_token_revoked": true, "profile_updated": true}
}

func userNotificationEmailDefaults() map[string]bool {
	return map[string]bool{"password_changed": true, "two_factor_changed": true, "login_alert": true, "recovery_key_used": true, "recovery_keys_low": true}
}

func cloneUserNotificationPreferences(source, defaults map[string]bool) map[string]bool {
	result := make(map[string]bool, len(defaults))
	for event, enabled := range defaults {
		result[event] = enabled
	}
	for event, enabled := range source {
		if _, ok := result[event]; ok {
			result[event] = enabled
		}
	}
	return result
}

func (s *SQLiteStore) GetUserByUsername(ctx context.Context, username string) (*model.User, error) {
	user, err := scanUser(s.db.QueryRowContext(ctx, `SELECT `+userSelectColumns+` FROM users WHERE username = ? COLLATE NOCASE`, username))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return user, err
}

func (s *SQLiteStore) GetUserByEmail(ctx context.Context, email string) (*model.User, error) {
	user, err := scanUser(s.db.QueryRowContext(ctx, `SELECT `+userSelectColumns+` FROM users WHERE email = ? COLLATE NOCASE`, email))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return user, err
}

func (s *SQLiteStore) GetUserByExternalIdentity(ctx context.Context, source, externalID string) (*model.User, error) {
	if source == "" || source == "local" || externalID == "" {
		return nil, nil
	}
	user, err := scanUser(s.db.QueryRowContext(ctx, `SELECT `+userSelectColumns+` FROM users WHERE source = ? AND external_id = ?`, source, externalID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return user, err
}

func (s *SQLiteStore) UpdateUser(ctx context.Context, user *model.User) error {
	if user.Role == "" {
		user.Role = "user"
	}
	groups, err := json.Marshal(user.Groups)
	if err != nil {
		return fmt.Errorf("encode user groups: %w", err)
	}
	if user.Groups == nil {
		groups = []byte("[]")
	}
	if user.AvatarType == "" {
		user.AvatarType = "gravatar"
	}
	roleID, err := s.userRoleID(ctx, s.db, user.Role)
	if err != nil {
		return fmt.Errorf("resolving user role %q: %w", user.Role, err)
	}
	query := `UPDATE users SET username=?, email=?, display_name=?, bio=?, location=?, website=?, avatar_url=?, avatar_type=?, email_verified=?, notification_email=?, notification_email_verified=?, timezone=?, language=?, visibility=?, password_hash=?, password_changed_at=?, must_change_password=?, account_status=?, share_show_username=?, role=?, role_id=?, source=?, external_id=?, saml_name_id=?, saml_session_index=?, groups=?, last_sync=?, approved=?, disabled=?, updated_at=CURRENT_TIMESTAMP WHERE id=?`
	_, err = s.db.ExecContext(ctx, query, user.Username, user.Email, user.DisplayName, user.Bio, user.Location, user.Website, user.AvatarURL, user.AvatarType, user.EmailVerified, user.NotificationEmail, user.NotificationEmailVerified, user.Timezone, user.Language, user.Visibility, user.PasswordHash, user.PasswordChangedAt, user.MustChangePassword, user.AccountStatus, user.ShareShowUsername, user.Role, roleID, user.Source, nullableUserString(user.ExternalID), nullableUserString(user.SAMLNameID), nullableUserString(user.SAMLSessionIndex), string(groups), user.LastSync, user.Approved, user.Disabled, user.ID)
	if err == nil {
		user.RoleID = roleID
	}
	return err
}

func nullableUserString(value string) any {
	if value == "" {
		return nil
	}
	return value
}

func (s *SQLiteStore) ListUsers(ctx context.Context, limit, offset int, search string) ([]*model.User, int, error) {
	if limit < 1 || limit > 100 {
		limit = 50
	}
	if offset < 0 {
		offset = 0
	}
	search = strings.TrimSpace(search)
	var total int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE ?='' OR instr(lower(username),lower(?))>0 OR instr(lower(email),lower(?))>0`, search, search, search).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+userSelectColumns+` FROM users WHERE ?='' OR instr(lower(username),lower(?))>0 OR instr(lower(email),lower(?))>0 ORDER BY created_at DESC,id DESC LIMIT ? OFFSET ?`, search, search, search, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = rows.Close() }()
	users := make([]*model.User, 0)
	for rows.Next() {
		user, scanErr := scanUser(rows)
		if scanErr != nil {
			return nil, 0, scanErr
		}
		users = append(users, user)
	}
	return users, total, rows.Err()
}

func (s *SQLiteStore) migrateLegacyUserActivationTokens() error {
	exists, err := s.sqliteTableExists("user_activation_tokens")
	if err != nil || !exists {
		return err
	}
	return s.WriteUser(context.Background(), func(tx sqlTransaction) error {
		if _, err := tx.ExecContext(context.Background(), `INSERT OR IGNORE INTO user_activations(token_hash,user_id,created_at,expires_at) SELECT token_hash,user_id,created_at,expires_at FROM user_activation_tokens`); err != nil {
			return fmt.Errorf("copy legacy user activation tokens: %w", err)
		}
		return nil
	})
}

func (s *SQLiteStore) CreateUserActivationToken(ctx context.Context, userID, tokenHash string, expiresAt time.Time) error {
	if err := deleteSQLiteRowsInBatches(ctx, s.db, "user_activations", `expires_at<=? OR used_at IS NOT NULL`, time.Now().UTC()); err != nil {
		return err
	}
	return s.WriteUser(ctx, func(tx sqlTransaction) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM user_activations WHERE user_id=?`, userID); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO user_activations(user_id,token_hash,expires_at) VALUES(?,?,?)`, userID, tokenHash, expiresAt.UTC())
		return err
	})
}

func (s *SQLiteStore) ValidateUserActivationToken(ctx context.Context, tokenHash string, now time.Time) (bool, error) {
	var valid int
	err := s.db.QueryRowContext(ctx, `SELECT 1 FROM user_activations WHERE token_hash=? AND expires_at>? AND used_at IS NULL`, tokenHash, now.UTC()).Scan(&valid)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("validating user activation token: %w", err)
	}
	return true, nil
}

func (s *SQLiteStore) CompleteUserActivationToken(ctx context.Context, tokenHash string, now time.Time, passwordHash string) (bool, error) {
	var userID string
	completed := false
	err := s.WriteUser(ctx, func(tx sqlTransaction) error {
		userID = ""
		completed = false
		rows, err := tx.QueryContext(ctx, `SELECT user_id,token_hash FROM user_activations WHERE expires_at>? AND used_at IS NULL`, now.UTC())
		if err != nil {
			return err
		}
		for rows.Next() {
			var candidateID, candidateHash string
			if err := rows.Scan(&candidateID, &candidateHash); err != nil {
				_ = rows.Close()
				return err
			}
			if len(candidateHash) == len(tokenHash) && subtle.ConstantTimeCompare([]byte(candidateHash), []byte(tokenHash)) == 1 {
				userID = candidateID
			}
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return err
		}
		if err := rows.Close(); err != nil {
			return err
		}
		if userID == "" {
			return nil
		}
		result, err := tx.ExecContext(ctx, `UPDATE user_activations SET used_at=? WHERE token_hash=? AND expires_at>? AND used_at IS NULL`, now.UTC(), tokenHash, now.UTC())
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if count != 1 {
			userID = ""
			return nil
		}
		if _, err := tx.ExecContext(ctx, `UPDATE users SET password_hash=?,password_changed_at=?,account_status='active',approved=1,disabled=0,updated_at=CURRENT_TIMESTAMP WHERE id=?`, passwordHash, now.UTC(), userID); err != nil {
			return err
		}
		completed = true
		return nil
	})
	if err != nil {
		return false, err
	}
	return completed, nil
}

func (s *SQLiteStore) CreateUserInvite(ctx context.Context, invite *model.UserInvite) error {
	if invite == nil || invite.CodeHash == "" || invite.Role == "" || invite.Username == "" || invite.CreatedBy < 0 || invite.ExpiresAt.IsZero() {
		return fmt.Errorf("invalid user invite")
	}
	invite.Kind, invite.MaxUses, invite.Status = "user", 1, "active"
	if invite.CreatedAt.IsZero() {
		invite.CreatedAt = time.Now().UTC()
	}
	result, err := s.db.ExecContext(ctx, `INSERT INTO invites(kind,code_hash,username,role,max_uses,use_count,status,expires_at,created_by,created_at) VALUES('user',?,?,?,1,0,'active',?,?,?)`, invite.CodeHash, invite.Username, invite.Role, invite.ExpiresAt.UTC().Unix(), invite.CreatedBy, invite.CreatedAt.UTC().Unix())
	if err != nil {
		return err
	}
	invite.ID, err = result.LastInsertId()
	return err
}

func (s *SQLiteStore) GetUserInvite(ctx context.Context, id int64) (*model.UserInvite, error) {
	invite := &model.UserInvite{}
	var expires, created int64
	var revoked sql.NullInt64
	err := s.db.QueryRowContext(ctx, `SELECT id,kind,username,role,max_uses,use_count,status,revoked_at,expires_at,created_by,created_at FROM invites WHERE id=? AND kind='user'`, id).Scan(&invite.ID, &invite.Kind, &invite.Username, &invite.Role, &invite.MaxUses, &invite.UseCount, &invite.Status, &revoked, &expires, &invite.CreatedBy, &created)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	invite.ExpiresAt, invite.CreatedAt = time.Unix(expires, 0).UTC(), time.Unix(created, 0).UTC()
	if invite.Status == "active" && !invite.ExpiresAt.After(time.Now().UTC()) {
		invite.Status = "expired"
	}
	if revoked.Valid {
		value := time.Unix(revoked.Int64, 0).UTC()
		invite.RevokedAt = &value
	}
	return invite, nil
}

func (s *SQLiteStore) GetUserInviteByCode(ctx context.Context, rawCode string, now time.Time) (*model.UserInvite, error) {
	hash := tokenHash(rawCode)
	invite := &model.UserInvite{}
	var storedHash string
	var expires, created int64
	var revoked sql.NullInt64
	err := s.db.QueryRowContext(ctx, `SELECT id,kind,code_hash,username,role,max_uses,use_count,status,revoked_at,expires_at,created_by,created_at FROM invites WHERE kind='user' AND code_hash=?`, hash).Scan(&invite.ID, &invite.Kind, &storedHash, &invite.Username, &invite.Role, &invite.MaxUses, &invite.UseCount, &invite.Status, &revoked, &expires, &invite.CreatedBy, &created)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if revoked.Valid {
		value := time.Unix(revoked.Int64, 0).UTC()
		invite.RevokedAt = &value
	}
	if invite.Status != "active" || expires <= now.UTC().Unix() || len(storedHash) != len(hash) || subtle.ConstantTimeCompare([]byte(storedHash), []byte(hash)) != 1 {
		return nil, nil
	}
	invite.ExpiresAt, invite.CreatedAt, invite.CodeHash = time.Unix(expires, 0).UTC(), time.Unix(created, 0).UTC(), ""
	return invite, nil
}

func (s *SQLiteStore) ListUserInvites(ctx context.Context) ([]*model.UserInvite, error) {
	now := time.Now().UTC()
	rows, err := s.db.QueryContext(ctx, `SELECT id,kind,username,role,max_uses,use_count,status,revoked_at,expires_at,created_by,created_at FROM invites WHERE kind='user' ORDER BY created_at DESC,id`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	invites := make([]*model.UserInvite, 0)
	for rows.Next() {
		invite := &model.UserInvite{}
		var expires, created int64
		var revoked sql.NullInt64
		if err := rows.Scan(&invite.ID, &invite.Kind, &invite.Username, &invite.Role, &invite.MaxUses, &invite.UseCount, &invite.Status, &revoked, &expires, &invite.CreatedBy, &created); err != nil {
			return nil, err
		}
		invite.ExpiresAt, invite.CreatedAt = time.Unix(expires, 0).UTC(), time.Unix(created, 0).UTC()
		if invite.Status == "active" && !invite.ExpiresAt.After(now) {
			invite.Status = "expired"
		}
		if revoked.Valid {
			value := time.Unix(revoked.Int64, 0).UTC()
			invite.RevokedAt = &value
		}
		invites = append(invites, invite)
	}
	return invites, rows.Err()
}

func (s *SQLiteStore) ExpireInvites(ctx context.Context, now time.Time) error {
	cutoff := now.UTC().Unix()
	for {
		updated := int64(0)
		err := s.WriteUser(ctx, func(tx sqlTransaction) error {
			rows, err := tx.QueryContext(ctx, `SELECT id FROM invites WHERE kind IN ('user','server_admin') AND status='active' AND expires_at<=? ORDER BY id LIMIT 500`, cutoff)
			if err != nil {
				return err
			}
			ids := make([]int64, 0, 500)
			for rows.Next() {
				var id int64
				if err := rows.Scan(&id); err != nil {
					return errors.Join(err, rows.Close())
				}
				ids = append(ids, id)
			}
			if err := errors.Join(rows.Err(), rows.Close()); err != nil {
				return err
			}
			if len(ids) == 0 {
				return nil
			}
			placeholders := strings.TrimSuffix(strings.Repeat("?,", len(ids)), ",")
			args := make([]any, 0, len(ids)+1)
			for _, id := range ids {
				args = append(args, id)
			}
			args = append(args, cutoff)
			result, err := tx.ExecContext(ctx, `UPDATE invites SET status='expired' WHERE id IN (`+placeholders+`) AND status='active' AND expires_at<=?`, args...)
			if err != nil {
				return err
			}
			updated, err = result.RowsAffected()
			return err
		})
		if err != nil {
			return err
		}
		if updated == 0 {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(10 * time.Millisecond):
		}
	}
}

func (s *SQLiteStore) RevokeUserInvite(ctx context.Context, id int64) (bool, error) {
	result, err := s.db.ExecContext(ctx, `UPDATE invites SET status='revoked',revoked_at=? WHERE id=? AND kind='user' AND status='active'`, time.Now().UTC().Unix(), id)
	if err != nil {
		return false, err
	}
	count, err := result.RowsAffected()
	return count == 1, err
}

func (s *SQLiteStore) CompleteUserInvite(ctx context.Context, rawCode string, now time.Time, user *model.User) error {
	if user == nil || user.Username == "" || user.Email == "" || user.PasswordHash == "" {
		return fmt.Errorf("invalid user invite registration")
	}
	hash := tokenHash(rawCode)
	return s.WriteUser(ctx, func(tx sqlTransaction) error {
		if _, err := tx.ExecContext(ctx, `UPDATE invites SET status='expired' WHERE kind='user' AND status='active' AND expires_at<=?`, now.UTC().Unix()); err != nil {
			return err
		}
		invite := &model.UserInvite{}
		var expires int64
		err := tx.QueryRowContext(ctx, `SELECT id,username,role,expires_at FROM invites WHERE kind='user' AND code_hash=? AND status='active' AND expires_at>?`, hash, now.UTC().Unix()).Scan(&invite.ID, &invite.Username, &invite.Role, &expires)
		if err != nil {
			return fmt.Errorf("invalid or expired user invite")
		}
		if user.Username != invite.Username {
			return fmt.Errorf("invalid or expired user invite")
		}
		result, err := tx.ExecContext(ctx, `UPDATE invites SET use_count=1,status='used' WHERE id=? AND kind='user' AND status='active' AND expires_at>? AND use_count=0`, invite.ID, now.UTC().Unix())
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if count != 1 {
			return fmt.Errorf("invalid or expired user invite")
		}
		user.Role, user.Source, user.Approved, user.Disabled = invite.Role, "local", true, false
		if user.PasswordChangedAt == nil {
			changedAt := now.UTC()
			user.PasswordChangedAt = &changedAt
		}
		if user.CreatedAt.IsZero() {
			user.CreatedAt = now.UTC()
		}
		if user.UpdatedAt.IsZero() {
			user.UpdatedAt = now.UTC()
		}
		return insertUser(ctx, tx, user)
	})
}

type userExecer interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

func insertUser(ctx context.Context, exec userExecer, user *model.User) error {
	query := `INSERT INTO users (username,email,display_name,bio,location,website,avatar_url,avatar_type,email_verified,notification_email,notification_email_verified,timezone,language,visibility,password_hash,password_changed_at,must_change_password,role,source,external_id,groups,last_sync,approved,disabled,share_show_username,created_at,updated_at,last_login) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`
	language, visibility, role, source := user.Language, user.Visibility, user.Role, user.Source
	if language == "" {
		language = "en"
	}
	if visibility == "" {
		visibility = "public"
	}
	if role == "" {
		role = "user"
	}
	if source == "" {
		source = "local"
	}
	if user.AvatarType == "" {
		user.AvatarType = "gravatar"
	}
	groups, err := json.Marshal(user.Groups)
	if err != nil {
		return fmt.Errorf("encode user groups: %w", err)
	}
	if user.Groups == nil {
		groups = []byte("[]")
	}
	var externalID any
	if user.ExternalID != "" {
		externalID = user.ExternalID
	}
	if user.UpdatedAt.IsZero() {
		user.UpdatedAt = time.Now().UTC()
	}
	result, err := exec.ExecContext(ctx, query, user.Username, user.Email, user.DisplayName, user.Bio, user.Location, user.Website, user.AvatarURL, user.AvatarType, user.EmailVerified, user.NotificationEmail, user.NotificationEmailVerified, user.Timezone, language, visibility, user.PasswordHash, user.PasswordChangedAt, user.MustChangePassword, role, source, externalID, string(groups), user.LastSync, user.Approved, user.Disabled, user.ShareShowUsername, user.CreatedAt, user.UpdatedAt, user.LastLogin)
	if err != nil {
		return err
	}
	user.ID, err = result.LastInsertId()
	return err
}

func (s *SQLiteStore) UpdateUserLastLogin(ctx context.Context, userID string, at time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE users SET last_login = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?`, at.UTC(), userID)
	return err
}

func (s *SQLiteStore) DeleteUser(ctx context.Context, id string) error {
	return writeStoreTransactionWithTimeout(ctx, s.db, 5*time.Minute, func(tx sqlTransaction) error {
		for _, statement := range []string{
			`DELETE FROM speed_tests WHERE user_id = ?`,
			`DELETE FROM devices WHERE user_id = ?`,
			`DELETE FROM tokens WHERE owner_type='user' AND owner_id = ?`,
			`DELETE FROM sessions WHERE user_id = ?`,
			`DELETE FROM partial_sessions WHERE user_type='user' AND user_id = ?`,
			`DELETE FROM totp_secrets WHERE user_type='user' AND user_id = ?`,
			`DELETE FROM user_notifications WHERE user_id = ?`,
			`DELETE FROM user_preferences WHERE user_id = ?`,
			`DELETE FROM password_reset_tokens WHERE user_id = ?`,
			`DELETE FROM email_verifications WHERE user_type='user' AND user_id = ?`,
			`DELETE FROM user_activations WHERE user_id = ?`,
			`DELETE FROM passkeys WHERE user_type='user' AND user_id = ?`,
			`DELETE FROM recovery_keys WHERE user_type='user' AND user_id = ?`,
			`DELETE FROM recovery_acknowledgements WHERE user_type='user' AND user_id = ?`,
			`DELETE FROM webauthn_challenges WHERE user_type='user' AND user_id = ?`,
		} {
			if _, err := tx.ExecContext(ctx, statement, id); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM privacy_subjects WHERE user_id=?`, id); err != nil {
			return err
		}
		updatedAt := time.Now().UTC().Unix()
		if _, err := tx.ExecContext(ctx, `UPDATE privacy_requests SET user_id=NULL,status=CASE WHEN kind='export' THEN 'expired' ELSE status END,active_key=subject_ref||':'||kind||CASE WHEN (CASE WHEN kind='export' THEN 'expired' ELSE status END) IN ('queued','processing') THEN '' ELSE ':'||id END,updated_at=?,finished_at=CASE WHEN kind='export' THEN ? ELSE finished_at END WHERE user_id=?`, updatedAt, updatedAt, id); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM users WHERE id = ?`, id)
		return err
	})
}

func (s *SQLiteStore) CreateEmailVerification(ctx context.Context, userID, tokenHash string, expiresAt time.Time) error {
	return s.WriteUser(ctx, func(tx sqlTransaction) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM email_verifications WHERE user_type='user' AND user_id = ?`, userID); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO email_verifications(token_hash, user_type, user_id, purpose, expires_at) VALUES(?, 'user', ?, 'registration', ?)`, tokenHash, userID, expiresAt.UTC())
		return err
	})
}

func (s *SQLiteStore) CreatePendingEmailVerification(ctx context.Context, userID, tokenHash, email, purpose string, expiresAt time.Time) error {
	if purpose != "account_change" && purpose != "notification_change" {
		return fmt.Errorf("invalid email verification purpose")
	}
	return s.WriteUser(ctx, func(tx sqlTransaction) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM email_verifications WHERE user_type='user' AND user_id = ? AND purpose = ?`, userID, purpose); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO email_verifications(token_hash, user_type, user_id, purpose, email, pending_email, expires_at) VALUES(?, 'user', ?, ?, ?, ?, ?)`, tokenHash, userID, purpose, email, email, expiresAt.UTC())
		return err
	})
}

func (s *SQLiteStore) CreatePendingAdminEmailVerification(ctx context.Context, adminID int, tokenHash, email, purpose string, expiresAt time.Time) error {
	if purpose != "account" && purpose != "notification" {
		return fmt.Errorf("invalid administrator email verification purpose")
	}
	return s.WriteUser(ctx, func(tx sqlTransaction) error {
		if purpose == "account" {
			var duplicate int
			err := tx.QueryRowContext(ctx, `SELECT 1 FROM admins WHERE email=? COLLATE NOCASE AND id<>? UNION ALL SELECT 1 FROM email_verifications WHERE user_type='admin' AND purpose='account' AND email=? COLLATE NOCASE AND user_id<>? LIMIT 1`, email, adminID, email, adminID).Scan(&duplicate)
			if err != nil && err != sql.ErrNoRows {
				return err
			}
			if err == nil {
				return fmt.Errorf("administrator account email is already in use")
			}
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM email_verifications WHERE user_type='admin' AND user_id=? AND purpose=?`, adminID, purpose); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO email_verifications(token_hash,user_type,user_id,purpose,email,pending_email,expires_at) VALUES(?,'admin',?,?,?,?,?)`, tokenHash, adminID, purpose, email, email, expiresAt.UTC())
		return err
	})
}

func (s *SQLiteStore) GetUserTOTP(ctx context.Context, userID string) (*model.TOTPSecret, error) {
	secret := &model.TOTPSecret{UserID: userID}
	var updatedAt int64
	var id string
	err := s.db.QueryRowContext(ctx, `SELECT CAST(id AS TEXT),secret,state='active',updated_at FROM totp_secrets WHERE user_type='user' AND user_id = ?`, userID).Scan(&id, &secret.EncryptedSecret, &secret.Enabled, &updatedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if err := s.loadRecoveryKeys(ctx, "user", userID, &secret.RecoveryCodeHashes, &secret.AcknowledgementID); err != nil {
		return nil, err
	}
	if updatedAt > 0 {
		pendingAt := time.Unix(updatedAt, 0).UTC()
		secret.PendingAt = &pendingAt
	}
	return secret, nil
}

func (s *SQLiteStore) loadRecoveryKeys(ctx context.Context, userType, userID string, hashes *[]string, acknowledgementHash *string) (result error) {
	var setID string
	err := s.db.QueryRowContext(ctx, `SELECT set_id FROM recovery_keys WHERE user_type=? AND user_id=? ORDER BY CASE state WHEN 'pending_ack' THEN 0 ELSE 1 END,created_at DESC LIMIT 1`, userType, userID).Scan(&setID)
	if err == sql.ErrNoRows {
		return nil
	}
	if err != nil {
		return err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT key_hash FROM recovery_keys WHERE user_type=? AND user_id=? AND set_id=? AND used_at IS NULL ORDER BY id`, userType, userID, setID)
	if err != nil {
		return err
	}
	defer func() {
		result = errors.Join(result, rows.Close())
	}()
	for rows.Next() {
		var hash string
		if err := rows.Scan(&hash); err != nil {
			return err
		}
		*hashes = append(*hashes, hash)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if acknowledgementHash != nil {
		err = s.db.QueryRowContext(ctx, `SELECT id_hash FROM recovery_acknowledgements WHERE user_type=? AND user_id=? AND set_id=? AND used_at IS NULL ORDER BY expires_at DESC LIMIT 1`, userType, userID, setID).Scan(acknowledgementHash)
		if err == sql.ErrNoRows {
			return nil
		}
		return err
	}
	return nil
}

func (s *SQLiteStore) SaveUserTOTP(ctx context.Context, secret *model.TOTPSecret) error {
	return s.saveTOTP(ctx, "user", secret.UserID, secret.EncryptedSecret, secret.Enabled, secret.RecoveryCodeHashes, secret.AcknowledgementID)
}

func (s *SQLiteStore) saveTOTP(ctx context.Context, userType, userID, encrypted string, enabled bool, hashes []string, acknowledgementHash string) error {
	state := totpStorageState(enabled, acknowledgementHash)
	return s.WriteUser(ctx, func(tx sqlTransaction) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO totp_secrets(user_type,user_id,secret,state,pending_expires_at,updated_at) VALUES(?,?,?,?,?,?) ON CONFLICT(user_type,user_id) DO UPDATE SET secret=excluded.secret,state=excluded.state,pending_expires_at=excluded.pending_expires_at,updated_at=excluded.updated_at`, userType, userID, encrypted, state, totpPendingExpiry(enabled), time.Now().UTC().Unix()); err != nil {
			return err
		}
		if len(hashes) == 0 {
			return nil
		}
		var setID string
		if acknowledgementHash == "" {
			if enabled {
				setID, err := randomStoreID()
				if err != nil {
					return err
				}
				for _, hash := range hashes {
					if hash == "" {
						return fmt.Errorf("empty recovery key hash")
					}
					if _, err := tx.ExecContext(ctx, `INSERT INTO recovery_keys(user_type,user_id,set_id,key_hash,state) VALUES(?,?,?,?,'active')`, userType, userID, setID, hash); err != nil {
						return err
					}
				}
				if _, err := tx.ExecContext(ctx, `DELETE FROM recovery_keys WHERE user_type=? AND user_id=? AND set_id<>?`, userType, userID, setID); err != nil {
					return err
				}
				return nil
			}
			if err := tx.QueryRowContext(ctx, `SELECT set_id FROM recovery_keys WHERE user_type=? AND user_id=? ORDER BY created_at DESC LIMIT 1`, userType, userID).Scan(&setID); err == sql.ErrNoRows {
				return nil
			} else if err != nil {
				return err
			}
			return nil
		}
		setID, err := randomStoreID()
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM recovery_keys WHERE user_type=? AND user_id=? AND state='pending_ack'`, userType, userID); err != nil {
			return err
		}
		for _, hash := range hashes {
			if hash == "" {
				return fmt.Errorf("empty recovery key hash")
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO recovery_keys(user_type,user_id,set_id,key_hash,state) VALUES(?,?,?,?, 'pending_ack')`, userType, userID, setID, hash); err != nil {
				return err
			}
		}
		var credentialID int64
		if err := tx.QueryRowContext(ctx, `SELECT id FROM totp_secrets WHERE user_type=? AND user_id=?`, userType, userID).Scan(&credentialID); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO recovery_acknowledgements(id_hash,user_type,user_id,credential_kind,credential_id,set_id,expires_at) VALUES(?,?,?,'totp',?,?,?) ON CONFLICT(id_hash) DO UPDATE SET user_type=excluded.user_type,user_id=excluded.user_id,credential_kind=excluded.credential_kind,credential_id=excluded.credential_id,set_id=excluded.set_id,expires_at=excluded.expires_at,used_at=NULL`, acknowledgementHash, userType, userID, strconv.FormatInt(credentialID, 10), setID, time.Now().UTC().Add(15*time.Minute).Unix())
		return err
	})
}

func randomStoreID() (string, error) {
	var value [24]byte
	if _, err := rand.Read(value[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(value[:]), nil
}

func (s *SQLiteStore) DeleteUserTOTP(ctx context.Context, userID string) error {
	return s.deletePendingRecoveryCredential(ctx, "user", userID, "totp", `DELETE FROM totp_secrets WHERE user_type='user' AND user_id=?`, userID)
}

func (s *SQLiteStore) CreatePartialSession(ctx context.Context, session *model.PartialSession) error {
	if session.UserType != "user" && session.UserType != "admin" {
		return fmt.Errorf("unsupported partial-session account type")
	}
	if err := deleteSQLiteRowsInBatches(ctx, s.db, "partial_sessions", `expires_at <= ?`, time.Now().UTC()); err != nil {
		return err
	}
	authMethod := session.AuthMethod
	if authMethod == "" {
		authMethod = "password"
	}
	return s.WriteUser(ctx, func(tx sqlTransaction) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO partial_sessions(token_hash, user_id, user_type, auth_method, remember, expires_at) VALUES(?, ?, ?, ?, ?, ?)`, session.TokenHash, session.UserID, session.UserType, authMethod, session.Remember, session.ExpiresAt.UTC())
		return err
	})
}

func (s *SQLiteStore) GetPartialSession(ctx context.Context, tokenHash string, now time.Time) (*model.PartialSession, error) {
	session := &model.PartialSession{TokenHash: tokenHash}
	err := s.db.QueryRowContext(ctx, `SELECT user_id, user_type, auth_method, remember, expires_at FROM partial_sessions WHERE token_hash = ? AND expires_at > ?`, tokenHash, now.UTC()).Scan(&session.UserID, &session.UserType, &session.AuthMethod, &session.Remember, &session.ExpiresAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return session, err
}

func (s *SQLiteStore) ConsumePartialSession(ctx context.Context, tokenHash string, now time.Time) (*model.PartialSession, error) {
	session := &model.PartialSession{TokenHash: tokenHash}
	found := false
	err := s.WriteUser(ctx, func(tx sqlTransaction) error {
		found = false
		session = &model.PartialSession{TokenHash: tokenHash}
		err := tx.QueryRowContext(ctx, `SELECT user_id, user_type, auth_method, remember, expires_at FROM partial_sessions WHERE token_hash = ? AND expires_at > ?`, tokenHash, now.UTC()).Scan(&session.UserID, &session.UserType, &session.AuthMethod, &session.Remember, &session.ExpiresAt)
		if err == sql.ErrNoRows {
			return nil
		}
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM partial_sessions WHERE token_hash = ?`, tokenHash); err != nil {
			return err
		}
		found = true
		return nil
	})
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, nil
	}
	return session, nil
}

func (s *SQLiteStore) ConsumeUserRecoveryCode(ctx context.Context, userID, hash string) (int, bool, error) {
	return s.consumeRecoveryKey(ctx, "user", userID, hash)
}

func (s *SQLiteStore) consumeRecoveryKey(ctx context.Context, userType, userID, hash string) (int, bool, error) {
	remaining, consumed := 0, false
	err := s.WriteUser(ctx, func(tx sqlTransaction) error {
		remaining, consumed = 0, false
		rows, err := tx.QueryContext(ctx, `SELECT id,key_hash FROM recovery_keys WHERE user_type=? AND user_id=? AND state='active' AND used_at IS NULL`, userType, userID)
		if err != nil {
			return err
		}
		var matchedID int64
		for rows.Next() {
			var id int64
			var candidate string
			if err := rows.Scan(&id, &candidate); err != nil {
				_ = rows.Close()
				return err
			}
			remaining++
			if len(candidate) == len(hash) && subtle.ConstantTimeCompare([]byte(candidate), []byte(hash)) == 1 {
				matchedID = id
			}
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return err
		}
		if err := rows.Close(); err != nil {
			return err
		}
		if matchedID == 0 {
			return nil
		}
		result, err := tx.ExecContext(ctx, `UPDATE recovery_keys SET used_at=? WHERE id=? AND user_type=? AND user_id=? AND state='active' AND used_at IS NULL`, time.Now().UTC().Unix(), matchedID, userType, userID)
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil {
			return err
		}
		consumed = count == 1
		if consumed {
			remaining--
		}
		return nil
	})
	if err != nil {
		return 0, false, err
	}
	return remaining, consumed, nil
}

func (s *SQLiteStore) CountActiveRecoveryKeys(ctx context.Context, userType, userID string) (int, error) {
	var count int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM recovery_keys WHERE user_type=? AND user_id=? AND state='active' AND used_at IS NULL`, userType, userID).Scan(&count)
	return count, err
}

func (s *SQLiteStore) GetAdminTOTP(ctx context.Context, adminID int) (*model.AdminTOTPSecret, error) {
	secret := &model.AdminTOTPSecret{AdminID: adminID}
	var updatedAt int64
	err := s.db.QueryRowContext(ctx, `SELECT secret,state='active',updated_at FROM totp_secrets WHERE user_type='admin' AND user_id = ?`, adminID).Scan(&secret.EncryptedSecret, &secret.Enabled, &updatedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if err := s.loadRecoveryKeys(ctx, "admin", strconv.Itoa(adminID), &secret.RecoveryCodeHashes, &secret.AcknowledgementID); err != nil {
		return nil, err
	}
	if updatedAt > 0 {
		pendingAt := time.Unix(updatedAt, 0).UTC()
		secret.PendingAt = &pendingAt
	}
	return secret, nil
}

func (s *SQLiteStore) SaveAdminTOTP(ctx context.Context, secret *model.AdminTOTPSecret) error {
	return s.saveTOTP(ctx, "admin", strconv.Itoa(secret.AdminID), secret.EncryptedSecret, secret.Enabled, secret.RecoveryCodeHashes, secret.AcknowledgementID)
}

func (s *SQLiteStore) DeleteAdminTOTP(ctx context.Context, adminID int) error {
	return s.deletePendingRecoveryCredential(ctx, "admin", strconv.Itoa(adminID), "totp", `DELETE FROM totp_secrets WHERE user_type='admin' AND user_id=?`, adminID)
}

func (s *SQLiteStore) deletePendingRecoveryCredential(ctx context.Context, userType, userID, kind, deleteCredentialSQL string, credentialID any) error {
	return s.WriteUser(ctx, func(tx sqlTransaction) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM recovery_keys WHERE user_type=? AND user_id=? AND state='pending_ack' AND set_id IN (SELECT set_id FROM recovery_acknowledgements WHERE user_type=? AND user_id=? AND credential_kind=? AND credential_id IN (SELECT CAST(id AS TEXT) FROM totp_secrets WHERE user_type=? AND user_id=?))`, userType, userID, userType, userID, kind, userType, userID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM recovery_acknowledgements WHERE user_type=? AND user_id=? AND credential_kind=?`, userType, userID, kind); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, deleteCredentialSQL, credentialID)
		return err
	})
}

func (s *SQLiteStore) ConsumeAdminRecoveryCode(ctx context.Context, adminID int, hash string) (int, bool, error) {
	return s.consumeRecoveryKey(ctx, "admin", strconv.Itoa(adminID), hash)
}

func (s *SQLiteStore) SavePasskey(ctx context.Context, passkey *model.Passkey) error {
	state := "pending_ack"
	var pendingExpiry any = time.Now().UTC().Add(15 * time.Minute).Unix()
	if passkey.Active {
		state = "active"
		pendingExpiry = nil
	}
	return s.WriteUser(ctx, func(tx sqlTransaction) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO passkeys(id,user_type,user_id,name,public_key,sign_count,transports,aaguid,created_at,last_used,active,state,pending_expires_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)`, passkey.ID, passkey.UserType, passkey.UserID, passkey.Name, passkey.CredentialJSON, passkey.SignCount, passkey.Transports, passkey.AAGUID, passkey.CreatedAt.UTC(), passkey.LastUsed, passkey.Active, state, pendingExpiry); err != nil {
			return err
		}
		if passkey.Active || passkey.AcknowledgementIDHash == "" {
			return nil
		}
		var setID string
		if err := tx.QueryRowContext(ctx, `SELECT set_id FROM recovery_keys WHERE user_type=? AND user_id=? AND state='pending_ack' ORDER BY created_at DESC LIMIT 1`, passkey.UserType, passkey.UserID).Scan(&setID); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO recovery_acknowledgements(id_hash,user_type,user_id,credential_kind,credential_id,set_id,expires_at) VALUES(?,?,?,'passkey',?,?,?)`, passkey.AcknowledgementIDHash, passkey.UserType, passkey.UserID, passkey.ID, setID, time.Now().UTC().Add(15*time.Minute).Unix())
		return err
	})
}

func (s *SQLiteStore) SavePendingPasskey(ctx context.Context, passkey *model.Passkey, hashes []string) error {
	if passkey == nil || passkey.ID == "" || passkey.AcknowledgementIDHash == "" || len(hashes) != 10 || (passkey.UserType != "admin" && passkey.UserType != "user") {
		return fmt.Errorf("invalid pending passkey recovery set")
	}
	for _, hash := range hashes {
		if hash == "" {
			return fmt.Errorf("empty recovery key hash")
		}
	}
	return s.WriteUser(ctx, func(tx sqlTransaction) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM recovery_acknowledgements WHERE user_type=? AND user_id=? AND credential_kind='passkey' AND used_at IS NULL`, passkey.UserType, passkey.UserID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM recovery_keys WHERE user_type=? AND user_id=? AND state='pending_ack'`, passkey.UserType, passkey.UserID); err != nil {
			return err
		}
		setID, err := randomStoreID()
		if err != nil {
			return err
		}
		for _, hash := range hashes {
			if _, err := tx.ExecContext(ctx, `INSERT INTO recovery_keys(user_type,user_id,set_id,key_hash,state) VALUES(?,?,?,?,'pending_ack')`, passkey.UserType, passkey.UserID, setID, hash); err != nil {
				return err
			}
		}
		pendingExpiry := time.Now().UTC().Add(15 * time.Minute).Unix()
		if _, err := tx.ExecContext(ctx, `INSERT INTO passkeys(id,user_type,user_id,name,public_key,sign_count,transports,aaguid,created_at,last_used,active,state,pending_expires_at) VALUES(?,?,?,?,?,?,?,?,?,?,0,'pending_ack',?)`, passkey.ID, passkey.UserType, passkey.UserID, passkey.Name, passkey.CredentialJSON, passkey.SignCount, passkey.Transports, passkey.AAGUID, passkey.CreatedAt.UTC(), passkey.LastUsed, pendingExpiry); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO recovery_acknowledgements(id_hash,user_type,user_id,credential_kind,credential_id,set_id,expires_at) VALUES(?,?,?,'passkey',?,?,?)`, passkey.AcknowledgementIDHash, passkey.UserType, passkey.UserID, passkey.ID, setID, pendingExpiry)
		return err
	})
}

func (s *SQLiteStore) GetPasskeys(ctx context.Context, userType, userID string) ([]*model.Passkey, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id,user_type,user_id,name,public_key,sign_count,transports,aaguid,created_at,last_used,active FROM passkeys WHERE user_type=? AND user_id=? ORDER BY created_at DESC`, userType, userID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	result := make([]*model.Passkey, 0)
	for rows.Next() {
		item := &model.Passkey{}
		var count int64
		var aaguid sql.NullString
		var lastUsed sql.NullTime
		if err := rows.Scan(&item.ID, &item.UserType, &item.UserID, &item.Name, &item.CredentialJSON, &count, &item.Transports, &aaguid, &item.CreatedAt, &lastUsed, &item.Active); err != nil {
			return nil, err
		}
		item.SignCount = uint32(count)
		if aaguid.Valid {
			item.AAGUID = aaguid.String
		}
		if lastUsed.Valid {
			item.LastUsed = &lastUsed.Time
		}
		result = append(result, item)
	}
	return result, rows.Err()
}

func (s *SQLiteStore) GetPasskey(ctx context.Context, credentialID string) (*model.Passkey, error) {
	item := &model.Passkey{}
	var count int64
	var aaguid sql.NullString
	var lastUsed sql.NullTime
	err := s.db.QueryRowContext(ctx, `SELECT id,user_type,user_id,name,public_key,sign_count,transports,aaguid,created_at,last_used,active FROM passkeys WHERE id=?`, credentialID).Scan(&item.ID, &item.UserType, &item.UserID, &item.Name, &item.CredentialJSON, &count, &item.Transports, &aaguid, &item.CreatedAt, &lastUsed, &item.Active)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	item.SignCount = uint32(count)
	if aaguid.Valid {
		item.AAGUID = aaguid.String
	}
	if lastUsed.Valid {
		item.LastUsed = &lastUsed.Time
	}
	return item, nil
}

func (s *SQLiteStore) DeletePasskey(ctx context.Context, userType, userID, credentialID string) error {
	return s.WriteUser(ctx, func(tx sqlTransaction) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM recovery_keys WHERE user_type=? AND user_id=? AND state='pending_ack' AND set_id IN (SELECT set_id FROM recovery_acknowledgements WHERE user_type=? AND user_id=? AND credential_kind='passkey' AND credential_id=?)`, userType, userID, userType, userID, credentialID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM recovery_acknowledgements WHERE user_type=? AND user_id=? AND credential_kind='passkey' AND credential_id=?`, userType, userID, credentialID); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM passkeys WHERE user_type=? AND user_id=? AND id=?`, userType, userID, credentialID)
		return err
	})
}

func (s *SQLiteStore) UpdatePasskey(ctx context.Context, passkey *model.Passkey) error {
	state := "pending_ack"
	var pendingExpiry any = time.Now().UTC().Add(15 * time.Minute).Unix()
	if passkey.Active {
		state = "active"
		pendingExpiry = nil
	}
	_, err := s.db.ExecContext(ctx, `UPDATE passkeys SET public_key=?, sign_count=?, transports=?, aaguid=?, last_used=?, active=?, state=?, pending_expires_at=? WHERE id=? AND user_type=? AND user_id=?`, passkey.CredentialJSON, passkey.SignCount, passkey.Transports, passkey.AAGUID, passkey.LastUsed, passkey.Active, state, pendingExpiry, passkey.ID, passkey.UserType, passkey.UserID)
	return err
}

func (s *SQLiteStore) CreatePendingRecoveryKeySet(ctx context.Context, userType, userID string, hashes []string) error {
	if (userType != "user" && userType != "admin") || len(hashes) != 10 {
		return fmt.Errorf("exactly ten owner-scoped recovery hashes are required")
	}
	for _, hash := range hashes {
		if hash == "" {
			return fmt.Errorf("empty passkey recovery hash")
		}
	}
	return s.WriteUser(ctx, func(tx sqlTransaction) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM recovery_keys WHERE user_type=? AND user_id=? AND state='pending_ack'`, userType, userID); err != nil {
			return err
		}
		setID, err := randomStoreID()
		if err != nil {
			return err
		}
		for _, hash := range hashes {
			if _, err := tx.ExecContext(ctx, `INSERT INTO recovery_keys(user_type,user_id,set_id,key_hash,state) VALUES(?,?,?,?,'pending_ack')`, userType, userID, setID, hash); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *SQLiteStore) ConsumePasskeyRecoveryCode(ctx context.Context, userType, userID, hash string) (int, bool, error) {
	return s.consumeRecoveryKey(ctx, userType, userID, hash)
}

func (s *SQLiteStore) CreateWebAuthnChallenge(ctx context.Context, challenge *model.WebAuthnChallenge) error {
	if err := deleteSQLiteRowsInBatches(ctx, s.db, "webauthn_challenges", `expires_at <= ?`, time.Now().UTC()); err != nil {
		return err
	}
	return s.WriteUser(ctx, func(tx sqlTransaction) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO webauthn_challenges(id,user_type,user_id,session_data,purpose,fingerprint,origin,rp_id,expires_at) VALUES(?,?,?,?,?,?,?,?,?)`, challenge.ID, challenge.UserType, challenge.UserID, challenge.SessionJSON, challenge.Purpose, challenge.Fingerprint, challenge.Origin, challenge.RPID, challenge.ExpiresAt.UTC())
		return err
	})
}

func (s *SQLiteStore) GetWebAuthnChallenge(ctx context.Context, id string, now time.Time) (*model.WebAuthnChallenge, error) {
	item := &model.WebAuthnChallenge{}
	err := s.db.QueryRowContext(ctx, `SELECT id,user_type,user_id,session_data,purpose,fingerprint,origin,rp_id,expires_at FROM webauthn_challenges WHERE id=? AND expires_at>?`, id, now.UTC()).Scan(&item.ID, &item.UserType, &item.UserID, &item.SessionJSON, &item.Purpose, &item.Fingerprint, &item.Origin, &item.RPID, &item.ExpiresAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return item, nil
}

func (s *SQLiteStore) ConsumeWebAuthnChallenge(ctx context.Context, id string, now time.Time) (*model.WebAuthnChallenge, error) {
	item := &model.WebAuthnChallenge{}
	found := false
	err := s.WriteUser(ctx, func(tx sqlTransaction) error {
		found = false
		item = &model.WebAuthnChallenge{}
		err := tx.QueryRowContext(ctx, `SELECT id,user_type,user_id,session_data,purpose,fingerprint,origin,rp_id,expires_at FROM webauthn_challenges WHERE id=? AND expires_at>?`, id, now.UTC()).Scan(&item.ID, &item.UserType, &item.UserID, &item.SessionJSON, &item.Purpose, &item.Fingerprint, &item.Origin, &item.RPID, &item.ExpiresAt)
		if err == sql.ErrNoRows {
			return nil
		}
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM webauthn_challenges WHERE id=?`, id); err != nil {
			return err
		}
		found = true
		return nil
	})
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, nil
	}
	return item, nil
}

func (s *SQLiteStore) ValidateEmailVerification(ctx context.Context, tokenHash string, now time.Time) (bool, error) {
	valid := false
	err := s.Read(ctx, func(q ReadQuerier) error {
		var userID, userType, purpose string
		var pendingEmail sql.NullString
		err := q.QueryRowContext(ctx, `SELECT CAST(user_id AS TEXT), user_type, purpose, COALESCE(email,pending_email) FROM email_verifications WHERE token_hash = ? AND expires_at > ?`, tokenHash, now.UTC()).Scan(&userID, &userType, &purpose, &pendingEmail)
		if err == sql.ErrNoRows {
			return nil
		}
		if err != nil {
			return err
		}
		if userType != "user" && userType != "admin" {
			return nil
		}
		ownerTable := "users"
		if userType == "admin" {
			ownerTable = "admins"
		}
		var ownerExists int
		if err := q.QueryRowContext(ctx, `SELECT 1 FROM `+ownerTable+` WHERE id=?`, userID).Scan(&ownerExists); err != nil {
			if err == sql.ErrNoRows {
				return nil
			}
			return err
		}
		switch purpose {
		case "registration":
			valid = userType == "user"
		case "account_change":
			valid = pendingEmail.Valid
		case "notification_change":
			valid = pendingEmail.Valid
		}
		return nil
	})
	return valid, err
}

func (s *SQLiteStore) VerifyEmailAddress(ctx context.Context, tokenHash string, now time.Time) (bool, error) {
	verified := false
	err := s.WriteUser(ctx, func(tx sqlTransaction) error {
		verified = false
		var userID string
		var userType, purpose string
		var pendingEmail sql.NullString
		err := tx.QueryRowContext(ctx, `SELECT CAST(user_id AS TEXT), user_type, purpose, COALESCE(email,pending_email) FROM email_verifications WHERE token_hash = ? AND expires_at > ?`, tokenHash, now.UTC()).Scan(&userID, &userType, &purpose, &pendingEmail)
		if err == sql.ErrNoRows {
			return nil
		}
		if err != nil {
			return err
		}
		if userType != "user" && userType != "admin" {
			return fmt.Errorf("invalid email verification account type")
		}
		if purpose == "account_change" {
			purpose = "account"
		}
		if purpose == "notification_change" {
			purpose = "notification"
		}
		ownerTable := "users"
		if userType == "admin" {
			ownerTable = "admins"
		}
		switch purpose {
		case "account":
			if !pendingEmail.Valid {
				return fmt.Errorf("account email verification has no pending address")
			}
			if userType == "admin" {
				var duplicate int
				err := tx.QueryRowContext(ctx, `SELECT 1 FROM admins WHERE email=? COLLATE NOCASE AND id<>? LIMIT 1`, pendingEmail.String, userID).Scan(&duplicate)
				if err != nil && err != sql.ErrNoRows {
					return err
				}
				if err == nil {
					return fmt.Errorf("administrator account email is already in use")
				}
			}
			updatedAt := "CURRENT_TIMESTAMP"
			if userType == "admin" {
				updatedAt = "strftime('%s','now')"
			}
			if _, err := tx.ExecContext(ctx, `UPDATE `+ownerTable+` SET email = ?, email_verified = 1, updated_at=`+updatedAt+` WHERE id = ?`, pendingEmail.String, userID); err != nil {
				return err
			}
		case "notification":
			if !pendingEmail.Valid {
				return fmt.Errorf("notification email verification has no pending address")
			}
			if _, err := tx.ExecContext(ctx, `UPDATE `+ownerTable+` SET notification_email = ?, notification_email_verified = 1 WHERE id = ?`, pendingEmail.String, userID); err != nil {
				return err
			}
		default:
			if _, err := tx.ExecContext(ctx, `UPDATE users SET email_verified = 1 WHERE id = ?`, userID); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM email_verifications WHERE token_hash = ?`, tokenHash); err != nil {
			return err
		}
		verified = true
		return nil
	})
	return verified, err
}

func (s *SQLiteStore) CreateDevice(ctx context.Context, device *model.Device) error {
	query := `INSERT INTO devices (id, user_id, name, last_seen, created_at) VALUES (?, ?, ?, ?, ?)`
	_, err := s.db.ExecContext(ctx, query, device.ID, device.UserID, device.Name, device.LastSeen, device.CreatedAt)
	return err
}

func (s *SQLiteStore) GetDevice(ctx context.Context, id string) (*model.Device, error) {
	device := &model.Device{}
	query := `SELECT id, user_id, name, last_seen, created_at FROM devices WHERE id = ?`
	err := s.db.QueryRowContext(ctx, query, id).Scan(&device.ID, &device.UserID, &device.Name, &device.LastSeen, &device.CreatedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return device, err
}

func (s *SQLiteStore) GetUserDevices(ctx context.Context, userID string) ([]*model.Device, error) {
	query := `SELECT id, user_id, name, last_seen, created_at FROM devices WHERE user_id = ? ORDER BY created_at DESC`
	rows, err := s.db.QueryContext(ctx, query, userID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var devices []*model.Device
	for rows.Next() {
		device := &model.Device{}
		if err := rows.Scan(&device.ID, &device.UserID, &device.Name, &device.LastSeen, &device.CreatedAt); err != nil {
			return nil, err
		}
		devices = append(devices, device)
	}
	return devices, rows.Err()
}

func (s *SQLiteStore) UpdateDevice(ctx context.Context, device *model.Device) error {
	query := `UPDATE devices SET name = ?, last_seen = ? WHERE id = ?`
	_, err := s.db.ExecContext(ctx, query, device.Name, device.LastSeen, device.ID)
	return err
}

func (s *SQLiteStore) DeleteDevice(ctx context.Context, id string) error {
	return s.WriteUser(ctx, func(tx sqlTransaction) error {
		if _, err := tx.ExecContext(ctx, `UPDATE speed_tests SET device_id = NULL WHERE device_id = ?`, id); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM devices WHERE id = ?`, id)
		return err
	})
}

func (s *SQLiteStore) CreateSpeedTest(ctx context.Context, test *model.SpeedTest) error {
	var userID, deviceID any
	if test.UserID != "" {
		userID = test.UserID
	}
	if test.DeviceID != "" {
		deviceID = test.DeviceID
	}
	var shareCode any
	if test.ShareCode != "" {
		shareCode = test.ShareCode
	}
	query := `INSERT INTO speed_tests (id, user_id, device_id, timestamp, download_mbps, upload_mbps, ping_ms, jitter_ms, packet_loss, client_ip_hash, user_agent, server_id, share_code, share_views, owner_token_hash, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
	_, err := s.db.ExecContext(ctx, query, test.ID, userID, deviceID, test.Timestamp, test.DownloadMbps, test.UploadMbps, test.PingMs, test.JitterMs, test.PacketLoss, test.ClientIPHash, test.UserAgent, test.ServerID, shareCode, test.ShareViews, test.OwnerTokenHash, test.CreatedAt)
	return err
}

func (s *SQLiteStore) GetSpeedTest(ctx context.Context, id string) (*model.SpeedTest, error) {
	test := &model.SpeedTest{}
	query := `SELECT id, COALESCE(user_id, ''), COALESCE(device_id, ''), timestamp, download_mbps, upload_mbps, ping_ms, jitter_ms, packet_loss, client_ip_hash, user_agent, server_id, COALESCE(share_code, ''), share_views, COALESCE(owner_token_hash, ''), created_at FROM speed_tests WHERE id = ?`
	err := s.db.QueryRowContext(ctx, query, id).Scan(&test.ID, &test.UserID, &test.DeviceID, &test.Timestamp, &test.DownloadMbps, &test.UploadMbps, &test.PingMs, &test.JitterMs, &test.PacketLoss, &test.ClientIPHash, &test.UserAgent, &test.ServerID, &test.ShareCode, &test.ShareViews, &test.OwnerTokenHash, &test.CreatedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return test, err
}

func (s *SQLiteStore) GetSpeedTestByShareCode(ctx context.Context, shareCode string) (*model.SpeedTest, error) {
	test := &model.SpeedTest{}
	query := `SELECT id, COALESCE(user_id, ''), COALESCE(device_id, ''), timestamp, download_mbps, upload_mbps, ping_ms, jitter_ms, packet_loss, client_ip_hash, user_agent, server_id, COALESCE(share_code, ''), share_views, COALESCE(owner_token_hash, ''), created_at FROM speed_tests WHERE share_code = ?`

	var userID, deviceID, userAgent, serverID sql.NullString
	err := s.db.QueryRowContext(ctx, query, shareCode).Scan(&test.ID, &userID, &deviceID, &test.Timestamp, &test.DownloadMbps, &test.UploadMbps, &test.PingMs, &test.JitterMs, &test.PacketLoss, &test.ClientIPHash, &userAgent, &serverID, &test.ShareCode, &test.ShareViews, &test.OwnerTokenHash, &test.CreatedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}

	if userID.Valid {
		test.UserID = userID.String
	}
	if deviceID.Valid {
		test.DeviceID = deviceID.String
	}
	if userAgent.Valid {
		test.UserAgent = userAgent.String
	}
	if serverID.Valid {
		test.ServerID = serverID.String
	}

	return test, nil
}

func (s *SQLiteStore) GetUserSpeedTests(ctx context.Context, userID string, limit, offset int) ([]*model.SpeedTest, error) {
	var rows *sql.Rows
	var err error
	if userID == "" {
		// No user filter — return recent public results
		rows, err = s.db.QueryContext(ctx,
			`SELECT id, COALESCE(user_id, ''), COALESCE(device_id, ''), timestamp, download_mbps, upload_mbps, ping_ms, jitter_ms, packet_loss, client_ip_hash, user_agent, server_id, COALESCE(share_code, ''), share_views, created_at FROM speed_tests ORDER BY timestamp DESC LIMIT ? OFFSET ?`,
			limit, offset)
	} else {
		rows, err = s.db.QueryContext(ctx,
			`SELECT id, COALESCE(user_id, ''), COALESCE(device_id, ''), timestamp, download_mbps, upload_mbps, ping_ms, jitter_ms, packet_loss, client_ip_hash, user_agent, server_id, COALESCE(share_code, ''), share_views, created_at FROM speed_tests WHERE user_id = ? ORDER BY timestamp DESC LIMIT ? OFFSET ?`,
			userID, limit, offset)
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var tests []*model.SpeedTest
	for rows.Next() {
		test := &model.SpeedTest{}
		if err := rows.Scan(&test.ID, &test.UserID, &test.DeviceID, &test.Timestamp, &test.DownloadMbps, &test.UploadMbps, &test.PingMs, &test.JitterMs, &test.PacketLoss, &test.ClientIPHash, &test.UserAgent, &test.ServerID, &test.ShareCode, &test.ShareViews, &test.CreatedAt); err != nil {
			return nil, err
		}
		tests = append(tests, test)
	}
	return tests, rows.Err()
}

func (s *SQLiteStore) GetDeviceSpeedTests(ctx context.Context, deviceID string, limit, offset int) ([]*model.SpeedTest, error) {
	query := `SELECT id, COALESCE(user_id, ''), COALESCE(device_id, ''), timestamp, download_mbps, upload_mbps, ping_ms, jitter_ms, packet_loss, client_ip_hash, user_agent, server_id, COALESCE(share_code, ''), share_views, created_at FROM speed_tests WHERE device_id = ? ORDER BY timestamp DESC LIMIT ? OFFSET ?`
	rows, err := s.db.QueryContext(ctx, query, deviceID, limit, offset)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var tests []*model.SpeedTest
	for rows.Next() {
		test := &model.SpeedTest{}
		if err := rows.Scan(&test.ID, &test.UserID, &test.DeviceID, &test.Timestamp, &test.DownloadMbps, &test.UploadMbps, &test.PingMs, &test.JitterMs, &test.PacketLoss, &test.ClientIPHash, &test.UserAgent, &test.ServerID, &test.ShareCode, &test.ShareViews, &test.CreatedAt); err != nil {
			return nil, err
		}
		tests = append(tests, test)
	}
	return tests, rows.Err()
}

func (s *SQLiteStore) UpdateSpeedTest(ctx context.Context, test *model.SpeedTest) error {
	var shareCode any
	if test.ShareCode != "" {
		shareCode = test.ShareCode
	}
	query := `UPDATE speed_tests SET download_mbps = ?, upload_mbps = ?, ping_ms = ?, jitter_ms = ?, packet_loss = ?, share_code = ?, share_views = ? WHERE id = ?`
	_, err := s.db.ExecContext(ctx, query, test.DownloadMbps, test.UploadMbps, test.PingMs, test.JitterMs, test.PacketLoss, shareCode, test.ShareViews, test.ID)
	return err
}

func (s *SQLiteStore) DeleteSpeedTest(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM speed_tests WHERE id = ?`, id)
	return err
}

// DeleteAnonymousSpeedTestsBefore removes expired anonymous results in bounded batches.
func (s *SQLiteStore) DeleteAnonymousSpeedTestsBefore(ctx context.Context, cutoff time.Time) error {
	return deleteSQLiteRowsInBatches(ctx, s.db, "speed_tests", `(user_id IS NULL OR user_id = '') AND timestamp < ?`, cutoff.UTC())
}

func (s *SQLiteStore) IncrementShareViews(ctx context.Context, shareCode string) error {
	query := `UPDATE speed_tests SET share_views = share_views + 1 WHERE share_code = ?`
	_, err := s.db.ExecContext(ctx, query, shareCode)
	return err
}

func (s *SQLiteStore) CountSpeedTests(ctx context.Context) (int, error) {
	var count int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM speed_tests`).Scan(&count)
	return count, err
}

func (s *SQLiteStore) CountUsers(ctx context.Context) (int, error) {
	var count int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`).Scan(&count)
	return count, err
}

func (s *SQLiteStore) CreateAPIToken(ctx context.Context, token *model.APIToken) error {
	token.OwnerType = "user"
	if token.OwnerID == "" {
		token.OwnerID = token.UserID
	}
	return s.CreateOwnedAPIToken(ctx, token)
}

func (s *SQLiteStore) CreateOwnedAPIToken(ctx context.Context, token *model.APIToken) error {
	if token.OwnerType != "admin" && token.OwnerType != "user" && token.OwnerType != "org" {
		return errors.New("invalid API token owner type")
	}
	if token.OwnerID == "" {
		token.OwnerID = token.UserID
	}
	if token.OwnerID == "" || token.ID == "" || token.Token == "" {
		return errors.New("incomplete API token")
	}
	if token.TokenPrefix == "" {
		token.TokenPrefix = token.Token
		if len(token.TokenPrefix) > 8 {
			token.TokenPrefix = token.TokenPrefix[:8]
		}
	}
	if token.Scope == "" {
		token.Scope = "global"
	}
	if token.Name == "" {
		token.Name = "default"
	}
	if token.CreatedAt.IsZero() {
		token.CreatedAt = time.Now().UTC()
	}
	token.UserID = token.OwnerID
	result, err := s.db.ExecContext(ctx, `INSERT INTO tokens(owner_type, owner_id, name, token_hash, token_prefix, token_last4, scope, agent_id, expires_at, last_used_at, created_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, token.OwnerType, token.OwnerID, token.Name, token.Token, token.TokenPrefix, token.TokenLast4, token.Scope, nullableUserString(token.AgentID), token.ExpiresAt, nullableTime(token.LastUsed), token.CreatedAt.UTC())
	if err != nil {
		return err
	}
	id, err := result.LastInsertId()
	if err == nil {
		token.ID = strconv.FormatInt(id, 10)
	}
	return err
}

// CreateLoginAPIToken inserts a separately revocable, expiring login token.
func (s *SQLiteStore) CreateLoginAPIToken(ctx context.Context, token *model.APIToken) error {
	if token.OwnerType != "admin" && token.OwnerType != "user" {
		return errors.New("invalid API login token owner type")
	}
	if token.OwnerID == "" {
		token.OwnerID = token.UserID
	}
	if token.OwnerID == "" || token.ID == "" || token.Token == "" || token.TokenPrefix == "" {
		return errors.New("incomplete API login token")
	}
	if len(token.Name) != 14 || !strings.HasPrefix(token.Name, "login-") {
		return errors.New("invalid API login token name")
	}
	for _, character := range token.Name[len("login-"):] {
		if character < '0' || character > '9' && character < 'a' || character > 'f' {
			return errors.New("invalid API login token name")
		}
	}
	if token.Scope == "" {
		token.Scope = "global"
	}
	if token.CreatedAt.IsZero() {
		token.CreatedAt = time.Now().UTC()
	}
	token.UserID = token.OwnerID
	result, err := s.db.ExecContext(ctx, `INSERT INTO tokens(owner_type, owner_id, name, token_hash, token_prefix, token_last4, scope, expires_at, created_at)
		VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)`, token.OwnerType, token.OwnerID, token.Name, token.Token, token.TokenPrefix, token.TokenLast4, token.Scope, token.ExpiresAt, token.CreatedAt.UTC())
	if err != nil {
		return err
	}
	id, err := result.LastInsertId()
	if err == nil {
		token.ID = strconv.FormatInt(id, 10)
	}
	return err
}

func nullableTime(value time.Time) any {
	if value.IsZero() {
		return nil
	}
	return value.UTC()
}

func nullableTimePointer(value *time.Time) any {
	if value == nil {
		return nil
	}
	return value.UTC()
}

func nullablePasswordTimeUnix(value *time.Time) any {
	if value == nil || value.IsZero() {
		return nil
	}
	return value.UTC().Unix()
}

func scanOwnedAPIToken(scanner interface{ Scan(...any) error }) (*model.APIToken, error) {
	token := &model.APIToken{}
	var expiresAt, lastUsed sql.NullTime
	var agentID sql.NullString
	err := scanner.Scan(&token.ID, &token.OwnerType, &token.OwnerID, &token.Name, &token.Token, &token.TokenPrefix, &token.TokenLast4, &token.Scope, &agentID, &expiresAt, &lastUsed, &token.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	token.UserID = token.OwnerID
	token.AgentID = agentID.String
	if expiresAt.Valid {
		expires := expiresAt.Time.UTC()
		token.ExpiresAt = &expires
	}
	if lastUsed.Valid {
		token.LastUsed = lastUsed.Time.UTC()
	}
	token.CreatedAt = token.CreatedAt.UTC()
	return token, nil
}

const ownedAPITokenColumns = `id, owner_type, owner_id, name, token_hash, token_prefix, token_last4, scope, agent_id, expires_at, last_used_at, created_at`

func (s *SQLiteStore) GetOwnedAPIToken(ctx context.Context, id string) (*model.APIToken, error) {
	return scanOwnedAPIToken(s.db.QueryRowContext(ctx, `SELECT `+ownedAPITokenColumns+` FROM tokens WHERE id=?`, id))
}

func (s *SQLiteStore) GetOwnedAPITokens(ctx context.Context, ownerType, ownerID string) ([]*model.APIToken, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+ownedAPITokenColumns+` FROM tokens WHERE owner_type=? AND owner_id=? ORDER BY created_at DESC`, ownerType, ownerID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	return scanOwnedAPITokenRows(rows)
}

func (s *SQLiteStore) ListOwnedAPITokens(ctx context.Context) ([]*model.APIToken, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+ownedAPITokenColumns+` FROM tokens ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	return scanOwnedAPITokenRows(rows)
}

func scanOwnedAPITokenRows(rows *sql.Rows) ([]*model.APIToken, error) {
	tokens := make([]*model.APIToken, 0)
	for rows.Next() {
		token, err := scanOwnedAPIToken(rows)
		if err != nil {
			return nil, err
		}
		tokens = append(tokens, token)
	}
	return tokens, rows.Err()
}

func (s *SQLiteStore) GetAPIToken(ctx context.Context, id string) (*model.APIToken, error) {
	token, err := scanOwnedAPIToken(s.db.QueryRowContext(ctx, `SELECT `+ownedAPITokenColumns+` FROM tokens WHERE id=? AND owner_type='user'`, id))
	return token, err
}

func (s *SQLiteStore) GetAPITokenByToken(ctx context.Context, tokenStr string) (*model.APIToken, error) {
	token, err := scanOwnedAPIToken(s.db.QueryRowContext(ctx, `SELECT `+ownedAPITokenColumns+` FROM tokens WHERE token_hash=? AND owner_type='user'`, tokenHash(tokenStr)))
	if err != nil || token == nil {
		return token, err
	}
	var lastUsed *time.Time
	if !token.LastUsed.IsZero() {
		lastUsed = &token.LastUsed
	}
	token.LastUsed = s.queueTokenLastUsed("user", "id", token.ID, lastUsed)
	return token, nil
}

func (s *SQLiteStore) GetUserAPITokens(ctx context.Context, userID string) ([]*model.APIToken, error) {
	return s.GetOwnedAPITokens(ctx, "user", userID)
}

func (s *SQLiteStore) ListAPITokens(ctx context.Context) ([]*model.APIToken, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+ownedAPITokenColumns+` FROM tokens WHERE owner_type='user' ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	return scanOwnedAPITokenRows(rows)
}

func (s *SQLiteStore) RotateOwnedAPIToken(ctx context.Context, ownerType, ownerID, id, hash, prefix, last4 string, expiresAt *time.Time, rotatedAt time.Time) (bool, error) {
	result, err := s.db.ExecContext(ctx, `UPDATE tokens SET token_hash=?, token_prefix=?, token_last4=?, expires_at=COALESCE(?, expires_at), created_at=?, last_used_at=NULL WHERE id=? AND owner_type=? AND owner_id=?`, hash, prefix, last4, nullableTimePointer(expiresAt), rotatedAt.UTC(), id, ownerType, ownerID)
	if err != nil {
		return false, err
	}
	count, err := result.RowsAffected()
	return count > 0, err
}

func (s *SQLiteStore) DeleteOwnedAPIToken(ctx context.Context, ownerType, ownerID, id string) (bool, error) {
	deleted, scope, err := deleteAPITokenInWrite(ctx, s.db, id, ownerType, ownerID)
	if err != nil || !deleted || scope != "agent" {
		return deleted, err
	}
	return true, s.markManagedAgentOffline(ctx, id)
}

func deleteAPITokenInWrite(ctx context.Context, database *instrumentedDB, id, ownerType, ownerID string) (bool, string, error) {
	var scope string
	deleted := false
	err := writeStoreTransaction(ctx, database, func(tx sqlTransaction) error {
		var query string
		var args []any
		if ownerID == "" {
			query = `SELECT scope FROM tokens WHERE id=? AND owner_type=?`
			args = []any{id, ownerType}
		} else {
			query = `SELECT scope FROM tokens WHERE id=? AND owner_type=? AND owner_id=?`
			args = []any{id, ownerType, ownerID}
		}
		if err := tx.QueryRowContext(ctx, query, args...).Scan(&scope); errors.Is(err, sql.ErrNoRows) {
			return nil
		} else if err != nil {
			return err
		}
		deleteQuery := `DELETE FROM tokens WHERE id=? AND owner_type=?`
		deleteArgs := []any{id, ownerType}
		if ownerID != "" {
			deleteQuery += ` AND owner_id=?`
			deleteArgs = append(deleteArgs, ownerID)
		}
		result, err := tx.ExecContext(ctx, deleteQuery, deleteArgs...)
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		deleted = count > 0
		return err
	})
	return deleted, scope, err
}

func (s *SQLiteStore) AdoptAdminProfileToken(ctx context.Context, adminID, tokenID, tokenHash string, now time.Time) (bool, error) {
	adopted := false
	err := s.WriteUser(ctx, func(tx sqlTransaction) error {
		var currentHash string
		var expiresAt sql.NullTime
		var scope string
		err := tx.QueryRowContext(ctx, `SELECT token_hash, scope, expires_at FROM tokens WHERE id=? AND owner_type='admin' AND owner_id=?`, tokenID, adminID).Scan(&currentHash, &scope, &expiresAt)
		if errors.Is(err, sql.ErrNoRows) || err == nil && (currentHash != tokenHash || scope == "agent" || expiresAt.Valid && !expiresAt.Time.After(now.UTC())) {
			return nil
		}
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM tokens WHERE owner_type='admin' AND owner_id=? AND name='profile' AND id<>?`, adminID, tokenID); err != nil {
			return err
		}
		result, err := tx.ExecContext(ctx, `UPDATE tokens SET name='profile' WHERE id=? AND owner_type='admin' AND owner_id=? AND token_hash=? AND scope<>'agent' AND (expires_at IS NULL OR expires_at>?)`, tokenID, adminID, tokenHash, now.UTC())
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if count != 1 {
			return errors.New("administrator profile token changed during adoption")
		}
		adopted = true
		return nil
	})
	return adopted, err
}

func (s *SQLiteStore) RotateAPIToken(ctx context.Context, id, hash, prefix, last4 string, rotatedAt time.Time) (bool, error) {
	var ownerID string
	err := s.db.QueryRowContext(ctx, `SELECT owner_id FROM tokens WHERE id=? AND owner_type='user'`, id).Scan(&ownerID)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return s.RotateOwnedAPIToken(ctx, "user", ownerID, id, hash, prefix, last4, nil, rotatedAt)
}

func (s *SQLiteStore) UpdateAPIToken(ctx context.Context, token *model.APIToken) error {
	_, err := s.db.ExecContext(ctx, `UPDATE tokens SET name=?, scope=?, expires_at=?, last_used_at=?, agent_id=? WHERE id=? AND owner_type='user' AND owner_id=?`, token.Name, token.Scope, token.ExpiresAt, nullableTime(token.LastUsed), nullableUserString(token.AgentID), token.ID, token.UserID)
	return err
}

func (s *SQLiteStore) DeleteAPIToken(ctx context.Context, id string) error {
	deleted, scope, err := deleteAPITokenInWrite(ctx, s.db, id, "user", "")
	if err != nil {
		return err
	}
	if deleted && scope == "agent" {
		return s.markManagedAgentOffline(ctx, id)
	}
	return nil
}

func (s *SQLiteStore) DeleteExpiredAPITokens(ctx context.Context, now time.Time) error {
	return deleteSQLiteRowsInBatches(ctx, s.db, "tokens", `expires_at IS NOT NULL AND expires_at<=?`, now.UTC())
}

func (s *SQLiteStore) CreatePasswordResetToken(ctx context.Context, userID, tokenHash string, expiresAt time.Time) error {
	return s.WriteUser(ctx, func(tx sqlTransaction) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM password_reset_tokens WHERE user_id = ?`, userID); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO password_reset_tokens(user_id, token_hash, expires_at) VALUES (?, ?, ?)`, userID, tokenHash, expiresAt.UTC())
		return err
	})
}

func (s *SQLiteStore) PasswordResetTokenValid(ctx context.Context, tokenHash string, now time.Time) (bool, error) {
	var exists int
	err := s.db.QueryRowContext(ctx, `SELECT 1 FROM password_reset_tokens WHERE token_hash = ? AND expires_at > ?`, tokenHash, now.UTC()).Scan(&exists)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("checking password reset token: %w", err)
	}
	return true, nil
}

func (s *SQLiteStore) CompletePasswordReset(ctx context.Context, tokenHash string, now time.Time, passwordHash string) (bool, error) {
	return s.CompletePasswordResetWithHistory(ctx, tokenHash, now, passwordHash, 0)
}

func (s *SQLiteStore) CompletePasswordResetWithHistory(ctx context.Context, tokenHash string, now time.Time, passwordHash string, historyCount int) (bool, error) {
	if historyCount < 0 {
		return false, fmt.Errorf("invalid password history count")
	}
	completed := false
	err := s.WriteUser(ctx, func(tx sqlTransaction) error {
		completed = false
		var userID, oldHash string
		err := tx.QueryRowContext(ctx, `SELECT password_reset_tokens.user_id,users.password_hash FROM password_reset_tokens JOIN users ON users.id=password_reset_tokens.user_id WHERE password_reset_tokens.token_hash = ? AND password_reset_tokens.expires_at > ?`, tokenHash, now.UTC()).Scan(&userID, &oldHash)
		if err == sql.ErrNoRows {
			_, deleteErr := tx.ExecContext(ctx, `DELETE FROM password_reset_tokens WHERE token_hash = ?`, tokenHash)
			return deleteErr
		}
		if err != nil {
			return err
		}
		if historyCount > 0 {
			if _, err := tx.ExecContext(ctx, `INSERT INTO password_history(account_kind,account_id,hash,created_at) VALUES('user',?,?,?)`, userID, oldHash, now.UTC()); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, `UPDATE users SET password_hash = ?, password_changed_at = ?, must_change_password = 0 WHERE id = ?`, passwordHash, now.UTC(), userID); err != nil {
			return err
		}
		if err := prunePasswordHistory(ctx, tx, "user", userID, historyCount); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = ?`, userID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM user_account_lockouts WHERE user_id = ?`, userID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM user_login_failures WHERE user_id = ?`, userID); err != nil {
			return err
		}
		result, err := tx.ExecContext(ctx, `DELETE FROM password_reset_tokens WHERE token_hash = ? AND expires_at > ?`, tokenHash, now.UTC())
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil {
			return err
		}
		completed = count == 1
		return nil
	})
	return completed, err
}

func (s *SQLiteStore) GetUserAccountLockout(ctx context.Context, userID string, now time.Time) (*model.UserAccountLockout, error) {
	var lock model.UserAccountLockout
	var lockedUntil sql.NullTime
	err := s.db.QueryRowContext(ctx, `SELECT l.user_id, u.username, l.lock_type, l.locked_at, l.locked_until, l.failed_attempts
		FROM user_account_lockouts l JOIN users u ON u.id = l.user_id
		WHERE l.user_id = ? AND (l.locked_until IS NULL OR l.locked_until > ?)`, userID, now.UTC()).Scan(
		&lock.UserID, &lock.Username, &lock.LockType, &lock.LockedAt, &lockedUntil, &lock.FailedAttempts)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if lockedUntil.Valid {
		lock.LockedUntil = &lockedUntil.Time
	}
	return &lock, nil
}

func (s *SQLiteStore) RecordUserLoginFailure(ctx context.Context, userID string, now time.Time) (*model.UserAccountLockout, error) {
	return s.RecordUserLoginFailureWithPolicy(ctx, userID, now, 5, 15*time.Minute, 15*time.Minute, 10, time.Hour, time.Hour, 15, 24*time.Hour)
}

func (s *SQLiteStore) RecordUserLoginFailureWithPolicy(ctx context.Context, userID string, now time.Time, softAttempts int, softWindow, softDuration time.Duration, hardAttempts int, hardWindow, hardDuration time.Duration, permanentAttempts int, permanentWindow time.Duration) (*model.UserAccountLockout, error) {
	now = now.UTC()
	var lock *model.UserAccountLockout
	err := s.WriteUser(ctx, func(tx sqlTransaction) error {
		lock = nil
		if _, err := tx.ExecContext(ctx, `DELETE FROM user_login_failures WHERE user_id = ? AND failed_at <= ?`, userID, now.Add(-permanentWindow)); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO user_login_failures(user_id, failed_at) VALUES(?, ?)`, userID, now); err != nil {
			return err
		}
		var attemptsSoft, attemptsHard, attemptsPermanent int
		for _, count := range []struct {
			window time.Duration
			target *int
		}{{softWindow, &attemptsSoft}, {hardWindow, &attemptsHard}, {permanentWindow, &attemptsPermanent}} {
			if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM user_login_failures WHERE user_id = ? AND failed_at > ?`, userID, now.Add(-count.window)).Scan(count.target); err != nil {
				return err
			}
		}
		lockType := ""
		duration := time.Duration(0)
		var lockedUntil any
		switch {
		case attemptsPermanent >= permanentAttempts:
			lockType = "permanent"
		case attemptsHard >= hardAttempts:
			lockType, duration = "hard", hardDuration
		case attemptsSoft >= softAttempts:
			lockType, duration = "soft", softDuration
		default:
			return nil
		}
		if duration > 0 {
			until := now.Add(duration)
			lockedUntil = until
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO user_account_lockouts(user_id, lock_type, locked_at, locked_until, failed_attempts)
		VALUES(?, ?, ?, ?, ?)
		ON CONFLICT(user_id) DO UPDATE SET lock_type=excluded.lock_type, locked_at=excluded.locked_at, locked_until=excluded.locked_until, failed_attempts=excluded.failed_attempts`,
			userID, lockType, now, lockedUntil, attemptsPermanent); err != nil {
			return err
		}
		var username string
		if err := tx.QueryRowContext(ctx, `SELECT username FROM users WHERE id = ?`, userID).Scan(&username); err != nil {
			return err
		}
		lock = &model.UserAccountLockout{UserID: userID, Username: username, LockType: lockType, LockedAt: now, FailedAttempts: attemptsPermanent}
		if duration > 0 {
			until := now.Add(duration)
			lock.LockedUntil = &until
		}
		return nil
	})
	return lock, err
}

func (s *SQLiteStore) ClearUserLoginFailures(ctx context.Context, userID string) error {
	return s.WriteUser(ctx, func(tx sqlTransaction) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM user_account_lockouts WHERE user_id = ?`, userID); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM user_login_failures WHERE user_id = ?`, userID)
		return err
	})
}

func (s *SQLiteStore) UnlockUserAccount(ctx context.Context, userID string) error {
	return s.ClearUserLoginFailures(ctx, userID)
}

func (s *SQLiteStore) ListLockedUserAccounts(ctx context.Context, now time.Time) ([]*model.UserAccountLockout, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT l.user_id, u.username, l.lock_type, l.locked_at, l.locked_until, l.failed_attempts
		FROM user_account_lockouts l JOIN users u ON u.id = l.user_id
		WHERE l.locked_until IS NULL OR l.locked_until > ? ORDER BY l.locked_at DESC, l.user_id`, now.UTC())
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	accounts := make([]*model.UserAccountLockout, 0)
	for rows.Next() {
		var account model.UserAccountLockout
		var lockedUntil sql.NullTime
		if err := rows.Scan(&account.UserID, &account.Username, &account.LockType, &account.LockedAt, &lockedUntil, &account.FailedAttempts); err != nil {
			return nil, err
		}
		if lockedUntil.Valid {
			account.LockedUntil = &lockedUntil.Time
		}
		accounts = append(accounts, &account)
	}
	return accounts, rows.Err()
}

func (s *SQLiteStore) DeleteExpiredPasswordResetTokens(ctx context.Context, now time.Time) error {
	return deleteSQLiteRowsInBatches(ctx, s.db, "password_reset_tokens", `expires_at <= ?`, now.UTC())
}

func (s *SQLiteStore) CreateSession(ctx context.Context, session *model.Session) error {
	query := `INSERT INTO sessions (id,user_id,data,must_change_password,saml_provider,saml_name_id,saml_session_index,source,idp_sid,idp_sub,expires_at,created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`
	createdAt := session.CreatedAt
	if createdAt.IsZero() {
		createdAt = time.Now().UTC()
	}
	source := session.Source
	if source == "" {
		source = "local"
	}
	_, err := s.db.ExecContext(ctx, query, tokenHash(session.ID), session.UserID, session.Data, session.MustChangePassword, nullableUserString(session.SAMLProvider), nullableUserString(session.SAMLNameID), nullableUserString(session.SAMLSessionIndex), source, nullableUserString(session.IDPSID), nullableUserString(session.IDPSub), session.ExpiresAt.UTC(), createdAt.UTC())
	return err
}

func (s *SQLiteStore) GetSession(ctx context.Context, id string) (*model.Session, error) {
	session := &model.Session{}
	var provider, nameID, sessionIndex, source, idpSID, idpSub sql.NullString
	query := `SELECT id,user_id,data,must_change_password,saml_provider,saml_name_id,saml_session_index,source,idp_sid,idp_sub,expires_at,created_at FROM sessions WHERE id = ? AND expires_at > ?`
	err := s.db.QueryRowContext(ctx, query, tokenHash(id), time.Now()).Scan(&session.ID, &session.UserID, &session.Data, &session.MustChangePassword, &provider, &nameID, &sessionIndex, &source, &idpSID, &idpSub, &session.ExpiresAt, &session.CreatedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err == nil {
		session.ID = id
		session.SAMLProvider, session.SAMLNameID, session.SAMLSessionIndex = provider.String, nameID.String, sessionIndex.String
		session.Source, session.IDPSID, session.IDPSub = source.String, idpSID.String, idpSub.String
		if session.Source == "" {
			session.Source = "local"
		}
	}
	return session, err
}

func (s *SQLiteStore) DeleteSession(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE id = ?`, tokenHash(id))
	return err
}

func (s *SQLiteStore) TouchUserSession(ctx context.Context, id string, now, expiresAt time.Time) (bool, error) {
	result, err := s.db.ExecContext(ctx, `UPDATE sessions SET expires_at = ? WHERE id = ? AND expires_at > ?`, expiresAt.UTC(), tokenHash(id), now.UTC())
	if err != nil {
		return false, err
	}
	rows, err := result.RowsAffected()
	return rows == 1, err
}

func (s *SQLiteStore) RotateUserSession(ctx context.Context, oldID string, session *model.Session) error {
	if session == nil || session.ID == "" || session.UserID == "" || !session.ExpiresAt.After(time.Now().UTC()) {
		return fmt.Errorf("invalid replacement user session")
	}
	createdAt := session.CreatedAt
	if createdAt.IsZero() {
		createdAt = time.Now().UTC()
	}
	return s.WriteUser(ctx, func(tx sqlTransaction) error {
		result, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE id = ? AND expires_at > ?`, tokenHash(oldID), time.Now().UTC())
		if err != nil {
			return err
		}
		deleted, err := result.RowsAffected()
		if err != nil || deleted != 1 {
			return fmt.Errorf("user session expired or already rotated")
		}
		source := session.Source
		if source == "" {
			source = "local"
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO sessions (id,user_id,data,must_change_password,saml_provider,saml_name_id,saml_session_index,source,idp_sid,idp_sub,expires_at,created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`, tokenHash(session.ID), session.UserID, session.Data, session.MustChangePassword, nullableUserString(session.SAMLProvider), nullableUserString(session.SAMLNameID), nullableUserString(session.SAMLSessionIndex), source, nullableUserString(session.IDPSID), nullableUserString(session.IDPSub), session.ExpiresAt.UTC(), createdAt.UTC())
		return err
	})
}

func (s *SQLiteStore) DeleteExpiredSessions(ctx context.Context) error {
	now := time.Now().UTC()
	if err := deleteSQLiteRowsInBatches(ctx, s.db, "sessions", `expires_at < ?`, now); err != nil {
		return err
	}
	if err := deleteSQLiteRowsInBatches(ctx, s.db, "api_login_fingerprints", `created_at <= ?`, now.Add(-90*24*time.Hour)); err != nil {
		return err
	}
	if err := deleteSQLiteRowsInBatches(ctx, s.db, "user_activity", `occurred_at <= ?`, now.AddDate(0, 0, -90)); err != nil {
		return err
	}
	return deleteSQLiteRowsInBatches(ctx, s.db, "user_api_daily_activity", `activity_date < ?`, now.AddDate(0, -13, 0).Format("2006-01-02"))
}

func (s *SQLiteStore) DeleteUserSessions(ctx context.Context, userID string) error {
	return deleteSQLiteRowsInBatches(ctx, s.db, "sessions", `user_id = ?`, userID)
}

func (s *SQLiteStore) RevokeAllUserSessions(ctx context.Context, userID string) (int64, error) {
	var count int64
	err := s.WriteUser(ctx, func(tx sqlTransaction) error {
		count = 0
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM sessions WHERE user_id = ? AND expires_at > ?`, userID, time.Now().UTC()).Scan(&count); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = ?`, userID)
		return err
	})
	if err != nil {
		return 0, err
	}
	return count, nil
}

func (s *SQLiteStore) CreateExternalAuthTransaction(ctx context.Context, transaction *model.ExternalAuthTransaction) error {
	if transaction == nil || !validExternalAuthRandomValue(transaction.RequestID) {
		return fmt.Errorf("external-auth request ID must be a 256-bit base64url value")
	}
	if transaction.ProviderKind != "oidc" && transaction.ProviderKind != "ldap" && transaction.ProviderKind != "saml" {
		return fmt.Errorf("unsupported external-auth provider kind")
	}
	if strings.TrimSpace(transaction.ProviderName) == "" {
		return fmt.Errorf("external-auth provider name is required")
	}
	if transaction.ProviderKind == "oidc" && (transaction.State == "" || transaction.NonceCiphertext == "" || transaction.PKCEVerifierCiphertext == "") {
		return fmt.Errorf("OIDC transactions require state, encrypted nonce, and encrypted PKCE verifier")
	}
	createdAt := transaction.CreatedAt
	if createdAt.IsZero() {
		createdAt = time.Now().UTC()
	}
	expiresAt := transaction.ExpiresAt.UTC()
	if !expiresAt.After(createdAt.UTC()) || expiresAt.After(createdAt.UTC().Add(5*time.Minute)) {
		return fmt.Errorf("external-auth transaction expiry must be within five minutes of creation")
	}
	if transaction.Status != "" && transaction.Status != model.ExternalAuthTransactionPending {
		return fmt.Errorf("new external-auth transactions must be pending")
	}
	if err := deleteSQLiteRowsInBatches(ctx, s.db, "external_auth_transactions", `expires_at <= ?`, createdAt.UTC()); err != nil {
		return err
	}
	err := s.WriteUser(ctx, func(tx sqlTransaction) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO external_auth_transactions(
		request_id_hash, provider_kind, provider_name, state_hash, nonce_ciphertext,
		pkce_verifier_ciphertext, status, created_at, expires_at
	) VALUES(?, ?, ?, ?, ?, ?, 'pending', ?, ?)`,
			tokenHash(transaction.RequestID), transaction.ProviderKind, transaction.ProviderName,
			tokenHash(transaction.State), transaction.NonceCiphertext, transaction.PKCEVerifierCiphertext,
			createdAt.UTC(), expiresAt)
		return err
	})
	if err != nil {
		return err
	}
	transaction.Status = model.ExternalAuthTransactionPending
	transaction.CreatedAt = createdAt.UTC()
	transaction.ExpiresAt = expiresAt
	return nil
}

func (s *SQLiteStore) GetExternalAuthTransaction(ctx context.Context, requestID string, now time.Time) (*model.ExternalAuthTransaction, error) {
	if !validExternalAuthRandomValue(requestID) {
		return nil, nil
	}
	transaction := &model.ExternalAuthTransaction{}
	var completedAt, failedAt, consumedAt sql.NullTime
	err := s.db.QueryRowContext(ctx, `SELECT provider_kind, provider_name, nonce_ciphertext,
		pkce_verifier_ciphertext, status, result_ciphertext, created_at, expires_at,
		completed_at, failed_at, consumed_at
		FROM external_auth_transactions WHERE request_id_hash = ? AND expires_at > ? AND consumed_at IS NULL`,
		tokenHash(requestID), now.UTC()).Scan(
		&transaction.ProviderKind, &transaction.ProviderName, &transaction.NonceCiphertext,
		&transaction.PKCEVerifierCiphertext, &transaction.Status, &transaction.ResultCiphertext,
		&transaction.CreatedAt, &transaction.ExpiresAt, &completedAt, &failedAt, &consumedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if completedAt.Valid {
		transaction.CompletedAt = &completedAt.Time
	}
	if failedAt.Valid {
		transaction.FailedAt = &failedAt.Time
	}
	if consumedAt.Valid {
		transaction.ConsumedAt = &consumedAt.Time
	}
	return transaction, nil
}

func (s *SQLiteStore) SetExternalAuthTransactionPreAuth(ctx context.Context, requestID, state, preAuthCiphertext string, now time.Time) (bool, error) {
	if !validExternalAuthRandomValue(requestID) || !validExternalAuthRandomValue(state) || preAuthCiphertext == "" {
		return false, fmt.Errorf("external-auth pre-authentication requires request ID, state, and protected identity")
	}
	result, err := s.db.ExecContext(ctx, `UPDATE external_auth_transactions SET
		result_ciphertext = ?, nonce_ciphertext = '', pkce_verifier_ciphertext = ''
		WHERE request_id_hash = ? AND state_hash = ? AND status = 'pending'
		AND consumed_at IS NULL AND expires_at > ?`,
		preAuthCiphertext, tokenHash(requestID), tokenHash(state), now.UTC())
	if err != nil {
		return false, err
	}
	rows, err := result.RowsAffected()
	return rows == 1, err
}

func (s *SQLiteStore) CompleteExternalAuthTransaction(ctx context.Context, requestID, state, code, resultCiphertext string, now time.Time) (bool, error) {
	if !validExternalAuthRandomValue(requestID) || !validExternalAuthRandomValue(code) || resultCiphertext == "" {
		return false, fmt.Errorf("external-auth completion requires request ID, 256-bit code, and protected result")
	}
	result, err := s.db.ExecContext(ctx, `UPDATE external_auth_transactions SET
		status = 'completed', code_hash = ?, result_ciphertext = ?, completed_at = ?,
		state_hash = '', nonce_ciphertext = '', pkce_verifier_ciphertext = ''
		WHERE request_id_hash = ? AND state_hash = ? AND status = 'pending'
		AND consumed_at IS NULL AND expires_at > ?`,
		tokenHash(code), resultCiphertext, now.UTC(), tokenHash(requestID), tokenHash(state), now.UTC())
	if err != nil {
		return false, err
	}
	rows, err := result.RowsAffected()
	return rows == 1, err
}

func (s *SQLiteStore) FailExternalAuthTransaction(ctx context.Context, requestID string, now time.Time) (bool, error) {
	if !validExternalAuthRandomValue(requestID) {
		return false, nil
	}
	result, err := s.db.ExecContext(ctx, `UPDATE external_auth_transactions SET
		status = 'failed', failed_at = ?, consumed_at = ?, code_hash = '', result_ciphertext = '',
		state_hash = '', nonce_ciphertext = '', pkce_verifier_ciphertext = ''
		WHERE request_id_hash = ? AND status IN ('pending', 'completed')
		AND consumed_at IS NULL AND expires_at > ?`, now.UTC(), now.UTC(), tokenHash(requestID), now.UTC())
	if err != nil {
		return false, err
	}
	rows, err := result.RowsAffected()
	return rows == 1, err
}

func (s *SQLiteStore) ConsumeExternalAuthTransaction(ctx context.Context, requestID, code string, now time.Time) (*model.ExternalAuthTransaction, bool, error) {
	if !validExternalAuthRandomValue(requestID) {
		return nil, false, nil
	}
	var transaction *model.ExternalAuthTransaction
	var consumed bool
	err := s.WriteUser(ctx, func(tx sqlTransaction) error {
		transaction = nil
		consumed = false
		item := &model.ExternalAuthTransaction{}
		var codeHash string
		var completedAt, failedAt, consumedAt sql.NullTime
		err := tx.QueryRowContext(ctx, `SELECT provider_kind, provider_name, status, code_hash, result_ciphertext,
		created_at, expires_at, completed_at, failed_at, consumed_at
		FROM external_auth_transactions WHERE request_id_hash = ?`, tokenHash(requestID)).Scan(
			&item.ProviderKind, &item.ProviderName, &item.Status, &codeHash,
			&item.ResultCiphertext, &item.CreatedAt, &item.ExpiresAt,
			&completedAt, &failedAt, &consumedAt,
		)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if item.ExpiresAt.UTC().Compare(now.UTC()) <= 0 || consumedAt.Valid {
			return nil
		}
		if completedAt.Valid {
			item.CompletedAt = &completedAt.Time
		}
		if failedAt.Valid {
			item.FailedAt = &failedAt.Time
		}
		if item.Status == model.ExternalAuthTransactionPending {
			transaction = item
			return nil
		}
		if item.Status != model.ExternalAuthTransactionCompleted {
			return nil
		}
		if code != "" && tokenHash(code) != codeHash {
			result, err := tx.ExecContext(ctx, `UPDATE external_auth_transactions SET status = 'failed', failed_at = ?, consumed_at = ?,
			code_hash = '', result_ciphertext = '', state_hash = '', nonce_ciphertext = '', pkce_verifier_ciphertext = ''
			WHERE request_id_hash = ? AND status = 'completed' AND code_hash = ? AND consumed_at IS NULL AND expires_at > ?`,
				now.UTC(), now.UTC(), tokenHash(requestID), codeHash, now.UTC())
			if err != nil {
				return err
			}
			if _, err := result.RowsAffected(); err != nil {
				return err
			}
			return nil
		}
		result, err := tx.ExecContext(ctx, `UPDATE external_auth_transactions SET consumed_at = ?, code_hash = '',
		result_ciphertext = '', state_hash = '', nonce_ciphertext = '', pkce_verifier_ciphertext = ''
		WHERE request_id_hash = ? AND status = 'completed' AND code_hash = ?
		AND consumed_at IS NULL AND expires_at > ?`, now.UTC(), tokenHash(requestID), codeHash, now.UTC())
		if err != nil {
			return err
		}
		rows, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if rows != 1 {
			return nil
		}
		consumedAtTime := now.UTC()
		item.ConsumedAt = &consumedAtTime
		transaction = item
		consumed = true
		return nil
	})
	if err != nil {
		return nil, false, err
	}
	return transaction, consumed, nil
}

func (s *SQLiteStore) DeleteExpiredExternalAuthTransactions(ctx context.Context, now time.Time) error {
	return deleteSQLiteRowsInBatches(ctx, s.db, "external_auth_transactions", `expires_at <= ?`, now.UTC())
}

func validExternalAuthRandomValue(value string) bool {
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	return err == nil && len(decoded) == 32
}

func (s *SQLiteStore) ListUserSessions(ctx context.Context, userID string) ([]*model.Session, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id,user_id,data,saml_provider,saml_name_id,saml_session_index,expires_at,created_at FROM sessions WHERE user_id = ? AND expires_at > ? ORDER BY created_at DESC`, userID, time.Now().UTC())
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	sessions := make([]*model.Session, 0)
	for rows.Next() {
		item := &model.Session{}
		var provider, nameID, sessionIndex sql.NullString
		if err := rows.Scan(&item.ID, &item.UserID, &item.Data, &provider, &nameID, &sessionIndex, &item.ExpiresAt, &item.CreatedAt); err != nil {
			return nil, err
		}
		item.SAMLProvider, item.SAMLNameID, item.SAMLSessionIndex = provider.String, nameID.String, sessionIndex.String
		sessions = append(sessions, item)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return sessions, nil
}

func (s *SQLiteStore) RevokeUserSession(ctx context.Context, userID, sessionHash string) error {
	if len(sessionHash) != 64 {
		return sql.ErrNoRows
	}
	result, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE id = ? AND user_id = ?`, sessionHash, userID)
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if count == 0 {
		return sql.ErrNoRows
	}
	return nil
}

func (s *SQLiteStore) DeleteUserSAMLSession(ctx context.Context, provider, nameID, sessionIndex string) error {
	predicate := `saml_provider=? AND saml_name_id=?`
	args := []any{provider, nameID}
	if sessionIndex != "" {
		predicate += ` AND saml_session_index=?`
		args = append(args, sessionIndex)
	}
	return deleteSQLiteRowsInBatches(ctx, s.db, "sessions", predicate, args...)
}

// Admin methods
func (s *SQLiteStore) GetAdminByUsername(ctx context.Context, username string) (*model.Admin, error) {
	admin := &model.Admin{}
	var createdAt, updatedAt int64
	var email, notificationEmail, apiTokenHash, externalID, samlNameID, samlSessionIndex, groups sql.NullString
	var lastLogin, lockedUntil, lastSync, passwordChangedAt sql.NullInt64
	var enabled int

	var emailVerified, notificationEmailVerified int
	query := `SELECT id, username, password, password_changed_at, must_change_password, email, email_verified, notification_email, notification_email_verified, role, enabled, created_at, updated_at, last_login, failed_attempts, locked_until, api_token_hash, source, external_id, saml_name_id, saml_session_index, groups, last_sync
	          FROM admins WHERE username = ? COLLATE NOCASE`

	err := s.db.QueryRowContext(ctx, query, username).Scan(
		&admin.ID, &admin.Username, &admin.Password, &passwordChangedAt, &admin.MustChangePassword, &email, &emailVerified, &notificationEmail, &notificationEmailVerified, &admin.Role, &enabled,
		&createdAt, &updatedAt, &lastLogin, &admin.FailedAttempts, &lockedUntil, &apiTokenHash, &admin.Source, &externalID, &samlNameID, &samlSessionIndex, &groups, &lastSync,
	)

	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}

	admin.Enabled = enabled == 1
	admin.CreatedAt = time.Unix(createdAt, 0)
	admin.UpdatedAt = time.Unix(updatedAt, 0)
	if passwordChangedAt.Valid {
		changedAt := time.Unix(passwordChangedAt.Int64, 0).UTC()
		admin.PasswordChangedAt = &changedAt
	}
	if email.Valid {
		admin.Email = email.String
	}
	admin.EmailVerified = emailVerified == 1
	if notificationEmail.Valid {
		admin.NotificationEmail = notificationEmail.String
	}
	admin.NotificationEmailVerified = notificationEmailVerified == 1
	if apiTokenHash.Valid {
		admin.APITokenHash = apiTokenHash.String
	}
	if externalID.Valid {
		admin.ExternalID = externalID.String
	}
	admin.SAMLNameID, admin.SAMLSessionIndex = samlNameID.String, samlSessionIndex.String
	if groups.Valid && groups.String != "" {
		if err := json.Unmarshal([]byte(groups.String), &admin.Groups); err != nil {
			return nil, fmt.Errorf("decode administrator groups: %w", err)
		}
	}
	if admin.Groups == nil {
		admin.Groups = []string{}
	}
	if lastSync.Valid && lastSync.Int64 > 0 {
		lastSyncAt := time.Unix(lastSync.Int64, 0).UTC()
		admin.LastSync = &lastSyncAt
	}
	if lastLogin.Valid && lastLogin.Int64 > 0 {
		admin.LastLogin = time.Unix(lastLogin.Int64, 0)
	}
	if lockedUntil.Valid && lockedUntil.Int64 > 0 {
		admin.LockedUntil = time.Unix(lockedUntil.Int64, 0)
	}

	return admin, nil
}

func (s *SQLiteStore) GetAdminByID(ctx context.Context, adminID int) (*model.Admin, error) {
	var username string
	err := s.db.QueryRowContext(ctx, `SELECT username FROM admins WHERE id=?`, adminID).Scan(&username)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return s.GetAdminByUsername(ctx, username)
}

func (s *SQLiteStore) GetAdminByExternalIdentity(ctx context.Context, source, externalID string) (*model.Admin, error) {
	if source == "" || source == "local" || externalID == "" {
		return nil, nil
	}
	var username string
	err := s.db.QueryRowContext(ctx, `SELECT username FROM admins WHERE source = ? AND external_id = ?`, source, externalID).Scan(&username)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return s.GetAdminByUsername(ctx, username)
}

func (s *SQLiteStore) UpdateAdminExternalSync(ctx context.Context, adminID int, groups []string, lastSync time.Time) error {
	encoded, err := json.Marshal(groups)
	if err != nil {
		return fmt.Errorf("encode administrator groups: %w", err)
	}
	result, err := s.db.ExecContext(ctx, `UPDATE admins SET groups = ?, last_sync = ? WHERE id = ? AND source <> 'local'`, string(encoded), lastSync.UTC().Unix(), adminID)
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if count == 0 {
		return sql.ErrNoRows
	}
	return nil
}

func (s *SQLiteStore) UpdateAdminSAMLIdentity(ctx context.Context, adminID int, nameID, sessionIndex string) error {
	result, err := s.db.ExecContext(ctx, `UPDATE admins SET saml_name_id=?, saml_session_index=? WHERE id=? AND source LIKE 'saml:%'`, nullableUserString(nameID), nullableUserString(sessionIndex), adminID)
	if err != nil {
		return err
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if rows != 1 {
		return sql.ErrNoRows
	}
	return nil
}

func (s *SQLiteStore) SAMLIdentityAccounts(ctx context.Context, source, nameID, sessionIndex string) ([]SAMLIdentityAccount, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT 'user', CAST(id AS TEXT), saml_session_index FROM users WHERE source=? AND saml_name_id=? UNION ALL SELECT 'admin', CAST(id AS TEXT), saml_session_index FROM admins WHERE source=? AND saml_name_id=?`, source, nameID, source, nameID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	accounts := make([]SAMLIdentityAccount, 0)
	for rows.Next() {
		var item SAMLIdentityAccount
		var storedIndex sql.NullString
		if err := rows.Scan(&item.Kind, &item.ID, &storedIndex); err != nil {
			return nil, err
		}
		item.SessionIndex = storedIndex.String
		if sessionIndex == "" || storedIndex.Valid && storedIndex.String == sessionIndex {
			accounts = append(accounts, item)
		}
	}
	return accounts, rows.Err()
}

func (s *SQLiteStore) GetAdminByEmail(ctx context.Context, email string) (*model.Admin, error) {
	var username string
	err := s.db.QueryRowContext(ctx, `SELECT username FROM admins WHERE email = ? COLLATE NOCASE LIMIT 1`, email).Scan(&username)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return s.GetAdminByUsername(ctx, username)
}

// GetAdminByAPITokenHash finds an enabled admin with the supplied one-way token hash.
func (s *SQLiteStore) GetAdminByAPITokenHash(ctx context.Context, tokenHash string) (*model.Admin, error) {
	admin := &model.Admin{}
	var enabled int
	var tokenID string
	var lastUsed sql.NullTime
	err := s.db.QueryRowContext(ctx, `SELECT a.id, a.username, a.role, a.enabled, t.token_hash, t.id, t.last_used_at FROM tokens t JOIN admins a ON a.id=t.owner_id WHERE t.owner_type='admin' AND t.name='default' AND t.token_hash=?`, tokenHash).Scan(
		&admin.ID, &admin.Username, &admin.Role, &enabled, &admin.APITokenHash, &tokenID, &lastUsed,
	)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var lastUsedAt *time.Time
	if lastUsed.Valid {
		lastUsedAt = &lastUsed.Time
	}
	s.queueTokenLastUsed("admin", "id", tokenID, lastUsedAt)
	admin.Enabled = enabled == 1
	return admin, nil
}

func (s *SQLiteStore) CreateAdminAPIToken(ctx context.Context, token *model.APIToken) error {
	token.OwnerType = "admin"
	if token.OwnerID == "" {
		token.OwnerID = token.UserID
	}
	return s.CreateOwnedAPIToken(ctx, token)
}

func (s *SQLiteStore) GetAdminAPIToken(ctx context.Context, id string) (*model.APIToken, error) {
	token, err := s.GetOwnedAPIToken(ctx, id)
	if err != nil || token == nil || token.OwnerType != "admin" {
		return nil, err
	}
	return token, nil
}

func (s *SQLiteStore) ListAdminAPITokens(ctx context.Context) ([]*model.APIToken, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+ownedAPITokenColumns+` FROM tokens WHERE owner_type='admin' ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	return scanOwnedAPITokenRows(rows)
}

func (s *SQLiteStore) RotateAdminAPIToken(ctx context.Context, id, tokenHash, prefix, last4 string, rotatedAt time.Time) (bool, error) {
	var ownerID string
	err := s.db.QueryRowContext(ctx, `SELECT owner_id FROM tokens WHERE id=? AND owner_type='admin'`, id).Scan(&ownerID)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return s.RotateOwnedAPIToken(ctx, "admin", ownerID, id, tokenHash, prefix, last4, nil, rotatedAt)
}

func (s *SQLiteStore) GetAdminAPITokenByToken(ctx context.Context, rawToken string) (*model.APIToken, *model.Admin, error) {
	token := &model.APIToken{}
	account := &model.Admin{}
	var expiresAt, lastUsed sql.NullTime
	var agentID sql.NullString
	var enabled int
	err := s.db.QueryRowContext(ctx, `SELECT t.id,t.owner_type,t.owner_id,t.name,t.token_hash,t.token_prefix,t.token_last4,t.scope,t.agent_id,t.expires_at,t.last_used_at,t.created_at,a.id,a.username,a.role,a.enabled FROM tokens t JOIN admins a ON a.id=t.owner_id WHERE t.token_hash=? AND t.owner_type='admin'`, tokenHash(rawToken)).Scan(
		&token.ID, &token.OwnerType, &token.OwnerID, &token.Name, &token.Token, &token.TokenPrefix, &token.TokenLast4, &token.Scope, &agentID, &expiresAt, &lastUsed, &token.CreatedAt,
		&account.ID, &account.Username, &account.Role, &enabled,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	token.UserID = token.OwnerID
	token.AgentID = agentID.String
	if expiresAt.Valid {
		expires := expiresAt.Time.UTC()
		token.ExpiresAt = &expires
	}
	if lastUsed.Valid {
		token.LastUsed = lastUsed.Time.UTC()
	}
	token.CreatedAt = token.CreatedAt.UTC()
	var lastUsedAt *time.Time
	if !token.LastUsed.IsZero() {
		lastUsedAt = &token.LastUsed
	}
	token.LastUsed = s.queueTokenLastUsed("admin", "id", token.ID, lastUsedAt)
	account.Enabled = enabled == 1
	return token, account, nil
}

func (s *SQLiteStore) DeleteAdminAPIToken(ctx context.Context, id string) error {
	deleted, scope, err := deleteAPITokenInWrite(ctx, s.db, id, "admin", "")
	if err != nil {
		return err
	}
	if deleted && scope == "agent" {
		return s.markManagedAgentOffline(ctx, id)
	}
	return nil
}

// GetAdminUsername returns the display name for an authenticated admin session.
func (s *SQLiteStore) GetAdminUsername(ctx context.Context, adminID int) (string, error) {
	var username string
	err := s.db.QueryRowContext(ctx, `SELECT username FROM admins WHERE id = ? AND enabled = 1`, adminID).Scan(&username)
	if err == sql.ErrNoRows {
		return "", nil
	}
	return username, err
}

// ListEnabledAdminIDs returns enabled administrator recipients in stable ID order.
func (s *SQLiteStore) ListEnabledAdminIDs(ctx context.Context) ([]int, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id FROM admins WHERE enabled = 1 ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	ids := make([]int, 0)
	for rows.Next() {
		var id int
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// ListActiveAdminUsernames returns only names from sessions that have not expired.
func (s *SQLiteStore) ListActiveAdminUsernames(ctx context.Context, now time.Time) ([]string, error) {
	query := fmt.Sprintf(`SELECT DISTINCT a.username
		FROM %s AS sessions
		JOIN admins AS a ON a.id = sessions.admin_id
		WHERE sessions.expires_at > ? AND a.enabled = 1
		ORDER BY a.username COLLATE NOCASE`, s.serverTable("admin_sessions"))
	rows, err := s.db.QueryContext(ctx, query, now.UTC().Unix())
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	usernames := make([]string, 0)
	for rows.Next() {
		var username string
		if err := rows.Scan(&username); err != nil {
			return nil, err
		}
		usernames = append(usernames, username)
	}
	return usernames, rows.Err()
}

// GetOrCreateInstallationSecret returns the cluster-wide installation secret encoded in app_secrets.
func (s *SQLiteStore) GetOrCreateInstallationSecret(ctx context.Context) ([]byte, error) {
	return s.GetOrCreateAppSecret(ctx, "installation_secret")
}

// GetOrCreateCSRFSecret returns the independently persisted CSRF HMAC secret.
func (s *SQLiteStore) GetOrCreateCSRFSecret(ctx context.Context) ([]byte, error) {
	return s.GetOrCreateAppSecret(ctx, "csrf_token_secret")
}

// GetOrCreateAppSecret creates or returns a named 32-byte base64 secret.
func (s *SQLiteStore) GetOrCreateAppSecret(ctx context.Context, name string) ([]byte, error) {
	if name != "installation_secret" && name != "csrf_token_secret" && name != "cookie_signing_key" {
		return nil, errors.New("unsupported application secret name")
	}
	decode := func(encoded string) ([]byte, error) {
		secret, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil || len(secret) != 32 {
			return nil, errors.New("stored application secret is invalid")
		}
		return secret, nil
	}
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return nil, err
	}
	generated := base64.StdEncoding.EncodeToString(secret)
	var encoded string
	err := s.WriteServer(ctx, func(tx sqlTransaction) error {
		err := tx.QueryRowContext(ctx, `SELECT value FROM app_secrets WHERE name = ?`, name).Scan(&encoded)
		if err == nil {
			return nil
		}
		if err != sql.ErrNoRows {
			return err
		}
		updatedAt := time.Now().UTC().Format(time.RFC3339Nano)
		if _, err := tx.ExecContext(ctx, `INSERT INTO app_secrets(name,value,version,updated_at) VALUES(?,?,1,?)`, name, generated, updatedAt); err != nil {
			return err
		}
		encoded = generated
		return nil
	})
	if err != nil {
		return nil, err
	}
	return decode(encoded)
}

// ImportLegacyAppSecrets writes legacy rotation rows only when the database has
// no authoritative value for that name.
func (s *SQLiteStore) ImportLegacyAppSecrets(ctx context.Context, values map[string]string) error {
	allowed := map[string]bool{
		"installation_secret": true, "installation_secret_previous": true,
		"installation_secret_previous_until": true, "encryption_key_previous": true,
		"encryption_key_previous_until": true,
	}
	for name, value := range values {
		if !allowed[name] || strings.TrimSpace(value) == "" {
			return errors.New("legacy app secret is invalid")
		}
		if name == "installation_secret" || name == "installation_secret_previous" {
			decoded, err := base64.StdEncoding.DecodeString(value)
			if err != nil || len(decoded) != 32 {
				return errors.New("legacy app secret is invalid")
			}
		}
		if strings.HasSuffix(name, "_until") {
			if _, err := time.Parse(time.RFC3339Nano, value); err != nil {
				return errors.New("legacy app-secret expiration is invalid")
			}
		}
		if name == "encryption_key_previous" && !strings.HasPrefix(value, "enc:v1:") {
			return errors.New("legacy encryption-key rotation value is invalid")
		}
	}
	if len(values) == 0 {
		return nil
	}
	names := make([]string, 0, len(values))
	for name := range values {
		names = append(names, name)
	}
	sort.Strings(names)
	updatedAt := time.Now().UTC().Format(time.RFC3339Nano)
	return s.WriteServer(ctx, func(tx sqlTransaction) error {
		for _, name := range names {
			if _, err := tx.ExecContext(ctx, `INSERT INTO app_secrets(name,value,version,updated_at) VALUES(?,?,1,?) ON CONFLICT(name) DO NOTHING`, name, values[name], updatedAt); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *SQLiteStore) CreateAdmin(ctx context.Context, admin *model.Admin) error {
	enabled := 0
	if admin.Enabled {
		enabled = 1
	}
	source := admin.Source
	if source == "" {
		source = "local"
	}
	groups, err := json.Marshal(admin.Groups)
	if err != nil {
		return fmt.Errorf("encode administrator groups: %w", err)
	}
	if admin.Groups == nil {
		groups = []byte("[]")
	}
	var lastSync any
	if admin.LastSync != nil {
		lastSync = admin.LastSync.UTC().Unix()
	}
	query := `INSERT INTO admins (username, password, password_changed_at, must_change_password, email, email_verified, notification_email, notification_email_verified, role, enabled, api_token_hash, source, external_id, saml_name_id, saml_session_index, groups, last_sync) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?, ?, ?, ?)`
	apiTokenHash, apiTokenPrefix, apiTokenLast4 := admin.APITokenHash, admin.APITokenPrefix, admin.APITokenLast4
	var adminID int64
	err = s.WriteUser(ctx, func(tx sqlTransaction) error {
		result, err := tx.ExecContext(ctx, query, admin.Username, admin.Password, nullablePasswordTimeUnix(admin.PasswordChangedAt), admin.MustChangePassword, admin.Email, admin.EmailVerified, nullableUserString(admin.NotificationEmail), admin.NotificationEmailVerified, admin.Role, enabled, source, nullableUserString(admin.ExternalID), nullableUserString(admin.SAMLNameID), nullableUserString(admin.SAMLSessionIndex), string(groups), lastSync)
		if err != nil {
			return err
		}
		adminID, err = result.LastInsertId()
		if err != nil {
			return err
		}
		return insertDefaultAdminToken(ctx, tx, adminID, apiTokenHash, apiTokenPrefix, apiTokenLast4)
	})
	if err != nil {
		return err
	}
	admin.ID = int(adminID)
	if apiTokenHash != "" {
		admin.APITokenHash = ""
	}
	return nil
}

func (s *SQLiteStore) UpdateAdminProfile(ctx context.Context, admin *model.Admin) error {
	return s.WriteUser(ctx, func(tx sqlTransaction) error {
		if admin.Email != "" {
			var duplicate int
			err := tx.QueryRowContext(ctx, `SELECT 1 FROM admins WHERE email=? COLLATE NOCASE AND id<>? LIMIT 1`, admin.Email, admin.ID).Scan(&duplicate)
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return err
			}
			if err == nil {
				return fmt.Errorf("administrator account email is already in use")
			}
		}
		result, err := tx.ExecContext(ctx, `UPDATE admins SET username=?, email=?, email_verified=?, notification_email=?, notification_email_verified=?, updated_at=strftime('%s','now') WHERE id=?`, admin.Username, admin.Email, admin.EmailVerified, nullableUserString(admin.NotificationEmail), admin.NotificationEmailVerified, admin.ID)
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if count != 1 {
			return sql.ErrNoRows
		}
		return nil
	})
}

func insertDefaultAdminToken(ctx context.Context, exec userExecer, adminID int64, hash, prefix, last4 string) error {
	if hash == "" {
		return nil
	}
	if len(prefix) < 8 {
		prefix = "adm_legacy"
	} else {
		prefix = prefix[:8]
	}
	_, err := exec.ExecContext(ctx, `INSERT INTO tokens(owner_type, owner_id, name, token_hash, token_prefix, token_last4, scope, created_at) VALUES('admin', ?, 'default', ?, ?, ?, 'global', CURRENT_TIMESTAMP)`, adminID, hash, prefix, last4)
	return err
}

func (s *SQLiteStore) CreateAdminInvite(ctx context.Context, invite *model.AdminInvite) error {
	if invite == nil || invite.CodeHash == "" || invite.MaxUses < 0 || invite.MaxUses > 100 || invite.CreatedBy < 0 || !invite.ExpiresAt.After(time.Now()) {
		return fmt.Errorf("invalid server administrator invite")
	}
	invite.Kind, invite.Status, invite.UsernameHint = "server_admin", "active", ""
	if invite.CreatedAt.IsZero() {
		invite.CreatedAt = time.Now().UTC()
	}
	result, err := s.db.ExecContext(ctx, `INSERT INTO invites(kind,code_hash,username,role,max_uses,use_count,status,expires_at,created_by,created_at) VALUES('server_admin',?,NULL,'admin',?,0,'active',?,?,?)`, invite.CodeHash, invite.MaxUses, invite.ExpiresAt.UTC().Unix(), invite.CreatedBy, invite.CreatedAt.UTC().Unix())
	if err != nil {
		return err
	}
	invite.ID, err = result.LastInsertId()
	return err
}

func (s *SQLiteStore) ListAdminInvites(ctx context.Context, ownerID int64, now time.Time) (invites []*model.AdminInvite, err error) {
	if ownerID < 0 {
		return nil, fmt.Errorf("invalid administrator invite owner")
	}
	err = s.WriteUser(ctx, func(tx sqlTransaction) error {
		invites = make([]*model.AdminInvite, 0)
		if _, err := tx.ExecContext(ctx, `UPDATE invites SET status='expired' WHERE kind='server_admin' AND status='active' AND expires_at<=?`, now.UTC().Unix()); err != nil {
			return err
		}
		rows, err := tx.QueryContext(ctx, `SELECT id,kind,max_uses,use_count,status,revoked_at,expires_at,created_by,created_at FROM invites WHERE kind='server_admin' AND created_by=? ORDER BY created_at DESC,id DESC`, ownerID)
		if err != nil {
			return err
		}
		for rows.Next() {
			invite := &model.AdminInvite{}
			var revoked sql.NullInt64
			var expires, created int64
			if err := rows.Scan(&invite.ID, &invite.Kind, &invite.MaxUses, &invite.UseCount, &invite.Status, &revoked, &expires, &invite.CreatedBy, &created); err != nil {
				_ = rows.Close()
				return err
			}
			if revoked.Valid {
				revokedAt := time.Unix(revoked.Int64, 0).UTC()
				invite.RevokedAt = &revokedAt
			}
			invite.ExpiresAt, invite.CreatedAt = time.Unix(expires, 0).UTC(), time.Unix(created, 0).UTC()
			invites = append(invites, invite)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return err
		}
		return rows.Close()
	})
	return invites, err
}

func (s *SQLiteStore) RevokeAdminInvite(ctx context.Context, ownerID, inviteID int64, now time.Time) (bool, error) {
	if ownerID < 0 || inviteID <= 0 {
		return false, nil
	}
	changed := false
	err := s.WriteUser(ctx, func(tx sqlTransaction) error {
		changed = false
		if _, err := tx.ExecContext(ctx, `UPDATE invites SET status='expired' WHERE id=? AND kind='server_admin' AND created_by=? AND status='active' AND expires_at<=?`, inviteID, ownerID, now.UTC().Unix()); err != nil {
			return err
		}
		result, err := tx.ExecContext(ctx, `UPDATE invites SET status='revoked',revoked_at=? WHERE id=? AND kind='server_admin' AND created_by=? AND status='active' AND expires_at>? AND (max_uses=0 OR use_count<max_uses)`, now.UTC().Unix(), inviteID, ownerID, now.UTC().Unix())
		if err != nil {
			return err
		}
		rows, err := result.RowsAffected()
		changed = rows == 1
		return err
	})
	return changed, err
}

func (s *SQLiteStore) GetAdminInviteByCode(ctx context.Context, rawCode string, now time.Time) (*model.AdminInvite, error) {
	hash := tokenHash(rawCode)
	invite := &model.AdminInvite{}
	var storedHash string
	var expires, created int64
	err := s.db.QueryRowContext(ctx, `SELECT id,kind,code_hash,max_uses,use_count,status,revoked_at,expires_at,created_by,created_at FROM invites WHERE kind='server_admin' AND code_hash=?`, hash).Scan(&invite.ID, &invite.Kind, &storedHash, &invite.MaxUses, &invite.UseCount, &invite.Status, &invite.RevokedAt, &expires, &invite.CreatedBy, &created)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if invite.Status != "active" || expires <= now.UTC().Unix() || invite.MaxUses > 0 && invite.UseCount >= invite.MaxUses || len(storedHash) != len(hash) || subtle.ConstantTimeCompare([]byte(storedHash), []byte(hash)) != 1 {
		return nil, nil
	}
	invite.CodeHash, invite.ExpiresAt, invite.CreatedAt = "", time.Unix(expires, 0).UTC(), time.Unix(created, 0).UTC()
	return invite, nil
}

func (s *SQLiteStore) CompleteAdminInvite(ctx context.Context, rawCode string, now time.Time, account *model.Admin) (bool, error) {
	if account == nil || account.Username == "" || account.Password == "" {
		return false, fmt.Errorf("invalid administrator invite registration")
	}
	hash := tokenHash(rawCode)
	var accountID int64
	apiTokenHash, apiTokenPrefix, apiTokenLast4 := account.APITokenHash, account.APITokenPrefix, account.APITokenLast4
	completed := false
	err := s.WriteUser(ctx, func(tx sqlTransaction) error {
		completed, accountID = false, 0
		if _, err := tx.ExecContext(ctx, `UPDATE invites SET status='expired' WHERE kind='server_admin' AND status='active' AND expires_at<=?`, now.UTC().Unix()); err != nil {
			return err
		}
		var inviteID int64
		var maxUses, useCount int
		err := tx.QueryRowContext(ctx, `SELECT id,max_uses,use_count FROM invites WHERE kind='server_admin' AND code_hash=? AND status='active' AND expires_at>?`, hash, now.UTC().Unix()).Scan(&inviteID, &maxUses, &useCount)
		if err == sql.ErrNoRows || maxUses > 0 && useCount >= maxUses {
			return nil
		}
		if err != nil {
			return err
		}
		nextUseCount := useCount + 1
		nextStatus := "active"
		if maxUses > 0 && nextUseCount >= maxUses {
			nextStatus = "used"
		}
		result, err := tx.ExecContext(ctx, `UPDATE invites SET use_count=?,status=? WHERE id=? AND kind='server_admin' AND status='active' AND expires_at>? AND (max_uses=0 OR use_count<max_uses)`, nextUseCount, nextStatus, inviteID, now.UTC().Unix())
		if err != nil {
			return err
		}
		uses, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if uses != 1 {
			return nil
		}
		result, err = tx.ExecContext(ctx, `INSERT INTO admins(username,password,password_changed_at,must_change_password,email,role,enabled,api_token_hash) VALUES(?,?,?,?,?,?,?,NULL)`, account.Username, account.Password, nullablePasswordTimeUnix(account.PasswordChangedAt), account.MustChangePassword, account.Email, "admin", 1)
		if err != nil {
			return err
		}
		accountID, err = result.LastInsertId()
		if err != nil {
			return err
		}
		if err := insertDefaultAdminToken(ctx, tx, accountID, apiTokenHash, apiTokenPrefix, apiTokenLast4); err != nil {
			return err
		}
		completed = true
		return nil
	})
	if err != nil {
		return false, err
	}
	if completed {
		account.ID = int(accountID)
		account.APITokenHash = ""
	}
	return completed, nil
}

func (s *SQLiteStore) CompleteSetup(ctx context.Context, admin *model.Admin, totp *model.AdminTOTPSecret) error {
	if admin == nil || admin.Username == "" || admin.Password == "" {
		return fmt.Errorf("primary admin username and password are required")
	}
	setupProgress, err := s.GetSetupProgress(ctx, "active")
	if err != nil || setupProgress == "" {
		return fmt.Errorf("durable setup progress is unavailable")
	}
	var adminID int64
	err = s.WriteUser(ctx, func(tx sqlTransaction) error {
		adminID = 0
		result, err := tx.ExecContext(ctx, `UPDATE admins SET password=?, password_changed_at=?, email=?, role=?, enabled=1, api_token_hash=NULL, updated_at=strftime('%s','now') WHERE username=? AND role='primary' AND enabled=0`, admin.Password, nullablePasswordTimeUnix(admin.PasswordChangedAt), admin.Email, admin.Role, admin.Username)
		if err != nil {
			return err
		}
		changed, err := result.RowsAffected()
		if err != nil || changed != 1 {
			return fmt.Errorf("pending primary admin account is unavailable")
		}
		if err := tx.QueryRowContext(ctx, `SELECT id FROM admins WHERE username=? AND role='primary' AND enabled=1`, admin.Username).Scan(&adminID); err != nil {
			return err
		}
		if err := insertDefaultAdminToken(ctx, tx, adminID, admin.APITokenHash, admin.APITokenPrefix, admin.APITokenLast4); err != nil {
			return err
		}
		if totp != nil {
			if _, err := tx.ExecContext(ctx, `INSERT INTO totp_secrets(user_type,user_id,secret,state,pending_expires_at,updated_at) VALUES ('admin', ?, ?, ?, ?, ?)`, adminID, totp.EncryptedSecret, totpStorageState(totp.Enabled, ""), totpPendingExpiry(totp.Enabled), time.Now().UTC().Unix()); err != nil {
				return err
			}
			if len(totp.RecoveryCodeHashes) > 0 {
				setID, err := randomStoreID()
				if err != nil {
					return err
				}
				for _, hash := range totp.RecoveryCodeHashes {
					if _, err := tx.ExecContext(ctx, `INSERT INTO recovery_keys(user_type,user_id,set_id,key_hash,state) VALUES('admin',?,?,?,'active')`, adminID, setID, hash); err != nil {
						return err
					}
				}
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	if err := s.SetSetupComplete(ctx, true); err != nil {
		return fmt.Errorf("recording completed setup: %w", err)
	}
	if err := s.DeleteSetupProgress(ctx, "active"); err != nil {
		return fmt.Errorf("removing completed setup progress: %w", err)
	}
	admin.ID = int(adminID)
	admin.APITokenHash = ""
	return nil
}

func (s *SQLiteStore) CreatePendingSetupAdmin(ctx context.Context, account *model.Admin) error {
	if account == nil || account.Username == "" || account.Password == "" {
		return fmt.Errorf("pending primary admin username and password are required")
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO admins(username,password,password_changed_at,email,role,enabled,api_token_hash) VALUES(?,?,?,?, 'primary',0,NULL)`, account.Username, account.Password, nullablePasswordTimeUnix(account.PasswordChangedAt), account.Email)
	return err
}

func (s *SQLiteStore) GetSetupProgress(ctx context.Context, tokenHash string) (string, error) {
	var value string
	err := s.server().QueryRowContext(ctx, `SELECT value FROM system_settings WHERE key = ?`, "setup_progress_"+tokenHash).Scan(&value)
	if err == sql.ErrNoRows {
		return "", nil
	}
	return value, err
}

func (s *SQLiteStore) SaveSetupProgress(ctx context.Context, tokenHash, value string) error {
	_, err := s.server().ExecContext(ctx, `INSERT INTO system_settings(key, value, updated_at) VALUES(?, ?, strftime('%s', 'now')) ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at`, "setup_progress_"+tokenHash, value)
	return err
}

func (s *SQLiteStore) DeleteSetupProgress(ctx context.Context, tokenHash string) error {
	_, err := s.server().ExecContext(ctx, `DELETE FROM system_settings WHERE key = ?`, "setup_progress_"+tokenHash)
	return err
}

func (s *SQLiteStore) UpdateAdminLastLogin(ctx context.Context, adminID int) error {
	query := `UPDATE admins SET last_login = strftime('%s', 'now'), failed_attempts = 0, locked_until = NULL WHERE id = ?`
	_, err := s.db.ExecContext(ctx, query, adminID)
	return err
}

func (s *SQLiteStore) UpdateAdminAPITokenHash(ctx context.Context, adminID int, tokenHash string) error {
	return s.WriteUser(ctx, func(tx sqlTransaction) error {
		if tokenHash == "" {
			if _, err := tx.ExecContext(ctx, `DELETE FROM tokens WHERE owner_type='admin' AND owner_id=? AND name='default'`, adminID); err != nil {
				return err
			}
			_, err := tx.ExecContext(ctx, `UPDATE admins SET api_token_hash=NULL WHERE id=?`, adminID)
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO tokens(owner_type,owner_id,name,token_hash,token_prefix,scope,created_at)
		VALUES('admin', ?, 'default', ?, 'adm_legacy', 'global', CURRENT_TIMESTAMP)
		ON CONFLICT(owner_type,owner_id,name) DO UPDATE SET token_hash=excluded.token_hash, token_prefix=excluded.token_prefix, token_last4='', last_used_at=NULL, created_at=excluded.created_at`, adminID, tokenHash); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `UPDATE admins SET api_token_hash=NULL WHERE id=?`, adminID)
		return err
	})
}

func (s *SQLiteStore) UpdateAdminPassword(ctx context.Context, adminID int, passwordHash string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE admins SET password = ?, updated_at = strftime('%s', 'now') WHERE id = ?`, passwordHash, adminID)
	return err
}

func (s *SQLiteStore) UpdateAdminFailedAttempts(ctx context.Context, adminID int, attempts int) error {
	query := `UPDATE admins SET failed_attempts = ? WHERE id = ?`
	_, err := s.db.ExecContext(ctx, query, attempts, adminID)
	return err
}

func (s *SQLiteStore) LockAdmin(ctx context.Context, adminID int, until time.Time) error {
	query := `UPDATE admins SET locked_until = ? WHERE id = ?`
	_, err := s.db.ExecContext(ctx, query, until.Unix(), adminID)
	return err
}

func (s *SQLiteStore) ListLockedAdminAccounts(ctx context.Context, now time.Time) ([]*model.Admin, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, username, locked_until FROM admins WHERE locked_until > ? ORDER BY locked_until DESC, id`, now.UTC().Unix())
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	accounts := make([]*model.Admin, 0)
	for rows.Next() {
		account := &model.Admin{}
		var lockedUntil int64
		if err := rows.Scan(&account.ID, &account.Username, &lockedUntil); err != nil {
			return nil, err
		}
		account.LockedUntil = time.Unix(lockedUntil, 0).UTC()
		accounts = append(accounts, account)
	}
	return accounts, rows.Err()
}

func (s *SQLiteStore) UnlockAdminAccount(ctx context.Context, adminID int) error {
	_, err := s.db.ExecContext(ctx, `UPDATE admins SET locked_until = NULL, failed_attempts = 0 WHERE id = ?`, adminID)
	return err
}

func (s *SQLiteStore) CreateAdminSession(ctx context.Context, session *model.AdminSession) error {
	authMethod := session.AuthMethod
	if authMethod == "" {
		authMethod = "password"
	}
	query := `INSERT INTO admin_sessions (id,admin_id,auth_method,must_change_password,ip_address,user_agent,saml_provider,saml_name_id,saml_session_index,source,idp_sid,idp_sub,expires_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)`
	source := session.Source
	if source == "" {
		source = "local"
	}
	_, err := s.server().ExecContext(ctx, query, session.ID, session.AdminID, authMethod, session.MustChangePassword, session.IPAddress, session.UserAgent, nullableUserString(session.SAMLProvider), nullableUserString(session.SAMLNameID), nullableUserString(session.SAMLSessionIndex), source, nullableUserString(session.IDPSID), nullableUserString(session.IDPSub), session.ExpiresAt.Unix())
	return err
}

func (s *SQLiteStore) GetAdminSession(ctx context.Context, id string) (*model.AdminSession, error) {
	session := &model.AdminSession{}
	var createdAt, expiresAt, lastActive int64
	var userAgent sql.NullString

	query := `SELECT id,admin_id,auth_method,must_change_password,ip_address,user_agent,saml_provider,saml_name_id,saml_session_index,source,idp_sid,idp_sub,created_at,expires_at,last_active
	          FROM admin_sessions WHERE id = ? AND expires_at > strftime('%s', 'now')`
	var provider, nameID, sessionIndex, source, idpSID, idpSub sql.NullString

	err := s.server().QueryRowContext(ctx, query, id).Scan(
		&session.ID, &session.AdminID, &session.AuthMethod, &session.MustChangePassword, &session.IPAddress, &userAgent,
		&provider, &nameID, &sessionIndex, &source, &idpSID, &idpSub, &createdAt, &expiresAt, &lastActive,
	)

	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}

	if userAgent.Valid {
		session.UserAgent = userAgent.String
	}
	session.SAMLProvider, session.SAMLNameID, session.SAMLSessionIndex = provider.String, nameID.String, sessionIndex.String
	session.Source, session.IDPSID, session.IDPSub = source.String, idpSID.String, idpSub.String
	if session.Source == "" {
		session.Source = "local"
	}
	session.CreatedAt = time.Unix(createdAt, 0)
	session.ExpiresAt = time.Unix(expiresAt, 0)
	session.LastActive = time.Unix(lastActive, 0)

	return session, nil
}

func (s *SQLiteStore) ListAdminSessions(ctx context.Context, adminID int) ([]*model.AdminSession, error) {
	rows, err := s.server().QueryContext(ctx, `SELECT id,admin_id,ip_address,user_agent,created_at,expires_at,last_active
		FROM admin_sessions WHERE admin_id=? AND expires_at>strftime('%s','now') ORDER BY last_active DESC,id`, adminID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	sessions := make([]*model.AdminSession, 0)
	for rows.Next() {
		var session model.AdminSession
		var userAgent sql.NullString
		var createdAt, expiresAt, lastActive int64
		if err := rows.Scan(&session.ID, &session.AdminID, &session.IPAddress, &userAgent, &createdAt, &expiresAt, &lastActive); err != nil {
			return nil, err
		}
		session.UserAgent = userAgent.String
		session.CreatedAt = time.Unix(createdAt, 0).UTC()
		session.ExpiresAt = time.Unix(expiresAt, 0).UTC()
		session.LastActive = time.Unix(lastActive, 0).UTC()
		sessions = append(sessions, &session)
	}
	return sessions, rows.Err()
}

func (s *SQLiteStore) UpdateAdminSessionActivity(ctx context.Context, id string) error {
	if id == "" {
		return errors.New("administrator session ID is required")
	}
	s.hotSessionUseMu.Lock()
	if s.hotSessionUses == nil {
		s.hotSessionUses = make(map[string]time.Time)
	}
	now := time.Now().UTC()
	if last, exists := s.hotSessionUses[id]; !exists || now.Sub(last) >= time.Minute {
		s.hotSessionUses[id] = now
	}
	s.hotSessionUseMu.Unlock()
	return nil
}

func (s *SQLiteStore) TouchAdminSession(ctx context.Context, id string, now, expiresAt time.Time) (bool, error) {
	result, err := s.server().ExecContext(ctx, `UPDATE admin_sessions SET expires_at = ? WHERE id = ? AND expires_at > ?`, expiresAt.UTC().Unix(), id, now.UTC().Unix())
	if err != nil {
		return false, err
	}
	rows, err := result.RowsAffected()
	if err == nil && rows == 1 {
		s.hotSessionUseMu.Lock()
		if s.hotSessionUses == nil {
			s.hotSessionUses = make(map[string]time.Time)
		}
		if last, exists := s.hotSessionUses[id]; !exists || now.Sub(last) >= time.Minute {
			s.hotSessionUses[id] = now.UTC()
		}
		s.hotSessionUseMu.Unlock()
	}
	return rows == 1, err
}

func (s *SQLiteStore) DeleteAdminSession(ctx context.Context, id string) error {
	_, err := s.server().ExecContext(ctx, `DELETE FROM admin_sessions WHERE id = ?`, id)
	return err
}

func (s *SQLiteStore) RotateAdminSession(ctx context.Context, oldID string, session *model.AdminSession) error {
	if session == nil || session.ID == "" || session.AdminID <= 0 || !session.ExpiresAt.After(time.Now().UTC()) {
		return fmt.Errorf("invalid replacement administrator session")
	}
	createdAt := session.CreatedAt
	if createdAt.IsZero() {
		createdAt = time.Now().UTC()
	}
	authMethod := session.AuthMethod
	if authMethod == "" {
		authMethod = "password"
	}
	return s.WriteServer(ctx, func(tx sqlTransaction) error {
		result, err := tx.ExecContext(ctx, `DELETE FROM admin_sessions WHERE id = ? AND expires_at > strftime('%s','now')`, oldID)
		if err != nil {
			return err
		}
		deleted, err := result.RowsAffected()
		if err != nil || deleted != 1 {
			return fmt.Errorf("administrator session expired or already rotated")
		}
		source := session.Source
		if source == "" {
			source = "local"
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO admin_sessions (id,admin_id,auth_method,must_change_password,ip_address,user_agent,saml_provider,saml_name_id,saml_session_index,source,idp_sid,idp_sub,created_at,expires_at,last_active) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,strftime('%s','now'))`, session.ID, session.AdminID, authMethod, session.MustChangePassword, session.IPAddress, session.UserAgent, nullableUserString(session.SAMLProvider), nullableUserString(session.SAMLNameID), nullableUserString(session.SAMLSessionIndex), source, nullableUserString(session.IDPSID), nullableUserString(session.IDPSub), createdAt.UTC().Unix(), session.ExpiresAt.UTC().Unix())
		return err
	})
}

func (s *SQLiteStore) DeleteAdminSAMLSession(ctx context.Context, provider, nameID, sessionIndex string) error {
	predicate := `saml_provider=? AND saml_name_id=?`
	args := []any{provider, nameID}
	if sessionIndex != "" {
		predicate += ` AND saml_session_index=?`
		args = append(args, sessionIndex)
	}
	return deleteSQLiteRowsInBatches(ctx, s.server(), "admin_sessions", predicate, args...)
}

func (s *SQLiteStore) DeleteAdminSessionsByAdminID(ctx context.Context, adminID int) error {
	return deleteSQLiteRowsInBatches(ctx, s.server(), "admin_sessions", `admin_id = ?`, adminID)
}

func (s *SQLiteStore) DeleteAdminSessionsByAuthMethod(ctx context.Context, authMethod string) error {
	if authMethod != "password" && authMethod != "server_token" {
		return fmt.Errorf("unsupported administrator session authentication method")
	}
	return deleteSQLiteRowsInBatches(ctx, s.server(), "admin_sessions", `auth_method = ?`, authMethod)
}

func (s *SQLiteStore) DeleteExpiredAdminSessions(ctx context.Context) error {
	return deleteSQLiteRowsInBatches(ctx, s.server(), "admin_sessions", `expires_at < strftime('%s', 'now')`)
}

func (s *SQLiteStore) CountAdmins(ctx context.Context) (int, error) {
	var count int
	query := `SELECT COUNT(*) FROM admins`
	err := s.db.QueryRowContext(ctx, query).Scan(&count)
	return count, err
}

// SetAdminEnabled changes an additional administrator's login state.
func (s *SQLiteStore) SetAdminEnabled(ctx context.Context, username string, enabled bool) (bool, error) {
	changed := false
	err := s.WriteUser(ctx, func(tx sqlTransaction) error {
		changed = false
		var adminID int
		if err := tx.QueryRowContext(ctx, `SELECT id FROM admins WHERE username = ? AND role != 'primary'`, username).Scan(&adminID); err == sql.ErrNoRows {
			return nil
		} else if err != nil {
			return err
		}
		value := 0
		if enabled {
			value = 1
		} else {
			for _, cleanup := range []struct {
				statement string
				value     any
			}{
				{fmt.Sprintf(`DELETE FROM %s WHERE admin_id = ?`, s.serverTable("admin_sessions")), adminID},
				{`DELETE FROM partial_sessions WHERE user_type = 'admin' AND user_id = ?`, strconv.Itoa(adminID)},
				{`DELETE FROM webauthn_challenges WHERE user_type = 'admin' AND user_id = ?`, adminID},
			} {
				if _, err := tx.ExecContext(ctx, cleanup.statement, cleanup.value); err != nil {
					return err
				}
			}
		}
		result, err := tx.ExecContext(ctx, `UPDATE admins SET enabled = ?, updated_at = strftime('%s', 'now') WHERE id = ? AND role != 'primary'`, value, adminID)
		if err != nil {
			return err
		}
		rows, err := result.RowsAffected()
		if err != nil {
			return err
		}
		changed = rows != 0
		return nil
	})
	return changed, err
}

// DeleteAdmin removes an additional administrator and their active sessions.
func (s *SQLiteStore) DeleteAdmin(ctx context.Context, username string) (bool, error) {
	deleted := false
	err := s.WriteUser(ctx, func(tx sqlTransaction) error {
		deleted = false
		var adminID int
		if err := tx.QueryRowContext(ctx, `SELECT id FROM admins WHERE username = ? AND role != 'primary'`, username).Scan(&adminID); err == sql.ErrNoRows {
			return nil
		} else if err != nil {
			return err
		}
		for _, cleanup := range []struct {
			statement string
			value     any
		}{
			{fmt.Sprintf(`DELETE FROM %s WHERE admin_id = ?`, s.serverTable("admin_sessions")), adminID},
			{`DELETE FROM partial_sessions WHERE user_type = 'admin' AND user_id = ?`, strconv.Itoa(adminID)},
			{`DELETE FROM webauthn_challenges WHERE user_type = 'admin' AND user_id = ?`, adminID},
			{`DELETE FROM recovery_keys WHERE user_type = 'admin' AND user_id = ?`, adminID},
			{`DELETE FROM recovery_acknowledgements WHERE user_type = 'admin' AND user_id = ?`, adminID},
			{`DELETE FROM passkeys WHERE user_type = 'admin' AND user_id = ?`, adminID},
			{`DELETE FROM totp_secrets WHERE user_type = 'admin' AND user_id = ?`, adminID},
		} {
			if _, err := tx.ExecContext(ctx, cleanup.statement, cleanup.value); err != nil {
				return err
			}
		}
		result, err := tx.ExecContext(ctx, `DELETE FROM admins WHERE id = ? AND role != 'primary'`, adminID)
		if err != nil {
			return err
		}
		rows, err := result.RowsAffected()
		if err != nil {
			return err
		}
		deleted = rows != 0
		return nil
	})
	return deleted, err
}

func (s *SQLiteStore) GetSetupComplete(ctx context.Context) (bool, error) {
	var value string
	query := `SELECT value FROM system_settings WHERE key = 'setup_complete' LIMIT 1`
	err := s.server().QueryRowContext(ctx, query).Scan(&value)

	if err == sql.ErrNoRows {
		return false, nil
	}
	if err != nil {
		return false, err
	}

	return value == "true" || value == "1", nil
}

func (s *SQLiteStore) SetSetupComplete(ctx context.Context, complete bool) error {
	value := "false"
	if complete {
		value = "true"
	}

	query := `INSERT OR REPLACE INTO system_settings (key, value, updated_at) VALUES ('setup_complete', ?, strftime('%s', 'now'))`
	_, err := s.server().ExecContext(ctx, query, value)
	return err
}

// SecurityReportRecord contains encrypted report data and non-sensitive triage metadata.
type SecurityReportRecord struct {
	TrackingID        string
	IDWindow          int64
	Severity          string
	Component         string
	Status            string
	BodyEnc           []byte
	BodyAlg           string
	ContactEnc        []byte
	CreditPreference  string
	CreditName        *string
	ResearcherComment string
	DisclosureDate    *time.Time
	CVERequested      bool
	TokenHash         string
	TokenLastUsed     *string
	CreatedAt         time.Time
	UpdatedAt         time.Time
	ClosedAt          *time.Time
}

// SecurityKeypairMetadata records the active project OpenPGP public-key metadata.
type SecurityKeypairMetadata struct {
	Fingerprint         string
	CreatedAt           time.Time
	ExpiresAt           time.Time
	LastRotatedAt       *time.Time
	KeyserversPublished string
	Revoked             bool
}

// ListSecurityThanks returns disclosed credits in newest-first order.
func (s *SQLiteStore) ListSecurityThanks(ctx context.Context) ([]SecurityThanksRecord, error) {
	rows, err := s.server().QueryContext(ctx, `SELECT tracking_id,credit,COALESCE(handle,''),visible,severity,disclosed_on FROM security_thanks WHERE visible=1 ORDER BY disclosed_on DESC, credit COLLATE NOCASE ASC`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var entries []SecurityThanksRecord
	for rows.Next() {
		var entry SecurityThanksRecord
		var disclosed string
		if err := rows.Scan(&entry.TrackingID, &entry.Credit, &entry.Handle, &entry.Visible, &entry.Severity, &disclosed); err != nil {
			return nil, err
		}
		entry.DisclosedOn, err = time.Parse(time.RFC3339Nano, disclosed)
		if err != nil {
			entry.DisclosedOn, err = time.Parse("2006-01-02", disclosed)
		}
		if err != nil {
			return nil, err
		}
		entries = append(entries, entry)
	}
	return entries, rows.Err()
}

// ListSecurityThanksAdmin returns all entries, including hidden acknowledgments.
func (s *SQLiteStore) ListSecurityThanksAdmin(ctx context.Context) ([]SecurityThanksRecord, error) {
	rows, err := s.server().QueryContext(ctx, `SELECT tracking_id,credit,COALESCE(handle,''),visible,severity,disclosed_on FROM security_thanks ORDER BY disclosed_on DESC, credit COLLATE NOCASE ASC`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var entries []SecurityThanksRecord
	for rows.Next() {
		var entry SecurityThanksRecord
		var disclosed string
		if err := rows.Scan(&entry.TrackingID, &entry.Credit, &entry.Handle, &entry.Visible, &entry.Severity, &disclosed); err != nil {
			return nil, err
		}
		entry.DisclosedOn, err = time.Parse(time.RFC3339Nano, disclosed)
		if err != nil {
			entry.DisclosedOn, err = time.Parse("2006-01-02", disclosed)
		}
		if err != nil {
			return nil, err
		}
		entries = append(entries, entry)
	}
	return entries, rows.Err()
}

// UpdateSecurityThanks changes only the public acknowledgment fields.
func (s *SQLiteStore) UpdateSecurityThanks(ctx context.Context, entry SecurityThanksRecord) error {
	result, err := s.server().ExecContext(ctx, `UPDATE security_thanks SET credit=?,handle=?,visible=? WHERE tracking_id=?`, entry.Credit, entry.Handle, entry.Visible, entry.TrackingID)
	if err != nil {
		return err
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if changed != 1 {
		return sql.ErrNoRows
	}
	return nil
}

// GetSecurityKeypairMetadata returns active key metadata, if one exists.
func (s *SQLiteStore) GetSecurityKeypairMetadata(ctx context.Context) (*SecurityKeypairMetadata, error) {
	metadata := &SecurityKeypairMetadata{}
	var rotated sql.NullTime
	var revoked int
	err := s.server().QueryRowContext(ctx, `SELECT fingerprint,created_at,expires_at,last_rotated_at,keyservers_published,revoked FROM security_keypair_metadata WHERE id=1`).Scan(&metadata.Fingerprint, &metadata.CreatedAt, &metadata.ExpiresAt, &rotated, &metadata.KeyserversPublished, &revoked)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if rotated.Valid {
		value := rotated.Time
		metadata.LastRotatedAt = &value
	}
	metadata.Revoked = revoked != 0
	return metadata, nil
}

// SaveSecurityKeypairMetadata commits the fingerprint that marks a staged key as active.
func (s *SQLiteStore) SaveSecurityKeypairMetadata(ctx context.Context, metadata SecurityKeypairMetadata) error {
	_, err := s.server().ExecContext(ctx, `INSERT INTO security_keypair_metadata(id,fingerprint,created_at,expires_at,last_rotated_at,keyservers_published,revoked) VALUES(1,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET fingerprint=excluded.fingerprint,created_at=excluded.created_at,expires_at=excluded.expires_at,last_rotated_at=excluded.last_rotated_at,keyservers_published=excluded.keyservers_published,revoked=excluded.revoked`, metadata.Fingerprint, metadata.CreatedAt, metadata.ExpiresAt, metadata.LastRotatedAt, metadata.KeyserversPublished, metadata.Revoked)
	return err
}

// RotateSecurityKeypair re-encrypts all PGP report bodies and commits their new
// ciphertext together with the fingerprint that identifies the new active key.
func (s *SQLiteStore) RotateSecurityKeypair(ctx context.Context, metadata SecurityKeypairMetadata, reencrypt func([]byte) ([]byte, error)) error {
	if reencrypt == nil {
		return errors.New("report re-encryption callback is required")
	}
	type encryptedReport struct {
		id   string
		body []byte
	}
	return writeStoreTransactionWithTimeout(ctx, s.server(), 5*time.Minute, func(tx sqlTransaction) error {
		rows, err := tx.QueryContext(ctx, `SELECT tracking_id,body_enc FROM security_reports WHERE body_alg='pgp'`)
		if err != nil {
			return err
		}
		var reports []encryptedReport
		for rows.Next() {
			var report encryptedReport
			if err := rows.Scan(&report.id, &report.body); err != nil {
				_ = rows.Close()
				return err
			}
			reports = append(reports, report)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return err
		}
		if err := rows.Close(); err != nil {
			return err
		}
		for _, report := range reports {
			body, err := reencrypt(report.body)
			if err != nil {
				return fmt.Errorf("reencrypt report %s: %w", report.id, err)
			}
			if _, err := tx.ExecContext(ctx, `UPDATE security_reports SET body_enc=? WHERE tracking_id=? AND body_alg='pgp'`, body, report.id); err != nil {
				return err
			}
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO security_keypair_metadata(id,fingerprint,created_at,expires_at,last_rotated_at,keyservers_published,revoked) VALUES(1,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET fingerprint=excluded.fingerprint,created_at=excluded.created_at,expires_at=excluded.expires_at,last_rotated_at=excluded.last_rotated_at,keyservers_published=excluded.keyservers_published,revoked=excluded.revoked`, metadata.Fingerprint, metadata.CreatedAt, metadata.ExpiresAt, metadata.LastRotatedAt, metadata.KeyserversPublished, metadata.Revoked)
		return err
	})
}

// CreateSecurityReport stores only encrypted report and contact bodies.
func (s *SQLiteStore) CreateSecurityReport(ctx context.Context, report SecurityReportRecord) error {
	_, err := s.server().ExecContext(ctx, `INSERT INTO security_reports
		(tracking_id,id_window,severity,component,status,body_enc,body_alg,contact_enc,credit_pref,credit_name,cve_requested,token_hash,created_at,updated_at)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, report.TrackingID, report.IDWindow, report.Severity, report.Component, report.Status, report.BodyEnc, report.BodyAlg, report.ContactEnc, report.CreditPreference, report.CreditName, report.CVERequested, report.TokenHash, report.CreatedAt, report.UpdatedAt)
	return err
}

// GetSecurityReport returns a report row by tracking identifier.
func (s *SQLiteStore) GetSecurityReport(ctx context.Context, trackingID string) (*SecurityReportRecord, error) {
	return scanSecurityReport(s.server().QueryRowContext(ctx, securityReportSelect+` WHERE tracking_id = ?`, trackingID))
}

// ListSecurityReports returns report metadata and ciphertext for authenticated operator views.
func (s *SQLiteStore) ListSecurityReports(ctx context.Context, status string, limit, offset int) ([]SecurityReportRecord, error) {
	if limit < 1 || limit > 200 {
		limit = 50
	}
	if offset < 0 {
		offset = 0
	}
	query := securityReportSelect + ` WHERE (? = '' OR status = ?) ORDER BY created_at DESC LIMIT ? OFFSET ?`
	rows, err := s.server().QueryContext(ctx, query, status, status, limit, offset)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var reports []SecurityReportRecord
	for rows.Next() {
		report, err := scanSecurityReport(rows)
		if err != nil {
			return nil, err
		}
		reports = append(reports, *report)
	}
	return reports, rows.Err()
}

// UpdateSecurityReport updates triage metadata and creates a hall-of-fame entry on disclosure atomically.
func (s *SQLiteStore) UpdateSecurityReport(ctx context.Context, report SecurityReportRecord, oldStatus string) error {
	return s.WriteServer(ctx, func(tx sqlTransaction) error {
		result, err := tx.ExecContext(ctx, `UPDATE security_reports SET severity=?,status=?,researcher_comment=?,disclosure_date=?,updated_at=?,closed_at=? WHERE tracking_id=?`, report.Severity, report.Status, report.ResearcherComment, report.DisclosureDate, report.UpdatedAt, report.ClosedAt, report.TrackingID)
		if err != nil {
			return err
		}
		changed, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if changed != 1 {
			return sql.ErrNoRows
		}
		if report.Status == "disclosed" && oldStatus != "disclosed" && report.CreditPreference != "no" {
			credit := ""
			if report.CreditPreference == "anon" {
				var count int
				if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM security_thanks WHERE credit GLOB 'Anonymous Researcher #[0-9]*'`).Scan(&count); err != nil {
					return err
				}
				credit = fmt.Sprintf("Anonymous Researcher #%d", count+1)
			} else if report.CreditName != nil {
				credit = *report.CreditName
			}
			if credit != "" {
				handle := ""
				if report.CreditPreference == "handle" && report.CreditName != nil {
					handle = *report.CreditName
				}
				_, err := tx.ExecContext(ctx, `INSERT INTO security_thanks(tracking_id,credit,handle,visible,severity,disclosed_on) VALUES(?,?,?,?,?,?) ON CONFLICT(tracking_id) DO NOTHING`, report.TrackingID, credit, handle, true, report.Severity, report.UpdatedAt.UTC().Format("2006-01-02"))
				if err != nil {
					return err
				}
			}
		}
		return nil
	})
}

// ConsumeSecurityStatusToken verifies token hash and atomically enforces one read per UTC day.
func (s *SQLiteStore) ConsumeSecurityStatusToken(ctx context.Context, trackingID, tokenHash, utcDate string) (*SecurityReportRecord, error) {
	var report *SecurityReportRecord
	consumed := false
	err := s.WriteServer(ctx, func(tx sqlTransaction) error {
		report = nil
		consumed = false
		loaded, err := scanSecurityReport(tx.QueryRowContext(ctx, securityReportSelect+` WHERE tracking_id = ? AND token_hash = ?`, trackingID, tokenHash))
		if err != nil || loaded == nil {
			return err
		}
		if loaded.TokenLastUsed != nil && *loaded.TokenLastUsed == utcDate {
			return nil
		}
		result, err := tx.ExecContext(ctx, `UPDATE security_reports SET token_last_used=? WHERE tracking_id=? AND token_hash=? AND (token_last_used IS NULL OR token_last_used <> ?)`, utcDate, trackingID, tokenHash, utcDate)
		if err != nil {
			return err
		}
		changed, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if changed != 1 {
			return nil
		}
		report = loaded
		consumed = true
		return nil
	})
	if err != nil || !consumed {
		return nil, err
	}
	report.TokenLastUsed = &utcDate
	return report, nil
}

// CleanupSecurityReports removes only reports closed before the supplied cutoff.
func (s *SQLiteStore) CleanupSecurityReports(ctx context.Context, cutoff time.Time) (int64, error) {
	return deleteSQLiteRowsInBatchesCount(ctx, s.server(), "security_reports", `closed_at IS NOT NULL AND closed_at < ?`, cutoff.UTC())
}

const securityReportSelect = `SELECT tracking_id,id_window,severity,component,status,body_enc,body_alg,contact_enc,credit_pref,credit_name,researcher_comment,disclosure_date,cve_requested,token_hash,token_last_used,created_at,updated_at,closed_at FROM security_reports`

type securityReportScanner interface {
	Scan(...any) error
}

func scanSecurityReport(scanner securityReportScanner) (*SecurityReportRecord, error) {
	report := &SecurityReportRecord{}
	var creditName, disclosureDate, tokenLastUsed sql.NullString
	var closedAt sql.NullTime
	var createdAt, updatedAt time.Time
	var cveRequested int
	err := scanner.Scan(&report.TrackingID, &report.IDWindow, &report.Severity, &report.Component, &report.Status, &report.BodyEnc, &report.BodyAlg, &report.ContactEnc, &report.CreditPreference, &creditName, &report.ResearcherComment, &disclosureDate, &cveRequested, &report.TokenHash, &tokenLastUsed, &createdAt, &updatedAt, &closedAt)
	if err != nil {
		if err == sql.ErrNoRows {
			return nil, nil
		}
		return nil, err
	}
	report.CreatedAt = createdAt
	report.UpdatedAt = updatedAt
	report.CVERequested = cveRequested != 0
	if creditName.Valid {
		report.CreditName = &creditName.String
	}
	if disclosureDate.Valid {
		parsed, parseErr := time.Parse("2006-01-02", disclosureDate.String)
		if parseErr != nil {
			return nil, parseErr
		}
		report.DisclosureDate = &parsed
	}
	if tokenLastUsed.Valid {
		report.TokenLastUsed = &tokenLastUsed.String
	}
	if closedAt.Valid {
		closed := closedAt.Time
		report.ClosedAt = &closed
	}
	return report, nil
}
