package store

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"io"
	"strings"
)

func migratePostgresTableNames(tx sqlTransaction) error {
	for table, prefix := range postgresTablePrefixes {
		legacyName := table
		remoteName := prefix + table
		legacyExists, err := postgresTableExists(tx, legacyName)
		if err != nil {
			return fmt.Errorf("inspect legacy PostgreSQL table %s: %w", legacyName, err)
		}
		remoteExists, err := postgresTableExists(tx, remoteName)
		if err != nil {
			return fmt.Errorf("inspect remote PostgreSQL table %s: %w", remoteName, err)
		}
		if legacyExists && remoteExists {
			return fmt.Errorf("both legacy table %s and prefixed table %s exist; refusing to choose a data source", legacyName, remoteName)
		}
		if legacyExists {
			if _, err := tx.Exec(`ALTER TABLE ` + legacyName + ` RENAME TO ` + remoteName); err != nil {
				return fmt.Errorf("rename PostgreSQL table %s to %s: %w", legacyName, remoteName, err)
			}
		}
	}
	if legacy, err := postgresTableExists(tx, "admin_api_tokens"); err != nil {
		return err
	} else if legacy {
		prefixed, err := postgresTableExists(tx, "usr_admin_api_tokens")
		if err != nil {
			return err
		}
		if prefixed {
			return fmt.Errorf("both legacy table admin_api_tokens and prefixed table usr_admin_api_tokens exist; refusing to choose a data source")
		}
		if _, err := tx.Exec(`ALTER TABLE admin_api_tokens RENAME TO usr_admin_api_tokens`); err != nil {
			return fmt.Errorf("rename legacy administrator token table: %w", err)
		}
	}
	return migratePostgresHistorical(tx)
}

func postgresTableExists(tx sqlTransaction, table string) (bool, error) {
	var exists bool
	err := tx.QueryRow(`SELECT EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema=current_schema() AND table_name=?)`, table).Scan(&exists)
	if err == sql.ErrNoRows {
		return false, nil
	}
	return exists, err
}

type postgresColumnMigration struct {
	table      string
	name       string
	definition string
}

var postgresAdditiveColumns = []postgresColumnMigration{
	{"tokens", "token_last4", "TEXT NOT NULL DEFAULT ''"},
	{"speed_tests", "owner_token_hash", "TEXT"},
	{"user_preferences", "email_session", "INTEGER NOT NULL DEFAULT 1"},
	{"user_preferences", "email_newsletter", "INTEGER NOT NULL DEFAULT 0"},
	{"user_preferences", "notification_webui_json", `TEXT NOT NULL DEFAULT '{"api_token_created":true,"api_token_revoked":true,"profile_updated":true}'`},
	{"user_preferences", "notification_email_json", `TEXT NOT NULL DEFAULT '{"password_changed":true,"two_factor_changed":true,"login_alert":true}'`},
	{"users", "password_changed_at", "TIMESTAMP"},
	{"users", "must_change_password", "INTEGER NOT NULL DEFAULT 0"},
	{"users", "role_id", "INTEGER REFERENCES server_roles(id)"},
	{"admins", "password_changed_at", "BIGINT"},
	{"admins", "must_change_password", "INTEGER NOT NULL DEFAULT 0"},
	{"admins", "email_verified", "INTEGER NOT NULL DEFAULT 1"},
	{"admins", "notification_email", "TEXT"},
	{"admins", "notification_email_verified", "INTEGER NOT NULL DEFAULT 1"},
	{"admin_sessions", "auth_method", "TEXT NOT NULL DEFAULT 'password'"},
	{"admin_sessions", "must_change_password", "INTEGER NOT NULL DEFAULT 0"},
	{"admin_sessions", "saml_provider", "TEXT"},
	{"admin_sessions", "saml_name_id", "TEXT"},
	{"admin_sessions", "saml_session_index", "TEXT"},
	{"sessions", "must_change_password", "INTEGER NOT NULL DEFAULT 0"},
	{"partial_sessions", "auth_method", "TEXT NOT NULL DEFAULT 'password'"},
	{"user_data_requests", "subject_id", "TEXT NOT NULL DEFAULT ''"},
	{"user_data_requests", "file_size", "INTEGER NOT NULL DEFAULT 0"},
	{"user_data_requests", "expires_at", "TIMESTAMP"},
	{"user_data_requests", "claimed_at", "TIMESTAMP"},
	{"user_data_requests", "claimed_by", "TEXT NOT NULL DEFAULT ''"},
	{"user_data_requests", "attempts", "INTEGER NOT NULL DEFAULT 0"},
	{"cluster_join_tokens", "hostname", "TEXT NOT NULL DEFAULT ''"},
	{"cluster_join_tokens", "label", "TEXT NOT NULL DEFAULT ''"},
	{"webauthn_challenges", "purpose", "TEXT NOT NULL DEFAULT ''"},
	{"webauthn_challenges", "fingerprint", "TEXT NOT NULL DEFAULT ''"},
	{"webauthn_challenges", "origin", "TEXT NOT NULL DEFAULT ''"},
	{"webauthn_challenges", "rp_id", "TEXT NOT NULL DEFAULT ''"},
	{"security_thanks", "handle", "TEXT"},
	{"security_thanks", "visible", "BOOLEAN NOT NULL DEFAULT TRUE"},
}

func migratePostgresAdditiveColumns(database sqlTransaction) error {
	if err := migratePostgresHistorical(database); err != nil {
		return err
	}
	for _, migration := range postgresAdditiveColumns {
		query := fmt.Sprintf("ALTER TABLE %s ADD COLUMN IF NOT EXISTS %s %s", migration.table, migration.name, migration.definition)
		if _, err := database.Exec(query); err != nil {
			return fmt.Errorf("add PostgreSQL column %s.%s: %w", migration.table, migration.name, err)
		}
	}
	for _, statement := range []string{
		`CREATE TABLE IF NOT EXISTS schema_migrations (name TEXT PRIMARY KEY, applied_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP)`,
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_cluster_join_tokens_hostname_active ON cluster_join_tokens(hostname) WHERE used_at IS NULL`,
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_users_source_external_id ON users(source, external_id) WHERE source <> 'local' AND external_id IS NOT NULL AND external_id <> ''`,
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_admins_source_external_id ON admins(source, external_id) WHERE source <> 'local' AND external_id IS NOT NULL AND external_id <> ''`,
	} {
		if _, err := database.Exec(statement); err != nil {
			return fmt.Errorf("apply PostgreSQL additive migration: %w", err)
		}
	}
	return migratePostgresHistorical(database)
}

func postgresSchemaStatement(statement string) string {
	statement = strings.TrimSpace(statement)
	statement = strings.ReplaceAll(statement, "INTEGER PRIMARY KEY AUTOINCREMENT", "BIGSERIAL PRIMARY KEY")
	return statement
}

func migratePostgresHistorical(tx sqlTransaction) error {
	if err := migratePostgresIntegerUserIDs(tx); err != nil {
		return err
	}
	if err := migratePostgresSessionTokenHashes(tx); err != nil {
		return err
	}
	if err := migratePostgresEmailVerifications(tx); err != nil {
		return err
	}
	if err := migratePostgresUserDataRequests(tx); err != nil {
		return err
	}
	if err := migratePostgresUserPreferences(tx); err != nil {
		return err
	}
	if err := migratePostgresExternalIdentity(tx); err != nil {
		return err
	}
	if err := migratePostgresPasskeysAndSecrets(tx); err != nil {
		return err
	}
	if err := migratePostgresLegacyTokens(tx); err != nil {
		return err
	}
	return migratePostgresIdentitySequences(tx)
}

func postgresColumnExists(tx sqlTransaction, table, column string) (bool, error) {
	var exists bool
	err := tx.QueryRow(`SELECT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema=current_schema() AND table_name=? AND column_name=?)`, postgresRemoteTableName(table), column).Scan(&exists)
	return exists, err
}

func postgresColumnType(tx sqlTransaction, table, column string) (string, error) {
	var dataType string
	err := tx.QueryRow(`SELECT data_type FROM information_schema.columns WHERE table_schema=current_schema() AND table_name=? AND column_name=?`, postgresRemoteTableName(table), column).Scan(&dataType)
	if err == sql.ErrNoRows {
		return "", nil
	}
	return strings.ToLower(dataType), err
}

func postgresAddColumn(tx sqlTransaction, table, column, definition string) error {
	if _, err := tx.Exec(`ALTER TABLE ` + table + ` ADD COLUMN IF NOT EXISTS ` + column + ` ` + definition); err != nil {
		return fmt.Errorf("add PostgreSQL column %s.%s: %w", table, column, err)
	}
	return nil
}

type postgresSavedForeignKey struct {
	schema string
	table  string
	name   string
	def    string
}

func migratePostgresIntegerUserIDs(tx sqlTransaction) error {
	exists, err := postgresTableExists(tx, postgresRemoteTableName("users"))
	if err != nil || !exists {
		return err
	}
	dataType, err := postgresColumnType(tx, "users", "id")
	if err != nil || dataType == "" {
		return err
	}
	integerUserIDs := dataType == "smallint" || dataType == "integer" || dataType == "bigint"
	if integerUserIDs {
		needsReferenceMigration := false
		for _, reference := range postgresUserIDReferences {
			if reference.keepText {
				continue
			}
			tablePresent, err := postgresTableExists(tx, postgresRemoteTableName(reference.table))
			if err != nil || !tablePresent {
				if err != nil {
					return err
				}
				continue
			}
			columnPresent, err := postgresColumnExists(tx, reference.table, reference.column)
			if err != nil || !columnPresent {
				if err != nil {
					return err
				}
				continue
			}
			kind, err := postgresColumnType(tx, reference.table, reference.column)
			if err != nil {
				return err
			}
			if kind == "text" || kind == "character varying" {
				needsReferenceMigration = true
				break
			}
		}
		if !needsReferenceMigration {
			return ensurePostgresUserIDSequence(tx)
		}
	}
	rows, err := tx.Query(`SELECT ns.nspname,rel.relname,con.conname,pg_get_constraintdef(con.oid) FROM pg_constraint con JOIN pg_class rel ON rel.oid=con.conrelid JOIN pg_namespace ns ON ns.oid=rel.relnamespace WHERE con.contype='f' AND con.confrelid=to_regclass(?) AND ns.nspname=current_schema()`, postgresRemoteTableName("users"))
	if err != nil {
		return fmt.Errorf("inspect user ID foreign keys: %w", err)
	}
	var keys []postgresSavedForeignKey
	for rows.Next() {
		var key postgresSavedForeignKey
		if err := rows.Scan(&key.schema, &key.table, &key.name, &key.def); err != nil {
			return fmt.Errorf("read user ID foreign key: %w", errorsJoin(err, rows.Close()))
		}
		keys = append(keys, key)
	}
	if err := rows.Err(); err != nil {
		return errorsJoin(err, rows.Close())
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, key := range keys {
		if _, err := tx.Exec(`ALTER TABLE ` + quotePostgresIdentifier(key.schema) + `.` + quotePostgresIdentifier(key.table) + ` DROP CONSTRAINT ` + quotePostgresIdentifier(key.name)); err != nil {
			return fmt.Errorf("temporarily remove foreign key %s.%s: %w", key.table, key.name, err)
		}
	}
	if _, err := tx.Exec(`CREATE TEMP TABLE casspeed_user_id_map(old_id TEXT PRIMARY KEY,new_id BIGINT NOT NULL UNIQUE) ON COMMIT DROP`); err != nil {
		return fmt.Errorf("create user ID migration map: %w", err)
	}
	var nonNumeric int64
	if err := tx.QueryRow(`SELECT COUNT(*) FROM users WHERE id::text !~ '^-?[0-9]+$'`).Scan(&nonNumeric); err != nil {
		return fmt.Errorf("inspect legacy user identifiers: %w", err)
	}
	if nonNumeric == 0 {
		if _, err := tx.Exec(`INSERT INTO casspeed_user_id_map(old_id,new_id) SELECT id::text,id::text::bigint FROM users`); err != nil {
			return fmt.Errorf("preserve numeric user identifiers: %w", err)
		}
	} else {
		if _, err := tx.Exec(`INSERT INTO casspeed_user_id_map(old_id,new_id) SELECT id::text,row_number() OVER (ORDER BY id::text)::bigint FROM users`); err != nil {
			return fmt.Errorf("assign integer user identifiers: %w", err)
		}
	}
	for _, reference := range postgresUserIDReferences {
		tablePresent, err := postgresTableExists(tx, postgresRemoteTableName(reference.table))
		if err != nil {
			return err
		}
		if !tablePresent {
			continue
		}
		columnPresent, err := postgresColumnExists(tx, reference.table, reference.column)
		if err != nil || !columnPresent {
			if err != nil {
				return err
			}
			continue
		}
		ownerPresent := false
		if reference.ownerColumn != "" {
			ownerPresent, err = postgresColumnExists(tx, reference.table, reference.ownerColumn)
			if err != nil {
				return err
			}
		}
		predicate := ""
		if ownerPresent {
			predicate = ` WHERE ` + reference.ownerColumn + `='user'`
		}
		orphanQuery := `SELECT COUNT(*) FROM ` + reference.table + ` r WHERE r.` + reference.column + ` IS NOT NULL AND NOT EXISTS(SELECT 1 FROM casspeed_user_id_map m WHERE m.old_id=r.` + reference.column + `::text)`
		if ownerPresent {
			orphanQuery += ` AND r.` + reference.ownerColumn + `='user'`
		}
		var orphaned int64
		if err := tx.QueryRow(orphanQuery).Scan(&orphaned); err != nil {
			return fmt.Errorf("check user references in %s.%s: %w", reference.table, reference.column, err)
		}
		if orphaned != 0 {
			return fmt.Errorf("%d rows in %s.%s reference unknown legacy user IDs; preserving data and aborting migration", orphaned, reference.table, reference.column)
		}
		query := `UPDATE ` + reference.table + ` SET ` + reference.column + `=(SELECT new_id FROM casspeed_user_id_map WHERE old_id=` + reference.table + `.` + reference.column + `::text)` + predicate
		if _, err := tx.Exec(query); err != nil {
			return fmt.Errorf("map legacy user IDs in %s.%s: %w", reference.table, reference.column, err)
		}
		if reference.keepText {
			continue
		}
		kind, err := postgresColumnType(tx, reference.table, reference.column)
		if err != nil {
			return err
		}
		if kind == "text" || kind == "character varying" {
			if _, err := tx.Exec(`ALTER TABLE ` + reference.table + ` ALTER COLUMN ` + reference.column + ` TYPE BIGINT USING ` + reference.column + `::bigint`); err != nil {
				return fmt.Errorf("convert user reference %s.%s to integer: %w", reference.table, reference.column, err)
			}
		}
	}
	if _, err := tx.Exec(`UPDATE users SET id=(SELECT new_id FROM casspeed_user_id_map WHERE old_id=users.id::text)`); err != nil {
		return fmt.Errorf("replace legacy user identifiers: %w", err)
	}
	if _, err := tx.Exec(`ALTER TABLE users ALTER COLUMN id TYPE BIGINT USING id::bigint`); err != nil {
		return fmt.Errorf("convert users.id to BIGINT: %w", err)
	}
	if err := ensurePostgresUserIDSequence(tx); err != nil {
		return err
	}
	for _, key := range keys {
		if _, err := tx.Exec(`ALTER TABLE ` + quotePostgresIdentifier(key.schema) + `.` + quotePostgresIdentifier(key.table) + ` ADD CONSTRAINT ` + quotePostgresIdentifier(key.name) + ` ` + key.def); err != nil {
			return fmt.Errorf("restore user ID foreign key %s.%s: %w", key.table, key.name, err)
		}
	}
	return nil
}

func ensurePostgresUserIDSequence(tx sqlTransaction) error {
	return ensurePostgresIdentitySequence(tx, "users")
}

func migratePostgresIdentitySequences(tx sqlTransaction) error {
	for _, table := range []string{"server_roles", "users", "user_login_failures", "user_activity", "user_preferences", "admins", "invites", "tokens"} {
		present, err := postgresTableExists(tx, postgresRemoteTableName(table))
		if err != nil {
			return err
		}
		if !present {
			continue
		}
		if err := ensurePostgresIdentitySequence(tx, table); err != nil {
			return err
		}
	}
	return nil
}

func ensurePostgresIdentitySequence(tx sqlTransaction, table string) error {
	present, err := postgresColumnExists(tx, table, "id")
	if err != nil || !present {
		return err
	}
	var sequence sql.NullString
	if err := tx.QueryRow(`SELECT pg_get_serial_sequence(?, 'id')`, postgresRemoteTableName(table)).Scan(&sequence); err != nil {
		return fmt.Errorf("inspect %s ID sequence: %w", table, err)
	}
	if sequence.Valid {
		return nil
	}
	dataType, err := postgresColumnType(tx, table, "id")
	if err != nil {
		return err
	}
	if dataType != "smallint" && dataType != "integer" && dataType != "bigint" {
		return fmt.Errorf("cannot add an integer identity to %s.id of type %s", table, dataType)
	}
	if _, err := tx.Exec(`ALTER TABLE ` + table + ` ALTER COLUMN id ADD GENERATED BY DEFAULT AS IDENTITY`); err != nil {
		return fmt.Errorf("add %s ID sequence: %w", table, err)
	}
	return nil
}

type postgresUserIDReference struct {
	table       string
	column      string
	ownerColumn string
	keepText    bool
}

var postgresUserIDReferences = []postgresUserIDReference{
	{"user_audit_subjects", "user_id", "", false}, {"user_login_failures", "user_id", "", false},
	{"user_activity", "user_id", "", false}, {"user_api_daily_activity", "user_id", "", false},
	{"api_login_fingerprints", "user_id", "", true},
	{"user_account_lockouts", "user_id", "", false}, {"devices", "user_id", "", false},
	{"speed_tests", "user_id", "", false}, {"sessions", "user_id", "", false},
	{"totp_secrets", "user_id", "user_type", false}, {"user_preferences", "user_id", "", false},
	{"user_consents", "user_id", "", false}, {"user_notifications", "user_id", "", false},
	{"user_data_requests", "user_id", "", false}, {"breach_notifications", "user_id", "", false},
	{"user_reauthentication_proofs", "user_id", "", false}, {"reauth_proofs", "user_id", "", false}, {"email_verifications", "user_id", "user_type", false},
	{"user_activation_tokens", "user_id", "", false},
	{"passkeys", "user_id", "user_type", false}, {"webauthn_challenges", "user_id", "user_type", false},
	{"partial_sessions", "user_id", "user_type", true}, {"passkey_recovery_codes", "owner_id", "owner_type", false}, {"recovery_keys", "user_id", "user_type", false}, {"recovery_acknowledgements", "user_id", "user_type", false},
	{"tokens", "owner_id", "owner_type", false}, {"api_tokens", "user_id", "", false},
}

func quotePostgresIdentifier(identifier string) string {
	return `"` + strings.ReplaceAll(identifier, `"`, `""`) + `"`
}

func migratePostgresSessionTokenHashes(tx sqlTransaction) error {
	if ok, err := postgresTableExists(tx, postgresRemoteTableName("sessions")); err != nil || !ok {
		return err
	}
	if ok, err := postgresColumnExists(tx, "sessions", "id"); err != nil || !ok {
		return err
	}
	rows, err := tx.Query(`SELECT id FROM sessions`)
	if err != nil {
		return fmt.Errorf("read raw session identifiers: %w", err)
	}
	type sessionID struct{ old, hash, temporary string }
	var values []sessionID
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return errorsJoin(err, rows.Close())
		}
		if !postgresSessionIDNeedsHash(id) {
			continue
		}
		hash := sha256.Sum256([]byte(id))
		values = append(values, sessionID{id, hex.EncodeToString(hash[:]), "__casspeed_session_migration__" + hex.EncodeToString(hash[:])})
	}
	if err := rows.Err(); err != nil {
		return errorsJoin(err, rows.Close())
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, value := range values {
		var exists bool
		if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM sessions WHERE id=?)`, value.hash).Scan(&exists); err != nil {
			return err
		}
		if exists {
			return fmt.Errorf("session-token migration hash collision; refusing to overwrite session %s", value.hash)
		}
		if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM sessions WHERE id=?)`, value.temporary).Scan(&exists); err != nil {
			return err
		}
		if exists {
			return fmt.Errorf("temporary session-token migration identifier collision; preserving existing session")
		}
		if _, err := tx.Exec(`UPDATE sessions SET id=? WHERE id=?`, value.temporary, value.old); err != nil {
			return fmt.Errorf("stage session-token hash: %w", err)
		}
	}
	for _, value := range values {
		if _, err := tx.Exec(`UPDATE sessions SET id=? WHERE id=?`, value.hash, value.temporary); err != nil {
			return fmt.Errorf("hash session token: %w", err)
		}
	}
	return nil
}

func postgresSessionIDNeedsHash(id string) bool {
	if len(id) != sha256.Size*2 {
		return true
	}
	_, err := hex.DecodeString(id)
	return err != nil
}

func postgresLegacyTokenHash(raw string) (string, string, error) {
	if raw == "" {
		return "", "", fmt.Errorf("legacy token is empty")
	}
	digest := sha256.Sum256([]byte(raw))
	prefix := raw
	if len(prefix) > 8 {
		prefix = prefix[:8]
	}
	return hex.EncodeToString(digest[:]), prefix, nil
}

func migratePostgresEmailVerifications(tx sqlTransaction) error {
	if ok, err := postgresTableExists(tx, postgresRemoteTableName("email_verifications")); err != nil || !ok {
		return err
	}
	for _, column := range []struct{ name, definition string }{
		{"user_type", `TEXT NOT NULL DEFAULT 'user'`}, {"purpose", `TEXT NOT NULL DEFAULT 'registration'`},
		{"email", `TEXT`}, {"pending_email", `TEXT`},
	} {
		if err := postgresAddColumn(tx, "email_verifications", column.name, column.definition); err != nil {
			return err
		}
	}
	if ok, _ := postgresColumnExists(tx, "email_verifications", "email"); ok {
		if pending, _ := postgresColumnExists(tx, "email_verifications", "pending_email"); pending {
			if _, err := tx.Exec(`UPDATE email_verifications SET email=COALESCE(email,pending_email)`); err != nil {
				return fmt.Errorf("preserve legacy verified email values: %w", err)
			}
		}
	}
	rows, err := tx.Query(`SELECT con.conname FROM pg_constraint con WHERE con.contype='f' AND con.conrelid=to_regclass(?) AND con.confrelid=to_regclass(?)`, postgresRemoteTableName("email_verifications"), postgresRemoteTableName("users"))
	if err != nil {
		return fmt.Errorf("inspect email-verification foreign keys: %w", err)
	}
	var constraints []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return errorsJoin(err, rows.Close())
		}
		constraints = append(constraints, name)
	}
	if err := rows.Err(); err != nil {
		return errorsJoin(err, rows.Close())
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, constraint := range constraints {
		if _, err := tx.Exec(`ALTER TABLE email_verifications DROP CONSTRAINT ` + quotePostgresIdentifier(constraint)); err != nil {
			return fmt.Errorf("remove legacy user-only email-verification foreign key: %w", err)
		}
	}
	return nil
}

func migratePostgresUserDataRequests(tx sqlTransaction) error {
	if ok, err := postgresTableExists(tx, postgresRemoteTableName("user_data_requests")); err != nil || !ok {
		return err
	}
	for _, column := range []struct{ name, definition string }{
		{"subject_id", `TEXT NOT NULL DEFAULT ''`}, {"kind", `TEXT NOT NULL DEFAULT 'export'`},
		{"status", `TEXT NOT NULL DEFAULT 'queued'`}, {"error_code", `TEXT NOT NULL DEFAULT ''`},
		{"created_at", `TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP`}, {"due_at", `TIMESTAMPTZ`},
		{"updated_at", `TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP`}, {"file_size", `BIGINT NOT NULL DEFAULT 0`},
		{"expires_at", `TIMESTAMPTZ`},
		{"claimed_at", `TIMESTAMPTZ`}, {"claimed_by", `TEXT NOT NULL DEFAULT ''`},
		{"attempts", `INTEGER NOT NULL DEFAULT 0`},
	} {
		if err := postgresAddColumn(tx, "user_data_requests", column.name, column.definition); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`ALTER TABLE user_data_requests ALTER COLUMN user_id DROP NOT NULL`); err != nil {
		if ok, _ := postgresColumnExists(tx, "user_data_requests", "user_id"); ok {
			return fmt.Errorf("allow subject-based PostgreSQL data requests: %w", err)
		}
	}
	var invalid int64
	if err := tx.QueryRow(`SELECT COUNT(*) FROM user_data_requests WHERE kind NOT IN ('export','deletion') OR status NOT IN ('queued','processing','ready','failed','completed','cancelled','expired')`).Scan(&invalid); err != nil {
		return err
	}
	if invalid != 0 {
		return fmt.Errorf("%d legacy user-data requests have unsupported kind or status values", invalid)
	}
	checks, err := tx.Query(`SELECT conname,pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid=to_regclass(?) AND contype='c'`, postgresRemoteTableName("user_data_requests"))
	if err != nil {
		return fmt.Errorf("inspect user-data request check constraints: %w", err)
	}
	var checkNames []string
	canonicalCheckPresent := false
	for checks.Next() {
		var name string
		var definition string
		if err := checks.Scan(&name, &definition); err != nil {
			return errorsJoin(err, checks.Close())
		}
		if name == "usr_user_data_requests_kind_status_check" && strings.Contains(definition, "cancelled") && strings.Contains(definition, "deletion") {
			canonicalCheckPresent = true
		}
		checkNames = append(checkNames, name)
	}
	if err := checks.Err(); err != nil {
		return errorsJoin(err, checks.Close())
	}
	if err := checks.Close(); err != nil {
		return err
	}
	if !canonicalCheckPresent {
		for _, name := range checkNames {
			if _, err := tx.Exec(`ALTER TABLE user_data_requests DROP CONSTRAINT ` + quotePostgresIdentifier(name)); err != nil {
				return fmt.Errorf("widen user-data request constraint %s: %w", name, err)
			}
		}
		if _, err := tx.Exec(`ALTER TABLE user_data_requests ADD CONSTRAINT usr_user_data_requests_kind_status_check CHECK (kind IN ('export','deletion') AND status IN ('queued','processing','ready','failed','completed','cancelled','expired'))`); err != nil {
			return fmt.Errorf("apply canonical user-data request constraints: %w", err)
		}
	}
	if subjects, err := postgresTableExists(tx, postgresRemoteTableName("user_audit_subjects")); err != nil {
		return err
	} else if subjects {
		rows, err := tx.Query(`SELECT u.id FROM users u WHERE NOT EXISTS (SELECT 1 FROM user_audit_subjects s WHERE s.user_id=u.id AND s.subject_id<>'')`)
		if err != nil {
			return fmt.Errorf("find users without audit subject identifiers: %w", err)
		}
		var userIDs []int64
		for rows.Next() {
			var id int64
			if err := rows.Scan(&id); err != nil {
				return errorsJoin(err, rows.Close())
			}
			userIDs = append(userIDs, id)
		}
		if err := rows.Err(); err != nil {
			return errorsJoin(err, rows.Close())
		}
		if err := rows.Close(); err != nil {
			return err
		}
		for _, userID := range userIDs {
			var subject [32]byte
			if _, err := io.ReadFull(rand.Reader, subject[:]); err != nil {
				return fmt.Errorf("generate user audit subject ID: %w", err)
			}
			if _, err := tx.Exec(`INSERT INTO user_audit_subjects(user_id,subject_id) VALUES(?,?) ON CONFLICT(user_id) DO UPDATE SET subject_id=EXCLUDED.subject_id`, userID, hex.EncodeToString(subject[:])); err != nil {
				return fmt.Errorf("create user audit subject ID: %w", err)
			}
		}
		requestRows, err := tx.Query(`SELECT id FROM user_data_requests WHERE user_id IS NULL AND subject_id=''`)
		if err != nil {
			return fmt.Errorf("find detached user-data requests without subject IDs: %w", err)
		}
		var requestIDs []string
		for requestRows.Next() {
			var id string
			if err := requestRows.Scan(&id); err != nil {
				return errorsJoin(err, requestRows.Close())
			}
			requestIDs = append(requestIDs, id)
		}
		if err := requestRows.Err(); err != nil {
			return errorsJoin(err, requestRows.Close())
		}
		if err := requestRows.Close(); err != nil {
			return err
		}
		for _, requestID := range requestIDs {
			var subject [32]byte
			if _, err := io.ReadFull(rand.Reader, subject[:]); err != nil {
				return fmt.Errorf("generate detached request subject ID: %w", err)
			}
			if _, err := tx.Exec(`UPDATE user_data_requests SET subject_id=? WHERE id=? AND subject_id=''`, hex.EncodeToString(subject[:]), requestID); err != nil {
				return fmt.Errorf("assign detached request subject ID: %w", err)
			}
		}
		if _, err := tx.Exec(`UPDATE user_data_requests SET subject_id=s.subject_id FROM user_audit_subjects s WHERE user_data_requests.user_id=s.user_id AND user_data_requests.subject_id=''`); err != nil {
			return fmt.Errorf("backfill user-data request subject identifiers: %w", err)
		}
	}
	return nil
}

func migratePostgresUserPreferences(tx sqlTransaction) error {
	if ok, err := postgresTableExists(tx, postgresRemoteTableName("user_preferences")); err != nil || !ok {
		return err
	}
	columns := []postgresColumnMigration{
		{"user_preferences", "show_email", `INTEGER NOT NULL DEFAULT 0`}, {"user_preferences", "show_activity", `INTEGER NOT NULL DEFAULT 1`},
		{"user_preferences", "show_orgs", `INTEGER NOT NULL DEFAULT 1`}, {"user_preferences", "searchable", `INTEGER NOT NULL DEFAULT 1`},
		{"user_preferences", "notification_webui_json", `JSONB NOT NULL DEFAULT '{"api_token_created":true,"api_token_revoked":true,"profile_updated":true}'`},
		{"user_preferences", "notification_email_json", `JSONB NOT NULL DEFAULT '{"password_changed":true,"two_factor_changed":true,"login_alert":true}'`},
		{"user_preferences", "email_security", `INTEGER NOT NULL DEFAULT 1`}, {"user_preferences", "email_session", `INTEGER NOT NULL DEFAULT 1`},
		{"user_preferences", "email_mentions", `INTEGER NOT NULL DEFAULT 1`}, {"user_preferences", "email_updates", `INTEGER NOT NULL DEFAULT 1`},
		{"user_preferences", "email_newsletter", `INTEGER NOT NULL DEFAULT 0`}, {"user_preferences", "email_digest", `TEXT NOT NULL DEFAULT 'weekly'`},
		{"user_preferences", "push_enabled", `INTEGER NOT NULL DEFAULT 0`}, {"user_preferences", "push_mentions", `INTEGER NOT NULL DEFAULT 1`},
		{"user_preferences", "theme", `TEXT NOT NULL DEFAULT 'dark'`}, {"user_preferences", "font_size", `TEXT NOT NULL DEFAULT 'medium'`},
		{"user_preferences", "reduce_motion", `INTEGER NOT NULL DEFAULT 0`}, {"user_preferences", "date_format", `TEXT NOT NULL DEFAULT 'auto'`},
		{"user_preferences", "time_format", `TEXT NOT NULL DEFAULT 'auto'`}, {"user_preferences", "created_at", `BIGINT NOT NULL DEFAULT 0`},
		{"user_preferences", "updated_at", `BIGINT NOT NULL DEFAULT 0`},
	}
	for _, column := range columns {
		if err := postgresAddColumn(tx, column.table, column.name, column.definition); err != nil {
			return err
		}
	}
	for _, column := range []postgresColumnMigration{
		{"users", "display_name", `TEXT`}, {"users", "bio", `TEXT`}, {"users", "location", `TEXT`},
		{"users", "website", `TEXT`}, {"users", "avatar_url", `TEXT`},
		{"users", "avatar_type", `TEXT NOT NULL DEFAULT 'gravatar'`}, {"users", "email_verified", `INTEGER NOT NULL DEFAULT 1`},
		{"users", "notification_email", `TEXT`}, {"users", "notification_email_verified", `INTEGER NOT NULL DEFAULT 1`},
		{"users", "timezone", `TEXT`}, {"users", "language", `TEXT NOT NULL DEFAULT 'en'`},
		{"users", "visibility", `TEXT NOT NULL DEFAULT 'public'`}, {"users", "org_visibility", `INTEGER NOT NULL DEFAULT 1`},
		{"users", "role", `TEXT NOT NULL DEFAULT 'user'`}, {"users", "approved", `INTEGER NOT NULL DEFAULT 1`},
		{"users", "disabled", `INTEGER NOT NULL DEFAULT 0`}, {"users", "updated_at", `TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP`},
		{"users", "last_login", `TIMESTAMPTZ`},
	} {
		if err := postgresAddColumn(tx, column.table, column.name, column.definition); err != nil {
			return err
		}
	}
	avatarType, err := postgresColumnExists(tx, "users", "avatar_type")
	if err != nil {
		return err
	}
	if !avatarType {
		if err := postgresAddColumn(tx, "users", "avatar_type", `TEXT NOT NULL DEFAULT 'gravatar'`); err != nil {
			return err
		}
	}
	avatarURL, err := postgresColumnExists(tx, "users", "avatar_url")
	if err != nil {
		return err
	}
	if avatarType && avatarURL {
		if _, err := tx.Exec(`UPDATE users SET avatar_type='upload' WHERE avatar_url LIKE '/uploads/avatars/%' AND avatar_type='gravatar'`); err != nil {
			return fmt.Errorf("migrate uploaded user avatars: %w", err)
		}
		if _, err := tx.Exec(`UPDATE users SET avatar_type=CASE WHEN avatar_url LIKE '/uploads/avatars/%' THEN 'upload' ELSE 'gravatar' END,avatar_url=CASE WHEN avatar_url LIKE '/uploads/avatars/%' THEN avatar_url ELSE '' END WHERE avatar_type='url'`); err != nil {
			return fmt.Errorf("normalize legacy user avatar settings: %w", err)
		}
	}
	updatedAt, err := postgresColumnExists(tx, "users", "updated_at")
	if err != nil {
		return err
	}
	if updatedAt {
		if _, err := tx.Exec(`UPDATE users SET updated_at=CURRENT_TIMESTAMP WHERE updated_at IS NULL`); err != nil {
			return err
		}
	}
	return nil
}

func migratePostgresExternalIdentity(tx sqlTransaction) error {
	for _, table := range []string{"users", "admins"} {
		if ok, err := postgresTableExists(tx, postgresRemoteTableName(table)); err != nil || !ok {
			if err != nil {
				return err
			}
			continue
		}
		for _, column := range []postgresColumnMigration{
			{table, "source", `TEXT NOT NULL DEFAULT 'local'`}, {table, "external_id", `TEXT`},
			{table, "saml_name_id", `TEXT`}, {table, "saml_session_index", `TEXT`},
			{table, "groups", `JSONB NOT NULL DEFAULT '[]'`}, {table, "last_sync", `TIMESTAMPTZ`},
		} {
			if err := postgresAddColumn(tx, column.table, column.name, column.definition); err != nil {
				return err
			}
		}
	}
	return nil
}

func migratePostgresPasskeysAndSecrets(tx sqlTransaction) error {
	for _, migration := range []struct{ table, column, definition string }{
		{"passkeys", "active", `INTEGER NOT NULL DEFAULT 1`},
		{"passkeys", "state", `TEXT NOT NULL DEFAULT 'active'`}, {"passkeys", "pending_expires_at", `BIGINT`},
		{"app_secrets", "version", `INTEGER NOT NULL DEFAULT 1`},
	} {
		if ok, err := postgresTableExists(tx, postgresRemoteTableName(migration.table)); err != nil || !ok {
			if err != nil {
				return err
			}
			continue
		}
		if err := postgresAddColumn(tx, migration.table, migration.column, migration.definition); err != nil {
			return err
		}
	}
	if passkeysExist, err := postgresTableExists(tx, postgresRemoteTableName("passkeys")); err != nil {
		return err
	} else if passkeysExist {
		if _, err := tx.Exec(`UPDATE passkeys SET state=CASE WHEN active=1 THEN 'active' ELSE 'pending_ack' END, pending_expires_at=CASE WHEN active=1 THEN NULL ELSE COALESCE(pending_expires_at,EXTRACT(EPOCH FROM created_at)::BIGINT+900) END`); err != nil {
			return fmt.Errorf("migrate PostgreSQL passkey enrollment state: %w", err)
		}
	}
	for _, legacy := range []struct {
		table, kind string
	}{{"user_totp_secrets", "user"}, {"admin_totp_secrets", "admin"}} {
		present, err := postgresTableExists(tx, postgresRemoteTableName(legacy.table))
		if err != nil {
			return err
		}
		if !present {
			continue
		}
		if err := postgresAddColumn(tx, legacy.table, "acknowledgement_id", `TEXT NOT NULL DEFAULT ''`); err != nil {
			return err
		}
		query := `INSERT INTO totp_secrets(user_type,user_id,secret,state,pending_expires_at,created_at,updated_at)
			SELECT '` + legacy.kind + `',` + legacy.table + `.user_id,encrypted_secret,
			CASE WHEN enabled=1 THEN 'active' WHEN acknowledgement_id<>'' THEN 'pending_ack' ELSE 'pending_setup' END,
			CASE WHEN enabled=1 THEN NULL ELSE EXTRACT(EPOCH FROM updated_at)::BIGINT+900 END,
			EXTRACT(EPOCH FROM created_at)::BIGINT,EXTRACT(EPOCH FROM updated_at)::BIGINT
			FROM ` + legacy.table + ` ON CONFLICT(user_type,user_id) DO NOTHING`
		if _, err := tx.Exec(query); err != nil {
			return fmt.Errorf("migrate PostgreSQL TOTP table %s: %w", legacy.table, err)
		}
		hasLegacyHashes, err := postgresColumnExists(tx, legacy.table, "recovery_code_hashes")
		if err != nil {
			return err
		}
		if hasLegacyHashes {
			if _, err := tx.Exec(`INSERT INTO recovery_keys(user_type,user_id,set_id,key_hash,state)
				SELECT '` + legacy.kind + `',user_id,'legacy-totp-` + legacy.kind + `-'||user_id::TEXT,jsonb_array_elements_text(recovery_code_hashes::jsonb),CASE WHEN enabled=1 THEN 'active' ELSE 'pending_ack' END FROM ` + legacy.table + ` ON CONFLICT(key_hash) DO NOTHING`); err != nil {
				return fmt.Errorf("migrate PostgreSQL legacy TOTP recovery keys from %s: %w", legacy.table, err)
			}
			if _, err := tx.Exec(`INSERT INTO recovery_acknowledgements(id_hash,user_type,user_id,credential_kind,credential_id,set_id,expires_at)
				SELECT ` + legacy.table + `.acknowledgement_id,'` + legacy.kind + `',` + legacy.table + `.user_id,'totp',t.id::TEXT,'legacy-totp-` + legacy.kind + `-'||` + legacy.table + `.user_id::TEXT,EXTRACT(EPOCH FROM ` + legacy.table + `.updated_at)::BIGINT+900 FROM ` + legacy.table + ` JOIN totp_secrets t ON t.user_type='` + legacy.kind + `' AND t.user_id=` + legacy.table + `.user_id WHERE ` + legacy.table + `.acknowledgement_id<>'' AND ` + legacy.table + `.enabled=0 AND ` + legacy.table + `.recovery_code_hashes::jsonb<>'[]'::jsonb ON CONFLICT(id_hash) DO NOTHING`); err != nil {
				return fmt.Errorf("migrate PostgreSQL legacy TOTP acknowledgment from %s: %w", legacy.table, err)
			}
		}
		if _, err := tx.Exec(`DROP TABLE ` + legacy.table); err != nil {
			return fmt.Errorf("remove PostgreSQL TOTP table %s: %w", legacy.table, err)
		}
	}
	secretColumn, err := postgresColumnExists(tx, "users", "totp_secret")
	if err != nil {
		return err
	}
	enabledColumn, err := postgresColumnExists(tx, "users", "totp_enabled")
	if err != nil {
		return err
	}
	if secretColumn && enabledColumn {
		if _, err := tx.Exec(`INSERT INTO totp_secrets(user_type,user_id,secret,state) SELECT 'user',id,totp_secret,CASE WHEN totp_enabled=1 THEN 'active' ELSE 'pending_setup' END FROM users WHERE totp_secret<>'' ON CONFLICT(user_type,user_id) DO NOTHING`); err != nil {
			return fmt.Errorf("migrate PostgreSQL users TOTP columns: %w", err)
		}
		if _, err := tx.Exec(`ALTER TABLE users DROP COLUMN IF EXISTS totp_secret, DROP COLUMN IF EXISTS totp_enabled`); err != nil {
			return fmt.Errorf("remove PostgreSQL users TOTP columns: %w", err)
		}
	}
	legacyHashes, err := postgresColumnExists(tx, "totp_secrets", "recovery_code_hashes")
	if err != nil {
		return err
	}
	if legacyHashes {
		if _, err := tx.Exec(`INSERT INTO recovery_keys(user_type,user_id,set_id,key_hash,state) SELECT t.user_type,t.user_id,'legacy-totp-'||t.user_type||'-'||t.user_id::TEXT,jsonb_array_elements_text(t.recovery_code_hashes::jsonb),CASE WHEN t.state='active' THEN 'active' ELSE 'pending_ack' END FROM totp_secrets t WHERE t.recovery_code_hashes IS NOT NULL AND t.recovery_code_hashes::TEXT<>'[]' ON CONFLICT(key_hash) DO NOTHING`); err != nil {
			return fmt.Errorf("migrate PostgreSQL TOTP recovery hashes: %w", err)
		}
		ackColumn, err := postgresColumnExists(tx, "totp_secrets", "acknowledgement_id")
		if err != nil {
			return err
		}
		if ackColumn {
			if _, err := tx.Exec(`INSERT INTO recovery_acknowledgements(id_hash,user_type,user_id,credential_kind,credential_id,set_id,expires_at) SELECT t.acknowledgement_id,t.user_type,t.user_id,'totp',t.id::TEXT,'legacy-totp-'||t.user_type||'-'||t.user_id::TEXT,COALESCE(t.pending_expires_at,EXTRACT(EPOCH FROM CURRENT_TIMESTAMP)::BIGINT+900) FROM totp_secrets t WHERE t.acknowledgement_id<>'' ON CONFLICT(id_hash) DO NOTHING`); err != nil {
				return fmt.Errorf("migrate PostgreSQL TOTP acknowledgments: %w", err)
			}
		}
		for _, column := range []string{"backup_codes", "acknowledgement_id", "recovery_code_hashes"} {
			if exists, err := postgresColumnExists(tx, "totp_secrets", column); err != nil {
				return err
			} else if exists {
				if _, err := tx.Exec(`ALTER TABLE totp_secrets DROP COLUMN ` + column); err != nil {
					return fmt.Errorf("remove PostgreSQL legacy TOTP column %s: %w", column, err)
				}
			}
		}
	}
	legacyPasskeyCodes, err := postgresTableExists(tx, postgresRemoteTableName("passkey_recovery_codes"))
	if err != nil {
		return err
	}
	if legacyPasskeyCodes {
		legacyPasskeyAck, err := postgresColumnExists(tx, "passkeys", "acknowledgement_hash")
		if err != nil {
			return err
		}
		pendingState := `p.state='pending_ack'`
		if legacyPasskeyAck {
			pendingState = `p.state='pending_ack' AND p.acknowledgement_hash<>''`
		}
		if _, err := tx.Exec(`INSERT INTO recovery_keys(user_type,user_id,set_id,key_hash,state)
			SELECT owner_type,owner_id,'legacy-passkey-'||owner_type||'-'||owner_id::TEXT,code_hash,CASE WHEN EXISTS(SELECT 1 FROM passkeys p WHERE p.user_type=passkey_recovery_codes.owner_type AND p.user_id=passkey_recovery_codes.owner_id AND ` + pendingState + `) THEN 'pending_ack' ELSE 'active' END FROM passkey_recovery_codes ON CONFLICT(key_hash) DO NOTHING`); err != nil {
			return fmt.Errorf("migrate PostgreSQL passkey recovery hashes: %w", err)
		}
		if _, err := tx.Exec(`DROP TABLE passkey_recovery_codes`); err != nil {
			return fmt.Errorf("remove PostgreSQL legacy passkey recovery table: %w", err)
		}
	}
	legacyPasskeyAck, err := postgresColumnExists(tx, "passkeys", "acknowledgement_hash")
	if err != nil {
		return err
	}
	if legacyPasskeyAck {
		if legacyPasskeyCodes {
			if _, err := tx.Exec(`INSERT INTO recovery_acknowledgements(id_hash,user_type,user_id,credential_kind,credential_id,set_id,expires_at) SELECT p.acknowledgement_hash,p.user_type,p.user_id,'passkey',p.id,'legacy-passkey-'||p.user_type||'-'||p.user_id::TEXT,COALESCE(p.pending_expires_at,EXTRACT(EPOCH FROM CURRENT_TIMESTAMP)::BIGINT+900) FROM passkeys p WHERE p.acknowledgement_hash<>'' AND p.state='pending_ack' ON CONFLICT(id_hash) DO NOTHING`); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(`ALTER TABLE passkeys DROP COLUMN acknowledgement_hash`); err != nil {
			return fmt.Errorf("remove PostgreSQL legacy passkey acknowledgment column: %w", err)
		}
	}
	legacyReauth, err := postgresTableExists(tx, postgresRemoteTableName("user_reauthentication_proofs"))
	if err != nil {
		return err
	}
	if legacyReauth {
		if _, err := tx.Exec(`INSERT INTO reauth_proofs(id,user_id,fingerprint,expires_at,created_at) SELECT id,user_id,fingerprint,expires_at,created_at FROM user_reauthentication_proofs ON CONFLICT(id) DO NOTHING`); err != nil {
			return fmt.Errorf("migrate PostgreSQL reauthentication proofs: %w", err)
		}
		if _, err := tx.Exec(`DROP TABLE user_reauthentication_proofs`); err != nil {
			return fmt.Errorf("remove PostgreSQL reauthentication proofs: %w", err)
		}
	}
	return nil
}

func migratePostgresLegacyTokens(tx sqlTransaction) error {
	tokenTablePresent, err := postgresTableExists(tx, postgresRemoteTableName("tokens"))
	if err != nil || !tokenTablePresent {
		return err
	}
	for _, table := range []struct{ name, remoteName, ownerType, ownerID string }{{"api_tokens", postgresRemoteTableName("api_tokens"), "user", "user_id"}, {"usr_admin_api_tokens", "usr_admin_api_tokens", "admin", "admin_id"}} {
		present, err := postgresTableExists(tx, table.remoteName)
		if err != nil || !present {
			if err != nil {
				return err
			}
			continue
		}
		if err := migratePostgresLegacyTokenTable(tx, table.name, table.ownerType, table.ownerID); err != nil {
			return err
		}
	}
	adminHash, err := postgresColumnExists(tx, "admins", "api_token_hash")
	if err != nil {
		return err
	}
	if adminHash {
		createdAtType, err := postgresColumnType(tx, "admins", "created_at")
		if err != nil {
			return err
		}
		createdAtExpr := "COALESCE(created_at,CURRENT_TIMESTAMP)"
		if createdAtType == "integer" || createdAtType == "bigint" || createdAtType == "numeric" {
			createdAtExpr = "COALESCE(to_timestamp(created_at::double precision),CURRENT_TIMESTAMP)"
		}
		query := `INSERT INTO tokens(owner_type,owner_id,name,token_hash,token_prefix,scope,created_at) SELECT 'admin',id,'default',api_token_hash,'adm_legacy','global',` + createdAtExpr + ` FROM admins WHERE api_token_hash IS NOT NULL AND api_token_hash<>'' ON CONFLICT(token_hash) DO NOTHING`
		if _, err := tx.Exec(query); err != nil {
			return fmt.Errorf("migrate legacy administrator API tokens: %w", err)
		}
	}
	return nil
}

func migratePostgresLegacyTokenTable(tx sqlTransaction, table, ownerType, ownerID string) error {
	columns := make(map[string]bool)
	rows, err := tx.Query(`SELECT column_name FROM information_schema.columns WHERE table_schema=current_schema() AND table_name=?`, postgresRemoteTableName(table))
	if err != nil {
		return err
	}
	for rows.Next() {
		var column string
		if err := rows.Scan(&column); err != nil {
			return errorsJoin(err, rows.Close())
		}
		columns[column] = true
	}
	if err := rows.Err(); err != nil {
		return errorsJoin(err, rows.Close())
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if !columns[ownerID] || (!columns["token_hash"] && !columns["token"]) {
		return fmt.Errorf("legacy token table %s has no owner or token material; refusing to discard it", table)
	}
	if columns["token_hash"] {
		if !columns["token_prefix"] {
			if err := postgresAddColumn(tx, table, "token_prefix", `TEXT NOT NULL DEFAULT ''`); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(`UPDATE ` + table + ` SET token_prefix=left(token_hash,8) WHERE token_prefix=''`); err != nil {
			return fmt.Errorf("derive display prefixes for legacy hashed tokens in %s: %w", table, err)
		}
		nameExpr, scopeExpr, expiryExpr, lastUsedExpr, createdExpr := `'default'`, `'global'`, `NULL`, `NULL`, `CURRENT_TIMESTAMP`
		if columns["name"] {
			nameExpr = `COALESCE(NULLIF(legacy.name,''),'default')`
		}
		if columns["scope"] {
			scopeExpr = `COALESCE(NULLIF(legacy.scope,''),'global')`
		}
		if columns["expires_at"] {
			expiryExpr = `legacy.expires_at`
		}
		if columns["last_used"] {
			lastUsedExpr = `legacy.last_used`
		} else if columns["last_used_at"] {
			lastUsedExpr = `legacy.last_used_at`
		}
		if columns["created_at"] {
			createdExpr = `COALESCE(legacy.created_at,CURRENT_TIMESTAMP)`
		}
		query := `INSERT INTO tokens(owner_type,owner_id,name,token_hash,token_prefix,scope,expires_at,last_used_at,created_at) SELECT ?,CAST(legacy.` + ownerID + ` AS BIGINT),CASE WHEN EXISTS(SELECT 1 FROM tokens t WHERE t.owner_type=? AND t.owner_id=CAST(legacy.` + ownerID + ` AS BIGINT) AND t.name=` + nameExpr + `) THEN ` + nameExpr + ` || ' (legacy-' || left(legacy.token_hash,12) || ')' ELSE ` + nameExpr + ` END,legacy.token_hash,legacy.token_prefix,` + scopeExpr + `,` + expiryExpr + `,` + lastUsedExpr + `,` + createdExpr + ` FROM ` + table + ` legacy WHERE TRUE ORDER BY legacy.token_hash ON CONFLICT(token_hash) DO NOTHING`
		if _, err := tx.Exec(query, ownerType, ownerType); err != nil {
			return fmt.Errorf("copy legacy hashed tokens from %s: %w", table, err)
		}
		return nil
	}
	nameExpr, lastUsedExpr, createdExpr := `NULL`, `NULL`, `NULL`
	if columns["name"] {
		nameExpr = `name`
	}
	if columns["last_used"] {
		lastUsedExpr = `last_used`
	} else if columns["last_used_at"] {
		lastUsedExpr = `last_used_at`
	}
	if columns["created_at"] {
		createdExpr = `created_at`
	}
	rows, err = tx.Query(`SELECT ` + ownerID + `,token,` + nameExpr + `,` + lastUsedExpr + `,` + createdExpr + ` FROM ` + table)
	if err != nil {
		return fmt.Errorf("read raw tokens from %s: %w", table, err)
	}
	type rawToken struct {
		owner, token, name string
		lastUsed, created  any
	}
	var tokens []rawToken
	for rows.Next() {
		var token rawToken
		var owner, raw, name, lastUsed, created any
		if err := rows.Scan(&owner, &raw, &name, &lastUsed, &created); err != nil {
			return errorsJoin(err, rows.Close())
		}
		token.owner, token.token, token.name = fmt.Sprint(owner), fmt.Sprint(raw), fmt.Sprint(name)
		token.lastUsed, token.created = lastUsed, created
		tokens = append(tokens, token)
	}
	if err := rows.Err(); err != nil {
		return errorsJoin(err, rows.Close())
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, token := range tokens {
		if token.token == "<nil>" || token.token == "" {
			return fmt.Errorf("legacy token table %s contains an empty token", table)
		}
		hash, prefix, err := postgresLegacyTokenHash(token.token)
		if err != nil {
			return err
		}
		name := token.name
		if name == "" || name == "<nil>" {
			name = "default"
		}
		query := `INSERT INTO tokens(owner_type,owner_id,name,token_hash,token_prefix,scope,last_used_at,created_at) VALUES(?,CAST(? AS BIGINT),CASE WHEN EXISTS(SELECT 1 FROM tokens t WHERE t.owner_type=? AND t.owner_id=CAST(? AS BIGINT) AND t.name=?) THEN ? || ' (legacy-' || ? || ')' ELSE ? END,?,?,?,'global',?,COALESCE(?,CURRENT_TIMESTAMP)) ON CONFLICT(token_hash) DO NOTHING`
		if _, err := tx.Exec(query, ownerType, token.owner, ownerType, token.owner, name, name, hash[:12], name, hash, prefix, token.lastUsed, token.created); err != nil {
			return fmt.Errorf("hash and migrate raw token from %s: %w", table, err)
		}
	}
	return nil
}

func errorsJoin(first, second error) error {
	if second == nil {
		return first
	}
	return fmt.Errorf("%w; closing rows: %v", first, second)
}
