package store

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

func migrateRemoteHistoricalCredentials(database *instrumentedDB, dialect queryDialect) error {
	if err := migrateRemotePasskeyState(database, dialect); err != nil {
		return err
	}
	if present, err := remoteTableExists(database, dialect, "usr_user_reauthentication_proofs"); err != nil {
		return err
	} else if present {
		if dialectName(dialect) == "mssql" {
			_, err = database.Exec(`IF NOT EXISTS (SELECT 1 FROM usr_reauth_proofs d WHERE d.id=s.id) INSERT INTO usr_reauth_proofs(id,user_id,fingerprint,expires_at,created_at) SELECT s.id,s.user_id,s.fingerprint,s.expires_at,s.created_at FROM usr_user_reauthentication_proofs s`)
		} else {
			_, err = database.Exec(`INSERT IGNORE INTO usr_reauth_proofs(id,user_id,fingerprint,expires_at,created_at) SELECT id,user_id,fingerprint,expires_at,created_at FROM usr_user_reauthentication_proofs`)
		}
		if err != nil {
			return fmt.Errorf("copy legacy reauthentication proofs: %w", err)
		}
	}
	if err := migrateRemoteHistoricalDataContracts(database, dialect); err != nil {
		return err
	}
	return migrateRemoteUserActivations(database, dialect)
}

func migrateRemoteUserActivations(database *instrumentedDB, dialect queryDialect) error {
	legacyExists, err := remoteTableExists(database, dialect, "usr_user_activation_tokens")
	if err != nil || !legacyExists {
		return err
	}
	canonicalExists, err := remoteTableExists(database, dialect, "usr_user_activations")
	if err != nil {
		return err
	}
	if !canonicalExists {
		return fmt.Errorf("canonical user_activations table is missing")
	}
	var query string
	switch dialectName(dialect) {
	case "mssql":
		query = `INSERT INTO usr_user_activations(token_hash,user_id,created_at,expires_at) SELECT old.token_hash,old.user_id,old.created_at,old.expires_at FROM usr_user_activation_tokens old WHERE NOT EXISTS (SELECT 1 FROM usr_user_activations current WHERE current.token_hash=old.token_hash)`
	case "postgres":
		query = `INSERT INTO usr_user_activations(token_hash,user_id,created_at,expires_at) SELECT token_hash,user_id,created_at,expires_at FROM usr_user_activation_tokens ON CONFLICT (token_hash) DO NOTHING`
	default:
		query = `INSERT IGNORE INTO usr_user_activations(token_hash,user_id,created_at,expires_at) SELECT token_hash,user_id,created_at,expires_at FROM usr_user_activation_tokens`
	}
	if _, err := database.Exec(query); err != nil {
		return fmt.Errorf("copy legacy user activation tokens: %w", err)
	}
	return nil
}

func migrateRemoteHistoricalDataContracts(database *instrumentedDB, dialect queryDialect) error {
	if err := migrateRemoteIntegerUserReferences(database, dialect); err != nil {
		return err
	}
	if err := migrateRemoteEmailVerificationForeignKeys(database, dialect); err != nil {
		return err
	}
	if err := migrateRemoteUserDataRequestContract(database, dialect); err != nil {
		return err
	}
	return migrateRemoteIdentitySequences(database, dialect)
}

type remoteUserReference struct {
	table, column, ownerColumn string
	keepText                   bool
}

type remoteForeignKey struct {
	name              string
	columns           []string
	referencedTable   string
	referencedColumns []string
}

var remoteUserReferences = []remoteUserReference{
	{"usr_user_audit_subjects", "user_id", "", false}, {"usr_user_login_failures", "user_id", "", false},
	{"usr_user_activity", "user_id", "", false}, {"usr_user_api_daily_activity", "user_id", "", false},
	{"usr_api_login_fingerprints", "user_id", "", true}, {"usr_user_account_lockouts", "user_id", "", false},
	{"usr_devices", "user_id", "", false}, {"usr_speed_tests", "user_id", "", false}, {"usr_sessions", "user_id", "", false},
	{"usr_totp_secrets", "user_id", "user_type", false}, {"usr_user_preferences", "user_id", "", false},
	{"usr_user_consents", "user_id", "", false}, {"usr_user_notifications", "user_id", "", false},
	{"usr_user_data_requests", "user_id", "", false}, {"srv_breach_notifications", "user_id", "", false},
	{"usr_user_reauthentication_proofs", "user_id", "", false}, {"usr_reauth_proofs", "user_id", "", false},
	{"usr_email_verifications", "user_id", "user_type", false}, {"usr_user_activation_tokens", "user_id", "", false}, {"usr_user_activations", "user_id", "", false},
	{"usr_passkeys", "user_id", "user_type", false}, {"usr_webauthn_challenges", "user_id", "user_type", false},
	{"usr_partial_sessions", "user_id", "user_type", true}, {"usr_passkey_recovery_codes", "owner_id", "owner_type", false},
	{"usr_recovery_keys", "user_id", "user_type", false}, {"usr_recovery_acknowledgements", "user_id", "user_type", false},
	{"usr_tokens", "owner_id", "owner_type", false}, {"usr_api_tokens", "user_id", "", false},
}

func remoteColumnType(database *instrumentedDB, dialect queryDialect, table, column string) (dataType, columnType, nullable, extra string, err error) {
	if dialectName(dialect) == "mysql" {
		err = database.QueryRow(`SELECT data_type,column_type,is_nullable,extra FROM information_schema.columns WHERE table_schema=DATABASE() AND table_name=? AND column_name=?`, table, column).Scan(&dataType, &columnType, &nullable, &extra)
	} else {
		err = database.QueryRow(`SELECT DATA_TYPE,CASE WHEN DATA_TYPE IN ('varchar','nvarchar','char','nchar','varbinary','binary') THEN CONCAT(DATA_TYPE,'(',CASE WHEN CHARACTER_MAXIMUM_LENGTH=-1 THEN 'max' ELSE CONVERT(varchar(10),CHARACTER_MAXIMUM_LENGTH) END,')') ELSE DATA_TYPE END,IS_NULLABLE,'' FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA=N'dbo' AND TABLE_NAME=? AND COLUMN_NAME=?`, table, column).Scan(&dataType, &columnType, &nullable, &extra)
	}
	return
}

func migrateRemoteIntegerUserReferences(database *instrumentedDB, dialect queryDialect) error {
	_, userIDType, _, _, err := remoteColumnType(database, dialect, "usr_users", "id")
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		return err
	}
	for _, reference := range remoteUserReferences {
		present, err := remoteTableExists(database, dialect, reference.table)
		if err != nil || !present {
			if err != nil {
				return err
			}
			continue
		}
		_, columnType, nullable, _, err := remoteColumnType(database, dialect, reference.table, reference.column)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				continue
			}
			return err
		}
		if reference.keepText || strings.EqualFold(strings.TrimSpace(columnType), strings.TrimSpace(userIDType)) {
			continue
		}
		foreignKeys, err := snapshotRemoteUserForeignKeys(database, dialect, reference.table, reference.column)
		if err != nil {
			return err
		}
		var dropped []remoteForeignKey
		for _, foreignKey := range foreignKeys {
			if err := dropRemoteForeignKey(database, dialect, reference.table, foreignKey.name); err != nil {
				return errors.Join(err, recreateRemoteForeignKeys(database, dialect, reference.table, dropped))
			}
			dropped = append(dropped, foreignKey)
		}
		alter := `ALTER TABLE ` + reference.table + ` MODIFY COLUMN ` + reference.column + ` ` + userIDType + ` `
		if dialectName(dialect) == "mssql" {
			alter = `ALTER TABLE dbo.` + reference.table + ` ALTER COLUMN ` + reference.column + ` ` + userIDType + ` `
		}
		if strings.EqualFold(nullable, "YES") {
			alter += `NULL`
		} else {
			alter += `NOT NULL`
		}
		if _, err := database.Exec(alter); err != nil {
			restoreErr := recreateRemoteForeignKeys(database, dialect, reference.table, foreignKeys)
			return errors.Join(fmt.Errorf("convert legacy user ID references in %s.%s: %w", reference.table, reference.column, err), restoreErr)
		}
		if err := recreateRemoteForeignKeys(database, dialect, reference.table, foreignKeys); err != nil {
			return err
		}
	}
	return nil
}

func snapshotRemoteUserForeignKeys(database *instrumentedDB, dialect queryDialect, table, column string) ([]remoteForeignKey, error) {
	var rows *sql.Rows
	var err error
	if dialectName(dialect) == "mysql" {
		rows, err = database.Query(`SELECT constraint_name,column_name,referenced_table_name,referenced_column_name,ordinal_position FROM information_schema.key_column_usage WHERE table_schema=DATABASE() AND table_name=? AND referenced_table_name IS NOT NULL ORDER BY constraint_name,ordinal_position`, table)
	} else {
		rows, err = database.Query(`SELECT fk.name,cc.name,pt.name,pc.name,fkc.constraint_column_id FROM sys.foreign_keys fk JOIN sys.foreign_key_columns fkc ON fkc.constraint_object_id=fk.object_id JOIN sys.tables ct ON ct.object_id=fk.parent_object_id JOIN sys.tables pt ON pt.object_id=fk.referenced_object_id JOIN sys.columns cc ON cc.object_id=ct.object_id AND cc.column_id=fkc.parent_column_id JOIN sys.columns pc ON pc.object_id=pt.object_id AND pc.column_id=fkc.referenced_column_id WHERE SCHEMA_NAME(ct.schema_id)=N'dbo' AND ct.name=? ORDER BY fk.name,fkc.constraint_column_id`, table)
	}
	if err != nil {
		return nil, fmt.Errorf("snapshot foreign keys on %s: %w", table, err)
	}
	byName := make(map[string]*remoteForeignKey)
	for rows.Next() {
		var name, childColumn, parentTable, parentColumn string
		var ordinal int
		if err := rows.Scan(&name, &childColumn, &parentTable, &parentColumn, &ordinal); err != nil {
			return nil, errors.Join(err, rows.Close())
		}
		item := byName[name]
		if item == nil {
			item = &remoteForeignKey{name: name, referencedTable: parentTable}
			byName[name] = item
		}
		item.columns = append(item.columns, childColumn)
		item.referencedColumns = append(item.referencedColumns, parentColumn)
		_ = ordinal
	}
	if err := rows.Err(); err != nil {
		return nil, errors.Join(err, rows.Close())
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	var result []remoteForeignKey
	for _, item := range byName {
		if !strings.EqualFold(item.referencedTable, "usr_users") {
			continue
		}
		found := false
		for _, childColumn := range item.columns {
			if strings.EqualFold(childColumn, column) {
				found = true
				break
			}
		}
		if found {
			result = append(result, *item)
		}
	}
	return result, nil
}

func dropRemoteForeignKey(database *instrumentedDB, dialect queryDialect, table, name string) error {
	var query string
	if dialectName(dialect) == "mysql" {
		query = `ALTER TABLE ` + table + ` DROP FOREIGN KEY ` + mysqlQuoteName(name)
	} else {
		query = `ALTER TABLE dbo.` + table + ` DROP CONSTRAINT [` + strings.ReplaceAll(name, `]`, `]]`) + `]`
	}
	if _, err := database.Exec(query); err != nil {
		return fmt.Errorf("temporarily remove foreign key %s from %s: %w", name, table, err)
	}
	return nil
}

func recreateRemoteForeignKeys(database *instrumentedDB, dialect queryDialect, table string, constraints []remoteForeignKey) error {
	for _, foreignKey := range constraints {
		columns := make([]string, len(foreignKey.columns))
		referenced := make([]string, len(foreignKey.referencedColumns))
		for index := range foreignKey.columns {
			if dialectName(dialect) == "mysql" {
				columns[index], referenced[index] = mysqlQuoteName(foreignKey.columns[index]), mysqlQuoteName(foreignKey.referencedColumns[index])
			} else {
				columns[index] = `[` + strings.ReplaceAll(foreignKey.columns[index], `]`, `]]`) + `]`
				referenced[index] = `[` + strings.ReplaceAll(foreignKey.referencedColumns[index], `]`, `]]`) + `]`
			}
		}
		var query string
		if dialectName(dialect) == "mysql" {
			query = `ALTER TABLE ` + table + ` ADD CONSTRAINT ` + mysqlQuoteName(foreignKey.name) + ` FOREIGN KEY (` + strings.Join(columns, ",") + `) REFERENCES ` + mysqlQuoteName(foreignKey.referencedTable) + ` (` + strings.Join(referenced, ",") + `) ON DELETE RESTRICT ON UPDATE RESTRICT`
		} else {
			query = `ALTER TABLE dbo.` + table + ` ADD CONSTRAINT [` + strings.ReplaceAll(foreignKey.name, `]`, `]]`) + `] FOREIGN KEY (` + strings.Join(columns, ",") + `) REFERENCES dbo.[` + strings.ReplaceAll(foreignKey.referencedTable, `]`, `]]`) + `] (` + strings.Join(referenced, ",") + `)`
		}
		if _, err := database.Exec(query); err != nil {
			return fmt.Errorf("restore foreign key %s on %s: %w", foreignKey.name, table, err)
		}
	}
	return nil
}

func remoteIntegerType(value string) bool {
	fields := strings.Fields(value)
	if len(fields) == 0 {
		return false
	}
	switch strings.ToLower(fields[0]) {
	case "smallint", "integer", "int", "bigint", "tinyint":
		return true
	default:
		return false
	}
}

func migrateRemoteIdentitySequences(database *instrumentedDB, dialect queryDialect) error {
	for _, table := range []string{"usr_server_roles", "usr_users", "usr_user_login_failures", "usr_user_activity", "usr_user_preferences", "usr_admins", "usr_invites", "usr_tokens"} {
		present, err := remoteTableExists(database, dialect, table)
		if err != nil || !present {
			if err != nil {
				return err
			}
			continue
		}
		dataType, columnType, nullable, extra, err := remoteColumnType(database, dialect, table, "id")
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				continue
			}
			return err
		}
		if !remoteIntegerType(dataType) {
			continue
		}
		if dialectName(dialect) == "mysql" {
			if strings.Contains(strings.ToLower(extra), "auto_increment") {
				continue
			}
			if !strings.EqualFold(nullable, "NO") {
				continue
			}
			definition := columnType + ` NOT NULL AUTO_INCREMENT`
			if _, err := database.Exec(`ALTER TABLE ` + table + ` MODIFY COLUMN id ` + definition); err != nil {
				return fmt.Errorf("add MySQL identity generation to %s.id: %w", table, err)
			}
			continue
		}
		var identity, defaultID int
		if err := database.QueryRow(`SELECT CASE WHEN c.is_identity=1 THEN 1 ELSE 0 END,c.default_object_id FROM sys.columns c JOIN sys.tables t ON t.object_id=c.object_id WHERE t.name=? AND c.name=N'id' AND SCHEMA_NAME(t.schema_id)=N'dbo'`, table).Scan(&identity, &defaultID); err != nil {
			return err
		}
		if identity != 0 || defaultID != 0 {
			continue
		}
		sequence := "seq_" + strings.TrimPrefix(table, "usr_") + "_id"
		var exists int
		if err := database.QueryRow(`SELECT COUNT(*) FROM sys.sequences s JOIN sys.schemas sc ON sc.schema_id=s.schema_id WHERE sc.name=N'dbo' AND s.name=?`, sequence).Scan(&exists); err != nil {
			return err
		}
		var next int64
		if err := database.QueryRow(`SELECT COALESCE(MAX(id),0)+1 FROM dbo.` + table).Scan(&next); err != nil {
			return err
		}
		if exists == 0 {
			if _, err := database.Exec(`CREATE SEQUENCE dbo.` + sequence + ` AS BIGINT START WITH ` + strconv.FormatInt(next, 10) + ` INCREMENT BY 1`); err != nil {
				return fmt.Errorf("create SQL Server identity sequence for %s.id: %w", table, err)
			}
		}
		constraint := "df_" + strings.TrimPrefix(table, "usr_") + "_id_sequence"
		if _, err := database.Exec(`ALTER TABLE dbo.` + table + ` ADD CONSTRAINT ` + constraint + ` DEFAULT (NEXT VALUE FOR dbo.` + sequence + `) FOR id`); err != nil {
			return fmt.Errorf("attach SQL Server identity sequence to %s.id: %w", table, err)
		}
	}
	return nil
}

func migrateRemoteEmailVerificationForeignKeys(database *instrumentedDB, dialect queryDialect) error {
	table := "usr_email_verifications"
	present, err := remoteTableExists(database, dialect, table)
	if err != nil || !present {
		return err
	}
	if dialectName(dialect) == "mysql" {
		rows, err := database.Query(`SELECT DISTINCT k.constraint_name FROM information_schema.key_column_usage k WHERE k.table_schema=DATABASE() AND k.table_name=? AND k.referenced_table_name='usr_users'`, table)
		if err != nil {
			return fmt.Errorf("inspect legacy email verification foreign keys: %w", err)
		}
		var names []string
		for rows.Next() {
			var name string
			if err := rows.Scan(&name); err != nil {
				return errors.Join(err, rows.Close())
			}
			names = append(names, name)
		}
		if err := rows.Err(); err != nil {
			return errors.Join(err, rows.Close())
		}
		if err := rows.Close(); err != nil {
			return err
		}
		for _, name := range names {
			if _, err := database.Exec(`ALTER TABLE ` + table + ` DROP FOREIGN KEY ` + mysqlQuoteName(name)); err != nil {
				return fmt.Errorf("remove legacy email verification foreign key %s: %w", name, err)
			}
		}
		return nil
	}
	rows, err := database.Query(`SELECT fk.name FROM sys.foreign_keys fk JOIN sys.tables child ON child.object_id=fk.parent_object_id JOIN sys.tables parent ON parent.object_id=fk.referenced_object_id JOIN sys.schemas schema_parent ON schema_parent.schema_id=parent.schema_id WHERE child.name=N'usr_email_verifications' AND schema_parent.name=N'dbo' AND parent.name=N'usr_users'`)
	if err != nil {
		return fmt.Errorf("inspect SQL Server email verification foreign keys: %w", err)
	}
	var names []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return errors.Join(err, rows.Close())
		}
		names = append(names, name)
	}
	if err := rows.Err(); err != nil {
		return errors.Join(err, rows.Close())
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, name := range names {
		quoted := `[` + strings.ReplaceAll(name, `]`, `]]`) + `]`
		if _, err := database.Exec(`ALTER TABLE dbo.usr_email_verifications DROP CONSTRAINT ` + quoted); err != nil {
			return fmt.Errorf("remove SQL Server email verification foreign key %s: %w", name, err)
		}
	}
	return nil
}

func migrateRemoteUserDataRequestContract(database *instrumentedDB, dialect queryDialect) error {
	table := "usr_user_data_requests"
	present, err := remoteTableExists(database, dialect, table)
	if err != nil || !present {
		return err
	}
	var invalid int
	if err := database.QueryRow(`SELECT COUNT(*) FROM ` + table + ` WHERE kind NOT IN ('export','deletion') OR status NOT IN ('queued','processing','ready','failed','completed','cancelled','expired')`).Scan(&invalid); err != nil {
		return fmt.Errorf("inspect historical user data request values: %w", err)
	}
	if invalid != 0 {
		return fmt.Errorf("%d historical user data requests have unsupported kind or status values", invalid)
	}
	if dialectName(dialect) == "mysql" {
		dataType, _, nullable, _, err := remoteColumnType(database, dialect, table, "user_id")
		if err != nil {
			return fmt.Errorf("inspect user-data request user_id type: %w", err)
		}
		if strings.EqualFold(nullable, "NO") {
			_, err := database.Exec(`ALTER TABLE ` + table + ` MODIFY COLUMN user_id ` + dataType + ` NULL`)
			if err != nil {
				return fmt.Errorf("allow detached user-data requests: %w", err)
			}
		}
	} else {
		_, _, nullable, _, err := remoteColumnType(database, dialect, table, "user_id")
		if err != nil {
			return err
		}
		if strings.EqualFold(nullable, "NO") {
			if _, err := database.Exec(`ALTER TABLE dbo.` + table + ` ALTER COLUMN user_id BIGINT NULL`); err != nil {
				return fmt.Errorf("allow detached SQL Server user-data requests: %w", err)
			}
		}
	}
	return migrateRemoteUserDataRequestCheck(database, dialect, table)
}

func migrateRemoteUserDataRequestCheck(database *instrumentedDB, dialect queryDialect, table string) error {
	type constraint struct{ name, definition string }
	var constraints []constraint
	if dialectName(dialect) == "mysql" {
		rows, err := database.Query(`SELECT tc.constraint_name,cc.check_clause FROM information_schema.table_constraints tc JOIN information_schema.check_constraints cc ON cc.constraint_schema=tc.constraint_schema AND cc.constraint_name=tc.constraint_name WHERE tc.table_schema=DATABASE() AND tc.table_name=? AND tc.constraint_type='CHECK'`, table)
		if err != nil {
			return fmt.Errorf("inspect MySQL user-data request constraints: %w", err)
		}
		for rows.Next() {
			var item constraint
			if err := rows.Scan(&item.name, &item.definition); err != nil {
				return errors.Join(err, rows.Close())
			}
			constraints = append(constraints, item)
		}
		if err := rows.Err(); err != nil {
			return errors.Join(err, rows.Close())
		}
		if err := rows.Close(); err != nil {
			return err
		}
	} else {
		rows, err := database.Query(`SELECT name,definition FROM sys.check_constraints WHERE parent_object_id=OBJECT_ID(N'dbo.` + table + `')`)
		if err != nil {
			return fmt.Errorf("inspect SQL Server user-data request constraints: %w", err)
		}
		for rows.Next() {
			var item constraint
			if err := rows.Scan(&item.name, &item.definition); err != nil {
				return errors.Join(err, rows.Close())
			}
			constraints = append(constraints, item)
		}
		if err := rows.Err(); err != nil {
			return errors.Join(err, rows.Close())
		}
		if err := rows.Close(); err != nil {
			return err
		}
	}
	canonical := false
	for _, item := range constraints {
		definition := strings.ToLower(item.definition)
		if strings.Contains(definition, "cancelled") && strings.Contains(definition, "deletion") && strings.Contains(definition, "processing") {
			canonical = true
			continue
		}
		if !strings.Contains(definition, "kind") && !strings.Contains(definition, "status") {
			continue
		}
		if dialectName(dialect) == "mysql" {
			if _, err := database.Exec(`ALTER TABLE ` + table + ` DROP CHECK ` + mysqlQuoteName(item.name)); err != nil {
				return fmt.Errorf("widen user-data request constraint %s: %w", item.name, err)
			}
		} else {
			quoted := `[` + strings.ReplaceAll(item.name, `]`, `]]`) + `]`
			if _, err := database.Exec(`ALTER TABLE dbo.` + table + ` DROP CONSTRAINT ` + quoted); err != nil {
				return fmt.Errorf("widen SQL Server user-data request constraint %s: %w", item.name, err)
			}
		}
	}
	if canonical {
		return nil
	}
	name := "ck_usr_user_data_requests_kind_status"
	statement := `ALTER TABLE ` + table + ` ADD CONSTRAINT ` + name + ` CHECK (kind IN ('export','deletion') AND status IN ('queued','processing','ready','failed','completed','cancelled','expired'))`
	if dialectName(dialect) == "mssql" {
		statement = `ALTER TABLE dbo.` + table + ` ADD CONSTRAINT ` + name + ` CHECK (kind IN (N'export',N'deletion') AND status IN (N'queued',N'processing',N'ready',N'failed',N'completed',N'cancelled',N'expired'))`
	}
	if _, err := database.Exec(statement); err != nil {
		return fmt.Errorf("apply canonical user-data request constraint: %w", err)
	}
	return nil
}

func migrateRemoteLegacyTokens(database *instrumentedDB, dialect queryDialect) error {
	for _, source := range []struct{ table, ownerType, ownerColumn string }{
		{"usr_api_tokens", "user", "user_id"}, {"usr_admin_api_tokens", "admin", "admin_id"},
	} {
		present, err := remoteTableExists(database, dialect, source.table)
		if err != nil || !present {
			if err != nil {
				return err
			}
			continue
		}
		ownerPresent, err := remoteColumnExists(database, dialect, source.table, source.ownerColumn)
		if err != nil {
			return err
		}
		hasRaw, err := remoteColumnExists(database, dialect, source.table, "token")
		if err != nil {
			return err
		}
		hasHash, err := remoteColumnExists(database, dialect, source.table, "token_hash")
		if err != nil {
			return err
		}
		if !ownerPresent || (!hasRaw && !hasHash) {
			return fmt.Errorf("legacy API token table %s has no owner or token material; refusing to discard it", source.table)
		}
		if err := migrateRemoteLegacyTokenTable(database, dialect, source.table, source.ownerType, source.ownerColumn, hasRaw, hasHash); err != nil {
			return err
		}
	}
	return migrateRemoteAdminTokenHashes(database, dialect)
}

type remoteLegacyToken struct {
	owner    any
	material string
	hash     string
	prefix   string
	name     string
	scope    string
	expires  any
	lastUsed any
	created  any
}

func migrateRemoteLegacyTokenTable(database *instrumentedDB, dialect queryDialect, table, ownerType, ownerColumn string, hasRaw, hasHash bool) error {
	materialColumn := "token_hash"
	if !hasHash {
		materialColumn = "token"
	}
	selectExpr := func(column, fallback string) (string, error) {
		exists, err := remoteColumnExists(database, dialect, table, column)
		if err != nil {
			return "", err
		}
		if !exists {
			return fallback, nil
		}
		return column, nil
	}
	nameExpr, err := selectExpr("name", "'default'")
	if err != nil {
		return err
	}
	scopeExpr, err := selectExpr("scope", "'global'")
	if err != nil {
		return err
	}
	expiresExpr, err := selectExpr("expires_at", "NULL")
	if err != nil {
		return err
	}
	lastUsedExpr, err := selectExpr("last_used_at", "NULL")
	if err != nil {
		return err
	}
	if lastUsedExpr == "NULL" {
		lastUsedExpr, err = selectExpr("last_used", "NULL")
		if err != nil {
			return err
		}
	}
	createdExpr, err := selectExpr("created_at", "NULL")
	if err != nil {
		return err
	}
	query := `SELECT ` + ownerColumn + `,` + materialColumn + `,` + nameExpr + `,` + scopeExpr + `,` + expiresExpr + `,` + lastUsedExpr + `,` + createdExpr + ` FROM ` + table
	rows, err := database.Query(query)
	if err != nil {
		return fmt.Errorf("read legacy API tokens from %s: %w", table, err)
	}
	var tokens []remoteLegacyToken
	for rows.Next() {
		var token remoteLegacyToken
		if err := rows.Scan(&token.owner, &token.material, &token.name, &token.scope, &token.expires, &token.lastUsed, &token.created); err != nil {
			return errors.Join(err, rows.Close())
		}
		tokens = append(tokens, token)
	}
	if err := rows.Err(); err != nil {
		return errors.Join(err, rows.Close())
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, token := range tokens {
		if token.material == "" {
			return fmt.Errorf("legacy API token table %s contains empty token material", table)
		}
		if hasHash {
			token.hash = token.material
			token.prefix = token.hash
			if len(token.prefix) > 8 {
				token.prefix = token.prefix[:8]
			}
			if hasRaw && token.hash == "" {
				return fmt.Errorf("legacy API token table %s contains an empty token hash", table)
			}
		} else {
			token.hash, token.prefix, err = postgresLegacyTokenHash(token.material)
			if err != nil {
				return fmt.Errorf("hash legacy API token from %s: %w", table, err)
			}
		}
		if token.name == "" {
			token.name = "default"
		}
		if token.scope == "" {
			token.scope = "global"
		}
		var duplicates int
		if err := database.QueryRow(`SELECT COUNT(*) FROM usr_tokens WHERE owner_type=? AND owner_id=? AND name=?`, ownerType, token.owner, token.name).Scan(&duplicates); err != nil {
			return fmt.Errorf("inspect legacy API token name collision: %w", err)
		}
		if duplicates != 0 {
			suffix := token.hash
			if len(suffix) > 12 {
				suffix = suffix[:12]
			}
			token.name += " (legacy-" + suffix + ")"
		}
		if dialectName(dialect) == "mssql" {
			_, err = database.Exec(`IF NOT EXISTS (SELECT 1 FROM dbo.usr_tokens WHERE token_hash=@p1) INSERT INTO dbo.usr_tokens(owner_type,owner_id,name,token_hash,token_prefix,scope,expires_at,last_used_at,created_at) VALUES(@p2,@p3,@p4,@p1,@p5,@p6,@p7,@p8,COALESCE(@p9,SYSUTCDATETIME()))`, token.hash, ownerType, token.owner, token.name, token.prefix, token.scope, token.expires, token.lastUsed, token.created)
		} else {
			_, err = database.Exec(`INSERT IGNORE INTO usr_tokens(owner_type,owner_id,name,token_hash,token_prefix,scope,expires_at,last_used_at,created_at) VALUES(?,?,?,?,?,?,?,?,COALESCE(?,CURRENT_TIMESTAMP))`, ownerType, token.owner, token.name, token.hash, token.prefix, token.scope, token.expires, token.lastUsed, token.created)
		}
		if err != nil {
			return fmt.Errorf("migrate legacy API token from %s: %w", table, err)
		}
	}
	return nil
}

func migrateRemoteAdminTokenHashes(database *instrumentedDB, dialect queryDialect) error {
	adminTable := "usr_admins"
	present, err := remoteTableExists(database, dialect, adminTable)
	if err != nil || !present {
		return err
	}
	hasHash, err := remoteColumnExists(database, dialect, adminTable, "api_token_hash")
	if err != nil || !hasHash {
		return err
	}
	query := `SELECT id,api_token_hash,created_at FROM usr_admins WHERE api_token_hash IS NOT NULL AND api_token_hash<>''`
	rows, err := database.Query(query)
	if err != nil {
		return err
	}
	type adminToken struct {
		id      any
		hash    string
		created any
	}
	var tokens []adminToken
	for rows.Next() {
		var token adminToken
		if err := rows.Scan(&token.id, &token.hash, &token.created); err != nil {
			return errors.Join(err, rows.Close())
		}
		tokens = append(tokens, token)
	}
	if err := rows.Err(); err != nil {
		return errors.Join(err, rows.Close())
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, token := range tokens {
		prefix := token.hash
		if len(prefix) > 8 {
			prefix = prefix[:8]
		}
		if dialectName(dialect) == "mssql" {
			_, err = database.Exec(`IF NOT EXISTS (SELECT 1 FROM dbo.usr_tokens WHERE token_hash=@p1) INSERT INTO dbo.usr_tokens(owner_type,owner_id,name,token_hash,token_prefix,scope,created_at) VALUES(N'admin',@p2,N'default',@p1,@p3,N'global',COALESCE(@p4,SYSUTCDATETIME()))`, token.hash, token.id, prefix, token.created)
		} else {
			_, err = database.Exec(`INSERT IGNORE INTO usr_tokens(owner_type,owner_id,name,token_hash,token_prefix,scope,created_at) VALUES('admin',?,'default',?,?, 'global',COALESCE(?,CURRENT_TIMESTAMP))`, token.id, token.hash, prefix, token.created)
		}
		if err != nil {
			return fmt.Errorf("migrate legacy administrator API token: %w", err)
		}
	}
	return nil
}

func dialectName(dialect queryDialect) string {
	switch dialect.(type) {
	case mysqlQueryDialect:
		return "mysql"
	case mssqlQueryDialect:
		return "mssql"
	default:
		return "unknown"
	}
}

func remoteTableExists(database *instrumentedDB, dialect queryDialect, table string) (bool, error) {
	var count int
	var query string
	switch dialectName(dialect) {
	case "mysql":
		query = `SELECT COUNT(*) FROM information_schema.tables WHERE table_schema=DATABASE() AND table_name=?`
	case "mssql":
		query = `SELECT CASE WHEN OBJECT_ID(N'dbo.` + table + `',N'U') IS NULL THEN 0 ELSE 1 END`
	default:
		return false, errors.New("unsupported remote migration dialect")
	}
	args := []any{table}
	if dialectName(dialect) == "mssql" {
		args = nil
	}
	if err := database.QueryRow(query, args...).Scan(&count); err != nil {
		return false, err
	}
	return count != 0, nil
}

func remoteColumnExists(database *instrumentedDB, dialect queryDialect, table, column string) (bool, error) {
	var count int
	var query string
	switch dialectName(dialect) {
	case "mysql":
		query = `SELECT COUNT(*) FROM information_schema.columns WHERE table_schema=DATABASE() AND table_name=? AND column_name=?`
	case "mssql":
		query = `SELECT CASE WHEN COL_LENGTH(N'dbo.` + table + `',N'` + column + `') IS NULL THEN 0 ELSE 1 END`
	default:
		return false, errors.New("unsupported remote migration dialect")
	}
	args := []any{table, column}
	if dialectName(dialect) == "mssql" {
		args = nil
	}
	if err := database.QueryRow(query, args...).Scan(&count); err != nil {
		return false, err
	}
	return count != 0, nil
}

func remoteEpochExpression(database *instrumentedDB, dialect queryDialect, table, column string) (string, error) {
	var dataType string
	var query string
	switch dialectName(dialect) {
	case "mysql":
		query = `SELECT data_type FROM information_schema.columns WHERE table_schema=DATABASE() AND table_name=? AND column_name=?`
	case "mssql":
		query = `SELECT DATA_TYPE FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA=N'dbo' AND TABLE_NAME=? AND COLUMN_NAME=?`
	default:
		return "", errors.New("unsupported remote migration dialect")
	}
	if err := database.QueryRow(query, table, column).Scan(&dataType); err != nil {
		return "", err
	}
	switch strings.ToLower(dataType) {
	case "datetime", "datetime2", "smalldatetime", "timestamp", "date":
		if dialectName(dialect) == "mssql" {
			return `DATEDIFF_BIG(SECOND,CONVERT(datetime2,'1970-01-01'),` + column + `)`, nil
		}
		return `UNIX_TIMESTAMP(` + column + `)`, nil
	default:
		return column, nil
	}
}

func remoteAddColumn(database *instrumentedDB, dialect queryDialect, table, column, definition string) error {
	present, err := remoteColumnExists(database, dialect, table, column)
	if err != nil || present {
		return err
	}
	var query string
	if dialectName(dialect) == "mssql" {
		query = `ALTER TABLE dbo.` + table + ` ADD ` + column + ` ` + definition
	} else {
		query = `ALTER TABLE ` + table + ` ADD COLUMN ` + column + ` ` + definition
	}
	if _, err := database.Exec(query); err != nil {
		return fmt.Errorf("add historical column %s.%s: %w", table, column, err)
	}
	return nil
}

func migrateRemotePasskeyState(database *instrumentedDB, dialect queryDialect) error {
	present, err := remoteTableExists(database, dialect, "usr_passkeys")
	if err != nil || !present {
		return err
	}
	for _, column := range []struct{ name, definition string }{{"active", "INT NOT NULL DEFAULT 1"}, {"state", "NVARCHAR(32) NOT NULL DEFAULT 'active'"}, {"pending_expires_at", "BIGINT NULL"}} {
		if dialectName(dialect) == "mysql" && strings.HasPrefix(column.definition, "NVARCHAR") {
			column.definition = strings.Replace(column.definition, "NVARCHAR", "VARCHAR", 1)
		}
		if err := remoteAddColumn(database, dialect, "usr_passkeys", column.name, column.definition); err != nil {
			return err
		}
	}
	createdAt, err := remoteEpochExpression(database, dialect, "usr_passkeys", "created_at")
	if err != nil {
		return fmt.Errorf("inspect historical passkey timestamps: %w", err)
	}
	query := `UPDATE usr_passkeys SET state=CASE WHEN active=1 THEN 'active' ELSE 'pending_ack' END,pending_expires_at=CASE WHEN active=1 THEN NULL ELSE COALESCE(pending_expires_at,` + createdAt + `+900) END`
	if dialectName(dialect) == "mssql" {
		query = `UPDATE dbo.usr_passkeys SET state=CASE WHEN active=1 THEN N'active' ELSE N'pending_ack' END,pending_expires_at=CASE WHEN active=1 THEN NULL ELSE COALESCE(pending_expires_at,` + createdAt + `+900) END`
	}
	if _, err := database.Exec(query); err != nil {
		return fmt.Errorf("migrate historical passkey enrollment state: %w", err)
	}
	return nil
}

func migrateRemoteSessionTokenHashes(database sqlTransaction) error {
	rows, err := database.Query(`SELECT id FROM sessions`)
	if err != nil {
		return fmt.Errorf("read remote session identifiers: %w", err)
	}
	type sessionID struct {
		old, hash, temporary string
	}
	var values []sessionID
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return errors.Join(err, rows.Close())
		}
		if !postgresSessionIDNeedsHash(id) {
			continue
		}
		digest := sha256.Sum256([]byte(id))
		hash := hex.EncodeToString(digest[:])
		values = append(values, sessionID{old: id, hash: hash, temporary: "__casspeed_session_migration__" + hash})
	}
	if err := rows.Err(); err != nil {
		return errors.Join(err, rows.Close())
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, value := range values {
		var count int
		if err := database.QueryRow(`SELECT COUNT(*) FROM sessions WHERE id=?`, value.hash).Scan(&count); err != nil {
			return err
		}
		if count != 0 {
			return fmt.Errorf("session-token migration hash collision; refusing to overwrite session %s", value.hash)
		}
		if err := database.QueryRow(`SELECT COUNT(*) FROM sessions WHERE id=?`, value.temporary).Scan(&count); err != nil {
			return err
		}
		if count != 0 {
			return errors.New("temporary session-token migration identifier collision; preserving existing session")
		}
		if _, err := database.Exec(`UPDATE sessions SET id=? WHERE id=?`, value.temporary, value.old); err != nil {
			return fmt.Errorf("stage remote session-token hash: %w", err)
		}
	}
	for _, value := range values {
		if _, err := database.Exec(`UPDATE sessions SET id=? WHERE id=?`, value.hash, value.temporary); err != nil {
			return fmt.Errorf("hash remote session token: %w", err)
		}
	}
	return nil
}

func migrateRemoteSessionTokenHashesAtomically(database *instrumentedDB) error {
	transaction, err := database.Begin()
	if err != nil {
		return fmt.Errorf("begin remote session-token migration: %w", err)
	}
	defer func() { _ = transaction.Rollback() }()
	if err := migrateRemoteSessionTokenHashes(transaction); err != nil {
		return err
	}
	if err := transaction.Commit(); err != nil {
		return fmt.Errorf("commit remote session-token migration: %w", err)
	}
	return nil
}
