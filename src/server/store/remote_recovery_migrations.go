package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"time"
)

type remoteRecoveryMigration struct {
	driver string
}

type remoteRecoveryQueryer interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func (s *SQLiteStore) migrateMySQLRecoveryKeys() error {
	return s.migrateRemoteRecoveryKeys("mysql")
}

func (s *SQLiteStore) migrateMSSQLRecoveryKeys() error {
	return s.migrateRemoteRecoveryKeys("mssql")
}

func (s *SQLiteStore) migrateRemoteRecoveryKeys(driver string) error {
	ctx := context.Background()
	if err := s.WriteUser(ctx, func(tx sqlTransaction) error {
		migration := remoteRecoveryMigration{driver: driver}
		for _, source := range []struct{ table, kind, idColumn string }{{"user_totp_secrets", "user", "user_id"}, {"admin_totp_secrets", "admin", "admin_id"}} {
			present, err := migration.tableExists(tx, source.table)
			if err != nil || !present {
				if err != nil {
					return err
				}
				continue
			}
			if err := migrateRemoteLegacyTOTPTable(ctx, tx, migration, source.table, source.kind, source.idColumn); err != nil {
				return err
			}
		}
		if present, err := migration.tableExists(tx, "totp_secrets"); err != nil {
			return err
		} else if present {
			if err := migrateRemoteUnifiedTOTPRecovery(ctx, tx, migration); err != nil {
				return err
			}
		}
		if present, err := migration.tableExists(tx, "passkey_recovery_codes"); err != nil {
			return err
		} else if present {
			if err := migrateRemotePasskeyRecovery(ctx, tx, migration); err != nil {
				return err
			}
		}
		if present, err := migration.tableExists(tx, "passkeys"); err != nil {
			return err
		} else if present {
			if has, err := migration.columnExists(tx, "passkeys", "acknowledgement_hash"); err != nil {
				return err
			} else if has {
				if err := migrateRemotePasskeyAcknowledgements(ctx, tx, migration); err != nil {
					return err
				}
			}
		}
		return nil
	}); err != nil {
		return err
	}
	return s.dropRemoteRecoveryLegacySchema(ctx, remoteRecoveryMigration{driver: driver})
}

func (s *SQLiteStore) dropRemoteRecoveryLegacySchema(ctx context.Context, migration remoteRecoveryMigration) error {
	for _, table := range []string{"user_totp_secrets", "admin_totp_secrets", "passkey_recovery_codes"} {
		present, err := migration.tableExists(s.db, table)
		if err != nil {
			return err
		}
		if present {
			tableName := postgresRemoteTableName(table)
			if migration.driver == "mssql" {
				tableName = "dbo." + tableName
			}
			if _, err := s.db.ExecContext(ctx, `DROP TABLE `+tableName); err != nil {
				return fmt.Errorf("drop migrated legacy recovery table %s: %w", table, err)
			}
		}
	}
	for _, column := range []struct{ table, name string }{{"totp_secrets", "backup_codes"}, {"totp_secrets", "acknowledgement_id"}, {"totp_secrets", "recovery_code_hashes"}, {"passkeys", "acknowledgement_hash"}} {
		tableExists, err := migration.tableExists(s.db, column.table)
		if err != nil {
			return err
		}
		if !tableExists {
			continue
		}
		exists, err := migration.columnExists(s.db, column.table, column.name)
		if err != nil {
			return err
		}
		if exists {
			tableName := postgresRemoteTableName(column.table)
			if migration.driver == "mssql" {
				tableName = "dbo." + tableName
			}
			if _, err := s.db.ExecContext(ctx, `ALTER TABLE `+tableName+` DROP COLUMN `+column.name); err != nil {
				return fmt.Errorf("drop legacy recovery column %s.%s: %w", column.table, column.name, err)
			}
		}
	}
	return nil
}

func (migration remoteRecoveryMigration) tableExists(tx remoteRecoveryQueryer, table string) (bool, error) {
	var count int
	remote := postgresRemoteTableName(table)
	query := `SELECT COUNT(*) FROM information_schema.tables WHERE table_schema=DATABASE() AND table_name=?`
	if migration.driver == "mssql" {
		query = `SELECT COUNT(*) FROM INFORMATION_SCHEMA.TABLES WHERE TABLE_SCHEMA='dbo' AND TABLE_NAME=?`
	}
	if err := tx.QueryRowContext(context.Background(), query, remote).Scan(&count); err != nil {
		return false, err
	}
	return count > 0, nil
}

func (migration remoteRecoveryMigration) columnExists(tx remoteRecoveryQueryer, table, column string) (bool, error) {
	var count int
	remote := postgresRemoteTableName(table)
	query := `SELECT COUNT(*) FROM information_schema.columns WHERE table_schema=DATABASE() AND table_name=? AND column_name=?`
	if migration.driver == "mssql" {
		query = `SELECT COUNT(*) FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA='dbo' AND TABLE_NAME=? AND COLUMN_NAME=?`
	}
	if err := tx.QueryRowContext(context.Background(), query, remote, column).Scan(&count); err != nil {
		return false, err
	}
	return count > 0, nil
}

func migrateRemoteLegacyTOTPTable(ctx context.Context, tx sqlTransaction, migration remoteRecoveryMigration, table, kind, idColumn string) error {
	recoveryColumn, err := migration.columnExists(tx, table, "recovery_code_hashes")
	if err != nil {
		return err
	}
	ackColumn, err := migration.columnExists(tx, table, "acknowledgement_id")
	if err != nil {
		return err
	}
	recoveryExpr, ackExpr := `'[]'`, `''`
	if recoveryColumn {
		recoveryExpr = `recovery_code_hashes`
	}
	if ackColumn {
		ackExpr = `acknowledgement_id`
	}
	query := `SELECT ` + idColumn + `,encrypted_secret,enabled,` + recoveryExpr + `,` + ackExpr + ` FROM ` + table
	rows, err := tx.QueryContext(ctx, query)
	if err != nil {
		return err
	}
	type legacy struct {
		userID  string
		secret  string
		enabled bool
		hashes  string
		ack     string
	}
	var records []legacy
	for rows.Next() {
		var record legacy
		if err := rows.Scan(&record.userID, &record.secret, &record.enabled, &record.hashes, &record.ack); err != nil {
			_ = rows.Close()
			return err
		}
		records = append(records, record)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, record := range records {
		var credentialID string
		idQuery := `SELECT CAST(id AS CHAR) FROM totp_secrets WHERE user_type=? AND user_id=?`
		if migration.driver == "mssql" {
			idQuery = `SELECT CAST(id AS NVARCHAR(30)) FROM totp_secrets WHERE user_type=? AND user_id=?`
		}
		err := tx.QueryRowContext(ctx, idQuery, kind, record.userID).Scan(&credentialID)
		if err == sql.ErrNoRows {
			state := "pending_setup"
			var expiry any
			if record.enabled {
				state = "active"
			} else {
				expiry = time.Now().UTC().Add(15 * time.Minute).Unix()
				if record.ack != "" {
					state = "pending_ack"
				}
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO totp_secrets(user_type,user_id,secret,state,pending_expires_at,created_at,updated_at) VALUES(?,?,?,?,?,?,?)`, kind, record.userID, record.secret, state, expiry, time.Now().UTC().Unix(), time.Now().UTC().Unix()); err != nil {
				return fmt.Errorf("import legacy %s TOTP credential: %w", kind, err)
			}
			err = tx.QueryRowContext(ctx, idQuery, kind, record.userID).Scan(&credentialID)
		}
		if err != nil {
			return err
		}
		if err := importRemoteRecoveryHashSet(ctx, tx, kind, record.userID, record.hashes, record.ack, record.enabled || record.ack == "", "totp", credentialID); err != nil {
			return err
		}
	}
	return nil
}

func migrateRemoteUnifiedTOTPRecovery(ctx context.Context, tx sqlTransaction, migration remoteRecoveryMigration) error {
	hasHashes, err := migration.columnExists(tx, "totp_secrets", "recovery_code_hashes")
	if err != nil || !hasHashes {
		return err
	}
	hasAck, err := migration.columnExists(tx, "totp_secrets", "acknowledgement_id")
	if err != nil {
		return err
	}
	ackExpr := `''`
	if hasAck {
		ackExpr = `acknowledgement_id`
	}
	query := `SELECT CAST(id AS NVARCHAR(30)),user_type,CAST(user_id AS NVARCHAR(30)),recovery_code_hashes,` + ackExpr + `,state FROM totp_secrets`
	if migration.driver == "mysql" {
		query = `SELECT CAST(id AS CHAR),user_type,CAST(user_id AS CHAR),recovery_code_hashes,` + ackExpr + `,state FROM totp_secrets`
	}
	rows, err := tx.QueryContext(ctx, query)
	if err != nil {
		return err
	}
	type item struct{ id, kind, userID, hashes, ack, state string }
	var items []item
	for rows.Next() {
		var value item
		if err := rows.Scan(&value.id, &value.kind, &value.userID, &value.hashes, &value.ack, &value.state); err != nil {
			_ = rows.Close()
			return err
		}
		items = append(items, value)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, value := range items {
		if err := importRemoteRecoveryHashSet(ctx, tx, value.kind, value.userID, value.hashes, value.ack, value.state == "active", "totp", value.id); err != nil {
			return err
		}
	}
	return nil
}

func migrateRemotePasskeyRecovery(ctx context.Context, tx sqlTransaction, migration remoteRecoveryMigration) error {
	query := `SELECT owner_type,CAST(owner_id AS NVARCHAR(30)),code_hash FROM passkey_recovery_codes`
	if migration.driver == "mysql" {
		query = `SELECT owner_type,CAST(owner_id AS CHAR),code_hash FROM passkey_recovery_codes`
	}
	rows, err := tx.QueryContext(ctx, query)
	if err != nil {
		return err
	}
	type key struct{ kind, userID, hash string }
	var keys []key
	for rows.Next() {
		var value key
		if err := rows.Scan(&value.kind, &value.userID, &value.hash); err != nil {
			_ = rows.Close()
			return err
		}
		keys = append(keys, value)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	ackColumn, err := migration.columnExists(tx, "passkeys", "acknowledgement_hash")
	if err != nil {
		return err
	}
	for _, value := range keys {
		state := "active"
		if ackColumn {
			query := `SELECT COUNT(*) FROM passkeys WHERE user_type=? AND CAST(user_id AS NVARCHAR(30))=? AND state='pending_ack' AND acknowledgement_hash<>''`
			if migration.driver == "mysql" {
				query = `SELECT COUNT(*) FROM passkeys WHERE user_type=? AND CAST(user_id AS CHAR)=? AND state='pending_ack' AND acknowledgement_hash<>''`
			}
			var count int
			if err := tx.QueryRowContext(ctx, query, value.kind, value.userID).Scan(&count); err != nil {
				return err
			}
			if count > 0 {
				state = "pending_ack"
			}
		}
		setID := "legacy-passkey-" + value.kind + "-" + value.userID
		if err := insertRemoteRecoveryHash(ctx, tx, value.kind, value.userID, setID, value.hash, state); err != nil {
			return err
		}
	}
	return nil
}

func migrateRemotePasskeyAcknowledgements(ctx context.Context, tx sqlTransaction, migration remoteRecoveryMigration) error {
	query := `SELECT id,user_type,CAST(user_id AS NVARCHAR(30)),acknowledgement_hash,pending_expires_at FROM passkeys WHERE acknowledgement_hash<>'' AND state='pending_ack'`
	if migration.driver == "mysql" {
		query = `SELECT id,user_type,CAST(user_id AS CHAR),acknowledgement_hash,pending_expires_at FROM passkeys WHERE acknowledgement_hash<>'' AND state='pending_ack'`
	}
	rows, err := tx.QueryContext(ctx, query)
	if err != nil {
		return err
	}
	type item struct {
		id, kind, userID, ack string
		expiry                sql.NullInt64
	}
	var items []item
	for rows.Next() {
		var value item
		if err := rows.Scan(&value.id, &value.kind, &value.userID, &value.ack, &value.expiry); err != nil {
			_ = rows.Close()
			return err
		}
		items = append(items, value)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, value := range items {
		var exists int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM recovery_acknowledgements WHERE id_hash=?`, value.ack).Scan(&exists); err != nil {
			return err
		}
		if exists > 0 {
			continue
		}
		setID := "legacy-passkey-" + value.kind + "-" + value.userID
		expiry := time.Now().UTC().Add(15 * time.Minute).Unix()
		if value.expiry.Valid {
			expiry = value.expiry.Int64
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO recovery_acknowledgements(id_hash,user_type,user_id,credential_kind,credential_id,set_id,expires_at) VALUES(?,?,?,'passkey',?,?,?)`, value.ack, value.kind, value.userID, value.id, setID, expiry); err != nil {
			return err
		}
	}
	return nil
}

func importRemoteRecoveryHashSet(ctx context.Context, tx sqlTransaction, kind, userID, encoded, ack string, active bool, credentialKind, credentialID string) error {
	var hashes []string
	if encoded == "" {
		encoded = "[]"
	}
	if err := json.Unmarshal([]byte(encoded), &hashes); err != nil {
		return fmt.Errorf("decode legacy recovery hashes: %w", err)
	}
	if len(hashes) == 0 {
		return nil
	}
	setID := "legacy-" + credentialKind + "-" + kind + "-" + userID
	state := "active"
	if !active {
		state = "pending_ack"
	}
	for _, hash := range hashes {
		if err := insertRemoteRecoveryHash(ctx, tx, kind, userID, setID, hash, state); err != nil {
			return err
		}
	}
	if ack != "" {
		var exists int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM recovery_acknowledgements WHERE id_hash=?`, ack).Scan(&exists); err != nil {
			return err
		}
		if exists == 0 {
			expiry := time.Now().UTC().Add(15 * time.Minute).Unix()
			if _, err := tx.ExecContext(ctx, `INSERT INTO recovery_acknowledgements(id_hash,user_type,user_id,credential_kind,credential_id,set_id,expires_at) VALUES(?,?,?,?,?,?,?)`, ack, kind, userID, credentialKind, credentialID, setID, expiry); err != nil {
				return err
			}
		}
	}
	return nil
}

func insertRemoteRecoveryHash(ctx context.Context, tx sqlTransaction, kind, userID, setID, hash, state string) error {
	if hash == "" {
		return nil
	}
	var count int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM recovery_keys WHERE key_hash=?`, hash).Scan(&count); err != nil {
		return err
	}
	if count > 0 {
		return nil
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO recovery_keys(user_type,user_id,set_id,key_hash,state) VALUES(?,?,?,?,?)`, kind, userID, setID, hash, state)
	return err
}
