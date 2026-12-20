package store

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"time"
)

func (s *SQLiteStore) migrateSharedRecoveryKeys() error {
	return writeStoreTransactionWithTimeout(context.Background(), s.db, 5*time.Minute, func(tx sqlTransaction) error {
		legacyTable, err := sqliteTableExists(tx, "main", "passkey_recovery_codes")
		if err != nil {
			return err
		}
		passkeyColumns, err := sqliteTableColumns(tx, "main", "passkeys")
		if err != nil {
			return err
		}
		hasPasskeyState, hasAcknowledgementHash, hasPendingExpiry := false, false, false
		for _, column := range passkeyColumns {
			hasPasskeyState = hasPasskeyState || column == "state"
			hasAcknowledgementHash = hasAcknowledgementHash || column == "acknowledgement_hash"
			hasPendingExpiry = hasPendingExpiry || column == "pending_expires_at"
		}
		if legacyTable {
			type legacyKey struct{ ownerType, ownerID, hash string }
			rows, err := tx.QueryContext(context.Background(), `SELECT owner_type,CAST(owner_id AS TEXT),code_hash FROM passkey_recovery_codes`)
			if err != nil {
				return err
			}
			var keys []legacyKey
			for rows.Next() {
				var item legacyKey
				if err := rows.Scan(&item.ownerType, &item.ownerID, &item.hash); err != nil {
					_ = rows.Close()
					return err
				}
				keys = append(keys, item)
			}
			if err := rows.Err(); err != nil {
				_ = rows.Close()
				return err
			}
			if err := rows.Close(); err != nil {
				return err
			}
			for _, item := range keys {
				setID := "legacy-passkey-" + item.ownerType + "-" + item.ownerID
				stateExpression := "'active'"
				args := []any{item.ownerType, item.ownerID, setID, item.hash}
				if hasPasskeyState && hasAcknowledgementHash {
					stateExpression = `CASE WHEN EXISTS(SELECT 1 FROM passkeys p WHERE p.user_type=? AND p.user_id=? AND p.state='pending_ack' AND p.acknowledgement_hash<>'') THEN 'pending_ack' ELSE 'active' END`
					args = append(args, item.ownerType, item.ownerID)
				}
				query := `INSERT OR IGNORE INTO recovery_keys(user_type,user_id,set_id,key_hash,state) VALUES(?,?,?,?,` + stateExpression + `)`
				if _, err := tx.ExecContext(context.Background(), query, args...); err != nil {
					return err
				}
			}
		}
		if hasPasskeyState && hasAcknowledgementHash {
			expiryExpression := `CAST(strftime('%s','now') AS INTEGER)+900`
			if hasPendingExpiry {
				expiryExpression = `COALESCE(p.pending_expires_at,CAST(strftime('%s','now') AS INTEGER)+900)`
			}
			query := `INSERT OR IGNORE INTO recovery_acknowledgements(id_hash,user_type,user_id,credential_kind,credential_id,set_id,expires_at)
				SELECT p.acknowledgement_hash,p.user_type,p.user_id,'passkey',p.id,'legacy-passkey-'||p.user_type||'-'||p.user_id,` + expiryExpression + `
				FROM passkeys p WHERE p.acknowledgement_hash<>'' AND p.state='pending_ack'`
			if _, err := tx.ExecContext(context.Background(), query); err != nil {
				return err
			}
		}
		return nil
	})
}

func sqliteTableExists(tx sqlTransaction, database, table string) (bool, error) {
	var count int
	err := tx.QueryRowContext(context.Background(), `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&count)
	return count > 0, err
}

func totpStorageState(enabled bool, acknowledgementID string) string {
	if enabled {
		return "active"
	}
	if acknowledgementID != "" {
		return "pending_ack"
	}
	return "pending_setup"
}

func totpPendingExpiry(enabled bool) any {
	if enabled {
		return nil
	}
	return time.Now().UTC().Add(15 * time.Minute).Unix()
}

func (s *SQLiteStore) migrateTOTPStorage() error {
	return writeStoreTransactionWithTimeout(context.Background(), s.db, 5*time.Minute, func(tx sqlTransaction) error {
		for _, legacy := range []struct {
			table, kind, id string
		}{{"user_totp_secrets", "user", "user_id"}, {"admin_totp_secrets", "admin", "admin_id"}} {
			var exists int
			if err := tx.QueryRowContext(context.Background(), `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?`, legacy.table).Scan(&exists); err != nil {
				return err
			}
			if exists == 0 {
				continue
			}
			ack, err := sqliteColumnExists(tx, "main", legacy.table, "acknowledgement_id")
			if err != nil {
				return err
			}
			ackColumn := `''`
			if ack {
				ackColumn = "acknowledgement_id"
			}
			query := `INSERT OR IGNORE INTO totp_secrets(user_type,user_id,secret,state,pending_expires_at,created_at,updated_at)
				SELECT '` + legacy.kind + `',` + legacy.id + `,encrypted_secret,
				CASE WHEN enabled=1 THEN 'active' WHEN ` + ackColumn + `<>'' THEN 'pending_ack' ELSE 'pending_setup' END,
				CASE WHEN enabled=1 THEN NULL ELSE CAST(strftime('%s',updated_at) AS INTEGER)+900 END,
				CAST(strftime('%s',created_at) AS INTEGER),CAST(strftime('%s',updated_at) AS INTEGER)
				FROM ` + legacy.table
			if _, err := tx.ExecContext(context.Background(), query); err != nil {
				return fmt.Errorf("migrate legacy TOTP table %s: %w", legacy.table, err)
			}
			if err := migrateLegacyTOTPRecoveryRows(tx, legacy.table, legacy.kind, legacy.id, ackColumn); err != nil {
				return err
			}
			if _, err := tx.ExecContext(context.Background(), `DROP TABLE `+legacy.table); err != nil {
				return fmt.Errorf("remove legacy TOTP table %s: %w", legacy.table, err)
			}
		}
		if err := migrateUnifiedTOTPRecoveryRows(tx); err != nil {
			return err
		}
		userColumns, err := sqliteTableColumns(tx, "main", "users")
		if err != nil {
			return err
		}
		columns := make(map[string]bool, len(userColumns))
		for _, column := range userColumns {
			columns[column] = true
		}
		if columns["totp_secret"] && columns["totp_enabled"] {
			if _, err := tx.ExecContext(context.Background(), `INSERT OR IGNORE INTO totp_secrets(user_type,user_id,secret,state,pending_expires_at)
				SELECT 'user',id,totp_secret,CASE WHEN totp_enabled=1 THEN 'active' ELSE 'pending_setup' END,NULL FROM users WHERE totp_secret<>''`); err != nil {
				return fmt.Errorf("migrate TOTP values from users: %w", err)
			}
			for _, column := range []string{"totp_secret", "totp_enabled"} {
				if _, err := tx.ExecContext(context.Background(), `ALTER TABLE users DROP COLUMN `+column); err != nil {
					return fmt.Errorf("remove legacy users.%s column: %w", column, err)
				}
			}
		}
		if s.deferSchemaIndexes {
			s.queueSchemaIndex(s.db, `CREATE UNIQUE INDEX IF NOT EXISTS idx_totp_secrets_user ON totp_secrets(user_type,user_id)`)
		} else if _, err := tx.ExecContext(context.Background(), `CREATE UNIQUE INDEX IF NOT EXISTS idx_totp_secrets_user ON totp_secrets(user_type,user_id)`); err != nil {
			return fmt.Errorf("create unified TOTP uniqueness index: %w", err)
		}
		return nil
	})
}

func migrateLegacyTOTPRecoveryRows(tx sqlTransaction, table, userType, idColumn, ackColumn string) error {
	hasHashes, err := sqliteColumnExists(tx, "main", table, "recovery_code_hashes")
	if err != nil || !hasHashes {
		return err
	}
	query := `SELECT ` + idColumn + `,recovery_code_hashes,` + ackColumn + `,enabled FROM ` + table
	rows, err := tx.QueryContext(context.Background(), query)
	if err != nil {
		return err
	}
	type item struct {
		ownerID, hashes, ack string
		enabled              bool
	}
	var items []item
	for rows.Next() {
		var value item
		if err := rows.Scan(&value.ownerID, &value.hashes, &value.ack, &value.enabled); err != nil {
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
		var credentialID int64
		if err := tx.QueryRowContext(context.Background(), `SELECT id FROM totp_secrets WHERE user_type=? AND user_id=?`, userType, value.ownerID).Scan(&credentialID); err != nil {
			return err
		}
		if err := importRecoveryHashSet(tx, userType, value.ownerID, value.hashes, value.ack, value.enabled, "totp", strconv.FormatInt(credentialID, 10)); err != nil {
			return err
		}
	}
	return nil
}

func migrateUnifiedTOTPRecoveryRows(tx sqlTransaction) error {
	columns, err := sqliteTableColumns(tx, "main", "totp_secrets")
	if err != nil {
		return err
	}
	hasHashes, hasAck := false, false
	for _, column := range columns {
		if column == "recovery_code_hashes" {
			hasHashes = true
		}
		if column == "acknowledgement_id" {
			hasAck = true
		}
	}
	if !hasHashes {
		return nil
	}
	ackColumn := `''`
	if hasAck {
		ackColumn = "acknowledgement_id"
	}
	rows, err := tx.QueryContext(context.Background(), `SELECT id,user_type,CAST(user_id AS TEXT),recovery_code_hashes,`+ackColumn+`,state FROM totp_secrets WHERE recovery_code_hashes<>'[]'`)
	if err != nil {
		return err
	}
	type item struct {
		id                                   int64
		userType, userID, hashes, ack, state string
	}
	var items []item
	for rows.Next() {
		var value item
		if err := rows.Scan(&value.id, &value.userType, &value.userID, &value.hashes, &value.ack, &value.state); err != nil {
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
		if err := importRecoveryHashSet(tx, value.userType, value.userID, value.hashes, value.ack, value.state == "active", "totp", strconv.FormatInt(value.id, 10)); err != nil {
			return err
		}
	}
	for _, column := range []string{"backup_codes", "acknowledgement_id", "recovery_code_hashes"} {
		exists, err := sqliteColumnExists(tx, "main", "totp_secrets", column)
		if err != nil {
			return err
		}
		if exists {
			if _, err := tx.ExecContext(context.Background(), `ALTER TABLE totp_secrets DROP COLUMN `+column); err != nil {
				return fmt.Errorf("remove legacy TOTP recovery column %s: %w", column, err)
			}
		}
	}
	return nil
}

func importRecoveryHashSet(tx sqlTransaction, userType, userID, encoded, ack string, active bool, credentialKind, credentialID string) error {
	var hashes []string
	if err := json.Unmarshal([]byte(encoded), &hashes); err != nil {
		return fmt.Errorf("decode legacy recovery hashes: %w", err)
	}
	if len(hashes) == 0 {
		return nil
	}
	setID := "legacy-" + credentialKind + "-" + userType + "-" + userID
	state := "active"
	if !active {
		state = "pending_ack"
	}
	for _, hash := range hashes {
		if _, err := tx.ExecContext(context.Background(), `INSERT OR IGNORE INTO recovery_keys(user_type,user_id,set_id,key_hash,state) VALUES(?,?,?,?,?)`, userType, userID, setID, hash, state); err != nil {
			return err
		}
	}
	if ack != "" {
		if _, err := tx.ExecContext(context.Background(), `INSERT OR IGNORE INTO recovery_acknowledgements(id_hash,user_type,user_id,credential_kind,credential_id,set_id,expires_at) VALUES(?,?,?,?,?,?,?)`, ack, userType, userID, credentialKind, credentialID, setID, time.Now().UTC().Add(15*time.Minute).Unix()); err != nil {
			return err
		}
	}
	return nil
}

func (s *SQLiteStore) migrateReauthenticationProofs() error {
	return writeStoreTransactionWithTimeout(context.Background(), s.db, 5*time.Minute, func(tx sqlTransaction) error {
		var exists int
		if err := tx.QueryRowContext(context.Background(), `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='user_reauthentication_proofs'`).Scan(&exists); err != nil {
			return err
		}
		if exists == 0 {
			return nil
		}
		if _, err := tx.ExecContext(context.Background(), `INSERT OR IGNORE INTO reauth_proofs(id,user_id,fingerprint,expires_at,created_at) SELECT id,user_id,fingerprint,expires_at,created_at FROM user_reauthentication_proofs`); err != nil {
			return fmt.Errorf("migrate legacy reauthentication proofs: %w", err)
		}
		if _, err := tx.ExecContext(context.Background(), `DROP TABLE user_reauthentication_proofs`); err != nil {
			return fmt.Errorf("remove legacy reauthentication proofs: %w", err)
		}
		return nil
	})
}

func (s *SQLiteStore) CleanupExpiredMFA(ctx context.Context, now time.Time) error {
	if err := deleteSQLiteRowsInBatches(ctx, s.db, "recovery_acknowledgements", `expires_at<=? OR used_at IS NOT NULL`, now.UTC().Unix()); err != nil {
		return err
	}
	if err := deleteSQLiteRowsInBatches(ctx, s.db, "recovery_keys", `state='pending_ack' AND created_at<=?`, now.UTC().Add(-15*time.Minute).Unix()); err != nil {
		return err
	}
	if err := deleteSQLiteRowsInBatches(ctx, s.db, "totp_secrets", `state<>'active' AND pending_expires_at IS NOT NULL AND pending_expires_at<=?`, now.UTC().Unix()); err != nil {
		return err
	}
	if err := deleteSQLiteRowsInBatches(ctx, s.db, "passkeys", `state='pending_ack' AND pending_expires_at IS NOT NULL AND pending_expires_at<=?`, now.UTC().Unix()); err != nil {
		return err
	}
	if err := deleteSQLiteRowsInBatches(ctx, s.db, "webauthn_challenges", `expires_at<=?`, now.UTC()); err != nil {
		return err
	}
	return deleteSQLiteRowsInBatches(ctx, s.db, "reauth_proofs", `expires_at<=? OR used_at IS NOT NULL`, now.UTC())
}

func sqliteColumnExists(tx sqlTransaction, database, table, column string) (bool, error) {
	columns, err := sqliteTableColumns(tx, database, table)
	if err != nil {
		return false, err
	}
	for _, candidate := range columns {
		if candidate == column {
			return true, nil
		}
	}
	return false, nil
}
