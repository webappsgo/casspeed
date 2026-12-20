package store

import (
	"context"
	"database/sql"
	"fmt"
	"strconv"
	"time"
)

type legacyInvite struct {
	kind      string
	codeHash  string
	role      string
	maxUses   int
	useCount  int
	expiresAt time.Time
	createdBy int64
	createdAt time.Time
}

func inviteTime(value any) (time.Time, error) {
	switch item := value.(type) {
	case time.Time:
		return item.UTC(), nil
	case int64:
		return time.Unix(item, 0).UTC(), nil
	case int:
		return time.Unix(int64(item), 0).UTC(), nil
	case []byte:
		return inviteTime(string(item))
	case string:
		if seconds, err := strconv.ParseInt(item, 10, 64); err == nil {
			return time.Unix(seconds, 0).UTC(), nil
		}
		for _, layout := range []string{time.RFC3339Nano, "2006-01-02 15:04:05.999999999-07:00", "2006-01-02 15:04:05.999999999"} {
			if parsed, err := time.Parse(layout, item); err == nil {
				return parsed.UTC(), nil
			}
		}
	}
	return time.Time{}, fmt.Errorf("unsupported legacy invite timestamp %T", value)
}

func (s *SQLiteStore) migrateInviteLifecycle() error {
	ctx := context.Background()
	return writeStoreTransaction(ctx, s.db, func(tx sqlTransaction) error {
		for _, source := range []struct {
			table string
			kind  string
		}{
			{table: "admin_invites", kind: "server_admin"},
			{table: "user_invites", kind: "user"},
		} {
			exists, err := s.legacyInviteTableExists(tx, source.table)
			if err != nil {
				return fmt.Errorf("inspect legacy %s: %w", source.table, err)
			}
			if !exists {
				continue
			}
			selectFields := `code_hash,role,max_uses,use_count,expires_at,created_by,created_at`
			if source.kind == "server_admin" {
				selectFields = `code_hash,'admin',max_uses,use_count,expires_at,created_by,created_at`
			}
			rows, err := tx.QueryContext(ctx, `SELECT `+selectFields+` FROM `+source.table)
			if err != nil {
				return fmt.Errorf("read legacy %s: %w", source.table, err)
			}
			var legacy []legacyInvite
			for rows.Next() {
				var item legacyInvite
				var expiresAt, createdAt any
				item.kind = source.kind
				if err := rows.Scan(&item.codeHash, &item.role, &item.maxUses, &item.useCount, &expiresAt, &item.createdBy, &createdAt); err != nil {
					_ = rows.Close()
					return fmt.Errorf("scan legacy %s: %w", source.table, err)
				}
				item.expiresAt, err = inviteTime(expiresAt)
				if err != nil {
					_ = rows.Close()
					return fmt.Errorf("read legacy %s expiry: %w", source.table, err)
				}
				item.createdAt, err = inviteTime(createdAt)
				if err != nil {
					_ = rows.Close()
					return fmt.Errorf("read legacy %s creation time: %w", source.table, err)
				}
				legacy = append(legacy, item)
			}
			if err := rows.Err(); err != nil {
				_ = rows.Close()
				return err
			}
			if err := rows.Close(); err != nil {
				return err
			}
			for _, item := range legacy {
				var existing int
				err := tx.QueryRowContext(ctx, `SELECT 1 FROM invites WHERE code_hash=?`, item.codeHash).Scan(&existing)
				if err == nil {
					continue
				}
				if err != sql.ErrNoRows {
					return fmt.Errorf("check migrated invite: %w", err)
				}
				status := "active"
				var username any
				maxUses := item.maxUses
				if item.kind == "user" {
					// Legacy user invitations were not bound to a username, so they cannot
					// safely become valid under the current fixed-username contract.
					status = "revoked"
					maxUses = 1
				} else if item.maxUses > 0 && item.useCount >= item.maxUses {
					status = "used"
				} else if !item.expiresAt.After(time.Now().UTC()) {
					status = "expired"
				}
				var revokedAt any
				if status == "revoked" {
					revokedAt = time.Now().UTC().Unix()
				}
				role := item.role
				if item.kind == "server_admin" {
					role = "admin"
				}
				if _, err := tx.ExecContext(ctx, `INSERT INTO invites(kind,code_hash,username,role,max_uses,use_count,status,revoked_at,expires_at,created_by,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)`, item.kind, item.codeHash, username, role, maxUses, item.useCount, status, revokedAt, item.expiresAt.Unix(), item.createdBy, item.createdAt.Unix()); err != nil {
					return fmt.Errorf("migrate legacy %s invite: %w", source.table, err)
				}
			}
		}
		return nil
	})
}

func (s *SQLiteStore) legacyInviteTableExists(tx sqlTransaction, table string) (bool, error) {
	remoteTable := postgresRemoteTableName(table)
	switch s.dialect.(type) {
	case postgresQueryDialect:
		return postgresTableExists(tx, remoteTable)
	case mysqlQueryDialect:
		var count int
		err := tx.QueryRow(`SELECT COUNT(*) FROM information_schema.tables WHERE table_schema=DATABASE() AND table_name=?`, remoteTable).Scan(&count)
		return count > 0, err
	case mssqlQueryDialect:
		var count int
		err := tx.QueryRow(`SELECT COUNT(*) FROM INFORMATION_SCHEMA.TABLES WHERE TABLE_SCHEMA=SCHEMA_NAME() AND TABLE_NAME=?`, remoteTable).Scan(&count)
		return count > 0, err
	default:
		var count int
		err := tx.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&count)
		return count > 0, err
	}
}
