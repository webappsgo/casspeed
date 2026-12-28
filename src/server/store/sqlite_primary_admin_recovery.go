package store

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/casapps/casspeed/src/server/model"
)

// GetPrimaryAdmin returns the active primary administrator, if one exists.
func (s *SQLiteStore) GetPrimaryAdmin(ctx context.Context) (*model.Admin, error) {
	var id int
	err := s.db.QueryRowContext(ctx, `SELECT id FROM admins WHERE role='primary' AND enabled=1 ORDER BY id LIMIT 1`).Scan(&id)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return s.GetAdminByID(ctx, id)
}

// RecoverPrimaryAdminCredentials updates the password and profile token atomically.
func (s *SQLiteStore) RecoverPrimaryAdminCredentials(ctx context.Context, adminID int, passwordHash string, changedAt time.Time, historyCount int, token *model.APIToken) error {
	if adminID <= 0 || passwordHash == "" || historyCount < 0 || token == nil || token.OwnerType != "admin" || token.OwnerID != fmt.Sprint(adminID) || token.Name != "profile" || token.Token == "" {
		return fmt.Errorf("invalid primary administrator credential recovery")
	}
	return s.WriteUser(ctx, func(tx sqlTransaction) error {
		var oldHash string
		if err := tx.QueryRowContext(ctx, `SELECT password FROM admins WHERE id=? AND role='primary'`, adminID).Scan(&oldHash); err != nil {
			return err
		}
		accountID := fmt.Sprint(adminID)
		if historyCount > 0 {
			if _, err := tx.ExecContext(ctx, `INSERT INTO password_history(account_kind,account_id,hash,created_at) VALUES('admin',?,?,?)`, accountID, oldHash, changedAt.UTC()); err != nil {
				return err
			}
		}
		result, err := tx.ExecContext(ctx, `UPDATE admins SET password=?,password_changed_at=?,must_change_password=0,updated_at=? WHERE id=? AND role='primary'`, passwordHash, changedAt.UTC().Unix(), changedAt.UTC().Unix(), adminID)
		if err != nil {
			return err
		}
		if count, err := result.RowsAffected(); err != nil || count != 1 {
			if err != nil {
				return err
			}
			return sql.ErrNoRows
		}
		if err := prunePasswordHistory(ctx, tx, "admin", accountID, historyCount); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM tokens WHERE owner_type='admin' AND owner_id=? AND name='profile'`, adminID); err != nil {
			return err
		}
		result, err = tx.ExecContext(ctx, `INSERT INTO tokens(owner_type,owner_id,name,token_hash,token_prefix,token_last4,scope,agent_id,expires_at,created_at) VALUES(?,?,?,?,?,?,?,?,?,?)`, token.OwnerType, token.OwnerID, token.Name, token.Token, token.TokenPrefix, token.TokenLast4, token.Scope, nullableUserString(token.AgentID), token.ExpiresAt, token.CreatedAt.UTC())
		if err != nil {
			return err
		}
		id, err := result.LastInsertId()
		if err != nil {
			return err
		}
		token.ID = fmt.Sprint(id)
		return nil
	})
}

// RecoverPrimaryAdminMFA removes only the primary administrator's MFA factors.
func (s *SQLiteStore) RecoverPrimaryAdminMFA(ctx context.Context, adminID int) error {
	if adminID <= 0 {
		return fmt.Errorf("invalid primary administrator identifier")
	}
	return s.WriteUser(ctx, func(tx sqlTransaction) error {
		var exists int
		if err := tx.QueryRowContext(ctx, `SELECT 1 FROM admins WHERE id=? AND role='primary'`, adminID).Scan(&exists); err != nil {
			return err
		}
		for _, table := range []string{"totp_secrets", "passkeys", "recovery_keys"} {
			if _, err := tx.ExecContext(ctx, `DELETE FROM `+table+` WHERE user_type='admin' AND user_id=?`, adminID); err != nil {
				return err
			}
		}
		return nil
	})
}
