package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/casapps/casspeed/src/server/model"
)

// ErrAdminPasswordChangedSessionRotationFailed indicates the password committed but the session stayed restricted.
var ErrAdminPasswordChangedSessionRotationFailed = errors.New("administrator password changed but session rotation failed; log out and sign in with the new password")

type PasswordLifecycleStore interface {
	PasswordHistory(context.Context, string, string) ([]string, error)
	ChangeUserPassword(context.Context, string, string, time.Time, int) error
	ChangeAdminPassword(context.Context, int, string, time.Time, int) error
}

func (s *SQLiteStore) PasswordHistory(ctx context.Context, kind, id string) ([]string, error) {
	if (kind != "user" && kind != "admin") || id == "" {
		return nil, fmt.Errorf("invalid password history owner")
	}
	hashes := make([]string, 0)
	err := s.Read(ctx, func(querier ReadQuerier) error {
		rows, err := querier.QueryContext(ctx, `SELECT hash FROM password_history WHERE account_kind=? AND account_id=? ORDER BY created_at DESC,rowid DESC`, kind, id)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var hash string
			if err := rows.Scan(&hash); err != nil {
				return err
			}
			hashes = append(hashes, hash)
		}
		return rows.Err()
	})
	return hashes, err
}

func (s *SQLiteStore) ChangeUserPassword(ctx context.Context, id, passwordHash string, changedAt time.Time, historyCount int) error {
	if id == "" || passwordHash == "" || historyCount < 0 {
		return fmt.Errorf("invalid user password change")
	}
	return s.WriteUser(ctx, func(tx sqlTransaction) error {
		var oldHash string
		if err := tx.QueryRowContext(ctx, `SELECT password_hash FROM users WHERE id=?`, id).Scan(&oldHash); err != nil {
			return err
		}
		if historyCount > 0 {
			if _, err := tx.ExecContext(ctx, `INSERT INTO password_history(account_kind,account_id,hash,created_at) VALUES('user',?,?,?)`, id, oldHash, changedAt.UTC()); err != nil {
				return err
			}
		}
		result, err := tx.ExecContext(ctx, `UPDATE users SET password_hash=?,password_changed_at=?,must_change_password=0,updated_at=? WHERE id=?`, passwordHash, changedAt.UTC(), changedAt.UTC(), id)
		if err != nil {
			return err
		}
		if count, err := result.RowsAffected(); err != nil || count != 1 {
			if err != nil {
				return err
			}
			return sql.ErrNoRows
		}
		return prunePasswordHistory(ctx, tx, "user", id, historyCount)
	})
}

func (s *SQLiteStore) ChangeAdminPassword(ctx context.Context, id int, passwordHash string, changedAt time.Time, historyCount int) error {
	if id <= 0 || passwordHash == "" || historyCount < 0 {
		return fmt.Errorf("invalid administrator password change")
	}
	return s.WriteUser(ctx, func(tx sqlTransaction) error {
		var oldHash string
		if err := tx.QueryRowContext(ctx, `SELECT password FROM admins WHERE id=?`, id).Scan(&oldHash); err != nil {
			return err
		}
		accountID := fmt.Sprint(id)
		if historyCount > 0 {
			if _, err := tx.ExecContext(ctx, `INSERT INTO password_history(account_kind,account_id,hash,created_at) VALUES('admin',?,?,?)`, accountID, oldHash, changedAt.UTC()); err != nil {
				return err
			}
		}
		result, err := tx.ExecContext(ctx, `UPDATE admins SET password=?,password_changed_at=?,must_change_password=0,updated_at=? WHERE id=?`, passwordHash, changedAt.UTC().Unix(), changedAt.UTC().Unix(), id)
		if err != nil {
			return err
		}
		if count, err := result.RowsAffected(); err != nil || count != 1 {
			if err != nil {
				return err
			}
			return sql.ErrNoRows
		}
		return prunePasswordHistory(ctx, tx, "admin", accountID, historyCount)
	})
}

func (s *SQLiteStore) ChangeUserPasswordAndRotateSession(ctx context.Context, id, passwordHash string, changedAt time.Time, historyCount int, oldSessionID string, session *model.Session) error {
	if id == "" || passwordHash == "" || historyCount < 0 || oldSessionID == "" || session == nil || session.UserID != id || session.ID == "" {
		return fmt.Errorf("invalid user password session rotation")
	}
	return s.WriteUser(ctx, func(tx sqlTransaction) error {
		var oldHash string
		if err := tx.QueryRowContext(ctx, `SELECT password_hash FROM users WHERE id=?`, id).Scan(&oldHash); err != nil {
			return err
		}
		if historyCount > 0 {
			if _, err := tx.ExecContext(ctx, `INSERT INTO password_history(account_kind,account_id,hash,created_at) VALUES('user',?,?,?)`, id, oldHash, changedAt.UTC()); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, `UPDATE users SET password_hash=?,password_changed_at=?,must_change_password=0,updated_at=? WHERE id=?`, passwordHash, changedAt.UTC(), changedAt.UTC(), id); err != nil {
			return err
		}
		if err := prunePasswordHistory(ctx, tx, "user", id, historyCount); err != nil {
			return err
		}
		result, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE id=? AND user_id=? AND expires_at>?`, tokenHash(oldSessionID), id, changedAt.UTC())
		if err != nil {
			return err
		}
		if count, err := result.RowsAffected(); err != nil || count != 1 {
			if err != nil {
				return err
			}
			return sql.ErrNoRows
		}
		createdAt := session.CreatedAt
		if createdAt.IsZero() {
			createdAt = changedAt.UTC()
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO sessions(id,user_id,data,must_change_password,saml_provider,saml_name_id,saml_session_index,expires_at,created_at) VALUES(?,?,?,0,?,?,?,?,?)`, tokenHash(session.ID), id, session.Data, nullableUserString(session.SAMLProvider), nullableUserString(session.SAMLNameID), nullableUserString(session.SAMLSessionIndex), session.ExpiresAt.UTC(), createdAt.UTC()); err != nil {
			return err
		}
		return nil
	})
}

func (s *SQLiteStore) ChangeAdminPasswordAndRotateSession(ctx context.Context, id int, passwordHash string, changedAt time.Time, historyCount int, oldSessionID string, session *model.AdminSession) error {
	if id <= 0 || passwordHash == "" || historyCount < 0 || oldSessionID == "" || session == nil || session.AdminID != id || session.ID == "" {
		return fmt.Errorf("invalid administrator password session rotation")
	}
	if err := s.ChangeAdminPassword(ctx, id, passwordHash, changedAt, historyCount); err != nil {
		return err
	}
	authMethod := session.AuthMethod
	if authMethod == "" {
		authMethod = "password"
	}
	createdAt := session.CreatedAt
	if createdAt.IsZero() {
		createdAt = changedAt.UTC()
	}
	err := s.WriteServer(ctx, func(tx sqlTransaction) error {
		result, err := tx.ExecContext(ctx, `DELETE FROM admin_sessions WHERE id=? AND admin_id=? AND expires_at>?`, oldSessionID, id, changedAt.UTC().Unix())
		if err != nil {
			return err
		}
		if count, err := result.RowsAffected(); err != nil || count != 1 {
			if err != nil {
				return err
			}
			return sql.ErrNoRows
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO admin_sessions(id,admin_id,auth_method,must_change_password,ip_address,user_agent,saml_provider,saml_name_id,saml_session_index,created_at,expires_at,last_active) VALUES(?,?,?,0,?,?,?,?,?,?,?,?)`, session.ID, id, authMethod, session.IPAddress, session.UserAgent, nullableUserString(session.SAMLProvider), nullableUserString(session.SAMLNameID), nullableUserString(session.SAMLSessionIndex), createdAt.UTC().Unix(), session.ExpiresAt.UTC().Unix(), changedAt.UTC().Unix())
		return err
	})
	if err != nil {
		return errors.Join(ErrAdminPasswordChangedSessionRotationFailed, err)
	}
	return nil
}

func prunePasswordHistory(ctx context.Context, tx sqlTransaction, kind, id string, count int) error {
	if count == 0 {
		_, err := tx.ExecContext(ctx, `DELETE FROM password_history WHERE account_kind=? AND account_id=?`, kind, id)
		return err
	}
	_, err := tx.ExecContext(ctx, `DELETE FROM password_history WHERE account_kind=? AND account_id=? AND rowid NOT IN (SELECT rowid FROM password_history WHERE account_kind=? AND account_id=? ORDER BY created_at DESC,rowid DESC LIMIT ?)`, kind, id, kind, id, count)
	return err
}
