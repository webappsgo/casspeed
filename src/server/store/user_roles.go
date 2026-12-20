package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/casapps/casspeed/src/server/model"
)

var builtInUserRoles = []model.ServerRole{
	{ID: 1, Name: "admin", Permissions: []string{"read", "write", "delete", "moderate"}, BuiltIn: true},
	{ID: 2, Name: "moderator", Permissions: []string{"read", "write", "moderate"}, BuiltIn: true},
	{ID: 3, Name: "user", Permissions: []string{"read"}, BuiltIn: true},
}

func (s *SQLiteStore) InitializeUserRoles(ctx context.Context, configured []model.ServerRole) error {
	type encodedRole struct {
		id                int64
		name, permissions string
		builtin           bool
	}
	roles := make([]encodedRole, 0, len(builtInUserRoles)+len(configured))
	for _, role := range builtInUserRoles {
		permissions, err := json.Marshal(role.Permissions)
		if err != nil {
			return err
		}
		roles = append(roles, encodedRole{id: role.ID, name: role.Name, permissions: string(permissions), builtin: true})
	}
	for _, role := range configured {
		if role.Name == "admin" || role.Name == "moderator" || role.Name == "user" {
			continue
		}
		permissions, err := json.Marshal(role.Permissions)
		if err != nil {
			return err
		}
		roles = append(roles, encodedRole{name: role.Name, permissions: string(permissions)})
	}
	if err := writeStoreTransactionWithTimeout(ctx, s.db, 5*time.Minute, func(tx sqlTransaction) error {
		if _, err := tx.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (name TEXT PRIMARY KEY, applied_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP)`); err != nil {
			return err
		}
		for _, role := range roles {
			if role.builtin {
				if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO server_roles(id,name,permissions_json,builtin) VALUES(?,?,?,1)`, role.id, role.name, role.permissions); err != nil {
					return err
				}
			}
		}
		var seeded int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM schema_migrations WHERE name='server_roles_config_seed'`).Scan(&seeded); err != nil {
			return err
		}
		if seeded == 0 {
			for _, role := range roles {
				if role.builtin {
					continue
				}
				if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO server_roles(name,permissions_json,builtin) VALUES(?,?,0)`, role.name, role.permissions); err != nil {
					return err
				}
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO schema_migrations(name) VALUES('server_roles_config_seed')`); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return err
	}
	type legacyRole struct {
		userID int64
		name   string
	}
	for {
		var pending []legacyRole
		if err := writeStoreTransaction(ctx, s.db, func(tx sqlTransaction) error {
			pending = nil
			rows, err := tx.QueryContext(ctx, `SELECT id,role FROM users WHERE role_id IS NULL ORDER BY id LIMIT 500`)
			if err != nil {
				return err
			}
			for rows.Next() {
				var item legacyRole
				if err := rows.Scan(&item.userID, &item.name); err != nil {
					_ = rows.Close()
					return err
				}
				pending = append(pending, item)
			}
			if err := rows.Err(); err != nil {
				_ = rows.Close()
				return err
			}
			if err := rows.Close(); err != nil {
				return err
			}
			for _, item := range pending {
				var roleID int64
				if err := tx.QueryRowContext(ctx, `SELECT id FROM server_roles WHERE name=?`, item.name).Scan(&roleID); err != nil {
					return fmt.Errorf("user %d has an unknown role %q: %w", item.userID, item.name, err)
				}
				result, err := tx.ExecContext(ctx, `UPDATE users SET role_id=? WHERE id=? AND role_id IS NULL`, roleID, item.userID)
				if err != nil {
					return err
				}
				count, err := result.RowsAffected()
				if err != nil || count != 1 {
					return errors.Join(fmt.Errorf("user %d has an unknown role %q", item.userID, item.name), err)
				}
			}
			return nil
		}); err != nil {
			return err
		}
		if len(pending) < 500 {
			break
		}
		select {
		case <-time.After(10 * time.Millisecond):
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	var invalidReferences int
	if err := s.Read(ctx, func(reader ReadQuerier) error {
		return reader.QueryRowContext(ctx, `SELECT COUNT(*) FROM users LEFT JOIN server_roles ON server_roles.id=users.role_id WHERE users.role_id IS NOT NULL AND (server_roles.id IS NULL OR server_roles.name<>users.role)`).Scan(&invalidReferences)
	}); err != nil {
		return err
	}
	if invalidReferences > 0 {
		return fmt.Errorf("%d users have unknown or mismatched role references", invalidReferences)
	}
	return nil
}

func (s *SQLiteStore) ListUserRoles(ctx context.Context) ([]model.ServerRole, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id,name,permissions_json,builtin,strftime('%Y-%m-%dT%H:%M:%fZ',created_at,'unixepoch'),strftime('%Y-%m-%dT%H:%M:%fZ',updated_at,'unixepoch') FROM server_roles ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	roles := make([]model.ServerRole, 0)
	for rows.Next() {
		var role model.ServerRole
		var permissions, createdAt, updatedAt string
		if err := rows.Scan(&role.ID, &role.Name, &permissions, &role.BuiltIn, &createdAt, &updatedAt); err != nil {
			return nil, err
		}
		role.CreatedAt, err = time.Parse(time.RFC3339Nano, createdAt)
		if err != nil {
			return nil, err
		}
		role.UpdatedAt, err = time.Parse(time.RFC3339Nano, updatedAt)
		if err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(permissions), &role.Permissions); err != nil {
			return nil, fmt.Errorf("decode permissions for role %d: %w", role.ID, err)
		}
		roles = append(roles, role)
	}
	return roles, rows.Err()
}

func (s *SQLiteStore) CreateUserRole(ctx context.Context, role *model.ServerRole) error {
	if role == nil || role.Name == "" || role.BuiltIn {
		return errors.New("invalid custom role")
	}
	permissions, err := json.Marshal(role.Permissions)
	if err != nil {
		return err
	}
	result, err := s.db.ExecContext(ctx, `INSERT INTO server_roles(name,permissions_json,builtin) VALUES(?,?,0)`, role.Name, string(permissions))
	if err != nil {
		return err
	}
	role.ID, err = result.LastInsertId()
	return err
}

func (s *SQLiteStore) UpdateUserRole(ctx context.Context, role *model.ServerRole) error {
	if role == nil || role.ID < 1 || role.BuiltIn {
		return errors.New("invalid custom role")
	}
	permissions, err := json.Marshal(role.Permissions)
	if err != nil {
		return err
	}
	result, err := s.db.ExecContext(ctx, `UPDATE server_roles SET permissions_json=?,updated_at=strftime('%s','now') WHERE id=? AND builtin=0`, string(permissions), role.ID)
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
}

func (s *SQLiteStore) DeleteUserRoleAndReassign(ctx context.Context, roleID, replacementID int64) error {
	if roleID < 1 || replacementID < 1 || roleID == replacementID {
		return errors.New("invalid role reassignment")
	}
	return writeStoreTransaction(ctx, s.db, func(tx sqlTransaction) error {
		var builtin, replacementExists int
		if err := tx.QueryRowContext(ctx, `SELECT builtin FROM server_roles WHERE id=?`, roleID).Scan(&builtin); err != nil {
			return err
		}
		if builtin != 0 {
			return errors.New("built-in roles are immutable")
		}
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM server_roles WHERE id=?`, replacementID).Scan(&replacementExists); err != nil {
			return err
		}
		if replacementExists != 1 {
			return sql.ErrNoRows
		}
		if _, err := tx.ExecContext(ctx, `UPDATE users SET role_id=?,role=(SELECT name FROM server_roles WHERE id=?) WHERE role_id=?`, replacementID, replacementID, roleID); err != nil {
			return err
		}
		result, err := tx.ExecContext(ctx, `DELETE FROM server_roles WHERE id=? AND builtin=0`, roleID)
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

func (s *SQLiteStore) userRoleID(ctx context.Context, queryer interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, name string) (int64, error) {
	var id int64
	if err := queryer.QueryRowContext(ctx, `SELECT id FROM server_roles WHERE name=?`, name).Scan(&id); err != nil {
		return 0, err
	}
	return id, nil
}
