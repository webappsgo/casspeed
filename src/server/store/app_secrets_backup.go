package store

import (
	"context"
	"errors"
	"strings"
	"time"
)

// AppSecret is one durable application secret row included in a backup.
type AppSecret struct {
	Name      string    `json:"name"`
	Value     string    `json:"value"`
	Version   int       `json:"version"`
	UpdatedAt time.Time `json:"updated_at"`
}

// ListAppSecrets returns every application secret, including rotation grace rows.
func (s *SQLiteStore) ListAppSecrets(ctx context.Context) (secrets []AppSecret, resultErr error) {
	if s == nil || s.server() == nil {
		return nil, errors.New("application secret database is unavailable")
	}
	rows, err := s.server().QueryContext(ctx, `SELECT name,value,version,updated_at FROM app_secrets ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer func() {
		resultErr = errors.Join(resultErr, rows.Close())
	}()
	secrets = make([]AppSecret, 0)
	for rows.Next() {
		var item AppSecret
		var updated any
		if err := rows.Scan(&item.Name, &item.Value, &item.Version, &updated); err != nil {
			return nil, err
		}
		item.UpdatedAt, err = parseAppSecretUpdatedAt(updated)
		if err != nil {
			return nil, err
		}
		secrets = append(secrets, item)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return secrets, nil
}

// RestoreAppSecrets replaces the table on SQLite or seeds an empty remote table.
// Remote stores preserve all existing secret rows because they are shared by nodes.
func (s *SQLiteStore) RestoreAppSecrets(ctx context.Context, secrets []AppSecret, replace bool) (bool, error) {
	if s == nil || s.server() == nil {
		return false, errors.New("application secret database is unavailable")
	}
	for _, item := range secrets {
		if strings.TrimSpace(item.Name) == "" || strings.TrimSpace(item.Value) == "" || item.Version < 1 || item.UpdatedAt.IsZero() {
			return false, errors.New("backup application secret row is invalid")
		}
	}
	installed := false
	err := s.WriteServer(ctx, func(tx sqlTransaction) error {
		if !replace {
			var count int
			if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM app_secrets`).Scan(&count); err != nil {
				return err
			}
			if count != 0 {
				return nil
			}
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM app_secrets`); err != nil {
			return err
		}
		for _, item := range secrets {
			if _, err := tx.ExecContext(ctx, `INSERT INTO app_secrets(name,value,version,updated_at) VALUES(?,?,?,?)`, item.Name, item.Value, item.Version, item.UpdatedAt.UTC().Format(time.RFC3339Nano)); err != nil {
				return err
			}
		}
		installed = true
		return nil
	})
	return installed, err
}

func parseAppSecretUpdatedAt(raw any) (time.Time, error) {
	if value, ok := raw.(time.Time); ok {
		return value.UTC(), nil
	}
	value, ok := raw.(string)
	if !ok {
		if bytes, valid := raw.([]byte); valid {
			value, ok = string(bytes), true
		}
	}
	if !ok {
		return time.Time{}, errors.New("stored application secret timestamp is invalid")
	}
	parsed, err := time.Parse(time.RFC3339Nano, value)
	if err == nil {
		return parsed, nil
	}
	parsed, legacyErr := time.Parse("2006-01-02 15:04:05-07:00", value)
	if legacyErr == nil {
		return parsed, nil
	}
	for _, layout := range []string{"2006-01-02 15:04:05", "2006-01-02 15:04:05.999999999"} {
		if parsed, legacyErr := time.ParseInLocation(layout, value, time.UTC); legacyErr == nil {
			return parsed, nil
		}
	}
	return time.Time{}, errors.New("stored application secret timestamp is invalid")
}
