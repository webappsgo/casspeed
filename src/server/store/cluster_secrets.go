package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"strings"
)

var ErrClusterSecretConflict = errors.New("cluster secret version conflict")

type ClusterSecretEntry struct {
	Key       string
	ValueEnc  string
	Version   int64
	UpdatedAt string
	UpdatedBy string
}

// ClusterSecretsStore persists encrypted cluster secret values without
// providing a plaintext access path.
type ClusterSecretsStore interface {
	ListClusterSecrets(context.Context) ([]ClusterSecretEntry, int64, error)
	GetClusterSecret(context.Context, string) (ClusterSecretEntry, bool, error)
	SeedClusterSecrets(context.Context, map[string]string, string) (bool, error)
	CompareAndSwapClusterSecret(context.Context, string, string, int64, string) (int64, error)
	DeleteClusterSecret(context.Context, string, int64) (int64, error)
}

func validateClusterSecret(key, valueEnc, updatedBy string) error {
	if key == "" || len(key) > 255 || strings.TrimSpace(key) != key {
		return errors.New("cluster secret key must be 1-255 non-padded characters")
	}
	if key == "server.security.encryption_key" {
		return errors.New("the cluster encryption key cannot be stored as a cluster secret")
	}
	if !strings.HasPrefix(valueEnc, "enc:v1:") || len(valueEnc) == len("enc:v1:") {
		return errors.New("cluster secret value must be an enc:v1 encrypted value")
	}
	if updatedBy == "" || len(updatedBy) > 255 || strings.TrimSpace(updatedBy) != updatedBy {
		return errors.New("cluster secret updated_by must be 1-255 non-padded characters")
	}
	return nil
}

func (s *SQLiteStore) ListClusterSecrets(ctx context.Context) ([]ClusterSecretEntry, int64, error) {
	entries := make([]ClusterSecretEntry, 0)
	var version int64
	keyColumn := sharedConfigKeyColumn(s.dialect)
	tx, err := s.server().BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = tx.Rollback() }()
	if err := tx.QueryRowContext(ctx, `SELECT version FROM srv_secrets_meta WHERE id=1`).Scan(&version); err != nil {
		return nil, 0, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT `+keyColumn+`,value_enc,version,updated_at,updated_by FROM srv_secrets ORDER BY `+keyColumn)
	if err != nil {
		return nil, 0, err
	}
	for rows.Next() {
		var entry ClusterSecretEntry
		if err := rows.Scan(&entry.Key, &entry.ValueEnc, &entry.Version, &entry.UpdatedAt, &entry.UpdatedBy); err != nil {
			_ = rows.Close()
			return nil, 0, err
		}
		entries = append(entries, entry)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, 0, err
	}
	if err := rows.Close(); err != nil {
		return nil, 0, err
	}
	if err := tx.Commit(); err != nil {
		return nil, 0, err
	}
	return entries, version, nil
}

func (s *SQLiteStore) GetClusterSecret(ctx context.Context, key string) (ClusterSecretEntry, bool, error) {
	var entry ClusterSecretEntry
	err := s.server().QueryRowContext(ctx, `SELECT `+sharedConfigKeyColumn(s.dialect)+`,value_enc,version,updated_at,updated_by FROM srv_secrets WHERE `+sharedConfigKeyColumn(s.dialect)+`=?`, key).
		Scan(&entry.Key, &entry.ValueEnc, &entry.Version, &entry.UpdatedAt, &entry.UpdatedBy)
	if errors.Is(err, sql.ErrNoRows) {
		return ClusterSecretEntry{}, false, nil
	}
	return entry, err == nil, err
}

func (s *SQLiteStore) SeedClusterSecrets(ctx context.Context, values map[string]string, updatedBy string) (bool, error) {
	keys := make([]string, 0, len(values))
	for key, value := range values {
		if err := validateClusterSecret(key, value, updatedBy); err != nil {
			return false, fmt.Errorf("invalid cluster secret %q: %w", key, err)
		}
		keys = append(keys, key)
	}
	sort.Strings(keys)
	seeded := false
	err := writeStoreTransaction(ctx, s.server(), func(tx sqlTransaction) error {
		if _, err := tx.ExecContext(ctx, `UPDATE srv_secrets_meta SET version=version WHERE id=1`); err != nil {
			return err
		}
		var count int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM srv_secrets`).Scan(&count); err != nil {
			return err
		}
		var version int64
		if err := tx.QueryRowContext(ctx, `SELECT version FROM srv_secrets_meta WHERE id=1`).Scan(&version); err != nil {
			return err
		}
		if count != 0 || version != 0 || len(keys) == 0 {
			return nil
		}
		version++
		keyColumn := sharedConfigKeyColumn(s.dialect)
		for _, key := range keys {
			if _, err := tx.ExecContext(ctx, `INSERT INTO srv_secrets(`+keyColumn+`,value_enc,version,updated_by) VALUES(?,?,?,?)`, key, values[key], version, updatedBy); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, `UPDATE srv_secrets_meta SET version=?,updated_at=CURRENT_TIMESTAMP WHERE id=1`, version); err != nil {
			return err
		}
		seeded = true
		return nil
	})
	return seeded, err
}

func (s *SQLiteStore) CompareAndSwapClusterSecret(ctx context.Context, key, valueEnc string, expectedVersion int64, updatedBy string) (int64, error) {
	if err := validateClusterSecret(key, valueEnc, updatedBy); err != nil {
		return 0, err
	}
	var newVersion int64
	err := writeStoreTransaction(ctx, s.server(), func(tx sqlTransaction) error {
		if _, err := tx.ExecContext(ctx, `UPDATE srv_secrets_meta SET version=version WHERE id=1`); err != nil {
			return err
		}
		var actualVersion int64
		err := tx.QueryRowContext(ctx, `SELECT version FROM srv_secrets WHERE `+sharedConfigKeyColumn(s.dialect)+`=?`, key).Scan(&actualVersion)
		if errors.Is(err, sql.ErrNoRows) {
			actualVersion = 0
		} else if err != nil {
			return err
		}
		if actualVersion != expectedVersion {
			return fmt.Errorf("%w: key %q is at version %d, expected %d", ErrClusterSecretConflict, key, actualVersion, expectedVersion)
		}
		var globalVersion int64
		if err := tx.QueryRowContext(ctx, `SELECT version FROM srv_secrets_meta WHERE id=1`).Scan(&globalVersion); err != nil {
			return err
		}
		newVersion = globalVersion + 1
		keyColumn := sharedConfigKeyColumn(s.dialect)
		if _, err := tx.ExecContext(ctx, `DELETE FROM srv_secrets WHERE `+keyColumn+`=?`, key); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO srv_secrets(`+keyColumn+`,value_enc,version,updated_by) VALUES(?,?,?,?)`, key, valueEnc, newVersion, updatedBy); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `UPDATE srv_secrets_meta SET version=?,updated_at=CURRENT_TIMESTAMP WHERE id=1`, newVersion)
		return err
	})
	return newVersion, err
}

func (s *SQLiteStore) DeleteClusterSecret(ctx context.Context, key string, expectedVersion int64) (int64, error) {
	if key == "" || key == "server.security.encryption_key" {
		return 0, errors.New("invalid cluster secret key")
	}
	var newVersion int64
	err := writeStoreTransaction(ctx, s.server(), func(tx sqlTransaction) error {
		if _, err := tx.ExecContext(ctx, `UPDATE srv_secrets_meta SET version=version WHERE id=1`); err != nil {
			return err
		}
		var actualVersion int64
		if err := tx.QueryRowContext(ctx, `SELECT version FROM srv_secrets WHERE `+sharedConfigKeyColumn(s.dialect)+`=?`, key).Scan(&actualVersion); err != nil {
			if errors.Is(err, sql.ErrNoRows) && expectedVersion == 0 {
				return nil
			}
			return err
		}
		if actualVersion != expectedVersion {
			return fmt.Errorf("%w: key %q is at version %d, expected %d", ErrClusterSecretConflict, key, actualVersion, expectedVersion)
		}
		var globalVersion int64
		if err := tx.QueryRowContext(ctx, `SELECT version FROM srv_secrets_meta WHERE id=1`).Scan(&globalVersion); err != nil {
			return err
		}
		newVersion = globalVersion + 1
		if _, err := tx.ExecContext(ctx, `DELETE FROM srv_secrets WHERE `+sharedConfigKeyColumn(s.dialect)+`=?`, key); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `UPDATE srv_secrets_meta SET version=?,updated_at=CURRENT_TIMESTAMP WHERE id=1`, newVersion)
		return err
	})
	return newVersion, err
}

var _ ClusterSecretsStore = (*SQLiteStore)(nil)
