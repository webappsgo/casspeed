package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// EncryptionKeyRotationStore persists the single-node at-rest key rotation state
// and migrates database ciphertext using a caller-supplied authenticated cipher.
type EncryptionKeyRotationStore interface {
	GetEncryptionKeyRotation(ctx context.Context) (string, time.Time, bool, error)
	BeginEncryptionKeyRotation(ctx context.Context, wrappedPrevious string, previousUntil time.Time) error
	ClearEncryptionKeyRotation(ctx context.Context) error
	ReencryptEncryptionKeyRows(ctx context.Context, transform func(table, id, field string, value []byte) ([]byte, error)) error
	ReencryptEncryptionKeyValue(ctx context.Context, table, field string, previousValue, currentValue []byte) (int64, error)
	CleanupEncryptionKeyRotation(ctx context.Context, now time.Time) (bool, error)
}

type EncryptionKeyRotationAuditIntent struct {
	Actor     string    `json:"actor"`
	Reason    string    `json:"reason"`
	SourceIP  string    `json:"source_ip"`
	StartedAt time.Time `json:"started_at"`
}

type EncryptionKeyRotationAuditStore interface {
	BeginEncryptionKeyRotationAuditIntent(context.Context, EncryptionKeyRotationAuditIntent) error
	GetEncryptionKeyRotationAuditIntent(context.Context) (EncryptionKeyRotationAuditIntent, bool, error)
	ClearEncryptionKeyRotationAuditIntent(context.Context) error
}

func (s *SQLiteStore) BeginEncryptionKeyRotationAuditIntent(ctx context.Context, intent EncryptionKeyRotationAuditIntent) error {
	if strings.TrimSpace(intent.Actor) == "" || strings.TrimSpace(intent.Reason) == "" || strings.TrimSpace(intent.SourceIP) == "" || intent.StartedAt.IsZero() {
		return errors.New("encryption-key rotation audit intent is invalid")
	}
	encoded, err := json.Marshal(intent)
	if err != nil {
		return fmt.Errorf("encode encryption-key rotation audit intent: %w", err)
	}
	updatedAt := intent.StartedAt.UTC().Format(time.RFC3339Nano)
	return writeStoreTransaction(ctx, s.server(), func(tx sqlTransaction) error {
		var count int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM app_secrets WHERE name='encryption_key_rotation_audit'`).Scan(&count); err != nil {
			return err
		}
		if count != 0 {
			return errors.New("encryption-key rotation audit intent already exists")
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO app_secrets(name,value,version,updated_at) VALUES('encryption_key_rotation_audit',?,1,?)`, string(encoded), updatedAt)
		return err
	})
}

func (s *SQLiteStore) GetEncryptionKeyRotationAuditIntent(ctx context.Context) (EncryptionKeyRotationAuditIntent, bool, error) {
	var encoded string
	err := s.server().QueryRowContext(ctx, `SELECT value FROM app_secrets WHERE name='encryption_key_rotation_audit'`).Scan(&encoded)
	if errors.Is(err, sql.ErrNoRows) {
		return EncryptionKeyRotationAuditIntent{}, false, nil
	}
	if err != nil {
		return EncryptionKeyRotationAuditIntent{}, false, err
	}
	var intent EncryptionKeyRotationAuditIntent
	if err := json.Unmarshal([]byte(encoded), &intent); err != nil || strings.TrimSpace(intent.Actor) == "" || strings.TrimSpace(intent.Reason) == "" || strings.TrimSpace(intent.SourceIP) == "" || intent.StartedAt.IsZero() {
		return EncryptionKeyRotationAuditIntent{}, false, errors.New("encryption-key rotation audit intent is invalid")
	}
	intent.StartedAt = intent.StartedAt.UTC()
	return intent, true, nil
}

func (s *SQLiteStore) ClearEncryptionKeyRotationAuditIntent(ctx context.Context) error {
	_, err := s.server().ExecContext(ctx, `DELETE FROM app_secrets WHERE name='encryption_key_rotation_audit'`)
	return err
}

// ClusterEncryptionKeyRotation is the encrypted cluster publication for one
// monotonic at-rest key version.
type ClusterEncryptionKeyRotation struct {
	WrappedCurrentKey  string
	CurrentVersion     int
	WrappedPreviousKey string
	PreviousUntil      time.Time
}

// ClusterEncryptionKeyRotationStore publishes and reads a shared key rotation.
type ClusterEncryptionKeyRotationStore interface {
	PublishClusterEncryptionKeyRotation(context.Context, ClusterEncryptionKeyRotation, time.Time) error
	GetClusterEncryptionKeyRotation(context.Context) (*ClusterEncryptionKeyRotation, error)
}

func (s *SQLiteStore) PublishClusterEncryptionKeyRotation(ctx context.Context, rotation ClusterEncryptionKeyRotation, now time.Time) error {
	if rotation.CurrentVersion < 2 || rotation.PreviousUntil.IsZero() || !strings.HasPrefix(rotation.WrappedCurrentKey, "enc:v1:") || !strings.HasPrefix(rotation.WrappedPreviousKey, "enc:v1:") {
		return errors.New("cluster encryption-key rotation publication is invalid")
	}
	database := s.server()
	updatedAt := now.UTC().Format(time.RFC3339Nano)
	_, isPostgres := database.dialect.(postgresQueryDialect)
	return writeStoreTransaction(ctx, database, func(tx sqlTransaction) error {
		if isPostgres {
			var acquired bool
			if err := tx.QueryRowContext(ctx, `SELECT pg_try_advisory_xact_lock(hashtext('rotate'), hashtext('encryption_key'))`).Scan(&acquired); err != nil {
				return fmt.Errorf("acquire cluster encryption-key rotation lock: %w", err)
			}
			if !acquired {
				return errors.New("cluster encryption-key rotation is already in progress")
			}
		} else {
			if _, err := tx.ExecContext(ctx, `INSERT INTO app_secrets(name,value,version,updated_at) VALUES('encryption_key_rotation_lock','locked',1,?) ON CONFLICT(name) DO NOTHING`, updatedAt); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `UPDATE app_secrets SET updated_at=updated_at WHERE name='encryption_key_rotation_lock'`); err != nil {
				return err
			}
		}
		var healthy, total int
		cutoff := now.UTC().Add(-90 * time.Second)
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM cluster_nodes WHERE status='healthy' AND last_heartbeat>=?`, cutoff).Scan(&healthy); err != nil {
			return fmt.Errorf("read healthy cluster nodes for key rotation quorum: %w", err)
		}
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM cluster_nodes`).Scan(&total); err != nil {
			return fmt.Errorf("read cluster size for key rotation quorum: %w", err)
		}
		if total == 0 {
			total, healthy = 1, 1
		}
		if healthy < total/2+1 {
			return errors.New("cluster.rotation_aborted_no_quorum")
		}
		var existing int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM app_secrets WHERE name IN ('encryption_key_previous','encryption_key_previous_until')`).Scan(&existing); err != nil {
			return err
		}
		if existing != 0 {
			return errors.New("previous encryption key is still retained")
		}
		var currentVersion sql.NullInt64
		if err := tx.QueryRowContext(ctx, `SELECT version FROM app_secrets WHERE name='encryption_key_cluster_version'`).Scan(&currentVersion); err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if currentVersion.Valid && rotation.CurrentVersion <= int(currentVersion.Int64) {
			return errors.New("cluster encryption-key version must increase monotonically")
		}
		values := map[string]struct {
			value   string
			version int
		}{
			"encryption_key_cluster_current": {rotation.WrappedCurrentKey, rotation.CurrentVersion},
			"encryption_key_cluster_version": {strconv.Itoa(rotation.CurrentVersion), rotation.CurrentVersion},
			"encryption_key_previous":        {rotation.WrappedPreviousKey, rotation.CurrentVersion},
			"encryption_key_previous_until":  {rotation.PreviousUntil.UTC().Format(time.RFC3339Nano), rotation.CurrentVersion},
		}
		for name, item := range values {
			if _, err := tx.ExecContext(ctx, `INSERT INTO app_secrets(name,value,version,updated_at) VALUES(?,?,?,?) ON CONFLICT(name) DO UPDATE SET value=excluded.value,version=excluded.version,updated_at=excluded.updated_at`, name, item.value, item.version, updatedAt); err != nil {
				return fmt.Errorf("publish cluster encryption-key rotation state: %w", err)
			}
		}
		if !isPostgres {
			if _, err := tx.ExecContext(ctx, `DELETE FROM app_secrets WHERE name='encryption_key_rotation_lock'`); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *SQLiteStore) GetClusterEncryptionKeyRotation(ctx context.Context) (*ClusterEncryptionKeyRotation, error) {
	var wrappedCurrent, wrappedPrevious, untilValue, versionValue sql.NullString
	err := s.server().QueryRowContext(ctx, `SELECT
		(SELECT value FROM app_secrets WHERE name='encryption_key_cluster_current'),
		(SELECT value FROM app_secrets WHERE name='encryption_key_cluster_version'),
		(SELECT value FROM app_secrets WHERE name='encryption_key_previous'),
		(SELECT value FROM app_secrets WHERE name='encryption_key_previous_until')`).Scan(&wrappedCurrent, &versionValue, &wrappedPrevious, &untilValue)
	if err != nil {
		return nil, err
	}
	if !wrappedCurrent.Valid && !versionValue.Valid && !wrappedPrevious.Valid && !untilValue.Valid {
		return nil, nil
	}
	version, parseErr := strconv.Atoi(versionValue.String)
	var until time.Time
	var timeErr error
	if untilValue.Valid {
		until, timeErr = time.Parse(time.RFC3339Nano, untilValue.String)
	}
	previousPairValid := wrappedPrevious.Valid == untilValue.Valid
	if !wrappedCurrent.Valid || !versionValue.Valid || !previousPairValid || parseErr != nil || timeErr != nil || version < 2 || !strings.HasPrefix(wrappedCurrent.String, "enc:v1:") || wrappedPrevious.Valid && !strings.HasPrefix(wrappedPrevious.String, "enc:v1:") {
		return nil, errors.New("shared cluster encryption-key rotation state is incomplete")
	}
	rotation := &ClusterEncryptionKeyRotation{WrappedCurrentKey: wrappedCurrent.String, CurrentVersion: version}
	if untilValue.Valid {
		rotation.WrappedPreviousKey = wrappedPrevious.String
		rotation.PreviousUntil = until.UTC()
	}
	return rotation, nil
}

func (s *SQLiteStore) GetEncryptionKeyRotation(ctx context.Context) (string, time.Time, bool, error) {
	var wrapped, untilValue sql.NullString
	err := s.server().QueryRowContext(ctx, `SELECT
		(SELECT value FROM app_secrets WHERE name='encryption_key_previous'),
		(SELECT value FROM app_secrets WHERE name='encryption_key_previous_until')`).Scan(&wrapped, &untilValue)
	if errors.Is(err, sql.ErrNoRows) || err == nil && (!wrapped.Valid || !untilValue.Valid) {
		var count int
		if err := s.server().QueryRowContext(ctx, `SELECT COUNT(*) FROM app_secrets WHERE name IN ('encryption_key_previous','encryption_key_previous_until')`).Scan(&count); err != nil {
			return "", time.Time{}, false, err
		}
		if count == 0 {
			return "", time.Time{}, false, nil
		}
		return "", time.Time{}, false, errors.New("encryption-key rotation state is incomplete")
	}
	if err != nil {
		return "", time.Time{}, false, err
	}
	until, err := time.Parse(time.RFC3339Nano, untilValue.String)
	if err != nil || len(wrapped.String) <= len("enc:v1:") || wrapped.String[:len("enc:v1:")] != "enc:v1:" {
		return "", time.Time{}, false, errors.New("encryption-key rotation state is invalid")
	}
	return wrapped.String, until.UTC(), true, nil
}

func (s *SQLiteStore) BeginEncryptionKeyRotation(ctx context.Context, wrappedPrevious string, previousUntil time.Time) error {
	if len(wrappedPrevious) <= len("enc:v1:") || wrappedPrevious[:len("enc:v1:")] != "enc:v1:" || previousUntil.IsZero() {
		return errors.New("encryption-key rotation state is invalid")
	}
	database := s.server()
	updatedAt := time.Now().UTC().Format(time.RFC3339Nano)
	return writeStoreTransaction(ctx, database, func(tx sqlTransaction) error {
		var count int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM app_secrets WHERE name IN ('encryption_key_previous','encryption_key_previous_until')`).Scan(&count); err != nil {
			return err
		}
		if count != 0 {
			return errors.New("previous encryption key is still retained")
		}
		for name, value := range map[string]string{
			"encryption_key_previous":       wrappedPrevious,
			"encryption_key_previous_until": previousUntil.UTC().Format(time.RFC3339Nano),
		} {
			if _, err := tx.ExecContext(ctx, `INSERT INTO app_secrets(name,value,version,updated_at) VALUES(?,?,1,?)`, name, value, updatedAt); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *SQLiteStore) ClearEncryptionKeyRotation(ctx context.Context) error {
	_, err := s.server().ExecContext(ctx, `DELETE FROM app_secrets WHERE name IN ('encryption_key_previous','encryption_key_previous_until')`)
	return err
}

func (s *SQLiteStore) CleanupEncryptionKeyRotation(ctx context.Context, now time.Time) (bool, error) {
	removed := false
	err := writeStoreTransaction(ctx, s.server(), func(tx sqlTransaction) error {
		removed = false
		var wrapped, untilValue sql.NullString
		err := tx.QueryRowContext(ctx, `SELECT (SELECT value FROM app_secrets WHERE name='encryption_key_previous'),(SELECT value FROM app_secrets WHERE name='encryption_key_previous_until')`).Scan(&wrapped, &untilValue)
		if errors.Is(err, sql.ErrNoRows) || err == nil && (!wrapped.Valid || !untilValue.Valid) {
			var count int
			if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM app_secrets WHERE name IN ('encryption_key_previous','encryption_key_previous_until')`).Scan(&count); err != nil {
				return err
			}
			if count == 0 {
				return nil
			}
			return errors.New("encryption-key rotation state is incomplete")
		}
		if err != nil {
			return err
		}
		until, err := time.Parse(time.RFC3339Nano, untilValue.String)
		if err != nil || len(wrapped.String) <= len("enc:v1:") || !strings.HasPrefix(wrapped.String, "enc:v1:") {
			return errors.New("encryption-key rotation state is invalid")
		}
		if now.Before(until) {
			return nil
		}
		result, err := tx.ExecContext(ctx, `DELETE FROM app_secrets WHERE name IN ('encryption_key_previous','encryption_key_previous_until')`)
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		removed = count > 0
		return err
	})
	return removed, err
}

func (s *SQLiteStore) ReencryptEncryptionKeyRows(ctx context.Context, transform func(table, id, field string, value []byte) ([]byte, error)) error {
	if transform == nil {
		return errors.New("encryption-key row transformer is required")
	}
	if s.server() == s.db {
		return reencryptDatabaseRows(ctx, s.db, transform, true, true)
	}
	for _, database := range []struct {
		db            *instrumentedDB
		totp, reports bool
	}{{s.db, true, false}, {s.server(), false, true}} {
		if err := reencryptDatabaseRows(ctx, database.db, transform, database.totp, database.reports); err != nil {
			return err
		}
	}
	return nil
}

func (s *SQLiteStore) ReencryptEncryptionKeyValue(ctx context.Context, table, field string, previousValue, currentValue []byte) (int64, error) {
	if len(previousValue) == 0 || len(currentValue) == 0 {
		return 0, errors.New("encrypted value migration is incomplete")
	}
	database := s.db
	var query string
	var oldValue, newValue any
	switch {
	case table == "totp_secrets" && field == "secret":
		query = `UPDATE totp_secrets SET secret=? WHERE secret=?`
		oldValue, newValue = string(previousValue), string(currentValue)
	case table == "external_auth_transactions" && (field == "nonce_ciphertext" || field == "pkce_verifier_ciphertext" || field == "result_ciphertext"):
		query = `UPDATE external_auth_transactions SET ` + field + `=? WHERE ` + field + `=?`
		oldValue, newValue = string(previousValue), string(currentValue)
	case table == "security_reports" && field == "body_enc":
		database = s.server()
		query = `UPDATE security_reports SET body_enc=? WHERE body_alg='aes-256-gcm' AND body_enc=?`
		oldValue, newValue = previousValue, currentValue
	case table == "security_reports" && field == "contact_enc":
		database = s.server()
		query = `UPDATE security_reports SET contact_enc=? WHERE contact_enc=?`
		oldValue, newValue = previousValue, currentValue
	default:
		return 0, errors.New("encrypted value migration target is unsupported")
	}
	result, err := database.ExecContext(ctx, query, newValue, oldValue)
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}

type encryptionRow struct {
	table, id, field string
	value            []byte
}

func reencryptDatabaseRows(ctx context.Context, database *instrumentedDB, transform func(table, id, field string, value []byte) ([]byte, error), includeTOTP, includeReports bool) error {
	queries := []struct {
		table, id, field, selectSQL, updateSQL string
	}{}
	if includeTOTP {
		queries = append(queries,
			struct{ table, id, field, selectSQL, updateSQL string }{"totp_secrets", "id", "secret", `SELECT id,secret FROM totp_secrets ORDER BY id LIMIT 500 OFFSET ?`, `UPDATE totp_secrets SET secret=? WHERE id=?`},
			struct{ table, id, field, selectSQL, updateSQL string }{"external_auth_transactions", "request_id_hash", "nonce_ciphertext", `SELECT request_id_hash,nonce_ciphertext FROM external_auth_transactions WHERE nonce_ciphertext<>'' ORDER BY request_id_hash LIMIT 500 OFFSET ?`, `UPDATE external_auth_transactions SET nonce_ciphertext=? WHERE request_id_hash=?`},
			struct{ table, id, field, selectSQL, updateSQL string }{"external_auth_transactions", "request_id_hash", "pkce_verifier_ciphertext", `SELECT request_id_hash,pkce_verifier_ciphertext FROM external_auth_transactions WHERE pkce_verifier_ciphertext<>'' ORDER BY request_id_hash LIMIT 500 OFFSET ?`, `UPDATE external_auth_transactions SET pkce_verifier_ciphertext=? WHERE request_id_hash=?`},
			struct{ table, id, field, selectSQL, updateSQL string }{"external_auth_transactions", "request_id_hash", "result_ciphertext", `SELECT request_id_hash,result_ciphertext FROM external_auth_transactions WHERE result_ciphertext<>'' ORDER BY request_id_hash LIMIT 500 OFFSET ?`, `UPDATE external_auth_transactions SET result_ciphertext=? WHERE request_id_hash=?`},
		)
	}
	if includeReports {
		queries = append(queries,
			struct{ table, id, field, selectSQL, updateSQL string }{"security_reports", "tracking_id", "body_enc", `SELECT tracking_id,body_enc FROM security_reports WHERE body_alg='aes-256-gcm' ORDER BY tracking_id LIMIT 500 OFFSET ?`, `UPDATE security_reports SET body_enc=? WHERE tracking_id=?`},
			struct{ table, id, field, selectSQL, updateSQL string }{"security_reports", "tracking_id", "contact_enc", `SELECT tracking_id,contact_enc FROM security_reports WHERE contact_enc IS NOT NULL ORDER BY tracking_id LIMIT 500 OFFSET ?`, `UPDATE security_reports SET contact_enc=? WHERE tracking_id=?`},
		)
	}
	for _, query := range queries {
		for offset := 0; ; {
			batch := make([]encryptionRow, 0, 500)
			if err := database.Read(ctx, func(reader ReadQuerier) error {
				rows, err := reader.QueryContext(ctx, query.selectSQL, offset)
				if err != nil {
					return fmt.Errorf("list encrypted %s rows: %w", query.table, err)
				}
				for rows.Next() {
					var id string
					var value []byte
					if err := rows.Scan(&id, &value); err != nil {
						_ = rows.Close()
						return fmt.Errorf("read encrypted %s row: %w", query.table, err)
					}
					batch = append(batch, encryptionRow{table: query.table, id: fmt.Sprint(id), field: query.field, value: append([]byte(nil), value...)})
				}
				if err := rows.Err(); err != nil {
					_ = rows.Close()
					return fmt.Errorf("read encrypted %s rows: %w", query.table, err)
				}
				return rows.Close()
			}); err != nil {
				return err
			}
			if len(batch) == 0 {
				break
			}
			updatedRows := make([]struct {
				id    string
				value any
				old   any
			}, 0, len(batch))
			for _, row := range batch {
				reencrypted, err := transform(row.table, row.id, row.field, row.value)
				if err != nil {
					return fmt.Errorf("reencrypt %s row %s field %s: %w", row.table, row.id, row.field, err)
				}
				var updated any = reencrypted
				oldValue := any(row.value)
				if query.field != "body_enc" && query.field != "contact_enc" {
					updated = string(reencrypted)
					oldValue = string(row.value)
				}
				updatedRows = append(updatedRows, struct {
					id    string
					value any
					old   any
				}{row.id, updated, oldValue})
			}
			if err := writeStoreTransaction(ctx, database, func(tx sqlTransaction) error {
				for _, row := range updatedRows {
					result, err := tx.ExecContext(ctx, query.updateSQL+` AND `+query.field+`=?`, row.value, row.id, row.old)
					if err != nil {
						return fmt.Errorf("save reencrypted %s row %s: %w", query.table, row.id, err)
					}
					count, err := result.RowsAffected()
					if err != nil {
						return err
					}
					if count != 1 {
						return fmt.Errorf("encrypted %s row %s changed during key rotation", query.table, row.id)
					}
				}
				return nil
			}); err != nil {
				return err
			}
			if len(batch) < 500 {
				break
			}
			offset += len(batch)
			select {
			case <-time.After(10 * time.Millisecond):
			case <-ctx.Done():
				return ctx.Err()
			}
		}
	}
	return nil
}
