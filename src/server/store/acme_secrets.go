package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// ACMEDNSValidationStore records when the configured DNS provider last issued a certificate.
type ACMEDNSValidationStore interface {
	SetACMEDNSValidatedAt(context.Context, time.Time) error
	ClearACMEDNSValidatedAt(context.Context) error
	GetACMEDNSValidatedAt(context.Context) (*time.Time, error)
}

// ACMECertificateAttemptStore retains the latest bounded ACME attempt result.
type ACMECertificateAttemptStore interface {
	SetACMECertificateAttempt(context.Context, time.Time, string) error
	GetACMECertificateAttempt(context.Context) (*time.Time, string, error)
}

// SetACMECertificateAttempt atomically records attempt time and sanitized error class.
func (s *SchedulerSQLiteStore) SetACMECertificateAttempt(ctx context.Context, attemptedAt time.Time, errorCode string) error {
	if attemptedAt.IsZero() {
		return errors.New("ACME attempt time is required")
	}
	if errorCode != "" && !validACMEErrorCode(errorCode) {
		return errors.New("ACME error class is invalid")
	}
	updatedAt := time.Now().UTC().Format(time.RFC3339Nano)
	return writeStoreTransaction(ctx, s.db, func(tx sqlTransaction) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO app_secrets(name,value,updated_at)
		VALUES('ssl_last_attempt_at',?,?)
			ON CONFLICT(name) DO UPDATE SET value=excluded.value,updated_at=excluded.updated_at`, attemptedAt.UTC().Format(time.RFC3339), updatedAt); err != nil {
			return err
		}
		if errorCode == "" {
			if _, err := tx.ExecContext(ctx, `DELETE FROM app_secrets WHERE name='ssl_last_error_code'`); err != nil {
				return err
			}
			return nil
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO app_secrets(name,value,updated_at)
		VALUES('ssl_last_error_code',?,?)
			ON CONFLICT(name) DO UPDATE SET value=excluded.value,updated_at=excluded.updated_at`, errorCode, updatedAt); err != nil {
			return err
		}
		return nil
	})
}

// GetACMECertificateAttempt returns the persisted attempt time and error class.
func (s *SchedulerSQLiteStore) GetACMECertificateAttempt(ctx context.Context) (*time.Time, string, error) {
	var attemptValue, errorCode sql.NullString
	if err := s.db.QueryRowContext(ctx, `SELECT
		(SELECT value FROM app_secrets WHERE name='ssl_last_attempt_at'),
		(SELECT value FROM app_secrets WHERE name='ssl_last_error_code')`).Scan(&attemptValue, &errorCode); err != nil {
		return nil, "", err
	}
	var attemptedAt *time.Time
	if attemptValue.Valid {
		parsed, err := time.Parse(time.RFC3339, attemptValue.String)
		if err != nil {
			return nil, "", err
		}
		parsed = parsed.UTC()
		attemptedAt = &parsed
	}
	if errorCode.Valid && !validACMEErrorCode(errorCode.String) {
		return attemptedAt, "unknown", nil
	}
	return attemptedAt, errorCode.String, nil
}

func validACMEErrorCode(code string) bool {
	switch code {
	case "account", "challenge", "configuration", "domain", "issuance", "provider", "storage", "unknown":
		return true
	default:
		return false
	}
}

// SetACMEDNSValidatedAt records a successful DNS-01 certificate issuance or renewal.
func (s *SchedulerSQLiteStore) SetACMEDNSValidatedAt(ctx context.Context, validatedAt time.Time) error {
	if validatedAt.IsZero() {
		return errors.New("DNS validation time is required")
	}
	updatedAt := time.Now().UTC().Format(time.RFC3339Nano)
	_, err := s.db.ExecContext(ctx, `INSERT INTO app_secrets(name, value, updated_at)
		VALUES('dns_validated_at', ?, ?)
		ON CONFLICT(name) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at`, validatedAt.UTC().Format(time.RFC3339), updatedAt)
	return err
}

// ClearACMEDNSValidatedAt removes the validation record after provider credentials change.
func (s *SchedulerSQLiteStore) ClearACMEDNSValidatedAt(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM app_secrets WHERE name='dns_validated_at'`)
	return err
}

// GetACMEDNSValidatedAt returns the most recent DNS-01 issuance time.
func (s *SchedulerSQLiteStore) GetACMEDNSValidatedAt(ctx context.Context) (*time.Time, error) {
	var value string
	err := s.db.QueryRowContext(ctx, `SELECT value FROM app_secrets WHERE name='dns_validated_at'`).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	parsed, err := time.Parse(time.RFC3339, value)
	if err != nil {
		return nil, err
	}
	parsed = parsed.UTC()
	return &parsed, nil
}
