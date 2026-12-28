package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

const cookieSigningKeyRotationAge = 90 * 24 * time.Hour

// CookieSigningKeyRotationAuditIntent preserves the actor and reason until the rotation audit is durable.
type CookieSigningKeyRotationAuditIntent struct {
	Actor     string    `json:"actor"`
	Reason    string    `json:"reason"`
	SourceIP  string    `json:"source_ip"`
	StartedAt time.Time `json:"started_at"`
}

// CookieSigningKeyRotationResult describes the outcome of one due check.
type CookieSigningKeyRotationResult struct {
	Created            bool
	Rotated            bool
	PreviousExists     bool
	InvalidUpdatedAt   bool
	UpdatedAtValue     string
}

// CookieSigningKeyRotationStore persists cookie signing-key rotations and their audit intent.
type CookieSigningKeyRotationStore interface {
	RotateCookieSigningKeyIfDue(context.Context, time.Time) (CookieSigningKeyRotationResult, error)
	GetCookieSigningKeyRotationAuditIntent(context.Context) (CookieSigningKeyRotationAuditIntent, bool, error)
	ClearCookieSigningKeyRotationAuditIntent(context.Context) error
}

// RotateCookieSigningKeyIfDue creates a missing key or rotates one that is at least 90 days old.
func (s *SQLiteStore) RotateCookieSigningKeyIfDue(ctx context.Context, now time.Time) (CookieSigningKeyRotationResult, error) {
	if s == nil || s.server() == nil {
		return CookieSigningKeyRotationResult{}, errors.New("application secret database is unavailable")
	}
	if now.IsZero() {
		return CookieSigningKeyRotationResult{}, errors.New("cookie signing-key rotation time is invalid")
	}
	now = now.UTC()
	updatedAt := now.Format(time.RFC3339)
	result := CookieSigningKeyRotationResult{}
	err := s.WriteServer(ctx, func(tx sqlTransaction) error {
		var current string
		var version int
		var storedAt any
		err := tx.QueryRowContext(ctx, `SELECT value,version,updated_at FROM app_secrets WHERE name='cookie_signing_key'`).Scan(&current, &version, &storedAt)
		if errors.Is(err, sql.ErrNoRows) {
			secret := make([]byte, 32)
			if _, err := rand.Read(secret); err != nil {
				return fmt.Errorf("generate cookie signing key: %w", err)
			}
			_, err := tx.ExecContext(ctx, `INSERT INTO app_secrets(name,value,version,updated_at) VALUES('cookie_signing_key',?,1,?)`, base64.StdEncoding.EncodeToString(secret), updatedAt)
			if err == nil {
				result.Created = true
			}
			return err
		}
		if err != nil {
			return err
		}
		var previousCount int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM app_secrets WHERE name IN ('cookie_signing_key_previous','cookie_signing_key_previous_until')`).Scan(&previousCount); err != nil {
			return err
		}
		if previousCount != 0 {
			result.PreviousExists = true
			return nil
		}
		parsedAt, parseErr := parseAppSecretUpdatedAt(storedAt)
		if parseErr != nil {
			result.InvalidUpdatedAt = true
			if value, ok := storedAt.(string); ok {
				result.UpdatedAtValue = value
			} else if value, ok := storedAt.([]byte); ok {
				result.UpdatedAtValue = string(value)
			} else {
				result.UpdatedAtValue = fmt.Sprint(storedAt)
			}
		} else if now.Sub(parsedAt) < cookieSigningKeyRotationAge {
			return nil
		}
		if version < 1 || current == "" {
			return errors.New("stored cookie signing key is invalid")
		}
		decodedCurrent, err := base64.StdEncoding.DecodeString(current)
		if err != nil || len(decodedCurrent) != 32 {
			return errors.New("stored cookie signing key is invalid")
		}
		secret := make([]byte, 32)
		if _, err := rand.Read(secret); err != nil {
			return fmt.Errorf("generate cookie signing key: %w", err)
		}
		intent := CookieSigningKeyRotationAuditIntent{
			Actor: "scheduler", Reason: "scheduled 90-day rotation", SourceIP: "local", StartedAt: now,
		}
		encodedIntent, err := json.Marshal(intent)
		if err != nil {
			return fmt.Errorf("encode cookie signing-key rotation audit intent: %w", err)
		}
		previousUntil := now.Add(7 * 24 * time.Hour).Format(time.RFC3339)
		if _, err := tx.ExecContext(ctx, `INSERT INTO app_secrets(name,value,version,updated_at) VALUES('cookie_signing_key_previous',?,?,?)`, current, version, updatedAt); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO app_secrets(name,value,version,updated_at) VALUES('cookie_signing_key_previous_until',?,?,?)`, previousUntil, version, updatedAt); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO app_secrets(name,value,version,updated_at) VALUES('cookie_signing_key_rotation_audit',?,1,?)`, string(encodedIntent), updatedAt); err != nil {
			return err
		}
		update, err := tx.ExecContext(ctx, `UPDATE app_secrets SET value=?,version=version+1,updated_at=? WHERE name='cookie_signing_key' AND version=?`, base64.StdEncoding.EncodeToString(secret), updatedAt, version)
		if err != nil {
			return err
		}
		changed, err := update.RowsAffected()
		if err != nil {
			return err
		}
		if changed != 1 {
			return errors.New("cookie signing key changed during rotation")
		}
		result.Rotated = true
		return nil
	})
	return result, err
}

// GetCookieSigningKeyRotationAuditIntent returns an unfinished rotation audit intent, when present.
func (s *SQLiteStore) GetCookieSigningKeyRotationAuditIntent(ctx context.Context) (CookieSigningKeyRotationAuditIntent, bool, error) {
	var encoded string
	err := s.ReadServer(ctx, func(reader ReadQuerier) error {
		return reader.QueryRowContext(ctx, `SELECT value FROM app_secrets WHERE name='cookie_signing_key_rotation_audit'`).Scan(&encoded)
	})
	if errors.Is(err, sql.ErrNoRows) {
		return CookieSigningKeyRotationAuditIntent{}, false, nil
	}
	if err != nil {
		return CookieSigningKeyRotationAuditIntent{}, false, err
	}
	var intent CookieSigningKeyRotationAuditIntent
	if err := json.Unmarshal([]byte(encoded), &intent); err != nil || intent.Actor != "scheduler" || intent.Reason != "scheduled 90-day rotation" || intent.SourceIP != "local" || intent.StartedAt.IsZero() {
		return CookieSigningKeyRotationAuditIntent{}, false, errors.New("cookie signing-key rotation audit intent is invalid")
	}
	intent.StartedAt = intent.StartedAt.UTC()
	return intent, true, nil
}

// ClearCookieSigningKeyRotationAuditIntent removes an intent after its audit event is written.
func (s *SQLiteStore) ClearCookieSigningKeyRotationAuditIntent(ctx context.Context) error {
	return s.WriteServer(ctx, func(tx sqlTransaction) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM app_secrets WHERE name='cookie_signing_key_rotation_audit'`)
		return err
	})
}
