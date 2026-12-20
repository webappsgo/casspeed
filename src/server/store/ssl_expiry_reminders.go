package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

// SSLCertificateReminderStore persists one reminder per certificate fingerprint and expiry rung.
type SSLCertificateReminderStore interface {
	MarkSSLCertificateReminder(context.Context, string, int, time.Time) (bool, error)
	ClearSSLCertificateReminders(context.Context, string) error
	PruneSSLCertificateReminders(context.Context, []string) error
}

// MarkSSLCertificateReminder records a rung once for the current certificate fingerprint.
func (s *SchedulerSQLiteStore) MarkSSLCertificateReminder(ctx context.Context, fingerprint string, days int, at time.Time) (bool, error) {
	if s == nil || s.db == nil {
		return false, errors.New("scheduler store is unavailable")
	}
	if !validSSLCertificateFingerprint(fingerprint) || !validSSLCertificateReminderRung(days) || at.IsZero() {
		return false, errors.New("invalid SSL certificate reminder identity")
	}
	added := false
	err := writeStoreTransaction(ctx, s.db, func(tx sqlTransaction) error {
		result, err := tx.ExecContext(ctx, `INSERT INTO ssl_certificate_reminders(certificate_fingerprint,rung_days,notified_at) VALUES(?,?,?) ON CONFLICT(certificate_fingerprint,rung_days) DO NOTHING`, fingerprint, days, at.UTC().Unix())
		if err != nil {
			return fmt.Errorf("recording SSL certificate reminder: %w", err)
		}
		rows, err := result.RowsAffected()
		if err != nil {
			return fmt.Errorf("checking SSL certificate reminder result: %w", err)
		}
		added = rows == 1
		return nil
	})
	return added, err
}

// ClearSSLCertificateReminders clears reminder state after the certificate is replaced.
func (s *SchedulerSQLiteStore) ClearSSLCertificateReminders(ctx context.Context, fingerprint string) error {
	if s == nil || s.db == nil {
		return errors.New("scheduler store is unavailable")
	}
	if !validSSLCertificateFingerprint(fingerprint) {
		return errors.New("invalid SSL certificate fingerprint")
	}
	return writeStoreTransaction(ctx, s.db, func(tx sqlTransaction) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM ssl_certificate_reminders WHERE certificate_fingerprint=?`, fingerprint)
		if err != nil {
			return fmt.Errorf("clearing SSL certificate reminder state: %w", err)
		}
		return nil
	})
}

// PruneSSLCertificateReminders removes reminder history for certificates no longer discovered.
func (s *SchedulerSQLiteStore) PruneSSLCertificateReminders(ctx context.Context, activeFingerprints []string) error {
	if s == nil || s.db == nil {
		return errors.New("scheduler store is unavailable")
	}
	active := make(map[string]struct{}, len(activeFingerprints))
	for _, fingerprint := range activeFingerprints {
		if !validSSLCertificateFingerprint(fingerprint) {
			return errors.New("invalid active SSL certificate fingerprint")
		}
		active[fingerprint] = struct{}{}
	}
	var stale []string
	err := s.db.Read(ctx, func(querier ReadQuerier) error {
		rows, err := querier.QueryContext(ctx, `SELECT DISTINCT certificate_fingerprint FROM ssl_certificate_reminders`)
		if err != nil {
			return fmt.Errorf("listing SSL reminder state: %w", err)
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var fingerprint string
			if err := rows.Scan(&fingerprint); err != nil {
				return fmt.Errorf("reading SSL reminder state: %w", err)
			}
			if _, ok := active[fingerprint]; !ok {
				stale = append(stale, fingerprint)
			}
		}
		if err := rows.Err(); err != nil {
			return fmt.Errorf("reading SSL reminder state: %w", err)
		}
		return rows.Close()
	})
	if err != nil {
		return err
	}
	const batchSize = 500
	for start := 0; start < len(stale); start += batchSize {
		end := start + batchSize
		if end > len(stale) {
			end = len(stale)
		}
		placeholders := strings.TrimSuffix(strings.Repeat("?,", end-start), ",")
		args := make([]any, end-start)
		for index, fingerprint := range stale[start:end] {
			args[index] = fingerprint
		}
		if err := writeStoreTransaction(ctx, s.db, func(tx sqlTransaction) error {
			_, err := tx.ExecContext(ctx, `DELETE FROM ssl_certificate_reminders WHERE certificate_fingerprint IN (`+placeholders+`)`, args...)
			return err
		}); err != nil {
			return fmt.Errorf("pruning SSL reminder state: %w", err)
		}
		if end < len(stale) {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(10 * time.Millisecond):
			}
		}
	}
	return nil
}

func validSSLCertificateFingerprint(fingerprint string) bool {
	if len(fingerprint) != sha256.Size*2 || strings.Trim(fingerprint, "0123456789abcdef") != "" {
		return false
	}
	decoded, err := hex.DecodeString(fingerprint)
	return err == nil && len(decoded) == sha256.Size
}

func validSSLCertificateReminderRung(days int) bool {
	switch days {
	case 30, 14, 7, 3, 1:
		return true
	default:
		return false
	}
}
