package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// WebhookOutboxEntry is a privacy-safe, durable summary awaiting webhook delivery.
type WebhookOutboxEntry struct {
	ID          string
	Role        string
	Transport   string
	Event       string
	Payload     string
	Attempts    int
	NextAttempt time.Time
	CreatedAt   time.Time
	LockedUntil time.Time
}

// MarkSSLCertificateReminderWithWebhook atomically records a reminder and its webhook outbox entries.
func (s *SchedulerSQLiteStore) MarkSSLCertificateReminderWithWebhook(ctx context.Context, fingerprint string, rung int, at time.Time, entries []WebhookOutboxEntry) (bool, error) {
	if s == nil || s.db == nil || !validSSLCertificateFingerprint(fingerprint) || !validSSLCertificateReminderRung(rung) || at.IsZero() {
		return false, errors.New("invalid SSL reminder transaction")
	}
	for _, entry := range entries {
		if !validWebhookOutboxEntry(entry) {
			return false, errors.New("invalid SSL reminder webhook delivery")
		}
	}
	inserted := false
	err := writeStoreTransaction(ctx, s.db, func(tx sqlTransaction) error {
		inserted = false
		result, err := tx.ExecContext(ctx, `INSERT INTO ssl_certificate_reminders(certificate_fingerprint,rung_days,notified_at) VALUES(?,?,?) ON CONFLICT(certificate_fingerprint,rung_days) DO NOTHING`, fingerprint, rung, at.UTC().Unix())
		if err != nil {
			return fmt.Errorf("record SSL certificate reminder: %w", err)
		}
		count, err := result.RowsAffected()
		if err != nil {
			return fmt.Errorf("check SSL reminder idempotency: %w", err)
		}
		if count == 0 {
			return nil
		}
		for _, entry := range entries {
			if _, err := tx.ExecContext(ctx, `INSERT INTO webhook_outbox(id,role,transport,event,payload,attempts,next_attempt,status,last_error,created_at,updated_at,locked_until) VALUES(?,?,?,?,?,0,?,'pending','',?,?,NULL) ON CONFLICT(id) DO NOTHING`, entry.ID, entry.Role, entry.Transport, entry.Event, entry.Payload, entry.NextAttempt.UTC().Unix(), entry.CreatedAt.UTC().Unix(), entry.CreatedAt.UTC().Unix()); err != nil {
				return fmt.Errorf("enqueue SSL reminder webhook: %w", err)
			}
		}
		inserted = true
		return nil
	})
	if err != nil {
		return false, fmt.Errorf("commit SSL reminder and webhook: %w", err)
	}
	return inserted, nil
}

// EnqueueWebhookDelivery stores one event/transport pair idempotently by delivery ID.
func (s *SchedulerSQLiteStore) EnqueueWebhookDelivery(ctx context.Context, entry WebhookOutboxEntry) error {
	if s == nil || s.db == nil {
		return errors.New("scheduler store is unavailable")
	}
	if !validWebhookOutboxEntry(entry) {
		return errors.New("invalid webhook delivery")
	}
	if entry.NextAttempt.IsZero() {
		entry.NextAttempt = time.Now().UTC()
	}
	if entry.CreatedAt.IsZero() {
		entry.CreatedAt = time.Now().UTC()
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO webhook_outbox(id,role,transport,event,payload,attempts,next_attempt,status,last_error,created_at,updated_at,locked_until) VALUES(?,?,?,?,?,0,?,'pending','',?,?,NULL) ON CONFLICT(id) DO NOTHING`, entry.ID, entry.Role, entry.Transport, entry.Event, entry.Payload, entry.NextAttempt.UTC().Unix(), entry.CreatedAt.UTC().Unix(), entry.CreatedAt.UTC().Unix())
	if err != nil {
		return fmt.Errorf("enqueue webhook delivery: %w", err)
	}
	return nil
}

// ClaimDueWebhookDeliveries atomically leases a bounded batch for one worker.
func (s *SchedulerSQLiteStore) ClaimDueWebhookDeliveries(ctx context.Context, now time.Time, limit int) ([]WebhookOutboxEntry, error) {
	if s == nil || s.db == nil || now.IsZero() || limit < 1 || limit > 100 {
		return nil, errors.New("invalid webhook delivery claim")
	}
	cutoff := now.UTC().Unix()
	leaseUntil := now.UTC().Add(2 * time.Minute).Unix()
	var claimed []WebhookOutboxEntry
	err := writeStoreTransaction(ctx, s.db, func(tx sqlTransaction) error {
		claimed = nil
		rows, err := tx.QueryContext(ctx, `SELECT id,role,transport,event,payload,attempts,next_attempt,created_at FROM webhook_outbox WHERE status='pending' AND next_attempt<=? AND (locked_until IS NULL OR locked_until<=?) ORDER BY next_attempt,created_at,id LIMIT ?`, cutoff, cutoff, limit)
		if err != nil {
			return fmt.Errorf("list due webhook deliveries: %w", err)
		}
		entries := make([]WebhookOutboxEntry, 0, limit)
		for rows.Next() {
			var entry WebhookOutboxEntry
			var nextAttempt, createdAt int64
			if err := rows.Scan(&entry.ID, &entry.Role, &entry.Transport, &entry.Event, &entry.Payload, &entry.Attempts, &nextAttempt, &createdAt); err != nil {
				_ = rows.Close()
				return fmt.Errorf("read due webhook delivery: %w", err)
			}
			entry.NextAttempt = time.Unix(nextAttempt, 0).UTC()
			entry.CreatedAt = time.Unix(createdAt, 0).UTC()
			entries = append(entries, entry)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return fmt.Errorf("read due webhook deliveries: %w", err)
		}
		if err := rows.Close(); err != nil {
			return fmt.Errorf("close due webhook deliveries: %w", err)
		}
		for _, entry := range entries {
			result, err := tx.ExecContext(ctx, `UPDATE webhook_outbox SET locked_until=?,updated_at=? WHERE id=? AND status='pending' AND (locked_until IS NULL OR locked_until<=?)`, leaseUntil, cutoff, entry.ID, cutoff)
			if err != nil {
				return fmt.Errorf("lease webhook delivery: %w", err)
			}
			count, err := result.RowsAffected()
			if err != nil {
				return fmt.Errorf("confirm webhook delivery lease: %w", err)
			}
			if count == 1 {
				entry.LockedUntil = time.Unix(leaseUntil, 0).UTC()
				claimed = append(claimed, entry)
			}
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("commit webhook delivery leases: %w", err)
	}
	return claimed, nil
}

// CompleteWebhookDelivery marks a delivery successful after a 2xx response.
func (s *SchedulerSQLiteStore) CompleteWebhookDelivery(ctx context.Context, id string, at time.Time) error {
	return s.finishWebhookDelivery(ctx, id, "delivered", "", at)
}

// FailWebhookDelivery records a permanent failure without exposing response bodies or URLs.
func (s *SchedulerSQLiteStore) FailWebhookDelivery(ctx context.Context, id, failureCode string, at time.Time) error {
	if !validWebhookFailureCode(failureCode) {
		return errors.New("invalid webhook failure code")
	}
	return s.finishWebhookDelivery(ctx, id, "failed", failureCode, at)
}

// RetryWebhookDelivery releases a lease and schedules the next attempt.
func (s *SchedulerSQLiteStore) RetryWebhookDelivery(ctx context.Context, id string, attempts int, next time.Time, failureCode string, at time.Time) error {
	if s == nil || s.db == nil || !validWebhookDeliveryID(id) || attempts < 1 || attempts > 6 || next.IsZero() || at.IsZero() || !validWebhookFailureCode(failureCode) {
		return errors.New("invalid webhook retry state")
	}
	result, err := s.db.ExecContext(ctx, `UPDATE webhook_outbox SET attempts=?,next_attempt=?,last_error=?,updated_at=?,locked_until=NULL WHERE id=? AND status='pending'`, attempts, next.UTC().Unix(), failureCode, at.UTC().Unix(), id)
	if err != nil {
		return fmt.Errorf("schedule webhook retry: %w", err)
	}
	return requireWebhookRow(result)
}

// CleanupWebhookDeliveries removes terminal outbox records after 30 days.
func (s *SchedulerSQLiteStore) CleanupWebhookDeliveries(ctx context.Context, before time.Time) (int64, error) {
	if s == nil || s.db == nil || before.IsZero() {
		return 0, errors.New("invalid webhook outbox cleanup")
	}
	count, err := deleteSQLiteRowsInBatchesCount(ctx, s.db, "webhook_outbox", `status IN ('delivered','failed') AND updated_at<?`, before.UTC().Unix())
	if err != nil {
		return 0, fmt.Errorf("clean webhook outbox: %w", err)
	}
	return count, nil
}

func (s *SchedulerSQLiteStore) finishWebhookDelivery(ctx context.Context, id, status, failureCode string, at time.Time) error {
	if s == nil || s.db == nil || !validWebhookDeliveryID(id) || at.IsZero() {
		return errors.New("invalid webhook delivery completion")
	}
	result, err := s.db.ExecContext(ctx, `UPDATE webhook_outbox SET status=?,last_error=?,updated_at=?,locked_until=NULL WHERE id=? AND status='pending'`, status, failureCode, at.UTC().Unix(), id)
	if err != nil {
		return fmt.Errorf("finish webhook delivery: %w", err)
	}
	return requireWebhookRow(result)
}

func validWebhookOutboxEntry(entry WebhookOutboxEntry) bool {
	if !validWebhookDeliveryID(entry.ID) || !validWebhookRole(entry.Role) || !validWebhookName(entry.Transport) || !validWebhookName(entry.Event) || len(entry.Payload) == 0 || len(entry.Payload) > 16384 {
		return false
	}
	return true
}

func validWebhookDeliveryID(value string) bool {
	if len(value) != 36 || value[8] != '-' || value[13] != '-' || value[18] != '-' || value[23] != '-' || value[14] != '7' {
		return false
	}
	if value[19] != '8' && value[19] != '9' && value[19] != 'a' && value[19] != 'b' {
		return false
	}
	return strings.Trim(value, "0123456789abcdef-") == ""
}

func validWebhookRole(value string) bool {
	switch value {
	case "admin", "security", "abuse", "general":
		return true
	default:
		return false
	}
}

func validWebhookName(value string) bool {
	if value == "" || len(value) > 128 || strings.TrimSpace(value) != value {
		return false
	}
	for _, char := range value {
		if char != '.' && char != '_' && char != '-' && (char < 'a' || char > 'z') && (char < '0' || char > '9') {
			return false
		}
	}
	return true
}

func validWebhookFailureCode(value string) bool {
	return value == "network_error" || value == "response_read_error" || value == "transport_unconfigured" || value == "invalid_payload" || strings.HasPrefix(value, "http_") && len(value) <= 8
}

func requireWebhookRow(result sql.Result) error {
	count, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("check webhook outbox update: %w", err)
	}
	if count != 1 {
		return errors.New("webhook delivery was not pending")
	}
	return nil
}
