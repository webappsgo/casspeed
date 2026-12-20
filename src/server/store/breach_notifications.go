package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"time"
)

func (s *SQLiteStore) QueueBreachNotifications(ctx context.Context, breachID string, userIDs []string, queuedAt time.Time) (int, error) {
	if breachID == "" || queuedAt.IsZero() {
		return 0, errors.New("breach notification queue requires an id and timestamp")
	}
	ids := make([]int64, 0, len(userIDs))
	for _, userID := range userIDs {
		id, parseErr := strconv.ParseInt(userID, 10, 64)
		if parseErr != nil || id < 1 {
			return 0, fmt.Errorf("invalid user id for breach notification")
		}
		ids = append(ids, id)
	}
	const batchSize = 500
	queued := 0
	for start := 0; start < len(ids); start += batchSize {
		end := start + batchSize
		if end > len(ids) {
			end = len(ids)
		}
		batchQueued := 0
		err := writeStoreTransaction(ctx, s.server(), func(tx sqlTransaction) error {
			batchQueued = 0
			for _, id := range ids[start:end] {
				result, insertErr := tx.ExecContext(ctx, `INSERT INTO breach_notifications(breach_id,user_id,status,queued_at) VALUES(?,?,'queued',?) ON CONFLICT(breach_id,user_id) DO NOTHING`, breachID, id, queuedAt.UTC())
				if insertErr != nil {
					return insertErr
				}
				rows, rowsErr := result.RowsAffected()
				if rowsErr != nil {
					return rowsErr
				}
				batchQueued += int(rows)
			}
			return nil
		})
		if err != nil {
			return queued, err
		}
		queued += batchQueued
		if end < len(ids) {
			select {
			case <-ctx.Done():
				return queued, ctx.Err()
			case <-time.After(10 * time.Millisecond):
			}
		}
	}
	return queued, nil
}

func (s *SQLiteStore) ListQueuedBreachNotifications(ctx context.Context, breachID string, limit int) ([]BreachNotification, error) {
	if limit < 1 || limit > 1000 {
		limit = 100
	}
	rows, err := s.server().QueryContext(ctx, `SELECT breach_id,user_id,status,queued_at FROM breach_notifications WHERE status='queued' AND (?='' OR breach_id=?) ORDER BY queued_at,breach_id,user_id LIMIT ?`, breachID, breachID, limit)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	items := make([]BreachNotification, 0)
	for rows.Next() {
		var item BreachNotification
		var userID int64
		if err := rows.Scan(&item.BreachID, &userID, &item.Status, &item.QueuedAt); err != nil {
			return nil, err
		}
		item.UserID = strconv.FormatInt(userID, 10)
		items = append(items, item)
	}
	return items, rows.Err()
}

func (s *SQLiteStore) UpdateBreachNotification(ctx context.Context, breachID, userID, status string, sentAt time.Time, errorCode string) error {
	if status != "sent" && status != "failed" {
		return errors.New("invalid breach notification status")
	}
	id, err := strconv.ParseInt(userID, 10, 64)
	if err != nil || id < 1 {
		return errors.New("invalid user id for breach notification")
	}
	var sent any
	if status == "sent" {
		if sentAt.IsZero() {
			return errors.New("sent breach notification requires a timestamp")
		}
		sent = sentAt.UTC()
	} else if errorCode == "" {
		return errors.New("failed breach notification requires an error code")
	}
	return writeStoreTransaction(ctx, s.server(), func(tx sqlTransaction) error {
		result, err := tx.ExecContext(ctx, `UPDATE breach_notifications SET status=?,sent_at=?,error=? WHERE breach_id=? AND user_id=? AND status='queued'`, status, sent, errorCode, breachID, id)
		if err != nil {
			return err
		}
		changed, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if changed != 1 {
			return sql.ErrNoRows
		}
		return nil
	})
}

func (s *SQLiteStore) CountBreachNotifications(ctx context.Context, breachID string) (map[string]int, error) {
	counts := map[string]int{"queued": 0, "sent": 0, "failed": 0}
	rows, err := s.server().QueryContext(ctx, `SELECT status,COUNT(*) FROM breach_notifications WHERE breach_id=? GROUP BY status`, breachID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var status string
		var count int
		if err := rows.Scan(&status, &count); err != nil {
			return nil, err
		}
		if _, ok := counts[status]; ok {
			counts[status] = count
		}
	}
	return counts, rows.Err()
}

func (s *SQLiteStore) ListBreachNotificationBreachIDs(ctx context.Context, after string, limit int) ([]string, error) {
	if limit < 1 || limit > 1000 {
		limit = 1000
	}
	rows, err := s.server().QueryContext(ctx, `SELECT DISTINCT breach_id FROM breach_notifications WHERE breach_id>? ORDER BY breach_id LIMIT ?`, after, limit)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	ids := make([]string, 0, limit)
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}
