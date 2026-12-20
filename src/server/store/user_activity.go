package store

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"
)

type UserLoginActivity struct {
	OccurredAt time.Time `json:"occurred_at"`
	Result     string    `json:"result"`
}

type UserDailyAPIActivity struct {
	Date         string `json:"date"`
	RequestCount int64  `json:"request_count"`
}

type UserActivityStore interface {
	RecordUserLoginActivity(context.Context, string, string, time.Time) error
	RecordUserAPIRequest(context.Context, string, time.Time) error
	GetRecentUserLoginActivity(context.Context, string, int) ([]UserLoginActivity, error)
	GetUserAPIDailyActivity(context.Context, string, string) ([]UserDailyAPIActivity, error)
}

func (s *SQLiteStore) RecordUserLoginActivity(ctx context.Context, userID, result string, occurredAt time.Time) error {
	if result != "success" && result != "failure" {
		return fmt.Errorf("unsupported login activity result")
	}
	id, err := parseActivityUserID(userID)
	if err != nil {
		return err
	}
	if occurredAt.IsZero() {
		occurredAt = time.Now().UTC()
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO user_activity(user_id, event_type, occurred_at, result) VALUES(?, 'login', ?, ?)`, id, occurredAt.UTC(), result)
	return err
}

func (s *SQLiteStore) RecordUserAPIRequest(ctx context.Context, userID string, occurredAt time.Time) error {
	id, err := parseActivityUserID(userID)
	if err != nil {
		return err
	}
	if occurredAt.IsZero() {
		occurredAt = time.Now().UTC()
	}
	day := occurredAt.UTC().Format("2006-01-02")
	_, err = s.db.ExecContext(ctx, `INSERT INTO user_api_daily_activity(user_id, activity_date, request_count) VALUES(?, ?, 1) ON CONFLICT(user_id, activity_date) DO UPDATE SET request_count = request_count + 1`, id, day)
	return err
}

func (s *SQLiteStore) GetRecentUserLoginActivity(ctx context.Context, userID string, limit int) ([]UserLoginActivity, error) {
	id, err := parseActivityUserID(userID)
	if err != nil {
		return nil, err
	}
	if limit < 1 || limit > 20 {
		limit = 20
	}
	rows, err := s.db.QueryContext(ctx, `SELECT occurred_at, result FROM user_activity WHERE user_id = ? AND event_type = 'login' ORDER BY occurred_at DESC, id DESC LIMIT ?`, id, limit)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	activities := make([]UserLoginActivity, 0, limit)
	for rows.Next() {
		var activity UserLoginActivity
		if err := rows.Scan(&activity.OccurredAt, &activity.Result); err != nil {
			return nil, err
		}
		activities = append(activities, activity)
	}
	return activities, rows.Err()
}

func (s *SQLiteStore) GetUserAPIDailyActivity(ctx context.Context, userID, sinceDate string) ([]UserDailyAPIActivity, error) {
	id, err := parseActivityUserID(userID)
	if err != nil {
		return nil, err
	}
	if _, err := time.Parse("2006-01-02", sinceDate); err != nil {
		return nil, fmt.Errorf("invalid activity start date")
	}
	rows, err := s.db.QueryContext(ctx, `SELECT activity_date, request_count FROM user_api_daily_activity WHERE user_id = ? AND activity_date >= ? ORDER BY activity_date ASC`, id, sinceDate)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	activities := make([]UserDailyAPIActivity, 0)
	for rows.Next() {
		var activity UserDailyAPIActivity
		if err := rows.Scan(&activity.Date, &activity.RequestCount); err != nil {
			return nil, err
		}
		activities = append(activities, activity)
	}
	return activities, rows.Err()
}

func parseActivityUserID(userID string) (int64, error) {
	id, err := strconv.ParseInt(strings.TrimSpace(userID), 10, 64)
	if err != nil || id < 1 {
		return 0, fmt.Errorf("invalid user activity owner")
	}
	return id, nil
}

var _ UserActivityStore = (*SQLiteStore)(nil)
