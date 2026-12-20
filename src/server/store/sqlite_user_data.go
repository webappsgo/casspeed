package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/casapps/casspeed/src/server/model"
)

func (s *SQLiteStore) CreateUserDataRequest(ctx context.Context, request *model.UserDataRequest) error {
	return createUserDataRequest(ctx, s, request, "", time.Time{})
}

func (s *SQLiteStore) CreateUserDataRequestWithStatusCapability(ctx context.Context, request *model.UserDataRequest, tokenHash string, expiresAt time.Time) error {
	if request == nil || request.Kind != "deletion" || tokenHash == "" {
		return errors.New("invalid deletion status capability")
	}
	return createUserDataRequest(ctx, s, request, tokenHash, expiresAt)
}

func createUserDataRequest(ctx context.Context, s *SQLiteStore, request *model.UserDataRequest, tokenHash string, expiresAt time.Time) error {
	if request == nil {
		return errors.New("user data request is required")
	}
	candidate := request.SubjectID
	if candidate == "" {
		var randomID [32]byte
		if _, err := rand.Read(randomID[:]); err != nil {
			return err
		}
		candidate = hex.EncodeToString(randomID[:])
	}
	var committedSubjectID string
	err := s.WriteUser(ctx, func(tx sqlTransaction) error {
		committedSubjectID = ""
		subjectID := request.SubjectID
		if subjectID == "" {
			err := tx.QueryRowContext(ctx, `SELECT subject_id FROM user_audit_subjects WHERE user_id=?`, request.UserID).Scan(&subjectID)
			if errors.Is(err, sql.ErrNoRows) {
				if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO user_audit_subjects(user_id,subject_id) VALUES(?,?)`, request.UserID, candidate); err != nil {
					return err
				}
				err = tx.QueryRowContext(ctx, `SELECT subject_id FROM user_audit_subjects WHERE user_id=?`, request.UserID).Scan(&subjectID)
			}
			if err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO user_data_requests(id,user_id,subject_id,kind,status,error_code,created_at,due_at,updated_at,file_size,expires_at,claimed_at,claimed_by,attempts) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, request.ID, request.UserID, subjectID, request.Kind, request.Status, request.ErrorCode, request.CreatedAt.UTC(), request.DueAt, request.UpdatedAt.UTC(), request.FileSize, request.ExpiresAt, request.ClaimedAt, request.ClaimedBy, request.Attempts); err != nil {
			return err
		}
		if tokenHash != "" {
			if _, err := tx.ExecContext(ctx, `INSERT INTO user_data_status_capabilities(request_id,token_hash,expires_at) VALUES(?,?,?)`, request.ID, tokenHash, expiresAt.UTC()); err != nil {
				return err
			}
		}
		committedSubjectID = subjectID
		return nil
	})
	if err == nil && request.SubjectID == "" {
		request.SubjectID = committedSubjectID
	}
	return err
}

func (s *SQLiteStore) ConsumeUserDataStatusCapability(ctx context.Context, requestID, tokenHash, expectedStatus string, now time.Time) (bool, error) {
	result, err := s.db.ExecContext(ctx, `UPDATE user_data_status_capabilities SET consumed_at=?
		WHERE request_id=? AND token_hash=? AND expires_at>? AND consumed_at IS NULL
		AND EXISTS (SELECT 1 FROM user_data_requests WHERE id=? AND kind='deletion' AND status=?)`, now.UTC(), requestID, tokenHash, now.UTC(), requestID, expectedStatus)
	if err != nil {
		return false, err
	}
	count, err := result.RowsAffected()
	return count == 1, err
}

func (s *SQLiteStore) GetUserDataRequestByID(ctx context.Context, requestID string) (*model.UserDataRequest, error) {
	request := &model.UserDataRequest{}
	var userID sql.NullInt64
	var dueAt, expiresAt, claimedAt sql.NullTime
	err := s.db.QueryRowContext(ctx, `SELECT id,user_id,subject_id,kind,status,error_code,created_at,due_at,updated_at,file_size,expires_at,claimed_at,claimed_by,attempts
		FROM user_data_requests WHERE id=?`, requestID).Scan(&request.ID, &userID, &request.SubjectID, &request.Kind, &request.Status, &request.ErrorCode, &request.CreatedAt, &dueAt, &request.UpdatedAt, &request.FileSize, &expiresAt, &claimedAt, &request.ClaimedBy, &request.Attempts)
	if err != nil {
		return nil, err
	}
	if userID.Valid {
		request.UserID = strconv.FormatInt(userID.Int64, 10)
	}
	if dueAt.Valid {
		request.DueAt = &dueAt.Time
	}
	if expiresAt.Valid {
		request.ExpiresAt = &expiresAt.Time
	}
	if claimedAt.Valid {
		request.ClaimedAt = &claimedAt.Time
	}
	return request, nil
}

func (s *SQLiteStore) CountOpenUserDataRequests(ctx context.Context) (int, error) {
	var count int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM user_data_requests WHERE status IN ('queued','processing')`).Scan(&count)
	return count, err
}

func (s *SQLiteStore) GetOrCreateUserDataSubjectID(ctx context.Context, userID string) (string, error) {
	randomID := make([]byte, 32)
	if _, err := rand.Read(randomID); err != nil {
		return "", err
	}
	createdID := hex.EncodeToString(randomID)
	var subjectID string
	err := s.WriteUser(ctx, func(tx sqlTransaction) error {
		subjectID = ""
		if err := tx.QueryRowContext(ctx, `SELECT subject_id FROM user_audit_subjects WHERE user_id=?`, userID).Scan(&subjectID); err == nil {
			return nil
		} else if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO user_audit_subjects(user_id,subject_id) VALUES(?,?)`, userID, createdID); err != nil {
			return err
		}
		return tx.QueryRowContext(ctx, `SELECT subject_id FROM user_audit_subjects WHERE user_id=?`, userID).Scan(&subjectID)
	})
	return subjectID, err
}

func (s *SQLiteStore) ListUserLoginActivityForExport(ctx context.Context, userID string) ([]UserLoginActivity, error) {
	id, err := parseActivityUserID(userID)
	if err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT occurred_at,result FROM user_activity WHERE user_id=? AND event_type='login' ORDER BY occurred_at,id`, id)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	activities := make([]UserLoginActivity, 0)
	for rows.Next() {
		var activity UserLoginActivity
		if err := rows.Scan(&activity.OccurredAt, &activity.Result); err != nil {
			return nil, err
		}
		activities = append(activities, activity)
	}
	return activities, rows.Err()
}

func (s *SQLiteStore) ListUserAPIDailyActivityForExport(ctx context.Context, userID string) ([]UserDailyAPIActivity, error) {
	id, err := parseActivityUserID(userID)
	if err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT activity_date,request_count FROM user_api_daily_activity WHERE user_id=? ORDER BY activity_date`, id)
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

func (s *SQLiteStore) GetUserDataRequest(ctx context.Context, userID, requestID string) (*model.UserDataRequest, error) {
	var request model.UserDataRequest
	var dueAt, expiresAt, claimedAt sql.NullTime
	err := s.db.QueryRowContext(ctx, `SELECT id,user_id,subject_id,kind,status,error_code,created_at,due_at,updated_at,file_size,expires_at,claimed_at,claimed_by,attempts FROM user_data_requests WHERE user_id=? AND id=?`, userID, requestID).Scan(&request.ID, &request.UserID, &request.SubjectID, &request.Kind, &request.Status, &request.ErrorCode, &request.CreatedAt, &dueAt, &request.UpdatedAt, &request.FileSize, &expiresAt, &claimedAt, &request.ClaimedBy, &request.Attempts)
	if err != nil {
		return nil, err
	}
	if dueAt.Valid {
		request.DueAt = &dueAt.Time
	}
	if expiresAt.Valid {
		request.ExpiresAt = &expiresAt.Time
	}
	if claimedAt.Valid {
		request.ClaimedAt = &claimedAt.Time
	}
	return &request, nil
}

func (s *SQLiteStore) GetActiveUserDataRequest(ctx context.Context, userID, kind string) (*model.UserDataRequest, error) {
	var request model.UserDataRequest
	var dueAt, expiresAt, claimedAt sql.NullTime
	err := s.db.QueryRowContext(ctx, `SELECT id,user_id,subject_id,kind,status,error_code,created_at,due_at,updated_at,file_size,expires_at,claimed_at,claimed_by,attempts FROM user_data_requests WHERE user_id=? AND kind=? AND status IN ('queued','processing') ORDER BY created_at LIMIT 1`, userID, kind).Scan(&request.ID, &request.UserID, &request.SubjectID, &request.Kind, &request.Status, &request.ErrorCode, &request.CreatedAt, &dueAt, &request.UpdatedAt, &request.FileSize, &expiresAt, &claimedAt, &request.ClaimedBy, &request.Attempts)
	if err != nil {
		return nil, err
	}
	if dueAt.Valid {
		request.DueAt = &dueAt.Time
	}
	if expiresAt.Valid {
		request.ExpiresAt = &expiresAt.Time
	}
	if claimedAt.Valid {
		request.ClaimedAt = &claimedAt.Time
	}
	return &request, nil
}

func (s *SQLiteStore) RecoverStaleUserDataExports(ctx context.Context, now time.Time) ([]*model.UserDataRequest, error) {
	cutoff := now.UTC().Add(-15 * time.Minute)
	var failed []*model.UserDataRequest
	for {
		var batchFailed []*model.UserDataRequest
		batchCount := 0
		err := s.WriteUser(ctx, func(tx sqlTransaction) error {
			batchFailed = nil
			batchCount = 0
			stale := make([]*model.UserDataRequest, 0, 500)
			rows, err := tx.QueryContext(ctx, `SELECT id,user_id,subject_id,kind,status,error_code,created_at,due_at,updated_at,file_size,expires_at,claimed_at,claimed_by,attempts FROM user_data_requests WHERE kind='export' AND status='processing' AND claimed_at<=? ORDER BY claimed_at LIMIT 500`, cutoff)
			if err != nil {
				return err
			}
			for rows.Next() {
				var request model.UserDataRequest
				var userID sql.NullInt64
				var dueAt, expiresAt, claimedAt sql.NullTime
				if err := rows.Scan(&request.ID, &userID, &request.SubjectID, &request.Kind, &request.Status, &request.ErrorCode, &request.CreatedAt, &dueAt, &request.UpdatedAt, &request.FileSize, &expiresAt, &claimedAt, &request.ClaimedBy, &request.Attempts); err != nil {
					_ = rows.Close()
					return err
				}
				if userID.Valid {
					request.UserID = strconv.FormatInt(userID.Int64, 10)
				}
				if claimedAt.Valid {
					request.ClaimedAt = &claimedAt.Time
				}
				stale = append(stale, &request)
				if request.Attempts >= 3 {
					batchFailed = append(batchFailed, &request)
				}
			}
			batchCount = len(stale)
			if err := rows.Close(); err != nil {
				return err
			}
			for _, request := range stale {
				status, errorCode := "queued", ""
				if request.Attempts >= 3 {
					status, errorCode = "failed", "worker_lost"
				}
				result, err := tx.ExecContext(ctx, `UPDATE user_data_requests SET status=?,error_code=CASE WHEN ?='' THEN error_code ELSE ? END,claimed_at=NULL,claimed_by='',updated_at=? WHERE id=? AND kind='export' AND status='processing'`, status, errorCode, errorCode, now.UTC(), request.ID)
				if err != nil {
					return err
				}
				changed, err := result.RowsAffected()
				if err != nil {
					return err
				}
				if changed != 1 {
					return errors.New("stale export request changed during recovery")
				}
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
		failed = append(failed, batchFailed...)
		if batchCount < 500 {
			return failed, nil
		}
		select {
		case <-time.After(10 * time.Millisecond):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

func (s *SQLiteStore) ClaimQueuedUserDataExports(ctx context.Context, now time.Time, workerID string) ([]*model.UserDataRequest, error) {
	if strings.TrimSpace(workerID) == "" {
		return nil, errors.New("data request worker ID is required")
	}
	var requests []*model.UserDataRequest
	err := s.WriteUser(ctx, func(tx sqlTransaction) error {
		requests = make([]*model.UserDataRequest, 0, 500)
		rows, err := tx.QueryContext(ctx, `SELECT id,user_id,subject_id,kind,status,error_code,created_at,due_at,updated_at,file_size,expires_at,claimed_at,claimed_by,attempts FROM user_data_requests WHERE kind='export' AND status='queued' AND attempts<3 ORDER BY created_at LIMIT 500`)
		if err != nil {
			return err
		}
		for rows.Next() {
			var request model.UserDataRequest
			var dueAt, expiresAt, claimedAt sql.NullTime
			if err := rows.Scan(&request.ID, &request.UserID, &request.SubjectID, &request.Kind, &request.Status, &request.ErrorCode, &request.CreatedAt, &dueAt, &request.UpdatedAt, &request.FileSize, &expiresAt, &claimedAt, &request.ClaimedBy, &request.Attempts); err != nil {
				_ = rows.Close()
				return err
			}
			if dueAt.Valid {
				request.DueAt = &dueAt.Time
			}
			if expiresAt.Valid {
				request.ExpiresAt = &expiresAt.Time
			}
			if claimedAt.Valid {
				request.ClaimedAt = &claimedAt.Time
			}
			requests = append(requests, &request)
		}
		if err := rows.Close(); err != nil {
			return err
		}
		for _, request := range requests {
			result, err := tx.ExecContext(ctx, `UPDATE user_data_requests SET status='processing',claimed_at=?,claimed_by=?,attempts=attempts+1,updated_at=? WHERE id=? AND status='queued' AND attempts<3`, now.UTC(), workerID, now.UTC(), request.ID)
			if err != nil {
				return err
			}
			changed, err := result.RowsAffected()
			if err != nil {
				return err
			}
			if changed != 1 {
				return errors.New("user data export claim changed concurrently")
			}
			request.Status = "processing"
			claimTime := now.UTC()
			request.ClaimedAt = &claimTime
			request.ClaimedBy = workerID
			request.Attempts++
		}
		return nil
	})
	return requests, err
}

func (s *SQLiteStore) SetUserDataExportReady(ctx context.Context, requestID, userID string, size int64, readyAt, expiresAt time.Time) error {
	result, err := s.db.ExecContext(ctx, `UPDATE user_data_requests SET status='ready',file_size=?,updated_at=?,expires_at=?,claimed_at=NULL,claimed_by='' WHERE id=? AND user_id=? AND kind='export' AND status='processing'`, size, readyAt.UTC(), expiresAt.UTC(), requestID, userID)
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if count != 1 {
		return errors.New("export request is not processing")
	}
	return nil
}

func (s *SQLiteStore) SetUserDataExportFailed(ctx context.Context, requestID, errorCode string) error {
	result, err := s.db.ExecContext(ctx, `UPDATE user_data_requests SET status='failed',error_code=?,updated_at=?,claimed_at=NULL,claimed_by='' WHERE id=? AND kind='export' AND status='processing'`, errorCode, time.Now().UTC(), requestID)
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if count != 1 {
		return errors.New("export request is not processing")
	}
	return nil
}

func (s *SQLiteStore) ExpireUserDataExports(ctx context.Context, now time.Time) ([]*model.UserDataRequest, error) {
	var requests []*model.UserDataRequest
	err := s.WriteUser(ctx, func(tx sqlTransaction) error {
		requests = nil
		rows, err := tx.QueryContext(ctx, `SELECT id,user_id,subject_id,kind,status,error_code,created_at,due_at,updated_at,file_size,expires_at FROM user_data_requests WHERE kind='export' AND status='ready' AND expires_at<=? ORDER BY expires_at,id LIMIT 500`, now.UTC())
		if err != nil {
			return err
		}
		for rows.Next() {
			var request model.UserDataRequest
			var dueAt, expiresAt sql.NullTime
			if err := rows.Scan(&request.ID, &request.UserID, &request.SubjectID, &request.Kind, &request.Status, &request.ErrorCode, &request.CreatedAt, &dueAt, &request.UpdatedAt, &request.FileSize, &expiresAt); err != nil {
				_ = rows.Close()
				return err
			}
			requests = append(requests, &request)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return err
		}
		if err := rows.Close(); err != nil {
			return err
		}
		for _, request := range requests {
			if _, err := tx.ExecContext(ctx, `UPDATE user_data_requests SET status='expired',updated_at=?,claimed_at=NULL,claimed_by='' WHERE id=? AND status='ready'`, now.UTC(), request.ID); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return requests, nil
}

func (s *SQLiteStore) DeleteTerminalUserDataRequests(ctx context.Context, before time.Time) error {
	if err := deleteSQLiteRowsInBatches(ctx, s.db, "user_data_status_capabilities", `request_id IN (SELECT id FROM user_data_requests WHERE status IN ('ready','failed','completed','cancelled','expired') AND updated_at<=?)`, before.UTC()); err != nil {
		return err
	}
	return deleteSQLiteRowsInBatches(ctx, s.db, "user_data_requests", `status IN ('ready','failed','completed','cancelled','expired') AND updated_at<=?`, before.UTC())
}

func (s *SQLiteStore) ListUserDataExportIDs(ctx context.Context, userID string) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id FROM user_data_requests WHERE user_id=? AND kind='export'`, userID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

func (s *SQLiteStore) ExpireUserDataExportsForUser(ctx context.Context, userID string) error {
	return s.WriteUser(ctx, func(tx sqlTransaction) error {
		_, err := tx.ExecContext(ctx, `UPDATE user_data_requests SET status='expired',updated_at=?,claimed_at=NULL,claimed_by='' WHERE user_id=? AND kind='export' AND status IN ('queued','processing','ready')`, time.Now().UTC(), userID)
		return err
	})
}

func (s *SQLiteStore) CancelUserDataDeletion(ctx context.Context, userID, requestID string) (bool, error) {
	now := time.Now().UTC()
	cancelled := false
	err := s.WriteUser(ctx, func(tx sqlTransaction) error {
		cancelled = false
		result, err := tx.ExecContext(ctx, `UPDATE user_data_requests SET status='cancelled',updated_at=?,claimed_at=NULL,claimed_by='' WHERE user_id=? AND id=? AND kind='deletion' AND status='queued'`, now, userID, requestID)
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if count != 1 {
			return nil
		}
		if _, err := tx.ExecContext(ctx, `UPDATE user_data_status_capabilities SET expires_at=? WHERE request_id=?`, now.Add(30*24*time.Hour), requestID); err != nil {
			return err
		}
		cancelled = true
		return nil
	})
	return cancelled, err
}

func (s *SQLiteStore) ClaimDueUserDataDeletions(ctx context.Context, now time.Time, workerID string) ([]*model.UserDataRequest, error) {
	if strings.TrimSpace(workerID) == "" {
		return nil, errors.New("data request worker ID is required")
	}
	var requests []*model.UserDataRequest
	err := s.WriteUser(ctx, func(tx sqlTransaction) error {
		requests = make([]*model.UserDataRequest, 0, 500)
		rows, err := tx.QueryContext(ctx, `SELECT id,user_id,subject_id,kind,status,error_code,created_at,due_at,updated_at,file_size,expires_at,claimed_at,claimed_by,attempts FROM user_data_requests WHERE kind='deletion' AND status='queued' AND due_at<=? ORDER BY due_at LIMIT 500`, now.UTC())
		if err != nil {
			return err
		}
		for rows.Next() {
			var request model.UserDataRequest
			var dueAt, expiresAt, claimedAt sql.NullTime
			if err := rows.Scan(&request.ID, &request.UserID, &request.SubjectID, &request.Kind, &request.Status, &request.ErrorCode, &request.CreatedAt, &dueAt, &request.UpdatedAt, &request.FileSize, &expiresAt, &claimedAt, &request.ClaimedBy, &request.Attempts); err != nil {
				_ = rows.Close()
				return err
			}
			if dueAt.Valid {
				request.DueAt = &dueAt.Time
			}
			if expiresAt.Valid {
				request.ExpiresAt = &expiresAt.Time
			}
			if claimedAt.Valid {
				request.ClaimedAt = &claimedAt.Time
			}
			requests = append(requests, &request)
		}
		if err := rows.Close(); err != nil {
			return err
		}
		for _, request := range requests {
			result, err := tx.ExecContext(ctx, `UPDATE user_data_requests SET status='processing',claimed_at=?,claimed_by=?,attempts=attempts+1,updated_at=? WHERE id=? AND status='queued'`, now.UTC(), workerID, now.UTC(), request.ID)
			if err != nil {
				return err
			}
			changed, err := result.RowsAffected()
			if err != nil {
				return err
			}
			if changed != 1 {
				return errors.New("user data deletion claim changed concurrently")
			}
			request.Status = "processing"
			claimTime := now.UTC()
			request.ClaimedAt = &claimTime
			request.ClaimedBy = workerID
			request.Attempts++
		}
		return nil
	})
	return requests, err
}

func (s *SQLiteStore) CompleteUserDataDeletion(ctx context.Context, requestID, userID string) (int, int, error) {
	deletedCount := 0
	anonymizedCount := int64(0)
	err := writeStoreTransactionWithTimeout(ctx, s.db, 5*time.Minute, func(tx sqlTransaction) error {
		deletedCount = 0
		anonymizedCount = 0
		var state string
		if err := tx.QueryRowContext(ctx, `SELECT status FROM user_data_requests WHERE id=? AND user_id=? AND kind='deletion'`, requestID, userID).Scan(&state); err != nil {
			return err
		}
		if state != "processing" {
			return errors.New("deletion request is not processing")
		}
		for _, statement := range []string{
			`DELETE FROM speed_tests WHERE user_id = ?`, `DELETE FROM devices WHERE user_id = ?`, `DELETE FROM tokens WHERE owner_type='user' AND owner_id = ?`,
			`DELETE FROM user_consents WHERE user_id = ?`,
			`DELETE FROM user_activity WHERE user_id = ?`, `DELETE FROM user_api_daily_activity WHERE user_id = ?`,
			`DELETE FROM user_login_failures WHERE user_id = ?`, `DELETE FROM user_account_lockouts WHERE user_id = ?`,
			`DELETE FROM api_login_fingerprints WHERE user_id = ?`,
			`DELETE FROM sessions WHERE user_id = ?`, `DELETE FROM partial_sessions WHERE user_type='user' AND user_id = ?`, `DELETE FROM totp_secrets WHERE user_type='user' AND user_id = ?`,
			`DELETE FROM user_notifications WHERE user_id = ?`, `DELETE FROM user_preferences WHERE user_id = ?`, `DELETE FROM password_reset_tokens WHERE user_id = ?`,
			`DELETE FROM email_verifications WHERE user_type='user' AND user_id = ?`, `DELETE FROM user_activation_tokens WHERE user_id = ?`, `DELETE FROM passkeys WHERE user_type='user' AND user_id = ?`,
			`DELETE FROM recovery_keys WHERE user_type='user' AND user_id = ?`, `DELETE FROM recovery_acknowledgements WHERE user_type='user' AND user_id = ?`, `DELETE FROM webauthn_challenges WHERE user_type='user' AND user_id = ?`,
		} {
			result, err := tx.ExecContext(ctx, statement, userID)
			if err != nil {
				return err
			}
			count, err := result.RowsAffected()
			if err != nil {
				return err
			}
			deletedCount += int(count)
		}
		result, err := tx.ExecContext(ctx, `DELETE FROM user_audit_subjects WHERE user_id=?`, userID)
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil {
			return err
		}
		deletedCount += int(count)
		result, err = tx.ExecContext(ctx, `DELETE FROM users WHERE id=?`, userID)
		if err != nil {
			return err
		}
		count, err = result.RowsAffected()
		if err != nil {
			return err
		}
		deletedCount += int(count)
		now := time.Now().UTC()
		result, err = tx.ExecContext(ctx, `UPDATE user_data_requests SET user_id=NULL,status=CASE WHEN kind='export' THEN 'expired' ELSE status END,updated_at=? WHERE user_id=?`, now, userID)
		if err != nil {
			return err
		}
		anonymizedCount, err = result.RowsAffected()
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE user_data_requests SET status='completed',updated_at=?,claimed_at=NULL,claimed_by='' WHERE id=?`, now, requestID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE user_data_status_capabilities SET expires_at=? WHERE request_id=?`, now.Add(30*24*time.Hour), requestID); err != nil {
			return err
		}
		return nil
	})
	return deletedCount, int(anonymizedCount), err
}

func (s *SQLiteStore) FailUserDataDeletion(ctx context.Context, requestID, errorCode string) error {
	now := time.Now().UTC()
	return s.WriteUser(ctx, func(tx sqlTransaction) error {
		result, err := tx.ExecContext(ctx, `UPDATE user_data_requests SET status='failed',error_code=?,updated_at=?,claimed_at=NULL,claimed_by='' WHERE id=? AND kind='deletion' AND status='processing'`, errorCode, now, requestID)
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil || count == 0 {
			return err
		}
		_, err = tx.ExecContext(ctx, `UPDATE user_data_status_capabilities SET expires_at=? WHERE request_id=?`, now.Add(30*24*time.Hour), requestID)
		return err
	})
}
