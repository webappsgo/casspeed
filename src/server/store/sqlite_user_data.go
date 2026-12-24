package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/casapps/casspeed/src/server/model"
)

const sqlitePrivacyRequestProjection = `id,user_id,subject_ref,CASE kind WHEN 'delete' THEN 'deletion' ELSE kind END,status,COALESCE(error_code,''),datetime(created_at,'unixepoch'),CASE WHEN run_after=0 THEN NULL ELSE datetime(run_after,'unixepoch') END,datetime(updated_at,'unixepoch'),COALESCE(file_size,0),CASE WHEN kind='delete' THEN datetime(status_expires_at,'unixepoch') WHEN status='ready' THEN datetime(finished_at+604800,'unixepoch') ELSE NULL END,datetime(claimed_at,'unixepoch'),COALESCE(claimed_by,''),attempts`

type privacyRequestScanner interface {
	Scan(...any) error
}

type sqlitePrivacyRequestTime struct {
	Time  time.Time
	Valid bool
}

func (value *sqlitePrivacyRequestTime) Scan(source any) error {
	if source == nil {
		value.Time = time.Time{}
		value.Valid = false
		return nil
	}
	if timestamp, ok := source.(time.Time); ok {
		value.Time = timestamp.UTC()
		value.Valid = true
		return nil
	}
	textValue, ok := source.(string)
	if !ok {
		if bytesValue, isBytes := source.([]byte); isBytes {
			textValue = string(bytesValue)
		} else {
			return fmt.Errorf("unsupported privacy request timestamp %T", source)
		}
	}
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02 15:04:05.999999999", "2006-01-02 15:04:05"} {
		if timestamp, err := time.ParseInLocation(layout, textValue, time.UTC); err == nil {
			value.Time = timestamp.UTC()
			value.Valid = true
			return nil
		}
	}
	return fmt.Errorf("invalid privacy request timestamp %q", textValue)
}

func scanSQLitePrivacyRequest(scanner privacyRequestScanner, request *model.UserDataRequest) error {
	var userID sql.NullInt64
	var createdAt, dueAt, updatedAt, expiresAt, claimedAt sqlitePrivacyRequestTime
	if err := scanner.Scan(&request.ID, &userID, &request.SubjectID, &request.Kind, &request.Status, &request.ErrorCode, &createdAt, &dueAt, &updatedAt, &request.FileSize, &expiresAt, &claimedAt, &request.ClaimedBy, &request.Attempts); err != nil {
		return err
	}
	request.CreatedAt = createdAt.Time
	request.UpdatedAt = updatedAt.Time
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
	return nil
}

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
			err := tx.QueryRowContext(ctx, `SELECT subject_ref FROM privacy_subjects WHERE user_id=?`, request.UserID).Scan(&subjectID)
			if errors.Is(err, sql.ErrNoRows) {
				if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO privacy_subjects(subject_ref,user_id,created_at) VALUES(?,?,?)`, candidate, request.UserID, request.CreatedAt.UTC().Unix()); err != nil {
					return err
				}
				err = tx.QueryRowContext(ctx, `SELECT subject_ref FROM privacy_subjects WHERE user_id=?`, request.UserID).Scan(&subjectID)
			}
			if err != nil {
				return err
			}
		}
		kind := request.Kind
		if kind == "deletion" {
			kind = "delete"
		}
		runAfter := request.CreatedAt.UTC().Unix()
		if request.DueAt != nil {
			runAfter = request.DueAt.UTC().Unix()
		}
		var statusExpiresAt any
		terminal := request.Status == "ready" || request.Status == "completed" || request.Status == "failed" || request.Status == "cancelled" || request.Status == "expired"
		if kind == "delete" && terminal && request.ExpiresAt != nil {
			statusExpiresAt = request.ExpiresAt.UTC().Unix()
		}
		var claimedAt any
		if request.ClaimedAt != nil {
			claimedAt = request.ClaimedAt.UTC().Unix()
		}
		var statusHash any
		if tokenHash != "" {
			statusHash = tokenHash
			if terminal {
				statusExpiresAt = request.UpdatedAt.UTC().Add(30 * 24 * time.Hour).Unix()
			}
		}
		var finishedAt any
		if request.Status == "ready" || request.Status == "completed" || request.Status == "failed" || request.Status == "cancelled" || request.Status == "expired" {
			finishedAt = request.UpdatedAt.UTC().Unix()
		}
		activeKey := subjectID + ":" + kind
		if request.Status != "queued" && request.Status != "processing" {
			activeKey += ":" + request.ID
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO privacy_requests(id,kind,user_id,subject_ref,status,active_key,attempts,claimed_at,claimed_by,error_code,file_size,run_after,status_hash,status_expires_at,created_at,updated_at,finished_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, request.ID, kind, request.UserID, subjectID, request.Status, activeKey, request.Attempts, claimedAt, request.ClaimedBy, request.ErrorCode, request.FileSize, runAfter, statusHash, statusExpiresAt, request.CreatedAt.UTC().Unix(), request.UpdatedAt.UTC().Unix(), finishedAt); err != nil {
			return err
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
	result, err := s.db.ExecContext(ctx, `UPDATE privacy_requests SET status_used_at=?
		WHERE id=? AND status_hash=? AND status_expires_at>? AND status_used_at IS NULL
		AND kind='delete' AND status=?`, now.UTC().Unix(), requestID, tokenHash, now.UTC().Unix(), expectedStatus)
	if err != nil {
		return false, err
	}
	count, err := result.RowsAffected()
	return count == 1, err
}

func (s *SQLiteStore) GetUserDataRequestByID(ctx context.Context, requestID string) (*model.UserDataRequest, error) {
	request := &model.UserDataRequest{}
	err := scanSQLitePrivacyRequest(s.db.QueryRowContext(ctx, `SELECT `+sqlitePrivacyRequestProjection+` FROM privacy_requests WHERE id=?`, requestID), request)
	if err != nil {
		return nil, err
	}
	return request, nil
}

func (s *SQLiteStore) CountOpenUserDataRequests(ctx context.Context) (int, error) {
	var count int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM privacy_requests WHERE status IN ('queued','processing')`).Scan(&count)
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
		if err := tx.QueryRowContext(ctx, `SELECT subject_ref FROM privacy_subjects WHERE user_id=?`, userID).Scan(&subjectID); err == nil {
			return nil
		} else if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO privacy_subjects(subject_ref,user_id,created_at) VALUES(?,?,?)`, createdID, userID, time.Now().UTC().Unix()); err != nil {
			return err
		}
		return tx.QueryRowContext(ctx, `SELECT subject_ref FROM privacy_subjects WHERE user_id=?`, userID).Scan(&subjectID)
	})
	return subjectID, err
}

func (s *SQLiteStore) ListUserLoginActivityForExport(ctx context.Context, userID string) ([]UserLoginActivity, error) {
	id, err := activityUserID(userID)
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
	id, err := activityUserID(userID)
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
	err := scanSQLitePrivacyRequest(s.db.QueryRowContext(ctx, `SELECT `+sqlitePrivacyRequestProjection+` FROM privacy_requests WHERE user_id=? AND id=?`, userID, requestID), &request)
	if err != nil {
		return nil, err
	}
	return &request, nil
}

func (s *SQLiteStore) GetActiveUserDataRequest(ctx context.Context, userID, kind string) (*model.UserDataRequest, error) {
	var request model.UserDataRequest
	canonicalKind := kind
	if canonicalKind == "deletion" {
		canonicalKind = "delete"
	}
	err := scanSQLitePrivacyRequest(s.db.QueryRowContext(ctx, `SELECT `+sqlitePrivacyRequestProjection+` FROM privacy_requests WHERE user_id=? AND kind=? AND status IN ('queued','processing') ORDER BY created_at LIMIT 1`, userID, canonicalKind), &request)
	if err != nil {
		return nil, err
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
			rows, err := tx.QueryContext(ctx, `SELECT `+sqlitePrivacyRequestProjection+` FROM privacy_requests WHERE kind='export' AND status='processing' AND claimed_at<=? ORDER BY claimed_at LIMIT 500`, cutoff.UTC().Unix())
			if err != nil {
				return err
			}
			for rows.Next() {
				var request model.UserDataRequest
				if err := scanSQLitePrivacyRequest(rows, &request); err != nil {
					_ = rows.Close()
					return err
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
				result, err := tx.ExecContext(ctx, `UPDATE privacy_requests SET status=?,active_key=subject_ref||':'||kind||CASE WHEN ? IN ('queued','processing') THEN '' ELSE ':'||id END,error_code=CASE WHEN ?='' THEN error_code ELSE ? END,claimed_at=NULL,claimed_by=NULL,updated_at=?,finished_at=CASE WHEN ? IN ('ready','completed','failed','cancelled','expired') THEN ? ELSE NULL END WHERE id=? AND kind='export' AND status='processing'`, status, status, errorCode, errorCode, now.UTC().Unix(), status, now.UTC().Unix(), request.ID)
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
		rows, err := tx.QueryContext(ctx, `SELECT `+sqlitePrivacyRequestProjection+` FROM privacy_requests WHERE kind='export' AND status='queued' AND attempts<3 ORDER BY created_at LIMIT 500`)
		if err != nil {
			return err
		}
		for rows.Next() {
			var request model.UserDataRequest
			if err := scanSQLitePrivacyRequest(rows, &request); err != nil {
				_ = rows.Close()
				return err
			}
			requests = append(requests, &request)
		}
		if err := rows.Close(); err != nil {
			return err
		}
		for _, request := range requests {
			result, err := tx.ExecContext(ctx, `UPDATE privacy_requests SET status='processing',claimed_at=?,claimed_by=?,attempts=attempts+1,updated_at=? WHERE id=? AND status='queued' AND attempts<3`, now.UTC().Unix(), workerID, now.UTC().Unix(), request.ID)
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
	result, err := s.db.ExecContext(ctx, `UPDATE privacy_requests SET status='ready',active_key=subject_ref||':'||kind||':'||id,file_size=?,updated_at=?,finished_at=?,claimed_at=NULL,claimed_by=NULL WHERE id=? AND user_id=? AND kind='export' AND status='processing'`, size, readyAt.UTC().Unix(), readyAt.UTC().Unix(), requestID, userID)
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
	finishedAt := time.Now().UTC()
	result, err := s.db.ExecContext(ctx, `UPDATE privacy_requests SET status='failed',active_key=subject_ref||':'||kind||':'||id,error_code=?,updated_at=?,finished_at=?,claimed_at=NULL,claimed_by=NULL WHERE id=? AND kind='export' AND status='processing'`, errorCode, finishedAt.Unix(), finishedAt.Unix(), requestID)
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
		rows, err := tx.QueryContext(ctx, `SELECT `+sqlitePrivacyRequestProjection+` FROM privacy_requests WHERE kind='export' AND status='ready' AND finished_at+604800<=? ORDER BY finished_at,id LIMIT 500`, now.UTC().Unix())
		if err != nil {
			return err
		}
		for rows.Next() {
			var request model.UserDataRequest
			if err := scanSQLitePrivacyRequest(rows, &request); err != nil {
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
			if _, err := tx.ExecContext(ctx, `UPDATE privacy_requests SET status='expired',active_key=subject_ref||':'||kind||':'||id,updated_at=?,finished_at=?,claimed_at=NULL,claimed_by=NULL WHERE id=? AND status='ready'`, now.UTC().Unix(), now.UTC().Unix(), request.ID); err != nil {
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
	return deleteSQLiteRowsInBatches(ctx, s.db, "privacy_requests", `status IN ('ready','failed','completed','cancelled','expired') AND updated_at<=?`, before.UTC().Unix())
}

func (s *SQLiteStore) ListUserDataExportIDs(ctx context.Context, userID string) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id FROM privacy_requests WHERE user_id=? AND kind='export'`, userID)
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
		now := time.Now().UTC().Unix()
		_, err := tx.ExecContext(ctx, `UPDATE privacy_requests SET status='expired',active_key=subject_ref||':'||kind||':'||id,updated_at=?,finished_at=?,claimed_at=NULL,claimed_by=NULL WHERE user_id=? AND kind='export' AND status IN ('queued','processing','ready')`, now, now, userID)
		return err
	})
}

func (s *SQLiteStore) CancelUserDataDeletion(ctx context.Context, userID, requestID string) (bool, error) {
	now := time.Now().UTC()
	cancelled := false
	err := s.WriteUser(ctx, func(tx sqlTransaction) error {
		cancelled = false
		expiresAt := now.Add(30 * 24 * time.Hour).Unix()
		result, err := tx.ExecContext(ctx, `UPDATE privacy_requests SET status='cancelled',active_key=subject_ref||':'||kind||':'||id,updated_at=?,finished_at=?,status_expires_at=?,claimed_at=NULL,claimed_by=NULL WHERE user_id=? AND id=? AND kind='delete' AND status='queued'`, now.Unix(), now.Unix(), expiresAt, userID, requestID)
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
		rows, err := tx.QueryContext(ctx, `SELECT `+sqlitePrivacyRequestProjection+` FROM privacy_requests WHERE kind='delete' AND status='queued' AND run_after<=? ORDER BY run_after LIMIT 500`, now.UTC().Unix())
		if err != nil {
			return err
		}
		for rows.Next() {
			var request model.UserDataRequest
			if err := scanSQLitePrivacyRequest(rows, &request); err != nil {
				_ = rows.Close()
				return err
			}
			requests = append(requests, &request)
		}
		if err := rows.Close(); err != nil {
			return err
		}
		for _, request := range requests {
			result, err := tx.ExecContext(ctx, `UPDATE privacy_requests SET status='processing',claimed_at=?,claimed_by=?,attempts=attempts+1,updated_at=? WHERE id=? AND kind='delete' AND status='queued'`, now.UTC().Unix(), workerID, now.UTC().Unix(), request.ID)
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
	return s.CompleteUserDataDeletionWithCleanup(ctx, requestID, userID, nil)
}

func (s *SQLiteStore) CompleteUserDataDeletionWithCleanup(ctx context.Context, requestID, userID string, encryptReference func(string, string) (string, error)) (int, int, error) {
	deletedCount := 0
	anonymizedCount := int64(0)
	serverCleanupReferences := make(map[string]string)
	for _, entry := range userDataOwnershipRegistry {
		if entry.Database != userDataDatabaseServer || entry.cleanupAction == "" {
			continue
		}
		var count int
		if err := s.server().QueryRowContext(ctx, `SELECT COUNT(*) FROM `+entry.Table+` WHERE `+entry.ownerWhere, userID).Scan(&count); err != nil {
			return 0, 0, fmt.Errorf("read registered server cleanup reference %s: %w", entry.Table, err)
		}
		if count > 0 {
			serverCleanupReferences[entry.Table] = userID
		}
	}
	err := writeStoreTransactionWithTimeout(ctx, s.db, 5*time.Minute, func(tx sqlTransaction) error {
		deletedCount = 0
		anonymizedCount = 0
		var state string
		if err := tx.QueryRowContext(ctx, `SELECT status FROM privacy_requests WHERE id=? AND user_id=? AND kind='delete'`, requestID, userID).Scan(&state); err != nil {
			return err
		}
		if state != "processing" {
			return errors.New("deletion request is not processing")
		}
		var subjectRef string
		if err := tx.QueryRowContext(ctx, `SELECT subject_ref FROM privacy_requests WHERE id=?`, requestID).Scan(&subjectRef); err != nil {
			return err
		}
		queuedReferences := make(map[string]bool)
		for registryEntry, reference := range serverCleanupReferences {
			if encryptReference == nil {
				return errors.New("privacy cleanup reference encryption is unavailable")
			}
			encrypted, err := encryptReference(registryEntry, reference)
			if err != nil {
				return fmt.Errorf("encrypt registered cleanup reference %s: %w", registryEntry, err)
			}
			var randomID [16]byte
			if _, err := rand.Read(randomID[:]); err != nil {
				return err
			}
			now := time.Now().UTC().Unix()
			if _, err := tx.ExecContext(ctx, `INSERT INTO privacy_cleanup_outbox(id,request_id,subject_ref,target_kind,target,action,reference_enc,attempts,next_attempt_at,last_error_code,created_at,updated_at) VALUES(?,?,?,'database',?,?,?,0,?,NULL,?,?)`, hex.EncodeToString(randomID[:]), requestID, subjectRef, registryEntry, "server_db_delete", encrypted, now, now, now); err != nil {
				return err
			}
			queuedReferences["server_db_delete\x00"+registryEntry] = true
		}
		for _, entry := range userDataOwnershipRegistry {
			if entry.Database != userDataDatabaseUsers || entry.referenceColumn == "" || entry.cleanupAction == "" {
				continue
			}
			rows, err := tx.QueryContext(ctx, `SELECT `+entry.referenceColumn+` FROM `+entry.Table+` WHERE `+entry.ownerWhere, userID)
			if err != nil {
				return fmt.Errorf("read registered cleanup reference %s: %w", entry.Table, err)
			}
			var references []string
			for rows.Next() {
				var reference sql.NullString
				if err := rows.Scan(&reference); err != nil {
					_ = rows.Close()
					return fmt.Errorf("scan registered cleanup reference %s: %w", entry.Table, err)
				}
				if reference.Valid && strings.TrimSpace(reference.String) != "" {
					references = append(references, reference.String)
				}
			}
			if err := rows.Err(); err != nil {
				_ = rows.Close()
				return fmt.Errorf("read registered cleanup reference %s: %w", entry.Table, err)
			}
			if err := rows.Close(); err != nil {
				return fmt.Errorf("close registered cleanup reference %s: %w", entry.Table, err)
			}
			for _, reference := range references {
				if entry.cleanupAction == "avatar_file" && !strings.HasPrefix(reference, "/uploads/avatars/") {
					continue
				}
				dedupKey := entry.cleanupAction + "\x00" + reference
				if queuedReferences[dedupKey] {
					continue
				}
				if encryptReference == nil {
					return errors.New("privacy cleanup reference encryption is unavailable")
				}
				encrypted, err := encryptReference(entry.Table, reference)
				if err != nil {
					return fmt.Errorf("encrypt registered cleanup reference %s: %w", entry.Table, err)
				}
				var randomID [16]byte
				if _, err := rand.Read(randomID[:]); err != nil {
					return err
				}
				now := time.Now().UTC().Unix()
				targetKind := "database"
				if entry.cleanupAction == "avatar_file" {
					targetKind = "file"
				}
				if _, err := tx.ExecContext(ctx, `INSERT INTO privacy_cleanup_outbox(id,request_id,subject_ref,target_kind,target,action,reference_enc,attempts,next_attempt_at,last_error_code,created_at,updated_at) VALUES(?,?,?,?,?,?,?,0,?,NULL,?,?)`, hex.EncodeToString(randomID[:]), requestID, subjectRef, targetKind, entry.Table, entry.cleanupAction, encrypted, now, now, now); err != nil {
					return err
				}
				queuedReferences[dedupKey] = true
			}
		}
		for _, entry := range userDataOwnershipRegistry {
			if entry.Database != userDataDatabaseUsers || entry.Action != userDataCleanupDelete {
				continue
			}
			result, err := tx.ExecContext(ctx, entry.deleteSQL, userID)
			if err != nil {
				return err
			}
			count, err := result.RowsAffected()
			if err != nil {
				return err
			}
			deletedCount += int(count)
		}
		now := time.Now().UTC()
		result, err := tx.ExecContext(ctx, `UPDATE privacy_requests SET user_id=NULL,status=CASE WHEN kind='export' THEN 'expired' ELSE status END,active_key=subject_ref||':'||kind||CASE WHEN (CASE WHEN kind='export' THEN 'expired' ELSE status END) IN ('queued','processing') THEN '' ELSE ':'||id END,updated_at=?,finished_at=CASE WHEN kind='export' THEN ? ELSE finished_at END WHERE user_id=?`, now.Unix(), now.Unix(), userID)
		if err != nil {
			return err
		}
		anonymizedCount, err = result.RowsAffected()
		if err != nil {
			return err
		}
		completedAt := now.Unix()
		if _, err := tx.ExecContext(ctx, `UPDATE privacy_requests SET status=CASE WHEN EXISTS(SELECT 1 FROM privacy_cleanup_outbox WHERE request_id=?) THEN 'processing' ELSE 'completed' END,active_key=CASE WHEN EXISTS(SELECT 1 FROM privacy_cleanup_outbox WHERE request_id=?) THEN subject_ref||':'||kind ELSE subject_ref||':'||kind||':'||id END,updated_at=?,finished_at=CASE WHEN EXISTS(SELECT 1 FROM privacy_cleanup_outbox WHERE request_id=?) THEN NULL ELSE ? END,status_expires_at=CASE WHEN EXISTS(SELECT 1 FROM privacy_cleanup_outbox WHERE request_id=?) THEN NULL ELSE ? END,claimed_at=NULL,claimed_by=NULL,error_code=NULL WHERE id=? AND kind='delete'`, requestID, requestID, completedAt, requestID, completedAt, requestID, now.Add(30*24*time.Hour).Unix(), requestID); err != nil {
			return err
		}
		return nil
	})
	return deletedCount, int(anonymizedCount), err
}

func (s *SQLiteStore) DeleteRegisteredServerUserData(ctx context.Context, registryEntry, userID string) error {
	for _, entry := range userDataOwnershipRegistry {
		if entry.Table != registryEntry || entry.Database != userDataDatabaseServer || entry.cleanupAction != "server_db_delete" {
			continue
		}
		_, err := s.server().ExecContext(ctx, `DELETE FROM `+entry.Table+` WHERE `+entry.ownerWhere, userID)
		return err
	}
	return errors.New("unregistered server user-data cleanup entry")
}

func (s *SQLiteStore) ListUserDataExportResources(ctx context.Context, userID string) (map[string][]map[string]any, error) {
	resources := make(map[string][]map[string]any)
	for _, entry := range userDataOwnershipRegistry {
		if entry.Database != userDataDatabaseUsers || len(entry.exportColumns) == 0 {
			continue
		}
		query := `SELECT ` + strings.Join(entry.exportColumns, ",") + ` FROM ` + entry.Table + ` WHERE ` + entry.ownerWhere
		rows, err := s.db.QueryContext(ctx, query, userID)
		if err != nil {
			return nil, fmt.Errorf("export registered user resource %s: %w", entry.Table, err)
		}
		columns, err := rows.Columns()
		if err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("read registered user resource columns %s: %w", entry.Table, err)
		}
		for rows.Next() {
			values := make([]any, len(columns))
			destinations := make([]any, len(columns))
			for index := range values {
				destinations[index] = &values[index]
			}
			if err := rows.Scan(destinations...); err != nil {
				_ = rows.Close()
				return nil, fmt.Errorf("scan registered user resource %s: %w", entry.Table, err)
			}
			record := make(map[string]any, len(columns))
			for index, column := range columns {
				record[column] = values[index]
			}
			resources[entry.Table] = append(resources[entry.Table], record)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("read registered user resource %s: %w", entry.Table, err)
		}
		if err := rows.Close(); err != nil {
			return nil, fmt.Errorf("close registered user resource %s: %w", entry.Table, err)
		}
	}
	return resources, nil
}

type userDataCleanupAction string
type userDataDatabase string

const (
	userDataCleanupDelete  userDataCleanupAction = "delete"
	userDataDatabaseUsers  userDataDatabase      = "users.db"
	userDataDatabaseServer userDataDatabase      = "server.db"
)

type userDataOwnershipEntry struct {
	Table           string
	Database        userDataDatabase
	Action          userDataCleanupAction
	ownerWhere      string
	referenceColumn string
	cleanupAction   string
	exportColumns   []string
	deleteSQL       string
}

// userDataOwnershipRegistry is the authoritative list for account-owned rows
// removed from users.db during account deletion.
var userDataOwnershipRegistry = []userDataOwnershipEntry{
	{Table: "speed_tests", Database: userDataDatabaseUsers, Action: userDataCleanupDelete, ownerWhere: "user_id = ?", exportColumns: []string{"id", "device_id", "timestamp", "download_mbps", "upload_mbps", "ping_ms", "jitter_ms", "packet_loss", "client_ip_hash", "user_agent", "server_id", "share_code", "share_views", "created_at"}, deleteSQL: `DELETE FROM speed_tests WHERE user_id = ?`},
	{Table: "devices", Database: userDataDatabaseUsers, Action: userDataCleanupDelete, ownerWhere: "user_id = ?", exportColumns: []string{"id", "name", "last_seen", "created_at"}, deleteSQL: `DELETE FROM devices WHERE user_id = ?`},
	{Table: "tokens", Database: userDataDatabaseUsers, Action: userDataCleanupDelete, ownerWhere: "owner_type='user' AND owner_id = ?", exportColumns: []string{"id", "name", "token_prefix", "token_last4", "scope", "created_at", "last_used_at", "expires_at"}, deleteSQL: `DELETE FROM tokens WHERE owner_type='user' AND owner_id = ?`},
	{Table: "user_consents", Database: userDataDatabaseUsers, Action: userDataCleanupDelete, ownerWhere: "user_id = ?", exportColumns: []string{"id", "category", "granted", "policy_version", "source", "occurred_at"}, deleteSQL: `DELETE FROM user_consents WHERE user_id = ?`},
	{Table: "user_activity", Database: userDataDatabaseUsers, Action: userDataCleanupDelete, ownerWhere: "user_id = ?", exportColumns: []string{"id", "event_type", "occurred_at", "result"}, deleteSQL: `DELETE FROM user_activity WHERE user_id = ?`},
	{Table: "user_api_daily_activity", Database: userDataDatabaseUsers, Action: userDataCleanupDelete, ownerWhere: "user_id = ?", exportColumns: []string{"activity_date", "request_count"}, deleteSQL: `DELETE FROM user_api_daily_activity WHERE user_id = ?`},
	{Table: "user_login_failures", Database: userDataDatabaseUsers, Action: userDataCleanupDelete, deleteSQL: `DELETE FROM user_login_failures WHERE user_id = ?`},
	{Table: "user_account_lockouts", Database: userDataDatabaseUsers, Action: userDataCleanupDelete, deleteSQL: `DELETE FROM user_account_lockouts WHERE user_id = ?`},
	{Table: "api_login_fingerprints", Database: userDataDatabaseUsers, Action: userDataCleanupDelete, deleteSQL: `DELETE FROM api_login_fingerprints WHERE user_id = ?`},
	{Table: "sessions", Database: userDataDatabaseUsers, Action: userDataCleanupDelete, deleteSQL: `DELETE FROM sessions WHERE user_id = ?`},
	{Table: "partial_sessions", Database: userDataDatabaseUsers, Action: userDataCleanupDelete, deleteSQL: `DELETE FROM partial_sessions WHERE user_type='user' AND user_id = ?`},
	{Table: "totp_secrets", Database: userDataDatabaseUsers, Action: userDataCleanupDelete, deleteSQL: `DELETE FROM totp_secrets WHERE user_type='user' AND user_id = ?`},
	{Table: "user_notifications", Database: userDataDatabaseUsers, Action: userDataCleanupDelete, ownerWhere: "user_id = ?", exportColumns: []string{"id", "type", "title", "message", "link", "read_at", "created_at"}, deleteSQL: `DELETE FROM user_notifications WHERE user_id = ?`},
	{Table: "user_preferences", Database: userDataDatabaseUsers, Action: userDataCleanupDelete, ownerWhere: "user_id = ?", exportColumns: []string{"show_email", "show_activity", "show_orgs", "searchable", "notification_webui_json", "notification_email_json", "email_security", "email_session", "email_mentions", "email_updates", "email_newsletter", "email_digest", "push_enabled", "push_mentions", "theme", "font_size", "reduce_motion", "date_format", "time_format", "created_at", "updated_at"}, deleteSQL: `DELETE FROM user_preferences WHERE user_id = ?`},
	{Table: "password_reset_tokens", Database: userDataDatabaseUsers, Action: userDataCleanupDelete, deleteSQL: `DELETE FROM password_reset_tokens WHERE user_id = ?`},
	{Table: "email_verifications", Database: userDataDatabaseUsers, Action: userDataCleanupDelete, deleteSQL: `DELETE FROM email_verifications WHERE user_type='user' AND user_id = ?`},
	{Table: "user_activation_tokens", Database: userDataDatabaseUsers, Action: userDataCleanupDelete, deleteSQL: `DELETE FROM user_activation_tokens WHERE user_id = ?`},
	{Table: "passkeys", Database: userDataDatabaseUsers, Action: userDataCleanupDelete, deleteSQL: `DELETE FROM passkeys WHERE user_type='user' AND user_id = ?`},
	{Table: "recovery_keys", Database: userDataDatabaseUsers, Action: userDataCleanupDelete, deleteSQL: `DELETE FROM recovery_keys WHERE user_type='user' AND user_id = ?`},
	{Table: "recovery_acknowledgements", Database: userDataDatabaseUsers, Action: userDataCleanupDelete, deleteSQL: `DELETE FROM recovery_acknowledgements WHERE user_type='user' AND user_id = ?`},
	{Table: "webauthn_challenges", Database: userDataDatabaseUsers, Action: userDataCleanupDelete, deleteSQL: `DELETE FROM webauthn_challenges WHERE user_type='user' AND user_id = ?`},
	{Table: "privacy_subjects", Database: userDataDatabaseUsers, Action: userDataCleanupDelete, deleteSQL: `DELETE FROM privacy_subjects WHERE user_id = ?`},
	{Table: "reauth_proofs", Database: userDataDatabaseUsers, Action: userDataCleanupDelete, deleteSQL: `DELETE FROM reauth_proofs WHERE user_id = ?`},
	{Table: "breach_notifications", Database: userDataDatabaseServer, Action: userDataCleanupDelete, ownerWhere: "user_id = ?", cleanupAction: "server_db_delete"},
	{Table: "users", Database: userDataDatabaseUsers, Action: userDataCleanupDelete, ownerWhere: "id = ?", referenceColumn: "avatar_url", cleanupAction: "avatar_file", deleteSQL: `DELETE FROM users WHERE id = ?`},
}

func (s *SQLiteStore) ClaimDuePrivacyCleanup(ctx context.Context, now time.Time, workerID string, limit int) ([]PrivacyCleanupOutboxEntry, error) {
	if limit < 1 || limit > 500 || strings.TrimSpace(workerID) == "" {
		return nil, errors.New("invalid privacy cleanup claim")
	}
	var entries []PrivacyCleanupOutboxEntry
	err := s.WriteUser(ctx, func(tx sqlTransaction) error {
		entries = nil
		rows, err := tx.QueryContext(ctx, `SELECT id,request_id,subject_ref,target,action,reference_enc,attempts FROM privacy_cleanup_outbox WHERE next_attempt_at<=? ORDER BY next_attempt_at,id LIMIT ?`, now.UTC().Unix(), limit)
		if err != nil {
			return err
		}
		for rows.Next() {
			var entry PrivacyCleanupOutboxEntry
			if err := rows.Scan(&entry.ID, &entry.RequestID, &entry.SubjectRef, &entry.RegistryEntry, &entry.CleanupAction, &entry.ReferenceEnc, &entry.Attempts); err != nil {
				_ = rows.Close()
				return err
			}
			entries = append(entries, entry)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return err
		}
		if err := rows.Close(); err != nil {
			return err
		}
		for index := range entries {
			result, err := tx.ExecContext(ctx, `UPDATE privacy_cleanup_outbox SET next_attempt_at=?,attempts=attempts+1,updated_at=? WHERE id=? AND next_attempt_at<=?`, now.UTC().Add(15*time.Minute).Unix(), now.UTC().Unix(), entries[index].ID, now.UTC().Unix())
			if err != nil {
				return err
			}
			changed, err := result.RowsAffected()
			if err != nil {
				return err
			}
			if changed != 1 {
				return errors.New("privacy cleanup claim changed concurrently")
			}
			entries[index].Attempts++
		}
		return nil
	})
	return entries, err
}

func (s *SQLiteStore) CompletePrivacyCleanup(ctx context.Context, id string) error {
	return s.WriteUser(ctx, func(tx sqlTransaction) error {
		var requestID string
		if err := tx.QueryRowContext(ctx, `SELECT request_id FROM privacy_cleanup_outbox WHERE id=?`, id).Scan(&requestID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM privacy_cleanup_outbox WHERE id=?`, id); err != nil {
			return err
		}
		completedAt := time.Now().UTC()
		_, err := tx.ExecContext(ctx, `UPDATE privacy_requests SET status='completed',active_key=subject_ref||':'||kind||':'||id,error_code=NULL,updated_at=?,finished_at=?,status_expires_at=?,claimed_at=NULL,claimed_by=NULL WHERE id=? AND kind='delete' AND status='processing' AND NOT EXISTS(SELECT 1 FROM privacy_cleanup_outbox WHERE request_id=?)`, completedAt.Unix(), completedAt.Unix(), completedAt.Add(30*24*time.Hour).Unix(), requestID, requestID)
		return err
	})
}

func (s *SQLiteStore) RetryPrivacyCleanup(ctx context.Context, id string, now time.Time, errorCode string) error {
	if strings.TrimSpace(errorCode) == "" {
		return errors.New("privacy cleanup error code is required")
	}
	return s.WriteUser(ctx, func(tx sqlTransaction) error {
		var requestID string
		var attempts int
		if err := tx.QueryRowContext(ctx, `SELECT request_id,attempts FROM privacy_cleanup_outbox WHERE id=?`, id).Scan(&requestID, &attempts); err != nil {
			return err
		}
		nextDelay := time.Minute
		if attempts >= 3 {
			nextDelay = 24 * time.Hour
		}
		if _, err := tx.ExecContext(ctx, `UPDATE privacy_cleanup_outbox SET next_attempt_at=?,last_error_code=?,updated_at=? WHERE id=?`, now.UTC().Add(nextDelay).Unix(), errorCode, now.UTC().Unix(), id); err != nil {
			return err
		}
		if attempts >= 3 {
			_, err := tx.ExecContext(ctx, `UPDATE privacy_requests SET error_code='cleanup_failed',updated_at=? WHERE id=? AND status='processing'`, now.UTC().Unix(), requestID)
			return err
		}
		return nil
	})
}

func (s *SQLiteStore) FailUserDataDeletion(ctx context.Context, requestID, errorCode string) error {
	now := time.Now().UTC()
	return s.WriteUser(ctx, func(tx sqlTransaction) error {
		result, err := tx.ExecContext(ctx, `UPDATE privacy_requests SET status='failed',active_key=subject_ref||':'||kind||':'||id,error_code=?,updated_at=?,finished_at=?,status_expires_at=?,claimed_at=NULL,claimed_by=NULL WHERE id=? AND kind='delete' AND status='processing'`, errorCode, now.Unix(), now.Unix(), now.Add(30*24*time.Hour).Unix(), requestID)
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil || count == 0 {
			return err
		}
		return nil
	})
}
