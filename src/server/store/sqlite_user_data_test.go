package store

import (
	"context"
	"database/sql"
	"fmt"
	"testing"
	"time"

	"github.com/casapps/casspeed/src/server/model"
)

func TestUserDataDeletionLifecyclePersistsAndDeletesAtomically(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	user := &model.User{Username: "queued-delete", Email: "queued-delete@example.test", PasswordHash: "hash", CreatedAt: time.Now().UTC()}
	if err := st.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	if err := st.AppendUserConsents(ctx, model.UserIDString(user.ID), []UserConsentRecord{{Category: "analytics", Granted: true, PolicyVersion: "1", Source: "account_update"}}); err != nil {
		t.Fatal(err)
	}
	userID := model.UserIDString(user.ID)
	now := time.Now().UTC()
	for _, seed := range []struct {
		statement string
		arguments []any
	}{
		{`INSERT INTO user_activity(user_id,event_type,occurred_at,result) VALUES(?, 'login', ?, 'success')`, []any{userID, now}},
		{`INSERT INTO user_api_daily_activity(user_id,activity_date,request_count) VALUES(?, '2026-01-01', 3)`, []any{userID}},
		{`INSERT INTO user_login_failures(user_id,failed_at) VALUES(?, ?)`, []any{userID, now}},
		{`INSERT INTO user_account_lockouts(user_id,lock_type,locked_at,locked_until,failed_attempts) VALUES(?, 'temporary', ?, NULL, 1)`, []any{userID, now}},
		{`INSERT INTO api_login_fingerprints(user_id,ip_hash,device_hash,created_at) VALUES(?, 'ip-hash', 'device-hash', ?)`, []any{userID, now}},
	} {
		if _, err := st.db.ExecContext(ctx, seed.statement, seed.arguments...); err != nil {
			t.Fatalf("seed account-owned records: %v", err)
		}
	}
	subjectID, err := st.GetOrCreateUserDataSubjectID(ctx, model.UserIDString(user.ID))
	if err != nil || len(subjectID) != 64 {
		t.Fatalf("opaque subject identifier = %q, %v", subjectID, err)
	}
	if repeated, err := st.GetOrCreateUserDataSubjectID(ctx, model.UserIDString(user.ID)); err != nil || repeated != subjectID {
		t.Fatalf("stable opaque subject identifier = %q, %v", repeated, err)
	}
	now = time.Now().UTC()
	request := &model.UserDataRequest{ID: "request-1", UserID: model.UserIDString(user.ID), SubjectID: subjectID, Kind: "deletion", Status: "queued", CreatedAt: now.Add(-24 * time.Hour), DueAt: &now, UpdatedAt: now.Add(-24 * time.Hour)}
	if err := st.CreateUserDataRequest(ctx, request); err != nil {
		t.Fatal(err)
	}
	if count, err := st.CountOpenUserDataRequests(ctx); err != nil || count != 1 {
		t.Fatalf("open user data request count = %d, %v", count, err)
	}
	claimed, err := st.ClaimDueUserDataDeletions(ctx, now.Add(time.Second), "delete-worker")
	if err != nil || len(claimed) != 1 || claimed[0].Status != "processing" || claimed[0].ClaimedBy != "delete-worker" || claimed[0].Attempts != 1 {
		t.Fatalf("claimed requests = %#v, %v", claimed, err)
	}
	deletedCount, anonymizedCount, err := st.CompleteUserDataDeletion(ctx, request.ID, request.UserID)
	if err != nil {
		t.Fatalf("complete deletion: %v", err)
	}
	if deletedCount < 1 || anonymizedCount != 1 {
		t.Fatalf("deletion counters = deleted %d anonymized %d", deletedCount, anonymizedCount)
	}
	if records, err := st.ListUserConsents(ctx, request.UserID); err != nil || len(records) != 0 {
		t.Fatalf("consent history after account deletion = %#v, %v", records, err)
	}
	if remaining, err := st.GetUser(ctx, request.UserID); err != nil || remaining != nil {
		t.Fatalf("user after completion = %#v, %v", remaining, err)
	}
	for _, table := range []string{"user_activity", "user_api_daily_activity", "user_login_failures", "user_account_lockouts", "api_login_fingerprints"} {
		var count int
		if err := st.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+table+` WHERE user_id=?`, request.UserID).Scan(&count); err != nil || count != 0 {
			t.Errorf("account-owned rows remaining in %s = %d, %v", table, count, err)
		}
	}
	var status, persistedSubjectID string
	var anonymizedUserID sql.NullInt64
	if err := st.db.QueryRowContext(ctx, `SELECT status,subject_id,user_id FROM user_data_requests WHERE id=?`, request.ID).Scan(&status, &persistedSubjectID, &anonymizedUserID); err != nil || status != "completed" || persistedSubjectID != subjectID || anonymizedUserID.Valid {
		t.Fatalf("request after completion = status %q subject %q user %v, %v", status, persistedSubjectID, anonymizedUserID, err)
	}
	var remainingMappings int
	if err := st.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM user_audit_subjects WHERE user_id=? OR subject_id=?`, request.UserID, subjectID).Scan(&remainingMappings); err != nil || remainingMappings != 0 {
		t.Fatalf("subject mapping after deletion = %d, %v", remainingMappings, err)
	}
}

func TestDeletionStatusCapabilityIsOneUseAndTerminalOnly(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	request := &model.UserDataRequest{ID: "status-capability", UserID: "42", SubjectID: "opaque-subject", Kind: "deletion", Status: "queued", CreatedAt: now, UpdatedAt: now}
	if err := st.CreateUserDataRequestWithStatusCapability(ctx, request, "sha256-hash", now.Add(31*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if consumed, err := st.ConsumeUserDataStatusCapability(ctx, request.ID, "sha256-hash", "completed", now); err != nil || consumed {
		t.Fatalf("queued request capability consumed = %v, err=%v", consumed, err)
	}
	if _, err := st.db.ExecContext(ctx, `UPDATE user_data_requests SET status='completed' WHERE id=?`, request.ID); err != nil {
		t.Fatal(err)
	}
	if consumed, err := st.ConsumeUserDataStatusCapability(ctx, request.ID, "wrong-hash", "completed", now); err != nil || consumed {
		t.Fatalf("wrong capability consumed = %v, err=%v", consumed, err)
	}
	if consumed, err := st.ConsumeUserDataStatusCapability(ctx, request.ID, "sha256-hash", "failed", now); err != nil || consumed {
		t.Fatalf("capability consumed for mismatched terminal snapshot = %v, err=%v", consumed, err)
	}
	if consumed, err := st.ConsumeUserDataStatusCapability(ctx, request.ID, "sha256-hash", "completed", now); err != nil || !consumed {
		t.Fatalf("terminal request capability consumed = %v, err=%v", consumed, err)
	}
	if consumed, err := st.ConsumeUserDataStatusCapability(ctx, request.ID, "sha256-hash", "completed", now); err != nil || consumed {
		t.Fatalf("replayed capability consumed = %v, err=%v", consumed, err)
	}
	loaded, err := st.GetUserDataRequestByID(ctx, request.ID)
	if err != nil || loaded.Status != "completed" || loaded.UserID != "42" {
		t.Fatalf("status request = %#v, err=%v", loaded, err)
	}
}

func TestUserDataDeletionCanOnlyBeCancelledWhileQueued(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	user := &model.User{Username: "cancel-delete", Email: "cancel-delete@example.test", PasswordHash: "hash", CreatedAt: time.Now().UTC()}
	if err := st.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	request := &model.UserDataRequest{ID: "request-2", UserID: model.UserIDString(user.ID), Kind: "deletion", Status: "queued", CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC()}
	if err := st.CreateUserDataRequest(ctx, request); err != nil {
		t.Fatal(err)
	}
	cancelled, err := st.CancelUserDataDeletion(ctx, request.UserID, request.ID)
	if err != nil || !cancelled {
		t.Fatalf("cancel queued deletion = %t, %v", cancelled, err)
	}
	cancelled, err = st.CancelUserDataDeletion(ctx, request.UserID, request.ID)
	if err != nil || cancelled {
		t.Fatalf("cancel already-cancelled deletion = %t, %v", cancelled, err)
	}
}

func TestUserDataExportLifecyclePersistsExpiryAndMetadataRetention(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	request := &model.UserDataRequest{ID: "export-request", UserID: "42", Kind: "export", Status: "queued", CreatedAt: now, UpdatedAt: now}
	if err := st.CreateUserDataRequest(ctx, request); err != nil {
		t.Fatal(err)
	}
	active, err := st.GetActiveUserDataRequest(ctx, request.UserID, "export")
	if err != nil || active.ID != request.ID || active.Status != "queued" {
		t.Fatalf("active export = %#v, %v", active, err)
	}
	claimed, err := st.ClaimQueuedUserDataExports(ctx, now.Add(time.Second), "export-worker")
	if err != nil || len(claimed) != 1 || claimed[0].Status != "processing" || claimed[0].ClaimedBy != "export-worker" || claimed[0].Attempts != 1 || claimed[0].ClaimedAt == nil {
		t.Fatalf("claimed exports = %#v, %v", claimed, err)
	}
	expiresAt := now.Add(7 * 24 * time.Hour)
	if err := st.SetUserDataExportReady(ctx, request.ID, request.UserID, 128, now, expiresAt); err != nil {
		t.Fatal(err)
	}
	ready, err := st.GetUserDataRequest(ctx, request.UserID, request.ID)
	if err != nil || ready.Status != "ready" || ready.FileSize != 128 || ready.ExpiresAt == nil || !ready.ExpiresAt.Equal(expiresAt) {
		t.Fatalf("ready export metadata = %#v, %v", ready, err)
	}
	expired, err := st.ExpireUserDataExports(ctx, expiresAt.Add(time.Second))
	if err != nil || len(expired) != 1 || expired[0].ID != request.ID {
		t.Fatalf("expired exports = %#v, %v", expired, err)
	}
	stored, err := st.GetUserDataRequest(ctx, request.UserID, request.ID)
	if err != nil || stored.Status != "expired" {
		t.Fatalf("stored export after expiry = %#v, %v", stored, err)
	}
	if err := st.DeleteTerminalUserDataRequests(ctx, stored.UpdatedAt.Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := st.GetUserDataRequest(ctx, request.UserID, request.ID); err != nil {
		t.Fatalf("metadata removed before retention elapsed: %v", err)
	}
	if err := st.DeleteTerminalUserDataRequests(ctx, stored.UpdatedAt.Add(30*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := st.GetUserDataRequest(ctx, request.UserID, request.ID); err == nil {
		t.Fatal("metadata remained after 30-day retention")
	}
}

func TestDeleteTerminalUserDataRequestsProcessesMoreThanOneBatch(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	cutoff := time.Now().UTC()
	if err := st.WriteUser(ctx, func(tx sqlTransaction) error {
		for i := 0; i < 1201; i++ {
			id := fmt.Sprintf("terminal-%04d", i)
			if _, err := tx.ExecContext(ctx, `INSERT INTO user_data_requests(id,subject_id,kind,status,created_at,updated_at) VALUES(?,?,'export','completed',?,?)`, id, "subject", cutoff.Add(-time.Hour), cutoff.Add(-time.Hour)); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO user_data_status_capabilities(request_id,token_hash,expires_at) VALUES(?,?,?)`, id, "hash", cutoff.Add(time.Hour)); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteTerminalUserDataRequests(ctx, cutoff); err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"user_data_requests", "user_data_status_capabilities"} {
		var count int
		if err := st.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+table).Scan(&count); err != nil {
			t.Fatalf("count retained rows in %s: %v", table, err)
		}
		if count != 0 {
			t.Errorf("retained rows in %s = %d, want 0", table, count)
		}
	}
}

func TestStaleUserDataExportsRetryAtMostThreeClaims(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	claimedAt := now.Add(-16 * time.Minute)
	request := &model.UserDataRequest{ID: "stale-export", UserID: "42", Kind: "export", Status: "processing", CreatedAt: now.Add(-time.Hour), UpdatedAt: claimedAt, ClaimedAt: &claimedAt, ClaimedBy: "crashed-worker", Attempts: 2}
	if err := st.CreateUserDataRequest(ctx, request); err != nil {
		t.Fatal(err)
	}
	failed, err := st.RecoverStaleUserDataExports(ctx, now)
	if err != nil || len(failed) != 0 {
		t.Fatalf("recover retryable export = %#v, %v", failed, err)
	}
	queued, err := st.GetUserDataRequest(ctx, request.UserID, request.ID)
	if err != nil || queued.Status != "queued" || queued.ClaimedAt != nil || queued.ClaimedBy != "" || queued.Attempts != 2 {
		t.Fatalf("requeued export = %#v, %v", queued, err)
	}
	claimed, err := st.ClaimQueuedUserDataExports(ctx, now, "retry-worker")
	if err != nil || len(claimed) != 1 || claimed[0].Attempts != 3 {
		t.Fatalf("third export claim = %#v, %v", claimed, err)
	}
	staleAt := now.Add(16 * time.Minute)
	failed, err = st.RecoverStaleUserDataExports(ctx, staleAt)
	if err != nil || len(failed) != 1 || failed[0].ID != request.ID {
		t.Fatalf("exhausted export recovery = %#v, %v", failed, err)
	}
	stored, err := st.GetUserDataRequest(ctx, request.UserID, request.ID)
	if err != nil || stored.Status != "failed" || stored.ErrorCode != "worker_lost" || stored.Attempts != 3 {
		t.Fatalf("exhausted export state = %#v, %v", stored, err)
	}
}

func TestUserDataExportClaimsAreBoundedToFiveHundredRows(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	for index := 0; index < 501; index++ {
		id := fmt.Sprintf("bounded-export-%04d", index)
		if _, err := st.db.ExecContext(ctx, `INSERT INTO user_data_requests(id,user_id,subject_id,kind,status,created_at,updated_at) VALUES(?,?,?,'export','queued',?,?)`, id, index+1, fmt.Sprintf("subject-%04d", index), now, now); err != nil {
			t.Fatalf("seed export %d: %v", index, err)
		}
	}
	claimed, err := st.ClaimQueuedUserDataExports(ctx, now, "bounded-worker")
	if err != nil {
		t.Fatal(err)
	}
	if len(claimed) != 500 {
		t.Fatalf("claimed exports = %d, want 500", len(claimed))
	}
	var remaining int
	if err := st.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM user_data_requests WHERE kind='export' AND status='queued'`).Scan(&remaining); err != nil {
		t.Fatal(err)
	}
	if remaining != 1 {
		t.Fatalf("queued exports after first bounded batch = %d, want 1", remaining)
	}
}

func TestGetUserSettingsDoesNotCreatePreferenceRow(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	user := &model.User{Username: "settings-reader", Email: "settings-reader@example.test", PasswordHash: "hash", CreatedAt: time.Now().UTC()}
	if err := st.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	settings, err := st.GetUserSettings(ctx, model.UserIDString(user.ID))
	if err != nil || settings == nil || settings.UserID != model.UserIDString(user.ID) {
		t.Fatalf("read user settings = %#v, %v", settings, err)
	}
	if settings.ShowEmail || settings.Theme != "dark" || settings.FontSize != "medium" || settings.DateFormat != "auto" || settings.TimeFormat != "auto" {
		t.Fatalf("read-only settings defaults = %#v", settings)
	}
	var count int
	if err := st.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM user_preferences WHERE user_id=?`, user.ID).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("read created %d user preference rows", count)
	}
}
