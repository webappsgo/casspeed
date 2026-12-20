package store_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/casapps/casspeed/src/admin"
	"github.com/casapps/casspeed/src/auth"
	"github.com/casapps/casspeed/src/server/model"
	"github.com/casapps/casspeed/src/server/store"
)

func TestChangeUserPasswordAndRotateSessionIsAtomic(t *testing.T) {
	ctx := context.Background()
	st, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	oldHash, _ := auth.HashPassword("Original-Password-1!")
	user := &model.User{Username: "password-owner", Email: "password-owner@example.test", PasswordHash: oldHash, Approved: true, EmailVerified: true}
	if err := st.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	oldSession := &model.Session{ID: "old-user-session", UserID: model.UserIDString(user.ID), ExpiresAt: now.Add(time.Hour), CreatedAt: now}
	if err := st.CreateSession(ctx, oldSession); err != nil {
		t.Fatal(err)
	}
	newHash, _ := auth.HashPassword("Replacement-Password-2!")
	replacement := &model.Session{ID: "new-user-session", UserID: oldSession.UserID, MustChangePassword: false, ExpiresAt: now.Add(time.Hour), CreatedAt: now}
	if err := st.ChangeUserPasswordAndRotateSession(ctx, oldSession.UserID, newHash, now, 2, oldSession.ID, replacement); err != nil {
		t.Fatal(err)
	}
	stored, err := st.GetUser(ctx, oldSession.UserID)
	if err != nil || stored == nil || stored.PasswordHash != newHash || stored.MustChangePassword || stored.PasswordChangedAt == nil {
		t.Fatalf("updated user = %#v, err=%v", stored, err)
	}
	old, err := st.GetSession(ctx, oldSession.ID)
	if err != nil || old != nil {
		t.Fatalf("old session = %#v, err=%v", old, err)
	}
	current, err := st.GetSession(ctx, replacement.ID)
	if err != nil || current == nil || current.MustChangePassword {
		t.Fatalf("replacement session = %#v, err=%v", current, err)
	}
	history, err := st.PasswordHistory(ctx, "user", oldSession.UserID)
	if err != nil || len(history) != 1 || history[0] != oldHash {
		t.Fatalf("password history = %#v, err=%v", history, err)
	}
}

func TestChangePasswordAndRotateSessionRollsBackIfSessionMissing(t *testing.T) {
	ctx := context.Background()
	st, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	oldHash, _ := auth.HashPassword("Original-Password-1!")
	user := &model.User{Username: "rollback-owner", Email: "rollback-owner@example.test", PasswordHash: oldHash}
	if err := st.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	newHash, _ := auth.HashPassword("Replacement-Password-2!")
	replacement := &model.Session{ID: "new-user-session", UserID: model.UserIDString(user.ID), ExpiresAt: time.Now().Add(time.Hour)}
	err = st.ChangeUserPasswordAndRotateSession(ctx, replacement.UserID, newHash, time.Now().UTC(), 3, "missing-session", replacement)
	if err == nil {
		t.Fatal("password changed without atomically rotating the current session")
	}
	stored, getErr := st.GetUser(ctx, replacement.UserID)
	if getErr != nil || stored == nil || stored.PasswordHash != oldHash {
		t.Fatalf("failed operation changed password: user=%#v err=%v", stored, getErr)
	}
	history, historyErr := st.PasswordHistory(ctx, "user", replacement.UserID)
	if historyErr != nil || len(history) != 0 {
		t.Fatalf("failed operation changed history: %#v err=%v", history, historyErr)
	}
}

func TestAdminPasswordChangeAndRotationKeepsHistoryOwnerScoped(t *testing.T) {
	ctx := context.Background()
	st, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	oldHash := admin.HashPassword("Original-Password-1!")
	account := &model.Admin{Username: "admin-password-owner", Password: oldHash, Enabled: true}
	if err := st.CreateAdmin(ctx, account); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	oldSession := &model.AdminSession{ID: "old-admin-session", AdminID: account.ID, ExpiresAt: now.Add(time.Hour)}
	if err := st.CreateAdminSession(ctx, oldSession); err != nil {
		t.Fatal(err)
	}
	newHash := admin.HashPassword("Replacement-Password-2!")
	replacement := &model.AdminSession{ID: "new-admin-session", AdminID: account.ID, ExpiresAt: now.Add(time.Hour)}
	if err := st.ChangeAdminPasswordAndRotateSession(ctx, account.ID, newHash, now, 2, oldSession.ID, replacement); err != nil {
		t.Fatal(err)
	}
	stored, err := st.GetAdminByID(ctx, account.ID)
	if err != nil || stored == nil || stored.Password != newHash || stored.MustChangePassword || stored.PasswordChangedAt == nil {
		t.Fatalf("updated administrator = %#v err=%v", stored, err)
	}
	history, err := st.PasswordHistory(ctx, "admin", "1")
	if err != nil || len(history) != 1 || history[0] != oldHash {
		t.Fatalf("administrator history = %#v err=%v", history, err)
	}
}

func TestPasswordChangeUsesAtomicWriteHelper(t *testing.T) {
	ctx := context.Background()
	st, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	oldHash, _ := auth.HashPassword("Original-Password-1!")
	user := &model.User{Username: "write-helper-owner", Email: "write-helper@example.test", PasswordHash: oldHash}
	if err := st.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	newHash, _ := auth.HashPassword("Changed-Password-2!")
	if err := st.ChangeUserPassword(ctx, model.UserIDString(user.ID), newHash, time.Now().UTC(), 2); err != nil {
		t.Fatal(err)
	}
	updated, err := st.GetUser(ctx, model.UserIDString(user.ID))
	if err != nil || updated == nil || updated.PasswordHash != newHash {
		t.Fatalf("password after helper transaction = %#v, %v", updated, err)
	}
	history, err := st.PasswordHistory(ctx, "user", model.UserIDString(user.ID))
	if err != nil || len(history) != 1 || history[0] != oldHash {
		t.Fatalf("password history after helper transaction = %#v, %v", history, err)
	}
}

func TestAdminPasswordChangeFailurePreservesRestrictedSession(t *testing.T) {
	ctx := context.Background()
	st, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	oldHash := admin.HashPassword("Original-Password-1!")
	account := &model.Admin{Username: "restricted-admin", Password: oldHash, Enabled: true}
	if err := st.CreateAdmin(ctx, account); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	oldSession := &model.AdminSession{ID: "restricted-session", AdminID: account.ID, MustChangePassword: true, ExpiresAt: now.Add(time.Hour)}
	if err := st.CreateAdminSession(ctx, oldSession); err != nil {
		t.Fatal(err)
	}
	newHash := admin.HashPassword("Changed-Password-2!")
	replacement := &model.AdminSession{ID: "replacement-session", AdminID: account.ID, ExpiresAt: now.Add(time.Hour)}
	err = st.ChangeAdminPasswordAndRotateSession(ctx, account.ID, newHash, now, 2, "missing-session", replacement)
	if !errors.Is(err, store.ErrAdminPasswordChangedSessionRotationFailed) {
		t.Fatalf("rotation failure = %v, want forced logout error", err)
	}
	stored, err := st.GetAdminByID(ctx, account.ID)
	if err != nil || stored == nil || stored.Password != newHash {
		t.Fatalf("password commit after rotation failure = %#v, %v", stored, err)
	}
	session, err := st.GetAdminSession(ctx, oldSession.ID)
	if err != nil || session == nil || !session.MustChangePassword {
		t.Fatalf("old session restriction after rotation failure = %#v, %v", session, err)
	}
}
