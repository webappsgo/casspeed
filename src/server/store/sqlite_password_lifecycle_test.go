package store_test

import (
	"context"
	"errors"
	"fmt"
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

func TestPrimaryAdminCredentialRecoveryReplacesOnlyPasswordAndProfileToken(t *testing.T) {
	ctx := context.Background()
	st, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	oldHash := admin.HashPassword("Original-Password-1!")
	primary := &model.Admin{Username: "recovery-primary", Password: oldHash, Role: "primary", Enabled: true, Email: "primary@example.test"}
	other := &model.Admin{Username: "recovery-secondary", Password: admin.HashPassword("Secondary-Password-2!"), Role: "admin", Enabled: true}
	if err := st.CreateAdmin(ctx, primary); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateAdmin(ctx, other); err != nil {
		t.Fatal(err)
	}
	oldProfile := &model.APIToken{ID: "profile-old", OwnerType: "admin", OwnerID: fmt.Sprint(primary.ID), Name: "profile", Token: "old-profile-hash", TokenPrefix: "adm_old", TokenLast4: "hash", Scope: "global", CreatedAt: time.Now().UTC()}
	otherToken := &model.APIToken{ID: "other-token", OwnerType: "admin", OwnerID: fmt.Sprint(primary.ID), Name: "diagnostics", Token: "other-admin-hash", TokenPrefix: "adm_oth", TokenLast4: "hash", Scope: "global", CreatedAt: time.Now().UTC()}
	secondaryToken := &model.APIToken{ID: "secondary-token", OwnerType: "admin", OwnerID: fmt.Sprint(other.ID), Name: "profile", Token: "secondary-hash", TokenPrefix: "adm_sec", TokenLast4: "hash", Scope: "global", CreatedAt: time.Now().UTC()}
	for _, token := range []*model.APIToken{oldProfile, otherToken, secondaryToken} {
		if err := st.CreateOwnedAPIToken(ctx, token); err != nil {
			t.Fatal(err)
		}
	}
	newHash := admin.HashPassword("Replacement-Password-3!")
	newProfile := &model.APIToken{ID: "profile-new", OwnerType: "admin", OwnerID: fmt.Sprint(primary.ID), Name: "profile", Token: "new-profile-hash", TokenPrefix: "adm_new", TokenLast4: "hash", Scope: "global", CreatedAt: time.Now().UTC()}
	if err := st.RecoverPrimaryAdminCredentials(ctx, primary.ID, newHash, time.Now().UTC(), 5, newProfile); err != nil {
		t.Fatal(err)
	}
	updated, err := st.GetAdminByID(ctx, primary.ID)
	if err != nil || updated == nil || updated.Password != newHash || updated.Username != primary.Username || updated.Email != primary.Email || updated.Role != "primary" {
		t.Fatalf("recovered primary admin = %#v, err=%v", updated, err)
	}
	tokens, err := st.GetOwnedAPITokens(ctx, "admin", fmt.Sprint(primary.ID))
	if err != nil || len(tokens) != 2 {
		t.Fatalf("primary token inventory = %#v, err=%v", tokens, err)
	}
	got := map[string]string{}
	for _, token := range tokens {
		got[token.Name] = token.Token
	}
	if got["profile"] != newProfile.Token || got["diagnostics"] != otherToken.Token {
		t.Fatalf("primary tokens after recovery = %#v", got)
	}
	secondaryTokens, err := st.GetOwnedAPITokens(ctx, "admin", fmt.Sprint(other.ID))
	if err != nil || len(secondaryTokens) != 1 || secondaryTokens[0].Token != secondaryToken.Token {
		t.Fatalf("secondary admin token changed: %#v, err=%v", secondaryTokens, err)
	}
}

func TestPrimaryAdminMFARecoveryRemovesOnlyPrimaryFactors(t *testing.T) {
	ctx := context.Background()
	st, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	primary := &model.Admin{Username: "mfa-primary", Password: admin.HashPassword("Primary-Password-3!"), Role: "primary", Enabled: true}
	secondary := &model.Admin{Username: "mfa-secondary", Password: admin.HashPassword("Secondary-Password-3!"), Role: "admin", Enabled: true}
	for _, account := range []*model.Admin{primary, secondary} {
		if err := st.CreateAdmin(ctx, account); err != nil {
			t.Fatal(err)
		}
	}
	for _, adminID := range []int{primary.ID, secondary.ID} {
		if err := st.SaveAdminTOTP(ctx, &model.AdminTOTPSecret{AdminID: adminID, EncryptedSecret: "encrypted-secret", Enabled: true}); err != nil {
			t.Fatal(err)
		}
		if err := st.SavePasskey(ctx, &model.Passkey{ID: fmt.Sprintf("passkey-%d", adminID), UserType: "admin", UserID: fmt.Sprint(adminID), Name: "key", CredentialJSON: "public", Active: true, CreatedAt: time.Now().UTC()}); err != nil {
			t.Fatal(err)
		}
		recoveryHashes := make([]string, 10)
		for index := range recoveryHashes {
			recoveryHashes[index] = fmt.Sprintf("key-hash-%d-%d", adminID, index)
		}
		if err := st.CreatePendingRecoveryKeySet(ctx, "admin", fmt.Sprint(adminID), recoveryHashes); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.RecoverPrimaryAdminMFA(ctx, primary.ID); err != nil {
		t.Fatal(err)
	}
	primaryTOTP, err := st.GetAdminTOTP(ctx, primary.ID)
	if err != nil || primaryTOTP != nil {
		t.Fatalf("primary TOTP remained after recovery: %#v, err=%v", primaryTOTP, err)
	}
	primaryPasskeys, err := st.GetPasskeys(ctx, "admin", fmt.Sprint(primary.ID))
	if err != nil || len(primaryPasskeys) != 0 {
		t.Fatalf("primary passkeys after recovery = %#v, err=%v", primaryPasskeys, err)
	}
	primaryKeys, err := st.CountActiveRecoveryKeys(ctx, "admin", fmt.Sprint(primary.ID))
	if err != nil || primaryKeys != 0 {
		t.Fatalf("primary recovery keys after recovery = %d, err=%v", primaryKeys, err)
	}
	secondaryTOTP, err := st.GetAdminTOTP(ctx, secondary.ID)
	if err != nil || secondaryTOTP == nil || !secondaryTOTP.Enabled {
		t.Fatalf("secondary TOTP changed: %#v, err=%v", secondaryTOTP, err)
	}
	secondaryPasskeys, err := st.GetPasskeys(ctx, "admin", fmt.Sprint(secondary.ID))
	if err != nil || len(secondaryPasskeys) != 1 {
		t.Fatalf("secondary passkeys changed: %#v, err=%v", secondaryPasskeys, err)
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
